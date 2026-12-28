// lmice hardware: what each device is, what it can take and what it costs
// to run (ADR 0067). A read-only probe (DMI in /sys, lscpu, lsblk, lspci;
// on a Mac sysctl, diskutil, system_profiler; Windows' own CIM classes on a
// Windows PC and, from WSL, on the Windows a WSL device runs on) reports the
// model, CPU, memory, disks and GPU. With passwordless sudo it also reads
// the memory slots (dmidecode) and measures the CPU's own power draw for two
// seconds (Intel RAPL). The device is then matched against known models
// (hardware_models.toml, then the fleet repository's hardware.toml, then
// ~/.config/linuxmice/hardware.toml): slots, upgrade options, wall power and
// what it is good for. `hardware compare` puts the fleet next to the
// machines in those lists you could buy (candidate = true), with what a year
// costs at --price euro per kWh.
//
// Every device of the fleet is in lmice hardware, kept apart from the
// machines one could buy or upgrade to, and from owned machines not enrolled
// in lmice: every read that answers is kept, one
// file a device in ~/.local/state/linuxmice/hardware/, so a device that is
// off shows its last-known facts and when they were read (a device is read
// at its join and its move, by any lmice hardware, and once a day by lmice
// health's runs); three groups: enrolled (the fleet file), owned but not
// enrolled (the lists' [[owned]]) and machines to buy (candidate = true);
// the CPU's measured power where lmice heat records its energy counter
// (cpupower.go), the wall estimated from it apart; and a year costed at the
// share of time lmice health saw each device on (seen.go), 24/7 only where
// nothing is recorded, said so.
//
// Moved from Rust (ADR 0104) with the same text and the same JSON
// (linuxmice.hardware.v1). The probe stays a shell script (hardware-probe.sh,
// the one lmice sent, run here and over SSH; hardware.ps1 on a Windows PC):
// its two-second power sample is its time, and the rest is lscpu, lsblk,
// lspci and dmidecode through sudo, which a Go probe would only wrap.
//
//	lmice hardware [-d D]... [--fleet] [-o json]
//	lmice hardware compare [--price EURO] [-d D]... [--fleet] [-o json]
package main

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/probe"
	"linuxmice/lmicego/internal/toml"
	"linuxmice/lmicego/lmiceroot"
)

//go:embed hardware-probe.sh
var hardwareShellProbe string

//go:embed hardware.ps1
var hardwareWindowsProbe string

//go:embed hardware_models.toml
var hardwareModels string

const (
	hardwareSchema = "linuxmice.hardware.v1"
	// hardwareTimeout bounds one machine's answer, as lmice's did.
	hardwareTimeout = 30 * time.Second
	// defaultPricePerKWh is euro per kWh for the yearly cost: a typical
	// household electricity price (--price sets another).
	defaultPricePerKWh = 0.27
)

const hardwareOptions = `Read-only; with passwordless sudo also the memory slots (dmidecode) and the
CPU's own power draw over two seconds (Intel RAPL). Each device is matched
against lmice's list of known models, then hardware.toml in the fleet
repository and ~/.config/linuxmice/hardware.toml (an entry there adds a model
or replaces one by its id): its slots, upgrade options, power at the wall and
what it is good for. Those lists' [[owned]] entries are the machines you
have: by the fleet's name when enrolled (it gives a device's model before it
was ever read), else as owned but not enrolled, with where it is.
A single -d lookup includes the enrolled device's owner note (owner_note
in JSON), separate from the machine's readings.

Every read that answers is kept (~/.local/state/linuxmice/hardware/, one
file a device): a device that is off shows its last-known facts and when
they were read; one never read says so (it is read at its join and its move,
by lmice hardware, and once a day by lmice health while it is on).

Each disk's wear on Linux, where lmice-disk-wear.service reads it (SMART,
through smartctl, every 6 hours; lmice root install --probe installs it):
SMART's overall result, power-on hours, reallocated, pending and
uncorrectable sectors, CRC errors, load and start-stop cycles with their
normalized value and threshold, an NVMe disk's percentage used, spare and
media errors, the last self-test, and the judgment: ok, warn or fail, with
what it means for using the disk.

Power, measured apart from estimated: where lmice heat records here and the
probe service reads the CPU package's energy counter (Intel RAPL, every 15
minutes), the CPU's average over the last 24 hours and 7 days is measured;
the whole machine at the wall is an estimate from it and the model's idle
figure. Elsewhere (a Mac, Windows, a virtual machine) nothing is measured
and it says so. Only a meter measures the wall: a smart meter's P1 port
gives the whole home, a metering plug one machine; lmice reads neither yet.

Options:
  compare              three groups: enrolled devices, machines owned but not
                       enrolled, and the machines you could buy (candidate =
                       true), each with what a year costs: an enrolled device
                       at the share of time lmice health saw it on (its runs,
                       every 30 minutes) and its measured power where there is
                       one, else its idle figure; 24/7 at idle where nothing is
                       recorded, said so (every fleet device without -d)
      --price EURO     with compare: euro per kWh (default 0.27)
  -d, --device D       a fleet device or server instead of this one (repeatable)
      --fleet          every fleet device and server, then the machines owned
                       but not enrolled
  -o json              JSON: linuxmice.hardware.v1
      --config FILE    another fleet inventory file than this device's own
`

// HardwareModel is one known model (hardware_models.toml's [[model]]).
// The field order is the JSON's.
type HardwareModel struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Match: a device is this model when its DMI product name or Mac model
	// identifier starts with one of these.
	Match []string `json:"match"`
	// Candidate: a machine you could buy, for compare.
	Candidate bool     `json:"candidate"`
	PriceEUR  *uint32  `json:"price_eur"`
	Listing   *string  `json:"listing"`
	IdleWatts uint32   `json:"idle_watts"`
	BusyWatts uint32   `json:"busy_watts"`
	Memory    string   `json:"memory"`
	Storage   []string `json:"storage"`
	Expansion string   `json:"expansion"`
	Models    string   `json:"models"`
	Upgrades  []string `json:"upgrades"`
}

type HardwareDisk struct {
	Name  string `json:"name"`
	Bytes uint64 `json:"bytes"`
	// Kind: ssd, hdd or nvme.
	Kind  string `json:"kind"`
	Model string `json:"model"`
}

type MemorySlot struct {
	Locator string `json:"locator"`
	// Size: 8 GB, or empty when nothing is installed.
	Size  string `json:"size"`
	Kind  string `json:"kind"`
	Speed string `json:"speed"`
}

// HardwareReport is one device's hardware. The field order is the JSON's.
type HardwareReport struct {
	Schema string `json:"schema_version"`
	Device string `json:"device"`
	// Status: ok, offline or error.
	Status string `json:"status"`
	Detail string `json:"detail"`
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	// Machine is the vendor and model as the firmware names them.
	Machine string `json:"machine"`
	// Product is the DMI product name or Mac model identifier (10T7000AMH,
	// Mac17,5).
	Product     string         `json:"product"`
	CPU         string         `json:"cpu"`
	Cores       uint32         `json:"cores"`
	Threads     uint32         `json:"threads"`
	AVX2        bool           `json:"avx2"`
	MemoryBytes uint64         `json:"memory_bytes"`
	MemoryMax   string         `json:"memory_max"`
	Slots       []MemorySlot   `json:"slots"`
	Disks       []HardwareDisk `json:"disks"`
	GPUs        []string       `json:"gpus"`
	// CPUWatts is the CPU package alone over two seconds (RAPL), not the
	// whole machine.
	CPUWatts *uint32        `json:"cpu_watts"`
	Known    *HardwareModel `json:"known"`
	// ReadAt is when these facts were read (RFC 3339): now, or for a device
	// that is off its last read; "" when it was never read.
	ReadAt string        `json:"read_at"`
	Power  HardwarePower `json:"power"`
	// On is how much of the time lmice health saw it on (seen.go); nil
	// without a record.
	On *OnTime `json:"on"`
	// UnreadLists is one line per hardware list lmice could not read (its
	// path, the error, what is left out); absent when every list was read.
	UnreadLists []string `json:"unread_lists,omitempty"`
	// DiskWearState: each disk's wear, from the probe service (diskwear.go).
	DiskWearState
	OwnerNote string `json:"owner_note,omitempty"`
}

// HardwarePower is what a device draws, the measured apart from the
// estimated (ADR 0009). Measured is "cpu package" where the CPU's energy
// counter was recorded (the CPU alone, not the machine), else "" and Why
// says why nothing was. WallWattsEstimated is the whole machine at the
// wall, an estimate: the model's idle figure with the CPU's quietest
// stretch taken out and its 7-day average put in; nil without both.
type HardwarePower struct {
	Measured           string    `json:"measured"`
	Why                string    `json:"why,omitempty"`
	CPU24h             *cpuPower `json:"cpu_24h"`
	CPU7d              *cpuPower `json:"cpu_7d"`
	WallWattsEstimated *decimal  `json:"wall_watts_estimated"`
}

// OwnedMachine is a machine its owner has (the lists' [[owned]]): Name is
// the fleet's name for it when it is enrolled, else the name it goes by;
// Model a [[model]] id, where known; Where it is when it is not at hand;
// Note what else is known of it.
type OwnedMachine struct {
	Name  string `json:"name"`
	Model string `json:"model,omitempty"`
	Where string `json:"where,omitempty"`
	Note  string `json:"note,omitempty"`
}

// HardwareOwned is a machine owned but not enrolled, with its model.
type HardwareOwned struct {
	OwnedMachine
	Known *HardwareModel `json:"known"`
}

type FleetHardware struct {
	Schema  string           `json:"schema_version"`
	Devices []HardwareReport `json:"devices"`
	// Owned are the machines owned but not enrolled.
	Owned       []HardwareOwned `json:"owned"`
	UnreadLists []string        `json:"unread_lists,omitempty"`
}

// HardwareRow is one machine in compare.
type HardwareRow struct {
	Name string `json:"name"`
	// Device is the fleet device, an owned machine's name, or empty for a
	// machine you could buy.
	Device    string  `json:"device"`
	PriceEUR  *uint32 `json:"price_eur"`
	IdleWatts uint32  `json:"idle_watts"`
	BusyWatts uint32  `json:"busy_watts"`
	// YearlyEUR is a year at Watts for OnShare of the time, in euro; nil
	// when its watts are not known.
	YearlyEUR *uint32  `json:"yearly_eur"`
	Memory    string   `json:"memory"`
	Models    string   `json:"models"`
	Upgrades  []string `json:"upgrades"`
	Listing   *string  `json:"listing"`
	// Group: enrolled (the fleet file), owned (owned but not enrolled) or
	// candidate (a machine to buy).
	Group string `json:"group"`
	// Where and Note: an owned machine's place and what is known of it.
	Where string `json:"where,omitempty"`
	Note  string `json:"note,omitempty"`
	// Watts is what the year is costed at; WattsFrom says where it comes
	// from: "cpu-measured" (the wall estimated from the CPU's measured
	// draw), "idle" (the model's idle figure) or "" (not known).
	Watts     *decimal `json:"watts"`
	WattsFrom string   `json:"watts_from"`
	// OnShare is the part of the year it is costed as on, 0 to 1; OnFrom
	// says where that comes from: "seen" (lmice health's runs) or "24/7"
	// (no record, or a machine not in use).
	OnShare decimal `json:"on_share"`
	OnFrom  string  `json:"on_from"`
}

type HardwareComparison struct {
	Schema      string           `json:"schema_version"`
	PricePerKWh decimal          `json:"price_per_kwh"`
	Rows        []HardwareRow    `json:"rows"`
	Devices     []HardwareReport `json:"devices"`
	UnreadLists []string         `json:"unread_lists,omitempty"`
}

// cmdHardware is `lmice hardware` in the command table (main.go): its help and how it runs.
var cmdHardware = Command{
	Name:       "hardware",
	About:      "What each device is, what it can take (memory slots, disks with every SMART wear number, GPU) and what it costs to run: its model, CPU, power draw, upgrade options and the local models it can run; `compare` puts the fleet next to machines you could buy, with the yearly electricity cost",
	Example:    "lmice hardware --device D; lmice hardware --fleet; lmice hardware compare --price 0.30",
	Data:       dataMachine,
	words:      true,
	options:    hardwareOptions,
	run:        runHardware,
	Systems:    []string{"windows", "mac"},
	Controller: true,
}

func runHardware(opts cli.Options, out io.Writer) error {
	compare, price, err := hardwareArgs(opts.Rest)
	if err != nil {
		return err
	}
	models, owned, unread := hardwareLists()
	if compare {
		// Every fleet device and server unless -d names some.
		opts.Fleet = opts.Fleet || len(opts.Devices) == 0
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	targets := machines
	if !opts.Fleet {
		if targets, err = machinesFor(this, machines, opts); err != nil {
			return err
		}
	}
	reports := readAllHardware(targets, this, models, owned)
	times := onTimes(time.Now())
	for i := range reports {
		reports[i].On = times[reports[i].Device]
	}
	enrolled := make([]string, len(machines))
	for i, m := range machines {
		enrolled[i] = m.ID
	}
	if compare {
		c := compareHardware(reports, models, notEnrolled(owned, enrolled, models), price)
		c.UnreadLists = unread
		if opts.JSON {
			return cli.WriteJSON(out, c)
		}
		_, err = fmt.Fprintln(out, textHardwareComparison(c)+unreadText(unread))
		return err
	}
	if opts.Fleet || len(opts.Devices) > 1 {
		fleet := FleetHardware{Schema: hardwareSchema, Devices: reports, Owned: notEnrolled(owned, enrolled, models), UnreadLists: unread}
		if opts.JSON {
			return cli.WriteJSON(out, fleet)
		}
		_, err = fmt.Fprintln(out, textFleetHardware(fleet)+unreadText(unread))
		return err
	}
	// Read the current note only for an explicit device lookup. It belongs
	// to the owner, so keep it out of saved probe data and fleet exports.
	if len(opts.Devices) == 1 {
		for _, o := range owned {
			if o.Name == reports[0].Device {
				reports[0].OwnerNote = o.Note
				break
			}
		}
	}
	reports[0].UnreadLists = unread
	if opts.JSON {
		return cli.WriteJSON(out, reports[0])
	}
	text := textHardware(reports[0])
	if note := reports[0].OwnerNote; note != "" {
		text += "\n  owner    " + note
	}
	_, err = fmt.Fprintln(out, text+unreadText(unread))
	return err
}

// unreadText is the lists lmice could not read, after the rest with a
// blank line between, one line each; "" when every list was read.
func unreadText(unread []string) string {
	if len(unread) == 0 {
		return ""
	}
	return "\n\nNot read: " + strings.Join(unread, "\nNot read: ")
}

// hardwareArgs reads what follows `hardware`: nothing, or `compare` with
// an optional --price EURO, as lmice's clap took them.
func hardwareArgs(rest []string) (compare bool, price float64, err error) {
	price = defaultPricePerKWh
	if len(rest) == 0 {
		return false, price, nil
	}
	if rest[0] != "compare" {
		return false, 0, cli.UsageError(fmt.Sprintf("lmice hardware: unexpected %q (lmice hardware --help)", rest[0]))
	}
	priced := false
	for i := 1; i < len(rest); i++ {
		flag, value, inline := strings.Cut(rest[i], "=")
		if flag != "--price" || priced {
			return false, 0, cli.UsageError(fmt.Sprintf("lmice hardware compare: unexpected %q (lmice hardware --help)", rest[i]))
		}
		if !inline {
			if i+1 >= len(rest) {
				return false, 0, cli.UsageError("--price needs a value: euro per kWh")
			}
			i++
			value = rest[i]
		}
		if price, err = strconv.ParseFloat(value, 64); err != nil {
			return false, 0, cli.UsageError(fmt.Sprintf("--price takes euro per kWh, not %q", value))
		}
		priced = true
	}
	return true, price, nil
}

// hardwareScript is the shell probe with the PowerShell a WSL device asks
// its Windows filled in, after caller.sh, which says how the probe reaches
// root there (lmice-root, else sudo -n; ADR 0108). It only reads: a fresh
// snapshot of the probe service answers the memory slots without sudo (ADR
// 0123 part a); the CPU's power draw is live and still asks sudo. The
// WSL device's Windows gets its PowerShell on stdin as a native PC does
// (wslPowerShellLine).
func hardwareScript() string {
	return lmiceroot.SnapshotReadOnly + lmiceroot.CallerScript + strings.Replace(hardwareShellProbe, "@WINDOWS@\n", wslPowerShellLine(hardwareWindowsProbe, 45), 1)
}

// hardwareWindowsScript is what a Windows PC answers: the same PowerShell,
// with the system, the architecture and the board first.
func hardwareWindowsScript() string {
	return "\"os=windows\"\n\"arch=$($env:PROCESSOR_ARCHITECTURE.ToLower())\"\n\"dmi_board_name=$((Get-CimInstance Win32_BaseBoard).Product)\"\n" + hardwareWindowsProbe
}

// readAllHardware reads every target at once. A read that answers is kept
// (keepHardware); one that does not shows the device's last kept read, or
// says it was never read.
func readAllHardware(targets []Machine, this string, models []HardwareModel, owned []OwnedMachine) []HardwareReport {
	probe := reportProbe{shell: hardwareScript(), remote: hardwareScript(), windows: hardwareWindowsScript(), timeout: hardwareTimeout}
	return eachMachine(targets, func(m Machine) HardwareReport {
		answer, status, detail := reportAnswer(m, this, probe)
		if status != "" {
			return lastHardware(m.ID, status, detail, models, owned)
		}
		r := parseHardware(m.ID, answer, models)
		r.ReadAt = hardwareNow().Format(time.RFC3339)
		keepHardware(r)
		ownedModel(&r, models, owned)
		return r
	})
}

// hardwareNow is the clock; tests set it.
var hardwareNow = time.Now

// hardwareKeptDir is where each device's last read is kept, one file a
// device (tests point it elsewhere).
var hardwareKeptDir = func() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "linuxmice", "hardware")
}

// keepHardware keeps a read that answered, as lmice hardware -o json gives
// it.
func keepHardware(r HardwareReport) {
	if !cli.PlainName(r.Device) || r.Status != "ok" {
		return
	}
	dir := hardwareKeptDir()
	if os.MkdirAll(dir, 0o700) != nil {
		return
	}
	raw, _ := json.MarshalIndent(r, "", "  ")
	writeAtomic(filepath.Join(dir, r.Device+".json"), append(raw, '\n'))
}

// keptHardware is a device's last kept read.
func keptHardware(device string) (HardwareReport, bool) {
	var r HardwareReport
	if !cli.PlainName(device) {
		return r, false
	}
	raw, err := os.ReadFile(filepath.Join(hardwareKeptDir(), device+".json"))
	if err != nil || json.Unmarshal(raw, &r) != nil || r.Device != device || r.ReadAt == "" {
		return r, false
	}
	return r, true
}

// hardwareDue: the device has no kept read from the last day, and no try
// to read it in the last 6 hours (a PC that is on but does not answer the
// probe is not asked at every health run). It notes the try it allows.
func hardwareDue(device string, now time.Time) bool {
	if !cli.PlainName(device) {
		return false
	}
	if r, ok := keptHardware(device); ok {
		if at, err := time.Parse(time.RFC3339, r.ReadAt); err == nil && now.Sub(at) <= 24*time.Hour {
			return false
		}
	}
	tried := filepath.Join(hardwareKeptDir(), device+".tried")
	if info, err := os.Stat(tried); err == nil && now.Sub(info.ModTime()) < 6*time.Hour {
		return false
	}
	if os.MkdirAll(hardwareKeptDir(), 0o700) != nil || os.WriteFile(tried, nil, 0o600) != nil {
		return false
	}
	os.Chtimes(tried, now, now)
	return true
}

// keepHardwareOf reads one machine's hardware and keeps it: at its join
// (the join runs lmice hardware -d NAME), its move, and from lmice
// health's runs once a day. It says what it kept or why not; it never fails
// what called it. Tests replace it.
var keepHardwareOf = func(m Machine, this string) string {
	models, owned, _ := hardwareLists()
	r := readAllHardware([]Machine{m}, this, models, owned)[0]
	if r.Status != "ok" {
		return fmt.Sprintf("%s's hardware not read (%s); lmice hardware reads it when it is next on", m.ID, r.Detail)
	}
	return fmt.Sprintf("%s's hardware read and kept: %s", m.ID, r.Detail)
}

// lastHardware is a device that did not answer: its last kept read, with
// when it was taken, or a line that it was never read. Its model is matched
// again (the lists may have changed since), and a reading of "now" (the CPU's
// draw over two seconds) is dropped.
func lastHardware(device, status, detail string, models []HardwareModel, owned []OwnedMachine) HardwareReport {
	r, ok := keptHardware(device)
	if ok {
		r.Detail = fmt.Sprintf("%s; as last read %s", detail, keptDate(r.ReadAt))
		r.CPUWatts = nil
		r.Known = matchModel(r.Product, models)
	} else {
		r = HardwareReport{Schema: hardwareSchema, Device: device, Detail: detail, Slots: []MemorySlot{}, Disks: []HardwareDisk{}, GPUs: []string{}}
		if status != "refused" {
			r.Detail += "; never read: read when it is next on"
		}
	}
	r.Status = status
	ownedModel(&r, models, owned)
	return r
}

// keptDate is a kept read's time as a person reads it: 2026-11-16 21:40.
func keptDate(rfc string) string {
	t, err := time.Parse(time.RFC3339, rfc)
	if err != nil {
		return rfc
	}
	return t.Local().Format("2006-01-02 15:04")
}

// matchModel is the model a product name starts with a match of, or nil.
// A device matching a candidate entry is one you own that is also on the
// shortlist, so candidates match too.
func matchModel(product string, models []HardwareModel) *HardwareModel {
	if product == "" {
		return nil
	}
	for i := range models {
		for _, prefix := range models[i].Match {
			if strings.HasPrefix(product, prefix) {
				known := models[i]
				return &known
			}
		}
	}
	return nil
}

// ownedModel gives a device the firmware did not name a model for the one
// its [[owned]] entry names, and its wall estimate.
func ownedModel(r *HardwareReport, models []HardwareModel, owned []OwnedMachine) {
	if r.Known == nil {
		for _, o := range owned {
			if o.Name == r.Device && o.Model != "" {
				r.Known = modelByID(o.Model, models)
			}
		}
	}
	r.Power.WallWattsEstimated = wallEstimate(r.Known, r.Power.CPU7d)
}

func modelByID(id string, models []HardwareModel) *HardwareModel {
	for i := range models {
		if models[i].ID == id {
			known := models[i]
			return &known
		}
	}
	return nil
}

// wallEstimate is the whole machine at the wall, estimated: the model's
// idle figure with the CPU's quietest stretch taken out and its average put
// in. nil without a model or a measurement.
func wallEstimate(known *HardwareModel, cpu *cpuPower) *decimal {
	if known == nil || cpu == nil || known.IdleWatts == 0 {
		return nil
	}
	rest := math.Max(float64(known.IdleWatts)-float64(cpu.LowWatts), 0)
	w := decimal(round1(rest + float64(cpu.Watts)))
	return &w
}

// notEnrolled are the owned machines the fleet does not name, with their
// models.
func notEnrolled(owned []OwnedMachine, enrolled []string, models []HardwareModel) []HardwareOwned {
	list := []HardwareOwned{}
	for _, o := range owned {
		if !slices.Contains(enrolled, o.Name) {
			list = append(list, HardwareOwned{OwnedMachine: o, Known: modelByID(o.Model, models)})
		}
	}
	return list
}

// parseHardware reads the facts a probe printed (key=value, one a line;
// disk= and slot= fields split by |) and matches the device to a model.
func parseHardware(device, output string, models []HardwareModel) HardwareReport {
	r := HardwareReport{Schema: hardwareSchema, Device: device, Status: "ok", Slots: []MemorySlot{}, Disks: []HardwareDisk{}, GPUs: []string{}}
	var vendor, version, family string
	var energy []energyReading
	has := map[string]bool{}
	wearRead := ""
	number := func(value string) uint32 {
		n, ok := parseUint(value)
		if !ok || n > math.MaxUint32 {
			return 0
		}
		return uint32(n)
	}
	for _, kv := range probe.Lines(output) {
		key, value := kv.Key, kv.Value
		value = strings.TrimSpace(value)
		switch key {
		case "os":
			r.OS = value
		case "arch":
			r.Arch = value
		case "product", "dmi_product_name":
			r.Product = value
		case "vendor", "dmi_sys_vendor":
			vendor = value
		case "dmi_product_version":
			version = value
		case "dmi_product_family":
			family = value
		case "cpu":
			r.CPU = value
		case "cores":
			r.Cores = number(value)
		case "threads":
			r.Threads = number(value)
		case "avx2":
			r.AVX2 = true
		case "memory_bytes":
			r.MemoryBytes, _ = parseUint(value)
		case "memory_max":
			if r.MemoryMax == "" {
				r.MemoryMax = value
			}
		case "cpu_watts":
			if n, ok := parseUint(value); ok && n <= math.MaxUint32 {
				watts := uint32(n)
				r.CPUWatts = &watts
			} else {
				r.CPUWatts = nil
			}
		case "gpu":
			r.GPUs = append(r.GPUs, value)
		case "wsl", "rapl", "probe", "heat":
			has[key] = value == "1"
		case "disk_wear_read":
			wearRead = value
		case "energy":
			if e, ok := energyLine(value); ok {
				energy = append(energy, e)
			}
		case "disk":
			if f := strings.SplitN(value, "|", 5); len(f) == 5 {
				kind := "ssd"
				if strings.EqualFold(f[3], "nvme") || strings.HasPrefix(f[0], "nvme") {
					kind = "nvme"
				} else if f[2] == "1" {
					kind = "hdd"
				}
				bytes, _ := parseUint(f[1])
				r.Disks = append(r.Disks, HardwareDisk{Name: f[0], Bytes: bytes, Kind: kind, Model: strings.TrimSpace(f[4])})
			}
		case "slot":
			if f := strings.SplitN(value, "|", 4); len(f) == 4 {
				slot := MemorySlot{Locator: f[0]}
				if !strings.Contains(f[1], "No Module") {
					slot.Size, slot.Kind, slot.Speed = f[1], f[2], f[3]
				}
				r.Slots = append(r.Slots, slot)
			}
		}
	}
	// Lenovo puts the model in the version ("ThinkCentre M720q", on Windows
	// too: "ThinkBook 15 G2 ITL") and the machine type in the product name
	// ("10T7000AMH", "20VE"). Without a version, or with a placeholder in
	// it (most laptops; an MSI board's "1.0"), the product name is the model.
	model := version
	if smbiosPlaceholder(version) {
		model = r.Product
	}
	var names []string
	for _, part := range []string{vendor, model, family} {
		if !smbiosPlaceholder(part) && !slices.Contains(names, part) {
			names = append(names, part)
		}
	}
	r.Machine = strings.Join(names, " ")
	if r.Machine == "" {
		r.Machine = r.Product
	}
	r.Known = matchModel(r.Product, models)
	r.DiskWearState = hardwareDiskWear(r.OS, has, wearRead)
	r.Power = measuredPower(device, r.OS, has, energy, hardwareNow())
	r.Power.WallWattsEstimated = wallEstimate(r.Known, r.Power.CPU7d)
	r.Detail = fmt.Sprintf("%s, %s GB memory, %d disk(s)", r.name(), gibibytes(r.MemoryBytes), len(r.Disks))
	return r
}

// energyReading is one reading of the CPU package's energy counter, as the
// probe service keeps it and lmice heat records it.
type energyReading = lmiceroot.Energy

// energyPath is where the probe service keeps its last reading (tests
// point it elsewhere).
var energyPath = func() string { return filepath.Join(lmiceroot.SnapshotDir, lmiceroot.EnergyFile) }

// measuredPower is the CPU's average over the last day and week from the
// energy readings lmice heat recorded there, or why nothing is measured.
func measuredPower(device, system string, has map[string]bool, energy []energyReading, now time.Time) HardwarePower {
	p := HardwarePower{CPU24h: energyPower(energy, now.Add(-24*time.Hour), now), CPU7d: energyPower(energy, now.AddDate(0, 0, -7), now)}
	switch {
	case p.CPU7d != nil:
		p.Measured = "cpu package"
	case system == "windows" || has["wsl"]:
		p.Why = "Windows gives lmice no energy counter to read"
	case system == "macos":
		p.Why = "macOS gives lmice no energy counter to read"
	case system != "linux":
	case !has["rapl"]:
		p.Why = "no CPU energy counter here (none in a virtual machine, nor on a CPU without RAPL)"
	case !has["probe"]:
		p.Why = "the CPU's energy counter is root's, and the probe service that reads it is not installed: lmice root install -d " + device + " --probe -y (a person's step, once)"
	case !has["heat"]:
		p.Why = "lmice heat does not record here, which keeps the counter's readings: lmice heat schedule on -d " + device + " -y"
	default:
		p.Why = "no two readings recorded yet: the probe service reads the counter every 15 minutes and lmice heat records each (a probe service installed by an older lmice reads none: lmice root install -d " + device + " --probe -y)"
	}
	return p
}

// name is the known model's name, else the firmware's.
func (r HardwareReport) name() string {
	if r.Known != nil {
		return r.Known.Name
	}
	return r.Machine
}

// smbiosPlaceholder: an SMBIOS field a maker left empty or at its template
// value, which names nothing.
func smbiosPlaceholder(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "1.0", "none", "not specified", "to be filled by o.e.m.", "default string", "system version", "system product name":
		return true
	}
	return false
}

// gibibytes is memory in whole GiB, as lmice wrote it (16, not 16.0).
func gibibytes(bytes uint64) string {
	return strconv.FormatFloat(math.Round(float64(bytes)/float64(1<<30)), 'f', -1, 64)
}

// hardwareCatalogue is the built-in models, then the local lists (the fleet
// repository's hardware.toml, then ~/.config/linuxmice/hardware.toml); a
// local entry replaces a built-in one with the same id.
func hardwareCatalogue() []HardwareModel {
	models, _, _ := hardwareLists()
	return models
}

// hardwareLists is the catalogue's models, the machines the lists say are
// owned, and one line per local list that is there but cannot be read: such
// a list adds nothing, and the line says which and why, so its models and
// machines never go missing without a word (once one model without
// memory and storage dropped the fleet's whole list, and every device showed
// "watts not known" with nothing saying why).
func hardwareLists() ([]HardwareModel, []OwnedMachine, []string) {
	home, _ := os.UserHomeDir()
	fleet := fleetfile.Dir()
	var local, unread []string
	for _, list := range []struct{ path, what string }{
		{filepath.Join(fleet, "hardware.toml"), "the fleet repository"},
		{filepath.Join(home, ".config/linuxmice/hardware.toml"), "this device"},
	} {
		raw, err := os.ReadFile(list.path)
		if list.what == "this device" {
			raw, err = settingsFile("hardware", list.path)
		}
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err == nil && !utf8.Valid(raw) {
			err = errors.New("it is not UTF-8 text")
		}
		if err == nil {
			_, _, err = readHardwareList(string(raw))
		}
		if err != nil {
			unread = append(unread, fmt.Sprintf("%s (%s): %v: its models and owned machines are left out until it is fixed", list.path, list.what, err))
			continue
		}
		local = append(local, string(raw))
	}
	models, owned := mergeLists(hardwareModels, local)
	return models, owned, unread
}

// mergeModels is mergeLists' models.
func mergeModels(builtIn string, local []string) []HardwareModel {
	models, _ := mergeLists(builtIn, local)
	return models
}

// mergeLists reads the lists in order; a model replaces an earlier one
// with its id, an owned machine one with its name, and a list that cannot
// be read adds nothing.
func mergeLists(builtIn string, local []string) ([]HardwareModel, []OwnedMachine) {
	var models []HardwareModel
	var owned []OwnedMachine
	for _, text := range append([]string{builtIn}, local...) {
		read, have, err := readHardwareList(text)
		if err != nil {
			continue
		}
		for _, model := range read {
			kept := models[:0]
			for _, known := range models {
				if known.ID != model.ID {
					kept = append(kept, known)
				}
			}
			models = append(kept, model)
		}
		for _, o := range have {
			kept := owned[:0]
			for _, known := range owned {
				if known.Name != o.Name {
					kept = append(kept, known)
				}
			}
			owned = append(kept, o)
		}
	}
	return models, owned
}

// yearlyEUR is idle watts all year at price, rounded (0 below nothing).
func yearlyEUR(watts uint32, price float64) uint32 {
	return yearCost(float64(watts), 1, price)
}

// yearCost is watts for share of a year at price, in whole euro.
func yearCost(watts, share, price float64) uint32 {
	euro := math.Round(watts * share * 24 * 365 / 1000 * price)
	switch {
	case !(euro > 0):
		return 0
	case euro > math.MaxUint32:
		return math.MaxUint32
	}
	return uint32(euro)
}

// hardwareRow is a machine to buy, or an owned one not in use: 24/7 at
// its model's idle figure.
func hardwareRow(model HardwareModel, device string, price float64) HardwareRow {
	cost, watts := yearlyEUR(model.IdleWatts, price), decimal(model.IdleWatts)
	return HardwareRow{Name: model.Name, Device: device, PriceEUR: model.PriceEUR, IdleWatts: model.IdleWatts, BusyWatts: model.BusyWatts, YearlyEUR: &cost, Memory: model.Memory, Models: model.Models, Upgrades: model.Upgrades, Listing: model.Listing, Group: "candidate", Watts: &watts, WattsFrom: "idle", OnShare: 1, OnFrom: "24/7"}
}

// deviceRow is an enrolled device: at its estimated wall power where its
// CPU was measured, else its model's idle figure, for the share of the last
// 30 days lmice health saw it on, else 24/7.
func deviceRow(r HardwareReport, price float64) HardwareRow {
	row := HardwareRow{Name: r.name(), Device: r.Device, Upgrades: []string{}, Group: "enrolled", OnShare: 1, OnFrom: "24/7"}
	if m := r.Known; m != nil {
		row = hardwareRow(*m, r.Device, price)
		row.Group, row.PriceEUR, row.Listing = "enrolled", nil, nil
	}
	if r.Power.WallWattsEstimated != nil {
		w := *r.Power.WallWattsEstimated
		row.Watts, row.WattsFrom = &w, "cpu-measured"
	}
	if r.On != nil && r.On.KnownHours30d > 0 {
		row.OnShare, row.OnFrom = r.On.Share30d, "seen"
	}
	row.YearlyEUR = nil
	if row.Watts != nil {
		cost := yearCost(float64(*row.Watts), float64(row.OnShare), price)
		row.YearlyEUR = &cost
	}
	return row
}

// compareHardware is every enrolled device, then the machines owned but
// not enrolled, then the machines in the lists you could buy.
func compareHardware(devices []HardwareReport, models []HardwareModel, owned []HardwareOwned, price float64) HardwareComparison {
	rows := []HardwareRow{}
	for _, r := range devices {
		rows = append(rows, deviceRow(r, price))
	}
	for _, o := range owned {
		row := HardwareRow{Device: o.Name, Upgrades: []string{}, OnShare: 1, OnFrom: "24/7"}
		if o.Known != nil {
			row = hardwareRow(*o.Known, o.Name, price)
			row.PriceEUR, row.Listing = nil, nil
		}
		row.Group, row.Where, row.Note = "owned", o.Where, o.Note
		rows = append(rows, row)
	}
	for _, model := range models {
		if model.Candidate {
			rows = append(rows, hardwareRow(model, "", price))
		}
	}
	return HardwareComparison{Schema: hardwareSchema, PricePerKWh: decimal(price), Rows: rows, Devices: devices}
}

// diskSize is a disk's size as lmice wrote it: 256 GB, 1.0 TB.
func diskSize(bytes uint64) string {
	if bytes >= 1<<40 {
		return fmt.Sprintf("%.1f TB", float64(bytes)/1e12)
	}
	return strconv.FormatFloat(math.Round(float64(bytes)/1e9), 'f', -1, 64) + " GB"
}

func textHardware(r HardwareReport) string {
	if r.Status != "ok" && r.ReadAt == "" && r.Known == nil {
		return fmt.Sprintf("%s: %s - %s", r.Device, r.Status, r.Detail)
	}
	if r.Status != "ok" {
		lines := []string{fmt.Sprintf("%s: %s (%s - %s)", r.Device, cmp.Or(r.name(), "its model not read"), r.Status, r.Detail)}
		if r.ReadAt != "" {
			lines = append(lines, factLines(r)...)
		}
		return strings.Join(append(lines, notesLines(r)...), "\n")
	}
	return strings.Join(append([]string{r.Device + ": " + r.name()}, append(factLines(r), notesLines(r)...)...), "\n")
}

// factLines are what was read on the device: CPU, memory, disks, GPUs.
func factLines(r HardwareReport) []string {
	avx, watts := "", ""
	// Linux on x86-64 always knows; a Windows PC's probe says AVX2 only when
	// it could ask (not under Constrained Language Mode), so no line there
	// is unknown, never "no AVX2".
	if r.AVX2 {
		avx = ", AVX2"
	} else if r.OS == "linux" && r.Arch == "x86_64" {
		avx = ", no AVX2"
	}
	if r.CPUWatts != nil {
		watts = fmt.Sprintf(", drawing %d W now", *r.CPUWatts)
	}
	lines := []string{fmt.Sprintf("  cpu      %s (%d cores, %d threads%s)%s", r.CPU, r.Cores, r.Threads, avx, watts)}
	slots, max := "", ""
	if len(r.Slots) > 0 {
		used := 0
		sticks := make([]string, len(r.Slots))
		for i, slot := range r.Slots {
			sticks[i] = "empty"
			if slot.Size != "" {
				used++
				sticks[i] = slot.Size + " " + slot.Kind
			}
		}
		slots = fmt.Sprintf(", %d of %d slots used (%s)", used, len(r.Slots), strings.Join(sticks, ", "))
	}
	if r.MemoryMax != "" {
		max = ", firmware reports max " + r.MemoryMax
	}
	lines = append(lines, fmt.Sprintf("  memory   %s GB%s%s", gibibytes(r.MemoryBytes), slots, max))
	for _, d := range r.Disks {
		lines = append(lines, fmt.Sprintf("  disk     %s %s %s %s", d.Name, diskSize(d.Bytes), d.Kind, d.Model))
	}
	lines = append(lines, diskWearHardwareLines(r.Device, r.DiskWearState)...)
	for _, gpu := range r.GPUs {
		lines = append(lines, "  gpu      "+gpu)
	}
	return lines
}

// notesLines are the model's notes, the power measured and estimated, and
// how much of the time it was on.
func notesLines(r HardwareReport) []string {
	var lines []string
	m := r.Known
	if m != nil && m.IdleWatts+m.BusyWatts > 0 {
		lines = append(lines, fmt.Sprintf("  power    about %d W idle, %d W busy at the wall (the model's figures)", m.IdleWatts, m.BusyWatts))
	}
	if p := r.Power; p.CPU7d != nil {
		day := "no reading in the last 24 h"
		if p.CPU24h != nil {
			day = fmt.Sprintf("%s W over the last 24 h", watts(p.CPU24h.Watts))
		}
		line := fmt.Sprintf("  measured the CPU alone (its energy counter): %s, %s W over 7 days (%s h recorded)", day, watts(p.CPU7d.Watts), watts(p.CPU7d.Hours))
		if w := p.WallWattsEstimated; w != nil {
			line += fmt.Sprintf("; the whole machine about %s W at the wall (estimated: the model's %d W idle with the CPU's quietest quarter-hour, %s W, replaced by its average)", watts(*w), m.IdleWatts, watts(p.CPU7d.LowWatts))
		}
		lines = append(lines, line)
	} else if p.Why != "" {
		lines = append(lines, "  measured nothing: "+p.Why)
	}
	if o := r.On; o != nil {
		lines = append(lines, fmt.Sprintf("  on       %s of the %s h lmice health saw it in the last 7 days, %s of %s h in 30", sharePercent(o.Share7d), watts(o.KnownHours7d), sharePercent(o.Share30d), watts(o.KnownHours30d)))
	} else if r.Status == "ok" || r.ReadAt != "" {
		lines = append(lines, "  on       no record yet (lmice health notes who answers each run; compare costs it 24/7 until then)")
	}
	if m != nil {
		lines = append(lines, fmt.Sprintf("  slots    %s; %s", m.Memory, strings.Join(m.Storage, "; ")), "  models   "+m.Models)
		for _, upgrade := range m.Upgrades {
			lines = append(lines, "  upgrade  "+upgrade)
		}
	} else if r.Product != "" || r.Status == "ok" {
		lines = append(lines, fmt.Sprintf("  (no upgrade notes for %s yet: add it to hardware.toml in the fleet repository)", r.Product))
	}
	return lines
}

// watts is a number as a person reads it: 4.1, 10.
func watts(d decimal) string { return strconv.FormatFloat(float64(d), 'f', -1, 64) }

func sharePercent(share decimal) string { return fmt.Sprintf("%.0f%%", float64(share)*100) }

func textFleetHardware(f FleetHardware) string {
	texts := make([]string, len(f.Devices))
	for i, r := range f.Devices {
		texts[i] = textHardware(r)
	}
	text := strings.Join(texts, "\n\n")
	if len(f.Owned) > 0 {
		lines := []string{"Owned, not enrolled in lmice (the hardware lists' [[owned]]):"}
		for _, o := range f.Owned {
			model := ""
			if o.Known != nil {
				model = o.Known.Name
			}
			lines = append(lines, "  "+o.Name+": "+ownedAbout(model, o.Note, o.Where))
		}
		text += "\n\n" + strings.Join(lines, "\n")
	}
	return text
}

// ownedAbout is what is known of an owned machine in one line: its model,
// the note about it, and where it is.
func ownedAbout(model, note, where string) string {
	var parts []string
	for _, part := range []string{model, note, where} {
		if part != "" {
			parts = append(parts, part)
		}
	}
	if len(parts) == 0 {
		return "nothing written about it"
	}
	return strings.Join(parts, "; ")
}

func textHardwareComparison(c HardwareComparison) string {
	heads := map[string]string{
		"enrolled":  fmt.Sprintf("Enrolled in lmice (the fleet file): a year at %.2f euro per kWh for the share of the last 30 days lmice health saw each on, at its measured power where there is one:", float64(c.PricePerKWh)),
		"owned":     "Owned, not enrolled (the hardware lists' [[owned]]): 24/7 at idle, if it ran all year:",
		"candidate": "Could buy (candidate = true): 24/7 at idle:",
	}
	var lines []string
	group := ""
	for _, row := range c.Rows {
		if row.Group != group {
			group = row.Group
			lines = append(lines, heads[group])
		}
		who, name, price := row.Device, row.Name, ""
		if who == "" {
			who = "could buy"
		}
		if name == "" && row.Group == "enrolled" {
			name = "(never read: read when it is next on)"
		}
		if row.Group == "owned" {
			name = ownedAbout(row.Name, row.Note, row.Where)
		}
		if row.PriceEUR != nil {
			price = fmt.Sprintf("  (about %d euro)", *row.PriceEUR)
		}
		power, cost := "watts not known", ""
		switch row.WattsFrom {
		case "cpu-measured":
			power = watts(*row.Watts) + " W, CPU measured"
		case "idle":
			power = fmt.Sprintf("%d W idle", row.IdleWatts)
		}
		on := "24/7"
		switch {
		case row.OnFrom == "seen":
			on = "on " + sharePercent(row.OnShare)
		case row.Group == "enrolled":
			on = "24/7, no record"
		}
		if row.YearlyEUR != nil {
			cost = fmt.Sprintf("%4d euro/year", *row.YearlyEUR)
		}
		lines = append(lines, strings.TrimRight(fmt.Sprintf("  %-12s %-64s %-18s %-15s %s%s", who, name, power, on, cost, price), " "))
		if row.Models != "" {
			lines = append(lines, fmt.Sprintf("  %-12s models: %s", "", row.Models))
		}
	}
	return strings.Join(lines, "\n")
}

// readModels reads a hardware list's [[model]] tables. It knows the TOML
// those lists are written in: comments, tables, and keys with a string, a
// whole number, true or false, or a list of strings. A list it cannot read
// (other TOML, an unknown key in a model, a field missing or of the wrong
// kind) is an error, as lmice's TOML reader made it, and adds nothing.
func readModels(text string) ([]HardwareModel, error) {
	models, _, err := readHardwareList(text)
	return models, err
}

// readHardwareList reads a list's [[model]] and [[owned]] tables, other
// tables left alone; the same rules for both.
func readHardwareList(text string) ([]HardwareModel, []OwnedMachine, error) {
	var models []HardwareModel
	var owned []OwnedMachine
	var table map[string]any
	kind := ""
	// which is the entry an error is in: its id or name, else its place.
	which := func(what, key string, n int) string {
		if id, ok := table[key].(string); ok && id != "" {
			return what + " " + id
		}
		return fmt.Sprintf("%s number %d", what, n)
	}
	finish := func() error {
		switch kind {
		case "[model]":
			model, err := modelFrom(table)
			if err != nil {
				return fmt.Errorf("%w (%s)", err, which("model", "id", len(models)+1))
			}
			models = append(models, model)
		case "[owned]":
			o, err := ownedFrom(table)
			if err != nil {
				return fmt.Errorf("%w (%s)", err, which("owned machine", "name", len(owned)+1))
			}
			owned = append(owned, o)
		}
		return nil
	}
	p := toml.NewScanner(text)
	for p.SkipBlank(); !p.Done(); p.SkipBlank() {
		if p.Peek() == '[' {
			header, err := p.Header()
			if err != nil {
				return nil, nil, err
			}
			if err := finish(); err != nil {
				return nil, nil, err
			}
			if header == "model" || header == "owned" {
				return nil, nil, fmt.Errorf("%s is a list of tables: [[%s]]", header, header)
			}
			table, kind = map[string]any{}, header
			continue
		}
		key, value, err := p.KeyValue()
		if err != nil {
			return nil, nil, err
		}
		if table == nil {
			table = map[string]any{}
		}
		if _, twice := table[key]; twice {
			return nil, nil, fmt.Errorf("%s is given twice", key)
		}
		table[key] = value
	}
	if err := finish(); err != nil {
		return nil, nil, err
	}
	return models, owned, nil
}

// ownedFrom checks one [[owned]] table: a name, and a model id, where it
// is and a note where given, all strings.
func ownedFrom(table map[string]any) (OwnedMachine, error) {
	var o OwnedMachine
	fields := map[string]*string{"name": &o.Name, "model": &o.Model, "where": &o.Where, "note": &o.Note}
	for key, value := range table {
		into, known := fields[key]
		if !known {
			return o, fmt.Errorf("an owned machine has no field %s", key)
		}
		text, ok := value.(string)
		if !ok {
			return o, fmt.Errorf("an owned machine's %s is a string", key)
		}
		*into = text
	}
	if o.Name == "" {
		return o, errors.New("an owned machine needs name, a string")
	}
	return o, nil
}

// modelFrom checks one [[model]] table and makes it a model.
func modelFrom(table map[string]any) (HardwareModel, error) {
	var m HardwareModel
	text := func(key string, into *string) error {
		v, ok := table[key].(string)
		if !ok {
			return fmt.Errorf("a model needs %s, a string", key)
		}
		*into = v
		return nil
	}
	texts := func(key string, into *[]string) error {
		list, ok := table[key].([]any)
		if !ok {
			return fmt.Errorf("a model needs %s, a list of strings", key)
		}
		*into = []string{}
		for _, item := range list {
			s, ok := item.(string)
			if !ok {
				return fmt.Errorf("%s holds strings only", key)
			}
			*into = append(*into, s)
		}
		return nil
	}
	watts := func(key string) (uint32, error) {
		n, ok := table[key].(int64)
		if !ok || n < 0 || n > math.MaxUint32 {
			return 0, fmt.Errorf("a model needs %s, a whole number", key)
		}
		return uint32(n), nil
	}
	for key := range table {
		switch key {
		case "id", "name", "match", "candidate", "price_eur", "listing", "idle_watts", "busy_watts", "memory", "storage", "expansion", "models", "upgrades":
		default:
			return m, fmt.Errorf("a model has no field %s", key)
		}
	}
	// In a fixed order, so an entry missing two fields always names the
	// same one first.
	for _, f := range []struct {
		key  string
		into *string
	}{{"id", &m.ID}, {"name", &m.Name}, {"memory", &m.Memory}, {"expansion", &m.Expansion}, {"models", &m.Models}} {
		if err := text(f.key, f.into); err != nil {
			return m, err
		}
	}
	for _, f := range []struct {
		key  string
		into *[]string
	}{{"match", &m.Match}, {"storage", &m.Storage}, {"upgrades", &m.Upgrades}} {
		if err := texts(f.key, f.into); err != nil {
			return m, err
		}
	}
	var err error
	if m.IdleWatts, err = watts("idle_watts"); err != nil {
		return m, err
	}
	if m.BusyWatts, err = watts("busy_watts"); err != nil {
		return m, err
	}
	if v, given := table["candidate"]; given {
		if m.Candidate, given = v.(bool); !given {
			return m, errors.New("candidate is true or false")
		}
	}
	if _, given := table["price_eur"]; given {
		price, err := watts("price_eur")
		if err != nil {
			return m, err
		}
		m.PriceEUR = &price
	}
	if _, given := table["listing"]; given {
		var listing string
		if err := text("listing", &listing); err != nil {
			return m, err
		}
		m.Listing = &listing
	}
	return m, nil
}
