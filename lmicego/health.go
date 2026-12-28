// lmice health: how each device is doing, read live from it: load, memory,
// swap, disks, temperatures, fans, battery and the busiest processes, failed
// units, network cards without an address, pending reboots, held packages,
// Tailnet Lock and the power profile, with ok/warn/critical findings.
//
// Moved from Rust (ADR 0104) with the same text and the same JSON
// (linuxmice.health.v1, linuxmice.health.fleet.v1). Each machine is read by
// a probe on it, never by a person's command:
//
//   - this device: the probe in Go, in this process;
//   - a Linux or macOS device or a server: one SSH call that runs
//     `lmice-go probe health -o json` there, and the shell probe
//     (health-probe.sh, the one lmice sent before) where lmice-go is
//     missing, older than the probe, or has no Go probe for that system yet
//     (macOS and WSL; healthFacts says so);
//   - a plain Windows PC: health-probe.ps1 in PowerShell over its own SSH.
//
// Every probe prints the same facts, which parseHealth reads; the readings
// are judged here, by the caller, so a fleet halfway through a roll is still
// judged by one set of rules.
//
//	lmice health [-d D]... [--fleet] [-o json]
package main

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/lmiceroot"
)

//go:embed health-probe.sh
var healthProbeText string

// healthShellProbe is health-probe.sh, after the pacman readers
// (lmiceroot/pacman.sh), with, on a Mac, its power settings
// (power-mac.sh), which lmice power reads from health's report, and then
// the upkeep readers (health-upkeep.sh), then the boot readers
// (health-boot.sh), then the disks' wear (diskwear.go), then the pending
// apt updates (aptpending.sh), then the case and the USB lockdown
// (physical.go).
var healthShellProbe = lmiceroot.PacmanLib + healthProbeText + "if [ \"$os\" = Darwin ]; then\n" + powerMacProbe + "fi\n" + healthUpkeepProbe + healthBootProbe + diskWearShellProbe + aptPendingProbe + physicalShellProbe

//go:embed health-probe.ps1
var healthProbeBase string

//go:embed health-security.ps1
var healthSecurityProbe string

// healthWindowsProbe is a Windows PC's whole health read in PowerShell:
// what lmice.exe's probe health also reads, then what only WMI and COM
// tell (health-security.ps1).
var healthWindowsProbe = healthProbeBase + healthSecurityProbe

// healthWindowsReader is what a PC's health read runs in PowerShell: the
// PC's own lmice.exe first (probe health) with health-security.ps1 after
// it, the whole script when lmice.exe does not answer (exefirst.go). So
// PowerShell starts for every health read of a PC, alone or in the batch:
// the security findings come from it.
func healthWindowsReader() string {
	return lmiceFirstScript("health", healthWindowsProbe, healthSecurityProbe)
}

const (
	healthSchema      = "linuxmice.health.v1"
	fleetHealthSchema = "linuxmice.health.fleet.v1"
	// healthTimeout bounds one machine's answer; the Go probe stops its own
	// commands earlier, so one that hangs still leaves an answer.
	healthTimeout    = 20 * time.Second
	healthProbeLimit = 15 * time.Second
	// windowsHealthTimeout bounds a Windows PC's PowerShell probe, on the PC
	// itself or over its SSH.
	windowsHealthTimeout = 60 * time.Second
)

// probeCommands are the probe's own short-lived processes, which ps would
// otherwise list among the busiest: the shell probe's helpers, the SSH
// session it runs in, and lmice-go itself.
var probeCommands = []string{"ps", "sh", "awk", "head", "sshd", "sshd-session", "lmice-go"}

// HealthReport is one device's health. The field order is the JSON's.
type HealthReport struct {
	Schema string `json:"schema_version"`
	Device string `json:"device"`
	// Status: ok, warn, critical, offline, locked or error.
	Status string `json:"status"`
	Detail string `json:"detail"`
	// Server: a production server (attention.toml's servers), where a
	// failed service is critical: it is live, for customers.
	Server bool   `json:"server,omitempty"`
	OS     string `json:"os"`
	// Lmice is the lmice build on the device (`lmice --version`) and
	// LmiceCommitted when its commit was made (Unix seconds); empty and 0 on
	// a device without lmice.
	Lmice          string `json:"lmice"`
	LmiceCommitted uint64 `json:"lmice_committed"`
	// LmiceKeptAside: on a Windows PC, a build Windows refused to start,
	// which the install line kept aside: "VERSION|YYYY-MM-DDTHH:MM".
	LmiceKeptAside string      `json:"lmice_kept_aside,omitempty"`
	Kernel         string      `json:"kernel"`
	Arch           string      `json:"arch"`
	Cores          *uint64     `json:"cores"`
	Load           *[3]decimal `json:"load"`
	UptimeSeconds  *uint64     `json:"uptime_seconds"`
	Memory         *Capacity   `json:"memory"`
	Swap           *Capacity   `json:"swap"`
	// MemoryPressure is macOS's own judgement of its memory: normal, warn
	// or critical (kern.memorystatus_vm_pressure_level). On a Mac it is the
	// real warning: "used" counts the caches and compressed memory it
	// gives back. CompressedKiB is what its compressor holds (Activity
	// Monitor's "Compressed").
	MemoryPressure string        `json:"memory_pressure,omitempty"`
	CompressedKiB  *uint64       `json:"compressed_kib,omitempty"`
	Disks          []Disk        `json:"disks"`
	Temperatures   []Temperature `json:"temperatures"`
	Fans           []Fan         `json:"fans"`
	Battery        *Battery      `json:"battery"`
	// FailedUnits are systemd units, system and user, in the failed state.
	FailedUnits []string `json:"failed_units"`
	// LinksWithoutAddress are network cards with a link but no IPv4.
	LinksWithoutAddress []string `json:"links_without_address"`
	// NoDefaultRoute: a Linux machine with no default route, IPv4 or IPv6,
	// has no way to the internet; NetworkService is the service that
	// brings its network up (NetworkManager or systemd-networkd), whose
	// restart is the fix, "" when neither runs.
	NoDefaultRoute bool   `json:"no_default_route,omitempty"`
	NetworkService string `json:"network_service,omitempty"`
	// Site: a company site's tunnel interface (lmice server site, ADR
	// 0130), "" on any other machine. SiteFirewallMissing is what of the
	// site's firewall is not loaded (its chains, their rules, the jumps to
	// them), which a firewall reload takes away unseen; SiteFirewallUnread
	// why a part of it could not be read.
	Site                string   `json:"site,omitempty"`
	SiteFirewallMissing []string `json:"site_firewall_missing,omitempty"`
	SiteFirewallUnread  string   `json:"site_firewall_unread,omitempty"`
	// CPUPercent: the whole device busy, sampled over half a second on
	// Linux, the processes' recent average on macOS.
	CPUPercent *uint64 `json:"cpu_percent"`
	// TailnetLock: whether Tailscale's servers need one of your own devices'
	// signature to add a device, as this device's Tailscale reports it.
	TailnetLock *bool `json:"tailnet_lock"`
	// Encryption: whether the system disk is encrypted at rest: on,
	// encrypting, off, suspended, waiting (Windows device encryption whose
	// key is not protected yet), decrypting or unknown; EncryptionDetail
	// says by what (LUKS, BitLocker on C:, FileVault). Portable: a battery
	// seen on its Windows side (a WSL laptop), as Battery is for the rest.
	Encryption       string `json:"encryption,omitempty"`
	EncryptionDetail string `json:"encryption_detail,omitempty"`
	Portable         bool   `json:"portable,omitempty"`
	// NoPasswordAccount: on a Windows PC, the local account the probe ran
	// as, when Windows lets it sign in without a password (Get-LocalUser's
	// PasswordRequired false). Controller: the fleet file names the device
	// in [fleet] controllers, so both weigh more (controllercheck.go).
	NoPasswordAccount string `json:"no_password_account,omitempty"`
	Controller        bool   `json:"controller,omitempty"`
	// Power is the power profile (power-profiles-daemon) and the ones
	// offered: `lmice power set PROFILE` changes it.
	Power *Power `json:"power"`
	// MacPower is a Mac's pmset settings: lid, sleep, screen, what keeps it
	// awake (powermac.go); `lmice power lid|sleep` changes them.
	MacPower *MacPower `json:"mac_power,omitempty"`
	// WSL: Linux inside WSL on Windows, whose sensors, battery and network
	// cards belong to Windows.
	WSL bool `json:"wsl"`
	// WindowsSecurity: Windows' own protection that is off or stale.
	WindowsSecurity []string `json:"windows_security"`
	// WindowsInterop: "off" when WSL cannot run Windows programs.
	WindowsInterop string `json:"windows_interop"`
	// BootLoggers: Windows boot traces writing into a user's folder (WSL).
	BootLoggers []BootLogger `json:"boot_loggers"`
	// RebootPending: a reboot an update asked for and has not had yet.
	RebootPending *RebootPending `json:"reboot_pending"`
	// HeldPackages are held in apt (`apt-mark hold`) or in pacman.conf
	// (IgnorePkg, IgnoreGroup as @GROUP): they never update.
	HeldPackages []string `json:"held_packages"`
	// ClockSync: timedatectl's NTPSynchronized and NTP ("yes|yes"), empty
	// where it was not read.
	ClockSync string `json:"clock_sync,omitempty"`
	// UpdateExcluded are packages unattended-upgrades is told to skip.
	UpdateExcluded []string `json:"update_excluded"`
	// HeldWaiting are those of HeldPackages and UpdateExcluded with a newer
	// version in apt's lists; nil where the probe did not say (pacman, an
	// older probe).
	HeldWaiting []string `json:"held_waiting,omitempty"`
	// UpdatesWaiting are the apt updates unattended-upgrades does not
	// take (aptpending.go: another source, such as a vendor's repository,
	// or no unattended-upgrades), judged by the fleet's release-age rule
	// once readHealth asked when each was published; nil where the probe
	// did not read them.
	UpdatesWaiting []aptVerdict `json:"updates_waiting,omitempty"`
	// ForeignPackages are the packages pacman knows from no repository
	// (`pacman -Qm`): AUR builds, or packages their repository dropped
	// (ADR 0143). Arch family systems only.
	ForeignPackages []ForeignPackage `json:"foreign_packages,omitempty"`
	TopProcesses    []Process        `json:"top_processes"`
	Findings        []Finding        `json:"findings"`
	Notes           []string         `json:"notes"`
	// Upkeep: what keeps the device current and safe (healthupkeep.go).
	Upkeep
	// Boot: what did not come back after a restart, or will not after the
	// next (healthboot.go).
	Boot
	// PhysicalState: a box's case and USB lockdown (physical.go).
	PhysicalState
	// DiskWearState: each disk's wear (diskwear.go).
	DiskWearState
	// Probe is what read the machine: go (lmice-go, here or on the
	// machine), shell (the shell probe, where the machine has no lmice-go
	// or one too old for the probe) or powershell (Windows); empty when
	// nothing answered.
	Probe string `json:"probe"`
	// ProbeNote, a Windows PC's: why PowerShell answered instead of the
	// PC's own lmice.exe (exefirst.go).
	ProbeNote string `json:"probe_note,omitempty"`
}

type Capacity struct {
	TotalKiB     uint64  `json:"total_kib"`
	AvailableKiB uint64  `json:"available_kib"`
	UsedPercent  decimal `json:"used_percent"`
}

type Disk struct {
	Mount        string  `json:"mount"`
	TotalKiB     uint64  `json:"total_kib"`
	AvailableKiB uint64  `json:"available_kib"`
	UsedPercent  decimal `json:"used_percent"`
}

type Temperature struct {
	Sensor      string   `json:"sensor"`
	Celsius     decimal  `json:"celsius"`
	HighCelsius *decimal `json:"high_celsius"`
}

type Fan struct {
	Sensor string  `json:"sensor"`
	RPM    uint64  `json:"rpm"`
	MaxRPM *uint64 `json:"max_rpm"`
}

type Battery struct {
	Percent uint64 `json:"percent"`
	State   string `json:"state"`
}

type Power struct {
	Profile   string   `json:"profile"`
	Available []string `json:"available"`
}

// BootLogger is a Windows trace session that starts at every boot.
// ForeignPackage is one package from no repository: the probe's
// `foreign_package=NAME|VERSION|EXPLICIT|REPO`.
type ForeignPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Explicit: installed on purpose (`pacman -Qem`), so Omarchy's update
	// would rebuild it from the AUR.
	Explicit bool `json:"explicit"`
	// Repo is the repository that has a package of that name now, where
	// one does.
	Repo string `json:"repo,omitempty"`
}

type BootLogger struct {
	Name  string `json:"name"`
	File  string `json:"file"`
	Bytes uint64 `json:"bytes"`
}

// RebootPending is /var/run/reboot-required (on Arch: the running kernel's
// modules gone, or Omarchy's marker): since the day it appeared,
// how long it has waited and which packages asked for it.
type RebootPending struct {
	Since          string   `json:"since"`
	WaitingSeconds uint64   `json:"waiting_seconds"`
	Packages       []string `json:"packages"`
}

type Process struct {
	CPUPercent decimal `json:"cpu_percent"`
	RSSKiB     uint64  `json:"rss_kib"`
	Command    string  `json:"command"`
}

// Finding is one reading that needs a person: warn or critical. Fix is the
// command or step that puts it right, where the reading knows it (the
// upkeep readers, healthupkeep.go); Attention shows it with the item.
type Finding struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix,omitempty"`
}

type FleetHealthReport struct {
	Schema  string         `json:"schema_version"`
	Devices []HealthReport `json:"devices"`
}

// decimal is a number written as lmice's Rust side wrote it: always with a
// decimal point (0.0, 87.0, 3.5), so the JSON stays the same.
type decimal float64

func (d decimal) MarshalJSON() ([]byte, error) {
	f := float64(d)
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return []byte("null"), nil
	}
	s := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return []byte(s), nil
}

func newHealth(device, status, detail string) HealthReport {
	r := HealthReport{Schema: healthSchema, Device: device, Status: status, Detail: detail}
	r.fill()
	return r
}

// fill makes every list a list, also in a report read from an older probe.
func (r *HealthReport) fill() {
	for _, list := range []*[]string{&r.FailedUnits, &r.LinksWithoutAddress, &r.WindowsSecurity, &r.HeldPackages, &r.UpdateExcluded, &r.Notes} {
		if *list == nil {
			*list = []string{}
		}
	}
	if r.Disks == nil {
		r.Disks = []Disk{}
	}
	if r.Temperatures == nil {
		r.Temperatures = []Temperature{}
	}
	if r.Fans == nil {
		r.Fans = []Fan{}
	}
	if r.BootLoggers == nil {
		r.BootLoggers = []BootLogger{}
	}
	if r.TopProcesses == nil || os.Getenv(linkVar) != "" {
		// Through a PC's link no process names leave it (link.go).
		r.TopProcesses = []Process{}
	}
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	if r.RebootPending != nil && r.RebootPending.Packages == nil {
		r.RebootPending.Packages = []string{}
	}
	if r.Power != nil && r.Power.Available == nil {
		r.Power.Available = []string{}
	}
}

// cmdHealth is `lmice health` in the command table (main.go): its help and how it runs.
var cmdHealth = Command{
	Name:       "health",
	About:      "How each device is doing, read live from it: CPU, load, memory, swap, disks (free space, and on Linux each disk's wear from SMART: a worn or failing disk is a finding), temperatures, fans, battery, the busiest processes, failed units with their last log line, cards without an address, a pending reboot, held packages, Tailnet Lock and the power profile; on a company site (lmice server site), its firewall: critical when a chain, a jump or the masquerade is missing; what did not come back after a restart (an enabled unit not started, a container its restart policy says runs, a login keyring autologin left locked) and what will not after the next (a container's mount or a unit's files under /tmp, /var/tmp, /run/user or an agent's scratchpad); with ok/warn/critical findings (this device; -d D for another, --fleet for every device and server)",
	Example:    "lmice health --fleet; lmice health; lmice health --device D -o json",
	Data:       dataMachine,
	run:        runHealth,
	Systems:    []string{"windows", "mac"},
	Controller: true,
}

func runHealth(opts cli.Options, out io.Writer) error {
	reports, err := healthReports(opts)
	if err != nil {
		return err
	}
	if opts.Fleet || len(opts.Devices) > 1 {
		fleet := FleetHealthReport{Schema: fleetHealthSchema, Devices: reports}
		if opts.JSON {
			return cli.WriteJSON(out, fleet)
		}
		_, err = fmt.Fprintln(out, textFleetHealth(fleet))
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, reports[0])
	}
	_, err = fmt.Fprintln(out, textHealth(reports[0]))
	return err
}

// healthReports reads the machines opts names, all at once: this device
// without -d, the ones named with -d, every machine with --fleet alone.
// An unreachable machine is a report, never an error.
func healthReports(opts cli.Options) ([]HealthReport, error) {
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return nil, err
	}
	targets, err := machinesFor(this, machines, opts)
	if err != nil {
		return nil, err
	}
	reports := make([]HealthReport, len(targets))
	now := time.Now()
	var wg sync.WaitGroup
	for i, m := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// A device that is on gets its hardware read and kept once a
			// day, beside its health and in the same time (a PC that was on
			// for days had nothing kept, as lmice hardware read
			// it live only).
			var kept sync.WaitGroup
			if m.leftAlone() == "" && m.Refused == "" && hardwareDue(m.ID, now) {
				kept.Add(1)
				go func() {
					defer kept.Done()
					keepHardwareOf(m, this)
				}()
			}
			reports[i] = readHealth(m, this)
			kept.Wait()
		}()
	}
	wg.Wait()
	if opts.Fleet && len(opts.Devices) == 0 {
		recordSeen(reports, now)
	}
	return reports, nil
}

func machinesFor(this string, machines []Machine, opts cli.Options) ([]Machine, error) {
	if len(opts.Devices) == 0 && opts.Fleet {
		return machines, nil
	}
	names := opts.Devices
	if len(names) == 0 {
		names = []string{this}
	}
	targets := make([]Machine, 0, len(names))
	for _, name := range names {
		m, err := findMachine(machines, name)
		if err != nil && name == this {
			// This device answers here even when the fleet file lacks it.
			m, err = Machine{ID: this, Kind: "device"}, nil
		}
		if err != nil {
			return nil, err
		}
		// Named on its own, a refused machine is the answer (exit 1), as
		// lmice refuses it; with --fleet it is one line of the report.
		if m.Refused != "" {
			return nil, errors.New(m.Refused)
		}
		targets = append(targets, m)
	}
	return targets, nil
}

// readHealth is one machine's report: its probe's answer, judged.
func readHealth(m Machine, this string) HealthReport {
	answer, status, detail := healthAnswer(m, this)
	if status != "" {
		return newHealth(m.ID, status, detail)
	}
	r, err := healthFromAnswer(answer)
	if err != nil {
		return newHealth(m.ID, "error", err.Error())
	}
	r.Device = m.ID
	r.Server = m.Kind == "server"
	if r.Probe == "" {
		r.Probe = "shell"
		if m.Windows {
			r.Probe = "powershell"
		}
	}
	if m.ID != this {
		compareUpkeep(&r, this, ownReleases(), sharedInstructions())
		r.RollsPending = rollsPendingFor(m.ID)
	} else if isFleetHead() {
		// A fleet's head reading itself: its releases against the
		// registry's newest, as it never updates itself (headupdates.go).
		compareHead(&r, r.Releases, time.Now())
	}
	r.Controller = m.Windows && namesController(fleetFileText(), m.ID)
	judgeUpdatesWaiting(&r, time.Now())
	evaluateHealth(&r)
	return r
}

// healthAnswer runs the probe that fits the machine. It returns the probe's
// answer, or a status (offline, locked, error) and why.
func healthAnswer(m Machine, this string) (answer, status, detail string) {
	switch {
	case m.Windows:
		if m.leftAlone() != "" {
			return windowsAnswer(m, ran{Code: 255, Stderr: m.leftAlone(), Started: true})
		}
		// PowerShell starting lmice.exe's probe health, then the part only
		// WMI and COM tell; the whole script when lmice.exe does not
		// answer (healthWindowsReader). A cold Windows PowerShell 5.1
		// loading Defender's and the firewall's modules, a first
		// performance query and a managed PC's scanning can take most of
		// 20 s, here or over SSH.
		argv, stdin := windowsCommandOn(m, this, healthWindowsReader())
		return windowsAnswer(m, runOn(m, this, argv, stdin, windowsHealthTimeout))
	case m.Kind == "server":
		return serverAnswer(m, runOn(m, this, []string{"sh", "-s"}, shellBlock(healthRemoteScript()), healthTimeout))
	case m.ID == this:
		return localHealthAnswer(m, this)
	case m.leftAlone() != "":
		return "", "offline", m.leftAlone()
	}
	return deviceAnswer(runOn(m, this, []string{"sh", "-s"}, shellBlock(healthRemoteScript()), healthTimeout))
}

// localHealthAnswer reads this device with the Go probe, or with the shell
// probe where there is none for this system yet.
func localHealthAnswer(m Machine, this string) (string, string, string) {
	facts, err := healthFacts(healthProbeLimit)
	if err == nil {
		return strings.Join(facts, "\n") + "\nprobe=go\n", "", ""
	}
	if !errors.As(err, new(noGoProbe)) {
		return "", "error", err.Error()
	}
	r := runOn(m, this, []string{"sh", "-s"}, shellBlock(healthShellProbe), healthTimeout)
	if !r.Started {
		return "", "error", r.Err.Error()
	}
	return r.Stdout, "", ""
}

// deviceAnswer judges a fleet device's SSH run as lmice's fleet exec does:
// 255 is SSH failing to reach it, an empty answer an error.
func deviceAnswer(r ran) (string, string, string) {
	if !r.Started {
		return "", "offline", r.Err.Error()
	}
	stderr := quietSSH(r.Stderr)
	if r.TimedOut {
		stderr += "\nlmice stopped the remote command after its time limit."
	}
	if r.Code == 255 {
		return "", "offline", firstLineOr(stderr)
	}
	if strings.TrimSpace(r.Stdout) == "" {
		return "", "error", firstLineOr(stderr)
	}
	return r.Stdout, "", ""
}

// serverAnswer judges a server's run over its SSH alias: any failure is
// offline, with everything it printed.
func serverAnswer(m Machine, r ran) (string, string, string) {
	if !r.Started {
		return "", "offline", r.Err.Error()
	}
	if r.TimedOut {
		return "", "offline", m.ID + ": timed out"
	}
	if r.Err != nil {
		return "", "offline", strings.TrimSpace(r.Stdout + r.Stderr)
	}
	return r.Stdout, "", ""
}

// windowsAnswer judges a Windows PC's PowerShell run: a PC whose LinuxMice
// access is off answers "locked:" to everything (ADR 0084).
func windowsAnswer(m Machine, r ran) (string, string, string) {
	if !r.Started {
		return "", "offline", r.Err.Error()
	}
	stdout := strings.ReplaceAll(r.Stdout, "\r\n", "\n")
	stderr := strings.ReplaceAll(r.Stderr, "\r\n", "\n")
	if r.TimedOut {
		// What it read before the limit is a partial report: never "ok"
		// with the security and process lines silently missing.
		return "", "error", fmt.Sprintf("%s: the health probe did not finish within %s (a cold Windows PowerShell can take most of a minute); run it again", m.ID, windowsHealthTimeout)
	}
	stderr = quietSSH(stderr)
	if strings.HasPrefix(strings.TrimLeftFunc(stdout, unicode.IsSpace), "locked:") {
		return "", "locked", fmt.Sprintf("%s is locked (lmice access off); unlock it: lmice windows ssh on --device %s", m.ID, m.ID)
	}
	if r.Code == 255 {
		detail := m.ID + ": " + strings.TrimSpace(stderr)
		if strings.Contains(detail, "is locked") {
			return "", "locked", detail
		}
		return "", "offline", detail
	}
	return stdout + stderr, "", ""
}

// healthRemoteScript runs the machine's own lmice-go probe and falls back
// to the shell probe (goProbeScript).
func healthRemoteScript() string {
	return goProbeScript("health -o json", healthShellProbe)
}

// healthFromAnswer reads a probe's answer: the Go probe's JSON, or the
// facts the shell and PowerShell probes print.
func healthFromAnswer(answer string) (HealthReport, error) {
	if !strings.HasPrefix(strings.TrimSpace(answer), "{") {
		return parseHealth(answer), nil
	}
	var r HealthReport
	if err := json.Unmarshal([]byte(answer), &r); err != nil {
		return HealthReport{}, fmt.Errorf("the probe's answer could not be read: %v", err)
	}
	r.Schema = healthSchema
	// Only lmice-go answers in JSON.
	r.Probe = "go"
	r.fill()
	return r, nil
}

// powershellArgv is the command line that runs a script on a Windows PC,
// whether its SSH server's shell is cmd or PowerShell: Windows PowerShell
// reading the script from stdin (-Command -). Earlier the script
// went in the command line as -EncodedCommand (base64 of UTF-16LE), the
// shape Microsoft names in ClickFix attacks ("encoding schemes such as
// Base64"); Defender stopped one such
// script of ours as Trojan:Win32/ClickFix.PM!MTB. On stdin nothing is
// hidden (script block logging and AMSI see the whole script), and no
// command-line limit applies: cmd.exe's 8,191 characters over SSH and
// Windows' 32,767 for lmice.exe on its own PC went with it.
func powershellArgv() []string {
	return []string{"powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-OutputFormat", "Text", "-Command", "-"}
}

// powershellPrelude comes before every script: cmdlets' modules from
// Windows' own folder only, no progress records (they arrive as CLIXML on a
// redirected stream), and output in UTF-8.
//
// PowerShell loads a cmdlet's module from the first folder of PSModulePath
// that has one, and over SSH, or run as administrator, that variable is the
// account's own (HKCU\Environment), which every program of that account may
// write: a module named Microsoft.PowerShell.Management there ran its own
// code for the first Join-Path, one named CimCmdlets for the first
// Get-CimInstance (seen in Windows Sandbox, 2026-12-08). So
// the first line, before any cmdlet, sets it to System32's modules, System32
// as .NET reads it from Windows (allowed in Constrained Language Mode);
// PowerShell elsewhere (pwsh on Linux, where it is empty) keeps its own.
//
// Windows PowerShell writes to a pipe in the console's OEM code page
// (ibm850 on a Western European one), so a service named Intel® or a file
// named with é came out as U+FFFD. Constrained Language Mode refuses both
// types; the try then leaves the code page as it was.
const powershellPrelude = "if ([Environment]::SystemDirectory) { $env:PSModulePath = [Environment]::SystemDirectory + '\\WindowsPowerShell\\v1.0\\Modules' }\n$ProgressPreference = 'SilentlyContinue'\ntry { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch { }\n"

// powershellReadPriority comes after the prelude in a read: the
// PowerShell lowers itself to below normal priority, so a game (normal
// priority) on the PC gets the CPU first and the read takes what is left.
// Below normal, not idle: it still runs ahead of Windows' own idle-class
// background work (the search indexer, a scheduled scan), so a read on a
// busy PC is not stalled past its time limit. What runs before this line
// (PowerShell's own start) is at normal priority, and work Windows does in
// another process for the read (a CIM query in WmiPrvSE) keeps that
// process's priority; programs the script starts take the lowered one.
// Constrained Language Mode refuses setting the property; the try leaves
// the priority as it was, silently.
const powershellReadPriority = "try { (Get-Process -Id $PID).PriorityClass = 'BelowNormal' } catch { }\n"

// windowsCommand is the remote command and its stdin for a script on a
// Windows PC: powershellArgv, and the prelude and script as -Command -
// reads them (powershellStdin). One way for every size and language mode:
// no [ScriptBlock]::Create, which Constrained Language Mode refuses (a
// managed laptop can hold PowerShell to it).
//
// Reads and changes part here, as holds do (hold.go): until this run's
// change is approved (cli.Approve sets cli.ChangeApproved) whatever lmice runs on
// a PC is a read and runs below normal priority (powershellReadPriority);
// after it, every step keeps normal priority.
func windowsCommand(script string) ([]string, string) {
	prelude := powershellPrelude
	if !cli.ChangeApproved {
		prelude += powershellReadPriority
	}
	return powershellArgv(), powershellStdin(prelude + script)
}

// windowsCommandOn is windowsCommand for the machine it runs on. lmice.exe
// reading its own PC starts Windows' own powershell.exe itself (not the
// first one on PATH), the script on its stdin as over SSH; a reader that
// starts lmice.exe first starts this one (withOwnExe).
func windowsCommandOn(m Machine, this, script string) ([]string, string) {
	if m.ID == this {
		argv, stdin := windowsCommand(withOwnExe(script))
		argv[0] = localPowerShell()
		return argv, stdin
	}
	return windowsCommand(script)
}

// powershellStdin is a script as Windows PowerShell's -Command - takes it.
// PowerShell reads stdin as an interactive session does, a line at a time:
// a statement complete on its line runs at once (so a "}" line and an
// "else" line after it would be two statements, the second refused), an
// incomplete one collects lines until a blank line, and the last statement
// runs only after an empty line. So the whole script goes as one
// statement, & { SCRIPT }, its blank lines left out (inside one script
// block they mean nothing), then an empty line. The block's last line
// keeps -Command's exit code: 1 when the script's last statement failed,
// as -EncodedCommand gave; an exit N inside the script sets N.
//
// Stdin is decoded in the console's code page, not UTF-8, so a script with
// a character beyond ASCII (psQuoted spells one for a value), or a blank
// line inside a here-string (which the line reader drops), is not sent:
// the PC gets a script that says so on stderr and exits 1.
func powershellStdin(script string) string {
	if why := powershellStdinRefusal(script); why != "" {
		return "& {\nWrite-Error " + psQuoted("lmice did not send this script: "+why) + "\nexit 1\n}\n\n"
	}
	var b strings.Builder
	b.WriteString("& {\n")
	here := ""
	for _, line := range strings.Split(script, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if here == "" && strings.TrimSpace(line) == "" {
			continue
		}
		b.WriteString(line + "\n")
		here = hereStringState(here, line)
	}
	b.WriteString("if (-not $?) { exit 1 }\n}\n\n")
	return b.String()
}

// powershellStdinRefusal says why a script cannot go on stdin as it is,
// or "".
func powershellStdinRefusal(script string) string {
	for i, r := range script {
		if r > 127 {
			return fmt.Sprintf("byte %d is U+%04X, beyond ASCII, which Windows PowerShell reads from stdin in the console's code page", i, r)
		}
	}
	here := ""
	for n, line := range strings.Split(script, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if here != "" && strings.TrimSpace(line) == "" {
			return fmt.Sprintf("line %d is a blank line inside a here-string, which PowerShell's stdin reader drops", n+1)
		}
		here = hereStringState(here, line)
	}
	if here != "" {
		return "a here-string is not closed"
	}
	return ""
}

// hereStringState is the here-string a line leaves open: "" outside one,
// else its closing mark ('@ or "@), which ends it only at a line's start.
// A here-string opens with @' or @" at a line's end; '@' (an at sign in
// quotes) does not.
func hereStringState(open, line string) string {
	if open != "" {
		if strings.HasPrefix(line, open) {
			return ""
		}
		return open
	}
	t := strings.TrimRight(line, " \t")
	for _, q := range []string{"'", `"`} {
		if strings.HasSuffix(t, "@"+q) && !strings.HasSuffix(t, q+"@"+q) {
			return q + "@"
		}
	}
	return ""
}

// wslScriptEnd ends wslPowerShellLine's here-document.
const wslScriptEnd = "LMICE_PS1_END"

// wslPowerShellLine is the shell that runs a PowerShell script on the
// Windows a WSL device runs on, from bash inside WSL through its interop
// ($pw is Windows' powershell.exe, as hardware-probe.sh finds it): the
// script as plain text on stdin in a quoted here-document, byte for byte
// what a native PC gets (windowsCommand), within the seconds given, its
// carriage returns dropped. Never -EncodedCommand: Base64 on a command line
// is a shape Defender's ClickFix detection looks for (Trojan:Win32/ClickFix
// stopped one encoded script of ours, 2026-11-21), and it hides the script
// from whoever reads the command line.
func wslPowerShellLine(script string, seconds int) string {
	argv, stdin := windowsCommand(script)
	return "timeout " + strconv.Itoa(seconds) + ` "$pw" ` + strings.Join(argv[1:], " ") + " 2>/dev/null <<'" + wslScriptEnd + "' | tr -d '\r'\n" + stdin + wslScriptEnd + "\n"
}

// quietSSH drops OpenSSH's notice about a server without post-quantum key
// exchange (Windows' own OpenSSH): it is about the server's age.
func quietSSH(stderr string) string {
	if !strings.Contains(stderr, "post-quantum") {
		return stderr
	}
	var kept []string
	for _, line := range strings.Split(stderr, "\n") {
		if !strings.HasPrefix(line, "** ") {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}

// plainCLIXML is Windows PowerShell's stderr as text. Started
// non-interactively with a redirected stderr, it writes its error, warning and
// other stream lines there as CLIXML ("#< CLIXML" and one <Objs> element,
// seen on a PC), which made an error read as
// "#< CLIXML". Each <S S="STREAM"> string is its text, XML's escapes and
// PowerShell's _xHHHH_ ones undone; the progress records are left out;
// what came before the marker (SSH's own lines) and after the element stays.
func plainCLIXML(stderr string) string {
	head, rest, ok := strings.Cut(stderr, "#< CLIXML")
	if !ok {
		return stderr
	}
	body, tail, closed := strings.Cut(rest, "</Objs>")
	if !closed {
		return stderr
	}
	var text strings.Builder
	text.WriteString(head)
	for _, m := range clixmlString.FindAllStringSubmatch(body, -1) {
		s := strings.NewReplacer("&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'", "&amp;", "&").Replace(m[1])
		text.WriteString(clixmlEscape.ReplaceAllStringFunc(s, func(e string) string {
			n, err := strconv.ParseUint(e[2:6], 16, 16)
			if err != nil {
				return e
			}
			return string(rune(n))
		}))
	}
	text.WriteString(strings.TrimPrefix(tail, "\r\n"))
	return strings.ReplaceAll(text.String(), "\r\n", "\n")
}

var (
	clixmlString = regexp.MustCompile(`<S S="[A-Za-z]+">([^<]*)</S>`)
	clixmlEscape = regexp.MustCompile(`_x[0-9A-Fa-f]{4}_`)
)

// firstLineOr is the first line with text in it, or "no output".
func firstLineOr(text string) string {
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			return line
		}
	}
	return "no output"
}

// parseHealth reads the facts a probe printed: key=value, one a line,
// fields split by |. Unknown keys and other lines are skipped.
func parseHealth(output string) HealthReport {
	r := newHealth("", "ok", "")
	var aptLines []string
	for _, line := range strings.Split(output, "\n") {
		key, value, ok := strings.Cut(strings.TrimSuffix(line, "\r"), "=")
		if !ok {
			continue
		}
		if strings.HasPrefix(key, "apt_") {
			aptLines = append(aptLines, line)
			continue
		}
		fields := strings.Split(value, "|")
		for i := range fields {
			fields[i] = strings.TrimSpace(fields[i])
		}
		number := func(i int) (float64, bool) {
			if i >= len(fields) {
				return 0, false
			}
			f, err := strconv.ParseFloat(fields[i], 64)
			return f, err == nil
		}
		integer := func(i int) (uint64, bool) {
			if i >= len(fields) {
				return 0, false
			}
			return parseUint(fields[i])
		}
		switch key {
		case "os":
			r.OS = value
		case "probe":
			r.Probe = value
		case "probe_note":
			r.ProbeNote = value
		case "lmice":
			r.Lmice = value
		case "lmice_committed":
			r.LmiceCommitted, _ = integer(0)
		case "lmice_kept_aside":
			r.LmiceKeptAside = value
		case "failed_units", "failed_user_units":
			for _, unit := range fields {
				if unit != "" {
					r.FailedUnits = append(r.FailedUnits, unit)
				}
			}
		case "tailnet_lock":
			on := value == "on"
			r.TailnetLock = &on
		case "power":
			if fields[0] == "" {
				continue
			}
			p := &Power{Profile: fields[0], Available: []string{}}
			if len(fields) > 1 {
				for _, name := range strings.Split(fields[1], ",") {
					if name != "" {
						p.Available = append(p.Available, name)
					}
				}
			}
			r.Power = p
		case "wsl":
			r.WSL = true
		case "memory_pressure":
			r.MemoryPressure = map[string]string{"1": "normal", "2": "warn", "4": "critical"}[value]
		case "compressed":
			if kib, ok := integer(0); ok {
				r.CompressedKiB = &kib
			}
		case "security":
			r.WindowsSecurity = append(r.WindowsSecurity, value)
		case "encryption":
			r.Encryption = fields[0]
			if len(fields) > 1 {
				r.EncryptionDetail = fields[1]
			}
		case "portable":
			r.Portable = value == "1"
		case "sign_in":
			if len(fields) > 1 && fields[0] == "nopassword" {
				r.NoPasswordAccount = fields[1]
			}
		case "interop":
			r.WindowsInterop = value
		case "boot_logger":
			if len(fields) == 3 {
				bytes, _ := integer(2)
				r.BootLoggers = append(r.BootLoggers, BootLogger{Name: fields[0], File: fields[1], Bytes: bytes})
			}
		case "reboot_required":
			waiting, _ := integer(0)
			since := ""
			if len(fields) > 1 {
				since = fields[1]
			}
			r.RebootPending = &RebootPending{Since: since, WaitingSeconds: waiting, Packages: []string{}}
		case "reboot_packages":
			// The probe prints it right after reboot_required.
			if r.RebootPending != nil {
				r.RebootPending.Packages = distinctNames(fields)
			}
		case "held_packages":
			r.HeldPackages = distinctNames(fields)
		case "foreign_package":
			if len(fields) >= 3 && fields[0] != "" {
				p := ForeignPackage{Name: fields[0], Version: fields[1], Explicit: fields[2] == "1"}
				if len(fields) > 3 {
					p.Repo = fields[3]
				}
				r.ForeignPackages = append(r.ForeignPackages, p)
			}
		case "clock_sync":
			r.ClockSync = value
		case "update_excluded":
			r.UpdateExcluded = distinctNames(fields)
		case "held_waiting":
			r.HeldWaiting = distinctNames(fields)
			if r.HeldWaiting == nil {
				r.HeldWaiting = []string{}
			}
		case "link_no_address":
			r.LinksWithoutAddress = append(r.LinksWithoutAddress, value)
		case "no_default_route":
			r.NoDefaultRoute, r.NetworkService = true, value
		case "site":
			r.Site = value
		case "site_firewall_missing":
			r.SiteFirewallMissing = append(r.SiteFirewallMissing, value)
		case "site_firewall_unread":
			r.SiteFirewallUnread = value
		case "cpu_percent":
			if busy, ok := integer(0); ok {
				busy = min(busy, 100)
				r.CPUPercent = &busy
			} else {
				r.CPUPercent = nil
			}
		case "kernel":
			r.Kernel = value
		case "arch":
			r.Arch = value
		case "cores":
			if cores, ok := integer(0); ok {
				r.Cores = &cores
			} else {
				r.Cores = nil
			}
		case "load":
			one, ok1 := number(0)
			five, ok5 := number(1)
			fifteen, ok15 := number(2)
			if ok1 && ok5 && ok15 {
				r.Load = &[3]decimal{decimal(one), decimal(five), decimal(fifteen)}
			}
		case "uptime_seconds":
			if up, ok := integer(0); ok {
				r.UptimeSeconds = &up
			} else {
				r.UptimeSeconds = nil
			}
		case "memory", "swap":
			total, okT := integer(0)
			available, okA := integer(1)
			if okT && okA && total > 0 {
				available = min(available, total)
				c := &Capacity{TotalKiB: total, AvailableKiB: available, UsedPercent: percent(total-available, total)}
				if key == "memory" {
					r.Memory = c
				} else {
					r.Swap = c
				}
			}
		case "disk":
			total, okT := integer(1)
			available, okA := integer(2)
			if okT && okA && total > 0 {
				// Size minus free space: on APFS "used" counts one volume only.
				used := uint64(0)
				if total > available {
					used = total - available
				}
				r.Disks = append(r.Disks, Disk{Mount: fields[0], TotalKiB: total, AvailableKiB: available, UsedPercent: percent(used, total)})
			}
		case "temp":
			milli, ok := number(1)
			if ok && milli > 0 {
				t := Temperature{Sensor: fields[0], Celsius: decimal(milli / 1000)}
				if high, ok := number(2); ok && high > 0 {
					h := decimal(high / 1000)
					t.HighCelsius = &h
				}
				r.Temperatures = append(r.Temperatures, t)
			}
		case "fan":
			if rpm, ok := integer(1); ok {
				f := Fan{Sensor: fields[0], RPM: rpm}
				if top, ok := integer(2); ok && top > 0 {
					f.MaxRPM = &top
				}
				r.Fans = append(r.Fans, f)
			}
		case "battery":
			if pct, ok := integer(0); ok {
				state := ""
				if len(fields) > 1 {
					state = fields[1]
				}
				r.Battery = &Battery{Percent: pct, State: state}
			}
		case "process":
			cpu, okC := number(0)
			rss, okR := integer(1)
			// macOS's sshd-session names itself "sshd-session: mac [priv]".
			name, _, _ := strings.Cut(fields[min(2, len(fields)-1)], ":")
			if okC && okR && len(fields) > 2 && !slices.Contains(probeCommands, name) && len(r.TopProcesses) < 5 {
				r.TopProcesses = append(r.TopProcesses, Process{CPUPercent: decimal(cpu), RSSKiB: rss, Command: fields[2]})
			}
		default:
			if !parseUpkeep(&r, key, fields) && !parseBoot(&r, key, fields) && !parseDiskWear(&r.DiskWearState, key, value) && !parsePhysical(&r.PhysicalState, key, value, fields) {
				parseMacPower(&r, key, value)
			}
		}
	}
	finishUpkeep(&r)
	if p := parseAptPending(aptLines); p.Read {
		r.UpdatesWaiting = []aptVerdict{}
		for _, u := range p.Updates {
			if !u.Automatic {
				r.UpdatesWaiting = append(r.UpdatesWaiting, aptVerdict{aptUpdate: u})
			}
		}
	}
	if r.ContainersUnread != "" {
		r.Notes = append(r.Notes, r.ContainersUnread)
	}
	if r.WSL {
		r.Notes = append(r.Notes, "WSL: temperatures, fans and the battery belong to Windows; C: holds WSL's disk")
	}
	if r.OS == "Darwin" {
		r.Notes = append(r.Notes, "macOS does not expose temperatures or fan speed without extra tools")
	}
	return r
}

// parseUint reads a whole number as Rust's u64 does: digits, with an
// optional leading +.
func parseUint(text string) (uint64, bool) {
	if strings.HasPrefix(text, "+") && !strings.HasPrefix(text, "++") {
		text = text[1:]
	}
	if text == "" || text[0] == '+' || text[0] == '-' {
		return 0, false
	}
	n, err := strconv.ParseUint(text, 10, 64)
	return n, err == nil
}

// distinctNames are the non-empty fields without repeats, in order.
func distinctNames(fields []string) []string {
	names := []string{}
	for _, field := range fields {
		if field != "" && !slices.Contains(names, field) {
			names = append(names, field)
		}
	}
	return names
}

// someNames is up to shown names, then how many more.
func someNames(names []string, shown int) string {
	if len(names) <= shown {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:shown], ", "), len(names)-shown)
}

func percent(part, total uint64) decimal {
	if total == 0 {
		return 0
	}
	return decimal(math.Round(float64(part)*1000/float64(total)) / 10)
}

// hottest is the warmest sensor; of equals, the last (as Rust's max_by).
func hottest(temps []Temperature) *Temperature {
	var top *Temperature
	for i := range temps {
		if top == nil || temps[i].Celsius >= top.Celsius {
			top = &temps[i]
		}
	}
	return top
}

// diskSeverity is health's rule for one disk: critical, warn or "". A
// percentage alone misleads on a big disk (88% of 1 TB still leaves over
// 100 GB): it counts only when the free space itself is getting short.
// lmice clean --emergency --auto acts on the same rule.
func diskSeverity(usedPercent decimal, availableKiB uint64) string {
	return diskSeverityOf("/", usedPercent, availableKiB)
}

// Only system volumes need a minimum reserve even when empty. A data
// partition can be smaller than that reserve, so require high use too.
func diskSeverityOf(mount string, usedPercent decimal, availableKiB uint64) string {
	system := systemDisk(mount)
	low := availableKiB < 5*1024*1024
	if availableKiB >= 50*1024*1024 {
		return ""
	}
	if system && low || usedPercent >= 90 && (system || low) {
		return "critical"
	}
	if usedPercent >= 80 {
		return "warn"
	}
	return ""
}

// systemDisk: the system and home, which the machine needs room on.
func systemDisk(mount string) bool {
	switch strings.ToLower(mount) {
	case "/", "/home", "/var", "/tmp", "c:", "/system/volumes/data":
		return true
	}
	return false
}

// selfUpdateUnit is lmice's own daily update on a Linux device (`lmice
// tools schedule on`).
const selfUpdateUnit = "lmice-tools.service"

// selfUpdateGrace is how long a device may run an lmice older than the
// newest release before its update counts as broken: the daily job runs
// at 05:40 and a few minutes after every start, so two days is a missed
// update, whatever stopped it (a failed or hung job, one turned off, none).
const selfUpdateGrace = 48 * time.Hour

// evaluateHealth turns the readings into findings and a status.
func evaluateHealth(r *HealthReport) {
	if r.OS == "" {
		r.Status, r.Detail = "error", "the probe returned no readings"
		return
	}
	findings := []Finding{}
	// Each part adds its findings, in the order they are shown.
	for _, part := range []func(*HealthReport) []Finding{
		healthMachineFindings,
		healthNetworkFindings,
		healthSecurityFindings,
		healthUpdateFindings,
		healthUnitFindings,
	} {
		findings = append(findings, part(r)...)
	}
	findings = append(findings, upkeepFindings(*r, time.Now())...)
	findings = append(findings, bootFindings(*r)...)
	findings = append(findings, physicalFindings(r.Device, r.PhysicalState, time.Now())...)
	wear, wearNotes := diskWearFindings(r.Device, &r.DiskWearState, time.Now())
	findings, r.Notes = append(findings, wear...), append(r.Notes, wearNotes...)
	r.Status, r.Detail = "ok", "nothing needs attention"
	if len(findings) > 0 {
		r.Status = "warn"
		details := make([]string, len(findings))
		informational := true
		for i, f := range findings {
			details[i] = f.Detail
			if f.Severity == "critical" {
				r.Status = "critical"
			}
			if f.Severity != "info" {
				informational = false
			}
		}
		// Information alone (a keyring the next restart locks) leaves the
		// device ok.
		if informational {
			r.Status = "ok"
		}
		r.Detail = strings.Join(details, "; ")
	}
	r.Findings = findings
}

// healthFindings are one part's findings.
type healthFindings []Finding

func (f *healthFindings) add(severity, code, detail string) {
	*f = append(*f, Finding{Severity: severity, Code: code, Detail: detail})
}

// healthMachineFindings: disks, heat, fans, load, memory, a Mac's lid and the battery.
func healthMachineFindings(r *HealthReport) []Finding {
	var findings healthFindings
	add := findings.add
	for _, d := range r.Disks {
		full := fmt.Sprintf("%s is %.0f%% full (%s free)", d.Mount, float64(d.UsedPercent), humanKiB(d.AvailableKiB))
		switch diskSeverityOf(d.Mount, d.UsedPercent, d.AvailableKiB) {
		case "critical":
			add("critical", "disk-full", full)
		case "warn":
			add("warn", "disk-filling", full)
		}
	}
	if top := hottest(r.Temperatures); top != nil {
		high := 90.0
		if top.HighCelsius != nil {
			high = float64(*top.HighCelsius)
		}
		hot := fmt.Sprintf("%s at %.0f °C (limit %.0f °C)", top.Sensor, float64(top.Celsius), high)
		switch {
		case float64(top.Celsius) >= high:
			add("critical", "hot", hot)
		case float64(top.Celsius) >= high-10:
			add("warn", "warm", hot)
		}
	}
	for _, f := range r.Fans {
		if f.MaxRPM != nil && float64(f.RPM) >= float64(*f.MaxRPM)*0.7 {
			add("warn", "fan-loud", fmt.Sprintf("%s at %d of %d rpm", f.Sensor, f.RPM, *f.MaxRPM))
		}
	}
	if r.Load != nil && r.Cores != nil && *r.Cores > 0 && float64(r.Load[1]) > float64(*r.Cores)*1.5 {
		busiest := ""
		if len(r.TopProcesses) > 0 {
			busiest = fmt.Sprintf("; busiest: %s at %.0f%% CPU", r.TopProcesses[0].Command, float64(r.TopProcesses[0].CPUPercent))
		}
		add("warn", "busy", fmt.Sprintf("load %.1f / %.1f on %d cores%s", float64(r.Load[0]), float64(r.Load[1]), *r.Cores, busiest))
	}
	switch {
	case r.MemoryPressure != "":
		// A Mac: its own pressure level, and swap by size (macOS adds swap
		// files as memory runs short, so a percentage of them says nothing).
		switch r.MemoryPressure {
		case "critical":
			add("critical", "memory-pressure", "macOS reports critical memory pressure: "+macMemoryText(*r)+biggestApps(r.AppMemory))
		case "warn":
			add("warn", "memory-pressure", "macOS reports memory pressure: "+macMemoryText(*r)+biggestApps(r.AppMemory))
		}
		if r.Swap != nil && r.Memory != nil && r.Swap.TotalKiB-r.Swap.AvailableKiB >= r.Memory.TotalKiB/4 {
			add("warn", "swapping", fmt.Sprintf("%s swapped out to disk, a quarter of its memory or more: it ran short and slows down; close what is heavy", humanKiB(r.Swap.TotalKiB-r.Swap.AvailableKiB)))
		}
	default:
		if r.Memory != nil && r.Memory.UsedPercent >= 90 {
			add("warn", "memory-low", humanKiB(r.Memory.AvailableKiB)+" of memory free")
		}
		if r.Swap != nil && r.Swap.UsedPercent >= 80 && r.Memory != nil && r.Memory.UsedPercent >= 70 {
			add("warn", "swapping", fmt.Sprintf("swap %.0f%% used", float64(r.Swap.UsedPercent)))
		}
	}
	// A Mac with sleep off altogether stays on with its lid closed on
	// battery too: in a bag it warms up and drains.
	if p := r.MacPower; p != nil && p.SleepDisabled && !p.LidACOnly && p.LidClosed != nil && *p.LidClosed && p.Source == "Battery Power" {
		add("warn", "lid-closed-awake", "the lid is closed on battery and sleep is off altogether (pmset disablesleep), so it stays on: in a bag it warms up and drains; lmice power lid ac-only -d "+r.Device+" sleeps on battery (or lid sleep for always)")
	}
	if r.Battery != nil && r.Battery.Percent <= 15 && strings.Contains(r.Battery.State, "ischarging") {
		add("warn", "battery-low", fmt.Sprintf("battery at %d%%", r.Battery.Percent))
	}
	return findings
}

// healthNetworkFindings: links without an address, no default route, a site's firewall.
func healthNetworkFindings(r *HealthReport) []Finding {
	var findings healthFindings
	add := findings.add
	if len(r.LinksWithoutAddress) > 0 {
		add("warn", "link-no-address", strings.Join(r.LinksWithoutAddress, ", ")+" connected but has no IPv4 address (lost lease or address conflict)")
	}
	// No default route: the machine reaches its own networks (the tailnet
	// keeps its direct connections) but not the internet.
	if r.NoDefaultRoute {
		fix := "a USB network adapter that hangs: lmice power recover -d " + r.Device + "; a VPN that took the route: lmice vpn -d " + r.Device
		if r.NetworkService != "" {
			fix = "lmice services restart " + r.NetworkService + " --device " + r.Device + " brings the network up again; " + fix
		}
		findings = append(findings, Finding{Severity: "critical", Code: "no-default-route", Detail: "no default route: it has no way to the internet (its network adapter lost the connection, or nothing brought the network up)", Fix: fix})
	}
	// A company site whose firewall a reload took away forwards what its
	// rules would drop: from the tunnel to anything, and back into it.
	if r.Site != "" {
		fix := fmt.Sprintf("on %[1]s, as its admin: sudo systemctl restart wg-quick@%[2]s (its PreUp loads /etc/wireguard/%[2]s.rules and the jumps again), or the hub's line for it again; then find what reloaded the firewall (ufw, nftables, Docker, iptables -F)", r.Device, r.Site)
		switch {
		case len(r.SiteFirewallMissing) > 0:
			findings = append(findings, Finding{Severity: "critical", Code: "site-firewall-missing",
				Detail: "the site's firewall is missing (" + strings.Join(r.SiteFirewallMissing, ", ") + "): what comes through its tunnel is not held to the office network's hosts, and the site may forward anything", Fix: fix})
		case r.SiteFirewallUnread != "":
			findings = append(findings, Finding{Severity: "warn", Code: "site-firewall-unread",
				Detail: "the site's firewall could not be read: " + r.SiteFirewallUnread,
				Fix:    fmt.Sprintf("on %s, as its admin: the hub's line for it again installs lmice-probe.service (root's reads every 15 minutes) with this lmice's reads", r.Device)})
		}
	}
	return findings
}

// healthSecurityFindings: Windows security, a controller's risks, a disk not
// encrypted, WSL's interop and Windows boot loggers.
func healthSecurityFindings(r *HealthReport) []Finding {
	var findings healthFindings
	add := findings.add
	for _, problem := range r.WindowsSecurity {
		add("warn", "windows-security", problem)
	}
	// A laptop leaves the house (a repair shop, a bag): unencrypted, its
	// disk can be read by whoever holds it, LinuxMice's keys included. A
	// machine that has to boot by itself after a power cut is shown, not
	// warned about.
	// A controller PC holds a key to every device (controllercheck.go).
	said := false
	if r.Controller {
		for _, f := range controllerRisks(*r) {
			findings = append(findings, f)
			said = said || f.Code == "controller-unencrypted"
		}
	}
	switch r.Encryption {
	case "off", "suspended", "waiting", "decrypting":
		if (r.Battery != nil || r.Portable) && !said {
			add("warn", "disk-unencrypted", fmt.Sprintf("the disk is not encrypted at rest (%s): whoever holds this laptop can read it, lmice's keys included", cmp.Or(r.EncryptionDetail, r.Encryption)))
		}
	}
	if r.WindowsInterop == "off" {
		add("warn", "windows-unreachable", "WSL cannot run Windows programs (another WSL distribution dropped the interop registration), so Windows is not checked")
	}
	for _, l := range r.BootLoggers {
		add("warn", "boot-logger", fmt.Sprintf("Windows boot logger \"%s\" records every boot into %s (%s so far)", l.Name, l.File, humanKiB(l.Bytes/1024)))
	}
	return findings
}

// healthUpdateFindings: a reboot waiting, held and foreign packages, the clock.
func healthUpdateFindings(r *HealthReport) []Finding {
	var findings healthFindings
	add := findings.add
	// A reboot can wait a few days for a quiet moment; after that the
	// running kernel and libraries miss the fixes already installed.
	const rebootGraceSeconds = 3 * 24 * 60 * 60
	if p := r.RebootPending; p != nil && p.WaitingSeconds > rebootGraceSeconds {
		since := fmt.Sprintf("%d days", p.WaitingSeconds/86400)
		if p.Since != "" {
			since = fmt.Sprintf("since %s (%d days)", p.Since, p.WaitingSeconds/86400)
		}
		packages := ""
		if len(p.Packages) > 0 {
			packages = "; for " + someNames(p.Packages, 3)
		}
		add("warn", "reboot-pending", fmt.Sprintf("a reboot has been waiting %s%s; installed fixes are not running yet", since, packages))
	}
	if len(r.HeldPackages) > 0 || len(r.UpdateExcluded) > 0 {
		var parts []string
		if len(r.HeldPackages) > 0 {
			parts = append(parts, "held: "+strings.Join(r.HeldPackages, ", "))
		}
		if len(r.UpdateExcluded) > 0 {
			parts = append(parts, "excluded from automatic updates: "+strings.Join(r.UpdateExcluded, ", "))
		}
		switch {
		case r.HeldWaiting == nil:
			add("warn", "packages-held", strings.Join(parts, "; ")+"; these never get security fixes automatically")
		case len(r.HeldWaiting) > 0:
			add("warn", "packages-held", strings.Join(parts, "; ")+"; an update waits for "+strings.Join(r.HeldWaiting, ", ")+", which never comes by itself")
		default:
			// Held on purpose and up to date: something to know, not to do.
			add("info", "packages-held", strings.Join(parts, "; ")+"; none has an update waiting, and none will get one automatically")
		}
	}
	for _, p := range r.ForeignPackages {
		findings = append(findings, foreignFinding(r.Device, p))
	}
	if f, ok := updatesWaitingFinding(*r); ok {
		findings = append(findings, f)
	}
	// A clock nobody keeps right: certificates (GitHub's, the head's own
	// site), timers and logs go wrong as it drifts, and nothing else named
	// it (in an edge-case test run a head 400 days ahead showed four
	// failed jobs, a failed update and no cause).
	if synced, ntp, ok := strings.Cut(r.ClockSync, "|"); ok && synced == "no" {
		why := "NTP is on but has not synchronised"
		if ntp == "no" {
			why = "NTP is off"
		}
		add("warn", "clock-not-synced", "the clock is not kept right ("+why+"): certificates, updates and timers go wrong once it drifts; sudo timedatectl set-ntp true (Debian: apt install systemd-timesyncd when timedatectl says no NTP service)")
	}
	return findings
}

// healthUnitFindings: failed units, lmice's own update and jobs apart.
func healthUnitFindings(r *HealthReport) []Finding {
	var findings healthFindings
	add := findings.add
	// WSL has no consoles, so its getty units always fail; that is noise.
	var failed []string
	for _, unit := range r.FailedUnits {
		switch {
		case r.WSL && (strings.HasPrefix(unit, "getty@tty") || strings.HasPrefix(unit, "serial-getty@")):
		case oneOffRun.MatchString(unit):
			// A command someone ran once with systemd-run (an agent's probe):
			// its exit went back to whoever ran it, and no service is down
			// (19 of an agent's probes on a server read as a critical item).
		case unit == selfUpdateUnit:
			// lmice's own daily update failing is no ordinary failed unit:
			// the device then misses every release and fix (one device's
			// failed for days among the warnings, unread).
			findings = append(findings, Finding{Severity: "critical", Code: "self-update-failed",
				Detail: "lmice cannot update itself here: its daily update (" + selfUpdateUnit + ") failed, so this device misses every release and fix until it runs again" + unitLastLine(*r, unit),
				Fix:    fmt.Sprintf("why: lmice services logs %s -d %s; lmice tools schedule on -d %s -y writes the job again", strings.TrimSuffix(selfUpdateUnit, ".service"), r.Device, r.Device)})
		case strings.HasPrefix(unit, "lmice-") || strings.HasPrefix(unit, "linuxmice-"):
			// lmice's own jobs (its tests, copies, backups' helpers) are
			// what keeps the fleet checked and copied: one that failed is
			// critical, never one warning among many (three of them once
			// had failed for days unread).
			name := strings.TrimSuffix(unit, ".service")
			findings = append(findings, Finding{Severity: "critical", Code: "lmice-job-failed",
				Detail: "lmice's own job " + unit + " failed: what it does (a check, a copy, a test) has stopped until it runs again" + unitLastLine(*r, unit),
				Fix:    fmt.Sprintf("why: lmice services logs %s -d %s; once fixed: lmice services restart %s -d %s", name, r.Device, name, r.Device)})
		default:
			failed = append(failed, unit)
		}
	}
	if len(failed) > 0 {
		// On a production server a failed service is live (a production
		// deploy once stuck for hours, a warning among many).
		severity := "warn"
		if r.Server {
			severity = "critical"
		}
		// The list first, as Attention reads it ("failed: A, B"), then why.
		detail := "failed: " + strings.Join(failed, ", ")
		for _, unit := range failed {
			if why := unitWhy(*r, unit); why != "" {
				detail += "; " + unit + ": " + why
			}
		}
		add(severity, "units-failed", detail)
	}
	return findings
}

// unitLastLine is a failed unit's last log line since the boot, as "; its last
// line: LINE", or "".
func unitLastLine(r HealthReport, unit string) string {
	if why := unitWhy(r, unit); why != "" {
		return "; its last line: " + why
	}
	return ""
}

// macMemoryText is a Mac's memory in its own terms: free as macOS counts it
// (the caches and compressed memory it gives back count as free), what its
// compressor holds, and swap by size.
func macMemoryText(r HealthReport) string {
	text := "?"
	if r.Memory != nil {
		text = fmt.Sprintf("%s free of %s", humanKiB(r.Memory.AvailableKiB), humanKiB(r.Memory.TotalKiB))
	}
	if r.CompressedKiB != nil {
		text += ", " + humanKiB(*r.CompressedKiB) + " compressed"
	}
	if r.Swap != nil {
		text += ", " + humanKiB(r.Swap.TotalKiB-r.Swap.AvailableKiB) + " swapped out"
	} else {
		text += ", no swap in use"
	}
	return text
}

// humanKiB is a size in KiB as 1.5 GB, 512.0 MB.
func humanKiB(kib uint64) string {
	value := float64(kib) * 1024
	units := []string{"B", "KB", "MB", "GB", "TB"}
	unit := 0
	for value >= 1024 && unit < len(units)-1 {
		value /= 1024
		unit++
	}
	return fmt.Sprintf("%.1f %s", value, units[unit])
}

func uptimeText(seconds uint64) string {
	days, hours := seconds/86400, seconds%86400/3600
	if days > 0 {
		return fmt.Sprintf("%dd %dh", days, hours)
	}
	return fmt.Sprintf("%dh %dm", hours, seconds%3600/60)
}

func textHealth(r HealthReport) string {
	lines := []string{fmt.Sprintf("%s: %s - %s", r.Device, r.Status, r.Detail)}
	if r.OS == "" {
		return strings.Join(lines, "\n")
	}
	if r.Load != nil && r.Cores != nil {
		busy, up := "", ""
		if r.CPUPercent != nil {
			busy = fmt.Sprintf("%d%% busy, ", *r.CPUPercent)
		}
		if r.UptimeSeconds != nil {
			up = uptimeText(*r.UptimeSeconds)
		}
		lines = append(lines, fmt.Sprintf("  cpu      %sload %.2f %.2f %.2f on %d cores, up %s", busy, float64(r.Load[0]), float64(r.Load[1]), float64(r.Load[2]), *r.Cores, up))
	}
	switch {
	case r.Memory != nil && r.MemoryPressure != "":
		lines = append(lines, fmt.Sprintf("  memory   pressure %s: %s", r.MemoryPressure, macMemoryText(r)))
	case r.Memory != nil:
		swap := ""
		if r.Swap != nil {
			swap = fmt.Sprintf("; swap %.0f%% used", float64(r.Swap.UsedPercent))
		}
		lines = append(lines, fmt.Sprintf("  memory   %.0f%% used, %s free%s", float64(r.Memory.UsedPercent), humanKiB(r.Memory.AvailableKiB), swap))
	}
	for _, d := range r.Disks {
		lines = append(lines, fmt.Sprintf("  disk     %s %.0f%% used, %s free", d.Mount, float64(d.UsedPercent), humanKiB(d.AvailableKiB)))
	}
	if top := hottest(r.Temperatures); top != nil {
		limit := ""
		if top.HighCelsius != nil {
			limit = fmt.Sprintf(", limit %.0f °C", float64(*top.HighCelsius))
		}
		what := "hottest"
		if strings.HasPrefix(top.Sensor, `ACPI\ThermalZone`) {
			// Windows' ACPI zone is whatever the board's firmware puts
			// there, often a fixed value, never the CPU's own sensor.
			what = "the board's ACPI zone, not the CPU's sensor;"
		}
		lines = append(lines, fmt.Sprintf("  temp     %.0f °C %s (%s)%s", float64(top.Celsius), what, top.Sensor, limit))
	}
	for _, f := range r.Fans {
		of := ""
		if f.MaxRPM != nil {
			of = fmt.Sprintf(" of %d", *f.MaxRPM)
		}
		lines = append(lines, fmt.Sprintf("  fan      %d rpm%s (%s)", f.RPM, of, f.Sensor))
	}
	if r.Battery != nil {
		lines = append(lines, fmt.Sprintf("  battery  %d%% %s", r.Battery.Percent, r.Battery.State))
	}
	if len(r.LinksWithoutAddress) > 0 {
		lines = append(lines, "  network  "+strings.Join(r.LinksWithoutAddress, ", ")+" connected without an address")
	}
	if r.Site != "" {
		state := "loaded"
		switch {
		case len(r.SiteFirewallMissing) > 0:
			state = "MISSING: " + strings.Join(r.SiteFirewallMissing, ", ")
		case r.SiteFirewallUnread != "":
			state = "not read: " + r.SiteFirewallUnread
		}
		lines = append(lines, "  site     a company site on "+r.Site+"; its firewall "+state)
	}
	if r.NoDefaultRoute {
		lines = append(lines, "  network  no default route: no way to the internet")
	}
	if r.TailnetLock != nil {
		lock := "off: Tailscale's servers could add a device; `lmice health --fleet` explains the fix"
		if *r.TailnetLock {
			lock = "on"
		}
		lines = append(lines, "  tailnet  lock "+lock)
	}
	if r.Encryption != "" {
		state := map[string]string{"on": "encrypted", "encrypting": "encrypting now", "off": "not encrypted", "suspended": "encryption suspended (not protecting)", "waiting": "encrypted, key not protected yet", "decrypting": "decrypting now"}[r.Encryption]
		lines = append(lines, fmt.Sprintf("  disk     %s (%s)", cmp.Or(state, r.Encryption), r.EncryptionDetail))
	}
	lines = append(lines, diskWearHealthLines(r.DiskWearState)...)
	lines = append(lines, physicalHealthLines(r.PhysicalState)...)
	if r.Power != nil {
		var others []string
		for _, name := range r.Power.Available {
			if name != r.Power.Profile {
				others = append(others, name)
			}
		}
		set := ""
		if len(others) > 0 {
			set = fmt.Sprintf(" (lmice power set %s --device %s)", strings.Join(others, "|"), r.Device)
		}
		lines = append(lines, "  power    "+r.Power.Profile+set)
	}
	if r.MacPower != nil {
		lines = append(lines, "  power    "+macPowerSummary(*r.MacPower)+" (lmice power -d "+r.Device+")")
	}
	if len(r.TopProcesses) > 0 {
		var top []string
		for i, p := range r.TopProcesses {
			if i == 3 {
				break
			}
			top = append(top, fmt.Sprintf("%s %.0f%%", p.Command, float64(p.CPUPercent)))
		}
		// Percent of one core, as top says it (lmice processes says the
		// whole PC's).
		lines = append(lines, "  busiest  "+strings.Join(top, ", ")+" (of one core)")
	}
	lines = append(lines, upkeepText(r)...)
	for _, note := range r.Notes {
		lines = append(lines, "  note     "+note)
	}
	return strings.Join(lines, "\n")
}

// tailnetLockNote ends the fleet's text when a device has Tailnet Lock off.
const tailnetLockNote = "\n\nTailnet Lock is off. Tailscale cannot read your traffic (it is encrypted end to end), but its servers could add a device to your tailnet. With Tailnet Lock on, only devices you sign can join. Turn it on once from an always-on device: `tailscale lock init` with the keys of two or three of your devices (`tailscale lock status` shows each key); keep the printed disablement secrets somewhere safe, offline."

func textFleetHealth(f FleetHealthReport) string {
	texts := make([]string, len(f.Devices))
	off := false
	for i, d := range f.Devices {
		texts[i] = textHealth(d)
		off = off || d.TailnetLock != nil && !*d.TailnetLock
	}
	text := strings.Join(texts, "\n\n")
	if off {
		text += tailnetLockNote
	}
	return text
}

// foreignFinding is a package from no repository on an Arch family
// device: always critical, as an AUR package runs its build and install
// scripts as the user and as root, at every update too (ADR 0143). Its
// code names the package, so each is an item of its own.
func foreignFinding(device string, p ForeignPackage) Finding {
	how := "installed as another package's dependency"
	if p.Explicit {
		how = "installed explicitly, so Omarchy's update would rebuild it from the AUR with yay (lmice's nightly run skips that step)"
	}
	detail := fmt.Sprintf("%s %s is from no repository: built from the AUR, or dropped by its repository; %s", p.Name, p.Version, how)
	if device == "" {
		device = "DEVICE"
	}
	fix := fmt.Sprintf("remove it: lmice fleet exec %s -- sudo pacman -Rns %s; where it is needed, take the vendor's signed release, a container or a verified Flathub app instead (ADR 0143)", device, p.Name)
	if p.Repo != "" {
		detail += "; " + p.Repo + " has a package of that name now"
		fix = fmt.Sprintf("install the official package in its place: lmice fleet exec %s -- sudo pacman -S %s/%s (ADR 0143)", device, p.Repo, p.Name)
	}
	return Finding{Severity: "critical", Code: foreignCode + p.Name, Detail: detail, Fix: fix}
}

// foreignCode starts the code of a foreign package's finding.
const foreignCode = "foreign-package:"

// oneOffRun is the name systemd-run gives a command run once without
// --unit: run-u7, run-r<hex>, run-p<pid>-i<id>.
var oneOffRun = regexp.MustCompile(`^run-(u\d+|r[0-9a-f]+|p\d+-i\d+)\.service$`)
