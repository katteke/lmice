package main

// lmice heat: what made this machine hot, so a loud moment has
// a cause before anything is changed, read from a record a minute job keeps. Each minute it notes the hottest CPU sensor
// (hwmon's coretemp, k10temp, zenpower or cpu_thermal, else the package's
// thermal zone), every fan the firmware reports (many small PCs report
// none: their fan follows the temperature), how busy the CPUs were, and the
// CPU each systemd unit and container used in that minute, from cgroup v2's
// cpu.stat: it counts short-lived processes too (a build's compilers), and
// a normal account may read it. `lmice heat` shows a day: the temperature,
// the hot minutes in runs and what used the CPU in them; `--at HH:MM` the
// ten minutes around a moment someone heard it; `sample` is what the job
// runs; `schedule on|off` switches the job. One file a day in
// ~/.local/state/linuxmice/heat/, the last 14 days kept.

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	heatSchema = "linuxmice.heat.v1"
	// heatKeep is how many days of records stay.
	heatKeep = 14
	// heatTop is how many units a minute keeps (those using 1% or more).
	heatTop = 8
)

// heatRoot is where /proc and /sys are read from; tests point it at a
// folder of their own.
var heatRoot = "/"

// heatNow is the clock; tests set it.
var heatNow = time.Now

// heatContainers names Docker's containers by their full ID when the report
// is read (docker ps; nothing when Docker is not here or not reachable).
var heatContainers = func() map[string]string {
	out, err := exec.Command("docker", "ps", "-a", "--no-trunc", "--format", "{{.ID}} {{.Names}}").Output()
	names := map[string]string{}
	if err != nil {
		return names
	}
	for _, line := range strings.Split(string(out), "\n") {
		if id, name, ok := strings.Cut(strings.TrimSpace(line), " "); ok {
			names[id] = name
		}
	}
	return names
}

// heatThis is this machine's name in the fleet (its host name outside one).
var heatThis = func(config string) string {
	if this, _, err := loadMachinesFrom(config); err == nil && this != "" {
		return this
	}
	name, _ := os.Hostname()
	return name
}

// heatSample is one minute.
type heatSample struct {
	T time.Time `json:"t"`
	// TempC is the hottest CPU sensor, °C (0: none read).
	TempC float64 `json:"temp_c"`
	Fans  []int   `json:"fans_rpm,omitempty"`
	// Busy is the share of all CPUs busy since the last sample, 0 to 1.
	Busy  float64    `json:"busy"`
	Units []heatUnit `json:"units,omitempty"`
	// CPUEnergy is a new reading of the CPU package's energy counter, which
	// the probe service takes every 15 minutes (cpupower.go): in the first
	// sample after it, so about one sample in 15 carries one.
	CPUEnergy *energyReading `json:"cpu_energy,omitempty"`
}

// heatUnit is one unit's or container's share of the whole machine's CPU
// over the minute, 0 to 1.
type heatUnit struct {
	Name string  `json:"name"`
	CPU  float64 `json:"cpu"`
	// Procs are the programs in a scope (a terminal, a login, an app) when
	// it was sampled, the most numerous first: what a tmux session ran.
	Procs []string `json:"procs,omitempty"`
}

// heatLast is what the next sample subtracts from.
type heatLast struct {
	T     time.Time        `json:"t"`
	Busy  uint64           `json:"busy_ticks"`
	Total uint64           `json:"total_ticks"`
	CPUs  int              `json:"cpus"`
	Usage map[string]int64 `json:"usage_usec"`
	// EnergyT is the time of the last energy reading recorded.
	EnergyT int64 `json:"energy_t,omitempty"`
}

func heatDir(home string) string { return filepath.Join(home, ".local", "state", "linuxmice", "heat") }

// cmdHeat is `lmice heat` in the command table (main.go): its help and how it runs.
var cmdHeat = Command{
	Name:    "heat",
	About:   "What made this machine hot (and its fan loud): a minute job notes the hottest CPU sensor, the fans the firmware reports and the CPU each systemd unit and container used (cgroup v2's own count, short-lived processes too, no root); the report shows the day's temperatures, the hot minutes in runs with what used the CPU in each, and --at the minutes around a moment someone heard it; one file a day, 14 days kept. --now: what uses the CPU right now on any device, no record needed (a Linux device by unit and container, a Mac by app, a Windows PC by program); -d D another device's own record (what uses the CPU now where it keeps none); --fleet one line per device, held devices skipped",
	Example: "lmice heat; lmice heat --since 7d; lmice heat --at 14:20; lmice heat --now; lmice heat --now 10 -d D; lmice heat -d D; lmice heat --fleet; lmice heat schedule on -y",
	Changes: true,
	// Unit and container names on this machine.
	Data:    dataMachine,
	words:   true,
	options: "Options: -d/--device D (repeatable: one line each), --fleet (one line per device), --now [SECONDS] (1 to 60, default 5: what uses the CPU now), --since 24h|7d (default 24h), --at HH:MM or YYYY-MM-DDTHH:MM, --hot C (default 70), -o json; sample: note this minute (what the job runs); schedule on|off [-d D]: the minute job's user timer, -y, -n\n",
	run:     runHeat,
	Systems: []string{"windows", "mac"},
}

func runHeat(opts cli.Options, out io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	usage := "lmice heat [-d D] [--since 24h|7d] [--at HH:MM|YYYY-MM-DDTHH:MM] [--hot C] [-o json]; lmice heat --now [SECONDS] [-d D]...; lmice heat --fleet [--now SECONDS]; lmice heat sample; lmice heat schedule on|off [-d D] [-y|-n]"
	var rest []string
	since, hot, at, now, window := 24*time.Hour, 70.0, "", 0, false
	for i := 0; i < len(opts.Rest); i++ {
		a := opts.Rest[i]
		if a == "--now" {
			if now, i, err = heatNowArg(opts.Rest, i); err != nil {
				return cli.UsageError(err.Error() + ": " + usage)
			}
			continue
		}
		if a != "--since" && a != "--at" && a != "--hot" {
			rest = append(rest, a)
			continue
		}
		if i+1 >= len(opts.Rest) {
			return cli.UsageError(a + " needs a value: " + usage)
		}
		i++
		v := opts.Rest[i]
		window = true
		switch a {
		case "--since":
			if since, err = heatSpan(v); err != nil {
				return cli.UsageError(err.Error() + ": " + usage)
			}
		case "--hot":
			if hot, err = strconv.ParseFloat(v, 64); err != nil || hot < 30 || hot > 110 {
				return cli.UsageError("--hot is a temperature in °C, 30 to 110: " + usage)
			}
		case "--at":
			if _, err := heatAt(v, heatNow()); err != nil {
				return cli.UsageError(err.Error() + ": " + usage)
			}
			at = v
		}
	}
	several := opts.Fleet || len(opts.Devices) > 1
	switch {
	case len(rest) == 2 && rest[0] == "schedule" && (rest[1] == "on" || rest[1] == "off"):
		if platform.GoOnly() && len(opts.Devices) == 0 {
			return cli.UsageError("lmice heat's minute job runs on Linux (systemd); on this machine lmice heat --now says what uses the CPU")
		}
		return scheduleCommand(opts, out, "heat", rest[1] == "on", heatJob)
	case len(rest) == 1 && rest[0] == "sample" && !several && len(opts.Devices) == 0:
		return heatRecord(home)
	case len(rest) > 0:
		return cli.UsageError(fmt.Sprintf("lmice heat: unexpected %q (usage: %s)", strings.Join(rest, " "), usage))
	case several && window:
		return cli.UsageError("--fleet and several -d show what uses the CPU now, one line each; --since, --at and --hot read one device's record: " + usage)
	case now > 0 && window:
		return cli.UsageError("--now is what uses the CPU now; --since, --at and --hot read the record: " + usage)
	case several && now == 0:
		return runHeatNow(opts, out, heatNowDefault)
	case several || now > 0:
		return runHeatNow(opts, out, now)
	}
	if len(opts.Devices) == 1 || platform.GoOnly() {
		this, _, err := heatMachines(opts.Config)
		if err != nil {
			return err
		}
		if platform.GoOnly() || opts.Devices[0] != this {
			return heatReportOn(opts, out, since, hot, at)
		}
	}
	return heatReport(opts, out, home, since, hot, at)
}

// heatSpan reads 24h or 7d (1 hour to 14 days).
func heatSpan(v string) (time.Duration, error) {
	if len(v) >= 2 {
		n, err := strconv.Atoi(v[:len(v)-1])
		switch {
		case err != nil:
		case v[len(v)-1] == 'h' && n >= 1 && n <= 24*heatKeep:
			return time.Duration(n) * time.Hour, nil
		case v[len(v)-1] == 'd' && n >= 1 && n <= heatKeep:
			return time.Duration(n) * 24 * time.Hour, nil
		}
	}
	return 0, fmt.Errorf("--since is hours or days, 1h to %dd", heatKeep)
}

// heatJob records a minute, every minute, at a low priority, in a sandbox
// that writes only its record.
func heatJob(home string) (job, error) {
	return job{
		Name:     "heat",
		Does:     "note the CPU's temperature and what used the CPU (lmice heat sample)",
		When:     "note the CPU's temperature and what used it every minute (lmice heat schedule)",
		Args:     []string{"heat", "sample"},
		Every:    time.Minute,
		Boot:     2 * time.Minute,
		Accuracy: 5 * time.Second,
		Path:     "/usr/bin:/bin",
		Dirs:     []string{heatDir(home)},
		Service: backgroundPriority + `NoNewPrivileges=yes
PrivateNetwork=yes
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths="` + heatDir(home) + `"
`,
		Ask: fmt.Sprintf("Note every minute the CPU's temperature, the fans the firmware reports and the CPU each unit and container used, in %s (one file a day, %d days kept), so lmice heat can say what made this machine hot? A user timer at a low priority, in a sandbox that writes only there; it reads /proc, /sys and the probe service's reading of the CPU's energy counter, nothing else.", heatDir(home), heatKeep),
	}, nil
}

// --- recording ------------------------------------------------------------------

// heatRecord takes this minute's sample, appends it to today's file and
// keeps the counters for the next one; files past heatKeep days go.
func heatRecord(home string) error {
	dir := heatDir(home)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	now := heatNow()
	cur, temp, fans, err := heatReadNow()
	if err != nil {
		return err
	}
	cur.T = now
	var last heatLast
	if raw, err := os.ReadFile(filepath.Join(dir, "last.json")); err == nil {
		_ = json.Unmarshal(raw, &last)
	}
	// The first sample, or one after a gap (the machine was off), only sets
	// the counters; a new energy reading waits for the next sample.
	gap := now.Sub(last.T)
	counters := last.T.IsZero() || gap <= 0 || gap > 10*time.Minute || last.CPUs != cur.CPUs
	cur.EnergyT = last.EnergyT
	energy, fresh := heatEnergy()
	fresh = fresh && energy.T != last.EnergyT && !counters
	if fresh {
		cur.EnergyT = energy.T
	}
	if err := writeAtomic(filepath.Join(dir, "last.json"), mustJSON(cur)); err != nil {
		return err
	}
	if counters {
		return nil
	}
	s := heatSample{T: now.UTC().Truncate(time.Second), TempC: temp, Fans: fans, Units: heatShares(last, cur, gap)}
	if fresh {
		s.CPUEnergy = &energy
	}
	heatProcs(s.Units)
	if total := cur.Total - last.Total; cur.Total > last.Total && cur.Busy >= last.Busy {
		s.Busy = round3(float64(cur.Busy-last.Busy) / float64(total))
	}
	f, err := os.OpenFile(filepath.Join(dir, now.Format("2006-01-02")+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	line, _ := json.Marshal(s)
	_, werr := f.Write(append(line, '\n'))
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	heatPrune(dir, now)
	return werr
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func round3(f float64) float64 { return float64(int64(f*1000+0.5)) / 1000 }

// heatShares are the units that used 1% or more of the machine since the
// last sample, the most first, heatTop of them.
func heatShares(last, cur heatLast, gap time.Duration) []heatUnit {
	whole := float64(gap.Microseconds()) * float64(cur.CPUs)
	if whole <= 0 {
		return nil
	}
	var units []heatUnit
	for name, used := range cur.Usage {
		before, ok := last.Usage[name]
		if !ok || used < before {
			continue
		}
		if share := float64(used-before) / whole; share >= 0.01 {
			units = append(units, heatUnit{Name: name, CPU: round3(min(share, 1))})
		}
	}
	sort.Slice(units, func(i, j int) bool {
		if units[i].CPU != units[j].CPU {
			return units[i].CPU > units[j].CPU
		}
		return units[i].Name < units[j].Name
	})
	if len(units) > heatTop {
		units = units[:heatTop]
	}
	return units
}

// heatShells are the programs that hold a scope open or wait in it rather
// than use it.
var heatShells = map[string]bool{"bash": true, "sh": true, "dash": true, "zsh": true, "fish": true, "tmux: server": true, "tmux: client": true, "tmux": true, "login": true, "sshd": true, "sshd-session": true, "sudo": true, "sleep": true}

// heatProcs names the programs in each scope unit (a terminal, a login, an
// app; a service names itself and a container is named by Docker): the
// three most numerous, shells left out. A handful of small reads, only for
// the units that used 1% or more.
func heatProcs(units []heatUnit) {
	for i, u := range units {
		base := filepath.Base(u.Name)
		if !strings.HasSuffix(base, ".scope") || strings.HasPrefix(base, "docker-") {
			continue
		}
		pids := strings.Fields(heatText(filepath.Join(heatRoot, "sys/fs/cgroup", u.Name, "cgroup.procs")))
		count := map[string]int{}
		for _, pid := range pids[:min(len(pids), 200)] {
			if name := strings.TrimSpace(heatText(filepath.Join(heatRoot, "proc", pid, "comm"))); name != "" && !heatShells[name] {
				count[name]++
			}
		}
		units[i].Procs = heatTopNames(count, 3)
	}
}

// heatTopNames are the n names counted most, ties by name.
func heatTopNames(count map[string]int, n int) []string {
	names := make([]string, 0, len(count))
	for name := range count {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		if count[names[i]] != count[names[j]] {
			return count[names[i]] > count[names[j]]
		}
		return names[i] < names[j]
	})
	return names[:min(len(names), n)]
}

// heatPrune removes the day files older than heatKeep days.
func heatPrune(dir string, now time.Time) {
	entries, _ := os.ReadDir(dir)
	cut := now.AddDate(0, 0, -heatKeep).Format("2006-01-02")
	for _, e := range entries {
		day, ok := strings.CutSuffix(e.Name(), ".jsonl")
		if ok && len(day) == 10 && day < cut {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// heatReadNow reads the CPU counters, each unit's CPU use, the hottest CPU
// sensor and the fans.
func heatReadNow() (heatLast, float64, []int, error) {
	cur := heatLast{Usage: map[string]int64{}}
	stat, err := os.ReadFile(filepath.Join(heatRoot, "proc", "stat"))
	if err != nil {
		return cur, 0, nil, err
	}
	for _, line := range strings.Split(string(stat), "\n") {
		fields := strings.Fields(line)
		switch {
		case len(fields) > 4 && fields[0] == "cpu":
			for i, f := range fields[1:] {
				n, _ := strconv.ParseUint(f, 10, 64)
				// guest and guest_nice are already in user and nice.
				if i >= 8 {
					break
				}
				cur.Total += n
				if i != 3 && i != 4 { // idle, iowait
					cur.Busy += n
				}
			}
		case len(fields) > 0 && strings.HasPrefix(fields[0], "cpu"):
			cur.CPUs++
		}
	}
	if cur.CPUs == 0 {
		return cur, 0, nil, errors.New("/proc/stat names no CPU")
	}
	cur.Usage = heatUnits(filepath.Join(heatRoot, "sys", "fs", "cgroup"))
	temp, fans := heatSensors()
	return cur, temp, fans, nil
}

// heatUnits is each unit's and container's CPU use so far (usage_usec), by
// its path under the cgroup root: the deepest .service and .scope
// cgroups, so a unit holding others (user@1000.service) is not counted
// twice.
func heatUnits(root string) map[string]int64 {
	var found []string
	filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || !d.IsDir() || path == root {
			return nil
		}
		if strings.HasSuffix(d.Name(), ".service") || strings.HasSuffix(d.Name(), ".scope") {
			rel, _ := filepath.Rel(root, path)
			found = append(found, rel)
		}
		return nil
	})
	sort.Strings(found)
	usage := map[string]int64{}
	for i, rel := range found {
		// Sorted, a unit's own units follow it directly.
		if i+1 < len(found) && strings.HasPrefix(found[i+1], rel+"/") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(root, rel, "cpu.stat"))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if v, ok := strings.CutPrefix(line, "usage_usec "); ok {
				if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
					usage[rel] = n
				}
			}
		}
	}
	return usage
}

// heatSensors is the hottest CPU sensor in °C (0 when none) and every fan
// a hwmon chip reports.
func heatSensors() (float64, []int) {
	var hottest float64
	var fans []int
	chips, _ := filepath.Glob(filepath.Join(heatRoot, "sys", "class", "hwmon", "hwmon*"))
	sort.Strings(chips)
	for _, chip := range chips {
		name := strings.TrimSpace(heatText(filepath.Join(chip, "name")))
		if slices.Contains([]string{"coretemp", "k10temp", "zenpower", "cpu_thermal"}, name) {
			temps, _ := filepath.Glob(filepath.Join(chip, "temp*_input"))
			for _, t := range temps {
				if milli, err := strconv.Atoi(strings.TrimSpace(heatText(t))); err == nil && float64(milli)/1000 > hottest {
					hottest = float64(milli) / 1000
				}
			}
		}
		inputs, _ := filepath.Glob(filepath.Join(chip, "fan*_input"))
		sort.Strings(inputs)
		for _, f := range inputs {
			if rpm, err := strconv.Atoi(strings.TrimSpace(heatText(f))); err == nil {
				fans = append(fans, rpm)
			}
		}
	}
	if hottest == 0 {
		zones, _ := filepath.Glob(filepath.Join(heatRoot, "sys", "class", "thermal", "thermal_zone*"))
		for _, z := range zones {
			if kind := strings.TrimSpace(heatText(filepath.Join(z, "type"))); kind == "x86_pkg_temp" || kind == "cpu-thermal" {
				if milli, err := strconv.Atoi(strings.TrimSpace(heatText(filepath.Join(z, "temp")))); err == nil && float64(milli)/1000 > hottest {
					hottest = float64(milli) / 1000
				}
			}
		}
	}
	return hottest, fans
}

// heatEnergy is the probe service's last reading of the CPU package's
// energy counter (lmiceroot.EnergyFile; the counter itself is root's), when
// there is one this account can read.
func heatEnergy() (energyReading, bool) {
	raw, err := readSmall(energyPath())
	if err != nil {
		return energyReading{}, false
	}
	return energyLine(strings.TrimSpace(string(raw)))
}

// heatText is a small /sys file's text, empty when it cannot be read.
func heatText(path string) string {
	b, _ := readSmall(path)
	return string(b)
}

// --- the report -----------------------------------------------------------------

// HeatReport is lmice heat's answer.
type HeatReport struct {
	Schema    string `json:"schema"`
	Device    string `json:"device"`
	Recording string `json:"recording"` // on, off
	Since     string `json:"since"`
	Minutes   int    `json:"minutes"`
	First     string `json:"first,omitempty"`
	// Temperatures over the minutes recorded.
	MedianC float64 `json:"median_c"`
	P90C    float64 `json:"p90_c"`
	MaxC    float64 `json:"max_c"`
	MaxAt   string  `json:"max_at,omitempty"`
	// NoSensor: minutes were recorded and none read a temperature (a
	// virtual machine has no CPU sensor); the temperatures above are then
	// no reading, never 0 °C.
	NoSensor bool    `json:"no_sensor,omitempty"`
	Fans     bool    `json:"fans"`
	HotC     float64 `json:"hot_c"`
	// Runs are the hot minutes, next to each other, each with what used the
	// CPU in it; HotUnits the same over all hot minutes.
	Runs     []HeatRun    `json:"runs"`
	HotUnits []heatUnit   `json:"hot_units"`
	At       string       `json:"at,omitempty"`
	Around   []heatSample `json:"around,omitempty"`
	// CPUPower is the CPU package's measured average over the minutes
	// recorded, where the energy counter's readings were (cpupower.go).
	CPUPower *cpuPower `json:"cpu_power,omitempty"`
	Detail   string    `json:"detail"`
	// Live is what uses the CPU now, where nothing is recorded.
	Live *HeatNow `json:"live,omitempty"`
}

// HeatRun is one stretch of hot minutes.
type HeatRun struct {
	From    string     `json:"from"`
	To      string     `json:"to"`
	Minutes int        `json:"minutes"`
	MaxC    float64    `json:"max_c"`
	Busy    float64    `json:"busy"`
	Units   []heatUnit `json:"units"`
}

func heatReport(opts cli.Options, out io.Writer, home string, since time.Duration, hot float64, at string) error {
	now := heatNow()
	this := heatThis(opts.Config)
	on, _ := jobOn(job{Name: "heat"}, home)
	r := HeatReport{Schema: heatSchema, Device: this, Recording: map[bool]string{true: "on", false: "off"}[on], Since: now.Add(-since).Format(time.RFC3339), HotC: hot}
	from, to := now.Add(-since), now
	if at != "" {
		t, err := heatAt(at, now)
		if err != nil {
			return cli.UsageError(err.Error())
		}
		r.At = t.Format(time.RFC3339)
		from, to = t.Add(-6*time.Minute), t.Add(6*time.Minute)
	}
	samples := heatLoad(heatDir(home), from, to)
	names := heatNames(samples)
	heatSummarize(&r, samples, names)
	var energy []energyReading
	for _, s := range samples {
		if s.CPUEnergy != nil {
			energy = append(energy, *s.CPUEnergy)
		}
	}
	r.CPUPower = energyPower(energy, from, to)
	if at != "" {
		r.Around = samples
		for i := range r.Around {
			for j := range r.Around[i].Units {
				r.Around[i].Units[j].Name = names(r.Around[i].Units[j].Name)
			}
		}
	}
	switch {
	case r.Minutes == 0 && !on:
		r.Detail = "not recording: lmice heat schedule on -y notes every minute what made this machine hot; what uses the CPU now:"
		live := heatNowLinux(heatNowDefault)
		live.Device = this
		r.Live = &live
	case r.Minutes == 0:
		r.Detail = "nothing recorded in that time yet (it notes one minute at a time)"
	case r.NoSensor:
		r.Detail = fmt.Sprintf("no temperature sensor here (a virtual machine has none): %d minutes of what used the CPU, no temperature", r.Minutes)
	case len(r.Runs) == 0:
		r.Detail = fmt.Sprintf("never %.0f °C or more in %d minutes; hottest %.0f °C", hot, r.Minutes, r.MaxC)
	default:
		r.Detail = fmt.Sprintf("%d hot minute(s) in %d run(s), hottest %.0f °C", heatHotMinutes(r.Runs), len(r.Runs), r.MaxC)
	}
	if r.Minutes > 0 && !on {
		r.Detail += "; not recording now: lmice heat schedule on -y"
	}
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	textHeat(out, r)
	return nil
}

// heatAt reads HH:MM (today, or yesterday when that is still to come) or
// YYYY-MM-DDTHH:MM, in this machine's time zone.
func heatAt(v string, now time.Time) (time.Time, error) {
	if t, err := time.ParseInLocation("2006-01-02T15:04", v, now.Location()); err == nil {
		return t, nil
	}
	t, err := time.ParseInLocation("15:04", v, now.Location())
	if err != nil {
		return time.Time{}, errors.New("--at is HH:MM or YYYY-MM-DDTHH:MM")
	}
	day := time.Date(now.Year(), now.Month(), now.Day(), t.Hour(), t.Minute(), 0, 0, now.Location())
	if day.After(now) {
		day = day.AddDate(0, 0, -1)
	}
	return day, nil
}

// heatLoad reads the samples between from and to, oldest first.
func heatLoad(dir string, from, to time.Time) []heatSample {
	var out []heatSample
	for day := from.AddDate(0, 0, -1); !day.After(to.AddDate(0, 0, 1)); day = day.AddDate(0, 0, 1) {
		f, err := os.Open(filepath.Join(dir, day.Format("2006-01-02")+".jsonl"))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			var s heatSample
			if json.Unmarshal(sc.Bytes(), &s) == nil && !s.T.Before(from) && !s.T.After(to) {
				out = append(out, s)
			}
		}
		f.Close()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].T.Before(out[j].T) })
	return slices.CompactFunc(out, func(a, b heatSample) bool { return a.T.Equal(b.T) })
}

// heatNames turns a cgroup path into what a person knows: the unit's name,
// a container's name.
func heatNames(samples []heatSample) func(string) string {
	var containers map[string]string
	return func(path string) string {
		base := filepath.Base(path)
		if id, ok := strings.CutPrefix(base, "docker-"); ok {
			id = strings.TrimSuffix(id, ".scope")
			if containers == nil {
				containers = heatContainers()
			}
			if name := containers[id]; name != "" {
				return "container " + name
			}
			if len(id) > 12 {
				id = id[:12]
			}
			return "container " + id
		}
		return heatScopeName(base)
	}
}

// heatScopeName shortens the scopes systemd names by a random id: a tmux
// session, a terminal tab, a login (SSH or the desktop's).
func heatScopeName(base string) string {
	for prefix, say := range map[string]string{"tmux-spawn-": "tmux ", "vte-spawn-": "terminal "} {
		if id, ok := strings.CutPrefix(base, prefix); ok {
			return say + strings.TrimSuffix(id, ".scope")[:min(8, len(strings.TrimSuffix(id, ".scope")))]
		}
	}
	if n, ok := strings.CutPrefix(base, "session-"); ok {
		return "login session " + strings.TrimSuffix(n, ".scope")
	}
	return base
}

func heatSummarize(r *HeatReport, samples []heatSample, names func(string) string) {
	var temps []float64
	hotUse := map[string]*heatAcc{}
	hotMinutes := 0
	var run *HeatRun
	runUse := map[string]*heatAcc{}
	closeRun := func() {
		if run == nil {
			return
		}
		run.Busy = round3(run.Busy / float64(run.Minutes))
		run.Units = heatRank(runUse, run.Minutes, names)
		r.Runs = append(r.Runs, *run)
		run, runUse = nil, map[string]*heatAcc{}
	}
	var prev time.Time
	for _, s := range samples {
		r.Minutes++
		if len(s.Fans) > 0 {
			r.Fans = true
		}
		if s.TempC > 0 {
			temps = append(temps, s.TempC)
			if s.TempC > r.MaxC {
				r.MaxC, r.MaxAt = s.TempC, s.T.Local().Format(time.RFC3339)
			}
		}
		hot := s.TempC >= r.HotC
		if !hot || (run != nil && s.T.Sub(prev) > 3*time.Minute) {
			closeRun()
		}
		if hot {
			hotMinutes++
			if run == nil {
				run = &HeatRun{From: s.T.Local().Format(time.RFC3339)}
			}
			run.To = s.T.Local().Format(time.RFC3339)
			run.Minutes++
			run.MaxC = max(run.MaxC, s.TempC)
			run.Busy += s.Busy
			for _, u := range s.Units {
				heatAdd(runUse, u)
				heatAdd(hotUse, u)
			}
		}
		prev = s.T
	}
	closeRun()
	r.NoSensor = r.Minutes > 0 && len(temps) == 0
	if r.Runs == nil {
		r.Runs = []HeatRun{}
	}
	r.HotUnits = heatRank(hotUse, hotMinutes, names)
	if r.HotUnits == nil {
		r.HotUnits = []heatUnit{}
	}
	if len(samples) > 0 {
		r.First = samples[0].T.Local().Format(time.RFC3339)
	}
	if len(temps) > 0 {
		sort.Float64s(temps)
		r.MedianC = temps[len(temps)/2]
		r.P90C = temps[min(len(temps)-1, len(temps)*9/10)]
	}
}

// heatAcc is one unit's CPU summed over minutes and the programs seen in it.
type heatAcc struct {
	cpu   float64
	procs map[string]int
}

func heatAdd(use map[string]*heatAcc, u heatUnit) {
	a := use[u.Name]
	if a == nil {
		a = &heatAcc{procs: map[string]int{}}
		use[u.Name] = a
	}
	a.cpu += u.CPU
	// The first named counts most: it was the most numerous that minute.
	for i, p := range u.Procs {
		a.procs[p] += len(u.Procs) - i
	}
}

// heatRank averages each unit's share over the minutes, the most first,
// five of them, units of the same name (a container across restarts)
// together, each with the programs seen in it most often.
func heatRank(use map[string]*heatAcc, minutes int, names func(string) string) []heatUnit {
	if minutes == 0 {
		return nil
	}
	merged := map[string]*heatAcc{}
	for path, a := range use {
		m := merged[names(path)]
		if m == nil {
			m = &heatAcc{procs: map[string]int{}}
			merged[names(path)] = m
		}
		m.cpu += a.cpu
		for p, n := range a.procs {
			m.procs[p] += n
		}
	}
	var out []heatUnit
	for name, m := range merged {
		if avg := m.cpu / float64(minutes); avg >= 0.01 {
			out = append(out, heatUnit{Name: name, CPU: round3(avg), Procs: heatTopNames(m.procs, 3)})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CPU != out[j].CPU {
			return out[i].CPU > out[j].CPU
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > 5 {
		out = out[:5]
	}
	return out
}

func heatHotMinutes(runs []HeatRun) int {
	n := 0
	for _, r := range runs {
		n += r.Minutes
	}
	return n
}

func heatUnitsText(units []heatUnit) string {
	if len(units) == 0 {
		return "nothing over 1%"
	}
	var parts []string
	for _, u := range units {
		name := u.Name
		if len(u.Procs) > 0 {
			name += " (" + strings.Join(u.Procs, ", ") + ")"
		}
		parts = append(parts, fmt.Sprintf("%s %.0f%%", name, u.CPU*100))
	}
	return strings.Join(parts, ", ")
}

func heatClock(rfc string) string {
	t, err := time.Parse(time.RFC3339, rfc)
	if err != nil {
		return rfc
	}
	return t.Local().Format("Jan 2 15:04")
}

func heatTime(rfc string) string {
	t, err := time.Parse(time.RFC3339, rfc)
	if err != nil {
		return rfc
	}
	return t.Local().Format("15:04")
}

func textHeat(out io.Writer, r HeatReport) {
	fmt.Fprintf(out, "%s: %s (recording %s)\n", r.Device, r.Detail, r.Recording)
	if r.Live != nil {
		fmt.Fprint(out, "  ")
		textHeatNow(out, *r.Live)
	}
	if r.Minutes == 0 {
		return
	}
	if r.At != "" {
		fmt.Fprintf(out, "  around %s (the CPU's share each unit used, of the whole machine):\n", heatClock(r.At))
		for _, s := range r.Around {
			temp := "   - "
			if s.TempC > 0 {
				temp = fmt.Sprintf("%3.0f °C", s.TempC)
			}
			fmt.Fprintf(out, "    %s  %s  CPU %3.0f%%  %s\n", s.T.Local().Format("15:04"), temp, s.Busy*100, heatUnitsText(s.Units))
		}
		return
	}
	fans := "no fan sensor (the firmware follows the CPU's temperature)"
	if r.Fans {
		fans = "fans recorded"
	}
	if r.NoSensor {
		fmt.Fprintf(out, "  %d minutes since %s: no CPU temperature read; %s\n", r.Minutes, heatClock(r.First), fans)
	} else {
		fmt.Fprintf(out, "  %d minutes since %s: CPU median %.0f °C, 90%% of minutes at or under %.0f °C, hottest %.0f °C at %s; %s\n", r.Minutes, heatClock(r.First), r.MedianC, r.P90C, r.MaxC, heatClock(r.MaxAt), fans)
	}
	if p := r.CPUPower; p != nil {
		fmt.Fprintf(out, "  the CPU package drew %s W on average over %s h measured (its energy counter, read every 15 minutes), %s W in its quietest quarter-hour\n", watts(p.Watts), watts(p.Hours), watts(p.LowWatts))
	}
	if len(r.Runs) == 0 {
		return
	}
	fmt.Fprintf(out, "  hot (%.0f °C or more), the CPU's share each unit used, of the whole machine:\n", r.HotC)
	runs := r.Runs
	if len(runs) > 12 {
		fmt.Fprintf(out, "    (the last 12 of %d runs; -o json has them all)\n", len(runs))
		runs = runs[len(runs)-12:]
	}
	for _, run := range runs {
		fmt.Fprintf(out, "    %s-%s  %d min, up to %.0f °C, CPU %.0f%%: %s\n", heatClock(run.From), heatTime(run.To), run.Minutes, run.MaxC, run.Busy*100, heatUnitsText(run.Units))
	}
	fmt.Fprintf(out, "  what used the CPU in all hot minutes: %s\n", heatUnitsText(r.HotUnits))
	fmt.Fprintln(out, "  (lmice heat --at HH:MM: the minutes around a moment it was loud)")
}
