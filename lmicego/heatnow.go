package main

// lmice heat for any device and the fleet: what uses the CPU
// right now, with no record needed (`--now [SECONDS]`), another device's own
// record (`-d D`), and one line per device (`--fleet`). The same answer
// everywhere:
//   - Linux: the recorder's own reading (cgroup v2's cpu.stat per unit and
//     container, /proc/stat, hwmon), twice; another Linux device answers
//     with its own lmice-go (`lmice-go probe heat-now N`).
//   - macOS: ps twice (heat-mac.sh), each process's CPU time, grouped by the
//     .app it belongs to; no temperature (macOS gives it to no reader without
//     root).
//   - Windows: Get-Process twice (heat-windows.ps1), a program's processes
//     added up; a temperature only where an ACPI thermal zone answers.
// Read-only everywhere; the fleet in parallel, each device within its own
// time limit, held devices skipped with their reason.

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed heat-mac.sh
var heatMacProbe string

//go:embed heat-windows.ps1
var heatWindowsProbe string

const heatNowSchema = "linuxmice.heat.now.v1"

// heatNowDefault is how long --now watches when no number is given.
const heatNowDefault = 5

// heatLinuxHere: this machine reads itself with the recorder's own Go
// reading (a variable, so a test on Linux can take another system's path).
var heatLinuxHere = runtime.GOOS == "linux"

// heatSleep waits between the two readings; tests change the machine then.
var heatSleep = time.Sleep

// heatScript runs a script on a machine (scriptOn); tests answer for it.
var heatScript = scriptOn

// heatMachines is the fleet as lmice knows it; tests give their own.
var heatMachines = loadMachinesFrom

// HeatNow is what used the CPU on one device over a few seconds.
type HeatNow struct {
	Schema string `json:"schema"`
	Device string `json:"device"`
	// Status: ok, held, offline, refused, server (not read: --fleet reads
	// devices), error (it did not answer, or could not read itself).
	Status  string  `json:"status"`
	OS      string  `json:"os,omitempty"`
	Seconds float64 `json:"seconds,omitempty"`
	CPUs    int     `json:"cpus,omitempty"`
	// Busy is the share of all CPUs busy over the seconds, 0 to 1.
	Busy float64 `json:"busy"`
	// TempC is the hottest CPU sensor, °C; 0 with Temp saying why none.
	TempC float64 `json:"temp_c"`
	Temp  string  `json:"temp,omitempty"`
	// By is what a user is: unit (systemd units and containers), app (a
	// Mac's apps and programs) or program (a Windows PC's).
	By     string     `json:"by,omitempty"`
	Users  []heatUnit `json:"users"`
	Detail string     `json:"detail,omitempty"`
}

// HeatFleet is --fleet's answer, one entry per device.
type HeatFleet struct {
	Schema  string    `json:"schema"`
	Seconds int       `json:"seconds"`
	Devices []HeatNow `json:"devices"`
}

// heatNowLinux reads this Linux machine twice, secs apart: the CPU each unit
// and container used, how busy, the hottest CPU sensor.
func heatNowLinux(secs int) HeatNow {
	r := HeatNow{Schema: heatNowSchema, Status: "ok", OS: "linux", By: "unit", Users: []heatUnit{}}
	a, _, _, err := heatReadNow()
	if err != nil {
		return heatFailed(r, err.Error())
	}
	t0 := heatNow()
	heatSleep(time.Duration(secs) * time.Second)
	b, temp, _, err := heatReadNow()
	if err != nil {
		return heatFailed(r, err.Error())
	}
	gap := heatNow().Sub(t0)
	r.Seconds, r.CPUs = round3(gap.Seconds()), b.CPUs
	if b.Total > a.Total && b.Busy >= a.Busy {
		r.Busy = round3(float64(b.Busy-a.Busy) / float64(b.Total-a.Total))
	}
	units := heatShares(a, b, gap)
	heatProcs(units)
	names := heatNames(nil)
	for i := range units {
		units[i].Name = names(units[i].Name)
	}
	if units != nil {
		r.Users = units
	}
	r.TempC = temp
	if temp > 0 {
		r.Temp = "the CPU sensor"
	} else {
		r.Temp = "no CPU sensor readable here (hwmon, thermal zones)"
	}
	return r
}

func heatFailed(r HeatNow, detail string) HeatNow {
	r.Status, r.Detail = "error", detail
	return r
}

// heatNowOn is one machine's answer, from wherever it is.
func heatNowOn(m Machine, this string, secs int) HeatNow {
	r := HeatNow{Schema: heatNowSchema, Device: m.ID, Status: "ok", Users: []heatUnit{}}
	switch {
	case m.Refused != "":
		r.Status, r.Detail = "refused", m.Refused
		return r
	case m.ID == this && heatLinuxHere && !m.Windows:
		r = heatNowLinux(secs)
		r.Device = m.ID
		return r
	case m.ID != this && m.Kind != "server" && m.leftAlone() != "":
		r.Status, r.Detail = "offline", m.leftAlone()
		if strings.Contains(m.leftAlone(), " is held ") {
			r.Status = "held"
		}
		return r
	}
	timeout := time.Duration(secs)*time.Second + 45*time.Second
	var answer string
	var err error
	if m.Windows {
		answer, _, err = heatScript(m, this, "", fmt.Sprintf("$seconds = %d\n", secs)+heatWindowsProbe, timeout)
	} else {
		answer, _, err = heatScript(m, this, heatShellScript(fmt.Sprintf("probe heat-now %d", secs), secs), "", timeout)
	}
	if err != nil {
		return heatFailed(r, err.Error())
	}
	return heatParseNow(m.ID, answer, secs)
}

// heatShellScript is what a Linux or macOS machine runs: on a Mac the ps
// reading, elsewhere its own lmice-go with args (fixed words and numbers
// lmice checked; nothing from outside reaches it).
func heatShellScript(args string, secs int) string {
	return `case "$(uname -s)" in
Darwin)
secs=` + strconv.Itoa(secs) + `
` + heatMacProbe + `;;
*)
g="$HOME/.local/bin/lmice-go"
[ -x "$g" ] || g=$(command -v lmice-go 2>/dev/null) || { echo "error=no lmice-go on this machine (lmice tools roll lmice)"; exit 0; }
"$g" ` + args + ` 2>&1
;;
esac`
}

// heatParseNow reads a machine's answer: lmice-go's JSON from a Linux
// machine, the ps or Get-Process readings from a Mac or a Windows PC.
func heatParseNow(device, answer string, secs int) HeatNow {
	r := HeatNow{Schema: heatNowSchema, Device: device, Status: "ok", Users: []heatUnit{}}
	if j := heatJSON(answer); j != "" {
		var probe struct {
			HeatNow
			Error *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.NewDecoder(strings.NewReader(j)).Decode(&probe); err != nil {
			return heatFailed(r, "its answer is not lmice heat's: "+err.Error())
		}
		if probe.Error != nil {
			return heatFailed(r, heatOlder(probe.Error.Message))
		}
		probe.HeatNow.Device = device
		if probe.HeatNow.Users == nil {
			probe.HeatNow.Users = []heatUnit{}
		}
		return probe.HeatNow
	}
	facts := map[string]string{}
	var before, after []string
	var into *[]string
	for _, line := range strings.Split(strings.ReplaceAll(answer, "\r\n", "\n"), "\n") {
		switch {
		case line == "--a":
			into = &before
		case line == "--b":
			into = &after
		case into != nil && !strings.Contains(line, "=") || into != nil && strings.Contains(line, "|"):
			*into = append(*into, line)
		default:
			if k, v, ok := strings.Cut(line, "="); ok {
				facts[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	if e := facts["error"]; e != "" {
		return heatFailed(r, e)
	}
	if before == nil || after == nil {
		return heatFailed(r, heatOlder(firstLine(answer)))
	}
	r.CPUs, _ = strconv.Atoi(facts["cpus"])
	if r.CPUs < 1 {
		r.CPUs = 1
	}
	r.Seconds = float64(secs)
	if e, err := strconv.ParseFloat(facts["elapsed"], 64); err == nil && e > 0 {
		r.Seconds = round3(e)
	}
	var used map[string]float64
	var procs map[string]map[string]int
	if facts["os"] == "darwin" {
		r.OS, r.By = "darwin", "app"
		used, procs = heatPsDelta(before, after, heatMacLine, heatMacGroup)
	} else {
		r.OS, r.By = "windows", "program"
		used, procs = heatPsDelta(before, after, heatWindowsLine, func(name string) (string, string) { return name, "" })
		delete(used, "Idle")
	}
	whole := r.Seconds * float64(r.CPUs)
	var total float64
	for name, sec := range used {
		total += sec
		if share := sec / whole; share >= 0.01 {
			r.Users = append(r.Users, heatUnit{Name: name, CPU: round3(min(share, 1)), Procs: heatTopNames(procs[name], 3)})
		}
	}
	r.Busy = round3(min(total/whole, 1))
	sort.Slice(r.Users, func(i, j int) bool {
		if r.Users[i].CPU != r.Users[j].CPU {
			return r.Users[i].CPU > r.Users[j].CPU
		}
		return r.Users[i].Name < r.Users[j].Name
	})
	if len(r.Users) > heatTop {
		r.Users = r.Users[:heatTop]
	}
	switch {
	case facts["temp-acpi"] != "":
		// Tenths of a kelvin.
		if v, err := strconv.ParseFloat(facts["temp-acpi"], 64); err == nil {
			r.TempC, r.Temp = float64(int64((v/10-273.15)*10+0.5))/10, "the ACPI thermal zone, the firmware's, not always the CPU's"
		}
	case facts["temp-none"] != "":
		r.Temp = facts["temp-none"]
	}
	return r
}

// heatJSON is the JSON object in an answer (lmice-go's), from the first
// line that starts one ("" when none does): a warning on stderr may come
// before it, and the decoder reads only the object.
func heatJSON(answer string) string {
	t := strings.TrimSpace(answer)
	if strings.HasPrefix(t, "{") {
		return t
	}
	if i := strings.Index(t, "\n{"); i >= 0 {
		return t[i+1:]
	}
	return ""
}

// heatOlder says what a machine's answer means when it is not a reading: an
// lmice-go from before --now says it does not know the probe.
func heatOlder(msg string) string {
	if strings.Contains(msg, "usage: lmice-go probe") {
		return "its lmice-go is older than lmice heat --now (lmice tools roll lmice)"
	}
	if msg == "" {
		return "it answered nothing"
	}
	return msg
}

// heatPsDelta is the CPU seconds each group used between two readings, by
// process id; a process that started in between counts whole. procs counts
// the programs seen in each group.
func heatPsDelta(before, after []string, parse func(string) (string, float64, string, bool), group func(string) (string, string)) (map[string]float64, map[string]map[string]int) {
	type seen struct {
		cpu  float64
		name string
	}
	first := map[string]seen{}
	for _, line := range before {
		if pid, cpu, name, ok := parse(line); ok {
			first[pid] = seen{cpu, name}
		}
	}
	used := map[string]float64{}
	procs := map[string]map[string]int{}
	for _, line := range after {
		pid, cpu, name, ok := parse(line)
		if !ok {
			continue
		}
		d := cpu
		if was, ok := first[pid]; ok && was.name == name {
			d = cpu - was.cpu
		}
		if d <= 0 {
			continue
		}
		g, prog := group(name)
		used[g] += d
		if prog != "" && prog != g {
			if procs[g] == nil {
				procs[g] = map[string]int{}
			}
			procs[g][prog]++
		}
	}
	return used, procs
}

// heatMacLine reads `  PID  TIME  COMMAND` from macOS's ps (TIME is
// [[DD-]HH:]MM:SS.cc).
func heatMacLine(line string) (string, float64, string, bool) {
	f := strings.Fields(line)
	if len(f) < 3 {
		return "", 0, "", false
	}
	sec, ok := heatPsTime(f[1])
	if !ok {
		return "", 0, "", false
	}
	// The command keeps its spaces: it is what follows the time.
	rest := strings.TrimSpace(line)
	rest = strings.TrimSpace(strings.TrimPrefix(rest, f[0]))
	rest = strings.TrimSpace(strings.TrimPrefix(rest, f[1]))
	return f[0], sec, rest, true
}

// heatPsTime reads ps's CPU time.
func heatPsTime(v string) (float64, bool) {
	days := 0.0
	if d, rest, ok := strings.Cut(v, "-"); ok {
		n, err := strconv.Atoi(d)
		if err != nil {
			return 0, false
		}
		days, v = float64(n), rest
	}
	parts := strings.Split(v, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, false
	}
	total := 0.0
	for _, p := range parts {
		n, err := strconv.ParseFloat(p, 64)
		if err != nil || n < 0 {
			return 0, false
		}
		total = total*60 + n
	}
	return days*86400 + total, true
}

// heatMacGroup is the app a program belongs to (the outermost .app in its
// path: a browser's helpers count for the browser) and the program's own
// name; a program outside any app is its own group.
func heatMacGroup(path string) (string, string) {
	prog := filepath.Base(path)
	if i := strings.Index(path, ".app/"); i >= 0 {
		return filepath.Base(path[:i]), prog
	}
	return prog, ""
}

// heatWindowsLine reads `PID|CPU|NAME` from heat-windows.ps1.
func heatWindowsLine(line string) (string, float64, string, bool) {
	parts := strings.SplitN(strings.TrimSpace(line), "|", 3)
	if len(parts) != 3 || parts[2] == "" {
		return "", 0, "", false
	}
	cpu, err := strconv.ParseFloat(parts[1], 64)
	if err != nil {
		return "", 0, "", false
	}
	return parts[0], cpu, parts[2], true
}

// --- the commands ----------------------------------------------------------------

// heatNowArg reads --now's optional seconds (1 to 60).
func heatNowArg(rest []string, i int) (int, int, error) {
	if i+1 < len(rest) {
		if n, err := strconv.Atoi(rest[i+1]); err == nil {
			if n < 1 || n > 60 {
				return 0, i, errors.New("--now watches 1 to 60 seconds")
			}
			return n, i + 1, nil
		}
	}
	return heatNowDefault, i, nil
}

// heatTargets are the machines -d names (this device when none) or the
// fleet's.
func heatTargets(opts cli.Options) (string, []Machine, error) {
	this, machines, err := heatMachines(opts.Config)
	if err != nil {
		return "", nil, err
	}
	targets, err := machinesFor(this, machines, opts)
	return this, targets, err
}

// runHeatNow is --now on one device, or several (--fleet, or -d more than
// once) in parallel.
func runHeatNow(opts cli.Options, out io.Writer, secs int) error {
	this, targets, err := heatTargets(opts)
	if err != nil {
		return err
	}
	if !opts.Fleet && len(targets) == 1 {
		r := heatNowOn(targets[0], this, secs)
		if opts.JSON {
			return cli.WriteJSON(out, r)
		}
		textHeatNow(out, r)
		if r.Status != "ok" {
			return fmt.Errorf("%s: %s", r.Device, r.Detail)
		}
		return nil
	}
	f := HeatFleet{Schema: heatNowSchema, Seconds: secs, Devices: make([]HeatNow, len(targets))}
	var wg sync.WaitGroup
	for i, m := range targets {
		if opts.Fleet && m.Kind == "server" {
			f.Devices[i] = HeatNow{Schema: heatNowSchema, Device: m.ID, Status: "server", Users: []heatUnit{}, Detail: "not read with the fleet; lmice heat --now -d " + m.ID + " reads it where lmice-go runs there"}
			continue
		}
		wg.Add(1)
		go func(i int, m Machine) {
			defer wg.Done()
			f.Devices[i] = heatNowOn(m, this, secs)
		}(i, m)
	}
	wg.Wait()
	if opts.JSON {
		return cli.WriteJSON(out, f)
	}
	for _, r := range f.Devices {
		textHeatNow(out, r)
	}
	return nil
}

// heatReportOn is another device's own record (-d D), read by its lmice-go;
// with no record there (its timer off, or a Mac or a Windows PC, which keep
// none) the answer says how to start one and adds what uses the CPU now.
func heatReportOn(opts cli.Options, out io.Writer, since time.Duration, hot float64, at string) error {
	this, targets, err := heatTargets(opts)
	if err != nil {
		return err
	}
	m := targets[0]
	switch {
	case m.Refused != "":
		return errors.New(m.Refused)
	case m.ID != this && m.Kind != "server" && m.leftAlone() != "":
		return fmt.Errorf("%s: %s", m.ID, m.leftAlone())
	}
	r := HeatReport{Schema: heatSchema, Device: m.ID, Recording: "none", Runs: []HeatRun{}, HotUnits: []heatUnit{}, HotC: hot}
	if !m.Windows {
		args := fmt.Sprintf("heat --since %dh --hot %s -o json", int(since.Hours()), strconv.FormatFloat(hot, 'f', -1, 64))
		if at != "" {
			// heatAt took it: HH:MM or YYYY-MM-DDTHH:MM, digits only.
			args += " --at " + at
		}
		answer, _, err := heatScript(m, this, heatShellScript(args, heatNowDefault), "", 2*time.Minute)
		if err != nil {
			return err
		}
		if j := heatJSON(answer); j != "" {
			var got struct {
				HeatReport
				Error *struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.NewDecoder(strings.NewReader(j)).Decode(&got); err != nil {
				return fmt.Errorf("%s: its answer is not lmice heat's: %v", m.ID, err)
			}
			if got.Error != nil {
				return fmt.Errorf("%s: %s", m.ID, got.Error.Message)
			}
			r = got.HeatReport
			r.Device = m.ID
		} else if live := heatParseNow(m.ID, answer, heatNowDefault); live.Status == "ok" {
			// A Mac answered with its reading: it keeps no record.
			r.Live = &live
		} else {
			return fmt.Errorf("%s: %s", m.ID, live.Detail)
		}
	}
	switch {
	case r.Recording == "on":
	case r.Recording == "off" && r.Minutes > 0:
		// Its own words name its own command; from here it takes -d.
		r.Detail = strings.Replace(r.Detail, "lmice heat schedule on -y", "lmice heat schedule on -d "+m.ID+" -y", 1)
	case r.Recording == "off":
		r.Detail = fmt.Sprintf("not recording: lmice heat schedule on -d %s -y notes every minute what made it hot; what uses the CPU now:", m.ID)
		// Its own lmice-go may have read what uses the CPU now already.
		if r.Live != nil {
			r.Live.Device = m.ID
		}
	default:
		r.Detail = "this system keeps no heat record (the minute job runs on Linux); what uses the CPU now:"
	}
	if r.Recording != "on" && r.Minutes == 0 && r.Live == nil {
		live := heatNowOn(m, this, heatNowDefault)
		r.Live = &live
	}
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	textHeat(out, r)
	return nil
}

// textHeatNow is one device in one line: how busy, how hot, and the
// busiest users.
func textHeatNow(out io.Writer, r HeatNow) {
	if r.Status != "ok" {
		fmt.Fprintf(out, "%s: %s: %s\n", r.Device, r.Status, r.Detail)
		return
	}
	temp := "temperature not readable: " + r.Temp
	if r.TempC > 0 {
		temp = fmt.Sprintf("%.0f °C (%s)", r.TempC, r.Temp)
	}
	fmt.Fprintf(out, "%s: CPU %.0f%% busy over %.0f s, %s; by %s: %s\n", r.Device, r.Busy*100, r.Seconds, temp, r.By, heatUnitsText(r.Users))
}
