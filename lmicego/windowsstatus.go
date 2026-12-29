// lmice windows on lmice.exe: this Windows PC at a glance, in the Linux
// lmice's report (linuxmice.windows.v1, windowsfleet.go, read there through
// WSL or a PC's SSH), with what lmice.exe adds: the
// version as Settings names it, and Windows Update's own answer, the updates
// waiting (each with its KB, its kind and whether it is downloaded) and the
// last one installed. Read only.
package main

import (
	_ "embed"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

//go:embed windows-status.ps1
var windowsStatusScript string

const windowsStatusSchema = "linuxmice.windows.v1"

// WindowsGPU is one NVIDIA GPU, as nvidia-smi answers.
type WindowsGPU struct {
	Name          string   `json:"name"`
	Driver        string   `json:"driver"`
	TemperatureC  *int     `json:"temperature_c"`
	Watts         *float64 `json:"watts"`
	PowerState    string   `json:"power_state"`
	BusyPercent   *int     `json:"busy_percent"`
	MemoryUsedMB  *int64   `json:"memory_used_mb"`
	MemoryTotalMB *int64   `json:"memory_total_mb"`
}

// WindowsStartup is one entry of Task Manager's Startup apps: a Run key's
// value (run), a file in a Startup folder (folder) or a packaged app's
// startup task (package), and whether it starts (Task Manager's Enabled).
type WindowsStartup struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Kind    string `json:"kind"`
}

// WindowsUpdate is one update Windows Update has waiting.
type WindowsUpdate struct {
	Title string `json:"title"`
	KB    string `json:"kb"`
	// Kinds are its categories (Security Updates, Definition Updates,
	// Drivers, Windows 11 ...).
	Kinds      []string `json:"kinds"`
	Downloaded bool     `json:"downloaded"`
	// Severity is Microsoft's rating of a security update (Critical,
	// Important ...), "" for others.
	Severity string `json:"severity"`
}

// WindowsStatus is lmice windows' answer: the Linux lmice's fields, then
// lmice.exe's own.
type WindowsStatus struct {
	SchemaVersion      string   `json:"schema_version"`
	Device             string   `json:"device"`
	Windows            string   `json:"windows"`
	Build              string   `json:"build"`
	Machine            string   `json:"machine"`
	UptimeHours        *int64   `json:"uptime_hours"`
	RestartPending     bool     `json:"restart_pending"`
	DefenderOn         *bool    `json:"defender_on"`
	DefenderSigAgeDays *int64   `json:"defender_signature_age_days"`
	FirewallOff        []string `json:"firewall_off"`
	DiskCBytes         *int64   `json:"disk_c_bytes"`
	DiskCFreeBytes     *int64   `json:"disk_c_free_bytes"`
	MemoryBytes        *int64   `json:"memory_bytes"`
	MemoryFreeBytes    *int64   `json:"memory_free_bytes"`
	WSL                bool     `json:"wsl"`
	WSLMemoryBytes     *int64   `json:"wsl_memory_bytes"`
	CPULoadPercent     *int     `json:"cpu_load_percent"`
	BatteryPercent     *int     `json:"battery_percent"`
	OnPower            *bool    `json:"on_power"`
	Heaviest           [][2]any `json:"heaviest"`
	// StartupPrograms are the ones that start at sign-in (the Linux
	// lmice's field); Startup every entry, turned off ones too.
	StartupPrograms []string         `json:"startup_programs"`
	Startup         []WindowsStartup `json:"startup"`
	Tasks           [][2]string      `json:"tasks"`
	FastStartup     *bool            `json:"fast_startup"`
	GPUs            []WindowsGPU     `json:"gpus"`
	Notes           []string         `json:"notes"`
	// lmice.exe's own: the version as Settings names it (24H2) and the
	// build with its update revision (26100.2314).
	DisplayVersion string `json:"display_version,omitempty"`
	FullBuild      string `json:"full_build,omitempty"`
	// Updates waiting, as Windows Update answered; UpdatesRead says it did
	// (UpdatesError why not); LastUpdate the newest it installed (date and
	// title).
	Updates      []WindowsUpdate `json:"updates"`
	UpdatesRead  bool            `json:"updates_read"`
	UpdatesError string          `json:"updates_error,omitempty"`
	LastUpdate   string          `json:"last_update,omitempty"`
}

// cmdWindows is `lmice windows` in the command table (main.go): its help and how it runs.
var cmdWindows = Command{
	Name:    "windows",
	About:   "A Windows PC: version, updates, security, GPU, memory, startup programs; let lmice in (ssh). On Linux it asks a PC with its own SSH (-d PC), or the Windows a WSL device runs on, in one read-only PowerShell call: version and uptime, a pending restart, Defender and the firewall, C:, memory and what WSL holds of it, the battery, the programs using the most memory, startup programs and lmice's startup tasks, and the GPU (nvidia-smi). On lmice.exe: this PC at a glance, with what Windows Update has waiting (each update with its KB, its kind and whether it is downloaded) and the last one installed; read only (no administrator)",
	Details: "`lmice windows space` says what fills C:: WSL disks, big folders, and boot loggers writing into user folders.\n\n`lmice windows run -d PC -- SCRIPT` runs the words after -- as one PowerShell script on a Windows PC (over its own SSH, as its administrator; through WSL interop as the signed-in user on a PC set up the older way): the script goes as plain text on PowerShell's standard input (never encoded), its output and its own exit code come back whole, its errors as `error:` lines, a private key in the output withheld. It is logged, as `lmice fleet exec D -- SCRIPT` is.\n\n`lmice windows ssh -d D` turns on (or tightens) a PC's own SSH server: tailnet only (the fleet file's [fleet] networks), keys only, this device's fleet key and the GUI device's; through a WSL device the person at the PC clicks Yes once. Then `lmice fleet join NAME --target USER@ADDRESS -y`. On a PC that lmice can't reach yet, run `Let LinuxMice in.cmd` from `lmice setup windows DIR`. `ssh off` locks a PC with its own SSH (every fleet key can then only ask its door to open, logged on the PC), `ssh on` unlocks it, `ssh status` says which it is.",
	Example: "lmice windows -d winpc; lmice windows space -d winpc; lmice windows run -d winpc -- Get-Service sshd; lmice windows ssh -d laptop-wsl; lmice windows ssh status -d winpc; lmice windows ssh off -d winpc",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Options: -d DEVICE (one; this device when left out), space, run -- SCRIPT, ssh [on|off|status], -n, -y, -o json, --config PATH; on lmice.exe: [-d THIS_PC] [space] -o json (this PC alone; Windows Update can take a minute to answer)\n",
	run:     runWindows,
	Systems: []string{"windows"},
}

func runWindowsStatus(opts cli.Options, out io.Writer) error {
	if !platform.NativeWindows {
		return cli.UsageError("lmice windows here is the Linux lmice's (a WSL device's Windows, or a PC by -d); lmice.exe reads the PC it runs on")
	}
	this := platform.DeviceName("")
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError(fmt.Sprintf("lmice windows on %s reads this PC (%s) alone", platform.GoOnlyName(), this))
	}
	if len(opts.Devices) == 1 && !strings.EqualFold(opts.Devices[0], this) {
		return cli.UsageError(fmt.Sprintf("lmice windows on %s reads this PC (%s) alone, not %s", platform.GoOnlyName(), this, opts.Devices[0]))
	}
	here := Machine{ID: this, Windows: true}
	if len(opts.Rest) > 0 {
		if len(opts.Rest) == 1 && opts.Rest[0] == "space" {
			argv, stdin := windowsCommandOn(here, this, windowsSpaceScript)
			r := windowsRunOn(here, this, argv, stdin, 4*time.Minute)
			if !r.Started {
				return fmt.Errorf("PowerShell could not read this PC's disk space: %v", r.Err)
			}
			if r.Code != 0 && strings.TrimSpace(r.Stdout) == "" {
				return fmt.Errorf("Windows did not answer (%s)", strings.TrimSpace(r.Stderr))
			}
			if opts.JSON {
				return cli.WriteJSON(out, struct {
					Schema string `json:"schema_version"`
					Device string `json:"device"`
					Text   string `json:"text"`
				}{"linuxmice.windows.space.v1", this, r.Stdout})
			}
			_, err := io.WriteString(out, strings.TrimRightFunc(r.Stdout, unicode.IsSpace)+"\n")
			return err
		}
		return cli.UsageError(fmt.Sprintf("lmice windows on %s reads this PC alone (and `space`), not %q", platform.GoOnlyName(), strings.Join(opts.Rest, " ")))
	}
	argv, stdin := windowsCommandOn(here, this, windowsStatusScript)
	r := windowsRunOn(here, this, argv, stdin, 4*time.Minute)
	if !r.Started {
		return fmt.Errorf("PowerShell could not read this PC: %v", r.Err)
	}
	report := parseWindowsStatus(this, r.Stdout)
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err := io.WriteString(out, windowsStatusText(report))
	return err
}

// parseWindowsStatus reads the script's KEY=VALUE lines.
func parseWindowsStatus(device, raw string) WindowsStatus {
	r := WindowsStatus{SchemaVersion: windowsStatusSchema, Device: device, FirewallOff: []string{}, Heaviest: [][2]any{}, StartupPrograms: []string{}, Startup: []WindowsStartup{}, Tasks: [][2]string{}, GPUs: []WindowsGPU{}, Notes: []string{}, Updates: []WindowsUpdate{}}
	i64 := func(s string) *int64 {
		v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		if err != nil {
			return nil
		}
		return &v
	}
	i32 := func(s string) *int {
		v, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil {
			return nil
		}
		return &v
	}
	yes := func(b bool) *bool { return &b }
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		key, value, ok := strings.Cut(strings.TrimRight(line, " "), "=")
		if !ok {
			continue
		}
		parts := strings.Split(value, "|")
		switch {
		case key == "windows" && len(parts) == 3:
			r.Windows, r.Build, r.UptimeHours = strings.TrimSpace(parts[0]), parts[1], i64(parts[2])
		case key == "machine":
			// Its maker once: HP's model already starts with HP.
			r.Machine = strings.TrimSpace(value)
			if maker, model, ok := strings.Cut(r.Machine, " "); ok && strings.HasPrefix(model, maker+" ") {
				r.Machine = model
			}
		case key == "restart_pending":
			r.RestartPending = value == "1"
		case key == "defender" && len(parts) == 2:
			r.DefenderOn, r.DefenderSigAgeDays = yes(parts[0] == "1"), i64(parts[1])
		case key == "firewall_off":
			for _, n := range strings.Split(value, ",") {
				if n != "" {
					r.FirewallOff = append(r.FirewallOff, n)
				}
			}
		case key == "disk_c" && len(parts) == 2:
			r.DiskCBytes, r.DiskCFreeBytes = i64(parts[0]), i64(parts[1])
		case key == "memory" && len(parts) == 2:
			r.MemoryBytes, r.MemoryFreeBytes = i64(parts[0]), i64(parts[1])
		case key == "wsl_memory":
			if v := i64(value); v != nil {
				sum := *v
				if r.WSLMemoryBytes != nil {
					sum += *r.WSLMemoryBytes
				}
				r.WSLMemoryBytes = &sum
			}
		case key == "cpu_load":
			r.CPULoadPercent = i32(value)
		case key == "battery" && len(parts) == 2:
			r.BatteryPercent, r.OnPower = i32(parts[0]), yes(parts[1] == "True")
		case key == "top" && len(parts) == 2:
			n := int64(0)
			if v := i64(parts[1]); v != nil {
				n = *v
			}
			r.Heaviest = append(r.Heaviest, [2]any{parts[0], n})
		case key == "startup":
			// NAME|on or off|KIND; an older script's line is the name alone,
			// of a program that starts.
			e := WindowsStartup{Name: value, Enabled: true, Kind: "run"}
			if len(parts) == 3 {
				e = WindowsStartup{Name: parts[0], Enabled: parts[1] == "on", Kind: parts[2]}
			}
			if e.Name = strings.TrimSpace(e.Name); e.Name == "" {
				continue
			}
			r.Startup = append(r.Startup, e)
			if e.Enabled {
				r.StartupPrograms = append(r.StartupPrograms, e.Name)
			}
		case key == "task" && len(parts) == 2:
			r.Tasks = append(r.Tasks, [2]string{parts[0], parts[1]})
		case key == "fast_startup":
			if v := i32(value); v != nil {
				r.FastStartup = yes(*v == 1)
			}
		case key == "gpu":
			f := strings.Split(value, ",")
			if len(f) == 8 {
				for i := range f {
					f[i] = strings.TrimSpace(f[i])
				}
				g := WindowsGPU{Name: f[0], Driver: f[1], TemperatureC: i32(f[2]), PowerState: f[4], BusyPercent: i32(f[5]), MemoryUsedMB: i64(f[6]), MemoryTotalMB: i64(f[7])}
				if w, err := strconv.ParseFloat(f[3], 64); err == nil {
					g.Watts = &w
				}
				r.GPUs = append(r.GPUs, g)
			}
		case key == "version" && len(parts) == 2:
			r.DisplayVersion, r.FullBuild = strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		case key == "update" && len(parts) == 5:
			u := WindowsUpdate{Title: parts[0], KB: parts[1], Downloaded: parts[3] == "1", Severity: parts[4], Kinds: []string{}}
			for _, k := range strings.Split(parts[2], ",") {
				if k != "" {
					u.Kinds = append(u.Kinds, k)
				}
			}
			r.Updates = append(r.Updates, u)
		case key == "update_last" && len(parts) == 2:
			r.LastUpdate = parts[0] + " " + parts[1]
		case key == "updates":
			if value == "ok" {
				r.UpdatesRead = true
			} else {
				r.UpdatesError = strings.TrimPrefix(value, "error|")
			}
		}
	}
	// The Linux lmice's notes, then the updates'.
	if r.RestartPending {
		r.Notes = append(r.Notes, "Windows waits for a restart (an update, or a file in use to replace)")
	}
	if r.DefenderOn != nil && !*r.DefenderOn {
		r.Notes = append(r.Notes, "Defender real-time protection is off")
	}
	if len(r.FirewallOff) > 0 {
		r.Notes = append(r.Notes, "Windows Firewall is off for: "+strings.Join(r.FirewallOff, ", "))
	}
	if r.DiskCBytes != nil && r.DiskCFreeBytes != nil && *r.DiskCBytes > 0 && *r.DiskCFreeBytes*10 < *r.DiskCBytes {
		r.Notes = append(r.Notes, "C: is more than 90% full")
	}
	if r.FastStartup != nil && *r.FastStartup && len(r.Tasks) > 0 {
		r.Notes = append(r.Notes, "Fast Startup is on: after Shut down, startup tasks may not run; Restart always runs them")
	}
	for _, g := range r.GPUs {
		if g.TemperatureC != nil && *g.TemperatureC >= 85 {
			r.Notes = append(r.Notes, fmt.Sprintf("%s is at %d C", g.Name, *g.TemperatureC))
		}
	}
	if security := securityUpdates(r.Updates); security > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("%d security update(s) wait (Settings, Windows Update)", security))
	}
	return r
}

// securityUpdates counts the waiting updates that are security updates.
func securityUpdates(us []WindowsUpdate) int {
	n := 0
	for _, u := range us {
		if u.Severity != "" || slices.Contains(u.Kinds, "Security Updates") {
			n++
		}
	}
	return n
}

func windowsStatusText(r WindowsStatus) string {
	var b strings.Builder
	version := r.Windows
	if r.DisplayVersion != "" {
		version += " " + r.DisplayVersion
	}
	build := r.Build
	if r.FullBuild != "" {
		build = r.FullBuild
	}
	fmt.Fprintf(&b, "%s: %s (build %s), %s\n", r.Device, version, build, r.Machine)
	if r.UptimeHours != nil {
		fmt.Fprintf(&b, "  up %d hour(s)", *r.UptimeHours)
		if r.RestartPending {
			b.WriteString(", a restart is pending")
		}
		b.WriteString("\n")
	}
	switch {
	case r.UpdatesError != "":
		fmt.Fprintf(&b, "  updates: Windows Update did not answer (%s)\n", r.UpdatesError)
	case !r.UpdatesRead:
		b.WriteString("  updates: not read\n")
	case len(r.Updates) == 0:
		b.WriteString("  updates: none waiting\n")
	default:
		fmt.Fprintf(&b, "  updates: %d waiting\n", len(r.Updates))
		for _, u := range r.Updates {
			notes := []string{}
			if u.Severity != "" {
				notes = append(notes, u.Severity)
			}
			if len(u.Kinds) > 0 {
				notes = append(notes, strings.Join(u.Kinds, ", "))
			}
			if u.Downloaded {
				notes = append(notes, "downloaded")
			}
			fmt.Fprintf(&b, "    %s (%s)\n", u.Title, strings.Join(notes, "; "))
		}
	}
	if r.LastUpdate != "" {
		fmt.Fprintf(&b, "  last installed: %s\n", r.LastUpdate)
	}
	if r.DefenderOn != nil {
		state := "on"
		if !*r.DefenderOn {
			state = "OFF"
		}
		age := ""
		if r.DefenderSigAgeDays != nil {
			age = fmt.Sprintf(", signatures %d day(s) old", *r.DefenderSigAgeDays)
		}
		fmt.Fprintf(&b, "  Defender: real-time %s%s\n", state, age)
	}
	// As Task Manager's Startup apps: what starts, then what is turned off;
	// a packaged app's startup task marked (app).
	on, off := []string{}, []string{}
	for _, e := range r.Startup {
		name := e.Name
		if e.Kind == "package" {
			name += " (app)"
		}
		if e.Enabled {
			on = append(on, name)
		} else {
			off = append(off, name)
		}
	}
	if len(r.Startup) == 0 {
		on = r.StartupPrograms
	}
	if len(on) > 0 {
		fmt.Fprintf(&b, "  starts at sign-in: %s\n", strings.Join(on, ", "))
	}
	if len(off) > 0 {
		fmt.Fprintf(&b, "  turned off at sign-in (Task Manager, Startup apps): %s\n", strings.Join(off, ", "))
	}
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "  ! %s\n", n)
	}
	return b.String()
}
