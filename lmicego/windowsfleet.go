// lmice windows on Linux (ADR 0072, ADR 0083): a Windows PC by -d, asked
// over its own OpenSSH server, or the Windows a WSL device runs on, asked
// from inside WSL through its interop, in one read-only PowerShell call:
// version, uptime, a pending restart, Defender, the firewall, C:, memory
// and what WSL takes of it, the battery, the heaviest programs, startup
// programs and LinuxMice's own startup tasks; the GPU with the driver's own
// nvidia-smi (on a WSL device the one Windows' driver hands to WSL).
// `space` says what fills C:, `run` runs a PowerShell script there and
// brings its output and exit code back, `ssh` lets lmice in (windowsdoor.go).
// The report is the one the Rust lmice's windows.rs gave
// (linuxmice.windows.v1); lmice.exe reads its own PC (windowsstatus.go).
package main

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// windowsWSLStatusScript is the read: the same on a PC and through WSL.
//
//go:embed windows-wsl-status.ps1
var windowsWSLStatusScript string

// windowsSpaceScript says what fills C:: free space, WSL disks, the usual
// big folders, and boot loggers (trace sessions that start at every boot)
// writing into a user's folder, which can fill a disk unseen.
//
//go:embed windows-space.ps1
var windowsSpaceScript string

// windowsGPUScript is the GPU on a PC: the driver's own nvidia-smi.
const windowsGPUScript = `$smi = Get-Command nvidia-smi -ErrorAction SilentlyContinue
if ($smi) { & $smi.Source --query-gpu=name,driver_version,temperature.gpu,power.draw,pstate,utilization.gpu,memory.used,memory.total --format=csv,noheader,nounits 2>$null | ForEach-Object { "gpu=$_" } }
`

// windowsWinFn finds Windows' PowerShell from inside WSL and puts WSL's
// interop back where another distribution's systemd dropped it (lmice-root
// does, where it is installed; ADR 0108): win reads a script on its stdin.
const windowsWinFn = `pw=powershell.exe; command -v "$pw" >/dev/null 2>&1 || pw=/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe
b=/proc/sys/fs/binfmt_misc
if [ -d "$b" ] && [ ! -e "$b/WSLInterop" ] && [ ! -e "$b/WSLInterop-late" ]; then
  # Another WSL distribution's systemd can drop this when it stops; put
  # back by lmice-root where it is installed (ADR 0108).
  if [ -x /usr/libexec/linuxmice/lmice-root ]; then sudo -n /usr/libexec/linuxmice/lmice-root wsl-interop >/dev/null 2>&1
  else sudo -n sh -c "echo ':WSLInterop:M::MZ::/init:PF' > $b/register" 2>/dev/null; fi
fi
if [ -z "${WSL_INTEROP:-}" ]; then
  for s in $(ls -t /run/WSL/*_interop 2>/dev/null); do export WSL_INTEROP="$s"; break; done
fi
win() { timeout 45 "$pw" -NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text -Command - 2>/dev/null | tr -d '\r'; }
`

// windowsWinInput is a script as a quoted here-document for win (or "$pw"
// with the same arguments): byte for byte what a PC gets on its stdin. The
// shell expands nothing inside.
func windowsWinInput(script string) string {
	return "<<'" + wslScriptEnd + "'\n" + powershellStdin(powershellPrelude+script) + wslScriptEnd + "\n"
}

// windowsStatusShell reads the Windows a WSL device runs on.
func windowsStatusShell() string {
	return `export LC_ALL=C
grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null || { echo "error=not WSL: lmice windows reads the Windows a WSL device runs on"; exit 3; }
` + windowsWinFn + "out=$(win " + windowsWinInput(windowsWSLStatusScript) + `)
[ -n "$out" ] || { echo "error=Windows did not answer (WSL interop is off or no Windows session is running WSL)"; exit 4; }
printf '%s\n' "$out"
smi=/usr/lib/wsl/lib/nvidia-smi
[ -x "$smi" ] && "$smi" --query-gpu=name,driver_version,temperature.gpu,power.draw,pstate,utilization.gpu,memory.used,memory.total --format=csv,noheader,nounits 2>/dev/null | sed 's/^/gpu=/'
true
`
}

// windowsRunWrapper is lmice windows run's script around the person's. No
// progress records (they arrive as CLIXML on a redirected stream); the
// script's own exit code is passed back. Errors become plain `error:`
// lines (PowerShell would otherwise send them as CLIXML) and make the run
// fail. $failed is a [ref]: on a PC the script runs inside powershellStdin's
// & { }, where $script:failed was another variable than the $failed read
// at the end, so an error line still exited 0.
func windowsRunWrapper(script string) string {
	return "$ProgressPreference = 'SilentlyContinue'\n$failed = [ref]$false\n& {\n" + script + "\n} 2>&1 | ForEach-Object { if ($_ -is [System.Management.Automation.ErrorRecord]) { $failed.Value = $true; 'error: ' + $_.ToString() } else { $_ } } | Out-String -Stream -Width 220\nif ($LASTEXITCODE) { exit $LASTEXITCODE }\nif ($failed.Value) { exit 1 }"
}

// windowsRunShell runs a wrapped script on the Windows a WSL device runs
// on: on its stdin through WSL's interop, with its exit code and its error
// output.
func windowsRunShell(wrapped string) string {
	return "grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null || { echo 'error=not WSL: lmice windows run needs a WSL device' >&2; exit 3; }\n" + windowsWinFn + "out=$(\"$pw\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text -Command - 2>&1 " + windowsWinInput(wrapped) + "); code=$?\nprintf '%s\\n' \"$out\" | tr -d '\\r'\nexit $code\n"
}

const windowsFleetSchema = "linuxmice.windows.v1"

// WindowsGPUFleet is one NVIDIA GPU as the Linux report gives it.
type WindowsGPUFleet struct {
	Name         string   `json:"name"`
	Driver       string   `json:"driver"`
	TemperatureC *uint64  `json:"temperature_c"`
	Watts        *decimal `json:"watts"`
	// PowerState: P0 is full power, P8 idle.
	PowerState    string  `json:"power_state"`
	BusyPercent   *uint64 `json:"busy_percent"`
	MemoryUsedMB  *uint64 `json:"memory_used_mb"`
	MemoryTotalMB *uint64 `json:"memory_total_mb"`
}

// WindowsReport is lmice windows' report on Linux.
type WindowsReport struct {
	SchemaVersion  string  `json:"schema_version"`
	Device         string  `json:"device"`
	Windows        string  `json:"windows"`
	Build          string  `json:"build"`
	Machine        string  `json:"machine"`
	UptimeHours    *uint64 `json:"uptime_hours"`
	RestartPending bool    `json:"restart_pending"`
	// DefenderOn: real-time protection on; nil when Windows did not say.
	DefenderOn         *bool   `json:"defender_on"`
	DefenderSigAgeDays *uint64 `json:"defender_signature_age_days"`
	// FirewallOff are the firewall profiles that are off.
	FirewallOff     []string `json:"firewall_off"`
	DiskCBytes      *uint64  `json:"disk_c_bytes"`
	DiskCFreeBytes  *uint64  `json:"disk_c_free_bytes"`
	MemoryBytes     *uint64  `json:"memory_bytes"`
	MemoryFreeBytes *uint64  `json:"memory_free_bytes"`
	// WSL: reached through WSL (false for a PC with its own SSH);
	// WSLMemoryBytes what WSL's virtual machine holds of Windows' memory.
	WSL            bool    `json:"wsl"`
	WSLMemoryBytes *uint64 `json:"wsl_memory_bytes"`
	CPULoadPercent *uint64 `json:"cpu_load_percent"`
	BatteryPercent *uint64 `json:"battery_percent"`
	OnPower        *bool   `json:"on_power"`
	// Heaviest are the programs holding the most memory: name, bytes.
	Heaviest        [][2]any `json:"heaviest"`
	StartupPrograms []string `json:"startup_programs"`
	// Tasks are LinuxMice's startup tasks and their state.
	Tasks       [][2]string       `json:"tasks"`
	FastStartup *bool             `json:"fast_startup"`
	GPUs        []WindowsGPUFleet `json:"gpus"`
	Notes       []string          `json:"notes"`
}

// windowsNumber is a whole number as Rust's parse read it (a leading +
// allowed, nothing else around it but spaces), at most bits wide.
func windowsNumber(text string, bits int) *uint64 {
	text = strings.TrimSpace(text)
	text = strings.TrimPrefix(text, "+")
	if text == "" || text[0] == '+' || text[0] == '-' {
		return nil
	}
	v, err := strconv.ParseUint(text, 10, bits)
	if err != nil {
		return nil
	}
	return &v
}

// windowsFloat is a number as Rust's f64 parse read it.
func windowsFloat(text string) *decimal {
	text = strings.TrimSpace(text)
	if text == "" || strings.HasPrefix(text, "0x") || strings.HasPrefix(text, "0X") || strings.Contains(text, "_") {
		return nil
	}
	v, err := strconv.ParseFloat(text, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return nil
	}
	d := decimal(v)
	return &d
}

// parseWindowsFleet reads the script's KEY=VALUE lines into the report.
func parseWindowsFleet(device, text string) WindowsReport {
	r := WindowsReport{SchemaVersion: windowsFleetSchema, Device: device, WSL: true, FirewallOff: []string{}, Heaviest: [][2]any{}, StartupPrograms: []string{}, Tasks: [][2]string{}, GPUs: []WindowsGPUFleet{}, Notes: []string{}}
	yes := func(b bool) *bool { return &b }
	for _, line := range rustLines(text) {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		parts := strings.Split(value, "|")
		switch {
		case key == "windows" && len(parts) == 3:
			r.Windows, r.Build, r.UptimeHours = strings.TrimSpace(parts[0]), parts[1], windowsNumber(parts[2], 64)
		case key == "machine":
			r.Machine = strings.TrimSpace(value)
		case key == "restart_pending":
			r.RestartPending = value == "1"
		case key == "defender" && len(parts) == 2:
			r.DefenderOn, r.DefenderSigAgeDays = yes(parts[0] == "1"), windowsNumber(parts[1], 64)
		case key == "firewall_off":
			r.FirewallOff = []string{}
			for _, name := range strings.Split(value, ",") {
				if name != "" {
					r.FirewallOff = append(r.FirewallOff, name)
				}
			}
		case key == "disk_c" && len(parts) == 2:
			r.DiskCBytes, r.DiskCFreeBytes = windowsNumber(parts[0], 64), windowsNumber(parts[1], 64)
		case key == "memory" && len(parts) == 2:
			r.MemoryBytes, r.MemoryFreeBytes = windowsNumber(parts[0], 64), windowsNumber(parts[1], 64)
		case key == "wsl_memory":
			sum := uint64(0)
			if r.WSLMemoryBytes != nil {
				sum = *r.WSLMemoryBytes
			}
			if v := windowsNumber(value, 64); v != nil {
				sum += *v
			}
			r.WSLMemoryBytes = &sum
		case key == "cpu_load":
			r.CPULoadPercent = windowsNumber(value, 32)
		case key == "battery" && len(parts) == 2:
			r.BatteryPercent, r.OnPower = windowsNumber(parts[0], 32), yes(parts[1] == "True")
		case key == "top" && len(parts) == 2:
			n := uint64(0)
			if v := windowsNumber(parts[1], 64); v != nil {
				n = *v
			}
			r.Heaviest = append(r.Heaviest, [2]any{parts[0], n})
		case key == "startup":
			r.StartupPrograms = append(r.StartupPrograms, value)
		case key == "task" && len(parts) == 2:
			r.Tasks = append(r.Tasks, [2]string{parts[0], parts[1]})
		case key == "fast_startup":
			r.FastStartup = nil
			if v := windowsNumber(value, 32); v != nil {
				r.FastStartup = yes(*v == 1)
			}
		case key == "gpu":
			f := strings.Split(value, ",")
			if len(f) == 8 {
				for i := range f {
					f[i] = strings.TrimSpace(f[i])
				}
				r.GPUs = append(r.GPUs, WindowsGPUFleet{Name: f[0], Driver: f[1], TemperatureC: windowsNumber(f[2], 32), Watts: windowsFloat(f[3]), PowerState: f[4], BusyPercent: windowsNumber(f[5], 32), MemoryUsedMB: windowsNumber(f[6], 64), MemoryTotalMB: windowsNumber(f[7], 64)})
			}
		}
	}
	if r.RestartPending {
		r.Notes = append(r.Notes, "Windows waits for a restart to finish updates")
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
	return r
}

// windowsGB is bytes as GB the way Windows itself counts them (1024^3, as
// Explorer, lmice windows space, lmice health and lmice space show them).
func windowsGB(bytes uint64) string {
	return fmt.Sprintf("%.1f GB", float64(bytes)/float64(uint64(1)<<30))
}

func windowsFleetText(r WindowsReport) string {
	or0 := func(v *uint64) uint64 {
		if v == nil {
			return 0
		}
		return *v
	}
	lines := []string{fmt.Sprintf("%s: %s (build %s), %s, up %d h", r.Device, r.Windows, r.Build, r.Machine, or0(r.UptimeHours))}
	if r.MemoryBytes != nil && r.MemoryFreeBytes != nil {
		wsl := ""
		if r.WSL {
			held := "?"
			if r.WSLMemoryBytes != nil {
				held = windowsGB(*r.WSLMemoryBytes)
			}
			wsl = "; WSL holds " + held
		}
		lines = append(lines, fmt.Sprintf("  memory     %s of %s free%s", windowsGB(*r.MemoryFreeBytes), windowsGB(*r.MemoryBytes), wsl))
	}
	if r.DiskCBytes != nil && r.DiskCFreeBytes != nil {
		lines = append(lines, fmt.Sprintf("  C:         %s of %s free", windowsGB(*r.DiskCFreeBytes), windowsGB(*r.DiskCBytes)))
	}
	defender := "unknown"
	if r.DefenderOn != nil {
		defender = map[bool]string{true: "on", false: "OFF"}[*r.DefenderOn]
	}
	firewall := "on"
	if len(r.FirewallOff) > 0 {
		firewall = "partly off"
	}
	restart := ""
	if r.RestartPending {
		restart = ", restart pending"
	}
	lines = append(lines, fmt.Sprintf("  security   Defender %s, firewall %s%s", defender, firewall, restart))
	if r.BatteryPercent != nil {
		power := ""
		if r.OnPower != nil && *r.OnPower {
			power = ", on power"
		}
		lines = append(lines, fmt.Sprintf("  battery    %d%%%s", *r.BatteryPercent, power))
	}
	for _, g := range r.GPUs {
		temp, watts := "", ""
		if g.TemperatureC != nil {
			temp = strconv.FormatUint(*g.TemperatureC, 10)
		}
		if g.Watts != nil {
			watts = fmt.Sprintf("%.0f", float64(*g.Watts))
		}
		lines = append(lines, fmt.Sprintf("  gpu        %s (driver %s): %s C, %s W, %s, %d%% busy, %d/%d MB", g.Name, g.Driver, temp, watts, g.PowerState, or0(g.BusyPercent), or0(g.MemoryUsedMB), or0(g.MemoryTotalMB)))
	}
	if r.CPULoadPercent != nil {
		heavy := make([]string, len(r.Heaviest))
		for i, h := range r.Heaviest {
			heavy[i] = fmt.Sprintf("%s %s", h[0], windowsGB(h[1].(uint64)))
		}
		lines = append(lines, fmt.Sprintf("  busy       CPU %d%%; most memory: %s", *r.CPULoadPercent, strings.Join(heavy, ", ")))
	}
	lines = append(lines, fmt.Sprintf("  startup    %d programs: %s", len(r.StartupPrograms), strings.Join(r.StartupPrograms, ", ")))
	for _, t := range r.Tasks {
		lines = append(lines, fmt.Sprintf("  task       \\LinuxMice\\%s: %s", t[0], t[1]))
	}
	for _, n := range r.Notes {
		lines = append(lines, "  ! "+n)
	}
	return strings.Join(lines, "\n")
}

// ---------------------------------------------------------------- reach

// What lmice windows reaches; a test stands in for each.
var (
	windowsThisDevice    = func() string { return platform.DeviceName("") }
	windowsFleetMachines = loadMachinesFrom
	windowsRunOn         = runOn
)

// windowsReach is the fleet as lmice windows reads it, once.
type windowsReach struct {
	config   string
	loaded   bool
	this     string
	machines []Machine
	err      error
}

func (f *windowsReach) load() error {
	if !f.loaded {
		f.loaded = true
		f.this, f.machines, f.err = windowsFleetMachines(f.config)
	}
	return f.err
}

// machine is the device named: this one (a Machine of its own when the
// fleet does not list it), or one of the fleet's; ok is false when the
// fleet has no such device.
func (f *windowsReach) machine(device string) (Machine, string, bool) {
	this := windowsThisDevice()
	if f.load() == nil {
		for _, m := range f.machines {
			if m.ID == device {
				return m, this, true
			}
		}
	}
	if device == this {
		return Machine{ID: this}, this, true
	}
	return Machine{}, this, false
}

// plainWindows: the fleet lists device as a Windows PC with its own SSH.
func (f *windowsReach) plainWindows(device string) bool {
	m, _, ok := f.machine(device)
	return ok && m.Windows && m.Kind != "server"
}

// unknown is the answer for a device the fleet does not have, as the Rust
// lmice's fleet exec gave it (or why the fleet could not be read).
func (f *windowsReach) unknown(device string) error {
	if f.err != nil {
		return fmt.Errorf("%s: %v", device, f.err)
	}
	return fmt.Errorf("%s: unknown fleet device: %s", device, device)
}

// shows refuses a command that shows a device's work (space, run) on a
// device whose data stays on it, but at its own keyboard (ADR 0120).
func windowsShows(m Machine, this, command string) error {
	if m.Data != dataLocal || (m.ID == this && !overSSH()) {
		return nil
	}
	source := "in the fleet file"
	if m.ID == this && dataMarkedHere() {
		source = "in this device's ~/.config/linuxmice/data.toml"
	}
	what := fmt.Sprintf("`lmice %s` would show its files, repositories or screen on another device", command)
	switch {
	case command == "windows run":
		what = fmt.Sprintf("`lmice windows run` runs any command there and brings its output back, which stays off for a device whose data stays on it until it is verified safe and secure; at %s's own keyboard it runs", m.ID)
	case m.ID == this:
		what = fmt.Sprintf("`lmice %s` shows its files, repositories or screen and was asked over SSH, so its answer would leave it; at %s's own keyboard it answers", command, m.ID)
	}
	d := m.ID
	return fmt.Errorf("%s keeps its data on it (data = \"local\" %s): %s. Nothing was read or copied. lmice still manages %s: lmice health -d %s, lmice inventory -d %s, lmice services -d %s, lmice tweaks -d %s", d, source, what, d, d, d, d, d)
}

// native runs a PowerShell script on a PC with its own SSH: its exit code
// (1 when none came back) and its output, stdout then stderr.
func (f *windowsReach) native(device, script string, timeout time.Duration) (int, string, error) {
	m, this, ok := f.machine(device)
	if !ok {
		return 0, "", f.unknown(device)
	}
	r := windowsRunOn(m, this, powershellArgv(), powershellStdin(powershellPrelude+script), timeout)
	stdout, stderr, r, err := ranOutput(m, this, r)
	if err != nil {
		return 0, "", err
	}
	return windowsCode(r), stdout + stderr, nil
}

// windowsCode is how a run ended as a code: 0 when it ended well, else its
// own code, else 1.
func windowsCode(r ran) int {
	switch {
	case r.clean() && r.Code == 0:
		return 0
	case r.Code > 0:
		return r.Code
	}
	return 1
}

// shell runs a sh script on a device (here itself): whether it ended well,
// and its output, stdout then stderr.
func (f *windowsReach) shell(device, script string, timeout time.Duration) (bool, string, error) {
	m, this, ok := f.machine(device)
	if !ok {
		return false, "", f.unknown(device)
	}
	r := windowsRunOn(m, this, []string{"sh", "-s"}, shellBlock(script), timeout)
	stdout, stderr, r, err := ranOutput(m, this, r)
	if err != nil {
		return false, "", err
	}
	return r.clean() && r.Code == 0, stdout + stderr, nil
}

// windowsErrorLine is the first error=WHY line of a script's output.
func windowsErrorLine(output string) (string, bool) {
	for _, line := range rustLines(output) {
		if why, ok := strings.CutPrefix(line, "error="); ok {
			return why, true
		}
	}
	return "", false
}

// status is lmice windows -d D.
func (f *windowsReach) status(device string) (WindowsReport, error) {
	plain := f.plainWindows(device)
	var output string
	if plain {
		_, out, err := f.native(device, windowsWSLStatusScript+windowsGPUScript, time.Minute)
		if err != nil {
			return WindowsReport{}, err
		}
		output = out
	} else {
		_, out, err := f.shell(device, windowsStatusShell(), time.Minute)
		if err != nil {
			return WindowsReport{}, err
		}
		output = out
	}
	if why, ok := windowsErrorLine(output); ok {
		return WindowsReport{}, fmt.Errorf("%s: %s", device, why)
	}
	r := parseWindowsFleet(device, output)
	r.WSL = !plain
	return r, nil
}

// run is lmice windows run's script on a device: on a PC its own exit code
// (a command's 4, found something, stays 4), through WSL 0 or 1.
func (f *windowsReach) run(device, script string) (int, string, error) {
	wrapped := windowsRunWrapper(script)
	if f.plainWindows(device) {
		return f.native(device, wrapped, 30*time.Minute)
	}
	ok, output, err := f.shell(device, windowsRunShell(wrapped), 30*time.Minute)
	if err != nil {
		return 0, "", err
	}
	if why, found := windowsErrorLine(output); found {
		return 0, "", fmt.Errorf("%s: %s", device, why)
	}
	if ok {
		return 0, output, nil
	}
	return 1, output, nil
}

// ---------------------------------------------------------------- command

// runWindows is lmice windows: lmice.exe's own PC (windowsstatus.go), or on
// Linux a PC or a WSL device's Windows.
func runWindows(opts cli.Options, out io.Writer) error {
	if platform.NativeWindows {
		return runWindowsStatus(opts, out)
	}
	// Its errors said as they are, as the Rust lmice said them (no
	// "error:"); a usage error keeps it, as clap's had it.
	err := runWindowsLinux(opts, out)
	if errors.As(err, new(cli.UsageError)) {
		return err
	}
	return plain(err)
}

func runWindowsLinux(opts cli.Options, out io.Writer) error {
	if len(opts.Devices) > 1 {
		return cli.UsageError("lmice windows: the argument '--device <DEVICE>' cannot be used multiple times")
	}
	if opts.Fleet {
		return cli.UsageError("lmice windows: unexpected --fleet (one device: -d DEVICE)")
	}
	device := windowsThisDevice()
	if len(opts.Devices) == 1 {
		device = opts.Devices[0]
	}
	f := &windowsReach{config: opts.Config}
	rest := opts.Rest
	if len(rest) == 0 {
		r, err := f.status(device)
		if err != nil {
			return err
		}
		if opts.JSON {
			return cli.WriteJSON(out, r)
		}
		_, err = io.WriteString(out, windowsFleetText(r)+"\n")
		return err
	}
	switch rest[0] {
	case "space":
		if len(rest) > 1 {
			return cli.UsageError(fmt.Sprintf("lmice windows space: unexpected %q", rest[1]))
		}
		if m, this, ok := f.machine(device); ok {
			if err := windowsShows(m, this, "windows space"); err != nil {
				return err
			}
		}
		code, output, err := f.run(device, windowsSpaceScript)
		if err != nil {
			return err
		}
		if code != 0 && strings.TrimSpace(output) == "" {
			return errors.New("Windows did not answer")
		}
		if opts.JSON {
			return cli.WriteJSON(out, struct {
				Schema string `json:"schema_version"`
				Device string `json:"device"`
				Text   string `json:"text"`
			}{"linuxmice.windows.space.v1", device, output})
		}
		_, err = io.WriteString(out, strings.TrimRightFunc(output, unicode.IsSpace)+"\n")
		return err
	case "run":
		return windowsRunCommand(f, opts, device, rest[1:], out)
	case "ssh":
		return windowsSSHCommand(f, opts, device, rest[1:], out)
	}
	return cli.UsageError(fmt.Sprintf("lmice windows: unrecognized subcommand %q (space, run, ssh)", rest[0]))
}

// windowsRunCommand is lmice windows run [-d D] -- SCRIPT: logged, like
// fleet exec; its output comes back whole, a private key in it withheld.
func windowsRunCommand(f *windowsReach, opts cli.Options, device string, words []string, out io.Writer) (err error) {
	if len(words) > 0 && words[0] == "--" {
		words = words[1:]
	}
	if len(words) == 0 {
		return cli.UsageError("lmice windows run: the PowerShell to run goes after --: lmice windows run -d DEVICE -- SCRIPT")
	}
	if opts.DryRun {
		would := wouldRun(os.Args[1:])
		if opts.JSON {
			_, err := fmt.Fprintf(out, "{\"dry_run\":true,\"executed\":false,\"would_run\":%s}\n", windowsJSONString(would))
			return err
		}
		fmt.Fprintln(os.Stderr, "dry run, would run: "+would)
		return nil
	}
	if m, this, ok := f.machine(device); ok {
		if err := windowsShows(m, this, "windows run"); err != nil {
			return err
		}
	}
	defer func() {
		changes.Record("windows.run", changes.Command(os.Args[1:]), "", changes.ThisDevice(), err)
	}()
	code, output, err := f.run(device, strings.Join(words, " "))
	if err != nil {
		return err
	}
	shown, withheld := withholdSecrets(output)
	if _, err := io.WriteString(out, shown); err != nil {
		return err
	}
	noteWithheld(os.Stderr, withheld)
	if code != 0 {
		// Its errors are in its output above, as `error:` lines; this says
		// how it ended, with its own code.
		return cli.CommandExit{Code: code, Msg: fmt.Sprintf("the PowerShell script ended with exit code %d", code)}
	}
	return nil
}

// windowsJSONString is text as a JSON string, < > & as they are.
func windowsJSONString(text string) string {
	var b strings.Builder
	cli.WriteJSON(&b, text)
	return strings.TrimSuffix(b.String(), "\n")
}
