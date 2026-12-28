package main

// How lmice tools reaches a device: a sh script with `sh -c`, here when it
// is this device, else over the fleet's SSH (machine.go's runOn: the fleet
// key, the pinned host key, a hold respected once the run's change is
// approved). It answers as the Rust part's run_on did: whether the script
// succeeded and what it printed (stdout, then stderr), or why the device
// could not be reached (offline, with the reason).

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/platform"
)

// toolsUnreached is why a device was not reached: status "offline" (or
// "error" for this device when sh could not start) and the detail.
type toolsUnreached struct {
	status, detail string
}

func (u *toolsUnreached) Error() string { return u.detail }

// toolsFleet is the fleet as lmice tools reads it: this device's name and
// the machines, loaded once and only when a device other than this one is
// named.
type toolsFleet struct {
	config   string
	this     string
	machines []Machine
	loaded   bool // set by a test's fleet: nothing is read
	once     sync.Once
	err      error
}

func newToolsFleet(config string) *toolsFleet {
	return &toolsFleet{config: config, this: platform.DeviceName("")}
}

// load reads the machines once, also when several devices' goroutines ask
// at the same time (lmice harden -d A -d B).
func (f *toolsFleet) load() error {
	f.once.Do(func() {
		if f.loaded {
			return
		}
		f.loaded = true
		this, machines, err := loadMachinesFrom(f.config)
		if err == nil && this != "" {
			f.this = this
		}
		f.machines, f.err = machines, err
	})
	return f.err
}

// devices is every fleet device's name (servers are not tools' devices).
func (f *toolsFleet) devices() ([]string, error) {
	if err := f.load(); err != nil {
		return nil, err
	}
	var names []string
	for _, m := range f.machines {
		if m.Kind != "server" {
			names = append(names, m.ID)
		}
	}
	return names, nil
}

// machine is the named device, or why it cannot be reached.
func (f *toolsFleet) machine(device string) (Machine, error) {
	if device == f.this {
		return Machine{ID: device, Kind: "device"}, nil
	}
	if err := f.load(); err != nil {
		return Machine{}, err
	}
	for _, m := range f.machines {
		if m.ID == device && m.Kind != "server" {
			return m, nil
		}
	}
	names := []string{}
	for _, m := range f.machines {
		if m.Kind != "server" {
			names = append(names, m.ID)
		}
	}
	return Machine{}, fmt.Errorf("unknown device %q; the fleet has: %s", device, strings.Join(names, ", "))
}

// toolsRunVar runs one script (a variable for tests): ok, its stdout then
// stderr, or why the device was not reached.
var toolsRunVar = toolsRunScript

func (f *toolsFleet) run(device, script string, timeout time.Duration) (bool, string, *toolsUnreached) {
	return toolsRunVar(f, device, script, timeout)
}

func toolsRunScript(f *toolsFleet, device, script string, timeout time.Duration) (bool, string, *toolsUnreached) {
	m, err := f.machine(device)
	if err != nil {
		return false, "", &toolsUnreached{"offline", err.Error()}
	}
	argv := []string{"sh", "-c", script}
	if m.ID != f.this {
		if why := m.leftAlone(); why != "" {
			return false, "", &toolsUnreached{"offline", why}
		}
		if m.Windows {
			return false, "", &toolsUnreached{"not for Windows", m.ID + " is a Windows device (PowerShell over SSH, no Linux side): this lmice command needs Linux. On it work: fleet status, exec, send, fetch and join; windows (run, space, ssh); health; hardware; services (logs, restart); ports; inventory; tweaks; intrusion; space; ssh; browsers; schedules"}
		}
		argv = []string{"sh -c " + shellQuote(script)}
	}
	r := runOn(m, f.this, argv, "", timeout)
	if !r.Started {
		status := "offline"
		if m.ID == f.this {
			status = "error"
		}
		detail := "could not start"
		if r.Err != nil {
			detail = r.Err.Error()
		}
		return false, "", &toolsUnreached{status, detail}
	}
	if m.ID != f.this && r.Code == 255 {
		detail := strings.TrimSpace(r.Stderr)
		if detail == "" {
			detail = sshDropped
		}
		return false, "", &toolsUnreached{"offline", detail}
	}
	return r.Err == nil && !r.TimedOut, r.Stdout + r.Stderr, nil
}

// shellOn is the command that runs script on device with sh -c, for a
// pipe between two devices (the release host's download into a device's
// install): here, else after the fleet's SSH command.
func (f *toolsFleet) shellOn(device, script string) (*exec.Cmd, error) {
	m, err := f.machine(device)
	if err != nil {
		return nil, err
	}
	if m.ID == f.this {
		return exec.Command("sh", "-c", script), nil
	}
	if why := m.leftAlone(); why != "" {
		return nil, errors.New(m.ID + ": " + why)
	}
	if len(m.SSH) == 0 {
		return nil, errors.New(m.ID + ": lmice fleet list gives no SSH command")
	}
	args := append(append([]string{}, m.SSH[1:]...), "sh -c "+shellQuote(script))
	return exec.Command(m.SSH[0], args...), nil
}

// shellPath is a path for a device's shell: ~/... as "$HOME"/'...', any
// other single-quoted.
func shellPath(path string) string {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		return `"$HOME"/` + shellQuote(rest)
	}
	return shellQuote(path)
}

// lastLinesOf is text's last n lines.
func lastLinesOf(text string, n int) string {
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if text == "" {
		return ""
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
