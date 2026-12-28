// lmice schedules: every job LinuxMice runs on its own, on one device: what
// it does, whether it is on, when it runs next, when it last ran and whether
// that worked (linuxmice.schedules.v1). `on|off NAME` switches one through
// its own command (`lmice NAME schedule on|off`), so there is one place to
// see them all.
//
// Here: lmice.exe's own jobs, its Task Scheduler tasks, and a native
// Windows device's, read with the same script over its SSH. A Linux
// device's timers and a server's are schedulestimers.go's.
package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

//go:embed schedules-windows.ps1
var schedulesWindowsScript string

const schedulesSchema = "linuxmice.schedules.v1"

// Schedule is one recurring job.
type Schedule struct {
	Name       string `json:"name"`
	About      string `json:"about"`
	On         bool   `json:"on"`
	Next       string `json:"next"`
	Last       string `json:"last"`
	LastResult string `json:"last_result"`
	Switchable bool   `json:"switchable"`
	// Switch is the command that turns it on or off (... on|off -y).
	Switch string `json:"switch,omitempty"`
}

// SchedulesReport is lmice schedules' answer.
type SchedulesReport struct {
	SchemaVersion string     `json:"schema_version"`
	Device        string     `json:"device"`
	Status        string     `json:"status"`
	Detail        string     `json:"detail"`
	Schedules     []Schedule `json:"schedules"`
	// Server: a server from attention.toml, its system timers, LinuxMice's
	// and its owners'; lmice's own schedules do not run there.
	Server bool `json:"server,omitempty"`
	// LingerOff: systemd's linger is off for the account while a timer is
	// on: they stop when its last login ends, so on a server nothing runs
	// on its own (seen on a fresh head).
	LingerOff bool `json:"linger_off,omitempty"`
	// LauncherFailed: on this Windows PC, lmicew.exe could not start
	// lmice.exe in the last days (launcherfailed.go).
	LauncherFailed *LauncherFailure `json:"launcher_failed,omitempty"`
	// windows: Task Scheduler's tasks, said as lmice.exe says them.
	windows bool
}

// windowsSchedules are lmice's tasks on a Windows PC and the command that
// switches each.
var windowsSchedules = map[string]string{
	pullTaskName:              "lmice server backup pull schedule",
	`\` + checkoutsTask:       "lmice checkouts schedule",
	attentionTaskName:         "lmice attention schedule",
	toolsUpdateTaskName:       "lmice tools update schedule",
	cleanTaskJob.Name:         "lmice clean schedule",
	linkTaskName:              "",
	`\LinuxMice\Restart sshd`: "",
}

var cmdSchedules = Command{
	Name:    "schedules",
	About:   "Every job lmice runs on its own on a device: what it does, on or off, when it runs next, when it last ran and whether that worked; on NAME and off NAME switch one through that command's own schedule on|off (asks first). Linux: systemd user timers lmice-* (launchd agents com.linuxmice.* on a Mac); a server of attention.toml: its system timers, LinuxMice's and its projects'; a native Windows device (and lmice.exe): lmice's Task Scheduler tasks, each with the command on the PC that switches it",
	Example: "lmice schedules; lmice schedules -d server1; lmice schedules -d pc -o json; lmice schedules off tests -d server1; lmice attention schedule on -y",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Options: on NAME, off NAME (" + strings.Join(switchableNames(), ", ") + "), -d DEVICE (a fleet device or server; default this one; on lmice.exe this PC alone), -n, -y, -o json\n",
	run:     runSchedules,
	Systems: []string{"windows"},
}

func runSchedules(opts cli.Options, out io.Writer) error {
	if !platform.NativeWindows {
		if platform.GoOnly() {
			return windowsDeviceSchedules(opts, out)
		}
		return fleetSchedules(opts, out)
	}
	if opts.Fleet {
		return cli.UsageError(fmt.Sprintf("lmice schedules --fleet is a fleet device's lmice; %s reads this PC's own tasks", platform.GoOnlyName()))
	}
	if len(opts.Rest) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice schedules takes no words on %s: lmice NAME schedule on|off -y switches one (lmice schedules lists which)", platform.GoOnlyName()))
	}
	this, machines, err := loadMachines()
	if err != nil {
		return err
	}
	for _, d := range opts.Devices {
		if !strings.EqualFold(d, this) {
			return cli.UsageError(fmt.Sprintf("lmice schedules on %s reads this PC (%s) alone", platform.GoOnlyName(), this))
		}
	}
	m, err := findMachine(machines, this)
	if err != nil {
		return err
	}
	return writeSchedules(opts, readWindowsSchedules(m, this), out)
}

// windowsDeviceSchedules is lmice schedules -d PC on a Mac: one native
// Windows device of the fleet, read over its SSH.
func windowsDeviceSchedules(opts cli.Options, out io.Writer) error {
	rust := cli.UsageError("lmice schedules here reads one native Windows device's Task Scheduler tasks (lmice schedules -d PC); a Linux device's timers, --fleet and lmice schedules on|off are the whole lmice's (run lmice, not lmice-go)")
	if opts.Fleet || len(opts.Rest) > 0 || len(opts.Devices) != 1 {
		return rust
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	m, err := findMachine(machines, opts.Devices[0])
	if err != nil {
		return err
	}
	if !m.Windows || m.Kind != "device" || m.ID == this {
		return rust
	}
	return writeSchedules(opts, readWindowsSchedules(m, this), out)
}

// readWindowsSchedules runs the Task Scheduler script on a Windows PC: this
// one, or a fleet device over its SSH.
func readWindowsSchedules(m Machine, this string) SchedulesReport {
	argv, stdin := windowsCommandOn(m, this, schedulesWindowsScript)
	return schedulesReport(m.ID, runOn(m, this, argv, stdin, time.Minute))
}

// writeSchedules prints the report as text or as JSON.
func writeSchedules(opts cli.Options, report SchedulesReport, out io.Writer) error {
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	text := schedulesText(report)
	if !report.windows {
		text = timersText(report)
	}
	_, err := fmt.Fprintln(out, text)
	return err
}

// schedulesReport reads the script's answer.
func schedulesReport(device string, r ran) SchedulesReport {
	report := SchedulesReport{SchemaVersion: schedulesSchema, Device: device, Schedules: []Schedule{}, windows: true}
	var tasks []Schedule
	if !r.Started || r.Code != 0 || json.Unmarshal([]byte(strings.TrimSpace(r.Stdout)), &tasks) != nil {
		why := strings.TrimSpace(r.Stderr)
		if why == "" && r.Err != nil {
			why = r.Err.Error()
		}
		if why == "" {
			why = "Task Scheduler's answer did not read: " + strings.TrimSpace(r.Stdout)
		}
		report.Status, report.Detail = "error", why
		return report
	}
	on, failed := 0, 0
	installed := exeInstalled()
	for _, t := range tasks {
		if platform.NativeWindows && device == platform.DeviceName("") {
			// lmice.exe's own word on how it ended (jobrecord.go).
			t.LastResult = jobResult(t.Name, t.Last, t.LastResult, installed)
		}
		t.Switch = windowsSchedules[t.Name]
		t.Switchable = t.Switch != ""
		if t.On {
			on++
		}
		if strings.HasPrefix(t.LastResult, "failed") {
			failed++
		}
		report.Schedules = append(report.Schedules, t)
	}
	report.Status = "ok"
	report.Detail = fmt.Sprintf("%d schedule(s), %d on", len(tasks), on)
	if failed > 0 {
		report.Status = "warn"
		report.Detail += fmt.Sprintf(", %d failed last time", failed)
	}
	if platform.NativeWindows && device == platform.DeviceName("") {
		if f := recentLauncherFailure(time.Now()); f != nil {
			report.LauncherFailed = f
			report.Status = "warn"
			report.Detail += ", lmice.exe did not start lately"
		}
	}
	return report
}

func schedulesText(r SchedulesReport) string {
	if r.Status == "error" {
		return fmt.Sprintf("%s: could not read its Task Scheduler tasks: %s", r.Device, r.Detail)
	}
	lines := []string{fmt.Sprintf("%s: %s", r.Device, r.Detail)}
	for _, s := range r.Schedules {
		state := "off"
		if s.On {
			state = "on "
		}
		when := []string{}
		if s.Next != "" {
			when = append(when, "next "+s.Next)
		}
		if s.Last != "" {
			when = append(when, "last "+s.Last+" "+s.LastResult)
		}
		lines = append(lines, fmt.Sprintf("  %s %s  %s", state, s.Name, strings.Join(when, ", ")))
		if s.Switch != "" {
			lines = append(lines, "       "+s.Switch+" on|off -y")
		}
	}
	if r.LauncherFailed != nil {
		lines = append(lines, "  "+launcherFailureText(*r.LauncherFailed))
	}
	if len(r.Schedules) == 0 {
		lines = append(lines, "  none yet: lmice attention schedule on -y and lmice tools update schedule on -y are the daily care")
	}
	return strings.Join(lines, "\n")
}
