package main

// The jobs lmice-go runs by itself (ADR 0116, as amended): each is
// a declaration on this one helper, which writes the job's systemd user
// service and timer (lmice-NAME.service, lmice-NAME.timer) the same way for
// every job, switches them after the one question (ADR 0111), records the
// switch in lmice changes and says whether the job is on. `lmice schedules`
// lists them beside the Rust jobs and `lmice schedules on|off NAME` runs
// `lmice NAME schedule on|off` (not a disk check of its own but one
// reusable schedule for daily, hourly or minutely tasks).
//
// Only declared jobs exist. A job runs the lmice-go words its declaration
// names, never a command line from outside, so no one can use this to make
// a timer run something else. The jobs: clean (every 5 minutes), malware
// (daily), router (every N minutes) and backup-usb (daily, and whenever the
// marked USB drive is mounted: a job may also start on a mount, systemd's
// own way, the service wanted by the mount's unit).

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
)

// jobPath is a job's PATH unless its declaration says another: lmice's
// folders, then the system's.
const jobPath = "%h/.local/bin:/usr/local/bin:/usr/bin:/bin"

// job is one declaration.
type job struct {
	// Name gives the units (lmice-NAME.service, lmice-NAME.timer) and the
	// command that switches them (`lmice NAME schedule on|off`).
	Name string
	// Does and When are the service's and the timer's descriptions, after
	// "LinuxMice: ".
	Does, When string
	// Args are the lmice-go words the service runs.
	Args []string
	// Every runs it this long after its last start, and Boot after the
	// machine starts (OnUnitActiveSec, OnBootSec); Accuracy is how close to
	// that it must start (AccuracySec, systemd's minute when 0).
	Every, Boot, Accuracy time.Duration
	// Calendar runs it at fixed times instead (OnCalendar, one expression a
	// line: lmice pages runs at each page's time), caught up after the
	// machine was off (Persistent), Spread a random delay so machines do not
	// all start at once (RandomizedDelaySec).
	Calendar string
	Spread   time.Duration
	// Mount also runs it whenever a file system is mounted at this path
	// (a USB drive the desktop mounts): the service is wanted by the
	// mount's unit, so the user's systemd starts it when the mount
	// appears, with or without a timer; no root, no udev rule.
	Mount string
	// Path is the service's PATH; jobPath when empty.
	Path string
	// Dirs are folders the job writes, made (0700) before it first runs: a
	// sandbox's writable folder must exist.
	Dirs []string
	// Service is its further [Service] lines, each ending in a newline:
	// limits, exit codes that are not failures, its sandbox.
	Service string
	// Ask is the question before it goes on; a plain one when empty.
	Ask string
	// Switch is the command that switches it, `lmice NAME schedule` when
	// empty (the USB copy's is `lmice backups usb auto`).
	Switch string
}

// backgroundPriority keeps a scheduled job out of the way of the person at
// the machine: a low CPU priority and share, and disk access only when the
// disk is otherwise idle (Attention's run once took 96% of a
// server's CPU for a moment while someone worked on it over RustDesk, and
// the desktop lagged).
const backgroundPriority = "Nice=10\nCPUWeight=20\nIOSchedulingClass=idle\n"

func (j job) switchedBy() string {
	if j.Switch != "" {
		return j.Switch
	}
	return "lmice " + j.Name + " schedule"
}

func (j job) timer() string   { return "lmice-" + j.Name + ".timer" }
func (j job) service() string { return "lmice-" + j.Name + ".service" }

// check refuses a declaration that is not a whole job, so a mistake in one
// is found by the tests, not on a machine.
func (j job) check() error {
	switch {
	case !cli.PlainName(j.Name):
		return fmt.Errorf("job %q: the name is a plain word", j.Name)
	case j.Does == "" || j.When == "" || len(j.Args) == 0:
		return fmt.Errorf("job %s: says what it does, when, and the lmice-go words it runs", j.Name)
	case j.Every > 0 && j.Calendar != "" || j.Every == 0 && j.Calendar == "" && j.Mount == "":
		return fmt.Errorf("job %s: either every N or a calendar time, one of them (a mount may come with either, or alone)", j.Name)
	case j.Mount != "" && !unitPath(j.Mount):
		return fmt.Errorf("job %s: %q is not a mount point a unit file can name (absolute, clean, without \" \\ %% or control characters)", j.Name, j.Mount)
	case j.Every > 0 && (j.Every < time.Minute || j.Boot <= 0):
		return fmt.Errorf("job %s: every 1 minute at least, and a first run after boot", j.Name)
	case j.Calendar != "" && slices.ContainsFunc(strings.Split(j.Calendar, "\n"), func(c string) bool {
		return strings.TrimSpace(c) == "" || strings.ContainsAny(c, "\r\t\"\\%;")
	}):
		return fmt.Errorf("job %s: its calendar is one systemd time a line", j.Name)
	case j.Service != "" && !strings.HasSuffix(j.Service, "\n"):
		return fmt.Errorf("job %s: its service lines end in a newline", j.Name)
	}
	for _, word := range j.Args {
		if word == "" || strings.ContainsAny(word, " \t\n\"'\\%$;&|<>`") {
			return fmt.Errorf("job %s: %q is not a plain word", j.Name, word)
		}
	}
	return nil
}

// unitDuration is a duration as a unit file writes it: 30s, 5min.
func unitDuration(d time.Duration) string {
	if d%time.Minute == 0 {
		return fmt.Sprintf("%dmin", int(d/time.Minute))
	}
	return fmt.Sprintf("%ds", int(d/time.Second))
}

// unitPath: an absolute, clean path other than / that a unit file can name
// as it is (no quote, backslash, % or control character).
func unitPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/" &&
		!strings.ContainsAny(path, "\"\\%") && strings.IndexFunc(path, func(r rune) bool { return r < 0x20 || r == 0x7f }) < 0
}

// mountUnit is the name systemd gives the mount at path, as
// `systemd-escape --path --suffix=mount` writes it: slashes become dashes,
// every byte but letters, digits, : _ and a . that does not start the name
// becomes \xNN.
func mountUnit(path string) string {
	p := strings.Trim(filepath.Clean(path), "/")
	if p == "" {
		return "-.mount"
	}
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		switch c := p[i]; {
		case c == '/':
			b.WriteByte('-')
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == ':' || c == '_' || c == '.' && i > 0:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, `\x%02x`, c)
		}
	}
	return b.String() + ".mount"
}

// timed says whether the job has a timer (every N or a calendar time).
func (j job) timed() bool { return j.Every > 0 || j.Calendar != "" }

// units are the job's service and timer, by file name; program is lmice-go
// as the unit names it (unitLmiceGo). A job with a mount has its service
// wanted by that mount's unit; one with only a mount has no timer.
func (j job) units(program string) map[string]string {
	path := j.Path
	if path == "" {
		path = jobPath
	}
	after := ""
	if j.Mount != "" {
		after = "After=" + mountUnit(j.Mount) + "\n"
	}
	service := "[Unit]\nDescription=LinuxMice: " + j.Does + "\n" + after + "\n[Service]\nType=oneshot\n" + backgroundPriority + "Environment=PATH=" + path + "\nExecStart=" + program + " " + strings.Join(j.Args, " ") + "\n" + j.Service
	if j.Mount != "" {
		service += "\n[Install]\nWantedBy=" + mountUnit(j.Mount) + "\n"
	}
	if !j.timed() {
		return map[string]string{j.service(): service}
	}
	var t strings.Builder
	t.WriteString("[Unit]\nDescription=LinuxMice: " + j.When + "\n\n[Timer]\n")
	if j.Calendar != "" {
		for _, c := range strings.Split(j.Calendar, "\n") {
			t.WriteString("OnCalendar=" + c + "\n")
		}
		if j.Spread > 0 {
			t.WriteString("RandomizedDelaySec=" + unitDuration(j.Spread) + "\n")
		}
		t.WriteString("Persistent=true\n")
	} else {
		// OnActiveSec too: OnBootSec is past when a user manager starts after
		// boot (a login without linger), and OnUnitActiveSec counts from a run
		// in this manager only, so the timer had no next run at all (seen
		// in a fresh head's test run).
		t.WriteString("OnBootSec=" + unitDuration(j.Boot) + "\nOnActiveSec=" + unitDuration(j.Boot) + "\nOnUnitActiveSec=" + unitDuration(j.Every) + "\n")
		if j.Accuracy > 0 {
			t.WriteString("AccuracySec=" + unitDuration(j.Accuracy) + "\n")
		}
	}
	t.WriteString("\n[Install]\nWantedBy=timers.target\n")
	return map[string]string{j.service(): service, j.timer(): t.String()}
}

// userSystemctl is `systemctl --user ARGS`, with the user's runtime folder
// named where the session did not (a non-interactive SSH, a GUI job), as
// the Rust jobs' scripts do.
func userSystemctl(args ...string) *exec.Cmd {
	cmd := exec.Command("systemctl", append([]string{"--user"}, args...)...)
	if os.Getenv("XDG_RUNTIME_DIR") == "" {
		cmd.Env = append(os.Environ(), fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", os.Getuid()))
	}
	return cmd
}

// userUnitEnabled is whether systemd says a user unit is enabled.
func userUnitEnabled(unit string) bool {
	b, _ := userSystemctl("is-enabled", unit).Output()
	return strings.TrimSpace(string(b)) == "enabled"
}

// jobOn reports whether the job's timer, or its service a mount starts, is
// enabled here, and since when (that unit file's time).
func jobOn(j job, home string) (bool, time.Time) {
	// A timer job's service is "static", a mount job's "enabled".
	b, _ := userSystemctl("is-enabled", j.timer(), j.service()).Output()
	for i, line := range strings.Split(string(b), "\n") {
		if i > 1 || strings.TrimSpace(line) != "enabled" {
			continue
		}
		info, err := os.Stat(filepath.Join(home, ".config", "systemd", "user", []string{j.timer(), j.service()}[i]))
		if err != nil {
			return true, time.Time{}
		}
		return true, info.ModTime()
	}
	return false, time.Time{}
}

// jobAlreadyOn is whether turning j on would change nothing: it is enabled,
// its folders are there and every unit file holds the text it would write.
func jobAlreadyOn(j job, home string) bool {
	if on, _ := jobOn(j, home); !on {
		return false
	}
	for _, dir := range j.Dirs {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			return false
		}
	}
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	for name, text := range j.units(unitLmiceGo(home)) {
		if b, err := os.ReadFile(filepath.Join(unitDir, name)); err != nil || string(b) != text {
			return false
		}
	}
	return true
}

// switchJob turns a job on or off on this machine after the one question,
// and records it. On writes both units (the same text again changes
// nothing), reloads systemd and starts the timer; off stops the timer and
// keeps both files, so turning it on again needs nothing else. Both are
// safe to run twice.
func switchJob(opts cli.Options, out io.Writer, j job, home string, on bool) (err error) {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("lmice's jobs are systemd user timers, on Linux only (this is %s; lmice schedules shows a Mac's launchd agents)", runtime.GOOS)
	}
	if !on {
		if !cli.PlainName(j.Name) {
			return fmt.Errorf("job %q: the name is a plain word", j.Name)
		}
		if running, _ := jobOn(j, home); !running {
			// Already so: nothing to ask, nothing to change.
			return toolsSay(opts, out, fmt.Sprintf("%s is off already (%s is not enabled); nothing to do", j.Name, j.timer()))
		}
		question := fmt.Sprintf("Stop %s? Its files and what it kept stay.", j.timer())
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		defer func() { changes.RecordApproved(j.Name+".schedule.off", question, err) }()
		if b, err := userSystemctl("disable", "--now", j.timer()).CombinedOutput(); err != nil && !strings.Contains(string(b), "not loaded") && !strings.Contains(string(b), "does not exist") {
			return fmt.Errorf("systemctl --user disable --now %s: %v %s", j.timer(), err, strings.TrimSpace(string(b)))
		}
		// A service a mount starts is switched off by itself; a copy
		// that is running finishes.
		if text, _ := os.ReadFile(filepath.Join(home, ".config", "systemd", "user", j.service())); strings.Contains(string(text), "\n[Install]\n") {
			if b, err := userSystemctl("disable", j.service()).CombinedOutput(); err != nil {
				return fmt.Errorf("systemctl --user disable %s: %v %s", j.service(), err, strings.TrimSpace(string(b)))
			}
		}
		fmt.Fprintf(out, "%s off: %s no longer runs by itself (%s on starts it again)\n", j.Name, j.timer(), j.switchedBy())
		return nil
	}
	if err := j.check(); err != nil {
		return err
	}
	if jobAlreadyOn(j, home) {
		// Already so, with the same units: nothing to ask, nothing to change.
		return toolsSay(opts, out, fmt.Sprintf("%s is on already: %s; its units are the same, nothing to do", j.Name, j.When))
	}
	question := j.Ask
	if question == "" {
		question = fmt.Sprintf("Run `lmice %s` by itself (%s), as this account? Writes %s and %s.", strings.Join(j.Args, " "), j.When, j.service(), j.timer())
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved(j.Name+".schedule.on", question, err) }()
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	for _, dir := range append([]string{unitDir}, j.Dirs...) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	for name, text := range j.units(unitLmiceGo(home)) {
		path := filepath.Join(unitDir, name)
		if err := os.WriteFile(path+".part", []byte(text), 0o644); err != nil {
			return err
		}
		if err := os.Rename(path+".part", path); err != nil {
			return err
		}
	}
	steps := [][]string{{"daemon-reload"}}
	if j.timed() {
		steps = append(steps, []string{"enable", "--now", j.timer()})
	}
	if j.Mount != "" {
		// reenable: a mount point that changed leaves no link behind.
		steps = append(steps, []string{"reenable", j.service()})
	}
	for _, args := range steps {
		if b, err := userSystemctl(args...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl --user %s: %v %s", strings.Join(args, " "), err, strings.TrimSpace(string(b)))
		}
	}
	switch {
	case !j.timed():
		fmt.Fprintf(out, "%s on: whenever %s is mounted (%s)\n", j.Name, j.Mount, j.service())
	case j.Mount != "":
		fmt.Fprintf(out, "%s on: %s, and whenever %s is mounted (%s; lmice schedules lists the timer)\n", j.Name, j.When, j.Mount, j.timer())
	default:
		fmt.Fprintf(out, "%s on: %s (%s; lmice schedules lists it)\n", j.Name, j.When, j.timer())
	}
	return nil
}

// scheduleCommand is `lmice NAME schedule on|off [-d D]`. On this machine
// it builds the job's declaration (build may refuse: the malware scan with
// no folders to scan; off needs only the name) and switches it; another
// device is asked here and switched by its own lmice-go, from its own
// declaration, over the fleet's SSH, as every lmice-go change reaches a
// device.
func scheduleCommand(opts cli.Options, out io.Writer, name string, on bool, build func(home string) (job, error)) (err error) {
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError(fmt.Sprintf("lmice %s schedule switches one device at a time: -d D", name))
	}
	local := func() error { return scheduleHere(opts, out, name, on, build) }
	if len(opts.Devices) == 0 {
		return local()
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	if opts.Devices[0] == this {
		return local()
	}
	m, err := findMachine(machines, opts.Devices[0])
	switch {
	case err != nil:
		return err
	case m.Refused != "":
		return errors.New(m.Refused)
	case m.Kind == "server":
		return fmt.Errorf("%s is a server: lmice's own jobs run on fleet devices (lmice schedules -d %s lists its timers)", m.ID, m.ID)
	case m.Windows:
		return errors.New(notForWindows(m.ID))
	case m.leftAlone() != "":
		return fmt.Errorf("%s: %s", m.ID, m.leftAlone())
	}
	state := map[bool]string{true: "on", false: "off"}[on]
	question := fmt.Sprintf("Turn lmice-%s.timer %s on %s? Its own lmice-go writes and switches it there.", name, state, m.ID)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.Record(name+".schedule."+state, changes.Command(os.Args[1:]), question, m.ID, err) }()
	r := lmiceGoOn(m, this, []string{name, "schedule", state, "--yes"}, 2*time.Minute)
	fmt.Fprint(out, r.Stdout)
	if r.Code != 0 {
		return lmiceGoFailed(m, r)
	}
	return nil
}

// scheduleHere switches a job on this machine: off needs only its name, on
// builds its declaration first.
func scheduleHere(opts cli.Options, out io.Writer, name string, on bool, build func(home string) (job, error)) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if !on {
		return switchJob(opts, out, job{Name: name}, home, false)
	}
	j, err := build(home)
	if err != nil {
		return err
	}
	return switchJob(opts, out, j, home, true)
}

// scheduleState is `lmice NAME schedule` alone: whether the job's timer is
// on, on this machine or the one -d names.
func scheduleState(opts cli.Options, out io.Writer, name string) error {
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError(fmt.Sprintf("lmice %s schedule reads one device at a time: -d D", name))
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	m := Machine{ID: this}
	if len(opts.Devices) == 1 && opts.Devices[0] != this {
		if m, err = findMachine(machines, opts.Devices[0]); err != nil {
			return err
		}
	}
	state := jobStateOn(m, this, name)
	if state == "" {
		return fmt.Errorf("%s: whether lmice-%s.timer is on could not be read", m.ID, name)
	}
	return toolsSay(opts, out, fmt.Sprintf("lmice-%s.timer on %s is %s (lmice %s schedule on|off)", name, m.ID, state, name))
}

// jobStateOn is whether a job's timer is enabled on a machine: "on", "off",
// or "" when it could not be read.
func jobStateOn(m Machine, this, name string) string {
	if m.ID == this || m.ID == "" {
		home, _ := os.UserHomeDir()
		on, _ := jobOn(job{Name: name}, home)
		return map[bool]string{true: "on", false: "off"}[on]
	}
	if m.Windows || m.leftAlone() != "" || m.Refused != "" {
		return ""
	}
	answer, err := runProbe(m, this, `export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"; systemctl --user is-enabled lmice-`+name+`.timer 2>/dev/null`, 30*time.Second)
	if err != nil {
		return ""
	}
	if strings.TrimSpace(answer) == "enabled" {
		return "on"
	}
	return "off"
}
