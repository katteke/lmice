// lmice schedules on Linux: one device's own jobs, its systemd user timers
// lmice-* (launchd agents com.linuxmice.* on a Mac reached over SSH, state
// only), read by one sh script here or over the fleet's SSH; a server of
// attention.toml lists its system timers, LinuxMice's and those of the
// projects that own part of it. `on|off NAME` switches one through its own
// command (`lmice NAME schedule on|off`). A native Windows device's tasks
// are read in PowerShell (schedules.go).
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
)

// schedulesTimeout is how long one device's read may take.
const schedulesTimeout = 60 * time.Second

// schedulesLingerOff is what a report says when linger is off; lmice
// schedules on NAME turns it on.
const schedulesLingerOff = "they stop when this account's last login ends, as systemd's linger is off: lmice schedules on NAME turns it on (loginctl enable-linger, no root for one's own account)"

// switchableSchedules are the schedules a command switches (`lmice NAME
// schedule on|off`) and what each does, in the order said.
var switchableSchedules = [][2]string{
	{"attention", "check what needs you every 30 minutes and notify"},
	{"backups", "pull backups from other machines daily"},
	{"github", "copy your GitHub repositories nightly"},
	{"tests", "run the repositories' tests nightly"},
	{"fleet", "capture and commit the fleet nightly"},
	{"https", "renew HTTPS certificates daily"},
	{"conversations", "keep Claude and Codex conversation history on both devices, nightly"},
	{"tools", "install newer releases of lmice and every tool installed from one, daily and after a restart"},
	// lmice-go's jobs (jobs.go: one helper writes every one).
	{"clean", "check the disk every 5 minutes; when it is critical, clear rebuildable build output"},
	{"malware", "scan the folders where files arrive for known malware, daily"},
	{"heat", "note the CPU's temperature and what used the CPU, every minute"},
	{"checkouts", "pull the fleet file's checkouts on this device every hour, fast-forward only"},
	{"pages", "copy the pages the fleet file declares to this machine, daily"},
}

func switchableNames() []string {
	names := make([]string, len(switchableSchedules))
	for i, s := range switchableSchedules {
		names[i] = s[0]
	}
	return names
}

// timersScript lists a device's own jobs, one timer= line each
// (name|on|next|last|result|about), and whether the account lingers.
const timersScript = `export LC_ALL=C
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
if command -v systemctl >/dev/null 2>&1; then
  for f in "$HOME"/.config/systemd/user/lmice-*.timer; do
    [ -e "$f" ] || continue
    n=$(basename "$f" .timer)
    on=0; systemctl --user is-enabled "$n.timer" >/dev/null 2>&1 && on=1
    next=$(systemctl --user show "$n.timer" -p NextElapseUSecRealtime --value 2>/dev/null)
    last=$(systemctl --user show "$n.timer" -p LastTriggerUSec --value 2>/dev/null)
    result=$(systemctl --user show "$n.service" -p Result --value 2>/dev/null)
    about=$(systemctl --user show "$n.service" -p Description --value 2>/dev/null | tr '|' ' ')
    echo "timer=${n#lmice-}|$on|$next|$last|$result|$about"
  done
  # systemd stops a user's timers when the last login ends, unless lingering.
  command -v loginctl >/dev/null 2>&1 && echo "linger=$(loginctl show-user "$(id -un)" -p Linger --value 2>/dev/null)"
elif command -v launchctl >/dev/null 2>&1; then
  disabled=$(launchctl print-disabled "gui/$(id -u)" 2>/dev/null || true)
  for f in "$HOME"/Library/LaunchAgents/com.linuxmice.*.plist; do
    [ -e "$f" ] || continue
    n=$(basename "$f" .plist); n=${n#com.linuxmice.}
    on=0; launchctl list 2>/dev/null | grep -q "com.linuxmice.$n$" && on=1
    printf '%s\n' "$disabled" | grep -q "\"com.linuxmice.$n\" => disabled" && on=0
    status=$(launchctl list 2>/dev/null | awk -v l="com.linuxmice.$n" '$3==l {print $2}')
    result=; [ -n "$status" ] && { [ "$status" = 0 ] && result=success || result=failed; }
    echo "timer=$n|$on|||$result|launchd agent com.linuxmice.$n"
  done
fi
true
`

// serverTimersScript lists a server's system timers that LinuxMice put
// there (lmice-*) and those of the projects that own part of it
// (attention.toml's [[server.owner]] prefixes, such as webapps), each
// marked with its project; a project or prefix that is not a plain word is
// left out.
func serverTimersScript(owners []Owner) string {
	plain := func(word string) bool {
		return word != "" && strings.Trim(word, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") == ""
	}
	arms := "    lmice-*) o=; n=${n#lmice-} ;;\n"
	for _, o := range owners {
		if !plain(o.Project) {
			continue
		}
		for _, prefix := range o.Prefix {
			if plain(prefix) {
				arms += fmt.Sprintf("    %s*) o=' [%s]' ;;\n", prefix, o.Project)
			}
		}
	}
	return `export LC_ALL=C
systemctl list-unit-files --type=timer --no-legend --plain 2>/dev/null | awk '{print $1}' | while read -r t; do
  n=${t%.timer}
  case "$n" in
` + arms + `    *) continue ;;
  esac
  s=$(systemctl show "$t" -p Unit --value 2>/dev/null)
  on=0; systemctl is-enabled "$t" >/dev/null 2>&1 && on=1
  next=$(systemctl show "$t" -p NextElapseUSecRealtime --value 2>/dev/null)
  last=$(systemctl show "$t" -p LastTriggerUSec --value 2>/dev/null)
  result=$(systemctl show "$s" -p Result --value 2>/dev/null)
  about=$(systemctl show "$s" -p Description --value 2>/dev/null | tr '|' ' ')
  echo "timer=$n|$on|$next|$last|$result|$about$o"
done
true
`
}

// parseTimers reads the scripts' answer.
func parseTimers(device, output string) SchedulesReport {
	schedules := []Schedule{}
	clean := func(text string) string {
		text = strings.TrimSpace(text)
		if text == "n/a" || text == "0" {
			return ""
		}
		return text
	}
	lingerNo := false
	for _, line := range strings.Split(output, "\n") {
		if strings.TrimSpace(line) == "linger=no" {
			lingerNo = true
		}
		value, ok := strings.CutPrefix(line, "timer=")
		if !ok {
			continue
		}
		f := strings.SplitN(value, "|", 6)
		if len(f) < 6 {
			continue
		}
		s := Schedule{Name: f[0], About: strings.TrimSpace(f[5]), On: f[1] == "1", Next: clean(f[2]), Last: clean(f[3])}
		if i := slices.IndexFunc(switchableSchedules, func(k [2]string) bool { return k[0] == s.Name }); i >= 0 {
			s.About, s.Switchable = switchableSchedules[i][1], true
		} else if strings.HasPrefix(s.About, "launchd agent com.linuxmice.") {
			s.Switchable = true
		}
		switch strings.TrimSpace(f[4]) {
		case "success":
			// systemd reports success for a service that never ran.
			if s.Last != "" {
				s.LastResult = "success"
			}
		case "":
		default:
			s.LastResult = "failed"
		}
		schedules = append(schedules, s)
	}
	sort.SliceStable(schedules, func(i, j int) bool { return schedules[i].Name < schedules[j].Name })
	on, failed := 0, 0
	for _, s := range schedules {
		if s.On {
			on++
			if s.LastResult == "failed" {
				failed++
			}
		}
	}
	r := SchedulesReport{SchemaVersion: schedulesSchema, Device: device, Status: "ok", Schedules: schedules, LingerOff: lingerNo && on > 0}
	r.Detail = fmt.Sprintf("%d schedule(s), %d on", len(schedules), on)
	if failed > 0 {
		r.Detail += fmt.Sprintf(", %d failed last time", failed)
	}
	if r.LingerOff {
		r.Detail += "; " + schedulesLingerOff
	}
	if failed > 0 || r.LingerOff {
		r.Status = "warn"
	}
	return r
}

// unreadSchedules is a report of a device that did not answer.
func unreadSchedules(device, why string) SchedulesReport {
	return SchedulesReport{SchemaVersion: schedulesSchema, Device: device, Status: "error", Detail: why, Schedules: []Schedule{}}
}

// fleetSchedules is lmice schedules on Linux: one device's jobs, or a
// switch.
func fleetSchedules(opts cli.Options, out io.Writer) error {
	usage := "(usage: lmice schedules [on|off NAME] [-d DEVICE] [-o json])"
	if opts.Fleet {
		return cli.UsageError("lmice schedules reads one device (-d DEVICE), not --fleet " + usage)
	}
	if len(opts.Devices) > 1 {
		return cli.UsageError("lmice schedules reads one device: -d DEVICE once " + usage)
	}
	device := ""
	if len(opts.Devices) == 1 {
		device = opts.Devices[0]
	}
	switch {
	case len(opts.Rest) == 0:
		return writeSchedules(opts, deviceSchedules(newToolsFleet(opts.Config), device), out)
	case opts.Rest[0] != "on" && opts.Rest[0] != "off":
		return cli.UsageError(fmt.Sprintf("lmice schedules: unexpected %q %s", opts.Rest[0], usage))
	case len(opts.Rest) == 1:
		return bareError{cli.UsageError(fmt.Sprintf("name the job: lmice schedules %s NAME (attention, backups, github, tests, fleet or https)", opts.Rest[0]))}
	case len(opts.Rest) > 2:
		return cli.UsageError(fmt.Sprintf("lmice schedules %s: unexpected %q %s", opts.Rest[0], opts.Rest[2], usage))
	}
	if opts.Rest[0] == "on" {
		if err := schedulesMoveRefusal(opts.Rest[1], device, newToolsFleet(opts.Config).this); err != nil {
			return err
		}
	}
	return switchSchedule(opts, opts.Rest[1], opts.Rest[0] == "on", device, out)
}

// schedulesMoveRefusal refuses to turn on a job that moves data when this
// device or the one named keeps its data on it (ADR 0120), before the
// question, as the data boundary refuses `lmice NAME schedule on` there.
func schedulesMoveRefusal(name, device, this string) error {
	if !slices.Contains(fleetMovingSchedules(), name) {
		return nil
	}
	stays := localDevices()
	for _, d := range []string{device, this} {
		if d == "" || !slices.Contains(stays, d) {
			continue
		}
		source := "in the fleet file"
		if d == this && dataMarkedHere() {
			source = "in this device's ~/.config/linuxmice/data.toml"
		}
		return fmt.Errorf("%s keeps its data on it (data = \"local\" %s): `lmice %s schedule` turns on a timer that copies data between devices, so it is not turned on with %s at either end. Nothing was read or copied. lmice still manages %s: lmice health -d %s, lmice inventory -d %s, lmice services -d %s, lmice tweaks -d %s", d, source, name, d, d, d, d, d, d)
	}
	return nil
}

// deviceSchedules reads one device's jobs ("" this one): a native Windows
// device's Task Scheduler tasks, a server's system timers, else its lmice
// timers. A device whose data stays on it with a job on that moves data
// says so, as lmice fleet diff does.
func deviceSchedules(fleet *toolsFleet, device string) SchedulesReport {
	if device == "" {
		device = fleet.this
	}
	var m *Machine
	known := device == fleet.this
	if !known && fleet.load() == nil {
		for i := range fleet.machines {
			// A fleet device of that name before a server of it.
			if fleet.machines[i].ID == device && (m == nil || m.Kind == "server") {
				m = &fleet.machines[i]
			}
		}
		known = m != nil
	}
	var report SchedulesReport
	switch {
	case !known && fleet.err == nil:
		report = unreadSchedules(device, "unknown fleet device: "+device)
	case m != nil && m.Windows && m.Kind == "device":
		return readWindowsSchedules(*m, fleet.this)
	case m != nil && m.Kind == "server":
		r := runOn(*m, fleet.this, []string{"sh", "-s"}, shellBlock(serverTimersScript(m.Owners)), schedulesTimeout)
		text, status, why := serverAnswer(*m, r)
		report = parseTimers(device, text)
		if status != "" {
			report = unreadSchedules(device, why)
		}
		report.Server = true
	default:
		_, text, miss := fleet.run(device, timersScript, schedulesTimeout)
		report = parseTimers(device, text)
		if miss != nil {
			report = unreadSchedules(device, miss.detail)
		}
	}
	if moving := schedulesMovingData(fleet, report); len(moving) > 0 {
		report.Status = "warn"
		report.Detail += fmt.Sprintf("; %s would move data on a device whose data stays on it (data = \"local\"): lmice schedules off NAME -d %s", strings.Join(moving, ", "), report.Device)
	}
	return report
}

// schedulesMovingData are the jobs on in report that move data, on a
// device whose data stays on it (ADR 0120).
func schedulesMovingData(fleet *toolsFleet, report SchedulesReport) []string {
	stays := report.Device == fleet.this && dataMarkedHere()
	if fleet.load() == nil {
		for _, m := range fleet.machines {
			stays = stays || m.ID == report.Device && m.Data == dataLocal
		}
	}
	if !stays {
		return nil
	}
	moving := fleetMovingSchedules()
	var on []string
	for _, s := range report.Schedules {
		if s.On && slices.Contains(moving, s.Name) {
			on = append(on, s.Name)
		}
	}
	return on
}

// timersText is a Linux device's or a server's report as text.
func timersText(r SchedulesReport) string {
	lines := []string{fmt.Sprintf("Schedules on %s: %s", r.Device, r.Detail)}
	for _, s := range r.Schedules {
		state := "off"
		if s.On {
			state = "on"
		}
		line := fmt.Sprintf("  %-10s %-3s %s", s.Name, state, s.About)
		if s.Next != "" {
			line += "; next " + s.Next
		}
		switch {
		case s.LastResult == "failed":
			line += fmt.Sprintf("; FAILED last time (%s)", s.Last)
		case s.LastResult == "success" && s.Last != "":
			line += "; last " + s.Last
		}
		lines = append(lines, line)
	}
	if r.Status == "error" || r.Server {
		return strings.Join(lines, "\n")
	}
	var missing []string
	var here *modulesHere
	for _, name := range switchableNames() {
		if slices.ContainsFunc(r.Schedules, func(s Schedule) bool { return s.Name == name }) {
			continue
		}
		// A schedule of a module that is off here (the router's, where no
		// router is set up) is not one to suggest.
		if m := lmiceModuleOf(name); m != nil {
			if here == nil {
				h := readModulesHere()
				here = &h
			}
			if !here.on(m.ID) {
				continue
			}
		}
		missing = append(missing, name)
	}
	if len(missing) > 0 {
		lines = append(lines, fmt.Sprintf("  not set up here: %s (lmice schedules on NAME)", strings.Join(missing, ", ")))
	}
	return strings.Join(lines, "\n")
}

// schedulesSwitchRun runs one of lmice's command lines, `lmice --yes NAME
// schedule on|off`, through its front door (a variable for tests): its
// stdout, then its stderr, and how it ended.
var schedulesSwitchRun = func(args []string) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.Command(self, args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	return stdout.String() + stderr.String(), err
}

// launchAgentRun runs a shell script on a device ("" for this machine) to
// inspect or switch a macOS LaunchAgent (a variable for tests).
var launchAgentRun = func(config, device, script string) (bool, string, error) {
	if device == "" {
		if runtime.GOOS != "darwin" {
			return false, "", nil
		}
		out, err := exec.Command("sh", "-c", script).CombinedOutput()
		return err == nil, string(out), err
	}
	fleet := newToolsFleet(config)
	if fleet.load() == nil {
		if m, err := fleet.machine(device); err == nil && (m.Windows || m.Kind == "server") {
			return false, "", nil
		}
	}
	ok, out, miss := fleet.run(device, script, schedulesTimeout)
	if miss != nil {
		return false, out, errors.New(miss.detail)
	}
	return ok, out, nil
}

func launchAgentExists(config, device, name string) bool {
	if !cli.PlainName(name) {
		return false
	}
	script := fmt.Sprintf(`if command -v launchctl >/dev/null 2>&1 && [ -f "$HOME/Library/LaunchAgents/com.linuxmice.%s.plist" ]; then echo found; fi`, name)
	ok, out, err := launchAgentRun(config, device, script)
	return err == nil && ok && strings.TrimSpace(out) == "found"
}

func switchLaunchAgent(opts cli.Options, name string, on bool, device string, out io.Writer) (err error) {
	state := map[bool]string{true: "on", false: "off"}[on]
	question := fmt.Sprintf("Turn the %s schedule %s?", name, state)
	if device != "" {
		question = fmt.Sprintf("Turn the %s schedule %s on %s?", name, state, device)
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() {
		changes.RecordApproved("schedules."+state, question, err)
	}()
	var script string
	if on {
		script = fmt.Sprintf(`uid=$(id -u)
label="com.linuxmice.%s"
plist="$HOME/Library/LaunchAgents/$label.plist"
launchctl enable "gui/$uid/$label" || exit 1
launchctl bootstrap "gui/$uid" "$plist" 2>/dev/null || launchctl print "gui/$uid/$label" >/dev/null 2>&1 || exit 1
echo "the %s schedule is on (launchd agent $label enabled)"`, name, name)
	} else {
		script = fmt.Sprintf(`uid=$(id -u)
label="com.linuxmice.%s"
launchctl disable "gui/$uid/$label" || exit 1
launchctl bootout "gui/$uid/$label" 2>/dev/null || true
if launchctl print "gui/$uid/$label" >/dev/null 2>&1; then
  echo "still loaded: $label" >&2
  exit 1
fi
echo "the %s schedule is off (launchd agent $label disabled)"`, name, name)
	}
	ok, text, runErr := launchAgentRun(opts.Config, device, script)
	text = strings.TrimSpace(text)
	if runErr != nil {
		if text != "" {
			return errors.New(text)
		}
		return runErr
	}
	if !ok {
		if text == "" {
			text = fmt.Sprintf("could not switch launchd agent com.linuxmice.%s %s", name, state)
		}
		return errors.New(text)
	}
	return sayLine(opts, out, text)
}

// switchSchedule is lmice schedules on|off NAME: it asks, then runs that
// command's own schedule on|off, so each keeps its own timer file and
// checks. A timer turned on here also needs the account to linger, or
// systemd stops it at the last logout: a server nobody stays logged in to
// ran nothing on its own (seen on a fresh head). Linger for one's own
// account needs no root (logind's set-self-linger).
func switchSchedule(opts cli.Options, name string, on bool, device string, out io.Writer) (err error) {
	if !slices.Contains(switchableNames(), name) {
		if launchAgentExists(opts.Config, device, name) {
			return switchLaunchAgent(opts, name, on, device, out)
		}
		return fmt.Errorf("%s is not a schedule lmice switches; these are: %s", name, strings.Join(switchableNames(), ", "))
	}
	state := map[bool]string{true: "on", false: "off"}[on]
	question := fmt.Sprintf("Turn the %s schedule %s?", name, state)
	if device != "" {
		question = fmt.Sprintf("Turn the %s schedule %s on %s?", name, state, device)
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	args := []string{"--yes", name, "schedule", state}
	if device != "" {
		args = append(args, "--device", device)
	}
	// The job's own command records the change itself, with what it wrote
	// and who started it (USER and the agent's or GUI's marker reach it
	// through the environment), so this one records only when that record
	// is missing: a run that ended before it got that far.
	logged := innerChangeLogged(changes.Command(args))
	defer func() {
		if !logged() {
			changes.RecordApproved("schedules."+state, question, err)
		}
	}()
	text, runErr := schedulesSwitchRun(args)
	var kept []string
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(line, "yes:") && !strings.HasPrefix(line, "audit:") {
			kept = append(kept, line)
		}
	}
	text = strings.TrimSpace(strings.Join(kept, "\n"))
	if runErr != nil {
		return errors.New(text)
	}
	if on && device == "" && runtime.GOOS == "linux" && lingerOff() {
		turned := exec.Command("loginctl", "enable-linger").Run() == nil
		if turned && !lingerOff() {
			text += "\nlinger on for this account (loginctl enable-linger): its timers run while nobody is logged in"
		} else {
			text += "\nthis account's timers stop at its last logout, as systemd's linger is off and loginctl enable-linger was refused: sudo loginctl enable-linger $USER"
		}
	}
	return sayLine(opts, out, text)
}

// innerChangeLogged notes where the change log ends now; the function it
// gives says whether a record of command was written to it since.
func innerChangeLogged(command string) func() bool {
	path := changes.Path()
	var from int64
	if info, err := os.Stat(path); err == nil {
		from = info.Size()
	}
	return func() bool {
		file, err := os.Open(path)
		if err != nil {
			return false
		}
		defer file.Close()
		if info, err := file.Stat(); err != nil || info.Size() < from {
			from = 0
		}
		tail, err := io.ReadAll(io.NewSectionReader(file, from, 1<<62))
		if err != nil {
			return false
		}
		for _, line := range changeLines(string(tail)) {
			var e struct {
				Details map[string]string `json:"details"`
			}
			if json.Unmarshal([]byte(line), &e) == nil && e.Details["command"] == command {
				return true
			}
		}
		return false
	}
}

// lingerOff: systemd's linger is off for this account; false where
// loginctl does not answer (no systemd).
func lingerOff() bool {
	raw, _ := exec.Command("sh", "-c", `loginctl show-user "$(id -un)" -p Linger --value 2>/dev/null`).Output()
	return strings.TrimSpace(string(raw)) == "no"
}
