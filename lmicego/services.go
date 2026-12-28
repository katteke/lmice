// lmice services: every service on a device in one list, a service's
// recent logs and a restart (ADR 0071): the system and user units and
// timers the person added, Docker containers, launchd agents on a Mac and
// the services on a Windows PC that are not Windows' own, each active or
// not, and anything failed. `logs NAME` and `restart NAME` find NAME as a
// container, then a user service, then a system one.
//
// Moved from Rust (ADR 0104) with the same text and the same JSON
// (linuxmice.services.v1, linuxmice.services.logs.v1). The list is read by a
// probe on the machine, never by a person's command:
//
//   - this device: the probe in Go, in this process;
//   - another Linux device or a server: one SSH call that runs `lmice-go
//     probe services` there, and the shell probe (services-probe.sh, the one
//     lmice sent before) where lmice-go is missing, older than the probe, or
//     has no Go probe for that system yet (macOS and WSL);
//   - a plain Windows PC: services.ps1 in PowerShell over its own SSH.
//
// logs and restart send services-unit.sh (PowerShell on a Windows PC),
// which looks the name up and acts on what it found; a name reaches it only
// after validServiceName said it is one.
//
//	lmice services [-d D] [-o json]
//	lmice services --fleet [-o json]   what runs where (servicesfleet.go)
//	lmice services logs NAME [-d D] [--lines N] [-o json]
//	lmice services restart NAME [-d D] [-y|-n]
package main

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"slices"
	"strconv"
	"strings"
	"time"
)

//go:embed services-probe.sh
var servicesShellProbe string

//go:embed services-unit.sh
var servicesUnitShell string

//go:embed services.ps1
var servicesWindowsProbe string

const (
	servicesSchema     = "linuxmice.services.v1"
	servicesLogsSchema = "linuxmice.services.logs.v1"
	// servicesTimeout bounds one machine's answer, as lmice's did.
	servicesTimeout = 60 * time.Second
	// servicesProbeLimit stops the Go probe's own calls first, so one that
	// hangs still leaves an answer within servicesTimeout.
	servicesProbeLimit = 45 * time.Second
)

const servicesOptions = `The list has the system services and timers in /etc/systemd/system that
are files of their own, the user's in ~/.config/systemd/user, every failed
unit, every Docker container (through sudo -n when docker needs it), the
launchd agents in ~/Library/LaunchAgents on a Mac and, on a Windows PC, the
services whose program is not under C:\Windows. A container that exited
counts as stopped unexpectedly.

On Linux each one also shows when it was last used, so what nothing uses
any more stands out: the newest journal line about the unit (a timer's:
about it or the service it starts) or a container's newest log line: "5 h",
"3 d"; "> 2 d" when the journal has nothing about it, as far back as it
reaches (a journal may keep only days); "never" for a container that has
logged nothing since it was created. JSON has it as last_used,
not_used_since (both RFC 3339) or never_used. It is unknown, and
left out, on macOS, on Windows, in WSL, on a device whose lmice-go is
older, and for a system unit when this user cannot read the system's
journal (not in the adm or systemd-journal group).

Options:
  logs NAME            recent logs of a service, timer or container (NAME is
                       looked up as a container, then a user service, then a
                       system one; a Windows service's come from the System and
                       Application event logs of the last 7 days); a system
                       service's restarts of the last 7 days come first, each
                       with the unit that did it when the journal shows one
                       (restart_days in attention.toml)
  restart NAME        restart it: asks first, and the change is in lmice changes
      --lines N        with logs: how many lines, 1 to 2000 (default 100)
  -d, --device D       a fleet device or server instead of this one; given
                       twice or more, the --fleet list for those
      --fleet          what runs where: every device's and server's running
                       services, containers and programs listening for other
                       machines (TCP, beyond the operating system's own) in one
                       list grouped by service, and a warning (exit 4) when the
                       same self-hosted service runs on more than one device,
                       with each copy's start time and its HTTP requests and
                       log lines of the last 24 hours; and, critical, a service
                       a device declares that has stopped (the services of
                       each integration the fleet file says it runs, runs =
                       ["ID"], the fleet file's services) or a check of the
                       fleet file that does not answer there, each with since
                       when and the line that starts it; a unit disabled or
                       masked at boot and what an integration calls optional
                       are off on purpose; and a warning per machine for its
                       listeners open to anyone on the internet (lmice
                       ports) that its public_ports do not list (a device's
                       [[device]] in the fleet file, a server's [[server]] in
                       attention.toml: public_ports = ["443/tcp", "51820/udp",
                       "22"], a port alone for both protocols)
  -y                   restart without asking
  -n                   say what it would restart, and restart nothing
  -o json              JSON: linuxmice.services.v1, linuxmice.services.fleet.v1
                       with --fleet, or linuxmice.services.logs.v1 for logs
                       (restart answers in one line of text)
NAME is letters, digits and @._-: only.
`

// Service is one service, timer, container or agent. The field order is
// the JSON's.
type Service struct {
	// Kind: system, user, container, launchd or windows.
	Kind string `json:"kind"`
	Name string `json:"name"`
	// State: active, failed, inactive, running, exited, ...
	State string `json:"state"`
	// Detail: the enabled state for units, the image for containers.
	Detail string `json:"detail"`
	// LastUsed: when it was last used, RFC 3339 (UTC): the newest journal
	// line about the unit (a timer's: about it or its service) or a
	// container's newest log line. Absent when unknown: macOS, Windows,
	// WSL, a device whose lmice-go is older, a journal this user cannot
	// read.
	LastUsed string `json:"last_used,omitempty"`
	// NotUsedSince: the journal has no line about the unit; it reaches
	// back to this time (RFC 3339, UTC), which may be only days.
	NotUsedSince string `json:"not_used_since,omitempty"`
	// NeverUsed: a container that has logged nothing since it was created.
	NeverUsed bool `json:"never_used,omitempty"`
}

type ServicesReport struct {
	Schema   string    `json:"schema_version"`
	Device   string    `json:"device"`
	Services []Service `json:"services"`
	Failed   int       `json:"failed"`
	Detail   string    `json:"detail"`
	// Probe and ProbeNote, a Windows PC's: which reader answered, go (the
	// PC's own lmice.exe) or powershell, and why lmice.exe did not
	// (exefirst.go).
	Probe     string `json:"probe,omitempty"`
	ProbeNote string `json:"probe_note,omitempty"`
}

type LogsReport struct {
	Schema string `json:"schema_version"`
	Device string `json:"device"`
	Name   string `json:"name"`
	// Kind: container, user, system, launchd or "windows service (...)".
	Kind  string   `json:"kind"`
	Lines []string `json:"lines"`
	// Restarts: a system service's restarts in the last RestartDays days,
	// each with who did it (from the journal; absent for other kinds).
	Restarts    *UnitRestarts `json:"restarts,omitempty"`
	RestartDays int           `json:"restart_days,omitempty"`
	// History is the restarts in words, as the text shows them first.
	History string `json:"history,omitempty"`
}

// servicesCall is what follows `services` on the command line.
type servicesCall struct {
	verb, name string
	lines      uint64
}

// cmdServices is `lmice services` in the command table (main.go): its help and how it runs.
var cmdServices = Command{
	Name:       "services",
	About:      "Every service on a device in one list: the system and user services and timers the person added, Docker containers, launchd agents on a Mac and a Windows PC's services that are not Windows' own, each active or not, when each was last used (Linux), and anything failed; `logs NAME` shows one's recent logs (a system service's restarts of the last 7 days first, each with who did it), `restart NAME` restarts it (NAME is looked up as a container, then a user service, then a system one)",
	Example:    "lmice services --device D; lmice services logs NAME --device D; lmice services restart NAME --device D",
	Changes:    true,
	Data:       dataMachine,
	words:      true,
	options:    servicesOptions,
	run:        runServices,
	Systems:    []string{"windows", "mac"},
	Controller: true,
}

func runServices(opts cli.Options, out io.Writer) error {
	call, err := servicesArgs(opts.Rest)
	if err != nil {
		return err
	}
	if opts.Fleet || len(opts.Devices) > 1 {
		if call.verb != "" {
			return cli.UsageError(fmt.Sprintf("lmice services %s acts on one device: -d D", call.verb))
		}
		return runServicesFleet(opts, out)
	}
	switch call.verb {
	case "logs":
		return serviceLogs(opts, out, call.name, call.lines)
	case "restart":
		return restartService(opts, out, call.name)
	}
	this, m, err := oneMachine(opts)
	if err != nil {
		return err
	}
	output, err := servicesAnswer(m, this)
	if err != nil {
		return err
	}
	r := parseServices(m.ID, output)
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	_, err = fmt.Fprintln(out, textServices(r))
	return err
}

// servicesArgs reads nothing (the list), `logs NAME [--lines N]` or
// `restart NAME`, as lmice's clap did.
func servicesArgs(rest []string) (servicesCall, error) {
	call := servicesCall{lines: 100}
	usage := func(format string, args ...any) (servicesCall, error) {
		return servicesCall{}, cli.UsageError(fmt.Sprintf(format, args...) + " (lmice services --help)")
	}
	var words []string
	linesGiven := false
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		flag, value, inline := strings.Cut(arg, "=")
		switch {
		case arg == "--":
			words = append(words, rest[i+1:]...)
			i = len(rest)
		case flag == "--lines":
			if !inline {
				if i+1 >= len(rest) {
					return usage("--lines needs a value")
				}
				i++
				value = rest[i]
			}
			n, err := strconv.ParseUint(value, 10, 32)
			if err != nil {
				return usage("--lines takes a whole number, not %q", value)
			}
			call.lines, linesGiven = n, true
		case strings.HasPrefix(arg, "-"):
			return usage("lmice services: unexpected %q", arg)
		default:
			words = append(words, arg)
		}
	}
	if len(words) > 0 {
		call.verb = words[0]
		switch {
		case call.verb != "logs" && call.verb != "restart":
			return usage("lmice services: unexpected %q; the words it takes are logs and restart", call.verb)
		case len(words) == 1:
			return usage("lmice services %s needs the NAME of a service, timer or container", call.verb)
		case len(words) > 2:
			return usage("lmice services %s: unexpected %q", call.verb, words[2])
		}
		call.name = words[1]
	}
	if linesGiven && call.verb != "logs" {
		return usage("--lines is for lmice services logs")
	}
	return call, nil
}

// validServiceName: letters, digits and @._-:, not starting with -, at most
// 128 characters, so a name is safe inside single quotes in sh and
// PowerShell and is never taken for an option.
func validServiceName(name string) bool {
	if name == "" || len(name) > 128 || strings.HasPrefix(name, "-") {
		return false
	}
	return onlyBytes(name, func(c byte) bool { return isAlnum(c) || strings.IndexByte("@._-:", c) >= 0 })
}

var errServiceName = errors.New("service names are letters, digits and @._-:")

// servicesAnswer is what the machine's probe printed: the Go probe here,
// the remote script elsewhere, PowerShell on a Windows PC.
func servicesAnswer(m Machine, this string) (string, error) {
	if m.Windows {
		// The PC's own lmice.exe first (probe services), services.ps1 on
		// PowerShell the fallback in the same login (exefirst.go).
		if m.ID != this && m.leftAlone() != "" {
			return "", fmt.Errorf("%s: %s", m.ID, m.leftAlone())
		}
		stdout, stderr, r, err := ranOutput(m, this, exeFirstRun(m, this, "services", servicesWindowsProbe, servicesTimeout))
		if err != nil {
			return "", err
		}
		if r.TimedOut || r.Truncated {
			lines := rustLines(stdout + stderr)
			return "", fmt.Errorf("%s: %s", m.ID, lines[len(lines)-1])
		}
		return stdout + stderr + "\n" + exeFallbackFacts("services", stdout, stderr), nil
	}
	if m.ID == this {
		facts, err := servicesFacts(servicesProbeLimit)
		if err == nil {
			return strings.Join(facts, "\n") + "\n", nil
		}
		if !errors.As(err, new(noGoProbe)) {
			return "", fmt.Errorf("%s: %v", m.ID, err)
		}
		return wholeAnswer(m, this, servicesShellProbe, servicesWindowsProbe, servicesTimeout)
	}
	return wholeAnswer(m, this, servicesRemoteScript(), servicesWindowsProbe, servicesTimeout)
}

// servicesRemoteScript runs the machine's own lmice-go probe and falls back
// to the shell probe where there is no lmice-go, or one older than the
// probe (a roll reaches devices one by one), or no Go probe for its system.
// Both print the same facts.
func servicesRemoteScript() string {
	return goProbeScript("services", servicesShellProbe)
}

// parseServices reads the facts a probe printed: svc=KIND|NAME|STATE|DETAIL,
// one a line; a unit listed again as failed (systemctl --failed) is marked
// failed in its first place, note= says why the list may be empty, and
// used=KIND|NAME|WHEN (Unix seconds, "none since SECONDS" or never) says
// when one was last used.
func parseServices(device, output string) ServicesReport {
	r := ServicesReport{Schema: servicesSchema, Device: device, Services: []Service{}}
	note := ""
	var used []string
	for _, line := range rustLines(output) {
		line = strings.TrimSuffix(line, "\r")
		if value, ok := strings.CutPrefix(line, "probe="); ok {
			r.Probe = value
			continue
		}
		if value, ok := strings.CutPrefix(line, "probe_note="); ok {
			r.ProbeNote = value
			continue
		}
		if value, ok := strings.CutPrefix(line, "note="); ok && note == "" {
			note = "; " + value
			continue
		}
		if value, ok := strings.CutPrefix(line, "used="); ok {
			used = append(used, value)
			continue
		}
		value, ok := strings.CutPrefix(line, "svc=")
		if !ok {
			continue
		}
		parts := strings.SplitN(value, "|", 4)
		if len(parts) != 4 {
			continue
		}
		kind, name, state, detail := parts[0], parts[1], parts[2], parts[3]
		seen := false
		for i := range r.Services {
			if r.Services[i].Kind == kind && r.Services[i].Name == name {
				if state == "failed" {
					r.Services[i].State = "failed"
				}
				seen = true
				break
			}
		}
		if seen {
			continue
		}
		if state == "" {
			state = "unknown"
		}
		r.Services = append(r.Services, Service{Kind: kind, Name: name, State: state, Detail: detail})
	}
	for _, value := range used {
		parts := strings.SplitN(value, "|", 3)
		if len(parts) != 3 {
			continue
		}
		for i := range r.Services {
			if r.Services[i].Kind != parts[0] || r.Services[i].Name != parts[1] {
				continue
			}
			since, none := strings.CutPrefix(parts[2], "none since ")
			if parts[2] == "never" {
				r.Services[i].NeverUsed = true
			} else if seconds, err := strconv.ParseInt(since, 10, 64); err == nil && seconds > 0 {
				at := time.Unix(seconds, 0).UTC().Format(time.RFC3339)
				if none {
					r.Services[i].NotUsedSince = at
				} else {
					r.Services[i].LastUsed = at
				}
			}
			break
		}
	}
	for _, s := range r.Services {
		if s.State == "failed" || s.State == "exited" && s.Kind == "container" {
			r.Failed++
		}
	}
	// "0 service(s)" from a machine without systemd would read as "nothing
	// runs".
	r.Detail = fmt.Sprintf("%d service(s), %d failed or stopped unexpectedly%s", len(r.Services), r.Failed, note)
	return r
}

func textServices(r ServicesReport) string {
	return servicesText(r, time.Now())
}

// servicesText is the list as of now: with a last used column (and a line
// naming the columns) when the probe said when any was last used, as
// before when it said nothing of it (macOS, Windows, an older probe).
func servicesText(r ServicesReport, now time.Time) string {
	lines := []string{r.Device + ": " + r.Detail}
	known := slices.ContainsFunc(r.Services, func(s Service) bool { return usedAge(s, now) != "unknown" })
	if known {
		lines = append(lines, fmt.Sprintf("  %-9s %-10s %-44s %-9s %s", "kind", "state", "name", "last used", "detail"))
	}
	for _, s := range r.Services {
		if known {
			lines = append(lines, fmt.Sprintf("  %-9s %-10s %-44s %-9s %s", s.Kind, s.State, s.Name, usedAge(s, now), s.Detail))
			continue
		}
		lines = append(lines, fmt.Sprintf("  %-9s %-10s %-44s %s", s.Kind, s.State, s.Name, s.Detail))
	}
	return strings.Join(lines, "\n")
}

// usedAge is how long ago a service was last used: "12 min", "5 h", "3 d",
// "> 2 d" (not as far back as the journal reaches), "never" (a container
// that never logged), or "unknown".
func usedAge(s Service, now time.Time) string {
	if s.NeverUsed {
		return "never"
	}
	if at, err := time.Parse(time.RFC3339, s.NotUsedSince); err == nil {
		return "> " + ageWords(now.Sub(at))
	}
	at, err := time.Parse(time.RFC3339, s.LastUsed)
	if err != nil {
		return "unknown"
	}
	return ageWords(now.Sub(at))
}

// ageWords is a time span in one unit: "12 min", "5 h", "3 d".
func ageWords(d time.Duration) string {
	d = max(d, 0)
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d/time.Minute))
	case d < 24*time.Hour:
		return fmt.Sprintf("%d h", int(d/time.Hour))
	}
	return fmt.Sprintf("%d d", int(d/(24*time.Hour)))
}

// unitScript is services-unit.sh for one name, action (logs or restart)
// and number of lines; the name was checked by validServiceName, so it is
// safe inside single quotes. For logs, a system service's restarts come
// first (restart_history: actors.sh and restarts.sh, read-only).
func unitScript(name, action string, lines uint64) string {
	history := "restart_history() { :; }\n"
	if action == "logs" {
		_, days := restartSettings()
		history = "restart_history() {\n" + actorsScript + restartScript(days) + "\n}\n"
	}
	return fmt.Sprintf("n='%s'\naction=%s\nlines=%d\n", name, action, lines) + history + servicesUnitShell
}

// windowsUnitScript is logs or restart for a Windows service, word for
// word what lmice sent; the name was checked by validServiceName, so it is
// safe inside single quotes. The logs are the events that come from the
// service or name it by its name or its display name (the Service Control
// Manager says "The OpenSSH SSH Server service entered the running state",
// never sshd), the newest N, oldest first as
// journalctl prints them.
func windowsUnitScript(name, action string, lines uint64) string {
	if action == "restart" {
		return fmt.Sprintf("$s = Get-Service -Name '%[1]s' -ErrorAction SilentlyContinue\nif (-not $s) { 'error=no Windows service named %[1]s (lmice services lists them)'; exit 0 }\n'kind=windows service'\nRestart-Service -Name '%[1]s' -Force -ErrorAction Stop\n'restarted=%[1]s'", name)
	}
	return fmt.Sprintf(`'kind=windows service (System and Application event logs, last 7 days)'
$d = [string](Get-Service -Name '%[1]s' -ErrorAction SilentlyContinue).DisplayName
$e = @(Get-WinEvent -FilterHashtable @{ LogName = 'System', 'Application'; StartTime = (Get-Date).AddDays(-7) } -ErrorAction SilentlyContinue | Where-Object { $_.ProviderName -eq '%[1]s' -or $_.Message -match [regex]::Escape('%[1]s') -or ($d -and $_.Message -match [regex]::Escape($d)) } | Select-Object -First %[2]d)
if ($e.Count) { $e[($e.Count - 1)..0] | ForEach-Object { '{0:s} {1}: {2}' -f $_.TimeCreated, $_.ProviderName, ($_.Message -replace '\s+', ' ') } }`, name, lines)
}

// unitAnswer reads what the unit script printed: the kind it found (kind=,
// a marker line) and the lines after it, or the error= it said before.
// Only a line before the marker is the script's own: a log line that starts
// with error= or kind= is a log line. The restart history's lines before
// the marker are not log lines either (restartFacts reads them).
func unitAnswer(output string) (kind string, lines []string, err error) {
	lines = []string{}
	marked := false
	for _, line := range rustLines(output) {
		if !marked {
			if value, ok := strings.CutPrefix(line, "error="); ok {
				return "", nil, errors.New(value)
			}
			if value, ok := strings.CutPrefix(line, "kind="); ok {
				kind, marked = value, true
				continue
			}
			if restartFact(line) {
				continue
			}
		}
		lines = append(lines, line)
	}
	return kind, lines, nil
}

// restartFact: a line of actors.sh or restarts.sh.
func restartFact(line string) bool {
	if strings.HasPrefix(line, "runs\t") {
		return true
	}
	name, _, ok := strings.Cut(line, "=")
	return ok && slices.Contains([]string{"rjournal", "rwin", "rcut", "rst", "rdeploy", "ract", "rnet", "rpkg", "rdep"}, name)
}

// restartFacts is the part of the unit script's answer before its marker.
func restartFacts(output string) string {
	if strings.HasPrefix(output, "kind=") {
		return ""
	}
	before, _, _ := strings.Cut(output, "\nkind=")
	return before
}

func serviceLogs(opts cli.Options, out io.Writer, name string, lines uint64) error {
	if !validServiceName(name) {
		return errServiceName
	}
	this, m, err := oneMachine(opts)
	if err != nil {
		return err
	}
	lines = min(max(lines, 1), 2000)
	output, _, err := scriptOn(m, this, unitScript(name, "logs", lines), windowsUnitScript(name, "logs", lines), servicesTimeout)
	if err != nil {
		return err
	}
	kind, logged, err := unitAnswer(output)
	if err != nil {
		return err
	}
	r := LogsReport{Schema: servicesLogsSchema, Device: m.ID, Name: name, Kind: kind, Lines: logged}
	if kind == "system" {
		r.Restarts, r.RestartDays, r.History = unitHistory(m.ID, name, restartFacts(output))
	}
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	_, err = fmt.Fprintln(out, textLogs(r))
	return err
}

// unitHistory is a system service's restarts from the facts the unit
// script printed before its logs; nothing when the journal was not read.
func unitHistory(device, name, facts string) (*UnitRestarts, int, string) {
	_, days := restartSettings()
	read := parseRestartRead(facts, days)
	if read.Status != "ok" {
		return nil, 0, ""
	}
	unit := unitOf(name)
	h := judgeRestarts(read, actorsInRaw(facts))
	u := h.units[unit]
	text := historyText(device, unit, u, days, read)
	if u == nil {
		u = &UnitRestarts{Unit: unit, Restarts: []Restart{}}
	}
	return u, days, text
}

func textLogs(r LogsReport) string {
	for _, line := range r.Lines {
		if strings.TrimSpace(line) != "" {
			return r.History + strings.Join(r.Lines, "\n")
		}
	}
	return r.History + fmt.Sprintf("%s: nothing logged for %s (%s)", r.Device, r.Name, r.Kind)
}

// restartService asks, restarts and records: the record says how it
// ended. It answers in one line of text, also with -o json, as lmice did.
func restartService(opts cli.Options, out io.Writer, name string) (err error) {
	if !validServiceName(name) {
		return errServiceName
	}
	this, m, err := oneMachine(opts)
	if err != nil {
		return err
	}
	question := fmt.Sprintf("Restart %s on %s?", name, m.ID)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("services.restart", question, err) }()
	output, r, err := scriptOn(m, this, unitScript(name, "restart", 1), windowsUnitScript(name, "restart", 1), servicesTimeout)
	if err != nil {
		return err
	}
	line, err := restartAnswer(m.ID, name, output, r.clean())
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, line)
	return err
}

// restartAnswer is the line a restart answers with, or why it failed: the
// script's error=, or its last line when it did not say restarted=.
func restartAnswer(device, name, output string, ok bool) (string, error) {
	kind, _, err := unitAnswer(output)
	if err != nil {
		return "", err
	}
	if !ok || !strings.Contains(output, "restarted=") {
		last := "restart failed"
		if lines := rustLines(output); len(lines) > 0 {
			last = lines[len(lines)-1]
		}
		return "", fmt.Errorf("%s: %s", device, last)
	}
	if kind == "" {
		kind = "service"
	}
	return fmt.Sprintf("%s: restarted %s (%s)", device, name, kind), nil
}
