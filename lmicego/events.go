package main

// `lmice events`: what happened on a machine in the last hours, not just how
// it is now. Health and Attention sample state; a problem that comes and goes
// between two samples (the default route moving, a cable dropping, a service
// restarting, a remote desktop session cut off) never shows in a sample. The
// journal already holds all of it, so this reads the journal instead of
// adding a log of its own.
//
// The probe (events-probe.sh) counts on the machine: only a rule, a short
// key, a count and the first and last time leave it, never a log line.
// Nothing is stored here either: each run reads its window again, so an
// event needs attention while it is in the window and is gone once the
// window has passed. The rules and their thresholds are below, in one table.

import (
	"cmp"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/probe"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed events-probe.sh
var eventsProbe string

const eventsSchema = "linuxmice.events.v1"

// eventRule is one kind of event: what it counts and when it needs a person.
type eventRule struct {
	Name  string `json:"name"`
	About string `json:"about"`
	// Threshold: at or above this count in the window it needs attention,
	// per key when PerKey (one unit restarting, not all units together).
	Threshold int    `json:"threshold"`
	PerKey    bool   `json:"per_key"`
	Severity  string `json:"severity"`
	// title and why are filled with the device, the key and the count.
	title, why, fix string
}

// eventRules are the rules, in the order they are shown. Texts take
// {device}, {key}, {count}, {hours} and {parts} (the keys of a merged rule).
var eventRules = []eventRule{
	{
		// The probe judges it: a boot in the window whose boot before it
		// never reached systemd-shutdown. First is when the machine was last
		// heard from, last when it came back. A warning, never critical:
		// everything may have come back by itself, the after-check says.
		Name: "unclean-stop", About: "the machine stopped without shutting down (a power cut, a hard reset, a kernel crash): the boot before a new one never reached systemd-shutdown",
		Threshold: 1, Severity: "warn",
		title: "{device}: stopped without shutting down, last heard {first}, back {last}",
		why:   "a boot's journal ended without a shutdown {count} time(s) in {hours} h (with more than one, last heard is the first stop's and back the last return's): the power went, the machine was reset or the kernel stopped. Services, containers and file systems usually come back by themselves, but one may not have.",
		fix:   "lmice services --device {device} (what runs now) and lmice health --device {device}",
	},
	{
		Name: "route-change", About: "the default route moved to another interface (NetworkManager)",
		Threshold: 3, Severity: "warn",
		title: "{device}: the default route moved {count} times in {hours} h",
		why:   "NetworkManager moved the default route ({parts}); every move breaks open connections (Tailscale relinks, remote desktop and SSH sessions drop). On a machine with cable and Wi-Fi in one network, the usual cause is the connectivity check failing on short internet drops.",
		fix:   "lmice events --device {device} shows when; on a machine with cable and Wi-Fi in one network, turn the connectivity check off: [connectivity] enabled=false in a file under /etc/NetworkManager/conf.d",
	},
	{
		Name: "tailscale-relink", About: "Tailscale saw a major network change and re-linked (a container or VM network coming or going not counted)",
		Threshold: 10, Severity: "warn",
		title: "{device}: Tailscale re-linked {count} times in {hours} h",
		why:   "tailscaled saw a major network change {count} times; each one re-establishes every connection over Tailscale (remote desktop, SSH). Usually the default route moving or the internet line dropping; a Docker network, veth pair or VM tap device or bridge coming or going is not counted.",
		fix:   "lmice events --device {device} (compare with route changes and UDP blocked); lmice tailnet",
	},
	{
		Name: "udp-blocked", About: "Tailscale found UDP blocked and fell back to a relay",
		Threshold: 3, Severity: "warn",
		title: "{device}: Tailscale found UDP blocked {count} times in {hours} h",
		why:   "without UDP, Tailscale traffic goes through a relay (DERP): slower, and a relay hiccup drops sessions. Usually the internet line, or a firewall or router in between.",
		fix:   "lmice tailnet shows each device's path; check the router's firewall for outgoing UDP",
	},
	{
		Name: "remote-desktop-drop", About: "RustDesk closed a session by a timeout or reset, not by a person",
		Threshold: 2, Severity: "warn",
		title: "{device}: remote desktop dropped {count} times in {hours} h",
		why:   "RustDesk closed {count} sessions with a timeout or a reset ({parts}) instead of a person ending them.",
		fix:   "lmice events --device {device} shows when; route changes, Tailscale relinks or UDP blocked at the same moments point at the network on this side, none of them at the other side",
	},
	{
		Name: "unit-restart", About: "systemd restarted a unit after it stopped",
		Threshold: 5, PerKey: true, Severity: "warn",
		title: "{device}: {key} restarted {count} times in {hours} h",
		why:   "systemd restarted {key} {count} times: it keeps failing and coming back.",
		fix:   "lmice services logs {key} --device {device}",
	},
	{
		Name: "unit-failed", About: "a unit ended in failure",
		Threshold: 3, PerKey: true, Severity: "warn",
		title: "{device}: {key} failed {count} times in {hours} h",
		why:   "{key} ended with a failure {count} times; health shows only whether it is failed right now.",
		fix:   "lmice services logs {key} --device {device}",
	},
	{
		Name: "crash", About: "a program died on a fault (core dump or segfault; a core dump inside a container not counted)",
		Threshold: 3, PerKey: true, Severity: "warn",
		title: "{device}: {key} crashed {count} times in {hours} h",
		why:   "{key} died on a fault {count} times; each crash ends everything that ran in it.",
		fix:   "lmice fleet exec {device} -- coredumpctl list (when systemd-coredump is installed); update the program, then report the crash to its makers",
	},
	{
		Name: "oom", About: "the kernel or systemd-oomd killed a process for lack of memory",
		Threshold: 1, Severity: "warn",
		title: "{device}: out of memory {count} times in {hours} h",
		why:   "processes were killed for lack of memory ({parts}).",
		fix:   "lmice health --device {device} shows memory now and the busiest processes",
	},
	{
		Name: "thermal", About: "the CPU slowed itself down for heat",
		Threshold: 1, Severity: "warn",
		title: "{device}: the CPU throttled for heat {count} times in {hours} h",
		why:   "the processor reached its temperature limit and slowed down {count} times.",
		fix:   "lmice health --device {device} (temperature and fans); clean the vents and check the fan",
	},
	{
		Name: "storage", About: "the kernel logged a read or write error for a disk",
		Threshold: 1, PerKey: true, Severity: "critical",
		title: "{device}: storage errors on {key} ({count} in {hours} h)",
		why:   "the kernel logged {count} read or write errors for {key}: a failing disk, cable or controller.",
		fix:   "lmice backups (make sure a recent backup can be read); then lmice fleet exec {device} -- sudo smartctl -a /dev/{key}",
	},
	{
		Name: "link-down", About: "a network link (cable) went down",
		Threshold: 3, PerKey: true, Severity: "warn",
		title: "{device}: the link on {key} dropped {count} times in {hours} h",
		why:   "the network link on {key} went down {count} times.",
		fix:   "reseat or replace the cable and try another switch port; lmice events --device {device} shows when",
	},
	{
		// The words are adapter-hang.txt's, shared with lmice power
		// recover's adapter part; a line counts only when it names a USB
		// network adapter's USB interface or its interface name.
		Name: "adapter-hang", About: "the kernel logged a firmware hang for a USB network adapter (its interface stays up, nothing passes)",
		Threshold: 1, PerKey: true, Severity: "warn",
		title: "{device}: the USB network adapter {key} hung {count} time(s) in {hours} h",
		why:   "the kernel logged {count} firmware-hang line(s) for {key}, a network adapter on USB: after one it may look up and connected while nothing passes, until it is plugged in again or reset on its USB port.",
		fix:   "lmice power recover -d {device} (the adapter part resets a hung adapter by itself: lmice power recover on adapter -d {device} -y)",
	},
	{
		Name: "adapter-reset", About: "lmice-netreset (lmice power recover's adapter part) reset a USB network adapter on its USB port",
		Threshold: 3, PerKey: true, Severity: "warn",
		title: "{device}: the USB network adapter {key} was reset automatically {count} times in {hours} h",
		why:   "lmice-netreset reset {key} on its USB port {count} times because it could not connect or could not send; each reset brought it back or the log says it did not. An adapter that hangs this often is failing.",
		fix:   "journalctl -t lmice-netreset on {device}; try a USB extension cable away from the machine, another port, or another adapter",
	},
	{
		Name: "ssh-failed", About: "an SSH login with a wrong password or an unknown user",
		Threshold: 20, Severity: "warn",
		title: "{device}: {count} failed SSH logins in {hours} h",
		why:   "logins with a wrong password or an unknown user: someone or something is trying.",
		fix:   "lmice ports --device {device} shows who can reach SSH; allow keys only (PasswordAuthentication no)",
	},
}

// Event is one rule's count on one device (one key's, for a per-key rule).
type Event struct {
	Rule  string `json:"rule"`
	Key   string `json:"key,omitempty"`
	Count int    `json:"count"`
	First string `json:"first"`
	Last  string `json:"last"`
	// Parts: the keys of a rule counted as one, with their counts.
	Parts     string `json:"parts,omitempty"`
	Attention bool   `json:"attention"`
	Severity  string `json:"severity,omitempty"`
	Title     string `json:"title,omitempty"`
	Detail    string `json:"detail,omitempty"`
	Fix       string `json:"fix,omitempty"`
}

// DeviceEvents is one machine's answer.
type DeviceEvents struct {
	Device string `json:"device"`
	// Status: ok, no-access (the account cannot read the system journal),
	// unsupported, unreachable.
	Status string  `json:"status"`
	Detail string  `json:"detail"`
	Since  string  `json:"since,omitempty"`
	Events []Event `json:"events"`
}

// EventsReport is the answer of `lmice events`.
type EventsReport struct {
	SchemaVersion string      `json:"schema_version"`
	Hours         int         `json:"hours"`
	Rules         []eventRule `json:"rules"`
	// RestartDays and RestartLimit: restarts are counted over their own
	// window, a service restarted more than the limit is a warning
	// (restart_days and restart_limit in attention.toml).
	RestartDays  int            `json:"restart_days"`
	RestartLimit int            `json:"restart_limit"`
	Devices      []DeviceEvents `json:"devices"`
}

// cmdEvents is `lmice events` in the command table (main.go): its help and how it runs.
var cmdEvents = Command{
	Name:       "events",
	About:      "What happened on a device in the last hours, counted from the journal it already keeps: a stop without a shutdown (a power cut, a reset, a kernel crash: when it was last heard and when it was back), the default route moving, Tailscale relinks, UDP blocked, remote desktop drops, units restarting or failing again and again, a service restarted more than 5 times in 7 days with the unit that did it, crashes, out of memory, heat throttling, storage errors, cable drops, failed SSH logins (only counts leave the device)",
	Example:    "lmice events --fleet; lmice events --device D --hours 168",
	Data:       dataMachine,
	words:      true,
	run:        runEvents,
	Systems:    []string{"windows"},
	Controller: true,
}

func runEvents(opts cli.Options, out io.Writer) error {
	hours, err := eventsHours(opts.Rest)
	if err != nil {
		return err
	}
	this, machines, err := loadMachines()
	if err != nil {
		return err
	}
	var targets []Machine
	switch {
	case opts.Fleet:
		targets = machines
	case len(opts.Devices) > 0:
		for _, name := range opts.Devices {
			m, err := findMachine(machines, name)
			if err != nil {
				return err
			}
			targets = append(targets, m)
		}
	default:
		m, err := findMachine(machines, this)
		if err != nil {
			return err
		}
		targets = append(targets, m)
	}
	limit, days := restartSettings()
	report := EventsReport{SchemaVersion: eventsSchema, Hours: hours, Rules: rulesWithRestarts(limit, days), RestartDays: days, RestartLimit: limit}
	allWindows := len(targets) > 0
	for _, m := range targets {
		allWindows = allWindows && m.Windows
	}
	if allWindows {
		report.Rules = windowsEventRules
	}
	report.Devices = make([]DeviceEvents, len(targets))
	var wg sync.WaitGroup
	for i, m := range targets {
		wg.Add(1)
		go func(i int, m Machine) {
			defer wg.Done()
			report.Devices[i] = readEvents(m, this, hours, limit, days)
		}(i, m)
	}
	wg.Wait()
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err = io.WriteString(out, textEvents(report))
	return err
}

func eventsHours(rest []string) (int, error) {
	hours := 24
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		switch {
		case arg == "--hours" && i+1 < len(rest):
			i++
			arg = "--hours=" + rest[i]
			fallthrough
		case strings.HasPrefix(arg, "--hours="):
			n, err := strconv.Atoi(strings.TrimPrefix(arg, "--hours="))
			if err != nil || n < 1 || n > 744 {
				return 0, errors.New("--hours is a whole number from 1 to 744 (a month)")
			}
			hours = n
		default:
			return 0, fmt.Errorf("lmice events: unexpected %q (usage: lmice events [--device D]... [--fleet] [--hours N] [--format json])", arg)
		}
	}
	return hours, nil
}

// eventsHeader is what lmice-go sets above the probe: the window and the
// kernel's words for a USB network adapter's firmware hang
// (adapter-hang.txt, which holds no single quote).
func eventsHeader(hours int) string {
	return fmt.Sprintf("HOURS=%d\nADAPTER_HANG='%s'\n", hours, adapterHang)
}

func readEvents(m Machine, this string, hours, limit, days int) DeviceEvents {
	d := DeviceEvents{Device: m.ID, Events: []Event{}}
	if m.Windows {
		// Its event log, in Windows' own words (eventswindows.go).
		return readWindowsEvents(m, this, hours)
	}
	// The events probe exits on a system it cannot read, before the actors
	// and the restarts.
	script := eventsHeader(hours) + eventsProbe + "\n" + actorsScript + restartScript(days)
	raw, err := runProbe(m, this, script, 90*time.Second)
	if err != nil && raw == "" {
		d.Status, d.Detail = "unreachable", err.Error()
		return d
	}
	d = parseEvents(m.ID, raw, hours)
	if m.Data == "local" {
		journalFixAtTheDevice(&d)
	} else if m.ID == this && isFleetHead() {
		journalFixOnAHead(&d)
	}
	if d.Status == "ok" {
		d.Events = withRestarts(d.Events, restartEvents(m.ID, raw, limit, days))
	}
	return d
}

// journalFixOnAHead names the journal's fix on a fleet's head, where lmice
// has no root: the owner's choice, in their own terminal there (the head's
// Attention once named sudo through fleet exec, which its owner's sudo
// refuses without their password).
func journalFixOnAHead(d *DeviceEvents) {
	if d.Status == "no-access" {
		d.Detail = strings.Replace(d.Detail, "lmice fleet exec "+d.Device+" -- sudo usermod", "the owner's choice, as lmice has no root on a fleet's head: in their own terminal on "+d.Device+", sudo -v, then sudo usermod", 1)
	}
}

// journalFixAtTheDevice names the journal's fix at the device itself, for
// a device whose data stays on it: fleet exec does not run there (a site's
// fix once named the refused command).
func journalFixAtTheDevice(d *DeviceEvents) {
	for i := range d.Events {
		if cmd, ok := strings.CutPrefix(d.Events[i].Fix, "lmice fleet exec "+d.Device+" -- "); ok {
			d.Events[i].Fix = "at " + d.Device + " itself: " + cmd
		}
	}
	if d.Status == "no-access" {
		d.Detail = strings.Replace(d.Detail, "lmice fleet exec "+d.Device+" -- sudo usermod", "at "+d.Device+" itself (its data stays on it, so lmice fleet exec does not run there): sudo usermod", 1)
	}
}

// rulesWithRestarts is the rule table with the restart rule's own limit and
// window.
func rulesWithRestarts(limit, days int) []eventRule {
	rules := append([]eventRule{}, eventRules...)
	rules = append(rules, eventRule{
		Name:      "restart-loop",
		About:     fmt.Sprintf("a system service restarted (a restart job, or systemd's own after it stopped) more than %d times in %d days; confirmed deployments, package upgrades, the first 5 minutes after a boot, restarts that spread from another unit and restarts at the same time every day are not counted against it", limit, days),
		Threshold: limit + 1, PerKey: true, Severity: "warn",
	})
	return rules
}

// restartEvents are the restart rule's events: one per service with a
// counted restart in the window, over the limit needing attention.
func restartEvents(device, raw string, limit, days int) []Event {
	h := judgeRestarts(parseRestartRead(raw, days), actorsInRaw(raw))
	var out []Event
	for _, u := range h.sortedUnits() {
		e := Event{Rule: "restart-loop", Key: u.Unit, Count: u.Count, First: u.First, Last: u.Last}
		var parts []string
		if who := whoSays(u); who != "" {
			parts = append(parts, who)
		}
		if len(u.With) > 0 {
			parts = append(parts, "with it: "+strings.Join(u.With, ", "))
		}
		e.Parts = fmt.Sprintf("in %d days", days)
		if len(parts) > 0 {
			e.Parts += "; " + strings.Join(parts, "; ")
		}
		if u.Count > limit && !u.Daily {
			e.Attention, e.Severity = true, "warn"
			e.Title = fmt.Sprintf("%s: %s restarted %d times in %d days", device, u.Unit, u.Count, days)
			if who := whoSays(u); who != "" && !strings.Contains(who, ";") && !strings.Contains(who, ",") {
				e.Title += ", " + who
			}
			e.Detail = fmt.Sprintf("Restarted on %s", strings.Join(u.Days, ", "))
			if who := whoSays(u); who != "" {
				e.Detail += ", " + who
				if u.By[""] == 0 && u.By["systemd"] < u.Count {
					e.Detail += " (a line of it came just before each, and its script acts on this unit)"
				}
			} else {
				e.Detail += "; the journal does not show who (a person, a program without a line in the journal, or a unit of a package)"
			}
			e.Detail += "."
			if len(u.With) > 0 {
				e.Detail += " Restarted with it: " + strings.Join(u.With, ", ") + "."
			}
			if u.Deployments > 0 {
				e.Detail += fmt.Sprintf(" Excluded %d confirmed deployment restart(s).", u.Deployments)
			}
			if u.Packages > 0 {
				e.Detail += fmt.Sprintf(" Not counted: %d during package upgrades.", u.Packages)
			}
			e.Detail += fmt.Sprintf(" First %s, last %s.", u.First, u.Last)
			e.Fix = fmt.Sprintf("lmice services logs %s --device %s shows each restart and who did it", u.Unit, device)
			for _, n := range u.Named {
				if u.By[n] > 0 {
					e.Fix += fmt.Sprintf("; lmice tweaks --device %s shows what %s is and what it acts on", device, strings.TrimSuffix(n, " (a user service)"))
					break
				}
			}
		} else if u.Daily {
			e.Parts += "; every one at about the same time of day (a schedule's)"
		}
		out = append(out, e)
	}
	return out
}

// withRestarts adds the restart rule's events; a unit over its limit is one
// item, so systemd's own restart count of it (unit-restart) then needs no
// attention of its own.
func withRestarts(events, restarts []Event) []Event {
	loud := map[string]bool{}
	for _, e := range restarts {
		if e.Attention {
			loud[e.Key] = true
		}
	}
	for i, e := range events {
		if e.Rule == "unit-restart" && loud[e.Key] && e.Attention {
			events[i].Attention, events[i].Severity, events[i].Title, events[i].Detail, events[i].Fix = false, "", "", "", ""
		}
	}
	return append(events, restarts...)
}

// parseEvents turns the probe's lines into a device's events, judged by
// eventRules.
func parseEvents(device, raw string, hours int) DeviceEvents {
	return parseEventsWith(device, raw, hours, eventRules)
}

// parseEventsWith is parseEvents with a system's own rules (a Windows PC's:
// windowsEventRules).
func parseEventsWith(device, raw string, hours int, rules []eventRule) DeviceEvents {
	d := DeviceEvents{Device: device, Status: "ok", Events: []Event{}}
	type count struct {
		n           int
		first, last int64
	}
	counts := map[string]map[string]*count{}
	user, journal := "", ""
	for _, kv := range probe.TrimmedLines(raw) {
		name, value := kv.Key, kv.Value
		switch name {
		case "unsupported":
			d.Status, d.Detail = "unsupported", value
			return d
		case "unread":
			// A log or provider the reader could not read (a Windows PC's).
			if d.Detail != "" {
				d.Detail += "; "
			}
			d.Detail += "not read: " + value
		case "user":
			user = value
		case "journal":
			journal = value
		case "since":
			if s, err := strconv.ParseInt(value, 10, 64); err == nil {
				d.Since = stamp(s)
			}
		case "event":
			f := strings.Split(value, "|")
			if len(f) != 5 {
				continue
			}
			n, err1 := strconv.Atoi(f[2])
			first, err2 := strconv.ParseInt(f[3], 10, 64)
			last, err3 := strconv.ParseInt(f[4], 10, 64)
			if err1 != nil || err2 != nil || err3 != nil || n < 1 {
				continue
			}
			if counts[f[0]] == nil {
				counts[f[0]] = map[string]*count{}
			}
			c := counts[f[0]][f[1]]
			if c == nil {
				c = &count{first: first, last: last}
				counts[f[0]][f[1]] = c
			}
			c.n += n
			c.first, c.last = min(c.first, first), max(c.last, last)
		}
	}
	switch journal {
	case "no-access":
		d.Status = "no-access"
		d.Detail = fmt.Sprintf("%s cannot read the system journal, so its events are not counted; give it read access: lmice fleet exec %s -- sudo usermod -aG systemd-journal %s (from its next login)", cmp.Or(user, "this account"), device, cmp.Or(user, "USER"))
		return d
	case "none":
		d.Detail = "no journal (systemd's journald does not run here)"
	}
	// A crash shows twice when both systemd-coredump and the kernel logged
	// it: the larger of the two counts is the number of crashes.
	for key, seg := range counts["segfault"] {
		if counts["crash"] == nil {
			counts["crash"] = map[string]*count{}
		}
		if c := counts["crash"][key]; c == nil || seg.n > c.n {
			counts["crash"][key] = seg
		}
	}
	halfDuplex := counts["half-duplex"]
	for _, rule := range rules {
		keys := counts[rule.Name]
		if len(keys) == 0 {
			continue
		}
		names := make([]string, 0, len(keys))
		for k := range keys {
			names = append(names, k)
		}
		sort.Strings(names)
		if rule.PerKey {
			for _, k := range names {
				c := keys[k]
				e := judgeEvent(rule, device, k, c.n, c.first, c.last, "", hours)
				if rule.Name == "link-down" && halfDuplex[k] != nil && e.Attention {
					e.Detail += fmt.Sprintf(" It came back at half duplex %d times: a gigabit link negotiates half duplex only over a damaged cable or a loose plug.", halfDuplex[k].n)
				}
				d.Events = append(d.Events, e)
			}
			continue
		}
		total, first, last := 0, int64(0), int64(0)
		var parts []string
		for _, k := range names {
			c := keys[k]
			total += c.n
			if first == 0 || c.first < first {
				first = c.first
			}
			last = max(last, c.last)
			if k != "" {
				parts = append(parts, fmt.Sprintf("%s %d", k, c.n))
			}
		}
		d.Events = append(d.Events, judgeEvent(rule, device, "", total, first, last, strings.Join(parts, ", "), hours))
	}
	return d
}

func judgeEvent(rule eventRule, device, key string, n int, first, last int64, parts string, hours int) Event {
	e := Event{Rule: rule.Name, Key: key, Count: n, First: stamp(first), Last: stamp(last), Parts: parts}
	if n < rule.Threshold {
		return e
	}
	// The probe folds transient unit numbers into N. No service with
	// that literal name exists, and the original units may be gone.
	if rule.Name == "unit-failed" && key == "run-pN-iN.service" {
		rule.title = "{device}: {count} transient service failures in {hours} h"
		rule.why = "The journal groups separate systemd-run invocations here. Check the original unit names and exit codes."
		rule.fix = "lmice fleet exec {device} -- journalctl --since=-{hours}h --unit='run-p*-i*.service' --no-pager -n 100"
	}
	fill := strings.NewReplacer("{device}", device, "{key}", key, "{count}", strconv.Itoa(n),
		"{hours}", strconv.Itoa(hours), "{parts}", cmp.Or(parts, "no detail"),
		"{first}", e.First, "{last}", e.Last)
	e.Attention, e.Severity = true, rule.Severity
	e.Title, e.Fix = fill.Replace(rule.title), fill.Replace(rule.fix)
	e.Detail = fill.Replace(rule.why)
	if !strings.Contains(rule.title+rule.why, "{first}") {
		e.Detail += fmt.Sprintf(" First %s, last %s.", e.First, e.Last)
	}
	return e
}

func stamp(epoch int64) string {
	if epoch <= 0 {
		return ""
	}
	return time.Unix(epoch, 0).Local().Format("2006-01-02 15:04")
}

func textEvents(r EventsReport) string {
	var b strings.Builder
	windowsOnly := len(r.Rules) > 0 && r.Rules[0].About == windowsEventRules[0].About
	if windowsOnly {
		fmt.Fprintf(&b, "Events in the last %d h (counted from Windows' event log; ! needs attention, - for information)\n", r.Hours)
	} else {
		fmt.Fprintf(&b, "Events in the last %d h, restarts (restart-loop) in the last %d days (counted from each machine's journal, a Windows PC's event log; ! needs attention, - for information)\n", r.Hours, r.RestartDays)
	}
	for _, d := range r.Devices {
		if d.Status != "ok" {
			fmt.Fprintf(&b, "\n%s: %s - %s\n", d.Device, d.Status, d.Detail)
			continue
		}
		if len(d.Events) == 0 {
			fmt.Fprintf(&b, "\n%s: nothing to count\n", d.Device)
			if d.Detail != "" {
				fmt.Fprintf(&b, "  (%s)\n", d.Detail)
			}
			continue
		}
		fmt.Fprintf(&b, "\n%s\n", d.Device)
		for _, e := range d.Events {
			mark := " "
			if e.Attention && e.Severity != "info" {
				mark = "!" // an info item is told, as Attention shows it, not marked
			} else if e.Attention {
				mark = "-"
			}
			what := e.Rule
			if e.Key != "" {
				what += " " + e.Key
			}
			when := e.Last
			if e.First != e.Last {
				when = e.First + " to " + e.Last
			}
			fmt.Fprintf(&b, " %s %-36s %5d  %s", mark, what, e.Count, when)
			if e.Parts != "" {
				fmt.Fprintf(&b, "  (%s)", e.Parts)
			}
			b.WriteString("\n")
			if e.Attention {
				fmt.Fprintf(&b, "     fix: %s\n", withoutItself(e.Fix, d.Device))
			}
		}
	}
	return b.String()
}

// withoutItself drops the pointer back to `lmice events` from a fix shown
// in lmice events itself (Attention shows the same fix and keeps it).
func withoutItself(fix, device string) string {
	self := "lmice events --device " + device + " shows when"
	fix = strings.Replace(fix, self+"; ", "", 1)
	fix = strings.Replace(fix, "; "+self, "", 1)
	return fix
}
