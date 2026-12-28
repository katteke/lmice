// lmice changes: every change lmice made, newest first, with who started it
// (ADR 0060). Each device keeps its own append-only log (audit/events.jsonl
// in lmice's state folder) and lmice-root its own (ADR 0108); a record
// carries prev, the start of the SHA-256 of the line before, so a line
// edited or removed afterwards shows as a broken chain.
//
// On Linux every fleet device's log is read, each over the fleet's SSH (or
// here) by one sh script; lmice.exe and lmice on macOS read this machine's
// own log, the whole file.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

const changesSchema = "linuxmice.changes.v1"

// changesTail is how many records a device's read takes at least.
const changesTail = 300

// LoggedChange is one record as lmice changes shows it.
type LoggedChange struct {
	Device  string `json:"device"`
	At      int64  `json:"at"`
	Action  string `json:"action"`
	Outcome string `json:"outcome"`
	Command string `json:"command"`
	Change  string `json:"change"`
	Via     string `json:"via"`
	User    string `json:"user"`
	Error   string `json:"error"`
}

// ChangesLog is how a device's log read: ok, empty, offline, not for
// Windows, error or broken (the chain does not match).
type ChangesLog struct {
	Device string `json:"device"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// ChangesReport is lmice changes' answer.
type ChangesReport struct {
	SchemaVersion string         `json:"schema_version"`
	Devices       []ChangesLog   `json:"devices"`
	Changes       []LoggedChange `json:"changes"`
	Since         *int64         `json:"since,omitempty"`
	Search        *string        `json:"search,omitempty"`
}

type changesArgs struct {
	limit  int
	since  *int64
	search *string
}

func (a changesArgs) filtered() bool { return a.since != nil || a.search != nil }

func changesFlags(rest []string, now time.Time) (changesArgs, error) {
	a := changesArgs{limit: 50}
	for i := 0; i < len(rest); i++ {
		name, value, inline := strings.Cut(rest[i], "=")
		if name != "--limit" && name != "--since" && name != "--search" {
			return a, cli.UsageError(fmt.Sprintf("lmice changes: unexpected %q (usage: lmice changes [-d DEVICE] [--limit N] [--since WHEN] [--search TEXT] [-o json])", rest[i]))
		}
		if !inline {
			if i+1 >= len(rest) {
				return a, cli.UsageError(name + " needs a value")
			}
			i++
			value = rest[i]
		}
		switch name {
		case "--limit":
			n, err := strconv.Atoi(value)
			if err != nil || n < 0 {
				return a, cli.UsageError("--limit is a whole number")
			}
			a.limit = n
		case "--since":
			at, err := parseSince(value, now)
			if err != nil {
				return a, err
			}
			a.since = &at
		case "--search":
			if strings.TrimSpace(value) == "" || len(value) > 200 || strings.IndexFunc(value, unicode.IsControl) >= 0 {
				return a, cli.UsageError("--search takes one line of text, up to 200 characters")
			}
			a.search = &value
		}
	}
	return a, nil
}

var cmdChanges = Command{
	Name:    "changes",
	About:   "Every change lmice made, on every device, newest first, and who started it (a terminal, the GUI or an AI agent), with each log's record chain checked: a record edited or removed afterwards shows as a broken chain; lmice.exe and lmice on macOS read this machine's own log",
	Example: "lmice changes; lmice changes -d server1 --limit 100; lmice changes --since 3d --search tweaks; lmice changes -o json",
	Data:    dataMachine,
	words:   true,
	options: "Options: -d DEVICE (only this device's log, or the changes made to this server), --limit N (how many, newest first; 50), --since WHEN (a date, 2026-11-01, or a span back: 30m, 12h, 3d, 2w), --search TEXT (any case, in the command, question, action, device, error or who started it), -o json\n",
	run:     runChanges,
	Systems: []string{"windows", "mac"},
}

// parseSince reads --since: a date (2026-11-01, midnight UTC) or a span back
// from now (30m, 12h, 3d, 2w).
func parseSince(text string, now time.Time) (int64, error) {
	text = strings.TrimSpace(text)
	if day, err := time.Parse("2006-01-02", text); err == nil {
		return max(day.Unix(), 0), nil
	}
	units := map[byte]int64{'m': 60, 'h': 3600, 'd': 86400, 'w': 7 * 86400}
	if len(text) > 1 {
		if unit, ok := units[text[len(text)-1]]; ok {
			if n, err := strconv.ParseInt(text[:len(text)-1], 10, 64); err == nil && n >= 0 {
				if n > now.Unix()/unit {
					return 0, nil
				}
				return now.Unix() - n*unit, nil
			}
		}
	}
	return 0, cli.UsageError(fmt.Sprintf("--since takes a date (2026-11-01) or a span back from now (30m, 12h, 3d, 2w), not %q", text))
}

func runChanges(opts cli.Options, out io.Writer) error {
	args, err := changesFlags(opts.Rest, time.Now())
	if err != nil {
		return err
	}
	var report ChangesReport
	if platform.GoOnly() {
		report, err = ownChanges(opts, args)
	} else {
		report, err = fleetChanges(newToolsFleet(opts.Config), opts.Devices, args)
	}
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err = fmt.Fprintln(out, changesText(report, time.Now()))
	return err
}

// ownChanges is lmice.exe's and lmice on macOS's: this machine's own log.
func ownChanges(opts cli.Options, args changesArgs) (ChangesReport, error) {
	this := platform.DeviceName("")
	for _, d := range opts.Devices {
		if d != this {
			return ChangesReport{}, cli.UsageError(fmt.Sprintf("lmice changes on %s reads this machine's own log (%s); another device's is read by a fleet device's lmice", platform.GoOnlyName(), this))
		}
	}
	if opts.Fleet {
		return ChangesReport{}, cli.UsageError("lmice changes --fleet is a fleet device's lmice; here it reads this machine's own log")
	}
	return readChanges(changes.Path(), this, args)
}

// readChanges reads the whole log: the chain is checked over every line on
// a plain read, as a log here holds one machine's changes.
func readChanges(path, device string, a changesArgs) (ChangesReport, error) {
	report := newChangesReport(a)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		report.Devices = append(report.Devices, ChangesLog{Device: device, Status: "empty", Detail: "0 recent record(s)"})
		return report, nil
	}
	if err != nil {
		return report, err
	}
	lines := changeLines(string(raw))
	records, broken := parseChangeLines(device, lines, len(lines)+1, true)
	report.add(device, records, broken, a)
	report.finish("", a.limit)
	return report, nil
}

func newChangesReport(a changesArgs) ChangesReport {
	return ChangesReport{SchemaVersion: changesSchema, Devices: []ChangesLog{}, Changes: []LoggedChange{}, Since: a.since, Search: a.search}
}

// add puts one device's records in the report, with how its log read.
func (r *ChangesReport) add(device string, records []LoggedChange, broken string, a changesArgs) {
	if a.filtered() {
		kept := []LoggedChange{}
		for _, c := range records {
			if changeMatches(c, a) {
				kept = append(kept, c)
			}
		}
		r.Devices = append(r.Devices, ChangesLog{Device: device, Status: "ok", Detail: fmt.Sprintf("%d matching record(s); the chain is checked without --since or --search", len(kept))})
		r.Changes = append(r.Changes, kept...)
		return
	}
	log := ChangesLog{Device: device, Status: "ok", Detail: fmt.Sprintf("%d recent record(s)", len(records))}
	switch {
	case broken != "":
		log.Status, log.Detail = "broken", broken
	case len(records) == 0:
		log.Status = "empty"
	}
	r.Devices = append(r.Devices, log)
	r.Changes = append(r.Changes, records...)
}

// finish keeps the changes made to target (a server, "" for all), newest
// first, at most limit (at least one).
func (r *ChangesReport) finish(target string, limit int) {
	if target != "" {
		kept := r.Changes[:0]
		for _, c := range r.Changes {
			if slices.Contains(strings.Fields(c.Action), target) {
				kept = append(kept, c)
			}
		}
		r.Changes = kept
	}
	sort.SliceStable(r.Changes, func(i, j int) bool { return r.Changes[i].At > r.Changes[j].At })
	if n := max(limit, 1); len(r.Changes) > n {
		r.Changes = r.Changes[:n]
	}
}

// changesRootMark comes before lmice-root's log (ADR 0108) in a device's
// read: its changes, in the same shape, chained on their own, writable by
// root only.
const changesRootMark = "--- lmice-root"

// changesLogs finds the account's log wherever the device's OS keeps it,
// and lmice-root's.
const changesLogs = `for f in "$HOME/Library/Application Support/LinuxMice/audit/events.jsonl" "${XDG_STATE_HOME:-$HOME/.local/state}/linuxmice/audit/events.jsonl"; do`

// changesReadScript is the newest tail lines of both logs (and one before
// them, which anchors the chain).
func changesReadScript(tail int) string {
	n := tail + 1
	return fmt.Sprintf("%s\n  [ -f \"$f\" ] && { tail -n %d \"$f\"; break; }\ndone\nr=/var/log/linuxmice/root.jsonl\n[ -f \"$r\" ] && { echo '%s'; tail -n %d \"$r\"; }\nexit 0\n", changesLogs, n, changesRootMark, n)
}

// changesFilteredScript is the records a filter can match, from the whole
// logs: from since on (the record's unix_seconds) and with the search text
// anywhere in the line; the fields are matched again here, so a word like
// action does not match every record by its key.
func changesFilteredScript(a changesArgs, tail int) string {
	since := int64(0)
	if a.since != nil {
		since = *a.since
	}
	pipe := fmt.Sprintf(`awk -v s=%d 'match($0, /"unix_seconds":[0-9]+/) && substr($0, RSTART + 15, RLENGTH - 15) + 0 >= s' "$f"`, since)
	if a.search != nil {
		pipe += " | grep -i -F -e " + shellQuote(*a.search)
	}
	return fmt.Sprintf("%s\n  [ -f \"$f\" ] && { %s | tail -n %d; break; }\ndone\nr=/var/log/linuxmice/root.jsonl\nf=$r\n[ -f \"$f\" ] && { echo '%s'; %s | tail -n %d; }\nexit 0\n", changesLogs, pipe, tail, changesRootMark, pipe, tail)
}

// fleetChanges reads every fleet device's log (or the one -d names) in
// parallel. A server (attention.toml) keeps no log of its own, as lmice
// does not run there: -d SERVER is the changes the fleet devices recorded
// against it.
func fleetChanges(fleet *toolsFleet, named []string, a changesArgs) (ChangesReport, error) {
	if len(named) > 1 {
		return ChangesReport{}, cli.UsageError("lmice changes reads one device's log (-d DEVICE) or every device's")
	}
	device, target := "", ""
	if len(named) == 1 {
		device = named[0]
	}
	var devices []string
	switch {
	case device == fleet.this:
		devices = []string{device}
	case device != "" && fleet.load() == nil && changesServer(fleet.machines, device):
		target = device
		fallthrough
	case device == "":
		names, err := fleet.devices()
		if err != nil {
			return ChangesReport{}, err
		}
		devices = names
	default:
		devices = []string{device}
	}
	tail := min(max(a.limit, changesTail), 100000)
	script := changesReadScript(tail)
	if a.filtered() {
		script = changesFilteredScript(a, tail)
	}
	type read struct {
		text string
		miss *toolsUnreached
	}
	reads := make([]read, len(devices))
	var wg sync.WaitGroup
	for i, d := range devices {
		if d != fleet.this && fleet.load() == nil && !changesKnown(fleet.machines, d) {
			reads[i].miss = &toolsUnreached{"offline", "unknown fleet device: " + d}
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, reads[i].text, reads[i].miss = fleet.run(d, script, 20*time.Second)
		}()
	}
	wg.Wait()
	report := newChangesReport(a)
	for i, d := range devices {
		if miss := reads[i].miss; miss != nil {
			report.Devices = append(report.Devices, ChangesLog{Device: d, Status: miss.status, Detail: miss.detail})
			continue
		}
		records, broken := parseChangeRead(d, reads[i].text, tail)
		report.add(d, records, broken, a)
	}
	report.finish(target, a.limit)
	return report, nil
}

func changesServer(machines []Machine, name string) bool {
	for _, m := range machines {
		if m.ID == name && m.Kind == "server" {
			return true
		}
	}
	return false
}

func changesKnown(machines []Machine, name string) bool {
	for _, m := range machines {
		if m.ID == name && m.Kind != "server" {
			return true
		}
	}
	return false
}

// parseChangeRead parses a device's read: its account's log tail and, after
// the mark, lmice-root's; each chain is checked on its own.
func parseChangeRead(device, text string, tail int) ([]LoggedChange, string) {
	own, root, hasRoot := strings.Cut(text, "\n"+changesRootMark+"\n")
	if !hasRoot {
		own = text
		if rest, ok := strings.CutPrefix(text, changesRootMark+"\n"); ok {
			own, root, hasRoot = "", rest, true
		}
	}
	records, broken := parseChangeLines(device, changeLines(own), tail, false)
	if hasRoot {
		more, rootBroken := parseChangeLines(device, changeLines(root), tail, false)
		records = append(records, more...)
		if broken == "" && rootBroken != "" {
			broken = "lmice-root's log: " + rootBroken
		}
	}
	return records, broken
}

// changeLines are a log's lines that hold something.
func changeLines(text string) []string {
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// changeEvent is a record read strictly: a line without one of a record's
// fields, or with a field of another type, is not a record.
type changeEvent struct {
	Product     *string            `json:"product"`
	ID          *string            `json:"id"`
	UnixSeconds *uint64            `json:"unix_seconds"`
	Component   *string            `json:"component"`
	Action      *string            `json:"action"`
	Outcome     *string            `json:"outcome"`
	Target      *string            `json:"target"`
	DryRun      *bool              `json:"dry_run"`
	Details     *map[string]string `json:"details"`
}

func (e changeEvent) whole() bool {
	if e.Product == nil || e.ID == nil || e.UnixSeconds == nil || e.Component == nil || e.Action == nil || e.Outcome == nil || e.DryRun == nil || e.Details == nil {
		return false
	}
	switch *e.Outcome {
	case "planned", "success", "failure":
		return true
	}
	return false
}

// changeLineHash is what the next record's prev holds for line.
func changeLineHash(line string) string {
	sum := sha256.Sum256([]byte(strings.TrimRightFunc(line, unicode.IsSpace)))
	return hex.EncodeToString(sum[:8])
}

// parseChangeLines reads a log's lines and says where its chain breaks.
// The first of more than tail lines only anchors the chain for the next
// one. whole: the lines are the whole file, so a first record that names
// one before it means the log's start was cut off.
func parseChangeLines(device string, lines []string, tail int, whole bool) ([]LoggedChange, string) {
	records := []LoggedChange{}
	broken, chained := "", false
	for i, line := range lines {
		var e changeEvent
		if json.Unmarshal([]byte(line), &e) != nil || !e.whole() {
			// Before the chain began (older lmice), a damaged line is history.
			if chained && broken == "" {
				broken = fmt.Sprintf("line %d is not a record", i+1)
			}
			continue
		}
		details := *e.Details
		prev, has := details["prev"]
		chained = chained || has
		switch {
		case has && i == 0 && whole && broken == "":
			broken = "the records before " + *e.ID + ", the first one left, were removed"
		case has && i > 0 && broken == "" && prev != changeLineHash(lines[i-1]):
			broken = "the record before " + *e.ID + " was changed or removed"
		}
		action := *e.Action
		if e.Target != nil {
			action += " " + *e.Target
		}
		records = append(records, LoggedChange{
			Device: device, At: int64(*e.UnixSeconds), Action: action, Outcome: *e.Outcome,
			Command: details["command"], Change: details["change"], Via: details["via"],
			User: details["user"], Error: details["error"],
		})
	}
	if len(lines) > tail && len(records) > 0 {
		records = records[1:]
	}
	return records, broken
}

func changeMatches(c LoggedChange, a changesArgs) bool {
	if a.since != nil && c.At < *a.since {
		return false
	}
	if a.search == nil {
		return true
	}
	search := strings.ToLower(*a.search)
	for _, field := range []string{c.Device, c.Action, c.Outcome, c.Command, c.Change, c.Via, c.User, c.Error} {
		if strings.Contains(strings.ToLower(field), search) {
			return true
		}
	}
	return false
}

// changesText is the report as text: one line a change, then each device
// whose log did not read ok.
func changesText(r ChangesReport, now time.Time) string {
	var lines []string
	for _, c := range r.Changes {
		what := strings.TrimRight(c.Change, "?")
		if c.Change == "" {
			what = c.Command
			if what == "" {
				what = c.Action
			}
		}
		failed, via := "", ""
		if c.Outcome == "failure" {
			failed = "FAILED "
		}
		if c.Via != "" {
			via = " [" + c.Via + "]"
		}
		lines = append(lines, fmt.Sprintf("%9s  %-10s %s%s%s", changeAgo(c.At, now), c.Device, failed, what, via))
	}
	var matching []string
	if r.Since != nil {
		matching = append(matching, "since "+time.Unix(*r.Since, 0).UTC().Format("2006-01-02 15:04")+" UTC")
	}
	if r.Search != nil {
		matching = append(matching, "with "+strconv.Quote(*r.Search))
	}
	switch {
	case len(lines) == 0 && len(matching) == 0:
		lines = append(lines, "No changes recorded yet.")
	case len(lines) == 0:
		lines = append(lines, "No changes "+strings.Join(matching, ", ")+".")
	case len(matching) > 0:
		lines = append([]string{"Changes " + strings.Join(matching, ", ") + ":"}, lines...)
	}
	for _, d := range r.Devices {
		if d.Status != "ok" {
			lines = append(lines, fmt.Sprintf("%s: %s (%s)", d.Device, d.Status, d.Detail))
		}
	}
	return strings.Join(lines, "\n")
}

func changeAgo(at int64, now time.Time) string {
	s := max(now.Unix()-at, 0)
	switch {
	case s < 60:
		return "just now"
	case s < 3600:
		return fmt.Sprintf("%dm ago", s/60)
	case s < 86400:
		return fmt.Sprintf("%dh ago", s/3600)
	}
	return fmt.Sprintf("%s (%dd ago)", time.Unix(at, 0).UTC().Format("2006-01-02"), s/86400)
}
