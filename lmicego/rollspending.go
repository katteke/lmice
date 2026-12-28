package main

// Pending rolls: an approved `lmice tools roll NAME` remembers the devices
// it did not reach (offline, unreachable), and `lmice tools roll --pending`
// finishes the roll on each of them once it is reachable again, through
// the roll's own path for one device (rollDevice; a native Windows PC
// through the install site, rollWindows). Nothing is published again. The
// roll's approval is the consent: it is kept with the devices, and a run
// that was not approved writes none. The controller's Attention run
// (attentionfleet.go) finishes them every 30 minutes while one of them is
// reachable; with none pending it reads one small file and contacts
// nothing.
//
// The file is rolls-pending.json beside the holds in lmice's state folder
// ($XDG_STATE_HOME/linuxmice, else ~/.local/state/linuxmice):
//
//	{"schema_version": "linuxmice.tools.rolls-pending.v1",
//	 "tools": {"NAME": {"published": "VERSION", "rolled_unix_seconds": T,
//	   "approved": "the roll's question",
//	   "devices": [{"device": "D", "reason": "why", "since_unix_seconds": T,
//	     "tried_unix_seconds": T}]}}}

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

const (
	rollsPendingSchema = "linuxmice.tools.rolls-pending.v1"
	rollPendingSchema  = "linuxmice.tools.roll-pending.v1"
)

// rollsPending is the file: each tool's roll that some device still waits
// for.
type rollsPending struct {
	Schema string                 `json:"schema_version"`
	Tools  map[string]pendingRoll `json:"tools"`
}

// pendingRoll is one tool's approved roll and the devices it has not
// reached yet.
type pendingRoll struct {
	Published string `json:"published"`
	RolledAt  int64  `json:"rolled_unix_seconds"`
	// Approved is the question the roll was approved with: the consent to
	// finish it.
	Approved string          `json:"approved"`
	Devices  []pendingDevice `json:"devices"`
}

// pendingDevice is a device a roll still waits for.
type pendingDevice struct {
	Device string `json:"device"`
	Reason string `json:"reason"`
	Since  int64  `json:"since_unix_seconds"`
	Tried  int64  `json:"tried_unix_seconds,omitempty"`
}

// rollsPendingPath is the file, beside the holds (holdsPath).
func rollsPendingPath() string {
	if state := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(state) {
		return filepath.Join(state, "linuxmice", "rolls-pending.json")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "linuxmice", "rolls-pending.json")
}

// loadRollsPending reads the file; none is nothing pending.
func loadRollsPending() (rollsPending, error) {
	st := rollsPending{Schema: rollsPendingSchema, Tools: map[string]pendingRoll{}}
	raw, err := os.ReadFile(rollsPendingPath())
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return st, fmt.Errorf("%s: %v", rollsPendingPath(), err)
	}
	if st.Tools == nil {
		st.Tools = map[string]pendingRoll{}
	}
	st.Schema = rollsPendingSchema
	return st, nil
}

// saveRollsPending writes the file whole (a full copy renamed over it).
func saveRollsPending(st rollsPending) error {
	for name, t := range st.Tools {
		if len(t.Devices) == 0 {
			delete(st.Tools, name)
		}
	}
	path := rollsPendingPath()
	if len(st.Tools) == 0 {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(raw, '\n'))
}

// pendingCount is how many device lines wait.
func (st rollsPending) pendingCount() int {
	n := 0
	for _, t := range st.Tools {
		n += len(t.Devices)
	}
	return n
}

// rememberRoll keeps what an approved roll of tool did not reach: the
// devices it skipped as not reached, with the version, the time and the
// question it was approved with. It replaces the tool's earlier entry; a
// roll limited to some devices (scope) replaces their lines only. A device
// already waiting keeps its first since. A run without an approval writes
// nothing.
func rememberRoll(tool, published, approved string, scope []string, devices []Rolled, now time.Time) error {
	if approved == "" {
		return nil
	}
	st, err := loadRollsPending()
	if err != nil {
		return err
	}
	old := st.Tools[tool]
	since := map[string]int64{}
	for _, d := range old.Devices {
		since[d.Device] = d.Since
	}
	var lines []pendingDevice
	if len(scope) > 0 {
		for _, d := range old.Devices {
			if !slices.Contains(scope, d.Device) {
				lines = append(lines, d)
			}
		}
	}
	for _, d := range devices {
		if missedWhy(d) != "not reached" {
			continue
		}
		at := now.Unix()
		if s, ok := since[d.Device]; ok && s > 0 {
			at = s
		}
		lines = append(lines, pendingDevice{Device: d.Device, Reason: d.Detail, Since: at})
	}
	if len(lines) == 0 {
		if _, ok := st.Tools[tool]; !ok {
			return nil
		}
		delete(st.Tools, tool)
		return saveRollsPending(st)
	}
	st.Tools[tool] = pendingRoll{Published: published, RolledAt: now.Unix(), Approved: approved, Devices: lines}
	return saveRollsPending(st)
}

// PendingLine is a pending device's line in the finish's report. State:
// planned (reachable, tried with -y), offline or held (waits), installed,
// built or current (done: it drops out), outside (it no longer needs this
// roll: it drops out), failed or blocked (waits, with why).
type PendingLine struct {
	Device  string `json:"device"`
	State   string `json:"state"`
	Detail  string `json:"detail"`
	Since   int64  `json:"since_unix_seconds"`
	Pending bool   `json:"pending"`
}

// PendingTool is one tool's pending roll in the report.
type PendingTool struct {
	Tool      string        `json:"tool"`
	Published string        `json:"published"`
	RolledAt  int64         `json:"rolled_unix_seconds"`
	Devices   []PendingLine `json:"devices"`
}

// PendingReport is lmice tools roll --pending's answer. Status: none
// (nothing pending), waiting (none of them reachable now), planned, done
// (each reachable one finished), failed (one of them failed).
type PendingReport struct {
	Schema string        `json:"schema_version"`
	Status string        `json:"status"`
	Tools  []PendingTool `json:"tools"`
	// Pending: the devices still waiting after this run, "NAME on D".
	Pending []string `json:"pending"`
}

// pendingReachable sorts the pending devices of st, without contacting
// one: held, offline by the fleet's own reachability check (lmice fleet
// list: Tailscale, a hold kept until hold off), gone from the fleet, or
// planned. only limits it to those devices.
func pendingReachable(f *toolsFleet, st rollsPending, only []string) ([]PendingTool, error) {
	if err := f.load(); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(st.Tools))
	for n := range st.Tools {
		names = append(names, n)
	}
	sort.Strings(names)
	var tools []PendingTool
	for _, n := range names {
		t := st.Tools[n]
		pt := PendingTool{Tool: n, Published: t.Published, RolledAt: t.RolledAt, Devices: []PendingLine{}}
		for _, d := range t.Devices {
			if len(only) > 0 && !slices.Contains(only, d.Device) {
				continue
			}
			line := PendingLine{Device: d.Device, State: "planned", Detail: "reachable now (the roll found: " + d.Reason + ")", Since: d.Since, Pending: true}
			m, err := f.machine(d.Device)
			switch {
			case err != nil:
				line.State, line.Detail, line.Pending = "outside", "no longer a device of the fleet", false
			case heldNow(d.Device) != "":
				line.State, line.Detail = "held", heldNow(d.Device)
			case m.Offline != "":
				line.State, line.Detail = "offline", m.Offline
			}
			pt.Devices = append(pt.Devices, line)
		}
		if len(pt.Devices) > 0 {
			tools = append(tools, pt)
		}
	}
	return tools, nil
}

// rollsPendingDue: some pending device is reachable now (Attention's cheap
// look before it starts the finish): no file, or none reachable, is false.
func rollsPendingDue(config string) bool {
	st, err := loadRollsPending()
	if err != nil || st.pendingCount() == 0 {
		return false
	}
	tools, err := pendingReachable(newToolsFleet(config), st, nil)
	if err != nil {
		return false
	}
	for _, t := range tools {
		for _, d := range t.Devices {
			if d.State == "planned" {
				return true
			}
		}
	}
	return false
}

// rollsPendingFor is the tools whose roll waits for device (health's
// tools-behind says so).
func rollsPendingFor(device string) []string {
	st, err := loadRollsPending()
	if err != nil {
		return nil
	}
	var out []string
	for n, t := range st.Tools {
		for _, d := range t.Devices {
			if d.Device == device {
				out = append(out, n)
			}
		}
	}
	sort.Strings(out)
	return out
}

// pendingDeviceRoll finishes a roll on one reachable Linux or Mac device:
// read there first (not reached, the system package's, no longer has the
// tool, or already on the newest release or newer: nothing installed),
// then the roll's own step (rollDevice). A variable: a test reaches no
// device.
var pendingDeviceRoll = func(f *toolsFleet, recipe toolRecipe, name, device, published string, first [][2]string, released map[string]*bool) Rolled {
	r := toolsDevice(f, device, []toolRecipe{recipe})
	if r.Status != "ok" {
		return Rolled{device, "skipped", rollUnreached(r.Detail)}
	}
	for _, t := range r.Tools {
		if t.Name != name {
			continue
		}
		switch {
		case t.State == "packaged":
			return Rolled{device, "outside", name + " there is the system package's, which its package manager updates"}
		case t.State == "not-installed" && name != "lmice" && !rollForLmice(name):
			incomplete, err := installInterrupted(f, device, name)
			if err != nil {
				return Rolled{device, "failed", err.Error()}
			}
			if !incomplete {
				return Rolled{device, "outside", name + " is not installed there"}
			}
		}
	}
	if recipe.Release != "" {
		if plan, err := planInstall(f, device, name, "", true); err == nil && plan.Success != nil {
			if !*plan.Success {
				return Rolled{device, "failed", plan.Detail}
			}
			return Rolled{device, "current", plan.Detail}
		}
	}
	return rollDevice(f, recipe, name, device, published, first, released)
}

// finishPendingRolls is lmice tools roll --pending: the plan, and with an
// approval the roll finished on every pending device reachable now.
func finishPendingRolls(opts cli.Options, f *toolsFleet, now time.Time) (PendingReport, error) {
	report := PendingReport{Schema: rollPendingSchema, Status: "none", Tools: []PendingTool{}, Pending: []string{}}
	st, err := loadRollsPending()
	if err != nil {
		return report, err
	}
	if st.pendingCount() == 0 {
		return report, nil
	}
	tools, err := pendingReachable(f, st, opts.Devices)
	if err != nil {
		return report, err
	}
	report.Tools = tools
	var going []string
	for _, t := range tools {
		var ds []string
		for _, d := range t.Devices {
			if d.State == "planned" {
				ds = append(ds, d.Device)
			}
		}
		if len(ds) > 0 {
			going = append(going, t.Tool+" on "+strings.Join(ds, ", "))
		}
	}
	pendingAfter := func() {
		report.Pending = []string{}
		for _, t := range report.Tools {
			for _, d := range t.Devices {
				if d.Pending {
					report.Pending = append(report.Pending, t.Tool+" on "+d.Device)
				}
			}
		}
	}
	pendingAfter()
	if len(going) == 0 {
		report.Status = "waiting"
		return report, nil
	}
	report.Status = "planned"
	if opts.DryRun {
		return report, nil
	}
	question := "Finish the approved rolls of " + strings.Join(going, "; ") + " (each brought to the newest release, nothing published)?"
	switch err := toolsApprove(opts, question); {
	case err == cli.ErrPlanned:
		return report, nil
	case err == cli.ErrNeedsApproval || err == cli.ErrDeclined:
		return report, err
	case err != nil:
		return report, err
	}
	// The outcome of each device tried, by tool.
	done := map[string]map[string]Rolled{}
	for ti, t := range report.Tools {
		entry := st.Tools[t.Tool]
		if entry.Approved == "" {
			// Never finished without the roll's own approval.
			for di := range t.Devices {
				if t.Devices[di].State == "planned" {
					t.Devices[di].State, t.Devices[di].Detail = "failed", "the roll's approval was not kept; roll it again: lmice tools roll "+t.Tool+" -y"
					report.Status = "failed"
				}
			}
			continue
		}
		var linux, pcs []string
		for _, d := range t.Devices {
			if d.State != "planned" {
				continue
			}
			if m, _ := f.machine(d.Device); m.Windows {
				pcs = append(pcs, d.Device)
			} else {
				linux = append(linux, d.Device)
			}
		}
		rows := map[string]Rolled{}
		recipe, err := findToolRecipe(t.Tool)
		if err != nil {
			for _, d := range append(linux, pcs...) {
				rows[d] = Rolled{d, "failed", err.Error()}
			}
		} else {
			first := rollFirst(t.Tool)
			released := map[string]*bool{}
			for _, d := range linux {
				rows[d] = pendingDeviceRoll(f, recipe, t.Tool, d, entry.Published, first, released)
			}
			if len(pcs) > 0 {
				answer, err := rollWindows(opts, t.Tool, pcs)
				if err != nil {
					for _, pc := range pcs {
						rows[pc] = Rolled{pc, "failed", err.Error()}
					}
				} else {
					for _, row := range windowsRows(answer, pcs) {
						rows[row.Device] = row
					}
				}
			}
		}
		done[t.Tool] = rows
		for di, d := range t.Devices {
			row, ok := rows[d.Device]
			if !ok {
				continue
			}
			line := &report.Tools[ti].Devices[di]
			line.State, line.Detail = row.State, row.Detail
			var failure error
			switch row.State {
			case "installed", "built", "current", "outside":
				line.Pending = false
			case "skipped":
				// Gone again, or held, since the fleet list said otherwise.
			default:
				failure = errors.New(row.Detail)
				report.Status = "failed"
			}
			if row.State != "outside" && row.State != "skipped" {
				changes.Record("tools.roll", "lmice tools roll "+t.Tool+" -d "+d.Device+" (pending since "+time.Unix(d.Since, 0).UTC().Format("2006-01-02 15:04")+" UTC)", entry.Approved, platform.DeviceName(""), failure)
			}
		}
	}
	if report.Status != "failed" {
		report.Status = "done"
	}
	pendingAfter()
	// Written back onto the file as it is now: a roll that replaced a
	// tool's entry meanwhile wins.
	latest, err := loadRollsPending()
	if err != nil {
		return report, err
	}
	for name, rows := range done {
		entry, ok := latest.Tools[name]
		if !ok || entry.RolledAt != st.Tools[name].RolledAt {
			continue
		}
		var kept []pendingDevice
		for _, d := range entry.Devices {
			row, tried := rows[d.Device]
			switch {
			case !tried:
				kept = append(kept, d)
			case row.State == "installed" || row.State == "built" || row.State == "current" || row.State == "outside":
			default:
				d.Reason, d.Tried = row.Detail, now.Unix()
				kept = append(kept, d)
			}
		}
		entry.Devices = kept
		latest.Tools[name] = entry
	}
	// A device no longer in the fleet drops out too.
	for _, t := range report.Tools {
		entry, ok := latest.Tools[t.Tool]
		if !ok {
			continue
		}
		var kept []pendingDevice
		for _, d := range entry.Devices {
			gone := false
			for _, l := range t.Devices {
				gone = gone || l.Device == d.Device && l.State == "outside" && l.Detail == "no longer a device of the fleet"
			}
			if !gone {
				kept = append(kept, d)
			}
		}
		entry.Devices = kept
		latest.Tools[t.Tool] = entry
	}
	return report, saveRollsPending(latest)
}

// textPending is the finish's lines.
func textPending(r PendingReport) string {
	switch r.Status {
	case "none":
		return "No roll is pending: every approved roll reached its devices."
	}
	head := map[string]string{
		"waiting": "Pending rolls, none of their devices reachable now (each finishes once it is):",
		"planned": "Pending rolls (lmice tools roll --pending -y finishes them on the reachable devices):",
		"done":    "Pending rolls finished where reachable:",
		"failed":  "Pending rolls, one or more failed:",
	}[r.Status]
	lines := []string{head}
	for _, t := range r.Tools {
		lines = append(lines, fmt.Sprintf("%s (%s, rolled %s UTC)", t.Tool, t.Published, time.Unix(t.RolledAt, 0).UTC().Format("2006-01-02 15:04")))
		for _, d := range t.Devices {
			lines = append(lines, fmt.Sprintf("  %-12s %-9s %s", d.Device, d.State, d.Detail))
		}
	}
	if len(r.Pending) > 0 && r.Status != "planned" {
		lines = append(lines, "Still pending: "+strings.Join(r.Pending, ", "))
	}
	return strings.Join(lines, "\n")
}

// toolsRollPendingCmd is lmice tools roll --pending [-d D]... [-n|-y].
// Each device it tried is in the change log with the roll's approval;
// a run that tried none writes nothing there. A device still waiting is
// no failure (exit 0); one that failed is (exit 1).
func toolsRollPendingCmd(opts cli.Options, f *toolsFleet, out io.Writer) error {
	r, approval := finishPendingRolls(opts, f, time.Now())
	if approval != nil && r.Status == "none" {
		return approval
	}
	if approval != nil && !errors.Is(approval, cli.ErrNeedsApproval) && !errors.Is(approval, cli.ErrDeclined) && !errors.Is(approval, cli.ErrPlanned) {
		return approval
	}
	if err := toolsEmit(opts, out, r, textPending(r)); err != nil {
		return err
	}
	if approval != nil {
		return toolsUnapproved(approval)
	}
	if r.Status == "failed" {
		return cli.RemoteExit{Code: 1}
	}
	return nil
}
