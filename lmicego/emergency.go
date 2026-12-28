// lmice clean --emergency: a disk short of room gets its rebuildable output
// back, oldest first and whatever its age, until the larger of 20 GB and 15%
// of the disk is free. Once a night's agent builds filled a server's disk
// (409 MB free of 234 GB, full for about 20 s) while Attention only warned
// and clean's 14-day rule found nothing; so clearing it happens on its own.
//
// What changed in the last 30 minutes stays, and so does everything in an
// agent worktree at work, with one exception: Go's build cache (go-cache)
// goes first, however recently a build wrote to it, since go clean -cache is
// safe while Go builds run and every build recreates what it needs. The Go
// module cache (go-mod) goes last, only when everything else that may go
// still leaves the disk short: tool releases build offline (GOPROXY=off) and
// need go mod download in each Go tool afterwards. Each folder goes the way clean removes it: with
// its tool's own command where there is one (cargo clean for a Rust target,
// go clean -cache, npm cache clean, ...), re-checked on the device right
// before it goes, and the device stops as soon as enough is free.
//
// --auto is how the 5-minute disk check (lmice clean schedule on, a job on
// jobs.go's helper) and Attention run it: only when the disk is critical by
// health's rule (diskSeverity), and not when attention.toml says
// emergency_clean = false (on unless that line says so). Without -d (the
// clean job's own run; Attention always names the device) it then removes,
// once a day, the program copies that have been in retired/ for 30+ days
// (retired.go), whatever the disk. A run that freed
// something may run again as soon as the disk is critical again: once
// a server's disk filled at about 80 GB an hour, so a burst
// that comes back refills 20 GB in 15 minutes, and an hour's wait would
// leave it full; it cannot loop on the same folders, since what it removes
// is gone and what changed in the last 30 minutes stays (Go's build cache
// aside: a run takes again only what builds wrote to it since). A run that freed
// nothing (nothing rebuildable left, or it failed or died) waits an hour
// before it scans again. The last run is kept in
// ~/.local/state/linuxmice/emergency-clean/DEVICE.json on the machine that
// runs it. The summary it answers with is what Attention's item says: what
// was freed and what is left.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	// The free space an emergency clean works back to: the larger of
	// emergencyFloorKiB and emergencyPercent of the disk.
	emergencyFloorKiB = 20 * 1024 * 1024
	emergencyPercent  = 15
	// autoEvery: after a run that freed nothing, --auto waits this long
	// before it scans that device again, so it never loops on a disk with
	// nothing rebuildable left.
	autoEvery = time.Hour
	// cleanEvery is the disk check's pace (the clean job).
	cleanEvery = 5 * time.Minute
)

// cleanJob is the 5-minute disk check: lmice clean --emergency --auto on
// this machine, which once a day also removes the program copies that have
// been in retired/ for 30+ days (retiredDaily; none of lmice's daily jobs
// cleans, so this one does it rather than a timer of its own). It only
// removes in the home folder, so it runs without the network, without new
// privileges and with the system read-only.
func cleanJob(string) (job, error) {
	return job{
		Name:     "clean",
		Does:     "clear rebuildable build output when the disk is critical, and old program copies once a day (lmice clean --emergency --auto)",
		When:     "check the disk every 5 minutes (lmice clean schedule)",
		Args:     []string{"clean", "--emergency", "--auto", "--yes"},
		Every:    cleanEvery,
		Boot:     2 * time.Minute,
		Accuracy: 30 * time.Second,
		Service: `TimeoutStartSec=15min
# It removes rebuildable build output and old program copies in the home
# folder and nothing else.
NoNewPrivileges=yes
PrivateNetwork=yes
PrivateTmp=yes
ProtectSystem=strict
`,
		Ask: "Check the disk the home folder is on every 5 minutes and, when it is critical, clear rebuildable build output oldest first until the larger of 20 GB and 15% is free (lmice clean --emergency --auto; nothing when the disk is fine), and once a day remove the program copies that have been in ~/.local/share/linuxmice/retired for 30+ days? Writes lmice-clean.service and lmice-clean.timer; it runs as this account, without the network, the system read-only.",
	}, nil
}

// Emergency is what --emergency measured and did.
type Emergency struct {
	// The disk the home folder is on, before, in KiB (df's size and
	// available).
	SizeKiB   uint64 `json:"size_kib"`
	FreeKiB   uint64 `json:"free_kib"`
	TargetKiB uint64 `json:"target_free_kib"`
	// FreeAfterKiB is what the removal left free (0 when nothing ran).
	FreeAfterKiB uint64 `json:"free_after_kib"`
	// LeftAlone are rebuildable folders that changed in the last 30 minutes
	// or lie in an agent worktree at work.
	LeftAlone []string `json:"left_alone"`
	// NotNeeded were planned, but enough was free before their turn.
	NotNeeded []string `json:"not_needed"`
	// Summary is the outcome in one line, for Attention's item.
	Summary string `json:"summary"`
}

// emergencyTarget is the free space an emergency clean works back to.
func emergencyTarget(sizeKiB uint64) uint64 {
	return max(emergencyFloorKiB, sizeKiB*emergencyPercent/100)
}

func newEmergencyReport(device string, disk DiskUse) CleanReport {
	return CleanReport{Schema: cleanSchema, Device: device, Planned: []SpaceEntry{}, Removed: []string{}, Skipped: []string{}, Failed: []string{},
		Emergency: &Emergency{SizeKiB: disk.SizeKiB, FreeKiB: disk.FreeKiB, TargetKiB: emergencyTarget(disk.SizeKiB), LeftAlone: []string{}, NotNeeded: []string{}}}
}

// emergencyPlan picks, from a machine's space report and its disk, what an
// emergency clean removes: everything rebuildable not changed in the last
// 30 minutes and not in an agent worktree at work, in emergencyRank's order
// and oldest change first within it, until what it frees reaches the target
// (all of it when it cannot).
func emergencyPlan(space SpaceReport, disk DiskUse, now uint64) CleanReport {
	r := newEmergencyReport(space.Device, disk)
	r.Worktrees = space.Worktrees
	if disk.FreeKiB >= r.Emergency.TargetKiB {
		r.Emergency.Summary = emergencySummary(r)
		return r
	}
	inside := func(path, other string) bool { return path != other && strings.HasPrefix(path, other+"/") }
	// A folder's last change: the newer of its last use (now when a process
	// works in it) and the newest change anywhere in it. The shell probe
	// does not read the latter, so then what lies in it counts too.
	last := map[string]uint64{}
	for _, e := range space.Entries {
		at := max(e.LastUsed, e.Changed)
		if e.Changed == 0 {
			for _, n := range space.Entries {
				if inside(n.Path, e.Path) {
					at = max(at, n.LastUsed, n.Changed)
				}
			}
		}
		last[e.Path] = at
	}
	var candidates, left []SpaceEntry
	for _, e := range space.Entries {
		// Old program copies are not rebuildable: they keep their own
		// 30-day rule (retired.go), never an emergency's.
		// Nor the journal: it needs root, which the disk check does not
		// have (lmice clean --kind journal does it with sudo -n).
		if e.Kind == "retired" || e.Kind == "journal" {
			continue
		}
		w := worktreeFor(space.Worktrees, e.Path)
		if e.Kind != "go-cache" && (w != nil && w.State == "active" || last[e.Path]+activeSeconds > now) {
			left = append(left, e)
		} else {
			candidates = append(candidates, e)
		}
	}
	candidates = outermost(candidates)
	// What lies in a folder that goes, goes with it (an incremental session
	// a running rustc marks as used, inside a target nothing changed in):
	// its size counts there, and it is not left alone.
	for _, e := range outermost(left) {
		goesWith := false
		for i := range candidates {
			if inside(e.Path, candidates[i].Path) {
				candidates[i].KiB += e.KiB
				goesWith = true
				break
			}
		}
		if !goesWith {
			r.Emergency.LeftAlone = append(r.Emergency.LeftAlone, e.Path)
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if ra, rb := emergencyRank(a.Kind), emergencyRank(b.Kind); ra != rb {
			return ra < rb
		}
		if last[a.Path] != last[b.Path] {
			return last[a.Path] < last[b.Path]
		}
		if a.KiB != b.KiB {
			return a.KiB > b.KiB
		}
		return a.Path < b.Path
	})
	need := r.Emergency.TargetKiB - disk.FreeKiB
	var sum uint64
	for _, e := range candidates {
		if sum >= need {
			break
		}
		e.Why = "unused"
		if last[e.Path] > 0 {
			e.Why = "last changed " + ago(last[e.Path], now)
		}
		switch e.Kind {
		case "go-cache":
			if last[e.Path]+activeSeconds > now {
				e.Why = "in use"
			}
			e.Why += "; go clean -cache, safe while Go builds run"
		case "go-mod":
			e.Why += "; " + goModLast
		}
		r.Planned = append(r.Planned, e)
		sum += e.KiB
	}
	r.Emergency.Summary = emergencySummary(r)
	return r
}

// goModLast is what an emergency clean says when it takes the Go module
// cache.
const goModLast = "last resort, nothing else frees enough: offline tool releases (GOPROXY=off) need go mod download in each Go tool afterwards"

// emergencyRank orders what an emergency clean takes: Go's build cache
// first (the most room for no loss: go clean -cache is safe while Go builds
// run), then all other rebuildable output, the Go module cache last (tool
// releases build offline from it).
func emergencyRank(kind string) int {
	switch kind {
	case "go-cache":
		return 0
	case "go-mod":
		return 2
	}
	return 1
}

// emergencySummary is the outcome in one line.
func emergencySummary(r CleanReport) string {
	e := r.Emergency
	left := ""
	if n := len(e.LeftAlone); n > 0 {
		left = fmt.Sprintf("; %d folder(s) left alone (changed in the last 30 minutes, or an agent at work)", n)
	}
	switch {
	case !r.Executed && e.FreeKiB >= e.TargetKiB:
		return fmt.Sprintf("%s free of %s, above the %s an emergency clean works back to: nothing to clear", humanKiB(e.FreeKiB), humanKiB(e.SizeKiB), humanKiB(e.TargetKiB))
	case len(r.Planned) == 0:
		return fmt.Sprintf("nothing rebuildable to clear%s; %s free: lmice space --device %s shows what fills the disk", left, humanKiB(e.FreeKiB), r.Device)
	case !r.Executed:
		var total uint64
		for _, p := range r.Planned {
			total += p.KiB
		}
		return fmt.Sprintf("would clear %d folder(s) of rebuildable build output, %s, Go's build cache first, then oldest first, to reach %s free%s%s", len(r.Planned), humanKiB(total), humanKiB(e.TargetKiB), left, goModNote(r.Planned))
	}
	text := fmt.Sprintf("cleared %d folder(s) of rebuildable build output on its own, freed %s; %s free now", len(r.Removed), humanKiB(r.FreedKiB), humanKiB(e.FreeAfterKiB))
	if e.FreeAfterKiB < e.TargetKiB {
		text += fmt.Sprintf(", under the %s it works back to: the rest is not rebuildable build output (lmice space --device %s shows what fills the disk)", humanKiB(e.TargetKiB), r.Device)
	}
	if n := len(r.Skipped) + len(r.Failed); n > 0 {
		text += fmt.Sprintf("; %d folder(s) skipped or not removable", n)
	}
	var removed []SpaceEntry
	for _, p := range r.Planned {
		if slices.Contains(r.Removed, p.Path) {
			removed = append(removed, p)
		}
	}
	return text + left + goModNote(removed)
}

// goModNote is what the summary adds when the Go module cache is among
// entries.
func goModNote(entries []SpaceEntry) string {
	for _, e := range entries {
		if e.Kind == "go-mod" {
			return "; the Go module cache too, as a " + goModLast
		}
	}
	return ""
}

// textEmergency is an emergency clean's plan or outcome as text.
func textEmergency(r CleanReport) string {
	e := r.Emergency
	lines := []string{r.Device + ": " + e.Summary}
	if !r.Executed && len(r.Planned) > 0 {
		lines[0] = fmt.Sprintf("%s: %s free of %s, under the %s an emergency clean works back to (the larger of 20 GB and 15%%): %s. Run `lmice clean --emergency --device %s -y` to do it.", r.Device, humanKiB(e.FreeKiB), humanKiB(e.SizeKiB), humanKiB(e.TargetKiB), e.Summary, r.Device)
		for _, p := range r.Planned {
			lines = append(lines, fmt.Sprintf("  %9s  %s  (%s, %s)", humanKiB(p.KiB), entryShown(p.Path), p.Kind, p.Why))
		}
	}
	for _, part := range []struct {
		label string
		paths []string
	}{
		{"not needed (enough was free before their turn)", e.NotNeeded},
		{"skipped (changed since the scan)", r.Skipped},
		{"could not remove", r.Failed},
		{"left alone (changed in the last 30 minutes, or an agent worktree at work)", e.LeftAlone},
	} {
		if len(part.paths) > 0 {
			lines = append(lines, "  "+part.label+": "+strings.Join(part.paths, ", "))
		}
	}
	return strings.Join(lines, "\n")
}

// emergencyMachine runs an emergency clean on one machine: it measures the
// disk first (one df), scans only when there is something to do, asks,
// removes oldest first and answers. It returns what was approved and done,
// for the change log. schedule is the disk check's state there, for the
// answer ("" when not read).
func emergencyMachine(opts cli.Options, out io.Writer, m Machine, this string, auto bool, schedule string, now time.Time) (string, error) {
	device := m.ID
	if device == "" {
		device = platform.DeviceName(this)
	}
	write := func(r CleanReport) error {
		r.Schedule = schedule
		return writeClean(opts, out, r, nil)
	}
	if auto {
		if reason := autoRefusal(device, now); reason != "" {
			r := newEmergencyReport(device, DiskUse{})
			r.Emergency.Summary = reason
			return "", write(r)
		}
	}
	disk, err := diskOf(m, this)
	if err != nil {
		return "", err
	}
	used := uint64(0)
	if disk.SizeKiB > disk.FreeKiB {
		used = disk.SizeKiB - disk.FreeKiB
	}
	if auto && diskSeverity(percent(used, disk.SizeKiB), disk.FreeKiB) != "critical" {
		r := newEmergencyReport(device, disk)
		r.Emergency.Summary = fmt.Sprintf("the home folder's disk is not critical (%s free of %s): nothing cleared", humanKiB(disk.FreeKiB), humanKiB(disk.SizeKiB))
		return "", write(r)
	}
	stamp := auto && !opts.DryRun
	if stamp {
		// Before the scan: a run that hangs or dies still counts.
		writeAutoStamp(device, now, "started, not finished", 0)
	}
	plan, err := emergencyScan(m, this, disk, now)
	if err != nil {
		if stamp {
			writeAutoStamp(device, now, "could not run: "+err.Error(), 0)
		}
		return "", err
	}
	plan.Device = device
	plan.Emergency.Summary = emergencySummary(plan)
	if len(plan.Planned) == 0 {
		if stamp {
			writeAutoStamp(device, now, plan.Emergency.Summary, 0)
		}
		return "", write(plan)
	}
	var total uint64
	for _, e := range plan.Planned {
		total += e.KiB
	}
	question := fmt.Sprintf("Clear %d folder(s) of rebuildable build output (%s) on %s, Go's build cache first, then oldest first, until %s is free? Builds recreate them.", len(plan.Planned), humanKiB(total), device, humanKiB(plan.Emergency.TargetKiB))
	switch asked := cli.Approve(opts, question); {
	case errors.Is(asked, cli.ErrPlanned):
		return "", write(plan)
	case asked != nil:
		if err := write(plan); err != nil {
			return "", err
		}
		return "", cli.Answered{Err: asked}
	}
	// Measured and scanned again after a question: what changed while it
	// waited counts (under -y nothing waited).
	if !opts.Yes {
		if disk, err = diskOf(m, this); err == nil {
			plan, err = emergencyScan(m, this, disk, time.Now())
			plan.Device = device
		}
		if err != nil {
			return question, err
		}
	}
	err = removeOn(m, this, &plan, plan.Emergency.TargetKiB)
	plan.Emergency.Summary = emergencySummary(plan)
	if err != nil {
		plan.Emergency.Summary = "the removal failed: " + err.Error()
	}
	if stamp {
		writeAutoStamp(device, now, plan.Emergency.Summary, plan.FreedKiB)
	}
	if err != nil {
		return question, err
	}
	return question + " Done: " + plan.Emergency.Summary + ".", write(plan)
}

// emergencyScan reads the machine's rebuildable output (no walk of the
// whole home folder) and plans against its disk.
func emergencyScan(m Machine, this string, disk DiskUse, now time.Time) (CleanReport, error) {
	space := readSpace(m, this, false, defaultMinAgeDays)
	if space.Status != "ok" && space.Status != "full" {
		return CleanReport{}, fmt.Errorf("%s: %s", space.Device, space.Detail)
	}
	return emergencyPlan(space, disk, uint64(now.Unix())), nil
}

// dfScript prints the disk the home folder is on as space's probe does:
// disk=USED|SIZE|FREE, in KiB.
const dfScript = `df -kP "$HOME" 2>/dev/null | awk 'NR == 2 { print "disk=" $3 "|" $2 "|" $4 }'`

// diskOf measures the disk the home folder is on, on the machine.
func diskOf(m Machine, this string) (DiskUse, error) {
	switch {
	case m.Kind != "server" && m.ID != this && m.leftAlone() != "":
		return DiskUse{}, fmt.Errorf("%s: %s", m.ID, m.leftAlone())
	case m.Kind != "server" && m.Windows:
		return DiskUse{}, errors.New(notForWindows(m.ID))
	}
	answer, status, detail := answerOn(m, this, runOn(m, this, []string{"sh", "-s"}, shellBlock(dfScript), time.Minute))
	if status != "" {
		return DiskUse{}, fmt.Errorf("%s: %s", m.ID, detail)
	}
	r := parseSpace(m.ID, answer, 0, 0)
	if r.Disk == nil || r.Disk.SizeKiB == 0 {
		return DiskUse{}, fmt.Errorf("%s: df did not measure the disk the home folder is on", m.ID)
	}
	return *r.Disk, nil
}

// emergencyCleanLine is attention.toml's top-level emergency_clean.
var emergencyCleanLine = regexp.MustCompile(`^\s*emergency_clean\s*=\s*(true|false)\s*(#.*)?$`)

// emergencyCleanOn says whether Attention may clean on its own: yes unless
// attention.toml says emergency_clean = false (before any [table]).
func emergencyCleanOn(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "[") {
			break
		}
		if m := emergencyCleanLine.FindStringSubmatch(line); m != nil {
			return m[1] == "true"
		}
	}
	return true
}

// autoStamp is the last --auto run on a device.
type autoStamp struct {
	At      int64  `json:"at"`
	Summary string `json:"summary"`
	// FreedKiB is what it freed; 0 makes the next run wait an hour.
	FreedKiB uint64 `json:"freed_kib,omitempty"`
}

func autoStampPath(device string) string { return stampPath("emergency-clean", device) }

// stampPath is where a clean keeps its last run on a device:
// ~/.local/state/linuxmice/FOLDER/DEVICE.json.
func stampPath(folder, device string) string {
	if !cli.PlainName(device) {
		device = "local"
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "linuxmice", folder, device+".json")
}

// autoRefusal is why --auto does nothing now, or "": switched off, or its
// last run on this device freed nothing less than an hour ago (then that
// run's outcome).
func autoRefusal(device string, now time.Time) string {
	home, _ := os.UserHomeDir()
	if raw, err := settingsFile("attention", filepath.Join(home, ".config", "linuxmice", "attention.toml")); err == nil && !emergencyCleanOn(string(raw)) {
		return "not cleared on its own: attention.toml says emergency_clean = false"
	}
	var last autoStamp
	if raw, err := os.ReadFile(autoStampPath(device)); err == nil && json.Unmarshal(raw, &last) == nil {
		return waitAfter(last, now)
	}
	return ""
}

// waitAfter is why --auto waits after its last run, or "": a run that freed
// nothing (or did not finish) less than an hour ago. One that freed
// something does not hold the next back.
func waitAfter(last autoStamp, now time.Time) string {
	at := time.Unix(last.At, 0)
	if last.FreedKiB == 0 && now.Sub(at) < autoEvery && !at.After(now.Add(time.Minute)) {
		return fmt.Sprintf("the emergency clean at %s freed nothing; the next one waits until %s: %s", at.Format("15:04"), at.Add(autoEvery).Format("15:04"), last.Summary)
	}
	return ""
}

// writeAutoStamp keeps the moment, outcome and freed space of an --auto
// run.
func writeAutoStamp(device string, at time.Time, summary string, freed uint64) {
	writeStamp(autoStampPath(device), at, summary, freed)
}

// writeStamp keeps a clean's last run at path; a stamp that cannot be
// written is said on stderr.
func writeStamp(path string, at time.Time, summary string, freed uint64) {
	raw, _ := json.Marshal(autoStamp{At: at.Unix(), Summary: summary, FreedKiB: freed})
	err := os.MkdirAll(filepath.Dir(path), 0o700)
	if err == nil {
		err = os.WriteFile(path+".part", append(raw, '\n'), 0o600)
	}
	if err == nil {
		err = os.Rename(path+".part", path)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "warning: the clean's last run was not kept:", err)
	}
}
