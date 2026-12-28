// lmice clean --emergency on lmice.exe: the drive the profile is on gets
// room back on its own when it is critical by health's rule (diskSeverity)
// or falls fast by Attention's readings (spacetrend.go), from what is
// rebuildable only, oldest first, until the larger of 20 GB
// and 15% is free (emergency.go's target), each item re-checked right
// before it goes and listed in lmice changes:
//
//   - the folders Go's tests left in the temporary folder (go-buildNNN,
//     lmicego-audit-NNN), unchanged for an hour, no running program in them;
//   - the files Go's build cache did not use for 2 hours (Go keeps a file's
//     time as its last use; a build makes again what is missing);
//   - the build output (node_modules beside package.json, target beside
//     Cargo.toml) of agent worktrees merged into main with nothing
//     uncommitted and nothing changed for 30 minutes;
//   - this account's recycle bin, last, and only when lmice.toml's [clean]
//     says empty_recycle_bin = true.
//
// Never a checkout with work in it, never a WSL disk (spacewsl.go: making
// one sparse is the person's step), nothing else. lmice clean schedule on
// -y makes it a Task Scheduler task every 5 minutes (it does nothing while
// the drive is not critical); each run on a critical drive shows a
// notification of what it found and did. Once a drive went from 44 to 8 GB
// free in a night while Attention said "critical" and nothing acted.
package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fileops"
	"linuxmice/lmicego/internal/toml"
)

// cleanTaskJob is the 5-minute disk check on a Windows PC.
var cleanTaskJob = taskJob{
	Name: `\LinuxMice\lmice clean`, Args: "clean --emergency --auto --yes", Switch: "lmice clean schedule",
	About: "lmice clean --emergency --auto: checks the drive every 5 minutes and, when it is critical, clears what is rebuildable only (Go's old test folders and unused build cache, merged agent worktrees' build output), each in lmice changes. lmice clean schedule off -y removes this task.",
	Every: "PT5M", LogonDelay: "PT3M", Limit: "PT15M",
	Ask:    "Check the drive the profile is on every 5 minutes, as this user (Task Scheduler, \\LinuxMice\\lmice clean, no administrator, no window), and when it is critical clear what is rebuildable only, oldest first, until the larger of 20 GB and 15% is free: Go's test folders unchanged for an hour, what Go's build cache did not use for 2 hours, the build output of agent worktrees merged into main with nothing uncommitted (and the recycle bin only when lmice.toml's [clean] says empty_recycle_bin = true), each in lmice changes, with a notification? Never a checkout with work in it, never a WSL disk.",
	Off:    "Remove the 5-minute disk check's task (\\LinuxMice\\lmice clean)? lmice clean --emergency -y still clears by hand.",
	Action: "clean.schedule",
	Done:   "The drive is checked every 5 minutes; lmice changes lists what a run cleared, lmice schedules when it last ran.",
}

// cleanSettingsPath is clean's own settings file, lmice.toml's [clean].
func cleanSettingsPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "linuxmice", "clean.toml")
}

// recycleBinAllowed: lmice.toml's [clean] (or clean.toml) says
// empty_recycle_bin = true.
func recycleBinAllowed() bool {
	raw, err := settingsFile("clean", cleanSettingsPath())
	if err != nil {
		return false
	}
	doc, err := toml.Parse(string(raw))
	if err != nil {
		return false
	}
	on, ok := doc["empty_recycle_bin"].(bool)
	return ok && on
}

// cleanSchedule is lmice clean schedule [on|off] on lmice.exe: its task.
func cleanSchedule(opts cli.Options, out io.Writer, words []string) error {
	if len(words) == 0 {
		state := "off (lmice clean schedule on -y)"
		if taskOn(cleanTaskJob.Name) {
			state = "on: the drive is checked every 5 minutes"
		}
		_, err := fmt.Fprintf(out, "%s is %s.\n", cleanTaskJob.Name, state)
		return err
	}
	return switchTaskJob(opts, cleanTaskJob, words, out)
}

// windowsEmergency is lmice clean --emergency on this PC. It returns what
// was approved and done, each item named, for the change log.
func windowsEmergency(opts cli.Options, out io.Writer, device string, auto bool, now time.Time) (string, error) {
	write := func(r CleanReport) error { return writeClean(opts, out, r, nil) }
	if auto {
		if reason := autoRefusal(device, now); reason != "" {
			r := newEmergencyReport(device, DiskUse{})
			r.Emergency.Summary = reason
			return "", write(r)
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	root := spaceDriveRoot(home)
	size, free, err := spaceDiskFree(root)
	if err != nil {
		return "", err
	}
	disk := DiskUse{SizeKiB: size, FreeKiB: free}
	if size > free {
		disk.UsedKiB = size - free
	}
	if auto && diskSeverity(percent(disk.UsedKiB, size), free) != "critical" && !trendCritical(root, size, free, now) {
		r := newEmergencyReport(device, disk)
		r.Emergency.Summary = fmt.Sprintf("%s is not critical (%s free of %s): nothing cleared", strings.TrimRight(root, `\`), humanKiB(free), humanKiB(size))
		return "", write(r)
	}
	stamp := auto && !opts.DryRun
	if stamp {
		writeAutoStamp(device, now, "started, not finished", 0)
	}
	notify := func(summary string) {
		if stamp {
			if err := attentionToast(fmt.Sprintf("lmice: %s is nearly full, %s free", strings.TrimRight(root, `\`), humanKiB(free)), summary); err != nil {
				fmt.Fprintln(os.Stderr, "warning: no notification shown:", err)
			}
		}
	}
	plan := windowsEmergencyPlan(home, root, device, disk, now)
	if len(plan.Planned) == 0 {
		if stamp {
			writeAutoStamp(device, now, plan.Emergency.Summary, 0)
		}
		notify(plan.Emergency.Summary)
		return "", write(plan)
	}
	var total uint64
	for _, e := range plan.Planned {
		total += e.KiB
	}
	question := fmt.Sprintf("Clear %d rebuildable item(s) (%s) on %s, oldest first, until %s is free: %s? Builds and tests recreate them.", len(plan.Planned), humanKiB(total), device, humanKiB(plan.Emergency.TargetKiB), plannedNames(plan.Planned))
	switch asked := cli.Approve(opts, question); {
	case errors.Is(asked, cli.ErrPlanned):
		return "", write(plan)
	case asked != nil:
		if err := write(plan); err != nil {
			return "", err
		}
		return "", cli.Answered{Err: asked}
	}
	removeWindowsEmergency(&plan, root, now)
	plan.Emergency.Summary = emergencySummary(plan)
	if stamp {
		writeAutoStamp(device, now, plan.Emergency.Summary, plan.FreedKiB)
	}
	notify(plan.Emergency.Summary)
	done := question + " Done: " + plan.Emergency.Summary + "."
	if len(plan.Removed) > 0 {
		var removed []string
		for i, path := range plan.Removed {
			removed = append(removed, fmt.Sprintf("%s (%s)", path, humanKiB(plan.removedKiB[i])))
		}
		done += " Removed: " + strings.Join(removed, "; ") + "."
	}
	return done, write(plan)
}

// plannedNames is each planned item in a few words.
func plannedNames(planned []SpaceEntry) string {
	var names []string
	for _, e := range planned {
		names = append(names, fmt.Sprintf("%s %s (%s)", e.Kind, e.Path, humanKiB(e.KiB)))
	}
	return strings.Join(names, "; ")
}

// windowsEmergencyPlan picks what to clear: the rebuildable items, in
// clean's order (test folders, the build cache's unused files, merged
// worktrees' build output, the recycle bin), oldest first in each, until
// what they hold reaches what is missing to the target.
func windowsEmergencyPlan(home, root, device string, disk DiskUse, now time.Time) CleanReport {
	r := newEmergencyReport(device, disk)
	if disk.FreeKiB >= r.Emergency.TargetKiB {
		r.Emergency.Summary = emergencySummary(r)
		return r
	}
	at := uint64(now.Unix())
	hour := uint64(testFolderAge.Seconds())
	var groups [4][]SpaceEntry
	images := spaceRunningImages()
	for _, f := range goTestFolders(spaceTempDir()) {
		switch {
		case f.Newest+hour > at:
			r.Emergency.LeftAlone = append(r.Emergency.LeftAlone, f.Path+" (changed in the last hour)")
		case imageInside(images, f.Path):
			r.Emergency.LeftAlone = append(r.Emergency.LeftAlone, f.Path+" (a program in it runs)")
		case testHomeInUse(images, f.Path):
			r.Emergency.LeftAlone = append(r.Emergency.LeftAlone, f.Path+" (a Go test run is running, which may be its own)")
		default:
			groups[0] = append(groups[0], SpaceEntry{Path: f.Path, Kind: "go-test-temp", KiB: f.KiB, LastUsed: f.Newest, Changed: f.Newest, Why: "Go's test folder, last changed " + ago(f.Newest, at)})
		}
	}
	for _, dir := range goCacheDirs() {
		if kib, oldest := goCacheUnused(dir, at-uint64(goCacheIdle.Seconds()), false); kib > 0 {
			groups[1] = append(groups[1], SpaceEntry{Path: dir, Kind: "go-cache-trim", KiB: kib, LastUsed: oldest, Changed: oldest, Why: "what Go's build cache did not use for 2 hours"})
		}
	}
	for _, w := range readWorktreeUse(home) {
		if !worktreeDone(w, at) {
			continue
		}
		for _, b := range buildOutputIn(w.Path) {
			kib, newest, ok := measureTree(b.path)
			if !ok || kib == 0 {
				continue
			}
			if newest+activeSeconds > at {
				r.Emergency.LeftAlone = append(r.Emergency.LeftAlone, b.path+" (changed in the last 30 minutes)")
				continue
			}
			groups[2] = append(groups[2], SpaceEntry{Path: b.path, Kind: "worktree-build", KiB: kib, LastUsed: newest, Changed: newest, Why: fmt.Sprintf("%s build output of a worktree merged into main, nothing uncommitted", b.kind)})
		}
	}
	if recycleBinAllowed() {
		bin := filepath.Join(root, "$Recycle.Bin")
		if kib, newest := measureSkip(bin, nil); kib > 0 {
			groups[3] = append(groups[3], SpaceEntry{Path: bin, Kind: "recycle-bin", KiB: kib, LastUsed: newest, Changed: newest, Why: "lmice.toml's [clean] says empty_recycle_bin = true"})
		}
	}
	need := r.Emergency.TargetKiB - disk.FreeKiB
	var sum uint64
	for _, g := range groups {
		sort.SliceStable(g, func(i, j int) bool { return g[i].LastUsed < g[j].LastUsed })
		for _, e := range g {
			if sum >= need {
				break
			}
			r.Planned = append(r.Planned, e)
			sum += e.KiB
		}
	}
	r.Emergency.Summary = emergencySummary(r)
	return r
}

// goCacheDirs are Go's build caches here: its own, as AppData shows it
// (inside a packaged app with that app's copy merged in, each file once),
// and every other packaged app's copy where it lies.
func goCacheDirs() []string {
	cache, _ := spaceGoDirs()
	if cache == "" {
		return nil
	}
	var dirs []string
	if fileops.IsDir(cache) {
		dirs = append(dirs, cache)
	}
	own := ""
	if app := packagedHere(); app != "" {
		own = packageFolder(app)
	}
	copies := appCopies(cache)
	var names []string
	for name := range copies {
		if !strings.EqualFold(name, own) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		dirs = append(dirs, copies[name])
	}
	return dirs
}

// goCacheIdle: a build cache file unchanged this long was not used for an
// hour. Go sets a file's time when it uses it only once that time is an
// hour old (cmd/go/internal/cache's mtimeInterval), so a file used a minute
// ago may carry a time 59 minutes old.
const goCacheIdle = 2 * time.Hour

// goCacheKeep are the build cache's own files, never trimmed.
var goCacheKeep = []string{"README", "trim.txt"}

// goCacheUnused is what Go's build cache dir holds that was not used since
// before (Unix seconds), in KiB, with the oldest use; remove removes those
// files and gives what they held.
func goCacheUnused(dir string, before uint64, remove bool) (kib, oldest uint64) {
	var bytes int64
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 || slices.Contains(goCacheKeep, d.Name()) {
			return nil
		}
		info, err := d.Info()
		if err != nil || uint64(info.ModTime().Unix()) >= before {
			return nil
		}
		if remove && os.Remove(p) != nil {
			return nil
		}
		bytes += info.Size()
		if t := uint64(info.ModTime().Unix()); oldest == 0 || t < oldest {
			oldest = t
		}
		return nil
	})
	return uint64(bytes+1023) / 1024, oldest
}

// imageInside: one of the running programs' files lies in dir.
func imageInside(images []string, dir string) bool {
	prefix := strings.ToLower(filepath.Clean(dir)) + string(filepath.Separator)
	for _, image := range images {
		if strings.HasPrefix(strings.ToLower(image), prefix) {
			return true
		}
	}
	return false
}

// testHomeInUse: dir is a test's home (lmicego-audit-NNN, not go's own
// go-buildNNN, which holds the test program itself) while a Go test program
// (NAME.test.exe) runs: a long run may leave its home unchanged for an
// hour, and which run made which home is written nowhere.
func testHomeInUse(images []string, dir string) bool {
	if strings.HasPrefix(filepath.Base(dir), "go-build") {
		return false
	}
	for _, image := range images {
		if strings.HasSuffix(strings.ToLower(image), ".test.exe") {
			return true
		}
	}
	return false
}

// emergencyMayRemove says again, right before it goes, whether e is one
// the emergency clean takes, and that nothing changed in it since the plan.
func emergencyMayRemove(e SpaceEntry, root string, now time.Time) bool {
	at := uint64(now.Unix())
	switch e.Kind {
	case "go-test-temp":
		images := spaceRunningImages()
		if !goTestFolder.MatchString(filepath.Base(e.Path)) || !strings.EqualFold(filepath.Dir(e.Path), filepath.Clean(spaceTempDir())) || imageInside(images, e.Path) || testHomeInUse(images, e.Path) {
			return false
		}
		_, newest := measureSkip(e.Path, nil)
		return newest <= e.LastUsed && newest+uint64(testFolderAge.Seconds()) <= at
	case "go-cache-trim":
		return containsFold(goCacheDirs(), e.Path)
	case "worktree-build":
		parent, base := filepath.Dir(e.Path), filepath.Base(e.Path)
		manifest := base == "node_modules" && fileThere(filepath.Join(parent, "package.json")) || base == "target" && fileThere(filepath.Join(parent, "Cargo.toml"))
		inWorktree := strings.Contains(strings.ToLower(filepath.ToSlash(e.Path)), agentWorktrees)
		_, newest, ok := measureTree(e.Path)
		return manifest && inWorktree && ok && newest <= e.LastUsed
	case "recycle-bin":
		return recycleBinAllowed() && strings.EqualFold(e.Path, filepath.Join(root, "$Recycle.Bin"))
	}
	return false
}

// removeWindowsEmergency removes the plan's items in order, each checked
// again first, and stops once the target is free.
func removeWindowsEmergency(r *CleanReport, root string, now time.Time) {
	r.Executed = true
	freeNow := func() uint64 {
		_, free, err := spaceDiskFree(root)
		if err != nil {
			return 0
		}
		return free
	}
	for _, e := range r.Planned {
		if freeNow() >= r.Emergency.TargetKiB {
			r.Emergency.NotNeeded = append(r.Emergency.NotNeeded, e.Path)
			continue
		}
		if !emergencyMayRemove(e, root, now) {
			r.Skipped = append(r.Skipped, e.Path)
			continue
		}
		freed, err := e.KiB, error(nil)
		switch e.Kind {
		case "go-cache-trim":
			freed, _ = goCacheUnused(e.Path, uint64(now.Add(-goCacheIdle).Unix()), true)
		case "recycle-bin":
			err = spaceEmptyBin(root)
		default:
			err = os.RemoveAll(e.Path)
		}
		if err != nil {
			r.Failed = append(r.Failed, fmt.Sprintf("%s (%v)", e.Path, err))
			continue
		}
		r.Removed = append(r.Removed, e.Path)
		r.removedKiB = append(r.removedKiB, freed)
		r.FreedKiB += freed
	}
	r.Emergency.FreeAfterKiB = freeNow()
}
