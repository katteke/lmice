// The disk's trend, for Attention on lmice.exe (lmice space trend, a reader
// of Attention's), and an agent's guard before heavy work (lmice space
// check --need GB). Health says a disk is critical when little is left;
// once a drive lost 36 GB in a night of VM tests and Attention said
// "critical" only at 95% full, too late to act. So each of Attention's runs
// keeps the free space, and when it fell more than 10 GB in an hour, or
// will run out within 24 hours at the rate of the last 6, the item is
// critical at once and names what grew most since the last measurement of
// the drive's folders. That measurement (the whole-drive walk,
// spacewin.go) runs only when the disk falls that fast, when none is kept
// or when the kept one is 6 hours old; lmice space keeps its own too.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/disktrend"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const diskTrendSchema = "linuxmice.disktrend.v1"

const (
	// trendKeep: readings older than this go.
	trendKeep = 48 * time.Hour
	// trendFallKiB: more than this lost in an hour raises a trend item;
	// critical only when space is tight (trendLowFreeKiB or <20% free).
	trendFallKiB = 10 * 1024 * 1024
	// trendLowFreeKiB: below this (or below 20% of the drive), a fast drop
	// or running out within trendHorizon is critical (toast + emergency
	// clean). Above both, a fast drop is logged as warn unless the drive
	// would fill within trendFastHorizon.
	trendLowFreeKiB = 150 * 1024 * 1024
	// trendHorizon: running out within this when space is tight is critical.
	trendHorizon = 24 * time.Hour
	// trendFastHorizon: running out within this is critical even with lots
	// of free space left.
	trendFastHorizon = 6 * time.Hour
	// treeEvery: the drive's folders are measured again when the kept
	// measurement is this old.
	treeEvery = 6 * time.Hour
	// treeKeepKiB: the folders kept in the measurement are this big or
	// bigger.
	treeKeepKiB = 64 * 1024
)

// diskTrendSeverity returns "critical", "warn", or "" for a drive's trend.
func diskTrendSeverity(size, free, fell uint64, hoursLeft float64) string {
	if hoursLeft > 0 && hoursLeft < trendFastHorizon.Hours() {
		return "critical"
	}
	fast := fell > trendFallKiB || (hoursLeft > 0 && hoursLeft < trendHorizon.Hours())
	if !fast {
		return ""
	}
	if free < trendLowFreeKiB || (size > 0 && free*5 < size) {
		return "critical"
	}
	return "warn"
}

// trendWalkBudget: the trend's walk of the drive stops after this, well
// inside the 4 minutes Attention gives a reader. A test sets its own.
var trendWalkBudget = 150 * time.Second

// diskTrend is what Attention's runs keep:
// ~/.local/state/linuxmice/disk-trend.json.
type diskTrend struct {
	Drive    string              `json:"drive"`
	Readings []disktrend.Reading `json:"readings"`
	// Tree is the drive's folders at the last measurement, in KiB, by
	// their path below the drive; TreeAt when.
	Tree   map[string]uint64 `json:"tree,omitempty"`
	TreeAt int64             `json:"tree_at,omitempty"`
	// TreeTried is the last walk cut short by trendWalkBudget, kept as
	// no baseline.
	TreeTried int64 `json:"tree_tried,omitempty"`
}

// DiskTrendReport is lmice space trend's answer.
type DiskTrendReport struct {
	Schema  string `json:"schema_version"`
	Device  string `json:"device"`
	Drive   string `json:"drive"`
	SizeKiB uint64 `json:"size_kib"`
	FreeKiB uint64 `json:"free_kib"`
	// FellKiB is what the free space fell in the last hour; HoursLeft is
	// when it runs out at the last 6 hours' rate (0: not falling).
	FellKiB   uint64  `json:"fell_last_hour_kib"`
	HoursLeft float64 `json:"hours_left,omitempty"`
	// Grew is what grew most since the last measurement of the folders.
	Grew   []disktrend.Growth `json:"grew,omitempty"`
	Since  int64              `json:"grew_since,omitempty"`
	Items  []AttentionItem    `json:"items"`
	Detail string             `json:"detail"`
}

func diskTrendPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "linuxmice", "disk-trend.json")
}

func readDiskTrend() diskTrend {
	var t diskTrend
	if raw, err := os.ReadFile(diskTrendPath()); err == nil {
		_ = json.Unmarshal(raw, &t)
	}
	return t
}

func writeDiskTrend(t diskTrend) error {
	raw, err := json.Marshal(t)
	if err != nil {
		return err
	}
	path := diskTrendPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writeFileAtomic(path, raw)
}

// keptTree is the drive's folders worth keeping: treeKeepKiB or bigger.
func keptTree(tree map[string]uint64) map[string]uint64 {
	out := map[string]uint64{}
	for k, v := range tree {
		if v >= treeKeepKiB {
			out[k] = v
		}
	}
	return out
}

// keepDriveTree keeps lmice space's measurement of the drive's folders as
// the trend's baseline.
func keepDriveTree(drive string, tree map[string]uint64, now time.Time) {
	if len(tree) == 0 {
		return
	}
	t := readDiskTrend()
	if t.Drive != drive {
		t = diskTrend{Drive: drive}
	}
	t.Tree, t.TreeAt = keptTree(tree), now.Unix()
	if err := writeDiskTrend(t); err != nil {
		fmt.Fprintln(os.Stderr, "warning: the drive's measurement was not kept for the trend:", err)
	}
}

// diskTrendItems reads lmice space trend's answer for Attention.
func diskTrendItems(raw []byte) ([]AttentionItem, string, error) {
	var r DiskTrendReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, "", err
	}
	return r.Items, r.Detail, nil
}

// runSpaceTrend keeps this reading and judges the trend.
func runSpaceTrend(opts cli.Options, out io.Writer) error {
	if !platform.NativeWindows {
		return cli.UsageError("lmice space trend is lmice.exe's, for Attention on a Windows PC; elsewhere health judges the disk")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	r, err := spaceTrend(home, platform.DeviceName(""), time.Now())
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	lines := []string{r.Device + ": " + r.Detail}
	for _, it := range r.Items {
		mark := "  !  "
		if it.Severity == "critical" {
			mark = "  !! "
		}
		lines = append(lines, mark+it.Title, "     "+it.Detail, "     fix: "+it.Fix)
	}
	_, err = fmt.Fprintln(out, strings.Join(lines, "\n"))
	return err
}

// spaceTrend reads the drive home is on now, keeps the reading, and
// measures the drive's folders when it falls fast or the kept measurement
// is old.
func spaceTrend(home, device string, now time.Time) (DiskTrendReport, error) {
	root := spaceDriveRoot(home)
	drive := strings.TrimRight(root, `\/`)
	size, free, err := spaceDiskFree(root)
	if err != nil {
		return DiskTrendReport{}, err
	}
	t := readDiskTrend()
	if t.Drive != drive {
		t = diskTrend{Drive: drive}
	}
	r := DiskTrendReport{Schema: diskTrendSchema, Device: device, Drive: drive, SizeKiB: size, FreeKiB: free, Items: []AttentionItem{}}
	r.FellKiB, r.HoursLeft = disktrend.Judge(t.Readings, free, now)
	severity := diskTrendSeverity(size, free, r.FellKiB, r.HoursLeft)
	var kept []disktrend.Reading
	for _, x := range t.Readings {
		if now.Unix()-x.At < int64(trendKeep/time.Second) {
			kept = append(kept, x)
		}
	}
	t.Readings = append(kept, disktrend.Reading{At: now.Unix(), FreeKiB: free})
	// The reading is kept before the walk, which may take minutes on a big
	// drive: a run stopped during it still leaves its reading.
	if err := writeDiskTrend(t); err != nil {
		fmt.Fprintln(os.Stderr, "warning: the disk's trend was not kept:", err)
	}
	cut := ""
	if severity != "" || now.Unix()-max(t.TreeAt, t.TreeTried) >= int64(treeEvery/time.Second) {
		top, tree := walkDriveUntil(root, appCopyFiles(packagedHere()), time.Now().Add(trendWalkBudget))
		var unfinished []string
		for _, it := range top {
			if it.Cut {
				unfinished = append(unfinished, it.Name)
				dropUnder(tree, it.Name)
			}
		}
		if severity != "" && t.TreeAt != 0 {
			r.Grew, r.Since = disktrend.GrewMost(t.Tree, tree), t.TreeAt
		}
		if len(unfinished) == 0 {
			t.Tree, t.TreeAt = keptTree(tree), now.Unix()
		} else {
			// A walk cut short is no baseline: the next tries after
			// treeEvery, and lmice space (no deadline) keeps a whole one.
			t.TreeTried = now.Unix()
			cut = fmt.Sprintf("; the drive's walk stopped after %s in %s, not compared (lmice space measures it whole)", trendWalkBudget, strings.Join(unfinished, ", "))
		}
		if err := writeDiskTrend(t); err != nil {
			fmt.Fprintln(os.Stderr, "warning: the drive's measurement was not kept:", err)
		}
	}
	r.Detail = fmt.Sprintf("%s free on %s", humanKiB(free), drive)
	if r.FellKiB > 0 {
		r.Detail += fmt.Sprintf(", %s less than an hour ago", humanKiB(r.FellKiB))
	}
	if r.HoursLeft > 0 {
		r.Detail += fmt.Sprintf("; at the last hours' rate it runs out in %.1f h", r.HoursLeft)
	}
	r.Detail += cut
	if severity != "" {
		it := trendItem(r, root, severity)
		it.Detail += cut
		r.Items = append(r.Items, it)
	}
	return r, nil
}

// dropUnder takes top, and every folder under it, out of tree.
func dropUnder(tree map[string]uint64, top string) {
	prefix := top + string(filepath.Separator)
	for k := range tree {
		if k == top || strings.HasPrefix(k, prefix) {
			delete(tree, k)
		}
	}
}

// trendCritical: the readings Attention kept say the drive at root is
// critically falling fast (the trend's critical item), size and free being
// its total and free space now. It reads only; Attention's run keeps the
// readings.
func trendCritical(root string, size, free uint64, now time.Time) bool {
	t := readDiskTrend()
	if t.Drive != strings.TrimRight(root, `\/`) {
		return false
	}
	fell, hoursLeft := disktrend.Judge(t.Readings, free, now)
	return diskTrendSeverity(size, free, fell, hoursLeft) == "critical"
}

// trendItem is the attention item of a disk falling fast (critical or warn).
func trendItem(r DiskTrendReport, root, severity string) AttentionItem {
	title := fmt.Sprintf("%s: %s is falling fast, %s free", r.Device, r.Drive, humanKiB(r.FreeKiB))
	switch {
	case r.FellKiB > trendFallKiB:
		title += fmt.Sprintf(", %s less than an hour ago", humanKiB(r.FellKiB))
	case r.HoursLeft > 0:
		title += fmt.Sprintf(": at this rate it is full in %.1f h", r.HoursLeft)
	}
	detail := "what grew could not be told: no earlier measurement of the drive's folders was kept"
	if len(r.Grew) > 0 {
		var parts []string
		for _, g := range r.Grew {
			parts = append(parts, fmt.Sprintf("%s +%s", root+g.Path, humanKiB(g.KiB)))
		}
		detail = "grew most since " + time.Unix(r.Since, 0).Format("2006-01-02 15:04") + ": " + strings.Join(parts, ", ")
	} else if r.Since == 0 && r.FreeKiB > 0 {
		detail = "the drive's folders were measured now; the next run names what grew"
	}
	fix := "lmice space shows what grew; plenty of free space remains, so no emergency action is needed unless growth continues"
	if severity == "critical" {
		fix = "lmice space shows the whole drive; lmice clean --emergency -y clears rebuildable build output now, and lmice clean schedule on -y does it on its own whenever the disk is critical; a VM or WSL disk that grew: stop what writes to it"
	}
	return attentionItem("disk-trend", r.Device, "disk-falling", severity, title, detail, fix)
}

// runSpaceCheck is lmice space check --need GB [--path P]: exit 4 when the
// disk P is on (the home folder's by default) has less free than GB, for
// an agent to run before heavy work (a VM test, a full build).
func runSpaceCheck(opts cli.Options, out io.Writer, rest []string) error {
	var needGB float64
	path, given := "", false
	for i := 0; i < len(rest); i++ {
		flag, value, inline := strings.Cut(rest[i], "=")
		if flag != "--need" && flag != "--path" {
			return cli.UsageError(fmt.Sprintf("lmice space check: unexpected %q (lmice space check --need GB [--path P])", rest[i]))
		}
		if !inline {
			if i+1 >= len(rest) {
				return cli.UsageError(flag + " needs a value")
			}
			i++
			value = rest[i]
		}
		if flag == "--path" {
			path = value
			continue
		}
		n, err := strconv.ParseFloat(value, 64)
		if err != nil || n <= 0 {
			return cli.UsageError(fmt.Sprintf("--need takes the gigabytes needed, not %q", value))
		}
		needGB, given = n, true
	}
	if !given {
		return cli.UsageError("lmice space check --need GB [--path P]: exit 4 when the disk has less free than GB")
	}
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		path = home
	}
	_, free, err := spaceDiskFree(path)
	if err != nil {
		return err
	}
	need := uint64(needGB * 1024 * 1024)
	enough := free >= need
	if opts.JSON {
		if err := cli.WriteJSON(out, map[string]any{"schema_version": "linuxmice.spacecheck.v1", "path": path, "free_kib": free, "need_kib": need, "enough": enough}); err != nil {
			return err
		}
	} else {
		text := fmt.Sprintf("%s: %s free, %s needed: enough", path, humanKiB(free), humanKiB(need))
		if !enough {
			text = fmt.Sprintf("%s: %s free, %s needed: short by %s; lmice space shows what fills the disk, lmice clean -n what may go", path, humanKiB(free), humanKiB(need), humanKiB(need-free))
		}
		if _, err := fmt.Fprintln(out, text); err != nil {
			return err
		}
	}
	if !enough {
		return cli.ErrFound
	}
	return nil
}
