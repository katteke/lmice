// lmice clean on lmice.exe: the rebuildable build output and tool caches of
// the PC it runs on, found and removed in Go (the Linux reader,
// space_probe_linux.go, reads Linux). What it can find: Windows' own folders
// of the tools' caches (Go's build cache, npm's, pnpm's store, uv's, pip's,
// Playwright's browsers) and, in the checkouts the fleet file lists for
// this PC, a node_modules beside its package.json and a Rust target beside
// its Cargo.toml; and lmice's own old settings backups (cleanwinbackups.go).
// Each folder is measured with the newest change anywhere in it, its
// last use; clean plans what was not used for 14 days (--older-than) and,
// once approved, removes each after checking it again. Inside a packaged app
// Windows shows AppData merged with that app's copy (spacewin.go): a cache
// folder there is the real one and the app's copy together, each file once,
// and removing it removes both (Windows allows deletes under AppData), which
// for a cache is what clean means.
package main

import (
	"fmt"
	"io/fs"
	"linuxmice/lmicego/internal/fileops"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// windowsCaches are the tools' cache folders under %LOCALAPPDATA%, by kind.
var windowsCaches = []struct{ kind, rel string }{
	{"go-cache", "go-build"},
	{"npm-cache", "npm-cache"},
	{"pnpm-store", `pnpm\store`},
	{"uv-cache", `uv\cache`},
	{"pip-cache", `pip\Cache`},
	{"browser-build", "ms-playwright"},
}

// windowsCleanable is every rebuildable folder on this PC, its path relative
// to the profile with forward slashes, as space's entries are.
func windowsCleanable(home, local string, checkouts []string) []SpaceEntry {
	var out []SpaceEntry
	add := func(kind, abs string) {
		kib, newest, ok := measureTree(abs)
		if !ok {
			return
		}
		rel, err := filepath.Rel(home, abs)
		if err != nil || strings.HasPrefix(rel, "..") {
			return
		}
		out = append(out, SpaceEntry{Path: filepath.ToSlash(rel), Kind: kind, KiB: kib, LastUsed: newest, Changed: newest})
	}
	if local != "" {
		for _, c := range windowsCaches {
			add(c.kind, filepath.Join(local, c.rel))
		}
	}
	for _, c := range checkouts {
		dir := filepath.Join(home, filepath.FromSlash(strings.TrimPrefix(c, "~/")))
		for _, b := range buildOutputIn(dir) {
			add(b.kind, b.path)
		}
	}
	return append(out, settingsBackups(home, time.Now())...)
}

type buildFolder struct{ kind, path string }

// buildOutputIn finds a checkout's build output: node_modules beside a
// package.json and target beside a Cargo.toml, in the checkout and in its
// folders two levels down (a monorepo's packages), never inside another.
func buildOutputIn(dir string) []buildFolder {
	var found []buildFolder
	var look func(d string, depth int)
	look = func(d string, depth int) {
		if fileThere(filepath.Join(d, "package.json")) && fileops.IsDir(filepath.Join(d, "node_modules")) {
			found = append(found, buildFolder{"node", filepath.Join(d, "node_modules")})
		}
		if fileThere(filepath.Join(d, "Cargo.toml")) && fileops.IsDir(filepath.Join(d, "target")) {
			found = append(found, buildFolder{"cargo", filepath.Join(d, "target")})
		}
		if depth == 0 {
			return
		}
		entries, err := os.ReadDir(d)
		if err != nil {
			return
		}
		for _, e := range entries {
			name := e.Name()
			if !e.IsDir() || e.Type()&fs.ModeSymlink != 0 || strings.HasPrefix(name, ".") || name == "node_modules" || name == "target" {
				continue
			}
			look(filepath.Join(d, name), depth-1)
		}
	}
	look(dir, 2)
	return found
}

// measureTree is a folder's size in KiB and its newest change (Unix
// seconds); links and reparse points (a junction, a cloud-only file's
// folder) are not followed. ok is false when it is not a folder.
func measureTree(dir string) (uint64, uint64, bool) {
	if !fileops.IsDir(dir) {
		return 0, 0, false
	}
	var bytes, newest int64
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 || (d.IsDir() && path != dir && isReparse(d)) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if !d.IsDir() {
			bytes += info.Size()
		}
		if t := info.ModTime().Unix(); t > newest {
			newest = t
		}
		return nil
	})
	return uint64(bytes+1023) / 1024, uint64(newest), true
}

// isReparse: a folder that is a junction or another reparse point.
func isReparse(d fs.DirEntry) bool {
	info, err := d.Info()
	return err == nil && info.Mode()&fs.ModeIrregular != 0
}

// windowsCleanSpace is this PC's space report for clean: its rebuildable
// folders and the linked worktrees of its checkouts (cleanwinworktrees.go),
// judged as space judges a Linux device's.
func windowsCleanSpace(device string, minAge uint64) SpaceReport {
	return windowsCleanSpaceFor(device, minAge, nil)
}

// windowsCleanSpaceFor skips the git worktree scan when kinds asks for none.
func windowsCleanSpaceFor(device string, minAge uint64, kinds []string) SpaceReport {
	home, err := os.UserHomeDir()
	if err != nil {
		return emptySpace(device, "error", err.Error(), minAge)
	}
	now := uint64(time.Now().Unix())
	checkouts, _ := checkoutsOf(device)
	entries := windowsCleanable(home, os.Getenv("LOCALAPPDATA"), checkouts)
	var worktrees []AgentWorktree
	if len(kinds) == 0 || slices.Contains(kinds, "worktree") {
		worktrees = windowsWorktrees(home, checkouts, now)
	}
	return judgeSpace(device, entries, nil, nil, worktrees, minAge, now)
}

type windowsBuildOutputData struct {
	now     time.Time
	entries []SpaceEntry
	ws      WindowsSpace
}

// collectWindowsBuildOutput gathers rebuildable caches and whole-drive metrics
// in parallel so readSpace can overlap them with spaceAnswer on Windows.
func collectWindowsBuildOutput(device string) *windowsBuildOutputData {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	now := time.Now()
	d := &windowsBuildOutputData{now: now}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		checkouts, _ := checkoutsOf(device)
		d.entries = windowsCleanable(home, os.Getenv("LOCALAPPDATA"), checkouts)
	}()
	go func() {
		defer wg.Done()
		d.ws = readWindowsSpace(home, now)
	}()
	wg.Wait()
	return d
}

// withWindowsBuildOutput adds this PC's rebuildable folders (clean's) to
// its space report, which read only the disk and the profile and so always
// said 0 B rebuildable, and the whole drive (spacewin.go), whose measure of
// the drive's folders the trend keeps as its baseline (spacetrend.go).
func withWindowsBuildOutput(r SpaceReport, minAge uint64) SpaceReport {
	if r.Status == "error" {
		return r
	}
	return applyWindowsBuildOutput(r, minAge, collectWindowsBuildOutput(r.Device))
}

func applyWindowsBuildOutput(r SpaceReport, minAge uint64, extra *windowsBuildOutputData) SpaceReport {
	if r.Status == "error" || extra == nil {
		return r
	}
	judged := judgeSpace(r.Device, extra.entries, r.Disk, r.Home, r.Worktrees, minAge, uint64(extra.now.Unix()))
	judged.Drives, judged.Places, judged.Games, judged.Programs = r.Drives, r.Places, r.Games, r.Programs
	ws := extra.ws
	judged.Whole = &ws
	cut := false
	for _, it := range ws.Top {
		if it.Cut {
			cut = true
			break
		}
	}
	if !cut {
		keepDriveTree(ws.Drive, ws.tree, extra.now)
	}
	if judged.Status == "full" && len(ws.Top) > 0 {
		var biggest []string
		for _, it := range ws.Top[:min(3, len(ws.Top))] {
			biggest = append(biggest, fmt.Sprintf("%s\\%s %s", ws.Drive, it.Name, humanKiB(it.KiB)))
		}
		judged.Detail = fmt.Sprintf("%s %s free of %s; biggest on it: %s; %s rebuildable", ws.Drive, humanKiB(ws.FreeKiB), humanKiB(ws.SizeKiB), strings.Join(biggest, ", "), humanKiB(judged.TotalKiB))
	}
	if ws.Packaged != "" {
		judged.Detail += fmt.Sprintf(" (read inside the packaged app %s: AppData as Windows shows it to the app, each file once)", ws.Packaged)
	}
	return judged
}

// windowsMayRemove says whether rel (a planned path) is one clean finds on
// Windows: a cache folder, or a node_modules or target beside its manifest.
func windowsMayRemove(home, local, rel string) bool {
	if rel == "" || strings.Contains(rel, "..") {
		return false
	}
	abs := filepath.Join(home, filepath.FromSlash(rel))
	for _, c := range windowsCaches {
		if local != "" && strings.EqualFold(abs, filepath.Join(local, c.rel)) {
			return true
		}
	}
	parent, base := filepath.Dir(abs), filepath.Base(abs)
	return base == "node_modules" && fileThere(filepath.Join(parent, "package.json")) ||
		base == "target" && fileThere(filepath.Join(parent, "Cargo.toml"))
}

// removeWindows removes the planned folders on this PC, each checked again
// right before it goes: still one clean may remove, and unchanged since the
// plan (a change after it means it is in use again); then the planned
// agent worktree checkouts (removeWindowsCheckouts).
func removeWindows(r *CleanReport) error {
	r.Executed = true
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	removeWindowsFolders(r, home, os.Getenv("LOCALAPPDATA"))
	if len(r.Checkouts) > 0 {
		checkouts, _ := checkoutsOf(r.Device)
		removeWindowsCheckouts(r, home, checkouts, uint64(time.Now().Unix()))
	}
	return nil
}

// removeWindowsFolders removes the planned build output and caches.
func removeWindowsFolders(r *CleanReport, home, local string) {
	for _, e := range r.Planned {
		abs := filepath.Join(home, filepath.FromSlash(e.Path))
		if e.Kind == settingsBackupKind {
			switch gone, err := removeSettingsBackup(home, e); {
			case err != nil:
				r.Failed = append(r.Failed, fmt.Sprintf("%s (%v)", e.Path, err))
			case !gone:
				r.Skipped = append(r.Skipped, e.Path)
			default:
				r.Removed = append(r.Removed, e.Path)
				r.removedKiB = append(r.removedKiB, e.KiB)
				r.FreedKiB += e.KiB
			}
			continue
		}
		if !windowsMayRemove(home, local, e.Path) {
			r.Skipped = append(r.Skipped, e.Path)
			continue
		}
		if _, newest, ok := measureTree(abs); !ok || newest > e.LastUsed {
			r.Skipped = append(r.Skipped, e.Path)
			continue
		}
		if err := os.RemoveAll(abs); err != nil {
			r.Failed = append(r.Failed, fmt.Sprintf("%s (%v)", e.Path, err))
			continue
		}
		r.Removed = append(r.Removed, e.Path)
		r.removedKiB = append(r.removedKiB, e.KiB)
		r.FreedKiB += e.KiB
	}
}
