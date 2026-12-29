// lmice space on lmice.exe: the whole drive the profile is on, not only
// the profile. Every file and folder directly on the drive with what it
// takes on disk (a sparse or compressed file counts what it holds), Windows'
// own parts with their official cleanup, WSL's disks (wsl.go's part,
// spacewsl.go), the agent worktrees with whether each is merged, Go's
// caches and test folders, and the recycle bin. Once a drive went from 44 to
// 8 GB free in a night while space measured the profile alone and said of
// the rest only that it was "outside the home folder".
//
// Inside a packaged app (an MSIX app such as a coding agent's desktop app,
// appdata.go) Windows shows AppData merged with that app's own copy: a file
// the app wrote lies in Packages\APP\LocalCache and is shown under AppData
// too (learn.microsoft.com/windows/msix/desktop/desktop-to-uwp-behind-the-scenes,
// read 2026-12-07, dump fetchedwebpages/msix/2026-12-07-learn-microsoft-com-en-us-windows-msix-desktop-desktop-to-uwp-behind-the-scenes.txt).
// The copy is read where it lies, and the walk leaves out what AppData
// shows of it, so each file counts once; nothing else on the drive is
// merged, so it is measured as it is.
package main

import (
	"bufio"
	"context"
	"fmt"
	"io/fs"
	"linuxmice/lmicego/internal/fileops"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// WindowsSpace is the whole drive the profile is on, as lmice.exe reads it.
type WindowsSpace struct {
	Drive   string `json:"drive"`
	SizeKiB uint64 `json:"size_kib"`
	FreeKiB uint64 `json:"free_kib"`
	// Top is every file and folder directly on the drive, biggest first.
	Top []DriveItem `json:"top"`
	// System are Windows' own parts, each with its official cleanup.
	System []SystemPart `json:"system"`
	// WSL are WSL's disks (spacewsl.go).
	WSL []WSLDisk `json:"wsl"`
	// Worktrees are the agent worktrees (REPO/.claude/worktrees/NAME) of
	// the repositories in the profile.
	Worktrees []WorktreeUse `json:"worktrees"`
	// Go are Go's build and module caches and the folders its tests leave
	// in the temporary folder.
	Go            []GoUse `json:"go"`
	RecycleBinKiB uint64  `json:"recycle_bin_kib"`
	// Packaged is the packaged app this lmice.exe ran in: its AppData copy
	// was read where it lies and counted once.
	Packaged string `json:"packaged,omitempty"`
	Seconds  int    `json:"seconds"`
	// tree is every folder down to treeDepth under the drive, in KiB (the
	// trend's baseline, spacetrend.go).
	tree map[string]uint64
}

// DriveItem is a file or folder directly on the drive. Partial: part of it
// this account may not read (an administrator's or the system's). Cut: a
// walk with a deadline (the trend's) stopped in it.
type DriveItem struct {
	Name    string `json:"name"`
	KiB     uint64 `json:"kib"`
	File    bool   `json:"file,omitempty"`
	Partial bool   `json:"partial,omitempty"`
	Cut     bool   `json:"cut,omitempty"`
}

// SystemPart is a part of Windows that takes room, with how Windows itself
// shrinks it.
type SystemPart struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	KiB    uint64 `json:"kib"`
	Detail string `json:"detail,omitempty"`
	Fix    string `json:"fix"`
}

// WorktreeUse is an agent worktree: whether its commit is in the
// repository's main branch, whether it holds work not committed, its size
// and its last change.
type WorktreeUse struct {
	Path       string `json:"path"`
	Repo       string `json:"repo"`
	Branch     string `json:"branch,omitempty"`
	Merged     bool   `json:"merged"`
	Changes    bool   `json:"changes"`
	KiB        uint64 `json:"kib"`
	LastChange uint64 `json:"last_change_unix_seconds"`
}

// GoUse is one of Go's places: go-cache (the build cache), go-mod (the
// module cache) or go-test-temp (the folders go test and its tests leave in
// the temporary folder when a run is killed). Old are the test folders
// unchanged for an hour, which the emergency clean takes.
type GoUse struct {
	Kind    string `json:"kind"`
	Path    string `json:"path"`
	KiB     uint64 `json:"kib"`
	Folders int    `json:"folders,omitempty"`
	Old     int    `json:"old_folders,omitempty"`
	OldKiB  uint64 `json:"old_kib,omitempty"`
}

// What the whole-drive reader asks of Windows; a test replaces each.
var (
	spaceDriveRoot         = func(home string) string { return filepath.VolumeName(home) + `\` }
	spaceDiskFree          = diskFreeOf
	spaceAllocated         = allocatedOf
	spaceDism              = dismAnalyze
	spaceRunningImages     = runningImages
	spaceGoDirs            = goDirs
	spaceEmptyBin          = emptyRecycleBinOn
	spaceTempDir           = os.TempDir
	windowsSpaceWalkBudget = 20 * time.Second
)

// treeDepth: the folders this deep under the drive keep their size, so the
// trend can name what grew (C:\Users\NAME\wsl\DISTRO is four).
const treeDepth = 4

// readWindowsSpace reads the whole drive home is on, bounded by
// windowsSpaceWalkBudget so interactive/GUI disk queries never hang on large
// drives (any top-level folder not finished by the deadline is marked Cut).
func readWindowsSpace(home string, now time.Time) WindowsSpace {
	start := time.Now()
	root := spaceDriveRoot(home)
	ws := WindowsSpace{Drive: strings.TrimRight(root, `\/`), Packaged: packagedHere()}
	ws.SizeKiB, ws.FreeKiB, _ = spaceDiskFree(root)
	skip := appCopyFiles(ws.Packaged)
	var deadline time.Time
	if windowsSpaceWalkBudget > 0 {
		deadline = start.Add(windowsSpaceWalkBudget)
	}
	var wg sync.WaitGroup
	wg.Add(4)
	go func() { defer wg.Done(); ws.Top, ws.tree = walkDriveUntil(root, skip, deadline) }()
	go func() { defer wg.Done(); ws.WSL = readWSLDisks() }()
	go func() { defer wg.Done(); ws.Worktrees = readWorktreeUse(home) }()
	go func() { defer wg.Done(); ws.Go = readGoUse(skip, now) }()
	wg.Wait()
	ws.System = systemParts(root, ws.Top, ws.tree)
	for _, it := range ws.Top {
		if strings.EqualFold(it.Name, "$Recycle.Bin") {
			ws.RecycleBinKiB = it.KiB
		}
	}
	ws.Seconds = int(time.Since(start).Seconds())
	return ws
}

// walkDrive measures every file and folder directly in root, side by side,
// links and junctions not followed (what they point to counts where it
// lies), skip's files left out; and every folder down to treeDepth, in KiB.
func walkDrive(root string, skip map[string]bool) ([]DriveItem, map[string]uint64) {
	return walkDriveUntil(root, skip, time.Time{})
}

// walkSubtree is one leaf folder dispatched to the flat worker pool so a single
// huge top-level folder (such as C:\Users) fans out across all workers instead
// of running single-threaded while other workers sit idle.
type walkSubtree struct {
	topIdx int
	path   string
}

type walkSubtreeResult struct {
	topIdx  int
	total   int64
	sizes   map[string]uint64
	partial bool
	cut     bool
}

// walkDriveUntil is walkDrive that stops at deadline (none when zero): a
// top entry not finished by then is marked Cut, and the folders in it
// counted only as far as the walk came.
func walkDriveUntil(root string, skip map[string]bool, deadline time.Time) ([]DriveItem, map[string]uint64) {
	sep := string(filepath.Separator)
	if !strings.HasSuffix(root, sep) {
		root += sep
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, map[string]uint64{}
	}
	top := make([]DriveItem, len(entries))
	topTotals := make([]int64, len(entries))
	bytes := map[string]uint64{}
	var jobs []walkSubtree

	addFile := func(topIdx int, p string, info fs.FileInfo) {
		if skip[strings.ToLower(p)] {
			return
		}
		n := spaceAllocated(p, info)
		topTotals[topIdx] += n
		addTreeBytes(bytes, p[len(root):], uint64(n))
	}

	// Collect subtree roots up to fanDepth=2 below each top-level folder
	// (e.g. C:\Users -> C:\Users\<user> -> AppData, dev, wsl, ...) so one
	// flat pool walks every large subtree concurrently without nested waits.
	const fanDepth = 2
	var collect func(topIdx int, dir string, depth int)
	collect = func(topIdx int, dir string, depth int) {
		if !deadline.IsZero() && time.Now().After(deadline) {
			top[topIdx].Cut = true
			return
		}
		if depth >= fanDepth {
			jobs = append(jobs, walkSubtree{topIdx: topIdx, path: dir})
			return
		}
		kids, err := os.ReadDir(dir)
		if err != nil {
			top[topIdx].Partial = true
			return
		}
		for _, d := range kids {
			if !deadline.IsZero() && time.Now().After(deadline) {
				top[topIdx].Cut = true
				return
			}
			if d.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
				continue
			}
			p := filepath.Join(dir, d.Name())
			if d.IsDir() {
				collect(topIdx, p, depth+1)
				continue
			}
			if info, err := d.Info(); err == nil {
				addFile(topIdx, p, info)
			}
		}
	}

	for i, e := range entries {
		if e.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			continue
		}
		top[i] = DriveItem{Name: e.Name(), File: !e.IsDir()}
		p := root + e.Name()
		if !e.IsDir() {
			if info, err := e.Info(); err == nil {
				top[i].KiB = uint64(spaceAllocated(p, info)+1023) / 1024
			}
			continue
		}
		collect(i, p, 0)
	}

	results := make([]walkSubtreeResult, len(jobs))
	if len(jobs) > 0 {
		work := make(chan int, len(jobs))
		for idx := range jobs {
			work <- idx
		}
		close(work)
		workers := min(8, len(jobs))
		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func() {
				defer wg.Done()
				for idx := range work {
					j := jobs[idx]
					results[idx] = walkSubtreeDir(root, j.topIdx, j.path, skip, deadline)
				}
			}()
		}
		wg.Wait()
	}

	for _, r := range results {
		topTotals[r.topIdx] += r.total
		if r.partial {
			top[r.topIdx].Partial = true
		}
		if r.cut {
			top[r.topIdx].Cut = true
		}
		for k, v := range r.sizes {
			bytes[k] += v
		}
	}
	for i := range top {
		if top[i].Name != "" && !top[i].File {
			top[i].KiB = uint64(topTotals[i]+1023) / 1024
		}
	}
	tree := make(map[string]uint64, len(bytes))
	for k, v := range bytes {
		tree[k] = (v + 1023) / 1024
	}
	var items []DriveItem
	for _, it := range top {
		if it.Name != "" {
			items = append(items, it)
		}
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].KiB > items[j].KiB })
	return items, tree
}

// addTreeBytes attributes n bytes of relative file path rel to each ancestor
// directory up to treeDepth.
func addTreeBytes(sizes map[string]uint64, rel string, n uint64) {
	for i, depth := 0, 1; depth <= treeDepth; depth++ {
		j := strings.IndexByte(rel[i:], filepath.Separator)
		if j < 0 {
			break
		}
		i += j
		sizes[rel[:i]] += n
		i++
	}
}

// walkSubtreeDir walks one subtree rooted at path and records byte totals
// down to treeDepth below root.
func walkSubtreeDir(root string, topIdx int, path string, skip map[string]bool, deadline time.Time) walkSubtreeResult {
	res := walkSubtreeResult{topIdx: topIdx, sizes: map[string]uint64{}}
	_ = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if !deadline.IsZero() && time.Now().After(deadline) {
			res.cut = true
			return filepath.SkipAll
		}
		if err != nil {
			res.partial = true
			return nil
		}
		if p != path && d.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() || skip[strings.ToLower(p)] {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		n := spaceAllocated(p, info)
		res.total += n
		addTreeBytes(res.sizes, p[len(root):], uint64(n))
		return nil
	})
	return res
}

// treeKiB is a folder's size from the walk, its path below the drive in
// any case.
func treeKiB(tree map[string]uint64, rel string) uint64 {
	if kib, ok := tree[rel]; ok {
		return kib
	}
	for k, v := range tree {
		if strings.EqualFold(k, rel) {
			return v
		}
	}
	return 0
}

// systemParts are Windows' own parts on the drive, each with the cleanup
// Windows offers for it.
func systemParts(root string, top []DriveItem, tree map[string]uint64) []SystemPart {
	var parts []SystemPart
	// A part's folder as the walk keys it, with this system's separator.
	onDrive := func(rel string) string { return strings.ReplaceAll(rel, `\`, string(filepath.Separator)) }
	for _, it := range top {
		switch strings.ToLower(it.Name) {
		case "hiberfil.sys":
			parts = append(parts, SystemPart{Name: "hibernation file", Path: root + it.Name, KiB: it.KiB,
				Fix: "powercfg /h off in an administrator PowerShell removes it (hibernation and Fast Startup go with it); powercfg /h /type reduced keeps Fast Startup in about half"})
		case "pagefile.sys":
			parts = append(parts, SystemPart{Name: "page file", Path: root + it.Name, KiB: it.KiB,
				Fix: "Windows sizes it itself: leave it (System, About, Advanced system settings, Performance, Virtual memory changes it)"})
		}
	}
	if kib := treeKiB(tree, onDrive(`Windows\WinSxS`)); kib > 0 {
		p := SystemPart{Name: "component store (WinSxS)", Path: root + onDrive(`Windows\WinSxS`), KiB: kib,
			Detail: "counted with the files it shares with System32 (hard links), so less of it is its own",
			Fix:    "DISM /Online /Cleanup-Image /StartComponentCleanup in an administrator PowerShell"}
		if answer, err := spaceDism(); err == nil {
			p.Detail = dismDetail(answer)
		} else {
			p.Detail += "; DISM's own count needs an administrator PowerShell: DISM /Online /Cleanup-Image /AnalyzeComponentStore"
		}
		parts = append(parts, p)
	}
	for _, s := range []struct{ rel, name, fix string }{
		{`Windows\SoftwareDistribution\Download`, "Windows Update's downloads", "Disk Cleanup (cleanmgr), Clean up system files, Windows Update Cleanup"},
		{`Windows.old`, "the Windows before the last upgrade", "Disk Cleanup (cleanmgr), Clean up system files, Previous Windows installation(s)"},
		{`Windows\Temp`, "Windows' temporary files", "Settings, System, Storage, Temporary files"},
	} {
		if kib := treeKiB(tree, onDrive(s.rel)); kib >= 100*1024 {
			parts = append(parts, SystemPart{Name: s.name, Path: root + onDrive(s.rel), KiB: kib, Fix: s.fix})
		}
	}
	sort.SliceStable(parts, func(i, j int) bool { return parts[i].KiB > parts[j].KiB })
	return parts
}

// dismAnalyze is DISM's read-only analysis of the component store; it
// needs an administrator (DISM ends with 740 without one).
func dismAnalyze() (string, error) {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, filepath.Join(root, "System32", "dism.exe"), "/Online", "/Cleanup-Image", "/AnalyzeComponentStore", "/English").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("DISM: %v", err)
	}
	return string(out), nil
}

// dismDetail is DISM's analysis in one line: the store's real size and
// whether a cleanup is recommended.
func dismDetail(answer string) string {
	facts := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(answer))
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), " : "); ok {
			facts[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	actual, recommended := facts["Actual Size of Component Store"], facts["Component Store Cleanup Recommended"]
	if actual == "" {
		return "DISM's analysis did not read"
	}
	text := "DISM counts it " + actual + " of its own"
	if n := facts["Number of Reclaimable Packages"]; n != "" {
		text += ", " + n + " reclaimable package(s)"
	}
	if recommended != "" {
		text += ", cleanup recommended: " + recommended
	}
	return text
}

// packageFolder is a package's folder under Packages: its family name
// (Name_PublisherId) for a full name (Name_Version_Arch_Resource_PublisherId).
func packageFolder(app string) string {
	parts := strings.Split(app, "_")
	if len(parts) >= 5 {
		return parts[0] + "_" + parts[len(parts)-1]
	}
	return app
}

// appCopyFiles are the files a packaged app's copy shows under the real
// AppData, by the path AppData shows them at (lower case): the walk counts
// each where it lies, in Packages\APP\LocalCache, and leaves it out under
// AppData. None outside a packaged app.
func appCopyFiles(app string) map[string]bool {
	if app == "" {
		return nil
	}
	roots := appDataRootsHere()
	if roots.packages == "" {
		return nil
	}
	set := map[string]bool{}
	for _, part := range appDataParts {
		cache := filepath.Join(roots.packages, packageFolder(app), "LocalCache", part)
		real := roots.real(part)
		_ = filepath.WalkDir(cache, func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				if rel, err := filepath.Rel(cache, p); err == nil {
					set[strings.ToLower(filepath.Join(real, rel))] = true
				}
			}
			return nil
		})
	}
	return set
}

// appCopyOf is where a packaged app keeps its own copy of path, a folder
// under AppData; "" outside AppData or a packaged app.
func appCopyOf(app, path string) string {
	if app == "" {
		return ""
	}
	roots := appDataRootsHere()
	for _, part := range appDataParts {
		real := roots.real(part)
		if real == "" || roots.packages == "" {
			continue
		}
		if rel, err := filepath.Rel(real, path); err == nil && rel != "." && !strings.HasPrefix(rel, "..") && !strings.HasPrefix(strings.ToLower(rel), "packages") {
			return filepath.Join(roots.packages, packageFolder(app), "LocalCache", part, rel)
		}
	}
	return ""
}

// appCopies are every packaged app's own copy of path, a folder under
// AppData, that exists, by its folder under Packages: a build cache a
// coding agent's desktop app wrote lies there, out of sight of a program
// outside that app (lmice.exe's task). One Go build cache of 26.6 GB was
// found so.
func appCopies(path string) map[string]string {
	roots := appDataRootsHere()
	if roots.packages == "" {
		return nil
	}
	entries, err := os.ReadDir(roots.packages)
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if copy := appCopyOf(e.Name(), path); copy != "" && fileops.IsDir(copy) {
			out[e.Name()] = copy
		}
	}
	return out
}

// measureSkip is a folder's size in KiB and its newest change, skip's
// files left out, links and junctions not followed.
func measureSkip(dir string, skip map[string]bool) (uint64, uint64) {
	var bytes, newest int64
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if p != dir && d.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.IsDir() && skip[strings.ToLower(p)] {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if !d.IsDir() {
			bytes += info.Size()
		}
		newest = max(newest, info.ModTime().Unix())
		return nil
	})
	return uint64(bytes+1023) / 1024, uint64(newest)
}

// goDirs are Go's build cache and module cache as go env says them: its
// variables, then go env -w's file, then Go's defaults.
func goDirs() (cache, mod string) {
	env := map[string]string{}
	if dir, err := os.UserConfigDir(); err == nil {
		if raw, err := os.ReadFile(filepath.Join(dir, "go", "env")); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
					env[k] = v
				}
			}
		}
	}
	get := func(k string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return env[k]
	}
	if cache = get("GOCACHE"); cache == "" {
		if dir, err := os.UserCacheDir(); err == nil {
			cache = filepath.Join(dir, "go-build")
		}
	}
	if mod = get("GOMODCACHE"); mod == "" {
		gopath := get("GOPATH")
		if gopath == "" {
			if home, err := os.UserHomeDir(); err == nil {
				gopath = filepath.Join(home, "go")
			}
		}
		if gopath != "" {
			mod = filepath.Join(filepath.SplitList(gopath)[0], "pkg", "mod")
		}
	}
	return cache, mod
}

// goTestFolder is a folder Go leaves in the temporary folder: go's own work
// folder (go-buildNNN) and lmice's tests' homes (lmicego-audit-NNN), both
// removed when the run ends and left when it is killed.
var goTestFolder = regexp.MustCompile(`^(go-build[0-9]+|lmicego-audit-[0-9]+)$`)

// tempFolder is one of them, with its size and newest change.
type tempFolder struct {
	Path   string
	KiB    uint64
	Newest uint64
}

// goTestFolders are the Go test folders in dir.
func goTestFolders(dir string) []tempFolder {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []tempFolder
	for _, e := range entries {
		if !e.IsDir() || !goTestFolder.MatchString(e.Name()) || e.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			continue
		}
		path := filepath.Join(dir, e.Name())
		kib, newest := measureSkip(path, nil)
		out = append(out, tempFolder{Path: path, KiB: kib, Newest: newest})
	}
	return out
}

// testFolderAge: a Go test folder unchanged this long is a run that ended
// without removing it.
const testFolderAge = time.Hour

// readGoUse measures Go's caches (skip's files, the copy of the packaged
// app this runs in, left out where AppData shows them), every packaged
// app's own copy of each where it lies, and Go's test folders.
func readGoUse(skip map[string]bool, now time.Time) []GoUse {
	var out []GoUse
	cache, mod := spaceGoDirs()
	for _, c := range []struct{ kind, path string }{{"go-cache", cache}, {"go-mod", mod}} {
		if c.path == "" {
			continue
		}
		if fileops.IsDir(c.path) {
			kib, _ := measureSkip(c.path, skip)
			out = append(out, GoUse{Kind: c.kind, Path: c.path, KiB: kib})
		}
		copies := appCopies(c.path)
		names := make([]string, 0, len(copies))
		for name := range copies {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			kib, _ := measureSkip(copies[name], nil)
			out = append(out, GoUse{Kind: c.kind, Path: copies[name], KiB: kib})
		}
	}
	temp := GoUse{Kind: "go-test-temp", Path: spaceTempDir()}
	for _, f := range goTestFolders(temp.Path) {
		temp.Folders++
		temp.KiB += f.KiB
		if f.Newest+uint64(testFolderAge.Seconds()) <= uint64(now.Unix()) {
			temp.Old++
			temp.OldKiB += f.KiB
		}
	}
	return append(out, temp)
}

// worktreeRepos are the repositories in the profile, down to three folders
// deep (~/dev/github/REPO), that hold agent worktrees.
func worktreeRepos(home string) []string {
	var repos []string
	var look func(dir string, depth int)
	look = func(dir string, depth int) {
		if depth > 0 && fileops.IsDir(filepath.Join(dir, ".claude", "worktrees")) && (fileops.IsDir(filepath.Join(dir, ".git")) || fileThere(filepath.Join(dir, ".git"))) {
			repos = append(repos, dir)
			return
		}
		if depth == 3 {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			name := e.Name()
			if !e.IsDir() || e.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 || strings.HasPrefix(name, ".") || name == "AppData" || name == "node_modules" || name == "target" {
				continue
			}
			look(filepath.Join(dir, name), depth+1)
		}
	}
	look(home, 0)
	return repos
}

// spaceGit runs git in dir, reading only: no optional locks, so git status
// does not refresh an index another program (an agent's git) works on. A
// test's repositories are real ones.
func spaceGit(dir string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "git", append([]string{"--no-optional-locks", "-C", dir}, args...)...).Output()
	return strings.TrimSpace(string(out)), err
}

// mainRef is a repository's main branch: main, else master.
func mainRef(repo string) string {
	for _, b := range []string{"main", "master"} {
		if _, err := spaceGit(repo, "rev-parse", "--verify", "--quiet", "refs/heads/"+b); err == nil {
			return b
		}
	}
	return ""
}

// readWorktreeUse reads every agent worktree in the profile, a few side by
// side: git says its branch, whether it holds uncommitted work (a
// worktree git cannot read counts as holding some) and whether its commit
// is in main.
func readWorktreeUse(home string) []WorktreeUse {
	var list []WorktreeUse
	mains := map[string]string{}
	for _, repo := range worktreeRepos(home) {
		mains[repo] = mainRef(repo)
		entries, _ := os.ReadDir(filepath.Join(repo, ".claude", "worktrees"))
		for _, e := range entries {
			if e.IsDir() && e.Type()&(fs.ModeSymlink|fs.ModeIrregular) == 0 {
				list = append(list, WorktreeUse{Path: filepath.Join(repo, ".claude", "worktrees", e.Name()), Repo: repo})
			}
		}
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, 6)
	for i := range list {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			w := &list[i]
			w.KiB, w.LastChange = measureSkip(w.Path, nil)
			w.Branch, _ = spaceGit(w.Path, "rev-parse", "--abbrev-ref", "HEAD")
			status, err := spaceGit(w.Path, "status", "--porcelain")
			w.Changes = err != nil || status != ""
			head, err := spaceGit(w.Path, "rev-parse", "HEAD")
			if main := mains[w.Repo]; err == nil && main != "" {
				w.Merged = inMain(context.Background(), w.Repo, head, main)
			}
		}()
	}
	wg.Wait()
	sort.SliceStable(list, func(i, j int) bool { return list[i].KiB > list[j].KiB })
	return list
}

// worktreeDone: a worktree whose changes are in main (inMain), with nothing
// uncommitted and nothing changed for 30 minutes: its build output may go.
func worktreeDone(w WorktreeUse, now uint64) bool {
	return w.Merged && !w.Changes && w.LastChange+activeSeconds <= now
}

// windowsSpaceLines are the whole drive's lines of lmice space's text.
func windowsSpaceLines(ws *WindowsSpace, now uint64) []string {
	if ws == nil {
		return nil
	}
	used := uint64(0)
	if ws.SizeKiB > ws.FreeKiB {
		used = ws.SizeKiB - ws.FreeKiB
	}
	lines := []string{fmt.Sprintf("  whole drive %s %s of %s used, %s free; by what each takes on disk (read in %d s):", ws.Drive, humanKiB(used), humanKiB(ws.SizeKiB), humanKiB(ws.FreeKiB), ws.Seconds)}
	if ws.Packaged != "" {
		lines = append(lines, fmt.Sprintf("  (inside the packaged app %s: its AppData copy counted once, where it lies)", ws.Packaged))
	}
	var counted uint64
	for i, it := range ws.Top {
		counted += it.KiB
		if i >= 15 {
			continue
		}
		note := ""
		if it.Partial {
			note = "  (part of it only an administrator may read)"
		}
		lines = append(lines, fmt.Sprintf("  %9s  %s\\%s%s", humanKiB(it.KiB), ws.Drive, it.Name, note))
	}
	if len(ws.Top) > 15 {
		lines = append(lines, fmt.Sprintf("  %9s  … %d smaller", "", len(ws.Top)-15))
	}
	if used > counted {
		lines = append(lines, fmt.Sprintf("  %9s  not counted: what this account may not read (System Volume Information's restore points, other accounts' files) and NTFS's own", humanKiB(used-counted)))
	}
	if len(ws.System) > 0 {
		lines = append(lines, "  Windows' own parts:")
		for _, p := range ws.System {
			detail := ""
			if p.Detail != "" {
				detail = "; " + p.Detail
			}
			lines = append(lines, fmt.Sprintf("  %9s  %s, %s%s", humanKiB(p.KiB), p.Path, p.Name, detail), "             fix: "+p.Fix)
		}
	}
	lines = append(lines, wslLines(ws.WSL)...)
	lines = append(lines, worktreeUseLines(ws.Worktrees, now)...)
	for _, g := range ws.Go {
		switch g.Kind {
		case "go-cache":
			lines = append(lines, fmt.Sprintf("  %9s  Go's build cache, %s (rebuilt as it builds; the emergency clean trims what was not used for 2 hours)", humanKiB(g.KiB), g.Path))
		case "go-mod":
			lines = append(lines, fmt.Sprintf("  %9s  Go's module cache, %s (go clean -modcache; a build downloads it again, an offline tool release needs go mod download first)", humanKiB(g.KiB), g.Path))
		case "go-test-temp":
			if g.Folders > 0 {
				lines = append(lines, fmt.Sprintf("  %9s  %d folder(s) Go's tests left in %s, %d of them (%s) unchanged for an hour: the emergency clean takes those", humanKiB(g.KiB), g.Folders, g.Path, g.Old, humanKiB(g.OldKiB)))
			}
		}
	}
	if ws.RecycleBinKiB > 0 {
		lines = append(lines, fmt.Sprintf("  %9s  the recycle bin (empty it in Explorer; the emergency clean empties this account's only when lmice.toml's [clean] says empty_recycle_bin = true)", humanKiB(ws.RecycleBinKiB)))
	}
	return lines
}

// worktreeUseLines are the agent worktrees: a count, then each, biggest
// first.
func worktreeUseLines(list []WorktreeUse, now uint64) []string {
	if len(list) == 0 {
		return nil
	}
	var all, merged uint64
	n := 0
	for _, w := range list {
		all += w.KiB
		if w.Merged && !w.Changes {
			merged += w.KiB
			n++
		}
	}
	lines := []string{fmt.Sprintf("  agent worktrees: %d, %s; %d merged into main with nothing uncommitted (%s):", len(list), humanKiB(all), n, humanKiB(merged))}
	for _, w := range list {
		state := "not merged"
		switch {
		case w.Changes:
			state = "uncommitted work"
		case w.Merged:
			state = "merged"
		}
		lines = append(lines, fmt.Sprintf("  %9s  %-16s %6s  %s", humanKiB(w.KiB), state, ago(w.LastChange, now), w.Path))
	}
	return append(lines, "             a merged one goes with git worktree remove PATH in its repository; lmice clean leaves every one with work in it alone")
}
