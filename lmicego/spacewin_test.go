package main

import (
	"bytes"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeDrive makes lmice space's drive a folder of the test's own, with
// size and free (in GiB) as Windows would say them.
func fakeDrive(t *testing.T, sizeGiB, freeGiB uint64) string {
	t.Helper()
	root := t.TempDir()
	wasRoot, wasFree := spaceDriveRoot, spaceDiskFree
	t.Cleanup(func() { spaceDriveRoot, spaceDiskFree = wasRoot, wasFree })
	spaceDriveRoot = func(string) string { return root + string(filepath.Separator) }
	spaceDiskFree = func(string) (uint64, uint64, error) { return sizeGiB << 20, freeGiB << 20, nil }
	return root
}

// winPath is a path below the drive as Windows writes it, with this
// system's separator, as the walk reads the drive.
func winPath(rel string) string {
	return filepath.Join(strings.Split(rel, `\`)...)
}

// oldTimes sets every file and folder under dir to at.
func oldTimes(t *testing.T, dir string, at time.Time) {
	t.Helper()
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil {
			_ = os.Chtimes(p, at, at)
		}
		return nil
	})
}

// The whole drive: every top folder and file, Windows' own parts with
// their fix, the recycle bin, and the folders four deep for the trend.
func TestSpaceWalksTheWholeDrive(t *testing.T) {
	root := fakeDrive(t, 100, 60)
	home := t.TempDir()
	for path, kib := range map[string]int{
		`Users\pc\wsl\distro\ext4.vhdx`: 64,
		`Windows\WinSxS\x\a.dll`:        16,
		`Program Files\App\app.exe`:     8,
		`$Recycle.Bin\S-1\$R1.txt`:      4,
		`hiberfil.sys`:                  32,
		`pagefile.sys`:                  24,
	} {
		writeAt(t, filepath.Join(root, winPath(path)), strings.Repeat("x", kib*1024))
	}
	ws := readWindowsSpace(home, time.Now())
	if len(ws.Top) != 6 || ws.Top[0].Name != "Users" || ws.Top[0].KiB != 64 {
		t.Fatalf("top %+v", ws.Top)
	}
	if ws.RecycleBinKiB != 4 || ws.SizeKiB != 100<<20 || ws.FreeKiB != 60<<20 {
		t.Errorf("bin %d, size %d, free %d", ws.RecycleBinKiB, ws.SizeKiB, ws.FreeKiB)
	}
	if treeKiB(ws.tree, winPath(`Users\pc\wsl\distro`)) != 64 || treeKiB(ws.tree, winPath(`users\PC`)) != 64 {
		t.Errorf("tree %v", ws.tree)
	}
	parts := map[string]SystemPart{}
	for _, p := range ws.System {
		parts[p.Name] = p
	}
	if !strings.Contains(parts["hibernation file"].Fix, "powercfg /h off") || parts["page file"].KiB != 24 {
		t.Errorf("parts %+v", ws.System)
	}
	sxs := parts["component store (WinSxS)"]
	if sxs.KiB != 16 || !strings.Contains(sxs.Detail, "/AnalyzeComponentStore") || !strings.Contains(sxs.Fix, "/StartComponentCleanup") {
		t.Errorf("WinSxS %+v", sxs)
	}
	text := strings.Join(windowsSpaceLines(&ws, uint64(time.Now().Unix())), "\n")
	for _, want := range []string{"whole drive", `\Users`, "fix: powercfg", "the recycle bin", "empty_recycle_bin = true"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
}

// DISM's read-only analysis, when it answers, says the store's own size.
func TestDismDetailReadsTheAnalysis(t *testing.T) {
	answer := "Deployment Image Servicing and Management tool\r\n\r\nActual Size of Component Store : 7.12 GB\r\n\r\n    Shared with Windows : 5.01 GB\r\nNumber of Reclaimable Packages : 3\r\nComponent Store Cleanup Recommended : Yes\r\n"
	if got := dismDetail(answer); got != "DISM counts it 7.12 GB of its own, 3 reclaimable package(s), cleanup recommended: Yes" {
		t.Errorf("%q", got)
	}
	was := spaceDism
	t.Cleanup(func() { spaceDism = was })
	spaceDism = func() (string, error) { return answer, nil }
	root := fakeDrive(t, 100, 60)
	writeAt(t, filepath.Join(root, winPath(`Windows\WinSxS\a`)), "x")
	ws := readWindowsSpace(t.TempDir(), time.Now())
	if len(ws.System) != 1 || !strings.HasPrefix(ws.System[0].Detail, "DISM counts it 7.12 GB") {
		t.Errorf("%+v", ws.System)
	}
}

// WSL's disks: a stopped distribution is read from its file alone, never
// started; one not sparse gets the exact fix.
func TestSpaceReadsWSLDisksWithoutStartingThem(t *testing.T) {
	dir := t.TempDir()
	writeAt(t, filepath.Join(dir, "stopped", "ext4.vhdx"), strings.Repeat("x", 8192))
	writeAt(t, filepath.Join(dir, "running", "ext4.vhdx"), strings.Repeat("x", 4096))
	wasD, wasR, wasRun := spaceWSLDistros, spaceWSLRunning, spaceWSLRun
	t.Cleanup(func() { spaceWSLDistros, spaceWSLRunning, spaceWSLRun = wasD, wasR, wasRun })
	spaceWSLDistros = func() []wslDistro {
		return []wslDistro{{"Stopped", filepath.Join(dir, "stopped", "ext4.vhdx")}, {"Running", filepath.Join(dir, "running", "ext4.vhdx")}, {"Gone", filepath.Join(dir, "gone.vhdx")}}
	}
	spaceWSLRunning = func() []string { return []string{"Running"} }
	var calls []string
	spaceWSLRun = func(_ time.Duration, args ...string) (string, error) {
		calls = append(calls, strings.Join(args, " "))
		return "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sdc 1000 300 700 30% /\n", nil
	}
	disks := readWSLDisks()
	if len(disks) != 2 {
		t.Fatalf("%+v", disks)
	}
	stopped, running := disks[0], disks[1]
	if stopped.Running || stopped.ApparentKiB != 8 || stopped.Sparse || !strings.Contains(stopped.Fix, "wsl --manage Stopped --set-sparse true --allow-unsafe") || !strings.Contains(stopped.Fix, "wsl --export Stopped") {
		t.Errorf("stopped %+v", stopped)
	}
	if !running.Running || running.InsideUsedKiB != 300 || running.InsideFreeKiB != 700 {
		t.Errorf("running %+v", running)
	}
	if strings.Join(calls, ";") != "-d Running --exec df -kP /" {
		t.Errorf("wsl.exe asked %q (a stopped distribution started?)", calls)
	}
	text := strings.Join(wslLines(disks), "\n")
	if !strings.Contains(text, "Stopped") || !strings.Contains(text, "not sparse, stopped (not started to look inside)") || !strings.Contains(text, "fix: not sparse") {
		t.Errorf("%s", text)
	}
	// A sparse one holding much more than its files is told to trim.
	if fix := wslFix(WSLDisk{Distro: "D", Sparse: true, Running: true, InsideUsedKiB: 1 << 20, AllocatedKiB: 40 << 20}); !strings.Contains(fix, "wsl -d D -u root fstrim /") {
		t.Errorf("%q", fix)
	}
}

func TestWSLSparseArgs(t *testing.T) {
	for _, c := range []struct {
		in     []string
		distro string
		ok     bool
	}{
		{[]string{"--wsl-sparse", "Deb", "-y"}, "", false},
		{[]string{"--wsl-sparse", "Deb"}, "Deb", true},
		{[]string{"--wsl-sparse=Deb"}, "Deb", true},
		{[]string{"--wsl-sparse"}, "", false},
		{[]string{"--wsl-sparse", "--all"}, "", false},
		{[]string{"--emergency"}, "", true},
	} {
		distro, _, err := wslSparseArgs(c.in)
		if distro != c.distro || (err == nil) != c.ok {
			t.Errorf("%q: %q %v", c.in, distro, err)
		}
	}
}

// Making a disk sparse is offered, never done while WSL runs, and done in
// Microsoft's order once approved.
func TestWSLSparseCleanAsksAndRefusesWhileWSLRuns(t *testing.T) {
	asRead(t)
	was := platform.NativeWindows
	platform.NativeWindows = true
	t.Cleanup(func() { platform.NativeWindows = was })
	dir := t.TempDir()
	vhd := filepath.Join(dir, "ext4.vhdx")
	writeAt(t, vhd, strings.Repeat("x", 4096))
	wasD, wasR, wasRun := spaceWSLDistros, spaceWSLRunning, spaceWSLRun
	t.Cleanup(func() { spaceWSLDistros, spaceWSLRunning, spaceWSLRun = wasD, wasR, wasRun })
	spaceWSLDistros = func() []wslDistro { return []wslDistro{{"Deb", vhd}} }
	running := []string{"Other"}
	spaceWSLRunning = func() []string { return running }
	var calls []string
	spaceWSLRun = func(_ time.Duration, args ...string) (string, error) {
		calls = append(calls, strings.Join(args, " "))
		return "", nil
	}
	var out bytes.Buffer
	if _, err := wslSparseClean(cli.Options{Yes: true}, &out, "Deb"); err == nil || !strings.Contains(err.Error(), "wsl --shutdown") || len(calls) != 0 {
		t.Fatalf("ran while WSL runs: %v %q", err, calls)
	}
	running = nil
	if _, err := wslSparseClean(cli.Options{Yes: true}, &out, "Nope"); err == nil {
		t.Error("an unknown distribution was taken")
	}
	if _, err := wslSparseClean(cli.Options{DryRun: true}, &out, "Deb"); !errors.Is(err, cli.ErrPlanned) || len(calls) != 0 {
		t.Fatalf("a plan ran: %v %q", err, calls)
	}
	approved, err := wslSparseClean(cli.Options{Yes: true}, &out, "deb")
	if err != nil {
		t.Fatal(err)
	}
	if want := "--manage Deb --set-sparse true --allow-unsafe;-d Deb -u root --exec fstrim /;--terminate Deb"; strings.Join(calls, ";") != want {
		t.Errorf("ran %q", calls)
	}
	if !strings.Contains(approved, "Done: Deb's disk is sparse and trimmed") || !strings.Contains(approved, "wsl --export Deb") {
		t.Errorf("%q", approved)
	}
}

// git in a test's repositories, with an author of its own.
func testGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "init.defaultBranch=main", "-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// agentRepo is a repository in home with three agent worktrees: done
// (merged, nothing uncommitted, a node_modules beside its package.json),
// open (a commit main lacks) and dirty (a file not committed).
func agentRepo(t *testing.T, home string, at time.Time) string {
	t.Helper()
	repo := filepath.Join(home, "dev", "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	testGit(t, repo, "init", "-q")
	writeAt(t, filepath.Join(repo, ".gitignore"), "node_modules/\n.claude/\n")
	writeAt(t, filepath.Join(repo, "package.json"), "{}")
	testGit(t, repo, "add", ".gitignore", "package.json")
	testGit(t, repo, "commit", "-qm", "first")
	wt := filepath.Join(repo, ".claude", "worktrees")
	for _, name := range []string{"done", "open", "dirty"} {
		testGit(t, repo, "worktree", "add", "-q", "-b", name, filepath.Join(wt, name))
		writeAt(t, filepath.Join(wt, name, "node_modules", "pkg", "index.js"), strings.Repeat("x", 4096))
	}
	writeAt(t, filepath.Join(wt, "open", "new.txt"), "new")
	testGit(t, filepath.Join(wt, "open"), "add", "new.txt")
	testGit(t, filepath.Join(wt, "open"), "commit", "-qm", "not merged")
	writeAt(t, filepath.Join(wt, "dirty", "wip.txt"), "work")
	oldTimes(t, wt, at)
	return repo
}

func TestSpaceReadsAgentWorktrees(t *testing.T) {
	home := t.TempDir()
	repo := agentRepo(t, home, time.Now().Add(-2*time.Hour))
	got := map[string]WorktreeUse{}
	for _, w := range readWorktreeUse(home) {
		got[filepath.Base(w.Path)] = w
	}
	done, open, dirty := got["done"], got["open"], got["dirty"]
	if !done.Merged || done.Changes || done.KiB < 4 || done.Repo != repo || done.Branch != "done" {
		t.Errorf("done %+v", done)
	}
	if open.Merged || open.Changes {
		t.Errorf("open %+v", open)
	}
	if !dirty.Changes {
		t.Errorf("dirty %+v", dirty)
	}
	now := uint64(time.Now().Unix())
	if !worktreeDone(done, now) || worktreeDone(open, now) || worktreeDone(dirty, now) {
		t.Error("worktreeDone")
	}
	text := strings.Join(worktreeUseLines(readWorktreeUse(home), now), "\n")
	if !strings.Contains(text, "agent worktrees: 3") || !strings.Contains(text, "uncommitted work") || !strings.Contains(text, "not merged") {
		t.Errorf("%s", text)
	}
}

// Go's caches, and the folders its tests leave, with which are an hour old.
func TestSpaceReadsGoCachesAndTestFolders(t *testing.T) {
	dir := t.TempDir()
	temp := filepath.Join(dir, "temp")
	wasT, wasG := spaceTempDir, spaceGoDirs
	t.Cleanup(func() { spaceTempDir, spaceGoDirs = wasT, wasG })
	spaceTempDir = func() string { return temp }
	spaceGoDirs = func() (string, string) { return filepath.Join(dir, "go-build"), filepath.Join(dir, "mod") }
	old := time.Now().Add(-3 * time.Hour)
	writeAt(t, filepath.Join(dir, "go-build", "aa", "f"), strings.Repeat("x", 2048))
	writeAt(t, filepath.Join(temp, "go-build123", "b001", "x.test.exe"), strings.Repeat("x", 4096))
	writeAt(t, filepath.Join(temp, "lmicego-audit-9", "home", "f"), strings.Repeat("x", 1024))
	writeAt(t, filepath.Join(temp, "someone-else", "f"), strings.Repeat("x", 1024))
	oldTimes(t, filepath.Join(temp, "go-build123"), old)
	got := map[string]GoUse{}
	for _, g := range readGoUse(nil, time.Now()) {
		got[g.Kind] = g
	}
	if got["go-cache"].KiB != 2 {
		t.Errorf("cache %+v", got["go-cache"])
	}
	if _, ok := got["go-mod"]; ok {
		t.Error("a module cache that is not there was listed")
	}
	if tt := got["go-test-temp"]; tt.Folders != 2 || tt.Old != 1 || tt.OldKiB != 4 || tt.KiB != 5 {
		t.Errorf("test folders %+v", tt)
	}
}

// Inside a packaged app, the app's copy of AppData is read where it lies
// and counted once.
func TestSpaceCountsAPackagedAppsCopyOnce(t *testing.T) {
	home := t.TempDir()
	local := filepath.Join(home, "AppData", "Local")
	t.Setenv("LOCALAPPDATA", local)
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	app := "Agent_1.2.3.0_x64__abc123"
	if packageFolder(app) != "Agent_abc123" || packageFolder("Plain") != "Plain" {
		t.Fatal(packageFolder(app))
	}
	copy := filepath.Join(local, "Packages", "Agent_abc123", "LocalCache", "Local", "go-build")
	writeAt(t, filepath.Join(copy, "bb", "f"), strings.Repeat("x", 4096))
	writeAt(t, filepath.Join(local, "go-build", "aa", "f"), strings.Repeat("x", 2048))
	skip := appCopyFiles(app)
	if !skip[strings.ToLower(filepath.Join(local, "go-build", "bb", "f"))] || len(skip) != 1 {
		t.Errorf("%v", skip)
	}
	if appCopyFiles("") != nil {
		t.Error("outside a packaged app something was left out")
	}
	if got := appCopyOf(app, filepath.Join(local, "go-build")); got != copy {
		t.Errorf("%q", got)
	}
	wasG := spaceGoDirs
	t.Cleanup(func() { spaceGoDirs = wasG })
	spaceGoDirs = func() (string, string) { return filepath.Join(local, "go-build"), "" }
	var kib []uint64
	for _, g := range readGoUse(skip, time.Now()) {
		if g.Kind == "go-cache" {
			kib = append(kib, g.KiB)
		}
	}
	if len(kib) != 2 || kib[0] != 2 || kib[1] != 4 {
		t.Errorf("%v", kib)
	}
	// The emergency clean trims the cache as AppData shows it and every
	// other app's copy where it lies; outside any app, every copy.
	other := filepath.Join(local, "Packages", "Other_xyz", "LocalCache", "Local", "go-build")
	writeAt(t, filepath.Join(other, "cc", "f"), "x")
	was := packagedHere
	t.Cleanup(func() { packagedHere = was })
	packagedHere = func() string { return app }
	if got := strings.Join(goCacheDirs(), ";"); got != filepath.Join(local, "go-build")+";"+other {
		t.Errorf("inside: %s", got)
	}
	packagedHere = func() string { return "" }
	if got := strings.Join(goCacheDirs(), ";"); got != filepath.Join(local, "go-build")+";"+copy+";"+other {
		t.Errorf("outside: %s", got)
	}
}

// Attention's runs keep the free space; a fall of more than 10 GB in an
// hour is critical at once and names what grew.
func TestSpaceTrendRaisesAFallingDisk(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	root := fakeDrive(t, 900, 100)
	free := uint64(100)
	spaceDiskFree = func(string) (uint64, uint64, error) { return 900 << 20, free << 20, nil }
	writeAt(t, filepath.Join(root, "Windows", "a"), strings.Repeat("x", 4096))
	t0 := time.Now().Add(-2 * time.Hour)
	r, err := spaceTrend(home, "pc1", t0)
	if err != nil || len(r.Items) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	if kept := readDiskTrend(); len(kept.Readings) != 1 || kept.TreeAt != t0.Unix() {
		t.Fatalf("%+v", kept)
	}
	writeAt(t, filepath.Join(root, "Users", "pc", "wsl", "deb", "ext4.vhdx"), strings.Repeat("x", 64*1024))
	free = 70
	r, err = spaceTrend(home, "pc1", t0.Add(time.Hour))
	if err != nil || len(r.Items) != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	it := r.Items[0]
	sep := string(filepath.Separator)
	if it.Severity != "critical" || !strings.Contains(it.Title, "30.0 GB less than an hour ago") || !strings.Contains(it.Detail, "Users"+sep+"pc"+sep+"wsl"+sep+"deb +64.0 KB") || !strings.Contains(it.Fix, "lmice clean schedule on -y") {
		t.Errorf("%+v", it)
	}
	if !trendCritical(root+sep, 900<<20, 70<<20, t0.Add(time.Hour+time.Minute)) {
		t.Error("the emergency clean would not see the fall")
	}
	items, _, err := diskTrendItems(testJSON(t, r))
	if err != nil || len(items) != 1 {
		t.Errorf("%v %v", items, err)
	}
}

// A >10 GB/h drop when plenty of free space remains (>= 150 GB and >= 20%)
// is recorded as warn (no toast, no emergency clean), unless the rate would
// fill the entire drive within 6 hours.
func TestSpaceTrendWarnsWhenPlentyOfSpaceRemains(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	root := fakeDrive(t, 900, 480)
	free := uint64(480)
	spaceDiskFree = func(string) (uint64, uint64, error) { return 900 << 20, free << 20, nil }
	t0 := time.Now().Add(-2 * time.Hour)
	if _, err := spaceTrend(home, "pc1", t0); err != nil {
		t.Fatal(err)
	}
	writeAt(t, filepath.Join(root, "Users", "pc", "weights", "model.bin"), strings.Repeat("x", 64*1024))
	free = 450
	r, err := spaceTrend(home, "pc1", t0.Add(time.Hour))
	if err != nil || len(r.Items) != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	if it := r.Items[0]; it.Severity != "warn" || !strings.Contains(it.Title, "30.0 GB less than an hour ago") {
		t.Errorf("want warn item, got %+v", it)
	}
	sep := string(filepath.Separator)
	if trendCritical(root+sep, 900<<20, 450<<20, t0.Add(time.Hour+time.Minute)) {
		t.Error("emergency clean should not fire when 450 GB of 900 GB is still free")
	}
	// Catastrophic rate (< 6 h left) is still critical even with lots of free space.
	if !trendCritical(root+sep, 900<<20, 390<<20, t0.Add(time.Hour+time.Minute)) {
		t.Error("losing 90 GB/h (4.3 h left) should still be critical")
	}
}

func testJSON(t *testing.T, v any) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := cli.WriteJSON(&b, v); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// lmice space check --need GB: exit 4 (cli.ErrFound) when less is free.
func TestSpaceCheckNeed(t *testing.T) {
	fakeDrive(t, 100, 60)
	var out bytes.Buffer
	if err := runSpaceCheck(cli.Options{}, &out, []string{"--need", "50"}); err != nil || !strings.Contains(out.String(), "enough") {
		t.Errorf("%v %s", err, out.String())
	}
	out.Reset()
	if err := runSpaceCheck(cli.Options{}, &out, []string{"--need=70.5", "--path", t.TempDir()}); !errors.Is(err, cli.ErrFound) || !strings.Contains(out.String(), "short by 10.5 GB") {
		t.Errorf("%v %s", err, out.String())
	}
	for _, bad := range [][]string{nil, {"--need"}, {"--need", "x"}, {"--need", "-1"}, {"--free", "3"}} {
		var u cli.UsageError
		if err := runSpaceCheck(cli.Options{}, &out, bad); !errors.As(err, &u) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// emergencyPC is a PC whose drive is critical: Go's test folders (one old,
// one fresh, one a running test's home), Go's build cache, an agent
// repository's worktrees and a recycle bin.
func emergencyPC(t *testing.T) (home, root, temp, cache string) {
	t.Helper()
	home = t.TempDir()
	setTestHome(t, home)
	root = fakeDrive(t, 100, 3)
	temp = filepath.Join(t.TempDir(), "temp")
	cache = filepath.Join(t.TempDir(), "go-build")
	wasT, wasG, wasI, wasB := spaceTempDir, spaceGoDirs, spaceRunningImages, spaceEmptyBin
	t.Cleanup(func() { spaceTempDir, spaceGoDirs, spaceRunningImages, spaceEmptyBin = wasT, wasG, wasI, wasB })
	spaceTempDir = func() string { return temp }
	spaceGoDirs = func() (string, string) { return cache, "" }
	spaceRunningImages = func() []string { return nil }
	old := time.Now().Add(-3 * time.Hour)
	for _, f := range []string{
		filepath.Join(temp, "go-build1", "b001", "x"),
		filepath.Join(temp, "lmicego-audit-1", "home", "x"),
		filepath.Join(temp, "unrelated", "x"),
		filepath.Join(cache, "aa", "old-d"),
		filepath.Join(cache, "README"),
		filepath.Join(root, "$Recycle.Bin", "S-1", "$R1"),
	} {
		writeAt(t, f, strings.Repeat("x", 8192))
	}
	oldTimes(t, temp, old)
	oldTimes(t, cache, old)
	writeAt(t, filepath.Join(temp, "go-build2", "x"), "fresh")
	writeAt(t, filepath.Join(cache, "bb", "new-d"), "fresh")
	agentRepo(t, home, old)
	return home, root, temp, cache
}

// The emergency clean on lmice.exe clears only what is rebuildable: Go's
// old test folders and idle cache files, a merged worktree's build output;
// never a worktree with work in it, nor the recycle bin unless lmice.toml
// allows it.
func TestWindowsEmergencyClearsRebuildableOnly(t *testing.T) {
	home, root, temp, cache := emergencyPC(t)
	var out bytes.Buffer
	approved, err := windowsEmergency(cli.Options{Yes: true}, &out, "pc1", false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	wt := filepath.Join(home, "dev", "repo", ".claude", "worktrees")
	for _, gone := range []string{filepath.Join(temp, "go-build1"), filepath.Join(temp, "lmicego-audit-1"), filepath.Join(cache, "aa", "old-d"), filepath.Join(wt, "done", "node_modules")} {
		if _, err := os.Stat(gone); err == nil {
			t.Errorf("%s is still there", gone)
		}
		if named := strings.TrimSuffix(gone, string(filepath.Separator)+filepath.Join("aa", "old-d")); !strings.Contains(approved, named+" (") {
			t.Errorf("the change log's line does not name %s: %s", named, approved)
		}
	}
	for _, kept := range []string{filepath.Join(temp, "go-build2"), filepath.Join(temp, "unrelated"), filepath.Join(cache, "bb", "new-d"), filepath.Join(cache, "README"), filepath.Join(wt, "open", "node_modules"), filepath.Join(wt, "dirty", "node_modules"), filepath.Join(wt, "done", "package.json"), filepath.Join(root, "$Recycle.Bin", "S-1", "$R1")} {
		if _, err := os.Stat(kept); err != nil {
			t.Errorf("%s was removed", kept)
		}
	}
	if !strings.Contains(out.String(), "go-build2") || !strings.Contains(out.String(), "changed in the last hour") {
		t.Errorf("the fresh test folder is not said left alone:\n%s", out.String())
	}
}

// A running Go test's home stays; the recycle bin goes only when lmice.toml
// says so, through Windows' own emptying.
func TestWindowsEmergencyRecycleBinAndRunningTests(t *testing.T) {
	home, root, temp, _ := emergencyPC(t)
	spaceRunningImages = func() []string { return []string{`C:\Temp\go-build9\b001\lmicego.test.exe`} }
	writeAt(t, filepath.Join(home, ".config", "linuxmice", "clean.toml"), "empty_recycle_bin = true\n")
	var emptied []string
	spaceEmptyBin = func(drive string) error { emptied = append(emptied, drive); return nil }
	var out bytes.Buffer
	approved, err := windowsEmergency(cli.Options{Yes: true}, &out, "pc1", false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(temp, "lmicego-audit-1")); err != nil {
		t.Error("a running test's home was removed")
	}
	if _, err := os.Stat(filepath.Join(temp, "go-build1")); err == nil {
		t.Error("go's own old work folder, no program in it, stayed")
	}
	if len(emptied) != 1 || !strings.Contains(approved, filepath.Join(root, "$Recycle.Bin")) {
		t.Errorf("bin %q: %s", emptied, approved)
	}
}

// --auto does nothing on a drive that is neither critical nor falling.
func TestWindowsEmergencyAutoWaitsForCritical(t *testing.T) {
	_, _, temp, _ := emergencyPC(t)
	spaceDiskFree = func(string) (uint64, uint64, error) { return 100 << 20, 60 << 20, nil }
	var out bytes.Buffer
	approved, err := windowsEmergency(cli.Options{Yes: true}, &out, "pc1", true, time.Now())
	if err != nil || approved != "" || !strings.Contains(out.String(), "is not critical") {
		t.Errorf("%q %v %s", approved, err, out.String())
	}
	if _, err := os.Stat(filepath.Join(temp, "go-build1")); err != nil {
		t.Error("removed on a drive that is not critical")
	}
}

// The re-check right before removal refuses what is not the emergency's.
func TestEmergencyMayRemoveChecksAgain(t *testing.T) {
	_, root, temp, _ := emergencyPC(t)
	now := time.Now()
	old := uint64(now.Add(-3 * time.Hour).Unix())
	for _, c := range []struct {
		e  SpaceEntry
		ok bool
	}{
		{SpaceEntry{Kind: "go-test-temp", Path: filepath.Join(temp, "go-build1"), LastUsed: old + 60}, true},
		{SpaceEntry{Kind: "go-test-temp", Path: filepath.Join(temp, "unrelated"), LastUsed: old + 60}, false},
		{SpaceEntry{Kind: "go-test-temp", Path: filepath.Join(temp, "go-build2"), LastUsed: uint64(now.Unix())}, false},
		{SpaceEntry{Kind: "worktree-build", Path: filepath.Join(root, "node_modules")}, false},
		{SpaceEntry{Kind: "recycle-bin", Path: filepath.Join(root, "$Recycle.Bin")}, false},
		{SpaceEntry{Kind: "anything", Path: root}, false},
	} {
		if got := emergencyMayRemove(c.e, root, now); got != c.ok {
			t.Errorf("%+v: %v", c.e, got)
		}
	}
}

// The clean task is one of lmice.exe's jobs: its runs are recorded and
// lmice schedules names its switch.
func TestCleanScheduleIsAJob(t *testing.T) {
	if jobRecordTask(strings.Fields(cleanTaskJob.Args)) != cleanTaskJob.Name || !slices.Contains(jobRecordTasks(), cleanTaskJob.Name) {
		t.Error("the clean task keeps no record")
	}
	if windowsSchedules[cleanTaskJob.Name] != "lmice clean schedule" {
		t.Error("lmice schedules does not name it")
	}
	if !strings.Contains(cleanTaskJob.Args, "--emergency") || !strings.Contains(cleanTaskJob.Args, "--auto") || cleanTaskJob.Every != "PT5M" {
		t.Errorf("%+v", cleanTaskJob)
	}
	var out bytes.Buffer
	if err := cleanSchedule(cli.Options{}, &out, nil); err != nil || !strings.Contains(out.String(), "off") {
		t.Errorf("%v %s", err, out.String())
	}
}

// Attention on lmice.exe reads the disk's trend and lmice.exe's upkeep;
// hygiene stays last of the readers every machine has.
func TestAttentionReadsTrendAndUpkeepOnWindows(t *testing.T) {
	was := platform.NativeWindows
	t.Cleanup(func() { platform.NativeWindows = was })
	platform.NativeWindows = true
	names := map[string]string{}
	for _, s := range attentionSources("pc1") {
		names[s.name] = strings.Join(s.args, " ")
	}
	if names["disk-trend"] != "space trend" || names["upkeep"] != "tools" {
		t.Errorf("%v", names)
	}
	all := attentionSourcesAll("pc1")
	if all[len(all)-1].name != "hygiene" {
		t.Error("hygiene is not the last")
	}
}

func TestUpkeepItemWhenLmiceExeIsBehind(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	wasN := upkeepNow
	t.Cleanup(func() { upkeepNow = wasN })
	upkeepNow = func() time.Time { return now }
	report := func(state string, installedAgo time.Duration) []byte {
		at := now.Add(-installedAgo).Unix()
		return testJSON(t, ToolsReport{Device: "pc1", Tools: []ToolState{{Name: "lmice", State: state, InstalledUnix: &at, NewerCommits: 12, Repo: `C:\src\lmice`, Detail: "x"}}})
	}
	items, _, err := toolsUpkeepItems(report("outdated", 7*24*time.Hour))
	if err != nil || len(items) != 1 || items[0].Severity != "warn" || items[0].Fix != "lmice tools update -y" || !strings.Contains(items[0].Title, "12 commit(s) behind") {
		t.Fatalf("%+v %v", items, err)
	}
	for _, c := range []struct {
		state string
		ago   time.Duration
	}{{"outdated", time.Hour}, {"current", 30 * 24 * time.Hour}, {"no-source", 30 * 24 * time.Hour}} {
		if items, _, _ := toolsUpkeepItems(report(c.state, c.ago)); len(items) != 0 {
			t.Errorf("%s %s: %+v", c.state, c.ago, items)
		}
	}
}

// A walk cut short by the trend's budget is no baseline: it is not kept,
// and the answer says where it stopped.
func TestSpaceTrendWalkCutShortIsNoBaseline(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	root := fakeDrive(t, 900, 100)
	writeAt(t, filepath.Join(root, "Users", "pc", "f"), "x")
	was := trendWalkBudget
	t.Cleanup(func() { trendWalkBudget = was })
	trendWalkBudget = -time.Second
	r, err := spaceTrend(home, "pc1", time.Now())
	if err != nil || !strings.Contains(r.Detail, "stopped after") || !strings.Contains(r.Detail, "Users") {
		t.Fatalf("%+v %v", r, err)
	}
	if kept := readDiskTrend(); kept.TreeAt != 0 || kept.TreeTried == 0 || len(kept.Readings) != 1 {
		t.Errorf("%+v", kept)
	}
	items, _ := walkDriveUntil(root, nil, time.Time{})
	if len(items) != 1 || items[0].Cut {
		t.Errorf("a walk without a deadline was cut: %+v", items)
	}
}

// Fan-out across nested subtrees (depth 0..4) produces exact sums at every
// ancestor level and honors skip entries at both shallow and deep depths.
func TestWalkDriveFanOutPreservesExactTreeAndSkips(t *testing.T) {
	root := t.TempDir()
	files := map[string]int{
		`Users\top.txt`:                       2,
		`Users\alice\profile.txt`:             4,
		`Users\alice\AppData\Local\cache.bin`: 16,
		`Users\alice\dev\repo\a.go`:           8,
		`Users\alice\dev\repo\skipped.bin`:    32,
		`Users\bob\docs\note.md`:              6,
		`shallow.sys`:                         10,
	}
	for rel, kib := range files {
		writeAt(t, filepath.Join(root, winPath(rel)), strings.Repeat("x", kib*1024))
	}
	skip := map[string]bool{
		strings.ToLower(filepath.Join(root, winPath(`Users\alice\dev\repo\skipped.bin`))): true,
	}
	items, tree := walkDriveUntil(root, skip, time.Time{})
	if len(items) != 2 || items[0].Name != "Users" || items[0].KiB != 36 || items[1].Name != "shallow.sys" || items[1].KiB != 10 {
		t.Fatalf("unexpected top items: %+v", items)
	}
	wantTree := map[string]uint64{
		winPath(`Users`):                     36,
		winPath(`Users\alice`):               28,
		winPath(`Users\alice\AppData`):       16,
		winPath(`Users\alice\AppData\Local`): 16,
		winPath(`Users\alice\dev`):           8,
		winPath(`Users\alice\dev\repo`):      8,
		winPath(`Users\bob`):                 6,
		winPath(`Users\bob\docs`):            6,
	}
	for k, want := range wantTree {
		if got := treeKiB(tree, k); got != want {
			t.Errorf("tree[%q] = %d KiB, want %d KiB (tree=%v)", k, got, want, tree)
		}
	}
}

func TestReadWindowsSpaceRespectsWalkBudget(t *testing.T) {
	if windowsSpaceWalkBudget <= 0 || windowsSpaceWalkBudget > 30*time.Second {
		t.Fatalf("windowsSpaceWalkBudget = %v, want bounded (0, 30s]", windowsSpaceWalkBudget)
	}
	root := t.TempDir()
	writeAt(t, filepath.Join(root, "Users", "alice", "a.bin"), "hello")
	items, _ := walkDriveUntil(root, nil, time.Now().Add(-time.Second))
	if len(items) != 1 || !items[0].Cut {
		t.Fatalf("expired deadline should mark item Cut, got %+v", items)
	}
}
