package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The tests ported from the Rust space and clean (crates/lmice/src/features/
// space.rs and the clean plan's text in presentation once), case
// by case, each scan run by the shell probe and by the Go probe, then the
// refused inputs, the removal's re-checks, the reach, the JSON and text as
// they were, and the change log. Every removal happens in a temporary home.

func nowSeconds() uint64 { return uint64(time.Now().Unix()) }

// home is a temporary home folder with ~/Documents in it.
func home(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "Documents"), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func write(t *testing.T, path string, size int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, size), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
}

// shellEnv is the environment both probes and clean.sh run in here: the
// temporary home, Mac browser copies off (as the Rust tests had it), and
// with ignoreBuilds a rustc elsewhere on this machine does not count.
func shellEnv(t *testing.T, dir string, ignoreBuilds bool) {
	t.Helper()
	setTestHome(t, dir)
	t.Setenv("LMICE_SPACE_NO_BROWSER_COPIES", "1")
	if ignoreBuilds {
		t.Setenv("LMICE_SPACE_IGNORE_BUILDS", "1")
	} else {
		os.Unsetenv("LMICE_SPACE_IGNORE_BUILDS")
	}
}

// scans runs the shell probe and, where there is one, the Go probe in the
// temporary home, and checks they say the same before returning the report.
func scans(t *testing.T, disk bool, minAge, now uint64) SpaceReport {
	t.Helper()
	r := runOn(Machine{ID: "here"}, "here", []string{"sh", "-s"}, shellBlock(spaceShellScript(disk)), spaceTimeout)
	if !r.Started || r.Stderr != "" && strings.Contains(r.Stderr, "syntax") {
		t.Fatalf("the shell probe: %v %s", r.Err, r.Stderr)
	}
	shell := parseSpace("here", r.Stdout, minAge, now)
	facts, err := spaceFacts(disk, spaceProbeLimit)
	if err != nil {
		if !errors.As(err, new(noGoProbe)) {
			t.Fatal(err)
		}
		return shell
	}
	g := parseSpace("here", strings.Join(facts, "\n"), minAge, now)
	// In-use stamps are the second each probe ran; everything else is equal.
	stamp := func(r SpaceReport) string {
		var b strings.Builder
		for _, e := range r.Entries {
			used := strconv.FormatUint(e.LastUsed, 10)
			if e.LastUsed+5 >= now {
				used = "now"
			}
			b.WriteString(e.Kind + " " + strconv.FormatUint(e.KiB, 10) + " " + used + " " + e.Path + "\n")
		}
		for _, h := range r.Home {
			b.WriteString("home " + strconv.FormatUint(h.KiB, 10) + " " + h.Path + "\n")
		}
		if r.Disk != nil {
			b.WriteString("disk " + strconv.FormatUint(r.Disk.SizeKiB, 10) + "\n")
		}
		return b.String()
	}
	if stamp(shell) != stamp(g) {
		t.Fatalf("the probes differ:\nshell\n%s\ngo\n%s", stamp(shell), stamp(g))
	}
	return g
}

// cleans runs clean.sh on the paths in the temporary home.
func cleans(t *testing.T, paths ...string) string {
	t.Helper()
	script, err := cleanScript(paths, 0)
	if err != nil {
		t.Fatal(err)
	}
	r := runOn(Machine{ID: "here"}, "here", []string{"sh", "-s"}, shellBlock(script), spaceTimeout)
	if !r.Started {
		t.Fatal(r.Err)
	}
	return r.Stdout
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func setOld(t *testing.T, path string, days int) {
	t.Helper()
	old := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
}

func TestStaleEntriesAreCountedAndSorted(t *testing.T) {
	now := uint64(100 * 86400)
	r := parseSpace("box", "entry=cargo|2048|0|Documents/github/a/target\nentry=node|4096|9900000|Documents/github/b/node_modules\nnoise\n", 14, now)
	if r.Entries[0].Path != "Documents/github/b/node_modules" || r.Entries[0].Stale || !r.Entries[1].Stale {
		t.Fatalf("%+v", r.Entries)
	}
	if r.TotalKiB != 6144 || r.ReclaimableKiB != 2048 || r.Status != "ok" {
		t.Fatalf("%+v", r)
	}
}

func TestAChangeDeepInsideCountsAsAUse(t *testing.T) {
	// A browser open for days: its cache folder's top is 24 days old, a
	// file two folders down changed an hour ago. It is in use, not stale.
	now := uint64(100 * 86400)
	top, deep := now-24*86400, now-3600
	r := parseSpace("box", fmt.Sprintf("entry=brave-cache|2048|%d|.cache/BraveSoftware\nchanged=%d|.cache/BraveSoftware\nentry=cargo|1024|%d|old/target\n", top, deep, top), 14, now)
	for _, e := range r.Entries {
		switch e.Path {
		case ".cache/BraveSoftware":
			if e.Stale || e.AgeDays != 0 || e.LastUsed != deep {
				t.Fatalf("a cache in use judged by its top folder: %+v", e)
			}
		case "old/target":
			if !e.Stale || e.AgeDays != 24 {
				t.Fatalf("nothing changed inside, still stale: %+v", e)
			}
		}
	}
	if r.ReclaimableKiB != 1024 {
		t.Fatalf("%+v", r)
	}
}

func TestAFullDiskLeadsWithWhatFillsIt(t *testing.T) {
	r := parseSpace("box", "disk=91000|100000|9000\nhome=60000|.local\nhome=20000|handover\nhome=500|notes\nhome=9000|overstap\nentry=cargo|2048|0|Documents/github/a/target\n", 14, 100*86400)
	if r.Status != "full" || !strings.HasPrefix(r.Detail, "disk 91% full; biggest in the home folder: ~/.local 58.6 MB, ~/handover 19.5 MB, ~/overstap 8.8 MB;") {
		t.Fatalf("%s: %s", r.Status, r.Detail)
	}
	if roomy := parseSpace("box", "disk=50000|100000|50000\nhome=60000|.local\n", 14, 0); roomy.Status != "ok" {
		t.Fatalf("%+v", roomy)
	}
}

func TestTheWholeDiskScanMeasuresEverythingInTheHomeFolderButLinks(t *testing.T) {
	needsPOSIXShell(t) // symbolic links, which Windows gives an administrator or developer mode only
	dir := home(t)
	mkdir(t, filepath.Join(dir, "Documents/github/app"))
	write(t, filepath.Join(dir, ".hidden/blob"), 256*1024)
	write(t, filepath.Join(dir, "big.zip"), 64*1024)
	if err := os.Symlink("/usr", filepath.Join(dir, "elsewhere")); err != nil {
		t.Fatal(err)
	}
	shellEnv(t, dir, false)
	r := scans(t, true, 14, nowSeconds())
	if r.Disk == nil || r.Disk.SizeKiB < r.Disk.UsedKiB || r.Disk.FreeKiB == 0 {
		t.Fatalf("disk %+v", r.Disk)
	}
	var paths []string
	for _, h := range r.Home {
		paths = append(paths, h.Path)
	}
	if strings.Join(paths, " ") != ".hidden big.zip Documents" || r.Home[0].KiB < 256 {
		t.Fatalf("%+v", r.Home)
	}
	// clean and upkeep do not walk the home folder.
	if quick := scans(t, false, 14, nowSeconds()); quick.Disk != nil || len(quick.Home) != 0 {
		t.Fatalf("%+v", quick)
	}
}

func TestOldIncrementalCachesGoWhileTheirTargetStays(t *testing.T) {
	dir := home(t)
	project := filepath.Join(dir, "Documents/github/app")
	incremental := filepath.Join(project, "target/debug/incremental")
	write(t, filepath.Join(project, "Cargo.toml"), 10)
	write(t, filepath.Join(incremental, "app-old/query-cache.bin"), 64*1024)
	write(t, filepath.Join(incremental, "app-new/query-cache.bin"), 64*1024)
	write(t, filepath.Join(project, "target/debug/deps/app"), 8*1024)
	setOld(t, filepath.Join(incremental, "app-old"), 30)
	shellEnv(t, dir, true)
	r := scans(t, false, 14, nowSeconds())
	find := func(suffix string) SpaceEntry {
		for _, e := range r.Entries {
			if strings.HasSuffix(e.Path, suffix) {
				return e
			}
		}
		t.Fatalf("%s: %+v", suffix, r.Entries)
		return SpaceEntry{}
	}
	if old := find("incremental/app-old"); old.Kind != "cargo-inc" || !old.Stale || find("incremental/app-new").Stale {
		t.Fatalf("%+v", r.Entries)
	}
	// The target's own size leaves its incremental caches out, so the total
	// counts every byte once.
	if find("app/target").KiB >= 64 {
		t.Fatalf("%+v", r.Entries)
	}
	text := cleans(t, "Documents/github/app/target/debug/incremental/app-old")
	if !strings.Contains(text, "removed=") || exists(filepath.Join(incremental, "app-old")) || !exists(filepath.Join(incremental, "app-new")) || !exists(filepath.Join(project, "target/debug/deps/app")) {
		t.Fatalf("%s", text)
	}
	// An incremental folder outside a Cargo project is not build output.
	stray := filepath.Join(dir, "Documents/notes/target/debug/incremental/x")
	mkdir(t, stray)
	if text := cleans(t, "Documents/notes/target/debug/incremental/x"); !strings.Contains(text, "skipped=") || !exists(stray) {
		t.Fatalf("%s", text)
	}
}

func TestCleanRefusesPathsOutsideDocuments(t *testing.T) {
	for _, ok := range []string{".npm/_cacache", ".cache/uv", ".cache/pip", ".codex/packages/standalone/releases/0.1.0", "Documents/x/target"} {
		if _, err := cleanScript([]string{ok}, 0); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"Documents/../.ssh", ".config/target", ".cache/uv/archive-v0", ".codex/packages/standalone/releases", ".codex/packages/x/releases/.hidden", ".codex/sessions/2026", ".npm", "Documents/a\nb", "/etc/passwd", ""} {
		if _, err := cleanScript([]string{bad}, 0); err == nil {
			t.Errorf("%q was not refused", bad)
		}
	}
	// One refused path refuses the whole list: nothing is sent.
	if _, err := cleanScript([]string{"Documents/x/target", ".ssh"}, 0); err == nil || !strings.Contains(err.Error(), `refusing to clean ".ssh"`) {
		t.Fatalf("%v", err)
	}
}

func TestScanAndCleanTouchOnlyMarkedBuildOutput(t *testing.T) {
	dir := home(t)
	project := filepath.Join(dir, "Documents/github/app")
	write(t, filepath.Join(project, "Cargo.toml"), 10)
	write(t, filepath.Join(project, "target/release/app"), 4096)
	// A `target` folder without Cargo.toml is somebody's data.
	data := filepath.Join(dir, "Documents/notes/target")
	write(t, filepath.Join(data, "keep.txt"), 4)
	shellEnv(t, dir, false)
	r := scans(t, false, 0, nowSeconds()+86400)
	if len(r.Entries) != 1 || r.Entries[0].Path != "Documents/github/app/target" {
		t.Fatalf("%+v", r.Entries)
	}
	text := cleans(t, "Documents/github/app/target", "Documents/notes/target")
	if !strings.Contains(text, "removed=") || !strings.Contains(text, "skipped=Documents/notes/target") || exists(filepath.Join(project, "target")) || !exists(filepath.Join(data, "keep.txt")) {
		t.Fatalf("%s", text)
	}
}

func TestOnlySupersededCodexReleasesAreOfferedAndRemoved(t *testing.T) {
	needsPOSIXShell(t) // symbolic links, which Windows gives an administrator or developer mode only
	dir := home(t)
	pkg := filepath.Join(dir, ".codex/packages/standalone")
	for _, release := range []string{"0.9.0", "0.10.0", "0.11.0", "0.12.0"} {
		write(t, filepath.Join(pkg, "releases", release, "codex"), 8192)
	}
	if err := os.Symlink(filepath.Join(pkg, "releases/0.12.0"), filepath.Join(pkg, "current")); err != nil {
		t.Fatal(err)
	}
	shellEnv(t, dir, false)
	r := scans(t, false, 14, nowSeconds())
	var offered []string
	for _, e := range r.Entries {
		if e.Kind == "codex" {
			offered = append(offered, filepath.Base(e.Path))
			if !e.Stale {
				t.Fatalf("%+v", e)
			}
		}
	}
	sort.Strings(offered)
	// 0.12.0 is current and 0.11.0 the previous (numeric, not text, order).
	if strings.Join(offered, " ") != "0.10.0 0.9.0" {
		t.Fatalf("%v", offered)
	}
	text := cleans(t, ".codex/packages/standalone/releases/0.9.0", ".codex/packages/standalone/releases/0.12.0")
	if !strings.Contains(text, "removed=") || !strings.Contains(text, "skipped=.codex/packages/standalone/releases/0.12.0") || exists(filepath.Join(pkg, "releases/0.9.0")) || !exists(filepath.Join(pkg, "releases/0.12.0")) {
		t.Fatalf("%s", text)
	}
}

func TestOnlyBrowserBuildsNoPlaywrightListsAreRemoved(t *testing.T) {
	dir := home(t)
	cache := filepath.Join(dir, ".cache/ms-playwright")
	// One install lists chromium 1248 and, as a platform override, webkit 2251.
	install := filepath.Join(dir, "app/node_modules/playwright-core")
	mkdir(t, install)
	if err := os.WriteFile(filepath.Join(install, "browsers.json"), []byte(`{"browsers":[{"name":"chromium","revision":"1248"},{"name":"webkit","revision":"2370","revisionOverrides":{"mac14":"2251"}}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	mkdir(t, filepath.Join(cache, ".links"))
	os.WriteFile(filepath.Join(cache, ".links/a"), []byte(install), 0o644)
	// A link to an install that is gone keeps nothing.
	os.WriteFile(filepath.Join(cache, ".links/b"), []byte(filepath.Join(dir, "gone")), 0o644)
	for _, build := range []string{"chromium-1248", "webkit-2251", "chromium-1223", "b"} {
		write(t, filepath.Join(cache, build, "chrome"), 8192)
	}
	shellEnv(t, dir, false)
	r := scans(t, false, 14, nowSeconds())
	builds := map[string]bool{}
	for _, e := range r.Entries {
		if e.Kind == "browser-build" {
			builds[filepath.Base(e.Path)] = e.Stale
		}
	}
	if len(builds) != 3 || !builds["chromium-1223"] || builds["chromium-1248"] || builds["webkit-2251"] {
		t.Fatalf("%v", builds)
	}
	// clean re-checks on the device: a listed build is skipped even when asked.
	text := cleans(t, ".cache/ms-playwright/chromium-1223", ".cache/ms-playwright/chromium-1248")
	if !strings.Contains(text, "removed=") || !strings.Contains(text, "skipped=.cache/ms-playwright/chromium-1248") || exists(filepath.Join(cache, "chromium-1223")) || !exists(filepath.Join(cache, "chromium-1248")) || !exists(filepath.Join(cache, ".links/a")) {
		t.Fatalf("%s", text)
	}
	for _, bad := range []string{".cache/ms-playwright/.links", ".cache/ms-playwright/b", ".cache/ms-playwright/chromium-1248/chrome", ".cache/ms-playwright/../.ssh-1", ".cache/ms-playwright/chromium-12x"} {
		if _, err := cleanScript([]string{bad}, 0); err == nil {
			t.Errorf("%s was not refused", bad)
		}
	}
}

func TestOnlyLeftoverBrowserCopiesAreCleanableOutsideHome(t *testing.T) {
	if !isBrowserCopy("/private/var/folders/_9/hdjl/X/com.brave.Browser.code_sign_clone/code_sign_clone.qSvAJK") || !isCachePath("/private/var/folders/_9/hdjl/X/com.google.Chrome.code_sign_clone/code_sign_clone.AbC123") {
		t.Fatal("a browser copy was refused")
	}
	for _, path := range []string{
		"/private/var/folders/_9/hdjl/X/com.brave.Browser.code_sign_clone",
		"/private/var/folders/_9/hdjl/X/com.brave.Browser.code_sign_clone/code_sign_clone.a/b",
		"/private/var/folders/_9/hdjl/T/com.brave.Browser.code_sign_clone/code_sign_clone.a",
		"/private/var/folders/_9/hdjl/X/com.brave.Browser/code_sign_clone.a",
		"/private/var/folders/_9/hdjl/X/com.brave.Browser.code_sign_clone/code_sign_clone.../x",
		"/private/var/folders/_9/hdjl/X/.code_sign_clone/code_sign_clone.a",
		"/Users/jane/Documents",
	} {
		if isBrowserCopy(path) {
			t.Errorf("%s", path)
		}
	}
	if _, err := cleanScript([]string{"/etc/passwd"}, 0); err == nil {
		t.Fatal("/etc/passwd")
	}
}

// From the Rust presentation's test: -n lists each folder, biggest first.
func TestACleanPlanListsEachFolderBiggestFirst(t *testing.T) {
	entry := func(path string, kib uint64) SpaceEntry {
		return SpaceEntry{Path: path, Kind: "cargo", KiB: kib, AgeDays: 30, Stale: true}
	}
	r := CleanReport{Schema: cleanSchema, Device: "homeserver", MinAgeDays: 14, Planned: []SpaceEntry{entry("Documents/github/a/target", 1024), entry("Documents/github/b/target", 4*1024*1024)}}
	lines := strings.Split(textClean(r, nil), "\n")
	if !strings.HasPrefix(lines[0], "homeserver: would remove 2 folder(s)") || !strings.Contains(lines[1], "~/Documents/github/b/target  (cargo, unused 30 day(s))") || !strings.Contains(lines[2], "~/Documents/github/a/target") {
		t.Fatalf("%q", lines)
	}
	// The hint is the command that does exactly this plan: its age and kinds.
	r.MinAgeDays = 0
	if first := strings.Split(textClean(r, []string{"cargo-inc"}), "\n")[0]; !strings.HasSuffix(first, "Run `lmice clean --device homeserver --older-than 0 --kind cargo-inc -y` to do it.") {
		t.Fatalf("%s", first)
	}
}

// From the Rust upkeep's test: upkeep's kinds leave virtualenvs alone, and
// what was used lately is not planned.
func TestVirtualenvsAndFreshOutputAreNotPlannedForUpkeep(t *testing.T) {
	entry := func(kind string, stale bool) SpaceEntry {
		age := uint64(1)
		if stale {
			age = 30
		}
		return SpaceEntry{Path: "Documents/x/" + kind + strconv.FormatBool(stale), Kind: kind, KiB: 100, AgeDays: age, Stale: stale}
	}
	space := emptySpace("sparebox", "ok", "", 14)
	space.Entries = []SpaceEntry{entry("cargo", true), entry("python", true), entry("node", false), entry("node", true)}
	routine := []string{"cargo", "cargo-inc", "node", "dart", "flutter", "codex", "npm-cache", "go-cache", "pnpm-store", "uv-cache", "pip-cache"}
	plan, err := planFrom(space, 14, routine)
	if err != nil || len(plan.Planned) != 2 || plan.Planned[0].Kind != "cargo" || plan.Planned[1].Kind != "node" {
		t.Fatalf("%+v %v", plan, err)
	}
	// --older-than 0 takes everything rebuildable, fresh too.
	if all, _ := planFrom(space, 0, nil); len(all.Planned) != 4 {
		t.Fatalf("%+v", all)
	}
	// A machine that did not answer has no plan.
	if _, err := planFrom(emptySpace("pc", "not for Windows", "pc is a Windows device", 14), 14, nil); err == nil || err.Error() != "pc: pc is a Windows device" {
		t.Fatalf("%v", err)
	}
}

// A folder inside a planned one is listed once, with it, and its size
// counts with the folder that holds it (space lists a Rust target without
// its incremental caches).
func TestANestedFolderGoesWithTheOneThatHoldsIt(t *testing.T) {
	space := emptySpace("box", "ok", "", 14)
	space.Entries = []SpaceEntry{
		{Path: "Documents/a/target/debug/incremental/x-1", Kind: "cargo-inc", KiB: 600, Stale: true, AgeDays: 20},
		{Path: "Documents/a/target", Kind: "cargo", KiB: 400, Stale: true, AgeDays: 20},
		{Path: "Documents/a/targets", Kind: "node", KiB: 5, Stale: true, AgeDays: 20},
		{Path: "Documents/b/target/debug/incremental/y-1", Kind: "cargo-inc", KiB: 70, Stale: true, AgeDays: 20},
	}
	plan, _ := planFrom(space, 14, nil)
	var got []string
	for _, e := range plan.Planned {
		got = append(got, e.Path+"="+strconv.FormatUint(e.KiB, 10))
	}
	if strings.Join(got, " ") != "Documents/a/target=1000 Documents/a/targets=5 Documents/b/target/debug/incremental/y-1=70" {
		t.Fatalf("%v", got)
	}
}

func TestSpaceAndCleanRefuseWhatTheyCannotRead(t *testing.T) {
	for _, args := range [][]string{
		{"space", "extra"},
		{"space", "--older-than"},
		{"space", "--older-than", "-1"},
		{"space", "--older-than", "a week"},
		{"space", "--older-than=1.5"},
		{"space", "--older-than", "1", "--older-than", "2"},
		{"space", "--kind", "cargo"},
		{"space", "-d", "bad name"},
		{"clean", "--kind", "documents"},
		{"clean", "--kind"},
		{"clean", "-d", "a", "-d", "b"},
		{"clean", "--fleet"},
		{"clean", "words"},
		{"probe", "space", "extra"},
		{"probe", "space", "--disk", "--disk"},
	} {
		if code := cli.ExitCode(run(args, io.Discard)); code != 2 {
			t.Errorf("%v exits %d, want 2", args, code)
		}
	}
	minAge, kinds, err := spaceArgs([]string{"--kind", "cargo-inc", "--older-than=3", "--kind=browser-copy"}, true)
	if err != nil || minAge != 3 || strings.Join(kinds, ",") != "cargo-inc,browser-copy" {
		t.Fatalf("%d %v %v", minAge, kinds, err)
	}
	if minAge, _, err := spaceArgs(nil, false); err != nil || minAge != 14 {
		t.Fatalf("the default age: %d %v", minAge, err)
	}
}

// The device re-checks each folder right before it goes: one that changed
// since the scan is skipped, never removed.
func TestTheRemovalReChecksEachFolder(t *testing.T) {
	needsPOSIXShell(t) // symbolic links, which Windows gives an administrator or developer mode only
	dir := home(t)
	shellEnv(t, dir, true)
	// No longer beside its project file.
	write(t, filepath.Join(dir, "Documents/gone/target/x"), 10)
	// A link to a real build folder: neither it nor what it points to goes.
	real := filepath.Join(dir, "Documents/real")
	write(t, filepath.Join(real, "Cargo.toml"), 10)
	write(t, filepath.Join(real, "target/x"), 10)
	mkdir(t, filepath.Join(dir, "Documents/link"))
	write(t, filepath.Join(dir, "Documents/link/Cargo.toml"), 10)
	if err := os.Symlink(filepath.Join(real, "target"), filepath.Join(dir, "Documents/link/target")); err != nil {
		t.Fatal(err)
	}
	// A project a process works in is in use.
	busy := filepath.Join(dir, "Documents/busy")
	write(t, filepath.Join(busy, "package.json"), 2)
	write(t, filepath.Join(busy, "node_modules/x/index.js"), 10)
	worker := exec.Command("sleep", "30")
	worker.Dir = filepath.Join(busy, "node_modules")
	if err := worker.Start(); err != nil {
		t.Fatal(err)
	}
	defer worker.Process.Kill()
	text := cleans(t, "Documents/gone/target", "Documents/link/target", "Documents/busy/node_modules", "Documents/missing/target")
	for _, path := range []string{"Documents/gone/target", "Documents/link/target", "Documents/busy/node_modules", "Documents/missing/target"} {
		if !strings.Contains(text, "skipped="+path+"\n") {
			t.Errorf("%s was not skipped: %s", path, text)
		}
	}
	if strings.Contains(text, "removed=") || !exists(filepath.Join(real, "target/x")) || !exists(filepath.Join(busy, "node_modules/x/index.js")) || !exists(filepath.Join(dir, "Documents/gone/target/x")) {
		t.Fatalf("%s", text)
	}
}

// clean on this device, end to end in a temporary home: -n plans and
// removes nothing; without a terminal and -y it answers with the plan once
// and exit 3; -y removes what the plan names.
func TestCleanPlansAsksAndRemovesHere(t *testing.T) {
	dir := home(t)
	project := filepath.Join(dir, "Documents/old")
	write(t, filepath.Join(project, "package.json"), 2)
	write(t, filepath.Join(project, "node_modules/x/index.js"), 4096)
	for _, path := range []string{filepath.Join(project, "node_modules/x/index.js"), filepath.Join(project, "node_modules/x"), filepath.Join(project, "node_modules")} {
		setOld(t, path, 30)
	}
	shellEnv(t, dir, true)
	here := Machine{ID: "here"}
	var out strings.Builder
	approved, err := cleanMachine(cli.Options{JSON: true, DryRun: true}, &out, here, "here", 14, nil, "")
	var plan CleanReport
	if err != nil || approved != "" || json.Unmarshal([]byte(out.String()), &plan) != nil || len(plan.Planned) != 1 || plan.Executed || !exists(project+"/node_modules") {
		t.Fatalf("-n: %v %q %s", err, approved, out.String())
	}
	out.Reset()
	_, err = cleanMachine(cli.Options{JSON: true}, &out, here, "here", 14, nil, "")
	if cli.ExitCode(err) != 3 || !errors.As(err, new(cli.Answered)) || strings.Count(out.String(), `"schema_version"`) != 1 || !exists(project+"/node_modules") {
		t.Fatalf("no terminal: %v (exit %d) %s", err, cli.ExitCode(err), out.String())
	}
	out.Reset()
	approved, err = cleanMachine(cli.Options{Yes: true}, &out, here, "here", 14, []string{"node"}, "")
	if err != nil || !strings.HasPrefix(approved, "Remove 1 folder(s) of build output (") || !strings.HasPrefix(out.String(), "here: removed 1 folder(s), freed ") || exists(project+"/node_modules") || !exists(project+"/package.json") {
		t.Fatalf("-y: %v %q %s", err, approved, out.String())
	}
	out.Reset()
	if _, err := cleanMachine(cli.Options{}, &out, here, "here", 14, nil, ""); err != nil || out.String() != "here: no build output unused for 14+ days, no old program copy in ~/.local/share/linuxmice/retired for 30+ days.\n" {
		t.Fatalf("nothing left: %v %q", err, out.String())
	}
}

// A fleet device is asked over SSH; here `env HOME=DIR` stands in for SSH,
// so the remote script runs with a home that has no lmice-go, one older
// than the probe, and one that has it.
func TestSpaceAsksTheDevicesLmiceGoWhereItCanAndTheShellProbeElsewhere(t *testing.T) {
	dir := home(t)
	write(t, filepath.Join(dir, "Documents/app/package.json"), 2)
	write(t, filepath.Join(dir, "Documents/app/node_modules/x"), 10)
	bin := filepath.Join(dir, ".local/bin")
	mkdir(t, bin)
	box := Machine{ID: "box", Kind: "device", SSH: []string{"env", "HOME=" + dir, "PATH=/usr/bin:/bin", "LMICE_SPACE_NO_BROWSER_COPIES=1"}}
	// The device is this machine: on WSL its Windows part would walk the
	// real Windows profile for up to wslSpaceSeconds, three times.
	was := spaceWSLWindows
	spaceWSLWindows = func() string { return "" }
	t.Cleanup(func() { spaceWSLWindows = was })
	shellAnswer := func() {
		t.Helper()
		answer, status, _ := spaceAnswer(box, "here", true)
		if status != "" || !strings.Contains(answer, "entry=node|") || !strings.Contains(answer, "\nhome=") {
			t.Fatalf("the shell probe did not answer: %q %s", answer, status)
		}
	}
	shellAnswer()
	fake := filepath.Join(bin, "lmice-go")
	older := "#!/bin/sh\necho '{\"error\": {\"code\": \"usage\", \"exit\": 2, \"message\": \"usage: lmice-go probe health\"}}'\nexit 2\n"
	if err := os.WriteFile(fake, []byte(older), 0o700); err != nil {
		t.Fatal(err)
	}
	shellAnswer()
	answer, _ := json.Marshal(parseSpace("", "entry=cargo|2048|0|Documents/x/target\ndisk=91|100|9\nhome=60|Documents\n", 14, 1))
	current := "#!/bin/sh\n[ \"$*\" = 'probe space --disk -o json' ] || exit 9\ncat <<'EOF'\n" + string(answer) + "\nEOF\n"
	if err := os.WriteFile(fake, []byte(current), 0o700); err != nil {
		t.Fatal(err)
	}
	r := readSpace(box, "here", true, 14)
	if r.Device != "box" || r.Status != "full" || len(r.Entries) != 1 || !r.Entries[0].Stale || r.Entries[0].AgeDays < 20000 || r.Disk.UsedKiB != 91 || r.Home[0].Path != "Documents" {
		t.Fatalf("the Go probe's answer: %+v", r)
	}
}

func TestTheSpaceProbesOnlyRead(t *testing.T) {
	// rm as a word: find's -perm -u+x (old program copies) is no removal.
	rm := regexp.MustCompile(`\brm -`)
	for name, script := range map[string]string{"shell": spaceShellScript(true), "remote": spaceRemoteScript(true)} {
		if rm.MatchString(script) {
			t.Errorf("the %s probe contains rm", name)
		}
		for _, word := range []string{"rmdir", "unlink", "kill ", "tee ", "> /", "mv ", "truncate", "cache clean", "cache prune", "store prune", "cache purge"} {
			if strings.Contains(script, word) {
				t.Errorf("the %s probe contains %q", name, word)
			}
		}
	}
	// The words would be seen: clean's own script has them.
	if !strings.Contains(mustClean(t), "rm -rf -- ") || !strings.Contains(mustClean(t), "cache clean") {
		t.Fatal("the check would not see a removal")
	}
	for _, script := range []string{spaceRemoteScript(false), spaceRemoteScript(true), mustClean(t)} {
		cmd := exec.Command("sh", "-n")
		cmd.Stdin = strings.NewReader(shellBlock(script))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sh -n: %v %s", err, out)
		}
	}
}

// A cache whose tool cannot run on the device is a failure with its why,
// not a quiet "could not remove" (the sweep's VM: npm a shim to a missing
// node, exit 127; the clean logged success with exit 0).
func TestCleanSaysWhyACachesToolFailed(t *testing.T) {
	needsPOSIXShell(t)
	home := t.TempDir()
	setTestHome(t, home)
	if err := os.MkdirAll(filepath.Join(home, ".npm", "_cacache", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(home, "bin")
	os.MkdirAll(bin, 0o755)
	if err := os.WriteFile(filepath.Join(bin, "npm"), []byte("#!/bin/sh\necho 'node: not found' >&2\nexit 127\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	r := CleanReport{Device: "here", Planned: []SpaceEntry{{Path: ".npm/_cacache", Kind: "npm"}}}
	if err := removeOn(Machine{ID: "here"}, "here", &r, 0); err != nil {
		t.Fatal(err)
	}
	if len(r.Failed) != 1 || r.Failed[0] != ".npm/_cacache" || r.FailedWhy[".npm/_cacache"] != "npm cannot run here (exit 127)" {
		t.Fatalf("failed %v why %v", r.Failed, r.FailedWhy)
	}
	if text := textClean(r, nil); !strings.Contains(text, "could not remove: .npm/_cacache (npm cannot run here (exit 127))") {
		t.Fatalf("%s", text)
	}
}

// Over SSH the shell is not a login shell: a tool in the account's own
// folders (go in ~/.local/bin) is not on PATH, and clean finds it there. A
// store whose tool is gone everywhere (pnpm uninstalled) goes as a folder,
// as Brave's cache does; one through a link stays.
func TestCleanFindsAUsersToolAndRemovesAnOrphanedStore(t *testing.T) {
	needsPOSIXShell(t)
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("PATH", "/usr/bin:/bin")
	if _, err := exec.LookPath("pnpm"); err == nil {
		t.Skip("pnpm is installed system-wide here")
	}
	for _, p := range []string{"/usr/local/bin/pnpm", "/opt/homebrew/bin/pnpm"} {
		if exists(p) {
			t.Skip("pnpm is installed system-wide here")
		}
	}
	gobuild := filepath.Join(home, ".cache", "go-build", "ab")
	store := filepath.Join(home, ".local", "share", "pnpm", "store", "v3", "files")
	mkdir(t, gobuild)
	mkdir(t, store)
	os.WriteFile(filepath.Join(gobuild, "x"), make([]byte, 8192), 0o644)
	os.WriteFile(filepath.Join(store, "y"), make([]byte, 8192), 0o644)
	bin := filepath.Join(home, ".local", "bin")
	mkdir(t, bin)
	fakeGo := "#!/bin/sh\n[ \"$*\" = 'clean -cache' ] || exit 9\nrm -rf \"$HOME/.cache/go-build/ab\"\ntouch \"$HOME/go-ran\"\n"
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(fakeGo), 0o755); err != nil {
		t.Fatal(err)
	}
	r := CleanReport{Device: "here", Planned: []SpaceEntry{{Path: ".cache/go-build", Kind: "go-cache"}, {Path: ".local/share/pnpm/store", Kind: "pnpm-store"}}}
	if err := removeOn(Machine{ID: "here"}, "here", &r, 0); err != nil {
		t.Fatal(err)
	}
	if len(r.Failed) != 0 || len(r.Removed) != 2 {
		t.Fatalf("removed %v failed %v why %v", r.Removed, r.Failed, r.FailedWhy)
	}
	if !exists(filepath.Join(home, "go-ran")) || !exists(filepath.Join(home, ".cache", "go-build")) {
		t.Fatal("go's own clean did not run, or the cache folder went instead")
	}
	if exists(filepath.Join(home, ".local", "share", "pnpm", "store")) || !exists(filepath.Join(home, ".local", "share", "pnpm")) {
		t.Fatal("the orphaned store did not go, or more went with it")
	}
	// A store through a link is never followed.
	elsewhere := filepath.Join(t.TempDir(), "store")
	mkdir(t, filepath.Join(elsewhere, "v3"))
	if err := os.Symlink(elsewhere, filepath.Join(home, ".local", "share", "pnpm", "store")); err != nil {
		t.Fatal(err)
	}
	r = CleanReport{Device: "here", Planned: []SpaceEntry{{Path: ".local/share/pnpm/store", Kind: "pnpm-store"}}}
	if err := removeOn(Machine{ID: "here"}, "here", &r, 0); err != nil {
		t.Fatal(err)
	}
	if len(r.Removed) != 0 || !exists(filepath.Join(elsewhere, "v3")) {
		t.Fatalf("a linked store: removed %v skipped %v failed %v", r.Removed, r.Skipped, r.Failed)
	}
}

func mustClean(t *testing.T) string {
	script, err := cleanScript([]string{"Documents/x/target", ".npm/_cacache"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	return script
}

func TestSpaceOnAnUnreachableMachineSaysWhyWithoutTryingIt(t *testing.T) {
	start := time.Now()
	gone := Machine{ID: "laptop", Kind: "device", SSH: []string{"sleep", "30"}, Offline: "laptop is offline (Tailscale; last seen 2026-10-06)"}
	if r := readSpace(gone, "here", true, 14); r.Status != "offline" || r.Detail != gone.Offline || r.Disk != nil {
		t.Fatalf("%+v", r)
	}
	pc := Machine{ID: "pc", Kind: "device", Windows: true, SSH: []string{"sleep", "30"}, Offline: "pc is offline (Tailscale; last seen 2026-10-06)"}
	if r := readSpace(pc, "here", true, 14); r.Status != "offline" || r.Detail != "pc: "+pc.Offline {
		t.Fatalf("%+v", r)
	}
	// lmice clean has nothing to remove on Windows.
	if r := readSpace(pc, "here", false, 14); r.Status != "not for Windows" || !strings.HasPrefix(r.Detail, "pc is a Windows device (PowerShell over SSH, no Linux side): this lmice command needs Linux.") {
		t.Fatalf("%+v", r)
	}
	if time.Since(start) > time.Second {
		t.Fatal("an offline machine was tried")
	}
	for _, c := range []struct {
		r              ran
		status, detail string
	}{
		{ran{Started: true, Code: 255, Stderr: "ssh: connect to host sparebox port 22: No route to host\n"}, "offline", "ssh: connect to host sparebox port 22: No route to host"},
		{ran{Code: -1, Err: exec.ErrNotFound}, "offline", exec.ErrNotFound.Error()},
		// Any other end is read, as lmice did: an empty answer is an empty report.
		{ran{Started: true, Code: 1, Err: io.EOF}, "", ""},
	} {
		if _, status, detail := spaceDeviceAnswer(c.r); status != c.status || detail != c.detail {
			t.Errorf("%+v: %s %q", c.r, status, detail)
		}
	}
	if answer, status, _ := spaceDeviceAnswer(ran{Started: true, Code: -1, TimedOut: true, Stdout: "entry=node|1|1|Documents/a/node_modules\n"}); status != "" || !strings.HasPrefix(answer, "entry=") {
		t.Fatalf("a partial answer: %q %s", answer, status)
	}
	vps := Machine{ID: "vps", Kind: "server", SSH: []string{"false"}}
	if r := readSpace(vps, "here", true, 14); r.Status != "offline" {
		t.Fatalf("%+v", r)
	}
}

// The JSON is the Rust side's: the same keys in the same order, null for a
// disk not measured, [] for an empty list.
func TestTheSpaceJSONIsWrittenAsBefore(t *testing.T) {
	var out strings.Builder
	cli.WriteJSON(&out, FleetSpaceReport{Schema: fleetSpaceSchema, Devices: []SpaceReport{emptySpace("mac", "offline", "mac is offline", 14)}})
	want := `{
  "schema_version": "linuxmice.space.fleet.v1",
  "devices": [
    {
      "schema_version": "linuxmice.space.v1",
      "device": "mac",
      "status": "offline",
      "detail": "mac is offline",
      "min_age_days": 14,
      "total_kib": 0,
      "reclaimable_kib": 0,
      "entries": [],
      "disk": null,
      "home": []
    }
  ]
}
`
	if out.String() != want {
		t.Fatalf("%s", out.String())
	}
	out.Reset()
	cli.WriteJSON(&out, parseSpace("box", "entry=node|4|5|Documents/a/node_modules\ndisk=1|2|1\nhome=3|Documents\n", 14, 86400*30))
	if !strings.Contains(out.String(), `"entries": [
    {
      "path": "Documents/a/node_modules",
      "kind": "node",
      "kib": 4,
      "last_used_unix_seconds": 5,
      "age_days": 29,
      "stale": true
    }
  ],
  "disk": {
    "used_kib": 1,
    "size_kib": 2,
    "free_kib": 1
  },
  "home": [
    {
      "path": "Documents",
      "kib": 3
    }
  ]`) {
		t.Fatalf("%s", out.String())
	}
	out.Reset()
	plan, _ := planFrom(emptySpace("box", "ok", "", 14), 14, nil)
	cli.WriteJSON(&out, plan)
	if out.String() != "{\n  \"schema_version\": \"linuxmice.clean.v1\",\n  \"device\": \"box\",\n  \"executed\": false,\n  \"min_age_days\": 14,\n  \"planned\": [],\n  \"removed\": [],\n  \"skipped\": [],\n  \"failed\": [],\n  \"freed_kib\": 0\n}\n" {
		t.Fatalf("%s", out.String())
	}
}

func TestTheSpaceTextIsWrittenAsBefore(t *testing.T) {
	var facts strings.Builder
	facts.WriteString("disk=2000000|4000000|2000000\n")
	for i := 0; i < 14; i++ {
		facts.WriteString("home=" + strconv.Itoa(1000*(20-i)) + "|item" + strconv.Itoa(i) + "\n")
	}
	facts.WriteString("entry=cargo|5242880|0|Documents/a/target\nentry=codex|1024|0|.codex/packages/p/releases/1\nentry=node|2048|8640000|Documents/b/node_modules\n")
	text := textSpace(parseSpace("box", facts.String(), 14, 8640000+86400))
	want := `box: ok - 5.0 GB rebuildable in 3 folder(s); 5.0 GB unused for 14+ days
  disk: 1.9 GB of 3.8 GB used, 1.9 GB free
  biggest in the home folder:
    19.5 MB  ~/item0
    18.6 MB  ~/item1
    17.6 MB  ~/item2
    16.6 MB  ~/item3
    15.6 MB  ~/item4
    14.6 MB  ~/item5
    13.7 MB  ~/item6
    12.7 MB  ~/item7
    11.7 MB  ~/item8
    10.7 MB  ~/item9
     9.8 MB  ~/item10
     8.8 MB  ~/item11
    14.6 MB  … 2 smaller
     1.7 GB  outside the home folder (the system, programs, container images)
  rebuildable (part of the above):
     5.0 GB  cargo        old  ~/Documents/a/target
     2.0 MB  node          1d  ~/Documents/b/node_modules  (in use)
     1.0 MB  codex        old  ~/.codex/packages/p/releases/1
  Free 5.0 GB with: lmice clean --device box`
	if text != want {
		t.Fatalf("got\n%s\nwant\n%s", text, want)
	}
	fleet := textFleetSpace(FleetSpaceReport{Devices: []SpaceReport{emptySpace("a", "offline", "a is offline", 14), emptySpace("b", "error", "no", 14)}})
	if fleet != "a: offline - a is offline\n\nb: error - no" {
		t.Fatalf("%q", fleet)
	}
	done := textClean(CleanReport{Device: "sparebox", Executed: true, Planned: []SpaceEntry{{Path: "Documents/a/target"}}, Removed: []string{"Documents/a/target"}, Skipped: []string{"x"}, Failed: []string{"y"}, FreedKiB: 2048}, nil)
	if done != "sparebox: removed 1 folder(s), freed 2.0 MB.\n  skipped (changed since the scan): x\n  could not remove: y" {
		t.Fatalf("%q", done)
	}
}

// A Windows PC low on space shows every drive, the places that grow by
// themselves, the games by store and the biggest programs, biggest first.
func TestAWindowsPCShowsItsDrivesPlacesGamesAndPrograms(t *testing.T) {
	answer := strings.Join([]string{
		"disk=900000000|976000000|76000000",
		"home=40000000|Downloads",
		"drive=C|900000000|976000000|76000000",
		"drive=D|1800000000|1953000000|153000000",
		"place=1953|temp|C:\\Users\\alex\\AppData\\Local\\Temp",
		"place=67108864|virtual-disk|C:\\Users\\alex\\AppData\\Local\\wsl\\{x}\\ext4.vhdx",
		"place=0|recycle-bin|C:\\$Recycle.Bin",
		"game=31457280|Epic|Fortnite|D:\\Epic\\Fortnite",
		"game=37748736|Steam|Counter-Strike 2|D:\\SteamLibrary\\steamapps\\common\\Counter-Strike Global Offensive",
		"game=x|Steam|broken|nowhere",
		"program=1048576|NVIDIA Graphics Driver",
		"program=4194304|Microsoft Visual Studio",
	}, "\r\n")
	r := parseSpace("homepc", answer, 30, 1)
	if len(r.Drives) != 2 || r.Drives[1].Drive != "D" || r.Drives[1].FreeKiB != 153000000 {
		t.Fatalf("drives: %+v", r.Drives)
	}
	if len(r.Places) != 2 || r.Places[0].Kind != "virtual-disk" {
		t.Fatalf("places (an empty one left out, biggest first): %+v", r.Places)
	}
	if len(r.Games) != 2 || r.Games[0].Name != "Counter-Strike 2" || r.Programs[0].Path != "Microsoft Visual Studio" {
		t.Fatalf("games and programs, biggest first: %+v %+v", r.Games, r.Programs)
	}
	text := textSpace(r)
	for _, want := range []string{"D:  ", "places that grow by themselves:", "it shrinks after wsl --shutdown", "games: 2, 66.0 GB:", "Steam  Counter-Strike 2", "biggest programs"} {
		if !strings.Contains(text, want) {
			t.Fatalf("the text lacks %q:\n%s", want, text)
		}
	}
}

// A WSL device's answer carries its Windows' after the mark: both are
// judged, the Windows one as DEVICE/windows with its drives and games; a
// Windows that printed nothing is an error, not an empty disk.
func TestAWSLDeviceShowsTheWindowsItRunsOn(t *testing.T) {
	linux, _ := json.Marshal(parseSpace("", "disk=50|100|50\nhome=10|Documents\n", 14, 1))
	windows := "disk=900000000|976000000|76000000\r\nhome=40000000|Downloads\r\ndrive=C|900000000|976000000|76000000\r\ngame=31457280|Steam|Counter-Strike 2|C:\\Steam\\cs2\r\n"
	r := spaceOf("gamepc-wsl", string(linux)+"\n"+spaceWindowsMark+"\n"+windows, 14, 1)
	if r.Device != "gamepc-wsl" || r.Disk.UsedKiB != 50 || r.windows == nil {
		t.Fatalf("the WSL part: %+v", r)
	}
	w := *r.windows
	if w.Device != "gamepc-wsl/windows" || w.Status != "full" || len(w.Drives) != 1 || w.Games[0].Name != "Counter-Strike 2" || w.Home[0].Path != "Downloads" {
		t.Fatalf("the Windows part: %+v", w)
	}
	if r := spaceOf("box", string(linux)+"\n", 14, 1); r.windows != nil {
		t.Fatalf("a machine without WSL has no Windows part: %+v", r.windows)
	}
	if r := spaceOf("gamepc-wsl", string(linux)+"\n"+spaceWindowsMark+"\n", 14, 1); r.windows == nil || r.windows.Status != "error" {
		t.Fatalf("a Windows that did not answer: %+v", r.windows)
	}
	if !strings.Contains(spaceRemoteScript(true)+wslPowerShell(spaceWindowsMark, spaceWindowsProbe, wslSpaceSeconds), "echo '"+spaceWindowsMark+"'") {
		t.Fatal("the WSL part prints no mark")
	}
}
