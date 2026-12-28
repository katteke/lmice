package main

import (
	"encoding/json"
	"io"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The finished agent worktrees and the emergency clean: what
// is picked, what is left alone, the order, the stop point, the refusals,
// and the removal with cargo's own command. Every removal happens in a
// temporary home.

const gib = 1024 * 1024 // KiB

// A finished agent worktree's build output goes at any age; one at work
// never goes, not even with --older-than 0; one not finished keeps the age
// rule.
func TestFinishedAgentWorktreesGiveUpTheirBuildOutput(t *testing.T) {
	now := uint64(1_800_000_000)
	wt := func(name string, changedAgo uint64, merged bool) AgentWorktree {
		return AgentWorktree{Path: "Documents/repo/.claude/worktrees/" + name, LastChange: now - changedAgo, Merged: merged}
	}
	worktrees := []AgentWorktree{
		wt("agent-merged", 3600, true),     // merged an hour ago: finished
		wt("agent-idle", 7*3600, false),    // nothing for 7 hours: finished
		wt("agent-busy", 5*60, true),       // changed 5 minutes ago: at work, even merged
		wt("agent-working", 2*3600, false), // not merged, changed 2 hours ago
	}
	var entries []SpaceEntry
	for _, w := range worktrees {
		// Each built just now: no age rule would take it.
		entries = append(entries, SpaceEntry{Path: w.Path + "/target", Kind: "cargo", KiB: 10, LastUsed: now - 600})
	}
	// An old build in an agent worktree at work is still left alone.
	entries = append(entries, SpaceEntry{Path: worktrees[2].Path + "/archive/target", Kind: "cargo", KiB: 5, LastUsed: now - 30*86400})
	// Outside any worktree, the age rule as before.
	entries = append(entries, SpaceEntry{Path: "Documents/repo/target", Kind: "cargo", KiB: 7, LastUsed: now - 600})
	space := judgeSpace("box", entries, nil, nil, worktrees, 14, now)
	states := map[string]string{}
	for _, w := range space.Worktrees {
		states[w.Path[strings.LastIndexByte(w.Path, '/')+1:]] = w.State
	}
	if states["agent-merged"] != "finished" || states["agent-idle"] != "finished" || states["agent-busy"] != "active" || states["agent-working"] != "working" {
		t.Fatalf("%v", states)
	}
	if space.ReclaimableKiB != 20 {
		t.Fatalf("reclaimable: %d", space.ReclaimableKiB)
	}
	plan, err := planFrom(space, 14, nil)
	if err != nil {
		t.Fatal(err)
	}
	why := map[string]string{}
	for _, e := range plan.Planned {
		why[e.Path] = e.Why
	}
	if len(why) != 2 || why[worktrees[0].Path+"/target"] != "finished agent worktree: merged into main" || why[worktrees[1].Path+"/target"] != "finished agent worktree: unchanged for 6+ hours" {
		t.Fatalf("%v", why)
	}
	text := textClean(plan, nil)
	if !strings.Contains(text, "(cargo, finished agent worktree: merged into main)") || !strings.Contains(text, "left alone, an agent at work (changed ") || !strings.Contains(text, "~/Documents/repo/.claude/worktrees/agent-busy") || !strings.Contains(text, "agent worktree not finished (not merged, changed ") {
		t.Fatalf("%s", text)
	}
	// --older-than 0 takes everything rebuildable but what is at work.
	all, _ := planFrom(space, 0, nil)
	for _, e := range all.Planned {
		if strings.Contains(e.Path, "agent-busy") {
			t.Fatalf("an agent at work lost its build: %+v", all.Planned)
		}
	}
	if len(all.Planned) != 4 {
		t.Fatalf("%+v", all.Planned)
	}
	// With --kind, a finished worktree gives up only that kind.
	if node, _ := planFrom(space, 14, []string{"node"}); len(node.Planned) != 0 {
		t.Fatalf("%+v", node.Planned)
	}
}

// The probe finds an agent worktree only as a linked git worktree, reads its last change (its files, its build output, its git
// index and HEAD, a process in it) and whether its work is in main.
func TestTheProbeReadsAgentWorktrees(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil || runtime.GOOS != "linux" {
		t.Skip("needs git and the Go probe")
	}
	notWSL(t)
	dir := home(t)
	shellEnv(t, dir, true)
	repo := filepath.Join(dir, "Documents/repo")
	gitIn := func(where string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", where, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	mkdir(t, repo)
	gitIn(repo, "init", "-q")
	write(t, filepath.Join(repo, "Cargo.toml"), 10)
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("target/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(repo, "add", ".")
	gitIn(repo, "commit", "-q", "-m", "first")
	worktree := func(name string) string {
		gitIn(repo, "worktree", "add", "-q", "-b", name, ".claude/worktrees/"+name)
		w := filepath.Join(repo, ".claude/worktrees", name)
		write(t, filepath.Join(w, "target/debug/x"), 4096)
		return w
	}
	merged, dirty, ahead := worktree("agent-merged"), worktree("agent-dirty"), worktree("agent-ahead")
	write(t, filepath.Join(dirty, "new.rs"), 10)
	write(t, filepath.Join(ahead, "more.rs"), 10)
	gitIn(ahead, "add", ".")
	gitIn(ahead, "commit", "-q", "-m", "more")
	// A folder there that is not a worktree is not reported; a worktree
	// with no build output is.
	write(t, filepath.Join(repo, ".claude/worktrees/plain/Cargo.toml"), 10)
	write(t, filepath.Join(repo, ".claude/worktrees/plain/target/x"), 10)
	gitIn(repo, "worktree", "add", "-q", "-b", "agent-empty", ".claude/worktrees/agent-empty")
	// Everything eight hours old, the git folder too.
	old := time.Now().Add(-8 * time.Hour)
	filepath.Walk(dir, func(path string, _ os.FileInfo, _ error) error {
		os.Chtimes(path, old, old)
		return nil
	})
	read := func() map[string]AgentWorktree {
		t.Helper()
		facts, err := spaceFacts(false, spaceProbeLimit)
		if err != nil {
			t.Fatal(err)
		}
		r := parseSpace("here", strings.Join(facts, "\n"), 14, nowSeconds())
		got := map[string]AgentWorktree{}
		for _, w := range r.Worktrees {
			got[filepath.Base(w.Path)] = w
		}
		for _, e := range r.Entries {
			if e.Changed == 0 {
				t.Errorf("no newest change read for %s", e.Path)
			}
		}
		return got
	}
	got := read()
	if len(got) != 4 || !got["agent-empty"].Merged || !got["agent-merged"].Merged || got["agent-dirty"].Merged || got["agent-ahead"].Merged {
		t.Fatalf("%+v", got)
	}
	for name, w := range got {
		// Merged, or unchanged for 8 hours: finished either way.
		if w.State != "finished" {
			t.Errorf("%s: %+v", name, w)
		}
		if age := nowSeconds() - w.LastChange; age < 7*3600 {
			t.Errorf("%s changed %d s ago", name, age)
		}
	}
	// Reading did not touch it: git status wrote no index.
	if info, _ := os.Stat(filepath.Join(repo, ".git/worktrees/agent-dirty/index")); time.Since(info.ModTime()) < time.Hour {
		t.Fatal("the probe changed a worktree's index")
	}
	// A change deep in the build output, a source file, or a process
	// working in it makes it active.
	write(t, filepath.Join(merged, "target/debug/deps/y"), 10)
	write(t, filepath.Join(dirty, "src/lib.rs"), 10)
	worker := exec.Command("sleep", "30")
	worker.Dir = ahead
	if err := worker.Start(); err != nil {
		t.Fatal(err)
	}
	defer worker.Process.Kill()
	for name, w := range read() {
		if name == "agent-empty" {
			// Nothing changed in it: still finished.
			if w.State != "finished" {
				t.Errorf("%s: %+v", name, w)
			}
			continue
		}
		if w.State != "active" {
			t.Errorf("%s: %+v, want active", name, w)
		}
	}
}

// A Rust target goes with cargo clean, pinned to that folder; where cargo
// fails, the re-checked folder is removed as before.
func TestARustTargetGoesWithCargoClean(t *testing.T) {
	needsPOSIXShell(t)
	dir := home(t)
	shellEnv(t, dir, true)
	t.Setenv("CARGO_TARGET_DIR", "/somewhere/else")
	for _, p := range []string{"Documents/a", "Documents/b"} {
		write(t, filepath.Join(dir, p, "Cargo.toml"), 10)
		write(t, filepath.Join(dir, p, "target/debug/x"), 4096)
	}
	bin := filepath.Join(dir, ".cargo/bin")
	mkdir(t, bin)
	calls := filepath.Join(dir, "calls")
	// A stand-in for cargo: records its words and environment; it removes
	// the folder it is given for a and fails for b.
	fake := `#!/bin/sh
echo "$* CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-unset} RUSTUP_AUTO_INSTALL=${RUSTUP_AUTO_INSTALL:-}" >> "` + calls + `"
case "$*" in *Documents/a/target) rm -r "$HOME/Documents/a/target" ;; *) exit 101 ;; esac
`
	if err := os.WriteFile(filepath.Join(bin, "cargo"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	text := cleans(t, "Documents/a/target", "Documents/b/target")
	raw, _ := os.ReadFile(calls)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	want := "clean --quiet --offline --manifest-path " + dir + "/Documents/a/Cargo.toml --target-dir " + dir + "/Documents/a/target CARGO_TARGET_DIR=unset RUSTUP_AUTO_INSTALL=0"
	if len(lines) != 2 || lines[0] != want {
		t.Fatalf("%q", lines)
	}
	if !strings.Contains(text, "removed=") || strings.Count(text, "removed=") != 2 || exists(filepath.Join(dir, "Documents/a/target")) || exists(filepath.Join(dir, "Documents/b/target")) || !exists(filepath.Join(dir, "Documents/b/Cargo.toml")) {
		t.Fatalf("%s", text)
	}
	if !strings.Contains(text, "\nfree=") {
		t.Fatalf("no free space at the end: %s", text)
	}
}

// fakeDF puts a df first on PATH that counts the free space up by step KiB
// for each of the folders that is gone.
func fakeDF(t *testing.T, size, free, step uint64, folders ...string) {
	t.Helper()
	bin := t.TempDir()
	script := "#!/bin/sh\nn=0\nfor d in " + strings.Join(folders, " ") + "; do [ -e \"$d\" ] || n=$((n+1)); done\n" +
		"echo 'Filesystem 1024-blocks Used Available Capacity Mounted on'\n" +
		"echo \"/dev/x " + uintText(size) + " 1 $((" + uintText(free) + " + " + uintText(step) + " * n)) 50% /\"\n"
	if err := os.WriteFile(filepath.Join(bin, "df"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
}

func uintText(n uint64) string { return strconv.FormatUint(n, 10) }

// The device measures before each folder and stops once enough is free;
// what it did not need stays.
func TestTheDeviceStopsOnceEnoughIsFree(t *testing.T) {
	needsPOSIXShell(t)
	dir := home(t)
	shellEnv(t, dir, true)
	var paths, folders []string
	for _, p := range []string{"a", "b", "c"} {
		write(t, filepath.Join(dir, "Documents", p, "package.json"), 2)
		write(t, filepath.Join(dir, "Documents", p, "node_modules/x"), 10)
		paths = append(paths, "Documents/"+p+"/node_modules")
		folders = append(folders, filepath.Join(dir, "Documents", p, "node_modules"))
	}
	fakeDF(t, 100000, 100, 1000, folders...)
	script, err := cleanScript(paths, 1500)
	if err != nil {
		t.Fatal(err)
	}
	r := runOn(Machine{ID: "here"}, "here", []string{"sh", "-s"}, shellBlock(script), spaceTimeout)
	if !strings.Contains(r.Stdout, "removed=") || strings.Count(r.Stdout, "removed=") != 2 || !strings.Contains(r.Stdout, "enough=Documents/c/node_modules\n") || !strings.Contains(r.Stdout, "free=2100\n") || !exists(folders[2]) || exists(folders[1]) {
		t.Fatalf("%s %s", r.Stdout, r.Stderr)
	}
}

// What an emergency clean picks: oldest change first, until the target is
// reached; never what changed in the last 30 minutes or lies in an agent
// worktree at work; a target nested parts and all.
func TestAnEmergencyCleansOldestFirstUntilTheTarget(t *testing.T) {
	now := uint64(1_800_000_000)
	hours := func(h uint64) uint64 { return now - h*3600 }
	busy := AgentWorktree{Path: "Documents/r/.claude/worktrees/agent-busy", LastChange: now - 60, State: "active"}
	space := emptySpace("box", "ok", "", 14)
	space.Worktrees = []AgentWorktree{busy}
	space.Entries = []SpaceEntry{
		{Path: "Documents/a/target", Kind: "cargo", KiB: 15 * gib, LastUsed: hours(12), Changed: hours(10)},
		{Path: ".cache/go-build", Kind: "go-cache", KiB: 8 * gib, LastUsed: hours(50), Changed: hours(48)},
		// The newest change inside is what counts, not the folder's own.
		{Path: "Documents/c/node_modules", Kind: "node", KiB: 5 * gib, LastUsed: hours(20), Changed: hours(1)},
		// Changed ten minutes ago, deep inside: left alone.
		{Path: "Documents/d/target", Kind: "cargo", KiB: 9 * gib, LastUsed: hours(30), Changed: now - 600},
		// Old, but in an agent worktree at work.
		{Path: busy.Path + "/target", Kind: "cargo", KiB: 20 * gib, LastUsed: hours(30), Changed: hours(30)},
		// An incremental session a running rustc marks as used now: it
		// goes with its old target, and is not reported as left alone.
		{Path: "Documents/a/target/debug/incremental/a-1", Kind: "cargo-inc", KiB: 1 * gib, LastUsed: now, Changed: hours(11)},
	}
	// 200 GB: the target is 15% (30 GB), 10 GB free, so 20 GB is needed.
	plan := emergencyPlan(space, DiskUse{SizeKiB: 200 * gib, FreeKiB: 10 * gib, UsedKiB: 190 * gib}, now)
	var got []string
	for _, e := range plan.Planned {
		got = append(got, e.Path+" "+uintText(e.KiB/gib))
	}
	if strings.Join(got, ", ") != ".cache/go-build 8, Documents/a/target 16" {
		t.Fatalf("%v", got)
	}
	if plan.Emergency.TargetKiB != 30*gib || strings.Join(plan.Emergency.LeftAlone, ", ") != "Documents/d/target, "+busy.Path+"/target" {
		t.Fatalf("%+v", plan.Emergency)
	}
	if plan.Planned[0].Why != "last changed 2 day(s) ago; go clean -cache, safe while Go builds run" || plan.Planned[1].Why != "last changed 10 h ago" {
		t.Fatalf("%+v", plan.Planned)
	}
	text := textClean(plan, nil)
	if !strings.HasPrefix(text, "box: 10.0 GB free of 200.0 GB, under the 30.0 GB an emergency clean works back to (the larger of 20 GB and 15%): would clear 2 folder(s) of rebuildable build output, 24.0 GB, Go's build cache first, then oldest first, to reach 30.0 GB free; 2 folder(s) left alone (changed in the last 30 minutes, or an agent at work). Run `lmice clean --emergency --device box -y` to do it.\n     8.0 GB  ~/.cache/go-build  (go-cache, last changed 2 day(s) ago; go clean -cache, safe while Go builds run)\n") {
		t.Fatalf("%s", text)
	}
	// Not enough to reach it: everything that may go goes.
	if all := emergencyPlan(space, DiskUse{SizeKiB: 200 * gib, FreeKiB: 1 * gib}, now); len(all.Planned) != 3 {
		t.Fatalf("%+v", all.Planned)
	}
	// A small disk works back to 20 GB, not 15%.
	if small := emergencyPlan(space, DiskUse{SizeKiB: 60 * gib, FreeKiB: 19 * gib}, now); small.Emergency.TargetKiB != 20*gib || len(small.Planned) != 1 || small.Planned[0].Path != ".cache/go-build" {
		t.Fatalf("%+v", small)
	}
	// Enough free already: nothing.
	enough := emergencyPlan(space, DiskUse{SizeKiB: 200 * gib, FreeKiB: 31 * gib}, now)
	if len(enough.Planned) != 0 || emergencySummary(enough) != "31.0 GB free of 200.0 GB, above the 30.0 GB an emergency clean works back to: nothing to clear" {
		t.Fatalf("%+v %s", enough, emergencySummary(enough))
	}
	// The shell probe reads no newest change: then a target is as recent as
	// what lies in it.
	shell := emptySpace("mac", "ok", "", 14)
	shell.Entries = []SpaceEntry{
		{Path: "Documents/a/target", Kind: "cargo", KiB: 15 * gib, LastUsed: hours(12)},
		{Path: "Documents/a/target/debug/incremental/a-1", Kind: "cargo-inc", KiB: gib, LastUsed: now - 60},
	}
	if p := emergencyPlan(shell, DiskUse{SizeKiB: 200 * gib, FreeKiB: gib}, now); len(p.Planned) != 0 || strings.Join(p.Emergency.LeftAlone, ",") != "Documents/a/target" {
		t.Fatalf("%+v", p)
	}
}

// Go's build cache goes first in an emergency, however recently a build
// wrote to it, and through go's own command as the account that owns it;
// the Go module cache goes only when everything else still leaves the disk
// short, last, and then the plan says tool releases need go mod download.
// The plan's text is compared whole.
func TestAnEmergencyTakesGosBuildCacheFirstAndItsModulesLast(t *testing.T) {
	now := uint64(1_800_000_000)
	hours := func(h uint64) uint64 { return now - h*3600 }
	space := emptySpace("box", "ok", "", 14)
	space.Entries = []SpaceEntry{
		{Path: "Documents/a/target", Kind: "cargo", KiB: 3 * gib, LastUsed: hours(30), Changed: hours(30)},
		// A build wrote to it a minute ago and works in it now.
		{Path: ".cache/go-build", Kind: "go-cache", KiB: 41 * gib, LastUsed: now, Changed: now - 60},
		{Path: "go/pkg/mod", Kind: "go-mod", KiB: 6 * gib, LastUsed: hours(40), Changed: hours(40)},
		{Path: "Documents/b/node_modules", Kind: "node", KiB: 1 * gib, LastUsed: hours(20), Changed: hours(20)},
	}
	// 250 GB, 10 GB free: the target is 37.5 GB, 27.5 GB short; Go's build
	// cache alone covers it.
	plan := emergencyPlan(space, DiskUse{SizeKiB: 250 * gib, FreeKiB: 10 * gib}, now)
	want := "box: 10.0 GB free of 250.0 GB, under the 37.5 GB an emergency clean works back to (the larger of 20 GB and 15%): would clear 1 folder(s) of rebuildable build output, 41.0 GB, Go's build cache first, then oldest first, to reach 37.5 GB free. Run `lmice clean --emergency --device box -y` to do it.\n" +
		"    41.0 GB  ~/.cache/go-build  (go-cache, in use; go clean -cache, safe while Go builds run)"
	if got := textClean(plan, nil); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	// Without it, everything else goes before the module cache; still
	// short, the module cache goes last, and the plan says what then.
	space.Entries[1].KiB = 2 * gib
	plan = emergencyPlan(space, DiskUse{SizeKiB: 250 * gib, FreeKiB: 10 * gib}, now)
	want = "box: 10.0 GB free of 250.0 GB, under the 37.5 GB an emergency clean works back to (the larger of 20 GB and 15%): would clear 4 folder(s) of rebuildable build output, 12.0 GB, Go's build cache first, then oldest first, to reach 37.5 GB free; the Go module cache too, as a " + goModLast + ". Run `lmice clean --emergency --device box -y` to do it.\n" +
		"     2.0 GB  ~/.cache/go-build  (go-cache, in use; go clean -cache, safe while Go builds run)\n" +
		"     3.0 GB  ~/Documents/a/target  (cargo, last changed 30 h ago)\n" +
		"     1.0 GB  ~/Documents/b/node_modules  (node, last changed 20 h ago)\n" +
		"     6.0 GB  ~/go/pkg/mod  (go-mod, last changed 40 h ago; " + goModLast + ")"
	if got := textClean(plan, nil); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	// Short by less than the rest frees: the module cache stays.
	plan = emergencyPlan(space, DiskUse{SizeKiB: 250 * gib, FreeKiB: 33 * gib}, now)
	for _, e := range plan.Planned {
		if e.Kind == "go-mod" {
			t.Fatalf("the module cache went though the rest was enough: %+v", plan.Planned)
		}
	}
	if len(plan.Planned) != 2 || strings.Contains(plan.Emergency.Summary, "module cache") {
		t.Fatalf("%+v %s", plan.Planned, plan.Emergency.Summary)
	}

	// The removal: go clean -cache by the account that runs clean.sh (the
	// cache's owner), on the go found on the tool path.
	needsPOSIXShell(t)
	dir := home(t)
	shellEnv(t, dir, true)
	write(t, filepath.Join(dir, ".cache/go-build/ab/x"), 8192)
	bin := filepath.Join(dir, ".local/bin")
	mkdir(t, bin)
	calls := filepath.Join(dir, "calls")
	fake := "#!/bin/sh\necho \"$* uid=$(id -u)\" >> '" + calls + "'\n[ \"$*\" = 'clean -cache' ] && rm -rf \"$HOME/.cache/go-build/ab\"\n"
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	r := CleanReport{Device: "here", Planned: []SpaceEntry{{Path: ".cache/go-build", Kind: "go-cache"}}}
	if err := removeOn(Machine{ID: "here"}, "here", &r, 0); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(calls)
	if got := strings.TrimSpace(string(raw)); got != "clean -cache uid="+strconv.Itoa(os.Getuid()) || len(r.Removed) != 1 || exists(filepath.Join(dir, ".cache/go-build/ab")) {
		t.Fatalf("go was run as %q; removed %v failed %v", got, r.Removed, r.Failed)
	}
}

func TestCleanRefusesEmergencyWordsItCannotRead(t *testing.T) {
	for _, args := range [][]string{
		{"clean", "--auto"},
		{"clean", "--auto", "-y"},
		{"clean", "--emergency", "--kind", "cargo"},
		{"clean", "--emergency", "--older-than", "3"},
		{"clean", "--emergency", "--fleet"},
		{"clean", "--emergency", "-d", "a", "-d", "b"},
		{"clean", "--emergency", "now"},
	} {
		if code := cli.ExitCode(run(args, io.Discard)); code != 2 {
			t.Errorf("%v exits %d, want 2", args, code)
		}
	}
	if f, err := cleanArgs([]string{"--emergency", "--auto"}); err != nil || !f.emergency || !f.auto {
		t.Fatalf("%+v %v", f, err)
	}
}

// attention.toml's emergency_clean: on unless it says false, top level only.
func TestTheEmergencyCleanSetting(t *testing.T) {
	for text, want := range map[string]bool{
		"":                                      true,
		"notify = \"https://x\"\n":              true,
		"emergency_clean = false\n":             false,
		"emergency_clean = false # no\n":        false,
		"emergency_clean = true\n":              true,
		"emergency_clean = nope\n":              true,
		"[[server]]\nemergency_clean = false\n": true,
	} {
		if got := emergencyCleanOn(text); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
}

// --auto end to end in a temporary home with a df that reports a critical
// disk: it clears oldest first until the target, keeps the outcome, says it
// in one line, and within the hour answers with that outcome instead of
// running again; off in attention.toml it does nothing; a disk that is not
// critical is left alone and does not count as a run.
func TestAutoCleansACriticalDiskAgainAfterABurstAndWaitsWhenNothingIsLeft(t *testing.T) {
	needsPOSIXShell(t)
	dir := home(t)
	shellEnv(t, dir, true)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(dir, "audit.jsonl"))
	var folders []string
	for i, p := range []string{"old", "older", "fresh"} {
		write(t, filepath.Join(dir, "Documents", p, "package.json"), 2)
		write(t, filepath.Join(dir, "Documents", p, "node_modules/x/index.js"), 10)
		folders = append(folders, filepath.Join(dir, "Documents", p, "node_modules"))
		if p != "fresh" {
			filepath.Walk(folders[i], func(path string, _ os.FileInfo, _ error) error {
				setOld(t, path, 3+i)
				return nil
			})
		}
	}
	// 100 GB, 1 GB free: critical; the target is 20 GB; each folder gone
	// frees 12 GB as far as this df is concerned.
	fakeDF(t, 100*gib, gib, 12*gib, folders...)
	here := Machine{ID: "here"}
	var out strings.Builder
	at := time.Now()
	approved, err := emergencyMachine(cli.Options{Yes: true, JSON: true}, &out, here, "here", true, "", at)
	var r CleanReport
	if err != nil || json.Unmarshal([]byte(out.String()), &r) != nil {
		t.Fatalf("%v %s", err, out.String())
	}
	// Oldest first: "older" (5 days), then "old" (4 days); "fresh" is left
	// alone and was never needed.
	if strings.Join(r.Removed, ",") != "Documents/older/node_modules,Documents/old/node_modules" || exists(folders[0]) || !exists(folders[2]) || r.Emergency.FreeAfterKiB != 25*gib {
		t.Fatalf("%+v", r)
	}
	if !strings.HasPrefix(r.Emergency.Summary, "cleared 2 folder(s) of rebuildable build output on its own, freed ") || !strings.Contains(r.Emergency.Summary, "; 25.0 GB free now; 1 folder(s) left alone (changed in the last 30 minutes, or an agent at work)") {
		t.Fatalf("%s", r.Emergency.Summary)
	}
	if !strings.HasPrefix(approved, "Clear 2 folder(s) of rebuildable build output") || !strings.Contains(approved, " Done: cleared 2 folder(s)") || !recordsClean(cli.Options{Yes: true}, cleanFlags{auto: true}, approved) {
		t.Fatalf("%q", approved)
	}
	// The burst comes back 5 minutes later: a run that freed something does
	// not hold the next back, so the disk check clears again.
	third := filepath.Join(dir, "Documents/third/node_modules")
	write(t, filepath.Join(dir, "Documents/third/package.json"), 2)
	write(t, filepath.Join(third, "x"), 10)
	filepath.Walk(filepath.Join(dir, "Documents/third"), func(path string, _ os.FileInfo, _ error) error {
		setOld(t, path, 2)
		return nil
	})
	fakeDF(t, 100*gib, gib, 30*gib, third)
	out.Reset()
	approved, err = emergencyMachine(cli.Options{Yes: true}, &out, here, "here", true, "", at.Add(5*time.Minute))
	if err != nil || !strings.Contains(approved, " Done: cleared 1 folder(s)") || exists(third) {
		t.Fatalf("%v %q %s", err, approved, out.String())
	}
	// Critical again with nothing rebuildable left (fresh stays): it scans,
	// finds nothing, and that run holds the next back for an hour.
	fakeDF(t, 100*gib, gib, 0)
	out.Reset()
	approved, err = emergencyMachine(cli.Options{Yes: true}, &out, here, "here", true, "", at.Add(10*time.Minute))
	if err != nil || approved != "" || !strings.Contains(out.String(), "nothing rebuildable to clear") {
		t.Fatalf("%v %q %s", err, approved, out.String())
	}
	out.Reset()
	approved, err = emergencyMachine(cli.Options{Yes: true}, &out, here, "here", true, "", at.Add(20*time.Minute))
	want := "the emergency clean at " + at.Add(10*time.Minute).Format("15:04") + " freed nothing; the next one waits until " + at.Add(70*time.Minute).Format("15:04")
	if err != nil || approved != "" || !strings.Contains(out.String(), want) || recordsClean(cli.Options{Yes: true}, cleanFlags{auto: true}, approved) {
		t.Fatalf("%v %q %s", err, approved, out.String())
	}
	// An hour later it may run again, unless attention.toml says no.
	mkdir(t, filepath.Join(dir, ".config/linuxmice"))
	os.WriteFile(filepath.Join(dir, ".config/linuxmice/attention.toml"), []byte("emergency_clean = false\n"), 0o644)
	out.Reset()
	if approved, err = emergencyMachine(cli.Options{Yes: true}, &out, here, "here", true, "", at.Add(2*time.Hour)); err != nil || approved != "" || !strings.Contains(out.String(), "attention.toml says emergency_clean = false") {
		t.Fatalf("%v %q %s", err, approved, out.String())
	}
	// A disk that is not critical: nothing, and no stamp.
	os.Remove(filepath.Join(dir, ".config/linuxmice/attention.toml"))
	os.Remove(autoStampPath("here"))
	fakeDF(t, 100*gib, 40*gib, 0)
	out.Reset()
	if approved, err = emergencyMachine(cli.Options{Yes: true}, &out, here, "here", true, "", at.Add(3*time.Hour)); err != nil || approved != "" || !strings.Contains(out.String(), "the home folder's disk is not critical (40.0 GB free of 100.0 GB): nothing cleared") || exists(autoStampPath("here")) {
		t.Fatalf("%v %q %s", err, approved, out.String())
	}
	// By hand (no --auto) a disk under the target is cleared whatever
	// health says, and -n only shows it, with the disk check's state.
	write(t, filepath.Join(third, "x"), 10)
	fakeDF(t, 100*gib, 15*gib, 12*gib, third)
	filepath.Walk(filepath.Join(dir, "Documents/third"), func(path string, _ os.FileInfo, _ error) error {
		setOld(t, path, 2)
		return nil
	})
	out.Reset()
	if approved, err = emergencyMachine(cli.Options{DryRun: true}, &out, here, "here", false, "off", time.Now()); err != nil || approved != "" || !strings.Contains(out.String(), "would clear 1 folder(s)") || !exists(third) || !strings.Contains(out.String(), "disk check every 5 minutes: off (lmice clean schedule on -d here -y") {
		t.Fatalf("%v %q %s", err, approved, out.String())
	}
}

// A run that freed something never holds the next back; one that freed
// nothing (or never finished) does, for an hour; a stamp from the future
// (a clock set back) does not hold anything.
func TestOnlyARunThatFreedNothingWaitsAnHour(t *testing.T) {
	now := time.Date(2026, 11, 8, 12, 0, 0, 0, time.Local)
	for _, c := range []struct {
		last autoStamp
		wait bool
	}{
		{autoStamp{At: now.Add(-5 * time.Minute).Unix(), Summary: "cleared 3", FreedKiB: 30 << 20}, false},
		{autoStamp{At: now.Add(-5 * time.Minute).Unix(), Summary: "nothing rebuildable to clear"}, true},
		{autoStamp{At: now.Add(-5 * time.Minute).Unix(), Summary: "started, not finished"}, true},
		{autoStamp{At: now.Add(-61 * time.Minute).Unix(), Summary: "nothing rebuildable to clear"}, false},
		{autoStamp{At: now.Add(2 * time.Hour).Unix(), Summary: "nothing"}, false},
	} {
		if got := waitAfter(c.last, now) != ""; got != c.wait {
			t.Errorf("%+v: waits %v", c.last, got)
		}
	}
}
