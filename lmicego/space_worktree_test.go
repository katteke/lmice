package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Agent worktree checkouts: which ones clean removes and which stay, the
// plan and its words, the refusals, and the removal itself with git
// worktree remove in a temporary home (its branch goes by its own rule: spacebranch.go).

// A checkout goes only merged into main with nothing uncommitted, not
// locked, on a branch and not at work; the build output in it goes with
// it, and every one that stays says why.
func TestFinishedCheckoutsArePlannedAndTheRestSayWhy(t *testing.T) {
	now := uint64(1_800_000_000)
	wt := func(name string, changedAgo uint64, merged bool) AgentWorktree {
		return AgentWorktree{Path: "Documents/repo/.claude/worktrees/" + name, LastChange: now - changedAgo, Merged: merged, Branch: "worktree-" + name, CheckoutKiB: 100}
	}
	done := wt("agent-done", 3600, true)
	busy := wt("agent-busy", 60, true)
	ahead := wt("agent-ahead", 7*3600, false)
	dirty := wt("agent-dirty", 7*3600, false)
	dirty.Changes = true
	locked := wt("agent-locked", 3600, true)
	locked.Locked = true
	detached := wt("agent-detached", 3600, true)
	detached.Branch = ""
	odd := wt("agent-odd", 3600, true)
	odd.Branch = "x;rm"
	entries := []SpaceEntry{
		{Path: done.Path + "/target", Kind: "cargo", KiB: 1000, LastUsed: now - 3600},
		{Path: ahead.Path + "/target", Kind: "cargo", KiB: 10, LastUsed: now - 7*3600},
	}
	space := judgeSpace("box", entries, nil, nil, []AgentWorktree{done, busy, ahead, dirty, locked, detached, odd}, 14, now)
	keep := map[string]string{}
	for _, w := range space.Worktrees {
		keep[filepath.Base(w.Path)] = w.Keep
		if w.Removable != (w.Keep == "") {
			t.Errorf("%+v", w)
		}
	}
	want := map[string]string{
		"agent-done":     "",
		"agent-busy":     "changed in the last 30 minutes, an agent at work",
		"agent-ahead":    "commits not in main",
		"agent-dirty":    "uncommitted or untracked files",
		"agent-locked":   "locked (git worktree unlock)",
		"agent-detached": "no branch checked out",
		"agent-odd":      "no branch checked out",
	}
	for name, why := range want {
		if keep[name] != why {
			t.Errorf("%s: %q, want %q", name, keep[name], why)
		}
	}
	line := worktreeCheckoutsLine(space.Worktrees, "box")
	if !strings.Contains(line, "agent worktree checkouts: 700.0 KB in 7; 1 merged into main with nothing uncommitted (100.0 KB): lmice clean --device box removes them with git worktree remove; 6 stay (") {
		t.Fatalf("%s", line)
	}
	if !strings.Contains(textSpace(space), line) {
		t.Fatal("lmice space does not show the checkouts")
	}

	plan, err := planFrom(space, 14, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Checkouts) != 1 || plan.Checkouts[0].Path != done.Path || plan.Checkouts[0].Branch != "worktree-agent-done" || plan.Checkouts[0].KiB != 1100 ||
		plan.Checkouts[0].Restore != "git -C ~/Documents/repo worktree add .claude/worktrees/agent-done worktree-agent-done" {
		t.Fatalf("%+v", plan.Checkouts)
	}
	// Its build output goes with the checkout, not on its own; the idle
	// unmerged one's build output still goes by the 6-hour rule.
	if len(plan.Planned) != 1 || plan.Planned[0].Path != ahead.Path+"/target" {
		t.Fatalf("%+v", plan.Planned)
	}
	text := textClean(plan, nil)
	for _, want := range []string{
		"would remove 1 agent worktree checkout(s), 1.1 MB with the build output in them, as git worktree remove does",
		"~/Documents/repo/.claude/worktrees/agent-done  (branch worktree-agent-done)",
		"agent worktree checkout stays (locked (git worktree unlock)): ~/Documents/repo/.claude/worktrees/agent-locked",
		"left alone, an agent at work",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in:\n%s", want, text)
		}
	}
	if q := cleanQuestion(plan); !strings.Contains(strings.SplitN(q, "?", 2)[0], "build output (10.0 KB) on box, and 1 finished agent worktree checkout(s)") || !strings.Contains(q, "git worktree add brings one back") {
		t.Fatalf("%s", q)
	}
	// --kind worktree: the checkouts alone; another kind: none of them.
	only, _ := planFrom(space, 14, []string{"worktree"})
	if len(only.Planned) != 0 || len(only.Checkouts) != 1 {
		t.Fatalf("%+v", only)
	}
	if text := textClean(only, []string{"worktree"}); !strings.HasPrefix(text, "box: would remove 1 agent worktree checkout(s)") || !strings.Contains(text, "Run `lmice clean --device box --kind worktree -y` to do it.") {
		t.Fatalf("%s", text)
	}
	if q := cleanQuestion(only); !strings.HasPrefix(q, "Remove 1 finished agent worktree checkout(s)") {
		t.Fatalf("%s", q)
	}
	if cargo, _ := planFrom(space, 14, []string{"cargo"}); len(cargo.Checkouts) != 0 {
		t.Fatalf("%+v", cargo.Checkouts)
	}
	// The change log names each with its branch and the command back.
	plan.RemovedCheckouts = []string{done.Path}
	if got := removedText(plan); !strings.Contains(got, "~/Documents/repo/.claude/worktrees/agent-done (branch worktree-agent-done; back with: git -C ~/Documents/repo worktree add .claude/worktrees/agent-done worktree-agent-done)") {
		t.Fatalf("%s", got)
	}
}

// Only a plain path, home-relative or absolute, and a plain branch name
// reach the device; the device checks the rest (TestCleanRemovesWorktrees
// WhereverTheyLie).
func TestCheckoutRemovalRefusesOddPathsAndBranches(t *testing.T) {
	good := CheckoutPlan{Path: "Documents/repo/.claude/worktrees/agent-1", Branch: "worktree-agent-1"}
	for _, path := range []string{good.Path, "Documents/repo-feature", "/tmp/scratch/repo-wt"} {
		if _, err := cleanScriptWith(nil, []CheckoutPlan{{Path: path, Branch: good.Branch}}, 0); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []CheckoutPlan{
		{Path: "", Branch: "b"},
		{Path: "/", Branch: "b"},
		{Path: "Documents/repo/.claude/worktrees/..", Branch: "b"},
		{Path: "Documents/../.ssh", Branch: "b"},
		{Path: "/tmp/./x", Branch: "b"},
		{Path: "Documents//x", Branch: "b"},
		{Path: "Documents/x/", Branch: "b"},
		{Path: "-rf", Branch: "b"},
		{Path: "Documents/a'b", Branch: "b"},
		{Path: "Documents/a\nb", Branch: "b"},
		{Path: "Documents/repo/.claude/worktrees/a|b", Branch: "b"},
		{Path: good.Path, Branch: "-f"},
		{Path: good.Path, Branch: "a b"},
		{Path: good.Path, Branch: "a'b"},
		{Path: good.Path, Branch: ""},
	} {
		if _, err := cleanScriptWith(nil, []CheckoutPlan{bad}, 0); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

// The probe reads every agent worktree, build output or not, with its
// branch, its checkout's size and its locks; clean removes the finished
// one with git worktree remove, keeps its branch, and git worktree add
// brings it back. What changed since the scan is re-checked and stays.
func TestCleanRemovesAFinishedCheckoutAndKeepsItsBranch(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil || runtime.GOOS != "linux" {
		t.Skip("needs git and the Go probe")
	}
	notWSL(t)
	needsPOSIXShell(t)
	dir := home(t)
	shellEnv(t, dir, true)
	repo := filepath.Join(dir, "Documents/repo")
	git := func(where string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", where, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return string(out)
	}
	mkdir(t, repo)
	git(repo, "init", "-q")
	write(t, filepath.Join(repo, "Cargo.toml"), 10)
	write(t, filepath.Join(repo, "src/main.rs"), 5000)
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("target/\n.env\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(repo, "add", ".")
	git(repo, "commit", "-q", "-m", "first")
	add := func(name string) string {
		git(repo, "worktree", "add", "-q", "-b", "worktree-"+name, ".claude/worktrees/"+name)
		return filepath.Join(repo, ".claude/worktrees", name)
	}
	done, later, untracked, ahead, locked, secret, envLater := add("agent-done"), add("agent-later"), add("agent-untracked"), add("agent-ahead"), add("agent-locked"), add("agent-secret"), add("agent-envlater")
	// A copied settings file git ignores: git worktree remove would take it.
	write(t, filepath.Join(secret, ".env"), 10)
	write(t, filepath.Join(done, "target/debug/x"), 8192)
	write(t, filepath.Join(untracked, "notes/idea.txt"), 10)
	write(t, filepath.Join(ahead, "more.rs"), 10)
	git(ahead, "add", ".")
	git(ahead, "commit", "-q", "-m", "more")
	git(repo, "worktree", "lock", locked)
	old := time.Now().Add(-2 * time.Hour)
	filepath.Walk(dir, func(path string, _ os.FileInfo, _ error) error {
		os.Chtimes(path, old, old)
		return nil
	})
	facts, err := spaceFacts(false, spaceProbeLimit)
	if err != nil {
		t.Fatal(err)
	}
	space := parseSpace("here", strings.Join(facts, "\n"), 14, nowSeconds())
	got := map[string]AgentWorktree{}
	for _, w := range space.Worktrees {
		got[filepath.Base(w.Path)] = w
	}
	if len(got) != 7 || !got["agent-done"].Removable || !got["agent-envlater"].Removable || got["agent-secret"].Keep != "files git ignores that are no build output" || !got["agent-later"].Removable || got["agent-done"].Branch != "worktree-agent-done" ||
		got["agent-untracked"].Keep != "uncommitted or untracked files" || got["agent-ahead"].Keep != "commits not in main" || got["agent-locked"].Keep != "locked (git worktree unlock)" {
		t.Fatalf("%+v", got)
	}
	// The checkout without its build output: the 5000-byte source counts,
	// the 8 KiB target does not.
	if kib := got["agent-done"].CheckoutKiB; kib < 4 || kib >= 40 {
		t.Fatalf("checkout %d KiB", kib)
	}
	plan, err := planFrom(space, 14, nil)
	if err != nil || len(plan.Checkouts) != 3 {
		t.Fatalf("%+v %v", plan, err)
	}
	// One changes between the scan and the removal: the device sees it.
	write(t, filepath.Join(later, "src/new.rs"), 10)
	// Another gets an ignored .env after the scan: the device keeps it too.
	write(t, filepath.Join(envLater, ".env"), 10)
	os.Chtimes(filepath.Join(envLater, ".env"), old, old)
	if err := removeOn(Machine{ID: "here"}, "here", &plan, 0); err != nil {
		t.Fatal(err)
	}
	if len(plan.RemovedCheckouts) != 1 || plan.RemovedCheckouts[0] != "Documents/repo/.claude/worktrees/agent-done" || len(plan.Skipped) != 2 || !strings.Contains(strings.Join(plan.Skipped, " "), "agent-later") || !strings.Contains(strings.Join(plan.Skipped, " "), "agent-envlater") || plan.FreedKiB == 0 {
		t.Fatalf("%+v", plan)
	}
	if exists(done) || !exists(later) || !exists(untracked) || !exists(ahead) || !exists(locked) || !exists(filepath.Join(secret, ".env")) || !exists(filepath.Join(envLater, ".env")) {
		t.Fatal("the wrong checkouts went")
	}
	if !strings.Contains(git(repo, "branch", "--list", "worktree-agent-done"), "worktree-agent-done") {
		t.Fatal("the branch went with the checkout")
	}
	if !strings.Contains(textClean(plan, nil), "~/Documents/repo/.claude/worktrees/agent-done: git -C ~/Documents/repo worktree add .claude/worktrees/agent-done worktree-agent-done") {
		t.Fatalf("%s", textClean(plan, nil))
	}
	// The command it names brings it back.
	git(repo, "worktree", "add", "-q", ".claude/worktrees/agent-done", "worktree-agent-done")
	if !exists(filepath.Join(done, "src/main.rs")) {
		t.Fatal("not back")
	}
}

// Build output, and what cap sync writes again in a Capacitor project,
// counts; a test run's data/ and tmp/ do not. clean.sh's regular
// expression says the same as the Go list, path for path.
func TestOnlyBuildOutputCountsAsRebuildableIgnored(t *testing.T) {
	cases := map[string]bool{
		"target/": true, "web/node_modules/": true, "app/dist/": true, "pkg/__pycache__/": true, "x.pyc": true,
		"android/app/src/main/assets/public/": true, "app/android/app/src/main/assets/capacitor.config.json": true,
		"android/app/src/main/assets/capacitor.plugins.json": true, "android/app/src/main/res/xml/config.xml": true,
		"android/capacitor-cordova-android-plugins/": true, "ios/App/App/capacitor.config.json": true, "ios/App/App/public/": true,
		".env": false, "config/local.toml": false, "notes.txt": false, "targets/": false, `"odd name/.env"`: false,
		"data/": false, "tmp/": false, "android/app/src/main/assets/": false, "android/app/src/main/assets/fonts/": false,
		"myandroid/app/src/main/assets/public/": false, "android/app/src/main/res/xml/other.xml": false, "android/local.properties": false,
	}
	for path, want := range cases {
		if got := rebuildableIgnored(path); got != want {
			t.Errorf("%q: %v, want %v", path, got, want)
		}
	}
	if _, err := exec.LookPath("grep"); err != nil {
		return
	}
	// clean.sh strips quotes and a trailing / before it asks.
	var in []string
	for path := range cases {
		in = append(in, strings.TrimSuffix(strings.Trim(path, `"`), "/"))
	}
	cmd := exec.Command("grep", "-E", rebuildableRegex())
	cmd.Stdin = strings.NewReader(strings.Join(in, "\n") + "\n")
	out, _ := cmd.Output()
	matched := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		matched[line] = true
	}
	for path, want := range cases {
		if matched[strings.TrimSuffix(strings.Trim(path, `"`), "/")] != want {
			t.Errorf("clean.sh's expression on %q: %v, want %v", path, !want, want)
		}
	}
}

// The probe finds every linked worktree of a repository under ~/Documents
// wherever it lies (beside the repository, in a scratch folder outside the
// home folder) and judges each by the same rules: merged, git status empty,
// not locked, no ignored file that is no build output (Capacitor's copies
// and dist/ are build output; a .env and a test run's data/ are not, and
// are named). A worktree of a repository outside ~/Documents stays, and the
// device refuses it even when asked. clean removes the rest with git
// worktree remove, keeps each branch and names the command that brings it
// back.
func TestCleanRemovesWorktreesWhereverTheyLie(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil || runtime.GOOS != "linux" {
		t.Skip("needs git and the Go probe")
	}
	notWSL(t)
	needsPOSIXShell(t)
	dir := home(t)
	shellEnv(t, dir, true)
	scratch := t.TempDir()
	git := func(where string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", where, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return string(out)
	}
	newRepo := func(path string) {
		mkdir(t, path)
		git(path, "init", "-q")
		write(t, filepath.Join(path, "src/main.py"), 100)
		if err := os.WriteFile(filepath.Join(path, ".gitignore"), []byte("dist/\n.env\ndata/\n__pycache__/\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		mkdir(t, filepath.Join(path, "android"))
		if err := os.WriteFile(filepath.Join(path, "android/.gitignore"), []byte("capacitor-cordova-android-plugins\napp/src/main/assets/public\napp/src/main/assets/capacitor.config.json\napp/src/main/res/xml/config.xml\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		git(path, "add", ".")
		git(path, "commit", "-q", "-m", "first")
	}
	repo := filepath.Join(dir, "Documents/repo")
	outside := filepath.Join(dir, "elsewhere/other")
	newRepo(repo)
	newRepo(outside)
	add := func(from, path, branch string) string {
		git(from, "worktree", "add", "-q", "-b", branch, path)
		return path
	}
	beside := add(repo, filepath.Join(dir, "Documents/repo-beside"), "beside")
	far := add(repo, filepath.Join(scratch, "repo-far"), "far")
	app := add(repo, filepath.Join(scratch, "repo-app"), "app")
	untracked := add(repo, filepath.Join(scratch, "repo-untracked"), "untracked")
	locked := add(repo, filepath.Join(scratch, "repo-locked"), "locked")
	secret := add(repo, filepath.Join(dir, "Documents/repo-secret"), "secret")
	tested := add(repo, filepath.Join(scratch, "repo-tested"), "tested")
	ahead := add(repo, filepath.Join(scratch, "repo-ahead"), "ahead")
	// One moved aside into lmice's retired folder is kept there.
	retired := add(repo, filepath.Join(dir, retiredRel, "repo-old"), "old")
	// A worktree of a repository outside ~/Documents, one in an agent
	// worktree folder under ~/Documents and one in the scratch folder.
	stray := add(outside, filepath.Join(dir, "Documents/holder/.claude/worktrees/agent-stray"), "stray")
	add(outside, filepath.Join(scratch, "other-far"), "other-far")

	write(t, filepath.Join(app, "dist/index.html"), 10)
	write(t, filepath.Join(app, "android/app/src/main/assets/public/index.html"), 10)
	write(t, filepath.Join(app, "android/app/src/main/assets/capacitor.config.json"), 10)
	write(t, filepath.Join(app, "android/app/src/main/res/xml/config.xml"), 10)
	write(t, filepath.Join(app, "android/capacitor-cordova-android-plugins/build.gradle"), 10)
	write(t, filepath.Join(app, "src/__pycache__/main.cpython-312.pyc"), 10)
	write(t, filepath.Join(untracked, "notes.txt"), 10)
	git(repo, "worktree", "lock", locked)
	write(t, filepath.Join(secret, ".env"), 10)
	write(t, filepath.Join(tested, "data/run.db"), 10)
	write(t, filepath.Join(ahead, "more.py"), 10)
	git(ahead, "add", ".")
	git(ahead, "commit", "-q", "-m", "more")
	old := time.Now().Add(-2 * time.Hour)
	for _, top := range []string{dir, scratch} {
		filepath.Walk(top, func(path string, _ os.FileInfo, _ error) error {
			os.Chtimes(path, old, old)
			return nil
		})
	}

	facts, err := spaceFacts(false, spaceProbeLimit)
	if err != nil {
		t.Fatal(err)
	}
	space := parseSpace("here", strings.Join(facts, "\n"), 14, nowSeconds())
	got := map[string]AgentWorktree{}
	for _, w := range space.Worktrees {
		got[filepath.Base(w.Path)] = w
	}
	want := map[string]string{
		"repo-beside":    "",
		"repo-far":       "",
		"repo-app":       "",
		"repo-untracked": "uncommitted or untracked files",
		"repo-locked":    "locked (git worktree unlock)",
		"repo-secret":    "files git ignores that are no build output",
		"repo-tested":    "files git ignores that are no build output",
		"repo-ahead":     "commits not in main",
		"agent-stray":    "its repository is not under ~/Documents",
		"repo-old":       "moved aside into ~/.local/share/linuxmice/retired, where it is kept",
	}
	if len(got) != len(want) {
		t.Fatalf("%d worktrees, want %d (other-far is not seen): %+v", len(got), len(want), got)
	}
	for name, why := range want {
		if w := got[name]; w.Keep != why || w.Removable != (why == "") {
			t.Errorf("%s: %+v, want keep %q", name, w, why)
		}
	}
	if got["repo-far"].Path != far || got["repo-beside"].Path != "Documents/repo-beside" || got["repo-far"].Repo != "Documents/repo" || got["agent-stray"].Repo != "elsewhere/other" {
		t.Fatalf("%+v %+v %+v", got["repo-far"], got["repo-beside"], got["agent-stray"])
	}
	if k := got["repo-secret"].KeptFiles; len(k) != 1 || k[0] != ".env" {
		t.Fatalf("%v", k)
	}
	if k := got["repo-tested"].KeptFiles; len(k) != 1 || k[0] != "data/" {
		t.Fatalf("%v", k)
	}
	plan, err := planFrom(space, 14, []string{"worktree"})
	if err != nil || len(plan.Checkouts) != 3 {
		t.Fatalf("%+v %v", plan, err)
	}
	text := textClean(plan, []string{"worktree"})
	for _, line := range []string{
		far + "  (branch far)",
		"agent worktree checkout stays (files git ignores that are no build output): ~/Documents/repo-secret (keeps: .env)",
		"agent worktree checkout stays (files git ignores that are no build output): " + tested + " (keeps: data/)",
	} {
		if !strings.Contains(text, line) {
			t.Errorf("no %q in:\n%s", line, text)
		}
	}
	// The device refuses what the plan never holds: a worktree of a
	// repository outside ~/Documents, a main checkout and one in retired/.
	plan.Checkouts = append(plan.Checkouts, CheckoutPlan{Path: "Documents/holder/.claude/worktrees/agent-stray", Branch: "stray"}, CheckoutPlan{Path: "Documents/repo", Branch: "main"}, CheckoutPlan{Path: retiredRel + "/repo-old", Branch: "old"})
	if err := removeOn(Machine{ID: "here"}, "here", &plan, 0); err != nil {
		t.Fatal(err)
	}
	removed := strings.Join(plan.RemovedCheckouts, " ")
	if len(plan.RemovedCheckouts) != 3 || len(plan.Skipped) != 3 || !strings.Contains(removed, far) || !strings.Contains(removed, app) || !strings.Contains(removed, "Documents/repo-beside") {
		t.Fatalf("%+v", plan)
	}
	if exists(far) || exists(app) || exists(beside) || !exists(stray) || !exists(retired) || !exists(filepath.Join(repo, "src/main.py")) || !exists(filepath.Join(secret, ".env")) || !exists(filepath.Join(tested, "data/run.db")) || !exists(untracked) || !exists(locked) || !exists(ahead) {
		t.Fatal("the wrong checkouts went")
	}
	if !strings.Contains(git(repo, "branch", "--list", "far"), "far") {
		t.Fatal("the branch went with the checkout")
	}
	restore := map[string]string{}
	for _, c := range plan.Checkouts {
		restore[c.Path] = c.Restore
	}
	if r := restore["Documents/repo-beside"]; r != "git -C ~/Documents/repo worktree add ~/Documents/repo-beside beside" {
		t.Fatalf("%s", r)
	}
	if r := restore[far]; r != "git -C ~/Documents/repo worktree add "+far+" far" {
		t.Fatalf("%s", r)
	}
	// The command it names brings it back.
	git(repo, "worktree", "add", "-q", far, "far")
	if !exists(filepath.Join(far, "src/main.py")) {
		t.Fatal("not back")
	}
}
