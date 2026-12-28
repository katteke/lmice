package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Local git branches (kind branch): which ones clean removes with git
// branch -d and which stay, the branches left behind it lists, and the
// removal itself, in a temporary home with its own repositories.

// gitDated runs git in where with its commits dated at (0: now).
func gitDated(t *testing.T, where string, at int64, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", where, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Env = os.Environ()
	if at != 0 {
		date := fmt.Sprintf("@%d +0000", at)
		cmd.Env = append(cmd.Env, "GIT_AUTHOR_DATE="+date, "GIT_COMMITTER_DATE="+date)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestCleanRemovesMergedOldBranchesAndListsLeftOnes(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil || runtime.GOOS != "linux" {
		t.Skip("needs git and the Go probe")
	}
	notWSL(t)
	needsPOSIXShell(t)
	dir := home(t)
	shellEnv(t, dir, true)
	now := time.Now().Unix()
	day := int64(86400)
	repo := filepath.Join(dir, "Documents/repo")
	mkdir(t, repo)
	gitDated(t, repo, 0, "init", "-q", "-b", "main")
	write(t, filepath.Join(repo, "src/main.rs"), 100)
	gitDated(t, repo, 0, "add", ".")
	gitDated(t, repo, now-3*day, "commit", "-q", "-m", "first")
	first := gitDated(t, repo, 0, "rev-parse", "HEAD")
	gitDated(t, repo, 0, "branch", "old-merged")
	// Not merged: one commit main lacks, 20 days old and one of today.
	leftover := gitDated(t, repo, now-20*day, "commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", "left")
	gitDated(t, repo, 0, "branch", "unmerged-old", leftover)
	young := gitDated(t, repo, 0, "commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", "young")
	gitDated(t, repo, 0, "branch", "unmerged-new", young)
	// A finished agent worktree (its checkout goes, then its branch) and
	// one that stays (an untracked file), both merged.
	gitDated(t, repo, 0, "worktree", "add", "-q", "-b", "worktree-agent-done", ".claude/worktrees/agent-done")
	gitDated(t, repo, 0, "worktree", "add", "-q", "-b", "in-worktree", ".claude/worktrees/agent-busy")
	write(t, filepath.Join(repo, ".claude/worktrees/agent-busy/notes.txt"), 10)
	// main moves on today: a branch at its tip is merged but fresh.
	gitDated(t, repo, 0, "commit", "-q", "--allow-empty", "-m", "today")
	gitDated(t, repo, 0, "branch", "fresh-merged")
	// Any repository counts: one whose default branch is master.
	other := filepath.Join(dir, "Documents/group/other")
	mkdir(t, other)
	gitDated(t, other, 0, "init", "-q", "-b", "master")
	write(t, filepath.Join(other, "README"), 10)
	gitDated(t, other, 0, "add", ".")
	gitDated(t, other, now-2*day, "commit", "-q", "-m", "first")
	gitDated(t, other, 0, "branch", "done-there")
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
	got := map[string]GitBranch{}
	for _, b := range space.Branches {
		got[b.Repo+" "+b.Name] = b
	}
	keep := func(name, why string) {
		t.Helper()
		if b, ok := got["Documents/repo "+name]; !ok || b.Removable || b.Keep != why {
			t.Fatalf("%s: %+v", name, b)
		}
	}
	if _, listed := got["Documents/repo main"]; listed || len(got) != 7 {
		t.Fatalf("the default branch is never listed: %+v", got)
	}
	if b := got["Documents/repo old-merged"]; !b.Removable || b.Tip != first || b.AgeDays != 3 {
		t.Fatalf("%+v", b)
	}
	if b := got["Documents/group/other done-there"]; !b.Removable {
		t.Fatalf("%+v", b)
	}
	if b := got["Documents/repo worktree-agent-done"]; !b.Removable || !b.Worktree || b.WorktreePath != "Documents/repo/.claude/worktrees/agent-done" {
		t.Fatalf("%+v", b)
	}
	keep("fresh-merged", "its tip is less than a day old")
	keep("in-worktree", "checked out in a worktree that stays")
	keep("unmerged-new", "commits not in main")
	keep("unmerged-old", "commits not in main")
	if b := got["Documents/repo unmerged-old"]; !b.Leftover || b.Ahead != 1 || b.AgeDays != 20 || got["Documents/repo unmerged-new"].Leftover {
		t.Fatalf("%+v", got)
	}
	if text := textSpace(space); !strings.Contains(text, "Documents/repo: unmerged-old  (20 days, 1 commit(s) ahead)") || !strings.Contains(text, "3 merged into main") {
		t.Fatalf("%s", text)
	}
	// Each kind alone: worktree keeps every branch, branch keeps the one
	// whose worktree's checkout stays.
	if plan, _ := planFrom(space, 14, []string{"worktree"}); len(plan.Branches) != 0 || len(plan.Checkouts) != 1 {
		t.Fatalf("%+v", plan)
	}
	if plan, _ := planFrom(space, 14, []string{"branch"}); len(plan.Branches) != 2 || len(plan.Checkouts) != 0 || len(plan.LeftoverBranches) != 1 {
		t.Fatalf("%+v", plan)
	}
	plan, err := planFrom(space, 14, nil)
	if err != nil || len(plan.Branches) != 3 || len(plan.LeftoverBranches) != 1 {
		t.Fatalf("%+v %v", plan, err)
	}
	text := textClean(plan, nil)
	if !strings.Contains(text, "would remove 3 merged branch(es) with git branch -d") || !strings.Contains(text, "~/Documents/repo: unmerged-old  (20 days, 1 commit(s) ahead)") {
		t.Fatalf("%s", text)
	}
	if q := cleanQuestion(plan); !strings.Contains(q, "3 merged branch(es) with git branch -d") || !strings.Contains(q, "git branch NAME HASH") {
		t.Fatal(q)
	}
	raw, _ := json.Marshal(plan)
	if !strings.Contains(string(raw), `"leftover_branches":[{"repo":"Documents/repo","name":"unmerged-old"`) {
		t.Fatalf("%s", raw)
	}

	if err := removeOn(Machine{ID: "here"}, "here", &plan, 0); err != nil {
		t.Fatal(err)
	}
	if len(plan.RemovedBranches) != 3 || len(plan.RemovedCheckouts) != 1 || len(plan.Failed) != 0 {
		t.Fatalf("%+v", plan)
	}
	left := gitDated(t, repo, 0, "branch", "--format=%(refname:short)")
	if left != "fresh-merged\nin-worktree\nmain\nunmerged-new\nunmerged-old" {
		t.Fatalf("branches left: %q", left)
	}
	if gitDated(t, other, 0, "branch", "--format=%(refname:short)") != "master" {
		t.Fatal("the merged branch of the other repository stayed")
	}
	log := removedText(plan)
	restore := "git -C ~/Documents/repo branch old-merged " + first
	if !strings.Contains(log, "old-merged in ~/Documents/repo at "+first+" (back with: "+restore+")") {
		t.Fatal(log)
	}
	// The command it names brings it back.
	gitDated(t, repo, 0, "branch", "old-merged", first)
}

// The device re-checks each branch: one that moved since the scan, or is
// checked out by then, stays.
func TestBranchRemovalRechecksOnTheDevice(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil || runtime.GOOS != "linux" {
		t.Skip("needs git and the Go probe")
	}
	notWSL(t)
	needsPOSIXShell(t)
	dir := home(t)
	shellEnv(t, dir, true)
	now := time.Now().Unix()
	repo := filepath.Join(dir, "Documents/repo")
	mkdir(t, repo)
	gitDated(t, repo, 0, "init", "-q", "-b", "main")
	gitDated(t, repo, now-5*86400, "commit", "-q", "--allow-empty", "-m", "first")
	gitDated(t, repo, 0, "branch", "moved")
	gitDated(t, repo, 0, "branch", "taken")
	facts, err := spaceFacts(false, spaceProbeLimit)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := planFrom(parseSpace("here", strings.Join(facts, "\n"), 14, nowSeconds()), 14, []string{"branch"})
	if err != nil || len(plan.Branches) != 2 {
		t.Fatalf("%+v %v", plan, err)
	}
	moved := gitDated(t, repo, now-4*86400, "commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", "more")
	gitDated(t, repo, 0, "update-ref", "refs/heads/moved", moved)
	gitDated(t, repo, 0, "worktree", "add", "-q", filepath.Join(dir, "elsewhere"), "taken")
	if err := removeOn(Machine{ID: "here"}, "here", &plan, 0); err != nil {
		t.Fatal(err)
	}
	if len(plan.RemovedBranches) != 0 || len(plan.Skipped) != 2 {
		t.Fatalf("%+v", plan)
	}
	// A branch name or repository clean does not pass on is refused before
	// anything runs.
	for _, bad := range []BranchPlan{{Repo: "Documents/r", Name: "-D", Tip: strings.Repeat("a", 40)}, {Repo: "../r", Name: "x", Tip: strings.Repeat("a", 40)}, {Repo: "Documents/r", Name: "x", Tip: "HEAD"}, {Repo: ".ssh", Name: "x", Tip: strings.Repeat("a", 40)}} {
		if _, err := branchScript([]BranchPlan{bad}); err == nil {
			t.Fatalf("%+v passed", bad)
		}
	}
	for _, bad := range []string{"../r", ".ssh", "Documents/-r", "Documents/r'x"} {
		if _, err := pruneScript([]StaleWorktree{{Repo: bad, Path: "/gone"}}); err == nil {
			t.Fatalf("%q passed", bad)
		}
	}
}

// A worktree record whose folder is gone still holds its branch: clean
// prunes it (git worktree prune) before the branches, so the branch goes in
// the same run. A locked record whose folder is gone stays, as git leaves
// it; a worktree whose folder is there is untouched. The device re-checks:
// a record whose folder is back by then is not pruned.
func TestCleanPrunesStaleWorktreeRecordsBeforeBranches(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil || runtime.GOOS != "linux" {
		t.Skip("needs git and the Go probe")
	}
	notWSL(t)
	needsPOSIXShell(t)
	dir := home(t)
	shellEnv(t, dir, true)
	now := time.Now().Unix()
	repo := filepath.Join(dir, "Documents/repo")
	mkdir(t, repo)
	gitDated(t, repo, 0, "init", "-q", "-b", "main")
	gitDated(t, repo, now-3*86400, "commit", "-q", "--allow-empty", "-m", "first")
	gone := filepath.Join(dir, "scratch/gone")
	locked := filepath.Join(dir, "scratch/locked")
	here := filepath.Join(dir, "scratch/here")
	gitDated(t, repo, 0, "worktree", "add", "-q", "-b", "was-gone", gone)
	gitDated(t, repo, 0, "worktree", "add", "-q", "-b", "was-locked", locked)
	gitDated(t, repo, 0, "worktree", "lock", locked)
	gitDated(t, repo, 0, "worktree", "add", "-q", "-b", "still-here", here)
	write(t, filepath.Join(here, "notes.txt"), 10)
	for _, folder := range []string{gone, locked} {
		if err := os.RemoveAll(folder); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-2 * time.Hour)
	filepath.Walk(dir, func(path string, _ os.FileInfo, _ error) error {
		os.Chtimes(path, old, old)
		return nil
	})
	scan := func() SpaceReport {
		t.Helper()
		facts, err := spaceFacts(false, spaceProbeLimit)
		if err != nil {
			t.Fatal(err)
		}
		return parseSpace("here", strings.Join(facts, "\n"), 14, nowSeconds())
	}

	space := scan()
	if len(space.StaleWorktrees) != 1 || space.StaleWorktrees[0] != (StaleWorktree{Repo: "Documents/repo", Path: gone, Branch: "was-gone"}) {
		t.Fatalf("%+v", space.StaleWorktrees)
	}
	got := map[string]GitBranch{}
	for _, b := range space.Branches {
		got[b.Name] = b
	}
	if b := got["was-gone"]; !b.Removable || b.StaleWorktree != gone {
		t.Fatalf("%+v", b)
	}
	for _, name := range []string{"was-locked", "still-here"} {
		if b := got[name]; b.Removable || b.Keep != "checked out in a worktree that stays" {
			t.Fatalf("%s: %+v", name, b)
		}
	}
	// --kind worktree prunes and keeps every branch; --kind retired leaves
	// the records alone.
	if plan, _ := planFrom(space, 14, []string{"worktree"}); len(plan.StaleWorktrees) != 1 || len(plan.Branches) != 0 {
		t.Fatalf("%+v", plan)
	}
	if plan, _ := planFrom(space, 14, []string{"retired"}); len(plan.StaleWorktrees) != 0 {
		t.Fatalf("%+v", plan)
	}
	plan, err := planFrom(space, 14, []string{"branch"})
	if err != nil || len(plan.StaleWorktrees) != 1 || len(plan.Branches) != 1 || plan.Branches[0].StaleWorktree != gone || len(plan.Checkouts) != 0 {
		t.Fatalf("%+v %v", plan, err)
	}
	text := textClean(plan, []string{"branch"})
	if !strings.Contains(text, "would prune 1 stale worktree record(s) whose folder is gone, before the branches (git worktree prune; a locked one stays): "+gone+" of ~/Documents/repo (branch was-gone)") || !strings.Contains(text, "was-gone  (at ") {
		t.Fatalf("%s", text)
	}
	if q := cleanQuestion(plan); !strings.Contains(q, "1 stale worktree record(s) whose folder is gone with git worktree prune") {
		t.Fatal(q)
	}
	raw, _ := json.Marshal(plan)
	if !strings.Contains(string(raw), `"stale_worktrees":[{"repo":"Documents/repo","path":"`+gone+`","branch":"was-gone"}]`) {
		t.Fatalf("%s", raw)
	}

	// Its folder back before the run: the device leaves the repository's
	// records alone, and the branch stays checked out.
	mkdir(t, gone)
	if err := removeOn(Machine{ID: "here"}, "here", &plan, 0); err != nil {
		t.Fatal(err)
	}
	if len(plan.PrunedWorktrees) != 0 || len(plan.RemovedBranches) != 0 || len(plan.Skipped) != 2 {
		t.Fatalf("%+v", plan)
	}
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}

	plan, err = planFrom(scan(), 14, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := removeOn(Machine{ID: "here"}, "here", &plan, 0); err != nil {
		t.Fatal(err)
	}
	if len(plan.PrunedWorktrees) != 1 || plan.PrunedWorktrees[0].Branch != "was-gone" || len(plan.RemovedBranches) != 1 || plan.RemovedBranches[0].Name != "was-gone" || len(plan.Failed) != 0 {
		t.Fatalf("%+v", plan)
	}
	if left := gitDated(t, repo, 0, "branch", "--format=%(refname:short)"); left != "main\nstill-here\nwas-locked" {
		t.Fatalf("branches left: %q", left)
	}
	list := gitDated(t, repo, 0, "worktree", "list", "--porcelain")
	if strings.Contains(list, gone) || !strings.Contains(list, "worktree "+locked) || !strings.Contains(list, "worktree "+here) {
		t.Fatalf("%s", list)
	}
	if _, err := os.Stat(filepath.Join(here, "notes.txt")); err != nil {
		t.Fatal(err)
	}
	if text := textClean(plan, nil); !strings.Contains(text, "pruned 1 stale worktree record(s) whose folder was gone (git worktree prune): "+gone) {
		t.Fatalf("%s", text)
	}
	if log := removedText(plan); !strings.Contains(log, "Pruned stale worktree records, their folders gone (git worktree prune): "+gone+" of ~/Documents/repo (branch was-gone).") || !strings.Contains(log, "was-gone in ~/Documents/repo") {
		t.Fatal(log)
	}
}

// lmice-go probe in-main as the device's lmice-go answers it, for clean.sh's
// re-check in a test's home.
func init() {
	standInFakes["in-main"] = func(c standInCall, _, _ io.Writer) int {
		if len(c.Args) == 5 && c.Args[0] == "probe" && c.Args[1] == "in-main" && inMain(context.Background(), c.Args[2], c.Args[3], c.Args[4]) {
			return 0
		}
		return 1
	}
}

// An agent's branch merged with git merge --squash is merged: its worktree's
// checkout and then the branch go (git branch -D, after the device's own
// check); a branch with a change main lacks stays, listed as not merged.
func TestCleanRemovesASquashMergedWorktreeAndBranch(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil || runtime.GOOS != "linux" {
		t.Skip("needs git and the Go probe")
	}
	notWSL(t)
	needsPOSIXShell(t)
	dir := home(t)
	shellEnv(t, dir, true)
	standIn(t, filepath.Join(dir, ".local/bin"), "lmice-go", standInSpec{Fake: "in-main"})
	then := time.Now().Unix() - 3*86400
	repo := filepath.Join(dir, "Documents/repo")
	mkdir(t, repo)
	gitDated(t, repo, then, "init", "-q", "-b", "main")
	writeText(t, filepath.Join(repo, "a.txt"), "one\ntwo\n")
	gitDated(t, repo, then, "add", ".")
	gitDated(t, repo, then, "commit", "-q", "-m", "first")
	wt := filepath.Join(repo, ".claude/worktrees/agent-squashed")
	gitDated(t, repo, then, "worktree", "add", "-q", "-b", "worktree-agent-squashed", wt)
	writeText(t, filepath.Join(wt, "a.txt"), "one\nTWO\n")
	gitDated(t, wt, then, "commit", "-q", "-am", "two")
	gitDated(t, repo, then, "branch", "extra", "worktree-agent-squashed")
	gitDated(t, repo, then, "switch", "-q", "extra")
	writeText(t, filepath.Join(repo, "b.txt"), "b\n")
	gitDated(t, repo, then, "add", "b.txt")
	gitDated(t, repo, then, "commit", "-q", "-m", "b")
	gitDated(t, repo, then, "switch", "-q", "main")
	gitDated(t, repo, then, "merge", "--squash", "-q", "worktree-agent-squashed")
	gitDated(t, repo, then, "commit", "-q", "-m", "two, squashed")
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
	plan, err := planFrom(space, 14, []string{"worktree", "branch"})
	if err != nil || len(plan.Checkouts) != 1 || len(plan.Branches) != 1 || plan.Branches[0].Name != "worktree-agent-squashed" {
		t.Fatalf("%+v %v", plan, err)
	}
	if err := removeOn(Machine{ID: "here"}, "here", &plan, 0); err != nil {
		t.Fatal(err)
	}
	if len(plan.RemovedBranches) != 1 || len(plan.RemovedCheckouts) != 1 || len(plan.Failed) != 0 {
		t.Fatalf("%+v", plan)
	}
	if left := gitDated(t, repo, 0, "branch", "--format=%(refname:short)"); left != "extra\nmain" {
		t.Fatalf("branches left: %q", left)
	}
}
