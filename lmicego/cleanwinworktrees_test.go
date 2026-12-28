package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// worktreePC is a profile with a checkout the fleet file lists (~/dev/repo)
// and its linked worktrees: done (merged, only build output ignored),
// dirty (an untracked file), ahead (a commit not in main), secret (a
// copied .env), locked, and other/wt outside .claude/worktrees (merged);
// and a repository the fleet file does not list, with a merged worktree.
func worktreePC(t *testing.T) (home string, checkouts []string) {
	t.Helper()
	t.Setenv("GIT_AUTHOR_NAME", "t")
	t.Setenv("GIT_AUTHOR_EMAIL", "t@example.invalid")
	t.Setenv("GIT_COMMITTER_NAME", "t")
	t.Setenv("GIT_COMMITTER_EMAIL", "t@example.invalid")
	home = t.TempDir()
	for _, name := range []string{"repo", "unlisted"} {
		repo := filepath.Join(home, "dev", name)
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		gitIn(t, repo, "init", "-q", "-b", "main")
		writeAll(t, filepath.Join(repo, ".gitignore"), "node_modules/\n.env\n")
		writeAll(t, filepath.Join(repo, "a.txt"), "one\n")
		gitIn(t, repo, "add", ".gitignore", "a.txt")
		gitIn(t, repo, "commit", "-q", "-m", "one")
	}
	repo := filepath.Join(home, "dev", "repo")
	tree := func(name string) string { return filepath.Join(repo, ".claude", "worktrees", name) }
	for _, name := range []string{"done", "dirty", "ahead", "secret", "locked"} {
		gitIn(t, repo, "worktree", "add", "-q", "-b", name, tree(name))
	}
	gitIn(t, repo, "worktree", "add", "-q", "-b", "elsewhere", filepath.Join(home, "other", "wt"))
	gitIn(t, filepath.Join(home, "dev", "unlisted"), "worktree", "add", "-q", "-b", "u", filepath.Join(home, "dev", "unlisted", ".claude", "worktrees", "u"))
	// done: a commit merged into main, and build output git ignores.
	writeAll(t, filepath.Join(tree("done"), "b.txt"), "two\n")
	gitIn(t, tree("done"), "add", "b.txt")
	gitIn(t, tree("done"), "commit", "-q", "-m", "two")
	gitIn(t, repo, "merge", "-q", "--ff-only", "done")
	writeAll(t, filepath.Join(tree("done"), "node_modules", "x", "index.js"), "x\n")
	writeAll(t, filepath.Join(tree("dirty"), "notes.txt"), "mine\n")
	writeAll(t, filepath.Join(tree("ahead"), "c.txt"), "three\n")
	gitIn(t, tree("ahead"), "add", "c.txt")
	gitIn(t, tree("ahead"), "commit", "-q", "-m", "three")
	writeAll(t, filepath.Join(tree("secret"), ".env"), "KEY=x\n")
	gitIn(t, repo, "worktree", "lock", tree("locked"))
	return home, []string{"~/dev/repo"}
}

func keepsOf(worktrees []AgentWorktree) map[string]string {
	got := map[string]string{}
	for _, w := range worktrees {
		got[w.Path] = w.Keep
	}
	return got
}

// A Windows PC's clean reads the linked worktrees of the checkouts it
// knows, wherever they lie, and takes a checkout only when it is merged,
// clean but for build output, not locked and unchanged for 24 hours; then
// it reads each again and removes it with git worktree remove, keeping its
// branch.
func TestWindowsCleanRemovesFinishedWorktreeCheckouts(t *testing.T) {
	home, checkouts := worktreePC(t)
	now := uint64(time.Now().Unix())

	// Within 24 hours of their last change, every one stays.
	space := judgeSpace("pc1", nil, nil, nil, windowsWorktrees(home, checkouts, now), 14, now)
	for path, keep := range keepsOf(space.Worktrees) {
		if keep == "" {
			t.Errorf("%s taken within 24 hours", path)
		}
	}

	later := now + 25*3600
	space = judgeSpace("pc1", nil, nil, nil, windowsWorktrees(home, checkouts, later), 14, later)
	want := map[string]string{
		"dev/repo/.claude/worktrees/done":   "",
		"dev/repo/.claude/worktrees/dirty":  "uncommitted or untracked files",
		"dev/repo/.claude/worktrees/ahead":  "commits not in main",
		"dev/repo/.claude/worktrees/secret": "files git ignores that are no build output",
		"dev/repo/.claude/worktrees/locked": "locked (git worktree unlock)",
		"other/wt":                          "",
	}
	if got := keepsOf(space.Worktrees); !reflect.DeepEqual(got, want) {
		t.Fatalf("keeps %v\nwant  %v", got, want)
	}
	plan, err := planFrom(space, 14, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan.checkoutIdle = "24 hours"
	var paths []string
	for _, c := range plan.Checkouts {
		paths = append(paths, c.Path+" "+c.Branch)
	}
	sort.Strings(paths)
	if strings.Join(paths, ",") != "dev/repo/.claude/worktrees/done done,other/wt elsewhere" {
		t.Fatalf("checkouts %v", paths)
	}
	text := textClean(plan, nil)
	if !strings.Contains(text, "unchanged for 24 hours") || !strings.Contains(text, "~/dev/repo/.claude/worktrees/done") || !strings.Contains(text, "checkout stays (locked") {
		t.Fatalf("text:\n%s", text)
	}
	if q := cleanQuestion(plan); !strings.Contains(q, "2 finished agent worktree checkout(s)") {
		t.Fatalf("question %q", q)
	}

	// other/wt gains a file after the plan: read again, it stays.
	writeAll(t, filepath.Join(home, "other", "wt", "late.txt"), "x\n")
	removeWindowsCheckouts(&plan, home, checkouts, later)
	if !reflect.DeepEqual(plan.RemovedCheckouts, []string{"dev/repo/.claude/worktrees/done"}) || !reflect.DeepEqual(plan.Skipped, []string{"other/wt"}) || len(plan.Failed) != 0 {
		t.Fatalf("removed %v skipped %v failed %v %v", plan.RemovedCheckouts, plan.Skipped, plan.Failed, plan.FailedWhy)
	}
	repo := filepath.Join(home, "dev", "repo")
	if _, err := os.Stat(filepath.Join(repo, ".claude", "worktrees", "done")); !os.IsNotExist(err) {
		t.Errorf("done's folder: %v", err)
	}
	if gitIn(t, repo, "rev-parse", "--verify", "--quiet", "refs/heads/done") == "" {
		t.Error("done's branch went")
	}
	if strings.Contains(gitIn(t, repo, "worktree", "list"), "done") {
		t.Error("git still lists done")
	}
	for _, kept := range []string{"other/wt/late.txt", "dev/repo/.claude/worktrees/dirty/notes.txt", "dev/unlisted/.claude/worktrees/u"} {
		if _, err := os.Stat(filepath.Join(home, filepath.FromSlash(kept))); err != nil {
			t.Errorf("%s: %v", kept, err)
		}
	}
	if !strings.Contains(removedText(plan), "Removed agent worktree checkouts: ~/dev/repo/.claude/worktrees/done (branch done; back with: git -C ~/dev/repo worktree add .claude/worktrees/done done)") {
		t.Errorf("change log text %q", removedText(plan))
	}
}

// A checkout the fleet file does not list, or one that is no main
// checkout, gives no worktrees: clean knows the checkouts lmice knows.
func TestWindowsCleanReadsOnlyTheListedCheckouts(t *testing.T) {
	home, _ := worktreePC(t)
	later := uint64(time.Now().Unix()) + 25*3600
	if got := windowsWorktrees(home, []string{"~/dev/missing", "~/dev/repo/.claude/worktrees/done"}, later); len(got) != 0 {
		t.Fatalf("read %+v", got)
	}
	for _, w := range windowsWorktrees(home, []string{"~/dev/repo"}, later) {
		if strings.Contains(w.Path, "unlisted") {
			t.Fatalf("read %s", w.Path)
		}
	}
}

// reviewPC is a checkout ~/dev/repo whose main holds a.txt, b.txt and c.txt,
// with one merged linked worktree per name, each on its own branch.
func reviewPC(t *testing.T, names ...string) (home, repo string, checkouts []string) {
	t.Helper()
	t.Setenv("GIT_AUTHOR_NAME", "t")
	t.Setenv("GIT_AUTHOR_EMAIL", "t@example.invalid")
	t.Setenv("GIT_COMMITTER_NAME", "t")
	t.Setenv("GIT_COMMITTER_EMAIL", "t@example.invalid")
	home = t.TempDir()
	repo = filepath.Join(home, "dev", "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	gitIn(t, repo, "init", "-q", "-b", "main")
	writeAll(t, filepath.Join(repo, ".gitignore"), "node_modules/\n.env\n")
	for _, f := range []string{"a.txt", "b.txt", "c.txt"} {
		writeAll(t, filepath.Join(repo, f), f+"\n")
	}
	gitIn(t, repo, "add", ".")
	gitIn(t, repo, "commit", "-q", "-m", "one")
	for _, name := range names {
		gitIn(t, repo, "worktree", "add", "-q", "-b", name, filepath.Join(repo, ".claude", "worktrees", name))
	}
	return home, repo, []string{"~/dev/repo"}
}

func reviewTree(repo, name string) string { return filepath.Join(repo, ".claude", "worktrees", name) }

// makeLink makes a junction on Windows (no privilege needed) and a
// symbolic link elsewhere.
func makeLink(t *testing.T, link, target string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
			t.Fatalf("mklink /J: %v %s", err, out)
		}
		return
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func keepOf(t *testing.T, home string, checkouts []string, now uint64) map[string]string {
	t.Helper()
	space := judgeSpace("pc1", nil, nil, nil, windowsWorktrees(home, checkouts, now), 14, now)
	got := map[string]string{}
	for _, w := range space.Worktrees {
		got[filepath.Base(w.Path)] = w.Keep
	}
	return got
}

// B1, B3, B4: a worktree holding a link or junction (in an ignored
// node_modules, pointing outside it), one with a file marked
// assume-unchanged or skip-worktree and changed, and one whose reflog holds
// a commit no branch reaches are kept, each with why; one whose lost
// commit's change main holds (a rebase's old commit) goes.
func TestWindowsCleanKeepsWhatGitWorktreeRemoveWouldHarm(t *testing.T) {
	home, repo, checkouts := reviewPC(t, "linked", "assumed", "skipped", "dropped", "rebased", "plain")
	outside := filepath.Join(home, "outside")
	writeAll(t, filepath.Join(outside, "keep.txt"), "x\n")
	if err := os.MkdirAll(filepath.Join(reviewTree(repo, "linked"), "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	makeLink(t, filepath.Join(reviewTree(repo, "linked"), "node_modules", "pkg"), outside)

	gitIn(t, reviewTree(repo, "assumed"), "update-index", "--assume-unchanged", "a.txt")
	writeAll(t, filepath.Join(reviewTree(repo, "assumed"), "a.txt"), "changed\n")
	gitIn(t, reviewTree(repo, "skipped"), "update-index", "--skip-worktree", "b.txt")
	writeAll(t, filepath.Join(reviewTree(repo, "skipped"), "b.txt"), "changed\n")

	// dropped: a commit made, then reset away; main never got it.
	writeAll(t, filepath.Join(reviewTree(repo, "dropped"), "d.txt"), "d\n")
	gitIn(t, reviewTree(repo, "dropped"), "add", "d.txt")
	gitIn(t, reviewTree(repo, "dropped"), "commit", "-q", "-m", "dropped")
	gitIn(t, reviewTree(repo, "dropped"), "reset", "-q", "--hard", "HEAD~1")
	// rebased: a commit whose change main took as a commit of its own.
	writeAll(t, filepath.Join(reviewTree(repo, "rebased"), "r.txt"), "r\n")
	gitIn(t, reviewTree(repo, "rebased"), "add", "r.txt")
	gitIn(t, reviewTree(repo, "rebased"), "commit", "-q", "-m", "rebased")
	old := gitIn(t, reviewTree(repo, "rebased"), "rev-parse", "HEAD")
	gitIn(t, repo, "cherry-pick", old)
	gitIn(t, reviewTree(repo, "rebased"), "reset", "-q", "--hard", "main")

	later := uint64(time.Now().Unix()) + 25*3600
	got := keepOf(t, home, checkouts, later)
	for name, want := range map[string]string{
		"linked":  "holds a link or junction, which git worktree remove does not remove cleanly: node_modules/pkg",
		"assumed": "a file git status does not show (assume-unchanged or skip-worktree): a.txt",
		"skipped": "a file git status does not show (assume-unchanged or skip-worktree): b.txt",
		"dropped": "1 commit(s) in its HEAD's reflog that no branch reaches and main lacks",
		"rebased": "",
		"plain":   "",
	} {
		if !strings.HasPrefix(got[name], want) || want == "" && got[name] != "" {
			t.Errorf("%s: kept %q, want %q", name, got[name], want)
		}
	}
	// -n names the link.
	space := judgeSpace("pc1", nil, nil, nil, windowsWorktrees(home, checkouts, later), 14, later)
	plan, _ := planFrom(space, 14, nil)
	if text := textClean(plan, nil); !strings.Contains(text, "checkout stays (holds a link or junction, which git worktree remove does not remove cleanly: node_modules/pkg): ~/dev/repo/.claude/worktrees/linked") {
		t.Errorf("-n:\n%s", text)
	}
	if _, err := os.Stat(filepath.Join(outside, "keep.txt")); err != nil {
		t.Fatal(err)
	}
}

// B4: a folder the clean cannot read keeps the worktree.
func TestWindowsCleanKeepsAWorktreeWithAFolderItCannotRead(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("a folder made unreadable by its mode: Windows keeps no such mode, and root reads every folder")
	}
	home, repo, checkouts := reviewPC(t, "closed")
	shut := filepath.Join(reviewTree(repo, "closed"), "node_modules", "shut")
	writeAll(t, filepath.Join(shut, "x.js"), "x\n")
	if err := os.Chmod(shut, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(shut, 0o755) })
	got := keepOf(t, home, checkouts, uint64(time.Now().Unix())+25*3600)
	if got["closed"] != "a folder in it could not be read: node_modules/shut" {
		t.Fatalf("kept %q", got["closed"])
	}
}

// B2: each worktree is read again directly before its own removal, so a
// .env written while an earlier one was removed (git worktree remove does
// not refuse an ignored file) keeps it.
func TestWindowsCleanReadsEachWorktreeRightBeforeItGoes(t *testing.T) {
	home, repo, checkouts := reviewPC(t, "first", "second")
	later := uint64(time.Now().Unix()) + 25*3600
	space := judgeSpace("pc1", nil, nil, nil, windowsWorktrees(home, checkouts, later), 14, later)
	plan, _ := planFrom(space, 14, nil)
	if len(plan.Checkouts) != 2 {
		t.Fatalf("checkouts %+v", plan.Checkouts)
	}
	was := worktreeRemover
	t.Cleanup(func() { worktreeRemover = was })
	worktreeRemover = func(main, dir string) string {
		writeAll(t, filepath.Join(reviewTree(repo, "second"), ".env"), "KEY=x\n")
		return was(main, dir)
	}
	removeWindowsCheckouts(&plan, home, checkouts, later)
	if !reflect.DeepEqual(plan.RemovedCheckouts, []string{"dev/repo/.claude/worktrees/first"}) || !reflect.DeepEqual(plan.Skipped, []string{"dev/repo/.claude/worktrees/second"}) {
		t.Fatalf("removed %v skipped %v failed %v", plan.RemovedCheckouts, plan.Skipped, plan.FailedWhy)
	}
	if _, err := os.Stat(filepath.Join(reviewTree(repo, "second"), ".env")); err != nil {
		t.Fatal(err)
	}
}

// B4: a removal that git ends after forgetting the worktree but with its
// folder still there is reported with the folder's path, and every clean
// after it lists the folder until it is gone.
func TestWindowsCleanKeepsListingAHalfRemovedWorktree(t *testing.T) {
	home, repo, checkouts := reviewPC(t, "half")
	later := uint64(time.Now().Unix()) + 25*3600
	space := judgeSpace("pc1", nil, nil, nil, windowsWorktrees(home, checkouts, later), 14, later)
	plan, _ := planFrom(space, 14, nil)
	was := worktreeRemover
	t.Cleanup(func() { worktreeRemover = was })
	// As git does when deleting the folder fails: its own record goes
	// anyway, the folder stays.
	worktreeRemover = func(main, dir string) string {
		if err := os.RemoveAll(filepath.Join(main, ".git", "worktrees", "half")); err != nil {
			t.Fatal(err)
		}
		return "git worktree remove: failed to delete"
	}
	removeWindowsCheckouts(&plan, home, checkouts, later)
	path := "dev/repo/.claude/worktrees/half"
	why := plan.FailedWhy[path]
	long, _ := filepath.EvalSymlinks(repo)
	if !reflect.DeepEqual(plan.Failed, []string{path}) || !strings.Contains(why, filepath.Join(long, ".claude", "worktrees", "half")) || !strings.Contains(why, "listed by the next lmice clean") {
		t.Fatalf("failed %v why %q", plan.Failed, why)
	}
	for i := 0; i < 2; i++ {
		got := keepOf(t, home, checkouts, later)
		if !strings.HasPrefix(got["half"], "half removed by an earlier clean (git worktree remove: failed to delete") {
			t.Fatalf("run %d: %v", i, got)
		}
	}
	space = judgeSpace("pc1", nil, nil, nil, windowsWorktrees(home, checkouts, later), 14, later)
	if plan, _ := planFrom(space, 14, nil); len(plan.Checkouts) != 0 {
		t.Fatalf("a half removed folder planned: %+v", plan.Checkouts)
	}
	if err := os.RemoveAll(reviewTree(repo, "half")); err != nil {
		t.Fatal(err)
	}
	if got := keepOf(t, home, checkouts, later); len(got) != 0 {
		t.Fatalf("after the folder went: %v", got)
	}
	if raw, _ := os.ReadFile(leftoversFile(home)); len(raw) != 0 {
		t.Fatalf("the list keeps %q", raw)
	}
}
