package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A branch merged with git merge --squash, or one commit at a time, is in
// main, also once main changed its lines later and with main's own commits between; one with a
// change main lacks is not, nor a branch merged in part.
func TestInMainKnowsASquashMerge(t *testing.T) {
	repo := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(repo, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	commit := func(msg string) {
		t.Helper()
		testGit(t, repo, "add", "-A")
		testGit(t, repo, "commit", "-qm", msg)
	}
	testGit(t, repo, "init", "-q")
	write("a.txt", "one\ntwo\nthree\nfour\nfive\n")
	write("b.txt", "b\n")
	commit("first")
	// branch: two commits, squash-merged after main's own change beside
	// its lines; later main changes one of its lines again.
	testGit(t, repo, "switch", "-qc", "squashed")
	write("a.txt", "one\nTWO\nthree\nfour\nfive\n")
	commit("two")
	write("c.txt", "new\n")
	commit("c")
	// extra: what squashed holds and one change more.
	testGit(t, repo, "switch", "-qc", "extra")
	write("b.txt", "b changed\n")
	commit("b")
	// bycommit: two commits, merged one at a time.
	testGit(t, repo, "switch", "-qc", "bycommit", "main")
	write("d.txt", "d\n")
	commit("d")
	write("e.txt", "e\n")
	commit("e")
	// partly: two commits, one of them merged.
	testGit(t, repo, "switch", "-qc", "partly", "main")
	write("f.txt", "f\n")
	commit("f")
	write("g.txt", "g\n")
	commit("g")
	// ancestor: a branch whose commit main has.
	testGit(t, repo, "switch", "-q", "main")
	testGit(t, repo, "branch", "ancestor")
	write("a.txt", "one\ntwo\nthree\nfour\nFIVE\n")
	commit("main's own, within the branch's context lines")
	testGit(t, repo, "merge", "--squash", "-q", "squashed")
	commit("squashed")
	testGit(t, repo, "cherry-pick", "bycommit~1")
	write("b.txt", "main's own\n")
	commit("between")
	testGit(t, repo, "cherry-pick", "bycommit")
	testGit(t, repo, "cherry-pick", "partly~1")
	write("a.txt", "one\n2\nthree\nfour\nFIVE\n")
	commit("main changes the line later")
	for branch, want := range map[string]bool{"squashed": true, "bycommit": true, "ancestor": true, "extra": false, "partly": false} {
		if got := inMain(context.Background(), repo, "refs/heads/"+branch, "refs/heads/main"); got != want {
			t.Errorf("%s: inMain %v, want %v", branch, got, want)
		}
	}
}
