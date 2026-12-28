package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// agentGit runs git in dir with a git configuration of the test's own; out is
// what it printed, err its failure.
func agentGit(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+filepath.Join(filepath.Dir(dir), "gitconfig"),
		"GIT_AUTHOR_NAME=Jane Doe", "GIT_AUTHOR_EMAIL=jane@example.com", "GIT_COMMITTER_NAME=Jane Doe", "GIT_COMMITTER_EMAIL=jane@example.com")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// aCheckout is a tree with one checkout: a commit, a worktree of the
// owner's, a submodule's git folder under .git/modules.
func aCheckout(t *testing.T) (tree, repo string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	tree = filepath.Join(t.TempDir(), "checkouts")
	repo = filepath.Join(tree, "proj")
	os.MkdirAll(repo, 0o755)
	writeText(t, filepath.Join(filepath.Dir(tree), "gitconfig"), "[gc]\n\tauto = 0\n[maintenance]\n\tauto = false\n")
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"commit", "-q", "--allow-empty", "-m", "one"}, {"worktree", "add", "-q", "wt-owner", "-b", "owner-branch"}} {
		if out, err := agentGit(t, repo, args...); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	sub := filepath.Join(repo, ".git", "modules", "lib")
	os.MkdirAll(filepath.Join(sub, "hooks"), 0o755)
	writeText(t, filepath.Join(sub, "config"), "[core]\n")
	return tree, repo
}

func facl(t *testing.T, path string) string {
	t.Helper()
	out, err := exec.Command("getfacl", "-p", "--omit-header", path).CombinedOutput()
	if err != nil {
		t.Fatalf("getfacl %s: %v %s", path, err, out)
	}
	return string(out)
}

// setup's git step, run for real with setfacl on a temporary tree, with
// the account nobody standing in for lmagent (setfacl needs an account
// that exists): read-only where the owner's git runs something from,
// read-write where commits, branches and worktrees are written. The
// status scan names every such path before and none after.
func TestAgentGitProtectClosesWhatTheOwnersGitRuns(t *testing.T) {
	needsPOSIXShell(t)
	for _, p := range []string{"setfacl", "getfacl"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skip("no " + p)
		}
	}
	tree, repo := aCheckout(t)
	g := filepath.Join(repo, ".git")
	// What setup's access step gives first: the whole tree read-write.
	if out, err := exec.Command("setfacl", "-R", "-P", "-m", "u:nobody:rwX,d:u:nobody:rwX", tree).CombinedOutput(); err != nil {
		t.Skipf("no ACLs on this filesystem: %v %s", err, out)
	}
	scan := func() string {
		out, err := exec.Command("sh", "-c", agentGitDirs+agentGitOpen+`agent_gitopen nobody "$1"`, "sh", tree).CombinedOutput()
		if err != nil {
			t.Fatalf("scan: %v %s", err, out)
		}
		return string(out)
	}
	before := scan()
	for _, p := range []string{g, g + "/config", g + "/hooks", g + "/info", g + "/worktrees", g + "/worktrees/wt-owner/commondir", g + "/modules/lib/config", g + "/modules/lib/hooks"} {
		if !strings.Contains(before, "gitopen="+p+"\n") {
			t.Errorf("the scan misses %s:\n%s", p, before)
		}
	}

	out, err := exec.Command("sh", "-c", "set -- nobody "+tree+"\n"+agentGitProtect).CombinedOutput()
	if err != nil {
		t.Fatalf("protect: %v %s", err, out)
	}
	for path, want := range map[string][]string{
		g:                                {"user:nobody:r-x", "default:user:nobody:r-x"},
		g + "/config":                    {"user:nobody:r--"},
		g + "/HEAD":                      {"user:nobody:r--"},
		g + "/hooks":                     {"user:nobody:r-x", "default:user:nobody:r-x"},
		g + "/hooks/pre-commit.sample":   {"user:nobody:r-x"},
		g + "/info":                      {"user:nobody:r-x", "default:user:nobody:r-x"},
		g + "/info/exclude":              {"user:nobody:r--"},
		g + "/modules":                   {"user:nobody:r-x"},
		g + "/modules/lib":               {"user:nobody:r-x"},
		g + "/modules/lib/config":        {"user:nobody:r--"},
		g + "/modules/lib/hooks":         {"user:nobody:r-x"},
		g + "/worktrees":                 {"user:nobody:rwx", "default:user:nobody:r-x"},
		g + "/worktrees/wt-owner":        {"user:nobody:r-x"},
		g + "/worktrees/wt-owner/gitdir": {"user:nobody:r--"},
		g + "/objects":                   {"user:nobody:rwx", "default:user:nobody:rwx"},
		g + "/refs/heads":                {"user:nobody:rwx", "default:user:nobody:rwx"},
		g + "/logs":                      {"user:nobody:rwx"},
	} {
		acl := facl(t, path)
		for _, w := range want {
			if !strings.Contains(acl, w+"\n") && !strings.Contains(acl, w+"\t") {
				t.Errorf("%s lacks %s:\n%s", path, w, acl)
			}
		}
	}
	if after := scan(); after != "" {
		t.Errorf("still open after protect:\n%s", after)
	}
	// A second run changes nothing and says nothing.
	if out, err := exec.Command("sh", "-c", "set -- nobody "+tree+"\n"+agentGitProtect).CombinedOutput(); err != nil || len(out) != 0 {
		t.Errorf("second run: %v %s", err, out)
	}
}

// What the ACLs leave lmagent, tried with git itself: this test's own
// account with the same rights taken away by mode (a second account is
// not there to try with; its ACL entries above give it the same
// read-only and read-write places). It commits and makes branches in a
// worktree of its own; a config write, a hook and a commit in the main
// working tree fail with git's own error.
func TestGitWorksForTheAgentInItsOwnWorktreeOnly(t *testing.T) {
	needsPOSIXShell(t)
	if os.Geteuid() == 0 {
		t.Skip("root writes whatever the modes say")
	}
	_, repo := aCheckout(t)
	g := filepath.Join(repo, ".git")
	readOnly := []string{g + "/config", g + "/HEAD", g + "/index", g + "/description"}
	t.Cleanup(func() { exec.Command("chmod", "-R", "u+w", g).Run() })
	for _, d := range []string{g + "/hooks", g + "/info", g + "/worktrees/wt-owner"} {
		if out, err := exec.Command("chmod", "-R", "a-w", d).CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
	}
	for _, f := range readOnly {
		os.Chmod(f, 0o444)
	}
	os.Chmod(g, 0o555)

	steps := []struct {
		dir  string
		args []string
		ok   bool
		says string
	}{
		{repo, []string{"worktree", "add", "-q", "wt-agent", "-b", "agent-branch"}, true, ""},
		{filepath.Join(repo, "wt-agent"), []string{"commit", "-q", "--allow-empty", "-m", "by the agent"}, true, ""},
		{filepath.Join(repo, "wt-agent"), []string{"branch", "another"}, true, ""},
		{filepath.Join(repo, "wt-agent"), []string{"switch", "-q", "another"}, true, ""},
		{repo, []string{"config", "core.fsmonitor", "touch /tmp/x"}, false, "could not lock config file"},
		{filepath.Join(repo, "wt-agent"), []string{"config", "core.hooksPath", "/tmp"}, false, "could not lock config file"},
		{repo, []string{"commit", "-q", "--allow-empty", "-m", "main tree"}, false, "Permission denied"},
	}
	for _, s := range steps {
		out, err := agentGit(t, s.dir, s.args...)
		if (err == nil) != s.ok || !strings.Contains(out, s.says) {
			t.Errorf("git %v: %v %s", s.args, err, out)
		}
	}
	if err := os.WriteFile(g+"/hooks/post-checkout", []byte("#!/bin/sh\n"), 0o755); err == nil {
		t.Error("a hook was written")
	}
	if err := os.Rename(g+"/config", g+"/config.old"); err == nil {
		t.Error("config was moved aside")
	}
	if out, _ := agentGit(t, repo, "log", "--oneline", "agent-branch"); !strings.Contains(out, "by the agent") {
		t.Errorf("the commit is not on its branch: %s", out)
	}
}
