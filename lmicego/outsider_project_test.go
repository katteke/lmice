package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestOutsiderProjectWorktree(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "project")
	if err := os.Mkdir(project, 0700); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, "git", append([]string{"-C", project}, args...)...)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git: %v: %s", err, out)
		}
	}
	git("init")
	git("config", "user.name", "Example")
	git("config", "user.email", "example@example.com")
	if err := os.WriteFile(filepath.Join(project, "file"), []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	git("add", "file")
	git("commit", "-m", "Initial")
	dir, err := outsiderProject(filepath.Join(root, "sessions"), project)
	if err != nil {
		t.Fatal(err)
	}
	if err := outsiderProjectValid(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "work", "file"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(project, "file"))
	if err != nil || string(b) != "original" {
		t.Fatalf("owner file changed: %s %v", b, err)
	}
	git("-C", filepath.Join(dir, "work"), "checkout", "--detach")
	if outsiderProjectValid(dir) == nil {
		t.Fatal("accepted detached branch")
	}
	if err := os.WriteFile(filepath.Join(dir, "project"), []byte("relative"), 0600); err != nil {
		t.Fatal(err)
	}
	if outsiderProjectValid(dir) == nil {
		t.Fatal("accepted invalid marker")
	}
	git("config", "filter.bad.smudge", "false")
	if _, err := outsiderProject(filepath.Join(root, "sessions"), project); err == nil {
		t.Fatal("accepted executable filter")
	}
}
