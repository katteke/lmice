package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOutsiderStaleQueue(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "0123456789abcdef")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	pending := filepath.Join(dir, "pending")
	if err := outsiderQueue(dir, "first", false); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(pending, old, old); err != nil {
		t.Fatal(err)
	}
	lock, err := outsiderLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	err = outsiderQueue(dir, "second", false)
	lock.Close()
	if data, readErr := os.ReadFile(pending); err == nil || readErr != nil || string(data) != "first" {
		t.Fatal("active request was not protected")
	}
	if err := outsiderQueue(dir, "second", false); err != nil {
		t.Fatal(err)
	}
}

func TestOutsiderInterruptedTurn(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("PATH", dir)
	for _, name := range []string{".codex", "config", "work"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	source := filepath.Join(dir, ".codex", "auth.json")
	auth := filepath.Join(dir, "config", "auth.json")
	if err := os.WriteFile(source, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(source, auth); err != nil {
		t.Fatal(err)
	}
	// The launcher exits while its child still holds stdout.
	if err := os.WriteFile(filepath.Join(dir, "codex"), []byte("#!/bin/sh\nsleep 10 &\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	if _, err := outsiderExec(ctx, dir, "test"); err == nil || ctx.Err() != context.DeadlineExceeded || time.Since(start) > 5*time.Second {
		t.Fatalf("expected prompt cancellation after stale link recovery, got %v", err)
	}
	if _, err := os.Lstat(auth); !os.IsNotExist(err) {
		t.Fatal("auth link was not cleaned up")
	}
}
