package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The index is rewritten in place on every system: on Windows the old copy
// was still open at the rename, which Windows refuses, so the lists stopped
// refreshing there.
func TestRewriteIndexReplacesTheIndex(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "npm.idx")
	if err := os.WriteFile(path, []byte("pkg-a\tGHSA-1\tx\npkg-b\tGHSA-2\ty\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := rewriteIndex(path, map[string]bool{"GHSA-1": true}, []string{"pkg-a\tGHSA-1\tz"})
	if err != nil {
		t.Fatalf("rewriteIndex: %v", err)
	}
	if n != 2 {
		t.Fatalf("lines = %d, want 2", n)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(raw); got != "pkg-b\tGHSA-2\ty\npkg-a\tGHSA-1\tz\n" {
		t.Fatalf("index = %q", got)
	}
	if parts, _ := filepath.Glob(filepath.Join(dir, "*.part")); len(parts) != 0 {
		t.Fatalf("left behind: %v", parts)
	}
}

func TestRemoveStalePartsKeepsRecentOnes(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	old := filepath.Join(dir, "Go.idx.1.part")
	fresh := filepath.Join(dir, "Go.idx.2.part")
	index := filepath.Join(dir, "Go.idx")
	for _, p := range []string{old, fresh, index} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(old, now.Add(-2*time.Hour), now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	removeStaleParts(dir, now)
	var left []string
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		left = append(left, e.Name())
	}
	if got := strings.Join(left, ","); got != "Go.idx,Go.idx.2.part" {
		t.Fatalf("left = %s", got)
	}
}
