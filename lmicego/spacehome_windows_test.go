//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// lmice.exe's walk of a profile: each file and folder in it once, a folder
// whole, a junction never followed (what it points to counts where it
// lives), sizes in KiB.
func TestSpaceHomeWalksTheProfileAndNotItsJunctions(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	write := func(rel string, size int) {
		p := filepath.Join(home, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, make([]byte, size), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("Documents/a.bin", 300<<10)
	write("Documents/deep/b.bin", 200<<10)
	write("big/c.bin", 2<<20)
	write("note.txt", 10<<10)
	// A junction in the profile pointing at big, and one inside Documents.
	for link, target := range map[string]string{"bigjunction": "big", "Documents/again": "big"} {
		out, err := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"), "/c", "mklink", "/J", filepath.Join(home, link), filepath.Join(home, target)).CombinedOutput()
		if err != nil {
			t.Fatalf("mklink /J: %v %s", err, out)
		}
	}
	facts, err := spaceHomeFacts()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(facts, "\n")
	for _, want := range []string{"home=500|Documents", "home=2048|big", "home=10|note.txt"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "bigjunction") {
		t.Errorf("a junction in the profile was listed:\n%s", got)
	}
}
