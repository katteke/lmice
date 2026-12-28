package main

import (
	"bytes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestFleetStandaloneStartsTheAgentsFilesOnceAndKeepsTheirs(t *testing.T) {
	b := newStandaloneBox(t)
	r, err := b.run("--local", "-y")
	if err != nil {
		t.Fatalf("set up: %v", err)
	}
	if !strings.Contains(strings.Join(r.Done, "\n"), "started the agents' files agents/AGENTS.md, agents/OPEN.md, agents/CHANGELOG.md") {
		t.Fatalf("steps: %v", r.Done)
	}
	for _, f := range []string{"AGENTS.md", "OPEN.md", "CHANGELOG.md"} {
		raw, err := os.ReadFile(filepath.Join(b.folder, "agents", f))
		if err != nil || !strings.HasPrefix(string(raw), "# ") {
			t.Fatalf("%s: %q %v", f, raw, err)
		}
	}
	if status, _ := exec.Command("git", "-C", b.folder, "status", "--porcelain").Output(); len(status) != 0 {
		t.Fatalf("not committed: %s", status)
	}

	// Their own changes stay, a missing one comes back, nothing is rewritten.
	theirs := "# their own open list\n- 2026-11-23 · keep me\n"
	open := filepath.Join(b.folder, "agents", "OPEN.md")
	if err := os.WriteFile(open, []byte(theirs), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(b.folder, "agents", "CHANGELOG.md")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.run("--local"); err != cli.ErrNeedsApproval {
		t.Fatalf("a missing file asked no approval: %v", err)
	}
	r, err = b.run("--local", "-y")
	steps := strings.Join(r.Done, "\n")
	if err != nil || !strings.Contains(steps, "agents/CHANGELOG.md") || strings.Contains(steps, "agents/OPEN.md") {
		t.Fatalf("again: %v %v", r.Done, err)
	}
	if raw, _ := os.ReadFile(open); string(raw) != theirs {
		t.Fatalf("their open list was rewritten: %q", raw)
	}
	if r, err := b.run("--local"); err != nil || len(r.Done) != 0 {
		t.Fatalf("third run: %+v %v", r, err)
	}
}

func TestFleetStandaloneNextStepOnWindowsNamesNoLinuxCommand(t *testing.T) {
	old := platform.NativeWindows
	t.Cleanup(func() { platform.NativeWindows = old })
	r := StandaloneReport{Device: "pc1", FleetFile: "pc1.toml", Devices: []string{"pc1"}, Detail: "pc1 is a fleet of its own"}
	for _, windows := range []bool{true, false} {
		platform.NativeWindows = windows
		var out bytes.Buffer
		if err := standaloneDone(cli.Options{}, &out, r); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(out.String(), "lmice schedules"); got == windows {
			t.Fatalf("windows=%v: %s", windows, out.String())
		}
	}
}
