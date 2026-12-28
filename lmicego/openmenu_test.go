package main

import (
	"encoding/json"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The GUID matches Microsoft's own example for a fragment's profile: app
// "Git", profile "Git Bash".
func TestTerminalProfileGUIDMatchesMicrosoftsExample(t *testing.T) {
	if got := terminalProfileGUID("Git", "Git Bash"); got != "{2ece5bfe-50ed-5f3a-ab87-5cd4baafed2b}" {
		t.Fatalf("got %s", got)
	}
}

// --terminal-menu: one profile per device this PC reaches, each a tab
// running lmice open DEVICE terminal.slots; asks first, says when nothing
// changes, keeps an older file aside, takes no device or lane.
func TestOpenTerminalMenuWritesAFragment(t *testing.T) {
	reachHome(t, twoDevices)
	local := t.TempDir()
	t.Setenv("LOCALAPPDATA", local)
	reachExec = func(args []string) (int, error) { t.Fatalf("ssh started: %v", args); return 0, nil }
	path := filepath.Join(local, "Microsoft", "Windows Terminal", "Fragments", "lmice", "devices.json")

	if err := run([]string{"open", "--terminal-menu"}, &strings.Builder{}); cli.ExitCode(err) != 3 || fileThere(path) {
		t.Fatalf("without -y: %v, file there: %v", err, fileThere(path))
	}
	var out strings.Builder
	if err := run([]string{"open", "--terminal-menu", "-y"}, &out); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f terminalFragment
	if err := json.Unmarshal(raw, &f); err != nil || len(f.Profiles) != 2 {
		t.Fatalf("%v %s", err, raw)
	}
	exe, _ := os.Executable()
	p := f.Profiles[0]
	if p.Name != "homeserver" || p.TabTitle != "homeserver" || !p.SuppressApplicationTitle ||
		p.Commandline != `"`+exe+`" open homeserver terminal.slots` || p.GUID != terminalProfileGUID("lmice", "homeserver") {
		t.Errorf("profile %+v", p)
	}
	if f.Profiles[1].Name != "macbox" || !strings.Contains(out.String(), "homeserver, macbox") {
		t.Errorf("%+v / %s", f.Profiles[1], out.String())
	}

	// The same again: nothing written, nothing kept aside.
	out.Reset()
	if err := run([]string{"open", "--terminal-menu", "-y"}, &out); err != nil || !strings.Contains(out.String(), "already") {
		t.Fatalf("again: %v %s", err, out.String())
	}
	// A different file there is kept aside before the new one.
	if err := os.WriteFile(path, []byte("{\"profiles\":[]}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"open", "--terminal-menu", "-y"}, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	asides, _ := filepath.Glob(path + ".bak-*")
	if len(asides) != 1 {
		t.Errorf("kept aside: %v", asides)
	}

	// No device or lane with it.
	if err := run([]string{"open", "homeserver", "--terminal-menu", "-y"}, &strings.Builder{}); cli.ExitCode(err) != 2 {
		t.Errorf("with a device: %v", err)
	}
}
