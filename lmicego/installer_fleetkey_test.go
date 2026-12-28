package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A fleet whose machine has no fleet key yet (a head before its first
// join) gets one with its install site, so the lines join it; never over
// half of one, and never on a machine with no fleet.
func TestInstallerMakesAFleetKeyForAFleet(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake ssh-keygen is a shell script")
	}
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("LINUXMICE_FLEET_KEY", "")
	fleet := map[string]string{"name": "acme"}
	want := filepath.Join(home, "state", "linuxmice", "fleet", "id_ed25519")
	if got := fleetKeyToMake("", fleet); got != want {
		t.Fatalf("a fleet without a key: %q", got)
	}
	if got := fleetKeyToMake("ssh-ed25519 AAAA x", fleet); got != "" {
		t.Errorf("a key there: %q", got)
	}
	if got := fleetKeyToMake("", map[string]string{}); got != "" {
		t.Errorf("no fleet: %q", got)
	}
	// A fake ssh-keygen writes both halves where it is told.
	bin := filepath.Join(home, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	fake := "#!/bin/sh\nwhile [ $# -gt 1 ]; do shift; done\necho private > \"$1\"\necho 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDdEpJEoOPtYtCoErg7UUFK1MuWqiNxaG2u8sc5sD8fF linuxmice-fleet@box' > \"$1.pub\"\n"
	if err := os.WriteFile(filepath.Join(bin, "ssh-keygen"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	pub, err := newFleetKey(want)
	if err != nil || !strings.HasPrefix(pub, "ssh-ed25519 ") {
		t.Fatalf("%q %v", pub, err)
	}
	if info, err := os.Stat(filepath.Dir(want)); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("its folder: %v %v", info, err)
	}
	if got := fleetKeyToMake("", fleet); got != "" {
		t.Errorf("a key there now: %q", got)
	}
	// Half of one stays as it is.
	if err := os.Remove(want + ".pub"); err != nil {
		t.Fatal(err)
	}
	if got := fleetKeyToMake("", fleet); got != "" {
		t.Errorf("over half a key: %q", got)
	}
}
