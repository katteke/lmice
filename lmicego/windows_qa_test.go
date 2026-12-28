package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

func TestWantsCommandHelpBypassesFleetWordAndReach(t *testing.T) {
	for _, name := range []string{"guard", "handover", "workspace", "remove", "files", "checkouts"} {
		opts := cli.Options{Rest: []string{"--help"}}
		if !wantsCommandHelp(name, opts.Rest) {
			t.Errorf("wantsCommandHelp(%q, --help) = false, want true", name)
		}
		if !fleetFree(name, opts) {
			t.Errorf("fleetFree(%q, --help) = false, want true", name)
		}
		if reachWanted(name, opts) {
			t.Errorf("reachWanted(%q, --help) = true, want false", name)
		}
	}
}

func TestWindowsReleaseWorkForwardsRemoteToolsUpdate(t *testing.T) {
	oldWin := platform.NativeWindows
	t.Cleanup(func() { platform.NativeWindows = oldWin })
	platform.NativeWindows = true

	cases := []struct {
		opts cli.Options
		want bool
	}{
		{cli.Options{Rest: []string{"update"}}, true},
		{cli.Options{Rest: []string{"update", "lmice"}}, true},
		{cli.Options{Rest: []string{"update", "--from-source"}}, true},
		{cli.Options{Rest: []string{"update", "schedule", "on"}}, true},
		{cli.Options{Rest: []string{"update", "micedale"}}, false},
		{cli.Options{Devices: []string{"vps-head"}, Rest: []string{"update"}}, false},
		{cli.Options{Fleet: true, Rest: []string{"update"}}, false},
		{cli.Options{Devices: []string{"vps-head"}}, false},
	}
	for _, tc := range cases {
		if got := windowsReleaseWork("tools", tc.opts); got != tc.want {
			t.Errorf("windowsReleaseWork(tools, %+v) = %v, want %v", tc.opts, got, tc.want)
		}
	}
}

func TestControllersFirstMergesSameNameFleet(t *testing.T) {
	b := newControllerBox(t, "box1")
	platform.NativeWindows = true
	fleetFile := controllerCopyMark + "box1\n[fleet]\nname = \"home\"\ncontrollers = \"" + b.this + ", box1\"\n"
	if err := os.WriteFile(filepath.Join(b.folder, "home.toml"), []byte(fleetFile), 0o600); err != nil {
		t.Fatal(err)
	}
	fleetList := "schema_version = 1\n\n[[devices]]\nid = \"" + b.this + "\"\ntarget = \"tester@localhost\"\n\n[[devices]]\nid = \"box1\"\ntarget = \"tester@10.78.0.1\"\n"
	if err := os.WriteFile(filepath.Join(b.home, ".config", "linuxmice", "fleet.toml"), []byte(fleetList), 0o600); err != nil {
		t.Fatal(err)
	}
	existing := []reachFleet{{
		Name:    "home",
		Key:     filepath.Join(b.home, ".local", "state", "linuxmice", "reach", "home", "id_ed25519"),
		Devices: []reachDevice{{Name: "box2", SSH: "lmice@10.78.0.2"}},
	}}
	got := controllersFirst(existing, filepath.Join(b.home, ".local", "state", "linuxmice", "fleet", "id_ed25519"), "known")
	if len(got) != 1 {
		t.Fatalf("controllersFirst duplicated own fleet: got %d fleets (%+v)", len(got), got)
	}
	if len(got[0].Devices) != 2 || got[0].Devices[0].Name != "box1" || got[0].Devices[1].Name != "box2" {
		t.Fatalf("unexpected merged devices: %+v", got[0].Devices)
	}
}

func TestIntegrationExecutableCrossPlatform(t *testing.T) {
	dir := t.TempDir()
	name := "fake-tool"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !integrationExecutable(p) {
		t.Fatalf("integrationExecutable(%q) = false, want true", p)
	}
	t.Setenv("PATH", dir)
	if found := integrationBinary("fake-tool", dir); found != p {
		t.Fatalf("integrationBinary(fake-tool) = %q, want %q", found, p)
	}
}
