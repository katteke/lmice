package main

import (
	"errors"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Run as lmice-go (the fleet's probes and timers), this program runs
// directly without module refusals.
func TestLmiceGoRunsDirectly(t *testing.T) {
	linuxFrontDoor(t)
	modulesTestHome(t)
	oldName := frontDoorName
	t.Cleanup(func() { frontDoorName = oldName })
	frontDoorName = func() string { return "/usr/bin/lmice-go" }
	for _, args := range [][]string{{"clean", "--emergency", "--auto", "--yes"}, {"backups", "usb", "--auto"}, {"vault"}} {
		got, err := frontDoor(args)
		if err != nil || !slices.Equal(got, args) {
			t.Fatalf("%q: %q %v", args, got, err)
		}
	}
}

// `devices` is fleet list, `devices check` fleet status, `emergency` rescue
// status, `switch` workspace switch, and `map` workspace map.
func TestFrontDoorReadsTheDevicesWord(t *testing.T) {
	for _, c := range []struct{ in, want []string }{
		{[]string{"devices"}, []string{"fleet", "list"}},
		{[]string{"devices", "-o", "json"}, []string{"fleet", "list", "-o", "json"}},
		{[]string{"devices", "check", "-d", "box"}, []string{"fleet", "status", "-d", "box"}},
		{[]string{"devices", "status"}, []string{"fleet", "status"}},
		{[]string{"emergency"}, []string{"rescue", "status"}},
		{[]string{"map", "-o", "json"}, []string{"workspace", "map", "-o", "json"}},
		{[]string{"switch", "server1", "-n"}, []string{"workspace", "switch", "server1", "-n"}},
		{[]string{"describe", "devices"}, []string{"describe", "devices"}},
	} {
		got := devicesWord(c.in)
		if !slices.Equal(got, c.want) {
			t.Errorf("%q: %q, want %q", c.in, got, c.want)
		}
	}
}

// A command of a module that is off here is refused before dispatch, with
// the way to turn it on: built-in commands and integration words alike.
// Its help is still shown, and core commands run.
func TestFrontDoorRefusesACommandOfAModuleThatIsOff(t *testing.T) {
	linuxFrontDoor(t)
	home := modulesTestHome(t)
	for _, args := range [][]string{{"vault"}, {"-o", "json", "vault", "list"}, {"-yo", "json", "malware"}, {"skills", "--fleet"}} {
		_, err := frontDoor(args)
		var bare bareError
		if !errors.As(err, &bare) || cli.ExitCode(err) != 1 {
			t.Fatalf("%q: %v", args, err)
		}
		if !strings.Contains(err.Error(), "module") || !strings.Contains(err.Error(), "is off on this device; turn it on with: lmice modules on ") {
			t.Errorf("%q: %v", args, err)
		}
	}
	for _, args := range [][]string{{"vault", "--help"}, {"help", "vault"}, {"flows"}, {"rescue"}, {"modules", "on", "vault", "-n"}} {
		if _, err := frontDoor(args); err != nil {
			t.Errorf("%q: %v", args, err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, "modules.toml"), []byte(modulesFreshFile()+"on = [\"vault\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := frontDoor([]string{"vault"}); err != nil {
		t.Fatalf("vault, switched on: %v", err)
	}
}
