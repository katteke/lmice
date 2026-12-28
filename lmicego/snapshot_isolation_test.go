//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"strings"

	"linuxmice/lmicego/lmiceroot"
)

// The tests never read the probe service's real snapshot (lmice-probe.service
// on the machine): lmice-go's reads and the shell
// scripts' caller (caller.sh's lmroot, which the tests run here) both point
// at an empty folder (testSnapshotDir, which a test may swap in a script for
// a folder of its own). Both are in the tests' own folder (TestMain), made
// only when this binary runs the tests: a stand-in started as this binary
// makes none, and none is left in the system's temporary folder.
var testSnapshotDir string

func init() { testIsolations = append(testIsolations, isolateFromTheMachine) }

func isolateFromTheMachine(own string) {
	dir := filepath.Join(own, "no-snapshot")
	if err := os.Mkdir(dir, 0o700); err != nil {
		panic(err)
	}
	testSnapshotDir = dir
	lmiceroot.SnapshotDir = dir
	lmiceroot.CallerScript = strings.ReplaceAll(lmiceroot.CallerScript, "/var/lib/lmice-probe", dir)
	portsShellProbe = lmiceroot.SnapshotReadOnly + lmiceroot.CallerScript + portsProbeText
	healthShellProbe = strings.ReplaceAll(healthShellProbe, "/var/lib/lmice-probe", dir)
	actorsScript = strings.ReplaceAll(actorsScript, "/var/lib/lmice-probe", dir)
	// Nor runs the machine's installed lmice-go: a probe script looks for it
	// on PATH, and a test's PATH starts from the real one. This lmice-go
	// answers nothing, so the shell probes run; a test that wants lmice-go
	// puts one in $HOME/.local/bin, which is looked at first.
	bin := filepath.Join(own, "no-lmice-go")
	if err := os.Mkdir(bin, 0o700); err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "lmice-go"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		panic(err)
	}
	os.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}
