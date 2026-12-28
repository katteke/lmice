package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/testhome"
)

// setTestHome points every way lmice finds the home folder at dir: HOME, which
// Go reads on Linux and macOS, and USERPROFILE, which os.UserHomeDir reads on
// Windows. A test that set HOME alone wrote into the real profile when run on
// Windows (2026-11-26: lmice debloat's test wrote its tweaks into a laptop's
// own fleet folder).
func setTestHome(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	// The fleet's list and key are then the home's, unless the test named
	// its own (throwawayHome names ones that do not exist).
	for _, k := range []string{"LINUXMICE_FLEET_CONFIG", "LINUXMICE_FLEET_KEY"} {
		if isNoFleet(os.Getenv(k)) {
			t.Setenv(k, "")
		}
	}
}

// throwawayHome gives the whole test binary a home of its own, on every
// system (testhome.Throwaway: Go's and Rust's caches kept, the shell's
// LMICE_ settings dropped, the XDG folders the home's), so a test that sets
// none still reaches nothing of the person's: the profile, lmice's settings,
// the fleet's list and its key. TestMain calls it before it sets its own
// settings, which it would otherwise drop.
func throwawayHome(dir string) {
	// The fleet's list and key are named outright, in a folder that does
	// not exist: a test that sets no home of its own finds no fleet and no
	// key, whatever else it changes. setTestHome drops them, so a test's own
	// home holds its fleet. (A test binary a test started again keeps the
	// test's.)
	if _, fresh := testhome.Throwaway(dir); fresh {
		os.Setenv("LINUXMICE_FLEET_CONFIG", noFleetConfig(dir))
		os.Setenv("LINUXMICE_FLEET_KEY", noFleetKey(dir))
	}
	if runtime.GOOS == "windows" {
		throwawayWindows()
	}
}

// noFleetConfig and noFleetKey are the fleet's list and key of the test
// binary's own folder dir, which never exist.
func noFleetConfig(dir string) string { return filepath.Join(dir, "no-fleet", "fleet.toml") }
func noFleetKey(dir string) string    { return filepath.Join(dir, "no-fleet", "id_ed25519") }

// isNoFleet: path is one of those, of this test binary or of the one that
// started it.
func isNoFleet(path string) bool {
	parent := filepath.Dir(path)
	return path != "" && filepath.Base(parent) == "no-fleet" && strings.HasPrefix(filepath.Base(filepath.Dir(parent)), "lmicego-audit-")
}

// throwawayWindows does the rest on a Windows PC: none of the PC's
// PowerShell, Task Scheduler or link.
func throwawayWindows() {
	// The tests are lmice-go's on Linux unless they say otherwise
	// (asWindows, asMac): on a Windows PC they would all take lmice.exe's
	// paths, since platform.NativeWindows follows the machine.
	platform.NativeWindows = false
	// Nor reaches this PC's own PowerShell or Task Scheduler: a test of
	// lmice.exe's paths has its stand-in for PowerShell in HOME's bin
	// (asWindows: this test binary as powershell.exe; a test without one
	// fails, it never reads or changes the PC), and registers no task.
	localPowerShell = func() string { return filepath.Join(os.Getenv("HOME"), "bin", "powershell.exe") }
	taskAdd = func(string, string, bool) error { return errors.New("a test registered a Task Scheduler task") }
	taskRemove = func(string) error { return errors.New("a test removed a Task Scheduler task") }
	// Nor reads this PC's tasks (no task is registered), starts one, or
	// stops the link that runs here (fleetname.go): a test says what it has.
	taskDefinition = func(string) string { return "" }
	taskStart = func(string) error { return errors.New("a test started a Task Scheduler task") }
	linkRuns = func() bool { return false }
	linkStopRunning = func() {}
}

// The tests themselves run with the throwaway home: os.UserHomeDir, the
// fleet's list and its key are never the person's.
func TestTheTestsHomeIsNotThePersons(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	// Home is in the test binary's own folder (lmicego-audit-*), not the
	// person's profile; on Windows the temporary folder is there too.
	own := filepath.Dir(home)
	if !strings.HasPrefix(filepath.Base(own), "lmicego-audit-") || own != testsOwnFolder {
		t.Fatalf("home %q is not in the test binary's own folder %q", home, testsOwnFolder)
	}
	if runtime.GOOS == "windows" && filepath.Dir(os.TempDir()) != own {
		t.Fatalf("the temporary folder %q is not the test binary's own", os.TempDir())
	}
	// The paths a test that sets none of its own reads: inside that
	// folder, and not there.
	inside := func(what, path string) {
		t.Helper()
		if rel, err := filepath.Rel(own, path); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			t.Errorf("%s %q is outside the test binary's own folder %q", what, path, own)
		}
		if _, err := os.Stat(path); err == nil {
			t.Errorf("%s %q exists", what, path)
		}
	}
	inside("the fleet's list", fleetConfigPath(""))
	inside("the fleet's key", fleetKeyPath())
}

// needsPOSIXShell skips, on a Windows PC, a test written for a Linux host:
// a probe in sh with that machine's tools (sudo, cat, awk), stand-ins for
// programs written as sh scripts (lmice.exe's own paths are simulated that
// way too), Unix paths, file modes and symbolic links. Git for Windows' sh is
// not that machine (one such test waited forever there). They run on Linux,
// where the release's checks run them all.
func needsPOSIXShell(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("written for a Linux host (sh, its stand-ins, Unix paths and modes): run on Linux")
	}
}

// linuxDeviceOnly skips, on a Windows PC, a test of a part that runs on a
// Linux device alone (a probe or script lmice sends there, or a command
// that works only there), saying which part and what of Linux it needs.
// lmice.exe never runs that part on Windows itself; Linux runs the test.
func linuxDeviceOnly(t *testing.T, why string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip(why + ": a Linux device's, run on Linux")
	}
}

// notWSL makes the kernel a plain Linux one for a test that runs a Go probe
// on a home of its own: the probes keep WSL for the shell probes, and the
// test is about what the Go probe reads, wherever the suite runs.
func notWSL(t *testing.T) {
	t.Helper()
	was := kernelIsWSL
	kernelIsWSL = func() bool { return false }
	t.Cleanup(func() { kernelIsWSL = was })
}

// linuxFrontDoor skips a Linux front-door test on non-Linux hosts
// (elsewhere lmice runs in GoOnly standalone mode).
func linuxFrontDoor(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the Linux front door runs on Linux only")
	}
}

// isPowerShellStandIn: this test binary was started as a test's stand-in for
// PowerShell on a Windows PC (placePowerShellStandIn).
func isPowerShellStandIn() bool {
	return runtime.GOOS == "windows" && strings.EqualFold(filepath.Base(os.Args[0]), "powershell.exe")
}

// powershellStandIn does on a Windows PC what asWindows' sh stand-in does on
// Linux: keeps its arguments, one per line, in HOME's ps.log and its stdin
// (the script) in ps.log.stdin, then prints HOME's answer. HOME is the
// folder above its bin.
func powershellStandIn() int {
	home := filepath.Dir(filepath.Dir(os.Args[0]))
	log := filepath.Join(home, "ps.log")
	var args strings.Builder
	for _, a := range os.Args[1:] {
		args.WriteString(a + "\n")
	}
	if err := os.WriteFile(log, []byte(args.String()), 0o644); err != nil {
		return 1
	}
	stdin, _ := io.ReadAll(os.Stdin)
	if err := os.WriteFile(log+".stdin", stdin, 0o644); err != nil {
		return 1
	}
	answer, _ := os.ReadFile(filepath.Join(home, "answer"))
	os.Stdout.Write(answer)
	return 0
}

// placePowerShellStandIn puts this test binary in bin as powershell.exe.
func placePowerShellStandIn(t *testing.T, bin string) {
	t.Helper()
	placeTestBinary(t, filepath.Join(bin, "powershell.exe"))
}
