package main

import (
	"bytes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// inCall says what this test's PC has in use, and whether a person is at a
// terminal.
func inCall(t *testing.T, using string, atTerminal bool) {
	t.Helper()
	wasMic, wasUn, wasNative := micCamNow, unattended, platform.NativeWindows
	t.Cleanup(func() { micCamNow, unattended, platform.NativeWindows = wasMic, wasUn, wasNative })
	micCamNow = func(time.Time) string { return using }
	unattended = func() bool { return !atTerminal }
	platform.NativeWindows = true
	t.Setenv("LINUXMICE_HOLDS", filepath.Join(t.TempDir(), "holds.json"))
}

func TestACallHoldsThisPCForRunsWithoutATerminal(t *testing.T) {
	inCall(t, "the microphone (MicrosoftTeams)", false)
	why := heldNow(platform.DeviceName(""))
	if !strings.Contains(why, "the microphone (MicrosoftTeams) is in use") || !strings.Contains(why, "at a terminal") {
		t.Fatalf("in a call, unattended: %q", why)
	}
	if got := heldNow("another-device"); got != "" {
		t.Errorf("a call here holds another device: %q", got)
	}
}

func TestACallLeavesAPersonAtATerminalAlone(t *testing.T) {
	inCall(t, "the camera (Zoom.exe)", true)
	if why := heldNow(platform.DeviceName("")); why != "" {
		t.Errorf("a person at a terminal is held by a call: %q", why)
	}
}

func TestNoCallNoHold(t *testing.T) {
	inCall(t, "", false)
	if why := heldNow(platform.DeviceName("")); why != "" {
		t.Errorf("no call: %q", why)
	}
}

func TestTheUpdateWaitsForTheCallToEnd(t *testing.T) {
	inCall(t, "the microphone (MicrosoftTeams)", false)
	ran := false
	was := windowsUpdateRun
	t.Cleanup(func() { windowsUpdateRun = was })
	windowsUpdateRun = func(string) (string, error) { ran = true; return "", nil }
	var out bytes.Buffer
	if err := windowsSelfUpdate(cli.Options{Yes: true}, nil, strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	if ran || !strings.HasPrefix(out.String(), "held ") || !strings.Contains(out.String(), "the next lmice tools update tries again") {
		t.Errorf("ran %v, said %q", ran, out.String())
	}
}

func TestTheHoldListSaysACallHolds(t *testing.T) {
	inCall(t, "the microphone (MicrosoftTeams)", false)
	var out bytes.Buffer
	if err := runHold(cli.Options{}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "is in use (a call or recording)") || strings.Contains(out.String(), "No device is held") {
		t.Errorf("hold list: %q", out.String())
	}
}

func TestABuildFromTheCheckoutAlreadyInstalledBuildsNothing(t *testing.T) {
	inCall(t, "", true)
	dir := lmiceCheckoutAt(t)
	version, _, err := checkoutVersion(dir)
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	writeAt(t, filepath.Join(home, ".lmice", "lmice.exe"), "installed")
	wasSays, wasGo := installedSays, goRun
	t.Cleanup(func() { installedSays, goRun = wasSays, wasGo })
	installedSays = func(string) string { return "lmice " + version }
	goRun = func(string, []string, ...string) error { t.Fatal("built although current"); return nil }
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(t.TempDir(), "events.jsonl"))
	var out bytes.Buffer
	if err := windowsUpdateFromSource(cli.Options{Yes: true}, home, dir, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "current already "+version) || !strings.Contains(out.String(), "nothing was built") {
		t.Errorf("said %q", out.String())
	}
}
