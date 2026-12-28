package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/lmiceroot"
)

// physicalAt points the probe's readers at a folder of the test's own: its
// hwmon, the lockdown's mark, the probe service's snapshot and USBGuard's
// state.
func physicalAt(t *testing.T, state string) (dir string) {
	dir = t.TempDir()
	oldHwmon, oldMark, oldSnap, oldState := hwmonRoot, lockdownMark, lmiceroot.SnapshotDir, usbguardState
	t.Cleanup(func() {
		hwmonRoot, lockdownMark, lmiceroot.SnapshotDir, usbguardState = oldHwmon, oldMark, oldSnap, oldState
	})
	hwmonRoot, lockdownMark, lmiceroot.SnapshotDir = filepath.Join(dir, "hwmon"), filepath.Join(dir, "site-stick-lockdown"), filepath.Join(dir, "snap")
	usbguardState = func(context.Context) string { return state }
	for _, d := range []string{filepath.Join(hwmonRoot, "hwmon0"), filepath.Join(hwmonRoot, "hwmon1", "device"), lmiceroot.SnapshotDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func writePhysicalFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A PC with no intrusion switch and no lockdown says nothing; an alarm that
// is set, where the driver puts it or in its device folder, is a critical
// case-opened, with the file to clear.
func TestAnOpenedCaseIsCritical(t *testing.T) {
	physicalAt(t, "active")
	if got := physicalFacts(t.Context()); got != nil {
		t.Fatalf("nothing to say: %q", got)
	}
	writePhysicalFile(t, filepath.Join(hwmonRoot, "hwmon0", "intrusion0_alarm"), "0\n")
	writePhysicalFile(t, filepath.Join(hwmonRoot, "hwmon0", "temp1_input"), "40000\n")
	if got := physicalFacts(t.Context()); got != nil {
		t.Fatalf("an alarm that is not set: %q", got)
	}
	set := filepath.Join(hwmonRoot, "hwmon1", "device", "intrusion1_alarm")
	writePhysicalFile(t, set, "1\n")
	facts := physicalFacts(t.Context())
	if len(facts) != 1 || facts[0] != "case_opened="+set {
		t.Fatalf("%q", facts)
	}
	r := parseHealth("os=Linux\n" + strings.Join(facts, "\n"))
	r.Device = "box"
	evaluateHealth(&r)
	if r.Status != "critical" || !hasCode(r, "case-opened") {
		t.Fatalf("%+v", r.Findings)
	}
	for _, f := range r.Findings {
		if f.Code == "case-opened" && !strings.Contains(f.Fix, "echo 0 | sudo tee "+set) {
			t.Errorf("the fix does not clear it: %s", f.Fix)
		}
	}
}

// The box's probe says which alarm file is set, and that path goes into
// the fix's command line: anything but an alarm file of hwmon's is not
// taken, so a probe's answer cannot put a command there.
func TestACaseOpenedPathIsAnAlarmFileOnly(t *testing.T) {
	old := hwmonRoot
	t.Cleanup(func() { hwmonRoot = old })
	hwmonRoot = "/sys/class/hwmon"
	for path, want := range map[string]bool{
		"/sys/class/hwmon/hwmon0/intrusion0_alarm":           true,
		"/sys/class/hwmon/hwmon12/device/intrusion1_alarm":   true,
		"/sys/class/hwmon/hwmon0/intrusion0_alarm; reboot":   false,
		"/sys/class/hwmon/hwmon0/intrusion0_alarm $(id)":     false,
		"/sys/class/hwmon/hwmon0/../../../etc/shadow":        false,
		"/sys/class/hwmon/hwmon0/device/../intrusion0_alarm": false,
		"/sys/class/hwmon/hwmonX/intrusion0_alarm":           false,
		"/sys/class/hwmon/hwmon0/intrusion_alarm":            false,
		"/sys/class/hwmon/hwmon0/intrusion0_alarm\t":         false,
		"/sys/class/hwmon/hwmon0/intrusion0_alarm`id`":       false,
		"/tmp/hwmon0/intrusion0_alarm":                       false,
		"hwmon0/intrusion0_alarm":                            false,
		"":                                                   false,
	} {
		r := parseHealth("os=Linux\ncase_opened=" + path)
		r.Device = "box"
		evaluateHealth(&r)
		if got := len(r.CaseOpened) == 1 && hasCode(r, "case-opened"); got != want {
			t.Errorf("%q: taken %v, want %v (%+v)", path, got, want, r.Findings)
		}
	}
	// A line of its own is split off before this; the check alone takes no
	// newline either.
	if isIntrusionAlarm("/sys/class/hwmon/hwmon0/intrusion0_alarm\n") {
		t.Error("a path with a newline taken")
	}
}

// On a box the site stick locked down: USBGuard not running is critical; a
// device it blocked in the last 7 days is a warning that names it, an older
// one is not said; without the probe service's read it says so.
func TestALockedDownBoxSaysWhatUSBGuardBlocked(t *testing.T) {
	physicalAt(t, "active")
	writePhysicalFile(t, lockdownMark, "# site stick lockdown\n")
	facts := physicalFacts(t.Context())
	if strings.Join(facts, "\n") != "usb_lockdown=active\nusb_blocked_unread=1" {
		t.Fatalf("no snapshot: %q", facts)
	}
	r := parseHealth("os=Linux\n" + strings.Join(facts, "\n"))
	evaluateHealth(&r)
	if !hasCode(r, "usb-blocked-unread") || hasCode(r, "usb-lockdown-off") {
		t.Fatalf("%+v", r.Findings)
	}

	now := time.Now()
	writePhysicalFile(t, filepath.Join(lmiceroot.SnapshotDir, lmiceroot.USBBlockedFile), fmt.Sprintf(
		"%d|3|QEMU USB Keyboard|0627:0001|1-3\n%d|1|Old Disk|46f4:0001|1-4\n", now.Add(-time.Hour).Unix(), now.Add(-8*24*time.Hour).Unix()))
	facts = physicalFacts(t.Context())
	r = parseHealth("os=Linux\n" + strings.Join(facts, "\n"))
	r.Device = "box"
	evaluateHealth(&r)
	if r.Status != "warn" || !hasCode(r, "usb-blocked") || hasCode(r, "usb-blocked-unread") || len(r.USBBlocked) != 2 {
		t.Fatalf("%s: %+v", r.Status, r.Findings)
	}
	for _, f := range r.Findings {
		if f.Code != "usb-blocked" {
			continue
		}
		if !strings.Contains(f.Detail, "1 USB device(s)") || !strings.Contains(f.Detail, "QEMU USB Keyboard (0627:0001) on port 1-3") || !strings.Contains(f.Detail, "3 times") || strings.Contains(f.Detail, "Old Disk") {
			t.Errorf("detail: %s", f.Detail)
		}
		if !strings.Contains(f.Fix, "usbguard allow-device -p ID") {
			t.Errorf("fix: %s", f.Fix)
		}
	}
	if lines := strings.Join(physicalHealthLines(r.PhysicalState), "\n"); !strings.Contains(lines, "locked down: USBGuard active, 2 device(s) blocked") {
		t.Errorf("%s", lines)
	}

	usbguardState = func(context.Context) string { return "inactive" }
	r = parseHealth("os=Linux\n" + strings.Join(physicalFacts(t.Context()), "\n"))
	evaluateHealth(&r)
	if r.Status != "critical" || !hasCode(r, "usb-lockdown-off") {
		t.Fatalf("%+v", r.Findings)
	}
}

// The shell probe says the same as the Go probe, on the same files (the
// tests' own snapshot folder stands in for /var/lib/lmice-probe in both:
// snapshot_isolation_test.go).
func TestTheShellProbeReadsTheCaseAndTheLockdownToo(t *testing.T) {
	if !strings.HasSuffix(healthShellProbe, strings.ReplaceAll(physicalShellProbe, "/var/lib/lmice-probe", lmiceroot.SnapshotDir)) {
		t.Error("the shell probe does not end with the physical readers")
	}
	for _, want := range []string{"case_opened=", "/intrusion*_alarm", "/device/intrusion*_alarm", "/etc/site-stick-lockdown", "usb_lockdown=", "usb_blocked=", "usb_blocked_unread=1", "/var/lib/lmice-probe/" + lmiceroot.USBBlockedFile} {
		if !strings.Contains(physicalShellProbe, want) {
			t.Errorf("the shell probe lacks %q", want)
		}
	}
	if lockdownMark != "/etc/site-stick-lockdown" || hwmonRoot != "/sys/class/hwmon" {
		t.Error("the Go probe reads other files than the shell probe")
	}
}
