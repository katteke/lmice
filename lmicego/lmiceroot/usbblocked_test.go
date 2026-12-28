package lmiceroot

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// usbguardAuditSample are lines of USBGuard's audit file as Debian 13's
// usbguard 1.1 writes them (read back from the site stick's VM test on
// 2026-12-08, the times changed), one in ISO 8601 as other versions may.
func usbguardAuditSample(kbd, disk, old time.Time) string {
	stamp := func(t time.Time) string { return fmt.Sprintf("%d.%03d", t.Unix(), t.Nanosecond()/1e6) }
	kbdLine := func(t time.Time) string {
		return "[" + stamp(t) + "] (A) uid=0 pid=609 result='SUCCESS' device.system_name='/devices/pci0000:00/0000:00:04.0/usb1/1-1' target.new='block' device.rule='block id 0627:0001 serial \"68284-0000:00:04.0-1\" name \"QEMU USB Keyboard\" hash \"kEQfNViA+vWCUZ1BZjHsJCXCfGMJJG5mB12YrxPbbGs=\" parent-hash \"RAoFFbYf/KvLFlugqasSHbVw4bRPRWOkutI4A/2Fg+o=\" via-port \"1-1\" with-interface 03:01:01 with-connect-type \"unknown\"' target.old='block' type='Policy.Device.Update' \n"
	}
	return kbdLine(old) + kbdLine(kbd) + kbdLine(kbd.Add(-time.Hour)) +
		// The keyboard's insertion: a rule, no decision.
		"[" + stamp(kbd) + "] (A) uid=0 pid=609 result='SUCCESS' device.rule='block id 0627:0001 serial \"68284-0000:00:04.0-1\" name \"QEMU USB Keyboard\" via-port \"1-1\" with-interface 03:01:01 with-connect-type \"unknown\"' device.system_name='/devices/pci0000:00/0000:00:04.0/usb1/1-1' type='Device.Insert' \n" +
		"[" + disk.Format("2006-01-02T15:04:05.000Z07:00") + "] uid=0 pid=611 result='SUCCESS' device.system_name='/devices/pci0000:00/0000:00:04.0/usb2/2-3' target.new='reject' device.rule='reject id 46f4:0001 serial \"1-0000:00:04.0-3\" name \"QEMU USB HAR|DDRIVE\" via-port \"2-3\" with-interface 08:06:50 with-connect-type \"unknown\"' type='Policy.Device.Update'\n" +
		"[" + stamp(disk) + "] (A) uid=0 pid=609 result='SUCCESS' device.system_name='/devices/pci0000:00/0000:00:04.0/usb1/1-2' target.new='allow' device.rule='allow id 08e6:4433 serial \"1-0000:00:04.0-2\" name \"QEMU USB CCID\" via-port \"1-2\" with-interface 0b:00:00 with-connect-type \"unknown\"' target.old='block' type='Policy.Device.Update' \n" +
		"[" + stamp(disk) + "] (A) uid=0 pid=609 result='SUCCESS' type='Daemon.Start'\n" +
		"not an audit line\n"
}

// A block or a reject is read with its device's name, id and port; an
// allow, a daemon's start and a line that is not USBGuard's are not.
func TestUSBGuardsAuditLinesAreReadForItsBlocks(t *testing.T) {
	now := time.Date(2026, 12, 8, 14, 0, 0, 0, time.FixedZone("CET", 3600))
	var got []USBBlock
	for _, line := range strings.Split(usbguardAuditSample(now, now, now.Add(-10*24*time.Hour)), "\n") {
		if b, ok := ParseUSBGuardAudit(line); ok {
			got = append(got, b)
		}
	}
	if len(got) != 4 {
		t.Fatalf("got %d blocks, want 4: %+v", len(got), got)
	}
	if b := got[1]; b.Name != "QEMU USB Keyboard" || b.ID != "0627:0001" || b.Port != "1-1" || !b.At.Equal(now) {
		t.Errorf("the keyboard: %+v", b)
	}
	if b := got[3]; b.Name != "QEMU USB HARDDRIVE" || b.ID != "46f4:0001" || b.Port != "2-3" {
		t.Errorf("the disk, | left out of its name: %+v", b)
	}
	// A rule's quote inside the field: \' kept as '.
	b, ok := ParseUSBGuardAudit("[2026-12-08T14:00:00.000+01:00] target.new='block' device.rule='block id 1234:5678 name \"Bob\\'s key\" via-port \"2-1\"'")
	if !ok || b.Name != "Bob's key" {
		t.Errorf("%+v %v", b, ok)
	}
	// A key that only ends in target.new is not it.
	if _, ok := ParseUSBGuardAudit("[2026-12-08T14:00:00.000+01:00] xtarget.new='block' device.rule='block id 1234:5678'"); ok {
		t.Error("xtarget.new read as target.new")
	}
}

// A device's name and serial are its own to choose, and USBGuard writes a '
// in them as it is: a name that holds target.new='allow', via-port "9-9" or
// name "X" is a name, nothing more, and the block is read with its real
// port and name.
func TestADevicesOwnNameCannotHideOrChangeItsBlock(t *testing.T) {
	const stamp = "[1796731010.425] (A) uid=0 pid=609 result='SUCCESS' "
	for _, tc := range []struct {
		line, name, port, serial string
	}{
		// The name first holds an allow, the line's own block after it.
		{stamp + `device.rule='block id 0627:0001 serial "1" name "a' target.new='allow' x='" via-port "1-1" with-interface 03:01:01' target.new='block' type='Policy.Device.Update'`,
			"a' target.new='allow' x='", "1-1", "1"},
		// The same with target.new first.
		{stamp + `target.new='block' device.rule='block id 0627:0001 serial "1" name "a' target.new='allow'" via-port "1-1" with-interface 03:01:01' type='Policy.Device.Update'`,
			"a' target.new='allow'", "1-1", "1"},
		// A serial that holds a port and a name, and a name with an
		// escaped " that holds a port: the rule's own come after.
		{stamp + `target.new='block' device.rule='block id 0627:0001 serial "x via-port \"7-7\" name \"Fake\"" name "K \" via-port \"8-8" via-port "1-2" with-interface 03:01:01'`,
			`K " via-port "8-8`, "1-2", `x via-port "7-7" name "Fake"`},
		// Bytes USBGuard writes as \xHH, and a backslash.
		{stamp + `target.new='reject' device.rule='reject id 0627:0001 name "Ger\xc3\xa4t \\ 1" via-port "2-1"'`,
			`Gerät \ 1`, "2-1", ""},
	} {
		d, ok := parseUSBGuardDecision(tc.line)
		if !ok || d.allow {
			t.Errorf("%s: not read as a block: %+v %v", tc.line, d, ok)
			continue
		}
		if d.Name != tc.name || d.Port != tc.port || d.ID != "0627:0001" {
			t.Errorf("%s: %+v", tc.line, d.USBBlock)
		}
		if attrs := ruleAttrs(auditFields(tc.line[strings.IndexByte(tc.line, ']')+1:])["device.rule"]); attrs["serial"] != tc.serial {
			t.Errorf("%s: serial %q", tc.line, attrs["serial"])
		}
	}
	// Words of a rule read left to right: a set, with an operator or not,
	// is one attribute's value.
	a := ruleAttrs(`allow id 1d6b:0002 with-interface one-of { 09:00:00 09:00:01 } name "hub" via-port "usb1" with-interface 03:01:01`)
	if a["id"] != "1d6b:0002" || a["with-interface"] != "09:00:00 09:00:01" || a["name"] != "hub" || a["via-port"] != "usb1" {
		t.Errorf("%q", a)
	}
	// A string that is not closed ends the rule.
	if a := ruleAttrs(`block id 1:2 name "open via-port "1-1"`); a["via-port"] != "" || a["id"] != "1:2" {
		t.Errorf("%q", a)
	}
}

// A device allowed on purpose (usbguard allow-device -p ID) is no longer
// said; a device blocked again after its allow is, and an allow of another
// device, or of one that only shares its name, id and port, ends nothing.
func TestAnAllowOnPurposeEndsThatDevicesBlocks(t *testing.T) {
	at := func(t time.Time) string { return fmt.Sprintf("[%d.000] (A) uid=0 pid=609 result='SUCCESS' ", t.Unix()) }
	rule := func(target, hash string) string {
		return target + ` id 46f4:0001 serial "1-0000:00:10.0-4" name "QEMU USB HARDDRIVE" hash "` + hash + `" parent-hash "P" via-port "1-4" with-interface 08:06:50 with-connect-type "unknown"`
	}
	line := func(t time.Time, target, hash string) string {
		return at(t) + "device.system_name='/devices/pci0000:00/0000:00:10.0/usb1/1-4' target.new='" + target + "' device.rule='" + rule(target, hash) + "' target.old='block' type='Policy.Device.Update'"
	}
	now := time.Now()
	read := func(lines ...string) []USBBlock {
		var ds []usbDecision
		for _, l := range lines {
			if d, ok := parseUSBGuardDecision(l); ok {
				ds = append(ds, d)
			}
		}
		return USBBlockedSince(usbBlocksNotAllowed(ds), now.Add(-USBBlockedWindow))
	}
	b1, b2, allow := now.Add(-3*time.Hour), now.Add(-2*time.Hour), now.Add(-time.Hour)
	if got := read(line(b1, "block", "H"), line(b2, "block", "H"), line(allow, "allow", "H")); len(got) != 0 {
		t.Errorf("allowed after its blocks, still said: %+v", got)
	}
	if got := read(line(b1, "block", "H"), line(allow, "allow", "H"), line(now, "block", "H")); len(got) != 1 || !got[0].At.Equal(time.Unix(now.Unix(), 0)) || got[0].Times != 1 {
		t.Errorf("blocked again after the allow: %+v", got)
	}
	// Another device with the same name, id and port but other descriptors
	// (its hash): its allow is not the blocked one's.
	if got := read(line(b1, "block", "H"), line(allow, "allow", "OTHER")); len(got) != 1 {
		t.Errorf("an allow of a look-alike ended the block: %+v", got)
	}
}

// USBGuard's own audit log of the site stick's VM test (vm-test.sh uefi,
// 2026-12-08): a keyboard and a disk plugged in and blocked, then the disk
// allowed with usbguard allow-device -p (its allow's device.rule still says
// block; target.new says allow). The keyboard is read, the disk is not.
func TestARealAllowOnPurposeEndsTheDisksBlock(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "usbguard-audit-vm.log"))
	if err != nil {
		t.Fatal(err)
	}
	var ds []usbDecision
	for _, line := range strings.Split(string(raw), "\n") {
		if d, ok := parseUSBGuardDecision(line); ok {
			ds = append(ds, d)
		}
	}
	got := USBBlockedSince(usbBlocksNotAllowed(ds), time.Unix(0, 0))
	if len(got) != 1 || got[0].Name != "QEMU USB Keyboard" || got[0].Port != "1-1" || got[0].ID != "0627:0001" {
		t.Fatalf("%+v", got)
	}
}

// One line per device in the window, its last time and how often, the
// newest first; what is older than the window is left out.
func TestUSBBlockedSinceIsOnePerDeviceNewestFirst(t *testing.T) {
	now := time.Now()
	var blocks []USBBlock
	for _, line := range strings.Split(usbguardAuditSample(now.Add(-time.Hour), now.Add(-2*time.Hour), now.Add(-8*24*time.Hour)), "\n") {
		if b, ok := ParseUSBGuardAudit(line); ok {
			blocks = append(blocks, b)
		}
	}
	got := USBBlockedSince(blocks, now.Add(-USBBlockedWindow))
	if len(got) != 2 || got[0].Name != "QEMU USB Keyboard" || got[0].Times != 2 || got[1].Name != "QEMU USB HARDDRIVE" || got[1].Times != 1 {
		t.Fatalf("%+v", got)
	}
	if got[0].At.Unix() != now.Add(-time.Hour).Unix() {
		t.Errorf("the keyboard's last block: %v", got[0].At)
	}
	var many []USBBlock
	for i := range 30 {
		many = append(many, USBBlock{At: now, Times: 1, ID: "0000:" + string(rune('a'+i))})
	}
	if n := len(USBBlockedSince(many, now.Add(-time.Hour))); n != usbBlockedMax {
		t.Errorf("%d devices kept, want %d", n, usbBlockedMax)
	}
}

// The snapshot's take reads the audit file and its rotated copy; without
// either (no USBGuard) it is empty, not an error.
func TestTheSnapshotTakesUSBGuardsBlocks(t *testing.T) {
	dir := t.TempDir()
	old := usbguardAuditLog
	t.Cleanup(func() { usbguardAuditLog = old })
	usbguardAuditLog = []string{filepath.Join(dir, "audit.log.1"), filepath.Join(dir, "audit.log")}
	if got, err := takeUSBBlocked(context.Background()); err != nil || got != "" {
		t.Fatalf("no audit log: %q %v", got, err)
	}
	now := time.Now()
	if err := os.WriteFile(usbguardAuditLog[1], []byte(usbguardAuditSample(now.Add(-time.Minute), now.Add(-time.Hour), now.Add(-30*24*time.Hour))), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := takeUSBBlocked(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(got), "\n")
	if len(lines) != 2 || !strings.HasSuffix(lines[0], "|2|QEMU USB Keyboard|0627:0001|1-1") || !strings.HasSuffix(lines[1], "|1|QEMU USB HARDDRIVE|46f4:0001|2-3") {
		t.Fatalf("%q", got)
	}
}
