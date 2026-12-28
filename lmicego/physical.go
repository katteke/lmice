package main

// A box's physical lockdown in lmice health, and so in Attention: what the
// site stick's lockdown (tools/site-stick/lockdown.sh) leaves to watch.
//
//   - case-opened (critical): the board's chassis intrusion switch is set
//     (/sys/class/hwmon/*/intrusion*_alarm is 1). It stays set until it is
//     cleared; most PCs have no such switch, or a driver that does not show
//     it, and then nothing is said.
//   - usb-lockdown-off (critical): USBGuard is not running on a box the
//     stick locked down (/etc/site-stick-lockdown): every USB device works.
//   - usb-blocked (warn): USBGuard blocked a USB device in the last 7 days
//     (its audit log, read by lmice-probe.service: lmiceroot/usbblocked.go):
//     someone plugged it in at the box.
//   - usb-blocked-unread (warn): a locked-down box whose blocks are not read
//     (no snapshot of the probe service's with them).
//
// The readings are judged here, by the caller, as the rest of health.

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/lmiceroot"
)

// PhysicalState is a box's physical lockdown in a health report; every
// field is left out where there is nothing to say.
type PhysicalState struct {
	// CaseOpened are the chassis intrusion alarms that are set, each the
	// hwmon file that says so.
	CaseOpened []string `json:"case_opened,omitempty"`
	// USBLockdown is USBGuard's state (systemctl is-active) on a box the
	// site stick locked down, "" on any other machine.
	USBLockdown string `json:"usb_lockdown,omitempty"`
	// USBBlocked are the devices USBGuard blocked in the last 7 days.
	USBBlocked []USBBlocked `json:"usb_blocked,omitempty"`
	// USBBlockedUnread: a locked-down box whose blocks were not read.
	USBBlockedUnread bool `json:"usb_blocked_unread,omitempty"`
}

// USBBlocked is one device USBGuard blocked: its last time (RFC 3339), how
// often in the window, and the device as USBGuard's rule names it.
type USBBlocked struct {
	At    string `json:"at"`
	Times int    `json:"times"`
	Name  string `json:"name"`
	ID    string `json:"id"`
	Port  string `json:"port"`
}

// hwmonRoot and lockdownMark are where the probe looks (tests point them
// elsewhere); usbguardActive is systemctl is-active usbguard's answer.
var (
	hwmonRoot     = "/sys/class/hwmon"
	lockdownMark  = "/etc/site-stick-lockdown"
	usbguardState = func(ctx context.Context) string {
		state := strings.TrimSpace(commandOutput(ctx, probeEnv(), "systemctl", "is-active", "usbguard"))
		if state == "" {
			state = "unknown"
		}
		return state
	}
)

// physicalFacts are this Linux machine's physical facts: case_opened=FILE
// for each chassis intrusion alarm that is set; on a box the site stick
// locked down, usb_lockdown=STATE, then usb_blocked=UNIX|TIMES|NAME|ID|PORT
// for each device in the probe service's read, or usb_blocked_unread=1
// without one.
func physicalFacts(ctx context.Context) []string {
	var facts []string
	alarms, _ := filepath.Glob(filepath.Join(hwmonRoot, "hwmon*", "intrusion*_alarm"))
	older, _ := filepath.Glob(filepath.Join(hwmonRoot, "hwmon*", "device", "intrusion*_alarm"))
	for _, a := range append(alarms, older...) {
		if v, ok := readText(a); ok && strings.TrimSpace(v) == "1" {
			facts = append(facts, "case_opened="+a)
		}
	}
	if _, err := os.Stat(lockdownMark); err != nil {
		return facts
	}
	facts = append(facts, "usb_lockdown="+usbguardState(ctx))
	raw, err := os.ReadFile(filepath.Join(lmiceroot.SnapshotDir, lmiceroot.USBBlockedFile))
	if err != nil {
		return append(facts, "usb_blocked_unread=1")
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if line != "" {
			facts = append(facts, "usb_blocked="+line)
		}
	}
	return facts
}

// physicalShellProbe is physicalFacts for the shell probe; Linux only, not
// WSL.
const physicalShellProbe = `if [ "$os" = Linux ] && [ -z "$wsl" ]; then
  for f in /sys/class/hwmon/hwmon*/intrusion*_alarm; do
    [ -r "$f" ] && [ "$(cat "$f" 2>/dev/null)" = 1 ] && echo "case_opened=$f"
  done
  for f in /sys/class/hwmon/hwmon*/device/intrusion*_alarm; do
    [ -r "$f" ] && [ "$(cat "$f" 2>/dev/null)" = 1 ] && echo "case_opened=$f"
  done
  if [ -e /etc/site-stick-lockdown ]; then
    echo "usb_lockdown=$(systemctl is-active usbguard 2>/dev/null || true)"
    if [ -r /var/lib/lmice-probe/usb-blocked ]; then
      sed -n 's/^./usb_blocked=&/p' /var/lib/lmice-probe/usb-blocked
    else
      echo usb_blocked_unread=1
    fi
  fi
fi
`

// intrusionAlarmFile is a chassis intrusion alarm under hwmonRoot, where
// the probe looks for one.
var intrusionAlarmFile = regexp.MustCompile(`^hwmon[0-9]+(/device)?/intrusion[0-9]+_alarm$`)

// isIntrusionAlarm: path is hwmonRoot/hwmonN/intrusionM_alarm or
// hwmonRoot/hwmonN/device/intrusionM_alarm, and nothing else.
func isIntrusionAlarm(path string) bool {
	rest, ok := strings.CutPrefix(filepath.ToSlash(path), filepath.ToSlash(hwmonRoot)+"/")
	return ok && intrusionAlarmFile.MatchString(rest)
}

// parsePhysical reads one fact; false when the key is not one of these.
func parsePhysical(s *PhysicalState, key, value string, fields []string) bool {
	switch key {
	case "case_opened":
		// The path goes into the fix's command line: only an alarm file of
		// hwmon's, as the probe finds them, is taken.
		if isIntrusionAlarm(value) {
			s.CaseOpened = append(s.CaseOpened, value)
		}
	case "usb_lockdown":
		s.USBLockdown = value
		if s.USBLockdown == "" {
			s.USBLockdown = "unknown"
		}
	case "usb_blocked":
		if len(fields) < 5 {
			return true
		}
		unix, err := strconv.ParseInt(fields[0], 10, 64)
		times, err2 := strconv.Atoi(fields[1])
		if err != nil || err2 != nil {
			return true
		}
		s.USBBlocked = append(s.USBBlocked, USBBlocked{At: time.Unix(unix, 0).UTC().Format(time.RFC3339), Times: times, Name: fields[2], ID: fields[3], Port: fields[4]})
	case "usb_blocked_unread":
		s.USBBlockedUnread = value == "1"
	default:
		return false
	}
	return true
}

// physicalFindings judges them on device at now.
func physicalFindings(device string, s PhysicalState, now time.Time) []Finding {
	var findings []Finding
	if len(s.CaseOpened) > 0 {
		var clear []string
		for _, a := range s.CaseOpened {
			clear = append(clear, "echo 0 | sudo tee "+a)
		}
		findings = append(findings, Finding{Severity: "critical", Code: "case-opened",
			Detail: "the case was opened: its chassis intrusion switch is set (" + strings.Join(s.CaseOpened, ", ") + ")",
			Fix:    fmt.Sprintf("look at %s and what is plugged into it; once it is known who opened it, clear the switch on %s: %s (the next opening sets it again)", device, device, strings.Join(clear, "; "))})
	}
	if s.USBLockdown != "" && s.USBLockdown != "active" {
		findings = append(findings, Finding{Severity: "critical", Code: "usb-lockdown-off",
			Detail: "USBGuard is " + s.USBLockdown + " on a box the site stick locked down: every USB device plugged in works, a keyboard and a USB disk too",
			Fix:    fmt.Sprintf("on %[1]s, as root: systemctl enable --now usbguard; journalctl -u usbguard says when it stopped, and lmice changes -d %[1]s who changed it", device)})
	}
	var recent []string
	for _, b := range s.USBBlocked {
		at, err := time.Parse(time.RFC3339, b.At)
		if err != nil || now.Sub(at) > lmiceroot.USBBlockedWindow {
			continue
		}
		what := cmp.Or(b.Name, "a USB device")
		if b.ID != "" {
			what += " (" + b.ID + ")"
		}
		if b.Port != "" {
			what += " on port " + b.Port
		}
		what += ", " + at.Local().Format("2006-01-02 15:04")
		if b.Times > 1 {
			what += fmt.Sprintf(", %d times", b.Times)
		}
		recent = append(recent, what)
	}
	if len(recent) > 0 {
		findings = append(findings, Finding{Severity: "warn", Code: "usb-blocked",
			Detail: fmt.Sprintf("USBGuard blocked %d USB device(s) in the last 7 days, plugged in at the box: %s", len(recent), strings.Join(recent, "; ")),
			Fix:    fmt.Sprintf("find out who plugged it in at %[1]s; a device of yours is allowed over SSH, as root on %[1]s: usbguard list-devices --blocked, then usbguard allow-device -p ID (a device allowed so is no longer said here; any other for 7 days)", device)})
	}
	if s.USBBlockedUnread {
		findings = append(findings, Finding{Severity: "warn", Code: "usb-blocked-unread",
			Detail: "the USB devices USBGuard blocked could not be read: no read of lmice-probe.service's with them (root's reads every 15 minutes)",
			Fix:    fmt.Sprintf("lmice root install -d %s --probe -y (a person's step, once; again where the probe service is older than this lmice)", device)})
	}
	return findings
}

// physicalHealthLines are the human report's lines for them.
func physicalHealthLines(s PhysicalState) []string {
	var lines []string
	for _, a := range s.CaseOpened {
		lines = append(lines, "  case     OPENED: "+a+" is set")
	}
	if s.USBLockdown != "" {
		state := "USBGuard " + s.USBLockdown
		switch {
		case s.USBBlockedUnread:
			state += ", its blocks not read"
		case len(s.USBBlocked) > 0:
			state += fmt.Sprintf(", %d device(s) blocked in the last 7 days", len(s.USBBlocked))
		default:
			state += ", nothing blocked in the last 7 days"
		}
		lines = append(lines, "  usb      locked down: "+state)
	}
	return lines
}
