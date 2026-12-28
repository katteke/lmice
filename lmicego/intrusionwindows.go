package main

// lmice intrusion on Windows: a Windows PC over its own OpenSSH, and the
// Windows a WSL device runs on through WSL's interop (as lmice tweaks reads
// them, ADR 0122), by one read-only PowerShell call (intrusion-windows.ps1:
// on a PC's stdin, through WSL's interop as -EncodedCommand). It prints the Linux probe's lines (logins from
// the OpenSSH server's log, the keys that may log in, the administrators,
// start-up places) and adds Windows Defender's state and detections and
// Remote Desktop logons where the Security log may be read. The findings
// are judged by intrusion's rules (intrusion.go); what it may not read
// without an administrator is said, with the step that would let it.

import (
	"cmp"
	_ "embed"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

//go:embed intrusion-windows.ps1
var intrusionWindowsProbe string

// intrusionWindowsMark is the line after which a WSL device's probe prints
// its Windows' answer.
const intrusionWindowsMark = "@@lmice-intrusion-windows"

// wslIntrusionSeconds is what the Windows part of a WSL device gets: the
// Linux part took 8.5 to 18.6 s for a whole fleet, and both
// fit the probe's 90 s.
const wslIntrusionSeconds = 45

// DefenderState is Windows Defender's own state (Get-MpComputerStatus).
type DefenderState struct {
	// Mode: AMRunningMode, Normal, Passive or EDR Block Mode while it is
	// on (Microsoft's words).
	Mode          string `json:"mode"`
	RealTime      bool   `json:"real_time"`
	Antivirus     bool   `json:"antivirus"`
	SignatureDays int    `json:"signature_days"`
}

// Threat is one detection of Windows Defender (Get-MpThreatDetection, its
// name and severity from Get-MpThreat).
type Threat struct {
	Name     string `json:"name"`
	Path     string `json:"path,omitempty"`
	Detected string `json:"detected"`
	// Status: what Defender did, in its own words (Quarantined, Allowed ...).
	Status string `json:"status"`
	// Handled: removed, quarantined, cleaned or blocked.
	Handled bool `json:"handled"`
	// Level: Defender's severity (Low, Moderate, High, Severe).
	Level    string `json:"level,omitempty"`
	Executed bool   `json:"executed,omitempty"`
	// Known: why a person said this one detection happened (lmice intrusion
	// known --threat, intrusion/threats.toml); a stopped one is then not
	// raised.
	Known string `json:"known,omitempty"`
}

// threatStatus is MSFT_MpThreatDetection's ThreatStatusID; 2, 3, 4 and 6
// mean Defender dealt with it.
var threatStatus = map[int]string{0: "Unknown", 1: "Detected", 2: "Cleaned", 3: "Quarantined", 4: "Removed", 5: "Allowed", 6: "Blocked",
	102: "QuarantineFailed", 103: "RemoveFailed", 104: "AllowFailed", 105: "Abandoned", 107: "BlockedFailed"}

// threatLevel is MSFT_MpThreat's SeverityID.
var threatLevel = map[int]string{1: "Low", 2: "Moderate", 3: "High", 4: "Severe"}

// intrusionWindowsScript is the reader with the window set above it and its
// comment lines left out: through WSL's interop it is one command line,
// which Windows caps at 32,767 characters (the script has no here-strings,
// so a line starting with # is always a comment).
func intrusionWindowsScript(days int) string {
	return fmt.Sprintf("$days = %d\n", days) + withoutComments(intrusionWindowsProbe)
}

// readWindowsIntrusion reads a Windows PC over its own SSH (PowerShell, the
// script on its stdin, as every Windows read).
func readWindowsIntrusion(m Machine, this string, days int) IntrusionDevice {
	raw, err := wholeAnswer(m, this, "", windowsIntrusionReader(days), 90*time.Second)
	if err != nil {
		d := emptyIntrusion(m.ID)
		d.System, d.Status, d.Detail = "windows", "unreachable", err.Error()
		return d
	}
	d := parseIntrusion(m.ID, raw)
	d.ssh = parseSSHFacts(m.ID, raw)
	readClickFixStarts(&d, raw)
	return d
}

// windowsIntrusionReader is a Windows PC's read for lmice intrusion and
// lmice ssh, in one call as on Linux (probeWithSSH): intrusion's reader,
// then who can reach what (ports.ps1) and Windows' own sshd
// (ssh-windows.ps1), each in a scope of its own and without comment lines.
func windowsIntrusionReader(days int) string {
	return intrusionWindowsScript(days) + "& {\n" + withoutComments(portsWindowsProbe) + "}\n& {\n" + withoutComments(sshWindowsProbe) + "}\n"
}

// withoutComments is a PowerShell script without its comment lines and
// indentation (none of lmice's has a here-string, so a line starting with #
// is a comment and leading blanks mean nothing): the intrusion and SSH
// readers together then fit one command line when lmice.exe reads its own
// PC.
func withoutComments(script string) string {
	var b strings.Builder
	for _, line := range strings.Split(script, "\n") {
		if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "#") {
			b.WriteString(t + "\n")
		}
	}
	return b.String()
}

// wslWindowsIntrusion is the Windows part of a WSL device's answer.
func wslWindowsIntrusion(device, raw string) IntrusionDevice {
	d := parseIntrusion(device, raw)
	readClickFixStarts(&d, raw)
	if d.Status == "error" {
		d.System = "windows"
		d.Detail = fmt.Sprintf("Windows did not answer to the end (WSL interop off, no Windows session running WSL, or the reader stopped at its %d s)", wslIntrusionSeconds)
	}
	return d
}

// parseThreat reads threat=EPOCH|NAME|RESOURCE|STATUS_ID|SEVERITY_ID|EXECUTED.
func parseThreat(f []string) (Threat, bool) {
	if len(f) != 6 {
		return Threat{}, false
	}
	at, err := strconv.ParseInt(f[0], 10, 64)
	status, err2 := strconv.Atoi(f[3])
	if err != nil || err2 != nil {
		return Threat{}, false
	}
	level, _ := strconv.Atoi(f[4])
	t := Threat{Name: cmp.Or(f[1], "a threat Defender did not name"), Path: f[2], Detected: stamp(at), Level: threatLevel[level], Executed: f[5] == "True"}
	t.Status = threatStatus[status]
	if t.Status == "" {
		t.Status = fmt.Sprintf("status %d", status)
	}
	t.Handled = status == 2 || status == 3 || status == 4 || status == 6
	return t, true
}

// judgeThreats raises Defender's detections: one it did not deal with, or
// one that ran, is critical, explained or not; one it dealt with is a
// warning, since it got onto the machine somehow, unless a person explained
// that detection (Known).
func judgeThreats(d *IntrusionDevice) {
	var open, caught []Threat
	for _, t := range d.Threats {
		switch {
		case !t.Handled || t.Executed:
			open = append(open, t)
		case t.Known == "":
			caught = append(caught, t)
		}
	}
	where := "Windows Security on that PC (Virus & threat protection, Protection history)"
	if len(open) > 0 {
		d.add("defender-threat", fmt.Sprintf("Windows Defender found %d threat(s) it did not stop: %s", len(open), threatNames(open)),
			threatDetails(open)+" Not removed, quarantined or blocked, or it ran before Defender acted.",
			fmt.Sprintf("act on it in %s, then a full scan there (Start-MpScan -ScanType FullScan); if it ran, change from another machine the passwords and keys used on this one", where), "")
	}
	if len(caught) > 0 {
		d.add("defender-caught", fmt.Sprintf("Windows Defender stopped %d threat(s): %s", len(caught), threatNames(caught)),
			threatDetails(caught)+" Defender dealt with it; it got onto the machine somehow.",
			fmt.Sprintf("%s says where it came from; look at how it got there (a download, a USB stick, a program installed then); once it is explained: lmice intrusion known --threat %s -d %s --detected %s --why 'WHAT IT WAS' -y", where, shellQuote(caught[0].Name), threatDevice(d.Device), shellQuote(caught[0].Detected)), "")
	}
}

// threatDevice is the -d word for a machine, with --windows for a WSL
// device's Windows.
func threatDevice(machine string) string {
	if device, ok := strings.CutSuffix(machine, "/windows"); ok {
		return device + " --windows"
	}
	return machine
}

func threatNames(threats []Threat) string {
	var names []string
	for _, t := range threats {
		if !slices.Contains(names, t.Name) {
			names = append(names, t.Name)
		}
	}
	return listOf(names, 4, nil)
}

func threatDetails(threats []Threat) string {
	var parts []string
	for i, t := range threats {
		if i == 6 {
			parts = append(parts, fmt.Sprintf("and %d more (-o json lists them)", len(threats)-i))
			break
		}
		s := fmt.Sprintf("%s %s", t.Detected, t.Name)
		if t.Path != "" {
			s += " in " + t.Path
		}
		s += ": " + t.Status
		if t.Level != "" {
			s += ", " + t.Level
		}
		if t.Executed {
			s += ", it ran"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, "; ") + "."
}

// defenderText is Defender's state in one line.
func defenderText(s DefenderState, threats int) string {
	on := func(b bool) string {
		if b {
			return "on"
		}
		return "off"
	}
	return fmt.Sprintf("%s, antivirus %s, real-time protection %s, definitions %d day(s) old; detections in the window: %d", cmp.Or(s.Mode, "mode unknown"), on(s.Antivirus), on(s.RealTime), s.SignatureDays, threats)
}

// windowsUnread is what a Windows read could not see, with the step that
// would let it: an administrator adds the account to Event Log Readers
// (S-1-5-32-573, Microsoft: "Members of this group can read event logs
// from local computers").
func windowsUnread(journal string, f intrusionFacts, user string) []string {
	readers := fmt.Sprintf("an administrator lets it read them: Add-LocalGroupMember -SID S-1-5-32-573 -Member %s, in an administrator PowerShell on that PC", user)
	var unread []string
	if journal == "no-access" {
		unread = append(unread, "the OpenSSH server's log (OpenSSH/Operational), so no SSH login is seen; "+readers)
	}
	if f.logons == "no-access" {
		unread = append(unread, "Remote Desktop logons (the Security log, which only administrators and Event Log Readers may read); "+readers)
	}
	if f.threats == "no-access" {
		unread = append(unread, "what Windows Defender detected (Get-MpThreatDetection was refused)")
	}
	return unread
}
