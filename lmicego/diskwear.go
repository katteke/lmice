package main

// The disks' wear in lmice health and lmice hardware: what
// lmice-disk-wear.service read with smartctl (lmiceroot/diskwear.go), judged
// here, by the caller, so a fleet halfway through a roll is judged by one
// set of rules.
//
//   - fail: SMART's own result is FAILED; sectors pending or uncorrectable;
//     the last self-test failed; an NVMe critical warning, media errors or
//     spare below its threshold; a pre-failure attribute at its threshold.
//   - warn: any reallocated sector; an attribute at or near its threshold;
//     load or start-stop cycles with their normalized value at 10 or less
//     (past what the maker rates); an SSD's life left at 20 or less; NVMe
//     percentage used at 80 or more; 20 or more CRC errors (a cable).
//   - ok: none of these. unknown: not read yet (asleep, or an error).
//
// Health shows one line per disk and makes a warn or fail a finding with
// what to do, which Attention lists; hardware shows every number.

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"linuxmice/lmicego/lmiceroot"
)

// smartctlPackages is the package that installs smartctl, by system.
var smartctlPackages = []struct{ systems, command string }{
	{"Debian, Ubuntu", "sudo apt install smartmontools"},
	{"Arch", "sudo pacman -S smartmontools"},
}

// smartctlInstall is how to install smartctl on each system lmice knows.
func smartctlInstall() string {
	parts := make([]string, len(smartctlPackages))
	for i, p := range smartctlPackages {
		parts[i] = p.command + " (" + p.systems + ")"
	}
	return strings.Join(parts, " or ")
}

// diskWearStale is how old a read may be before it is said: the service
// reads once a day.
const diskWearStale = 48 * time.Hour

// DiskWearState is the disks' wear in a health or hardware report; every
// field is left out where the disks were not read (macOS, Windows, WSL).
type DiskWearState struct {
	DiskWear []DiskWearReport `json:"disk_wear,omitempty"`
	// DiskWearReadAt is when the service last read them (RFC 3339).
	DiskWearReadAt string `json:"disk_wear_read_at,omitempty"`
	// DiskWearUnread says why they were not read: no-probe (the probe
	// service is not installed), old-probe (one too old to read them) or
	// no-smartctl.
	DiskWearUnread string `json:"disk_wear_unread,omitempty"`
}

// DiskWearReport is one disk's wear with its judgment.
type DiskWearReport struct {
	lmiceroot.DiskWear
	// Judgment: ok, warn, fail or unknown.
	Judgment string   `json:"judgment"`
	Why      []string `json:"why"`
	// Meaning is what it means for using the disk.
	Meaning string `json:"meaning"`
}

// isVirtualMachine reports whether this Linux host runs inside a full VM
// (KVM, QEMU, VMware, Xen, Hyper-V, ...), where virtual disks expose no
// physical SMART wear counters. A variable: tests stub it.
var isVirtualMachine = func() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	return exec.Command("systemd-detect-virt", "--vm", "--quiet").Run() == nil
}

// diskWearFacts are the health facts of the disks' wear on this machine:
// disk_wear_probe=1 where the probe service's snapshot is readable, and its
// last read of the disks as disk_wear_read=JSON. Virtual machines (cloud VPS)
// have virtual disks with no physical SMART wear, so they are skipped like WSL.
func diskWearFacts() []string {
	if isVirtualMachine() {
		return nil
	}
	if _, err := os.ReadFile(filepath.Join(lmiceroot.SnapshotDir, "taken")); err != nil {
		return []string{"disk_wear_probe=0"}
	}
	facts := []string{"disk_wear_probe=1"}
	if raw, err := os.ReadFile(filepath.Join(lmiceroot.SnapshotDir, lmiceroot.DiskWearFile)); err == nil {
		facts = append(facts, "disk_wear_read="+strings.TrimSpace(string(raw)))
	}
	return facts
}

// diskWearShellProbe is diskWearFacts for the shell probe, last as in the
// Go probe; Linux bare metal only (not WSL or cloud VMs, whose virtual disks
// have no physical SMART wear).
const diskWearShellProbe = `if [ "$os" = Linux ] && [ -z "$wsl" ] && ! systemd-detect-virt --vm --quiet 2>/dev/null; then
  if [ -r /var/lib/lmice-probe/taken ]; then
    echo disk_wear_probe=1
    [ -r /var/lib/lmice-probe/disk-wear ] && echo "disk_wear_read=$(cat /var/lib/lmice-probe/disk-wear)"
  else
    echo disk_wear_probe=0
  fi
fi
`

// parseDiskWear reads one fact (disk_wear_probe, disk_wear_read); false
// when the key is not one.
func parseDiskWear(s *DiskWearState, key, value string) bool {
	switch key {
	case "disk_wear_probe":
		if s.DiskWearReadAt == "" && s.DiskWearUnread == "" {
			s.DiskWearUnread = map[bool]string{true: "old-probe", false: "no-probe"}[value == "1"]
		}
	case "disk_wear_read":
		var read lmiceroot.DiskWearRead
		if json.Unmarshal([]byte(value), &read) != nil {
			return true
		}
		s.DiskWearUnread = ""
		if read.Missing != "" {
			s.DiskWearUnread = "no-smartctl"
		}
		s.DiskWearReadAt = time.Unix(read.T, 0).UTC().Format(time.RFC3339)
		s.DiskWear = nil
		for _, d := range read.Disks {
			s.DiskWear = append(s.DiskWear, judgeDiskWear(d))
		}
	default:
		return false
	}
	return true
}

// judgeAll judges every disk again by this lmice's rules.
func (s *DiskWearState) judgeAll() {
	for i, d := range s.DiskWear {
		s.DiskWear[i] = judgeDiskWear(d.DiskWear)
	}
}

// Attributes judged by their name: the cycles count up the mechanics' wear,
// the life-left ones an SSD's writes, both as a normalized value that falls
// towards 0; a temperature's normalized value is the temperature.
var (
	cycleAttributes    = []string{"Load_Cycle_Count", "Start_Stop_Count", "Load_Unload_Cycle"}
	lifeLeftAttributes = []string{"Life_Left", "Lifetime_Remain", "Media_Wearout", "Wear_Leveling_Count", "Percent_Life_Remaining"}
)

func nameHas(name string, parts []string) bool {
	for _, p := range parts {
		if strings.Contains(name, p) {
			return true
		}
	}
	return false
}

// counted are the attributes judged by their raw count instead.
var countedAttributes = map[int]bool{5: true, 187: true, 196: true, 197: true, 198: true, 199: true}

func judgeDiskWear(w lmiceroot.DiskWear) DiskWearReport {
	r := DiskWearReport{DiskWear: w, Why: []string{}}
	if w.Read == 0 {
		r.Judgment = "unknown"
		switch {
		case w.Error != "":
			r.Meaning = "not read: " + w.Error
		case w.Asleep:
			r.Meaning = "not read yet: in standby each time it was looked at (it is never woken for this)"
		default:
			r.Meaning = "not read yet"
		}
		return r
	}
	var fail, warn []string
	cable := false
	n := func(p *uint64) uint64 {
		if p == nil {
			return 0
		}
		return *p
	}
	if w.Passed != nil && !*w.Passed {
		fail = append(fail, "SMART's own overall result is FAILED")
	}
	if c := n(w.Pending); c > 0 {
		fail = append(fail, fmt.Sprintf("%d sectors pending (they could not be read)", c))
	}
	if c := n(w.OfflineUncorrectable); c > 0 {
		fail = append(fail, fmt.Sprintf("%d sectors the disk's own scan could not read (offline uncorrectable)", c))
	}
	if c := n(w.ReportedUncorrectable); c > 0 {
		fail = append(fail, fmt.Sprintf("%d errors it could not correct (reported uncorrectable)", c))
	}
	if t := w.SelfTest; t != nil && !t.Passed {
		fail = append(fail, fmt.Sprintf("its last self-test (%s, at hour %d) failed: %s", t.Type, t.Hours, t.Status))
	}
	if nv := w.NVMe; nv != nil {
		if nv.CriticalWarning != 0 {
			fail = append(fail, "NVMe critical warning: "+nvmeWarning(nv.CriticalWarning))
		}
		if nv.MediaErrors > 0 {
			fail = append(fail, fmt.Sprintf("%d media errors (data it could not read back intact)", nv.MediaErrors))
		}
		switch {
		case nv.AvailableSpareThreshold > 0 && nv.AvailableSpare < nv.AvailableSpareThreshold:
			fail = append(fail, fmt.Sprintf("spare blocks at %d%%, below their threshold of %d%%", nv.AvailableSpare, nv.AvailableSpareThreshold))
		case nv.AvailableSpareThreshold > 0 && nv.AvailableSpare <= nv.AvailableSpareThreshold+10:
			warn = append(warn, fmt.Sprintf("spare blocks at %d%%, near their threshold of %d%%", nv.AvailableSpare, nv.AvailableSpareThreshold))
		}
		if nv.PercentageUsed >= 80 {
			warn = append(warn, fmt.Sprintf("%d%% of its rated writes used", nv.PercentageUsed))
		}
	}
	if c := n(w.Reallocated); c > 0 {
		events := ""
		if e := n(w.ReallocatedEvents); e > 0 {
			events = fmt.Sprintf(", %d reallocation events", e)
		}
		warn = append(warn, fmt.Sprintf("%d reallocated sectors%s (bad spots it replaced with spares)", c, events))
	} else if e := n(w.ReallocatedEvents); e > 0 {
		warn = append(warn, fmt.Sprintf("%d reallocation events", e))
	}
	for _, a := range w.Attributes {
		if countedAttributes[a.ID] || strings.Contains(a.Name, "Temp") {
			continue
		}
		pristine := a.Value == 100 || a.Value == 200 || a.Value == 253
		switch {
		case a.Thresh > 0 && a.Value <= a.Thresh && a.Prefail:
			fail = append(fail, fmt.Sprintf("%s at %d, at or below its failure threshold %d", a.Name, a.Value, a.Thresh))
		case a.Thresh > 0 && a.Value <= a.Thresh:
			warn = append(warn, fmt.Sprintf("%s at %d, at or below its threshold %d", a.Name, a.Value, a.Thresh))
		case a.Thresh > 0 && a.Value <= a.Thresh+10 && !pristine:
			warn = append(warn, fmt.Sprintf("%s at %d, near its threshold %d", a.Name, a.Value, a.Thresh))
		case nameHas(a.Name, cycleAttributes) && a.Value <= 10:
			warn = append(warn, fmt.Sprintf("%s %d, its normalized value down to %d (threshold %d): past what the maker rates it for", a.Name, a.Raw, a.Value, a.Thresh))
		case nameHas(a.Name, lifeLeftAttributes) && a.Value <= 20:
			warn = append(warn, fmt.Sprintf("%s at %d: about %d%% of its rated writes left", a.Name, a.Value, a.Value))
		}
	}
	if c := n(w.CRCErrors); c >= 20 {
		warn = append(warn, fmt.Sprintf("%d CRC errors between the disk and the computer (a cable or connector)", c))
		cable = len(warn) == 1
	}
	switch {
	case len(fail) > 0:
		r.Judgment, r.Why = "fail", append(fail, warn...)
		r.Meaning = "failing: copy what is on it to another disk now, then replace it; write nothing new to it"
	case cable:
		r.Judgment, r.Why = "warn", warn
		r.Meaning = "its link to the computer garbles data: reseat or replace its cable; the disk itself shows no wear"
	case len(warn) > 0:
		r.Judgment, r.Why = "warn", warn
		r.Meaning = "wearing out: it still works, but do not keep the only copy of anything on it, and plan to replace it"
	default:
		r.Judgment, r.Meaning = "ok", "no sign of wear"
	}
	return r
}

// nvmeWarning names the bits of NVMe's critical warning.
func nvmeWarning(bits uint64) string {
	names := []string{"spare below its threshold", "temperature out of range", "reliability degraded", "read-only", "volatile memory backup failed", "persistent memory read-only"}
	var on []string
	for i, name := range names {
		if bits&(1<<i) != 0 {
			on = append(on, name)
		}
	}
	if len(on) == 0 {
		return fmt.Sprintf("0x%02x", bits)
	}
	return strings.Join(on, ", ")
}

// diskWearKind is the disk's kind and size: "HDD, 500 GB", "NVMe, 1 TB".
func diskWearKind(w lmiceroot.DiskWear) string {
	kind := "SSD"
	switch {
	case w.NVMe != nil || w.Protocol == "NVMe":
		kind = "NVMe"
	case w.RPM > 0:
		kind = "HDD"
	}
	if w.Bytes > 0 {
		kind += ", " + diskSize(w.Bytes)
	}
	return kind
}

// diskWearTitle is "sda (MODEL, HDD, 500 GB)".
func diskWearTitle(w lmiceroot.DiskWear) string {
	if w.Model == "" {
		return w.Name + " (" + diskWearKind(w) + ")"
	}
	return w.Name + " (" + w.Model + ", " + diskWearKind(w) + ")"
}

// diskWearFindings judges the disks again and makes each worn or failing
// one a finding, with what to do; why the disks were not read is
// information.
func diskWearFindings(device string, s *DiskWearState, now time.Time) (findings []Finding, notes []string) {
	s.judgeAll()
	for _, d := range s.DiskWear {
		var severity, fix string
		switch d.Judgment {
		case "fail":
			severity = "critical"
			fix = fmt.Sprintf("copy what is on it to another disk now (lmice backups shows what has a copy), then replace the disk; every number: lmice hardware --device %s", device)
		case "warn":
			severity = "warn"
			fix = fmt.Sprintf("make sure what is on it has a copy elsewhere (lmice backups), and plan its replacement; every number: lmice hardware --device %s", device)
			if strings.HasPrefix(d.Meaning, "its link") {
				fix = fmt.Sprintf("reseat or replace the disk's cable, then watch the count stay put: lmice hardware --device %s", device)
			}
		default:
			continue
		}
		findings = append(findings, Finding{Severity: severity, Code: "disk-wear-" + d.Name,
			Detail: diskWearTitle(d.DiskWear) + " is " + d.Meaning + ": " + strings.Join(d.Why, "; "), Fix: fix})
	}
	switch s.DiskWearUnread {
	case "no-probe":
		notes = append(notes, "the disks' wear (SMART) is root's to read, and the probe service that reads it is not installed: lmice root install -d "+device+" --probe -y (a person's step, once)")
	case "old-probe":
		findings = append(findings, Finding{Severity: "info", Code: "disk-wear-unread",
			Detail: "the disks' wear (SMART) is not read: the probe service here is older than this lmice",
			Fix:    "lmice root install -d " + device + " --probe -y (a person's step: it adds lmice-disk-wear.timer)"})
	case "no-smartctl":
		findings = append(findings, Finding{Severity: "info", Code: "disk-wear-unread",
			Detail: "the disks' wear (SMART) is not read: smartctl is not installed",
			Fix:    "as its admin: " + smartctlInstall() + "; the probe reads the disks within a day (sudo systemctl start lmice-disk-wear.service: now)"})
	}
	if t, err := time.Parse(time.RFC3339, s.DiskWearReadAt); err == nil && now.Sub(t) > diskWearStale {
		notes = append(notes, "the disks' wear was last read "+t.Local().Format("2006-01-02 15:04")+": lmice-disk-wear.timer has not run since (systemctl status lmice-disk-wear.timer)")
	}
	return findings, notes
}

// diskWearHealthLines are health's lines: one a disk.
func diskWearHealthLines(s DiskWearState) []string {
	var lines []string
	for _, d := range s.DiskWear {
		on := ""
		if d.PowerOnHours != nil {
			on = fmt.Sprintf(", %d h on", *d.PowerOnHours)
		}
		line := fmt.Sprintf("  disk     %s%s: %s", diskWearTitle(d.DiskWear), on, d.Judgment)
		if len(d.Why) > 0 {
			line += " - " + strings.Join(d.Why, "; ")
		}
		if d.Judgment != "ok" {
			line += "; " + d.Meaning
		}
		lines = append(lines, line)
	}
	return lines
}

// diskWearHardwareLines are hardware's lines: every number of every disk.
func diskWearHardwareLines(device string, s DiskWearState) []string {
	var lines []string
	for _, d := range s.DiskWear {
		w := d.DiskWear
		head := fmt.Sprintf("  wear     %s: %s", diskWearTitle(w), d.Judgment)
		if w.Read > 0 {
			head += ", read " + time.Unix(w.Read, 0).Local().Format("2006-01-02 15:04")
			if w.Asleep {
				head += " (in standby since)"
			}
		}
		lines = append(lines, head)
		if w.Read == 0 {
			lines = append(lines, "           "+d.Meaning)
			continue
		}
		var facts []string
		if w.Passed != nil {
			facts = append(facts, "SMART overall "+map[bool]string{true: "PASSED", false: "FAILED"}[*w.Passed])
		}
		if w.PowerOnHours != nil {
			facts = append(facts, fmt.Sprintf("power-on %d h (%.1f years)", *w.PowerOnHours, float64(*w.PowerOnHours)/8766))
		}
		count := func(label string, p *uint64) {
			if p != nil {
				facts = append(facts, fmt.Sprintf("%s %d", label, *p))
			}
		}
		count("reallocated", w.Reallocated)
		count("reallocation events", w.ReallocatedEvents)
		count("pending", w.Pending)
		count("offline uncorrectable", w.OfflineUncorrectable)
		count("reported uncorrectable", w.ReportedUncorrectable)
		count("CRC errors", w.CRCErrors)
		if nv := w.NVMe; nv != nil {
			warning := "none"
			if nv.CriticalWarning != 0 {
				warning = nvmeWarning(nv.CriticalWarning)
			}
			facts = append(facts, fmt.Sprintf("%d%% of rated writes used", nv.PercentageUsed), fmt.Sprintf("spare %d%% (threshold %d%%)", nv.AvailableSpare, nv.AvailableSpareThreshold), fmt.Sprintf("media errors %d", nv.MediaErrors), "critical warning "+warning)
		}
		if len(facts) > 0 {
			lines = append(lines, "           "+strings.Join(facts, ", "))
		}
		var cycles []string
		for _, a := range w.Attributes {
			if nameHas(a.Name, cycleAttributes) || nameHas(a.Name, lifeLeftAttributes) {
				cycles = append(cycles, fmt.Sprintf("%s %d (normalized %d, threshold %d)", a.Name, a.Raw, a.Value, a.Thresh))
			}
		}
		if len(cycles) > 0 {
			lines = append(lines, "           "+strings.Join(cycles, ", "))
		}
		if t := w.SelfTest; t != nil {
			lines = append(lines, fmt.Sprintf("           last self-test: %s, %s, at hour %d", t.Type, t.Status, t.Hours))
		} else {
			lines = append(lines, "           no self-test run yet")
		}
		if len(d.Why) > 0 {
			lines = append(lines, "           "+strings.Join(d.Why, "; "))
		}
		lines = append(lines, "           "+d.Meaning)
	}
	switch s.DiskWearUnread {
	case "no-probe":
		lines = append(lines, "  wear     not read: the disks' SMART is root's, and the probe service that reads it is not installed (lmice root install -d "+device+" --probe -y, a person's step, once)")
	case "old-probe":
		lines = append(lines, "  wear     not read: the probe service is older than this lmice (lmice root install -d "+device+" --probe -y again adds lmice-disk-wear.timer)")
	case "no-smartctl":
		lines = append(lines, "  wear     not read: smartctl is not installed: "+smartctlInstall())
	}
	return lines
}

// hardwareDiskWear is a hardware report's disk wear from its probe's facts:
// where the probe service is (probe=1) and its read (disk_wear_read=);
// nothing on macOS, Windows and WSL, whose disks no probe service reads.
func hardwareDiskWear(system string, has map[string]bool, read string) DiskWearState {
	var s DiskWearState
	if system != "linux" || has["wsl"] {
		return s
	}
	parseDiskWear(&s, "disk_wear_probe", map[bool]string{true: "1", false: "0"}[has["probe"]])
	if read != "" {
		parseDiskWear(&s, "disk_wear_read", read)
	}
	return s
}
