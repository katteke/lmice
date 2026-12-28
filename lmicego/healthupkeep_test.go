package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// What the upkeep readers printed on a Mac (health-upkeep.sh, read once
// over SSH), after it had been off for weeks.
const macboxUpkeep = `os=Darwin
release=dash|2026.11.01-3bd89ba2c1
release=gitdcy|2026.11.09-620bcf2cb2
release=lmice|2026.11.01-147142c55a
release=mbx|2026.11.06-10e3214392
agent_file=~/.claude/CLAUDE.md|file|1792881082
agent_file=~/.codex/AGENTS.md|file|1792054612
job=com.linuxmice.homeserver-backup-pull|-|0||Library/Logs/homeserver-backup-pull.log
job=com.linuxmice.lmice-tools|-|1||Library/Logs/lmice-tools.log
mac_signing=untrusted
mac_version=26.6.2
mac_update=macOS 27.2.1|27.2.1|MSU_UPDATE_26B131_patch_27.2.1_major
mac_update=macOS Tahoe 26.7.3|26.7.3|MSU_UPDATE_25G342_patch_26.7.3_minor
mac_update=Safari|27.2|Safari27.2TahoeAuto
mac_update_offered=26.6.2|2026-08-18
mac_update_offered=26.7|2026-09-14
mac_update_offered=26.7.3|2026-11-09
mac_update_offered=27.2.1|2026-11-09
mac_update_auto=0
firewall=on
app_memory=1887436|23|Brave Browser
app_memory=193408|1|corespotlightd
battery=100|charged
`

func upkeepCodes(findings []Finding) map[string]Finding {
	out := map[string]Finding{}
	for _, f := range findings {
		out[f.Code] = f
	}
	return out
}

func TestTheUpkeepReadersJudgeAMacThatWasAway(t *testing.T) {
	r := parseHealth(macboxUpkeep)
	r.Device = "macbox"
	compareUpkeep(&r, "homeserver", []Release{{"lmice", "2026.11.12-2d6fab34e2"}, {"gitdcy", "2026.11.09-620bcf2cb2"}, {"mbx", "2026.11.06-ffffffffff"}}, "~/Documents/github/fleet/agents/AGENTS.md")
	if r.MacUpdates == nil || r.MacUpdates.WaitingSince != "2026-09-14" || r.MacUpdates.Automatic {
		t.Fatalf("updates: %+v", r.MacUpdates)
	}
	found := upkeepCodes(upkeepFindings(r, time.Date(2026, 11, 12, 9, 0, 0, 0, time.UTC)))
	want := map[string][]string{
		// Only lmice is older: gitdcy is the same, mbx of the same day is not ordered.
		"tools-behind":          {"lmice 2026.11.01-147142c55a (2026.11.12-2d6fab34e2)", "than on homeserver", "lmice tools install lmice -d macbox -y"},
		"self-update-failed":    {"its daily update ended with 1", "~/Library/Logs/lmice-tools.log", "tail -n 40 ~/Library/Logs/lmice-tools.log", "lmice tools signing -d macbox -y"},
		"programs-unsigned":     {"not trusted yet", "lmice tools signing -d macbox -y"},
		"os-updates":            {"macOS Tahoe 26.7.3 waits while 26.6.2 runs", "since 2026-09-14 (59 days)", "also offered: macOS 27.2.1, Safari 27.2", "softwareupdate --install 'macOS Tahoe 26.7.3-25G342' --restart"},
		"instructions-unlinked": {"Claude Code (~/.claude/CLAUDE.md is a copy of 2026-10-24)", "Codex", "~/Documents/github/fleet/agents/AGENTS.md"},
	}
	for code, parts := range want {
		f, ok := found[code]
		if !ok {
			t.Errorf("no %s in %+v", code, found)
			continue
		}
		for _, part := range parts {
			if !strings.Contains(f.Detail+" | "+f.Fix, part) {
				t.Errorf("%s: no %q in %q | %q", code, part, f.Detail, f.Fix)
			}
		}
	}
	if len(found) != len(want) {
		t.Errorf("findings %v", found)
	}
	if strings.Contains(found["tools-behind"].Detail, "mbx") || strings.Contains(found["tools-behind"].Detail, "gitdcy") {
		t.Errorf("%s", found["tools-behind"].Detail)
	}
}

func TestAWellKeptMacHasNoUpkeepFindings(t *testing.T) {
	facts := `os=Darwin
release=lmice|2026.11.12-2d6fab34e2
agent_file=~/.claude/CLAUDE.md|link|~/fleet/AGENTS.md
job=com.linuxmice.lmice-tools|-|0||Library/Logs/lmice-tools.log
job=com.linuxmice.homeserver-backup-pull|812|0|300|
mac_signing=trusted
mac_version=26.7.3
mac_update=macOS 27.2.1|27.2.1|MSU_UPDATE_26B131_patch_27.2.1_major
mac_update_offered=27.2.1|2026-09-01
mac_update_auto=0
firewall=on
battery=80|discharging
`
	r := parseHealth(facts)
	r.Device = "mac"
	compareUpkeep(&r, "controller", []Release{{"lmice", "2026.11.12-2d6fab34e2"}}, "~/fleet/AGENTS.md")
	if f := upkeepFindings(r, time.Date(2026, 11, 12, 0, 0, 0, 0, time.UTC)); len(f) != 0 {
		t.Fatalf("%+v", f)
	}
	// Only a major upgrade is offered: that is the owner's choice, not a wait.
	if r.MacUpdates.WaitingSince != "" {
		t.Fatalf("%+v", r.MacUpdates)
	}
}

func TestAHungJobAFirewallOffAndAnUpdateUnderTwoWeeks(t *testing.T) {
	facts := `os=Darwin
job=com.linuxmice.lmice-tools|77579|-|26220|Library/Logs/lmice-tools.log
mac_version=26.6.2
mac_update=macOS Tahoe 26.6.3|26.6.3|MSU_UPDATE_25G99_patch_26.6.3_minor
mac_update_offered=26.6.3|2026-11-05
mac_update_auto=0
firewall=off
battery=50|discharging
`
	r := parseHealth(facts)
	r.Device = "mac"
	found := upkeepCodes(upkeepFindings(r, time.Date(2026, 11, 12, 0, 0, 0, 0, time.UTC)))
	// lmice's own update, hung: critical, with the way to end it.
	if f := found["self-update-failed"]; f.Severity != "critical" || !strings.Contains(f.Detail, "has waited for 7h 17m") || !strings.Contains(f.Fix, "launchctl kickstart -k gui/$(id -u)/com.linuxmice.lmice-tools") {
		t.Errorf("%+v", f)
	}
	if _, ok := found["firewall-off"]; !ok {
		t.Errorf("%+v", found)
	}
	if _, ok := found["os-updates"]; ok {
		t.Errorf("an update offered a week ago is not late yet: %+v", found)
	}
	if _, ok := found["job-failed"]; ok {
		t.Errorf("a running job has not failed: %+v", found)
	}
}

// The device asking reads its own releases and instructions setting in
// process, as the probe reads them on the device.
func TestReleasesAndInstructionsAreReadFromAHome(t *testing.T) {
	needsPOSIXShell(t)
	home := t.TempDir()
	for _, dir := range []string{".local/bin", ".local/opt/lmice/2026.11.12-aaaaaaaaaa/bin", ".local/opt/dash/current/bin", ".local/opt/odd/bin", ".claude", ".codex", "fleet/agents"} {
		if err := os.MkdirAll(filepath.Join(home, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	links := map[string]string{
		"lmice":    ".local/opt/lmice/2026.11.12-aaaaaaaaaa/bin/lmice",
		"lmice-go": ".local/opt/lmice/2026.11.12-aaaaaaaaaa/bin/lmice-go",
		"dash":     ".local/opt/dash/current/bin/dash",
		"odd":      ".local/opt/odd/bin/odd",
	}
	for name, target := range links {
		if err := os.Symlink(filepath.Join(home, target), filepath.Join(home, ".local/bin", name)); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(home, ".local/opt/dash/current/.version"), []byte("2026.11.01-bbbbbbbbbb\n"), 0o644)
	_ = os.WriteFile(filepath.Join(home, ".local/bin/plain"), []byte("#!/bin/sh\n"), 0o755)
	_ = os.WriteFile(filepath.Join(home, "fleet/agents/AGENTS.md"), []byte("# rules\n"), 0o644)
	for _, file := range []string{".claude/CLAUDE.md", ".codex/AGENTS.md"} {
		if err := os.Symlink(filepath.Join(home, "fleet/agents/AGENTS.md"), filepath.Join(home, file)); err != nil {
			t.Fatal(err)
		}
	}
	got := releasesIn(home)
	if len(got) != 3 || got[0] != (Release{"dash", "2026.11.01-bbbbbbbbbb"}) || got[1] != (Release{"lmice", "2026.11.12-aaaaaaaaaa"}) || got[2].Name != "odd" {
		t.Fatalf("%+v", got)
	}
	if got := instructionsIn(home); got != "~/fleet/agents/AGENTS.md" {
		t.Fatalf("%q", got)
	}
	// The shell probe reads the same home the same way, odd's link (no
	// version folder) is read as its folder name and dropped by the parser.
	cmd := exec.Command("sh", "-s")
	cmd.Env = append(os.Environ(), "HOME="+home)
	cmd.Stdin = strings.NewReader("os=$(uname -s)\nexport LC_ALL=C\n" + healthUpkeepProbe)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	r := parseHealth(string(out))
	if len(r.Releases) != 2 || r.Releases[0] != got[0] || r.Releases[1] != got[1] {
		t.Fatalf("%+v from %s", r.Releases, out)
	}
	if facts := upkeepFacts(home); len(facts) != 5 || facts[0] != "release=dash|2026.11.01-bbbbbbbbbb" || facts[3] != "agent_file=~/.claude/CLAUDE.md|link|~/fleet/agents/AGENTS.md" {
		t.Fatalf("%q", facts)
	}
	if len(r.AgentFiles) != 2 || r.AgentFiles[1] != (AgentFile{Path: "~/.codex/AGENTS.md", Kind: "link", Target: "~/fleet/agents/AGENTS.md"}) {
		t.Fatalf("%+v", r.AgentFiles)
	}
	// Agents that disagree give no reference to judge another device by.
	_ = os.Remove(filepath.Join(home, ".codex/AGENTS.md"))
	_ = os.WriteFile(filepath.Join(home, ".codex/AGENTS.md"), []byte("# a copy\n"), 0o644)
	if got := instructionsIn(home); got != "" {
		t.Fatalf("%q", got)
	}
}

func TestAGoOnlyLmiceSaysWhenItsCommitWasMade(t *testing.T) {
	goOnlyAs(t, "mac")
	defer func(v, c string) { Version, Committed = v, c }(Version, Committed)
	Version, Committed = "2026.11.12-2d6fab34e2", "1794471011"
	var out strings.Builder
	if err := run([]string{"--version"}, &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "lmice 2026.11.12-2d6fab34e2\ncommitted 1794471011\n" {
		t.Fatalf("%q", out.String())
	}
}

// describe, what an agent reads first, says the machine's health and each
// fix under its first part.
func TestDescribeSaysTheHealthAndItsFixes(t *testing.T) {
	d := Description{Machine: "mac", Kind: "device", Parts: map[string][]Fact{}, Health: &DescribedHealth{Status: "warn", Findings: []Finding{
		{Severity: "warn", Code: "tools-behind", Detail: "older releases than on controller: lmice 2026.11.01-a (2026.11.12-b)", Fix: "lmice tools install lmice -d mac -y"},
		{Severity: "warn", Code: "disk-filling", Detail: "/ is 86% full"},
	}}}
	text := textDescription(d)
	for _, line := range []string{"  health: warn (lmice health -d mac)\n", "    warn tools-behind: older releases than on controller: lmice 2026.11.01-a (2026.11.12-b)\n      fix: lmice tools install lmice -d mac -y\n", "    warn disk-filling: / is 86% full\n"} {
		if !strings.Contains(text, line) {
			t.Errorf("no %q in\n%s", line, text)
		}
	}
	d.Selected = []string{"system"}
	if strings.Contains(textDescription(d), "health:") {
		t.Errorf("health is part of what")
	}
}

// lmice's own daily update is judged on its own: a failed job is critical
// with its fix, apart from the other failed units, and an lmice older than
// a release that came out two days ago is critical whatever stopped it.
func TestASelfUpdateThatDoesNotWorkIsCritical(t *testing.T) {
	r := HealthReport{Device: "box", OS: "linux", FailedUnits: []string{"lmice-tools.service", "other.service"}}
	evaluateHealth(&r)
	var self, units *Finding
	for i, f := range r.Findings {
		switch f.Code {
		case "self-update-failed":
			self = &r.Findings[i]
		case "units-failed":
			units = &r.Findings[i]
		}
	}
	if self == nil || self.Severity != "critical" || !strings.Contains(self.Fix, "lmice tools schedule on -d box -y") {
		t.Fatalf("the failed self-update: %+v", r.Findings)
	}
	if units == nil || units.Detail != "failed: other.service" || r.Status != "critical" {
		t.Fatalf("the other units and the status: %+v %s", units, r.Status)
	}

	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.Local)
	behind := HealthReport{Device: "box", Upkeep: Upkeep{ReleasesBehind: []ReleaseBehind{{Name: "lmice", Version: "2026.11.10-aaaaaaaaaa", Newest: "2026.11.12-bbbbbbbbbb"}}}}
	if f, ok := selfUpdateBehind(behind, now); !ok || f.Severity != "critical" || !strings.Contains(f.Detail, "3 days ago") {
		t.Fatalf("a release three days old not installed: %+v %v", f, ok)
	}
	if _, ok := selfUpdateBehind(behind, time.Date(2026, 11, 13, 6, 0, 0, 0, time.Local)); ok {
		t.Fatal("a release from yesterday is not late yet")
	}
	other := HealthReport{Device: "box", Upkeep: Upkeep{ReleasesBehind: []ReleaseBehind{{Name: "gitdcy", Version: "2026.11.01-a", Newest: "2026.11.10-b"}}}}
	if _, ok := selfUpdateBehind(other, now); ok {
		t.Fatal("another tool behind is tools-behind's, not this")
	}

	// A device back after days off, started 12 minutes ago: its own update
	// runs within the hour, so nothing is late yet (no push, no warning);
	// after the hour it is.
	started := uint64(12 * 60)
	back := behind
	back.UptimeSeconds = &started
	if f, ok := selfUpdateBehind(back, now); ok {
		t.Fatalf("just started: %+v", f)
	}
	var tools *Finding
	findings := upkeepFindings(back, now)
	for i := range findings {
		if findings[i].Code == "tools-behind" {
			tools = &findings[i]
		}
	}
	if tools == nil || tools.Severity != "info" || !strings.Contains(tools.Detail, "within the hour") || len(findings) != 1 {
		t.Fatalf("just started, the releases behind: %+v", findings)
	}
	hours := uint64(2 * 3600)
	back.UptimeSeconds = &hours
	if _, ok := selfUpdateBehind(back, now); !ok {
		t.Fatal("two hours after its start its update should have run")
	}
}

// lmice's own jobs that failed are critical apart from other programs'.
func TestLmicesOwnFailedJobsAreCritical(t *testing.T) {
	r := HealthReport{Device: "box", OS: "linux", FailedUnits: []string{"lmice-tests.service", "someapp.service"}}
	evaluateHealth(&r)
	var own, other bool
	for _, f := range r.Findings {
		if f.Code == "lmice-job-failed" && f.Severity == "critical" && strings.Contains(f.Detail, "lmice-tests.service") && strings.Contains(f.Fix, "lmice services logs lmice-tests -d box") {
			own = true
		}
		if f.Code == "units-failed" && f.Severity == "warn" && f.Detail == "failed: someapp.service" {
			other = true
		}
	}
	if !own || !other {
		t.Fatalf("%+v", r.Findings)
	}
}

// A data drive is judged by its room, the system disk as before.
func TestADataDriveIsCriticalOnlyWhenNearlyFull(t *testing.T) {
	const gb = 1024 * 1024
	for _, tc := range []struct {
		mount string
		used  decimal
		want  string
	}{
		{"E:", 0, ""},
		{"/media/data", 79, ""},
		{"E:", 80, "warn"},
		{"E:", 90, "critical"},
		{"C:", 0, "critical"},
		{"/home", 79, "critical"},
	} {
		if got := diskSeverityOf(tc.mount, tc.used, 4*gb); got != tc.want {
			t.Errorf("%s at %.0f%% with 4 GiB free: got %q, want %q", tc.mount, tc.used, got, tc.want)
		}
	}
	if got := diskSeverityOf("D:", 94, 28*gb); got != "warn" {
		t.Errorf("a games drive at 94%% with 28 GB free: %q", got)
	}
	if got := diskSeverityOf("C:", 94, 28*gb); got != "critical" {
		t.Errorf("the system drive at 94%% with 28 GB free: %q", got)
	}
	if got := diskSeverityOf("/", 94, 28*gb); got != "critical" {
		t.Errorf("/ at 94%%: %q", got)
	}
	if got := diskSeverityOf("D:", 99, 2*gb); got != "critical" {
		t.Errorf("a data drive with 2 GB left: %q", got)
	}
}

// A failed service on a production server is critical; on a device a warning.
func TestAFailedServiceOnAServerIsCritical(t *testing.T) {
	for _, server := range []bool{true, false} {
		r := HealthReport{Device: "box", OS: "linux", Server: server, FailedUnits: []string{"app-deploy.service"}}
		evaluateHealth(&r)
		want := map[bool]string{true: "critical", false: "warn"}[server]
		if len(r.Findings) != 1 || r.Findings[0].Code != "units-failed" || r.Findings[0].Severity != want {
			t.Errorf("server=%v: %+v", server, r.Findings)
		}
	}
}
