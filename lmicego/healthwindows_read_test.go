package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// writeDeep is writeText into folders it makes.
func writeDeep(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	writeText(t, path, text)
}

// The Windows-only cmdlets health-probe.ps1 and services.ps1 read
// (Get-CimInstance, Get-LocalUser, Get-NetFirewallProfile) do not run in
// PowerShell for Linux, and no PC's real answer is recorded in the tests,
// so the Go readers are held to the scripts through what lmice makes of
// them: readings given to lmice.exe's writer come out as the lines the
// script prints for the same PC (its rounding, its battery and process
// rules), and parseHealth reads both into the same report. The system calls
// themselves (healthwindows_read_windows.go) are compiled by GOOS=windows
// go vet and not run here.

// A PC's readings, and the answer health-probe.ps1 gives for the same PC.
func winHealthFixture() (winHealth, string) {
	w := winHealth{
		Kernel: "10.0.26100", Arch: "amd64", Cores: 8, UptimeMillis: 3_600_500,
		MemoryTotal: 16_000_000 * 1024, MemoryFree: 8_000_000*1024 + 1023,
		Disks:         []winDisk{{"C:", 500_000_000 * 1024, 250_000_000*1024 + 512}, {"D:", 0, 0}},
		Battery:       &winBattery{Percent: 87, OnAC: true, Charging: true},
		RebootPending: true,
		CPUPercent:    12.5, CPURead: true,
		NoPasswordAccount: "someone",
		Processes: []winProcess{
			{"Idle", 0, 700, 8192},
			{"game.exe", 4100, 351, 2_000_000 * 1024},
			{"powershell.exe", 4200, 90, 1024},
			{"WmiPrvSE.exe", 4300, 80, 1024},
			{"lmice.exe", 4400, 70, 1024},
			{"chrome.exe", 4500, 40, 300_000 * 1024},
			{"chrome.exe", 4501, 25, 200_000 * 1024},
			{"System", 4, 5, 100},
			{"Registry", 120, 1, 50_000 * 1024},
			{"MsMpEng.exe", 3000, 0.4, 150_000 * 1024},
			{"svchost.exe", 900, 0, 20_000 * 1024},
		},
	}
	script := strings.Join([]string{
		"os=Windows", "kernel=10.0.26100", "arch=amd64", "cores=8", "uptime_seconds=3600",
		"memory=16000000|8000000",
		"lmice=1.2.3", "lmice_committed=1763000000",
		"disk=C:|500000000|250000000", "disk=D:|0|0",
		"battery=87|Charging",
		"reboot_required=0|",
		"cpu_percent=12",
		"sign_in=nopassword|someone",
		"process=43.9|2000000|game", "process=5|300000|chrome", "process=3.1|200000|chrome",
		"process=0.6|0|System", "process=0.1|50000|Registry", "process=0|150000|MsMpEng",
	}, "\r\n") + "\r\n"
	return w, script
}

func TestTheGoHealthReaderWritesAsTheScript(t *testing.T) {
	w, script := winHealthFixture()
	lines := healthWindowsLines(w, []string{"lmice=1.2.3", "lmice_committed=1763000000"}, 4400, "8")
	want := append([]string{"probe=go"}, strings.Split(strings.TrimSpace(strings.ReplaceAll(script, "\r\n", "\n")), "\n")...)
	if !reflect.DeepEqual(lines, want) {
		t.Fatalf("the Go reader's lines:\n%s\nthe script's:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	goReport, psReport := parseHealth(strings.Join(lines, "\n")), parseHealth(script)
	if goReport.Probe != "go" {
		t.Fatalf("probe: %q", goReport.Probe)
	}
	goReport.Probe = psReport.Probe
	if !reflect.DeepEqual(goReport, psReport) {
		t.Fatalf("parseHealth reads them apart:\n%+v\n%+v", goReport, psReport)
	}
	// Only the busiest five reach the report, and none of the probe's own.
	if len(psReport.TopProcesses) != 5 || psReport.TopProcesses[0].Command != "game" {
		t.Fatalf("%+v", psReport.TopProcesses)
	}
}

// The script's edges: no battery, a PC on battery, a CPU that could not be
// sampled, a processor count it cannot read (1, as the script's), a half
// rounded to even as PowerShell's [int] rounds it.
func TestTheGoHealthReaderKeepsTheScriptsEdges(t *testing.T) {
	w := winHealth{Kernel: "10.0.22631", Arch: "arm64", UptimeMillis: 2500, Processes: []winProcess{{"a.exe", 9, 1, 1536}}}
	got := strings.Join(healthWindowsLines(w, nil, 1, "x"), "\n") + "\n"
	for _, line := range []string{"uptime_seconds=2\n", "memory=0|0\n", "process=1|2|a\n"} {
		if !strings.Contains(got, line) {
			t.Errorf("no %q in\n%s", line, got)
		}
	}
	for _, line := range []string{"battery=", "cpu_percent=", "reboot_required=", "sign_in=", "lmice="} {
		if strings.Contains(got, line) {
			t.Errorf("%q from nothing:\n%s", line, got)
		}
	}
	w.Battery = &winBattery{Percent: 100, OnAC: true}
	if got := strings.Join(healthWindowsLines(w, nil, 1, "4"), "\n"); !strings.Contains(got, "battery=100|Not charging") {
		t.Fatalf("on AC power, not charging: %s", got)
	}
	w.Battery = &winBattery{Percent: 40}
	if got := strings.Join(healthWindowsLines(w, nil, 1, "4"), "\n") + "\n"; !strings.Contains(got, "battery=40|Discharging") || !strings.Contains(got, "process=0.2|2|a\n") {
		t.Fatal(got)
	}
}

// The lmice lines: the build where the install line put it, its commit
// time, and the build Windows has refused longest (since.txt, else its
// folder's time); this program's own version when it is that file.
func TestTheGoHealthReaderReadsTheInstalledLmice(t *testing.T) {
	needsPOSIXShell(t)
	local := t.TempDir()
	t.Setenv("LOCALAPPDATA", local)
	if got := healthLmiceLines(); got != nil {
		t.Fatalf("no lmice.exe: %q", got)
	}
	exe := filepath.Join(local, "lmice", "lmice.exe")
	writeDeep(t, exe, "#!/bin/sh\nprintf 'lmice 1.2.3\\r\\ncommitted 1763000000\\r\\n'\n")
	if err := os.Chmod(exe, 0o700); err != nil {
		t.Fatal(err)
	}
	old := probeSelf
	t.Cleanup(func() { probeSelf = old })
	probeSelf = func() (string, error) { return "", errors.New("none") }
	writeDeep(t, filepath.Join(local, "lmice", "blocked", "1.2.1", "since.txt"), "\xef\xbb\xbf2026-11-02 08:00 \r\n")
	writeDeep(t, filepath.Join(local, "lmice", "blocked", "1.2.2", "since.txt"), "2026-11-03 09:00\n")
	if err := os.MkdirAll(filepath.Join(local, "lmice", "blocked", ".hidden"), 0o755); err != nil {
		t.Fatal(err)
	}
	want := []string{"lmice=1.2.3", "lmice_committed=1763000000", "lmice_kept_aside=1.2.1|2026-11-02 08:00"}
	if got := healthLmiceLines(); !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
	oldVersion, oldCommitted := Version, Committed
	t.Cleanup(func() { Version, Committed = oldVersion, oldCommitted })
	Version, Committed = "9.9.9", ""
	probeSelf = func() (string, error) { return exe, nil }
	if got := healthLmiceLines(); got[0] != "lmice=9.9.9" || len(got) != 2 || !strings.HasPrefix(got[1], "lmice_kept_aside=") {
		t.Fatalf("its own version: %q", got)
	}
}

// services.ps1's rules: Windows' own programs left out (without case), one
// whose program could not be read left out, running is active, an
// automatic one stopped with an exit code other than 0 and 1077 failed.
func TestTheGoServicesReaderWritesAsTheScript(t *testing.T) {
	list := []winService{
		{"Tailscale", "Tailscale", `"C:\Program Files\Tailscale\tailscaled.exe"`, true, 2, 0, 0},
		{"Spooler", "Print Spooler", `C:\WINDOWS\System32\spoolsv.exe`, true, 2, 0, 0},
		{"Broken", "Broken one", `C:\Tools\broken.exe`, false, 2, 1066, 0},
		{"NeverRan", "Never started", `C:\Tools\never.exe`, false, 2, 1077, 0},
		{"Manual", "Manual, failed", `C:\Tools\manual.exe`, false, 3, 1, 0},
		{"Off", "Off | piped", `C:\Tools\off.exe`, false, 4, 0, 0},
		{"Hidden", "No path", ``, false, 2, 5, 0},
	}
	want := []string{
		"probe=go",
		"svc=windows|Tailscale|active|auto: Tailscale",
		"svc=windows|Broken|failed|auto: Broken one",
		"svc=windows|NeverRan|inactive|auto: Never started",
		"svc=windows|Manual|inactive|manual: Manual, failed",
		"svc=windows|Off|inactive|disabled: Off | piped",
	}
	if got := servicesWindowsLines(list); !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
	r := parseServices("pc", strings.Join(want, "\n"))
	if r.Probe != "go" || len(r.Services) != 5 || r.Failed != 1 || r.Services[4].Detail != "disabled: Off | piped" {
		t.Fatalf("%+v", r)
	}
}

// A restart waits when Session Manager's PendingFileRenameOperations holds a
// file, as Windows' own checks count it: the Go reader's rule, and both
// scripts that say a restart is pending read the same value.
func TestPendingFileRenamesCountAsARestart(t *testing.T) {
	utf16z := func(ss ...string) []uint16 {
		var b []uint16
		for _, s := range ss {
			for _, r := range s {
				b = append(b, uint16(r))
			}
			b = append(b, 0)
		}
		return append(b, 0)
	}
	if !multiStringNonEmpty(utf16z(`\??\C:\Temp\old.dll`, "")) {
		t.Fatal("a file to delete at the next start is a restart pending")
	}
	for _, empty := range [][]uint16{nil, {0}, {0, 0}, utf16z("", "")} {
		if multiStringNonEmpty(empty) {
			t.Fatalf("%v: an empty value is no restart", empty)
		}
	}
	for name, script := range map[string]string{"health-probe.ps1": healthProbeBase, "windows-status.ps1": windowsStatusScript} {
		if !strings.Contains(script, `Session Manager').PendingFileRenameOperations`) || !strings.Contains(script, "-or $renames.Count -gt 0") {
			t.Errorf("%s does not count PendingFileRenameOperations", name)
		}
	}
}
