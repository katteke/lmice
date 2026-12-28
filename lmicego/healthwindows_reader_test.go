package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/platform"
)

// What only WMI and COM tell, as health-security.ps1 prints it on a PC
// with Defender's protection off and old, C: unencrypted and the firewall
// off for one profile.
const winSecurityAnswer = "temp=ACPI\\ThermalZone\\TZ00_0|45000|105000\r\n" +
	"security=Defender's real-time protection is off\r\n" +
	"security=Defender's virus definitions are 12 days old\r\n" +
	"encryption=off|C: not encrypted\r\n" +
	"security=the firewall is off for Public\r\n"

// The four reads live once, in health-security.ps1: the whole script (the
// fallback) has each once, the part lmice.exe also reads none, and the Go
// writer prints none of their lines.
func TestTheHealthScriptsSplitOnce(t *testing.T) {
	for _, mark := range []string{"MSAcpi_ThermalZoneTemperature", "MSFT_MpComputerStatus", "System.Volume.BitLockerProtection", "Get-NetFirewallProfile -PolicyStore"} {
		if strings.Count(healthWindowsProbe, mark) != 1 || strings.Contains(healthProbeBase, mark) || !strings.Contains(healthSecurityProbe, mark) {
			t.Errorf("%s is not read once, in health-security.ps1", mark)
		}
	}
	w, _ := winHealthFixture()
	for _, line := range healthWindowsLines(w, nil, 1, "8") {
		for _, key := range []string{"temp=", "security=", "encryption=", "unread="} {
			if strings.HasPrefix(line, key) {
				t.Errorf("the Go writer prints %q", line)
			}
		}
	}
	reader := healthWindowsReader()
	if strings.Count(reader, "MSFT_MpComputerStatus") != 2 || !strings.Contains(reader, "& $lmiceExe probe health 2>&1") {
		t.Fatal("the reader does not run health-security.ps1 after lmice.exe and the whole script without it")
	}
}

// Each security finding is raised from lmice.exe's answer with
// health-security.ps1's lines after it exactly as from the old whole
// script: windows-security for each Windows protection off or stale,
// disk-unencrypted on a laptop, controller-unencrypted on a controller.
func TestSecurityFindingsComeFromPowerShellAfterLmiceExe(t *testing.T) {
	w, script := winHealthFixture()
	byExe := strings.Join(healthWindowsLines(w, []string{"lmice=1.2.3", "lmice_committed=1763000000"}, 4400, "8"), "\r\n") + "\r\n" + winSecurityAnswer
	old := script + winSecurityAnswer
	codes := func(answer string, controller bool) []string {
		r := parseHealth(answer)
		r.Device, r.Controller = "pc", controller
		evaluateHealth(&r)
		var out []string
		for _, f := range r.Findings {
			out = append(out, f.Code+": "+f.Detail)
		}
		sort.Strings(out)
		return out
	}
	for _, controller := range []bool{false, true} {
		got, want := codes(byExe, controller), codes(old, controller)
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("controller %v:\n%s\nthe old script:\n%s", controller, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		all := strings.Join(got, "\n")
		if strings.Count(all, "windows-security: ") != 3 {
			t.Errorf("controller %v: %s", controller, all)
		}
		unencrypted := "disk-unencrypted: "
		if controller {
			unencrypted = "controller-unencrypted: "
		}
		if !strings.Contains(all, unencrypted) {
			t.Errorf("controller %v, no %s in\n%s", controller, unencrypted, all)
		}
	}
	if r := parseHealth(byExe); len(r.Temperatures) != 1 || r.Probe != "go" {
		t.Fatalf("%+v", r)
	}
}

// probe health and probe services on lmice.exe: whole answers, probe=go
// first; a failed read prints nothing.
func TestProbeHealthAndServicesOnLmiceExe(t *testing.T) {
	w, _ := winHealthFixture()
	oldH, oldS, oldW := winHealthReader, winServicesReader, platform.NativeWindows
	t.Cleanup(func() { winHealthReader, winServicesReader, platform.NativeWindows = oldH, oldS, oldW })
	winHealthReader = func() (winHealth, error) { return w, nil }
	winServicesReader = func() ([]winService, error) {
		return []winService{{"Tailscale", "Tailscale", `C:\Program Files\Tailscale\tailscaled.exe`, true, 2, 0, 0}}, nil
	}
	t.Setenv("LOCALAPPDATA", "")
	platform.NativeWindows = true
	var out bytes.Buffer
	if err := run([]string{"probe", "health"}, &out); err != nil || !strings.HasPrefix(out.String(), "probe=go\nos=Windows\n") || !strings.Contains(out.String(), "\nprocess=") {
		t.Fatalf("%v\n%s", err, out.String())
	}
	out.Reset()
	if err := run([]string{"probe", "services"}, &out); err != nil || out.String() != "probe=go\nsvc=windows|Tailscale|active|auto: Tailscale\n" {
		t.Fatalf("%v\n%q", err, out.String())
	}
	out.Reset()
	if err := run([]string{"probe", "health", "-o", "json"}, &out); err != nil || !strings.Contains(out.String(), `"probe": "go"`) {
		t.Fatalf("%v\n%s", err, out.String())
	}
	out.Reset()
	winServicesReader = func() ([]winService, error) { return nil, errors.New("the services could not be listed") }
	if err := run([]string{"probe", "services"}, &out); err == nil || out.Len() != 0 {
		t.Fatalf("a failed read printed: %v %q", err, out.String())
	}
}

// lmiceFirstScript in PowerShell for Linux with a stand-in lmice.exe:
// its answer then extra when it answers; probe=powershell, the reason and
// the whole script when it is older (exit 2, usage on stderr), missing, or
// refused (a file it may not start: the call throws, the catch keeps why).
func TestTheLmiceFirstScriptInPowerShell(t *testing.T) {
	asRead(t)
	pwsh := pwshForTests(t)
	script := lmiceFirstScript("health", "'whole script ran'", "'extra ran'")
	prefix := "probe_note=" + exeFallbackPrefix("health") + ": "
	for _, c := range []struct {
		name, exe  string
		mode       os.FileMode
		want, note string
	}{
		{"answers", "#!/bin/sh\n[ \"$1 $2\" = 'probe health' ] || exit 9\nprintf 'probe=go\\nos=Windows\\n'\n", 0o700, "probe=go\nos=Windows\nextra ran", ""},
		{"older", "#!/bin/sh\necho 'error: usage: lmice-go probe deps' >&2\nexit 2\n", 0o700, "probe=powershell\n" + prefix + "error: usage: lmice-go probe deps\nwhole script ran", ""},
		{"silent", "#!/bin/sh\nexit 0\n", 0o700, "probe=powershell\n" + prefix + "lmice.exe probe health ended with exit 0\nwhole script ran", ""},
		{"missing", "", 0, "probe=powershell\n" + prefix + "no lmice.exe in USERPROFILE\\.lmice or LOCALAPPDATA\\lmice\nwhole script ran", ""},
		{"refused", "not a program\n", 0o600, "", prefix},
	} {
		t.Run(c.name, func(t *testing.T) {
			local := t.TempDir()
			if c.exe != "" {
				exe := filepath.Join(local, "lmice", "lmice.exe")
				writeDeep(t, exe, c.exe)
				if err := os.Chmod(exe, c.mode); err != nil {
					t.Fatal(err)
				}
			}
			_, stdin := windowsCommand(script)
			cmd := pwshQuiet(t, exec.Command(pwsh, powershellArgv()[1:]...))
			cmd.Stdin = strings.NewReader(stdin)
			cmd.Env = []string{"HOME=" + t.TempDir(), "PATH=" + os.Getenv("PATH"), "TERM=dumb", "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off", "LOCALAPPDATA=" + local}
			raw, err := cmd.Output()
			got := strings.TrimSpace(strings.ReplaceAll(string(raw), "\r\n", "\n"))
			if err != nil {
				t.Fatalf("%v\n%s", err, got)
			}
			if c.want != "" && got != c.want {
				t.Fatalf("got:\n%s\nwant:\n%s", got, c.want)
			}
			if c.note != "" {
				lines := strings.Split(got, "\n")
				if len(lines) != 3 || lines[0] != "probe=powershell" || !strings.HasPrefix(lines[1], c.note) || len(lines[1]) <= len(c.note) || lines[2] != "whole script ran" {
					t.Fatalf("%q", got)
				}
			}
		})
	}
}

// fakeWindowsSSH is a PC's SSH for a test: it keeps the command line and
// stdin it was given and prints stdout and stderr.
func fakeWindowsSSH(t *testing.T, stdout, stderr string) (ssh, dir string) {
	t.Helper()
	dir = t.TempDir()
	return standIn(t, dir, "ssh", standInSpec{Answers: []standInAnswer{{Stdout: stdout, Stderr: stderr}}}), dir
}

// lastSSH is fakeWindowsSSH's last call: its words joined by spaces, and
// its stdin.
func lastSSH(t *testing.T, dir string) (argv, stdin string) {
	t.Helper()
	calls := standInCalls(t, dir, "ssh")
	if len(calls) == 0 {
		return "", ""
	}
	last := calls[len(calls)-1]
	return strings.Join(last.Args, " "), last.Stdin
}

// isolatedHome is a reader test's own HOME, state and change log, no
// batch, and a read (asRead): a change an earlier test approved does not
// carry into it.
func isolatedHome(t *testing.T) {
	t.Helper()
	asRead(t)
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("LMICE_FLEET", "")
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "changes.jsonl"))
	t.Setenv(batchEnv, "")
}

// The controller over a PC's SSH. Health: one login, one PowerShell, the
// reader script on stdin (lmice.exe, then health-security.ps1; the whole
// script as the fallback), its answer saying which. Services: lmice.exe
// first in the cmd line, services.ps1 the fallback, the reason in
// probe_note (no lmice.exe, refused, older than the probe).
func TestHealthAndServicesOnAPCFallBackToPowerShell(t *testing.T) {
	isolatedHome(t)
	health := "os=Windows\r\nkernel=10.0.26100\r\ncores=8\r\nmemory=16000000|8000000\r\ndisk=C:|500000000|250000000\r\n" + winSecurityAnswer
	for _, c := range []struct{ name, prefix, probe, note string }{
		{"answers", "probe=go\r\n", "go", ""},
		{"falls back", "probe=powershell\r\nprobe_note=" + exeFallbackPrefix("health") + ": no lmice.exe in LOCALAPPDATA\\lmice\r\n", "powershell", "no lmice.exe"},
	} {
		ssh, dir := fakeWindowsSSH(t, c.prefix+health, "")
		r := readHealth(Machine{ID: "pc", Kind: "device", Windows: true, SSH: []string{ssh}}, "controller")
		if r.OS != "Windows" || len(r.Disks) != 1 || r.Probe != c.probe || !strings.Contains(r.ProbeNote, c.note) || (c.note == "") != (r.ProbeNote == "") || len(r.WindowsSecurity) != 3 || r.Encryption != "off" {
			t.Fatalf("health %s: %+v", c.name, r)
		}
		argv, stdin := lastSSH(t, dir)
		if argv != strings.Join(powershellArgv(), " ") {
			t.Fatalf("%s", argv)
		}
		if !strings.Contains(stdin, "probe health") || strings.Count(stdin, "MSFT_MpComputerStatus") != 2 || !strings.Contains(stdin, "Win32_OperatingSystem") || !strings.Contains(stdin, powershellReadPriority) {
			t.Fatal("the health reader did not go on stdin as a read")
		}
	}
	services := "svc=windows|Tailscale|active|auto: Tailscale\r\n"
	for _, c := range []struct{ name, prefix, stderr, probe, note string }{
		{"answers", "probe=go\r\n", "", "go", ""},
		{"missing", "", "The system cannot find the path specified.\r\n", "powershell", "The system cannot find the path specified."},
		{"refused", "", "This program is blocked by group policy. For more information, contact your system administrator.\r\n", "powershell", "blocked by group policy"},
		{"older", "", "error: usage: lmice-go probe health|space [--disk]|services|ports|inventory|deps [-o json]|heat-now SECONDS\r\n", "powershell", "error: usage: lmice-go probe"},
	} {
		ssh, dir := fakeWindowsSSH(t, c.prefix+services, c.stderr)
		out, err := servicesAnswer(Machine{ID: "pc", Kind: "device", Windows: true, SSH: []string{ssh}}, "controller")
		s := parseServices("pc", out)
		if err != nil || len(s.Services) != 1 || s.Services[0].Detail != "auto: Tailscale" || s.Probe != c.probe || !strings.Contains(s.ProbeNote, c.note) || (c.note == "") != (s.ProbeNote == "") {
			t.Fatalf("services %s: %v %+v", c.name, err, s)
		}
		argv, _ := lastSSH(t, dir)
		if want, _ := exeFirstCommand("services", servicesWindowsProbe); argv != strings.Join(want, " ") {
			t.Fatalf("%s", argv)
		}
	}
}

// lmice.exe reading its own PC: health by Windows' own PowerShell with the
// reader script (which starts the installed lmice.exe); services by this
// lmice.exe starting itself, its PowerShell when that fails.
func TestHealthAndServicesOnThisPC(t *testing.T) {
	_, log := asWindows(t, "os=Windows\r\nsvc=windows|Tailscale|active|auto: Tailscale\r\n")
	self := standIn(t, t.TempDir(), "lmice.exe", standInSpec{Answers: []standInAnswer{
		{When: "probe services", Stdout: "probe=go\nsvc=windows|Tailscale|active|auto: Tailscale\n"},
		{Exit: 2},
	}})
	probeSelf = func() (string, error) { return self, nil }
	m := Machine{ID: "pc", Windows: true}
	if out, err := servicesAnswer(m, "pc"); err != nil || parseServices("pc", out).Probe != "go" {
		t.Fatalf("%v %q", err, out)
	}
	if _, err := os.Stat(log); err == nil {
		t.Fatal("PowerShell ran for services though lmice.exe answered")
	}
	if r := readHealth(m, "pc"); r.OS != "Windows" {
		t.Fatalf("%+v", r)
	}
	script := handed(t, log)
	if !strings.Contains(script, "probe health") || !strings.Contains(script, "MSFT_MpComputerStatus") {
		t.Fatal("health's PowerShell did not get the reader script")
	}
	// On its own PC the reader starts this lmice.exe, not the installed
	// one (an older one there has no probe health).
	if !strings.Contains(script, "$lmiceExe = "+psQuoted(self)) || strings.Contains(script, lmiceExeInstalled) {
		t.Fatal("health's reader on this PC does not start this lmice.exe")
	}
	if _, stdin := windowsCommandOn(m, "controller", healthWindowsReader()); !strings.Contains(stdin, lmiceExeInstalled) {
		t.Fatal("over SSH the reader must start the PC's installed lmice.exe")
	}
	probeSelf = func() (string, error) { return "", errors.New("refused") }
	if out, err := servicesAnswer(m, "pc"); err != nil || !strings.Contains(parseServices("pc", out).ProbeNote, "refused") {
		t.Fatalf("%v %q", err, out)
	}
}

// The batch keeps each answer under the command its reader sends now:
// health under its PowerShell reader, services under lmice.exe's line,
// intrusion under PowerShell's; the readers take them without logging in
// again, the security lines and probe_note included.
func TestABatchAnswersTheLmiceExeReaders(t *testing.T) {
	isolatedHome(t)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	answer := "lmice-batch 0 " + b64("probe=go\nos=Windows\nkernel=10.0.26100\n"+strings.ReplaceAll(winSecurityAnswer, "\r\n", "\n")) + " " + b64("") +
		"\nlmice-batch 1 " + b64("probe=powershell\nprobe_note="+exeFallbackPrefix("services")+": lmice.exe probe services ended with exit 2\nsvc=windows|Tailscale|active|auto: Tailscale\n") + " " + b64("") +
		"\nlmice-batch 2 " + b64("intrusion lines\n") + " \n"
	ssh, dir := fakeWindowsSSH(t, answer, "")
	m := Machine{ID: "pc", Kind: "device", Windows: true, SSH: []string{ssh}}
	into := t.TempDir()
	if n, why := batchRead(m, "controller", into, time.Now()); n != 3 {
		t.Fatalf("%d %s", n, why)
	}
	_, stdin := lastSSH(t, dir)
	if !strings.Contains(stdin, "probe health") || !strings.Contains(stdin, "probe services") || strings.Count(stdin, "\n$parts = @(") != 1 {
		t.Fatalf("the batch does not ask lmice.exe in its one PowerShell: %.300s", stdin)
	}
	for i, p := range windowsBatchScripts() {
		argv, stdin := p.command(m, "controller")
		if _, err := os.Stat(filepath.Join(into, batchKey("pc", argv, stdin)+".json")); err != nil {
			t.Fatalf("part %d not under its reader's command: %v", i, err)
		}
	}
	// Attention marks the batch ended (attentionWindowsBatch).
	os.WriteFile(filepath.Join(into, batchReady), nil, 0o600)
	t.Setenv(batchEnv, into)
	m.SSH = []string{"/nonexistent/ssh"}
	r := readHealth(m, "controller")
	r.Controller = true
	evaluateHealth(&r)
	if r.Probe != "go" || r.Kernel != "10.0.26100" || len(r.WindowsSecurity) != 3 || !hasFinding(r, "controller-unencrypted") {
		t.Fatalf("health from the batch: %+v", r)
	}
	out, err := servicesAnswer(m, "controller")
	if s := parseServices("pc", out); err != nil || s.Probe != "powershell" || !strings.HasSuffix(s.ProbeNote, ": lmice.exe probe services ended with exit 2") || len(s.Services) != 1 {
		t.Fatalf("services from the batch: %v %+v", err, s)
	}
}

func hasFinding(r HealthReport, code string) bool {
	for _, f := range r.Findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

// The batch's PowerShell on PowerShell for Linux with a stand-in lmice.exe
// that answers health and is older for services: health's part is
// lmice.exe's answer and its extra, services' part the script with the
// reason, intrusion's part as before.
func TestTheBatchScriptAsksLmiceExeFirst(t *testing.T) {
	asRead(t)
	pwsh := pwshForTests(t)
	local := t.TempDir()
	exe := filepath.Join(local, "lmice", "lmice.exe")
	writeDeep(t, exe, "#!/bin/sh\nif [ \"$1 $2\" = 'probe health' ]; then printf 'probe=go\\nos=Windows\\n'; exit 0; fi\necho 'error: usage: lmice-go probe health|deps' >&2\nexit 2\n")
	if err := os.Chmod(exe, 0o700); err != nil {
		t.Fatal(err)
	}
	parts := []batchPart{
		{script: lmiceFirstScript("health", "'health script ran'", "'security=the firewall is off for Public'")},
		{script: lmiceFirstScript("services", "'svc=windows|X|active|auto: X'", "")},
		{script: "'intrusion ran'"},
	}
	_, stdin := windowsCommand(batchScript(parts))
	cmd := pwshQuiet(t, exec.Command(pwsh, powershellArgv()[1:]...))
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Env = []string{"HOME=" + t.TempDir(), "PATH=" + os.Getenv("PATH"), "TERM=dumb", "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off", "LOCALAPPDATA=" + local}
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	got := parseBatch(string(raw), 3)
	if got[0].Stdout != "probe=go\nos=Windows\nsecurity=the firewall is off for Public\n" || got[0].Stderr != "" {
		t.Fatalf("health: %+v\n%s", got[0], raw)
	}
	if want := "probe=powershell\nprobe_note=" + exeFallbackPrefix("services") + ": error: usage: lmice-go probe health|deps\nsvc=windows|X|active|auto: X\n"; got[1].Stdout != want {
		t.Fatalf("services: %+v", got[1])
	}
	if got[2].Stdout != "intrusion ran\n" || got[2].Stderr != "" {
		t.Fatalf("intrusion: %+v", got[2])
	}
}
