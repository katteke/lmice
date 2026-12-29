package main

import (
	"bytes"
	"encoding/json"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"strings"
	"testing"
	"time"
)

const windowsStatusSample = "windows=Microsoft Windows 11 Pro|26100|5\r\n" +
	"machine=HP HP EliteBook 8\r\n" +
	"restart_pending=1\r\n" +
	"defender=1|0\r\n" +
	"firewall_off=Public\r\n" +
	"disk_c=1000|50\r\n" +
	"memory=16000|8000\r\n" +
	"battery=100|True\r\n" +
	"top=Teams|500\r\n" +
	"startup=OneDrive\r\n" +
	"task=lmice attention|Ready\r\n" +
	"fast_startup=1\r\n" +
	"version=24H2|26100.2314\r\n" +
	"update=2026-11 Cumulative Update (KB5050001)|KB5050001|Security Updates,Windows 11|1|Critical\r\n" +
	"update=Intel Driver Update|KB|Drivers|0|\r\n" +
	"update_last=2026-11-27 11:50|Defender definitions\r\n" +
	"updates=ok\r\n"

func TestWindowsStatusReadsTheLinuxFieldsAndTheUpdates(t *testing.T) {
	r := parseWindowsStatus("pc1", windowsStatusSample)
	if r.SchemaVersion != "linuxmice.windows.v1" || r.Windows != "Microsoft Windows 11 Pro" || r.Build != "26100" || r.Machine != "HP EliteBook 8" {
		t.Fatalf("%+v", r)
	}
	if r.DisplayVersion != "24H2" || r.FullBuild != "26100.2314" || !r.UpdatesRead || len(r.Updates) != 2 || r.LastUpdate != "2026-11-27 11:50 Defender definitions" {
		t.Fatalf("lmice.exe's own: %+v", r)
	}
	if u := r.Updates[0]; u.KB != "KB5050001" || !u.Downloaded || u.Severity != "Critical" || strings.Join(u.Kinds, ",") != "Security Updates,Windows 11" {
		t.Errorf("update %+v", u)
	}
	notes := strings.Join(r.Notes, "; ")
	for _, want := range []string{"waits for a restart", "Firewall is off for: Public", "C: is more than 90% full", "Fast Startup is on", "1 security update(s) wait"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q: %s", want, notes)
		}
	}
	text := windowsStatusText(r)
	for _, want := range []string{"pc1: Microsoft Windows 11 Pro 24H2 (build 26100.2314), HP EliteBook 8", "updates: 2 waiting", "(Critical; Security Updates, Windows 11; downloaded)", "last installed: 2026-11-27 11:50"} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
}

func TestWindowsStatusSaysWhenWindowsUpdateDidNotAnswer(t *testing.T) {
	r := parseWindowsStatus("pc1", "windows=W|1|1\nupdates=error|Access is denied\n")
	if r.UpdatesRead || r.UpdatesError != "Access is denied" || !strings.Contains(windowsStatusText(r), "Windows Update did not answer (Access is denied)") {
		t.Errorf("%+v", r)
	}
	if r := parseWindowsStatus("pc1", "windows=W|1|1\nupdates=ok\n"); !strings.Contains(windowsStatusText(r), "updates: none waiting") {
		t.Errorf("none waiting: %s", windowsStatusText(r))
	}
}

func TestAttentionRaisesWaitingSecurityUpdatesOnly(t *testing.T) {
	raw := func(r WindowsStatus) []byte {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	r := parseWindowsStatus("pc1", windowsStatusSample)
	items, detail, err := windowsUpdatesItems(raw(r))
	if err != nil || len(items) != 1 || detail != "2 update(s) waiting, 1 of them security" {
		t.Fatalf("%v %q %+v", err, detail, items)
	}
	if it := items[0]; it.Severity != "critical" || it.Title != "pc1: 1 security update(s) wait in Windows Update" || !strings.Contains(it.Detail, "KB5050001") || !strings.Contains(it.Fix, "Windows Update") {
		t.Errorf("%+v", it)
	}
	r = parseWindowsStatus("pc1", "updates=ok\nupdate=Intel Driver|KB|Drivers|0|\n")
	if items, _, err := windowsUpdatesItems(raw(r)); err != nil || len(items) != 0 {
		t.Errorf("a driver raised: %v %+v", err, items)
	}
	r = parseWindowsStatus("pc1", "updates=error|0x8024402c\n")
	if _, _, err := windowsUpdatesItems(raw(r)); err == nil || !strings.Contains(err.Error(), "0x8024402c") {
		t.Errorf("an unanswered Windows Update: %v", err)
	}
}

// Startup lists what Task Manager's Startup apps lists: an entry turned off
// there is shown as turned off, not as starting, and a packaged app's
// startup task is there with its state; an older script's bare name still
// reads as one that starts.
func TestWindowsStatusStartupAsTaskManagerShowsIt(t *testing.T) {
	r := parseWindowsStatus("pc1", "startup=OneDrive|on|run\r\n"+
		"startup=KeePassXC|off|run\r\n"+
		"startup=Tailscale|on|folder\r\n"+
		"startup=Microsoft Teams|off|package\r\n"+
		"startup=Poly Camera Pro|on|package\r\n"+
		"startup=Old Script Entry\r\n")
	if got := strings.Join(r.StartupPrograms, ","); got != "OneDrive,Tailscale,Poly Camera Pro,Old Script Entry" {
		t.Fatalf("starting: %s", got)
	}
	if len(r.Startup) != 6 || r.Startup[1] != (WindowsStartup{Name: "KeePassXC", Enabled: false, Kind: "run"}) || r.Startup[3].Kind != "package" {
		t.Fatalf("%+v", r.Startup)
	}
	text := windowsStatusText(r)
	for _, want := range []string{
		"starts at sign-in: OneDrive, Tailscale, Poly Camera Pro (app), Old Script Entry\n",
		"turned off at sign-in (Task Manager, Startup apps): KeePassXC, Microsoft Teams (app)\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
	// The script reads the same places Task Manager does, not
	// Win32_StartupCommand (which lists turned-off entries as starting and
	// leaves packaged apps out).
	for _, want := range []string{`Explorer\StartupApproved\$list`, "windows.startupTask", `AppModel\SystemAppData`, "'Run32'", "'StartupFolder'"} {
		if !strings.Contains(windowsStatusScript, want) {
			t.Errorf("windows-status.ps1 lacks %q", want)
		}
	}
	if strings.Contains(windowsStatusScript, "Win32_StartupCommand") {
		t.Error("windows-status.ps1 still reads Win32_StartupCommand")
	}
}

func TestWindowsStatusAcceptsLocalDeviceAndSpaceOnWindows(t *testing.T) {
	wasNative, wasRun := platform.NativeWindows, windowsRunOn
	t.Cleanup(func() { platform.NativeWindows, windowsRunOn = wasNative, wasRun })
	platform.NativeWindows = true
	this := platform.DeviceName("")

	windowsRunOn = func(m Machine, host string, argv []string, stdin string, timeout time.Duration) ran {
		if strings.Contains(stdin, "Get-ChildItem") && strings.Contains(stdin, "windows-space") || strings.Contains(stdin, windowsSpaceScript) {
			return ran{Started: true, Stdout: "C: 200 GB free\r\n"}
		}
		return ran{Started: true, Stdout: windowsStatusSample}
	}

	// Case-insensitive --device matching this PC succeeds.
	var out bytes.Buffer
	if err := runWindowsStatus(cli.Options{Devices: []string{strings.ToUpper(this)}, JSON: true}, &out); err != nil {
		t.Fatalf("--device %s: %v", strings.ToUpper(this), err)
	}
	var status WindowsStatus
	if err := json.Unmarshal(out.Bytes(), &status); err != nil || status.Device != this || status.Windows != "Microsoft Windows 11 Pro" {
		t.Fatalf("status json: %v %+v", err, status)
	}

	// Another device name is rejected with usage exit code 2.
	out.Reset()
	if err := runWindowsStatus(cli.Options{Devices: []string{"other-pc"}}, &out); cli.ExitCode(err) != 2 {
		t.Fatalf("other-pc: want exit 2, got %v", err)
	}

	// `lmice windows space` and `lmice windows space --device <this-pc>` work in JSON and text.
	out.Reset()
	if err := runWindowsStatus(cli.Options{Devices: []string{strings.ToUpper(this)}, Rest: []string{"space"}, JSON: true}, &out); err != nil {
		t.Fatalf("space --device: %v", err)
	}
	var sp struct {
		Schema string `json:"schema_version"`
		Device string `json:"device"`
		Text   string `json:"text"`
	}
	if err := json.Unmarshal(out.Bytes(), &sp); err != nil || sp.Schema != "linuxmice.windows.space.v1" || sp.Device != this || !strings.Contains(sp.Text, "200 GB free") {
		t.Fatalf("space json: %v %+v", err, sp)
	}
	out.Reset()
	if err := runWindowsStatus(cli.Options{Rest: []string{"space"}}, &out); err != nil || strings.TrimSpace(out.String()) != "C: 200 GB free" {
		t.Fatalf("space text: %v %q", err, out.String())
	}
}
