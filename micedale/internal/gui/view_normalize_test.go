package gui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestFindLinuxMiceBinaryWindowsAndUnix(t *testing.T) {
	// Windows: sibling lmice.exe next to executable works without 0o111 bit.
	exeDir := t.TempDir()
	homeDir := t.TempDir()
	sibling := filepath.Join(exeDir, "lmice.exe")
	if err := os.WriteFile(sibling, []byte("stub"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := findLinuxMiceBinary("windows", filepath.Join(exeDir, "micedale.exe"), homeDir); got != sibling {
		t.Fatalf("windows sibling: got %q, want %q", got, sibling)
	}

	// Windows: fallback to %USERPROFILE%\.lmice\lmice.exe without 0o111 bit.
	emptyExeDir := t.TempDir()
	userBinDir := filepath.Join(homeDir, ".lmice")
	if err := os.MkdirAll(userBinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	userBin := filepath.Join(userBinDir, "lmice.exe")
	if err := os.WriteFile(userBin, []byte("stub"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := findLinuxMiceBinary("windows", filepath.Join(emptyExeDir, "micedale.exe"), homeDir); got != userBin {
		t.Fatalf("windows user dir: got %q, want %q", got, userBin)
	}

	// Windows: directory named lmice.exe is ignored.
	badExeDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(badExeDir, "lmice.exe"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := findLinuxMiceBinary("windows", filepath.Join(badExeDir, "micedale.exe"), t.TempDir()); got != "" {
		t.Fatalf("windows dir candidate should be ignored, got %q", got)
	}

	// Unix: requires exec bit on Linux/macOS (tested on Unix where mode bits apply).
	if runtime.GOOS != "windows" {
		uDir := t.TempDir()
		uBin := filepath.Join(uDir, "lmice")
		if err := os.WriteFile(uBin, []byte("#!/bin/sh\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := findLinuxMiceBinary("linux", filepath.Join(uDir, "micedale"), t.TempDir()); got == uBin {
			t.Fatalf("non-executable unix candidate should be ignored: %q", got)
		}
		if err := os.Chmod(uBin, 0o755); err != nil {
			t.Fatal(err)
		}
		if got := findLinuxMiceBinary("linux", filepath.Join(uDir, "micedale"), t.TempDir()); got != uBin {
			t.Fatalf("executable unix sibling: got %q, want %q", got, uBin)
		}
	}
}

func TestCapabilitiesIncludesOSAndLocalDevice(t *testing.T) {
	server := linuxmiceTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/v1/linuxmice/capabilities", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Host = "127.0.0.1:7345"
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("capabilities: %d %s", rec.Code, rec.Body.String())
	}
	var caps struct {
		OS          string            `json:"os"`
		Device      string            `json:"device"`
		LocalDevice string            `json:"local_device"`
		Views       map[string]string `json:"views"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &caps); err != nil {
		t.Fatalf("decode capabilities: %v %s", err, rec.Body.String())
	}
	if caps.OS != runtime.GOOS {
		t.Fatalf("capabilities.os = %q, want %q", caps.OS, runtime.GOOS)
	}
	if caps.Device == "" || caps.LocalDevice != caps.Device {
		t.Fatalf("capabilities device/local_device mismatch: %+v", caps)
	}
	for _, want := range []string{"services", "ports", "inventory", "compare", "files"} {
		if caps.Views[want] == "" {
			t.Errorf("capabilities.views missing %q", want)
		}
	}
}

func TestSessionAddressesNeverNull(t *testing.T) {
	t.Setenv("MICEDALE_PUBLIC_URL", "")
	server := linuxmiceTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/v1/session", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Host = "127.0.0.1:7345"
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("session: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"addresses": null`) {
		t.Fatalf("session emitted null addresses: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"addresses": []`) {
		t.Fatalf("session missing empty addresses array: %s", rec.Body.String())
	}
}

func TestNormalizeAskedDeduplicatesDevices(t *testing.T) {
	in := LinuxMiceView{
		View:      "asked",
		Available: true,
		Data:      json.RawMessage(`{"devices":["head-a","head-a","site-b","site-b","site-c"],"requests":[]}`),
	}
	got := normalizeAskedView(in)
	var out struct {
		Devices []string `json:"devices"`
	}
	if err := json.Unmarshal(got.Data, &out); err != nil {
		t.Fatal(err)
	}
	want := []string{"head-a", "site-b", "site-c"}
	if !slices.Equal(out.Devices, want) {
		t.Fatalf("asked devices = %v, want %v", out.Devices, want)
	}
}

func TestNormalizeDevicesReaderLimitedAndLocalInjection(t *testing.T) {
	raw := `{
		"action": "fleet.status",
		"devices": [
			{"id": "head-node", "target": "user@localhost", "state": "online", "detail": "this device (no SSH needed)"},
			{"id": "site-one", "target": "lmice-reader@10.0.0.3", "state": "unreachable", "duration_ms": 300, "detail": "lmice-read: refused: lmice-read answers only version, hostkey, health, services, deps, describe, tweaks DAYS and hardware"},
			{"id": "site-two", "target": "lmice-reader@10.0.0.4", "state": "unreachable", "duration_ms": 310, "detail": "lmice-read: refused: lmice-read answers only version, hostkey, health"}
		],
		"servers": []
	}`
	in := LinuxMiceView{View: "devices", Available: true, ExitCode: 1, Data: json.RawMessage(raw)}
	got := normalizeDevicesView(in, "workstation-1", "windows")
	if got.ExitCode != 0 {
		t.Fatalf("exit_code = %d, want 0 when only lmice-reader nodes were limited", got.ExitCode)
	}
	var out struct {
		Devices []map[string]any `json:"devices"`
	}
	if err := json.Unmarshal(got.Data, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Devices) != 4 {
		t.Fatalf("devices count = %d, want 4 (3 fleet + 1 local)", len(out.Devices))
	}
	for _, idx := range []int{1, 2} {
		if out.Devices[idx]["state"] != "limited" || out.Devices[idx]["read_only"] != true {
			t.Errorf("row %d not normalized to limited/read_only: %+v", idx, out.Devices[idx])
		}
	}
	local := out.Devices[3]
	if local["id"] != "workstation-1" || local["state"] != "ok" || local["local"] != true || local["os"] != "windows" || local["windows"] != true || local["target"] != "this PC (local)" {
		t.Fatalf("injected local device mismatch: %+v", local)
	}
	// Idempotent: normalizing again must not duplicate the local device.
	again := normalizeDevicesView(got, "WORKSTATION-1", "windows")
	var out2 struct {
		Devices []map[string]any `json:"devices"`
	}
	if err := json.Unmarshal(again.Data, &out2); err != nil {
		t.Fatal(err)
	}
	if len(out2.Devices) != 4 {
		t.Fatalf("second normalization duplicated local device: %d rows", len(out2.Devices))
	}

	// Real outage beside a limited reader node keeps ExitCode != 0.
	withOutage := LinuxMiceView{
		View:     "devices",
		ExitCode: 1,
		Data: json.RawMessage(`{"devices":[
			{"id":"site-one","state":"unreachable","detail":"lmice-read: refused: lmice-read answers only health"},
			{"id":"broken-box","state":"unreachable","detail":"ssh: connection timed out"}
		]}`),
	}
	outageGot := normalizeDevicesView(withOutage, "site-one", "linux")
	if outageGot.ExitCode != 1 {
		t.Fatalf("real outage exit_code = %d, want 1", outageGot.ExitCode)
	}
}

func TestNormalizeEventsAndRootReaderLimited(t *testing.T) {
	evIn := LinuxMiceView{
		View: "events",
		Data: json.RawMessage(`{"devices":[
			{"device":"head-node","status":"ok","detail":""},
			{"device":"site-one","status":"unreachable","detail":"site-one: site-one is read as lmice-reader, which answers only version, health"}
		]}`),
	}
	evGot := normalizeEventsView(evIn)
	var evOut struct {
		Devices []map[string]any `json:"devices"`
	}
	if err := json.Unmarshal(evGot.Data, &evOut); err != nil {
		t.Fatal(err)
	}
	if evOut.Devices[1]["status"] != "limited" || evOut.Devices[1]["read_only"] != true {
		t.Fatalf("events reader row: %+v", evOut.Devices[1])
	}

	rootIn := LinuxMiceView{
		View: "root",
		Data: json.RawMessage(`{"machines":[
			{"device":"head-node","state":"not installed","detail":"ok"},
			{"device":"site-one","state":"offline","detail":"site-one: site-one is read as lmice-reader, which answers only version, health"}
		]}`),
	}
	rootGot := normalizeRootView(rootIn)
	var rootOut struct {
		Machines []map[string]any `json:"machines"`
	}
	if err := json.Unmarshal(rootGot.Data, &rootOut); err != nil {
		t.Fatal(err)
	}
	if rootOut.Machines[1]["state"] != "limited" || rootOut.Machines[1]["read_only"] != true {
		t.Fatalf("root reader row: %+v", rootOut.Machines[1])
	}
}

func TestNormalizeRescueAnnotatesRemoteHeadOnWindows(t *testing.T) {
	raw := `{"scope":"local-node","summary":{"state":"critical"},"access_routes":[{"evidence":["systemctl is-active ssh"]}]}`
	in := LinuxMiceView{View: "rescue", Available: true, Data: json.RawMessage(raw)}

	// Windows with known remote head id.
	got := normalizeRescueView(in, "head-node", "windows")
	var out map[string]any
	if err := json.Unmarshal(got.Data, &out); err != nil {
		t.Fatal(err)
	}
	if out["host"] != "head-node" {
		t.Fatalf("rescue host = %v, want head-node", out["host"])
	}

	// Windows without cached head falls back to generic label.
	gotFallback := normalizeRescueView(in, "", "windows")
	var outFallback map[string]any
	if err := json.Unmarshal(gotFallback.Data, &outFallback); err != nil {
		t.Fatal(err)
	}
	if outFallback["host"] != "remote fleet head" {
		t.Fatalf("rescue fallback host = %v, want remote fleet head", outFallback["host"])
	}

	// Linux local server is left untouched.
	gotLinux := normalizeRescueView(in, "", "linux")
	var outLinux map[string]any
	if err := json.Unmarshal(gotLinux.Data, &outLinux); err != nil {
		t.Fatal(err)
	}
	if _, exists := outLinux["host"]; exists {
		t.Fatalf("linux rescue should not add remote host: %+v", outLinux)
	}
}

func TestListLocalFilesAtSafeUnderHome(t *testing.T) {
	home := t.TempDir()
	sub := filepath.Join(home, "docs")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "notes.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}

	v := listLocalFilesAt("workstation-1", "~", home)
	if v.Error != "" || v.ExitCode != 0 {
		t.Fatalf("list ~ failed: %+v", v)
	}
	var listed struct {
		Device  string           `json:"device"`
		Path    string           `json:"path"`
		Parent  string           `json:"parent"`
		Entries []localFileEntry `json:"entries"`
	}
	if err := json.Unmarshal(v.Data, &listed); err != nil {
		t.Fatal(err)
	}
	if listed.Device != "workstation-1" || listed.Path != "~" || listed.Parent != "" {
		t.Fatalf("listed header: %+v", listed)
	}
	if len(listed.Entries) != 2 || !listed.Entries[0].Folder || listed.Entries[0].Name != "docs" || listed.Entries[1].Name != "notes.txt" {
		t.Fatalf("listed entries (folders first): %+v", listed.Entries)
	}

	// Subfolder reports parent ~ and empty non-null entries.
	vSub := listLocalFilesAt("workstation-1", "~/docs", home)
	if vSub.Error != "" || !strings.Contains(string(vSub.Data), `"parent":"~"`) || !strings.Contains(string(vSub.Data), `"entries":[]`) {
		t.Fatalf("list ~/docs: %+v %s", vSub, vSub.Data)
	}

	// Missing folder returns "no such folder" error.
	vMissing := listLocalFilesAt("workstation-1", "~/does-not-exist", home)
	if !strings.Contains(vMissing.Error, "no such folder") {
		t.Fatalf("missing folder error = %q", vMissing.Error)
	}

	// Path outside home is rejected.
	outside := t.TempDir()
	vOut := listLocalFilesAt("workstation-1", filepath.ToSlash(outside), home)
	if vOut.ExitCode == 0 || !strings.Contains(vOut.Error, "outside") {
		t.Fatalf("outside path should be refused: %+v", vOut)
	}
}

func TestKeepWarmOSBehaviorAndSkippableBackoff(t *testing.T) {
	win := warmCycleFor("windows")
	if len(win) == 0 || len(win) >= len(warmCycle) {
		t.Fatalf("windows warm cycle length = %d (total %d)", len(win), len(warmCycle))
	}
	for _, entry := range win {
		if entry.name == "attention" || entry.name == "backups" || entry.name == "map" || entry.name == "space" {
			t.Errorf("windows warm cycle should skip %q", entry.name)
		}
	}
	if len(warmCycleFor("linux")) != len(warmCycle) {
		t.Fatalf("linux warm cycle should keep all %d entries", len(warmCycle))
	}
	for _, msg := range []string{
		"the backups module (Backups) is off on this device; turn it on with: lmice modules on backups",
		"box runs Windows; describe reads Linux and macOS machines",
		"lmice windows on lmice for Windows (lmice.exe) reads this PC alone",
	} {
		if !warmSkippableError(msg) {
			t.Errorf("warmSkippableError(%q) = false, want true", msg)
		}
	}
	if warmSkippableError("laptop is offline") {
		t.Error("transient offline error should not trigger long warm skip")
	}

	c := &linuxmiceCache{}
	key := "backups\x00--format\x00json"
	c.markWarmSkip(key, time.Hour)
	if !c.warmSkipped(key) {
		t.Fatal("expected key to be warm-skipped")
	}
	c.clearWarmSkip(key)
	if c.warmSkipped(key) {
		t.Fatal("expected clearWarmSkip to remove backoff")
	}
}
