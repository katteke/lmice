package main

import (
	"strings"
	"testing"
)

// The work laptop's answer of 2026-11-27.
const hardenSample = "check=smb1_client|absent\r\ncheck=smb1_server|\r\ncheck=llmnr|\r\ncheck=netbios|13/13\r\ncheck=rdp|1\r\ncheck=uac|1,5,1\r\ncheck=secure_boot|1\r\ncheck=vbs|2,2 3 4 7\r\ncheck=lsa_protection|2\r\ncheck=wdigest|\r\ncheck=smart_app_control|0\r\ncheck=tamper_protection|1\r\ncheck=guest|0\r\ncheck=powershell2|\r\ncheck=script_host|\r\ncheck=firewall_off|\r\nmanaged=1\r\nharden=ok\r\n"

func hardenStates(r HardenWindows) map[string]string {
	got := map[string]string{}
	for _, c := range r.Checks {
		got[c.ID] = c.State + "/" + c.Severity
	}
	return got
}

func TestHardenReadsAManagedLaptop(t *testing.T) {
	r := parseHardenWindows("pc1", hardenSample)
	if r.SchemaVersion != "linuxmice.harden.windows.v1" || !r.Managed || r.Status != "warn" || r.Detail != "16 setting(s) read, 5 weak" {
		t.Fatalf("%+v", r)
	}
	want := map[string]string{
		"smb1": "ok/", "llmnr": "weak/warn", "netbios": "weak/info", "rdp": "ok/", "uac": "ok/", "secure_boot": "ok/",
		"memory_integrity": "ok/", "credential_guard": "weak/info", "lsa_protection": "ok/", "wdigest": "ok/",
		"smart_app_control": "weak/info", "tamper_protection": "ok/", "guest": "ok/", "powershell2": "ok/", "script_host": "weak/info", "firewall": "ok/",
	}
	got := hardenStates(r)
	for id, state := range want {
		if got[id] != state {
			t.Errorf("%s: %s, want %s", id, got[id], state)
		}
	}
	text := hardenWindowsText(r)
	if !strings.Contains(text, "by Intune's administrator (Intune manages this PC") || !strings.Contains(text, "  !   LLMNR") {
		t.Errorf("text:\n%s", text)
	}
}

func TestHardenFindsTheDangerousOnes(t *testing.T) {
	raw := "check=smb1_client|2\ncheck=rdp|0\ncheck=uac|0,5,1\ncheck=vbs|0,\ncheck=wdigest|1\ncheck=tamper_protection|0\ncheck=guest|1\ncheck=powershell2|2.0\ncheck=firewall_off|Public Private\ncheck=secure_boot|\nharden=ok\n"
	r := parseHardenWindows("pc1", raw)
	got := hardenStates(r)
	for id, state := range map[string]string{"smb1": "weak/warn", "rdp": "weak/warn", "uac": "weak/critical", "memory_integrity": "weak/warn", "wdigest": "weak/critical", "tamper_protection": "weak/warn", "guest": "weak/warn", "powershell2": "weak/warn", "firewall": "weak/critical", "secure_boot": "weak/warn"} {
		if got[id] != state {
			t.Errorf("%s: %s, want %s", id, got[id], state)
		}
	}
	if r.Status != "critical" || r.Managed || !strings.Contains(hardenWindowsText(r), "by an administrator") {
		t.Errorf("status %s managed %v", r.Status, r.Managed)
	}
	if _, there := got["credential_guard"]; there {
		t.Error("Credential Guard judged while virtualization-based security is not running")
	}
}

func TestHardenCutShortSaysSo(t *testing.T) {
	r := parseHardenWindows("pc1", "check=rdp|1\n")
	if r.Status != "error" || !strings.Contains(r.Detail, "stopped before its end") {
		t.Errorf("%+v", r)
	}
}
