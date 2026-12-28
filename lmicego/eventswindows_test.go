package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// A Windows PC's counts are judged by its own rules: a blue screen and a
// disk error are critical at once, a crash needs three, a failed update is
// information per update; a log the reader could not read is said.
func TestWindowsEventsAreJudgedInWindowsWords(t *testing.T) {
	raw := "now=100\nsince=1\nuser=alex\njournal=ok\n" +
		"event=bugcheck||1|10|10\n" +
		"event=storage|disk 0 (NVMe SSD)|2|20|30\n" +
		"event=storage-virtual|disk 1 (Virtual Disk)|2|25|25\n" +
		"event=crash|app.exe|2|40|50\n" +
		"event=crash|other.exe|3|40|60\n" +
		"event=update-failed|9ABC-Vendor.App|3|40|70\n" +
		"event=unclean-stop||1|80|80\n" +
		"unread=thermal Microsoft-Windows-Kernel-Processor-Power: access denied\n"
	d := parseEventsWith("pc", raw, 24, windowsEventRules)
	if d.Status != "ok" || !strings.Contains(d.Detail, "not read: thermal") {
		t.Fatalf("%+v", d)
	}
	got := map[string]Event{}
	for _, e := range d.Events {
		got[e.Rule+":"+e.Key] = e
	}
	// A physical disk's error is critical; a virtual disk's warning (an
	// image file attached at startup, 2026-12-02) is information only.
	for key, want := range map[string]string{"bugcheck:": "critical", "storage:disk 0 (NVMe SSD)": "critical", "storage-virtual:disk 1 (Virtual Disk)": "info", "crash:other.exe": "warn", "update-failed:9ABC-Vendor.App": "info", "unclean-stop:": "warn"} {
		if e := got[key]; !e.Attention || e.Severity != want {
			t.Errorf("%s: %+v", key, e)
		}
	}
	if e := got["crash:app.exe"]; e.Attention {
		t.Errorf("two crashes need no one: %+v", e)
	}
	// The text marks what needs someone with !, information with -, as
	// Attention does.
	text := textEvents(EventsReport{Hours: 24, Devices: []DeviceEvents{d}})
	if !strings.Contains(text, " ! storage disk 0 (NVMe SSD)") || !strings.Contains(text, " - storage-virtual disk 1 (Virtual Disk)") {
		t.Errorf("marks:\n%s", text)
	}
	if e := got["unclean-stop:"]; !strings.Contains(e.Title, "Windows stopped without shutting down") || strings.Contains(e.Detail+e.Fix, "systemd") {
		t.Errorf("not Windows' words: %+v", e)
	}
}

// lmice.exe reads its own event log with Windows PowerShell, the window
// given to the script, and reports it as lmice events does elsewhere.
func TestEventsOnWindowsReadTheEventLog(t *testing.T) {
	_, log := asWindows(t, "now=100\nsince=1\nuser=alex\njournal=ok\nevent=bugcheck||1|10|10\n")
	var out bytes.Buffer
	if err := run([]string{"events", "--hours", "48", "-o", "json"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	var r EventsReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || len(r.Devices) != 1 || r.Devices[0].Status != "ok" || len(r.Devices[0].Events) != 1 || r.Devices[0].Events[0].Severity != "critical" {
		t.Fatalf("%v %s", err, out.String())
	}
	if len(r.Rules) != len(windowsEventRules) || r.Rules[0].Name != "unclean-stop" {
		t.Fatalf("a Windows PC alone lists Windows' rules: %+v", r.Rules)
	}
	script := handed(t, log)
	if !strings.Contains(script, "$hours = 48") || !strings.Contains(script, "Get-WinEvent -FilterHashtable") {
		t.Fatalf("the reader: %s", script)
	}
	if why := powershellStdinRefusal(eventsWindowsScript); why != "" {
		t.Fatal(why)
	}
}
