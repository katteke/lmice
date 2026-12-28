package main

import (
	"encoding/json"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A run of lmice health --fleet notes who answered and who was off, at
// most once every 10 minutes; a held device and one not read are left out;
// each answer stands until the next run or 45 minutes, so a device's share
// on is of the time known.
func TestTheSeenRecordGivesTheShareOn(t *testing.T) {
	dir := t.TempDir()
	old := seenDir
	seenDir = func() string { return dir }
	t.Cleanup(func() { seenDir = old })
	t.Setenv("LINUXMICE_HOLDS", filepath.Join(t.TempDir(), "holds.json"))
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.Local)
	raw, _ := json.Marshal(holdsFile{Holds: []Hold{{Device: "heldpc", Until: now.Add(48 * time.Hour).Unix()}}})
	os.WriteFile(os.Getenv("LINUXMICE_HOLDS"), raw, 0o600)
	run := func(at time.Time, statuses map[string]string) {
		var reports []HealthReport
		for d, s := range statuses {
			reports = append(reports, HealthReport{Device: d, Status: s})
		}
		recordSeen(reports, at)
	}
	// Six hours: the server on throughout, the laptop on for the first two,
	// a run every 30 minutes.
	start := now.Add(-6 * time.Hour)
	for i := 0; i < 12; i++ {
		laptop := "offline"
		if i < 4 {
			laptop = "ok"
		}
		run(start.Add(time.Duration(i)*30*time.Minute), map[string]string{"server": "warn", "laptop": laptop, "heldpc": "offline", "broken": "error"})
	}
	// A second run five minutes after one adds nothing.
	run(start.Add(11*30*time.Minute+5*time.Minute), map[string]string{"laptop": "ok"})
	day, _ := os.ReadFile(filepath.Join(dir, now.Format("2006-01-02")+".jsonl"))
	if n := strings.Count(string(day), "\n"); n != 12 || strings.Contains(string(day), "heldpc") || strings.Contains(string(day), "broken") {
		t.Fatalf("%d lines:\n%s", n, day)
	}
	times := onTimes(now)
	server, laptop := times["server"], times["laptop"]
	// The last run's answer stands 30 minutes, up to now: 6 hours known.
	if server == nil || server.Share7d != 1 || server.KnownHours7d != 6 || server.Share30d != 1 {
		t.Fatalf("%+v", server)
	}
	if laptop == nil || laptop.Share7d != 0.33 || laptop.KnownHours30d != 6 {
		t.Fatalf("%+v", laptop)
	}
	if times["heldpc"] != nil || times["broken"] != nil {
		t.Fatalf("%+v", times)
	}
	// A stretch with no run counts for no side: a run, then nothing for a
	// day, then a run; the answer stands 45 minutes.
	lines := []seenLine{{T: start.Unix(), On: []string{"pc"}}, {T: start.Add(24 * time.Hour).Unix(), Off: []string{"pc"}}}
	share, known := onShare(lines, "pc", start, start.Add(48*time.Hour))
	if share != 0.5 || known != 90*time.Minute {
		t.Fatalf("%v %v", share, known)
	}
	// Days past 35 go.
	oldDay := filepath.Join(dir, now.AddDate(0, 0, -40).Format("2006-01-02")+".jsonl")
	os.WriteFile(oldDay, []byte("{}\n"), 0o600)
	run(now, map[string]string{"server": "ok"})
	if _, err := os.Stat(oldDay); !os.IsNotExist(err) {
		t.Fatal("an old day stayed")
	}
}

// The day the record starts, one run is no share: it covered 10 minutes, and
// gave "100% of the 0 h" on, or 0% (a yearly cost of 0) for a device off.
func TestOneRunIsNoShareYet(t *testing.T) {
	dir := t.TempDir()
	old := seenDir
	seenDir = func() string { return dir }
	t.Cleanup(func() { seenDir = old })
	t.Setenv("LINUXMICE_HOLDS", filepath.Join(t.TempDir(), "holds.json"))
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.Local)
	recordSeen([]HealthReport{{Device: "server", Status: "ok"}, {Device: "laptop", Status: "offline"}}, now.Add(-10*time.Minute))
	if times := onTimes(now); times["server"] != nil || times["laptop"] != nil {
		t.Fatalf("%+v %+v", times["server"], times["laptop"])
	}
}

// lmice health --fleet keeps the record and reads a device's hardware
// beside its health once a day (a try at most every 6 hours); health for
// one device keeps no record.
func TestHealthKeepsTheRecordAndReadsHardwareOnceADay(t *testing.T) {
	box := Machine{ID: "box", Kind: "device", SSH: sshStub(t, "exit 255")}
	off := Machine{ID: "offbox", Kind: "device", Offline: "last seen 2026-11-01"}
	reportMachines(t, machinesJSON(t, box, off))
	dir := t.TempDir()
	oldSeen, oldKept, oldKeep := seenDir, hardwareKeptDir, keepHardwareOf
	seenDir = func() string { return filepath.Join(dir, "seen") }
	hardwareKeptDir = func() string { return filepath.Join(dir, "hardware") }
	var asked []string
	keepHardwareOf = func(m Machine, _ string) string { asked = append(asked, m.ID); return "" }
	t.Cleanup(func() { seenDir, hardwareKeptDir, keepHardwareOf = oldSeen, oldKept, oldKeep })
	t.Setenv("LINUXMICE_HOLDS", filepath.Join(dir, "holds.json"))
	if _, err := healthReports(cli.Options{Devices: []string{"box"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "seen")); !os.IsNotExist(err) || strings.Join(asked, " ") != "box" {
		t.Fatalf("one device: %v %v", err, asked)
	}
	if _, err := healthReports(cli.Options{Fleet: true}); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "seen"))
	if len(entries) != 1 || strings.Join(asked, " ") != "box" {
		t.Fatalf("the fleet: %v %v", entries, asked)
	}
	// A kept read from the last day: not asked again.
	os.Remove(filepath.Join(dir, "hardware", "box.tried"))
	keepHardware(HardwareReport{Schema: hardwareSchema, Device: "box", Status: "ok", ReadAt: time.Now().Add(-time.Hour).Format(time.RFC3339)})
	if !strings.Contains(mustRead(t, filepath.Join(dir, "hardware", "box.json")), `"read_at"`) || hardwareDue("box", time.Now()) || !hardwareDue("box", time.Now().Add(26*time.Hour)) {
		t.Fatal("a kept read")
	}
	if hardwareDue("box", time.Now().Add(27*time.Hour)) || hardwareDue("../x", time.Now()) {
		t.Fatal("a try within 6 hours, or a name that is no device")
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
