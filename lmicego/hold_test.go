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

func TestAHoldIsSetListedAndEnded(t *testing.T) {
	reportMachines(t, machinesJSON(t,
		Machine{ID: "here", Kind: "device"},
		Machine{ID: "laptop", Kind: "device"},
		Machine{ID: "pc", Kind: "device", Windows: true},
		Machine{ID: "vps", Kind: "server"}))
	t.Setenv("LINUXMICE_HOLDS", filepath.Join(t.TempDir(), "holds.json"))
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(t.TempDir(), "events.jsonl"))
	var out strings.Builder
	if err := run([]string{"hold"}, &out); err != nil || !strings.Contains(out.String(), "No device is held") {
		t.Fatalf("%v %s", err, out.String())
	}
	// Without -y and without a terminal: nothing held (exit 3).
	if err := run([]string{"hold", "-d", "laptop"}, new(strings.Builder)); cli.ExitCode(err) != 3 || len(loadHolds(time.Now())) != 0 {
		t.Fatalf("unapproved: %v", err)
	}
	out.Reset()
	if err := run([]string{"hold", "-d", "laptop", "-d", "pc", "--for", "2h", "--why", "gaming", "-y"}, &out); err != nil {
		t.Fatal(err)
	}
	holds := loadHolds(time.Now())
	if len(holds) != 2 || holds[0].Device != "laptop" || holds[0].Why != "gaming" || time.Until(time.Unix(holds[0].Until, 0)) < 119*time.Minute {
		t.Fatalf("%+v", holds)
	}
	if !strings.Contains(out.String(), "laptop is held until "+holds[0].UntilLocal+" (gaming): lmice makes no change on it, reads only; lmice hold off -d laptop ends it") {
		t.Errorf("%s", out.String())
	}
	out.Reset()
	if err := run([]string{"hold", "off", "-d", "pc", "-y"}, &out); err != nil || len(loadHolds(time.Now())) != 1 {
		t.Fatalf("%v %+v", err, loadHolds(time.Now()))
	}
	if err := run([]string{"hold", "off", "-d", "pc", "-y"}, &out); err != nil || !strings.Contains(out.String(), "not held") {
		t.Errorf("a second off: %v %s", err, out.String())
	}
	for _, args := range [][]string{
		{"hold", "-d", "vps", "-y"},
		{"hold", "-d", "here", "-y"},
		{"hold", "-d", "nosuch", "-y"},
		{"hold", "-d", "laptop", "--for", "8d", "-y"},
		{"hold", "-d", "laptop", "--for", "1m", "-y"},
		{"hold", "-d", "laptop", "--for", "4h", "--until", "23:30", "-y"},
		{"hold", "-d", "laptop", "--until", "25:00", "-y"},
		{"hold", "-d", "laptop", "--why", "a\nb", "-y"},
		{"hold", "off", "-y"},
		{"hold", "--for", "4h"},
	} {
		if err := run(args, new(strings.Builder)); err == nil {
			t.Errorf("%v was taken", args)
		}
	}
}

func TestAnExpiredHoldIsOver(t *testing.T) {
	path := filepath.Join(t.TempDir(), "holds.json")
	t.Setenv("LINUXMICE_HOLDS", path)
	now := time.Now()
	raw, _ := json.Marshal(holdsFile{Holds: []Hold{{Device: "old", Until: now.Add(-time.Minute).Unix()}, {Device: "new", Until: now.Add(time.Hour).Unix()}}})
	os.WriteFile(path, raw, 0o600)
	if holds := loadHolds(now); len(holds) != 1 || holds[0].Device != "new" {
		t.Errorf("%+v", holds)
	}
	os.WriteFile(path, []byte("not json"), 0o600)
	if holds := loadHolds(now); len(holds) != 0 {
		t.Errorf("a broken file held %+v", holds)
	}
}

func TestHoldLengths(t *testing.T) {
	for value, want := range map[string]time.Duration{"30m": 30 * time.Minute, "4h": 4 * time.Hour, "2d": 48 * time.Hour, "1h30m": 90 * time.Minute, "7d": 7 * 24 * time.Hour} {
		if got, err := parseHoldLength(value); err != nil || got != want {
			t.Errorf("%s: %v %v", value, got, err)
		}
	}
	for _, bad := range []string{"", "4", "8d", "2dd", "-4h", "4m", "x"} {
		if _, err := parseHoldLength(bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	now := time.Date(2026, 11, 7, 22, 0, 0, 0, time.Local)
	if _, until, _, _, err := holdArgs([]string{"--until", "21:30"}, now); err != nil || until.Day() != 8 || until.Hour() != 21 {
		t.Errorf("a time that has passed is tomorrow's: %v %v", until, err)
	}
	if _, until, _, _, err := holdArgs([]string{"--until", "23:30"}, now); err != nil || until.Day() != 7 {
		t.Errorf("%v %v", until, err)
	}
}

// --always: held until lmice hold off, read as running by any reader of the
// file, a year or a decade from now.
func TestAHoldCanLastUntilHoldOff(t *testing.T) {
	reportMachines(t, machinesJSON(t, Machine{ID: "here", Kind: "device"}, Machine{ID: "tv", Kind: "device", Windows: true}))
	t.Setenv("LINUXMICE_HOLDS", filepath.Join(t.TempDir(), "holds.json"))
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(t.TempDir(), "events.jsonl"))
	var out strings.Builder
	if err := run([]string{"hold", "-d", "tv", "--always", "--why", "the TV's PC", "-y"}, &out); err != nil {
		t.Fatal(err)
	}
	later := time.Now().AddDate(10, 0, 0)
	holds := loadHolds(later)
	if len(holds) != 1 || holds[0].Until != holdAlways || holds[0].UntilLocal != "further notice" {
		t.Fatalf("%+v", holds)
	}
	if !strings.Contains(out.String(), "tv is held until further notice (the TV's PC): lmice leaves it alone; lmice hold off -d tv ends it") {
		t.Errorf("%s", out.String())
	}
	if err := run([]string{"hold", "-d", "tv", "--always", "--for", "2h", "-y"}, new(strings.Builder)); cli.ExitCode(err) != 2 {
		t.Errorf("--always with --for: %v", err)
	}
	if err := run([]string{"hold", "off", "-d", "tv", "-y"}, new(strings.Builder)); err != nil || len(loadHolds(later)) != 0 {
		t.Fatalf("off: %v", err)
	}
}
