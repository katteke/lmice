package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func writeLauncherFailure(t *testing.T, f LauncherFailure) {
	t.Helper()
	t.Setenv("LINUXMICE_HOLDS", t.TempDir()+"/holds.json")
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(launcherFailurePath(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestALauncherFailureIsSaidForThreeDays(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	f := LauncherFailure{Since: now.Add(-2 * time.Hour).Format(time.RFC3339), At: now.Format(time.RFC3339), Runs: 5,
		Exe: `C:\u\.lmice\lmice.exe`, Args: "attention notify", Why: "is missing, likely removed by Microsoft Defender",
		Notified: now.Add(-2 * time.Hour).Format(time.RFC3339)}
	writeLauncherFailure(t, f)
	got := recentLauncherFailure(now.Add(48 * time.Hour))
	if got == nil || got.Runs != 5 {
		t.Fatalf("two days on, the record reads %+v", got)
	}
	if recentLauncherFailure(now.Add(launcherFailedShown+time.Minute)) != nil {
		t.Error("a failure over three days old is still said")
	}
	text := launcherFailureText(*got)
	for _, want := range []string{"5 times", "is missing", "a notification was shown"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q does not say %q", text, want)
		}
	}
}

func TestNoLauncherRecordIsNothing(t *testing.T) {
	t.Setenv("LINUXMICE_HOLDS", t.TempDir()+"/holds.json")
	if f := recentLauncherFailure(time.Now()); f != nil {
		t.Errorf("no file read as %+v", f)
	}
	if err := os.WriteFile(launcherFailurePath(), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if f := recentLauncherFailure(time.Now()); f != nil {
		t.Errorf("a file that does not read read as %+v", f)
	}
}

func TestAttentionRaisesALauncherFailure(t *testing.T) {
	r := SchedulesReport{SchemaVersion: schedulesSchema, Device: "pc", Status: "warn", Schedules: []Schedule{},
		LauncherFailed: &LauncherFailure{Since: "2026-12-12T13:32:00+01:00", At: "2026-12-13T09:00:00+01:00", Runs: 40,
			Exe: `C:\u\.lmice\lmice.exe`, Args: "attention notify", Why: "is missing, likely removed by Microsoft Defender",
			NotifyError: "no desktop"}}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	items, _, err := schedulesItems(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].ID != "schedules:pc:lmice-not-started" || items[0].Severity != "warn" {
		t.Fatalf("items %+v", items)
	}
	if !strings.Contains(items[0].Title, "40 times") || !strings.Contains(items[0].Title, "no notification could be shown") {
		t.Errorf("title %q", items[0].Title)
	}
	if !strings.Contains(schedulesText(r), "lmicew.exe could not start lmice.exe") {
		t.Errorf("lmice schedules does not say it:\n%s", schedulesText(r))
	}
}
