// lmice.exe's failed starts, as lmicew.exe keeps them. When lmicew cannot
// start lmice.exe (it is missing or Windows refused it, as when Microsoft
// Defender quarantines it), it shows a notification and writes
// lmicew-failed.json in lmice's state folder (cmd/lmicew/alert.go). Once
// lmice.exe is back, lmice schedules says it for launcherFailedShown, and
// Attention raises it from there.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// LauncherFailure is lmicew-failed.json: the last failed starts of
// lmice.exe, from Since to At.
type LauncherFailure struct {
	Since       string `json:"since"`
	At          string `json:"at"`
	Runs        int    `json:"runs"`
	Exe         string `json:"exe"`
	Args        string `json:"args"`
	Why         string `json:"why"`
	Notified    string `json:"notified,omitempty"`
	NotifyError string `json:"notify_error,omitempty"`
}

// launcherFailedShown is how long after its last failed start lmice says
// it: long enough to be read after a weekend.
const launcherFailedShown = 3 * 24 * time.Hour

func launcherFailurePath() string {
	return filepath.Join(filepath.Dir(holdsPath()), "lmicew-failed.json")
}

// recentLauncherFailure is lmicew's record when its last failed start is
// at most launcherFailedShown before now, nil otherwise or unreadable.
func recentLauncherFailure(now time.Time) *LauncherFailure {
	raw, err := os.ReadFile(launcherFailurePath())
	if err != nil {
		return nil
	}
	var f LauncherFailure
	if json.Unmarshal(raw, &f) != nil {
		return nil
	}
	at, err := time.Parse(time.RFC3339, f.At)
	if err != nil || now.Sub(at) > launcherFailedShown || at.After(now.Add(time.Hour)) {
		return nil
	}
	return &f
}

// launcherFailureText says the record in one line.
func launcherFailureText(f LauncherFailure) string {
	when := localMinute(f.At)
	if f.Runs > 1 {
		if since := localMinute(f.Since); since != when {
			when = fmt.Sprintf("%d times, %s to %s", f.Runs, since, when)
		} else {
			when = fmt.Sprintf("%d times at %s", f.Runs, when)
		}
	}
	text := fmt.Sprintf("lmicew.exe could not start lmice.exe (%s): it %s", when, f.Why)
	switch {
	case f.Notified != "":
		text += "; a notification was shown " + localMinute(f.Notified)
	case f.NotifyError != "":
		text += "; no notification could be shown: " + f.NotifyError
	}
	return text
}

// localMinute is an RFC 3339 time as yyyy-mm-dd hh:mm local time, or as
// it is when it does not read.
func localMinute(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return s
	}
	return t.Local().Format("2006-01-02 15:04")
}
