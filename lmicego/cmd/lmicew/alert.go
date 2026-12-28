package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// alertQuiet is how long after a notification lmicew shows none again:
// Attention's task runs every 30 minutes, so a lost lmice.exe is said about
// once an hour, and the other tasks that fail in that time add none.
const alertQuiet = 50 * time.Minute

// failure is lmice.exe's last failed start, kept in lmice's state folder
// as lmicew-failed.json. lmice schedules (and so Attention) reads it once
// lmice.exe is back (lmicego/launcherfailed.go).
type failure struct {
	// Since is the first failure of these, At the last one; a failure more
	// than a day after the last one starts again.
	Since string `json:"since"`
	At    string `json:"at"`
	Runs  int    `json:"runs"`
	Exe   string `json:"exe"`
	Args  string `json:"args"`
	Why   string `json:"why"`
	// Notified is when a notification was last shown; NotifyError why the
	// last one tried was not.
	Notified    string `json:"notified,omitempty"`
	NotifyError string `json:"notify_error,omitempty"`
}

// notify shows a Windows notification (toast_windows.go); a variable, so
// no test shows one.
var notify = showToast

// failurePath is lmice's state folder's lmicew-failed.json, as lmice.exe
// finds that folder (lmicego/hold.go), "" when there is no profile.
func failurePath() string {
	if state := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(state) {
		return filepath.Join(state, "linuxmice", "lmicew-failed.json")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".local", "state", "linuxmice", "lmicew-failed.json")
}

// raise says that lmice.exe at exe did not start with args (why): a
// notification unless one was shown in alertQuiet, and the record, written
// before the notification is tried, so a notification that never returns
// loses nothing. Neither failing changes lmicew's exit code.
func raise(exe string, args []string, why string, now time.Time) {
	path := failurePath()
	var f failure
	if path != "" {
		if raw, err := os.ReadFile(path); err == nil {
			_ = json.Unmarshal(raw, &f)
		}
	}
	if last, err := time.Parse(time.RFC3339, f.At); err != nil || now.Sub(last) > 24*time.Hour || now.Before(last) {
		f = failure{Since: now.Format(time.RFC3339), Notified: f.Notified}
	}
	f.At, f.Runs, f.Exe, f.Args, f.Why = now.Format(time.RFC3339), f.Runs+1, exe, strings.Join(args, " "), why
	shown, err := time.Parse(time.RFC3339, f.Notified)
	quiet := err == nil && now.Sub(shown) < alertQuiet && !now.Before(shown)
	keep(path, f)
	if quiet {
		return
	}
	if err := notify(alertTitle, alertBody(exe, why)); err != nil {
		f.NotifyError = err.Error()
	} else {
		f.Notified, f.NotifyError = now.Format(time.RFC3339), ""
	}
	keep(path, f)
}

// keep writes f to path whole: through a temporary file of its own in the
// same folder, so two tasks failing at once never leave half a record.
func keep(path string, f failure) {
	if path == "" {
		return
	}
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil || os.MkdirAll(filepath.Dir(path), 0o700) != nil {
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "lmicew-failed-*.tmp")
	if err != nil {
		return
	}
	_, werr := tmp.Write(append(raw, '\n'))
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil || os.Rename(tmp.Name(), path) != nil {
		os.Remove(tmp.Name())
	}
}

const alertTitle = "lmice could not start lmice.exe"

// alertBody says what happened and what to do, in plain words.
func alertBody(exe, why string) string {
	return "lmice.exe in " + filepath.Dir(exe) + " " + why + ". " +
		"lmice's tasks (Attention, backups, the update) do not run until it is back. " +
		"Look in Windows Security, Protection history; lmice's microsoft-defender.md says how to put it back."
}
