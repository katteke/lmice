package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// One SSH connection dropped before the session is tried again, so a device
// is not called offline for it ("D: offline - Connection closed by ...
// port 22" while other sessions started, sweep 2026-12-06); one that ended
// midway is not, since its command may have run.
func TestRunOnTriesAConnectionDroppedBeforeTheSessionOnceMore(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a shell script stands in for ssh")
	}
	old := sshRetryWait
	sshRetryWait = 0
	t.Cleanup(func() { sshRetryWait = old })
	dir := t.TempDir()
	tries := filepath.Join(dir, "tries")
	fake := func(name, firstStderr string) string {
		path := filepath.Join(dir, name)
		script := "#!/bin/sh\necho x >> " + tries + "\nif [ $(wc -l < " + tries + ") -eq 1 ]; then echo '" + firstStderr + "' >&2; exit 255; fi\necho answered\n"
		if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}

	m := Machine{ID: "box", SSH: []string{fake("dropped", "Connection closed by 100.64.0.2 port 22")}}
	r := runOn(m, "here", []string{"true"}, "", 10*time.Second)
	if r.Code != 0 || strings.TrimSpace(r.Stdout) != "answered" {
		t.Fatalf("a dropped connection is tried again: code %d %q %q", r.Code, r.Stdout, r.Stderr)
	}

	os.Remove(tries)
	m.SSH = []string{fake("midway", "Connection to box closed by remote host.")}
	if r := runOn(m, "here", []string{"true"}, "", 10*time.Second); r.Code != 255 {
		t.Fatalf("a session that ended midway is not run twice: code %d", r.Code)
	}
}

// A device's lmice-go that fails hands its failure back: the shell block's
// closing `true` once turned a remote schedule, test push or watch set that
// failed into a silent exit 0, logged as done (sweep 2026-12-06).
func TestLmiceGoOnPassesTheDevicesFailureBack(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a Linux device's sh")
	}
	home := t.TempDir()
	setTestHome(t, home)
	bin := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	fake := "#!/bin/sh\nif [ \"$1\" = ok ]; then printf '%s|' \"$@\"; exit 0; fi\necho \"error: no fleet file here\" >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "lmice-go"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	m := Machine{ID: "here"}

	r := lmiceGoOn(m, "here", []string{"checkouts", "schedule", "on", "--yes"}, 10*time.Second)
	if r.Code != 1 {
		t.Fatalf("code %d, want the device's 1 (stderr %q)", r.Code, r.Stderr)
	}
	if err := lmiceGoFailed(m, r); err == nil || err.Error() != "here: no fleet file here" {
		t.Fatalf("error %v", err)
	}

	r = lmiceGoOn(m, "here", []string{"ok", "a b", "it's"}, 10*time.Second)
	if r.Code != 0 || strings.TrimSpace(r.Stdout) != "ok|a b|it's|" {
		t.Fatalf("code %d stdout %q: the words reach lmice-go whole", r.Code, r.Stdout)
	}
}
