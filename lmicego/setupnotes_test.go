package main

import (
	"encoding/json"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// notesFolder is a fleet folder of a test's own: a git repository with
// an identity of its own and one note, committed at when.
func notesFolder(t *testing.T, home string, when time.Time) string {
	t.Helper()
	folder := setupFleetFolder(home)
	writeAt(t, filepath.Join(folder, "agents", "OPEN.md"), "# Open\n")
	gitIn(t, folder, "init", "-q", "-b", "main")
	gitIn(t, folder, "config", "user.name", "notes")
	gitIn(t, folder, "config", "user.email", "notes@example.invalid")
	gitIn(t, folder, "add", "-A")
	t.Setenv("GIT_COMMITTER_DATE", when.Format(time.RFC3339))
	t.Setenv("GIT_AUTHOR_DATE", when.Format(time.RFC3339))
	gitIn(t, folder, "commit", "-q", "-m", "start")
	t.Setenv("GIT_COMMITTER_DATE", "")
	t.Setenv("GIT_AUTHOR_DATE", "")
	return folder
}

func TestSetupSaveCommitsTheFleetNotesAndNoSecret(t *testing.T) {
	home, now := t.TempDir(), time.Now()
	t.Setenv("OneDriveCommercial", "")
	folder := notesFolder(t, home, now.Add(-72*time.Hour))
	writeAt(t, filepath.Join(folder, "agents", "OPEN.md"), "# Open\n- a plan\n")
	writeAt(t, filepath.Join(folder, "research", "plan.md"), "the password stays in his head\n")
	writeAt(t, filepath.Join(folder, "deploy"), "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n")
	writeAt(t, filepath.Join(folder, "token.txt"), "plain words\n")
	writeAt(t, filepath.Join(folder, "agents", "OPEN.md.bak-2026-12-01"), "# Open\n")
	writeAt(t, filepath.Join(folder, "picture"), "a\x00b")

	n, err := readFleetNotes(folder)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(n.Carried, ",") != "agents/OPEN.md,research/plan.md" {
		t.Errorf("carried %v", n.Carried)
	}
	if strings.Join(n.LeftOut, ",") != "agents/OPEN.md.bak-2026-12-01,deploy,picture,token.txt" {
		t.Errorf("left out %v", n.LeftOut)
	}
	// Three days without a commit: an item, with the fix.
	items, _, _ := setupCopyItemsOf(setupCopyNow(home, "pc1", now))
	if len(items) != 1 || items[0].ID != "setup:pc1:notes-uncommitted" || items[0].Severity != "warn" || !strings.Contains(items[0].Title, "nothing committed for 3 days") || items[0].Fix != setupCopyFix {
		t.Fatalf("%+v", items)
	}

	if err := commitFleetNotes(n, time.Date(2026, 12, 7, 12, 0, 0, 0, time.Local)); err != nil {
		t.Fatal(err)
	}
	if got := gitIn(t, folder, "log", "-1", "--format=%s %an"); got != "notes: saved by lmice setup save 2026-12-07 notes" {
		t.Errorf("commit %q", got)
	}
	if got := gitIn(t, folder, "show", "--name-only", "--format=", "HEAD"); got != "agents/OPEN.md\nresearch/plan.md" {
		t.Errorf("committed %q", got)
	}
	if n, _ := readFleetNotes(folder); len(n.Carried) != 0 || len(n.LeftOut) != 4 {
		t.Errorf("after the commit: %+v", n)
	}
	if items, _, _ := setupCopyItemsOf(setupCopyNow(home, "pc1", now)); len(items) != 0 {
		t.Errorf("committed, still %+v", items)
	}
}

// lmice setup save -y: the notes committed, then in the copy's bundle.
func TestSetupSavePutsTheNotesInTheBundle(t *testing.T) {
	home, od := t.TempDir(), t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	t.Setenv("OneDriveCommercial", od)
	was, wasNative := wingetPackages, platform.NativeWindows
	t.Cleanup(func() { wingetPackages, platform.NativeWindows = was, wasNative })
	platform.NativeWindows = true
	wingetPackages = func() ([]string, error) { return []string{"Git.Git"}, nil }
	folder := notesFolder(t, home, time.Now().Add(-72*time.Hour))
	writeAt(t, filepath.Join(folder, "agents", "OPEN.md"), "# Open\n- decided today\n")
	var out strings.Builder
	if err := runSetupWindows(cli.Options{Rest: []string{"save"}, Yes: true}, &out); err != nil {
		t.Fatal(err, out.String())
	}
	if !strings.Contains(out.String(), "Committed 1 note(s)") {
		t.Errorf("%s", out.String())
	}
	bundle := filepath.Join(setupCopyDir(platform.DeviceName("")), "fleet.bundle")
	clone := filepath.Join(t.TempDir(), "back")
	gitIn(t, filepath.Dir(clone), "clone", "-q", bundle, clone)
	if raw, err := os.ReadFile(filepath.Join(clone, "agents", "OPEN.md")); err != nil || !strings.Contains(string(raw), "decided today") {
		t.Errorf("the bundle lacks the note: %v %q", err, raw)
	}
}

func TestSetupNotesCleanFolderAndNoIdentity(t *testing.T) {
	home, now := t.TempDir(), time.Now()
	t.Setenv("OneDriveCommercial", "")
	folder := notesFolder(t, home, now.Add(-240*time.Hour))
	// Clean, however old the last commit: nothing to carry, no item.
	if n, err := readFleetNotes(folder); err != nil || len(n.Carried)+len(n.LeftOut) != 0 || commitFleetNotes(n, now) != nil {
		t.Fatalf("%v %+v", err, n)
	}
	if items, _, _ := setupCopyItemsOf(setupCopyNow(home, "pc1", now)); len(items) != 0 {
		t.Errorf("a clean folder: %+v", items)
	}
	// A folder without an identity of its own is not committed.
	gitIn(t, folder, "config", "--unset", "user.email")
	writeAt(t, filepath.Join(folder, "agents", "OPEN.md"), "changed\n")
	n, _ := readFleetNotes(folder)
	if err := commitFleetNotes(n, now); err == nil || !strings.Contains(err.Error(), "no git identity of its own") {
		t.Errorf("no identity: %v", err)
	}
	items, _, _ := setupCopyItemsOf(setupCopyNow(home, "pc1", now))
	if len(items) != 1 || !strings.Contains(items[0].Fix, "config user.name") {
		t.Errorf("no identity: %+v", items)
	}
	// No fleet repository at all: no item, and no error.
	if r := setupCopyNow(t.TempDir(), "pc1", now); !strings.Contains(r.Detail, "not a git repository") {
		t.Errorf("%+v", r)
	}
}

func TestSetupCopyAges(t *testing.T) {
	home, od, now := t.TempDir(), t.TempDir(), time.Now()
	t.Setenv("OneDriveCommercial", od)
	copyDir := filepath.Join(od, setupCopyFolder, "pc1")
	if items, _, _ := setupCopyItemsOf(setupCopyNow(home, "pc1", now)); len(items) != 0 {
		t.Errorf("a PC that never saved a copy: %+v", items)
	}
	if err := os.MkdirAll(copyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	r := setupCopyNow(home, "pc1", now)
	items, _, _ := setupCopyItemsOf(r)
	if len(items) != 1 || items[0].ID != "setup:pc1:copy-old" || !strings.Contains(items[0].Title, "no copy") {
		t.Fatalf("no copy yet: %+v", items)
	}
	save := func(age time.Duration) {
		s := WindowsSetup{Device: "pc1", Saved: now.Add(-age).Format("2006-01-02 15:04"), System: "windows"}
		writeAt(t, filepath.Join(copyDir, setupSaveName), setupText(s))
	}
	save(time.Hour)
	if items, _, _ := setupCopyItemsOf(setupCopyNow(home, "pc1", now)); len(items) != 0 {
		t.Errorf("a fresh copy: %+v", items)
	}
	save(72 * time.Hour)
	items, _, _ = setupCopyItemsOf(setupCopyNow(home, "pc1", now))
	if len(items) != 1 || !strings.Contains(items[0].Title, "is 3 days old") {
		t.Errorf("an old copy: %+v", items)
	}
	// With a fleet repository, an old bundle makes the copy old, a fresh
	// setup.toml beside it or not.
	notesFolder(t, home, now)
	save(time.Hour)
	bundle := filepath.Join(copyDir, "fleet.bundle")
	writeAt(t, bundle, "bundle")
	old := now.Add(-60 * time.Hour)
	if err := os.Chtimes(bundle, old, old); err != nil {
		t.Fatal(err)
	}
	r = setupCopyNow(home, "pc1", now)
	if items, _, _ := setupCopyItemsOf(r); len(items) != 1 || items[0].ID != "setup:pc1:copy-old" {
		t.Errorf("an old bundle: %+v", items)
	}
	// Attention reads lmice setup copy's JSON.
	raw, _ := json.Marshal(r)
	if items, _, err := setupCopyItems(raw); err != nil || len(items) != 1 {
		t.Errorf("%v %+v", err, items)
	}
}
