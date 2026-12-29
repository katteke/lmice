package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fileops"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUpkeepPlansTheRebuildAndTheCleanAndAsksOnce(t *testing.T) {
	dir := lmiceCheckoutAt(t)
	version, _, err := checkoutVersion(dir)
	if err != nil {
		t.Fatal(err)
	}
	// One commit later, so the installed lmice.exe is outdated.
	writeAt(t, filepath.Join(dir, "components", "b.toml"), "x")
	for _, args := range [][]string{{"add", "."}, {"-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "next"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	home := t.TempDir()
	local := filepath.Join(home, "AppData", "Local")
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	t.Setenv("LOCALAPPDATA", local)
	t.Setenv("LINUXMICE_HOLDS", filepath.Join(t.TempDir(), "holds.json"))
	writeAt(t, filepath.Join(home, ".lmice", "lmice.exe"), "installed")
	writeAt(t, lmiceSourceRecord(home), dir+"\n")
	old := time.Now().Add(-30 * 24 * time.Hour)
	cache := filepath.Join(local, "go-build", "aa")
	writeAt(t, cache, "x")
	_ = os.Chtimes(cache, old, old)
	_ = os.Chtimes(filepath.Join(local, "go-build"), old, old)

	wasSays, wasRun, wasPack, wasNative, wasMic := installedSays, attentionRun, packagedHere, platform.NativeWindows, micCamNow
	t.Cleanup(func() {
		installedSays, attentionRun, packagedHere, platform.NativeWindows, micCamNow = wasSays, wasRun, wasPack, wasNative, wasMic
	})
	installedSays = func(string) string { return "lmice " + version }
	attentionRun = func([]string) ([]byte, error) {
		return []byte(`{"status":"ok","detail":"nothing needs attention"}`), nil
	}
	packagedHere = func() string { return "" }
	micCamNow = func(time.Time) string { return "" }
	platform.NativeWindows = true

	var out bytes.Buffer
	err = runUpkeepWindows(cli.Options{}, &out)
	if !errors.Is(err, cli.ErrNeedsApproval) {
		t.Fatalf("without -y: %v\n%s", err, out.String())
	}
	text := out.String()
	for _, want := range []string{"health: ok: nothing needs attention", "lmice: 1 commit(s) newer in " + dir, "clean: 1 folder(s)"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if !fileops.IsDir(filepath.Join(local, "go-build")) {
		t.Error("something was removed without approval")
	}
	// In a call, the changes wait.
	micCamNow = func(time.Time) string { return "the microphone (Teams)" }
	unattendedWas := unattended
	t.Cleanup(func() { unattended = unattendedWas })
	unattended = func() bool { return true }
	out.Reset()
	if err := runUpkeepWindows(cli.Options{Yes: true}, &out); err != nil || !strings.Contains(out.String(), "held: the microphone (Teams) is in use") {
		t.Errorf("in a call: %v\n%s", err, out.String())
	}
	if !fileops.IsDir(filepath.Join(local, "go-build")) {
		t.Error("removed during a call")
	}
}

// Upkeep cleans only upkeepKinds (build output and caches), never silently
// removing merged agent worktrees that it neither planned nor asked about.
func TestUpkeepWindowsLeavesAgentWorktreesAlone(t *testing.T) {
	home := t.TempDir()
	local := filepath.Join(home, "AppData", "Local")
	setTestHome(t, home)
	t.Setenv("LOCALAPPDATA", local)
	t.Setenv("LINUXMICE_HOLDS", filepath.Join(t.TempDir(), "holds.json"))
	this := platform.DeviceName("")
	writeAt(t, filepath.Join(home, ".config", "linuxmice", "fleet", "pc.toml"),
		"[fleet]\nname = \"pc\"\n\n[[device]]\nname = \""+this+"\"\nos = \"windows\"\ncheckouts = [\"~/dev/app\"]\n")
	// A merged, old linked worktree in ~/dev/app.
	repo := filepath.Join(home, "dev", "app")
	writeAt(t, filepath.Join(repo, "a.txt"), "hello\n")
	runGit := func(dir string, args ...string) {
		t.Helper()
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit(repo, "init", "-q", "-b", "main")
	runGit(repo, "add", ".")
	runGit(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "init")
	wt := filepath.Join(repo, ".claude", "worktrees", "done")
	runGit(repo, "worktree", "add", "-q", "-b", "done-branch", wt)
	old := time.Now().Add(-30 * 24 * time.Hour)
	_ = os.Chtimes(filepath.Join(wt, "a.txt"), old, old)
	_ = os.Chtimes(wt, old, old)
	// Also an old cache folder so upkeep executes removeWindows.
	cache := filepath.Join(local, "go-build", "aa")
	writeAt(t, cache, "x")
	_ = os.Chtimes(cache, old, old)
	_ = os.Chtimes(filepath.Join(local, "go-build"), old, old)

	wasRun, wasPack, wasNative, wasMic := attentionRun, packagedHere, platform.NativeWindows, micCamNow
	t.Cleanup(func() {
		attentionRun, packagedHere, platform.NativeWindows, micCamNow = wasRun, wasPack, wasNative, wasMic
	})
	attentionRun = func([]string) ([]byte, error) {
		return []byte(`{"status":"ok","detail":"nothing needs attention"}`), nil
	}
	packagedHere = func() string { return "" }
	micCamNow = func(time.Time) string { return "" }
	platform.NativeWindows = true

	var out bytes.Buffer
	if err := runUpkeepWindows(cli.Options{Yes: true}, &out); err != nil {
		t.Fatalf("upkeep: %v\n%s", err, out.String())
	}
	if fileops.IsDir(filepath.Join(local, "go-build")) {
		t.Error("old cache was not cleaned")
	}
	if !fileops.IsDir(wt) {
		t.Errorf("upkeep silently deleted agent worktree %s:\n%s", wt, out.String())
	}
}

// Regression test: `lmice upkeep --format json` (the read-only GUI view) must
// return exit 0 with the planned UpkeepReport JSON instead of exit 3.
func TestUpkeepWindowsJSONPlanReturnsExitZero(t *testing.T) {
	dir := lmiceCheckoutAt(t)
	version, _, err := checkoutVersion(dir)
	if err != nil {
		t.Fatal(err)
	}
	writeAt(t, filepath.Join(dir, "components", "b.toml"), "x")
	for _, args := range [][]string{{"add", "."}, {"-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "next"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	home := t.TempDir()
	local := filepath.Join(home, "AppData", "Local")
	setTestHome(t, home)
	t.Setenv("LOCALAPPDATA", local)
	t.Setenv("LINUXMICE_HOLDS", filepath.Join(t.TempDir(), "holds.json"))
	writeAt(t, filepath.Join(home, ".lmice", "lmice.exe"), "installed")
	writeAt(t, lmiceSourceRecord(home), dir+"\n")
	old := time.Now().Add(-30 * 24 * time.Hour)
	cache := filepath.Join(local, "go-build", "aa")
	writeAt(t, cache, "x")
	_ = os.Chtimes(cache, old, old)
	_ = os.Chtimes(filepath.Join(local, "go-build"), old, old)

	wasSays, wasRun, wasPack, wasNative, wasMic := installedSays, attentionRun, packagedHere, platform.NativeWindows, micCamNow
	t.Cleanup(func() {
		installedSays, attentionRun, packagedHere, platform.NativeWindows, micCamNow = wasSays, wasRun, wasPack, wasNative, wasMic
	})
	installedSays = func(string) string { return "lmice " + version }
	attentionRun = func([]string) ([]byte, error) {
		return []byte(`{"status":"ok","detail":"nothing needs attention"}`), nil
	}
	packagedHere = func() string { return "" }
	micCamNow = func(time.Time) string { return "" }
	platform.NativeWindows = true

	var out bytes.Buffer
	if err := runUpkeepWindows(cli.Options{JSON: true}, &out); err != nil {
		t.Fatalf("JSON plan should exit 0, got %v\n%s", err, out.String())
	}
	var report UpkeepReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, out.String())
	}
	if report.SchemaVersion != upkeepSchema || report.Executed || len(report.Devices) != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
	d := report.Devices[0]
	if !d.Reachable || d.Health.Status != "ok" || len(d.Updates) != 1 || d.Updates[0] != "lmice" || d.ReclaimableFolders != 1 {
		t.Fatalf("unexpected device plan: %+v", d)
	}
	if !fileops.IsDir(filepath.Join(local, "go-build")) {
		t.Error("read-only JSON plan removed files")
	}
}
