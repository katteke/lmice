package main

import (
	"bytes"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestToolsSaysHowFarTheCheckoutHasMovedOn(t *testing.T) {
	dir := lmiceCheckoutAt(t)
	version, _, err := checkoutVersion(dir)
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home) // os.UserHomeDir on Linux, where windowsToolsStatus reads it
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	writeAt(t, filepath.Join(home, ".lmice", "lmice.exe"), "installed")
	writeAt(t, filepath.Join(home, ".lmice", "products", "viewer", "2026.11.01-abc", "viewer.exe"), "p")
	writeAt(t, lmiceSourceRecord(home), dir+"\n")
	was := installedSays
	t.Cleanup(func() { installedSays = was })
	installedSays = func(string) string { return "lmice " + version }

	got := lmiceExeState(home)
	if got.State != "current" || got.InstalledFrom == nil || *got.InstalledFrom != "source" || got.Repo != dir || got.NewerCommits != 0 {
		t.Fatalf("current: %+v", got)
	}
	// Two commits later, one file changed and not committed.
	for i, name := range []string{"a.toml", "b.toml"} {
		writeAt(t, filepath.Join(dir, "components", name), "x")
		for _, args := range [][]string{{"add", "."}, {"-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "next"}} {
			if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
				t.Fatalf("commit %d: %v %s", i, err, out)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "components", "a.toml"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	got = lmiceExeState(home)
	if got.State != "outdated" || got.NewerCommits != 2 || got.UncommittedChanges != 1 || !strings.Contains(got.Detail, "2 commit(s) newer: lmice tools update -y builds them") || !strings.Contains(got.Detail, "1 file(s) changed and not committed") {
		t.Errorf("outdated: %+v", got)
	}

	products := productStates()
	if len(products) != 1 || products[0].Name != "viewer" || !strings.HasPrefix(products[0].Detail, "2026.11.01-abc") {
		t.Errorf("products %+v", products)
	}
	var out bytes.Buffer
	if err := windowsToolsStatus(cli.Options{}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "2 tool(s), 1 outdated") || !strings.Contains(out.String(), "lmice        outdated") {
		t.Errorf("text %q", out.String())
	}
}

func TestToolsFromAReleaseSaysSo(t *testing.T) {
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	writeAt(t, filepath.Join(home, ".lmice", "lmice.exe"), "installed")
	was := installedSays
	t.Cleanup(func() { installedSays = was })
	installedSays = func(string) string { return "lmice 2026.11.26-1362075820" }
	got := lmiceExeState(home)
	if got.State != "no-source" || got.InstalledFrom == nil || *got.InstalledFrom != "release" || !strings.Contains(got.Detail, "2026.11.26-1362075820, from a release") {
		t.Errorf("%+v", got)
	}
	if got := lmiceExeState(t.TempDir()); got.InstalledFrom == nil || *got.InstalledFrom != "release" {
		t.Errorf("%+v", got)
	}
	t.Setenv("USERPROFILE", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	if got := lmiceExeState(home); got.State != "not-installed" {
		t.Errorf("nothing installed: %+v", got)
	}
}

// `lmice tools status` is the look, as `lmice tools` (the MCP's
// tools_status), not a usage error.
func TestToolsStatusIsTheLook(t *testing.T) {
	goOnlyAs(t, "windows")
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	var look, status bytes.Buffer
	if err := runTools(cli.Options{}, &look); err != nil {
		t.Fatal(err)
	}
	if err := runTools(cli.Options{Rest: []string{"status"}}, &status); err != nil {
		t.Fatalf("tools status: %v", err)
	}
	if look.String() != status.String() {
		t.Errorf("tools status %q, tools %q", status.String(), look.String())
	}
}

func TestToolsListsSiblingLmiceAppAndBuildLocalSiteRebuildsIt(t *testing.T) {
	dir := lmiceCheckoutAt(t)
	writeAt(t, filepath.Join(dir, "micedale", "go.mod"), "module example.invalid/lmice/micedale\n\ngo 1.24.0\n")
	writeAt(t, filepath.Join(dir, "micedale", "app", "go.mod"), "module example.invalid/lmice/micedale/app\n\ngo 1.24.0\n")
	version, committed, err := checkoutVersion(dir)
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	writeAt(t, filepath.Join(home, ".lmice", "lmice.exe"), "installed")
	writeAt(t, filepath.Join(home, ".lmice", lmiceAppName), "installed-app")
	writeAt(t, lmiceSourceRecord(home), dir+"\n")

	wasSays, wasGoRun := installedSays, goRun
	t.Cleanup(func() { installedSays, goRun = wasSays, wasGoRun })
	installedSays = func(exe string) string {
		if filepath.Base(exe) == lmiceAppName {
			return "lmice-app " + version
		}
		return "lmice " + version
	}
	var out bytes.Buffer
	if err := windowsToolsStatus(cli.Options{}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "lmice-app") {
		t.Fatalf("lmice tools output missing sibling lmice-app:\n%s", out.String())
	}

	builtApp := false
	goRun = func(runDir string, env []string, args ...string) error {
		for i, a := range args {
			if a == "-o" && i+1 < len(args) {
				writeAt(t, args[i+1], "bin")
				if filepath.Base(args[i+1]) == lmiceAppName {
					builtApp = true
				}
			}
		}
		return nil
	}
	if _, err := buildLocalSite(dir, version, committed, t.TempDir()); err != nil {
		t.Fatalf("buildLocalSite: %v", err)
	}
	if !builtApp {
		t.Fatal("buildLocalSite did not rebuild sibling lmice-app.exe when present")
	}
}
