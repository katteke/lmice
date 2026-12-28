package main

import (
	"bytes"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// appDataPC is a PC's AppData in a temporary folder: the real Local and
// Roaming, and Packages with an app's copy.
func appDataPC(t *testing.T) appDataRoots {
	t.Helper()
	dir := t.TempDir()
	r := appDataRoots{local: filepath.Join(dir, "Local"), roaming: filepath.Join(dir, "Roaming")}
	r.packages = filepath.Join(r.local, "Packages")
	return r
}

func writeAt(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAppDataFindsWhatOnlyTheAppSees(t *testing.T) {
	r := appDataPC(t)
	cache := filepath.Join(r.packages, "Agent_abc123", "LocalCache")
	writeAt(t, filepath.Join(cache, "Roaming", "uv", "uv.toml"), "exclude-newer = \"14 days\"\n")
	writeAt(t, filepath.Join(cache, "Local", "tool", "a.txt"), "a")
	writeAt(t, filepath.Join(cache, "Local", "tool", "b.txt"), "b")
	writeAt(t, filepath.Join(r.local, "tool", "a.txt"), "a, real")
	writeAt(t, filepath.Join(cache, "Local", "shared", "c.txt"), "c")
	writeAt(t, filepath.Join(r.local, "shared", "c.txt"), "c")
	writeAt(t, filepath.Join(cache, "Roaming", "Agent", "state.json"), "{}")

	found, err := hiddenFolders(r)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]HiddenFolder{}
	for _, h := range found {
		got[h.Folder] = h
	}
	if _, ok := got[`Local\shared`]; ok {
		t.Error("a folder whose files the real AppData has too is listed")
	}
	if h := got[`Local\tool`]; h.Files != 2 || h.HiddenOnly != 1 || h.Own {
		t.Errorf("Local\\tool: %+v, want 1 of 2 files only there", h)
	}
	if h := got[`Roaming\uv`]; h.HiddenOnly != 1 || h.Copy != `lmice appdata copy Agent_abc123 Roaming\uv -y` {
		t.Errorf("Roaming\\uv: %+v", h)
	}
	if h := got[`Roaming\Agent`]; !h.Own {
		t.Errorf("the app's own folder is not marked its own: %+v", h)
	}

	var out bytes.Buffer
	if err := appDataList(cli.Options{}, &out, r); !errors.Is(err, cli.ErrFound) {
		t.Fatalf("hidden files answer %v, want exit 4", err)
	}
	text := out.String()
	if !strings.Contains(text, "2 folders hold files only a packaged app sees") || !strings.Contains(text, "Each app's own data") {
		t.Error(text)
	}
}

func TestAppDataOwnFolderIsTheAppsName(t *testing.T) {
	for _, c := range []struct {
		app, folder string
		own         bool
	}{
		{"Claude_pzs8sxrjxfjjc", "Claude", true},
		{"OpenAI.Codex_2p2nqsd0c76g0", "Codex", true},
		{"OpenAI.Codex_2p2nqsd0c76g0", "Microsoft", false},
		{"Claude_pzs8sxrjxfjjc", "uv", false},
		{"AD2F1837.11510256BE195_v10z8vjag6ke6", "HP", false},
	} {
		if got := ownFolder(c.app, c.folder); got != c.own {
			t.Errorf("ownFolder(%s, %s) = %v", c.app, c.folder, got)
		}
	}
}

func TestAppDataCopyNeverReplacesAFile(t *testing.T) {
	r := appDataPC(t)
	cache := filepath.Join(r.packages, "Agent_abc123", "LocalCache", "Local", "tool")
	writeAt(t, filepath.Join(cache, "a.txt"), "hidden a")
	writeAt(t, filepath.Join(cache, "sub", "b.txt"), "hidden b")
	writeAt(t, filepath.Join(r.local, "tool", "a.txt"), "real a")

	var out bytes.Buffer
	if err := appDataCopy(cli.Options{DryRun: true}, &out, r, "Agent_abc123", `Local\tool`); !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("-n answers %v", err)
	}
	if _, err := os.Stat(filepath.Join(r.local, "tool", "sub", "b.txt")); err == nil {
		t.Fatal("-n copied")
	}
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(t.TempDir(), "events.jsonl"))
	if err := appDataCopy(cli.Options{Yes: true}, &out, r, "Agent_abc123", `Local\tool`); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(filepath.Join(r.local, "tool", "a.txt")); string(raw) != "real a" {
		t.Errorf("the real file was replaced: %q", raw)
	}
	if raw, _ := os.ReadFile(filepath.Join(r.local, "tool", "sub", "b.txt")); string(raw) != "hidden b" {
		t.Errorf("the hidden file was not copied: %q", raw)
	}
	if _, err := os.Stat(filepath.Join(cache, "sub", "b.txt")); err != nil {
		t.Error("the app's copy was not kept")
	}
	if log, _ := os.ReadFile(os.Getenv("LINUXMICE_AUDIT_LOG")); !strings.Contains(string(log), `"appdata.copy"`) {
		t.Error("the copy is not in the change log")
	}
}

func TestAppDataCopyRefusesAPathThatClimbsOut(t *testing.T) {
	r := appDataPC(t)
	for _, c := range [][2]string{{"..", `Local\x`}, {"Agent_abc123", `Local\..`}, {"Agent_abc123", `Local\a\b`}, {"Agent_abc123", `System\x`}, {`a\b`, `Local\x`}} {
		if err := appDataCopy(cli.Options{Yes: true}, new(bytes.Buffer), r, c[0], c[1]); !errors.As(err, new(cli.UsageError)) {
			t.Errorf("%s %s answers %v, want a usage error", c[0], c[1], err)
		}
	}
}

func TestAppDataInsideAPackagedAppSaysSo(t *testing.T) {
	was, wasNative := packagedHere, platform.NativeWindows
	defer func() { packagedHere, platform.NativeWindows = was, wasNative }()
	packagedHere = func() string { return "Agent_abc123" }
	platform.NativeWindows = true
	err := runAppData(cli.Options{}, new(bytes.Buffer))
	if err == nil || !strings.Contains(err.Error(), "runs inside the packaged app Agent_abc123") || !strings.Contains(err.Error(), "a PowerShell of your own") {
		t.Fatalf("inside a packaged app: %v", err)
	}
}

func TestLmiceInstallDirsPutsTheProfileFirst(t *testing.T) {
	home, local := t.TempDir(), t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("LOCALAPPDATA", local)
	if got := lmiceInstallDirs(); len(got) != 2 || got[0] != filepath.Join(home, ".lmice") || got[1] != filepath.Join(local, "lmice") {
		t.Fatal(got)
	}
	if got := installedLmiceExe(); got != "" {
		t.Errorf("no lmice.exe anywhere gives %q", got)
	}
	writeAt(t, filepath.Join(local, "lmice", "lmice.exe"), "old")
	if got := installedLmiceExe(); got != filepath.Join(local, "lmice", "lmice.exe") {
		t.Errorf("the folder before is not found: %q", got)
	}
	writeAt(t, filepath.Join(home, ".lmice", "lmice.exe"), "new")
	if got := installedLmiceExe(); got != filepath.Join(home, ".lmice", "lmice.exe") {
		t.Errorf("the profile's is not taken first: %q", got)
	}
}

func TestCopyOnceKeepsBothAndNeverReplaces(t *testing.T) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, "old", "events.jsonl"), filepath.Join(dir, "new", "audit", "events.jsonl")
	copyOnce(from, to)
	if _, err := os.Stat(to); err == nil {
		t.Fatal("copied from nothing")
	}
	writeAt(t, from, "chain\n")
	copyOnce(from, to)
	if raw, _ := os.ReadFile(to); string(raw) != "chain\n" {
		t.Fatalf("not copied: %q", raw)
	}
	writeAt(t, from, "chain\nmore\n")
	copyOnce(from, to)
	if raw, _ := os.ReadFile(to); string(raw) != "chain\n" {
		t.Errorf("a second copy replaced the new log: %q", raw)
	}
	if _, err := os.Stat(from); err != nil {
		t.Error("the old log was not kept")
	}
}
