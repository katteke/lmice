package main

import (
	"bytes"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/config"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/vault"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// [setup]: setup.toml alone and lmice.toml alone; with lmice.toml, lmice
// setup save writes its [setup] alone (the old file is not written beside
// it), and the OneDrive copy holds setup.toml for a fresh PC and lmice.toml.
func TestSettingsSetup(t *testing.T) {
	s := WindowsSetup{Device: "pc1", Saved: "2026-11-27 17:51", System: "windows", Packages: []string{"Git.Git"}, Files: []string{".gitconfig"}, Repos: map[string]string{"~/dev/app": "https://example.invalid/app.git"}}
	own := setupText(s)
	carried := "[setup]\n" + strings.Replace(own, "[repos]", "[setup.repos]", 1)
	settingsBothWays(t, ".config/linuxmice/setup.toml", own, carried, func(home string) any {
		raw, _ := config.PartText(home, "setup", setupPath(home))
		got, _ := parseSetupText(string(raw))
		return fmt.Sprintf("%+v", got)
	})

	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", "")
	onedrive := t.TempDir()
	t.Setenv("OneDriveCommercial", onedrive)
	was := wingetPackages
	t.Cleanup(func() { wingetPackages = was })
	wingetPackages = func() ([]string, error) { return []string{"Git.Git", "GoLang.Go"}, nil }
	testWrite(t, lmiceTomlOf(home), "# mine\n[skills]\ncollections = [] # none\n\n"+carried)
	var out bytes.Buffer
	// The kept post-quantum answer reads the copy's vaults: a save drops it.
	writeAt(t, kexDailyPath(), "{}")
	if err := setupSave(cli.Options{Yes: true}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Saved [setup] in "+lmiceTomlOf(home)) {
		t.Fatalf("%s", out.String())
	}
	if vault.Exists(kexDailyPath()) {
		t.Error("the kept kex answer stayed after the save")
	}
	raw, _ := config.PartText(home, "setup", setupPath(home))
	got, _ := parseSetupText(string(raw))
	if strings.Join(got.Packages, ",") != "Git.Git,GoLang.Go" {
		t.Fatalf("%+v", got)
	}
	if _, err := os.Stat(setupPath(home)); err == nil {
		t.Fatal("setup.toml was written beside lmice.toml")
	}
	copyDir := setupCopyDir(platform.DeviceName(""))
	if copyDir == "" || readFile(t, filepath.Join(copyDir, "setup.toml")) == "" || !strings.Contains(readFile(t, filepath.Join(copyDir, "lmice.toml")), "collections = [] # none") {
		t.Fatalf("the copy in %q lacks setup.toml or lmice.toml", copyDir)
	}
	if lm := readFile(t, lmiceTomlOf(home)); !strings.Contains(lm, "collections = [] # none") || strings.Count(lm, "[setup]") != 1 {
		t.Fatalf("%s", lm)
	}
}
