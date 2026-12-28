package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The push check on a Windows PC fails closed: with no program
// that answers it anywhere, or no integration that answers it at all, the
// push is refused and the refusal is in the change log.
func TestAWindowsPCRefusesAPushItCannotCheck(t *testing.T) {
	b := newAgentsBox(t)
	oldIn, oldBeside := guardStdin, besideLmice
	t.Cleanup(func() { guardStdin, besideLmice = oldIn, oldBeside })
	besideLmice = func() string { return t.TempDir() }
	t.Setenv("PATH", t.TempDir())
	push := func() error {
		guardStdin = strings.NewReader("refs/heads/main abc refs/heads/main def\n")
		return run([]string{"guard", "push", "origin", "https://example.org/r.git"}, &strings.Builder{})
	}
	if err := push(); err == nil || !strings.Contains(err.Error(), "could not run, so this push is refused") || !strings.Contains(err.Error(), "checker is not installed here") {
		t.Fatalf("no checker: %v", err)
	}
	t.Setenv("LMICE_COMPONENTS", t.TempDir())
	if err := push(); err == nil || !strings.Contains(err.Error(), "is refused") {
		t.Fatalf("no integration: %v", err)
	}
	log, _ := os.ReadFile(filepath.Join(b.home, "audit.jsonl"))
	if strings.Count(string(log), "guard.refused") != 2 {
		t.Errorf("the change log: %s", log)
	}
}

// Every component file's [bridge.windows_setting] is one agents setup
// writes: all three keys, a plain key, a file of the fleet folder.
func TestTheComponentsWindowsSettingsAreWhole(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("..", "components", "*.toml"))
	if len(files) == 0 {
		t.Fatal("no component files")
	}
	found := 0
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), "[bridge.windows_setting]") {
			continue
		}
		found++
		ws := componentIn(string(raw)).WindowsSetting
		if ws.File == "" || !settingKey.MatchString(ws.Key) || ws.FleetFile == "" || strings.Contains(ws.FleetFile, "..") || filepath.IsAbs(ws.FleetFile) || !windowsVar.MatchString(ws.File) {
			t.Errorf("%s: %+v", f, ws)
		}
	}
	if found == 0 {
		t.Error("no component declares a Windows setting; the push check's needs one")
	}
}

// The integration's program is found on PATH, beside the lmice running now
// (where a Windows PC's install puts it), or in ~/.local/bin.
func TestTheIntegrationIsFoundBesideLmice(t *testing.T) {
	home, beside := t.TempDir(), t.TempDir()
	setTestHome(t, home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("PATH", t.TempDir())
	old := besideLmice
	t.Cleanup(func() { besideLmice = old })
	besideLmice = func() string { return beside }
	name := "checker"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if _, err := integrationProgram("checker"); err == nil {
		t.Fatal("found where there is none")
	}
	_ = os.MkdirAll(filepath.Join(home, ".local", "bin"), 0o755)
	_ = os.WriteFile(filepath.Join(home, ".local", "bin", name), []byte("#!/bin/sh\n"), 0o755)
	if p, err := integrationProgram("checker"); err != nil || p != filepath.Join(home, ".local", "bin", name) {
		t.Fatalf("~/.local/bin: %q %v", p, err)
	}
	_ = os.WriteFile(filepath.Join(beside, name), []byte("#!/bin/sh\n"), 0o755)
	if p, err := integrationProgram("checker"); err != nil || p != filepath.Join(beside, name) {
		t.Fatalf("beside lmice: %q %v", p, err)
	}
}

// The push check's own setting on a Windows PC ([bridge.windows_setting]):
// planned missing until the fleet folder's checkout brings its rules file,
// written at the top of the integration's settings file once it does (the
// same run, after the clone), then left alone; a value set by hand is kept.
func TestAgentsSetupPointsThePushCheckAtTheFleetsRules(t *testing.T) {
	b := newAgentsBox(t)
	comps := os.Getenv("LMICE_COMPONENTS")
	_ = os.WriteFile(filepath.Join(comps, "checker.toml"), []byte("id = \"test.checker\"\n[bridge]\ncommand = \"checker\"\ninstall_windows = \"get checker.exe on {device}\"\n[bridge.windows_setting]\nfile = \"%APPDATA%/checker/config/local.toml\"\nkey = \"rules_file\"\nfleet_file = \"repos.toml\"\n[bridge.capabilities]\n\"git.rules.check\" = [\"rules\", \"check\"]\n"), 0o644)
	clone := agentsGitRun
	agentsGitRun = func(args ...string) error {
		err := clone(args...)
		if args[0] == "clone" && filepath.Base(args[len(args)-1]) == "fleetrepo" {
			_ = os.WriteFile(filepath.Join(args[len(args)-1], "repos.toml"), []byte("# rules\n"), 0o644)
		}
		return err
	}
	settings := filepath.Join(b.appData, "checker", "config", "local.toml")
	rules := filepath.Join(b.home, "Documents", "github", "fleetrepo", "repos.toml")
	step := func(p AgentsSetup) AgentsStep {
		for _, s := range p.Steps {
			if s.Kind == "setting" {
				return s
			}
		}
		t.Fatalf("no setting step: %+v", p.Steps)
		return AgentsStep{}
	}

	plan, _ := b.setup(t, "-n")
	if s := step(plan); s.Status != "missing" || s.Path != settings || !strings.Contains(s.Why, "the fleet folder's own checkout brings it") {
		t.Fatalf("before the checkout: %+v", s)
	}
	plan, err := b.setup(t, "-y")
	if s := step(plan); err != nil || s.Status != "added" {
		t.Fatalf("after the checkout: %+v %v", s, err)
	}
	raw, _ := os.ReadFile(settings)
	if string(raw) != "rules_file = '"+rules+"'\n" {
		t.Fatalf("the settings file: %q", raw)
	}
	plan, _ = b.setup(t, "-n")
	if s := step(plan); s.Status != "ok" {
		t.Fatalf("again: %+v", s)
	}

	// A settings file without the key: the line on top, the file kept.
	_ = os.WriteFile(settings, []byte("[workspace]\nroot = \"x\"\n"), 0o600)
	plan, _ = b.setup(t, "-y")
	raw, _ = os.ReadFile(settings)
	if s := step(plan); s.Status != "changed" || string(raw) != "rules_file = '"+rules+"'\n[workspace]\nroot = \"x\"\n" {
		t.Fatalf("a file of its own: %+v %q", s, raw)
	}
	if baks, _ := filepath.Glob(settings + ".bak-*"); len(baks) != 1 {
		t.Errorf("the file before was not kept: %v", baks)
	}
	// One set by hand is kept.
	_ = os.WriteFile(settings, []byte("rules_file = 'D:\\rules.toml'\n"), 0o600)
	plan, _ = b.setup(t, "-y")
	raw, _ = os.ReadFile(settings)
	if s := step(plan); s.Status != "ok" || string(raw) != "rules_file = 'D:\\rules.toml'\n" {
		t.Fatalf("set by hand: %+v %q", s, raw)
	}
}
