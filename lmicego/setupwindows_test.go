package main

import (
	"bytes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetupFileReadsBackAsWritten(t *testing.T) {
	s := WindowsSetup{Device: "pc1", Saved: "2026-11-27 17:51", System: "windows", Packages: []string{"Git.Git", "GoLang.Go"}, Files: []string{".gitconfig", "AppData/Roaming/uv/uv.toml"}, Repos: map[string]string{"~/dev/github/linuxmice": "https://github.com/owner/linuxmice.git", "~/x": `C:\path "q"`}}
	got, err := parseSetupText(setupText(s))
	if err != nil {
		t.Fatal(err)
	}
	if got.Device != "pc1" || got.System != "windows" || strings.Join(got.Packages, ",") != "Git.Git,GoLang.Go" || strings.Join(got.Files, ",") != ".gitconfig,AppData/Roaming/uv/uv.toml" || len(got.Repos) != 2 || got.Repos["~/x"] != `C:\path "q"` {
		t.Errorf("%+v", got)
	}
}

func TestSetupKeepsNoSecret(t *testing.T) {
	home := t.TempDir()
	writeAt(t, filepath.Join(home, ".npmrc"), "ignore-scripts=true\n")
	writeAt(t, filepath.Join(home, ".config", "npm", "x"), "//registry.npmjs.org/:_authToken=abc\n")
	writeAt(t, filepath.Join(home, ".gitconfig"), "[user]\n\tname = a\n[credential]\n\thelper = manager\n")
	writeAt(t, filepath.Join(home, ".wslconfig"), "[wsl2]\nmemory=4GB\n")
	if !keepFile(home, ".npmrc") || !keepFile(home, ".wslconfig") {
		t.Error("a plain setting file is left out")
	}
	if keepFile(home, ".config/npm/x") {
		t.Error("a file with a token is kept")
	}
	if keepFile(home, ".ssh/config") || keepFile(home, ".config/vault/x") {
		t.Error("a file named as a secret is kept")
	}
	if !keepFile(home, ".gitconfig") {
		t.Error("git's credential helper's name is not a secret")
	}
	for url, login := range map[string]bool{"https://github.com/o/r.git": false, "git@github.com:o/r.git": false, "https://u:tok@github.com/o/r.git": true, "ssh://git@host/r": true} {
		if urlHasLogin(url) != login {
			t.Errorf("urlHasLogin(%s) = %v", url, !login)
		}
	}
}

func TestSetupCopyIsOneLeanCurrentSet(t *testing.T) {
	home, dir := t.TempDir(), filepath.Join(t.TempDir(), "lmice", "pc1")
	writeAt(t, filepath.Join(home, ".gitconfig"), "[user]\n")
	writeAt(t, filepath.Join(dir, "files", ".old"), "from an earlier save")
	s := WindowsSetup{Files: []string{".gitconfig"}}
	size, err := writeSetupCopy(home, dir, s, "device = \"pc1\"\n")
	if err != nil || size == 0 {
		t.Fatal(err, size)
	}
	if !fileThere(filepath.Join(dir, "setup.toml")) || !fileThere(filepath.Join(dir, "files", ".gitconfig")) {
		t.Error("the copy lacks a file")
	}
	if fileThere(filepath.Join(dir, "files", ".old")) {
		t.Error("a file save no longer keeps stays in the copy")
	}
	writeAt(t, filepath.Join(home, ".big"), strings.Repeat("x", setupCopyLimit+1))
	if _, err := writeSetupCopy(home, dir, WindowsSetup{Files: []string{".big"}}, ""); err == nil || !strings.Contains(err.Error(), "would pass") {
		t.Errorf("a copy past the limit: %v", err)
	}
}

func TestSetupSaysWhatThisPCLacks(t *testing.T) {
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	t.Setenv("OneDriveCommercial", "")
	was, wasNative := wingetPackages, platform.NativeWindows
	t.Cleanup(func() { wingetPackages, platform.NativeWindows = was, wasNative })
	platform.NativeWindows = true
	wingetPackages = func() ([]string, error) { return []string{"Git.Git"}, nil }
	writeAt(t, filepath.Join(home, ".gitconfig"), "[user]\n")
	writeAt(t, setupPath(home), setupText(WindowsSetup{Device: "pc1", Saved: "2026-11-27 17:51", System: "windows", Packages: []string{"Git.Git", "GoLang.Go"}, Files: []string{".gitconfig", ".wslconfig"}, Repos: map[string]string{"~/dev/app": "https://example.invalid/app.git"}}))
	var out bytes.Buffer
	if err := runSetupWindows(cli.Options{}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"lacks 1 program(s), 1 file(s), 1 checkout(s)", "program  GoLang.Go", "file     ~/.wslconfig", "checkout ~/dev/app", "copy: none"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
	if err := runSetupWindows(cli.Options{Rest: []string{"apply"}}, &out); err == nil {
		t.Error("apply without -y went ahead")
	}
	_ = os.Remove(setupPath(home))
	if err := runSetupWindows(cli.Options{}, &out); err == nil || !strings.Contains(err.Error(), "lmice setup save -y writes one") {
		t.Errorf("no setup file: %v", err)
	}
}
