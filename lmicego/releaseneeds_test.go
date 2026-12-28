package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fluttAIrbar's component names the tray libraries its release links, per
// package manager, and they reach the recipe.
func TestAComponentsNeedsReachItsRecipe(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "components", "fluttairbar.toml"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := componentTools(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	var found *toolRecipe
	for i := range c.tools {
		if c.tools[i].Name == "fluttairbar" {
			found = &c.tools[i]
		}
	}
	if found == nil {
		t.Fatal("no fluttairbar recipe")
	}
	if got := strings.Join(found.Needs["pacman"], " "); got != "libayatana-appindicator libayatana-indicator ayatana-ido" {
		t.Fatalf("pacman: %q", got)
	}
	if len(found.Needs["apt"]) != 3 {
		t.Fatalf("apt: %v", found.Needs["apt"])
	}
	if err := checkNeeds(*found); err != nil {
		t.Fatal(err)
	}
}

func TestNeedsRefuseAnUnknownManagerOrName(t *testing.T) {
	for _, needs := range []map[string][]string{
		{"brew": {"x"}},
		{"pacman": {"a;b"}},
		{"apt": {"-y"}},
		{"pacman": {""}},
		{"apt": {"A$(x)"}},
	} {
		if err := checkNeeds(toolRecipe{Name: "demo", Needs: needs}); err == nil {
			t.Errorf("%v was accepted", needs)
		}
	}
}

// A release install adds the system packages its recipe needs that are
// missing (named), refuses without passwordless sudo and refuses a library
// ldd still misses; a refusal links nothing. Fakes of pacman, sudo, ldd
// and uname stand first on PATH: nothing of this machine is changed.
func TestReleaseInstallAddsItsSystemPackagesOrSaysWhichAreMissing(t *testing.T) {
	needsPOSIXShell(t)
	root := t.TempDir()
	fakes := filepath.Join(root, "fakes")
	staging := filepath.Join(root, "staging/bin")
	for _, dir := range []string{fakes, staging} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(staging, "demo"), []byte("#!/bin/sh\necho new\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	installed := filepath.Join(root, "installed")
	calls := filepath.Join(root, "sudo-calls")
	noSudo := filepath.Join(root, "no-sudo")
	lost := filepath.Join(root, "lost-library")
	fake := func(name, body string) {
		if err := os.WriteFile(filepath.Join(fakes, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fake("uname", `[ "$1" = -s ] && echo Linux || echo x86_64`)
	fake("pacman", `[ "$1" = -Q ] && grep -qxF "$2" '`+installed+`'`)
	fake("sudo", `[ -e '`+noSudo+`' ] && exit 1
[ "$1" = -n ] && shift
[ "$1" = true ] && exit 0
echo "$*" >> '`+calls+`'
shift 4
for p in "$@"; do echo "$p" >> '`+installed+`'; done`)
	fake("ldd", `[ -e '`+lost+`' ] && echo "	libayatana-ido3-0.4.so.0 => not found"; echo "	libc.so.6 => /usr/lib/libc.so.6"`)
	if err := os.WriteFile(installed, []byte("libayatana-appindicator\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "demo.tgz")
	if out, err := exec.Command("tar", "-czf", archive, "-C", filepath.Join(root, "staging"), ".").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	data, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	sumOut, err := exec.Command("sh", "-c", `(sha256sum "$0" 2>/dev/null || shasum -a 256 "$0") | cut -d' ' -f1`, archive).Output()
	if err != nil {
		t.Fatal(err)
	}
	recipe := toolRecipe{Name: "demo", Binary: "~/.local/bin/demo", Repo: "~/x", Needs: map[string][]string{
		"pacman": {"libayatana-appindicator", "libayatana-indicator", "ayatana-ido"},
		"apt":    {"libayatana-appindicator3-1"},
	}}
	script := unpackScript(recipe, "2026.12.07-abc1234", strings.TrimSpace(string(sumOut)))
	install := func(home string) (bool, string) {
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = append(os.Environ(), "HOME="+home, "PATH="+fakes+":"+os.Getenv("PATH"))
		cmd.Stdin = bytes.NewReader(data)
		out, err := cmd.Output()
		return err == nil, string(out)
	}
	linked := func(home string) bool {
		_, err := os.Lstat(filepath.Join(home, ".local/bin/demo"))
		return err == nil
	}

	// No passwordless sudo: refused, the missing packages named.
	if err := os.WriteFile(noSudo, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "home-a")
	ok, out := install(home)
	if ok || !strings.Contains(out, "error=demo needs the system package(s) libayatana-indicator ayatana-ido") || !strings.Contains(out, "sudo pacman -S --needed --noconfirm libayatana-indicator ayatana-ido") {
		t.Fatalf("%v %s", ok, out)
	}
	if linked(home) {
		t.Fatal("linked after a refusal")
	}
	os.Remove(noSudo)

	// Added and named; the second install finds them and adds none.
	home = filepath.Join(root, "home-c")
	ok, out = install(home)
	if !ok || !strings.Contains(out, "packages=libayatana-indicator ayatana-ido") || !strings.Contains(out, "installed=2026.12.07-abc1234") {
		t.Fatalf("%v %s", ok, out)
	}
	if !linked(home) {
		t.Fatal("not linked")
	}
	ok, out = install(home)
	if !ok || strings.Contains(out, "packages=") {
		t.Fatalf("%v %s", ok, out)
	}
	// A library ldd still misses: refused by name, nothing linked.
	if err := os.WriteFile(lost, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	home = filepath.Join(root, "home-b")
	ok, out = install(home)
	if ok || !strings.Contains(out, "error=demo's release needs the system libraries libayatana-ido3-0.4.so.0") || !strings.Contains(out, "not linked") {
		t.Fatalf("%v %s", ok, out)
	}
	if linked(home) {
		t.Fatal("linked after a refusal")
	}
	os.Remove(lost)

	sudo, _ := os.ReadFile(calls)
	if got := strings.TrimSpace(string(sudo)); got != "pacman -S --needed --noconfirm libayatana-indicator ayatana-ido" {
		t.Fatalf("sudo calls: %q", got)
	}
}
