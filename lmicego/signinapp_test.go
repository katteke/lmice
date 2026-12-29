package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestSigninAppIconIsOnePNGInAnICO(t *testing.T) {
	ico := signinAppICO()
	if len(ico) < 26 {
		t.Fatalf("ico too short: %d", len(ico))
	}
	if ico[0] != 0 || ico[1] != 0 || ico[2] != 1 || ico[3] != 0 {
		t.Fatalf("bad ico header: %v", ico[:4])
	}
	if got := int(binary.LittleEndian.Uint32(ico[14:18])); got != len(signinAppPNG) {
		t.Fatalf("ico size=%d, want %d", got, len(signinAppPNG))
	}
	if string(ico[22:26]) != "\x89PNG" {
		t.Fatalf("ico payload is not PNG: %x", ico[22:26])
	}
}

func TestSigninAppRemoteAnswersKeepOnlyTheDetail(t *testing.T) {
	okJSON := `{"devices":[{"device":"a","ok":true,"detail":"added LinuxMice"}]}` + "\n"
	detail, err := signinAppAnswer(true, okJSON)
	if err != nil || detail != "added LinuxMice" {
		t.Fatalf("ok answer: detail=%q err=%v", detail, err)
	}
	failJSON := `{"devices":[{"device":"a","ok":false,"detail":"no distro"}]}` + "\n"
	if _, err := signinAppAnswer(false, failJSON+"oops\n"); err == nil || err.Error() != "no distro" {
		t.Fatalf("fail answer: err=%v", err)
	}
	if _, err := signinAppAnswer(false, "ssh: refused\n"); err == nil || err.Error() != "ssh: refused" {
		t.Fatalf("plain answer: err=%v", err)
	}
	text := textSigninApp(signinAppReport{
		Devices: []signinAppDevice{{Device: "sparebox", OK: false, Detail: "offline"}},
	})
	if text != "sparebox: FAILED offline" {
		t.Fatalf("text=%q", text)
	}
}

func TestSigninAppLinuxInstallAndRemoveInTempHome(t *testing.T) {
	needsPOSIXShell(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	// Avoid calling real xdg-user-dir/gio/update-desktop-database.
	t.Setenv("PATH", t.TempDir())
	if err := os.MkdirAll(filepath.Join(home, "Desktop"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Provide a stable fake ~/.local/bin/lmice.
	bin := filepath.Join(home, ".local", "bin", "lmice")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	detail, err := signinAppLinux(false, "signin --device gui --notify --window")
	if err != nil {
		t.Fatalf("install err=%v", err)
	}
	if detail != "added LinuxMice to the app menu and the desktop" {
		t.Fatalf("install detail=%q", detail)
	}
	menu := filepath.Join(home, ".local", "share", "applications", "linuxmice.desktop")
	desk := filepath.Join(home, "Desktop", "linuxmice.desktop")
	for _, p := range []string{
		menu,
		desk,
		filepath.Join(home, ".local", "share", "icons", "hicolor", "256x256", "apps", "linuxmice.png"),
		filepath.Join(home, ".local", "share", "icons", "hicolor", "scalable", "apps", "linuxmice.svg"),
	} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("missing %s: %v", p, err)
		}
	}
	raw, _ := os.ReadFile(menu)
	if string(raw) == "" {
		t.Fatal("empty desktop entry")
	}

	rdetail, err := signinAppLinux(true, "signin --device gui --notify --window")
	if err != nil {
		t.Fatalf("remove err=%v", err)
	}
	if rdetail != "removed LinuxMice from the app menu and the desktop" {
		t.Fatalf("remove detail=%q", rdetail)
	}
	if _, err := os.Stat(menu); !os.IsNotExist(err) {
		t.Fatalf("menu still exists after remove: %v", err)
	}
}
