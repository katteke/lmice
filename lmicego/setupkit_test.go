package main

import (
	"bytes"
	"encoding/json"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/toml"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestSetupKitProfileIsValidLeanSetupFile(t *testing.T) {
	text := setupKitProfile("work-laptop", "2026-10-16")
	doc, err := toml.Parse(text)
	if err != nil {
		t.Fatalf("invalid TOML: %v\n%s", err, text)
	}
	keys := make([]string, 0, len(doc))
	for k := range doc {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	want := []string{"device", "files", "flatpaks", "languages", "packages", "repos", "saved", "skip", "system", "tools"}
	if strings.Join(keys, ",") != strings.Join(want, ",") {
		t.Fatalf("keys=%v, want %v", keys, want)
	}
	if got, _ := doc["device"].(string); got != "work-laptop" {
		t.Fatalf("device=%q", got)
	}
	if got, _ := doc["system"].(string); got != "debian" {
		t.Fatalf("system=%q", got)
	}
	pkgs, _ := doc["packages"].([]any)
	if len(pkgs) != len(setupKitPackages) {
		t.Fatalf("packages len=%d, want %d", len(pkgs), len(setupKitPackages))
	}
	for _, heavy := range []string{"docker.io", "openssh-server", "tailscale", "npm"} {
		for _, p := range pkgs {
			if p == heavy {
				t.Errorf("unexpected heavy package %q", heavy)
			}
		}
	}
}

func TestSetupKitScriptsOnlyAdd(t *testing.T) {
	if !strings.Contains(setupKitPS1, "--no-distribution") || !strings.Contains(setupKitPS1, ".lmice-suggested") {
		t.Fatalf("PS1 missing additive markers")
	}
	if strings.Contains(setupKitPS1, "--unregister") || strings.Contains(setupKitPS1, "Remove-Item") {
		t.Fatalf("PS1 contains destructive command")
	}
	if !strings.Contains(setupKitInside, "sha256sum -c") || !strings.Contains(setupKitInside, "@INSTALL_SET@") {
		t.Fatalf("INSIDE missing expected markers")
	}
	if strings.Contains(setupKitInside, "rm ") {
		t.Fatalf("INSIDE contains rm ")
	}
	inside := setupKitInsideScript()
	if !strings.Contains(inside, `cp -f "$kit/lmice" "$stage/bin/"`) {
		t.Fatalf("inside script missing binary copy")
	}
	if !strings.Contains(inside, `ln -sfn lmice "$stage/bin/lmice-go"`) || !strings.Contains(inside, ".bak-") {
		t.Fatalf("inside script missing symlink or backup")
	}
	if strings.Count(inside, "rm ") != strings.Count(inside, `rm -rf "$stage"`) {
		t.Fatalf("inside script removes something other than stage")
	}
	if validSetupKitName("a b") || !validSetupKitName("work-laptop") {
		t.Fatalf("validSetupKitName mismatch")
	}
}

func TestSetupKitJoiningIsKeyOnlyAndSafe(t *testing.T) {
	for _, want := range []string{"PasswordAuthentication no", "PermitRootLogin no", "AllowUsers", "visudo -cf", ".bak-"} {
		if !strings.Contains(setupKitJoinInside, want) {
			t.Errorf("JOIN_INSIDE missing %q", want)
		}
	}
	for _, want := range []string{"-LogonType S4U", `--name", $distro`} {
		if !strings.Contains(setupKitJoinPS1, want) {
			t.Errorf("JOIN_PS1 missing %q", want)
		}
	}
	for _, never := range []string{"--unregister", "Remove-Item", "Unregister-ScheduledTask", `wslconfig" -Value`, "Set-Content"} {
		if strings.Contains(setupKitJoinPS1, never) {
			t.Errorf("JOIN_PS1 must not contain %q", never)
		}
	}
	if !validSetupKitUser("alex") || validSetupKitUser("Alex") || validSetupKitUser("root user") {
		t.Fatalf("validSetupKitUser mismatch")
	}
}

func TestSetupKitBuildAndRefusedInputs(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(t.TempDir(), "events.jsonl"))

	oldGather, oldKey, oldHasNet, oldNetConf := setupKitGather, setupKitFleetKey, setupKitHasNet, setupKitNetConf
	t.Cleanup(func() {
		setupKitGather = oldGather
		setupKitFleetKey = oldKey
		setupKitHasNet = oldHasNet
		setupKitNetConf = oldNetConf
	})
	setupKitGather = func(_, dir string) (string, error) {
		if err := os.WriteFile(filepath.Join(dir, "lmice"), []byte("go-bin"), 0o755); err != nil {
			return "", err
		}
		return "this device", nil
	}
	setupKitFleetKey = func() string { return "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest test@box" }
	setupKitHasNet = func() bool { return true }
	setupKitNetConf = func(_, name string) (string, string, string, error) {
		return "10.77.0.9", "lmice0", "[Interface]\nAddress = 10.77.0.9/24\n", nil
	}

	dir := filepath.Join(t.TempDir(), "kit")
	var out bytes.Buffer
	if err := runSetupKit(cli.Options{DryRun: true}, []string{dir, "--name", "laptop-wsl", "--user", "alex"}, &out); err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if !strings.Contains(out.String(), "Write a WSL setup kit for the Windows laptop laptop-wsl (Linux user alex)") {
		t.Fatalf("plan: %s", out.String())
	}
	if _, err := os.Stat(dir); err == nil {
		t.Fatalf("dry run created dir")
	}

	out.Reset()
	if err := runSetupKit(cli.Options{JSON: true}, []string{dir, "--name", "laptop-wsl", "--user", "alex"}, &out); err != nil {
		t.Fatalf("build: %v", err)
	}
	var report SetupKitReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("json: %v\n%s", err, out.String())
	}
	if report.SchemaVersion != "linuxmice.setup.windows.v1" || !report.Join || report.Network != "lmice" || report.Address != "10.77.0.9" {
		t.Fatalf("report: %+v", report)
	}
	for _, want := range []string{"Set up WSL.cmd", "setup-wsl.ps1", "inside-wsl.sh", "wslconfig", "setup.toml", "lmice.sha256", "README.txt", "lmice", "net.conf", "Let LinuxMice in.cmd", "let-linuxmice-in.ps1", "Join the fleet.cmd", "join-wsl.ps1", "join-inside.sh", "fleet-key.pub"} {
		if _, err := os.Stat(filepath.Join(dir, want)); err != nil {
			t.Errorf("missing file %s: %v", want, err)
		}
	}
	// Non-empty directory is refused.
	if err := runSetupKit(cli.Options{}, []string{dir}, &out); err == nil || !strings.Contains(err.Error(), "already has files") {
		t.Fatalf("non-empty dir error: %v", err)
	}
	// Invalid name / user / network are refused.
	fresh := filepath.Join(t.TempDir(), "fresh")
	if err := runSetupKit(cli.Options{}, []string{fresh, "--name", "bad name"}, &out); err == nil {
		t.Fatalf("expected invalid name error")
	}
	if err := runSetupKit(cli.Options{}, []string{fresh, "--user", "BadUser"}, &out); err == nil {
		t.Fatalf("expected invalid user error")
	}
	if err := runSetupKit(cli.Options{}, []string{fresh, "--network", "wire"}, &out); err == nil {
		t.Fatalf("expected invalid network error")
	}
}
