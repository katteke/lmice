package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Git for Windows' own ssh is found beside its git, from cmd, bin or
// mingw64\bin; without it, none.
func TestGitBundledSSH(t *testing.T) {
	root := t.TempDir()
	if got := gitBundledSSH(filepath.Join(root, "cmd", "git.exe")); got != "" {
		t.Fatalf("no ssh there, got %q", got)
	}
	ssh := filepath.Join(root, "usr", "bin", "ssh.exe")
	os.MkdirAll(filepath.Dir(ssh), 0o755)
	os.WriteFile(ssh, nil, 0o755)
	for _, git := range []string{filepath.Join(root, "cmd", "git.exe"), filepath.Join(root, "bin", "git.exe"), filepath.Join(root, "mingw64", "bin", "git.exe")} {
		if got := gitBundledSSH(git); got != ssh {
			t.Fatalf("%s: %q, want %q", git, got, ssh)
		}
	}
	if gitBundledSSH("") != "" {
		t.Fatal("no git, an ssh")
	}
}

// A checkout lmice cloned with Windows' OpenSSH gets Git for Windows' ssh in
// its own config (Windows' ssh.exe never ends there over SSH); a setting
// someone else made stays.
func TestAgentsSetupMovesAnOldCheckoutToGitsOwnSSH(t *testing.T) {
	b := newAgentsBox(t)
	path := filepath.Join(b.folder, "home.toml")
	raw, _ := os.ReadFile(path)
	os.WriteFile(path, []byte(strings.Replace(string(raw), `fleetrepo = "https://example.org/fleet.git"`, `fleetrepo = "ssh://git@forge.example:2222/o/fleet.git"`, 1)), 0o644)
	known := filepath.Join(b.home, ".local", "state", "linuxmice", "fleet", "known_hosts")
	f, _ := os.OpenFile(known, os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString("[forge.example]:2222 ssh-ed25519 AAAAforge\n")
	f.Close()
	repo := filepath.Join(b.home, "Documents", "github", "fleetrepo")
	os.MkdirAll(filepath.Join(repo, ".git"), 0o755)

	oldWin, oldNow := agentsWindowsSSHPath, agentsSSHPath
	t.Cleanup(func() { agentsWindowsSSHPath, agentsSSHPath = oldWin, oldNow })
	agentsWindowsSSHPath = func() string { return `C:\Windows\System32\OpenSSH\ssh.exe` }
	agentsSSHPath = func() string { return `C:\Program Files\Git\usr\bin\ssh.exe` }
	setting, _ := agentsSSHCommandWith(agentsWindowsSSHPath(), "[forge.example]:2222")
	inner := agentsGitOutput
	agentsGitOutput = func(args ...string) (string, error) {
		if len(args) > 2 && args[0] == "-C" && args[len(args)-1] == "core.sshCommand" {
			return setting, nil
		}
		return inner(args...)
	}

	plan, err := b.setup(t, "-y")
	if err != nil || stepStatus(plan)["checkout fleetrepo"] != "changed" {
		t.Fatalf("%v %v", err, stepStatus(plan))
	}
	key := filepath.ToSlash(filepath.Join(b.home, ".local", "state", "linuxmice", "fleet", "id_ed25519"))
	want := `"C:/Program Files/Git/usr/bin/ssh.exe" -F none -i "` + key + `" -o IdentitiesOnly=yes -o UserKnownHostsFile="` + filepath.ToSlash(known) + `" -o StrictHostKeyChecking=yes -o BatchMode=yes`
	var set []string
	for _, g := range b.git {
		if len(g) > 3 && g[0] == "-C" && g[2] == "config" {
			set = g
		}
	}
	if strings.Join(set, "|") != strings.Join([]string{"-C", repo, "config", "--local", "core.sshCommand", want}, "|") {
		t.Fatalf("set %q", set)
	}

	// The same setting without its quotes (written through PowerShell 5.1)
	// and with C:/Windows where SystemRoot says C:\WINDOWS is lmice's too.
	setting = strings.Replace(strings.ReplaceAll(setting, `"`, ""), "C:/Windows/", "C:/WINDOWS/", 1)
	b.git = nil
	plan, err = b.setup(t, "-y")
	if err != nil || stepStatus(plan)["checkout fleetrepo"] != "changed" {
		t.Fatalf("unquoted: %v %v", err, stepStatus(plan))
	}

	setting = "ssh -i somewhere"
	b.git = nil
	plan, err = b.setup(t, "-y")
	if err != nil || stepStatus(plan)["checkout fleetrepo"] != "ok" {
		t.Fatalf("a setting of its own: %v %v", err, stepStatus(plan))
	}
	for _, g := range b.git {
		if g[0] == "-C" {
			t.Fatalf("changed: %v", g)
		}
	}
}
