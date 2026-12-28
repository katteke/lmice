package main

import (
	"errors"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// One run is enough even when a checkout fails: what the others brought
// (the instructions, the skills of a collection) is planned again and made,
// and what depends on the failed one stays missing.
func TestAgentsSetupPlansAgainAfterTheClonesEvenWhenOneFails(t *testing.T) {
	b := newAgentsBox(t)
	clone := agentsGitRun
	agentsGitRun = func(args ...string) error {
		if args[0] == "clone" && filepath.Base(args[len(args)-1]) == "lmice" {
			return errors.New("could not read from the remote")
		}
		return clone(args...)
	}
	plan, err := b.setup(t, "-y")
	if err == nil || !strings.Contains(err.Error(), "checkout lmice") {
		t.Fatalf("a failed clone: %v", err)
	}
	got := stepStatus(plan)
	for k, want := range map[string]string{"checkout lmice": "failed", "checkout fleetrepo": "added", "checkout skillsrepo": "added", "collection ~/Documents/github/skillsrepo": "added", "skill one": "added", "skill two": "added", "instructions CLAUDE.md": "added", "hook pre-push": "added", "mcp Claude Code": "added"} {
		if got[k] != want {
			t.Errorf("%s: %q, want %q (%v)", k, got[k], want, got)
		}
	}
	if got["collection ~/Documents/github/elsewhere/skills"] != "missing" {
		t.Errorf("a collection no checkout brings: %v", got)
	}
	// Run again: only the failed clone is left.
	agentsGitRun = clone
	plan, err = b.setup(t, "-y")
	if err != nil || stepStatus(plan)["checkout lmice"] != "added" {
		t.Fatalf("second run: %v %v", err, stepStatus(plan))
	}
}

// -o json is one document whichever way it ends: the plan when approval is
// missing or git is, never the plan and an error after it (the helper
// refuses a second document).
func TestAgentsSetupJSONIsOneDocument(t *testing.T) {
	b := newAgentsBox(t)
	if _, err := b.setup(t); cli.ExitCode(err) != 3 {
		t.Fatalf("without -y: %v", err)
	}
	agentsGitPath = func() string { return "" }
	plan, err := b.setup(t, "-n")
	if cli.ExitCode(err) != 1 || !strings.Contains(strings.Join(plan.Next, " "), gitInstallLine) {
		t.Fatalf("without git: %v %v", err, plan.Next)
	}
}

// A checkout from an ssh:// source is cloned with Windows' OpenSSH, the
// PC's fleet key and the host key pinned for it, in that checkout's own
// config; without a pinned host key it is not cloned, and says what pins it.
func TestAgentsSetupClonesAnSSHSourceWithTheFleetKey(t *testing.T) {
	b := newAgentsBox(t)
	path := filepath.Join(b.folder, "home.toml")
	raw, _ := os.ReadFile(path)
	os.WriteFile(path, []byte(strings.Replace(string(raw), `fleetrepo = "https://example.org/fleet.git"`, `fleetrepo = "ssh://git@forge.example:2222/o/fleet.git"`, 1)), 0o644)
	old := agentsSSHPath
	t.Cleanup(func() { agentsSSHPath = old })
	agentsSSHPath = func() string { return `C:\Windows\System32\OpenSSH\ssh.exe` }

	plan, _ := b.setup(t, "-n")
	found := false
	for _, s := range plan.Steps {
		if s.Kind == "checkout" && s.Name == "fleetrepo" {
			found = true
			if s.Status != "missing" || !strings.Contains(s.Why, "no host key is pinned for [forge.example]:2222") || !strings.Contains(s.Why, "fleet reach PC --controller") {
				t.Fatalf("no pinned host: %+v", s)
			}
		}
	}
	if !found {
		t.Fatal("no fleetrepo step")
	}

	known := filepath.Join(b.home, ".local", "state", "linuxmice", "fleet", "known_hosts")
	f, _ := os.OpenFile(known, os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString("[forge.example]:2222 ssh-ed25519 AAAAforge\n")
	f.Close()
	plan, err := b.setup(t, "-y")
	if err != nil || stepStatus(plan)["checkout fleetrepo"] != "added" {
		t.Fatalf("%v %v", err, stepStatus(plan))
	}
	var clone []string
	for _, g := range b.git {
		if g[0] == "clone" && g[len(g)-1] == filepath.Join(b.home, "Documents", "github", "fleetrepo") {
			clone = g
		}
	}
	key := filepath.ToSlash(filepath.Join(b.home, ".local", "state", "linuxmice", "fleet", "id_ed25519"))
	want := `core.sshCommand="C:/Windows/System32/OpenSSH/ssh.exe" -F none -i "` + key + `" -o IdentitiesOnly=yes -o UserKnownHostsFile="` + filepath.ToSlash(known) + `" -o StrictHostKeyChecking=yes -o BatchMode=yes`
	if len(clone) != 6 || clone[1] != "-c" || clone[2] != want || clone[3] != "--" || clone[4] != "ssh://git@forge.example:2222/o/fleet.git" {
		t.Fatalf("clone %q\nwant %q", clone, want)
	}
	for _, g := range b.git {
		if g[0] == "config" && strings.Contains(strings.Join(g, " "), "sshCommand") {
			t.Fatalf("a global ssh setting: %v", g)
		}
	}
}

func TestSourceSSHHost(t *testing.T) {
	for u, want := range map[string]string{
		"ssh://git@forge.example:2222/o/r.git": "[forge.example]:2222",
		"ssh://git@forge.example/o/r.git":      "forge.example",
		"ssh://forge.example:22/r.git":         "forge.example",
		"git@forge.example:o/r.git":            "forge.example",
		"https://forge.example/o/r.git":        "",
		"file:///c/r.git":                      "",
		"/c/repos/r.git":                       "",
		"ssh://-oProxyCommand=x/r.git":         "",
	} {
		if got := sourceSSHHost(u); got != want {
			t.Errorf("%s: %q, want %q", u, got, want)
		}
	}
	blob := strings.Fields(reachTestKey)[1]
	if k := ed25519HostKeyIn("# Host x found: line 3\n@revoked x ssh-ed25519 " + blob + "\n|1|abc|def ssh-ed25519 " + blob + "\n"); k != reachTestKey {
		t.Fatalf("key %q", k)
	}
	if k := ed25519HostKeyIn("x ssh-rsa AAAAB3\nx ssh-ed25519 AAAAshort\n"); k != "" {
		t.Fatalf("not an ed25519 key taken: %q", k)
	}
}

// The controller's copy carries the host keys of the fleet file's ssh://
// sources it trusts, and says which it has none for.
func TestTheControllersCopyCarriesTheSourcesHostKeys(t *testing.T) {
	b := newControllerBox(t, "")
	saved, savedResolve := trustedHostKey, resolveHost
	t.Cleanup(func() { trustedHostKey, resolveHost = saved, savedResolve })
	trustedHostKey = func(host string) string {
		// alias.example is pinned by its address, as an SSH alias naming
		// the address pins it.
		if host == "[forge.example]:2222" || host == "[100.64.0.9]:2222" {
			return reachTestKey
		}
		return ""
	}
	resolveHost = func(name string) ([]string, error) {
		if name == "alias.example" {
			return []string{"100.64.0.9"}, nil
		}
		return nil, errors.New("no such host")
	}
	text := "[fleet]\nsources = { a = \"ssh://git@forge.example:2222/o/a.git\", b = \"git@other.example:b.git\", c = \"https://x/c.git\", d = \"ssh://git@alias.example:2222/o/d.git\" }\n"
	files, err := controllerCopy(filepath.Join(b.folder, "home.toml"), text, b.this, "2026-11-20")
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, f := range files {
		if f.Path == ".local/state/linuxmice/fleet/known_hosts" {
			seen = true
			if !strings.Contains(string(f.Data), "box1 ssh-ed25519 AAAAbox1\n") || !strings.Contains(string(f.Data), "[forge.example]:2222 "+reachTestKey+"\n") || !strings.Contains(string(f.Data), "[alias.example]:2222 "+reachTestKey+"\n") || strings.Contains(string(f.Data), "other.example") {
				t.Fatalf("known_hosts:\n%s", f.Data)
			}
		}
	}
	if !seen {
		t.Fatal("no known_hosts in the copy")
	}
	if lines, missing := sourceHostLines(text); len(lines) != 2 || strings.Join(missing, ",") != "other.example" {
		t.Fatalf("%v %v", lines, missing)
	}
}
