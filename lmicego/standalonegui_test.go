package main

import (
	"bytes"
	"errors"
	"io"
	"linuxmice/lmicego/internal/cli"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The unit lmice writes is the one micedale ships.
func TestMicedaleUnitIsTheShippedOne(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "micedale", "deploy", "micedale.service"))
	if err != nil {
		t.Skip("no micedale folder beside lmicego")
	}
	if string(raw) != micedaleUnit {
		t.Fatal("micedaleUnit differs from micedale/deploy/micedale.service: copy it over")
	}
}

// stderrOf is what f writes to stderr (a dry run's plan).
func stderrOf(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	f()
	os.Stderr = old
	w.Close()
	var b strings.Builder
	io.Copy(&b, r)
	return b.String()
}

// --gui on Linux with micedale installed: its unit written, enabled and
// started, linger on, once; the install line's GitHub source written into
// the fleet file with release_host; the closing lines name the schedules
// and the install site, never a command that fails first.
func TestStandaloneGUIStartsMicedaleAndTakesTheReleaseSource(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("systemd user services are Linux's")
	}
	b := newStandaloneBox(t)
	calls := filepath.Join(b.home, "calls")
	fake := func(name, body string) string {
		p := filepath.Join(b.home, "fake-"+name)
		os.WriteFile(p, []byte("#!/bin/sh\necho \""+name+" $*\" >> '"+calls+"'\n"+body), 0o755)
		return p
	}
	oldS, oldL := standaloneSystemctl, standaloneLoginctl
	standaloneSystemctl = fake("systemctl", "case \"$*\" in *enable*) mkdir -p \"$HOME/.config/systemd/user/default.target.wants\" && ln -sf ../micedale.service \"$HOME/.config/systemd/user/default.target.wants/micedale.service\" ;; esac\n")
	standaloneLoginctl = fake("loginctl", "case \"$1\" in show-user) echo no ;; esac\n")
	t.Cleanup(func() { standaloneSystemctl, standaloneLoginctl = oldS, oldL })

	// No micedale here yet: the fleet file, and a line naming its install.
	os.MkdirAll(filepath.Join(b.home, ".config", "linuxmice"), 0o700)
	os.WriteFile(githubReleasesRecord(b.home), []byte("acme/lmice-releases\n"), 0o600)
	var out bytes.Buffer
	if err := run([]string{"fleet", "standalone", "--name", "acme", "--gui", "-y"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	text := out.String()
	for _, want := range []string{"github_releases = acme/lmice-releases", "release_host = " + b.device, "The GUI program is not installed here: lmice tools install micedale -y", "Next: lmice schedules on attention -y and lmice schedules on fleet -y", "lmice tools installer build --base", "reads lmice's releases from GitHub acme/lmice-releases"} {
		if !strings.Contains(text, want) {
			t.Fatalf("no %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "A new machine joins with: lmice fleet code -y") {
		t.Fatalf("the closing line names fleet code first:\n%s", text)
	}
	r, err := b.run()
	if err != nil || r.GitHubReleases != "acme/lmice-releases" || r.ReleaseHost != b.device || r.GUIService != "absent" {
		t.Fatalf("%+v %v", r, err)
	}
	raw, _ := os.ReadFile(r.FleetFile)
	if !strings.Contains(string(raw), `github_releases = "acme/lmice-releases"`) {
		t.Fatalf("fleet file:\n%s", raw)
	}
	if _, err := os.Stat(calls); err == nil {
		t.Fatal("systemctl ran with no micedale here")
	}

	// micedale installed: -n names the service and runs nothing; -y starts
	// it, once.
	os.MkdirAll(filepath.Join(b.home, ".local", "bin"), 0o755)
	os.WriteFile(filepath.Join(b.home, ".local", "bin", "micedale"), []byte("#!/bin/sh\n"), 0o755)
	plan := stderrOf(t, func() {
		if _, err := b.run("--gui", "-n"); err != nil && !errors.Is(err, cli.ErrPlanned) {
			t.Errorf("-n: %v", err)
		}
	})
	if !strings.Contains(plan, "micedale, the GUI, as this account's service") {
		t.Fatalf("plan: %s", plan)
	}
	if _, err := os.Stat(calls); err == nil {
		t.Fatal("-n ran systemctl")
	}
	r, err = b.run("--gui", "-y")
	if err != nil || r.GUIService != "on" || len(r.Done) != 1 || !strings.Contains(r.Done[0], "started micedale.service") || !strings.Contains(r.Done[0], "turned this account's linger on") {
		t.Fatalf("%+v %v", r, err)
	}
	unit, _ := os.ReadFile(filepath.Join(b.home, ".config", "systemd", "user", "micedale.service"))
	got, _ := os.ReadFile(calls)
	if string(unit) != micedaleUnit || !strings.Contains(string(got), "systemctl --user enable --now micedale.service") || !strings.Contains(string(got), "loginctl enable-linger") {
		t.Fatalf("unit %q, calls:\n%s", unit, got)
	}
	again, err := b.run("--gui", "-y")
	if err != nil || len(again.Done) != 0 {
		t.Fatalf("a second run: %+v %v", again, err)
	}
	// A fleet file naming a source of its own keeps it.
	if text, what := newStandalone(b.home).releaseSource("[fleet]\nforgejo_url = \"https://f\"\n"); what != "" || strings.Contains(text, "github") {
		t.Fatalf("a Forgejo fleet took the GitHub source: %q", text)
	}
}

// Without git, -n still shows the plan, git first; -y names the install.
func TestStandaloneWithoutGitShowsThePlan(t *testing.T) {
	b := newStandaloneBox(t)
	bin := filepath.Join(b.home, "nogit")
	os.MkdirAll(bin, 0o755)
	for _, tool := range []string{"sh", "id", "hostname"} {
		if p, err := exec.LookPath(tool); err == nil {
			os.Symlink(p, filepath.Join(bin, tool))
		}
	}
	t.Setenv("PATH", bin)
	plan := stderrOf(t, func() {
		if _, err := b.run("--name", "acme", "--gui", "-n"); err != nil && !errors.Is(err, cli.ErrPlanned) {
			t.Errorf("-n without git: %v", err)
		}
	})
	if !strings.Contains(plan, "dry run, would") || !strings.Contains(plan, "missing: git, which the fleet folder is kept in") {
		t.Fatalf("plan:\n%s", plan)
	}
	if _, err := b.run("--name", "acme", "--gui", "-y"); err == nil || !strings.Contains(err.Error(), "git is missing here") {
		t.Fatalf("-y without git: %v", err)
	}
}

// On a WireGuard hub (a company head), fleet standalone names the hub's
// network in the fleet file, after the tailnet when this machine is on it;
// a fleet file that names its networks keeps them.
func TestStandaloneOnAHubNamesItsNetwork(t *testing.T) {
	b := newStandaloneBox(t)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "lmice0.members"), []byte("# lmice server: the members of lmice0 (names, roles and addresses only), from /etc/wireguard/lmice0.conf.\n[Interface]\nAddress = 10.78.0.1/24\nListenPort = 51820\n# laptop (admin, lmice server members add, 2026-11-17)\n[Peer]\nAllowedIPs = 10.78.0.2/32\n"), 0o644)
	oldGlob, oldAddrs := hubMembersGlob, localInterfaceAddrs
	t.Cleanup(func() { hubMembersGlob, localInterfaceAddrs = oldGlob, oldAddrs })
	hubMembersGlob = filepath.Join(dir, "*.members")
	localInterfaceAddrs = func() []ifaceAddr { return []ifaceAddr{{name: "lmice0", addr: netip.MustParseAddr("10.78.0.1")}} }
	var out bytes.Buffer
	if err := run([]string{"fleet", "standalone", "--name", "acme", "-y"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "networks = 10.78.0.0/24") {
		t.Fatalf("not said:\n%s", out.String())
	}
	r, err := b.run()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(r.FleetFile)
	if !strings.Contains(string(raw), `networks = "10.78.0.0/24"`) {
		t.Fatalf("fleet file:\n%s", raw)
	}
	// On the tailnet too: the tailnet first; a fleet file's own list stays.
	localInterfaceAddrs = func() []ifaceAddr {
		return []ifaceAddr{{name: "tailscale0", addr: netip.MustParseAddr("100.64.0.9")}, {name: "lmice0", addr: netip.MustParseAddr("10.78.0.1")}}
	}
	if text, what := newStandalone(b.home).hubNetworks("[fleet]\nname = \"acme\"\n"); !strings.Contains(text, `networks = "100.64.0.0/10, 10.78.0.0/24"`) || what == "" {
		t.Fatalf("with the tailnet: %q", text)
	}
	if text, what := newStandalone(b.home).hubNetworks("[fleet]\nnetworks = \"10.9.0.0/24\"\n"); what != "" || strings.Contains(text, "10.78") {
		t.Fatalf("its own list: %q", text)
	}
	hubMembersGlob = filepath.Join(dir, "none-*.members")
	if _, what := newStandalone(b.home).hubNetworks("[fleet]\n"); what != "" {
		t.Fatalf("no hub: %q", what)
	}
}
