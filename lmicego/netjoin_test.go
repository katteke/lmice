package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

// netJoinBench stands in for the hub (netTestFleet) and for the member:
// every script the member is given is kept, and answered from its kind.
type netJoinBench struct {
	member []string // scripts run on the member, in order
	staged []string // scripts on the member's standard input (stage)
	root   []string // a Mac's lmice net member steps as root
	audit  string
}

func newNetJoinBench(t *testing.T, look, full, finish string) *netJoinBench {
	t.Helper()
	netTestFleet(t)
	setTestHome(t, t.TempDir())
	b := &netJoinBench{audit: filepath.Join(t.TempDir(), "events.jsonl")}
	t.Setenv("LINUXMICE_AUDIT_LOG", b.audit)
	oldRun, oldStdin, oldRoot, oldWait := toolsRunVar, netRunStdin, netRootLmiceVar, netAskAgainWait
	t.Cleanup(func() {
		toolsRunVar, netRunStdin, netRootLmiceVar, netAskAgainWait = oldRun, oldStdin, oldRoot, oldWait
		cli.PendingPlan = nil
	})
	netAskAgainWait = 0
	toolsRunVar = func(_ *toolsFleet, device, script string, _ time.Duration) (bool, string, *toolsUnreached) {
		b.member = append(b.member, script)
		switch {
		case strings.Contains(script, "no_key=1"):
			return true, look, nil
		case strings.Contains(script, "genkey"):
			return true, full, nil
		case strings.Contains(script, "systemctl restart"):
			return true, finish, nil
		}
		return true, "", nil
	}
	netRunStdin = func(_ *toolsFleet, device, script string, _ time.Duration) (bool, string, *toolsUnreached) {
		b.staged = append(b.staged, script)
		return true, "staged=1\n", nil
	}
	netRootLmiceVar = func(_ *toolsFleet, secret, device string, args []string, input string, yes bool) (bool, string, error) {
		b.root = append(b.root, args[2])
		switch args[2] {
		case "key":
			return true, full, nil
		case "stage":
			return true, "staged=1\n", nil
		}
		return true, finish, nil
	}
	return b
}

// changed is every member script that changes something there: anything
// but the read-only look.
func (b *netJoinBench) changed() []string {
	var out []string
	for _, s := range b.member {
		if !strings.Contains(s, "no_key=1") {
			out = append(out, s)
		}
	}
	return append(out, b.staged...)
}

func (b *netJoinBench) records(t *testing.T) []string {
	raw, err := os.ReadFile(b.audit)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		out = append(out, line)
	}
	return out
}

func netJoinRun(opts cli.Options, device, sudo string) error {
	opts.Rest = []string{"join"}
	if sudo != "" {
		opts.Rest = append(opts.Rest, "--sudo", sudo)
	}
	opts.Devices = []string{device}
	var out strings.Builder
	return netLinux(opts, &out)
}

const (
	netJoinBox1Look = "public_key=BOX1keyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\npsk_sum=1111222233334444\n"
	netJoinBox2Look = "no_wg=1\npsk_sum=none\n"
	netJoinBox2Full = "public_key=BOX2keyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\npsk_sum=none\n"
	netJoinNewLook  = "no_wg=1\nno_key=1\npsk_sum=none\n"
)

// A member that already shares its preshared key with the hub: its file is
// written again and its link restarted only after a yes; without -y and
// without a terminal (a test has none) nothing runs there.
func TestNetJoinRewritesAJoinedMemberOnlyAfterAYes(t *testing.T) {
	b := newNetJoinBench(t, netJoinBox1Look, "", "reach=1\n")
	if err := netJoinRun(cli.Options{}, "box1", ""); !errors.Is(err, cli.ErrNeedsApproval) {
		t.Fatalf("want needs approval, got %v", err)
	}
	if c := b.changed(); len(c) != 0 || len(b.member) != 1 || len(b.records(t)) != 0 {
		t.Fatalf("changed the member without a yes: %q", c)
	}

	b = newNetJoinBench(t, netJoinBox1Look, "", "reach=1\n")
	if err := netJoinRun(cli.Options{DryRun: true, JSON: true}, "box1", ""); !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("want a plan, got %v", err)
	}
	if c := b.changed(); len(c) != 0 || cli.PendingPlan == nil {
		t.Fatalf("-n changed the member: %q", c)
	}
	for _, want := range []string{"/etc/wireguard/lmice0.conf again", "restart wg-quick@lmice0"} {
		if !strings.Contains(cli.PendingPlan.Plan, want) {
			t.Fatalf("the plan does not say %q: %s", want, cli.PendingPlan.Plan)
		}
	}

	b = newNetJoinBench(t, netJoinBox1Look, "", "reach=1\n")
	if err := netJoinRun(cli.Options{Yes: true}, "box1", ""); err != nil {
		t.Fatal(err)
	}
	if c := b.changed(); len(c) != 1 || !strings.Contains(c[0], "systemctl restart wg-quick@lmice0") {
		t.Fatalf("%q", c)
	}
	if r := b.records(t); len(r) != 1 || !strings.Contains(r[0], `"net.join"`) || !strings.Contains(r[0], "restart wg-quick@lmice0") {
		t.Fatalf("records: %q", r)
	}
}

// A device that is not a member yet: wireguard-tools and its key come only
// after the join's yes, and -n names both.
func TestNetJoinInstallsAndMakesTheKeyOnlyAfterAYes(t *testing.T) {
	b := newNetJoinBench(t, netJoinNewLook, "", "")
	if err := netJoinRun(cli.Options{}, "box3", ""); !errors.Is(err, cli.ErrNeedsApproval) {
		t.Fatalf("want needs approval, got %v", err)
	}
	if c := b.changed(); len(c) != 0 || len(b.records(t)) != 0 {
		t.Fatalf("changed the member without a yes: %q", c)
	}
	if strings.Contains(b.member[0], "apt-get") || strings.Contains(b.member[0], "genkey") {
		t.Fatal("the first read installs or makes a key")
	}

	b = newNetJoinBench(t, netJoinNewLook, "", "")
	opts := cli.Options{DryRun: true}
	var out strings.Builder
	opts.Rest, opts.Devices = []string{"join"}, []string{"box3"}
	if err := netLinux(opts, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"install wireguard-tools on box3", "make box3's WireGuard key in /etc/wireguard/lmice0.key", "write /etc/wireguard/lmice0.conf", "wg-quick@lmice0", "nothing was installed or written"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("the plan does not say %q: %s", want, out.String())
		}
	}
	if c := b.changed(); len(c) != 0 {
		t.Fatalf("-n changed the member: %q", c)
	}
}

// A member whose key is there but whose wireguard-tools is not: after the
// yes it installs them, gets a new preshared key with the hub and restarts;
// each approved step is recorded as net.join (the hub's own add had nothing
// to add).
func TestNetJoinRecordsEachStepAsNetJoin(t *testing.T) {
	b := newNetJoinBench(t, netJoinBox2Look, netJoinBox2Full, "psk_moved=1\nreach=1\n")
	if err := netJoinRun(cli.Options{Yes: true}, "box2", ""); err != nil {
		t.Fatal(err)
	}
	if len(b.member) != 3 || !strings.Contains(b.member[0], "no_key=1") || !strings.Contains(b.member[1], "apt-get") || !strings.Contains(b.member[2], "psk_moved=1") || len(b.staged) != 1 {
		t.Fatalf("member: %q staged: %d", b.member, len(b.staged))
	}
	r := b.records(t)
	if len(r) != 2 || !strings.Contains(r[0], "Install wireguard-tools on box2") || !strings.Contains(r[1], "restart wg-quick@lmice0 there once") {
		t.Fatalf("records: %q", r)
	}
	for _, line := range r {
		if !strings.Contains(line, `"net.join"`) {
			t.Fatal(line)
		}
	}
}

// A Mac makes its key as root only after the join's yes; with -y and the
// vault's sudo its steps run as before.
func TestNetJoinAMacMakesItsKeyOnlyAfterAYes(t *testing.T) {
	macKey := "os=macos\npublic_key=BOX1keyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\npsk_sum=1111222233334444\n"
	for _, sudo := range []string{"", "v/mac-login"} {
		b := newNetJoinBench(t, "os=macos\n", macKey, "tunnel=down\n")
		if err := netJoinRun(cli.Options{}, "mac1", sudo); !errors.Is(err, cli.ErrNeedsApproval) {
			t.Fatalf("want needs approval, got %v", err)
		}
		if len(b.root) != 0 || len(b.records(t)) != 0 {
			t.Fatalf("ran as root without a yes: %q", b.root)
		}
	}
	b := newNetJoinBench(t, "os=macos\n", macKey, "tunnel=down\n")
	if err := netJoinRun(cli.Options{Yes: true}, "mac1", "v/mac-login"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(b.root, " ") != "key finish" {
		t.Fatalf("%q", b.root)
	}
	if r := b.records(t); len(r) != 1 || !strings.Contains(r[0], `"net.join"`) || !strings.Contains(r[0], "v/mac-login as sudo's password") {
		t.Fatalf("records: %q", r)
	}
}

// Every script join sends a member parses (sh -n), and the read and the
// key's scripts run against stand-ins: the read leaves the folder as it
// was, the key's installs wireguard-tools and makes the key.
func TestNetJoinScriptsParseAndRunAgainstStandIns(t *testing.T) {
	needsPOSIXShell(t)
	hub := netHubForTest()
	for name, script := range map[string]string{
		"look":          netKeyLookScript("lmice0"),
		"key":           netKeyScript("lmice0"),
		"stage":         netStageScript(netWGDir, "lmice0", netTestPsk),
		"finish":        netFinishScript(hub, "10.77.0.4", false),
		"finish staged": netFinishScript(hub, "10.77.0.4", true),
	} {
		if out, err := exec.Command("sh", "-n", "-c", script).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", name, err, out)
		}
	}
	dir := t.TempDir()
	bin, wgDir := filepath.Join(dir, "bin"), filepath.Join(dir, "etc", "wireguard")
	os.MkdirAll(bin, 0o755)
	for _, tool := range []string{"sh", "cat", "sha256sum", "cut", "install", "hostname", "uname", "true", "chmod", "test", "env"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			t.Skip("no " + tool)
		}
		os.Symlink(path, filepath.Join(bin, tool))
	}
	fakeWG := "#!/bin/sh\ncase \"$1\" in genkey) echo " + netTestPsk + ";; pubkey) cat >/dev/null; echo " + netTestKeyA + ";; *) exit 1;; esac\n"
	writeText(t, filepath.Join(dir, "wg"), fakeWG)
	writeText(t, filepath.Join(bin, "sudo"), "#!/bin/sh\n[ \"$1\" = -n ] && shift\nexec \"$@\"\n")
	writeText(t, filepath.Join(bin, "ip"), "#!/bin/sh\nexit 1\n")
	writeText(t, filepath.Join(bin, "apt-get"), "#!/bin/sh\necho \"apt-get $*\" >> "+filepath.Join(dir, "log")+"\ncat "+filepath.Join(dir, "wg")+" > "+filepath.Join(bin, "wg")+"\nchmod 755 "+filepath.Join(bin, "wg")+"\n")
	for _, f := range []string{"sudo", "ip", "apt-get"} {
		os.Chmod(filepath.Join(bin, f), 0o755)
	}
	run := func(script string) string {
		cmd := exec.Command(filepath.Join(bin, "sh"), "-c", strings.ReplaceAll(script, netWGDir, wgDir))
		cmd.Env = []string{"PATH=" + bin, "HOME=" + dir}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return string(out)
	}
	if out := run(netKeyLookScript("lmice0")); out != "no_wg=1\nno_key=1\npsk_sum=none\n" {
		t.Fatalf("look: %q", out)
	}
	if _, err := os.Stat(wgDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the read made the WireGuard folder")
	}
	if _, err := os.Stat(filepath.Join(dir, "log")); err == nil {
		t.Fatal("the read installed something")
	}
	if out := run(netKeyScript("lmice0")); out != "public_key="+netTestKeyA+"\npsk_sum=none\n" {
		t.Fatalf("key: %q", out)
	}
	if log, _ := os.ReadFile(filepath.Join(dir, "log")); !strings.Contains(string(log), "apt-get install -y -qq wireguard-tools") {
		t.Fatalf("not installed: %q", log)
	}
	if key, _ := os.ReadFile(filepath.Join(wgDir, "lmice0.key")); string(key) != netTestPsk+"\n" {
		t.Fatalf("key file: %q", key)
	}
	if out := run(netKeyLookScript("lmice0")); out != "public_key="+netTestKeyA+"\npsk_sum=none\n" {
		t.Fatalf("look after: %q", out)
	}
}
