package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/lmiceroot"
)

func TestRootStatesFromTheProbe(t *testing.T) {
	bundled := "bundled=/home/a/.local/opt/lmice/v2/libexec/lmice-root\nbundled_version=v2\n"
	cases := map[string]struct{ raw, state, fix string }{
		"mac": {"os=Darwin\naccount=mac\n", "not Linux", ""},
		// ADR 0123: not installed is the state to be in, nothing to fix.
		"bare":         {"os=Linux\naccount=a\n", "not installed", ""},
		"rolled":       {"os=Linux\naccount=a\n" + bundled, "not installed", ""},
		"no line":      {"os=Linux\naccount=a\ninstalled=v2\n" + bundled, "not allowed", "lmice root install -d no line -y"},
		"older":        {"os=Linux\naccount=a\ninstalled=v1\nreachable=yes\n" + bundled, "outdated", "lmice root install"},
		"current":      {"os=Linux\naccount=a\ninstalled=v2\nreachable=yes\nchanges=4\n" + bundled, "ok", ""},
		"packaged":     {"os=Linux\naccount=a\ninstalled=1.0.0\nreachable=yes\nbundled=" + lmiceroot.Path + "\nbundled_version=1.0.0\n", "ok", ""},
		"no bundle ok": {"os=Linux\naccount=a\ninstalled=v1\nreachable=yes\n", "ok", ""},
	}
	for name, c := range cases {
		s := judgeRoot(name, c.raw)
		if s.State != c.state || !strings.HasPrefix(s.Fix, c.fix) || (c.fix == "") != (s.Fix == "") {
			t.Errorf("%s: %s %q (%s)", name, s.State, s.Fix, s.Detail)
		}
	}
	if s := judgeRoot("x", "os=Linux\naccount=a\ninstalled=v2\nreachable=yes\nchanges=4\n"); s.Changes != 4 || !s.Reachable || s.Account != "a" {
		t.Errorf("%+v", s)
	}
}

// lmice-root is kept and not installed (ADR 0123): a server without it is
// as it should be, with no fix to install it.
func TestARollDoesNotReachAServer(t *testing.T) {
	needsPOSIXShell(t)
	vps := Machine{ID: "vps1", Kind: "server", SSH: sshStub(t, "printf 'os=Linux\\naccount=ops\\n'")}
	if s := readRoot(vps, "here"); s.State != "not installed" || s.Fix != "" || !strings.Contains(s.Detail, "systemd units") {
		t.Errorf("%+v", s)
	}
}

func TestRootInstallRefusesWhatItCannotDo(t *testing.T) {
	plain := Machine{ID: "box", Kind: "device", SSH: sshStub(t, "printf 'os=Linux\\naccount=a\\n'")}
	mac := Machine{ID: "mac", Kind: "device", SSH: sshStub(t, "printf 'os=Darwin\\naccount=m\\n'")}
	pc := Machine{ID: "pc", Kind: "device", Windows: true, SSH: sshStub(t, "exit 1")}
	odd := Machine{ID: "odd", Kind: "device", SSH: sshStub(t, "printf 'os=Linux\\naccount=Bad Name\\nbundled=/x/lmice-root\\n'")}
	reportMachines(t, machinesJSON(t, plain, mac, pc, odd))
	for _, c := range []struct {
		args []string
		code int
		says string
	}{
		{[]string{"root", "install", "-d", "box", "--for"}, 2, "--for takes"},
		{[]string{"root", "install", "-d", "box", "--for", "root;id"}, 2, "--for takes"},
		{[]string{"root", "install", "-d", "box", "--for", "-x"}, 2, "--for takes"},
		{[]string{"root", "install", "-d", "box", "--from", "/tmp/x"}, 2, "unexpected"},
		{[]string{"root", "install", "--fleet"}, 2, "one machine"},
		{[]string{"root", "install", "-d", "box", "-d", "mac"}, 2, "one machine"},
		{[]string{"root", "nonsense"}, 2, "unexpected"},
		{[]string{"root", "install", "-d", "box", "-y"}, 1, "lmice tools roll lmice first"},
		{[]string{"root", "install", "-d", "mac", "-y"}, 1, "for Linux"},
		{[]string{"root", "install", "-d", "pc", "-y"}, 1, "Windows"},
		{[]string{"root", "install", "-d", "odd", "-y"}, 1, "not a plain account name"},
	} {
		err := run(c.args, new(strings.Builder))
		if cli.ExitCode(err) != c.code || err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%v: exit %d, %v", c.args, cli.ExitCode(err), err)
		}
	}
}

func TestRootInstallShowsItsPlanAndAsks(t *testing.T) {
	box := Machine{ID: "box", Kind: "device", SSH: sshStub(t, "printf 'os=Linux\\naccount=svc\\nbundled=/home/NAME/.local/opt/lmice/v2/libexec/lmice-root\\nbundled_version=v2\\n'")}
	reportMachines(t, machinesJSON(t, box))
	var out strings.Builder
	err := run([]string{"root", "install", "-d", "box", "--for", "agent", "-n"}, &out)
	if cli.ExitCode(err) != 0 || !strings.Contains(out.String(), "sh install.sh /home/NAME/.local/opt/lmice/v2/libexec/lmice-root svc agent") || !strings.Contains(out.String(), "lmice root install -d box -y") {
		t.Errorf("-n: %v\n%s", err, out.String())
	}
	// No terminal and no -y: the question is the plan, exit 3, nothing run.
	if err := run([]string{"root", "install", "-d", "box"}, new(strings.Builder)); cli.ExitCode(err) != 3 {
		t.Errorf("unapproved: %v", err)
	}
}

// lmice root says whether the probe service keeps lmice's root reads, and
// when it took them (ADR 0123 part a).
func TestLmiceRootSaysWhereTheProbeServiceStands(t *testing.T) {
	off := judgeRoot("homeserver", "os=Linux\naccount=ops\ngroup=ops\n")
	if off.Probe != "off" || off.Group != "ops" || !strings.Contains(off.Detail, "lmice root install -d homeserver --probe -y") {
		t.Fatalf("off: %+v", off)
	}
	taken := time.Now().Add(-5 * time.Minute).Unix()
	on := judgeRoot("homeserver", fmt.Sprintf("os=Linux\naccount=ops\ngroup=ops\nprobe_taken=%d\nprobe_timer=yes\n", taken))
	if on.Probe != "on" || on.Taken != taken || !strings.Contains(on.Detail, "took lmice's root reads 5m0s ago") {
		t.Fatalf("on: %+v", on)
	}
	if mac := judgeRoot("macbox", "os=Darwin\naccount=mac\n"); strings.Contains(mac.Detail, "probe") {
		t.Fatalf("a Mac: %s", mac.Detail)
	}
	// On a fleet head (/etc/linuxmice/head names the head account), running
	// probe install as the owner's admin account keeps the head's group so
	// the head never loses read access to /var/lib/lmice-probe.
	head := judgeRoot("vps1", "os=Linux\naccount=admin\ngroup=admin\nhead_group=lmice\n")
	if head.Group != "lmice" {
		t.Fatalf("head group: got %q, want lmice", head.Group)
	}
}
