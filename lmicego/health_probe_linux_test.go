package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/lmiceroot"
)

// The probe's own children (a --fleet run's SSH clients, its ps) are not
// this device's busiest processes; the rest keep their order, at most 12.
func TestBusiestLeavesOutWhatTheProbeStarted(t *testing.T) {
	out := "  40  12.0 1000 ssh\n" +
		"   1   9.5 2000 Web Content\n" +
		"  40   7.0 1000 ssh\n" +
		" 900   1.0  300 cron\n"
	want := []string{"process=9.5|2000|Web Content", "process=1.0|300|cron"}
	if got := busiestFacts(out, 40); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got := busiestFacts("", 40); got != nil {
		t.Fatalf("no ps output: got %q, want none", got)
	}
	many := strings.Repeat("1 0.1 10 x\n", 20)
	if got := busiestFacts(many, 40); len(got) != 12 {
		t.Fatalf("got %d processes, want 12", len(got))
	}
}

// Linux's own reader of how / is encrypted (moved here from health_test.go
// so the tests build for Windows and macOS too).
func TestEncryptionFactsReadLinuxsVolumes(t *testing.T) {
	for _, c := range []struct{ source, fstype, types, want string }{
		{"/dev/mapper/vgubuntu-root", "ext4", "lvm\ncrypt\npart\ndisk\n", "encryption=on|/ on an encrypted volume (LUKS)"},
		{"/dev/mapper/luks-1[/@]", "btrfs", "crypt\npart\ndisk\n", "encryption=on|/ on an encrypted volume (LUKS)"},
		{"/dev/sda2", "ext4", "part\ndisk\n", "encryption=off|/ on /dev/sda2, not encrypted"},
		{"rpool/ROOT/ubuntu", "zfs", "", "encryption=unknown|/ on ZFS (its own encryption is not read)"},
	} {
		if got := encryptionFacts(c.source, c.fstype, c.types); len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: %v", c.source, got)
		}
	}
	if encryptionFacts("", "", "") != nil {
		t.Error("no source, yet a fact")
	}
}

// On a site the Go probe reads its firewall from the probe service's
// snapshot, as lmice-reader does, sudo never asked: a flushed firewall is
// named, an older snapshot without the nat table said; elsewhere nothing.
func TestTheGoProbeReadsASitesFirewallFromTheSnapshot(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, "snap")
	bin := filepath.Join(dir, "bin")
	for _, d := range []string{snap, bin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, text string, mode os.FileMode) {
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	calls := filepath.Join(dir, "sudo.log")
	write(filepath.Join(bin, "sudo"), "#!/bin/sh\necho \"sudo $*\" >> "+shellQuote(calls)+"\nexit 1\n", 0o755)
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	oldSnap, oldMark, oldDropin := lmiceroot.SnapshotDir, siteMarkPath, siteDropinPath
	t.Cleanup(func() { lmiceroot.SnapshotDir, siteMarkPath, siteDropinPath = oldSnap, oldMark, oldDropin })
	lmiceroot.SnapshotDir, siteMarkPath, siteDropinPath = snap, filepath.Join(dir, "site"), filepath.Join(dir, "none")
	write(filepath.Join(snap, "taken"), fmt.Sprint(time.Now().Unix()), 0o640)
	write(filepath.Join(snap, "firewall-iptables"), "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-N lmice-site-fwd\n-N lmice-site-in\n-N lmice-site-out\n", 0o640)
	if got := siteFirewallFacts(t.Context()); got != nil {
		t.Fatalf("no site: %q", got)
	}
	write(siteMarkPath, "private = lmice0\nmasquerade = yes\n", 0o644)
	got := strings.Join(siteFirewallFacts(t.Context()), "\n")
	for _, want := range []string{"site=lmice0", "site_firewall_missing=the rules of lmice-site-in (it is empty)", "site_firewall_missing=the jump OUTPUT -o lmice0 -j lmice-site-out", "site_firewall_unread=its nat table"} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	r := parseHealth("os=Linux\n" + got)
	evaluateHealth(&r)
	if r.Status != "critical" || !hasCode(r, "site-firewall-missing") {
		t.Errorf("%+v", r.Findings)
	}
	// The nat table in the snapshot too: no sudo at all, the masquerade judged.
	write(filepath.Join(snap, "firewall-iptables-nat"), "-P POSTROUTING ACCEPT\n-N lmice-site-nat\n-A POSTROUTING -j lmice-site-nat\n", 0o640)
	os.Remove(calls)
	got = strings.Join(siteFirewallFacts(t.Context()), "\n")
	if !strings.Contains(got, "site_firewall_missing=the masquerade in lmice-site-nat") || strings.Contains(got, "site_firewall_unread") {
		t.Errorf("%s", got)
	}
	if asked, _ := os.ReadFile(calls); len(asked) > 0 {
		t.Errorf("sudo was asked although the snapshot is fresh:\n%s", asked)
	}
}

// The held and excluded packages with a newer version in apt's lists,
// each once, as the shell probe's held_waiting.
func TestHeldWaitingIsTheHeldOnesAptCanUpgrade(t *testing.T) {
	up := "Listing...\nrunc/noble-updates 1.2 amd64 [upgradable from: 1.1]\nvim/noble 2 amd64 [upgradable from: 1]\n"
	if got := heldWaiting("vim\n", "docker.io|runc|vim", up); got != "vim|runc" {
		t.Errorf("%q", got)
	}
	if got := heldWaiting("", "docker.io|containerd", up); got != "" {
		t.Errorf("nothing waiting: %q", got)
	}
}
