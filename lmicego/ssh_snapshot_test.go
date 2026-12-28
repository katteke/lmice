//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The SSH servers' read (lmice ssh, intrusion and steps, each in every
// Attention run) asks sudo nothing while the probe service's snapshot is
// fresh and holds sshd -T (ADR 0123 part a): sshd -T's answer comes from it
// and the rest runs as the account. A snapshot without it sends that one
// read through sudo -n; a stale one asks sudo -n true once, never twice;
// keys-only reads live, as it changes what it read. Nothing here reads the
// machine: a stand-in sudo, sshd, docker and systemctl, and a config file of
// the test's own.
func TestTheSSHReadAsksSudoNothingWhileTheSnapshotIsFresh(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("needs an account that is not root")
	}
	base, snap, bin, home := testSnapshotDir, t.TempDir(), t.TempDir(), t.TempDir()
	asked, ran := filepath.Join(bin, "asked"), filepath.Join(bin, "ran")
	stub := func(name, body string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stub("sudo", `echo "$*" >> `+asked+`; exit 1`)
	stub("sshd", `case "$1" in -V) echo 'OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024' >&2 ;; -T) echo "sshd -T" >> `+ran+`; echo 'sshd: no hostkeys available -- exiting.' >&2; exit 1 ;; esac`)
	stub("docker", `exit 0`)
	stub("systemctl", `echo loaded`)
	config := filepath.Join(home, "sshd_config")
	os.WriteFile(config, []byte("PasswordAuthentication no\n"), 0o644)
	run := func(readOnly bool, taken time.Time, sshdT string) (string, string, string) {
		os.Remove(asked)
		os.Remove(ran)
		os.WriteFile(filepath.Join(snap, "taken"), []byte(fmt.Sprint(taken.Unix())), 0o640)
		os.Remove(filepath.Join(snap, "sshd-config"))
		if sshdT != "" {
			os.WriteFile(filepath.Join(snap, "sshd-config"), []byte(sshdT), 0o640)
		}
		cmd := exec.Command("sh", "-c", strings.ReplaceAll(sshRead(readOnly), base, snap))
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + home, "SSHD_CONFIG=" + config}
		out, _ := cmd.CombinedOutput()
		a, _ := os.ReadFile(asked)
		r, _ := os.ReadFile(ran)
		return string(out), string(a), string(r)
	}
	now := time.Now()
	out, a, r := run(true, now, "port 22\npasswordauthentication no\nkbdinteractiveauthentication no\npermitrootlogin without-password\n")
	if a != "" || r != "" || !strings.Contains(out, "ssh_as=snapshot\n") || !strings.Contains(out, "ssh_t=host|passwordauthentication|no\n") || !strings.Contains(out, "ssh_done=ok") {
		t.Fatalf("fresh, with sshd -T: sudo asked %q, sshd -T ran %q:\n%s", a, r, out)
	}
	f := parseSSHFacts("box", out)
	if f.readAs != "snapshot" || len(f.servers) != 1 || f.servers[0].Source != "sshd -T" || f.servers[0].Password.Value != "no" || f.servers[0].Password.SetIn != config+":1" {
		t.Fatalf("read from the snapshot: %q %+v", f.readAs, f.servers)
	}
	if out, a, r = run(true, now, ""); a != "-n sshd -T\n" || r != "sshd -T\n" || !strings.Contains(out, "ssh_as=snapshot\n") || !strings.Contains(out, "ssh_t_error=host|sshd: no hostkeys available") {
		t.Fatalf("fresh, without sshd -T: sudo asked %q, sshd -T ran %q:\n%s", a, r, out)
	}
	if out, a, _ = run(true, now.Add(-time.Hour), "passwordauthentication no\n"); a != "-n true\n" || !strings.Contains(out, "ssh_as=account\n") {
		t.Fatalf("stale: sudo asked %q:\n%s", a, out)
	}
	if out, a, _ = run(false, now, "passwordauthentication no\n"); a != "-n true\n" || !strings.Contains(out, "ssh_as=account\n") {
		t.Fatalf("keys-only's read: sudo asked %q:\n%s", a, out)
	}
	// Docker this account may not ask: through sudo -n, that read only.
	stub("docker", `exit 1`)
	if out, a, _ = run(true, now, "passwordauthentication no\n"); a != "-n docker ps -q\n" || !strings.Contains(out, "ssh_containers=no-access\n") {
		t.Fatalf("docker closed to the account: sudo asked %q:\n%s", a, out)
	}
}
