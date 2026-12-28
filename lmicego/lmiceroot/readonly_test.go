//go:build !windows

package lmiceroot

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A read-only caller asks sudo nothing while the snapshot is fresh (ADR 0123
// part a): ReadAccess says "snapshot" without running sudo, ReadArgv serves
// one nft table out of the ruleset and sends a read the snapshot lacks
// through sudo -n; with no fresh snapshot it is Access, as before.
func TestAReadOnlyCallerAsksSudoNothingWhileTheSnapshotIsFresh(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("needs an account that is not root")
	}
	snap, bin := t.TempDir(), t.TempDir()
	old := SnapshotDir
	SnapshotDir = snap
	t.Cleanup(func() { SnapshotDir = old })
	asked := filepath.Join(bin, "asked")
	os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\necho \"$*\" >> "+asked+"\nexit 1\n"), 0o755)
	ruleset := "table ip filter {\n\tchain INPUT {\n\t}\n}\ntable ip lmice_harden {\n\tchain input {\n\t\ttype filter hook input priority filter - 1; policy accept;\n\t\tcounter packets 7 bytes 420 drop\n\t}\n}\ntable inet ufw {\n}\n"
	os.WriteFile(filepath.Join(snap, "firewall-nft-ruleset"), []byte(ruleset), 0o640)
	os.WriteFile(filepath.Join(snap, "taken"), []byte(fmt.Sprint(time.Now().Unix())), 0o640)
	sudo := filepath.Join(bin, "sudo")
	if a := ReadAccess(context.Background(), sudo); a != "snapshot" {
		t.Fatalf("fresh: %q", a)
	}
	if b, _ := os.ReadFile(asked); len(b) > 0 {
		t.Fatalf("sudo was asked: %s", b)
	}
	table := func(name string) (string, int) {
		argv, err := ReadArgv("snapshot", "firewall", "nft-table", "ip", name)
		if err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(argv[0], argv[1:]...).Output()
		code := 0
		if e, ok := err.(*exec.ExitError); ok {
			code = e.ExitCode()
		}
		return string(out), code
	}
	if out, code := table("lmice_harden"); code != 0 || out != "table ip lmice_harden {\n\tchain input {\n\t\ttype filter hook input priority filter - 1; policy accept;\n\t\tcounter packets 7 bytes 420 drop\n\t}\n}\n" {
		t.Fatalf("one table: %d %q", code, out)
	}
	if out, code := table("nosuch"); code != 1 || out != "" {
		t.Fatalf("a table that is not there: %d %q", code, out)
	}
	if argv, _ := ReadArgv("snapshot", "listeners"); strings.Join(argv[:2], " ") != "sudo -n" {
		t.Fatalf("a read the snapshot lacks: %v", argv)
	}
	os.WriteFile(filepath.Join(snap, "taken"), []byte(fmt.Sprint(time.Now().Add(-time.Hour).Unix())), 0o640)
	if a := ReadAccess(context.Background(), sudo); a != "" {
		t.Fatalf("stale, no sudo: %q", a)
	}
	if b, _ := os.ReadFile(asked); !strings.Contains(string(b), "-n true") {
		t.Fatalf("stale: Access did not ask sudo: %q", b)
	}
}

// caller.sh the same way: lmr_reads=1 and a fresh snapshot ask sudo nothing
// ($lmr is snapshot), one nft table comes out of the ruleset, a read the
// snapshot lacks goes through sudo -n; without lmr_reads, or stale, the
// access check runs as before.
func TestCallerScriptReadOnlyAsksSudoNothingWhileFresh(t *testing.T) {
	if os.Geteuid() == 0 || Installed() {
		t.Skip("needs an account without lmice-root")
	}
	snap, bin := t.TempDir(), t.TempDir()
	log := filepath.Join(bin, "asked")
	os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\necho \"$*\" >> "+log+"\nshift; [ \"$1\" = true ] && exit 0\necho \"through sudo: $*\"\n"), 0o755)
	os.WriteFile(filepath.Join(snap, "firewall-nft-ruleset"), []byte("table ip filter {\n}\ntable ip lmice_harden {\n\tcounter packets 3 bytes 9 drop\n}\n"), 0o640)
	script := strings.ReplaceAll(CallerScript, "/var/lib/lmice-probe", snap)
	run := func(taken int64, prefix, line string) (string, string) {
		os.Remove(log)
		os.WriteFile(filepath.Join(snap, "taken"), []byte(fmt.Sprint(taken)), 0o640)
		cmd := exec.Command("sh", "-c", prefix+script+"\n"+line)
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
		out, _ := cmd.CombinedOutput()
		asked, _ := os.ReadFile(log)
		return string(out), string(asked)
	}
	now := time.Now().Unix()
	out, asked := run(now, SnapshotReadOnly, `echo "lmr=$lmr"; lmroot firewall nft-table ip lmice_harden; echo "exit=$?"; lmroot firewall nft-table ip nosuch; echo "exit=$?"`)
	if asked != "" || out != "lmr=snapshot\ntable ip lmice_harden {\n\tcounter packets 3 bytes 9 drop\n}\nexit=0\nexit=1\n" {
		t.Fatalf("read-only, fresh: %q (sudo asked %q)", out, asked)
	}
	if out, asked := run(now, SnapshotReadOnly, "lmroot memory-slots"); out != "through sudo: dmidecode -t memory\n" || asked != "-n dmidecode -t memory\n" {
		t.Fatalf("a read the snapshot lacks: %q (sudo asked %q)", out, asked)
	}
	if out, asked := run(now, "", `echo "lmr=$lmr"`); out != "lmr=sudo\n" || asked != "-n true\n" {
		t.Fatalf("a script that may change: %q (sudo asked %q)", out, asked)
	}
	if out, asked := run(now-3600, SnapshotReadOnly, `echo "lmr=$lmr"`); out != "lmr=sudo\n" || asked != "-n true\n" {
		t.Fatalf("read-only, stale: %q (sudo asked %q)", out, asked)
	}
}
