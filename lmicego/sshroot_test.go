package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// allow and revoke on a head, whose sshd reads every account's keys from
// root's file: the find script names that file, the root scripts change it
// as root (a stand-in sudo here, never the machine's) and record the login
// surface, and without root they change nothing and the owner's step is
// said.
func TestAllowAndRevokeWriteRootsKeyFile(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	keydir := filepath.Join(dir, "authorized_keys")
	os.MkdirAll(keydir, 0o755)
	snap := filepath.Join(dir, "sshd-config")
	os.WriteFile(snap, []byte("port 22\nauthorizedkeysfile "+keydir+"/%u\n"), 0o640)
	line := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDdEpJEoOPtYtCoErg7UUFK1MuWqiNxaG2u8sc5sD8fF laptop"
	fp, _ := keyFingerprint(line)
	me := os.Getenv("USER")
	if out, err := exec.Command("id", "-un").Output(); err == nil {
		me = strings.TrimSpace(string(out))
	}
	file := filepath.Join(keydir, me)
	os.WriteFile(file, []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEyILnC3FrkERWleKHCaPqwcf315Bo78YZlO0U0ORsBo owner"), 0o644)
	// A sudo that runs the command as this account (root: yes), or refuses.
	bin := filepath.Join(dir, "bin")
	os.MkdirAll(bin, 0o755)
	write := func(name, body string) {
		os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755)
	}
	write("chown", "exit 0")
	write("install", `for a; do d=$a; done; mkdir -p "$d"`)
	probe := filepath.Join(dir, "lmice-probe")
	os.WriteFile(probe, []byte("#!/bin/sh\necho \"$*\" >> "+filepath.Join(dir, "recorded")+"\n"), 0o755)
	record := filepath.Join(dir, "login-surface")
	os.WriteFile(record, []byte("sudoers x\n"), 0o644)
	sh := func(sudo bool, script string) string {
		if sudo {
			write("sudo", `[ "$1" = -n ] && shift; exec "$@"`)
		} else {
			write("sudo", "exit 1")
		}
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = []string{"HOME=" + home, "PATH=" + bin + ":/usr/bin:/bin", "AKF_SNAPSHOT=" + snap, "AKF_DROPIN=" + filepath.Join(dir, "none"), "SURFACE_PROBE=" + probe, "SURFACE_RECORD=" + record}
		out, _ := cmd.CombinedOutput()
		return string(out)
	}

	find := parseKeyFind("head", sh(false, "FP="+shellQuote(fp)+"\n"+sshFindScript))
	if find.rootFile() != file || len(find.authorized()) != 0 {
		t.Fatalf("find: %+v", find)
	}
	vars := "FP=" + shellQuote(fp) + "\nLINE=" + shellQuote(line) + "\nD=2026-11-17\nF=" + shellQuote(file) + "\n"
	if out := sh(false, vars+sshRootAddScript); !strings.Contains(out, "noroot=") {
		t.Fatalf("without root: %s", out)
	}
	if raw, _ := os.ReadFile(file); strings.Contains(string(raw), "laptop") {
		t.Fatal("without root the file changed")
	}
	out := sh(true, vars+sshRootAddScript)
	if !strings.Contains(out, "added="+file+"|"+file+".bak-2026-11-17") || !strings.Contains(out, "surface=recorded") {
		t.Fatalf("add: %s", out)
	}
	raw, _ := os.ReadFile(file)
	if string(raw) != "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEyILnC3FrkERWleKHCaPqwcf315Bo78YZlO0U0ORsBo owner\n"+line+"\n" {
		t.Errorf("the file: %q", raw)
	}
	if rec, _ := os.ReadFile(filepath.Join(dir, "recorded")); string(rec) != "login-surface record\n" {
		t.Errorf("the surface: %q", rec)
	}
	if out := sh(true, vars+sshRootAddScript); !strings.Contains(out, "already="+file) {
		t.Errorf("twice: %s", out)
	}
	find = parseKeyFind("head", sh(false, "FP="+shellQuote(fp)+"\n"+sshFindScript))
	if got := find.authorized(); len(got) != 1 || got[0] != file || find.line != line {
		t.Errorf("found: %+v", find)
	}

	// revoke: refused without root, then the line out, the file kept.
	rvars := "FP=" + shellQuote(fp) + "\nD=2026-11-18\nF=" + shellQuote(file) + "\n"
	if out := sh(false, rvars+sshRootRevokeScript); !strings.Contains(out, "noroot=") {
		t.Fatalf("revoke without root: %s", out)
	}
	out = sh(true, rvars+sshRootRevokeScript)
	if !strings.Contains(out, "removed="+file+"|1|"+file+".bak-2026-11-18") || !strings.Contains(out, "done=ok") {
		t.Fatalf("revoke: %s", out)
	}
	raw, _ = os.ReadFile(file)
	kept, _ := os.ReadFile(file + ".bak-2026-11-18")
	if strings.Contains(string(raw), "laptop") || !strings.Contains(string(raw), "owner") || !strings.Contains(string(kept), "laptop") {
		t.Errorf("after revoke %q, kept %q", raw, kept)
	}

	// The owner's step, said when the head has no root: lines to paste.
	err := rootStepRefused("vps", "ops", file, "lmice", []string{"sudo cp -p a b", probeRecord})
	for _, want := range []string{"root's file", "has no root there", "your own terminal on vps", "sudo asks your password", probeRecord, "Nothing changed"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %v", want, err)
		}
	}
}

// fleet reach on a head puts the PC's key in root's file sshd reads, and a
// key there already (the runbook's reach key, given at --head-key) is
// enough; elsewhere it stays with the account's own file.
func TestFleetReachUsesRootsKeyFileOnAHead(t *testing.T) {
	head := keyFind{home: "/home/lmice", akf: []string{"/etc/ssh/authorized_keys/lmice"}}
	if root, already := reachKeyFile(head); root != "/etc/ssh/authorized_keys/lmice" || already != "" {
		t.Errorf("not there yet: %q %q", root, already)
	}
	head.files = []string{"/etc/ssh/authorized_keys/lmice"}
	if _, already := reachKeyFile(head); already != "/etc/ssh/authorized_keys/lmice" {
		t.Errorf("there: %q", already)
	}
	home := keyFind{home: "/home/a", files: []string{"/home/a/.ssh/authorized_keys"}, akf: []string{"/home/a/.ssh/authorized_keys"}}
	if root, already := reachKeyFile(home); root != "" || already != "" {
		t.Errorf("a home file: %q %q", root, already)
	}
	if root, _ := reachKeyFile(keyFind{err: "no answer", akf: head.akf}); root != "" {
		t.Error("a search that did not answer")
	}
	lines := rootKeyLines("/etc/ssh/authorized_keys/lmice", `from="10.78.0.2",restrict ssh-ed25519 AAAA pc`, "2026-11-17")
	if len(lines) != 3 || !strings.Contains(lines[1], `'from="10.78.0.2",restrict ssh-ed25519 AAAA pc' | sudo tee -a /etc/ssh/authorized_keys/lmice`) || lines[2] != probeRecord {
		t.Errorf("the owner's lines: %q", lines)
	}
}

// Without a known AuthorizedKeysFile, allow and revoke stay with the
// account's own files, as before.
func TestFindWithoutRootsFileIsTheHome(t *testing.T) {
	k := keyFind{home: "/home/a", files: []string{"/home/a/.ssh/authorized_keys", "/home/a/.ssh/id.pub"}}
	if k.rootFile() != "" || len(k.authorized()) != 1 {
		t.Errorf("%+v", k)
	}
	k.akf = []string{"/home/a/.ssh/authorized_keys", "/etc/ssh/authorized_keys/a"}
	if k.rootFile() != "" {
		t.Error("a home file sshd still reads: allow writes there")
	}
}
