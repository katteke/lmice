package main

import (
	"io"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// revoke --user root: a provider's key left in root's own authorized_keys
// (0600, in a folder only root opens) is found and taken out as root, the
// file kept whole and its mode kept; without root nothing is read or
// changed, and another account than root is refused.
func TestRevokeFromRootsOwnFile(t *testing.T) {
	needsPOSIXShell(t)
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen here")
	}
	dir := t.TempDir()
	rootHome := filepath.Join(dir, "root")
	os.MkdirAll(filepath.Join(rootHome, ".ssh"), 0o700)
	provider := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDdEpJEoOPtYtCoErg7UUFK1MuWqiNxaG2u8sc5sD8fF provider-rebuild"
	backup := `command="rrsync -ro /srv",restrict ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEyILnC3FrkERWleKHCaPqwcf315Bo78YZlO0U0ORsBo backup`
	fp, _ := keyFingerprint(provider)
	file := filepath.Join(rootHome, ".ssh", "authorized_keys")
	os.WriteFile(file, []byte(backup+"\n"+provider+"\n"), 0o600)
	bin := filepath.Join(dir, "bin")
	os.MkdirAll(bin, 0o755)
	write := func(name, body string) {
		os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755)
	}
	write("chown", "exit 0")
	home := rootHome
	sh := func(sudo bool, script string) string {
		if sudo {
			write("sudo", `[ "$1" = -n ] && shift; exec "$@"`)
		} else {
			write("sudo", "exit 1")
		}
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = []string{"HOME=" + filepath.Join(dir, "home"), "PATH=" + bin + ":/usr/bin:/bin", "ACCOUNT_HOME=" + home, "AKF_SNAPSHOT=" + filepath.Join(dir, "none"), "AKF_DROPIN=" + filepath.Join(dir, "none"), "SURFACE_RECORD=" + filepath.Join(dir, "none")}
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	find := "FP=" + shellQuote(fp) + "\nU=root\n" + sshAccountFindScript
	if out := sh(false, find); !strings.Contains(out, "noroot=") || strings.Contains(out, "found=") {
		t.Fatalf("without root: %s", out)
	}
	out := sh(true, find)
	a := lineValues(out)
	if a["found"] != file || a["comment"] != "provider-rebuild" || a["done"] != "ok" {
		t.Fatalf("find: %s", out)
	}
	if keyTweakName(a["comment"], fp) != "ssh-key-provider-rebuild" {
		t.Errorf("tweak name: %q", keyTweakName(a["comment"], fp))
	}
	if out := sh(true, "FP="+shellQuote("SHA256:notthere")+"\nU=root\n"+sshAccountFindScript); strings.Contains(out, "found=") {
		t.Errorf("a key not there was found: %s", out)
	}

	vars := "FP=" + shellQuote(fp) + "\nD=2026-12-03\nF=" + shellQuote(file) + "\n"
	if out := sh(false, vars+sshRootRevokeScript); !strings.Contains(out, "noroot=") {
		t.Fatalf("revoke without root: %s", out)
	}
	if raw, _ := os.ReadFile(file); !strings.Contains(string(raw), "provider-rebuild") {
		t.Fatal("without root the file changed")
	}
	out = sh(true, vars+sshRootRevokeScript)
	if !strings.Contains(out, "removed="+file+"|1|"+file+".bak-2026-12-03") || !strings.Contains(out, "done=ok") {
		t.Fatalf("revoke: %s", out)
	}
	raw, _ := os.ReadFile(file)
	kept, _ := os.ReadFile(file + ".bak-2026-12-03")
	if string(raw) != backup+"\n" || !strings.Contains(string(kept), "provider-rebuild") {
		t.Errorf("after %q, kept %q", raw, kept)
	}
	if st, err := os.Stat(file); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("the mode was not kept: %v %v", st.Mode(), err)
	}
	// Twice: nothing left to take out, nothing changed.
	if out := sh(true, vars+sshRootRevokeScript); strings.Contains(out, "removed=") || !strings.Contains(out, "done=ok") {
		t.Errorf("twice: %s", out)
	}

	// --user takes an account name only: a bad one is refused before
	// anything runs (no -d is even read: the name comes first).
	for _, args := range [][]string{{fp, "--user", "../x"}, {fp, "--user", "a b"}, {fp, "--user", "root;id"}, {fp, "--user", "Root"}, {fp, "--user", "$(id)"}, {fp, "--user"}, {fp, "--user", "a234567890123456789012345678901234"}} {
		err := sshRevoke(cli.Options{Devices: []string{"box"}, Config: filepath.Join(dir, "no-such-config")}, args, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "--user takes an account name") {
			t.Errorf("%v: %v", args, err)
		}
	}
	for _, c := range []struct {
		args    []string
		account string
	}{{[]string{fp}, ""}, {[]string{fp, "--user", "root"}, "root"}, {[]string{fp, "--user", "codex", "--why", "x"}, "codex"}, {[]string{fp, "--user", "_svc-1"}, "_svc-1"}} {
		account, rest, err := revokeUserArg(c.args, "u")
		if err != nil || account != c.account || slices.Contains(rest, "--user") {
			t.Errorf("%v: %q %v %v", c.args, account, rest, err)
		}
	}
}

// revoke --user codex: the key in another account's own authorized_keys
// (codex:codex 0600) is found there as root, the plan names codex's file,
// and the change keeps the file's owner and mode; an account that is not
// there is an error, and sshd's AuthorizedKeysFile for it is followed.
func TestRevokeFromAnotherAccount(t *testing.T) {
	needsPOSIXShell(t)
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen here")
	}
	dir := t.TempDir()
	home := filepath.Join(dir, "home", "codex")
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	agent := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDdEpJEoOPtYtCoErg7UUFK1MuWqiNxaG2u8sc5sD8fF old-agent-2026"
	other := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEyILnC3FrkERWleKHCaPqwcf315Bo78YZlO0U0ORsBo codex-now"
	fp, _ := keyFingerprint(agent)
	file := filepath.Join(home, ".ssh", "authorized_keys")
	os.WriteFile(file, []byte(other+"\n"+agent+"\n"), 0o600)
	bin := filepath.Join(dir, "bin")
	os.MkdirAll(bin, 0o755)
	write := func(name, body string) {
		os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755)
	}
	write("sudo", `[ "$1" = -n ] && shift; exec "$@"`)
	write("chown", `echo "$1" >>`+shellQuote(filepath.Join(dir, "chowned")))
	snap := filepath.Join(dir, "sshd-config")
	sh := func(env []string, script string) string {
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = append([]string{"HOME=" + filepath.Join(dir, "me"), "PATH=" + bin + ":/usr/bin:/bin", "AKF_DROPIN=" + filepath.Join(dir, "none"), "SURFACE_RECORD=" + filepath.Join(dir, "none")}, env...)
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	find := "FP=" + shellQuote(fp) + "\nU=codex\n" + sshAccountFindScript
	os.WriteFile(snap, []byte("authorizedkeysfile .ssh/authorized_keys /etc/ssh/authorized_keys/%u\n"), 0o644)
	raw := sh([]string{"ACCOUNT_HOME=" + home, "AKF_SNAPSHOT=" + snap}, find)
	plan, err := accountRevokePlan("vps", fp, "codex", raw)
	if err != nil || !slices.Equal(plan.files, []string{file}) || plan.name != "ssh-key-old-agent-2026" || !slices.Equal(plan.akf, []string{file, "/etc/ssh/authorized_keys/codex"}) {
		t.Fatalf("plan %+v %v from %s", plan, err, raw)
	}
	q := plan.question("vps", fp, "nobody confirmed whose", "2026-12-12")
	if !strings.Contains(q, "out of codex's "+file+" on vps") || strings.Contains(q, "does not read") || !strings.Contains(q, "ssh-key-old-agent-2026") {
		t.Errorf("question: %s", q)
	}
	// sshd reads only /etc/ssh/authorized_keys/%u: the plan says so.
	os.WriteFile(snap, []byte("authorizedkeysfile /etc/ssh/authorized_keys/%u\n"), 0o644)
	plan, _ = accountRevokePlan("vps", fp, "codex", sh([]string{"ACCOUNT_HOME=" + home, "AKF_SNAPSHOT=" + snap}, find))
	if q := plan.question("vps", fp, "x", "2026-12-12"); !strings.Contains(q, "sshd does not read it now") {
		t.Errorf("question without the home file read: %s", q)
	}
	// No such account here: an error, nothing planned.
	raw = sh([]string{"AKF_SNAPSHOT=" + snap}, "FP="+shellQuote(fp)+"\nU=nosuchaccount-lmice\n"+sshAccountFindScript)
	if _, err := accountRevokePlan("vps", fp, "nosuchaccount-lmice", raw); err == nil || !strings.Contains(err.Error(), "no account nosuchaccount-lmice") {
		t.Errorf("no account: %v %s", err, raw)
	}
	// The change: the line moved out, the file kept whole, owner and mode kept.
	owner := "1001:1001"
	write("stat", `case "$2" in %u:%g) echo `+owner+` ;; *) exec /usr/bin/stat "$@" ;; esac`)
	out := sh(nil, "FP="+shellQuote(fp)+"\nD=2026-12-12\nF="+shellQuote(file)+"\n"+sshRootRevokeScript)
	if !strings.Contains(out, "removed="+file+"|1|"+file+".bak-2026-12-12") || !strings.Contains(out, "done=ok") {
		t.Fatalf("revoke: %s", out)
	}
	after, _ := os.ReadFile(file)
	kept, _ := os.ReadFile(file + ".bak-2026-12-12")
	if string(after) != other+"\n" || string(kept) != other+"\n"+agent+"\n" {
		t.Errorf("after %q kept %q", after, kept)
	}
	if chowned, _ := os.ReadFile(filepath.Join(dir, "chowned")); strings.TrimSpace(string(chowned)) != owner {
		t.Errorf("chown %q, want the file's own owner %s", chowned, owner)
	}
	if st, err := os.Stat(file); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("the mode was not kept: %v", err)
	}
}
