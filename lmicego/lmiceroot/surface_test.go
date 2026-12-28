//go:build !windows

package lmiceroot

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// surfaceFiles points the surface's files at a folder of its own, with a
// sudoers, one sudoers.d rule and root's key file for ops.
func surfaceFiles(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	old := []string{sudoersFile, sudoersDir, rootKeysDir, SurfaceRecord, BackupRecipient, SnapshotDir}
	oldParts := rootPartsDirs
	t.Cleanup(func() {
		sudoersFile, sudoersDir, rootKeysDir, SurfaceRecord, BackupRecipient, SnapshotDir = old[0], old[1], old[2], old[3], old[4], old[5]
		rootPartsDirs = oldParts
	})
	sudoersFile, sudoersDir, rootKeysDir = filepath.Join(dir, "sudoers"), filepath.Join(dir, "sudoers.d"), filepath.Join(dir, "keys")
	SurfaceRecord, BackupRecipient, SnapshotDir = filepath.Join(dir, "etc-linuxmice", "login-surface"), filepath.Join(dir, "etc-linuxmice", "backup-recipient"), filepath.Join(dir, "snap")
	rootPartsDirs = []string{filepath.Join(dir, "wireguard"), filepath.Join(dir, "etc-linuxmice")}
	for path, text := range map[string]string{
		sudoersFile: "root ALL=(ALL:ALL) ALL\n",
		filepath.Join(sudoersDir, "90-lmice-ops"):      "ops ALL=(ALL:ALL) ALL\n",
		filepath.Join(rootKeysDir, "ops"):              "ssh-ed25519 AAAA ops\n",
		filepath.Join(dir, "wireguard", "lmice0.conf"): "[Interface]\nPrivateKey = secret\n",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(SnapshotDir, 0o750); err != nil {
		t.Fatal(err)
	}
	return dir
}

const ufwStatus = `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), deny (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
51820/udp                  ALLOW IN    Anywhere
22/tcp on lmice0           ALLOW IN    10.78.0.2
443/tcp on lmice0          ALLOW IN    10.78.0.0/24
`

func surfaceMap(t *testing.T, text string) map[string]string {
	t.Helper()
	m := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		name, sum, ok := strings.Cut(line, " ")
		if !ok || len(sum) != 64 && sum != "none" {
			t.Fatalf("not a surface line: %q", line)
		}
		m[name] = sum
	}
	return m
}

func TestTheLoginSurfaceNamesEachPart(t *testing.T) {
	dir := surfaceFiles(t)
	text, err := LoginSurface("port 22\nauthorizedkeysfile /etc/ssh/authorized_keys/%u\n", ufwStatus)
	if err != nil {
		t.Fatal(err)
	}
	before := surfaceMap(t, text)
	for _, part := range []string{"sudoers", "keys:ops", "sshd", "ufw-ssh"} {
		if before[part] == "" || before[part] == "none" {
			t.Errorf("%s missing: %s", part, text)
		}
	}
	// A kept copy beside the files changes nothing; what sudo and sshd read does.
	os.WriteFile(filepath.Join(sudoersDir, "90-lmice-ops.bak-2026-11-17"), []byte("x"), 0o440)
	os.WriteFile(filepath.Join(rootKeysDir, "ops.bak-2026-11-17"), []byte("x"), 0o644)
	same, _ := LoginSurface("port 22\nauthorizedkeysfile /etc/ssh/authorized_keys/%u\n", ufwStatus+"80/tcp  ALLOW IN  Anywhere\n")
	if same != text {
		t.Errorf("kept copies or another port's rule changed the surface:\n%s\n%s", text, same)
	}
	os.WriteFile(filepath.Join(sudoersDir, "91-other"), []byte("evil ALL=(ALL) NOPASSWD: ALL\n"), 0o440)
	os.WriteFile(filepath.Join(rootKeysDir, "ops"), []byte(""), 0o644)
	os.WriteFile(filepath.Join(rootKeysDir, "mallory"), []byte("ssh-ed25519 BBBB m\n"), 0o644)
	after, _ := LoginSurface("port 22\nauthorizedkeysfile .ssh/authorized_keys\n", strings.Replace(ufwStatus, "22/tcp on lmice0           ALLOW IN    10.78.0.2\n", "", 1))
	now := surfaceMap(t, after)
	for _, part := range []string{"sudoers", "keys:ops", "sshd", "ufw-ssh"} {
		if now[part] == before[part] {
			t.Errorf("%s did not change", part)
		}
	}
	if now["keys:mallory"] == "" {
		t.Errorf("a new key file is not named: %s", after)
	}
	_ = dir
}

func TestUfwSSHKeepsTheRulesThatReachSSH(t *testing.T) {
	got := ufwSSH(ufwStatus+"Anywhere on lmice0         ALLOW IN    10.78.0.0/24\n2000:2300/tcp  DENY IN  Anywhere\nOpenSSH (v6)  ALLOW IN Anywhere (v6)\n", []int{22, 2222})
	for _, want := range []string{"Status: active", "Default: deny (incoming)", "22/tcp on lmice0", "Anywhere on lmice0", "2000:2300/tcp", "OpenSSH (v6)"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	for _, not := range []string{"51820/udp", "443/tcp", "Logging"} {
		if strings.Contains(got, not) {
			t.Errorf("%q kept: %q", not, got)
		}
	}
	if ufwSSH("", []int{22}) != "" {
		t.Error("no ufw is no rule")
	}
}

func TestRecordWritesTheRecordAndTheSnapshotsCopy(t *testing.T) {
	dir := sandbox(t)
	surfaceFiles(t)
	fake(t, dir, "sshd", "echo 'port 22'")
	fake(t, dir, "ufw", "cat <<'E'\n"+ufwStatus+"E")
	// A setup run's umask 077 must not hide the snapshot's copy from its readers.
	defer syscall.Umask(syscall.Umask(0o077))
	code, out, errs := run(nil, "login-surface", "record")
	if code != 0 || !strings.Contains(out, "recorded=") {
		t.Fatalf("exit %d: %s %s", code, out, errs)
	}
	rec, _ := os.ReadFile(SurfaceRecord)
	snap, _ := os.ReadFile(filepath.Join(SnapshotDir, SurfaceFile))
	if len(rec) == 0 || string(rec) != string(snap) {
		t.Fatalf("record %q, snapshot %q", rec, snap)
	}
	if info, _ := os.Stat(SurfaceRecord); info.Mode().Perm() != 0o644 {
		t.Errorf("record mode %v", info.Mode())
	}
	if info, _ := os.Stat(filepath.Join(SnapshotDir, SurfaceFile)); info.Mode().Perm() != 0o640 {
		t.Errorf("snapshot copy mode %v, want 0640", info.Mode())
	}
	// A record is a change: in lmice-root's change log.
	log, _ := os.ReadFile(LogPath)
	if !strings.Contains(string(log), "login-surface record") {
		t.Errorf("not in the change log: %s", log)
	}
	// show is a read: nothing written, nothing logged again.
	code, shown, _ := run(nil, "login-surface", "show")
	if code != 0 || shown != string(rec) {
		t.Errorf("show: %d %q", code, shown)
	}
	if code, _, _ := run(nil, "login-surface", "write", "/etc/passwd"); code != 2 {
		t.Errorf("another word is refused, got %d", code)
	}
}

func TestRootPartsAreEncryptedOnlyToRootsRecipient(t *testing.T) {
	dir := sandbox(t)
	surfaceFiles(t)
	var got []byte
	encrypt := encryptTo
	t.Cleanup(func() { encryptTo = encrypt })
	encryptTo = func(_ context.Context, recipients string, in io.Reader) ([]byte, error) {
		got, _ = io.ReadAll(in)
		return []byte("age-encryption.org/v1\n"), nil
	}
	file := filepath.Join(SnapshotDir, RootPartsFile)
	// No recipient: nothing.
	if err := takeRootParts(context.Background()); err != nil || exists(file) {
		t.Fatalf("without a recipient: %v %v", err, exists(file))
	}
	os.MkdirAll(filepath.Dir(BackupRecipient), 0o755)
	os.WriteFile(BackupRecipient, []byte("age1xyz\n"), 0o666)
	os.Chmod(BackupRecipient, 0o666)
	if err := takeRootParts(context.Background()); err == nil || exists(file) {
		t.Fatalf("a recipient others may change is refused: %v", err)
	}
	os.Chmod(BackupRecipient, 0o644)
	if err := takeRootParts(context.Background()); err != nil || !exists(file) {
		t.Fatalf("with root's recipient: %v", err)
	}
	names := map[string]string{}
	tr := tar.NewReader(bytes.NewReader(got))
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		b, _ := io.ReadAll(tr)
		names[filepath.Base(h.Name)] = string(b)
	}
	if !strings.Contains(names["lmice0.conf"], "PrivateKey") || names["backup-recipient"] == "" {
		t.Errorf("the tar holds %v", names)
	}
	_ = dir
}

func TestRootPartsTakeTheOwnersAuthority(t *testing.T) {
	dir := t.TempDir()
	surfaceFiles(t)
	var got []byte
	encrypt := encryptTo
	t.Cleanup(func() { encryptTo = encrypt })
	encryptTo = func(_ context.Context, recipients string, in io.Reader) ([]byte, error) {
		got, _ = io.ReadAll(in)
		return []byte("age-encryption.org/v1\n"), nil
	}
	oldOwner, oldPasswd := BackupOwner, passwdFile
	t.Cleanup(func() { BackupOwner, passwdFile = oldOwner, oldPasswd })
	BackupOwner, passwdFile = filepath.Join(filepath.Dir(BackupRecipient), "backup-owner"), filepath.Join(dir, "passwd")
	home := filepath.Join(dir, "home", "ops")
	uid := os.Getuid()
	os.WriteFile(passwdFile, []byte(fmt.Sprintf("ops:x:%d:%d::%s:/bin/bash\n", uid, os.Getgid(), home)), 0o644)
	os.MkdirAll(filepath.Dir(BackupRecipient), 0o755)
	os.WriteFile(BackupRecipient, []byte("age1xyz\n"), 0o644)
	old := trustedUID
	t.Cleanup(func() { trustedUID = old })
	trustedUID = uint32(uid)
	take := func() map[string]*tar.Header {
		t.Helper()
		got = nil
		if err := takeRootParts(context.Background()); err != nil {
			t.Fatalf("take: %v", err)
		}
		held := map[string]*tar.Header{}
		tr := tar.NewReader(bytes.NewReader(got))
		for {
			h, err := tr.Next()
			if err != nil {
				break
			}
			held[h.Name] = h
		}
		return held
	}
	// No owner named, or no folder yet: the parts as before.
	if held := take(); len(held) == 0 {
		t.Fatal("no parts")
	}
	os.WriteFile(BackupOwner, []byte("ops\n"), 0o644)
	ca := filepath.Join(home, ".config", "linuxmice", "ca")
	key := strings.TrimPrefix(filepath.Join(ca, "ca.key"), "/")
	if held := take(); held[key] != nil {
		t.Fatal("a folder that is not there is taken")
	}
	os.MkdirAll(ca, 0o700)
	os.WriteFile(filepath.Join(ca, "ca.key"), []byte("not a real key"), 0o600)
	os.WriteFile(filepath.Join(ca, "ca.crt"), []byte("crt"), 0o644)
	held := take()
	if h, d := held[key], held[strings.TrimPrefix(ca, "/")+"/"]; h == nil || h.Uname != "ops" || h.Uid != uid || h.Mode != 0o600 || d == nil || d.Mode != 0o700 || d.Uname != "ops" {
		t.Fatalf("the owner's authority: %+v", held)
	}
	// lmice https's site list beside it, as the owner's file alone.
	sites := filepath.Join(home, ".config", "linuxmice", "https.toml")
	os.WriteFile(sites, []byte("[[site]]\nname = \"gui\"\n"), 0o600)
	held = take()
	if h := held[strings.TrimPrefix(sites, "/")]; h == nil || h.Uname != "ops" || h.Mode != 0o600 || held[strings.TrimPrefix(filepath.Dir(sites), "/")+"/"] != nil {
		t.Fatalf("the site list: %+v", held)
	}
	os.Remove(sites)
	os.Symlink("/etc/shadow", sites)
	if err := takeRootParts(context.Background()); err == nil || exists(filepath.Join(SnapshotDir, RootPartsFile)) {
		t.Errorf("a linked site list is refused and no copy kept: %v", err)
	}
	os.Remove(sites)
	// lmice.toml beside it, the owner's settings in one file, the same way.
	settings := filepath.Join(home, ".config", "linuxmice", "lmice.toml")
	os.WriteFile(settings, []byte("[https]\n"), 0o600)
	if h := take()[strings.TrimPrefix(settings, "/")]; h == nil || h.Uname != "ops" || h.Mode != 0o600 {
		t.Fatal("lmice.toml is not taken")
	}
	os.Remove(settings)
	os.Symlink("/etc/shadow", settings)
	if err := takeRootParts(context.Background()); err == nil || exists(filepath.Join(SnapshotDir, RootPartsFile)) {
		t.Errorf("a linked lmice.toml is refused and no copy kept: %v", err)
	}
	os.Remove(settings)
	// A link in its place is refused, the copy goes.
	os.Symlink("/etc", filepath.Join(ca, "evil"))
	if held := take(); held[strings.TrimPrefix(filepath.Join(ca, "evil"), "/")] != nil {
		t.Error("a link was followed")
	}
	os.RemoveAll(ca)
	os.Symlink(filepath.Join(dir, "elsewhere"), ca)
	os.MkdirAll(filepath.Join(dir, "elsewhere"), 0o700)
	if err := takeRootParts(context.Background()); err == nil || exists(filepath.Join(SnapshotDir, RootPartsFile)) {
		t.Errorf("a linked folder is refused and no copy kept: %v", err)
	}
	// A name that is no account here is said.
	os.WriteFile(BackupOwner, []byte("nobody-here\n"), 0o644)
	if err := takeRootParts(context.Background()); err == nil {
		t.Error("an owner who is no account here")
	}
}
