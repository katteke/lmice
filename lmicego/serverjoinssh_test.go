package main

import (
	"crypto/hmac"
	knownsha1 "crypto/sha1"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Every ssh of a join reads no config, logs in with the resolved account
// and port and the identities alone, trusts the pinned host key alone and
// offers a post-quantum key exchange alone.
func TestServerJoinSSHReadsNoConfig(t *testing.T) {
	was := serverJoinKex
	t.Cleanup(func() { serverJoinKex = was })
	serverJoinKex = func() (string, error) { return "mlkem768x25519-sha256,sntrup761x25519-sha512", nil }
	r := serverJoinRequest{Target: "vps", Host: "10.78.0.1", Port: 2222, User: "admin", HostKeys: []string{testJoinHostKey}, Identities: []string{`C:\Users\x\.ssh\k`}}
	if _, err := serverJoinSSHArgs(r); err == nil {
		t.Error("ssh without its known_hosts")
	}
	if err := serverJoinWriteKnown(&r, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	args, err := serverJoinSSHArgs(r)
	if err != nil {
		t.Fatal(err)
	}
	if args[0] != "-F" || args[1] != "none" {
		t.Errorf("not -F none first: %q", args)
	}
	line := strings.Join(args, " ")
	for _, want := range []string{"-i " + `C:\Users\x\.ssh\k`, "IdentitiesOnly=yes", `UserKnownHostsFile="` + filepath.ToSlash(r.known) + `"`, "GlobalKnownHostsFile=none", "StrictHostKeyChecking=yes", "KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512", "SecurityKeyProvider=internal", "PKCS11Provider=none", "BatchMode=yes", "PermitLocalCommand=no", "-p 2222 -l admin"} {
		if !strings.Contains(line, want) {
			t.Errorf("no %q in %s", want, line)
		}
	}
	if strings.Count(line, "-F ") != 1 || strings.Contains(line, "ProxyCommand") {
		t.Errorf("%s", line)
	}
	b, _ := os.ReadFile(r.known)
	if string(b) != serverJoinHostAlias+" "+testJoinHostKey+"\n" {
		t.Errorf("known_hosts: %q", b)
	}
	// Its environment names none of the owner's variables.
	for _, v := range serverJoinSSHEnv() {
		name, _, _ := strings.Cut(v, "=")
		if !slices.Contains([]string{"SystemRoot", "ProgramData", "PSModulePath"}, name) {
			t.Errorf("%s in ssh's environment", v)
		}
	}
	// An ssh without a post-quantum key exchange is refused.
	if _, err := serverJoinPQKex("curve25519-sha256 ecdh-sha2-nistp256", "ssh.exe"); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Errorf("%v", err)
	}
	if got, err := serverJoinPQKex("curve25519-sha256 sntrup761x25519-sha512@openssh.com", "ssh.exe"); err != nil || got != "sntrup761x25519-sha512@openssh.com" {
		t.Errorf("%q %v", got, err)
	}
}

// The owner's own step resolves an alias with ssh -G and takes the host
// key his known_hosts pins; a proxy is refused, as the administrator's ssh
// runs none.
func TestServerJoinResolvesTheAlias(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	key := filepath.Join(home, ".ssh", "vps_ed25519")
	os.WriteFile(key, nil, 0o600)
	// A hashed line, as HashKnownHosts writes it, and a revoked key.
	salt := []byte("0123456789abcdefghij")
	m := hmac.New(knownsha1.New, salt)
	m.Write([]byte("[10.78.0.1]:2222"))
	hashed := "|1|" + base64.StdEncoding.EncodeToString(salt) + "|" + base64.StdEncoding.EncodeToString(m.Sum(nil))
	other := strings.Replace(testJoinHostKey, "AAAAAAAA", "AAAAAAAB", 1)
	known := hashed + " " + testJoinHostKey + "\n@revoked [10.78.0.1]:2222 " + other + "\n[10.78.0.1]:2222 " + other + "\n*.example " + testJoinHostKey + "\n"
	os.WriteFile(filepath.Join(home, ".ssh", "known_hosts"), []byte(known), 0o600)
	was := serverJoinSSHConfig
	t.Cleanup(func() { serverJoinSSHConfig = was })
	config := "user admin\nhostname 10.78.0.1\nport 2222\nidentityfile ~/.ssh/vps_ed25519\nidentityfile ~/.ssh/id_rsa\nuserknownhostsfile ~/.ssh/known_hosts ~/.ssh/known_hosts2\nproxycommand none\n"
	serverJoinSSHConfig = func(string) (string, error) { return config, nil }
	r := serverJoinRequest{Target: "admin@vps", Name: "laptop", Private: "lmice0"}
	if err := serverJoinResolve(&r); err != nil {
		t.Fatal(err)
	}
	if r.Host != "10.78.0.1" || r.Port != 2222 || r.User != "admin" || len(r.Identities) != 1 || r.Identities[0] != key || len(r.HostKeys) != 1 || r.HostKeys[0] != testJoinHostKey {
		t.Errorf("%+v", r)
	}
	if err := r.checkResolved(); err != nil {
		t.Error(err)
	}
	config = strings.Replace(config, "proxycommand none", "proxycommand nc %h %p", 1)
	if err := serverJoinResolve(&r); err == nil || !strings.Contains(err.Error(), "does not run a proxy") {
		t.Errorf("a proxy: %v", err)
	}
	// No host key pinned: refused before any SSH.
	os.Remove(filepath.Join(home, ".ssh", "known_hosts"))
	config = strings.Replace(config, "proxycommand nc %h %p", "proxycommand none", 1)
	if err := serverJoinResolve(&r); err == nil || !strings.Contains(err.Error(), "no host key is pinned") {
		t.Errorf("no host key: %v", err)
	}
}

// The administrator's step checks what reaches ssh's command line.
func TestServerJoinStepChecksTheResolvedRequest(t *testing.T) {
	good := serverJoinRequest{Target: "admin@vps", Host: "10.78.0.1", Port: 22, User: "admin", HostKeys: []string{testJoinHostKey}}
	if err := good.checkResolved(); err != nil {
		t.Fatal(err)
	}
	// Post-quantum composite and ES384 host keys (OpenSSH 10.6/10.7) are accepted.
	for _, key := range []string{
		"ssh-mldsa44-ed25519 " + strings.Repeat("A", 2000),
		"ssh-mldsa87-p384 " + strings.Repeat("B", 3600) + "==",
		"sk-ecdsa-sha2-nistp384@openssh.com " + strings.Repeat("C", 180),
	} {
		r := serverJoinRequest{Target: "admin@vps", Host: "10.78.0.1", Port: 22, User: "admin", HostKeys: []string{key}}
		if err := r.checkResolved(); err != nil {
			t.Errorf("rejected valid host key %s: %v", key[:24], err)
		}
	}
	for _, bad := range []serverJoinRequest{
		{Host: "-oProxyCommand=calc", Port: 22, User: "admin", HostKeys: good.HostKeys},
		{Host: "10.78.0.1", Port: 0, User: "admin", HostKeys: good.HostKeys},
		{Host: "10.78.0.1", Port: 22, User: "-l", HostKeys: good.HostKeys},
		{Host: "10.78.0.1", Port: 22, User: "admin"},
		{Host: "10.78.0.1", Port: 22, User: "admin", HostKeys: []string{"ssh-ed25519 AAAA\nx"}},
		{Host: "10.78.0.1", Port: 22, User: "admin", HostKeys: good.HostKeys, Identities: []string{"relative"}},
	} {
		if err := bad.checkResolved(); err == nil {
			t.Errorf("taken: %+v", bad)
		}
	}
	// The step's folder must be lmice's own name in ProgramData.
	for _, dir := range []string{`C:\Users\x\AppData\Local\Temp\lmice-join-0123456789abcdef`, filepath.Join(windowsFolder("ProgramData"), "other")} {
		if err := serverJoinElevated(serverJoinElevatedArgs{dir: dir, request: "{}"}); err == nil {
			t.Errorf("%s taken", dir)
		}
	}
}

// The step's command line, quoted as a Windows program reads it back.
func TestWindowsCommandLine(t *testing.T) {
	for in, want := range map[string]string{
		"plain":                     "plain",
		"":                          `""`,
		"two words":                 `"two words"`,
		`{"a":"b c"}`:               `"{\"a\":\"b c\"}"`,
		`C:\Program Files\x\`:       `"C:\Program Files\x\\"`,
		`UserKnownHostsFile="C:/x"`: `UserKnownHostsFile=\"C:/x\"`,
	} {
		if got := windowsArg(in); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
}

// What the server says is printed without its control characters.
func TestCleanText(t *testing.T) {
	if got := cleanText("ok\x1b]0;title\x07 \u202edone\r\nnext\tline"); got != "ok]0;title done  next line" {
		t.Errorf("%q", got)
	}
}
