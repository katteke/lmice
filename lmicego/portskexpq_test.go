package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"linuxmice/lmicego/internal/attention"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/vault"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// kexQuiet replaces every source of lmice ports kex that would read the
// machine or the network with one that finds nothing, for the test's
// length.
func kexQuiet(t *testing.T) {
	t.Helper()
	savedHTTPS, savedGUI, savedTailnet, savedAge := kexHTTPS, kexGUIAddresses, kexTailnet, kexVaultRecipients
	savedWG, savedGit, savedRest, savedHead, savedUser, savedRelease, savedOwn, savedCopy := kexWireGuard, kexGitRemotes, kexVaultAtRest, kexHeadBackups, kexUserKeys, kexReleaseKey, kexOwnSSHServer, kexVaultCopyDir
	t.Cleanup(func() {
		kexHTTPS, kexGUIAddresses, kexTailnet, kexVaultRecipients = savedHTTPS, savedGUI, savedTailnet, savedAge
		kexWireGuard, kexGitRemotes, kexVaultAtRest, kexHeadBackups, kexUserKeys, kexReleaseKey, kexOwnSSHServer, kexVaultCopyDir = savedWG, savedGit, savedRest, savedHead, savedUser, savedRelease, savedOwn, savedCopy
	})
	kexHTTPS = func(string, []Machine) ([]KexLink, []string) { return nil, nil }
	kexGUIAddresses = func() []string { return nil }
	kexTailnet = func() ([]byte, error) { return []byte(`{"nodes":[]}`), nil }
	kexVaultRecipients = func() (map[string]string, error) { return nil, nil }
	kexWireGuard = func(string, []Machine) ([]ServerMembersReport, []string) { return nil, nil }
	kexGitRemotes = func(string) ([]kexRemote, []string) { return nil, nil }
	kexVaultAtRest = func() map[string]kexVaultState { return nil }
	kexHeadBackups = func() []kexHeadCopy { return nil }
	kexUserKeys = func() map[string]string { return nil }
	kexReleaseKey = func() string { return "" }
	kexOwnSSHServer = func() (bool, string) { return false, "no SSH server runs here by design" }
	kexVaultCopyDir = func() string { return "" }
}

// This machine without an SSH server by design is none, not unreachable,
// and so is a machine lmice reaches without SSH; neither counts toward the
// exit. A machine with one is dialled on the loopback address, and a
// refused connection there is none too.
func TestKexNoSSHServerByDesignIsNone(t *testing.T) {
	kexQuiet(t)
	machines := []Machine{{ID: "pc", Windows: true}, {ID: "box", SSH: []string{"lmice-reach", "box"}}}
	links := sshLinks("pc", machines)
	if len(links) != 2 || links[0].Verdict != kexNone || !strings.Contains(links[0].Detail, "by design") || links[1].Verdict != kexNone {
		t.Fatalf("%+v", links)
	}
	kexOwnSSHServer = func() (bool, string) { return true, "" }
	links = sshLinks("pc", machines[:1])
	if links[0].Target != "127.0.0.1:22" || links[0].Source != kexOwnSource || links[0].Verdict != "" {
		t.Fatalf("%+v", links)
	}
	saved := kexSSHDial
	defer func() { kexSSHDial = saved }()
	kexSSHDial = func(string) (net.Conn, error) {
		return nil, errors.New("dial tcp 127.0.0.1:22: connect: connection refused")
	}
	probed := kexProbe(links)
	if len(probed) != 1 || probed[0].Verdict != kexNone || !strings.Contains(probed[0].Detail, "no SSH server") {
		t.Fatalf("%+v", probed)
	}
	// Another machine's refused port stays unreachable.
	other := kexProbe([]KexLink{{Kind: "ssh", Device: "server", Target: "192.0.2.10:22", Source: "lmice fleet list"}})
	if other[0].Verdict != kexUnreachable {
		t.Errorf("%+v", other)
	}

	// The whole check on such a machine: exit 0, the link named none.
	setTestHome(t, t.TempDir())
	useFleetList(t, `{"this_device": "pc", "machines": [{"id": "pc", "kind": "device", "windows": true, "ssh": []}]}`)
	kexOwnSSHServer = func() (bool, string) { return false, "no SSH server runs here by design" }
	var out bytes.Buffer
	if err := runPortsKex(cli.Options{JSON: true}, false, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	var r KexReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Counts[kexNone] != 1 || r.Counts[kexUnreachable] != 0 || !strings.Contains(r.Detail, "1 with no link") {
		t.Errorf("%v %+v", err, r)
	}
}

// The hub's members: a peer with a preshared key is pq, one without is
// classical with a fix that fits it (a phone's app, a Windows PC's
// WireGuard window, a site's file), one the list does not say is unknown;
// each hub's WireGuard identities are one signature link.
func TestKexWireGuardMembers(t *testing.T) {
	yes, no := true, false
	hub := ServerMembersReport{Schema: serverMembersSchema, Device: "head", Private: "lmice0", Members: []ServerMember{
		{Name: "laptop", Address: "10.78.0.2", Role: "admin", PresharedKey: &yes},
		{Name: "phone", Address: "10.78.0.3", Role: "person", PresharedKey: &no},
		{Name: "pc", Address: "10.78.0.4", Role: "admin", PresharedKey: &no},
		{Name: "office", Address: "10.78.0.5", Role: "site", PresharedKey: &no},
		{Name: "old", Address: "10.78.0.6", Role: "person"},
	}}
	links := wireguardLinks("controller", []Machine{{ID: "pc", Windows: true}}, []ServerMembersReport{hub})
	if len(links) != 6 {
		t.Fatalf("%+v", links)
	}
	by := map[string]KexLink{}
	for _, l := range links {
		by[l.Kind+" "+l.Device] = l
	}
	if l := by["wireguard laptop"]; l.Verdict != kexPQ || l.Fix != "" || l.Target != "head lmice0 10.78.0.2" {
		t.Errorf("%+v", l)
	}
	if l := by["wireguard phone"]; l.Verdict != kexClassical || !strings.Contains(l.Fix, "lmice server members psk phone -y") || !strings.Contains(l.Fix, "WireGuard app") {
		t.Errorf("%+v", l)
	}
	if l := by["wireguard pc"]; l.Verdict != kexClassical || !strings.Contains(l.Fix, "WireGuard's window") || !strings.Contains(l.Fix, "lmice server join --psk USER@head -y on pc") {
		t.Errorf("%+v", l)
	}
	if l := by["wireguard office"]; l.Verdict != kexClassical || !strings.Contains(l.Fix, "/etc/wireguard/lmice0.conf") {
		t.Errorf("%+v", l)
	}
	if l := by["wireguard old"]; l.Verdict != kexUnknown || l.Fix != "" {
		t.Errorf("%+v", l)
	}
	if l := by["signature head"]; l.Verdict != kexSignature || !strings.Contains(l.Detail, "harvest-now-decrypt-later does not apply") {
		t.Errorf("%+v", l)
	}
	kexJudge(links)
	for _, l := range links {
		want := map[string]string{kexClassical: "warn", kexSignature: "info"}[l.Verdict]
		if l.Severity != want {
			t.Errorf("%s %s: severity %q", l.Kind, l.Device, l.Severity)
		}
	}
	// No hub: nothing.
	if l := wireguardLinks("controller", nil, nil); len(l) != 0 {
		t.Errorf("%+v", l)
	}
}

// The members list says per live peer whether it has a preshared key, and
// never the key; read without root, each member is marked by it. A list
// written before it says nothing, so the mark is absent.
func TestMembersListSaysWhoHasAPresharedKey(t *testing.T) {
	c := writeTemp(t, "lmice0.conf", testHubWithPSK)
	out, code := runAwk(t, serverScriptAwk(t, "members_list_awk"), "", nil, c)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, secret := range []string{testPSK, testOtherPSK, testLaptopKey, testPhoneKey, "PostUp", "PublicKey"} {
		if strings.Contains(out, secret) {
			t.Errorf("%q in the list:\n%s", secret, out)
		}
	}
	if strings.Count(out, "Preshared = yes") != 2 || strings.Contains(out, "Preshared = no") {
		t.Errorf("%s", out)
	}
	raw := "as=lmice\nroot=no\nwg_list=/etc/linuxmice/lmice0.members\n"
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		raw += "wg_conf=" + line + "\n"
	}
	f := parseServerFacts(raw)
	if len(f.hub.members) != 2 {
		t.Fatalf("%+v", f.hub.members)
	}
	for _, m := range f.hub.members {
		if m.PresharedKey == nil || !*m.PresharedKey {
			t.Errorf("%s: %v", m.Name, m.PresharedKey)
		}
	}
	// A hub without preshared keys: each live peer says no.
	plain := writeTemp(t, "plain.conf", strings.Join(testHubConf, "\n")+"\n")
	out, _ = runAwk(t, serverScriptAwk(t, "members_list_awk"), "", nil, plain)
	if strings.Contains(out, "Preshared = yes") || !strings.Contains(out, "Preshared = no") {
		t.Errorf("%s", out)
	}
}

// parseHubConf reads the list's Preshared line into the peer above it,
// even after the next member's comment; without it the mark is absent.
func TestHubConfPresharedLine(t *testing.T) {
	h := parseHubConf([]string{
		"[Interface]", "Address = 10.78.0.1/24",
		"# a (admin, lmice server members add, 2026-12-01)", "[Peer]", "AllowedIPs = 10.78.0.2/32",
		"# b (lmice server members add, 2026-12-01)", "Preshared = yes", "[Peer]", "AllowedIPs = 10.78.0.3/32", "Preshared = no",
		"# c (lmice server members add, 2026-12-01)", "[Peer]", "AllowedIPs = 10.78.0.4/32",
	})
	if len(h.members) != 3 || h.members[1].Name != "b" {
		t.Fatalf("%+v", h.members)
	}
	if h.members[0].PresharedKey == nil || !*h.members[0].PresharedKey || h.members[1].PresharedKey == nil || *h.members[1].PresharedKey || h.members[2].PresharedKey != nil {
		t.Errorf("%v %v %v", h.members[0].PresharedKey, h.members[1].PresharedKey, h.members[2].PresharedKey)
	}
}

// A remote's address: https is a TLS link at its host, http:// and git://
// are plain, ssh:// and scp's form go through ssh -G; a local path, a
// Windows drive and file:// are no link.
func TestKexGitRemoteTargets(t *testing.T) {
	for _, c := range []struct {
		url, kind, target, args string
		ok                      bool
	}{
		{"https://github.com/owner/repo.git", "git", "github.com:443", "", true},
		{"https://git.example:8443/o/r", "git", "git.example:8443", "", true},
		{"http://git.example/o/r", kexPlain, "git.example", "", true},
		{"git://git.example/o/r", kexPlain, "git.example", "", true},
		{"ssh://git@git.example:2222/o/r.git", "ssh", "", "-p 2222 -- git.example", true},
		{"git@github.com:owner/repo.git", "ssh", "", "-- github.com", true},
		{"forgejo-easy:org/repo.git", "ssh", "", "-- forgejo-easy", true},
		{`C:\src\repo`, "", "", "", false},
		{"C:/src/repo", "", "", "", false},
		{"/srv/git/repo.git", "", "", "", false},
		{"../repo", "", "", "", false},
		{"file:///srv/git/repo.git", "", "", "", false},
		{"-oProxyCommand=x:y", "", "", "", false},
		// A host that would reach ssh -G as an option, in every form.
		{"ssh://-Fevil/x", "", "", "", false},
		{"ssh://git@-oProxyCommand=touch%20x/r", "", "", "", false},
		{"git+ssh://-Fevil:22/x", "", "", "", false},
		{"ssh+git://[-Fevil]/x", "", "", "", false},
		{"git@-Fevil:x", "", "", "", false},
		{"https://-Fevil/x", "", "", "", false},
		{"", "", "", "", false},
	} {
		kind, target, args, ok := gitRemoteTarget(c.url)
		if ok != c.ok || kind != c.kind || target != c.target || strings.Join(args, " ") != c.args {
			t.Errorf("%q: %q %q %q %v", c.url, kind, target, args, ok)
		}
	}
}

// One link per host, with every checkout that uses it; an ssh remote is
// read at the address ssh -G resolves; a host that does not take
// X25519MLKEM768 is classical, with the SSH way as its fix.
func TestKexGitLinks(t *testing.T) {
	savedConfig, savedTLS := kexSSHConfig, kexTLSDial
	defer func() { kexSSHConfig, kexTLSDial = savedConfig, savedTLS }()
	kexSSHConfig = func(args []string) (string, error) {
		switch args[len(args)-1] {
		case "github.com":
			return "hostname github.com\nport 22\n", nil
		case "forgejo-easy":
			return "hostname 192.0.2.20\nport 2222\n", nil
		}
		return "", errors.New("no such host")
	}
	links := gitLinks([]kexRemote{
		{"~/code/a", "https://github.com/o/a.git"},
		{"~/code/b", "https://github.com/o/b.git"},
		{"~/code/b", "git@github.com:o/b.git"},
		{"~/code/c", "forgejo-easy:org/c.git"},
		{"~/code/d", "http://old.example/d"},
		{"~/code/e", "broken:o/e"},
		{"~/code/f", "/srv/f.git"},
	})
	got := []string{}
	for _, l := range links {
		got = append(got, l.Kind+" "+l.Target+" "+l.Verdict)
	}
	if strings.Join(got, "|") != "git github.com:443 |ssh github.com:22 |ssh 192.0.2.20:2222 |git old.example plain|ssh broken unreachable" {
		t.Fatalf("%q", got)
	}
	if !strings.Contains(links[0].Source, "2 checkout(s): a, b") {
		t.Errorf("%q", links[0].Source)
	}
	kexTLSDial = func(address, _ string, groups []tls.CurveID) (uint16, error) {
		if len(groups) == 1 && groups[0] == tls.X25519MLKEM768 {
			return 0, errors.New("remote error: tls: handshake failure")
		}
		return tls.VersionTLS13, nil
	}
	probed := kexProbe(links[:1])
	kexJudge(probed)
	if probed[0].Verdict != kexClassical || probed[0].Group != "X25519" || probed[0].Severity != "warn" || !strings.Contains(probed[0].Fix, "lmice checkouts origin") {
		t.Errorf("%+v", probed[0])
	}
}

// The SSH server's host key algorithms come from its KEXINIT; each server
// that answered gives a signature link. The user keys lmice uses and its
// release key are signature links too; none is ever in the exit.
func TestKexSignatures(t *testing.T) {
	saved := kexSSHDial
	defer func() { kexSSHDial = saved }()
	kexSSHDial = func(string) (net.Conn, error) {
		return fakeSSH(t, append([]byte("SSH-2.0-OpenSSH_10.2\r\n"), kexinitPacket("mlkem768x25519-sha256")...)), nil
	}
	probed := kexProbe([]KexLink{{Kind: "ssh", Device: "server", Target: "192.0.2.10:22"}})
	if len(probed) != 2 || probed[1].Kind != "signature" || probed[1].Group != "ed25519" || probed[1].Device != "server" || probed[1].Verdict != kexSignature {
		t.Fatalf("%+v", probed)
	}
	links := hostKeyLinks([]KexLink{{Kind: "ssh", Target: "x:22", HostKeys: []string{"rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com"}}})
	if len(links) != 1 || links[0].Group != "rsa, ecdsa, ed25519" {
		t.Errorf("%+v", links)
	}

	kexQuiet(t)
	dir := t.TempDir()
	fleetPub := filepath.Join(dir, "fleet.pub")
	os.WriteFile(fleetPub, []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample fleet\n"), 0o600)
	rsaPub := filepath.Join(dir, "reach.pub")
	os.WriteFile(rsaPub, []byte("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQExample reach\n"), 0o600)
	kexUserKeys = func() map[string]string {
		return map[string]string{"the fleet key": fleetPub, "the reach key of company": rsaPub, "a key not there": filepath.Join(dir, "none.pub")}
	}
	kexReleaseKey = func() string { return "RWQexample" }
	links = userKeyLinks("pc")
	if len(links) != 3 || links[0].Group != "ed25519" || links[1].Group != "rsa" || links[2].Group != "Ed25519 (minisign)" {
		t.Fatalf("%+v", links)
	}
	for _, l := range links {
		if l.Verdict != kexSignature || strings.Contains(l.Detail, "AAAA") {
			t.Errorf("%+v", l)
		}
	}
	r := KexReport{From: "pc", Links: links}
	kexJudge(r.Links)
	kexSummary(&r)
	if err := kexExit(r); err != nil || r.Links[0].Severity != "info" {
		t.Errorf("signatures count toward the exit: %v %+v", err, r)
	}
}

// ageHeader is an age file's header with these stanza types, and a body.
func ageHeader(types ...string) string {
	var b strings.Builder
	b.WriteString("age-encryption.org/v1\n")
	for _, t := range types {
		b.WriteString("-> " + t + " c3RhbnphCg\nYm9keQ\n")
	}
	b.WriteString("--- bWFj\n\x00\x01binary")
	return b.String()
}

func writeFileAll(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A vault on a classical key that lmice setup save's copy holds is
// critical; one on this machine alone is warn; one on a post-quantum key
// with no classical stanza is pq. The backup recipient is warn when copies
// off the machine carry its stanza. Only headers are read.
func TestKexAgeAtRest(t *testing.T) {
	kexQuiet(t)
	home := t.TempDir()
	setTestHome(t, home)
	keys := filepath.Join(home, ".config", "linuxmice", "vault")
	writeFileAll(t, filepath.Join(keys, "personal.pub"), "age1qqqqclassical\n")
	writeFileAll(t, filepath.Join(keys, "local.pub"), "age1qqqqlocal\n")
	writeFileAll(t, filepath.Join(keys, "fresh.pub"), "age1pq1qqqqfresh\n")
	data := filepath.Join(home, ".local", "share", "linuxmice", "vault")
	writeFileAll(t, filepath.Join(data, "local", "a.age"), ageHeader("X25519"))
	writeFileAll(t, filepath.Join(data, "local", "a.toml"), "kind = \"password\"\n")
	writeFileAll(t, filepath.Join(data, "local", "b.age.bak-2026-12-01"), ageHeader("X25519"))
	writeFileAll(t, filepath.Join(data, "fresh", "a.age"), ageHeader("mlkem768x25519"))
	writeFileAll(t, filepath.Join(data, "fresh", "b.age"), "not an age file")
	copyDir := filepath.Join(home, "copy")
	writeFileAll(t, filepath.Join(copyDir, "vault", "personal", "personal.pub"), "age1qqqqclassical\n")
	writeFileAll(t, filepath.Join(copyDir, "vault", "personal", "data", "a.age"), ageHeader("X25519", "X25519"))
	writeFileAll(t, filepath.Join(copyDir, "vault", "personal", "data", "b.age"), ageHeader("X25519"))
	writeFileAll(t, filepath.Join(copyDir, "vault", ".gone.old", "data", "c.age"), ageHeader("X25519"))
	saved := kexVaultAtRest
	kexVaultAtRest = savedKexVaultAtRest
	defer func() { kexVaultAtRest = saved }()
	kexVaultCopyDir = func() string { return copyDir }
	kexVaultRecipients = func() (map[string]string, error) {
		return map[string]string{"vault.toml backup_recipient": "age1qqqqbackup"}, nil
	}
	links, notes := ageLinks()
	if len(notes) != 0 {
		t.Errorf("%q", notes)
	}
	by := map[string]KexLink{}
	for _, l := range links {
		by[l.Target] = l
	}
	if l := by["vault personal"]; l.Verdict != kexClassical || l.Severity != "critical" || !strings.Contains(l.Detail, "2 of its 2 entries") || !strings.Contains(l.Detail, "personal.pub") || !strings.Contains(l.Fix, "lmice vault rekey personal --pq --generate -y") {
		t.Errorf("%+v", l)
	}
	if l := by["vault gone"]; l.Verdict != kexClassical || l.Severity != "critical" || !strings.Contains(l.Detail, "1 of its 1 entries") {
		t.Errorf("%+v", l)
	}
	if l := by["vault local"]; l.Verdict != kexClassical || l.Severity != "" || !strings.Contains(l.Detail, "stays on this machine") || !strings.Contains(l.Detail, "1 of its 1 entries") {
		t.Errorf("%+v", l)
	}
	if l := by["vault fresh"]; l.Verdict != kexPQ || l.Severity != "" || !strings.Contains(l.Detail, "0 of its 1 entries") {
		t.Errorf("%+v", l)
	}
	if l := by["vault.toml backup_recipient"]; l.Verdict != kexClassical || l.Severity != "warn" || !strings.Contains(l.Detail, "copy off this machine") {
		t.Errorf("%+v", l)
	}
	kexJudge(links)
	for _, l := range links {
		if l.Target == "vault local" && l.Severity != "warn" {
			t.Errorf("a classical vault on this machine alone: %+v", l)
		}
		if l.Target == "vault personal" && l.Severity != "critical" {
			t.Errorf("kexJudge lowered a critical vault: %+v", l)
		}
	}

	// Nothing copied off: the backup recipient is info.
	kexVaultCopyDir = func() string { return "" }
	links, _ = ageLinks()
	for _, l := range links {
		if l.Target == "vault.toml backup_recipient" && l.Severity != "info" {
			t.Errorf("%+v", l)
		}
		if l.Severity == "critical" {
			t.Errorf("%+v", l)
		}
	}
}

// Several vaults sealed here on a classical key get one rekey for all of
// them as their fix; a plain one's fix makes no passphrase.
func TestKexVaultFixNamesOneRekeyForSeveral(t *testing.T) {
	kexQuiet(t)
	home := t.TempDir()
	setTestHome(t, home)
	keys := filepath.Join(home, ".config", "linuxmice", "vault")
	for _, v := range []string{"work", "personal", "agents"} {
		writeFileAll(t, filepath.Join(keys, v+".pub"), "age1qqqq"+v+"\n")
	}
	writeFileAll(t, filepath.Join(keys, "work.key.age"), "sealed")
	writeFileAll(t, filepath.Join(keys, "personal.key.age"), "sealed")
	writeFileAll(t, filepath.Join(keys, "agents.key"), "AGE-SECRET-KEY-1X\n")
	saved := kexVaultAtRest
	kexVaultAtRest = savedKexVaultAtRest
	defer func() { kexVaultAtRest = saved }()
	kexVaultCopyDir = func() string { return "" }
	kexVaultRecipients = func() (map[string]string, error) { return map[string]string{}, nil }
	links, _ := ageLinks()
	by := map[string]KexLink{}
	for _, l := range links {
		by[l.Target] = l
	}
	for _, v := range []string{"work", "personal"} {
		if l := by["vault "+v]; !strings.Contains(l.Fix, "lmice vault rekey personal work --pq --generate -y") || !strings.Contains(l.Fix, "one new passphrase for all") {
			t.Errorf("%s: %+v", v, l)
		}
	}
	if l := by["vault agents"]; !strings.Contains(l.Fix, "lmice vault rekey agents --pq -y") || strings.Contains(l.Fix, "--generate") {
		t.Errorf("the plain vault: %+v", l)
	}
}

// savedKexVaultAtRest is the real reader, kept before any test replaces it.
var savedKexVaultAtRest = kexVaultAtRest

// The newest pulled copy of a head's backup says its recipient's kind: an
// X25519 one is warn, as the copy is off the head by design.
func TestKexHeadBackupRecipient(t *testing.T) {
	kexQuiet(t)
	home := t.TempDir()
	setTestHome(t, home)
	dir := filepath.Join(home, "Backups", "lmice-head-company")
	writeFileAll(t, filepath.Join(dir, "head-2026-12-01.tar.gz.age"), ageHeader("mlkem768x25519"))
	writeFileAll(t, filepath.Join(dir, "head-2026-12-06.tar.gz.age"), ageHeader("X25519"))
	writeFileAll(t, filepath.Join(home, "Backups", "lmice-head-empty", "notes.txt"), "x")
	saved := kexHeadBackups
	kexHeadBackups = savedKexHeadBackups
	defer func() { kexHeadBackups = saved }()
	links, _ := ageLinks()
	if len(links) != 1 || links[0].Verdict != kexClassical || links[0].Severity != "warn" || !strings.Contains(links[0].Detail, "head-2026-12-06") || !strings.Contains(links[0].Fix, "--backup-to") {
		t.Fatalf("%+v", links)
	}
	writeFileAll(t, filepath.Join(dir, "head-2026-12-07.tar.gz.age"), ageHeader("mlkem768x25519"))
	if links, _ = ageLinks(); links[0].Verdict != kexPQ {
		t.Errorf("%+v", links)
	}
	writeFileAll(t, filepath.Join(dir, "head-2026-12-08.tar.gz.age"), "not age")
	if links, _ = ageLinks(); links[0].Verdict != kexUnknown {
		t.Errorf("%+v", links)
	}
}

var savedKexHeadBackups = kexHeadBackups

// Attention's pq source raises a critical or warn link, never a classical
// signature, an unknown or a pq link; a wrong answer is an error.
func TestAttentionPQSource(t *testing.T) {
	r := KexReport{Schema: kexSchema, From: "pc", Links: []KexLink{
		{Kind: "age", Target: "vault personal", Verdict: kexClassical, Severity: "critical", Detail: "copied", Fix: "lmice vault rekey personal --pq"},
		{Kind: "wireguard", Device: "phone", Target: "head lmice0 10.78.0.3", Verdict: kexClassical, Severity: "warn", Fix: "lmice server members psk phone -y"},
		{Kind: "tls", Device: "server", Target: "server:443", Verdict: kexPlain, Severity: "warn"},
		{Kind: "signature", Device: "server", Target: "server:22", Verdict: kexSignature, Severity: "info"},
		{Kind: "wireguard", Device: "old", Verdict: kexUnknown},
		{Kind: "ssh", Device: "server", Verdict: kexPQ},
		{Kind: "ssh", Device: "pc", Verdict: kexNone},
	}, Detail: "summary"}
	raw, _ := json.Marshal(r)
	items, detail, err := pqAttention(raw)
	if err != nil || detail != "summary" || len(items) != 3 {
		t.Fatalf("%v %q %+v", err, detail, items)
	}
	if items[0].ID != "pq:pc:age:vault personal" || items[0].Severity != "critical" || !strings.Contains(items[0].Title, "copied off this machine") || items[0].Fix != "lmice vault rekey personal --pq" {
		t.Errorf("%+v", items[0])
	}
	if items[1].ID != "pq:phone:wireguard:head lmice0 10.78.0.3" || items[1].Severity != "warn" || !strings.Contains(items[1].Title, "not post-quantum") {
		t.Errorf("%+v", items[1])
	}
	if !strings.Contains(items[2].Title, "no encryption") || items[2].Fix == "" {
		t.Errorf("%+v", items[2])
	}
	if _, _, err := pqAttention([]byte(`{"schema_version":"linuxmice.other.v1"}`)); err == nil {
		t.Error("another answer was read")
	}
	if _, _, err := pqAttention([]byte("not json")); err == nil {
		t.Error("not json was read")
	}
	// On every machine's list, before hygiene, which stays last.
	s := attentionSourcesAll("pc")
	if len(s) < 2 || s[len(s)-2].name != "pq" || strings.Join(s[len(s)-2].args, " ") != "ports kex daily" || s[len(s)-1].name != "hygiene" {
		t.Errorf("%+v", s[len(s)-2:])
	}
	if cmd := attention.DeviceCommand(items[1]); cmd != "lmice ports kex -d {d}" {
		t.Errorf("not grouped: %s", cmd)
	}
}

// ports kex daily keeps its answer and reads again only when it is 24
// hours old or does not read; -d is refused there.
func TestKexDailyKeepsItsAnswer(t *testing.T) {
	kexQuiet(t)
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("XDG_STATE_HOME", "")
	useFleetList(t, `{"this_device": "pc", "machines": [{"id": "pc", "kind": "device", "ssh": []}]}`)
	runs := 0
	kexTailnet = func() ([]byte, error) { runs++; return []byte(`{"nodes":[]}`), nil }
	if err := runPortsKex(cli.Options{JSON: true}, true, &bytes.Buffer{}); err != nil || runs != 1 {
		t.Fatalf("%v %d", err, runs)
	}
	var out bytes.Buffer
	if err := runPortsKex(cli.Options{JSON: true}, true, &out); err != nil || runs != 1 || !strings.Contains(out.String(), "kept from") {
		t.Fatalf("%v %d %s", err, runs, out.String())
	}
	old := time.Now().Add(-25 * time.Hour)
	os.Chtimes(kexDailyPath(), old, old)
	if err := runPortsKex(cli.Options{JSON: true}, true, &bytes.Buffer{}); err != nil || runs != 2 {
		t.Fatalf("%v %d", err, runs)
	}
	os.WriteFile(kexDailyPath(), []byte("{broken"), 0o600)
	if err := runPortsKex(cli.Options{}, true, &bytes.Buffer{}); err != nil || runs != 3 {
		t.Fatalf("%v %d", err, runs)
	}
	if err := runPortsKex(cli.Options{Devices: []string{"pc"}}, true, &bytes.Buffer{}); !errors.As(err, new(cli.UsageError)) {
		t.Errorf("-d with daily: %v", err)
	}
	if !strings.HasPrefix(kexDailyPath(), home) {
		t.Errorf("%s", kexDailyPath())
	}
}

// Attention: when only lmice setup save's copy is classical and the
// sealed vault here is post-quantum throughout, the fix is a save, not a
// rekey; a vault classical here too is still a rekey.
func TestKexOnlyTheCopyBehindIsFixedBySave(t *testing.T) {
	kexQuiet(t)
	home := t.TempDir()
	setTestHome(t, home)
	keys := filepath.Join(home, ".config", "linuxmice", "vault")
	data := filepath.Join(home, ".local", "share", "linuxmice", "vault")
	copyDir := filepath.Join(home, "copy")
	for _, v := range []string{"work", "personal"} {
		writeFileAll(t, filepath.Join(keys, v+".pub"), "age1pq1qqqq"+v+"\n")
		writeFileAll(t, filepath.Join(keys, v+".key.age"), "sealed")
		writeFileAll(t, filepath.Join(copyDir, "vault", v, v+".pub"), "age1qqqqold"+v+"\n")
		writeFileAll(t, filepath.Join(copyDir, "vault", v, "data", "a.age"), ageHeader("X25519"))
	}
	writeFileAll(t, filepath.Join(data, "work", "a.age"), ageHeader("mlkem768x25519"))
	writeFileAll(t, filepath.Join(data, "personal", "a.age"), ageHeader("X25519"))
	saved := kexVaultAtRest
	kexVaultAtRest = savedKexVaultAtRest
	defer func() { kexVaultAtRest = saved }()
	kexVaultCopyDir = func() string { return copyDir }
	kexVaultRecipients = func() (map[string]string, error) { return map[string]string{}, nil }
	links, _ := ageLinks()
	by := map[string]KexLink{}
	for _, l := range links {
		by[l.Target] = l
	}
	if l := by["vault work"]; l.Verdict != kexClassical || l.Fix != kexCopyFix {
		t.Errorf("work, only its copy behind: %+v", l)
	}
	if l := by["vault personal"]; l.Verdict != kexClassical || !strings.Contains(l.Fix, "lmice vault rekey personal --pq --generate -y") {
		t.Errorf("personal, classical here too: %+v", l)
	}
}

// The vault's rekey drops Attention's kept post-quantum answer through the
// hook main sets: kexForget (the vault's own test:
// TestVaultRekeyPlainVaultFollowsTheAgentsPolicy).
func TestTheVaultsRekeyDropsTheKeptKexAnswer(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("XDG_STATE_HOME", "")
	writeAt(t, kexDailyPath(), "{}")
	vault.KexForget()
	if vault.Exists(kexDailyPath()) {
		t.Error("the kept kex answer stayed after the vault's hook")
	}
}
