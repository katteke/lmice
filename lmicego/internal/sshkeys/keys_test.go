package sshkeys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const testPhrase = "correct horse battery staple test words"

// writeKey writes a private key file, unprotected (protectWith nil) or
// protected with protectWith, in OpenSSH format.
func writeKey(t *testing.T, path string, key any, comment string, protectWith []byte) {
	t.Helper()
	var block *pem.Block
	var err error
	if protectWith == nil {
		block, err = ssh.MarshalPrivateKey(key, comment)
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(key, comment, protectWith)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
}

// fixture is a temp ~/.ssh with an ed25519 key, an RSA key, an already
// protected ed25519 key, public keys, known_hosts, a config and a note.
type fixture struct {
	dir, home                 string
	config                    string
	edPath, rsaPath, protPath string
	edPub, rsaPub, protPub    ssh.PublicKey
	edPriv                    ed25519.PrivateKey
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	home := t.TempDir()
	dir := filepath.Join(home, ".ssh")
	os.MkdirAll(dir, 0o700)
	f := fixture{dir: dir, home: home, config: filepath.Join(dir, "config")}
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	protPub, protPriv, _ := ed25519.GenerateKey(rand.Reader)
	f.edPriv = edPriv
	var err error
	if f.edPub, err = ssh.NewPublicKey(edPub); err != nil {
		t.Fatal(err)
	}
	if f.rsaPub, err = ssh.NewPublicKey(&rsaPriv.PublicKey); err != nil {
		t.Fatal(err)
	}
	if f.protPub, err = ssh.NewPublicKey(protPub); err != nil {
		t.Fatal(err)
	}
	f.edPath = filepath.Join(dir, "id_ed25519")
	f.rsaPath = filepath.Join(dir, "id_rsa")
	f.protPath = filepath.Join(dir, "id_ed25519_work")
	writeKey(t, f.edPath, edPriv, "person@laptop", nil)
	writeKey(t, f.rsaPath, rsaPriv, "person@rsa", nil)
	writeKey(t, f.protPath, protPriv, "work", []byte(testPhrase))
	os.WriteFile(f.edPath+".pub", []byte(ssh.MarshalAuthorizedKey(f.edPub)), 0o644)
	os.WriteFile(filepath.Join(dir, "known_hosts"), []byte("github.com ssh-ed25519 AAAA\n"), 0o644)
	os.WriteFile(f.config, []byte(`# the fleet
Host gitbox
    HostName git.example
    IdentityFile ~/.ssh/id_ed25519
Host box1 box2
    IdentityFile "~/.ssh/id_rsa"
Match all
    IdentityFile ~/.ssh/id_ed25519_work
`), 0o600)
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("not a key\n"), 0o644)
	return f
}

func byName(keys []Key, name string) (Key, bool) {
	for _, k := range keys {
		if k.Name == name {
			return k, true
		}
	}
	return Key{}, false
}

func TestFindListsPrivateKeysOnly(t *testing.T) {
	f := newFixture(t)
	keys, err := Find(f.dir, f.home)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, k := range keys {
		names = append(names, k.Name)
	}
	if want := []string{"id_ed25519", "id_ed25519_work", "id_rsa"}; !slices.Equal(names, want) {
		t.Fatalf("keys %v, want %v", names, want)
	}
	ed, _ := byName(keys, "id_ed25519")
	if ed.Protected || ed.Type != "ssh-ed25519" || ed.Fingerprint != ssh.FingerprintSHA256(f.edPub) {
		t.Errorf("ed25519 key: %+v", ed)
	}
	if !slices.Equal(ed.Hosts, []string{"gitbox"}) {
		t.Errorf("ed25519 hosts %v", ed.Hosts)
	}
	rsaKey, _ := byName(keys, "id_rsa")
	if rsaKey.Protected || rsaKey.Type != "ssh-rsa" || rsaKey.Fingerprint != ssh.FingerprintSHA256(f.rsaPub) {
		t.Errorf("rsa key: %+v", rsaKey)
	}
	if !slices.Equal(rsaKey.Hosts, []string{"box1", "box2"}) {
		t.Errorf("rsa hosts %v", rsaKey.Hosts)
	}
	prot, _ := byName(keys, "id_ed25519_work")
	if !prot.Protected || prot.Fingerprint != ssh.FingerprintSHA256(f.protPub) {
		t.Errorf("protected key: %+v", prot)
	}
	// A Match block names nothing: its IdentityFile is not a host's.
	if len(prot.Hosts) != 0 {
		t.Errorf("Match block counted as a host: %v", prot.Hosts)
	}
}

func TestFindMissingFolderIsEmpty(t *testing.T) {
	keys, err := Find(filepath.Join(t.TempDir(), "none"), t.TempDir())
	if err != nil || len(keys) != 0 {
		t.Fatalf("keys %v, err %v", keys, err)
	}
}

func TestProtectRewritesInPlace(t *testing.T) {
	f := newFixture(t)
	before, _ := os.ReadFile(f.edPath)
	raw, comment, err := Protect(f.edPath, []byte(testPhrase))
	if err != nil {
		t.Fatal(err)
	}
	if comment != "person@laptop" {
		t.Errorf("comment %q", comment)
	}
	if _, ok := raw.(*ed25519.PrivateKey); !ok {
		t.Errorf("plain key is %T", raw)
	}
	after, _ := os.ReadFile(f.edPath)
	if bytes.Equal(before, after) || bytes.Contains(after, []byte("BEGIN OPENSSH PRIVATE KEY")) == false {
		t.Fatal("the file was not rewritten as an OpenSSH key")
	}
	if bytes.Contains(after, f.edPriv.Seed()) {
		t.Fatal("the plain key material is in the file")
	}
	keys, _ := Find(f.dir, f.home)
	k, _ := byName(keys, "id_ed25519")
	if !k.Protected || k.Fingerprint != ssh.FingerprintSHA256(f.edPub) {
		t.Errorf("after protect: %+v", k)
	}
	// Opens with the passphrase, same public key.
	back, err := ssh.ParseRawPrivateKeyWithPassphrase(after, []byte(testPhrase))
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := publicOf(back)
	if !bytes.Equal(pub.Marshal(), f.edPub.Marshal()) {
		t.Error("public key changed")
	}
	if _, err := ssh.ParseRawPrivateKey(after); err == nil {
		t.Error("the protected file opens without a passphrase")
	}
	// No copy or temporary file is left beside it.
	entries, _ := os.ReadDir(f.dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), "protect-") {
			t.Errorf("leftover %s", e.Name())
		}
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(f.edPath)
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("permissions %v, want 0600", fi.Mode().Perm())
		}
	}
}

func TestProtectSkipsProtectedKey(t *testing.T) {
	f := newFixture(t)
	before, _ := os.ReadFile(f.protPath)
	_, _, err := Protect(f.protPath, []byte("another"))
	if err != ErrAlreadyProtected {
		t.Fatalf("err %v, want ErrAlreadyProtected", err)
	}
	after, _ := os.ReadFile(f.protPath)
	if !bytes.Equal(before, after) {
		t.Error("a protected key was changed")
	}
}

func TestCommentRoundTrip(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(priv, "a comment, with spaces")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Comment(pem.EncodeToMemory(block))
	if err != nil || got != "a comment, with spaces" {
		t.Fatalf("comment %q, err %v", got, err)
	}
	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	block, _ = ssh.MarshalPrivateKey(rsaPriv, "rsa-comment")
	if got, err := Comment(pem.EncodeToMemory(block)); err != nil || got != "rsa-comment" {
		t.Fatalf("rsa comment %q, err %v", got, err)
	}
}

func TestProtectAgentReceivesKey(t *testing.T) {
	f := newFixture(t)
	keyring := agent.NewKeyring()
	server, client := net.Pipe()
	defer server.Close()
	go agent.ServeAgent(keyring, server)
	raw, comment, err := Protect(f.edPath, []byte(testPhrase))
	if err != nil {
		t.Fatal(err)
	}
	if err := AddToAgent(AgentClient(client), raw, comment); err != nil {
		t.Fatal(err)
	}
	client.Close()
	list, err := keyring.List()
	if err != nil || len(list) != 1 || list[0].Comment != "person@laptop" {
		t.Fatalf("agent holds %v, err %v", list, err)
	}
}

func TestDialAgentWithoutAgentSaysSo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the named pipe is the owner's own agent")
	}
	t.Setenv("SSH_AUTH_SOCK", "")
	if _, err := DialAgent(); err != ErrNoAgent {
		t.Fatalf("err %v, want ErrNoAgent", err)
	}
}

func TestIdentityHostsPlain(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".ssh")
	os.MkdirAll(dir, 0o700)
	cfg := filepath.Join(dir, "config")
	os.WriteFile(cfg, []byte("Host a\n  IdentityFile=~/.ssh/k1\n  IdentityFile k2\n"), 0o600)
	m := IdentityHosts(cfg, dir, filepath.Dir(dir))
	if !slices.Equal(m[filepath.Join(dir, "k1")], []string{"a"}) || !slices.Equal(m[filepath.Join(dir, "k2")], []string{"a"}) {
		t.Errorf("hosts %v", m)
	}
}
