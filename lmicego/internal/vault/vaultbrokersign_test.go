package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/minisign"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// brokerSignKey, when set, is the release key brokerOwner keeps as
// work/release (a signing secret that asks first) and starts the broker
// with open (serve --sign work/release).
var brokerSignKey *minisign.Key

// testReleaseKey is a release key from fixed bytes.
func testReleaseKey(t *testing.T, seed byte) minisign.Key {
	t.Helper()
	k, err := minisign.NewKey(bytes.NewReader(bytes.Repeat([]byte{seed}, 40)))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testChecksum(file string) []byte {
	sum := sha256.Sum256([]byte("archive " + file))
	return []byte(hex.EncodeToString(sum[:]) + "  " + file + "\n")
}

// An agent signs through the broker the owner started with the key open:
// the broker says which key it holds, its signature checks against the
// key's public half with the trusted comment asked for, the agent never
// holds the key, and the broker signs a checksum line and nothing else,
// each signature in the owner's change log. How a release uses it is
// main's test (TestReleaseSignerForAnAgentThroughTheBroker).
func TestVaultBrokerSignsChecksumLinesForAgents(t *testing.T) {
	k := testReleaseKey(t, 7)
	brokerSignKey = &k
	t.Cleanup(func() { brokerSignKey = nil })
	owner, _, socket := brokerOwner(t)

	held, err := BrokerCall(socket, BrokerRequest{Op: "held", Secret: "work/release"}, BrokerWait)
	if err != nil || held.KeyID != k.IDText() {
		t.Fatalf("held: %+v %v, want key %s", held, err, k.IDText())
	}
	file := "lmice-2026.12.04-test-x86_64-linux.tar.gz"
	checksum := testChecksum(file)
	r, err := BrokerCall(socket, BrokerRequest{Op: "sign", Secret: "work/release", Data: string(checksum), Trusted: "lmice release " + file}, BrokerWait)
	if err != nil {
		t.Fatal(err)
	}
	if comment, err := minisign.Verify(k.PublicFile(), checksum, r.Sig); err != nil || comment != "lmice release "+file {
		t.Errorf("the broker's signature does not check: %q %v\n%s", comment, err, r.Sig)
	}

	// Only a checksum line, with its own trusted comment, is signed.
	for _, c := range []struct{ data, trusted, want string }{
		{"anything at all\n", "lmice release x", "checksum line only"},
		{string(checksum) + "more\n", "lmice release " + file, "checksum line only"},
		{strings.TrimSuffix(string(checksum), "\n"), "lmice release " + file, "checksum line only"},
		{string(checksum), "lmice release other.tar.gz", "trusted comment"},
		{string(checksum), "lmice release " + file + "\ninjected", "trusted comment"},
		{strings.Repeat("a", 64) + "  " + strings.Repeat("n", 201) + "\n", "lmice release " + strings.Repeat("n", 201), "checksum line only"},
	} {
		if _, err := BrokerCall(socket, BrokerRequest{Op: "sign", Secret: "work/release", Data: c.data, Trusted: c.trusted}, BrokerWait); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("signed %q / %q: %v", c.data, c.trusted, err)
		}
	}
	// Another secret is not held, and is never opened for an agent.
	if _, err := BrokerCall(socket, BrokerRequest{Op: "sign", Secret: "work/pc1", Data: string(checksum), Trusted: "lmice release " + file}, BrokerWait); err == nil || !strings.Contains(err.Error(), "holds no opened key work/pc1") {
		t.Errorf("another secret: %v", err)
	}

	log, _ := os.ReadFile(filepath.Join(owner, "audit.jsonl"))
	if !bytes.Contains(log, []byte("work/release signed "+file+" (sha256 "+string(checksum[:64])+")")) {
		t.Errorf("the owner's change log lacks the signature:\n%s", log)
	}
	if bytes.Contains(log, []byte(k.Secret())) {
		t.Error("the key is in the change log")
	}
	if n := bytes.Count(log, []byte("work/release signed ")); n != 1 {
		t.Errorf("%d signatures recorded, want the one made", n)
	}
}

// serve --sign takes a release key only, and a broker without one signs
// nothing.
func TestVaultServeSignTakesAReleaseKeyOnly(t *testing.T) {
	vaultTestSetup(t, true)
	vaultAddTestSecret(t, "pc1", "value-1")
	private := vaultSocketPrivate
	t.Cleanup(func() { vaultSocketPrivate = private })
	vaultSocketPrivate = func(string) error { return nil }
	outside := t.TempDir()
	if err := Serve(cli.Options{Yes: true}, filepath.Join(outside, "v.sock"), "work/pc1", new(bytes.Buffer)); err == nil || !strings.Contains(err.Error(), "not a release key") {
		t.Errorf("a password as release key: %v", err)
	}
	if err := Serve(cli.Options{Yes: true}, filepath.Join(outside, "v.sock"), "work/pc1:note", new(bytes.Buffer)); cli.ExitCode(err) != 2 {
		t.Errorf("a field: %v", err)
	}
	Person = func() bool { return false }
	if err := Serve(cli.Options{Yes: true}, filepath.Join(outside, "v.sock"), "work/release", new(bytes.Buffer)); err == nil || !strings.Contains(err.Error(), "owner's to set") {
		t.Errorf("an agent opening a key for itself: %v", err)
	}
	if r := vaultBrokerAnswer(BrokerRequest{Schema: vaultBrokerSchema, Op: "sign", Secret: "work/release", Data: string(testChecksum("a.tar.gz")), Trusted: "lmice release a.tar.gz"}); !strings.Contains(r.Error, "holds no opened key") {
		t.Errorf("a broker with no key: %+v", r)
	}
	if r := vaultBrokerAnswer(BrokerRequest{Schema: vaultBrokerSchema, Op: "held", Secret: "work/release"}); r.KeyID != "" || r.Error == "" {
		t.Errorf("held, with no key: %+v", r)
	}
}

// The folder serve makes passes serve's own check of the system's access
// list: this account and SYSTEM only.
func TestVaultMakeSocketDirIsPrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "broker")
	if err := vaultMakeSocketDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := vaultSocketPrivateOS(dir); err != nil {
		t.Errorf("the folder serve made: %v", err)
	}
	if err := vaultMakeSocketDir(dir); err == nil {
		t.Error("a folder there already was made again")
	}
}
