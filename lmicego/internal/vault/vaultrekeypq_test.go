package vault

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// x25519Head is an age header with an X25519 stanza: an entry written to a
// classical key.
const x25519Head = "age-encryption.org/v1\n-> X25519 abc\nAAAA\n--- mac\n"

// onClassicalKey puts an X25519 stanza on vault v's entry name, as an
// entry left on an old key has; the stand-in still opens it (see
// readsClassicalEntries). It gives back a function that takes it off.
func onClassicalKey(t *testing.T, v, name string) func() {
	t.Helper()
	path, _ := Files(v, name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append([]byte(x25519Head), raw...), 0o600); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// readsClassicalEntries lets the age stand-in open an entry onClassicalKey
// marked: the header is taken off before the stand-in reads it.
func readsClassicalEntries(t *testing.T) {
	t.Helper()
	inner := Age
	t.Cleanup(func() { Age = inner })
	dir := t.TempDir()
	Age = func(args []string, input []byte) ([]byte, error) {
		if len(args) == 4 && args[0] == "-d" {
			if raw, err := os.ReadFile(args[3]); err == nil && strings.HasPrefix(string(raw), x25519Head) {
				bare := filepath.Join(dir, filepath.Base(args[3]))
				if err := os.WriteFile(bare, raw[len(x25519Head):], 0o600); err != nil {
					return nil, err
				}
				return inner([]string{args[0], args[1], args[2], bare}, input)
			}
		}
		return inner(args, input)
	}
}

// A vault whose key is post-quantum is done only when no entry carries an
// X25519 stanza: rekey encrypts such an entry again (rather than "nothing
// to do"), checks none is left, and after that has nothing to do.
func TestVaultRekeyAnEntryOnAClassicalKeyIsNotDone(t *testing.T) {
	vaultTestSetup(t, true)
	passphrase := "unused"
	rekeyStandIn(t, &passphrase)
	manyKeys(t)
	vaultAddTestSecret(t, "seed", "x")
	org := Org()
	for _, name := range []string{"api", "old"} {
		if err := Store(org, name, Payload{Password: "value-of-" + name}, Meta{Kind: "token", Domains: []string{name + ".example"}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := vaultCmd(t, "", "rekey", org, "--pq", "-y"); err != nil {
		t.Fatal(err)
	}
	if done, err := vaultDonePQ(org); err != nil || !done {
		t.Fatalf("after the first rekey: %v %v", done, err)
	}

	readsClassicalEntries(t)
	onClassicalKey(t, org, "old")
	if n := LocalClassical(org); n != 1 {
		t.Fatalf("classical entries: %d, not 1", n)
	}
	if done, _ := vaultDonePQ(org); done {
		t.Fatal("a vault with an X25519 entry counts as post-quantum")
	}
	out, err := vaultCmd(t, "", "rekey", org, "--pq", "-y")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "nothing to do") || !strings.Contains(out, "encrypted again") {
		t.Errorf("the rekey: %s", out)
	}
	if n := LocalClassical(org); n != 0 {
		t.Errorf("%d entries still classical after the rekey", n)
	}
	if v, err := vaultValue(org, "old", "password"); err != nil || v != "value-of-old" {
		t.Errorf("the entry after the rekey: %q %v", v, err)
	}
	if out, err := vaultCmd(t, "", "rekey", org, "--pq", "-y"); err != nil || !strings.Contains(out, "and so is every entry; nothing to do") {
		t.Errorf("a third rekey: %q %v", out, err)
	}
}

// Several vaults: one post-quantum throughout is skipped, one whose key is
// post-quantum but holds an X25519 entry is rekeyed; a sealed vault with
// such an entry is not done.
func TestVaultRekeySeveralRekeysAVaultWithAClassicalEntry(t *testing.T) {
	passphrase := "the old passphrase"
	_, asked := twoVaults(t, &passphrase)
	batchpassStandIn(t)
	manyKeys(t)
	passphraseTerminal(t, shownPassphrase)
	org := Org()
	if err := Store(org, "old", Payload{Password: "value-of-old"}, Meta{Kind: "token", Domains: []string{"old.example"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := vaultCmd(t, "", "rekey", "--all", "--pq", "--generate", "-y"); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"work", "personal", org} {
		if done, err := vaultDonePQ(v); err != nil || !done {
			t.Fatalf("%s after the first rekey: %v %v", v, done, err)
		}
	}
	readsClassicalEntries(t)

	// A sealed vault with an X25519 entry is not done, by its entries'
	// count (lmice setup copy names such a vault classical by the same
	// count, with the reason: setupvault_test.go).
	if n := LocalClassical("work"); n != 0 {
		t.Fatalf("work is post-quantum throughout yet has %d classical entries", n)
	}
	back := onClassicalKey(t, "work", "release-key")
	if n := LocalClassical("work"); n != 1 {
		t.Errorf("work with an X25519 entry: %d classical entries, not 1", n)
	}
	if done, _ := vaultDonePQ("work"); done {
		t.Error("work with an X25519 entry counts as post-quantum")
	}
	back()

	// The agents' plain vault with an X25519 entry: rekeyed, the sealed
	// ones skipped without a passphrase asked.
	onClassicalKey(t, org, "old")
	*asked = 0
	out, err := vaultCmd(t, "", "rekey", "--all", "--pq", "--generate", "-y")
	if err != nil {
		t.Fatal(err)
	}
	if *asked != 0 {
		t.Errorf("age asked %d times for vaults that are skipped", *asked)
	}
	if !strings.Contains(out, "work: post-quantum already") || !strings.Contains(out, "personal: post-quantum already") || !strings.Contains(out, "the "+org+" vault's key is post-quantum") {
		t.Errorf("the answer: %s", out)
	}
	if n := LocalClassical(org); n != 0 {
		t.Errorf("%d of %s's entries still classical", n, org)
	}
	if v, err := vaultValue(org, "old", "password"); err != nil || v != "value-of-old" {
		t.Errorf("the entry after the rekey: %q %v", v, err)
	}
}
