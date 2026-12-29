package vault

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// protectStandIn replaces age with a model of keys: a key
// AGE-SECRET-KEY-1X opens what was encrypted to age1x, and nothing else; a
// sealed key opens with the passphrase typed (the person's stand-in) and
// counts each time age would have asked. The plain keys init makes are one
// per vault, so a test can tell which key opens what.
func protectStandIn(t *testing.T, passphrase *string) (asked *int) {
	t.Helper()
	asked = new(int)
	recipientOf := func(key string) string {
		// A key file's identity line, its # comments aside; a post-quantum
		// key (AGE-SECRET-KEY-PQ-1X) opens what was encrypted to age1pq1x.
		key = strings.TrimSpace(key)
		for _, line := range strings.Split(key, "\n") {
			if line = strings.TrimSpace(line); strings.HasPrefix(line, "AGE-SECRET-KEY-") {
				key = line
			}
		}
		if rest, ok := strings.CutPrefix(key, "AGE-SECRET-KEY-PQ-1"); ok {
			return "age1pq1" + strings.ToLower(rest)
		}
		return "age1" + strings.ToLower(strings.TrimPrefix(key, "AGE-SECRET-KEY-1"))
	}
	open := func(file, key string) ([]byte, error) {
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		head, body, ok := strings.Cut(strings.TrimPrefix(string(raw), "test-age\n"), "\n")
		if !ok || !strings.HasPrefix(string(raw), "test-age\n") {
			return nil, errors.New("age: not an age file")
		}
		if !slices.Contains(strings.Split(head, ","), recipientOf(key)) {
			return nil, errors.New("age: no identity matched any of the recipients")
		}
		return hex.DecodeString(body)
	}
	unseal := func(file string) (string, error) {
		*asked++
		raw, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		body, ok := strings.CutPrefix(string(raw), "age-encryption.org/v1\nscrypt "+*passphrase+"\n")
		if !ok {
			return "", errors.New("age: incorrect passphrase")
		}
		key, err := hex.DecodeString(body)
		return string(key), err
	}
	age, keygen, recipient, person, newKey, of := Age, Keygen, Recipient, vaultAgePerson, vaultNewKey, vaultRecipientOf
	t.Cleanup(func() {
		Age, Keygen, Recipient, vaultAgePerson, vaultNewKey, vaultRecipientOf = age, keygen, recipient, person, newKey, of
	})
	Keygen = func(path string) error {
		name := strings.TrimSuffix(filepath.Base(path), ".key")
		return os.WriteFile(path, []byte("AGE-SECRET-KEY-1OLD"+strings.ToUpper(name)+"\n"), 0o600)
	}
	Recipient = func(path string) (string, error) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", errors.New("no key for this vault: lmice vault init")
		}
		return recipientOf(string(raw)), nil
	}
	vaultNewKey = func() ([]byte, error) { return []byte("AGE-SECRET-KEY-1NEW"), nil }
	vaultRecipientOf = func(key []byte) (string, error) { return recipientOf(string(key)), nil }
	Age = func(args []string, input []byte) ([]byte, error) {
		switch {
		case len(args) == 4 && args[0] == "-d" && args[1] == "-i" && args[2] == "-":
			return open(args[3], string(input))
		case len(args) == 4 && args[0] == "-d" && args[1] == "-i":
			key, err := os.ReadFile(args[2])
			if err != nil {
				return nil, errors.New("age: no identity file")
			}
			return open(args[3], string(key))
		case len(args) >= 2 && args[0] == "-r":
			var to []string
			for i := 0; i+1 < len(args); i += 2 {
				to = append(to, args[i+1])
			}
			return []byte("test-age\n" + strings.Join(to, ",") + "\n" + hex.EncodeToString(input)), nil
		}
		return nil, fmt.Errorf("age: unexpected %v", args)
	}
	vaultAgePerson = func(args []string, input []byte) ([]byte, error) {
		switch {
		case len(args) == 1 && args[0] == "-p":
			*asked += 2
			return []byte("age-encryption.org/v1\nscrypt " + *passphrase + "\n" + hex.EncodeToString(input)), nil
		case len(args) == 2 && args[0] == "-d":
			key, err := unseal(args[1])
			return []byte(key), err
		case len(args) == 4 && args[0] == "-d" && args[1] == "-i":
			key, err := unseal(args[2])
			if err != nil {
				return nil, err
			}
			return open(args[3], key)
		}
		return nil, fmt.Errorf("age: unexpected %v", args)
	}
	return asked
}

// The work vault protected: what agents use moves to the agents' vault,
// the rest is encrypted again to a new key kept only sealed, the old key is
// kept sealed to the new one and its plain file is gone; then a person
// opens a secret with the passphrase and an agent is refused before age
// runs. A second run does nothing.
func TestVaultProtectSealsTheKeyAndMovesWhatAgentsUse(t *testing.T) {
	home := vaultTestSetup(t, true)
	passphrase := "a long test passphrase"
	asked := protectStandIn(t, &passphrase)
	vaultAddTestSecret(t, "release-key", "the-signing-key", "--uses", "none")
	vaultAddTestSecret(t, "remote-pc", "remote-password", "--domain", "pc1.example")
	keyDir := filepath.Join(home, ".config", "linuxmice", "vault")

	// Not a person: refused before anything.
	Person = func() bool { return false }
	if _, err := vaultCmd(t, "", "protect", "work", "-y"); err == nil || !strings.Contains(err.Error(), "the owner's, at a terminal") {
		t.Fatalf("an agent: %v", err)
	}
	Person = func() bool { return true }
	// The plan names what moves and changes nothing.
	plan := protectStderr(t, func() {
		if _, err := vaultCmd(t, "", "protect", "work", "-n"); !errors.Is(err, cli.ErrPlanned) {
			t.Fatalf("plan: %v", err)
		}
	})
	for _, want := range []string{"what agents use moves to business first (work/remote-pc)", "every other secret in it (1) is encrypted again", "work.key.bak-", "agents can no longer open work"} {
		if !strings.Contains(plan, want) {
			t.Errorf("the plan lacks %q: %s", want, plan)
		}
	}
	if !Exists(filepath.Join(keyDir, "work.key")) || Exists(filepath.Join(keyDir, "work.key.age")) || *asked != 0 {
		t.Fatal("a plan changed something")
	}

	out, err := vaultCmd(t, "", "protect", "work", "-y", "-o", "json")
	if err != nil {
		t.Fatalf("protect: %v %s", err, out)
	}
	var r VaultProtectReport
	if err := json.Unmarshal([]byte(out), &r); err != nil || !r.Protected {
		t.Fatalf("%s %v", out, err)
	}
	if !slices.Equal(r.Moved, []string{"work/remote-pc → business/remote-pc"}) || !slices.Equal(r.EncryptedAgain, []string{"work/release-key"}) || len(r.Unreadable) != 0 {
		t.Fatalf("%+v", r)
	}
	// Set twice, checked once.
	if *asked != 3 {
		t.Fatalf("age asked %d times, want 3", *asked)
	}
	if Exists(filepath.Join(keyDir, "work.key")) || !Protected("work") {
		t.Fatal("the plain key is still there")
	}
	if pub, _ := os.ReadFile(filepath.Join(keyDir, "work.pub")); strings.TrimSpace(string(pub)) != "age1new" {
		t.Fatalf("work.pub: %q", pub)
	}
	// The secret is encrypted to the new key alone; its old file kept.
	secret, _ := Files("work", "release-key")
	if raw, _ := os.ReadFile(secret); !strings.HasPrefix(string(raw), "test-age\nage1new\n") {
		t.Fatalf("not encrypted to the new key: %q", raw)
	}
	if baks, _ := filepath.Glob(secret + ".bak-*"); len(baks) != 1 {
		t.Fatalf("the old file kept: %v", baks)
	}
	// The old key, sealed to the new one.
	if r.OldKey == "" {
		t.Fatal("no old key")
	}
	back, err := Age([]string{"-d", "-i", "-", r.OldKey}, []byte("AGE-SECRET-KEY-1NEW\n"))
	if err != nil || strings.TrimSpace(string(back)) != "AGE-SECRET-KEY-1OLDWORK" {
		t.Fatalf("the old key: %q %v", back, err)
	}
	// What agents use moved to the agents' vault, still usable there; its
	// old files in .removed/.
	if got, err := vaultValue("business", "remote-pc", "password"); err != nil || got != "remote-password" {
		t.Fatalf("moved: %q %v", got, err)
	}
	if moved, _ := filepath.Glob(filepath.Join(DataDir("work"), ".removed", "remote-pc-*-moved-to-business.age")); len(moved) != 1 {
		t.Fatalf(".removed: %v", moved)
	}
	if vaultPolicy("work") != "never" {
		t.Fatalf("policy: %s", vaultPolicy("work"))
	}

	// A person opens it with the passphrase; a wrong one opens nothing.
	if got, err := vaultValue("work", "release-key", "password"); err != nil || got != "the-signing-key" {
		t.Fatalf("a person: %q %v", got, err)
	}
	passphrase = "not the passphrase"
	if _, err := vaultValue("work", "release-key", "password"); err == nil || !strings.Contains(err.Error(), "incorrect passphrase") {
		t.Fatalf("a wrong passphrase: %v", err)
	}
	passphrase = "a long test passphrase"
	// An agent: refused before age runs.
	Person = func() bool { return false }
	before := *asked
	if _, err := vaultValue("work", "release-key", "password"); err == nil || !strings.Contains(err.Error(), "only a person at this PC's terminal") {
		t.Fatalf("an agent: %v", err)
	}
	if *asked != before {
		t.Fatal("age was asked for an agent")
	}
	// Adding a secret needs no passphrase (the public half).
	Person = func() bool { return true }
	if _, err := vaultCmd(t, "another\n", "add", "work/more", "-y"); err != nil || *asked != before {
		t.Fatalf("add to a protected vault: %v, asked %d", err, *asked-before)
	}
	// No agent use and no agents policy for it.
	if _, err := vaultCmd(t, "", "uses", "work/release-key", "http", "-y"); err == nil || !strings.Contains(err.Error(), "protected") {
		t.Fatalf("uses: %v", err)
	}
	if _, err := vaultCmd(t, "", "agents", "work", "use", "-y"); err == nil || !strings.Contains(err.Error(), "stays never") {
		t.Fatalf("agents: %v", err)
	}
	// Again: nothing to do.
	if out, err := vaultCmd(t, "", "protect", "work", "-y"); err != nil || !strings.Contains(out, "protected already") {
		t.Fatalf("again: %q %v", out, err)
	}
	log, _ := os.ReadFile(filepath.Join(home, "audit.jsonl"))
	if !strings.Contains(string(log), `"action":"vault.protect"`) || strings.Contains(string(log), "the-signing-key") || strings.Contains(string(log), "a long test passphrase") {
		t.Fatalf("change log: %s", log)
	}
}

// A secret that does not open with the vault's key stops protect before
// anything changes; once it opens, protect runs whole.
func TestVaultProtectChangesNothingWhileASecretWillNotOpen(t *testing.T) {
	vaultTestSetup(t, true)
	passphrase := "a long test passphrase"
	asked := protectStandIn(t, &passphrase)
	vaultAddTestSecret(t, "good", "one", "--uses", "none")
	vaultAddTestSecret(t, "broken", "two", "--uses", "none")
	broken, _ := Files("work", "broken")
	good, _ := os.ReadFile(broken)
	if err := os.WriteFile(broken, []byte("test-age\nage1someoneelse\n00"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := vaultCmd(t, "", "protect", "work", "-y"); err == nil || !strings.Contains(err.Error(), "nothing was changed") || !strings.Contains(err.Error(), "work/broken") {
		t.Fatalf("%v", err)
	}
	keyDir := KeyDir()
	if *asked != 0 || Exists(filepath.Join(keyDir, "work.key.age")) || Exists(filepath.Join(keyDir, "work.pub")) || !Exists(KeyPath("work")) {
		t.Fatal("something changed")
	}
	if err := os.WriteFile(broken, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := vaultCmd(t, "", "protect", "work", "-y"); err != nil || !strings.Contains(out, "protected with a passphrase") {
		t.Fatalf("%q %v", out, err)
	}
	if got, err := vaultValue("work", "broken", "password"); err != nil || got != "two" {
		t.Fatalf("%q %v", got, err)
	}
}

// A mistyped check: the sealed key lies aside, nothing else changed, and the
// next run sets a passphrase anew (no run before's key to ask for).
func TestVaultProtectAMistypedCheckLeavesNothingToAskFor(t *testing.T) {
	vaultTestSetup(t, true)
	passphrase := "a long test passphrase"
	asked := protectStandIn(t, &passphrase)
	vaultAddTestSecret(t, "one", "one", "--uses", "none")
	person := vaultAgePerson
	t.Cleanup(func() { vaultAgePerson = person })
	vaultAgePerson = func(args []string, input []byte) ([]byte, error) {
		if len(args) == 2 && args[0] == "-d" {
			return nil, errors.New("age: incorrect passphrase")
		}
		return person(args, input)
	}
	if _, err := vaultCmd(t, "", "protect", "work", "-y"); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("%v", err)
	}
	if Exists(WrappedPath("work")) || Exists(WrappedPath("work")+".new") || Exists(filepath.Join(KeyDir(), "work.pub")) {
		t.Fatal("a sealed key a later run would ask for")
	}
	if aside, _ := filepath.Glob(WrappedPath("work") + ".failed-*"); len(aside) != 1 {
		t.Fatalf("aside: %v", aside)
	}
	vaultAgePerson = person
	*asked = 0
	if _, err := vaultCmd(t, "", "protect", "work", "-y"); err != nil || *asked != 3 {
		t.Fatalf("the next run: %v, asked %d (want 3: set anew)", err, *asked)
	}
}

// A run that stopped after the plain key was moved aside: the vault is
// protected already, and the run after removes what is left and sets the
// policy to never.
func TestVaultProtectFinishesWhatARunLeft(t *testing.T) {
	vaultTestSetup(t, true)
	passphrase := "a long test passphrase"
	protectStandIn(t, &passphrase)
	vaultAddTestSecret(t, "one", "one", "--uses", "none")
	if _, err := vaultCmd(t, "", "protect", "work", "-y"); err != nil {
		t.Fatal(err)
	}
	leftover := KeyPath("work") + ".wiping"
	if err := os.WriteFile(leftover, []byte("AGE-SECRET-KEY-1OLDWORK\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, _ := ReadConfig()
	c.Agents["work"] = "use"
	if err := writeVaultConfig(c); err != nil {
		t.Fatal(err)
	}
	// A plan changes nothing.
	if _, err := vaultCmd(t, "", "protect", "work", "-n"); !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("plan: %v", err)
	}
	if !Exists(leftover) || vaultPolicy("work") != "use" {
		t.Fatal("a plan finished it")
	}
	if out, err := vaultCmd(t, "", "protect", "work", "-y"); err != nil || !strings.Contains(out, "protected already") {
		t.Fatalf("%q %v", out, err)
	}
	if Exists(leftover) || vaultPolicy("work") != "never" {
		t.Fatal("the leftover or the policy")
	}
}

// Halfway (the new sealed key made, a secret under it, the plain key still
// there): a person opens that secret with the passphrase; an agent does not.
func TestVaultHalfwayProtectedOpensForAPerson(t *testing.T) {
	vaultTestSetup(t, true)
	passphrase := "a long test passphrase"
	asked := protectStandIn(t, &passphrase)
	vaultAddTestSecret(t, "one", "one", "--uses", "none")
	key := []byte("AGE-SECRET-KEY-1NEW\n")
	sealed, _ := vaultAgePerson([]string{"-p"}, key)
	if err := WritePrivate(WrappedPath("work"), sealed); err != nil {
		t.Fatal(err)
	}
	if err := WritePrivate(filepath.Join(KeyDir(), "work.pub"), []byte("age1new\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := vaultCmd(t, "another\n", "add", "work/added", "-y"); err != nil {
		t.Fatal(err)
	}
	*asked = 0
	if got, err := vaultValue("work", "added", "password"); err != nil || got != "another" || *asked != 1 {
		t.Fatalf("a person: %q %v asked %d", got, err, *asked)
	}
	if got, err := vaultValue("work", "one", "password"); err != nil || got != "one" || *asked != 1 {
		t.Fatalf("under the old key, no passphrase: %q %v asked %d", got, err, *asked)
	}
	Person = func() bool { return false }
	if _, err := vaultValue("work", "added", "password"); err == nil || *asked != 1 {
		t.Fatalf("an agent: %v asked %d", err, *asked)
	}
}

// A VAULT.pub of another key (planted, or restored from a copy changed in
// the cloud) is caught when a person opens the sealed key: nothing opens,
// and the critical message gives the fix. fix-pub writes the right one,
// keeps the wrong one aside and names the secret added to the other key.
// A VAULT.pub that is not one recipient is refused before an add.
func TestVaultOpenCatchesAPubOfAnotherKey(t *testing.T) {
	vaultTestSetup(t, true)
	passphrase := "a long test passphrase"
	asked := protectStandIn(t, &passphrase)
	vaultAddTestSecret(t, "release-key", "the-signing-key", "--uses", "none")
	if _, err := vaultCmd(t, "", "protect", "work", "-y"); err != nil {
		t.Fatal(err)
	}
	pub := PubPath("work")
	writeAt(t, pub, "age1attacker\n")
	// Adding needs no passphrase, so the planted half takes a new secret.
	if _, err := vaultCmd(t, "stolen-value\n", "add", "work/stolen", "-y"); err != nil {
		t.Fatal(err)
	}
	before := *asked
	_, err := vaultValue("work", "release-key", "password")
	if err == nil {
		t.Fatal("a secret opened beside a planted work.pub")
	}
	for _, want := range []string{"CRITICAL: work.pub does not belong to the work vault's key", "it names age1attacker", "public half is age1new", "may be readable by whoever holds it", "Nothing was opened", "lmice vault fix-pub work -y"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in: %v", want, err)
		}
	}
	if *asked != before+1 {
		t.Errorf("age asked %d times, want once", *asked-before)
	}
	// An agent is refused fix-pub; a plan changes nothing.
	Person = func() bool { return false }
	if _, err := vaultCmd(t, "", "fix-pub", "work", "-y"); err == nil || !strings.Contains(err.Error(), "the owner's, at a terminal") {
		t.Fatalf("an agent: %v", err)
	}
	Person = func() bool { return true }
	if _, err := vaultCmd(t, "", "fix-pub", "work", "-n"); !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("plan: %v", err)
	}
	if raw, _ := os.ReadFile(pub); string(raw) != "age1attacker\n" {
		t.Fatal("a plan changed work.pub")
	}
	out, err := vaultCmd(t, "", "fix-pub", "work", "-y")
	if err != nil || !strings.Contains(out, "work.pub now holds the work vault's own public half; the wrong one is kept as") || !strings.Contains(out, "1 secret(s) do not open") || !strings.Contains(out, "work/stolen") || strings.Contains(out, "release-key") {
		t.Fatalf("fix-pub: %q %v", out, err)
	}
	if raw, _ := os.ReadFile(pub); strings.TrimSpace(string(raw)) != "age1new" {
		t.Fatalf("work.pub: %q", raw)
	}
	// Kept aside, of which lmice secrets says nothing (main's
	// TestLmiceOwnFilesAndWhatOfThemIsSaid).
	if aside, _ := filepath.Glob(pub + ".bad-*"); len(aside) != 1 {
		t.Fatalf("the wrong one kept: %v", aside)
	}
	if got, err := vaultValue("work", "release-key", "password"); err != nil || got != "the-signing-key" {
		t.Fatalf("after fix-pub: %q %v", got, err)
	}
	if out, err := vaultCmd(t, "", "fix-pub", "work", "-y"); err != nil || !strings.Contains(out, "already; nothing changed") {
		t.Fatalf("again: %q %v", out, err)
	}
	// Not one recipient: nothing is encrypted to it.
	for _, bad := range []string{"age1one\nage1two\n", "not a key\n"} {
		writeAt(t, pub, bad)
		if _, err := vaultCmd(t, "x\n", "add", "work/more", "-y"); err == nil || !strings.Contains(err.Error(), "work.pub is not one age public key") {
			t.Errorf("an add to %q: %v", bad, err)
		}
	}
	os.Remove(pub)
	if _, err := vaultCmd(t, "x\n", "add", "work/more", "-y"); err == nil || !strings.Contains(err.Error(), "has no work.pub") {
		t.Errorf("an add with no work.pub: %v", err)
	}
	if more, _ := Files("work", "more"); Exists(more) {
		t.Error("a secret was encrypted to a broken public half")
	}
}

// The agents' vault is never the one protected, and never itself protected.
func TestVaultProtectRefusesTheAgentsVault(t *testing.T) {
	vaultTestSetup(t, true)
	passphrase := "x"
	protectStandIn(t, &passphrase)
	vaultAddTestSecret(t, "a", "one")
	if _, err := vaultCmd(t, "", "protect", "business", "-y"); err == nil || !strings.Contains(err.Error(), "agents' vault") {
		t.Fatalf("%v", err)
	}
	if _, err := vaultCmd(t, "", "protect", "work", "--agents-to", "nowhere", "-y"); err == nil || !strings.Contains(err.Error(), `no vault "nowhere"`) {
		t.Fatalf("%v", err)
	}
}

// protectStderr is what f writes to stderr (approve's plan).
func protectStderr(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	was := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = was }()
	f()
	w.Close()
	os.Stderr = was
	out, _ := io.ReadAll(r)
	return string(out)
}

func TestDecryptWithPassphraseAndSigningKeys(t *testing.T) {
	vaultTestSetup(t, true)
	oldWF := scryptWorkFactor
	scryptWorkFactor = 10
	t.Cleanup(func() { scryptWorkFactor = oldWF })

	passphrase := "ignored-by-scrypt"
	protectStandIn(t, &passphrase)
	if _, err := vaultCmd(t, "", "init", "-y"); err != nil {
		t.Fatal(err)
	}

	// Add a signing key and a non-signing secret in the work vault.
	if err := Store("work", "release-key", Payload{Password: "lmice-release-key-v1 TESTDATA"}, Meta{Kind: "signing", Added: "2026-12-29", Changed: "2026-12-29"}); err != nil {
		t.Fatal(err)
	}
	if _, err := vaultCmd(t, "regular-pass\n", "add", "work/other", "-y"); err != nil {
		t.Fatal(err)
	}

	keys := SigningKeys()
	if len(keys) != 1 || keys[0].Spec != "work/release-key" || keys[0].Protected {
		t.Fatalf("plain SigningKeys() = %+v", keys)
	}

	// Plain vault opens with DecryptWithPassphrase without requiring a passphrase.
	p, err := DecryptWithPassphrase("work", "release-key", nil)
	if err != nil || p.Password != "lmice-release-key-v1 TESTDATA" {
		t.Fatalf("plain DecryptWithPassphrase: %+v %v", p, err)
	}

	// Seal the work vault key with real scrypt and remove plain key so work is protected.
	plainKeyBytes, err := os.ReadFile(KeyPath("work"))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := vaultRecipientOf(plainKeyBytes)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := scryptSeal(plainKeyBytes, []byte("correct-desk-passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(WrappedPath("work"), sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(PubPath("work"), []byte(pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(KeyPath("work")); err != nil {
		t.Fatal(err)
	}

	keys = SigningKeys()
	if len(keys) != 1 || !keys[0].Protected {
		t.Fatalf("protected SigningKeys() = %+v", keys)
	}

	// Empty and wrong passphrases fail cleanly.
	if _, err := DecryptWithPassphrase("work", "release-key", nil); err == nil {
		t.Fatal("expected error for empty passphrase")
	}
	if _, err := DecryptWithPassphrase("work", "release-key", []byte("wrong-passphrase")); err == nil || !strings.Contains(err.Error(), "not the passphrase") {
		t.Fatalf("wrong passphrase err = %v", err)
	}

	// Correct passphrase succeeds.
	p, err = DecryptWithPassphrase("work", "release-key", []byte("correct-desk-passphrase"))
	if err != nil || p.Password != "lmice-release-key-v1 TESTDATA" {
		t.Fatalf("protected DecryptWithPassphrase: %+v %v", p, err)
	}

	// Swapped work.pub is refused even with the right passphrase.
	if err := os.WriteFile(PubPath("work"), []byte("age1attacker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptWithPassphrase("work", "release-key", []byte("correct-desk-passphrase")); err == nil || !strings.Contains(err.Error(), "work.pub") {
		t.Fatalf("swapped pub err = %v", err)
	}
}
