package vault

import (
	"bytes"
	"encoding/hex"
	"errors"
	"linuxmice/lmicego/internal/agefile"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// testPQPub is a post-quantum age public key's form (age1pq1..., 1,959
// characters), no key of anyone's.
var testPQPub = "age1pq1" + strings.Repeat("q", 1952)

// pqAge says which age the test has (its version), and gives back nothing
// else: age-keygen is replaced where a test needs it.
func pqAge(t *testing.T, version string) {
	t.Helper()
	was, run := vaultAgeVersion, vaultKeygenRun
	t.Cleanup(func() { vaultAgeVersion, vaultKeygenRun = was, run })
	vaultAgeVersion = func() (string, error) { return version, nil }
	vaultKeygenRun = func(args []string) ([]byte, error) {
		t.Fatalf("age-keygen run with %v", args)
		return nil, nil
	}
}

// A new vault's key is made with age-keygen -pq, and lmice reads it as
// post-quantum from its key file alone.
func TestVaultKeygenMakesAPostQuantumKey(t *testing.T) {
	keygen := Keygen
	vaultTestSetup(t, true)
	pqAge(t, "v1.3.2")
	var got []string
	vaultKeygenRun = func(args []string) ([]byte, error) {
		got = args
		path := args[len(args)-1]
		return nil, os.WriteFile(path, []byte("# created: 2026-12-07T10:00:00+01:00\n# public key: age1pq1abc\nAGE-SECRET-KEY-PQ-1ABCDEF\n"), 0o600)
	}
	if err := os.MkdirAll(KeyDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := keygen(KeyPath("work")); err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 || got[0] != "-pq" || !slices.Contains(got, "-o") {
		t.Fatalf("age-keygen ran with %v, not -pq -o PATH", got)
	}
	if pq, err := PostQuantum("work"); err != nil || !pq {
		t.Fatalf("the new key is not read as post-quantum: %v %v", pq, err)
	}
	// An age-keygen that wrote an X25519 key all the same is refused.
	vaultKeygenRun = func(args []string) ([]byte, error) {
		return nil, os.WriteFile(args[len(args)-1], []byte("AGE-SECRET-KEY-1ABCDEF\n"), 0o600)
	}
	if err := keygen(KeyPath("personal")); err == nil || !strings.Contains(err.Error(), "no post-quantum key") {
		t.Fatalf("an X25519 key from -pq: %v", err)
	}
}

// An age older than 1.3 makes no post-quantum key: init and protect's new
// key are refused, naming the update, and age-keygen never runs.
func TestVaultRefusesAnAgeWithoutPostQuantum(t *testing.T) {
	keygen := Keygen
	vaultTestSetup(t, true)
	pqAge(t, "v1.2.1")
	Keygen = keygen
	update := "the platform's package"
	if runtime.GOOS == "windows" {
		update = "winget upgrade FiloSottile.age"
	}
	_, err := vaultCmd(t, "", "init", "-y")
	if err == nil || !strings.Contains(err.Error(), "age 1.2.1 makes no post-quantum keys") || !strings.Contains(err.Error(), update) {
		t.Fatalf("init with age 1.2.1: %v", err)
	}
	if Exists(KeyPath("personal")) {
		t.Error("a key was made with an old age")
	}
	if _, err := vaultNewKey(); err == nil || !strings.Contains(err.Error(), update) {
		t.Fatalf("protect's new key with age 1.2.1: %v", err)
	}
	for version, ok := range map[string]bool{"v1.3.0": true, "1.3.2": true, "v1.10.0": true, "v2.0.0": true, "v1.2.9": false, "v0.9.0": false, "(devel)": true} {
		vaultAgeVersion = func() (string, error) { return version, nil }
		if err := vaultAgePQReady(); (err == nil) != ok {
			t.Errorf("age %s: %v", version, err)
		}
	}
}

// rekeyStandIn is protect's model of age, with a post-quantum key for the
// rekey and age 1.3.2.
func rekeyStandIn(t *testing.T, passphrase *string) *int {
	t.Helper()
	asked := protectStandIn(t, passphrase)
	pqAge(t, "v1.3.2")
	return asked
}

// The agents' plain vault rekeyed without a passphrase, from an agent's
// shell too: each entry encrypted again to the new key, checked; the old
// folder and the old key (encrypted to the new one) kept; the plain old key
// overwritten and removed; VAULT.pub post-quantum.
func TestVaultRekeyPlainVault(t *testing.T) {
	home := vaultTestSetup(t, true)
	passphrase := "unused"
	asked := rekeyStandIn(t, &passphrase)
	vaultAddTestSecret(t, "seed", "x")
	org := Org()
	for _, name := range []string{"api", "db"} {
		if err := Store(org, name, Payload{Password: "value-of-" + name}, Meta{Kind: "token", Domains: []string{name + ".example"}}); err != nil {
			t.Fatal(err)
		}
	}
	oldEntry, _ := os.ReadFile(func() string { a, _ := Files(org, "api"); return a }())
	Person = func() bool { return false }
	if pq, _ := PostQuantum(org); pq {
		t.Fatal("the stand-in's key is post-quantum before the rekey")
	}
	vaultNewKey = func() ([]byte, error) { return []byte("AGE-SECRET-KEY-PQ-1NEXT"), nil }
	if _, err := vaultCmd(t, "", "rekey", org, "--pq"); !errors.Is(err, cli.ErrNeedsApproval) {
		t.Fatalf("without -y: %v", err)
	}
	if _, err := vaultCmd(t, "", "rekey", org, "-y"); err == nil || !strings.Contains(err.Error(), "--pq") {
		t.Fatalf("without --pq: %v", err)
	}
	out, err := vaultCmd(t, "", "rekey", org, "--pq", "-y")
	if err != nil {
		t.Fatal(err)
	}
	if *asked != 0 {
		t.Errorf("a plain vault's rekey asked for a passphrase %d times", *asked)
	}
	for _, want := range []string{"post-quantum", "2 secret(s) encrypted again", org + "/api opened with the new key", ".bak-"} {
		if !strings.Contains(out, want) {
			t.Errorf("the answer lacks %q: %s", want, out)
		}
	}
	keyDir := filepath.Join(home, ".config", "linuxmice", "vault")
	if pub, _ := os.ReadFile(filepath.Join(keyDir, org+".pub")); strings.TrimSpace(string(pub)) != "age1pq1next" {
		t.Errorf("%s.pub: %q", org, pub)
	}
	if pq, err := PostQuantum(org); err != nil || !pq {
		t.Errorf("after the rekey: %v %v", pq, err)
	}
	if key, _ := os.ReadFile(KeyPath(org)); !strings.Contains(string(key), "AGE-SECRET-KEY-PQ-1NEXT") || !strings.Contains(string(key), "# public key: age1pq1next") {
		t.Errorf("the new plain key: %q", key)
	}
	if Exists(KeyPath(org)+".wiping") || Exists(KeyPath(org)+".rekey-new") || Exists(filepath.Join(keyDir, org+".rekey-commit")) {
		t.Error("a part of the rekey was left")
	}
	// The bytes on disk: each entry to the new key alone, opening to its
	// own value; the old entry as it was in the kept folder.
	for _, name := range []string{"api", "db"} {
		secret, meta := Files(org, name)
		raw, _ := os.ReadFile(secret)
		if !strings.HasPrefix(string(raw), "test-age\nage1pq1next\n") {
			t.Errorf("%s is not encrypted to the new key alone: %q", name, raw)
		}
		p, err := Decrypt(org, name)
		if err != nil || p.Password != "value-of-"+name {
			t.Errorf("%s after the rekey: %q %v", name, p.Password, err)
		}
		if m, _ := os.ReadFile(meta); !strings.Contains(string(m), name+".example") {
			t.Errorf("%s's plain part was not carried: %q", name, m)
		}
	}
	baks, _ := filepath.Glob(DataDir(org) + ".bak-*")
	if len(baks) != 1 {
		t.Fatalf("the old folder kept: %v", baks)
	}
	if kept, _ := os.ReadFile(filepath.Join(baks[0], "api.age")); !bytes.Equal(kept, oldEntry) {
		t.Error("the old folder does not hold the old entry as it was")
	}
	archive := filepath.Join(keyDir, org+".key.bak-"+time.Now().Format("2006-01-02")+".age")
	back, err := Age([]string{"-d", "-i", "-", archive}, []byte("AGE-SECRET-KEY-PQ-1NEXT\n"))
	if err != nil || !strings.Contains(string(back), "AGE-SECRET-KEY-1OLD") {
		t.Errorf("the old key's archive: %q %v", back, err)
	}
	// Run again: nothing to do.
	if out, err := vaultCmd(t, "", "rekey", org, "--pq", "-y"); err != nil || !strings.Contains(out, "post-quantum already") {
		t.Errorf("again: %q %v", out, err)
	}
}

// A protected vault: refused from an agent's shell; the plan says age asks
// four times; the rekey opens the old key once, seals the new one (twice)
// and checks it (once); the old sealed key is kept as it was.
func TestVaultRekeyProtectedVault(t *testing.T) {
	home := vaultTestSetup(t, true)
	passphrase := "the old passphrase"
	asked := rekeyStandIn(t, &passphrase)
	vaultAddTestSecret(t, "release-key", "the-signing-key", "--uses", "none")
	vaultAddTestSecret(t, "notes", "the-notes", "--uses", "none")
	if _, err := vaultCmd(t, "", "protect", "work", "-y"); err != nil {
		t.Fatal(err)
	}
	keyDir := filepath.Join(home, ".config", "linuxmice", "vault")
	oldSealed, _ := os.ReadFile(filepath.Join(keyDir, "work.key.age"))
	pubBefore, _ := os.ReadFile(filepath.Join(keyDir, "work.pub"))
	vaultNewKey = func() ([]byte, error) { return []byte("AGE-SECRET-KEY-PQ-1NEXT"), nil }

	// From an agent's shell (CLAUDECODE and the others make Person
	// false): refused before anything, age never asked.
	t.Setenv("CLAUDECODE", "1")
	was := Person
	Person = func() bool { return cli.AgentShell() == "" }
	*asked = 0
	if _, err := vaultCmd(t, "", "rekey", "work", "--pq", "-y"); err == nil || !strings.Contains(err.Error(), "the owner's, at a terminal") {
		t.Fatalf("an agent's shell: %v", err)
	}
	Person = was
	os.Unsetenv("CLAUDECODE")
	if *asked != 0 {
		t.Fatal("age asked for the passphrase from an agent's shell")
	}

	plan := protectStderr(t, func() {
		if _, err := vaultCmd(t, "", "rekey", "work", "--pq", "-n"); !errors.Is(err, cli.ErrPlanned) {
			t.Fatalf("plan: %v", err)
		}
	})
	for _, want := range []string{"four times", "once for the current passphrase", "twice for the new one", "work.bak-", "work.key.bak-", "never written plain"} {
		if !strings.Contains(plan, want) {
			t.Errorf("the plan lacks %q: %s", want, plan)
		}
	}
	if *asked != 0 {
		t.Fatal("the plan asked for a passphrase")
	}

	if _, err := vaultCmd(t, "", "rekey", "work", "--pq", "-y"); err != nil {
		t.Fatal(err)
	}
	if *asked != 4 {
		t.Errorf("age asked %d times, not 4 (old once, new twice, check once)", *asked)
	}
	if pub, _ := os.ReadFile(filepath.Join(keyDir, "work.pub")); strings.TrimSpace(string(pub)) != "age1pq1next" {
		t.Errorf("work.pub: %q (was %q)", pub, pubBefore)
	}
	// protect kept its old key under the day's first name; the rekey takes
	// the next, still ending in .age.
	archive := filepath.Join(keyDir, "work.key.bak-"+time.Now().Format("2006-01-02")+"-1.age")
	if kept, _ := os.ReadFile(archive); !bytes.Equal(kept, oldSealed) {
		t.Error("the old sealed key is not kept as it was")
	}
	if sealed, _ := os.ReadFile(filepath.Join(keyDir, "work.key.age")); !strings.Contains(string(sealed), hex.EncodeToString([]byte("AGE-SECRET-KEY-PQ-1NEXT"))) {
		t.Errorf("work.key.age is not the new key sealed: %q", sealed)
	}
	if !Protected("work") {
		t.Error("the vault is no longer protected")
	}
	*asked = 0
	p, err := Decrypt("work", "release-key")
	if err != nil || p.Password != "the-signing-key" {
		t.Fatalf("opened with the new passphrase: %q %v", p.Password, err)
	}
	if *asked != 1 {
		t.Errorf("an opening asked %d times", *asked)
	}
}

// Interrupted before its swap, the old vault works as it was and nothing of
// the rekey stays; interrupted during its swap, a run after finishes it
// without a passphrase.
func TestVaultRekeyInterrupted(t *testing.T) {
	home := vaultTestSetup(t, true)
	passphrase := "the passphrase"
	asked := rekeyStandIn(t, &passphrase)
	vaultAddTestSecret(t, "a", "value-a", "--uses", "none")
	vaultAddTestSecret(t, "b", "value-b", "--uses", "none")
	if _, err := vaultCmd(t, "", "protect", "work", "-y"); err != nil {
		t.Fatal(err)
	}
	keyDir := filepath.Join(home, ".config", "linuxmice", "vault")
	vaultNewKey = func() ([]byte, error) { return []byte("AGE-SECRET-KEY-PQ-1NEXT"), nil }

	// The second entry's encryption fails.
	age := Age
	n := 0
	Age = func(args []string, input []byte) ([]byte, error) {
		if len(args) > 1 && args[0] == "-r" && args[1] == "age1pq1next" {
			if n++; n == 2 {
				return nil, errors.New("age: stopped")
			}
		}
		return age(args, input)
	}
	if _, err := vaultCmd(t, "", "rekey", "work", "--pq", "-y"); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("a failed encryption: %v", err)
	}
	Age = age
	if pub, _ := os.ReadFile(filepath.Join(keyDir, "work.pub")); strings.TrimSpace(string(pub)) != "age1new" {
		t.Errorf("work.pub changed: %q", pub)
	}
	for _, p := range []string{DataDir("work") + ".rekey-new", filepath.Join(keyDir, "work.key.age.rekey-new"), filepath.Join(keyDir, "work.pub.rekey-new"), filepath.Join(keyDir, "work.rekey-commit")} {
		if Exists(p) {
			t.Errorf("%s was left", p)
		}
	}
	if baks, _ := filepath.Glob(DataDir("work") + ".bak-*"); len(baks) > 0 {
		t.Errorf("a folder was moved aside: %v", baks)
	}
	if p, err := Decrypt("work", "b"); err != nil || p.Password != "value-b" {
		t.Fatalf("the old vault after a stopped rekey: %q %v", p.Password, err)
	}

	// Stopped between the folder's swap and the key's.
	stop := vaultRekeyBetween
	vaultRekeyBetween = func() error { return errors.New("the power went") }
	if _, err := vaultCmd(t, "", "rekey", "work", "--pq", "-y"); err == nil || !strings.Contains(err.Error(), "the power went") {
		t.Fatalf("a stopped swap: %v", err)
	}
	vaultRekeyBetween = stop
	if !Exists(filepath.Join(keyDir, "work.rekey-commit")) || !Exists(filepath.Join(keyDir, "work.key.age.rekey-new")) {
		t.Fatal("the swap's record or the new key is gone")
	}
	*asked = 0
	out, err := vaultCmd(t, "", "rekey", "work", "--pq", "-y")
	if err != nil || !strings.Contains(out, "rekey is finished") {
		t.Fatalf("finishing: %q %v", out, err)
	}
	if *asked != 0 {
		t.Errorf("finishing the swap asked for a passphrase %d times", *asked)
	}
	if pq, _ := PostQuantum("work"); !pq {
		t.Error("work is not post-quantum after the finish")
	}
	if Exists(filepath.Join(keyDir, "work.rekey-commit")) || Exists(filepath.Join(keyDir, "work.key.age.rekey-new")) {
		t.Error("the finish left a part")
	}
	if p, err := Decrypt("work", "a"); err != nil || p.Password != "value-a" {
		t.Fatalf("after the finish: %q %v", p.Password, err)
	}
}

// An X25519 backup key and a post-quantum vault key are never mixed in one
// file: rekey says so before anything, and Store too.
func TestVaultRecipientsAreOfOneKind(t *testing.T) {
	x := "age1" + strings.Repeat("q", 58)
	if err := vaultRecipientsMix("work", testPQPub, x); err == nil || !strings.Contains(err.Error(), "backup_recipient is X25519") {
		t.Errorf("pq vault, X25519 backup: %v", err)
	}
	if err := vaultRecipientsMix("work", x, testPQPub); err == nil || !strings.Contains(err.Error(), "lmice vault rekey work --pq") {
		t.Errorf("X25519 vault, pq backup: %v", err)
	}
	if vaultRecipientsMix("work", testPQPub, testPQPub) != nil || vaultRecipientsMix("work", x, "") != nil {
		t.Error("one kind refused")
	}
	for r, ok := range map[string]bool{testPQPub: true, x: true, "age1pq1" + strings.Repeat("q", 3000): false, "age1 two": false, "AGE1QQQ": false, "age1": false} {
		if agefile.RecipientForm(r) != ok {
			t.Errorf("ageRecipientForm(%.20s...) != %v", r, ok)
		}
	}
	// vault.toml takes a post-quantum backup_recipient.
	vaultTestSetup(t, true)
	writeAt(t, ConfigPath(), "vaults = [\"personal\"]\nbackup_recipient = \""+testPQPub+"\"\n")
	if c, err := ReadConfig(); err != nil || c.BackupRecipient != testPQPub {
		t.Fatalf("a post-quantum backup_recipient: %v", err)
	}
}

// The agents' plain vault interrupted: a run that died after writing the
// old key's archive but before its swap left VAULT.key.old.rekey-new, which
// the next run removes; a run stopped during its swap is finished by the
// next, the old key's archive under the day's name and the plain old key
// gone.
func TestVaultRekeyPlainVaultInterrupted(t *testing.T) {
	home := vaultTestSetup(t, true)
	passphrase := "unused"
	rekeyStandIn(t, &passphrase)
	vaultAddTestSecret(t, "seed", "x")
	org := Org()
	if err := Store(org, "api", Payload{Password: "value-of-api"}, Meta{Kind: "token", Domains: []string{}}); err != nil {
		t.Fatal(err)
	}
	Person = func() bool { return false }
	vaultNewKey = func() ([]byte, error) { return []byte("AGE-SECRET-KEY-PQ-1NEXT"), nil }
	keyDir := filepath.Join(home, ".config", "linuxmice", "vault")
	stale := KeyPath(org) + ".old.rekey-new"
	writeAt(t, stale, "test-age\nage1pq1other\n00")

	stop := vaultRekeyBetween
	vaultRekeyBetween = func() error { return errors.New("the power went") }
	if _, err := vaultCmd(t, "", "rekey", org, "--pq", "-y"); err == nil || !strings.Contains(err.Error(), "the power went") {
		t.Fatalf("a stopped swap: %v", err)
	}
	vaultRekeyBetween = stop
	archive := filepath.Join(keyDir, org+".key.bak-"+time.Now().Format("2006-01-02")+".age")
	if Exists(stale) {
		t.Error("the stale archive of a run before was left, or this run's was not named yet")
	}
	out, err := vaultCmd(t, "", "rekey", org, "--pq", "-y")
	if err != nil || !strings.Contains(out, "rekey is finished") {
		t.Fatalf("finishing: %q %v", out, err)
	}
	back, err := Age([]string{"-d", "-i", "-", archive}, []byte("AGE-SECRET-KEY-PQ-1NEXT\n"))
	if err != nil || !strings.Contains(string(back), "AGE-SECRET-KEY-1OLD") {
		t.Errorf("the old key's archive: %q %v", back, err)
	}
	if Exists(KeyPath(org)+".wiping") || Exists(stale) {
		t.Error("the old plain key or an archive part was left")
	}
	if p, err := Decrypt(org, "api"); err != nil || p.Password != "value-of-api" {
		t.Fatalf("after the finish: %q %v", p.Password, err)
	}
}

// An agent's rekey of the plain vault follows the owner's policy for it:
// never and ask refuse before anything; use lets it go ahead.
func TestVaultRekeyPlainVaultFollowsTheAgentsPolicy(t *testing.T) {
	vaultTestSetup(t, true)
	passphrase := "unused"
	rekeyStandIn(t, &passphrase)
	vaultAddTestSecret(t, "seed", "x")
	org := Org()
	if err := Store(org, "api", Payload{Password: "v"}, Meta{Kind: "token", Domains: []string{}}); err != nil {
		t.Fatal(err)
	}
	Person = func() bool { return false }
	vaultNewKey = func() ([]byte, error) { return []byte("AGE-SECRET-KEY-PQ-1NEXT"), nil }
	setPolicy := func(policy string) {
		t.Helper()
		c, err := ReadConfig()
		if err != nil {
			t.Fatal(err)
		}
		if c.Agents == nil {
			c.Agents = map[string]string{}
		}
		c.Agents[org] = policy
		if err := writeVaultConfig(c); err != nil {
			t.Fatal(err)
		}
	}
	for policy, want := range map[string]string{"never": "set it to never", "ask": "only a person at a terminal answers"} {
		setPolicy(policy)
		if _, err := vaultCmd(t, "", "rekey", org, "--pq", "-y"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("policy %s: %v", policy, err)
		}
		if pq, _ := PostQuantum(org); pq {
			t.Fatalf("policy %s: the vault was rekeyed", policy)
		}
	}
	setPolicy("use")
	// Attention's kept post-quantum answer, which named the vault
	// classical, is dropped by the rekey.
	// (main's hook: TestTheVaultsRekeyDropsTheKeptKexAnswer).
	forget := KexForget
	t.Cleanup(func() { KexForget = forget })
	forgot := 0
	KexForget = func() { forgot++ }
	if _, err := vaultCmd(t, "", "rekey", org, "--pq", "-y"); err != nil {
		t.Fatalf("policy use: %v", err)
	}
	if forgot == 0 {
		t.Error("the kept kex answer stayed after the rekey")
	}
}
