package vault

import (
	"errors"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// manyKeys makes each new key a post-quantum one of its own (NEXT1,
// NEXT2...), so two vaults rekeyed in one run never share a key.
func manyKeys(t *testing.T) *int {
	t.Helper()
	n := new(int)
	vaultNewKey = func() ([]byte, error) {
		*n++
		return []byte(fmt.Sprintf("AGE-SECRET-KEY-PQ-1NEXT%d", *n)), nil
	}
	return n
}

// twoVaults: work protected with passphrase (X25519 on the stand-in) and
// holding release-key; personal plain, holding diary (no agents' use).
func twoVaults(t *testing.T, passphrase *string) (home string, asked *int) {
	t.Helper()
	home = vaultTestSetup(t, true)
	asked = rekeyStandIn(t, passphrase)
	vaultAddTestSecret(t, "release-key", "the-signing-key", "--uses", "none")
	if _, err := vaultCmd(t, "", "protect", "work", "-y"); err != nil {
		t.Fatal(err)
	}
	if err := Store("personal", "diary", Payload{Password: "dear-diary"}, Meta{Kind: "note", Domains: []string{}}); err != nil {
		t.Fatal(err)
	}
	return home, asked
}

// The owner's case: work sealed with his passphrase on an X25519 key,
// personal plain. One command: age asks work's current passphrase once,
// lmice shows one new passphrase and has it typed back once; both vaults
// end post-quantum and sealed with it, personal's plain key overwritten and
// removed (kept encrypted to its new key), its agents policy never.
func TestVaultRekeySeveralSealsAllWithOnePassphrase(t *testing.T) {
	passphrase := "the old passphrase"
	home, asked := twoVaults(t, &passphrase)
	runs := batchpassStandIn(t)
	manyKeys(t)
	keyDir := filepath.Join(home, ".config", "linuxmice", "vault")
	personalKey, _ := os.ReadFile(KeyPath("personal"))

	// From an agent's shell: refused before anything.
	Person = func() bool { return false }
	*asked = 0
	if _, err := vaultCmd(t, "", "rekey", "work", "personal", "--pq", "--generate", "-y"); err == nil || !strings.Contains(err.Error(), "the owner's, at a terminal") {
		t.Fatalf("an agent: %v", err)
	}
	Person = func() bool { return true }
	// Off a terminal: the passphrase cannot be shown, nothing changed; age
	// was asked only for work's current one.
	noTerminal(t)
	if _, err := vaultCmd(t, "", "rekey", "work", "personal", "--pq", "--generate", "-y"); err == nil || !strings.Contains(err.Error(), "nothing was changed") || !strings.Contains(err.Error(), "the work and personal vaults' new passphrase") {
		t.Fatalf("off a terminal: %v", err)
	}
	if pq, _ := PostQuantum("work"); pq || Protected("personal") {
		t.Fatal("a refused rekey changed a vault")
	}

	screen, typed := passphraseTerminal(t, shownPassphrase)
	plan := protectStderr(t, func() {
		if _, err := vaultCmd(t, "", "rekey", "work", "personal", "--pq", "--generate", "-n"); !errors.Is(err, cli.ErrPlanned) {
			t.Fatalf("plan: %v", err)
		}
	})
	for _, want := range []string{"Rekey the work and personal vaults", "current passphrase of the work vault, once each", "one new passphrase", "typed back once", "personal (1 secret(s); plain now: sealed with the new passphrase", "agents can no longer open it"} {
		if !strings.Contains(plan, want) {
			t.Errorf("the plan lacks %q: %s", want, plan)
		}
	}
	*asked, *runs = 0, 0
	said := protectStderr(t, func() {
		out, err := vaultCmd(t, "", "rekey", "work", "personal", "--pq", "--generate", "-y")
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"the work vault's key is post-quantum", "the personal vault's key is post-quantum (age1pq1...), sealed with the new passphrase", "the same for each"} {
			if !strings.Contains(out, want) {
				t.Errorf("the answer lacks %q: %s", want, out)
			}
		}
	})
	if !strings.Contains(said, "the work vault's passphrase as it is now: the one you chose when you sealed it (lmice vault protect work), the one lmice vault show work/NAME asks for") {
		t.Errorf("age's prompt is not named: %s", said)
	}
	if *asked != 1 || *typed != 1 {
		t.Errorf("age asked %d times (want 1: work's current), typed back %d (want 1)", *asked, *typed)
	}
	if !strings.Contains(screen.String(), "The work and personal vaults' new passphrase, one for all of them (") {
		t.Errorf("the shown passphrase does not name both vaults: %s", screen.String())
	}
	if *runs != 4 {
		t.Errorf("batchpass ran %d times, not 4 (seal and check per vault)", *runs)
	}
	for _, v := range []string{"work", "personal"} {
		if pq, err := PostQuantum(v); err != nil || !pq {
			t.Errorf("%s after the rekey: %v %v", v, pq, err)
		}
		if !Protected(v) {
			t.Errorf("%s is not sealed", v)
		}
	}
	if Exists(KeyPath("personal")) || Exists(KeyPath("personal")+".wiping") {
		t.Error("personal's plain key was left")
	}
	if c, _ := ReadConfig(); c.Agents["personal"] != "never" {
		t.Errorf("personal's agents policy: %q", c.Agents["personal"])
	}
	// The old plain key, kept encrypted to personal's new key.
	archive := filepath.Join(keyDir, "personal.key.bak-"+time.Now().Format("2006-01-02")+".age")
	back, err := Age([]string{"-d", "-i", "-", archive}, []byte("AGE-SECRET-KEY-PQ-1NEXT2\n"))
	if err != nil || string(back) != string(personalKey) {
		t.Errorf("personal's old key archive: %q %v", back, err)
	}
	// Both open with the one passphrase shown, each asking once.
	passphrase = shownPassphrase(screen.String())
	for v, want := range map[string]string{"work/release-key": "the-signing-key", "personal/diary": "dear-diary"} {
		vault, name, _ := strings.Cut(v, "/")
		*asked = 0
		if p, err := Decrypt(vault, name); err != nil || p.Password != want || *asked != 1 {
			t.Errorf("%s with the new passphrase: %q %v (asked %d)", v, p.Password, err, *asked)
		}
	}
	// An agent is refused personal now.
	Person = func() bool { return false }
	if _, err := Decrypt("personal", "diary"); err == nil {
		t.Error("an agent opened the sealed personal vault")
	}
	Person = func() bool { return true }
	// Again: both post-quantum and sealed, nothing to do, no prompt.
	*asked, *typed = 0, 0
	if out, err := vaultCmd(t, "", "rekey", "work", "personal", "--pq", "--generate", "-y"); err != nil || !strings.Contains(out, "nothing to do") || *asked != 0 || *typed != 0 {
		t.Errorf("again: %q %v (asked %d, typed %d)", out, err, *asked, *typed)
	}
}

// What is refused before anything: the agents' vault named with
// --generate, a plain vault whose secrets agents use, --all with names, no
// --pq, -o json with --generate.
func TestVaultRekeySeveralRefusals(t *testing.T) {
	passphrase := "the old passphrase"
	_, asked := twoVaults(t, &passphrase)
	batchpassStandIn(t)
	manyKeys(t)
	_, typed := passphraseTerminal(t, shownPassphrase)
	org := Org()
	*asked = 0
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"rekey", "work", org, "--pq", "--generate", "-y"}, "agents' vault and stays plain"},
		{[]string{"rekey", "--all", "work", "--pq", "-y"}, "not both"},
		{[]string{"rekey", "work", "personal", "-y"}, "--pq"},
		{[]string{"rekey", "work", "personal", "--pq", "--generate", "-o", "json", "-y"}, "no -o json"},
		{[]string{"rekey", "work", "nosuch", "--pq", "-y"}, `no vault "nosuch"`},
	} {
		if _, err := vaultCmd(t, "", c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v", c.args, err)
		}
	}
	// A secret agents use in personal: sealing it would cut them off.
	if err := Store("personal", "api", Payload{Password: "x"}, Meta{Kind: "token", Domains: []string{"api.example"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := vaultCmd(t, "", "rekey", "work", "personal", "--pq", "--generate", "-y"); err == nil || !strings.Contains(err.Error(), "agents use personal/api") || !strings.Contains(err.Error(), "lmice vault protect personal --generate -y") {
		t.Errorf("agents' secret in personal: %v", err)
	}
	if *asked != 0 || *typed != 0 {
		t.Errorf("a refusal asked age %d times, typed %d", *asked, *typed)
	}
	if pq, _ := PostQuantum("work"); pq || Protected("personal") {
		t.Fatal("a refusal changed a vault")
	}
}

// A wrong current passphrase for the second sealed vault: nothing is
// changed anywhere, and no new passphrase was made.
func TestVaultRekeySeveralWrongPassphraseChangesNothing(t *testing.T) {
	passphrase := "the old passphrase"
	home, asked := twoVaults(t, &passphrase)
	batchpassStandIn(t)
	// personal sealed too, with another passphrase.
	other := "personal's passphrase"
	protecting := ""
	person := vaultAgePerson
	vaultAgePerson = func(args []string, input []byte) ([]byte, error) {
		if len(args) == 2 && args[0] == "-d" && strings.HasPrefix(filepath.Base(args[1]), "personal.") {
			was := passphrase
			passphrase = other
			defer func() { passphrase = was }()
		}
		if len(args) == 1 && args[0] == "-p" && protecting == "personal" {
			was := passphrase
			passphrase = other
			defer func() { passphrase = was }()
		}
		return person(args, input)
	}
	protecting = "personal"
	if _, err := vaultCmd(t, "", "protect", "personal", "-y"); err != nil {
		t.Fatal(err)
	}
	protecting = ""
	keyDir := filepath.Join(home, ".config", "linuxmice", "vault")
	before := map[string][]byte{}
	for _, f := range []string{"work.key.age", "personal.key.age", "work.pub", "personal.pub"} {
		before[f], _ = os.ReadFile(filepath.Join(keyDir, f))
	}
	manyKeys(t)
	_, typed := passphraseTerminal(t, shownPassphrase)
	other = "a wrong one"
	*asked = 0
	_, err := vaultCmd(t, "", "rekey", "work", "personal", "--pq", "--generate", "-y")
	if err == nil || !strings.Contains(err.Error(), "the personal vault's passphrase did not open its key") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("a wrong passphrase: %v", err)
	}
	if *asked != 2 || *typed != 0 {
		t.Errorf("age asked %d times (want 2), typed back %d (want 0: no new passphrase before every current one opened)", *asked, *typed)
	}
	for f, b := range before {
		if now, _ := os.ReadFile(filepath.Join(keyDir, f)); string(now) != string(b) {
			t.Errorf("%s changed", f)
		}
	}
	if left := append(vaultRekeyLeft("work"), vaultRekeyLeft("personal")...); len(left) > 0 {
		t.Errorf("parts left: %v", left)
	}
}

// A failure in the second vault leaves the first done, the second as it
// was, and says which and what to type.
func TestVaultRekeySeveralSecondFailsFirstStays(t *testing.T) {
	passphrase := "the old passphrase"
	_, asked := twoVaults(t, &passphrase)
	batchpassStandIn(t)
	manyKeys(t)
	passphraseTerminal(t, shownPassphrase)
	age := Age
	Age = func(args []string, input []byte) ([]byte, error) {
		// personal's entry, to its new key (the second key made).
		if len(args) > 1 && args[0] == "-r" && args[1] == "age1pq1next2" {
			return nil, errors.New("age: the disk is full")
		}
		return age(args, input)
	}
	*asked = 0
	_, err := vaultCmd(t, "", "rekey", "work", "personal", "--pq", "--generate", "-y")
	Age = age
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{"the work vault rekeyed (done", "the personal vault was not changed", "the disk is full", "lmice vault protect personal -y, and type that passphrase"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error lacks %q: %v", want, err)
		}
	}
	if pq, _ := PostQuantum("work"); !pq {
		t.Error("work is not done")
	}
	if pq, _ := PostQuantum("personal"); pq || Protected("personal") {
		t.Error("personal was changed")
	}
	if left := vaultRekeyLeft("personal"); len(left) > 0 {
		t.Errorf("personal's parts left: %v", left)
	}
	if p, err := Decrypt("personal", "diary"); err != nil || p.Password != "dear-diary" {
		t.Errorf("personal after: %q %v", p.Password, err)
	}
}

// A vault whose swap went through but whose check after it failed is not
// called unchanged: the answer says it was swapped, and where the old one
// is kept.
func TestVaultRekeySeveralCheckAfterSwapFails(t *testing.T) {
	passphrase := "the old passphrase"
	twoVaults(t, &passphrase)
	batchpassStandIn(t)
	manyKeys(t)
	passphraseTerminal(t, shownPassphrase)
	age := Age
	Age = func(args []string, input []byte) ([]byte, error) {
		// personal's entry opened from its place with its new key: the
		// proof after the swap.
		if len(args) == 4 && args[2] == "-" && filepath.Dir(args[3]) == DataDir("personal") && strings.Contains(string(input), "NEXT2") {
			return nil, errors.New("age: a bad sector")
		}
		return age(args, input)
	}
	_, err := vaultCmd(t, "", "rekey", "work", "personal", "--pq", "--generate", "-y")
	Age = age
	if err == nil || !strings.Contains(err.Error(), "the personal vault was swapped to its new key, but its check failed") || !strings.Contains(err.Error(), "the old vault is in") || strings.Contains(err.Error(), "not changed") {
		t.Fatalf("a failed check after the swap: %v", err)
	}
}

// A plain vault being sealed, stopped during its swap: an agent may not
// finish it (it changes the vault's protection); a person does, without a
// passphrase. Stopped later, with the sealed key in place and the plain one
// still there, the finish removes the plain key.
func TestVaultRekeySeveralSealingSwapInterrupted(t *testing.T) {
	passphrase := "the old passphrase"
	home, asked := twoVaults(t, &passphrase)
	batchpassStandIn(t)
	manyKeys(t)
	screen, _ := passphraseTerminal(t, shownPassphrase)
	keyDir := filepath.Join(home, ".config", "linuxmice", "vault")
	stop := vaultRekeyBetween
	calls := 0
	vaultRekeyBetween = func() error {
		// work's swap goes through; personal's stops.
		if calls++; calls == 2 {
			return errors.New("the power went")
		}
		return nil
	}
	_, err := vaultCmd(t, "", "rekey", "work", "personal", "--pq", "--generate", "-y")
	vaultRekeyBetween = stop
	if err == nil || !strings.Contains(err.Error(), "the personal vault stopped during its swap") || !strings.Contains(err.Error(), "lmice vault rekey personal --pq -y to finish it") {
		t.Fatalf("a stopped swap: %v", err)
	}
	// Simulate the power going a step later: the sealed key put in place,
	// the plain key still there.
	if err := os.Rename(filepath.Join(keyDir, "personal.key.age.rekey-new"), filepath.Join(keyDir, "personal.key.age")); err != nil {
		t.Fatal(err)
	}
	Person = func() bool { return false }
	if _, err := vaultCmd(t, "", "rekey", "personal", "--pq", "-y"); err == nil || !strings.Contains(err.Error(), "the owner's, at a terminal") {
		t.Fatalf("an agent finishing a sealing swap: %v", err)
	}
	Person = func() bool { return true }
	*asked = 0
	out, err := vaultCmd(t, "", "rekey", "personal", "--pq", "-y")
	if err != nil || !strings.Contains(out, "rekey is finished") || *asked != 0 {
		t.Fatalf("finishing: %q %v (asked %d)", out, err, *asked)
	}
	if Exists(KeyPath("personal")) || Exists(KeyPath("personal")+".wiping") || !Protected("personal") {
		t.Error("personal's plain key was left, or it is not sealed")
	}
	if c, _ := ReadConfig(); c.Agents["personal"] != "never" {
		t.Errorf("personal's agents policy: %q", c.Agents["personal"])
	}
	passphrase = shownPassphrase(screen.String())
	if p, err := Decrypt("personal", "diary"); err != nil || p.Password != "dear-diary" {
		t.Errorf("personal after the finish: %q %v", p.Password, err)
	}
}

// --all with --generate: the agents' vault stays plain (rekeyed, no
// passphrase), the others sealed; without --generate a rekey of several
// is one rekey each, as before (a plain vault stays plain).
func TestVaultRekeyAll(t *testing.T) {
	passphrase := "the old passphrase"
	_, asked := twoVaults(t, &passphrase)
	batchpassStandIn(t)
	manyKeys(t)
	_, typed := passphraseTerminal(t, shownPassphrase)
	org := Org()
	*asked = 0
	out, err := vaultCmd(t, "", "rekey", "--all", "--pq", "--generate", "-y")
	if err != nil {
		t.Fatal(err)
	}
	if *asked != 1 || *typed != 1 {
		t.Errorf("asked %d, typed %d", *asked, *typed)
	}
	for _, v := range []string{"work", "personal", org} {
		if pq, _ := PostQuantum(v); !pq {
			t.Errorf("%s is not post-quantum: %s", v, out)
		}
	}
	if Protected(org) || !Exists(KeyPath(org)) {
		t.Errorf("the agents' vault %s was sealed", org)
	}
	if !Protected("personal") {
		t.Error("personal is not sealed")
	}
}

func TestVaultRekeySeveralWithoutGenerate(t *testing.T) {
	passphrase := "the old passphrase"
	_, asked := twoVaults(t, &passphrase)
	manyKeys(t)
	*asked = 0
	if _, err := vaultCmd(t, "", "rekey", "work", "personal", "--pq", "-y"); err != nil {
		t.Fatal(err)
	}
	if *asked != 4 {
		t.Errorf("age asked %d times, not 4 (work: old once, new twice, check once)", *asked)
	}
	if Protected("personal") {
		t.Error("personal was sealed without --generate")
	}
	for _, v := range []string{"work", "personal"} {
		if pq, _ := PostQuantum(v); !pq {
			t.Errorf("%s is not post-quantum", v)
		}
	}
}
