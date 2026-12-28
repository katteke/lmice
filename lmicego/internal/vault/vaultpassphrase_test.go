package vault

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode"
)

// passphraseTerminal makes the test a person at a terminal: what lmice shows
// lands in screen, and typed answers come from answers in turn (a func
// answer reads the screen, as a person copies from a password manager).
func passphraseTerminal(t *testing.T, answers ...func(shown string) string) (screen *bytes.Buffer, typed *int) {
	t.Helper()
	screen, typed = new(bytes.Buffer), new(int)
	was, wasReveal := passphraseScreen, passphraseReveal
	t.Cleanup(func() { passphraseScreen, passphraseReveal = was, wasReveal })
	// The person reads what is shown and presses Enter; no window opens.
	passphraseReveal = func(screen io.Writer, text []byte) error {
		return revealHere(screen, strings.NewReader("\n"), text)
	}
	passphraseScreen = func() (io.Writer, func() (string, error), bool) {
		return screen, func() (string, error) {
			if *typed >= len(answers) {
				return "", errors.New("no more typing")
			}
			*typed++
			return answers[*typed-1](screen.String()), nil
		}, true
	}
	return screen, typed
}

// noTerminal: an agent's shell, a pipe or a program.
func noTerminal(t *testing.T) {
	t.Helper()
	was := passphraseScreen
	t.Cleanup(func() { passphraseScreen = was })
	passphraseScreen = func() (io.Writer, func() (string, error), bool) {
		return nil, nil, false
	}
}

// shownPassphrase is the passphrase vaultGeneratedSealer showed.
func shownPassphrase(screen string) string {
	_, rest, _ := strings.Cut(screen, "):\n\n    ")
	phrase, _, _ := strings.Cut(rest, "\n")
	return phrase
}

// batchpassStandIn models age -j batchpass on protect's stand-in: a seal
// with the passphrase given, opened with that passphrase alone; it counts
// its runs and never asks.
func batchpassStandIn(t *testing.T) (runs *int) {
	t.Helper()
	runs = new(int)
	was := vaultAgeBatchpass
	t.Cleanup(func() { vaultAgeBatchpass = was })
	vaultAgeBatchpass = func(args []string, input, phrase []byte) ([]byte, error) {
		*runs++
		switch {
		case slices.Equal(args, []string{"-e", "-j", "batchpass"}):
			return []byte("age-encryption.org/v1\nscrypt " + string(phrase) + "\n" + hex.EncodeToString(input)), nil
		case len(args) == 4 && args[0] == "-d" && args[2] == "batchpass":
			raw, err := os.ReadFile(args[3])
			if err != nil {
				return nil, err
			}
			body, ok := strings.CutPrefix(string(raw), "age-encryption.org/v1\nscrypt "+string(phrase)+"\n")
			if !ok {
				return nil, errors.New("age: incorrect passphrase")
			}
			return hex.DecodeString(body)
		}
		return nil, fmt.Errorf("age: unexpected %v", args)
	}
	return runs
}

// The list is EFF's 7776 words; a passphrase is N of them, picked anew each
// time, and its strength is said in bits.
func TestPassphraseWordsAndStrength(t *testing.T) {
	words := passphraseWords()
	if len(words) != 7776 || words[0] != "abacus" || words[len(words)-1] != "zoom" {
		t.Fatalf("the list: %d words, %q..%q", len(words), words[0], words[len(words)-1])
	}
	seen := map[string]bool{}
	for _, w := range words {
		if seen[w] {
			t.Fatalf("%q twice", w)
		}
		seen[w] = true
	}
	a, err := newPassphrase(8)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := newPassphrase(8)
	got := strings.Split(string(a), " ")
	if len(got) != 8 || bytes.Equal(a, b) {
		t.Fatalf("8 words, new each time: %d words, same=%v", len(got), bytes.Equal(a, b))
	}
	for _, w := range got {
		if !seen[w] {
			t.Errorf("%q is not in the list", w)
		}
	}
	if s := passphraseStrength(8); !strings.Contains(s, "about 103 bits") {
		t.Errorf("8 words: %s", s)
	}
	if s := passphraseStrength(6); !strings.Contains(s, "about 77 bits") {
		t.Errorf("6 words: %s", s)
	}
	if _, err := newPassphrase(5); err == nil {
		t.Error("5 words made")
	}
	if !samePassphrase("  "+string(a)+" \r", a) || samePassphrase(string(b), a) {
		t.Error("typed back compared wrong")
	}
}

// lmice vault passphrase shows its words only to a person's terminal: an
// agent's shell, a pipe and -o json are refused, and nothing is printed.
func TestVaultPassphraseOnlyOnATerminal(t *testing.T) {
	vaultTestSetup(t, false)
	noTerminal(t)
	out, err := vaultCmd(t, "", "passphrase")
	if err == nil || !strings.Contains(err.Error(), "only on a terminal a person looks at") || !strings.Contains(err.Error(), "--into VAULT/NAME -y") || out != "" {
		t.Fatalf("off a terminal: %q %v", out, err)
	}
	screen, _ := passphraseTerminal(t)
	if out, err := vaultCmd(t, "", "passphrase", "-o", "json"); err == nil || out != "" || screen.Len() != 0 {
		t.Fatalf("-o json: %q %v %q", out, err, screen.String())
	}
	if _, err := vaultCmd(t, "", "passphrase", "--words", "10"); err != nil {
		t.Fatal(err)
	}
	line, note, _ := strings.Cut(screen.String(), "\n")
	if len(strings.Fields(line)) != 10 || !strings.Contains(note, "about 129 bits") {
		t.Errorf("10 words on the screen: %q", screen.String())
	}
	if _, err := vaultCmd(t, "", "passphrase", "--words", "4"); err == nil || !strings.Contains(err.Error(), "6 to 32") {
		t.Errorf("4 words: %v", err)
	}
}

// The screen that shows a passphrase clears itself and its scrollback after
// Enter, and also when the Enter never comes; nothing typed after the Enter
// is taken.
func TestPassphraseRevealClears(t *testing.T) {
	var screen bytes.Buffer
	in := strings.NewReader("\nnext answer\n")
	if err := revealHere(&screen, in, []byte("alpha bravo\n")); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(screen.String(), "alpha bravo\n") || !strings.HasSuffix(screen.String(), passphraseEnter+" "+passphraseClear) {
		t.Errorf("the screen: %q", screen.String())
	}
	if rest, _ := io.ReadAll(in); string(rest) != "next answer\n" {
		t.Errorf("the reveal took what came after the Enter: left %q", rest)
	}
	screen.Reset()
	if err := revealHere(&screen, strings.NewReader("no enter"), []byte("alpha")); err == nil || !strings.HasSuffix(screen.String(), passphraseClear) {
		t.Errorf("without Enter: %v, %q", err, screen.String())
	}
	// --show-once is lmice's own, with a pipe it passes.
	if _, err := vaultCmd(t, "", "passphrase", "--show-once", "notahandle"); err == nil {
		t.Error("--show-once took a handle lmice did not pass")
	}
}

// --into stores a new passphrase as the secret's password, shown nowhere,
// from an agent's shell too; an existing secret is never replaced.
func TestVaultPassphraseIntoStoresUnseen(t *testing.T) {
	vaultTestSetup(t, true)
	passphrase := "unused"
	protectStandIn(t, &passphrase)
	vaultAddTestSecret(t, "seed", "x")
	Person = func() bool { return false }
	noTerminal(t)
	if _, err := vaultCmd(t, "", "passphrase", "--into", "personal/wifi-office"); !errors.Is(err, cli.ErrNeedsApproval) {
		t.Fatalf("without -y: %v", err)
	}
	out, err := vaultCmd(t, "", "passphrase", "--into", "personal/wifi-office", "-y")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Decrypt("personal", "wifi-office")
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.Fields(p.Password)) != 8 {
		t.Errorf("stored: %d words", len(strings.Fields(p.Password)))
	}
	// No word of it in the answer: a word may also be one of the answer's
	// own ("shown", "large", "terminal"), so each is counted against the
	// answer for another secret, whose passphrase is another.
	other, err := vaultCmd(t, "", "passphrase", "--into", "personal/wifi-guest", "-y")
	if err != nil {
		t.Fatal(err)
	}
	words := func(answer, secret string) map[string]int {
		n := map[string]int{}
		for _, w := range strings.FieldsFunc(strings.ReplaceAll(answer, secret, ""), func(r rune) bool { return !unicode.IsLetter(r) && r != '-' }) {
			n[w]++
		}
		return n
	}
	in, inOther := words(out, "personal/wifi-office"), words(other, "personal/wifi-guest")
	for _, w := range strings.Fields(p.Password) {
		if in[w] > inOther[w] {
			t.Errorf("the answer shows %q, a word of it: %s", w, out)
		}
	}
	if !strings.Contains(out, "not shown") || !strings.Contains(out, "103 bits") {
		t.Errorf("the answer: %s", out)
	}
	if _, err := vaultCmd(t, "", "passphrase", "--into", "personal/wifi-office", "-y"); err == nil || !strings.Contains(err.Error(), "exists already") {
		t.Errorf("over an existing secret: %v", err)
	}
	if again, _ := Decrypt("personal", "wifi-office"); again.Password != p.Password {
		t.Error("the stored passphrase changed")
	}
}

// A vault's own passphrase is never stored in that vault.
func TestVaultPassphraseRefusesAVaultsOwn(t *testing.T) {
	vaultTestSetup(t, true)
	passphrase := "unused"
	protectStandIn(t, &passphrase)
	vaultAddTestSecret(t, "seed", "x")
	for _, into := range []string{"work/passphrase", "work/work", "work/work-vault", "work/vault-passphrase", "personal/personal-passphrase", "personal/master"} {
		_, err := vaultCmd(t, "", "passphrase", "--into", into, "-y")
		if err == nil || !strings.Contains(err.Error(), "never goes into that vault") || !strings.Contains(err.Error(), "locked inside what it opens") {
			t.Errorf("%s: %v", into, err)
		}
	}
	for _, name := range []string{"keepass-vault", "wifi-office", "router-admin", "work-laptop-bitlocker"} {
		if vaultOwnPassphraseName("personal", name) {
			t.Errorf("personal/%s refused as the vault's own", name)
		}
	}
}

// vault protect --generate: lmice shows the passphrase once and has it
// typed back (a wrong try asks again); age never asks; the sealed key opens
// with the shown passphrase.
func TestVaultProtectGenerate(t *testing.T) {
	vaultTestSetup(t, true)
	passphrase := "set later"
	asked := protectStandIn(t, &passphrase)
	pqAge(t, "v1.3.2")
	vaultNewKey = func() ([]byte, error) { return []byte("AGE-SECRET-KEY-PQ-1NEW"), nil }
	runs := batchpassStandIn(t)
	vaultAddTestSecret(t, "notes", "the-notes", "--uses", "none")

	noTerminal(t)
	if _, err := vaultCmd(t, "", "protect", "work", "--generate", "-y"); err == nil || !strings.Contains(err.Error(), "only on a terminal") {
		t.Fatalf("off a terminal: %v", err)
	}
	if Protected("work") || *asked != 0 {
		t.Fatal("protect --generate off a terminal changed the vault or asked")
	}

	screen, typed := passphraseTerminal(t, func(string) string { return "a wrong guess" }, shownPassphrase)
	plan := protectStderr(t, func() {
		if _, err := vaultCmd(t, "", "protect", "work", "--generate", "-n"); !errors.Is(err, cli.ErrPlanned) {
			t.Fatalf("plan: %v", err)
		}
	})
	if !strings.Contains(plan, "lmice makes it") || !strings.Contains(plan, "typed back once") || screen.Len() != 0 {
		t.Errorf("the plan: %s (screen %q)", plan, screen.String())
	}
	if _, err := vaultCmd(t, "", "protect", "work", "--generate", "-y"); err != nil {
		t.Fatal(err)
	}
	shown := shownPassphrase(screen.String())
	if len(strings.Fields(shown)) != 8 || !strings.Contains(screen.String(), "Store this in your password manager now") || !strings.Contains(screen.String(), "about 103 bits") {
		t.Fatalf("the screen: %q", screen.String())
	}
	if strings.Count(screen.String(), shown) != 1 {
		t.Error("the passphrase was shown more than once")
	}
	// Cleared after Enter, before it is typed back.
	afterPhrase := screen.String()[strings.Index(screen.String(), shown):]
	clear, typeBack := strings.Index(afterPhrase, passphraseClear), strings.Index(afterPhrase, "Type it back")
	if clear < 0 || typeBack < clear || !strings.Contains(afterPhrase[:clear], passphraseEnter) {
		t.Errorf("not cleared after Enter before the type-back: %q", afterPhrase)
	}
	if *typed != 2 || !strings.Contains(screen.String(), "That is not it.") {
		t.Errorf("typed back %d times", *typed)
	}
	if *asked != 0 || *runs != 2 {
		t.Errorf("age asked %d times, batchpass ran %d times (seal, check)", *asked, *runs)
	}
	passphrase = shown
	if p, err := Decrypt("work", "notes"); err != nil || p.Password != "the-notes" {
		t.Fatalf("opened with the shown passphrase: %q %v", p.Password, err)
	}
}

// vault rekey --pq --generate on a protected vault: age asks once (the
// current passphrase), the new one is typed back once; refused for a plain
// vault and off a terminal, nothing changed.
func TestVaultRekeyGenerate(t *testing.T) {
	home := vaultTestSetup(t, true)
	passphrase := "the old passphrase"
	asked := rekeyStandIn(t, &passphrase)
	runs := batchpassStandIn(t)
	vaultAddTestSecret(t, "release-key", "the-signing-key", "--uses", "none")
	if _, err := vaultCmd(t, "", "protect", "work", "-y"); err != nil {
		t.Fatal(err)
	}
	vaultNewKey = func() ([]byte, error) { return []byte("AGE-SECRET-KEY-PQ-1NEXT"), nil }
	keyDir := filepath.Join(home, ".config", "linuxmice", "vault")
	sealedBefore, _ := os.ReadFile(filepath.Join(keyDir, "work.key.age"))

	if _, err := vaultCmd(t, "", "rekey", Org(), "--pq", "--generate", "-y"); err == nil || !strings.Contains(err.Error(), "plain key and no passphrase") {
		t.Errorf("a plain vault with --generate: %v", err)
	}
	noTerminal(t)
	*asked = 0
	if _, err := vaultCmd(t, "", "rekey", "work", "--pq", "--generate", "-y"); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("off a terminal: %v", err)
	}
	if now, _ := os.ReadFile(filepath.Join(keyDir, "work.key.age")); !bytes.Equal(now, sealedBefore) {
		t.Fatal("a refused rekey changed the sealed key")
	}
	if pq, _ := PostQuantum("work"); pq {
		t.Fatal("a refused rekey made work post-quantum")
	}

	screen, typed := passphraseTerminal(t, shownPassphrase)
	plan := protectStderr(t, func() {
		if _, err := vaultCmd(t, "", "rekey", "work", "--pq", "--generate", "-n"); !errors.Is(err, cli.ErrPlanned) {
			t.Fatalf("plan: %v", err)
		}
	})
	if !strings.Contains(plan, "age asks on this terminal once") || !strings.Contains(plan, "typed back once") {
		t.Errorf("the plan: %s", plan)
	}
	*asked, *runs = 0, 0
	if _, err := vaultCmd(t, "", "rekey", "work", "--pq", "--generate", "-y"); err != nil {
		t.Fatal(err)
	}
	if *asked != 1 || *typed != 1 || *runs != 2 {
		t.Errorf("age asked %d times (want 1), typed back %d (want 1), batchpass ran %d (want 2)", *asked, *typed, *runs)
	}
	if pq, err := PostQuantum("work"); err != nil || !pq {
		t.Fatalf("after the rekey: %v %v", pq, err)
	}
	passphrase = shownPassphrase(screen.String())
	*asked = 0
	if p, err := Decrypt("work", "release-key"); err != nil || p.Password != "the-signing-key" || *asked != 1 {
		t.Fatalf("opened with the new passphrase: %q %v (asked %d)", p.Password, err, *asked)
	}
}
