package vault

// lmice vault passphrase, and --generate for vault protect and vault rekey:
// a diceware passphrase made from crypto/rand with the EFF large wordlist.
//
// The list (passphrase-words.txt, its words alone, one per line) is the EFF
// large wordlist of 2016, https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt
// (sha256 addd3553...b903e of the file with its dice numbers), by the
// Electronic Frontier Foundation, under the Creative Commons Attribution 4.0
// International licence (https://www.eff.org/copyright); described at
// https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases.
// 7776 words: each word is log2(7776), about 12.9 bits.
//
// A generated passphrase is shown only to a person, in a window of its own
// that clears itself (passphrasereveal.go), and for a vault's own key it is
// given to age by age-plugin-batchpass (age 1.3 and later), so it is typed
// once (back, to prove it is stored) and never on a command line: through a
// pipe (AGE_PASSPHRASE_FD) on Linux and macOS, in age's environment alone
// (AGE_PASSPHRASE) on Windows (vaultbatchpass_*.go). lmice holds it as
// bytes and wipes them after use.

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/agefile"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"math"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

//go:embed passphrase-words.txt
var passphraseWordsText string

// passphraseWords is the EFF large wordlist, 7776 words.
var passphraseWords = sync.OnceValue(func() []string { return strings.Fields(passphraseWordsText) })

const (
	passphraseDefaultWords = 8 // about 103 bits
	passphraseMinWords     = 6 // about 77 bits, EFF's own advice for the list
	passphraseMaxWords     = 32
)

// passphraseBits is the strength of n words from the list, in bits.
func passphraseBits(n int) float64 {
	return float64(n) * math.Log2(float64(len(passphraseWords())))
}

// passphraseStrength says the strength of n words in one phrase.
func passphraseStrength(n int) string {
	return fmt.Sprintf("%d words from the EFF large wordlist of %d, about %.0f bits", n, len(passphraseWords()), math.Floor(passphraseBits(n)))
}

// newPassphrase is n words of the list, each picked with crypto/rand
// (uniform: rand.Int has no modulo bias), joined by spaces.
func newPassphrase(n int) ([]byte, error) {
	words := passphraseWords()
	if len(words) != 7776 {
		return nil, fmt.Errorf("the built-in wordlist has %d words, not 7776: this lmice is broken", len(words))
	}
	if n < passphraseMinWords || n > passphraseMaxWords {
		return nil, cli.UsageError(fmt.Sprintf("--words is %d to %d (%d words: about %.0f bits)", passphraseMinWords, passphraseMaxWords, passphraseMinWords, math.Floor(passphraseBits(passphraseMinWords))))
	}
	var b []byte
	max := big.NewInt(int64(len(words)))
	for i := 0; i < n; i++ {
		k, err := rand.Int(rand.Reader, max)
		if err != nil {
			Wipe(b)
			return nil, err
		}
		if i > 0 {
			b = append(b, ' ')
		}
		b = append(b, words[k.Int64()]...)
	}
	return b, nil
}

// passphraseScreen is the terminal a person looks at: where a passphrase
// may be shown, and how it is typed back without being shown; ok is false
// in an agent's shell, with stdin or stdout not a terminal (a pipe, a
// program). A variable: a test is that person.
var passphraseScreen = func() (screen io.Writer, typeBack func() (string, error), ok bool) {
	if cli.AgentShell() != "" || !cli.Terminal(os.Stdin) || !cli.Terminal(os.Stdout) {
		return nil, nil, false
	}
	return os.Stdout, func() (string, error) { return ReadHidden(os.Stdin) }, true
}

// passphraseNoScreen is why a passphrase is not shown.
const passphraseNoScreen = "a passphrase is shown only on a terminal a person looks at, never in an agent's shell, a pipe or -o json"

// keepassHint names KeePassXC when it is installed here.
func keepassHint() string {
	if _, err := exec.LookPath("keepassxc"); err == nil {
		return " (KeePassXC is installed here)"
	}
	if runtime.GOOS == "windows" {
		for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"} {
			dir := os.Getenv(env)
			if env == "LOCALAPPDATA" {
				dir = filepath.Join(dir, "Programs")
			}
			if dir != "" && Exists(filepath.Join(dir, "KeePassXC", "KeePassXC.exe")) {
				return " (KeePassXC is installed here)"
			}
		}
	}
	return ""
}

// samePassphrase compares what was typed back with the passphrase, spaces
// between words as one, in constant time.
func samePassphrase(typed string, phrase []byte) bool {
	norm := []byte(strings.Join(strings.Fields(typed), " "))
	defer Wipe(norm)
	return subtle.ConstantTimeCompare(norm, phrase) == 1
}

// vaultSealer seals a vault's new key with a passphrase and opens the sealed
// file again to check it. phrase nil: age asks the person (twice to seal,
// once to open); else a generated passphrase, given to age by batchpass.
type vaultSealer struct {
	phrase []byte
}

// prompts is how many times age asks to seal and check.
func (s vaultSealer) prompts() int {
	if s.phrase != nil {
		return 0
	}
	return 3
}

func (s vaultSealer) seal(key []byte) ([]byte, error) {
	in := append(slices.Clone(key), '\n')
	defer Wipe(in)
	if s.phrase == nil {
		return vaultAgePerson([]string{"-p"}, in)
	}
	return vaultAgeBatchpass([]string{"-e", "-j", "batchpass"}, in, s.phrase)
}

func (s vaultSealer) open(path string) ([]byte, error) {
	if s.phrase == nil {
		return vaultOpenKey(path)
	}
	out, err := vaultAgeBatchpass([]string{"-d", "-j", "batchpass", path}, nil, s.phrase)
	if err != nil {
		return nil, err
	}
	defer Wipe(out)
	return ageKeyLine(out)
}

func (s vaultSealer) done() { Wipe(s.phrase) }

// ageKeyLine is the age identity line of a key file's text, copied.
func ageKeyLine(out []byte) ([]byte, error) {
	for _, line := range bytes.Split(out, []byte("\n")) {
		if line = bytes.TrimSpace(line); agefile.SecretLine(string(line)) {
			return slices.Clone(line), nil
		}
	}
	return nil, errors.New("the sealed key holds no age key")
}

// vaultAgeBatchpass runs age with the batchpass plugin: the passphrase
// through a pipe, or on Windows in age's environment alone (batchpassGive),
// never on a command line or in lmice's own environment; an AGE_PASSPHRASE*
// of lmice's own is not passed on. age's folder goes first on its PATH, so
// the plugin beside it is found. A variable: a test never runs age.
var vaultAgeBatchpass = func(args []string, input, phrase []byte) ([]byte, error) {
	agePath, err := exec.LookPath("age")
	if err != nil {
		return nil, errors.New(ageMissing("age"))
	}
	cmd := exec.Command(agePath, args...)
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(strings.ToUpper(name), "AGE_PASSPHRASE") {
			continue
		}
		if strings.EqualFold(name, "PATH") {
			kv = name + "=" + filepath.Dir(agePath) + string(os.PathListSeparator) + kv[len(name)+1:]
		}
		env = append(env, kv)
	}
	env, done, err := batchpassGive(cmd, env, phrase)
	if err != nil {
		return nil, err
	}
	cmd.Env = env
	cmd.Stdin = bytes.NewReader(input)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()
	done()
	if err != nil {
		Wipe(out.Bytes())
		said := strings.TrimSpace(errOut.String())
		if strings.Contains(said, "batchpass") && strings.Contains(strings.ToLower(said), "not found") {
			return nil, fmt.Errorf("age found no age-plugin-batchpass, which comes with age 1.3 and later: %s", ageUpdate())
		}
		return nil, fmt.Errorf("age (batchpass): %s", said)
	}
	return out.Bytes(), nil
}

// vaultGeneratedSealer makes one passphrase for these vaults' keys (one
// vault's, or several of one rekey), shows it once on the person's
// terminal, and has it typed back once to prove it is stored: up to three
// tries, then nothing is changed.
func vaultGeneratedSealer(vaults ...string) (vaultSealer, error) {
	whose := vaultsPossessive(vaults)
	screen, typeBack, ok := passphraseScreen()
	if !ok {
		return vaultSealer{}, fmt.Errorf("--generate shows %s new passphrase once, and %s; nothing was changed", whose, passphraseNoScreen)
	}
	one := ""
	if len(vaults) > 1 {
		one = ", one for all of them"
	}
	phrase, err := newPassphrase(passphraseDefaultWords)
	if err != nil {
		return vaultSealer{}, err
	}
	// Shown in a window of its own where there is one, and cleared after
	// (passphrasereveal.go): never left in this terminal.
	text := fmt.Appendf(nil, "\nThe %s new passphrase%s (%s):\n\n    %s\n\nStore this in your password manager now%s. It is shown this once and lmice keeps no copy.\n", strings.TrimPrefix(whose, "the "), one, passphraseStrength(passphraseDefaultWords), phrase, keepassHint())
	err = passphraseReveal(screen, text)
	Wipe(text)
	if err != nil {
		Wipe(phrase)
		return vaultSealer{}, fmt.Errorf("%s new passphrase was not shown to the end: %v; nothing was changed", whose, err)
	}
	for try := 1; try <= 3; try++ {
		fmt.Fprint(screen, "Type it back from your password manager, to prove it is stored (not shown): ")
		typed, err := typeBack()
		fmt.Fprintln(screen)
		if err != nil {
			Wipe(phrase)
			return vaultSealer{}, err
		}
		if samePassphrase(typed, phrase) {
			return vaultSealer{phrase: phrase}, nil
		}
		fmt.Fprintln(screen, "That is not it.")
	}
	Wipe(phrase)
	return vaultSealer{}, fmt.Errorf("%s new passphrase was typed back wrong three times; nothing was changed: run this again", whose)
}

// vaultOwnPassphraseName: NAME in vault v reads as v's own passphrase
// (work/passphrase, work/work-vault, work/vault-passphrase...).
func vaultOwnPassphraseName(v, name string) bool {
	lower := strings.ToLower(name)
	tokens := strings.FieldsFunc(lower, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') })
	has := func(w string) bool { return slices.Contains(tokens, w) }
	secretWord := has("passphrase") || has("master") || has("vault") || has("unlock")
	switch {
	case lower == strings.ToLower(v), lower == "passphrase", lower == "master", lower == "master-passphrase":
		return true
	case has(strings.ToLower(v)) && secretWord:
		return true
	case has("vault") && (has("passphrase") || has("master") || has("key") || has("unlock")):
		return true
	}
	return false
}

// vaultPassphrase is `lmice vault passphrase [--words N] [--into VAULT/NAME -y]`.
// Without --into it shows the passphrase on the person's terminal and
// nowhere else; with --into it stores it as that secret's password, never
// shown.
func vaultPassphrase(opts cli.Options, words int, into string) (msg string, err error) {
	if words < passphraseMinWords || words > passphraseMaxWords {
		return "", cli.UsageError(fmt.Sprintf("--words is %d to %d (%d words: about %.0f bits; the default %d: about %.0f)", passphraseMinWords, passphraseMaxWords, passphraseMinWords, math.Floor(passphraseBits(passphraseMinWords)), passphraseDefaultWords, math.Floor(passphraseBits(passphraseDefaultWords))))
	}
	if into == "" {
		screen, _, ok := passphraseScreen()
		if opts.JSON || !ok {
			return "", fmt.Errorf("lmice vault passphrase prints nothing here: %s. To keep a new one without seeing it: lmice vault passphrase --into VAULT/NAME -y", passphraseNoScreen)
		}
		phrase, err := newPassphrase(words)
		if err != nil {
			return "", err
		}
		defer Wipe(phrase)
		text := fmt.Appendf(nil, "%s\n(%s; store it in your password manager%s)\n", phrase, passphraseStrength(words), keepassHint())
		defer Wipe(text)
		return "", passphraseReveal(screen, text)
	}
	v, name, field, err := Spec(into)
	if err != nil {
		return "", err
	}
	if strings.Contains(into, ":") || field != "password" {
		return "", cli.UsageError("--into is VAULT/NAME: the passphrase is the secret's password")
	}
	if vaultOwnPassphraseName(v, name) {
		return "", fmt.Errorf("%s/%s reads as the %s vault's own passphrase, and a vault's own passphrase never goes into that vault: the vault opens only with it, so it would be locked inside what it opens. Keep it in your password manager%s. If it is a passphrase for something else, name it after that (for example %s/wifi-office)", v, name, v, keepassHint(), v)
	}
	secret, _ := Files(v, name)
	if Exists(secret) {
		return "", fmt.Errorf("%s/%s exists already, and a new passphrase would replace its password: lmice vault remove %s/%s -y first, or another name", v, name, v, name)
	}
	question := fmt.Sprintf("Make a passphrase (%s) and store it as %s/%s's password, never shown? lmice vault show %s/%s shows it at your terminal later.", passphraseStrength(words), v, name, v, name)
	if err := cli.Approve(opts, question); err != nil {
		return "", err
	}
	defer func() { changes.RecordApproved("vault.passphrase", question, err) }()
	phrase, err := newPassphrase(words)
	if err != nil {
		return "", err
	}
	p := Payload{Password: string(phrase)}
	Wipe(phrase)
	today := time.Now().Format("2006-01-02")
	m := Meta{Kind: "token", Domains: []string{}, Added: today, Changed: today}
	if err := Store(v, name, p, m); err != nil {
		return "", err
	}
	return fmt.Sprintf("a new passphrase (%s) is in %s/%s, not shown; lmice vault show %s/%s shows it at your terminal", passphraseStrength(words), v, name, v, name), nil
}
