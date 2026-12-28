package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/sshkeys"
	"linuxmice/lmicego/internal/vault"
)

// keysFixture is a temp home with ~/.ssh: an ed25519 key, an RSA key and a
// key with a passphrase already. The vault's screen and reveal are the
// test's: the phrase is what the reveal window was given, and the typing
// back gets typed.
type keysFixture struct {
	home, dir string
	shown     string
	typed     []string
	agentKeys agent.Agent
}

func newKeysFixture(t *testing.T) *keysFixture {
	t.Helper()
	// Not an agent's shell: a Claude Code or Codex variable would refuse.
	for _, e := range cli.AgentEnv {
		t.Setenv(e.Name, "")
		os.Unsetenv(e.Name)
	}
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "audit.jsonl"))
	dir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f := &keysFixture{home: home, dir: dir, agentKeys: agent.NewKeyring()}
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, workPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, protPriv, _ := ed25519.GenerateKey(rand.Reader)
	writeKeyFile(t, filepath.Join(dir, "id_ed25519"), edPriv, "me@laptop", nil)
	writeKeyFile(t, filepath.Join(dir, "id_work"), workPriv, "work-key", nil)
	writeKeyFile(t, filepath.Join(dir, "id_protected"), protPriv, "old", []byte("an old passphrase"))
	os.WriteFile(filepath.Join(dir, "id_ed25519.pub"), []byte("ssh-ed25519 AAAA me@laptop\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "config"), []byte("Host gitbox\n  IdentityFile ~/.ssh/id_ed25519\n"), 0o600)

	// The screen: a buffer, and a typing back that returns what the test sets.
	keysScreen = func() (io.Writer, func() (string, error), bool) {
		return io.Discard, func() (string, error) {
			if len(f.typed) == 0 {
				return "", errors.New("nothing typed")
			}
			t := f.typed[0]
			f.typed = f.typed[1:]
			return t, nil
		}, true
	}
	keysReveal = func(_ io.Writer, text []byte) error {
		f.shown = string(text)
		return nil
	}
	keysDialAgent = func() (io.ReadWriteCloser, error) {
		c, s := net.Pipe()
		go agent.ServeAgent(f.agentKeys, s)
		return c, nil
	}
	t.Cleanup(func() {
		keysScreen = vault.PassphraseScreen
		keysReveal = vault.ShowPassphrase
		keysDialAgent = sshkeys.DialAgent
	})
	return f
}

// phrase is the passphrase the reveal window was given.
func (f *keysFixture) phrase(t *testing.T) string {
	t.Helper()
	for _, line := range strings.Split(f.shown, "\n") {
		if strings.HasPrefix(line, "    ") && strings.TrimSpace(line) != "" {
			return strings.TrimSpace(line)
		}
	}
	t.Fatal("no passphrase was shown")
	return ""
}

func writeKeyFile(t *testing.T, path string, priv ed25519.PrivateKey, comment string, protectWith []byte) {
	t.Helper()
	var block *pem.Block
	var err error
	if protectWith == nil {
		block, err = ssh.MarshalPrivateKey(priv, comment)
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, comment, protectWith)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
}

func keysReadFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestKeysRefusesAgentShell(t *testing.T) {
	f := newKeysFixture(t)
	t.Setenv("CLAUDECODE", "1")
	var out bytes.Buffer
	for _, args := range [][]string{{"protect", "--all", "--generate", "-y"}, {"protect", "--all", "-n"}} {
		err := runKeys(cli.Options{Rest: args, Yes: true}, &out)
		if err == nil || !strings.Contains(err.Error(), "owner's") {
			t.Fatalf("%v: err %v, want the owner's refusal", args, err)
		}
	}
	if f.shown != "" {
		t.Error("a passphrase was shown in an agent's shell")
	}
}

func TestKeysListsAndExitsFour(t *testing.T) {
	f := newKeysFixture(t)
	var out bytes.Buffer
	err := runKeys(cli.Options{}, &out)
	var answered cli.Answered
	if !errors.As(err, &answered) || !errors.Is(err, cli.ErrFound) {
		t.Fatalf("err %v, want exit 4 (found something)", err)
	}
	text := out.String()
	for _, want := range []string{"id_ed25519", "ssh-ed25519", "gitbox", "id_protected", "yes", "NO"} {
		if !strings.Contains(text, want) {
			t.Errorf("listing lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "BEGIN") || strings.Contains(text, "me@laptop") {
		t.Error("the listing shows key material or a comment")
	}
	out.Reset()
	err = runKeys(cli.Options{JSON: true}, &out)
	if !errors.Is(err, cli.ErrFound) {
		t.Fatalf("json err %v", err)
	}
	var report struct {
		Schema string `json:"schema_version"`
		Keys   []struct {
			Name      string `json:"name"`
			Protected bool   `json:"protected"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Schema != "linuxmice.keys.v1" || len(report.Keys) != 3 {
		t.Errorf("json %+v", report)
	}
	_ = f
}

func TestKeysProtectGeneratesAndKeepsPublicKeys(t *testing.T) {
	f := newKeysFixture(t)
	edPath := filepath.Join(f.dir, "id_ed25519")
	protPath := filepath.Join(f.dir, "id_protected")
	wrkPath := filepath.Join(f.dir, "id_work")
	protBefore := keysReadFile(t, protPath)
	edBefore := keysReadFile(t, edPath)
	pubBefore := publicOfFile(t, edPath)

	var out bytes.Buffer
	f.typed = nil
	err := runKeysWithTyping(t, f, cli.Options{Rest: []string{"protect", "--all", "--generate", "--words", "8"}, Yes: true}, &out)
	if err != nil {
		t.Fatalf("protect: %v\n%s", err, out.String())
	}
	phrase := f.phrase(t)
	if n := len(strings.Fields(phrase)); n != 8 {
		t.Errorf("phrase has %d words, want 8", n)
	}
	for _, path := range []string{edPath, wrkPath} {
		data := keysReadFile(t, path)
		if _, err := ssh.ParseRawPrivateKey(data); err == nil {
			t.Errorf("%s opens without a passphrase", filepath.Base(path))
		}
		if _, err := ssh.ParseRawPrivateKeyWithPassphrase(data, []byte(phrase)); err != nil {
			t.Errorf("%s does not open with the generated passphrase: %v", filepath.Base(path), err)
		}
	}
	if !bytes.Equal(publicOfFile(t, edPath), pubBefore) {
		t.Error("the public key of id_ed25519 changed")
	}
	if bytes.Equal(keysReadFile(t, edPath), edBefore) {
		t.Error("id_ed25519 was not rewritten")
	}
	if !bytes.Equal(keysReadFile(t, protPath), protBefore) {
		t.Error("the key with a passphrase already was changed")
	}
	if !strings.Contains(out.String(), "id_protected") || !strings.Contains(out.String(), "skipped") {
		t.Errorf("the skipped key is not said:\n%s", out.String())
	}
	if strings.Contains(out.String(), phrase) {
		t.Error("the passphrase appears in the command's output")
	}
	if !strings.Contains(f.shown, "Save it in your password manager now") {
		t.Errorf("the passphrase window lacks the save line: %q", f.shown)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(edPath)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("permissions of id_ed25519: %v, %v", fi.Mode().Perm(), err)
		}
	}
	// The agent (the fake one) holds both protected keys.
	list, err := f.agentKeys.List()
	if err != nil || len(list) != 2 {
		t.Fatalf("agent holds %d keys, err %v; want 2", len(list), err)
	}
	// The change log holds the keys' names, never the passphrase.
	audit := keysReadFile(t, filepath.Join(f.home, "audit.jsonl"))
	if !strings.Contains(string(audit), "keys.protect") || strings.Contains(string(audit), phrase) {
		t.Errorf("audit log: %s", audit)
	}
}

// runKeysWithTyping runs protect with the phrase the reveal window shows
// typed back. The typing back is set after the window, so the typed text is
// the window's own phrase.
func runKeysWithTyping(t *testing.T, f *keysFixture, opts cli.Options, out io.Writer) error {
	t.Helper()
	prev := keysReveal
	keysReveal = func(w io.Writer, text []byte) error {
		err := prev(w, text)
		for _, line := range strings.Split(string(text), "\n") {
			if strings.HasPrefix(line, "    ") && strings.TrimSpace(line) != "" {
				f.typed = []string{strings.TrimSpace(line)}
			}
		}
		return err
	}
	defer func() { keysReveal = prev }()
	return runKeys(opts, out)
}

func TestKeysMismatchChangesNothing(t *testing.T) {
	f := newKeysFixture(t)
	edPath := filepath.Join(f.dir, "id_ed25519")
	before := keysReadFile(t, edPath)
	var out bytes.Buffer
	keysScreen = func() (io.Writer, func() (string, error), bool) {
		return io.Discard, func() (string, error) { return "wrong words here", nil }, true
	}
	err := runKeys(cli.Options{Rest: []string{"protect", "id_ed25519", "--generate"}, Yes: true}, &out)
	if err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("err %v, want a refusal that nothing was changed", err)
	}
	if !bytes.Equal(keysReadFile(t, edPath), before) {
		t.Error("the key was changed after a mismatch")
	}
	if list, _ := f.agentKeys.List(); len(list) != 0 {
		t.Error("the agent got a key after a mismatch")
	}
}

func TestKeysPlanChangesNothing(t *testing.T) {
	f := newKeysFixture(t)
	edPath := filepath.Join(f.dir, "id_ed25519")
	before := keysReadFile(t, edPath)
	var out bytes.Buffer
	err := runKeys(cli.Options{Rest: []string{"protect", "--all"}, DryRun: true}, &out)
	if !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("err %v, want the plan (dry run)", err)
	}
	if !strings.Contains(out.String(), "would protect: id_ed25519") {
		t.Errorf("the plan lacks the key:\n%s", out.String())
	}
	if !bytes.Equal(keysReadFile(t, edPath), before) {
		t.Error("the plan changed a key")
	}
	if f.shown != "" {
		t.Error("the plan showed a passphrase")
	}
}

func TestKeysNeedsGenerateOrPlan(t *testing.T) {
	newKeysFixture(t)
	var out bytes.Buffer
	err := runKeys(cli.Options{Rest: []string{"protect", "--all"}, Yes: true}, &out)
	var usage cli.UsageError
	if !errors.As(err, &usage) {
		t.Fatalf("err %v, want a usage error", err)
	}
	err = runKeys(cli.Options{Rest: []string{"protect", "--all", "--generate", "--words", "3"}, Yes: true}, &out)
	if !errors.As(err, &usage) {
		t.Fatalf("words 3: err %v, want a usage error", err)
	}
	err = runKeys(cli.Options{Rest: []string{"protect", "no_such_key", "--generate"}, Yes: true}, &out)
	if !errors.As(err, &usage) {
		t.Fatalf("unknown key: err %v, want a usage error", err)
	}
}

func TestKeysAgentAddedWithoutAgentSaysSo(t *testing.T) {
	f := newKeysFixture(t)
	keysDialAgent = func() (io.ReadWriteCloser, error) { return nil, sshkeys.ErrNoAgent }
	f.typed = nil
	var out bytes.Buffer
	if err := runKeysWithTyping(t, f, cli.Options{Rest: []string{"protect", "id_ed25519", "--generate"}, Yes: true}, &out); err != nil {
		t.Fatalf("protect: %v", err)
	}
	if !strings.Contains(out.String(), "no ssh-agent runs here") {
		t.Errorf("no agent is not said:\n%s", out.String())
	}
	data := keysReadFile(t, filepath.Join(f.dir, "id_ed25519"))
	if _, err := ssh.ParseRawPrivateKey(data); err == nil {
		t.Error("the key is not protected though no agent runs")
	}
}

// publicOfFile is the public key bytes of the key at path, read with no
// passphrase (plain) or with the one the reveal window showed (protected).
func publicOfFile(t *testing.T, path string) []byte {
	t.Helper()
	data := keysReadFile(t, path)
	raw, err := ssh.ParseRawPrivateKey(data)
	if err != nil {
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			return missing.PublicKey.Marshal()
		}
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return signer.PublicKey().Marshal()
}

// TestKeysLoadAddsProtectedKeysWithOnePassphrase: load opens every key with
// a passphrase with the one typed, adds each over a connection of its own,
// says a key it does not open, and a wrong passphrase three times loads
// nothing.
func TestKeysLoadAddsProtectedKeysWithOnePassphrase(t *testing.T) {
	f := newKeysFixture(t)
	var out bytes.Buffer
	if err := runKeysWithTyping(t, f, cli.Options{Rest: []string{"protect", "--all", "--generate"}, Yes: true}, &out); err != nil {
		t.Fatalf("protect: %v\n%s", err, out.String())
	}
	phrase := f.phrase(t)
	f.agentKeys = agent.NewKeyring()
	dials := 0
	keysDialAgent = func() (io.ReadWriteCloser, error) {
		dials++
		c, s := net.Pipe()
		go agent.ServeAgent(f.agentKeys, s)
		return c, nil
	}

	out.Reset()
	f.typed = []string{phrase}
	err := runKeys(cli.Options{Rest: []string{"load"}}, &out)
	if !errors.Is(err, cli.ErrFound) {
		t.Fatalf("load: %v (want exit 4: id_protected has another passphrase)\n%s", err, out.String())
	}
	if list, _ := f.agentKeys.List(); len(list) != 2 {
		t.Errorf("agent holds %d keys, want 2", len(list))
	}
	if dials != 2 {
		t.Errorf("%d connections to the agent, want one per key (2)", dials)
	}
	for _, want := range []string{"2 key(s) in the ssh-agent", "not loaded: id_protected"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("load's answer lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), phrase) {
		t.Error("the passphrase appears in load's output")
	}

	f.agentKeys = agent.NewKeyring()
	f.typed = []string{"wrong", "wrong", "wrong"}
	if err := runKeys(cli.Options{Rest: []string{"load"}}, &out); err == nil {
		t.Error("three wrong passphrases did not fail")
	}
	if list, _ := f.agentKeys.List(); len(list) != 0 {
		t.Errorf("a wrong passphrase loaded %d keys", len(list))
	}

	t.Setenv("CLAUDECODE", "1")
	if err := runKeys(cli.Options{Rest: []string{"load"}}, &out); err == nil {
		t.Error("load ran in an agent's shell")
	}
}
