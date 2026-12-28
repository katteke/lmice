//go:build !windows

// The vault on Linux (RunLinux, handed over by the Rust lmice). lmice.exe
// answers vault itself (vault.Run, main.go), so these tests, with their
// Unix file modes and the Rust lmice's recorded answers, do not run there.

package vault

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The made-up secrets of useVaultHome, by VAULT/NAME: the plain part and
// the encrypted one, as vault.rs writes them. Every value is made up.
var useSecrets = []struct {
	vault, name, meta, payload string
}{
	{"work", "site", "kind = \"login\"\nuser = \"alice@example.com\"\ndomains = [\"example.com\"]\nadded = \"2026-01-02\"\nchanged = \"2026-01-02\"\nhas_totp = true\ntargets = []\n",
		"password = \"pw-site-1234\"\ntotp = \"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\"\nnote = \"a made-up note\"\nvault = \"work\"\nname = \"site\"\nsites = [\"example.com\"]\n"},
	{"work", "token", "kind = \"token\"\nuser = \"\"\ndomains = [\"api.example.com\"]\nadded = \"2026-01-02\"\nchanged = \"2026-01-02\"\nuses = [\"run\", \"http\"]\ntargets = []\n",
		"password = \"tok-abcdef-123\"\ntotp = \"\"\nnote = \"\"\nvault = \"work\"\nname = \"token\"\nsites = [\"api.example.com\"]\n"},
	{"work", "asks", "kind = \"login\"\nuser = \"bob\"\ndomains = [\"ask.example.com\"]\nadded = \"2026-01-02\"\nchanged = \"2026-01-02\"\nask = true\nhas_totp = true\nuses = [\"fill\", \"code\", \"http\", \"run\"]\ntargets = []\n",
		"password = \"pw-asks-5678\"\ntotp = \"otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8\"\nnote = \"\"\nvault = \"work\"\nname = \"asks\"\nsites = [\"ask.example.com\"]\n"},
	{"work", "moved", "kind = \"token\"\nuser = \"\"\ndomains = [\"api.example.com\"]\nadded = \"2026-01-02\"\nchanged = \"2026-01-02\"\ntargets = []\n",
		"password = \"pw-moved\"\ntotp = \"\"\nnote = \"\"\nvault = \"work\"\nname = \"other\"\nsites = [\"api.example.com\"]\n"},
	{"work", "old", "kind = \"login\"\nuser = \"carol\"\ndomains = [\"old.example.com\"]\nadded = \"2026-01-02\"\nchanged = \"2026-01-02\"\ntargets = []\n",
		"password = \"pw-old-999\"\ntotp = \"\"\nnote = \"\"\n"},
	{"work", "router", "kind = \"token\"\nuser = \"\"\ndomains = []\nadded = \"2026-01-02\"\nchanged = \"2026-01-02\"\ntargets = []\n",
		"password = \"sk-or-v1-madeup0123456789\"\ntotp = \"\"\nnote = \"\"\nvault = \"work\"\nname = \"router\"\n"},
	{"work", "nosites", "kind = \"login\"\nuser = \"dave\"\ndomains = []\nadded = \"2026-01-02\"\nchanged = \"2026-01-02\"\ntargets = []\n",
		"password = \"pw-nosites\"\ntotp = \"\"\nnote = \"\"\nvault = \"work\"\nname = \"nosites\"\n"},
	{"business", "shop", "kind = \"login\"\nuser = \"erin\"\ndomains = [\"shop.example.com\"]\nadded = \"2026-01-02\"\nchanged = \"2026-01-02\"\ntargets = []\n",
		"password = \"pw-shop-42\"\ntotp = \"\"\nnote = \"\"\nvault = \"business\"\nname = \"shop\"\nsites = [\"shop.example.com\"]\n"},
	{"personal", "bank", "kind = \"login\"\nuser = \"alice\"\ndomains = [\"bank.example.com\", \"www.bank.example.com\"]\nadded = \"2026-01-02\"\nchanged = \"2026-01-02\"\ntargets = []\n",
		"password = \"pw-bank-7\"\ntotp = \"\"\nnote = \"\"\nvault = \"personal\"\nname = \"bank\"\nsites = [\"bank.example.com\", \"www.bank.example.com\"]\n"},
}

// useGUIProof is the made-up proof the GUI wrote at its start.
const useGUIProof = "0123456789abcdef0123456789abcdef"

// useVaultHome writes a made-up Linux vault with real age keys, made here
// (age-keygen, classical keys as vault.rs's init makes them): personal is
// protected (its key only as personal.key.age; the opened key is kept
// beside the home as opened-personal.key, as the GUI would hand it over),
// business is closed to agents (never), work is open. The GUI's proof is
// in its state folder. It returns false when age is not installed.
func useVaultHome(t *testing.T, home string) bool {
	t.Helper()
	for _, tool := range []string{"age", "age-keygen"} {
		if _, err := exec.LookPath(tool); err != nil {
			return false
		}
	}
	keys := filepath.Join(home, ".config", "linuxmice", "vault")
	if err := os.MkdirAll(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	writeAt(t, filepath.Join(home, ".config", "linuxmice", "vault.toml"), "vaults = [\"personal\", \"business\", \"work\"]\nbackup_recipient = \"\"\n\n[agents]\nbusiness = \"never\"\n")
	writeAt(t, filepath.Join(home, ".local", "state", "linuxmice", "gui-proof"), useGUIProof+"\n")
	pubs := map[string]string{}
	for _, v := range []string{"personal", "business", "work"} {
		key := filepath.Join(keys, v+".key")
		if out, err := exec.Command("age-keygen", "-o", key).CombinedOutput(); err != nil {
			t.Fatalf("age-keygen: %v %s", err, out)
		}
		out, err := exec.Command("age-keygen", "-y", key).Output()
		if err != nil {
			t.Fatal(err)
		}
		pubs[v] = strings.TrimSpace(string(out))
	}
	for _, s := range useSecrets {
		dir := filepath.Join(home, ".local", "share", "linuxmice", "vault", s.vault)
		writeAt(t, filepath.Join(dir, s.name+".toml"), s.meta)
		cmd := exec.Command("age", "-r", pubs[s.vault], "-o", filepath.Join(dir, s.name+".age"))
		cmd.Stdin = strings.NewReader(s.payload)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("age: %v %s", err, out)
		}
	}
	// personal protected: its public half kept, its key only sealed (a
	// stand-in file: nothing here opens it with a passphrase), the key
	// itself moved beside the home for the GUI's opened-key tests.
	writeAt(t, filepath.Join(keys, "personal.pub"), pubs["personal"]+"\n")
	writeAt(t, filepath.Join(keys, "personal.key.age"), "made-up sealed key\n")
	raw, err := os.ReadFile(filepath.Join(keys, "personal.key"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "AGE-SECRET-KEY-") {
			writeAt(t, filepath.Join(filepath.Dir(home), "opened-personal.key"), line+"\n")
		}
	}
	if err := os.Remove(filepath.Join(keys, "personal.key")); err != nil {
		t.Fatal(err)
	}
	return true
}

// TestWriteUseVaultHome writes the made-up vault with keys into
// VAULT_FIXTURE_DIR/home, for recording the Rust lmice's answers on it.
func TestWriteUseVaultHome(t *testing.T) {
	dir := os.Getenv("VAULT_FIXTURE_DIR")
	if dir == "" {
		t.Skip("VAULT_FIXTURE_DIR names no folder")
	}
	if !useVaultHome(t, filepath.Join(dir, "home")) {
		t.Skip("age is not installed")
	}
}
