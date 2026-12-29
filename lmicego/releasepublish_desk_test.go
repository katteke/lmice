package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/minisign"
	"linuxmice/lmicego/internal/vault"
)

func TestReleasePublishInfoAndPassphraseStdin(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "changes.jsonl"))

	repo := filepath.Join(home, "src", "linuxmice")
	if err := os.MkdirAll(filepath.Join(repo, "lmicego"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "components"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "lmicego", "go.mod"), []byte("module linuxmice/lmicego\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	runGit("add", "lmicego/go.mod")
	runGit("commit", "-m", "init")

	relKey, err := minisign.NewKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fleetDir := filepath.Join(home, ".config", "linuxmice", "fleet")
	if err := os.MkdirAll(fleetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fleetDir, releaseKeyName), []byte(relKey.PublicFile()), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".config", "linuxmice", "lmice.toml"), []byte("fleet = \"test\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fleetDir, "fleet.toml"), []byte("name = \"test\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(vault.KeyDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(vault.DataDir("work"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vault.ConfigPath(), []byte("vaults = [\"work\"]\n[agents]\nwork = \"never\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	scryptRec, err := age.NewScryptRecipient("publish-stdin-pass-99")
	if err != nil {
		t.Fatal(err)
	}
	scryptRec.SetWorkFactor(10)
	var sealedKey bytes.Buffer
	w, err := age.Encrypt(&sealedKey, scryptRec)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(w, id.String()+"\n")
	_ = w.Close()
	if err := os.WriteFile(vault.WrappedPath("work"), sealedKey.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vault.PubPath("work"), []byte(id.Recipient().String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	payloadTOML := "vault = \"work\"\nname = \"release-key\"\npassword = \"" + relKey.Secret() + "\"\n"
	var encSecret bytes.Buffer
	sw, err := age.Encrypt(&encSecret, id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(sw, payloadTOML)
	_ = sw.Close()
	secFile, metaFile := vault.Files("work", "release-key")
	if err := os.WriteFile(secFile, encSecret.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(metaFile, []byte("kind = \"signing\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	oldAge := vault.Age
	oldStdin := releasePublishStdin
	oldRunner := releasePublishRunner
	t.Cleanup(func() {
		vault.Age = oldAge
		releasePublishStdin = oldStdin
		releasePublishRunner = oldRunner
	})
	vault.Age = func(args []string, input []byte) ([]byte, error) {
		raw, err := os.ReadFile(args[len(args)-1])
		if err != nil {
			return nil, err
		}
		parsedID, err := age.ParseX25519Identity(strings.TrimSpace(string(input)))
		if err != nil {
			return nil, err
		}
		r, err := age.Decrypt(bytes.NewReader(raw), parsedID)
		if err != nil {
			return nil, err
		}
		return io.ReadAll(r)
	}

	// 1. --info -o json returns signing keys and checkout version with no secrets.
	var infoBuf bytes.Buffer
	if err := runReleasePublish(cli.Options{JSON: true}, []string{"--info", "--from-source", repo}, &infoBuf); err != nil {
		t.Fatalf("--info failed: %v", err)
	}
	var info releasePublishInfo
	if err := json.Unmarshal(infoBuf.Bytes(), &info); err != nil {
		t.Fatalf("decode info: %v (%s)", err, infoBuf.String())
	}
	if info.CheckoutVersion == "" || len(info.SigningKeys) != 1 || info.SigningKeys[0].Spec != "work/release-key" || !info.SigningKeys[0].Protected {
		t.Fatalf("unexpected info: %+v", info)
	}
	if strings.Contains(infoBuf.String(), relKey.Secret()) {
		t.Fatal("secret leaked into --info output")
	}

	// 2. Agent shell is refused from calling --passphrase-stdin.
	calls := 0
	releasePublishRunner = func(k releaseSigner, _ string, _ string, ver string, _ string, _ string, _ string, _ []byte, out io.Writer) error {
		calls++
		_, _ = io.WriteString(out, "signed "+ver+" "+k.IDText()+"\n")
		return nil
	}
	t.Setenv("CLAUDECODE", "1")
	releasePublishStdin = strings.NewReader("publish-stdin-pass-99\n")
	var outBuf bytes.Buffer
	if err := runReleasePublish(cli.Options{Yes: true}, []string{"lmice", "--key", "work/release-key", "--from-source", repo, "--passphrase-stdin"}, &outBuf); err == nil || !strings.Contains(err.Error(), "agent session") {
		t.Fatalf("agent shell should be refused, got err = %v", err)
	}
	if calls != 0 {
		t.Fatalf("runner invoked from agent shell: %d", calls)
	}
	for _, k := range []string{"CLAUDECODE", "CLAUDE_CODE", "CODEX_SANDBOX", "CODEX_CI", "CODEX_THREAD_ID", "ANTIGRAVITY_AGENT", "GEMINI_CLI"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}

	// 3. Wrong passphrase on --passphrase-stdin fails fast without invoking runner.
	releasePublishStdin = strings.NewReader("wrong-pass\n")
	if err := runReleasePublish(cli.Options{Yes: true}, []string{"lmice", "--key", "work/release-key", "--from-source", repo, "--passphrase-stdin"}, &outBuf); err == nil || !strings.Contains(err.Error(), "not the passphrase") {
		t.Fatalf("wrong passphrase err = %v", err)
	}
	if calls != 0 {
		t.Fatalf("runner invoked despite wrong passphrase: %d", calls)
	}

	// 4. Correct passphrase succeeds and passes the verified signer key.
	releasePublishStdin = strings.NewReader("publish-stdin-pass-99\n")
	outBuf.Reset()
	if err := runReleasePublish(cli.Options{Yes: true}, []string{"lmice", "--key", "work/release-key", "--from-source", repo, "--passphrase-stdin"}, &outBuf); err != nil {
		t.Fatalf("valid --passphrase-stdin failed: %v", err)
	}
	if calls != 1 || !strings.Contains(outBuf.String(), relKey.IDText()) {
		t.Fatalf("unexpected runner output: calls=%d out=%q", calls, outBuf.String())
	}
}
