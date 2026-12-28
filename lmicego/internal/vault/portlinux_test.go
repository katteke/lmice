//go:build !windows

package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

func requireAge(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("age"); err != nil {
		t.Skip("age not installed")
	}
	if _, err := exec.LookPath("age-keygen"); err != nil {
		t.Skip("age-keygen not installed")
	}
}

func runLinuxCmd(t *testing.T, args []string, stdin string) (string, error) {
	t.Helper()
	_, opts, err := cli.ParseExecAware(args)
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	err = RunLinux(opts, strings.NewReader(stdin), &out)
	return out.String(), err
}

func setupGUIProof(t *testing.T, home string) {
	t.Helper()
	proof := "0123456789abcdef0123456789abcdef0123456789abcdef"
	stateDir := filepath.Join(home, ".local", "state", "linuxmice")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "gui-proof"), []byte(proof+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("LMICE_VIA", "gui")
	t.Setenv("LMICE_GUI_PROOF", proof)
	t.Setenv("LMICE_ASKED_BY", "a test")
	t.Setenv("CLAUDECODE", "")
	os.Unsetenv("CLAUDECODE")
}

func setTerminals(t *testing.T, in, out, errT bool) {
	t.Helper()
	oldIn, oldOut, oldErr := stdinTerminal, stdoutTerminal, stderrTerminal
	stdinTerminal = func() bool { return in }
	stdoutTerminal = func() bool { return out }
	stderrTerminal = func() bool { return errT }
	t.Cleanup(func() {
		stdinTerminal, stdoutTerminal, stderrTerminal = oldIn, oldOut, oldErr
	})
}

func TestLinuxVaultInitAndBind(t *testing.T) {
	requireAge(t)
	home := t.TempDir()
	setTestHome(t, home)
	setTerminals(t, false, false, false)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "audit.jsonl"))
	os.Unsetenv("CLAUDECODE")

	oldBackup := BackupRecipientPath
	oldLocal := KeepsDataHere
	t.Cleanup(func() {
		BackupRecipientPath = oldBackup
		KeepsDataHere = oldLocal
	})
	BackupRecipientPath = func() string { return "" }
	KeepsDataHere = func() bool { return false }

	// Dry run creates nothing.
	out, err := runLinuxCmd(t, []string{"-n", "vault", "init"}, "")
	if err != nil {
		t.Fatalf("init -n: %v", err)
	}
	if !strings.Contains(out, "would make keys for:") || !strings.Contains(out, "and vault.toml") {
		t.Fatalf("unexpected -n output: %q", out)
	}
	if fileExists(ConfigPath()) {
		t.Fatal("init -n created vault.toml")
	}

	// Without -y and without terminal: exit 3.
	if _, err := runLinuxCmd(t, []string{"vault", "init"}, ""); cli.ExitCode(err) != 3 {
		t.Fatalf("init without -y: got exit %d (%v), want 3", cli.ExitCode(err), err)
	}

	// -y creates keys (0600) and vault.toml (0600).
	out, err = runLinuxCmd(t, []string{"-y", "vault", "init"}, "")
	if err != nil {
		t.Fatalf("init -y: %v", err)
	}
	if !strings.Contains(out, "made keys for:") {
		t.Fatalf("init -y output: %q", out)
	}
	info, err := os.Stat(ConfigPath())
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("vault.toml mode: %v %o", err, info.Mode().Perm())
	}

	// Idempotent rerun, plus mode tightening.
	if err := os.Chmod(ConfigPath(), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err = runLinuxCmd(t, []string{"-y", "vault", "init"}, "")
	if err != nil {
		t.Fatalf("init rerun: %v", err)
	}
	if !strings.Contains(out, "made readable by this account only") {
		t.Fatalf("expected tightening note, got: %q", out)
	}

	// Unbound secret written by an older lmice (no vault/name inside ciphertext).
	pub, err := linuxRecipient("work")
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := Age([]string{"-r", pub}, []byte("password = \"legacy-pass\"\ntotp = \"\"\nnote = \"\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	secretPath, metaPath := Files("work", "legacy")
	if err := writePrivateFile(secretPath, encrypted); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFile(metaPath, []byte("kind = \"token\"\nuser = \"\"\ndomains = [\"example.com\"]\nadded = \"2026-01-01\"\nchanged = \"2026-01-01\"\ntargets = []\n")); err != nil {
		t.Fatal(err)
	}

	// Agent init leaves it unbound.
	t.Setenv("CLAUDECODE", "1")
	out, err = runLinuxCmd(t, []string{"-y", "vault", "init"}, "")
	if err != nil || !strings.Contains(out, "1 secret(s) not bound yet") {
		t.Fatalf("agent init: %q %v", out, err)
	}

	// GUI/owner init binds it.
	setupGUIProof(t, home)
	out, err = runLinuxCmd(t, []string{"-y", "vault", "init"}, "")
	if err != nil || !strings.Contains(out, "1 secret(s) written by an older lmice bound") {
		t.Fatalf("owner init bind: %q %v", out, err)
	}
	p, err := linuxDecrypt("work", "legacy")
	if err != nil || p.Vault != "work" || p.Name != "legacy" || !slices.Equal(p.Sites, []string{"example.com"}) {
		t.Fatalf("bound payload: %+v %v", p, err)
	}
}

func TestLinuxVaultProtectAndOpen(t *testing.T) {
	requireAge(t)
	oldWF := scryptWorkFactor
	scryptWorkFactor = 10
	t.Cleanup(func() { scryptWorkFactor = oldWF })

	home := t.TempDir()
	setTestHome(t, home)
	setTerminals(t, false, false, false)
	logPath := filepath.Join(home, "audit.jsonl")
	t.Setenv("LINUXMICE_AUDIT_LOG", logPath)

	// Create a backup key.
	backupKey := filepath.Join(t.TempDir(), "backup.key")
	if out, err := exec.Command("age-keygen", "-o", backupKey).CombinedOutput(); err != nil {
		t.Fatalf("backup keygen: %v %s", err, out)
	}
	backupPubBytes, err := exec.Command("age-keygen", "-y", backupKey).Output()
	if err != nil {
		t.Fatal(err)
	}
	backupPub := strings.TrimSpace(string(backupPubBytes))
	writeAt(t, ConfigPath(), fmt.Sprintf("vaults = [\"personal\", \"business\"]\nbackup_recipient = %q\n", backupPub))

	setupGUIProof(t, home)
	if _, err := runLinuxCmd(t, []string{"-y", "vault", "init"}, ""); err != nil {
		t.Fatalf("init: %v", err)
	}
	if _, err := runLinuxCmd(t, []string{"-y", "vault", "add", "personal/diary", "--stdin", "json"}, `{"note":"diary-secret-xyz"}`); err != nil {
		t.Fatalf("add diary: %v", err)
	}
	if _, err := runLinuxCmd(t, []string{"-y", "vault", "add", "personal/mac", "--stdin", "json", "--uses", "sudo"}, `{"password":"mac-secret-xyz"}`); err != nil {
		t.Fatalf("add mac: %v", err)
	}

	// Unreadable secret blocks finishing.
	brokenPath, _ := Files("personal", "broken")
	if err := os.WriteFile(brokenPath, []byte("not-age"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Agent refused.
	t.Setenv("CLAUDECODE", "1")
	if _, err := runLinuxCmd(t, []string{"-y", "vault", "protect", "personal"}, "a-throwaway-passphrase-0042\n"); err == nil || !strings.Contains(err.Error(), "owner's") {
		t.Fatalf("agent protect should fail: %v", err)
	}

	// Short passphrase refused before creating wrapped key.
	setupGUIProof(t, home)
	if _, err := runLinuxCmd(t, []string{"-y", "vault", "protect", "personal"}, "short\n"); err == nil || fileExists(WrappedPath("personal")) {
		t.Fatalf("short passphrase should fail cleanly: %v", err)
	}

	// Dry run creates nothing.
	if _, err := runLinuxCmd(t, []string{"-n", "vault", "protect", "personal"}, ""); !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("protect -n: %v", err)
	}
	if fileExists(WrappedPath("personal")) {
		t.Fatal("protect -n created wrapped key")
	}

	// First run stops at unreadable secret, moves agents_use secret, keeps plain key.
	pass := "a-throwaway-passphrase-0042"
	out, err := runLinuxCmd(t, []string{"-y", "-o", "json", "vault", "protect", "personal"}, pass+"\n")
	if err == nil {
		t.Fatalf("expected failure with broken.age, got output: %s", out)
	}
	var report VaultProtectReport
	if jerr := json.Unmarshal([]byte(out), &report); jerr != nil {
		t.Fatalf("parse protect JSON: %v\n%s", jerr, out)
	}
	if report.Schema != "linuxmice.vault.protect.v1" || report.Protected || len(report.Moved) != 1 || len(report.Unreadable) != 1 {
		t.Fatalf("unexpected first protect report: %+v", report)
	}
	if !fileExists(KeyPath("personal")) || !fileExists(WrappedPath("personal")) {
		t.Fatal("expected both plain and wrapped keys while unfinished")
	}

	// Second run with wrong passphrase fails.
	if _, err := runLinuxCmd(t, []string{"-y", "vault", "protect", "personal"}, "wrong-passphrase-entirely\n"); err == nil {
		t.Fatal("wrong passphrase should fail")
	}

	// Remove broken file and finish.
	if err := os.Remove(brokenPath); err != nil {
		t.Fatal(err)
	}
	out, err = runLinuxCmd(t, []string{"-y", "-o", "json", "vault", "protect", "personal"}, pass+"\n")
	if err != nil {
		t.Fatalf("finish protect: %v\n%s", err, out)
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Protected || fileExists(KeyPath("personal")) || !Protected("personal") {
		t.Fatalf("expected protected vault: %+v", report)
	}

	// Idempotent rerun.
	out, err = runLinuxCmd(t, []string{"-y", "vault", "protect", "personal"}, "")
	if err != nil || !strings.Contains(out, "protected already") {
		t.Fatalf("idempotent protect: %q %v", out, err)
	}

	// Open: wrong passphrase fails with empty stdout.
	out, err = runLinuxCmd(t, []string{"vault", "open", "personal"}, "wrong-passphrase-entirely\n")
	if err == nil || out != "" {
		t.Fatalf("open wrong pass: out=%q err=%v", out, err)
	}

	// Open: agent fails.
	t.Setenv("CLAUDECODE", "1")
	if _, err := runLinuxCmd(t, []string{"vault", "open", "personal"}, pass+"\n"); err == nil {
		t.Fatal("agent open should fail")
	}

	// Open: GUI gets opened key on stdout and audit log records vault.open without secrets.
	setupGUIProof(t, home)
	openedKey, err := runLinuxCmd(t, []string{"vault", "open", "personal"}, pass+"\n")
	if err != nil || !strings.HasPrefix(openedKey, "AGE-SECRET-KEY-1") {
		t.Fatalf("open GUI: key=%q err=%v", openedKey, err)
	}

	// Reveal using opened key via LMICE_VAULT_OPENED.
	t.Setenv("LMICE_VAULT_OPENED", "personal")
	revealed, err := runLinuxCmd(t, []string{"vault", "reveal", "personal/diary:note"}, openedKey)
	if err != nil || revealed != "diary-secret-xyz" {
		t.Fatalf("reveal with opened key: %q %v", revealed, err)
	}

	// Audit log contains neither passphrase nor secrets nor private key.
	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(logBytes)
	for _, leak := range []string{pass, "diary-secret-xyz", "mac-secret-xyz", "AGE-SECRET-KEY"} {
		if strings.Contains(logText, leak) {
			t.Fatalf("secret %q leaked into audit log", leak)
		}
	}
	if !strings.Contains(logText, `"vault.protect"`) || !strings.Contains(logText, `"vault.open"`) {
		t.Fatalf("missing audit records: %s", logText)
	}
}

func TestLinuxVaultImport(t *testing.T) {
	requireAge(t)
	// CSV edge cases.
	rows, err := parseCSV("\uFEFFa,b,c\r\n\"x, y\",\"two\nlines\",\"say \"\"hi\"\"\"\nlast,,\n")
	if err != nil || len(rows) != 3 || rows[1][0] != "x, y" || rows[1][1] != "two\nlines" || rows[1][2] != `say "hi"` {
		t.Fatalf("parseCSV: %+v %v", rows, err)
	}
	if _, err := parseCSV("a,\"open"); err == nil {
		t.Fatal("unclosed quote should fail")
	}
	if got := importPlainName("GitHub (work)"); got != "github-work" {
		t.Fatalf("importPlainName: %q", got)
	}
	if !seedOK("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=6") || seedOK("steam://ABC") {
		t.Fatal("seedOK mismatch")
	}
	if got := importHosts("https://www.GitHub.com/login, http://user@10.0.0.1:8080/x androidapp://com.x,example.org"); !slices.Equal(got, []string{"www.github.com", "10.0.0.1", "example.org"}) {
		t.Fatalf("importHosts: %v", got)
	}

	home := t.TempDir()
	setTestHome(t, home)
	setTerminals(t, false, false, false)
	logPath := filepath.Join(home, "audit.jsonl")
	t.Setenv("LINUXMICE_AUDIT_LOG", logPath)
	writeAt(t, ConfigPath(), "vaults = [\"personal\", \"work\"]\n")
	setupGUIProof(t, home)
	if _, err := runLinuxCmd(t, []string{"-y", "vault", "init"}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := runLinuxCmd(t, []string{"-y", "vault", "add", "work/github", "--stdin", "json"}, `{"password":"existing-pass"}`); err != nil {
		t.Fatal(err)
	}

	csvData := "type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\n" +
		"login,GitHub,https://github.com,alex@example.com,,s3cret-one,,otpauth://totp/x?secret=JBSWY3DPEHPK3PXP,1,2,Work\n" +
		"login,GitHub,https://gist.github.com,,alex,s3cret-two,,steam://bad,1,2,Work\n" +
		"note,Wifi,,,,,\"code 1234\",,1,2,Work\n" +
		"alias,Alias,,a@b.c,,,,,1,2,Work\n"

	// Dry run from stdin.
	out, err := runLinuxCmd(t, []string{"-n", "-o", "json", "vault", "import", "-", "--from", "proton", "--vault", "work"}, csvData)
	if err != nil {
		t.Fatalf("import -n: %v", err)
	}
	var rep ImportReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.SchemaVersion != "linuxmice.vault.import.v1" || !rep.DryRun || !slices.Equal(rep.Added, []string{"work/github-2", "work/wifi"}) || len(rep.Skipped) != 2 {
		t.Fatalf("import -n report: %+v", rep)
	}

	// Real import from stdin.
	out, err = runLinuxCmd(t, []string{"-y", "-o", "json", "vault", "import", "-", "--from", "proton", "--vault", "work"}, csvData)
	if err != nil {
		t.Fatalf("import -y: %v", err)
	}
	if strings.Contains(out, "s3cret-") {
		t.Fatalf("secret leaked in import output: %s", out)
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.DryRun || len(rep.Added) != 2 || len(rep.Notes) != 2 {
		t.Fatalf("import -y report: %+v", rep)
	}
	// Existing work/github was NOT replaced.
	p, err := linuxDecrypt("work", "github")
	if err != nil || p.Password != "existing-pass" {
		t.Fatalf("existing secret replaced: %+v %v", p, err)
	}
	// Unknown format refused.
	if _, err := runLinuxCmd(t, []string{"-y", "vault", "import", "-", "--from", "unknown"}, csvData); err == nil {
		t.Fatal("unknown format should fail")
	}
}

func TestLinuxVaultAddFrom(t *testing.T) {
	requireAge(t)
	// Source validation.
	if dev, p, err := fromSource("box1:/srv/a:b"); err != nil || dev != "box1" || p != "/srv/a:b" {
		t.Fatalf("fromSource valid: %q %q %v", dev, p, err)
	}
	for _, bad := range []string{"box1", "box1:etc/x", "box1:~/x", ":/etc/x", "box 1:/etc/x", "box1:/etc/../root/x", "box1:/etc/x\ny"} {
		if _, _, err := fromSource(bad); cli.ExitCode(err) != 2 {
			t.Fatalf("fromSource(%q): got %v (exit %d), want exit 2", bad, err, cli.ExitCode(err))
		}
	}
	// Value parsing and refusals.
	if v, err := fromValue([]byte("lmice-from=ok\nhunter2\r\n"), "box1:/f"); err != nil || v != "hunter2" {
		t.Fatalf("fromValue crlf: %q %v", v, err)
	}
	for _, tc := range []struct {
		raw []byte
		why string
	}{
		{[]byte("lmice-from=ok\n\n"), "holds only a newline"},
		{[]byte("lmice-from=ok\n\xff\xfe\n"), "not UTF-8"},
		{[]byte("lmice-from=empty\n"), "is empty"},
		{[]byte("lmice-from=link\n"), "symbolic link"},
		{[]byte("lmice-from=missing\n"), "there is no box1:/f"},
		{[]byte("lmice-from=not-regular\n"), "not a regular file"},
		{[]byte("lmice-from=too-big 70000\n"), "70000 bytes"},
		{[]byte("lmice-from=no-root\n"), "sudo -n was refused"},
		{[]byte("lmice-from=no-sudo\n"), "no sudo"},
		{[]byte("junk\nhunter2"), "nothing readable"},
	} {
		_, err := fromValue(append([]byte(nil), tc.raw...), "box1:/f")
		if err == nil || !strings.Contains(err.Error(), tc.why) || strings.Contains(err.Error(), "hunter2") {
			t.Fatalf("fromValue(%q): err=%v want %q", tc.raw, err, tc.why)
		}
	}

	// End-to-end with fake sudo on this device.
	home := t.TempDir()
	binDir := t.TempDir()
	secretsDir := t.TempDir()
	setTestHome(t, home)
	setTerminals(t, false, false, false)
	logPath := filepath.Join(home, "audit.jsonl")
	t.Setenv("LINUXMICE_AUDIT_LOG", logPath)
	writeAt(t, ConfigPath(), "vaults = [\"work\"]\n")
	if err := os.WriteFile(filepath.Join(binDir, "sudo"), []byte("#!/bin/sh\n[ \"$1\" = -n ] && shift\nexec \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	secretFile := filepath.Join(secretsDir, "db-password")
	secretVal := "from-secret-xyz-123"
	if err := os.WriteFile(secretFile, []byte(secretVal+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	this := platform.DeviceName("")
	oldTarget, oldShell := DeviceTarget, ShellOn
	t.Cleanup(func() { DeviceTarget, ShellOn = oldTarget, oldShell })
	DeviceTarget = func(dev string) (TargetInfo, error) {
		switch dev {
		case this:
			return TargetInfo{Found: true, Known: []string{this, "winpc"}}, nil
		case "winpc":
			return TargetInfo{Found: true, Windows: true, Known: []string{this, "winpc"}}, nil
		}
		return TargetInfo{Known: []string{this, "winpc"}}, nil
	}
	ShellOn = func(dev, script string) (*exec.Cmd, error) {
		return exec.Command("sh", "-c", script), nil
	}

	setupGUIProof(t, home)
	if _, err := runLinuxCmd(t, []string{"-y", "vault", "init"}, ""); err != nil {
		t.Fatal(err)
	}

	fromArg := this + ":" + secretFile
	out, err := runLinuxCmd(t, []string{"-y", "-o", "json", "vault", "add", "work/db", "--from", fromArg, "--note", "db note"}, "")
	if err != nil {
		t.Fatalf("add --from: %v", err)
	}
	if strings.Contains(out, secretVal) {
		t.Fatalf("secret leaked in add --from output: %s", out)
	}
	var rep AddFromReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(secretVal))
	if rep.SchemaVersion != "linuxmice.vault-add-from.v1" || rep.Bytes != len(secretVal) || rep.SHA256Prefix != hex.EncodeToString(sum[:6]) {
		t.Fatalf("unexpected report: %+v", rep)
	}
	p, err := linuxDecrypt("work", "db")
	if err != nil || p.Password != secretVal || p.Note != "db note" {
		t.Fatalf("stored secret mismatch: %+v %v", p, err)
	}

	// Refusals: Windows PC, unknown device (exit 2), --note without --from (exit 2), --stdin with --from (exit 2).
	if _, err := runLinuxCmd(t, []string{"-y", "vault", "add", "work/x", "--from", "winpc:/etc/x"}, ""); err == nil || !strings.Contains(err.Error(), "Windows PC") {
		t.Fatalf("windows device refusal: %v", err)
	}
	if _, err := runLinuxCmd(t, []string{"-y", "vault", "add", "work/x", "--from", "nobox:/etc/x"}, ""); cli.ExitCode(err) != 2 {
		t.Fatalf("unknown device exit: %d (%v)", cli.ExitCode(err), err)
	}
	if _, err := runLinuxCmd(t, []string{"-y", "vault", "add", "work/x", "--note", "n"}, ""); cli.ExitCode(err) != 2 {
		t.Fatalf("--note without --from exit: %d (%v)", cli.ExitCode(err), err)
	}
	if _, err := runLinuxCmd(t, []string{"-y", "vault", "add", "work/x", "--stdin", "json", "--from", fromArg}, ""); cli.ExitCode(err) != 2 {
		t.Fatalf("--stdin with --from exit: %d (%v)", cli.ExitCode(err), err)
	}
}

func TestLinuxVaultSudo(t *testing.T) {
	requireAge(t)
	// Refusals.
	if why := sudoRefusal([]string{"lmice", "ssh", "keys-only", "-d", "mac", "-y"}); why != "" {
		t.Fatalf("unexpected refusal: %s", why)
	}
	for _, bad := range [][]string{
		{},
		{"sh", "-c", "id"},
		{"lmice"},
		{"lmice", "fleet", "exec", "box", "--", "id"},
		{"lmice", "-o", "json", "vault", "show", "work/x"},
		{"lmice", "windows", "run", "-d", "pc", "--", "whoami"},
		{"lmice", "shell"},
		{"lmice", "tests", "run"},
		{"lmice", "ios", "build", "app"},
		{"lmice", "ssh\nid"},
	} {
		if why := sudoRefusal(bad); why == "" {
			t.Fatalf("expected refusal for %v", bad)
		}
	}

	home := t.TempDir()
	binDir := t.TempDir()
	setTestHome(t, home)
	setTerminals(t, false, false, false)
	logPath := filepath.Join(home, "audit.jsonl")
	t.Setenv("LINUXMICE_AUDIT_LOG", logPath)
	writeAt(t, ConfigPath(), "vaults = [\"work\"]\n")

	password := "s3cret-sudo-test-pw"
	if err := os.MkdirAll(filepath.Join(home, ".local", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeSudo := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = -n ] && [ \"$2\" = true ]; then exit 1; fi\nwhile [ \"$1\" != -- ]; do shift; done; shift\nIFS= read -r pw\n[ \"$pw\" = '%s' ] || exit 1\necho \"sudo-read:$pw\"\nexec \"$@\"\n", password)
	if err := os.WriteFile(filepath.Join(binDir, "sudo"), []byte(fakeSudo), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeLmice := "#!/bin/sh\necho \"root-lmice:$*\"\nif IFS= read -r line; then echo \"stdin:$line\"; else echo stdin-empty; fi\ncase \"$*\" in *fail7*) exit 7 ;; esac\n"
	if err := os.WriteFile(filepath.Join(home, ".local", "bin", "lmice"), []byte(fakeLmice), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	this := platform.DeviceName("")
	oldShell := ShellOn
	t.Cleanup(func() { ShellOn = oldShell })
	ShellOn = func(dev, script string) (*exec.Cmd, error) {
		return exec.Command("sh", "-c", script), nil
	}

	setupGUIProof(t, home)
	if _, err := runLinuxCmd(t, []string{"-y", "vault", "init"}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := runLinuxCmd(t, []string{"-y", "vault", "add", "work/box", "--stdin", "json"}, fmt.Sprintf(`{"password":%q}`, password)); err != nil {
		t.Fatal(err)
	}

	// Agent refused without sudo in uses.
	t.Setenv("CLAUDECODE", "1")
	if _, err := runLinuxCmd(t, []string{"-y", "vault", "sudo", "work/box", "-d", this, "--", "lmice", "version"}, ""); err == nil || !strings.Contains(err.Error(), "lmice vault uses work/box") {
		t.Fatalf("agent without sudo use: %v", err)
	}

	// Owner allows sudo use.
	setupGUIProof(t, home)
	if _, err := runLinuxCmd(t, []string{"-y", "vault", "uses", "work/box", "sudo"}, ""); err != nil {
		t.Fatal(err)
	}

	// Agent runs with --stdin: password scrubbed, stdin passed through, exit code respected.
	t.Setenv("CLAUDECODE", "1")
	out, err := runLinuxCmd(t, []string{"-y", "vault", "sudo", "work/box", "-d", this, "--stdin", "--", "lmice", "ssh", "keys-only", "-d", "box", "-y"}, "payload-line\n")
	if err != nil {
		t.Fatalf("sudo --stdin: %v\n%s", err, out)
	}
	if strings.Contains(out, password) || !strings.Contains(out, "sudo-read:[vault:work/box]") || !strings.Contains(out, "stdin:payload-line") {
		t.Fatalf("sudo output: %q", out)
	}

	// Non-zero exit code propagates.
	_, err = runLinuxCmd(t, []string{"-y", "vault", "sudo", "work/box", "-d", this, "--", "lmice", "fail7"}, "")
	if cli.ExitCode(err) != 7 {
		t.Fatalf("sudo fail7 exit: %d (%v), want 7", cli.ExitCode(err), err)
	}

	// Audit log recorded vault.sudo without leaking password.
	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logBytes), `"vault.sudo"`) || strings.Contains(string(logBytes), password) {
		t.Fatalf("audit log issue: %s", string(logBytes))
	}
}

func TestLinuxVaultRotateClient(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	setTerminals(t, false, false, false)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "audit.jsonl"))
	setupGUIProof(t, home)

	// Prepare fake identity.env and one .env file setting OIDC_SECRET.
	writeAt(t, filepath.Join(home, ".config", "linuxmice-identity", "identity.env"), "ID_TEST=1\n")
	writeAt(t, filepath.Join(home, ".config", "myapp", ".env"), "OIDC_SECRET=old\n")

	oldRunOn, oldRoot, oldRot := RunOn, CheckoutRoot, IdentityRotateCmd
	t.Cleanup(func() { RunOn, CheckoutRoot, IdentityRotateCmd = oldRunOn, oldRoot, oldRot })
	CheckoutRoot = func() string { return "~/Documents/github" }
	RunOn = func(device, script string, timeout time.Duration) (string, error) {
		out, _ := exec.Command("sh", "-c", script).CombinedOutput()
		return string(out), nil
	}
	IdentityRotateCmd = func() (string, error) {
		return `sh -c 'echo "{\"rotated\":true}"' _`, nil
	}

	// Invalid client id / key refused.
	if _, err := runLinuxCmd(t, []string{"-y", "vault", "rotate-client", "bad id!", "--key", "OIDC_SECRET"}, ""); err == nil {
		t.Fatal("bad client id should fail")
	}
	if _, err := runLinuxCmd(t, []string{"-y", "vault", "rotate-client", "myapp", "--key", "lower"}, ""); err == nil {
		t.Fatal("bad key should fail")
	}

	// Valid rotation succeeds.
	out, err := runLinuxCmd(t, []string{"-y", "vault", "rotate-client", "myapp", "--key", "OIDC_SECRET"}, "")
	if err != nil || !strings.Contains(out, "myapp has a new secret in OIDC_SECRET") || !strings.Contains(out, "it was not shown") {
		t.Fatalf("rotate-client: %q %v", out, err)
	}
}

func TestLinuxVaultRemoteForward(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	oldRemote, oldForward := RemoteDevice, ForwardOn
	t.Cleanup(func() { RemoteDevice, ForwardOn = oldRemote, oldForward })

	RemoteDevice = func() string { return "vaulthost" }
	var gotDev string
	var gotArgs []string
	ForwardOn = func(device string, args []string, timeout time.Duration) (bool, string, error) {
		gotDev, gotArgs = device, args
		return true, "forwarded-ok\n", nil
	}

	out, err := runLinuxCmd(t, []string{"-o", "json", "vault", "sudo", "work/box", "-d", "box", "-y", "--", "lmice", "version"}, "")
	if err != nil || out != "forwarded-ok\n" || gotDev != "vaulthost" {
		t.Fatalf("forward sudo: out=%q dev=%q err=%v", out, gotDev, err)
	}
	wantArgs := []string{"vault", "--format", "json", "--yes", "sudo", "work/box", "-d", "box", "--", "lmice", "version"}
	if !slices.Equal(gotArgs, wantArgs) {
		t.Fatalf("forward args: got %q, want %q", gotArgs, wantArgs)
	}

	// Remote failure returns RemoteExit{Code: 1}.
	ForwardOn = func(device string, args []string, timeout time.Duration) (bool, string, error) {
		return false, "remote-err\n", nil
	}
	_, err = runLinuxCmd(t, []string{"vault"}, "")
	if cli.ExitCode(err) != 1 {
		t.Fatalf("remote fail exit: %d (%v)", cli.ExitCode(err), err)
	}
}
