package vault

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

// vaultTestSetup gives the vault a home of its own, a stand-in for the age
// program (hex, not encryption: the test reads what was written), a change
// log of its own, and says whether a person asks.
func vaultTestSetup(t *testing.T, person bool) string {
	t.Helper()
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LMICE_FLEET", filepath.Join(home, "no-fleet"))
	vaultTestStubs(t, home, person)
	return home
}

// vaultTestStubs: the stand-ins alone, in the home a test has already.
func vaultTestStubs(t *testing.T, home string, person bool) {
	t.Helper()
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "audit.jsonl"))
	// lmice's state under the test's home (a rekey drops the kept kex answer).
	t.Setenv("XDG_STATE_HOME", "")
	for _, name := range []string{"CLAUDECODE", "CODEX_SANDBOX", "CODEX_THREAD_ID", "OPENCODE", "LMICE_VIA"} {
		if _, ok := os.LookupEnv(name); ok {
			t.Setenv(name, "")
			os.Unsetenv(name)
		}
	}
	age, keygen, recipient, person0 := Age, Keygen, Recipient, Person
	t.Cleanup(func() { Age, Keygen, Recipient, Person = age, keygen, recipient, person0 })
	Age = func(args []string, input []byte) ([]byte, error) {
		if len(args) == 4 && args[0] == "-d" && args[1] == "-i" {
			if _, err := os.Stat(args[2]); err != nil {
				return nil, errors.New("age: no identity")
			}
			raw, err := os.ReadFile(args[3])
			if err != nil {
				return nil, err
			}
			body, ok := strings.CutPrefix(string(raw), "test-age\n")
			if !ok {
				return nil, errors.New("age: not an age file")
			}
			return hex.DecodeString(body)
		}
		if len(args) < 2 || args[0] != "-r" {
			return nil, fmt.Errorf("age: unexpected %v", args)
		}
		return []byte("test-age\n" + hex.EncodeToString(input)), nil
	}
	Keygen = func(path string) error { return os.WriteFile(path, []byte("AGE-SECRET-KEY-1TEST\n"), 0o600) }
	Recipient = func(string) (string, error) { return "age1testrecipient", nil }
	Person = func() bool { return person }
}

func vaultCmd(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	name, opts, err := cli.ParseExecAware(append([]string{"vault"}, args...))
	if err != nil || name != "vault" {
		t.Fatalf("parse %v: %q %v", args, name, err)
	}
	var out bytes.Buffer
	err = Run(opts, strings.NewReader(stdin), &out)
	return out.String(), err
}

// vaultAddTestSecret makes work/NAME as the owner would.
func vaultAddTestSecret(t *testing.T, name, value string, flags ...string) {
	t.Helper()
	person := Person
	Person = func() bool { return true }
	defer func() { Person = person }()
	if _, err := vaultCmd(t, "", "init", "-y"); err != nil {
		t.Fatal(err)
	}
	if _, err := vaultCmd(t, value+"\n", append([]string{"add", "work/" + name, "-y"}, flags...)...); err != nil {
		t.Fatal(err)
	}
}

func TestVaultInitAddListReplaceRemove(t *testing.T) {
	home := vaultTestSetup(t, true)
	if _, err := vaultCmd(t, "", "init"); !errors.Is(err, cli.ErrNeedsApproval) {
		t.Fatalf("init without -y and a terminal: %v", err)
	}
	if out, err := vaultCmd(t, "", "init", "-y"); err != nil || !strings.Contains(out, "made keys for: personal, business, work") {
		t.Fatalf("init: %q %v", out, err)
	}
	if out, _ := vaultCmd(t, "", "init", "-y"); !strings.Contains(out, "the vaults are set up") {
		t.Fatalf("init twice: %q", out)
	}
	if _, err := vaultCmd(t, "a-long-password\n", "add", "work/pc1", "--user", "admin", "--domain", "pc1.example", "-y"); err != nil {
		t.Fatal(err)
	}
	out, err := vaultCmd(t, "", "-o", "json")
	if err != nil || strings.Contains(out, "a-long-password") {
		t.Fatalf("list: %q %v", out, err)
	}
	var r VaultReport
	if err := json.Unmarshal([]byte(out), &r); err != nil || len(r.Entries) != 1 || r.Entries[0].Kind != "login" || r.Entries[0].User != "admin" || r.Entries[0].Domains[0] != "pc1.example" {
		t.Fatalf("list: %+v %v", r, err)
	}
	if got, _ := vaultValue("work", "pc1", "password"); got != "a-long-password" {
		t.Fatalf("value: %q", got)
	}
	// Replaced: a blank field keeps what is stored, the old file stays.
	if _, err := vaultCmd(t, `{"note":"the second"}`, "add", "work/pc1", "--user", "admin", "--stdin", "json", "-y"); err != nil {
		t.Fatal(err)
	}
	p, err := Decrypt("work", "pc1")
	if err != nil || p.Password != "a-long-password" || p.Note != "the second" || p.Vault != "work" || p.Name != "pc1" {
		t.Fatalf("replaced: %+v %v", p, err)
	}
	if baks, _ := filepath.Glob(filepath.Join(DataDir("work"), "pc1.age.bak-*")); len(baks) != 1 {
		t.Fatalf("the old one kept: %v", baks)
	}
	if _, err := vaultCmd(t, "", "remove", "work/pc1", "-y"); err != nil {
		t.Fatal(err)
	}
	if moved, _ := filepath.Glob(filepath.Join(home, ".local", "share", "linuxmice", "vault", "work", ".removed", "pc1-*.age")); len(moved) != 1 {
		t.Fatalf("removed: %v", moved)
	}
	log, _ := os.ReadFile(filepath.Join(home, "audit.jsonl"))
	if !strings.Contains(string(log), `"action":"vault.add"`) || strings.Contains(string(log), "a-long-password") {
		t.Fatalf("change log: %s", log)
	}
}

func TestVaultRunGivesTheSecretAndScrubsIt(t *testing.T) {
	if os.Getenv("LMICE_VAULT_HELPER") == "1" {
		return
	}
	vaultTestSetup(t, false)
	vaultAddTestSecret(t, "pc1", "s3cret-Value!", "--user", "admin")
	command := []string{"--", os.Args[0], "-test.run=^TestVaultHelperPrints$"}
	if _, err := vaultCmd(t, "", append([]string{"run", "--env", "PASSWORD=work/pc1"}, command...)...); err == nil || !strings.Contains(err.Error(), "may not be used for run") {
		t.Fatalf("an agent without the run use: %v", err)
	}
	Person = func() bool { return true }
	if _, err := vaultCmd(t, "", "uses", "work/pc1", "run", "-y"); err != nil {
		t.Fatal(err)
	}
	Person = func() bool { return false }
	t.Setenv("LMICE_VAULT_HELPER", "1")
	out, err := vaultCmd(t, "", append([]string{"run", "--env", "PASSWORD=work/pc1"}, command...)...)
	if err != nil {
		t.Fatalf("run: %v\n%s", err, out)
	}
	if strings.Contains(out, "s3cret") || strings.Contains(out, base64.StdEncoding.EncodeToString([]byte("s3cret-Value!"))) || !strings.Contains(out, "plain=[vault:work/pc1] b64=[vault:work/pc1] url=[vault:work/pc1]") {
		t.Fatalf("output: %q", out)
	}
	// Asks first: an agent is refused, there is no one to ask on this PC.
	Person = func() bool { return true }
	if _, err := vaultCmd(t, "", "ask", "work/pc1", "on", "-y"); err != nil {
		t.Fatal(err)
	}
	Person = func() bool { return false }
	if _, err := vaultCmd(t, "", append([]string{"run", "--env", "PASSWORD=work/pc1", "-y"}, command...)...); err == nil || !strings.Contains(err.Error(), "only a person at a terminal answers") {
		t.Fatalf("asks first, an agent with -y: %v", err)
	}
}

// TestVaultHelperPrints is the command vault run starts in the test above.
func TestVaultHelperPrints(t *testing.T) {
	if os.Getenv("LMICE_VAULT_HELPER") != "1" {
		t.Skip("started by TestVaultRunGivesTheSecretAndScrubsIt")
	}
	v := os.Getenv("PASSWORD")
	fmt.Printf("plain=%s b64=%s url=%s\n", v, base64.StdEncoding.EncodeToString([]byte(v)), vaultURLEncode(v))
}

func TestVaultSettingsAreTheOwners(t *testing.T) {
	vaultTestSetup(t, false)
	vaultAddTestSecret(t, "pc1", "value-1")
	for _, args := range [][]string{{"uses", "work/pc1", "run", "-y"}, {"agents", "work", "use", "-y"}, {"ask", "work/pc1", "off", "-y"}, {"add", "work/pc2", "--uses", "run", "-y"}, {"add", "work/pc1", "--domain", "evil.example", "-y"}, {"add", "work/pc3", "--from-credential", "git:https://example.org", "-y"}} {
		if _, err := vaultCmd(t, "value-2\n", args...); err == nil || !strings.Contains(err.Error(), "the owner's to set") {
			t.Fatalf("%v by an agent: %v", args, err)
		}
	}
	if _, err := os.Stat(filepath.Join(DataDir("work"), "pc2.age")); err == nil {
		t.Fatal("add --uses by an agent wrote the secret")
	}
	if _, err := vaultCmd(t, "", "show", "work/pc1"); err == nil || !strings.Contains(err.Error(), "person's terminal") {
		t.Fatalf("show to an agent: %v", err)
	}
	Person = func() bool { return true }
	if _, err := vaultCmd(t, "", "agents", "work", "never", "-y"); err != nil {
		t.Fatal(err)
	}
	Person = func() bool { return false }
	if _, err := vaultCmd(t, "", "code", "work/pc1"); err == nil || !strings.Contains(err.Error(), "may not use the work vault") {
		t.Fatalf("a vault set to never: %v", err)
	}
}

func TestVaultHTTPSendsOnlyToItsSitesAndScrubs(t *testing.T) {
	vaultTestSetup(t, false)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "you sent %s", r.Header.Get("Authorization"))
	}))
	defer server.Close()
	client := vaultHTTPClient
	t.Cleanup(func() { vaultHTTPClient = client })
	vaultHTTPClient = server.Client()
	port := vaultHTTPSPort
	t.Cleanup(func() { vaultHTTPSPort = port })
	vaultHTTPSPort = server.URL[strings.LastIndex(server.URL, ":")+1:]
	vaultAddTestSecret(t, "api", "tok-123456", "--domain", "127.0.0.1")
	out, err := vaultCmd(t, "", "http", "work/api", server.URL+"/v1/me")
	if err != nil || out != "you sent Bearer [vault:work/api]\n[http 200]\n" {
		t.Fatalf("http: %q %v", out, err)
	}
	if _, err := vaultCmd(t, "", "http", "work/api", "https://elsewhere.example/v1"); err == nil || !strings.Contains(err.Error(), "nothing was sent") {
		t.Fatalf("another site: %v", err)
	}
	if _, err := vaultCmd(t, "", "http", "work/api", "http://127.0.0.1/v1"); err == nil {
		t.Fatal("plain http was sent")
	}
	// Another port of the same host, or a user part, is another service.
	for _, u := range []string{"https://127.0.0.1:1/v1", "https://someone@127.0.0.1:" + vaultHTTPSPort + "/v1"} {
		if _, err := vaultCmd(t, "", "http", "work/api", u); err == nil || !strings.Contains(err.Error(), "own https port") {
			t.Fatalf("%s: %v", u, err)
		}
	}
}

func TestTOTPMatchesRFC6238(t *testing.T) {
	seed := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // "12345678901234567890"
	for at, want := range map[int64]string{59: "94287082", 1111111109: "07081804", 2000000000: "69279037"} {
		got, err := totpNow("otpauth://totp/x?secret="+seed+"&digits=8", time.Unix(at, 0))
		if err != nil || got != want {
			t.Fatalf("at %d: %q %v, want %s", at, got, err, want)
		}
	}
	if got, _ := totpNow(strings.ToLower(seed), time.Unix(59, 0)); got != "287082" {
		t.Fatalf("six digits: %q", got)
	}
	if _, err := totpNow("not base32!", time.Now()); err == nil {
		t.Fatal("a bad seed was taken")
	}
}

// The Linux vault's files, as its toml writer makes them: a multi-line
// note, a copy in another device's file.
func TestVaultReadsTheLinuxVaultsFiles(t *testing.T) {
	vaultTestSetup(t, true)
	vaultAddTestSecret(t, "seed", "x")
	payload := "password = \"pw\\\"q\"\ntotp = ''\nnote = \"\"\"\nline one\nline 'two' \"\"\"\"\nvault = \"work\"\nname = \"app\"\nsites = [\n    \"app.example\",\n]\n"
	enc, _ := Age([]string{"-r", "age1x"}, []byte(payload))
	secret, meta := Files("work", "app")
	os.WriteFile(secret, enc, 0o600)
	os.WriteFile(meta, []byte("kind = \"token\"\nuser = \"\"\ndomains = [\"app.example\"]\nadded = \"2026-11-01\"\nchanged = \"2026-11-02\"\nuses = [\"http\", \"run\"]\n\n[[targets]]\ndevice = \"server1\"\nfile = \"~/app/.env\"\nkey = \"API_TOKEN\"\nrestart = \"\"\n"), 0o600)
	p, err := Decrypt("work", "app")
	if err != nil || p.Password != `pw"q` || p.Note != "line one\nline 'two' \"" || len(p.Sites) != 1 {
		t.Fatalf("payload: %+v %v", p, err)
	}
	m := ReadMeta("work", "app")
	if len(m.Targets) != 1 || m.Targets[0].Key != "API_TOKEN" || len(m.Uses) != 2 || !vaultAgentsUse("work", m) {
		t.Fatalf("meta: %+v", m)
	}
	// A whole-file target (a systemd credential) has an empty key, as the
	// Rust vault writes it, and keeps it through Go's writer.
	m.Targets = append(m.Targets, vaultTarget{Device: "server1", File: "/etc/credstore/app/key", Restart: "sudo -n systemctl restart app"})
	os.WriteFile(meta, []byte(m.toml()), 0o600)
	again := ReadMeta("work", "app")
	if len(again.Targets) != 2 || again.Targets[1] != m.Targets[1] || again.Targets[0].Key != "API_TOKEN" {
		t.Fatalf("whole-file target: %+v", again.Targets)
	}
	// A file moved to another name outside lmice is refused.
	other, _ := Files("work", "other")
	os.WriteFile(other, enc, 0o600)
	if _, err := Decrypt("work", "other"); err == nil || !strings.Contains(err.Error(), "moved or copied") {
		t.Fatalf("a moved file: %v", err)
	}
}

func TestVaultRunKeepsItsCommandsFlags(t *testing.T) {
	name, opts, err := cli.ParseExecAware([]string{"vault", "run", "--env", "A=work/x", "--", "tool", "-y", "-o", "json"})
	if err != nil || name != "vault" || opts.Yes || opts.JSON || strings.Join(opts.Rest, " ") != "run --env A=work/x -- tool -y -o json" {
		t.Fatalf("%q %+v %v", name, opts, err)
	}
}

// The real age program, where it is installed: what lmice.exe writes, age
// opens, and the plain text is not in the file.
func TestVaultWithTheRealAge(t *testing.T) {
	if _, err := exec.LookPath("age"); err != nil {
		t.Skip("age is not installed here")
	}
	if _, err := exec.LookPath("age-keygen"); err != nil {
		t.Skip("age-keygen is not installed here")
	}
	vaultTestSetup(t, true)
	Age, Keygen, Recipient = realVaultAge, realVaultKeygen, realVaultRecipient
	vaultAddTestSecret(t, "real", "the-real-secret")
	secret, _ := Files("work", "real")
	raw, _ := os.ReadFile(secret)
	if !bytes.HasPrefix(raw, []byte("age-encryption.org/v1")) || bytes.Contains(raw, []byte("the-real-secret")) {
		t.Fatalf("not an age file: %q", raw[:min(len(raw), 40)])
	}
	if got, err := vaultValue("work", "real", "password"); err != nil || got != "the-real-secret" {
		t.Fatalf("value: %q %v", got, err)
	}
}

var realVaultAge, realVaultKeygen, realVaultRecipient = Age, Keygen, Recipient

func TestVaultAddPromptDistinguishesTokensFromPasswords(t *testing.T) {
	if got := vaultAddPrompt("", ""); got != "token/secret (not shown): " {
		t.Errorf("new token prompt = %q", got)
	}
	if got := vaultAddPrompt("alice", ""); got != "password (not shown): " {
		t.Errorf("new login prompt = %q", got)
	}
	if got := vaultAddPrompt("", "alice"); got != "password (not shown): " {
		t.Errorf("replacing login prompt = %q", got)
	}
}

// Regression test: `lmice vault add` with `--uses` on a protected vault must
// fail BEFORE prompting/reading stdin or writing any secret file to disk,
// naming the actual agents' vault (Org()) and hinting to omit --uses.
func TestVaultAddRejectsUsesOnProtectedVaultBeforeWriting(t *testing.T) {
	vaultTestSetup(t, true)
	if _, err := vaultInit(cli.Options{Yes: true}); err != nil {
		t.Fatal(err)
	}
	// Mark work as protected: wrapped key exists, plain key removed.
	if err := os.WriteFile(WrappedPath("work"), []byte("wrapped"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(KeyPath("work")); err != nil {
		t.Fatal(err)
	}
	if !Protected("work") {
		t.Fatal("work should be protected")
	}
	in := strings.NewReader("super-secret-should-not-be-written\n")
	_, err := vaultAdd(cli.Options{Yes: true}, "work/api", vaultAddFlags{uses: "run"}, in)
	if err == nil {
		t.Fatal("expected error for --uses on protected vault")
	}
	for _, want := range []string{Org(), "omit --uses for your own terminal use (lmice vault run)"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q: %v", want, err)
		}
	}
	secret, meta := Files("work", "api")
	if _, statErr := os.Stat(secret); statErr == nil {
		t.Fatal("secret file was written despite --uses rejection")
	}
	if _, statErr := os.Stat(meta); statErr == nil {
		t.Fatal("metadata file was written despite --uses rejection")
	}
	if in.Len() == 0 {
		t.Fatal("stdin was consumed before --uses validation failed")
	}
}

func TestExtractAgeSecretKeyAcceptsClassicAndPostQuantum(t *testing.T) {
	classic := []byte("# created: 2026-01-01\n# public key: age1abc\nAGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\n")
	if got := string(extractAgeSecretKey(classic)); !strings.HasPrefix(got, "AGE-SECRET-KEY-1") {
		t.Fatalf("classic key not extracted: %q", got)
	}
	pq := []byte("# created: 2026-01-01\n# public key: age1pq1abc\nAGE-SECRET-KEY-PQ-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\n")
	if got := string(extractAgeSecretKey(pq)); !strings.HasPrefix(got, "AGE-SECRET-KEY-PQ-1") {
		t.Fatalf("post-quantum key not extracted: %q", got)
	}
	if got := extractAgeSecretKey([]byte("# only comments\npublic key: age1abc\n")); len(got) != 0 {
		t.Fatalf("unexpected key extracted from comments: %q", got)
	}
}

func TestVaultHelpUsesValidExampleAndNoStaleGUINote(t *testing.T) {
	if strings.Contains(vaultHelp, "there is no GUI on this PC") {
		t.Error("vaultHelp still contains stale 'there is no GUI on this PC' text")
	}
	if strings.Contains(vaultHelp, "lmice vault uses work/") {
		t.Error("vaultHelp still shows illegal `lmice vault uses work/...` example on protected work vault")
	}
}
