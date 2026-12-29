package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/vault"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The fake tokens are put together at run time, so this file holds nothing
// token-shaped itself (the push check reads it too). The keys are
// redact_test.go's made-up ones; the passwords are made up here.

// fakeFill is n characters taken in turn from alphabet.
func fakeFill(alphabet string, n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteByte(alphabet[(i*7+3)%len(alphabet)])
	}
	return b.String()
}

const fakeAlnum = "aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zC"

// fakeGitHubToken is a GitHub token's shape, made up.
func fakeGitHubToken() string { return strings.Join([]string{"gh", "p_", fakeFill(fakeAlnum, 36)}, "") }

// fakeAWSKey is an AWS access key id's shape, made up.
func fakeAWSKey() string {
	return strings.Join([]string{"AK", "IA", fakeFill("ABCDEFGHJKLMNPQRSTUVWXYZ234567", 16)}, "")
}

// fakeGoogleKey is a Google API key's shape, made up.
func fakeGoogleKey() string { return strings.Join([]string{"AI", "za", fakeFill(fakeAlnum, 35)}, "") }

// wgManExample is the PrivateKey of wg(8)'s example configuration, and
// supabaseLocalSecret the Supabase CLI's local default secret key: both
// published for everyone, so no finding (secretsPublicExamples).
func wgManExample() string {
	return strings.Join([]string{"yAnz5TF+lXXJ", "te14tji3zlMNq+", "hd2rYUIgJBgB3fBmk="}, "")
}

func supabaseLocalSecret() string {
	return strings.Join([]string{"sb_", "secret_", "N7UND0UgjKTVK-", "Uodkm0Hg_xSvEMPvz"}, "")
}

// The made-up passwords a person "typed".
const (
	fakeTyped    = "Fake!Pass9word"
	fakeTypedNL  = "Zomer2099test"
	fakeTypedLed = "wachtwoord: " + fakeTypedNL
)

// fakeOpenSSHProtected is an OpenSSH key block whose cipher is not none,
// made up: the header and a body of the format's magic and cipher name.
func fakeOpenSSHProtected() string {
	body := []byte("openssh-key-v1\x00\x00\x00\x00\x0aaes256-ctr" + strings.Repeat("FAKE", 12))
	return strings.Join([]string{"-----BEGIN OPENSSH ", "PRIVATE KEY-----\n", base64.StdEncoding.EncodeToString(body), "\n-----END OPENSSH ", "PRIVATE KEY-----\n"}, "")
}

// noFakeLeft fails when text holds any made-up secret's value.
func noFakeLeft(t *testing.T, text string) {
	t.Helper()
	for _, s := range []string{fakeGitHubToken(), fakeAWSKey(), fakeGoogleKey(), fakeTyped, fakeTypedNL, "RkFLRWZha2Vm", "QQQQQQQQQQ"} {
		if strings.Contains(text, s) {
			t.Fatalf("a secret's value is in the output (%.6s...):\n%s", s, text)
		}
	}
}

func TestSecretSpansFindTokensAndLeaveStandIns(t *testing.T) {
	text := "a " + fakeGitHubToken() + " b\nkey=" + fakeAWSKey() + "\n"
	spans := secretSpans(text)
	if len(spans) != 2 || spans[0].Kind != "GitHub token" || spans[1].Kind != "AWS access key id" {
		t.Fatalf("%+v", spans)
	}
	if text[spans[0].Start:spans[0].End] != fakeGitHubToken() {
		t.Fatalf("span: %q", text[spans[0].Start:spans[0].End])
	}
	// The output lmice withholds from loses them too.
	out, n := withholdSecrets(text)
	if n != 2 {
		t.Fatalf("%d withheld: %s", n, out)
	}
	noFakeLeft(t, out)
	// A stand-in, as documentation writes one, and a longer word are none.
	for _, s := range []string{
		strings.Join([]string{"gh", "p_", strings.Repeat("x", 36)}, ""),
		strings.Join([]string{"AK", "IA", "IOSFODNN7", "EXAMPLE"}, ""),
		"word" + fakeGitHubToken(),
	} {
		if got := secretSpans(s); len(got) != 0 {
			t.Errorf("%.8s...: %+v", s, got)
		}
		if _, n := withholdSecrets(s); n != 0 {
			t.Errorf("%.8s... withheld", s)
		}
	}
	// A key block and an age key, by redact.go's shapes.
	got := secretSpans("x\n" + fakePEM + "\n" + fakeAge + "\n")
	if len(got) != 2 || got[0].Kind != "private key" || got[1].Kind != "age secret key" {
		t.Fatalf("%+v", got)
	}
}

func TestSecretNameKinds(t *testing.T) {
	for name, want := range map[string]string{
		"github-recovery-codes.txt":   kindCodes,
		"Backup-codes-service.txt":    kindCodes,
		"Herstelcodes 2FA.pdf":        kindCodes,
		"GitHub 2FA codes.pdf":        kindCodes,
		"service codes.pdf":           "",
		"postcodes.pdf":               "",
		"foutcodes.txt":               "",
		"artikelcodes.xlsx":           "",
		"kortingscodes.pdf":           "",
		"codes.go":                    "",
		"zip codes.xlsx":              "",
		"wachtwoorden.xlsx":           kindPasswordFile,
		"IMG password router.jpg":     kindPasswordFile,
		"password-policy.pdf":         "",
		"Password manager guide.docx": "",
		"export.1pux":                 kindExport,
		"mailbox.pst":                 kindOutlook,
		"Outlook.ost":                 kindOutlook,
		"archive.mbox":                kindMailbox,
		"holiday.jpg":                 "",
		"notes.txt":                   "",
	} {
		if got := secretNameKind(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

func TestTypedPasswordLooksLikeOneAndNotLikeWork(t *testing.T) {
	for _, s := range []string{fakeTyped, fakeTypedLed, "password: Hunter22", "my password is Ab9!xyzw", "pw=Qwerty77"} {
		if _, _, ok := typedPassword(s); !ok {
			t.Errorf("%q: not seen", s)
		}
	}
	for _, s := range []string{
		"yes", "go ahead", "continue", "Yes, do it!", "TestFooBar2", "README.md", "v1.2.3-RC1",
		"0f8fad5b-d9cb-469f-a165-70867728950e", "https://example.com/A1!", "/review", "--yes",
		"C:\\Users\\A1!", "$env:Path1!", "someone@example.com", "fix(A1)!", "password reset",
		"password: please", "wachtwoord vergeten", strings.Repeat("Ab1!", 20),
	} {
		if _, _, ok := typedPassword(s); ok {
			t.Errorf("%q: taken for a password", s)
		}
	}
	// Its place is the password, after what leads it.
	s, e, _ := typedPassword(fakeTypedLed)
	if fakeTypedLed[s:e] != fakeTypedNL {
		t.Fatalf("%q", fakeTypedLed[s:e])
	}
}

func TestExportKindAndProtectedKeys(t *testing.T) {
	for head, want := range map[string]string{
		"name,url,username,password,note\n": kindExport,
		"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n": kindExport,
		"\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\"\n":                                    kindExport,
		"date,amount,description\n": "",
		"password\n":                "",
	} {
		if got := exportKind("x.csv", head+"a,b,c\n"); got != want {
			t.Errorf("%q: %q, want %q", head, got, want)
		}
	}
	if exportKind("x.json", `{"encrypted": false, "items": [{"login": {}}]}`) != kindExport || exportKind("x.json", `{"encrypted": true, "items": [{"login": {}}]}`) != "" {
		t.Fatal("Bitwarden's JSON")
	}
	if pemProtected(fakePEM) || !pemProtected(fakeOpenSSHProtected()) || !pemProtected(strings.ReplaceAll(fakePEM, "OPENSSH", "ENCRYPTED")) {
		t.Fatal("protected keys")
	}
}

// secretsHome is a home of its own with no cloud client's or agent's
// settings from the machine the test runs on.
func secretsHome(t *testing.T) string {
	t.Helper()
	isolatedHome(t)
	home := os.Getenv("HOME")
	for _, v := range []string{"OneDrive", "OneDriveCommercial", "OneDriveConsumer", "CLAUDE_CONFIG_DIR", "CODEX_HOME"} {
		t.Setenv(v, "")
	}
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	return home
}

func writeFile(t *testing.T, path, text string, age time.Duration) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	when := time.Now().Add(-age)
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
}

// transcriptJSONLine is one transcript line.
func transcriptJSONLine(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw) + "\n"
}

// claudeTranscript is a Claude Code transcript: a password typed alone
// (line 2), a tool's output with a key in it and the agent's own words
// (not the person's), and a message with a token in it (line 5).
func claudeTranscript(t *testing.T) string {
	return transcriptJSONLine(t, map[string]any{"type": "user", "message": map[string]any{"role": "user", "content": "please look at the build"}}) +
		transcriptJSONLine(t, map[string]any{"type": "user", "timestamp": "2026-11-01T10:00:00Z", "message": map[string]any{"role": "user", "content": fakeTyped}}) +
		transcriptJSONLine(t, map[string]any{"type": "user", "message": map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "content": fakePEM}}}}) +
		transcriptJSONLine(t, map[string]any{"type": "assistant", "message": map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "text", "text": fakeTyped}}}}) +
		transcriptJSONLine(t, map[string]any{"type": "user", "message": map[string]any{"role": "user", "content": []any{map[string]any{"type": "text", "text": "use " + fakeGitHubToken() + " for it"}}}})
}

// secretsFixture lays out one of each case in home.
func secretsFixture(t *testing.T, home string) {
	t.Helper()
	day := 24 * time.Hour
	cloud := filepath.Join(home, "OneDrive - Org")
	writeFile(t, filepath.Join(cloud, "keys", "server.pem"), "x\n"+fakePEM+"\n", 30*day)
	writeFile(t, filepath.Join(cloud, "passwords-export.csv"), "name,url,username,password,note\nsite,https://example.com,user,"+fakeTyped+",\n", 12*day)
	writeFile(t, filepath.Join(cloud, "Desktop", "github-recovery-codes.txt"), "aaaa-bbbb\n", 40*day)
	writeFile(t, filepath.Join(cloud, "Documents", "protected.key"), fakeOpenSSHProtected(), day)
	writeFile(t, filepath.Join(home, "Downloads", "notes.txt"), "the deploy: "+fakeAWSKey()+"\n", 3*day)
	writeFile(t, filepath.Join(home, "Downloads", "mailbox.pst"), "\x00\x01", day)
	writeFile(t, filepath.Join(home, "Desktop", "vault.tar"), "header KACU-MANIFEST.sha256 x", day)
	writeFile(t, filepath.Join(home, ".config", "linuxmice", "keys.txt"), "# created\n"+fakeAge+"\n", 5*day)
	// lmice's own keys and tokens are where they belong; a vault's key
	// kept without a passphrase is said, the agents' vault's is plain by
	// design.
	if vault.Org() == "personal" {
		t.Fatal("the agents' vault is personal here")
	}
	for _, name := range []string{"personal.key", vault.Org() + ".key", "work.key.age", "work.key.bak-2026-12-02.age", "work.pub", "work.key.wiping"} {
		writeFile(t, filepath.Join(vault.KeyDir(), name), "# created\n"+fakeAge+"\n", day)
	}
	writeFile(t, filepath.Join(home, ".config", "linuxmice", "release-signing.key"), fakeAge+"\n", day)
	writeFile(t, filepath.Join(home, ".config", "linuxmice", "github-releases-token"), fakeGitHubToken()+"\n", day)
	// Copies of code without their .git and code's test data are not
	// findings, but an .env in one is; nor is a file of postcodes. Outlook's
	// folder is read: an export lands there too.
	writeFile(t, filepath.Join(cloud, "Backup", "proj", "go.mod"), "module x\n", day)
	writeFile(t, filepath.Join(cloud, "Backup", "proj", "certs", "test.pem"), fakePEM, day)
	writeFile(t, filepath.Join(cloud, "Backup", "proj", "README.md"), "for the tests: "+fakeGitHubToken()+"\n", day)
	writeFile(t, filepath.Join(cloud, "Backup", "proj", ".env"), "TOKEN="+fakeGitHubToken()+"\n", day)
	writeFile(t, filepath.Join(home, "Documents", "copy", "testdata", "k.pem"), fakePEM, day)
	writeFile(t, filepath.Join(home, "Documents", "Outlook Files", "backup.pst"), "\x00\x01", day)
	writeFile(t, filepath.Join(home, "Documents", "postcodes.pdf"), "%PDF", day)
	// A saved manual's example key and a local stack's default key are
	// published for everyone; a Google key on a saved web page is a
	// browser key (info), anywhere else maybe a program's (warn).
	writeFile(t, filepath.Join(home, "Documents", "pages", "wg.8.txt"), "[Interface]\nPrivateKey = "+wgManExample()+"\nListenPort = 51820\n", day)
	writeFile(t, filepath.Join(home, "Documents", "qa-report.md"), "the stack's key: "+supabaseLocalSecret()+"\n", day)
	writeFile(t, filepath.Join(home, "Documents", "site", "contact.js"), `var maps = "`+fakeGoogleKey()+`";`+"\n", day)
	writeFile(t, filepath.Join(home, "Documents", "app", "settings.yaml"), "maps: "+fakeGoogleKey()+"\n", day)
	// A checkout's test key and rebuildable output are not read.
	writeFile(t, filepath.Join(home, "Documents", "repo", ".git", "HEAD"), "ref: x\n", day)
	writeFile(t, filepath.Join(home, "Documents", "repo", "testdata", "key.pem"), fakePEM, day)
	writeFile(t, filepath.Join(home, "Documents", "node_modules", "x", "key.pem"), fakePEM, day)
	writeFile(t, filepath.Join(home, "Documents", "public.key"), fakeWG+"\n", day)
	writeFile(t, filepath.Join(home, ".claude", "projects", "p", "s.jsonl"), claudeTranscript(t), 2*day)
	codex := transcriptJSONLine(t, map[string]any{"type": "response_item", "payload": map[string]any{"type": "message", "role": "user", "content": []any{map[string]any{"type": "input_text", "text": "<environment_context>" + fakeTyped + "</environment_context>"}}}}) +
		transcriptJSONLine(t, map[string]any{"type": "response_item", "payload": map[string]any{"type": "message", "role": "user", "content": []any{map[string]any{"type": "input_text", "text": fakeTypedLed}}}})
	writeFile(t, filepath.Join(home, ".codex", "sessions", "2026", "11", "rollout.jsonl"), codex, 2*day)
}

// secretsFixtureFindings is how many findings secretsFixture holds.
const secretsFixtureFindings = 18

func TestSecretsScanFindsEachCaseAndNeverItsValue(t *testing.T) {
	home := secretsHome(t)
	secretsFixture(t, home)
	var out bytes.Buffer
	err := runSecrets(cli.Options{JSON: true}, &out)
	if err != cli.ErrFound {
		t.Fatalf("%v\n%s", err, out.String())
	}
	noFakeLeft(t, out.String())
	var r SecretsReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	got := map[string]SecretFinding{}
	for _, f := range r.Findings {
		rel, _ := filepath.Rel(home, f.Path)
		got[filepath.ToSlash(rel)+"|"+f.Kind] = f
	}
	want := map[string]string{
		"OneDrive - Org/keys/server.pem|private key":                                               "critical",
		"OneDrive - Org/passwords-export.csv|password manager export":                              "critical",
		"OneDrive - Org/Desktop/github-recovery-codes.txt|backup or recovery codes":                "warn",
		"OneDrive - Org/Documents/protected.key|private key, passphrase-protected":                 "warn",
		"Downloads/notes.txt|AWS access key id":                                                    "warn",
		"Downloads/mailbox.pst|Outlook data file or export":                                        "warn",
		"Documents/Outlook Files/backup.pst|Outlook data file or export":                           "warn",
		"Desktop/vault.tar|unlocked folder vault":                                                  "warn",
		".config/linuxmice/keys.txt|age secret key":                                                "warn",
		".config/linuxmice/vault/personal.key|vault key kept without a passphrase":                 "warn",
		".config/linuxmice/vault/work.key.wiping|vault key kept without a passphrase":              "warn",
		".config/linuxmice/github-releases-token|token lmice reads from a file, outside the vault": "info",
		"OneDrive - Org/Backup/proj/.env|GitHub token":                                             "warn",
		"Documents/site/contact.js|Google API key":                                                 "info",
		"Documents/app/settings.yaml|Google API key":                                               "warn",
		".claude/projects/p/s.jsonl|password typed in a chat":                                      "warn",
		".claude/projects/p/s.jsonl|GitHub token":                                                  "warn",
		".codex/sessions/2026/11/rollout.jsonl|password typed in a chat":                           "warn",
	}
	for k, sev := range want {
		f, ok := got[k]
		if !ok {
			t.Errorf("not found: %s", k)
			continue
		}
		if f.Severity != sev || f.Fix == "" {
			t.Errorf("%s: %s, fix %q", k, f.Severity, f.Fix)
		}
	}
	if len(r.Findings) != len(want) || len(want) != secretsFixtureFindings {
		t.Errorf("%d findings, want %d: %+v", len(r.Findings), len(want), got)
	}
	// A key the vault's protect left behind is finished by protect, a
	// browser key restricted in the console.
	if v := got[".config/linuxmice/vault/work.key.wiping|vault key kept without a passphrase"]; !strings.Contains(v.Fix, "lmice vault protect work -y again") {
		t.Errorf("the leftover key's fix: %q", v.Fix)
	}
	if g := got["Documents/site/contact.js|Google API key"]; !strings.Contains(g.Fix, "restrict it to its site and APIs in the Google Cloud console") {
		t.Errorf("the browser key's fix: %q", g.Fix)
	}
	f := got[".claude/projects/p/s.jsonl|password typed in a chat"]
	if f.Line != 2 || f.Modified != "2026-11-01T10:00:00Z" || !strings.Contains(f.Fix, "lmice secrets forget "+f.Path+":2 -y") {
		t.Errorf("the typed password: %+v", f)
	}
	if k := got["OneDrive - Org/keys/server.pem|private key"]; !k.Cloud || k.AgeDays != 30 || k.Line != 2 {
		t.Errorf("the key: %+v", k)
	}
	// Never "delete" for a vault's key: its secrets open with it alone.
	if v := got[".config/linuxmice/vault/personal.key|vault key kept without a passphrase"]; !strings.Contains(v.Fix, "lmice vault protect personal -y") || strings.Contains(v.Fix, "then delete") {
		t.Errorf("the vault key's fix: %q", v.Fix)
	}
	if r.Status != "critical" || r.Stopped || r.Read == 0 {
		t.Errorf("%s %s read %d", r.Status, r.Detail, r.Read)
	}
	// The text says the same, its values withheld too.
	out.Reset()
	_ = runSecrets(cli.Options{}, &out)
	noFakeLeft(t, out.String())
	if !strings.Contains(out.String(), "!! looks like a private key: ") || !strings.Contains(out.String(), "unchanged since the last run") {
		t.Errorf("%s", out.String())
	}
}

func TestSecretsScanReadsAFileAgainOnlyWhenItChanged(t *testing.T) {
	home := secretsHome(t)
	secretsFixture(t, home)
	cache := secretsCachePath(home)
	places := secretsPlaces(home)
	first := scanSecrets(places, time.Minute, cache, time.Now())
	second := scanSecrets(places, time.Minute, cache, time.Now())
	if second.Read != 0 || second.Cached != first.Read || len(second.Findings) != len(first.Findings) {
		t.Fatalf("second run read %d, cached %d (first read %d); %d findings, first %d", second.Read, second.Cached, first.Read, len(second.Findings), len(first.Findings))
	}
	raw, err := os.ReadFile(cache)
	if err != nil {
		t.Fatal(err)
	}
	noFakeLeft(t, string(raw))
	// A changed file is read again.
	writeFile(t, filepath.Join(home, "Downloads", "notes.txt"), "nothing now\n", time.Hour)
	third := scanSecrets(places, time.Minute, cache, time.Now())
	if third.Read != 1 || len(third.Findings) != len(first.Findings)-1 {
		t.Fatalf("third run read %d, %d findings", third.Read, len(third.Findings))
	}
	// A run of one folder (lmice secrets PATH) keeps the rest of the cache.
	scanSecrets([]secretsPlace{{"Downloads", filepath.Join(home, "Downloads"), false}}, time.Minute, cache, time.Now())
	if again := scanSecrets(places, time.Minute, cache, time.Now()); again.Read != 0 {
		t.Fatalf("after a run of one folder, %d file(s) read again", again.Read)
	}
	// A cache judged by other rules (a pattern added since) is read again.
	files, _ := loadSecretsCache(cache)
	raw, _ = json.Marshal(map[string]any{"rules": "older", "files": files})
	writeFile(t, cache, string(raw), 0)
	if fourth := scanSecrets(places, time.Minute, cache, time.Now()); fourth.Read != third.Read+third.Cached || fourth.Cached != 0 {
		t.Fatalf("other rules: read %d, cached %d", fourth.Read, fourth.Cached)
	}
}

func TestSecretsScanStopsAtItsBudgetAndSaysSo(t *testing.T) {
	home := secretsHome(t)
	secretsFixture(t, home)
	// A budget spent before the reading starts still reads one file, so a
	// tree whose passes by name take the whole budget still moves on.
	// Negative duration guarantees time.Now().After(deadline) even on a
	// fast SSD before the OS clock ticks.
	r := scanSecrets(secretsPlaces(home), -time.Nanosecond, secretsCachePath(home), time.Now())
	if !r.Stopped || r.Read != 1 || !strings.Contains(r.Detail, "stopped at the time budget") || !strings.Contains(secretsText(r), "stopped at the time budget") {
		t.Fatalf("%+v", r)
	}
	stopped := false
	for _, p := range r.Places {
		stopped = stopped || p.State == "stopped"
	}
	if !stopped {
		t.Fatalf("no place said stopped: %+v", r.Places)
	}
	// The next run with time reads everything.
	if full := scanSecrets(secretsPlaces(home), time.Minute, secretsCachePath(home), time.Now()); full.Stopped || len(full.Findings) != secretsFixtureFindings {
		t.Fatalf("%d findings, stopped %v", len(full.Findings), full.Stopped)
	}
}

func TestSecretsScanStartsWhereTheLastRunStopped(t *testing.T) {
	home := secretsHome(t)
	secretsFixture(t, home)
	cache := secretsCachePath(home)
	places := secretsPlaces(home)
	first := scanSecrets(places, time.Minute, cache, time.Now())
	downloads := filepath.Join(home, "Downloads")
	notes := filepath.Join(downloads, "notes.txt")
	files, _ := loadSecretsCache(cache)
	if err := saveSecretsCache(cache, files, map[string]string{downloads: notes}); err != nil {
		t.Fatal(err)
	}
	// Two files changed since, one before where the last run stopped (in
	// the first place) and one after it (in lmice's settings).
	cloud := filepath.Join(home, "OneDrive - Org")
	server := filepath.Join(cloud, "keys", "server.pem")
	writeFile(t, server, "x\n"+fakePEM+"\n", time.Hour)
	keys := filepath.Join(home, ".config", "linuxmice", "keys.txt")
	writeFile(t, keys, "# created\n"+fakeAge+"\n", time.Hour)
	// Stopped at once, it has said all the cache knows, read the first file
	// to read after where the last run stopped (not the first place's), and
	// stops at the next.
	r := scanSecrets(places, -time.Nanosecond, cache, time.Now())
	if _, resume := loadSecretsCache(cache); !r.Stopped || r.Read != 1 || len(resume) != 1 || resume[cloud] != server {
		t.Fatalf("stopped %v, read %d, at %+v", r.Stopped, r.Read, resume)
	}
	if len(r.Findings) != len(first.Findings)-1 || slices.ContainsFunc(r.Findings, func(f SecretFinding) bool { return f.Path == server }) {
		t.Fatalf("%d findings, first %d", len(r.Findings), len(first.Findings))
	}
	// A stopped run of other places (lmice secrets PATH) keeps its own
	// resume point and leaves the usual places' one.
	sub := filepath.Join(home, "Downloads", "sub")
	writeFile(t, filepath.Join(sub, "a.txt"), "a\n", time.Hour)
	writeFile(t, filepath.Join(sub, "b.txt"), "b\n", time.Hour)
	if p := scanSecrets([]secretsPlace{{sub, sub, false}}, -time.Nanosecond, cache, time.Now()); !p.Stopped || p.Read != 1 {
		t.Fatalf("the PATH run: stopped %v, read %d", p.Stopped, p.Read)
	}
	if _, resume := loadSecretsCache(cache); len(resume) != 2 || resume[cloud] != server || resume[sub] != filepath.Join(sub, "b.txt") {
		t.Fatalf("after the PATH run: %+v", resume)
	}
	// With time it goes round: every place, each file once, and no resume
	// of its own left (the PATH run's stays); server.pem and b.txt are read.
	full := scanSecrets(places, time.Minute, cache, time.Now())
	if _, resume := loadSecretsCache(cache); full.Stopped || full.Read != 2 || len(full.Findings) != secretsFixtureFindings || len(resume) != 1 || resume[sub] == "" {
		t.Fatalf("%d findings, read %d, stopped %v, resume %+v", len(full.Findings), full.Read, full.Stopped, resume)
	}
	for _, p := range full.Places {
		if p.State != "read" && p.State != "missing" && p.State != "inside" {
			t.Errorf("%s: %s", p.Name, p.State)
		}
	}
	// The walk's order: a folder's names sorted, a folder before its files.
	sep := string(filepath.Separator)
	if !walkBefore("a"+sep+"b", "a-c") || walkBefore("a-c", "a"+sep+"b") || !walkBefore("a", "a"+sep+"b") || walkBefore("a", "a") {
		t.Fatal("walkBefore")
	}
}

func TestSecretsRefusesOddInput(t *testing.T) {
	home := secretsHome(t)
	for _, c := range []struct {
		opts cli.Options
		want string
	}{
		{cli.Options{Rest: []string{"--time", "0s"}}, "1s to 1h"},
		{cli.Options{Rest: []string{"--time=2h"}}, "1s to 1h"},
		{cli.Options{Rest: []string{"--time"}}, "needs a duration"},
		{cli.Options{Rest: []string{"--bogus"}}, "does not take --bogus"},
		{cli.Options{Rest: []string{filepath.Join(home, "nowhere")}}, "no such file"},
		{cli.Options{Devices: []string{"other"}}, "machine it runs on"},
		{cli.Options{Rest: []string{"forget"}}, "FILE:LINE"},
		{cli.Options{Rest: []string{"forget", "nofile"}}, "FILE:LINE"},
		{cli.Options{Rest: []string{"forget", filepath.Join(home, "x.txt") + ":1"}}, "not a coding agent's transcript"},
		{cli.Options{Rest: []string{"forget", filepath.Join(home, ".claude", "projects", "p", "s.jsonl") + ":zero"}}, "line number"},
	} {
		err := runSecrets(c.opts, &bytes.Buffer{})
		var u cli.UsageError
		if err == nil || !errors.As(err, &u) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.opts.Rest, err, c.want)
		}
	}
}

func TestSecretsForgetRewritesTheOneLine(t *testing.T) {
	home := secretsHome(t)
	path := filepath.Join(home, ".claude", "projects", "p", "s.jsonl")
	// Line 6 holds the value where it is no word of its own (inside a
	// longer word) and in the session's ids: replaced there, it would break
	// the chain while the line stays valid JSON.
	text := claudeTranscript(t) + transcriptJSONLine(t, map[string]any{"type": "assistant", "uuid": "u-" + fakeTyped, "parentUuid": fakeTyped,
		"message": map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "text", "text": "abc" + fakeTyped + "def"}}}})
	writeFile(t, path, text, time.Hour)
	// The copy an earlier forget kept holds the secret too; the scan names it.
	old := path + ".bak-2026-12-01"
	writeFile(t, old, text, time.Hour)
	// A .bak- file no forget wrote is someone else's: kept, and said.
	mine := path + ".bak-mine"
	writeFile(t, mine, "{}\n", time.Hour)
	now := time.Now()
	r := scanSecrets(transcriptFolders(home), time.Minute, secretsCachePath(home), time.Now())
	if !slices.ContainsFunc(r.Findings, func(f SecretFinding) bool { return f.Path == old && strings.Contains(f.Fix, "delete it") }) {
		t.Fatalf("the old copy not named: %+v", r.Findings)
	}
	// A plan changes nothing.
	if err := secretsForget(cli.Options{DryRun: true}, path+":2", now, &bytes.Buffer{}); err != cli.ErrPlanned {
		t.Fatalf("plan: %v", err)
	}
	if raw, _ := os.ReadFile(path); string(raw) != text {
		t.Fatal("a plan changed the file")
	}
	// Refused: a line with nothing, a line past the end.
	if err := secretsForget(cli.Options{Yes: true}, path+":1", now, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "nothing there") {
		t.Fatalf("line 1: %v", err)
	}
	if err := secretsForget(cli.Options{Yes: true}, path+":99", now, &bytes.Buffer{}); err == nil {
		t.Fatal("line 99")
	}
	var out bytes.Buffer
	if err := secretsForget(cli.Options{Yes: true}, path+":2", now, &out); err != nil {
		t.Fatal(err)
	}
	noFakeLeft(t, out.String())
	raw, _ := os.ReadFile(path)
	before, after := strings.SplitAfter(text, "\n"), strings.SplitAfter(string(raw), "\n")
	if len(before) != len(after) {
		t.Fatalf("lines: %d, %d", len(before), len(after))
	}
	if !strings.Contains(out.String(), "in 2 line(s)") || !strings.Contains(out.String(), "no copy of the file before") || !strings.Contains(out.String(), old) {
		t.Errorf("%s", out.String())
	}
	for i := range before {
		// Line 2, and line 4 where the agent repeated it.
		if i == 1 || i == 3 {
			if strings.Contains(after[i], fakeTyped) || !strings.Contains(after[i], "[removed]") || !json.Valid([]byte(strings.TrimSpace(after[i]))) {
				t.Errorf("line %d: %s", i+1, after[i])
			}
			continue
		}
		if before[i] != after[i] {
			t.Errorf("line %d changed", i+1)
		}
	}
	// No copy kept, the old one removed, no temporary file left: the
	// folder holds the transcript and the .bak- file forget did not write.
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 2 {
		t.Fatalf("beside the transcript: %v", entries)
	}
	if _, err := os.Stat(mine); err != nil || !strings.Contains(out.String(), "Kept, as no forget wrote them") || !strings.Contains(out.String(), mine) {
		t.Fatalf("the other .bak- file: %v\n%s", err, out.String())
	}
	if !forgetCopyOf("s.jsonl", "s.jsonl.bak-2026-12-01-101500") || forgetCopyOf("s.jsonl", "s.jsonl.bak-2026-12-01.old") || forgetCopyOf("s.jsonl", "s.jsonl.bak-x.jsonl.bak-2026-12-01") {
		t.Fatal("forgetCopyOf")
	}
	// The scan no more names the line.
	r = scanSecrets(transcriptFolders(home), time.Minute, secretsCachePath(home), time.Now())
	if slices.ContainsFunc(r.Findings, func(f SecretFinding) bool { return f.Path == path && f.Line == 2 }) {
		t.Fatalf("line still found: %+v", r.Findings)
	}
	// A transcript written a moment ago may be a session still open.
	writeFile(t, path, text, time.Second)
	if err := secretsForget(cli.Options{Yes: true}, path+":2", time.Now(), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "may still be open") {
		t.Fatalf("recent: %v", err)
	}
	// An old copy itself is not rewritten.
	if err := secretsForget(cli.Options{Yes: true}, old+":2", now, &bytes.Buffer{}); err == nil {
		t.Fatal("the copy was taken for a transcript")
	}
}

func TestForgetValueLeavesIDsAndLongerWords(t *testing.T) {
	enc := []byte("Ab9!xy")
	for _, c := range []struct {
		line, want string
		word       bool
	}{
		{`{"text":"Ab9!xy"}`, `{"text":"[removed]"}`, true},
		{`{"text":"use Ab9!xy, then"}`, `{"text":"use [removed], then"}`, true},
		{`{"text":"zAb9!xy"}`, `{"text":"zAb9!xy"}`, true},
		{`{"text":"Ab9!xyz"}`, `{"text":"Ab9!xyz"}`, true},
		{`{"text":"zAb9!xyz"}`, `{"text":"z[removed]z"}`, false},
		{`{"uuid":"Ab9!xy","parentUuid":"x-Ab9!xy","sessionId":"Ab9!xy","text":"Ab9!xy"}`, `{"uuid":"Ab9!xy","parentUuid":"x-Ab9!xy","sessionId":"Ab9!xy","text":"[removed]"}`, false},
	} {
		if got, _ := forgetValue([]byte(c.line), enc, c.word); string(got) != c.want {
			t.Errorf("%s (word %v): %s", c.line, c.word, got)
		}
	}
}

func TestSecretsPublicExamplesAreNoFinding(t *testing.T) {
	dir := t.TempDir()
	// The published values, whole, are none; one character changed, or the
	// value with more after it, is a key again: compared whole, never by
	// prefix.
	other := strings.Replace(wgManExample(), "y", "z", 1)
	for _, c := range []struct {
		text string
		want int
	}{
		{"PrivateKey = " + wgManExample() + "\n", 0},
		{"key: " + supabaseLocalSecret() + "\n", 0},
		{"PrivateKey = " + other + "\n", 1},
		{"key: " + supabaseLocalSecret() + "x\n", 1},
	} {
		path := filepath.Join(dir, "x.txt")
		writeFile(t, path, c.text, time.Hour)
		if hits, _ := readSecretFile(path); len(hits) != c.want {
			t.Errorf("%.20s...: %d hit(s), want %d", c.text, len(hits), c.want)
		}
	}
	// Typed in a chat, the same.
	if got := typedSecrets("the stack's key " + supabaseLocalSecret()); len(got) != 0 {
		t.Errorf("typed: %+v", got)
	}
}

func TestSecretsInfoAloneExitsZero(t *testing.T) {
	home := secretsHome(t)
	site := filepath.Join(home, "Documents", "site")
	writeFile(t, filepath.Join(site, "contact.js"), `var maps = "`+fakeGoogleKey()+`";`+"\n", time.Hour)
	var out bytes.Buffer
	if err := runSecrets(cli.Options{Rest: []string{site}}, &out); err != nil || !strings.Contains(out.String(), "\n-  looks like a Google API key") {
		t.Fatalf("%v\n%s", err, out.String())
	}
	noFakeLeft(t, out.String())
}

// A Google API key (a Gemini key is one) is warn anywhere but a saved web
// page; in a transcript it is a key someone typed, taken out by forget.
func TestSecretsGoogleKeyIsWarnButOnAWebPage(t *testing.T) {
	home := secretsHome(t)
	notes := filepath.Join(home, "Documents", "gemini.txt")
	page := filepath.Join(home, "Documents", "site", "assets", "app.js")
	chat := filepath.Join(home, ".claude", "projects", "p", "g.jsonl")
	writeFile(t, notes, "GEMINI_API_KEY "+fakeGoogleKey()+"\n", time.Hour)
	writeFile(t, page, `const k="`+fakeGoogleKey()+`";`+"\n", time.Hour)
	writeFile(t, chat, transcriptJSONLine(t, map[string]any{"type": "user", "message": map[string]any{"role": "user", "content": "use " + fakeGoogleKey() + " for gemini"}}), time.Hour)
	places := append([]secretsPlace{{"Documents", filepath.Join(home, "Documents"), false}}, transcriptFolders(home)...)
	r := scanSecrets(places, time.Minute, secretsCachePath(home), time.Now())
	got := map[string]SecretFinding{}
	for _, f := range r.Findings {
		got[f.Path] = f
	}
	if f := got[notes]; f.Kind != kindGoogleKey || f.Severity != "warn" || strings.Contains(f.Fix, "Google Cloud console") {
		t.Errorf("a note: %+v", f)
	}
	if f := got[page]; f.Kind != kindGoogleKey || f.Severity != "info" || !strings.Contains(f.Fix, "restrict it to its site and APIs in the Google Cloud console") {
		t.Errorf("a web page: %+v", f)
	}
	if f := got[chat]; f.Kind != kindGoogleKey || f.Severity != "warn" || !strings.Contains(f.Fix, "lmice secrets forget "+chat+":1 -y") {
		t.Errorf("a transcript: %+v", f)
	}
	if len(r.Findings) != 3 {
		t.Errorf("%d findings: %+v", len(r.Findings), r.Findings)
	}
}

// Outlook's own data file is info where it lies on the disk alone, and
// warn in a cloud folder, which uploads it.
func TestSecretsOutlookDataFileInACloudFolderIsWarn(t *testing.T) {
	home := secretsHome(t)
	local := filepath.Join(home, "Documents", "Outlook Files", "me.ost")
	cloud := filepath.Join(home, "OneDrive - Org", "Outlook", "me.ost")
	writeFile(t, local, "\x00\x01", time.Hour)
	writeFile(t, cloud, "\x00\x01", time.Hour)
	r := scanSecrets([]secretsPlace{{"OneDrive - Org", filepath.Join(home, "OneDrive - Org"), true}, {"Documents", filepath.Join(home, "Documents"), false}}, time.Minute, secretsCachePath(home), time.Now())
	got := map[string]SecretFinding{}
	for _, f := range r.Findings {
		got[f.Path] = f
	}
	if f := got[local]; f.Severity != "info" {
		t.Errorf("on the disk: %+v", f)
	}
	if f := got[cloud]; f.Severity != "warn" || !f.Cloud || !strings.Contains(f.Fix, "out of the synced folder") {
		t.Errorf("in the cloud: %+v", f)
	}
}

// The prompt histories keep every prompt typed: read for it, and forget
// takes a secret out of one as out of a transcript.
func TestSecretsReadsAndForgetsThePromptHistories(t *testing.T) {
	home := secretsHome(t)
	claude := filepath.Join(home, ".claude", "history.jsonl")
	codex := filepath.Join(home, ".codex", "history.jsonl")
	writeFile(t, claude, transcriptJSONLine(t, map[string]any{"display": "look at the build", "pastedContents": map[string]any{}, "timestamp": 1764583200000, "project": "/work"})+
		transcriptJSONLine(t, map[string]any{"display": fakeTyped, "pastedContents": map[string]any{}, "timestamp": 1764583200000, "project": "/work/" + fakeTyped})+
		transcriptJSONLine(t, map[string]any{"display": "[Pasted text #1 +1 lines]", "pastedContents": map[string]any{"1": map[string]any{"id": 1, "type": "text", "content": "token " + fakeGitHubToken()}}, "timestamp": 1764583200000, "project": "/work"}), time.Hour)
	writeFile(t, codex, transcriptJSONLine(t, map[string]any{"session_id": "s-1", "ts": 1764583200, "text": fakeTypedLed}), time.Hour)
	r := scanSecrets(transcriptFolders(home), time.Minute, secretsCachePath(home), time.Now())
	var found []string
	for _, f := range r.Findings {
		found = append(found, filepath.Base(filepath.Dir(f.Path))+"|"+strconv.Itoa(f.Line)+"|"+f.Kind+"|"+f.Modified)
	}
	slices.Sort(found)
	want := []string{
		".claude|2|password typed in a chat|2025-12-01T10:00:00Z",
		".claude|3|GitHub token|2025-12-01T10:00:00Z",
		".codex|1|password typed in a chat|2025-12-01T10:00:00Z",
	}
	if !slices.Equal(found, want) {
		t.Fatalf("%v", found)
	}
	// forget: the prompt, not the project's path on the same line.
	if err := secretsForget(cli.Options{Yes: true}, claude+":2", time.Now(), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(claude)
	lines := strings.SplitAfter(string(raw), "\n")
	if !strings.Contains(lines[1], `"display":"[removed]"`) || !strings.Contains(lines[1], `"project":"/work/`+fakeTyped+`"`) {
		t.Errorf("line 2: %s", lines[1])
	}
	if err := secretsForget(cli.Options{Yes: true}, codex+":1", time.Now(), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(codex); strings.Contains(string(raw), fakeTypedNL) || !strings.Contains(string(raw), `"session_id":"s-1"`) {
		t.Errorf("codex: %s", raw)
	}
	// A history.jsonl elsewhere is no agent's.
	if historyFile(filepath.Join(home, "Documents", "history.jsonl")) {
		t.Error("any history.jsonl taken for an agent's")
	}
}

// On the line it names, forget changes what the person typed alone: never
// the line's ids or its cwd.
func TestSecretsForgetLeavesTheLinesIDsAndPaths(t *testing.T) {
	home := secretsHome(t)
	path := filepath.Join(home, ".claude", "projects", "p", "s.jsonl")
	line := transcriptJSONLine(t, map[string]any{"type": "user", "uuid": "u-1", "leafUuid": fakeTyped, "toolUseID": fakeTyped, "cwd": "/home/x/" + fakeTyped,
		"message": map[string]any{"id": fakeTyped, "role": "user", "content": fakeTyped}})
	writeFile(t, path, line, time.Hour)
	if err := secretsForget(cli.Options{Yes: true}, path+":1", time.Now(), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Count(string(raw), fakeTyped) != 4 || !strings.Contains(string(raw), `"content":"[removed]"`) {
		t.Fatalf("%s", raw)
	}
	for _, c := range []struct{ line, want string }{
		{`{"toolUseID":"Ab9!xy","leafUuid":"Ab9!xy","session_id":"Ab9!xy","message":{"id":"Ab9!xy"},"t":"Ab9!xy"}`, `{"toolUseID":"Ab9!xy","leafUuid":"Ab9!xy","session_id":"Ab9!xy","message":{"id":"Ab9!xy"},"t":"[removed]"}`},
	} {
		if got, _ := forgetValue([]byte(c.line), []byte("Ab9!xy"), false); string(got) != c.want {
			t.Errorf("%s", got)
		}
	}
}

// A transcript a session wrote to after forget read it is left as it is;
// so is a read-only one Windows will not replace, with no temporary file
// left beside it either way.
func TestSecretsForgetRefusesAFileChangedSinceItWasRead(t *testing.T) {
	home := secretsHome(t)
	path := filepath.Join(home, ".claude", "projects", "p", "s.jsonl")
	text := claudeTranscript(t)
	writeFile(t, path, text, time.Hour)
	more := text + transcriptJSONLine(t, map[string]any{"type": "user", "message": map[string]any{"role": "user", "content": "and on"}})
	old := forgetBeforeCheck
	t.Cleanup(func() { forgetBeforeCheck = old })
	forgetBeforeCheck = func(p string) { writeFile(t, p, more, time.Hour) }
	if err := secretsForget(cli.Options{Yes: true}, path+":2", time.Now(), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "changed after it was read") {
		t.Fatalf("%v", err)
	}
	if raw, _ := os.ReadFile(path); string(raw) != more {
		t.Fatal("the transcript was changed")
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Fatalf("beside the transcript: %v", entries)
	}
	forgetBeforeCheck = old
	// Read-only: on Windows the rename fails; the copy, read-only too, is
	// removed all the same.
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(path, 0o600) })
	_ = secretsForget(cli.Options{Yes: true}, path+":2", time.Now(), &bytes.Buffer{})
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Fatalf("beside the read-only transcript: %v", entries)
	}
}

func TestLmiceOwnFilesAndWhatOfThemIsSaid(t *testing.T) {
	home := secretsHome(t)
	dir := vault.KeyDir()
	for name, want := range map[string]struct {
		own  bool
		kind string
	}{
		"personal.key":                {true, kindVaultKey},
		vault.Org() + ".key":          {true, ""},
		"work.key.age":                {true, ""},
		"work.key.bak-2026-12-02.age": {true, ""},
		"work.pub":                    {true, ""},
		// The wrong public half vault fix-pub keeps aside: no secret.
		"work.pub.bad-2026-12-02":   {true, ""},
		"work.pub.bad-2026-12-02-1": {true, ""},
		"work.key.wiping":           {false, kindVaultKey},
		"copy-of-work.key.txt":      {false, kindVaultKey},
	} {
		own, kind := lmiceOwnFile(filepath.Join(dir, name))
		if own != want.own || kind != want.kind {
			t.Errorf("%s: own %v %q, want %v %q", name, own, kind, want.own, want.kind)
		}
	}
	for name, kind := range map[string]string{"github-releases-token": kindLmiceToken, "forgejo-token": kindLmiceToken, "release-signing.key": "", "notes.txt": ""} {
		if _, got := lmiceOwnFile(filepath.Join(home, ".config", "linuxmice", name)); got != kind {
			t.Errorf("%s: %q, want %q", name, got, kind)
		}
	}
}

func TestSecretsAttentionItemsOnePerFile(t *testing.T) {
	r := SecretsReport{SchemaVersion: secretsSchema, Device: "pc", Findings: []SecretFinding{
		{Kind: kindKey, Severity: "critical", Path: "/c/key.pem", Place: "OneDrive", Cloud: true, AgeDays: 3, Fix: "f1"},
		{Kind: kindTyped, Severity: "warn", Path: "/t/s.jsonl", Line: 2, Place: "Claude Code transcripts", Fix: "f2"},
		{Kind: "GitHub token", Severity: "warn", Path: "/t/s.jsonl", Line: 5, Place: "Claude Code transcripts", Fix: "f2"},
		{Kind: kindGoogleKey, Severity: "info", Path: "/d/site.json", Line: 1, Place: "Documents", Fix: "f3"},
	}}
	raw, _ := json.Marshal(r)
	items, detail, err := secretsAttentionItems(raw)
	if err != nil || len(items) != 3 || detail != "3 file(s) with what looks like a secret" {
		t.Fatalf("%v %q %+v", err, detail, items)
	}
	// A file with info findings alone is an item for later.
	if items[2].Severity != "info" {
		t.Errorf("%+v", items[2])
	}
	if items[0].Severity != "critical" || items[0].ID != "secrets:pc:/c/key.pem" || !strings.Contains(items[0].Detail, "synced to the cloud") {
		t.Errorf("%+v", items[0])
	}
	if items[1].Severity != "warn" || !strings.Contains(items[1].Detail, "line(s) 2, 5") || !strings.Contains(items[1].Title, "password typed in a chat and a GitHub token") {
		t.Errorf("%+v", items[1])
	}
	if _, _, err := secretsAttentionItems([]byte(`{"schema_version":"other"}`)); err == nil {
		t.Fatal("another answer taken")
	}
}
