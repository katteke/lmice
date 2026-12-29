package gui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeProtectedLmice stands in for lmice with a protected personal vault:
// `vault open` prints a key for the right passphrase (read from stdin),
// `vault reveal` and `vault code` say which opened key came first on their
// stdin, `vault protect` says what it read on stdin, and every call's
// arguments are recorded (never a passphrase there).
func fakeProtectedLmice(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	args := filepath.Join(dir, "args")
	fake := filepath.Join(dir, "lmice")
	script := `#!/bin/sh
printf '%s\n' "$*" >> ` + args + `
case "$*" in
  "vault --format json") printf '{"ready":true,"vaults":["personal","work"],"entries":[],"requests":[],"agents":{},"protected":["personal"]}'; exit 0 ;;
  "vault open personal")
    IFS= read -r pass
    if [ "$pass" = "the-right-passphrase-1234" ]; then echo AGE-SECRET-KEY-1FAKEKEY; exit 0; fi
    echo "error: that is not the passphrase of the personal vault" >&2; exit 1 ;;
  "--yes vault protect personal --format json")
    IFS= read -r pass
    printf '{"protected":true,"detail":"read %s characters"}' "${#pass}"; exit 0 ;;
esac
if [ -n "$LMICE_VAULT_OPENED" ]; then IFS= read -r key; printf 'opened %s with %s\n' "$LMICE_VAULT_OPENED" "$key" >> ` + args + `; fi
printf 'value'
`
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MICEDALE_LMICE", fake)
	t.Setenv("MICEDALE_ACTIONS", "1")
	t.Setenv("MICEDALE_RUNNER", "direct")
	return args
}

// ADR 0107 phase 1: a person opens a protected vault with its passphrase;
// the opened key goes to lmice's stdin for that vault's commands only,
// closes by itself when its time is up or by Close, and no device session
// opens it.
func TestAProtectedVaultOpensForAPersonForAWhile(t *testing.T) {
	linuxOnly(t, "lmice as an sh stand-in")
	argsFile := fakeProtectedLmice(t)
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	devices := deviceSessions(t, server, handler)
	person := personSession(t, server, handler)
	post := func(path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := signinRequest(http.MethodPost, path, body, tailnetBrowser)
		req.Host = "homeserver.example.ts.net:7346"
		req.Header.Set("Origin", "https://homeserver.example.ts.net:7346")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	open := `{"vault":"personal","passphrase":"the-right-passphrase-1234"}`
	for name, cookie := range devices {
		if rec := post("/v1/vault/open", open, cookie); rec.Code != http.StatusForbidden {
			t.Fatalf("%s opened the vault: %d %s", name, rec.Code, rec.Body)
		}
	}
	if rec := post("/v1/vault/open", `{"vault":"personal","passphrase":"a-wrong-passphrase-here"}`, person); rec.Code != http.StatusForbidden || len(server.openVaults().status()) != 0 {
		t.Fatalf("a wrong passphrase: %d %s", rec.Code, rec.Body)
	}
	rec := post("/v1/vault/open", open, person)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"open": true`) {
		t.Fatalf("open: %d %s", rec.Code, rec.Body)
	}
	// The page sees it open, until when.
	get := signinRequest(http.MethodGet, "/v1/vault", "", tailnetBrowser, person)
	list := httptest.NewRecorder()
	handler.ServeHTTP(list, get)
	var listed struct {
		Opened map[string]struct {
			Until int64  `json:"until"`
			By    string `json:"by"`
		} `json:"opened"`
		Protected []string `json:"protected"`
	}
	if json.Unmarshal(list.Body.Bytes(), &listed) != nil || listed.Opened["personal"].Until == 0 || len(listed.Protected) != 1 {
		t.Fatalf("listed: %s", list.Body)
	}
	// Its key goes to personal's commands, never to another vault's.
	post("/v1/vault/reveal", `{"vault":"personal","name":"diary"}`, person)
	post("/v1/vault/reveal", `{"vault":"work","name":"github"}`, person)
	args := readFile(argsFile)
	if strings.Count(args, "opened personal with AGE-SECRET-KEY-1FAKEKEY") != 1 {
		t.Fatalf("the opened key: %s", args)
	}
	if strings.Contains(args, "the-right-passphrase") || strings.Contains(args, "vault open personal AGE") {
		t.Fatalf("the passphrase or the key reached a command line: %s", args)
	}
	// Close wipes it.
	held := server.openVaults().open["personal"].key
	post("/v1/vault/close", `{"vault":"personal"}`, person)
	if strings.Trim(string(held), "\x00") != "" || len(server.openVaults().status()) != 0 {
		t.Fatalf("closing left the key: %q", held)
	}
	post("/v1/vault/reveal", `{"vault":"personal","name":"diary"}`, person)
	if strings.Count(readFile(argsFile), "opened personal") != 1 {
		t.Fatal("a closed vault's key went to lmice")
	}
	// Its time up, it closes by itself.
	vaultOpenFor = 50 * time.Millisecond
	t.Cleanup(func() { vaultOpenFor = 15 * time.Minute })
	post("/v1/vault/open", open, person)
	time.Sleep(150 * time.Millisecond)
	if len(server.openVaults().status()) != 0 || server.openVaults().key("personal") != nil {
		t.Fatal("still open after its time")
	}
	// Protecting: the passphrase on lmice's stdin only.
	rec = post("/v1/vault/protect", `{"vault":"personal","passphrase":"the-right-passphrase-1234"}`, person)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "read 25 characters") {
		t.Fatalf("protect: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(readFile(argsFile), "the-right-passphrase") {
		t.Fatal("the passphrase reached a command line")
	}
}

func TestIsAgeSecretKeyAcceptsClassicAndPostQuantumKeys(t *testing.T) {
	for _, valid := range []string{
		"AGE-SECRET-KEY-1FAKECLASSICKEY",
		"AGE-SECRET-KEY-PQ-1FAKEPOSTQUANTUMKEY",
	} {
		if !isAgeSecretKey([]byte(valid)) {
			t.Errorf("isAgeSecretKey(%q) = false, want true", valid)
		}
	}
	for _, bad := range []string{
		"",
		"AGE-SECRET-KEY-1WITH SPACE",
		"AGE-SECRET-KEY-PQ-1WITH\nNEWLINE",
		"AGE-SECRET-KEY-PQ-1WITH\tTAB",
		"age1publickey",
		"AGE-SECRET-KEY-2UNKNOWN",
	} {
		if isAgeSecretKey([]byte(bad)) {
			t.Errorf("isAgeSecretKey(%q) = true, want false", bad)
		}
	}
}

func TestProtectedVaultOpensWithPostQuantumKey(t *testing.T) {
	linuxOnly(t, "lmice as an sh stand-in")
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	fake := filepath.Join(dir, "lmice")
	script := `#!/bin/sh
printf '%s\n' "$*" >> ` + argsFile + `
case "$*" in
  "vault open personal")
    IFS= read -r pass
    if [ "$pass" = "pq-passphrase-1234" ]; then echo AGE-SECRET-KEY-PQ-1FAKEPQKEY; exit 0; fi
    echo "error: wrong passphrase" >&2; exit 1 ;;
esac
if [ -n "$LMICE_VAULT_OPENED" ]; then IFS= read -r key; printf 'opened %s with %s\n' "$LMICE_VAULT_OPENED" "$key" >> ` + argsFile + `; fi
printf 'ok'
`
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MICEDALE_LMICE", fake)
	t.Setenv("MICEDALE_ACTIONS", "1")
	t.Setenv("MICEDALE_RUNNER", "direct")
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	person := personSession(t, server, handler)
	req := signinRequest(http.MethodPost, "/v1/vault/open", `{"vault":"personal","passphrase":"pq-passphrase-1234"}`, tailnetBrowser, person)
	req.Host = "homeserver.example.ts.net:7346"
	req.Header.Set("Origin", "https://homeserver.example.ts.net:7346")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"open": true`) {
		t.Fatalf("PQ vault open failed: %d %s", rec.Code, rec.Body)
	}
	reveal := signinRequest(http.MethodPost, "/v1/vault/reveal", `{"vault":"personal","name":"entry"}`, tailnetBrowser, person)
	reveal.Host = "homeserver.example.ts.net:7346"
	reveal.Header.Set("Origin", "https://homeserver.example.ts.net:7346")
	handler.ServeHTTP(httptest.NewRecorder(), reveal)
	if got := readFile(argsFile); !strings.Contains(got, "opened personal with AGE-SECRET-KEY-PQ-1FAKEPQKEY") {
		t.Fatalf("PQ key was not handed to lmice stdin: %s", got)
	}
}
