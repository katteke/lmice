package gui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeVaultLmice answers `vault --format json` with two logins and a note,
// `vault reveal SPEC` with the spec itself, and records every call, with
// who asked for a value (LMICE_ASKED_BY) on the line after a reveal or code.
func fakeVaultLmice(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	args := filepath.Join(dir, "args")
	fake := filepath.Join(dir, "lmice")
	script := `#!/bin/sh
printf '%s\n' "$*" >> ` + args + `
if [ "$1" = vault ] && { [ "$2" = reveal ] || [ "$2" = code ]; }; then printf 'asked by: %s\n' "$LMICE_ASKED_BY" >> ` + args + `; fi
if [ "$1" = vault ] && [ "$2" = reveal ]; then printf 'value-of-%s\n' "$3"; exit 0; fi
if [ "$1" = vault ] && [ "$2" = --format ]; then
  printf '{"vaults":["personal","work","shared"],"entries":[{"vault":"personal","name":"github","kind":"login","user":"alex","domains":["github.com"],"has_totp":true},{"vault":"work","name":"intranet","kind":"login","user":"r","domains":["intra.example.nl"]},{"vault":"personal","name":"diary","kind":"note","domains":["github.com"]}]}'
  exit 0
fi
cat >/dev/null
printf '{"ok":true}'
`
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MICEDALE_LMICE", fake)
	t.Setenv("MICEDALE_ACTIONS", "1")
	t.Setenv("MICEDALE_RUNNER", "direct")
	return args
}

func extensionRequest(method, path, body, token string) *http.Request {
	req := signinRequest(method, path, body, tailnetBrowser)
	req.Header.Set("Origin", "chrome-extension://abcdefghijklmnop")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req
}

// pairExtension runs the whole pairing: the extension asks, a person
// signed in with the password and the authenticator app allows the code on
// the Sign-in page (a local request no longer can: person_test.go), the
// extension collects its token.
func pairExtension(t *testing.T, server *Server, handler http.Handler) string {
	t.Helper()
	code, collect := startPairing(t, handler)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, extensionRequest(http.MethodGet, collect, "", ""))
	if !strings.Contains(rec.Body.String(), `"pending"`) {
		t.Fatalf("before approval: %s", rec.Body)
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, pageApprove(code, personSession(t, server, handler)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "LinuxMice Passwords in Brave on Linux") {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, extensionRequest(http.MethodGet, collect, "", ""))
	var got struct{ Status, Token string }
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if got.Status != "approved" || got.Token == "" {
		t.Fatalf("collect: %s", rec.Body)
	}
	return got.Token
}

func TestPasswordsExtensionPairsWithTheSigninCode(t *testing.T) {
	fakeVaultLmice(t)
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	token := pairExtension(t, server, handler)

	// It is listed with the signed-in browsers, so the person can end it.
	found := false
	for _, b := range server.sessions.list(httptest.NewRequest(http.MethodGet, "/", nil)) {
		if b.How == extensionHow && b.Browser == "LinuxMice Passwords in Brave on Linux" {
			found = true
		}
	}
	if !found {
		t.Fatal("the extension's session is not on the Sign-in page")
	}

	// Its token is not a browser session: as a cookie it opens nothing.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodGet, "/v1/linuxmice/health", "", tailnetBrowser, &http.Cookie{Name: sessionCookie, Value: token}))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("extension token as a cookie: %d", rec.Code)
	}
}

func TestPasswordsNeedTheExtensionsBearerToken(t *testing.T) {
	fakeVaultLmice(t)
	t.Setenv("MICEDALE_TOKEN", "shared-device-token")
	server := linuxmiceTestServer(t)
	handler := server.Handler()

	browser, err := server.sessions.issue(deviceSubject, "approved from a device", "Firefox/140 Linux")
	if err != nil {
		t.Fatal(err)
	}
	for name, req := range map[string]*http.Request{
		"no token":        extensionRequest(http.MethodGet, "/v1/passwords/logins?site=github.com", "", ""),
		"device token":    extensionRequest(http.MethodGet, "/v1/passwords/logins?site=github.com", "", "shared-device-token"),
		"browser cookie":  signinRequest(http.MethodGet, "/v1/passwords/logins?site=github.com", "", tailnetBrowser, &http.Cookie{Name: sessionCookie, Value: browser}),
		"browser session": extensionRequest(http.MethodGet, "/v1/passwords/logins?site=github.com", "", browser),
		"local request":   signinRequest(http.MethodPost, "/v1/passwords/reveal", `{"vault":"personal","name":"github"}`, "127.0.0.1:4000"),
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
}

func TestPasswordsListRevealSaveAndSignOut(t *testing.T) {
	linuxOnly(t, "lmice as an sh stand-in")
	argsFile := fakeVaultLmice(t)
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	token := pairExtension(t, server, handler)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, extensionRequest(http.MethodGet, "/v1/passwords/logins?site=www.github.com", "", token))
	var list struct {
		Logins []passwordLogin `json:"logins"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list.Logins) != 1 || list.Logins[0].Name != "github" || !list.Logins[0].HasTOTP {
		t.Fatalf("site logins (notes left out): %s", rec.Body)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, extensionRequest(http.MethodGet, "/v1/passwords/logins?all=1", "", token))
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list.Logins) != 2 {
		t.Fatalf("all logins: %s", rec.Body)
	}
	// Every vault, one without a login too: the extension saves into each.
	var vaults struct {
		Vaults []string `json:"vaults"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &vaults)
	if strings.Join(vaults.Vaults, ",") != "personal,work,shared" {
		t.Fatalf("vaults: %s", rec.Body)
	}

	for field, want := range map[string]string{"": "personal/github", "user": "personal/github:user", "code": "personal/github:code", "totp": "personal/github:code"} {
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, extensionRequest(http.MethodPost, "/v1/passwords/reveal", `{"vault":"personal","name":"github","field":"`+field+`","site":"WWW.GitHub.com"}`, token))
		if rec.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rec.Body.String(), `"value-of-`+want+`"`) {
			t.Fatalf("reveal %q: %s", field, rec.Body)
		}
	}
	// lmice records each reveal with who asked (finding 5): the person who
	// allowed this extension, and the extension; and it checks the site
	// (a review found the server checked none).
	args, _ := os.ReadFile(argsFile)
	if strings.Count(string(args), "asked by: alex with LinuxMice Passwords in Brave on Linux\n") != 4 {
		t.Fatalf("who asked: %s", args)
	}
	if strings.Count(string(args), "vault reveal personal/github --site www.github.com\n") != 1 || strings.Count(string(args), " --site www.github.com\n") != 4 {
		t.Fatalf("the site lmice checks: %s", args)
	}
	// No site, or not a site: nothing is asked of lmice.
	for _, body := range []string{`{"vault":"personal","name":"github"}`, `{"vault":"personal","name":"github","site":"--all"}`, `{"vault":"personal","name":"github","site":"github.com x"}`} {
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, extensionRequest(http.MethodPost, "/v1/passwords/reveal", body, token))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("reveal %s: %d %s", body, rec.Code, rec.Body)
		}
	}
	if after, _ := os.ReadFile(argsFile); strings.Count(string(after), "vault reveal") != 4 {
		t.Fatalf("a reveal without a site reached lmice: %s", after)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, extensionRequest(http.MethodPost, "/v1/passwords/reveal", `{"vault":"personal","name":"github","field":"note","site":"github.com"}`, token))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("reveal note: %d", rec.Code)
	}

	// Saving never replaces an existing login.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, extensionRequest(http.MethodPost, "/v1/passwords/save", `{"vault":"personal","name":"github","user":"x","domains":["github.com"],"password":"p"}`, token))
	if rec.Code != http.StatusConflict {
		t.Fatalf("save over existing: %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, extensionRequest(http.MethodPost, "/v1/passwords/save", `{"vault":"work","name":"forgejo","user":"alex","domains":["forge.example.nl"],"password":"hunter2-secret"}`, token))
	if rec.Code != http.StatusOK {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	args, _ = os.ReadFile(argsFile)
	if !strings.Contains(string(args), "--yes vault add work/forgejo --stdin json --user alex --domain forge.example.nl") {
		t.Fatalf("save arguments: %s", args)
	}
	if strings.Contains(string(args), "hunter2") {
		t.Fatal("the password reached the command line")
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, extensionRequest(http.MethodGet, "/v1/passwords/generate?length=30", "", token))
	var generated struct{ Value string }
	_ = json.Unmarshal(rec.Body.Bytes(), &generated)
	if len(generated.Value) != 30 {
		t.Fatalf("generate: %s", rec.Body)
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, extensionRequest(http.MethodPost, "/v1/passwords/signout", `{}`, token))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, extensionRequest(http.MethodGet, "/v1/passwords/logins?all=1", "", token))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("after sign-out: %d", rec.Code)
	}
}

// A login is for its own sites, www. aside; a subdomain only when listed
// (finding 8: any subdomain matched, user-content hosts included).
func TestSiteMatchesTheSiteItself(t *testing.T) {
	for host, want := range map[string]bool{
		"github.com": true, "www.github.com": true, "GitHub.com.": true, "gist.github.com": false,
		"evilgithub.com": false, "github.com.evil.nl": false, "": false,
	} {
		if siteMatches(host, []string{"github.com"}) != want {
			t.Fatalf("%q", host)
		}
	}
	if !siteMatches("gist.github.com", []string{"github.com", "gist.github.com"}) {
		t.Fatal("a listed subdomain")
	}
}

func TestGeneratedPasswordsMixEveryKind(t *testing.T) {
	for _, length := range []int{0, 4, 16, 500} {
		value, err := generatePassword(length)
		if err != nil {
			t.Fatal(err)
		}
		want := map[int]int{0: 24, 4: 12, 16: 16, 500: 128}[length]
		if len(value) != want || strings.ContainsAny(value, "0O1lI") {
			t.Fatalf("%d: %q", length, value)
		}
	}
}

// A click on a row would allow a look-alike row another program or
// machine started with the same browser name, for a pairing as for a
// browser's sign-in. No row shows its code; the person types the one
// their browser or extension shows.
func TestAnExtensionsCodeIsTypedNotTakenFromItsRow(t *testing.T) {
	fakeVaultLmice(t)
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	code, collect := startPairing(t, handler)
	browserWait, _, _ := server.sessions.newWait("Firefox/140 Linux", "this machine")
	person := personSession(t, server, handler)

	req := signinRequest(http.MethodGet, "/v1/session", "", tailnetBrowser, person)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var listed struct {
		Waiting []waitingBrowser `json:"waiting"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &listed) != nil || len(listed.Waiting) != 2 {
		t.Fatalf("waiting: %s", rec.Body)
	}
	for _, wait := range listed.Waiting {
		if wait.Code != "" {
			t.Fatalf("a row shows its code: %+v", wait)
		}
	}
	if strings.Contains(rec.Body.String(), code) || strings.Contains(rec.Body.String(), browserWait.Code) {
		t.Fatalf("a code is on the Sign-in page: %s", rec.Body)
	}
	// The typed code allows it.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, pageApprove(strings.ToLower(code), person))
	if rec.Code != http.StatusOK {
		t.Fatalf("typed code: %d %s", rec.Code, rec.Body)
	}
	if status, token := collectPairing(t, handler, collect); status != "approved" || token == "" {
		t.Fatalf("collect: %s", status)
	}
}
