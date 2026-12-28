package gui

// The Sign-in panel's changes: a new password goes to lmice on standard
// input only, for a signed-in browser on this GUI's own page; how long a
// sign-in is remembered; and the single sign-on switch as a job.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeIdentityLmice is an lmice that writes its arguments and its standard
// input to two files and answers like lmice identity. `lmice identity
// --format json` (read, not recorded) says the user's authenticator app is what
// the file next to them says, off at first.
func fakeIdentityLmice(t *testing.T) (argsFile, stdinFile string) {
	t.Helper()
	dir := t.TempDir()
	argsFile, stdinFile = filepath.Join(dir, "args"), filepath.Join(dir, "stdin")
	state := filepath.Join(dir, "authenticator")
	fake := filepath.Join(dir, "lmice")
	script := "#!/bin/sh\nif [ \"$*\" = 'identity --format json' ]; then on=$(cat " + state + ") || exit 1; printf '{\"users\":[{\"username\":\"alex\",\"authenticator\":\"%s\"}]}' \"$on\"; exit 0; fi\n" +
		"printf '%s\\n' \"$@\" >> " + argsFile + "\ncat > " + stdinFile + "\nprintf 'alex has a new password; 1 sign-in(s) at the sign-in service ended, apps keep their own\\n'\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state, []byte("off"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MICEDALE_LMICE", fake)
	t.Setenv("MICEDALE_ACTIONS", "1")
	t.Setenv("MICEDALE_RUNNER", "direct")
	return argsFile, stdinFile
}

// browserSession signs a tailnet browser in with a one-time link and
// returns its session cookie.
func browserSession(t *testing.T, handler http.Handler) *http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodPost, "/v1/session/link", "{}", "127.0.0.1:4000"))
	var link struct {
		URL string `json:"url"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &link)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodGet, link.URL[strings.Index(link.URL, "/auth/link/"):], "", tailnetBrowser))
	session := cookieNamed(rec, sessionCookie)
	if session == nil {
		t.Fatal("no session")
	}
	return session
}

func pageRequest(body string, cookie *http.Cookie) *http.Request {
	req := signinRequest(http.MethodPost, "/v1/linuxmice/identity/password", body, tailnetBrowser)
	req.Host = "homeserver.example.ts.net:7346"
	req.Header.Set("Origin", "https://homeserver.example.ts.net:7346")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	return req
}

const newPassword = "a long new pass phrase with spaces"

func TestANewPasswordGoesToLmiceOnStandardInputOnly(t *testing.T) {
	linuxOnly(t, "lmice as an sh stand-in")
	argsFile, stdinFile := fakeIdentityLmice(t)
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	session := personSession(t, server, handler)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, pageRequest(`{"email":"alex","password":"`+newPassword+`"}`, session))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "new password") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("the answer may be cached")
	}
	args, _ := os.ReadFile(argsFile)
	if strings.Contains(string(args), "pass phrase") {
		t.Error("the password is on the command line")
	}
	if strings.Join(strings.Fields(string(args)), " ") != "--yes identity password --user alex" {
		t.Errorf("command: %q", args)
	}
	stdin, _ := os.ReadFile(stdinFile)
	if string(stdin) != newPassword+"\n" {
		t.Error("the password did not arrive on standard input as one line")
	}
	if strings.Contains(rec.Body.String(), "pass phrase") {
		t.Error("the answer repeats the password")
	}
	for _, job := range server.linuxmice.listJobs() {
		if strings.Contains(job.Command, "password") {
			t.Error("a password change was kept as a job")
		}
	}
}

func TestOnlyASignedInPageMaySetAPassword(t *testing.T) {
	argsFile, _ := fakeIdentityLmice(t)
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	session := browserSession(t, handler)
	body := `{"email":"alex","password":"` + newPassword + `"}`

	cases := map[string]*http.Request{
		"no session":                           pageRequest(body, nil),
		"the device's token":                   pageRequest(body, nil),
		"another site":                         pageRequest(body, session),
		"no Origin (a script with the cookie)": pageRequest(body, session),
		"form encoded":                         pageRequest(body, session),
	}
	cases["the device's token"].Header.Set("Authorization", "Bearer "+server.cfg.Token)
	cases["another site"].Header.Set("Origin", "https://evil.example")
	cases["no Origin (a script with the cookie)"].Header.Del("Origin")
	cases["form encoded"].Header.Set("Content-Type", "application/x-www-form-urlencoded")
	local := signinRequest(http.MethodPost, "/v1/linuxmice/identity/password", body, "127.0.0.1:4000")
	cases["a direct loopback request"] = local
	for name, req := range cases {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code < 400 {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	if args, _ := os.ReadFile(argsFile); len(args) > 0 {
		t.Errorf("lmice ran: %q", args)
	}
}

func TestAPasswordIsOneLineOf14To4096Bytes(t *testing.T) {
	argsFile, _ := fakeIdentityLmice(t)
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	session := personSession(t, server, handler)
	for _, bad := range []string{"short", "", "two\\nlines here, long enough", strings.Repeat("a", 4097)} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, pageRequest(`{"email":"alex","password":"`+bad+`"}`, session))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%q: %d", bad, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "lines here") {
			t.Error("the refusal repeats the password")
		}
	}
	if args, _ := os.ReadFile(argsFile); len(args) > 0 {
		t.Errorf("lmice ran: %q", args)
	}
	if identityPassword(strings.Repeat("a", 4096)) != nil || identityPassword(strings.Repeat("a", 14)) != nil {
		t.Error("14 and 4096 bytes are allowed")
	}
}

func TestTheRememberedLengthIsASettingOf0To720Hours(t *testing.T) {
	linuxOnly(t, "lmice as an sh stand-in")
	argsFile, _ := fakeIdentityLmice(t)
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	session := browserSession(t, handler)
	post := func(body string) int {
		req := pageRequest(body, session)
		req.URL.Path = "/v1/linuxmice/identity/remember"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := post(`{"hours":720}`); code != http.StatusOK {
		t.Fatal(code)
	}
	if args, _ := os.ReadFile(argsFile); strings.Join(strings.Fields(string(args)), " ") != "--yes identity remember --hours 720" {
		t.Errorf("command: %q", args)
	}
	for _, bad := range []string{`{"hours":721}`, `{"hours":-1}`, `{}`} {
		if code := post(bad); code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, code)
		}
	}
}

func TestTheSwitchIsAJobWithTheAppAsItsOnlyWord(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "sso-switch", ID: "motehold"})
	if err != nil || !changes || strings.Join(args, " ") != "--yes --format json sso switch motehold" {
		t.Fatal(args, changes, err)
	}
	args, _, _ = linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "sso-rollback", ID: "ytdlp-web"})
	if strings.Join(args, " ") != "--yes --format json sso rollback ytdlp-web" {
		t.Fatal(args)
	}
	for _, bad := range []string{"", "--source=/tmp", "Motehold", "a b", "../x"} {
		if _, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "sso-switch", ID: bad}); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}

// Finding 3's way around: a device session (the device token, lmice
// signin) set the password and its own authenticator app, then signed in
// as a person. Once the authenticator app is on, only a person changes
// them; before, a signed-in browser sets them up (the Sign-in page's
// reminders).
func TestOnceTheAuthenticatorIsOnOnlyAPersonChangesTheSignIn(t *testing.T) {
	linuxOnly(t, "lmice as an sh stand-in")
	argsFile, _ := fakeIdentityLmice(t)
	state := filepath.Join(filepath.Dir(argsFile), "authenticator")
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	device := browserSession(t, handler)
	post := func(action, body string, cookie *http.Cookie) int {
		req := pageRequest(body, cookie)
		req.URL.Path = "/v1/linuxmice/identity/" + action
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	password := `{"email":"alex","password":"` + newPassword + `"}`
	if err := os.WriteFile(state, []byte("on"), 0o600); err != nil {
		t.Fatal(err)
	}
	for action, body := range map[string]string{
		"password": password, "authenticator-off": `{"email":"alex"}`, "authenticator-on": `{"email":"alex"}`,
		"authenticator-confirm": `{"email":"alex","code":"123456"}`, "recovery-codes": `{"email":"alex"}`,
	} {
		if code := post(action, body, device); code != http.StatusForbidden {
			t.Errorf("%s by a device session: %d", action, code)
		}
	}
	if args, _ := os.ReadFile(argsFile); len(args) > 0 {
		t.Fatalf("lmice changed the sign-in: %q", args)
	}
	// What is no factor stays a signed-in browser's.
	if code := post("remember", `{"hours":8}`, device); code != http.StatusOK {
		t.Errorf("remember: %d", code)
	}
	// Before the app is on too (else whoever holds a
	// device session sets both and becomes the person): a terminal sets
	// them up.
	if err := os.WriteFile(state, []byte("off"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"password", "authenticator-on"} {
		body := password
		if action != "password" {
			body = `{"email":"alex"}`
		}
		if code := post(action, body, device); code != http.StatusForbidden {
			t.Errorf("%s by a device session before the app is on: %d", action, code)
		}
	}
	if args, _ := os.ReadFile(argsFile); strings.Contains(string(args), "password") || strings.Contains(string(args), "authenticator") {
		t.Fatalf("lmice changed the sign-in: %q", args)
	}
	if code := post("password", password, personSession(t, server, handler)); code != http.StatusOK {
		t.Errorf("a person: %d", code)
	}
}
