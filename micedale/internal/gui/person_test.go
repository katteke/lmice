package gui

// A person, for the vault and LinuxMice Passwords (LinuxMice ADR 0107's
// addendum): signed in through the sign-in service with the
// password and the authenticator app. A local request, `lmice signin`, a
// one-time link and the shared device token only make a device session,
// which opens the rest of the GUI but never a secret.

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
)

// fakeSignInService is an OpenID Connect provider whose ID tokens carry the
// given amr (how the person signed in) and the nonce of the sign-in that
// asked last.
type fakeSignInService struct {
	issuer string
	mu     sync.Mutex
	nonce  string
	amr    []string
}

func newFakeSignInService(t *testing.T) *fakeSignInService {
	t.Helper()
	key := rsaTestKey(t)
	fake := &fakeSignInService{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{
				"issuer": fake.issuer, "authorization_endpoint": fake.issuer + "/authorize",
				"token_endpoint": fake.issuer + "/token", "jwks_uri": fake.issuer + "/jwks",
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/jwks":
			w.Write(jwksForKeys(t, rsaJWK(t, key, "k1")))
		case "/token":
			fake.mu.Lock()
			extra := map[string]any{"nonce": fake.nonce, "preferred_username": "alex"}
			if fake.amr != nil {
				extra["amr"] = fake.amr
			}
			fake.mu.Unlock()
			idToken := signJWS(t, map[string]any{"alg": "RS256", "kid": "k1", "typ": "JWT"}, idTokenClaims(fake.issuer, extra),
				func(data []byte) []byte {
					digest := sha256.Sum256(data)
					sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
					if err != nil {
						t.Fatal(err)
					}
					return sig
				})
			json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": idToken})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	fake.issuer = server.URL
	return fake
}

// useSignInService points the GUI's password sign-in at the fake service,
// for the subject "owner".
func useSignInService(server *Server, fake *fakeSignInService) {
	server.oidc = newOIDCRuntime(&OIDCConfig{
		Issuer: fake.issuer, ClientID: "example-app", ClientSecret: "secret",
		RedirectURL:     "https://homeserver.example.ts.net:7346/auth/oidc/callback",
		RedirectURLs:    []string{"https://homeserver.example.ts.net:7346/auth/oidc/callback"},
		AllowedSubjects: map[string]struct{}{"owner": {}},
	})
}

// signInWithPassword runs the GUI's password sign-in against the fake
// service, which answers with amr, and returns the session cookie.
func signInWithPassword(t *testing.T, handler http.Handler, fake *fakeSignInService, amr ...string) *http.Cookie {
	t.Helper()
	session, _ := signInFrom(t, handler, fake, "/auth/oidc/start", amr...)
	return session
}

// signInFrom is signInWithPassword started at start; it also returns where
// the finished sign-in sent the browser.
func signInFrom(t *testing.T, handler http.Handler, fake *fakeSignInService, start string, amr ...string) (*http.Cookie, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodGet, start, "", tailnetBrowser))
	location, err := url.Parse(rec.Header().Get("Location"))
	flow := cookieNamed(rec, oidcFlowCookie)
	if rec.Code != http.StatusSeeOther || err != nil || flow == nil {
		t.Fatalf("start: %d %s", rec.Code, rec.Body)
	}
	fake.mu.Lock()
	fake.nonce, fake.amr = location.Query().Get("nonce"), amr
	fake.mu.Unlock()
	rec = httptest.NewRecorder()
	callback := signinRequest(http.MethodGet, "/auth/oidc/callback?code=c&state="+url.QueryEscape(location.Query().Get("state")), "", tailnetBrowser, flow)
	callback.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/140.0")
	handler.ServeHTTP(rec, callback)
	session := cookieNamed(rec, sessionCookie)
	if rec.Code != http.StatusSeeOther || session == nil {
		t.Fatalf("callback: %d %s", rec.Code, rec.Body)
	}
	return session, rec.Header().Get("Location")
}

// personSession is a browser signed in with the password and the
// authenticator app.
func personSession(t *testing.T, server *Server, handler http.Handler) *http.Cookie {
	t.Helper()
	fake := newFakeSignInService(t)
	useSignInService(server, fake)
	return signInWithPassword(t, handler, fake, "pwd", "otp", "mfa")
}

// deviceSessions are the ways in that a process on this machine, or anyone
// holding the shared device token, has: a one-time link asked for over
// loopback (`lmice signin`), the device token pasted on /signin, and an
// approval code allowed over loopback (`lmice signin CODE`).
func deviceSessions(t *testing.T, server *Server, handler http.Handler) map[string]*http.Cookie {
	t.Helper()
	out := map[string]*http.Cookie{"a link from a local request": browserSession(t, handler)}

	rec := httptest.NewRecorder()
	req := signinRequest(http.MethodPost, "/auth/token", `{"token":"`+server.cfg.Token+`"}`, tailnetBrowser)
	handler.ServeHTTP(rec, req)
	if out["the device token"] = cookieNamed(rec, sessionCookie); out["the device token"] == nil {
		t.Fatalf("token sign-in: %d %s", rec.Code, rec.Body)
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodPost, "/auth/wait", "{}", tailnetBrowser))
	var wait struct{ ID, Code string }
	_ = json.Unmarshal(rec.Body.Bytes(), &wait)
	secret := cookieNamed(rec, signinWaitCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodPost, "/v1/session/approve", `{"code":"`+wait.Code+`"}`, "127.0.0.1:4000"))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodGet, "/auth/wait?id="+wait.ID, "", tailnetBrowser, secret))
	if out["a code allowed by a local request"] = cookieNamed(rec, sessionCookie); out["a code allowed by a local request"] == nil {
		t.Fatalf("code sign-in: %d %s", rec.Code, rec.Body)
	}
	return out
}

// startPairing is LinuxMice Passwords asking to connect: its code and the
// address it collects its token at.
func startPairing(t *testing.T, handler http.Handler) (code, collect string) {
	t.Helper()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, extensionRequest(http.MethodPost, "/v1/passwords/pair", `{"browser":"Brave on Linux"}`, ""))
	var wait struct{ ID, Code, Secret string }
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &wait) != nil {
		t.Fatalf("pair: %d %s", rec.Code, rec.Body)
	}
	return wait.Code, "/v1/passwords/pair?id=" + wait.ID + "&secret=" + wait.Secret
}

func collectPairing(t *testing.T, handler http.Handler, collect string) (status, token string) {
	t.Helper()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, extensionRequest(http.MethodGet, collect, "", ""))
	var got struct{ Status, Token string }
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	return got.Status, got.Token
}

func readFile(path string) string {
	data, _ := os.ReadFile(path)
	return string(data)
}

func pageApprove(code string, cookie *http.Cookie) *http.Request {
	req := signinRequest(http.MethodPost, "/v1/session/approve", `{"code":"`+code+`"}`, tailnetBrowser, cookie)
	req.Host = "homeserver.example.ts.net:7346"
	req.Header.Set("Origin", "https://homeserver.example.ts.net:7346")
	return req
}

// Finding 2 of a security audit: four local requests paired the
// extension and approved its own code, and its token revealed every
// password.
func TestALocalProcessCannotAllowLinuxMicePasswords(t *testing.T) {
	linuxOnly(t, "lmice as an sh stand-in")
	fakeVaultLmice(t)
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	code, collect := startPairing(t, handler)

	// lmice signin CODE, or any process, as a local request.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodPost, "/v1/session/approve", `{"code":"`+code+`"}`, "127.0.0.1:4000"))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "authenticator") {
		t.Fatalf("a local request allowed the extension: %d %s", rec.Code, rec.Body)
	}
	// A browser it signed in by itself, or with the device token.
	for name, session := range deviceSessions(t, server, handler) {
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, pageApprove(code, session))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s allowed the extension: %d %s", name, rec.Code, rec.Body)
		}
	}
	// The password without the authenticator app is not enough either.
	fake := newFakeSignInService(t)
	useSignInService(server, fake)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, pageApprove(code, signInWithPassword(t, handler, fake, "pwd")))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("a password-only session allowed the extension: %d %s", rec.Code, rec.Body)
	}
	if status, token := collectPairing(t, handler, collect); status != "pending" || token != "" {
		t.Fatalf("the extension got in: %s", status)
	}

	// A person allows it on the Sign-in page; its session names them.
	person := signInWithPassword(t, handler, fake, "pwd", "otp", "mfa")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, pageApprove(code, person))
	if rec.Code != http.StatusOK {
		t.Fatalf("a person could not allow it: %d %s", rec.Code, rec.Body)
	}
	status, token := collectPairing(t, handler, collect)
	if status != "approved" || token == "" {
		t.Fatalf("collect: %s", status)
	}
	session, ok := server.sessions.lookup(token)
	if !ok || !session.Person || session.Subject != "owner" || session.Name != "alex" {
		t.Fatalf("the extension's session: %+v", session)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, extensionRequest(http.MethodGet, "/v1/passwords/logins?all=1", "", token))
	if rec.Code != http.StatusOK {
		t.Fatalf("logins: %d %s", rec.Code, rec.Body)
	}
}

// A browser waiting to sign in is still allowed the old ways: what they
// give is a device session.
func TestABrowserIsStillAllowedByLmiceSignin(t *testing.T) {
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	for name, session := range deviceSessions(t, server, handler) {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, signinRequest(http.MethodGet, "/v1/session", "", tailnetBrowser, session))
		if !strings.Contains(rec.Body.String(), `"signed_in": true`) || !strings.Contains(rec.Body.String(), `"person": false`) {
			t.Fatalf("%s: %s", name, rec.Body)
		}
	}
}

// An extension paired before this rule has no person behind it: it
// connects again.
func TestAnExtensionPairedTheOldWayConnectsAgain(t *testing.T) {
	fakeVaultLmice(t)
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	old, err := server.sessions.add(storedSession{Subject: deviceSubject, How: extensionHow, Browser: "LinuxMice Passwords in Brave on Linux"})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, extensionRequest(http.MethodPost, "/v1/passwords/reveal", `{"vault":"personal","name":"github"}`, old))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("an old token revealed: %d %s", rec.Code, rec.Body)
	}
}

// Only the sign-in service's word that the authenticator app was used
// makes a person: amr with mfa (RFC 8176).
func TestOnlyThePasswordWithTheAuthenticatorMakesAPerson(t *testing.T) {
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	fake := newFakeSignInService(t)
	useSignInService(server, fake)
	for _, c := range []struct {
		amr    []string
		person bool
	}{{nil, false}, {[]string{"pwd"}, false}, {[]string{"otp"}, false}, {[]string{"pwd", "otp", "mfa"}, true}} {
		cookie := signInWithPassword(t, handler, fake, c.amr...)
		session, ok := server.sessions.lookup(cookie.Value)
		if !ok || session.Person != c.person || session.Subject != "owner" {
			t.Fatalf("amr %v: %+v", c.amr, session)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, signinRequest(http.MethodGet, "/v1/session", "", tailnetBrowser, cookie))
		if want := `"person": ` + map[bool]string{true: "true", false: "false"}[c.person]; !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("amr %v: %s", c.amr, rec.Body)
		}
	}
}

// An owner who keeps no second device (MICEDALE_OIDC_PASSWORD_PERSON=1):
// a password sign-in by an allowed subject is a person; a subject not
// allowed still gets nothing.
func TestThePasswordAloneMakesAPersonWhereTheOwnerChoseIt(t *testing.T) {
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	fake := newFakeSignInService(t)
	useSignInService(server, fake)
	server.oidc.config.PasswordIsPerson = true
	cookie := signInWithPassword(t, handler, fake, "pwd")
	session, ok := server.sessions.lookup(cookie.Value)
	if !ok || !session.Person || session.How != "password" {
		t.Fatalf("%+v", session)
	}
	if _, person := server.person(signinRequest(http.MethodGet, "/v1/vault", "", tailnetBrowser, cookie)); !person {
		t.Fatal("not a person")
	}
	delete(server.oidc.config.AllowedSubjects, "owner")
	if _, person := server.person(signinRequest(http.MethodGet, "/v1/vault", "", tailnetBrowser, cookie)); person {
		t.Fatal("a subject no longer allowed is a person")
	}
}

// Finding 3: the shared device token became a session that opened the
// vault. No device session, local request or device token opens it now.
func TestTheVaultOpensOnlyForAPerson(t *testing.T) {
	linuxOnly(t, "lmice as an sh stand-in")
	argsFile := fakeVaultLmice(t)
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	sessions := deviceSessions(t, server, handler)
	fake := newFakeSignInService(t)
	useSignInService(server, fake)
	sessions["the password without the authenticator"] = signInWithPassword(t, handler, fake, "pwd")
	person := signInWithPassword(t, handler, fake, "pwd", "otp", "mfa")

	vault := func(method, path, body string, cookie *http.Cookie) *http.Request {
		req := signinRequest(method, path, body, tailnetBrowser)
		req.Host = "homeserver.example.ts.net:7346"
		req.Header.Set("Origin", "https://homeserver.example.ts.net:7346")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		return req
	}
	reveal := `{"vault":"personal","name":"github"}`
	for name, cookie := range sessions {
		for _, req := range []*http.Request{vault(http.MethodGet, "/v1/vault", "", cookie), vault(http.MethodPost, "/v1/vault/reveal", reveal, cookie), vault(http.MethodPost, "/v1/vault/code", reveal, cookie)} {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s: %s %s: %d %s", name, req.Method, req.URL.Path, rec.Code, rec.Body)
			}
		}
	}
	bearer := vault(http.MethodPost, "/v1/vault/reveal", reveal, nil)
	bearer.Header.Set("Authorization", "Bearer "+server.cfg.Token)
	local := signinRequest(http.MethodPost, "/v1/vault/reveal", reveal, "127.0.0.1:4000")
	localList := signinRequest(http.MethodGet, "/v1/vault", "", "127.0.0.1:4000")
	for name, req := range map[string]*http.Request{"the device token as a bearer": bearer, "a local request": local, "a local list": localList} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if args := readFile(argsFile); strings.Contains(args, "reveal") || strings.Contains(args, "code") {
		t.Fatalf("lmice was asked for a value: %s", args)
	}

	for _, req := range []*http.Request{vault(http.MethodGet, "/v1/vault", "", person), vault(http.MethodPost, "/v1/vault/reveal", reveal, person), vault(http.MethodPost, "/v1/vault/code", reveal, person)} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("a person: %s %s: %d %s", req.Method, req.URL.Path, rec.Code, rec.Body)
		}
	}
	// lmice records the reveal and the code with who asked (finding 5).
	if args := readFile(argsFile); strings.Count(args, "asked by: alex on the Vault page in Chrome on Linux\n") != 2 {
		t.Fatalf("who asked: %s", args)
	}
}
