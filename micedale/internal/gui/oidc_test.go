package gui

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func clearOIDCEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"MICEDALE_OIDC_ISSUER", "MICEDALE_OIDC_CLIENT_ID", "MICEDALE_OIDC_CLIENT_SECRET",
		"MICEDALE_OIDC_REDIRECT_URL", "MICEDALE_OIDC_ALLOWED_SUBJECTS",
	} {
		t.Setenv(name, "")
	}
}

func TestOIDCConfigIsOptionalAndRejectsPartialOrInsecureValues(t *testing.T) {
	clearOIDCEnv(t)
	config, err := loadOIDCConfig()
	if err != nil || config != nil {
		t.Fatalf("expected OIDC to be disabled: config=%#v err=%v", config, err)
	}

	t.Setenv("MICEDALE_OIDC_ISSUER", "https://identity.example.test")
	if _, err := loadOIDCConfig(); err == nil {
		t.Fatal("expected partial OIDC configuration to fail")
	}

	t.Setenv("MICEDALE_OIDC_CLIENT_ID", "example-app")
	t.Setenv("MICEDALE_OIDC_CLIENT_SECRET", "secret")
	t.Setenv("MICEDALE_OIDC_REDIRECT_URL", "https://app.example.test/auth/oidc/callback")
	t.Setenv("MICEDALE_OIDC_ALLOWED_SUBJECTS", "owner")
	config, err = loadOIDCConfig()
	if err != nil || config == nil {
		t.Fatalf("expected valid OIDC config: config=%#v err=%v", config, err)
	}

	t.Setenv("MICEDALE_OIDC_ISSUER", "http://identity.example.test")
	if _, err := loadOIDCConfig(); err == nil {
		t.Fatal("expected non-loopback HTTP issuer to fail")
	}
}

func TestSessionsAreOpaqueExpireAndSurviveARestart(t *testing.T) {
	dir := t.TempDir()
	store := newSessionStore(dir)
	token, err := store.issue("owner", "password", "Mozilla/5.0 (Macintosh; Mac OS X) Chrome/140")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/v1/dashboard", nil)
	request.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	if store.subject(request) != "owner" {
		t.Fatal("expected the issued session to sign in")
	}
	data, _ := os.ReadFile(filepath.Join(dir, "sessions.json"))
	if strings.Contains(string(data), token) {
		t.Fatal("the session file must hold hashes only")
	}
	restarted := newSessionStore(dir)
	if restarted.subject(request) != "owner" {
		t.Fatal("expected the session to survive a restart")
	}
	restarted.mu.Lock()
	session := restarted.sessions[hashHex(token)]
	session.ExpiresAt = time.Now().Add(-time.Second)
	restarted.sessions[hashHex(token)] = session
	restarted.mu.Unlock()
	if restarted.subject(request) != "" {
		t.Fatal("expected the expired session to fail")
	}
}

func TestForwardedLoopbackRequestIsNotDirectLoopback(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/v1/dashboard", nil)
	request.RemoteAddr = "127.0.0.1:12345"
	if !isDirectLoopbackRequest(request) {
		t.Fatal("expected an unforwarded loopback request to remain local")
	}
	request.Header.Set("X-Forwarded-Proto", "https")
	if isDirectLoopbackRequest(request) {
		t.Fatal("expected a reverse-proxied loopback request to require authentication")
	}
}

// X-Forwarded-Proto marks the cookie Secure only from the proxy in front
// (or micedale's own account) over loopback; a client's own header is not
// believed.
func TestForwardedProtoOnlyFromTheProxy(t *testing.T) {
	old := loopbackPeerUID
	t.Cleanup(func() { loopbackPeerUID = old })
	s := &Server{}
	request := func(from string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/signin", nil)
		r.RemoteAddr = from + ":50000"
		r.Header.Set("X-Forwarded-Proto", "https")
		return r
	}
	loopbackPeerUID = func(*http.Request) (int, bool) { return 0, true }
	if !s.secureRequest(request("127.0.0.1")) {
		t.Fatal("Tailscale Serve's (root's) header not taken")
	}
	if s.secureRequest(request("100.64.0.9")) {
		t.Fatal("a tailnet client's own header taken")
	}
	loopbackPeerUID = func(*http.Request) (int, bool) { return 4242, true }
	if s.secureRequest(request("127.0.0.1")) {
		t.Fatal("another local account's header taken")
	}
}

// A session store that cannot save says so instead of dropping it.
func TestSessionSaveFailureIsLogged(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	st := newSessionStore("")
	st.path = filepath.Join(t.TempDir(), "missing", "sessions.json")
	st.mu.Lock()
	st.save()
	st.mu.Unlock()
	if !strings.Contains(logged.String(), "could not save the sign-ins") {
		t.Fatalf("not logged: %q", logged.String())
	}
}

func TestLoopbackTrustRefusesWebPages(t *testing.T) {
	make := func(method, host, origin, contentType, site string) *http.Request {
		r := httptest.NewRequest(method, "http://"+host+"/v1/exec", nil)
		r.RemoteAddr = "127.0.0.1:50000"
		r.Host = host
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		if site != "" {
			r.Header.Set("Sec-Fetch-Site", site)
		}
		return r
	}
	trusted := []*http.Request{
		make(http.MethodPost, "127.0.0.1:7345", "", "application/json", ""),
		make(http.MethodGet, "localhost:7345", "", "", ""),
		make(http.MethodPost, "127.0.0.1:7345", "http://127.0.0.1:7345", "application/json", "same-origin"),
	}
	for _, r := range trusted {
		if !isTrustedLoopbackRequest(r) {
			t.Fatalf("should be trusted: %s %s origin=%q", r.Method, r.Host, r.Header.Get("Origin"))
		}
	}
	refused := []*http.Request{
		make(http.MethodPost, "127.0.0.1:7345", "https://evil.example", "application/json", ""),
		make(http.MethodPost, "127.0.0.1:7345", "", "text/plain", ""),
		make(http.MethodPost, "evil.example:7345", "", "application/json", ""),
		make(http.MethodGet, "127.0.0.1:7345", "", "", "cross-site"),
	}
	for _, r := range refused {
		if isTrustedLoopbackRequest(r) {
			t.Fatalf("should be refused: %s %s origin=%q type=%q", r.Method, r.Host, r.Header.Get("Origin"), r.Header.Get("Content-Type"))
		}
	}
}
