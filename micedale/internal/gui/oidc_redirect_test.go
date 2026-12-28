package gui

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestSignInReturnsToTheAddressItStartedAt(t *testing.T) {
	t.Setenv("MICEDALE_OIDC_ISSUER", "https://id.example.test")
	t.Setenv("MICEDALE_OIDC_CLIENT_ID", "example-app")
	t.Setenv("MICEDALE_OIDC_CLIENT_SECRET", "secret")
	t.Setenv("MICEDALE_OIDC_REDIRECT_URL", "https://a.example.test:7346/auth/oidc/callback")
	t.Setenv("MICEDALE_OIDC_EXTRA_REDIRECT_URLS", " https://b.example.internal:7443/auth/oidc/callback")
	t.Setenv("MICEDALE_OIDC_ALLOWED_SUBJECTS", "someone")
	config, err := loadOIDCConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got := config.redirectFor("b.example.internal:7443"); got != "https://b.example.internal:7443/auth/oidc/callback" {
		t.Fatalf("example address: %s", got)
	}
	if got := config.redirectFor("elsewhere:1"); got != config.RedirectURL || got != "https://a.example.test:7346/auth/oidc/callback" {
		t.Fatalf("fallback: %s", got)
	}
	t.Setenv("MICEDALE_OIDC_REDIRECT_URL", "https://a.example.test/auth/oidc/callback,http://evil.example.test/auth/oidc/callback")
	if _, err := loadOIDCConfig(); err == nil {
		t.Fatal("a plain-HTTP callback must be refused")
	}
}

// The password sign-in once always landed on Attention, whatever page it
// started from. It returns to the GUI's own view it started at;
// anything else (an unknown name, an address, a path) lands on the default.
func TestSignInReturnsToTheViewItStartedFrom(t *testing.T) {
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	fake := newFakeSignInService(t)
	useSignInService(server, fake)
	for view, want := range map[string]string{
		"vault":                     "/fleet#vault",
		"identity":                  "/fleet#identity",
		"":                          "/fleet",
		"nosuchview":                "/fleet",
		"https://evil.example.test": "/fleet",
		"//evil.example.test":       "/fleet",
		"vault/../x":                "/fleet",
		"VAULT":                     "/fleet",
	} {
		_, got := signInFrom(t, handler, fake, "/auth/oidc/start?view="+url.QueryEscape(view), "pwd", "otp", "mfa")
		if got != want {
			t.Errorf("view %q: sent to %q, want %q", view, got, want)
		}
	}
}

// A password without the authenticator app signs in but never opens the
// vault: /v1/session says so, so the Vault page can say why.
func TestSessionSaysWhenASignInWasThePasswordOnly(t *testing.T) {
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	fake := newFakeSignInService(t)
	useSignInService(server, fake)
	for _, c := range []struct {
		amr  []string
		want string
	}{{[]string{"pwd"}, `"password_only": true`}, {[]string{"pwd", "otp", "mfa"}, `"password_only": false`}} {
		cookie, _ := signInFrom(t, handler, fake, "/auth/oidc/start?view=vault", c.amr...)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, signinRequest(http.MethodGet, "/v1/session", "", tailnetBrowser, cookie))
		if body := rec.Body.String(); !strings.Contains(body, c.want) {
			t.Fatalf("amr %v: %s", c.amr, body)
		}
	}
	for name, session := range deviceSessions(t, server, handler) {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, signinRequest(http.MethodGet, "/v1/session", "", tailnetBrowser, session))
		if !strings.Contains(rec.Body.String(), `"password_only": false`) {
			t.Fatalf("%s: %s", name, rec.Body)
		}
	}
}

// The closed Vault page offers a sign-in only when one can open it, names
// the one step when no authenticator app is set up, says why after a
// password-only sign-in, and every sign-in link returns to its page.
func TestTheClosedVaultSaysWhatOpensIt(t *testing.T) {
	for _, want := range []string{
		`location.href = "/auth/oidc/start?view=vault"`,
		"lmice identity setup --user ${s.name}",
		"not inside an agent's session",
		"signed in with your password only. The vault needs the authenticator app's code too.",
		`state.vault.passwordOnly = !!session?.password_only`,
		`api("/v1/linuxmice/identity")`,
	} {
		if !strings.Contains(fleetHTML, want) {
			t.Errorf("fleet.html lacks %q", want)
		}
	}
	if strings.Contains(fleetHTML, `href="/auth/oidc/start"`) {
		t.Error("a sign-in link without its view lands on the default page")
	}
}
