package gui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// signinPageFor is GET path as a browser on the tailnet sees it.
func signinPageFor(t *testing.T, handler http.Handler, path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodGet, path, "", tailnetBrowser, cookies...))
	return rec
}

// The Sign-in page has one main way in. With a password sign-in it is that
// (only it opens the vault), and the zero-token approval flow and fallback
// token wait under "Other ways in"; without one, the zero-token flow
// (`lmice signin` / `lmice gui open`) comes first above the fallback token.
func TestTheSigninPageLeadsWithThePasswordWhenThereIsOne(t *testing.T) {
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	page := signinPageFor(t, handler, "/signin").Body.String()
	zeroToken := strings.Index(page, `id="cmd"`)
	guiOpen := strings.Index(page, `lmice gui open`)
	tokenWay := strings.Index(page, `id="token-way"`)
	tokenForm := strings.Index(page, `id="token-form"`)
	if strings.Contains(page, `id="password-go"`) || zeroToken < 0 || guiOpen < 0 || tokenWay < 0 || tokenForm < 0 || !(zeroToken < tokenWay && guiOpen < tokenForm) {
		t.Fatalf("without a password sign-in, the zero-token flow must precede the fallback token:\n%s", page)
	}
	if !strings.Contains(page, `On <code>test-device</code>, run <code>micedale token</code>`) {
		t.Errorf("fallback token hint should name the actual host/device:\n%s", page)
	}

	useSignInService(server, newFakeSignInService(t))
	page = signinPageFor(t, handler, "/signin").Body.String()
	button := strings.Index(page, `<a class="button go" id="password-go" href="/auth/oidc/start">Sign in with your password</a>`)
	other := strings.Index(page, "<summary>Other ways in (for a device or a terminal)</summary>")
	zeroToken = strings.Index(page, `id="cmd"`)
	token := strings.Index(page, `id="token-form"`)
	if button < 0 || other < 0 || zeroToken < 0 || token < 0 || !(button < other && other < zeroToken && zeroToken < token) {
		t.Fatalf("the password sign-in first, then the other ways with zero-token above the token:\n%s", page)
	}
	for _, want := range []string{"Only this way opens the vault", "These open lmice's views, but not the vault."} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(page, "Other ways in, without the token") || strings.Contains(page, "autofocus>") || strings.Count(page, `id="token-form"`) != 1 {
		t.Error("the token is under the other ways once, unfocused, and the old heading is gone")
	}

	server.oidc.config.Name = "Example Sign-in"
	if page = signinPageFor(t, handler, "/signin").Body.String(); !strings.Contains(page, `>Sign in with Example Sign-in</a>`) {
		t.Error("the button names the sign-in service when it is named")
	}
}

// The Sign-in page's password button returns to the view the person was
// on; anything but one of the GUI's own view names returns to the default.
// A browser already signed in goes straight there.
func TestTheSigninPageKeepsTheViewItWasAskedFrom(t *testing.T) {
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	useSignInService(server, newFakeSignInService(t))
	for view, want := range map[string]string{
		"vault":                     `href="/auth/oidc/start?view=vault"`,
		"":                          `href="/auth/oidc/start"`,
		"https://evil.example.test": `href="/auth/oidc/start"`,
		"//evil.example.test":       `href="/auth/oidc/start"`,
		"vault/../x":                `href="/auth/oidc/start"`,
		`vault"><script>`:           `href="/auth/oidc/start"`,
	} {
		page := signinPageFor(t, handler, "/signin?view="+url.QueryEscape(view)).Body.String()
		if !strings.Contains(page, want+`>`) {
			t.Errorf("view %q: the button lacks %s", view, want)
		}
	}
	session := browserSession(t, handler)
	for view, want := range map[string]string{"vault": "/fleet#vault", "//evil.example.test": "/fleet"} {
		rec := signinPageFor(t, handler, "/signin?view="+url.QueryEscape(view), session)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
			t.Errorf("signed in, view %q: %d to %q, want %q", view, rec.Code, rec.Header().Get("Location"), want)
		}
	}
	if !strings.Contains(fleetHTML, `window.location.assign("/signin" + (view ? "?view=" + encodeURIComponent(view) : ""))`) {
		t.Error("a signed-out GUI page does not send its view to /signin")
	}
}

// A browser signed in with the token, a code or lmice signin, opening the
// Vault page, learns what opens it: /v1/session says it is no person, that
// the password sign-in exists, and what its button says, which the closed
// Vault page shows.
func TestADeviceSessionOnTheVaultGetsTheSigninButton(t *testing.T) {
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	useSignInService(server, newFakeSignInService(t))
	server.oidc.config.PasswordIsPerson = true
	server.oidc.config.Name = "Example Sign-in"
	for name, session := range deviceSessions(t, server, handler) {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, signinRequest(http.MethodGet, "/v1/session", "", tailnetBrowser, session))
		var got struct {
			Person         bool   `json:"person"`
			Password       bool   `json:"password"`
			PasswordPerson bool   `json:"password_person"`
			PasswordLabel  string `json:"password_label"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("%s: %v %s", name, err, rec.Body)
		}
		if got.Person || !got.Password || !got.PasswordPerson || got.PasswordLabel != "Sign in with Example Sign-in" {
			t.Errorf("%s: %+v", name, got)
		}
	}
	pages := runVaultClosed(t, []map[string]any{{"password": true, "passwordPerson": true, "passwordLabel": "Sign in with Example Sign-in"}})
	for _, want := range []string{"Unlock the vault", "data-vault-signin>Sign in with Example Sign-in</button>"} {
		if !strings.Contains(pages[0], want) {
			t.Errorf("the closed Vault page lacks %q:\n%s", want, pages[0])
		}
	}
	if !strings.Contains(fleetHTML, `location.href = "/auth/oidc/start?view=vault"`) {
		t.Error("the Vault page's button does not return to the Vault page")
	}
}

// MICEDALE_OIDC_NAME is a few plain words, or refused.
func TestTheSigninServiceNameIsPlainWords(t *testing.T) {
	t.Setenv("MICEDALE_OIDC_ISSUER", "https://id.example.test")
	t.Setenv("MICEDALE_OIDC_CLIENT_ID", "example-app")
	t.Setenv("MICEDALE_OIDC_CLIENT_SECRET", "secret")
	t.Setenv("MICEDALE_OIDC_REDIRECT_URL", "https://a.example.test/auth/oidc/callback")
	t.Setenv("MICEDALE_OIDC_ALLOWED_SUBJECTS", "someone")
	t.Setenv("MICEDALE_OIDC_NAME", " Example Sign-in ")
	if config, err := loadOIDCConfig(); err != nil || config.Name != "Example Sign-in" {
		t.Fatalf("%v %+v", err, config)
	}
	for _, bad := range []string{"<b>x</b>", `a"b`, strings.Repeat("a", 41)} {
		t.Setenv("MICEDALE_OIDC_NAME", bad)
		if _, err := loadOIDCConfig(); err == nil {
			t.Errorf("%q taken", bad)
		}
	}
}
