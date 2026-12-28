package gui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func signinRequest(method, path, body, remote string, cookies ...*http.Cookie) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = remote
	if strings.HasPrefix(remote, "127.0.0.1:") {
		req.Host = "127.0.0.1:7345"
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	return req
}

func cookieNamed(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == name && cookie.Value != "" {
			return cookie
		}
	}
	return nil
}

const tailnetBrowser = "100.64.1.2:5555"

func TestALocalRequestMakesAOneTimeSigninLink(t *testing.T) {
	server := linuxmiceTestServer(t)
	handler := server.Handler()

	// A browser on the tailnet cannot make links.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodPost, "/v1/session/link", "{}", tailnetBrowser))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("tailnet link without sign-in: %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodPost, "/v1/session/link", "{}", "127.0.0.1:4000"))
	if rec.Code != http.StatusOK {
		t.Fatalf("local link: %d %s", rec.Code, rec.Body)
	}
	var link struct {
		URL string `json:"url"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &link)
	path := link.URL[strings.Index(link.URL, "/auth/link/"):]

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodGet, path, "", tailnetBrowser))
	session := cookieNamed(rec, sessionCookie)
	if rec.Code != http.StatusSeeOther || session == nil || rec.Header().Get("Location") != "/fleet" {
		t.Fatalf("opening the link: %d %v %q", rec.Code, session, rec.Header().Get("Location"))
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodGet, "/v1/session", "", tailnetBrowser, session))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"signed_in": true`) {
		t.Fatalf("signed in with the link: %d %s", rec.Code, rec.Body)
	}

	// Used once only.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodGet, path, "", tailnetBrowser))
	if cookieNamed(rec, sessionCookie) != nil || !strings.Contains(rec.Header().Get("Location"), "link=used") {
		t.Fatal("a used link must not sign in again")
	}
}

// The app window opens one address, /auth/link, with the code after #:
// the page answers without a sign-in and holds no code; its POST redeems
// the code once, from the same origin only.
func TestTheAppWindowRedeemsTheCodeFromItsFixedAddress(t *testing.T) {
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodPost, "/v1/session/link", "{}", "127.0.0.1:4000"))
	var link struct {
		URL string `json:"url"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &link)
	code := link.URL[strings.Index(link.URL, "/auth/link/")+len("/auth/link/"):]

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodGet, "/auth/link", "", tailnetBrowser))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `location.hash.slice(1)`) || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "connect-src 'self'") || rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("the window's page: %d %v", rec.Code, rec.Header())
	}

	redeem := func(origin, code string) *httptest.ResponseRecorder {
		req := signinRequest(http.MethodPost, "/auth/link", `{"code":"`+code+`"}`, tailnetBrowser)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if rec := redeem("https://evil.example", code); rec.Code != http.StatusForbidden || cookieNamed(rec, sessionCookie) != nil {
		t.Fatalf("another site redeemed it: %d", rec.Code)
	}
	rec = redeem("http://example.com", code)
	session := cookieNamed(rec, sessionCookie)
	if rec.Code != http.StatusOK || session == nil {
		t.Fatalf("redeeming: %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodGet, "/v1/session", "", tailnetBrowser, session))
	if !strings.Contains(rec.Body.String(), `"signed_in": true`) {
		t.Fatalf("not signed in: %s", rec.Body)
	}
	if rec := redeem("", code); rec.Code != http.StatusForbidden || cookieNamed(rec, sessionCookie) != nil {
		t.Fatal("a used code signed in again")
	}
}

func TestAnApprovedCodeSignsInOnlyTheWaitingBrowser(t *testing.T) {
	server := linuxmiceTestServer(t)
	handler := server.Handler()

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodPost, "/auth/wait", "{}", tailnetBrowser))
	if rec.Code != http.StatusOK {
		t.Fatalf("wait: %d %s", rec.Code, rec.Body)
	}
	var wait struct{ ID, Code string }
	_ = json.Unmarshal(rec.Body.Bytes(), &wait)
	secret := cookieNamed(rec, signinWaitCookie)
	if secret == nil || len(wait.Code) != 9 {
		t.Fatalf("wait answer: %+v %v", wait, secret)
	}

	poll := func(cookies ...*http.Cookie) (string, *httptest.ResponseRecorder) {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, signinRequest(http.MethodGet, "/auth/wait?id="+wait.ID, "", tailnetBrowser, cookies...))
		var body struct{ Status string }
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		return body.Status, rec
	}
	if status, _ := poll(secret); status != "pending" {
		t.Fatalf("before approval: %s", status)
	}

	// Another tailnet browser cannot approve; a local request (lmice) can,
	// in any spelling of the code.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodPost, "/v1/session/approve", `{"code":"`+wait.Code+`"}`, "100.64.9.9:1"))
	if rec.Code == http.StatusOK {
		t.Fatal("an unsigned browser approved a code")
	}
	loose := strings.ToLower(strings.ReplaceAll(wait.Code, "-", " "))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodPost, "/v1/session/approve", `{"code":"`+loose+`"}`, "127.0.0.1:4000"))
	if rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}

	// Knowing the id without the waiting browser's cookie is not enough.
	if status, rec := poll(); status == "approved" || cookieNamed(rec, sessionCookie) != nil {
		t.Fatal("collected without the browser's cookie")
	}
	status, rec := poll(secret)
	if status != "approved" || cookieNamed(rec, sessionCookie) == nil {
		t.Fatalf("after approval: %s", status)
	}
	if status, _ := poll(secret); status != "gone" {
		t.Fatalf("collected twice: %s", status)
	}
}

func TestTheDeviceTokenCannotMakeSigninLinks(t *testing.T) {
	server := linuxmiceTestServer(t)
	server.token = newTokenSource("", "device-token")
	req := signinRequest(http.MethodPost, "/v1/session/link", "{}", tailnetBrowser)
	req.Header.Set("Authorization", "Bearer device-token")
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("token link: %d", rec.Code)
	}
}

func TestCodesAreReadable(t *testing.T) {
	for i := 0; i < 50; i++ {
		code, err := newApprovalCode()
		if err != nil || normalCode(code) != code || strings.ContainsAny(code, "01OIL") {
			t.Fatalf("code %q %v", code, err)
		}
	}
	if normalCode("abc") != "" {
		t.Fatal("short codes are not codes")
	}
	if shortBrowser("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Safari/604.1") != "Safari on iPhone" {
		t.Fatal(shortBrowser("iPhone Safari"))
	}
}

func TestTheMicedaleTokenSignsInABrowser(t *testing.T) {
	server := linuxmiceTestServer(t)
	server.token = newTokenSource("", "a-long-device-token-0123456789")
	handler := server.Handler()

	// A wrong token: refused, no session.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodPost, "/auth/token", `{"token":"guess"}`, tailnetBrowser))
	if rec.Code != http.StatusUnauthorized || cookieNamed(rec, sessionCookie) != nil {
		t.Fatalf("wrong token: %d", rec.Code)
	}

	// Not a same-origin JSON request (a form posted from another site).
	req := signinRequest(http.MethodPost, "/auth/token", `{"token":"a-long-device-token-0123456789"}`, tailnetBrowser)
	req.Header.Set("Content-Type", "text/plain")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site token post: %d", rec.Code)
	}

	// The right token (pasted with a stray newline): a session that opens
	// a protected page.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodPost, "/auth/token", `{"token":"a-long-device-token-0123456789\n"}`, tailnetBrowser))
	session := cookieNamed(rec, sessionCookie)
	if rec.Code != http.StatusOK || session == nil {
		t.Fatalf("right token: %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodGet, "/v1/session", "", tailnetBrowser, session))
	var state struct {
		SignedIn bool `json:"signed_in"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &state)
	if rec.Code != http.StatusOK || !state.SignedIn {
		t.Fatalf("session from the token: %d %s", rec.Code, rec.Body)
	}

	// From outside loopback and the tailnet the route is not even reached.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, signinRequest(http.MethodPost, "/auth/token", `{"token":"a-long-device-token-0123456789"}`, "203.0.113.9:4444"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("public address: %d", rec.Code)
	}

	// A new token (lmice vault rotate, micedale token --new) signs out the
	// browsers the old one signed in; one signed in another way stays.
	other, err := server.sessions.issue(deviceSubject, "approved from a device", "Firefox")
	if err != nil {
		t.Fatal(err)
	}
	server.token = newTokenSource("", "a-new-device-token-9876543210")
	for name, cookie := range map[string]*http.Cookie{"old token's": session, "approved": {Name: sessionCookie, Value: other}} {
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, signinRequest(http.MethodGet, "/v1/session", "", tailnetBrowser, cookie))
		state.SignedIn = false
		_ = json.Unmarshal(rec.Body.Bytes(), &state)
		if state.SignedIn != (name == "approved") {
			t.Errorf("%s session after a new token: signed in %v", name, state.SignedIn)
		}
	}
}
