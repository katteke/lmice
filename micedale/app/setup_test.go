package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetupHandlerSaveAndLocal(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "app.json")
	var notified []string
	var bootstrapped string
	h := &setupHandler{
		configPath:   cfgPath,
		localURL:     "http://127.0.0.1:7347/fleet",
		expectedHost: "127.0.0.1:41234",
		basePath:     "/_setup-test1234/",
		sessionToken: "test-session-token",
		csrfToken:    "test-csrf-token",
		startLocal: func(context.Context) (string, error) {
			return "http://127.0.0.1:17347/fleet", nil
		},
		onURLChange: func(u string) {
			notified = append(notified, u)
		},
		onBootstrap: func(u string) {
			bootstrapped = u
		},
	}
	origin := "http://" + h.expectedHost
	base := h.basePath

	// Root "/" outside random basePath returns 404 (prevents loopback scraping).
	req := httptest.NewRequest(http.MethodGet, origin+"/", nil)
	req.Host = h.expectedHost
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("root path: status=%d, want 404", rec.Code)
	}

	// Unauthenticated GET to basePath without cookie or ?t= returns 401 and leaks no CSRF token.
	req = httptest.NewRequest(http.MethodGet, origin+base, nil)
	req.Host = h.expectedHost
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "test-csrf-token") {
		t.Fatalf("unauth GET: status=%d leaked=%v", rec.Code, strings.Contains(rec.Body.String(), "test-csrf-token"))
	}

	// Mint single-use launch URL -> sets HttpOnly SameSite=Strict path-scoped cookie and redirects.
	launchURL, err := h.mintLaunchURL()
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, launchURL, nil)
	req.Host = h.expectedHost
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != base {
		t.Fatalf("launch exchange: status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != setupCookieName || cookies[0].Path != base || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected setup cookie: %+v", cookies)
	}
	sessCookie := cookies[0]

	// Replaying the same single-use launch URL is rejected 403.
	req = httptest.NewRequest(http.MethodGet, launchURL, nil)
	req.Host = h.expectedHost
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("replayed launch token: status=%d, want 403", rec.Code)
	}

	// Authenticated GET renders dark-amber MAGI setup form with CSP headers and clear remote vs local copy.
	req = httptest.NewRequest(http.MethodGet, origin+base, nil)
	req.Host = h.expectedHost
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "test-csrf-token") {
		t.Fatalf("GET basePath: status=%d", rec.Code)
	}
	if rec.Header().Get("Content-Security-Policy") == "" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing security headers: csp=%q xfo=%q", rec.Header().Get("Content-Security-Policy"), rec.Header().Get("X-Frame-Options"))
	}
	for _, want := range []string{"#050403", "#0c0a08", "#ff7a00", "--hazard", ":focus-visible", "prefers-reduced-motion", "Remote fleet", "This PC (local mode)"} {
		if !strings.Contains(body, want) {
			t.Errorf("setup HTML missing dark-amber MAGI token/copy %q", want)
		}
	}
	for _, banned := range []string{"#3b82f6", "#5b8cff", "#2563eb"} {
		if strings.Contains(strings.ToLower(body), banned) {
			t.Errorf("setup HTML still contains old blue SaaS color %q", banned)
		}
	}

	// After setCurrentURL, authenticated GET pre-fills remote URL and shows Back link.
	h.setCurrentURL("https://fleet.example:7347/fleet")
	req = httptest.NewRequest(http.MethodGet, origin+base, nil)
	req.Host = h.expectedHost
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body = rec.Body.String()
	if !strings.Contains(body, `value="https://fleet.example:7347/fleet"`) || !strings.Contains(body, `href="https://fleet.example:7347/fleet"`) {
		t.Fatalf("expected pre-filled remote URL and Back link after setCurrentURL")
	}

	// Host mismatch is rejected 403.
	req = httptest.NewRequest(http.MethodGet, "http://evil.example"+base, nil)
	req.Host = "evil.example"
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bad host: status=%d, want 403", rec.Code)
	}

	// POST save without Origin header is rejected 403 (blocks non-browser local scripts).
	form := url.Values{"csrf": {"test-csrf-token"}, "url": {"https://box.example:7347/"}}
	req = httptest.NewRequest(http.MethodPost, origin+base+"save", strings.NewReader(form.Encode()))
	req.Host = h.expectedHost
	req.AddCookie(sessCookie)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing Origin: status=%d, want 403", rec.Code)
	}

	// POST save without session cookie is rejected 401.
	req = httptest.NewRequest(http.MethodPost, origin+base+"save", strings.NewReader(form.Encode()))
	req.Host = h.expectedHost
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing cookie: status=%d, want 401", rec.Code)
	}

	// POST save without CSRF is refused with 403.
	form = url.Values{"url": {"https://box.example:7347/"}}
	req = httptest.NewRequest(http.MethodPost, origin+base+"save", strings.NewReader(form.Encode()))
	req.Host = h.expectedHost
	req.AddCookie(sessCookie)
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF: status=%d, want 403", rec.Code)
	}

	// POST save with invalid URL is refused with 400.
	form = url.Values{"csrf": {"test-csrf-token"}, "url": {"javascript:alert(1)"}}
	req = httptest.NewRequest(http.MethodPost, origin+base+"save", strings.NewReader(form.Encode()))
	req.Host = h.expectedHost
	req.AddCookie(sessCookie)
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid URL: status=%d, want 400", rec.Code)
	}

	// POST save with valid remote URL persists config and redirects.
	form = url.Values{"csrf": {"test-csrf-token"}, "url": {"https://box.example:7347"}}
	req = httptest.NewRequest(http.MethodPost, origin+base+"save", strings.NewReader(form.Encode()))
	req.Host = h.expectedHost
	req.AddCookie(sessCookie)
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "https://box.example:7347/" {
		t.Fatalf("valid save: status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	saved, found, err := LoadAppConfig(cfgPath)
	if err != nil || !found || saved.URL != "https://box.example:7347/" {
		t.Fatalf("saved config = %+v found=%v err=%v", saved, found, err)
	}

	// POST use-local clears saved URL and redirects to local micedale.
	form = url.Values{"csrf": {"test-csrf-token"}}
	req = httptest.NewRequest(http.MethodPost, origin+base+"use-local", strings.NewReader(form.Encode()))
	req.Host = h.expectedHost
	req.AddCookie(sessCookie)
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "http://127.0.0.1:17347/fleet" {
		t.Fatalf("use-local: status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	cleared, _, err := LoadAppConfig(cfgPath)
	if err != nil || cleared.URL != "" {
		t.Fatalf("cleared config = %+v err=%v", cleared, err)
	}
	if len(notified) != 2 || notified[0] != "https://box.example:7347/" || notified[1] != "http://127.0.0.1:17347/fleet" {
		t.Fatalf("notified = %v", notified)
	}
	_ = bootstrapped
}
