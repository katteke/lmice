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
	h := &setupHandler{
		configPath: cfgPath,
		localURL:   "http://127.0.0.1:7347/fleet",
		csrfToken:  "test-csrf-token",
		startLocal: func(context.Context) (string, error) {
			return "http://127.0.0.1:17347/fleet", nil
		},
		onURLChange: func(u string) {
			notified = append(notified, u)
		},
	}

	// GET / renders setup form with CSP headers.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "test-csrf-token") {
		t.Fatalf("GET /: status=%d", rec.Code)
	}
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("missing CSP header")
	}

	// POST /save without CSRF is refused with 403.
	form := url.Values{"url": {"https://box.example:7347/"}}
	req = httptest.NewRequest(http.MethodPost, "/save", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF: status=%d, want 403", rec.Code)
	}

	// POST /save with invalid URL is refused with 400.
	form = url.Values{"csrf": {"test-csrf-token"}, "url": {"javascript:alert(1)"}}
	req = httptest.NewRequest(http.MethodPost, "/save", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid URL: status=%d, want 400", rec.Code)
	}

	// POST /save with valid remote URL persists config and redirects.
	form = url.Values{"csrf": {"test-csrf-token"}, "url": {"https://box.example:7347"}}
	req = httptest.NewRequest(http.MethodPost, "/save", strings.NewReader(form.Encode()))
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

	// POST /use-local clears saved URL and redirects to local micedale.
	form = url.Values{"csrf": {"test-csrf-token"}}
	req = httptest.NewRequest(http.MethodPost, "/use-local", strings.NewReader(form.Encode()))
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
}
