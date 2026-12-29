package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestProbeRemoteTarget(t *testing.T) {
	// 1. Healthy /healthz -> reachable without needing HEAD fallback.
	var healthHits, headHits atomic.Int32
	healthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
			healthHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		if r.Method == http.MethodHead {
			headHits.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer healthySrv.Close()

	if err := probeRemoteTarget(context.Background(), healthySrv.URL+"/fleet", healthySrv.Client()); err != nil {
		t.Fatalf("healthy remote failed probe: %v", err)
	}
	if healthHits.Load() != 1 || headHits.Load() != 0 {
		t.Fatalf("unexpected probe hits: health=%d head=%d", healthHits.Load(), headHits.Load())
	}

	// 2. Subpath server returning 404 on /healthz falls back to HEAD <primaryURL>.
	var subpathHeadHits atomic.Int32
	subpathSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodHead && r.URL.Path == "/subpath/fleet" {
			subpathHeadHits.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer subpathSrv.Close()

	if err := probeRemoteTarget(context.Background(), subpathSrv.URL+"/subpath/fleet", subpathSrv.Client()); err != nil {
		t.Fatalf("subpath HEAD fallback failed: %v", err)
	}
	if subpathHeadHits.Load() != 1 {
		t.Fatalf("subpathHeadHits=%d, want 1", subpathHeadHits.Load())
	}

	// 3. Redirects MUST NOT be followed (CheckRedirect: http.ErrUseLastResponse),
	//    and an auth/login 302 from the server still counts as reachable.
	var redirectTargetHits atomic.Int32
	trapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer trapSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, trapSrv.URL+"/secret", http.StatusFound)
	}))
	defer redirSrv.Close()

	if err := probeRemoteTarget(context.Background(), redirSrv.URL+"/fleet", redirSrv.Client()); err != nil {
		t.Fatalf("redirecting remote failed probe: %v", err)
	}
	if redirectTargetHits.Load() != 0 {
		t.Fatalf("probe followed redirect to trap server (%d hits)", redirectTargetHits.Load())
	}

	// 4. Reverse proxy gateway errors (502/503/504) are treated as unreachable.
	for _, code := range []int{http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		gwSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
		}))
		err := probeRemoteTarget(context.Background(), gwSrv.URL+"/fleet", gwSrv.Client())
		gwSrv.Close()
		if err == nil {
			t.Fatalf("HTTP %d should be treated as unreachable", code)
		}
		friendly := friendlyProbeError(err)
		if !strings.Contains(friendly, http.StatusText(code)) {
			t.Fatalf("friendly error for %d = %q, want status text", code, friendly)
		}
	}

	// 5. Closed port -> unreachable with connection refused explanation.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	err = probeRemoteTarget(context.Background(), "http://"+closedAddr+"/fleet", nil)
	if err == nil {
		t.Fatalf("closed port should fail probe")
	}
	if got := friendlyProbeError(err); !strings.Contains(strings.ToLower(got), "connection refused") {
		t.Fatalf("friendly error for closed port = %q, want connection refused hint", got)
	}

	// 6. TLS verification is respected: trusted TLS client succeeds, default
	//    untrusted client fails with a TLS handshake error.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()

	if err := probeRemoteTarget(context.Background(), tlsSrv.URL+"/fleet", tlsSrv.Client()); err != nil {
		t.Fatalf("trusted TLS probe failed: %v", err)
	}
	if err := probeRemoteTarget(context.Background(), tlsSrv.URL+"/fleet", nil); err == nil {
		t.Fatalf("untrusted TLS server should fail verification")
	} else if got := friendlyProbeError(err); !strings.Contains(strings.ToLower(got), "tls") {
		t.Fatalf("friendly error for untrusted TLS = %q, want TLS hint", got)
	}

	// 7. Context timeout produces concise timeout / VPN hint.
	timeoutCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer slowSrv.Close()

	err = probeRemoteTarget(timeoutCtx, slowSrv.URL+"/fleet", slowSrv.Client())
	if err == nil {
		t.Fatalf("slow server should time out")
	}
	if got := friendlyProbeError(err); !strings.Contains(strings.ToLower(got), "timed out") || !strings.Contains(strings.ToLower(got), "vpn") {
		t.Fatalf("friendly error for timeout = %q, want timeout + VPN hint", got)
	}
}

func TestResolveStartupOpenURL(t *testing.T) {
	newSetup := func() *setupHandler {
		return &setupHandler{
			configPath:   filepath.Join(t.TempDir(), "app.json"),
			expectedHost: "127.0.0.1:41234",
			basePath:     "/_setup-testabcd/",
			sessionToken: "sess-tok",
			csrfToken:    "csrf-tok",
			operatorURL:  "http://127.0.0.1:45555/_desk-test9999/",
		}
	}

	// Reachable remote target -> opens directly without fallback.
	sh := newSetup()
	probed := false
	openURL, fallback := resolveStartupOpenURL(context.Background(), startupProbeOptions{
		Target:      TargetResult{URL: "https://head.example:7346/", Source: "config"},
		InitialOpen: "https://head.example:7346/",
		Probe: func(_ context.Context, rawURL string) error {
			probed = true
			if rawURL != "https://head.example:7346/" {
				t.Errorf("probed %q, want https://head.example:7346/", rawURL)
			}
			return nil
		},
		Setup: sh,
	})
	if !probed || fallback || openURL != "https://head.example:7346/" {
		t.Fatalf("reachable remote: probed=%v fallback=%v openURL=%q", probed, fallback, openURL)
	}

	// Unreachable remote target -> returns minted single-use /unreachable?t= launch URL.
	sh = newSetup()
	openURL, fallback = resolveStartupOpenURL(context.Background(), startupProbeOptions{
		Target:      TargetResult{URL: "https://head.example:7346/", Source: "config"},
		InitialOpen: "https://head.example:7346/",
		Probe: func(context.Context, string) error {
			return &net.DNSError{Err: "no such host", Name: "head.example"}
		},
		Setup: sh,
	})
	if !fallback {
		t.Fatalf("expected fallback for unreachable remote")
	}
	if !strings.HasPrefix(openURL, "http://127.0.0.1:41234/_setup-testabcd/unreachable?t=") {
		t.Fatalf("unexpected fallback launch URL: %q", openURL)
	}
	gotTarget, gotErr, gotAt := sh.unreachableSnapshot()
	if gotTarget != "https://head.example:7346/" || !strings.Contains(strings.ToLower(gotErr), "resolve hostname") || gotAt == "" {
		t.Fatalf("unreachable snapshot = (%q, %q, %q)", gotTarget, gotErr, gotAt)
	}

	// Loopback URL, --setup, --tab desk, and --tab <other> skip probing.
	skipCases := []struct {
		name   string
		target TargetResult
		tab    string
		open   string
	}{
		{
			name:   "loopback",
			target: TargetResult{URL: "http://127.0.0.1:7347/fleet", Source: "local"},
			open:   "http://127.0.0.1:7347/fleet",
		},
		{
			name:   "setup",
			target: TargetResult{URL: "https://head.example:7346/", Source: "setup", NeedsSetup: true},
			open:   "http://127.0.0.1:41234/_setup-testabcd/?t=abc",
		},
		{
			name:   "desk-tab",
			target: TargetResult{URL: "https://head.example:7346/", Source: "config"},
			tab:    deskTabID,
			open:   "http://127.0.0.1:45555/_desk-test9999/?t=xyz",
		},
		{
			name:   "integration-tab",
			target: TargetResult{URL: "https://head.example:7346/", Source: "config"},
			tab:    "console",
			open:   "http://127.0.0.1:7900/",
		},
	}
	for _, tc := range skipCases {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			got, fb := resolveStartupOpenURL(context.Background(), startupProbeOptions{
				Target:      tc.target,
				FlagTab:     tc.tab,
				InitialOpen: tc.open,
				Probe: func(context.Context, string) error {
					called = true
					return errors.New("should not be called")
				},
				Setup: newSetup(),
			})
			if called || fb || got != tc.open {
				t.Fatalf("%s: called=%v fallback=%v got=%q want=%q", tc.name, called, fb, got, tc.open)
			}
		})
	}

	// Explicit --tab linuxmice with remote target DOES probe.
	called := false
	_, fb := resolveStartupOpenURL(context.Background(), startupProbeOptions{
		Target:      TargetResult{URL: "https://head.example:7346/", Source: "config"},
		FlagTab:     primaryTabID,
		InitialOpen: "https://head.example:7346/",
		Probe: func(context.Context, string) error {
			called = true
			return context.DeadlineExceeded
		},
		Setup: newSetup(),
	})
	if !called || !fb {
		t.Fatalf("explicit primary tab should probe: called=%v fallback=%v", called, fb)
	}
}

func TestUnreachableHandlerSecurityAndActions(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "app.json")

	var probeErr error = errors.New(`<script>alert(1)</script><img src=x onerror="alert(2)"> remote down`)
	h := &setupHandler{
		configPath:   cfgPath,
		localURL:     "http://127.0.0.1:7347/fleet",
		initialURL:   "https://head.example:7346/",
		operatorURL:  "http://127.0.0.1:45555/_desk-test9999/",
		expectedHost: "127.0.0.1:41234",
		basePath:     "/_setup-test1234/",
		sessionToken: "test-session-token",
		csrfToken:    "test-csrf-token",
		probeRemote: func(context.Context, string) error {
			return probeErr
		},
	}
	h.setUnreachable("https://head.example:7346/", friendlyProbeError(probeErr))

	origin := "http://" + h.expectedHost
	base := h.basePath
	const wantCSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'"

	// 1. Path outside random basePath returns 404.
	req := httptest.NewRequest(http.MethodGet, origin+"/unreachable", nil)
	req.Host = h.expectedHost
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("outside basePath: status=%d want 404", rec.Code)
	}

	// 2. Unauthenticated GET to unreachable returns 401 and leaks zero secrets/state.
	req = httptest.NewRequest(http.MethodGet, origin+base+"unreachable", nil)
	req.Host = h.expectedHost
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized ||
		strings.Contains(rec.Body.String(), "test-csrf-token") ||
		strings.Contains(rec.Body.String(), "head.example") {
		t.Fatalf("unauth GET unreachable: status=%d body=%q", rec.Code, rec.Body.String())
	}

	// 3. Mint single-use launch URL -> exchanges ?t= for path-scoped HttpOnly SameSite=Strict cookie.
	launchURL, err := h.mintUnreachableLaunchURL()
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, launchURL, nil)
	req.Host = h.expectedHost
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != base+"unreachable" {
		t.Fatalf("launch exchange: status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != setupCookieName || cookies[0].Path != base || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected cookie: %+v", cookies)
	}
	sessCookie := cookies[0]

	// 4. Replaying single-use launch token is rejected 403.
	req = httptest.NewRequest(http.MethodGet, launchURL, nil)
	req.Host = h.expectedHost
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("replayed launch token: status=%d want 403", rec.Code)
	}

	// 5. Host mismatch is rejected 403.
	req = httptest.NewRequest(http.MethodGet, "http://evil.example"+base+"unreachable", nil)
	req.Host = "evil.example"
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("host mismatch: status=%d want 403", rec.Code)
	}

	// 6. Authenticated GET renders dark-amber MAGI retry UI with strict headers and auto-escaped error text.
	req = httptest.NewRequest(http.MethodGet, origin+base+"unreachable", nil)
	req.Host = h.expectedHost
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET unreachable: status=%d", rec.Code)
	}
	if rec.Header().Get("Content-Security-Policy") != wantCSP {
		t.Fatalf("CSP=%q, want %q", rec.Header().Get("Content-Security-Policy"), wantCSP)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" ||
		rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
		rec.Header().Get("Cache-Control") != "no-store" ||
		rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing security headers: %+v", rec.Header())
	}

	body := rec.Body.String()
	for _, want := range []string{
		"#050403", "#0c0a08", "#ff7a00", "--hazard", ":focus-visible", "prefers-reduced-motion",
		`meta name="lmice-app-setup"`,
		"Server unreachable",
		"https://head.example:7346/",
		"Retry now",
		"Open Operator (local)",
		"Switch server…",
		`href="` + base + `"`,
		`action="retry"`,
		`formaction="open-operator"`,
		"&lt;script&gt;alert(1)&lt;/script&gt;",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("unreachable HTML missing %q", want)
		}
	}
	// Raw unescaped HTML injection MUST NOT appear, and desk URL/tokens MUST NOT leak in DOM.
	for _, forbidden := range []string{`<script>alert(1)</script>`, `<img src=x`, "_desk-test9999"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("unreachable HTML unexpectedly contains %q", forbidden)
		}
	}

	// 7. POST retry security guards: GET -> 405, missing cookie -> 401, missing Origin -> 403, missing CSRF -> 403.
	req = httptest.NewRequest(http.MethodGet, origin+base+"retry", nil)
	req.Host = h.expectedHost
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET retry: status=%d want 405", rec.Code)
	}

	form := url.Values{"csrf": {"test-csrf-token"}}
	req = httptest.NewRequest(http.MethodPost, origin+base+"retry", strings.NewReader(form.Encode()))
	req.Host = h.expectedHost
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST retry without cookie: status=%d want 401", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, origin+base+"retry", strings.NewReader(form.Encode()))
	req.Host = h.expectedHost
	req.AddCookie(sessCookie)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST retry without Origin: status=%d want 403", rec.Code)
	}

	badForm := url.Values{"csrf": {"wrong-token"}}
	req = httptest.NewRequest(http.MethodPost, origin+base+"retry", strings.NewReader(badForm.Encode()))
	req.Host = h.expectedHost
	req.AddCookie(sessCookie)
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST retry with bad CSRF: status=%d want 403", rec.Code)
	}

	// 8. POST retry while still unreachable updates error and redirects 303 back to unreachable (PRG).
	probeErr = context.DeadlineExceeded
	req = httptest.NewRequest(http.MethodPost, origin+base+"retry", strings.NewReader(form.Encode()))
	req.Host = h.expectedHost
	req.AddCookie(sessCookie)
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != base+"unreachable" {
		t.Fatalf("POST retry failed probe: status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	_, updatedErr, _ := h.unreachableSnapshot()
	if !strings.Contains(strings.ToLower(updatedErr), "timed out") {
		t.Fatalf("updated unreachable error = %q, want timeout hint", updatedErr)
	}

	// 9. POST retry when server recovers redirects to target URL (when onNavigate is nil).
	probeErr = nil
	req = httptest.NewRequest(http.MethodPost, origin+base+"retry", strings.NewReader(form.Encode()))
	req.Host = h.expectedHost
	req.AddCookie(sessCookie)
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "https://head.example:7346/" {
		t.Fatalf("POST retry recovered (no onNavigate): status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// 10. POST retry with onNavigate wired calls onNavigate in-process and returns 200 transition HTML.
	navCh := make(chan string, 1)
	h.setUnreachable("https://head.example:7346/", "temporary outage")
	h.setOnNavigate(func(u string) { navCh <- u })
	req = httptest.NewRequest(http.MethodPost, origin+base+"retry", strings.NewReader(form.Encode()))
	req.Host = h.expectedHost
	req.AddCookie(sessCookie)
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST retry recovered (with onNavigate): status=%d", rec.Code)
	}
	select {
	case gotNav := <-navCh:
		if gotNav != "https://head.example:7346/" {
			t.Fatalf("onNavigate(%q), want https://head.example:7346/", gotNav)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for onNavigate")
	}

	// 11. POST open-operator enforces guards and invokes onOpenOperator.
	req = httptest.NewRequest(http.MethodPost, origin+base+"open-operator", strings.NewReader(badForm.Encode()))
	req.Host = h.expectedHost
	req.AddCookie(sessCookie)
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST open-operator bad CSRF: status=%d want 403", rec.Code)
	}

	opCh := make(chan struct{}, 1)
	h.setOnOpenOperator(func() { opCh <- struct{}{} })
	req = httptest.NewRequest(http.MethodPost, origin+base+"open-operator", strings.NewReader(form.Encode()))
	req.Host = h.expectedHost
	req.AddCookie(sessCookie)
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST open-operator: status=%d", rec.Code)
	}
	select {
	case <-opCh:
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for onOpenOperator")
	}

	// 12. Clicking Switch server… (GET basePath) works directly with the same session cookie.
	req = httptest.NewRequest(http.MethodGet, origin+base, nil)
	req.Host = h.expectedHost
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Choose your LinuxMice server") {
		t.Fatalf("Switch server link with unreachable session cookie: status=%d", rec.Code)
	}
}
