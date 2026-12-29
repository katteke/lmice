package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAppDeskSessionPathScopedCookieBootstrapAndCSRF(t *testing.T) {
	home := t.TempDir()
	oldInfo := deskReadInfo
	t.Cleanup(func() { deskReadInfo = oldInfo })
	deskReadInfo = func(_ context.Context, _, _ string) (deskPublishInfo, error) {
		return deskPublishInfo{
			Device:          "test-pc",
			Version:         "2026.12.29-test",
			Checkout:        "/src/linuxmice",
			CheckoutVersion: "2026.12.29-test",
			GitHubRepo:      "acme/releases",
			SigningKeys:     []deskSigningKey{{Spec: "work/release-key", Vault: "work", Name: "release-key", Protected: true}},
		}, nil
	}

	var srv *httptest.Server
	var ds *deskServer
	var err error
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ds.routes().ServeHTTP(w, r)
	}))
	defer srv.Close()

	ds, err = newDeskServer(home, "lmice", srv.URL, deskPrefill{Action: "sudo", Target: "admin@10.78.0.1", Why: "test"})
	if err != nil {
		t.Fatal(err)
	}
	baseURL := ds.baseURL()
	if strings.Contains(baseURL, "?t=") || !strings.HasPrefix(ds.basePath, "/_desk-") {
		t.Fatalf("baseURL should be random path with no token: %q", baseURL)
	}

	bootstrapCh := make(chan string, 1)
	ds.onBootstrap = func(launchURL string) { bootstrapCh <- launchURL }

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// Wrong Host header (DNS rebinding) is refused 403 before any route runs.
	reqHost, _ := http.NewRequest(http.MethodGet, baseURL, nil)
	reqHost.Host = "evil.example:9999"
	resp, err := client.Do(reqHost)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad host should be 403: %v %v", err, resp)
	}
	resp.Body.Close()

	// Cross-origin no-cors fetch (Sec-Fetch-Mode: no-cors) cannot trigger bootstrap or mint a token.
	reqNoCors, _ := http.NewRequest(http.MethodGet, baseURL, nil)
	reqNoCors.Header.Set("Sec-Fetch-Mode", "no-cors")
	reqNoCors.Header.Set("Sec-Fetch-Dest", "empty")
	resp, err = client.Do(reqNoCors)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no-cors fetch should be 401: %v %v", err, resp)
	}
	resp.Body.Close()
	select {
	case got := <-bootstrapCh:
		t.Fatalf("no-cors fetch triggered bootstrap: %q", got)
	default:
	}

	// Top-level navigation triggers in-process bootstrap callback (never exposing token in HTTP body).
	reqNav, _ := http.NewRequest(http.MethodGet, baseURL, nil)
	reqNav.Header.Set("Sec-Fetch-Mode", "navigate")
	reqNav.Header.Set("Sec-Fetch-Dest", "document")
	resp, err = client.Do(reqNav)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("top-level nav bootstrap: %v %v", err, resp)
	}
	navBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var launchURL string
	select {
	case launchURL = <-bootstrapCh:
	case <-time.After(time.Second):
		t.Fatal("expected bootstrap callback")
	}
	if strings.Contains(string(navBody), "?t=") {
		t.Fatal("bootstrap HTTP response leaked launch token")
	}

	// HEAD on launch token is refused 405 and does not consume the token.
	reqHead, _ := http.NewRequest(http.MethodHead, launchURL, nil)
	resp, err = client.Do(reqHead)
	if err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("HEAD launch token should be 405: %v %v", err, resp)
	}
	resp.Body.Close()

	// Valid launch token sets path-scoped HttpOnly SameSite=Strict cookie and redirects to basePath.
	resp, err = client.Get(launchURL)
	if err != nil || resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != ds.basePath {
		t.Fatalf("valid launch: %v status=%d loc=%q", err, resp.StatusCode, resp.Header.Get("Location"))
	}
	cookies := resp.Cookies()
	resp.Body.Close()
	if len(cookies) != 1 || cookies[0].Name != ds.cookieName || cookies[0].Path != ds.basePath || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected cookie: %+v", cookies)
	}
	sessionCookie := cookies[0]

	// Replaying the same launch token WITHOUT the session cookie is rejected 401.
	resp, err = client.Get(launchURL)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed launch token without cookie should be 401, got %v %d", err, resp.StatusCode)
	}
	resp.Body.Close()

	// Authenticated GET baseURL serves HTML with fresh per-response script nonce and X-Frame-Options: DENY.
	getHTML := func() (string, string) {
		req, _ := http.NewRequest(http.MethodGet, baseURL, nil)
		req.AddCookie(sessionCookie)
		r, err := client.Do(req)
		if err != nil || r.StatusCode != http.StatusOK {
			t.Fatalf("auth root: %v %d", err, r.StatusCode)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		return string(b), r.Header.Get("Content-Security-Policy")
	}
	body1, csp1 := getHTML()
	body2, csp2 := getHTML()
	if !strings.Contains(body1, "<script nonce=") || !strings.Contains(body2, "<script nonce=") || body1 == body2 || csp1 == csp2 {
		t.Fatalf("expected fresh per-response CSP nonces: csp1=%q csp2=%q", csp1, csp2)
	}

	// Authenticated GET api/state returns CSRF token, signing keys, and prefill.
	req, _ := http.NewRequest(http.MethodGet, baseURL+"api/state", nil)
	req.AddCookie(sessionCookie)
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("state: %v %d", err, resp.StatusCode)
	}
	var st deskState
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if st.CSRFToken == "" || len(st.SigningKeys) != 1 || st.Prefill.Target != "admin@10.78.0.1" {
		t.Fatalf("unexpected state: %+v", st)
	}

	// POST with wrong Origin or CSRF is rejected 403.
	req, _ = http.NewRequest(http.MethodPost, baseURL+"api/sudo", strings.NewReader("{}"))
	req.AddCookie(sessionCookie)
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("X-LMICE-CSRF", st.CSRFToken)
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad origin should be 403, got %v %d", err, resp.StatusCode)
	}
	resp.Body.Close()

	req, _ = http.NewRequest(http.MethodPost, baseURL+"api/sudo", strings.NewReader("{}"))
	req.AddCookie(sessionCookie)
	req.Header.Set("Origin", srv.URL)
	req.Header.Set("X-LMICE-CSRF", "wrong")
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad csrf should be 403, got %v %d", err, resp.StatusCode)
	}
	resp.Body.Close()
}

func TestAppDeskSudoAndSignFlowsWithCanonicalHashChainedAudit(t *testing.T) {
	home := t.TempDir()
	auditPath := filepath.Join(home, "audit", "events.jsonl")
	t.Setenv("LINUXMICE_AUDIT_LOG", auditPath)

	for _, bad := range []string{"", "-oProxyCommand=calc", "-u@host", "user@host;id", "user@host space", "user@host\nfoo"} {
		if _, _, err := validateDeskSudoRequest(deskSudoRequest{Target: bad, Command: "id"}); err == nil {
			t.Errorf("accepted dangerous target %q", bad)
		}
	}
	if script := deskSudoRemoteScript("printf 'hi' && id"); !strings.Contains(script, "exec sudo -k -S -p '' -- sh -c 'printf '\"'\"'hi'\"'\"' && id'") {
		t.Fatalf("unexpected sudo script: %s", script)
	}

	oldSSH, oldPub, oldPush := deskRunSSH, deskRunPublish, deskRunPushGH
	t.Cleanup(func() {
		deskRunSSH, deskRunPublish, deskRunPushGH = oldSSH, oldPub, oldPush
	})
	deskRunSSH = func(_ context.Context, target, remoteScript string, password []byte, out io.Writer) (int, error) {
		_, _ = io.WriteString(out, "echoed supersec")
		_, _ = io.WriteString(out, "ret12345! on "+target+"\n")
		return 0, nil
	}
	pubCalls, pushCalls := 0, 0
	deskRunPublish = func(_ context.Context, _, key, checkout string, passphrase []byte, out io.Writer) (int, error) {
		pubCalls++
		_, _ = io.WriteString(out, "signed "+key+" from "+checkout+" pass vaultsec")
		_, _ = io.WriteString(out, "ret999!\n")
		return 0, nil
	}
	deskRunPushGH = func(_ context.Context, _ string, out io.Writer) (int, error) {
		pushCalls++
		_, _ = io.WriteString(out, "pushed releases\n")
		return 0, nil
	}

	var srv *httptest.Server
	var ds *deskServer
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ds.routes().ServeHTTP(w, r)
	}))
	defer srv.Close()
	ds, _ = newDeskServer(home, "lmice", srv.URL, deskPrefill{})
	baseURL := ds.baseURL()

	post := func(path string, body any) *http.Response {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, baseURL+path, bytes.NewReader(b))
		req.AddCookie(&http.Cookie{Name: ds.cookieName, Value: ds.cookieToken, Path: ds.basePath})
		req.Header.Set("Origin", srv.URL)
		req.Header.Set("X-LMICE-CSRF", ds.csrfToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	waitJob := func(id string) deskJobView {
		var view deskJobView
		for i := 0; i < 40; i++ {
			req, _ := http.NewRequest(http.MethodGet, baseURL+"api/job/"+id, nil)
			req.AddCookie(&http.Cookie{Name: ds.cookieName, Value: ds.cookieToken, Path: ds.basePath})
			r, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = json.NewDecoder(r.Body).Decode(&view)
			r.Body.Close()
			if view.Status != "running" {
				return view
			}
			time.Sleep(25 * time.Millisecond)
		}
		return view
	}

	// Newline in sudo password is rejected 400.
	resp := post("api/sudo", deskSudoRequest{Target: "admin@10.78.0.1", Command: "sshd -t", Password: "a\nb"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("newline sudo password: want 400, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Valid sudo run scrubs split secret, records reason in canonical hash-chained audit log.
	resp = post("api/sudo", deskSudoRequest{
		Target:   "admin@10.78.0.1",
		Command:  "sshd -t",
		Password: "supersecret12345!",
		Why:      "reload sshd config",
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("sudo status %d", resp.StatusCode)
	}
	var started map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&started)
	resp.Body.Close()
	view := waitJob(started["job_id"])
	if view.Status != "ok" || strings.Contains(view.Output, "supersecret12345!") || !strings.Contains(view.Output, "echoed *** on admin@10.78.0.1") {
		t.Fatalf("unexpected sudo view: %+v", view)
	}

	// Verify canonical changes.Event schema, SHA-256 prev hash chain, reason, and zero password leak.
	auditRaw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(auditRaw), "supersecret12345!") {
		t.Fatal("password leaked into audit log")
	}
	lines := strings.Split(strings.TrimSpace(string(auditRaw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 audit records (planned + success), got %d:\n%s", len(lines), auditRaw)
	}
	var ev1, ev2 deskAuditEvent
	if err := json.Unmarshal([]byte(lines[0]), &ev1); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &ev2); err != nil {
		t.Fatal(err)
	}
	sum1 := sha256.Sum256([]byte(strings.TrimSpace(lines[0])))
	wantPrev := hex.EncodeToString(sum1[:8])
	if ev1.Product != "LinuxMice" || ev1.Outcome != "planned" || !strings.Contains(ev1.Details["change"], "reload sshd config") {
		t.Fatalf("unexpected ev1: %+v", ev1)
	}
	if ev2.Outcome != "success" || ev2.Details["prev"] != wantPrev || !strings.Contains(ev2.Details["change"], "reload sshd config") {
		t.Fatalf("unexpected ev2 or broken prev chain (want %s): %+v", wantPrev, ev2)
	}

	// Valid sign + opt-in push scrubs split passphrase and invokes both hooks.
	resp = post("api/sign", deskSignRequest{Key: "work/release-key", Checkout: "/src/linuxmice", Passphrase: "vaultsecret999!", PushGitHub: true})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("sign status %d", resp.StatusCode)
	}
	started = nil
	_ = json.NewDecoder(resp.Body).Decode(&started)
	resp.Body.Close()
	view = waitJob(started["job_id"])
	if view.Status != "ok" || pubCalls != 1 || pushCalls != 1 || strings.Contains(view.Output, "vaultsecret999!") || !strings.Contains(view.Output, "pass ***") {
		t.Fatalf("unexpected sign view: %+v pub=%d push=%d", view, pubCalls, pushCalls)
	}
}

func TestAppDeskDiscoverTargetsAndBuiltinTab(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".config", "linuxmice", "fleet"), 0o700); err != nil {
		t.Fatal(err)
	}
	sshCfg := "Host *\n  ServerAliveInterval 60\nHost github-work\n  HostName github.com\nHost vps-head\n  HostName 10.78.0.1\n  User admin\n"
	if err := os.WriteFile(filepath.Join(home, ".ssh", "config"), []byte(sshCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	fleetToml := "[[device]]\nname = \"site-box\"\nssh = \"lmice@10.78.0.3\"\n"
	if err := os.WriteFile(filepath.Join(home, ".config", "linuxmice", "fleet", "acme.toml"), []byte(fleetToml), 0o600); err != nil {
		t.Fatal(err)
	}

	targets := discoverDeskSSHTargets(home)
	var list []string
	for _, x := range targets {
		list = append(list, x.Target)
	}
	joined := strings.Join(list, ",")
	if !strings.Contains(joined, "vps-head") || !strings.Contains(joined, "admin@10.78.0.3") || !strings.Contains(joined, "lmice@10.78.0.3") {
		t.Fatalf("missing expected targets: %+v", targets)
	}
	if strings.Contains(joined, "github-work") || strings.Contains(joined, "*") {
		t.Fatalf("should skip wildcard/github hosts: %+v", targets)
	}

	// DiscoverTabs includes built-in Operator tab, skips duplicate component id="desk", and honors enabled=false.
	compDir := filepath.Join(home, "components")
	if err := os.MkdirAll(compDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(compDir, "dup.toml"), []byte("id = \"example.dup\"\n[bridge.app_tab]\nid = \"desk\"\ndefault_url = \"http://127.0.0.1:9999/\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tabs := DiscoverTabs(context.Background(), "https://head.example:7346/", AppConfig{}, TabDiscoverOptions{
		ComponentDirs: []string{compDir},
		DeskURL:       "http://127.0.0.1:42000/_desk-abcd/",
		HealthChecker: func(context.Context, string) bool { return true },
	})
	if len(tabs) != 2 || tabs[1].ID != "desk" || tabs[1].Title != "Operator" || tabs[1].Source != "builtin" {
		t.Fatalf("unexpected tabs: %+v", tabs)
	}
	disabled := false
	tabsOff := DiscoverTabs(context.Background(), "https://head.example:7346/", AppConfig{
		Tabs: map[string]TabOverride{"desk": {Enabled: &disabled}},
	}, TabDiscoverOptions{DeskURL: "http://127.0.0.1:42000/_desk-abcd/"})
	if len(tabsOff) != 1 {
		t.Fatalf("expected desk tab disabled: %+v", tabsOff)
	}

	// SidebarOperatorScript gates on primary origin and injects Operator nav + Switch server… without any launch token.
	sb := SidebarOperatorScript("https://head.example:7346/", "http://127.0.0.1:42000/_desk-abcd/", "http://127.0.0.1:42001/")
	if !strings.Contains(sb, "https://head.example:7346") || !strings.Contains(sb, "lmice-app-operator-nav") || !strings.Contains(sb, "lmice-app-switch-server") || !strings.Contains(sb, "lmice-mode") || strings.Contains(sb, "?t=") {
		t.Fatalf("unexpected sidebar script: %s", sb)
	}
}

func TestAppDeskBinaryLookupFallback(t *testing.T) {
	oldFind := deskFindBinary
	t.Cleanup(func() { deskFindBinary = oldFind })

	// Uses gui.LinuxMiceBinary() when non-empty.
	deskFindBinary = func() string { return "/opt/bin/lmice" }
	if got := resolveDeskLmiceBinary("/other/lmice-app"); got != "/opt/bin/lmice" {
		t.Fatalf("resolveDeskLmiceBinary with gui hit = %q", got)
	}

	// Falls back to sibling binary next to exePath when gui.LinuxMiceBinary() returns "".
	deskFindBinary = func() string { return "" }
	dir := t.TempDir()
	sibName := "lmice"
	if filepath.Ext(os.Args[0]) == ".exe" {
		sibName = "lmice.exe"
	}
	sib := filepath.Join(dir, sibName)
	if err := os.WriteFile(sib, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := resolveDeskLmiceBinary(filepath.Join(dir, "lmice-app")); got != sib {
		t.Fatalf("resolveDeskLmiceBinary sibling fallback = %q, want %q", got, sib)
	}
}

func TestAppDeskRemoteVersionDriftAndSwitchServer(t *testing.T) {
	// Pure version comparison cases.
	cases := []struct {
		remote, local, checkout string
		wantRef                 string
		wantBehind              bool
	}{
		{"2026.12.20-aaa", "2026.12.29-bbb", "", "2026.12.29-bbb", true},
		{"2026.12.29-aaa", "2026.12.28-zzz", "2026.12.29-bbb", "2026.12.29-bbb", true},
		{"2026.12.29-bbb", "2026.12.29-bbb", "2026.12.29-bbb", "2026.12.29-bbb", false},
		{"2026.12.30-ccc", "2026.12.29-bbb", "", "2026.12.29-bbb", false},
		{"dev", "2026.12.29-bbb", "", "2026.12.29-bbb", false},
	}
	for _, tc := range cases {
		ref, behind := compareRemoteVersion(tc.remote, tc.local, tc.checkout)
		if ref != tc.wantRef || behind != tc.wantBehind {
			t.Errorf("compareRemoteVersion(%q, %q, %q) = (%q, %v), want (%q, %v)", tc.remote, tc.local, tc.checkout, ref, behind, tc.wantRef, tc.wantBehind)
		}
	}

	home := t.TempDir()
	oldInfo, oldProbe := deskReadInfo, deskProbeHealthz
	t.Cleanup(func() {
		deskReadInfo = oldInfo
		deskProbeHealthz = oldProbe
	})
	deskReadInfo = func(_ context.Context, _, _ string) (deskPublishInfo, error) {
		return deskPublishInfo{
			Device:          "workstation",
			Version:         "2026.12.29-new",
			CheckoutVersion: "2026.12.29-new",
			SigningKeys:     []deskSigningKey{},
		}, nil
	}
	probeCalls := 0
	deskProbeHealthz = func(_ context.Context, _ string) (string, error) {
		probeCalls++
		return "2026.12.20-old", nil
	}

	var srv *httptest.Server
	var ds *deskServer
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ds.routes().ServeHTTP(w, r)
	}))
	defer srv.Close()

	ds, _ = newDeskServer(home, "lmice", srv.URL, deskPrefill{})
	switched := make(chan struct{}, 1)
	ds.onSwitchServer = func() { switched <- struct{}{} }
	baseURL := ds.baseURL()

	// Loopback primary URL produces no remote drift probe.
	ds.setPrimaryURL("http://127.0.0.1:7347/fleet")
	req, _ := http.NewRequest(http.MethodGet, baseURL+"api/status", nil)
	req.AddCookie(&http.Cookie{Name: ds.cookieName, Value: ds.cookieToken, Path: ds.basePath})
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("status local: %v %v", err, resp)
	}
	var stLocal deskStatusSummary
	_ = json.NewDecoder(resp.Body).Decode(&stLocal)
	resp.Body.Close()
	if stLocal.RemoteHealth != nil || probeCalls != 0 {
		t.Fatalf("loopback URL should not probe remote: %+v calls=%d", stLocal.RemoteHealth, probeCalls)
	}

	// Remote primary URL probes /healthz once, flags behind=true, and serves second request from cache.
	ds.setPrimaryURL("https://head.example:7347/fleet")
	for i := 0; i < 2; i++ {
		req, _ := http.NewRequest(http.MethodGet, baseURL+"api/status", nil)
		req.AddCookie(&http.Cookie{Name: ds.cookieName, Value: ds.cookieToken, Path: ds.basePath})
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("status remote #%d: %v %v", i, err, resp)
		}
		var sum deskStatusSummary
		_ = json.NewDecoder(resp.Body).Decode(&sum)
		resp.Body.Close()
		if sum.RemoteHealth == nil || !sum.RemoteHealth.Reachable || !sum.RemoteHealth.Behind || sum.RemoteHealth.RemoteVersion != "2026.12.20-old" {
			t.Fatalf("unexpected remote health #%d: %+v", i, sum.RemoteHealth)
		}
	}
	if probeCalls != 1 {
		t.Fatalf("expected 1 cached healthz probe, got %d", probeCalls)
	}

	// Offline remote fails cleanly without blocking or failing api/status.
	deskProbeHealthz = func(_ context.Context, _ string) (string, error) {
		return "", io.EOF
	}
	reqOff, _ := http.NewRequest(http.MethodGet, baseURL+"api/status?force=1", nil)
	reqOff.AddCookie(&http.Cookie{Name: ds.cookieName, Value: ds.cookieToken, Path: ds.basePath})
	respOff, err := http.DefaultClient.Do(reqOff)
	if err != nil || respOff.StatusCode != http.StatusOK {
		t.Fatalf("offline remote status: %v %v", err, respOff)
	}
	var sumOff deskStatusSummary
	_ = json.NewDecoder(respOff.Body).Decode(&sumOff)
	respOff.Body.Close()
	if sumOff.RemoteHealth == nil || sumOff.RemoteHealth.Reachable || sumOff.RemoteHealth.Behind {
		t.Fatalf("expected reachable=false behind=false for offline remote: %+v", sumOff.RemoteHealth)
	}

	// POST api/switch-server enforces CSRF/Origin and invokes in-app switch callback.
	reqBad, _ := http.NewRequest(http.MethodPost, baseURL+"api/switch-server", strings.NewReader("{}"))
	reqBad.AddCookie(&http.Cookie{Name: ds.cookieName, Value: ds.cookieToken, Path: ds.basePath})
	reqBad.Header.Set("Origin", srv.URL)
	reqBad.Header.Set("X-LMICE-CSRF", "wrong")
	resp, _ = http.DefaultClient.Do(reqBad)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("switch-server bad CSRF: got %d, want 403", resp.StatusCode)
	}
	resp.Body.Close()

	reqOK, _ := http.NewRequest(http.MethodPost, baseURL+"api/switch-server", strings.NewReader("{}"))
	reqOK.AddCookie(&http.Cookie{Name: ds.cookieName, Value: ds.cookieToken, Path: ds.basePath})
	reqOK.Header.Set("Origin", srv.URL)
	reqOK.Header.Set("X-LMICE-CSRF", ds.csrfToken)
	resp, err = http.DefaultClient.Do(reqOK)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("switch-server ok: %v %v", err, resp)
	}
	resp.Body.Close()
	select {
	case <-switched:
	case <-time.After(time.Second):
		t.Fatal("expected onSwitchServer callback")
	}
}

func TestAppDeskLocalVaultMetadataGuardAndZeroLeak(t *testing.T) {
	home := t.TempDir()
	oldRead, oldAdd := deskReadVault, deskRunVaultAdd
	t.Cleanup(func() {
		deskReadVault = oldRead
		deskRunVaultAdd = oldAdd
	})

	deskReadVault = func(_ context.Context, _ string) (deskVaultStatus, error) {
		return deskVaultStatus{
			Ready:       true,
			Vaults:      []string{"personal", "work"},
			Protected:   []string{"personal"},
			Agents:      map[string]string{"personal": "never", "work": "use"},
			AgentsVault: "work",
			Entries: []deskVaultEntry{
				{Vault: "personal", Name: "ssh-pass", Kind: "login", User: "admin"},
				{Vault: "work", Name: "api-token", Kind: "token", Domains: []string{"api.example.com"}, AgentsMay: []string{"http"}},
			},
		}, nil
	}

	var gotSpec, gotUses string
	var gotSecretLen int
	deskRunVaultAdd = func(_ context.Context, _, spec, user string, domains []string, uses string, secret []byte) (string, error) {
		gotSpec = spec
		gotUses = uses
		gotSecretLen = len(secret)
		// Simulate an accidental echo of the secret value to verify scrubbing.
		return "added " + spec + " with value " + string(secret), nil
	}

	var srv *httptest.Server
	var ds *deskServer
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ds.routes().ServeHTTP(w, r)
	}))
	defer srv.Close()
	ds, _ = newDeskServer(home, "lmice", srv.URL, deskPrefill{})
	baseURL := ds.baseURL()

	// Unauthenticated GET api/vault is refused 401.
	resp, err := http.Get(baseURL + "api/vault")
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth api/vault: %v %v", err, resp)
	}
	resp.Body.Close()

	// Authenticated GET api/vault returns metadata only.
	req, _ := http.NewRequest(http.MethodGet, baseURL+"api/vault", nil)
	req.AddCookie(&http.Cookie{Name: ds.cookieName, Value: ds.cookieToken, Path: ds.basePath})
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("auth api/vault: %v %v", err, resp)
	}
	var vs deskVaultStatus
	if err := json.NewDecoder(resp.Body).Decode(&vs); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !vs.Ready || len(vs.Vaults) != 2 || len(vs.Protected) != 1 || vs.Protected[0] != "personal" || len(vs.Entries) != 2 {
		t.Fatalf("unexpected vault status: %+v", vs)
	}

	postVault := func(body deskVaultAddRequest) (int, string) {
		b, _ := json.Marshal(body)
		r, _ := http.NewRequest(http.MethodPost, baseURL+"api/vault/add", bytes.NewReader(b))
		r.AddCookie(&http.Cookie{Name: ds.cookieName, Value: ds.cookieToken, Path: ds.basePath})
		r.Header.Set("Origin", srv.URL)
		r.Header.Set("X-LMICE-CSRF", ds.csrfToken)
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return res.StatusCode, string(raw)
	}

	// Protected vault with --uses is rejected 400 and never calls deskRunVaultAdd.
	code, body := postVault(deskVaultAddRequest{
		Vault:  "personal",
		Name:   "new-key",
		Secret: "topsecret-never-leak!",
		Uses:   "http,run",
	})
	if code != http.StatusBadRequest || !strings.Contains(body, "protected vault") || !strings.Contains(body, "lmice vault run") || strings.Contains(body, "topsecret-never-leak!") {
		t.Fatalf("protected --uses guard: code=%d body=%q", code, body)
	}
	if gotSpec != "" {
		t.Fatalf("protected --uses should not invoke add, got %q", gotSpec)
	}

	// Protected vault without --uses succeeds and scrubs any echoed secret from response.
	code, body = postVault(deskVaultAddRequest{
		Vault:  "personal",
		Name:   "new-key",
		Secret: "topsecret-never-leak!",
	})
	if code != http.StatusOK || gotSpec != "personal/new-key" || gotUses != "" || gotSecretLen == 0 {
		t.Fatalf("protected add: code=%d spec=%q uses=%q len=%d body=%q", code, gotSpec, gotUses, gotSecretLen, body)
	}
	if strings.Contains(body, "topsecret-never-leak!") || !strings.Contains(body, "***") {
		t.Fatalf("secret leaked or not scrubbed in response: %q", body)
	}

	// Unprotected vault with --uses passes validated uses cleanly.
	code, body = postVault(deskVaultAddRequest{
		Vault:  "work",
		Name:   "ci-token",
		Secret: "agent-secret-42",
		Domain: "api.example.com",
		Uses:   "http,run",
	})
	if code != http.StatusOK || gotSpec != "work/ci-token" || gotUses != "http,run" || strings.Contains(body, "agent-secret-42") {
		t.Fatalf("unprotected add: code=%d spec=%q uses=%q body=%q", code, gotSpec, gotUses, body)
	}
}

func TestAppDeskVaultAddPipesStdinOnlyAndWipesSecret(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	bin := filepath.Join(dir, "fake-lmice")
	if filepath.Ext(os.Args[0]) == ".exe" {
		bin += ".exe"
	}
	stub := `package main
import (
	"fmt"
	"io"
	"os"
	"strings"
)
func main() {
	secret := os.Getenv("LMICE_VAULT_ADD_EXPECT")
	for _, a := range os.Args {
		if strings.Contains(a, secret) {
			fmt.Fprintln(os.Stderr, "secret appeared in argv")
			os.Exit(11)
		}
	}
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, "LMICE_VAULT_ADD_EXPECT=") {
			continue
		}
		if strings.Contains(e, secret) {
			fmt.Fprintln(os.Stderr, "secret appeared in env")
			os.Exit(12)
		}
	}
	raw, _ := io.ReadAll(os.Stdin)
	if strings.TrimRight(string(raw), "\r\n") != secret {
		fmt.Fprintf(os.Stderr, "stdin mismatch: got len %d\n", len(raw))
		os.Exit(13)
	}
	fmt.Printf("stored %s (echo %s)\n", strings.Join(os.Args[1:], " "), secret)
}
`
	if err := os.WriteFile(src, []byte(stub), 0o600); err != nil {
		t.Fatal(err)
	}
	build := exec.Command("go", "build", "-o", bin, src)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build stub lmice: %v\n%s", err, out)
	}

	secretStr := "stdin-only-secret-xyz987"
	t.Setenv("LMICE_VAULT_ADD_EXPECT", secretStr)
	secretBuf := []byte(secretStr)

	detail, err := deskExecVaultAdd(context.Background(), bin, "work/ci-token", "bot", []string{"api.example.com"}, "http,run", secretBuf)
	if err != nil {
		t.Fatalf("deskExecVaultAdd: %v", err)
	}
	for i, b := range secretBuf {
		if b != 0 {
			t.Fatalf("secretBuf[%d] = %d, want wiped to 0", i, b)
		}
	}
	if strings.Contains(detail, secretStr) || !strings.Contains(detail, "***") {
		t.Fatalf("expected scrubbed output without secret, got %q", detail)
	}
	if !strings.Contains(detail, "vault add work/ci-token --user=bot --domain api.example.com --uses http,run -y") {
		t.Fatalf("unexpected argv passed to lmice: %q", detail)
	}
}

func TestAppDeskUIResponsiveA11yThemeAndVaultMarkup(t *testing.T) {
	checks := []string{
		`id="navToggle"`,
		`aria-controls="sidebar"`,
		`id="modeToggle"`,
		`localStorage.getItem(key)`,
		`"lmice-mode"`,
		`:root[data-mode="night"]`,
		`:focus-visible`,
		`prefers-reduced-motion`,
		`id="jobLog" aria-live="polite"`,
		`id="switchServerBtn"`,
		`Switch server…`,
		`data-fleet-tab="servers"`,
		`data-fleet-tab="windows"`,
		`This PC's local vault`,
		`id="vaultSecret"`,
		`type="password"`,
		`id="vaultUses"`,
		`id="vaultProtectedNote"`,
		`lmice vault run`,
		`id="remoteDriftPill"`,
	}
	for _, want := range checks {
		if !strings.Contains(deskUIHTML, want) {
			t.Errorf("desk_ui.html missing expected feature/a11y marker: %q", want)
		}
	}
}
