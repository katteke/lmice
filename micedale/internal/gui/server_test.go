package gui

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The fleet's head reads its own server without root, so its setup check
// says unsupported; the Members button and panel stay on that page, as the
// members list needs no root (else the head's own GUI has no way to its
// members and their locations).
func TestMembersStayReachableWhenTheCheckNeedsRoot(t *testing.T) {
	start := strings.Index(fleetHTML, "function serverCheckPanel()")
	if start < 0 {
		t.Fatal("no serverCheckPanel")
	}
	body := fleetHTML[start:]
	line := body[strings.Index(body, `if (r.status !== "ok") return`):]
	line = line[:strings.Index(line, "\n")]
	for _, want := range []string{`data-server-members="${esc(r.device)}"`, "${serverMembersPanel()}"} {
		if !strings.Contains(line, want) {
			t.Errorf("the unsupported check lacks %s: %s", want, line)
		}
	}
}

// DNS rebinding: a page whose own name points at this machine reaches
// micedale under that name and is refused, on every route; addresses,
// localhost, Tailscale names, the public URL's name and the proxy's
// requests are answered.
func TestAnUnknownHostNameIsRefused(t *testing.T) {
	server := linuxmiceTestServer(t)
	old := loopbackPeerUID
	t.Cleanup(func() { loopbackPeerUID = old })
	loopbackPeerUID = func(*http.Request) (int, bool) { return os.Getuid(), true }
	send := func(host, remote, path string) int {
		r := httptest.NewRequest("GET", path, nil)
		r.Host, r.RemoteAddr = host, remote
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, r)
		return w.Code
	}
	for _, path := range []string{"/healthz", "/install/", "/signin", "/v1/session"} {
		if code := send("evil.example:7347", "127.0.0.1:5000", path); code != http.StatusMisdirectedRequest {
			t.Errorf("%s under a stranger's name from this machine's browser: %d", path, code)
		}
	}
	for _, host := range []string{"127.0.0.1:7347", "localhost:7347", "[::1]:7347", "100.64.0.1:7347", "box.tail1234.ts.net", "example.com"} {
		if code := send(host, "127.0.0.1:5000", "/healthz"); code != http.StatusOK {
			t.Errorf("%s: %d", host, code)
		}
	}
	// Tailscale Serve (root) forwards whatever name it serves under.
	loopbackPeerUID = func(*http.Request) (int, bool) { return 0, true }
	if code := send("gui.company.example", "127.0.0.1:5000", "/healthz"); code != http.StatusOK {
		t.Errorf("the proxy's name: %d", code)
	}
}

// A pairing starts from LinuxMice Passwords (JSON, an extension's Origin)
// or this GUI's own page; a form or another site's page cannot.
func TestPairingNeedsJSONFromTheExtension(t *testing.T) {
	server := linuxmiceTestServer(t)
	send := func(ctype, origin string) int {
		r := httptest.NewRequest("POST", "/v1/passwords/pair", strings.NewReader(`{"browser":"Firefox"}`))
		r.RemoteAddr = "100.64.0.42:1"
		if ctype != "" {
			r.Header.Set("Content-Type", ctype)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, r)
		return w.Code
	}
	for _, c := range []struct {
		ctype, origin string
		want          int
	}{
		{"text/plain", "", http.StatusForbidden},
		{"application/x-www-form-urlencoded", "https://evil.example", http.StatusForbidden},
		{"application/json", "https://evil.example", http.StatusForbidden},
		{"application/json", "moz-extension://1234", http.StatusOK},
		{"application/json", "chrome-extension://abcd", http.StatusOK},
		{"application/json", "", http.StatusOK},
	} {
		if code := send(c.ctype, c.origin); code != c.want {
			t.Errorf("%s from %q: %d, want %d", c.ctype, c.origin, code, c.want)
		}
	}
}

// A link from data (a component's address, a finder row) is http(s) only:
// javascript: and data: never become a link.
func TestLinksFromDataAreHTTPOnly(t *testing.T) {
	if strings.Contains(fleetHTML, `href="${esc(x.r.url)}"`) || !strings.Contains(fleetHTML, `href="${esc(httpURL(x.r.url))}"`) {
		t.Fatal("the finder's link does not pass httpURL")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed here: httpURL was not run")
	}
	fn := regexp.MustCompile(`    function httpURL\(value\) \{[^\n]*\n`).FindString(fleetHTML)
	if fn == "" {
		t.Fatal("the page has no httpURL")
	}
	out, err := exec.Command(node, "-e", fn+`console.log(JSON.stringify(["https://a.example/x", " HTTP://b.example", "javascript:alert(1)", "JaVaScRiPt:x", "data:text/html,x", "//evil.example", "", null].map(httpURL)))`).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != `["https://a.example/x","HTTP://b.example","","","","","",""]` {
		t.Fatalf("httpURL: %s", got)
	}
}

func call(server *Server, method, path, remote string, header map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = remote
	for key, value := range header {
		req.Header.Set(key, value)
	}
	w := httptest.NewRecorder()
	server.Handler().ServeHTTP(w, req)
	return w
}

func TestTheNetworkGuardAndTheSignInGate(t *testing.T) {
	server := linuxmiceTestServer(t)
	token := server.cfg.Token
	tailnet := "100.64.0.42:12345"
	cases := []struct {
		name   string
		method string
		path   string
		remote string
		header map[string]string
		want   int
	}{
		{"health from the LAN", "GET", "/healthz", "192.168.1.20:1", nil, http.StatusOK},
		{"health from the tailnet", "GET", "/healthz", tailnet, nil, http.StatusOK},
		{"the internet is refused", "GET", "/healthz", "8.8.8.8:1", nil, http.StatusForbidden},
		{"the page shell loads", "GET", "/fleet", tailnet, nil, http.StatusOK},
		{"the bare address goes to the page", "GET", "/", tailnet, nil, http.StatusFound},
		{"the sign-in page loads", "GET", "/signin", tailnet, nil, http.StatusOK},
		{"data needs a sign-in", "GET", "/v1/linuxmice/modules", tailnet, nil, http.StatusUnauthorized},
		{"the token as a bearer is enough", "GET", "/v1/session", tailnet, map[string]string{"Authorization": "Bearer " + token}, http.StatusOK},
		{"a wrong bearer is not", "GET", "/v1/session", tailnet, map[string]string{"Authorization": "Bearer " + strings.Repeat("x", len(token))}, http.StatusUnauthorized},
		// Tailscale Serve and nginx reach micedale from loopback, but say
		// who asked: never trusted as a local request.
		{"a proxied request is not local", "GET", "/v1/session", "127.0.0.1:5", map[string]string{"X-Forwarded-For": "100.64.0.9"}, http.StatusUnauthorized},
		{"an unknown path, signed in", "GET", "/dashboard", tailnet, map[string]string{"Authorization": "Bearer " + token}, http.StatusNotFound},
	}
	for _, c := range cases {
		w := call(server, c.method, c.path, c.remote, c.header)
		if w.Code != c.want {
			t.Errorf("%s: got %d, want %d: %s", c.name, w.Code, c.want, w.Body.String())
		}
		if c.want == http.StatusUnauthorized && w.Header().Get("X-LinuxMice-Signin") != "/signin" {
			t.Errorf("%s: a refused request should point the page at /signin", c.name)
		}
	}
	if got := call(server, "GET", "/", tailnet, nil).Header().Get("Location"); got != "/fleet" {
		t.Fatalf("/ should go to /fleet, got %q", got)
	}
	// A tab by its plain name opens that tab; anything else is not found.
	if got := call(server, "GET", "/vault", tailnet, nil).Header().Get("Location"); got != "/fleet#vault" {
		t.Fatalf("/vault should go to /fleet#vault, got %q", got)
	}
	if got := call(server, "GET", "/nosuchtab", tailnet, nil); got.Code == http.StatusFound {
		t.Fatalf("/nosuchtab redirected to %q", got.Header().Get("Location"))
	}
}

func TestTailnetScopeRefusesTheLAN(t *testing.T) {
	server := linuxmiceTestServer(t)
	server.cfg.Scope = "tailnet"
	if w := call(server, "GET", "/healthz", "192.168.1.20:1", nil); w.Code != http.StatusForbidden {
		t.Fatalf("LAN in tailnet scope: %d", w.Code)
	}
	if w := call(server, "GET", "/healthz", "100.64.0.42:1", nil); w.Code != http.StatusOK {
		t.Fatalf("tailnet in tailnet scope: %d", w.Code)
	}
	server.cfg.Scope = "loopback"
	if w := call(server, "GET", "/healthz", "100.64.0.42:1", nil); w.Code != http.StatusForbidden {
		t.Fatalf("tailnet in loopback scope: %d", w.Code)
	}
}

func TestTheTokenFileIsMadeOnceAndKeepsItsOtherLines(t *testing.T) {
	linuxOnly(t, "Unix file modes")
	t.Setenv("MICEDALE_TOKEN", "")
	path := filepath.Join(t.TempDir(), "conf", "micedale.env")
	first, err := EnsureToken(path)
	if err != nil || len(first) != 64 {
		t.Fatalf("first token %q, %v", first, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the token file must be 0600: %v %v", info.Mode(), err)
	}
	again, _ := EnsureToken(path)
	if again != first {
		t.Fatal("a second start must keep the token")
	}
	if err := os.WriteFile(path, []byte("MICEDALE_ACTIONS=1\nMICEDALE_TOKEN="+first+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	next := strings.Repeat("ab", 20)
	if err := SetToken(path, next); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "MICEDALE_ACTIONS=1\n") || strings.Contains(string(data), first) || readEnvValue(path, tokenKey) != next {
		t.Fatalf("set must replace only the token line: %q", data)
	}
	for _, bad := range []string{"short", strings.Repeat("a", 31), strings.Repeat("a", 40) + " x", strings.Repeat("a", 40) + "\"", strings.Repeat("a", 40) + "="} {
		if SetToken(path, bad) == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
	if readEnvValue(path, tokenKey) != next {
		t.Fatal("a refused token must leave the file alone")
	}
}

func TestTheEnvFileSetsSettingsButNotTheToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "micedale.env")
	body := "# comment\nMICEDALE_ACTIONS=1\nexport MICEDALE_SCOPE=\"tailnet\"\nMICEDALE_LISTEN=127.0.0.1:9\nMICEDALE_TOKEN=" + strings.Repeat("c", 64) + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MICEDALE_ACTIONS", "")
	os.Unsetenv("MICEDALE_ACTIONS")
	t.Setenv("MICEDALE_SCOPE", "")
	os.Unsetenv("MICEDALE_SCOPE")
	t.Setenv("MICEDALE_LISTEN", "127.0.0.1:8") // the environment wins
	t.Setenv("MICEDALE_TOKEN", "")
	os.Unsetenv("MICEDALE_TOKEN")
	if err := loadEnvFile(path); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("MICEDALE_ACTIONS") != "1" || os.Getenv("MICEDALE_SCOPE") != "tailnet" || os.Getenv("MICEDALE_LISTEN") != "127.0.0.1:8" {
		t.Fatalf("settings: actions %q scope %q listen %q", os.Getenv("MICEDALE_ACTIONS"), os.Getenv("MICEDALE_SCOPE"), os.Getenv("MICEDALE_LISTEN"))
	}
	if _, set := os.LookupEnv("MICEDALE_TOKEN"); set {
		t.Fatal("the token must not reach the environment, where lmice would inherit it")
	}
}

func TestThePagesAreNotKeptAcrossUpdates(t *testing.T) {
	server := linuxmiceTestServer(t)
	for _, path := range []string{"/fleet", "/signin"} {
		w := call(server, "GET", path, "100.64.0.42:1", nil)
		if cache := w.Header().Get("Cache-Control"); w.Code != http.StatusOK || (cache != "no-cache" && cache != "no-store") {
			t.Errorf("%s: %d, Cache-Control %q", path, w.Code, cache)
		}
		if w.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: a page with buttons that change things must not be framed", path)
		}
	}
}

func TestEveryPageButtonHasAPage(t *testing.T) {
	// setTab sends a page it does not know back to Attention, so a button
	// without an entry in PAGES can never be opened.
	buttons := regexp.MustCompile(`data-tab="([a-z-]+)"`).FindAllStringSubmatch(fleetHTML, -1)
	start := strings.Index(fleetHTML, "const PAGES = {")
	end := strings.Index(fleetHTML[start:], "\n    };")
	if start < 0 || end < 0 {
		t.Fatal("PAGES not found")
	}
	pages := fleetHTML[start : start+end]
	for _, button := range buttons {
		if !strings.Contains(pages, "\n      "+button[1]+": [") {
			t.Errorf("page button %q has no PAGES entry", button[1])
		}
	}
}

// The device page and the fleet file page show a device whose data stays on
// it (data = "local", ADR 0120), from lmice's own JSON (fleet status and
// fleet file give `data`).
func TestTheDataBoundaryIsShownOnTheDevicePages(t *testing.T) {
	for _, page := range []string{"function renderDevices", "function renderFleetFile"} {
		start := strings.Index(fleetHTML, page)
		if start < 0 {
			t.Fatalf("%s not found", page)
		}
		body := fleetHTML[start:]
		body = body[:strings.Index(body, "\n    }\n")]
		if !strings.Contains(body, "dataStays(d.data)") && !strings.Contains(body, `d.data === "local"`) {
			t.Errorf("%s does not show the data boundary", page)
		}
	}
}

// A copy onto a device whose data stays on it is planned first (lmice's -n
// plan, no change) and only then run with -y (ADR 0120).
func TestACopyOntoALocalDeviceIsPlannedBeforeItRuns(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "files-copy-plan", A: "server:~/report.pdf", B: "laptop:~/Downloads"})
	if err != nil || changes || strings.Join(args, " ") != "--dry-run --format json files copy server:~/report.pdf laptop:~/Downloads" {
		t.Fatalf("plan: %v %v %v", args, changes, err)
	}
	if _, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "files-copy-plan", A: "--yes", B: "laptop:~/Downloads"}); err == nil {
		t.Error("a flag is not a source")
	}
	if !strings.Contains(fleetHTML, `kind: "files-copy-plan"`) || !strings.Contains(fleetHTML, "dataStaysOn(f.to.device)") {
		t.Error("the Files page does not plan a copy onto a local device first")
	}
}
