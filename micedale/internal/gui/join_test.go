package gui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const joinTestPub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILvIPru4suMX6dVw0PP+yD3q5g2kLjtfmV8csLmGd00N lmice-fleet@gui"

// joinBox is an install site and a state folder of the test's own, a
// stand-in Tailscale, the fleet's names (homeserver), the proxy in front
// (as root, as Tailscale Serve runs), and a fresh limit.
func joinBox(t *testing.T) (*Server, string) {
	t.Helper()
	state := t.TempDir()
	site := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	t.Setenv("MICEDALE_INSTALL_DIR", site)
	files := map[string]string{
		"install.sh":  "#!/bin/sh\nLMICE_JOIN=${LMICE_JOIN:-}\necho rest\n",
		"install.ps1": "& {\n  $join = \"$env:LMICE_JOIN\"\n}\n",
		"fleet.pub":   joinTestPub + "\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(site, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	oldMachine, oldLimit, oldNames, oldPeer, oldNginx := fleetMachine, joinLimit, joinFleetNames, loopbackPeerUID, nginxWorkerUID
	t.Cleanup(func() {
		fleetMachine, joinLimit, joinFleetNames, loopbackPeerUID, nginxWorkerUID = oldMachine, oldLimit, oldNames, oldPeer, oldNginx
	})
	nginxWorkerUID = func() (int, bool) { return 0, false }
	joinLimit = &joinLimiter{seen: map[string][]time.Time{}}
	fleetMachine = func(ip net.IP) (string, error) {
		switch ip.String() {
		case "100.64.0.30":
			return "server2", nil
		case "100.64.0.31":
			return "WinPC-1", nil
		case "100.64.0.32":
			return "homeserver", nil
		case "100.64.0.33":
			return "bad_name", nil
		}
		return "", errors.New("unknown")
	}
	joinFleetNames = func(context.Context) ([]string, error) { return []string{"homeserver", "laptop-wsl"}, nil }
	loopbackPeerUID = func(*http.Request) (int, bool) { return 0, true }
	s := &Server{cfg: Config{Scope: "tailnet"}, mux: http.NewServeMux(), token: newTokenSource("", "")}
	s.routes()
	return s, state
}

func writeJoinCode(t *testing.T, state, code string, expires time.Time) string {
	t.Helper()
	dir := filepath.Join(state, "linuxmice", "join-codes")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, code+".json")
	body := fmt.Sprintf(`{"code":%q,"created":"2026-11-15T10:00:00Z","expires":%q}`, code, expires.UTC().Format(time.RFC3339))
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func joinCall(s *Server, method, path, from, ctype, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:50000"
	if from != "" {
		r.Header.Set("X-Forwarded-For", from)
	}
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

// The install line's script carries its code, only while the code is good;
// serving it does not use it up, and no sign-in is asked.
func TestTheJoinLineServesTheScriptWithItsCode(t *testing.T) {
	s, state := joinBox(t)
	path := writeJoinCode(t, state, "K7QM-X2PA", time.Now().Add(10*time.Minute))
	writeJoinCode(t, state, "AAAA-BBBB", time.Now().Add(-time.Minute))
	w := joinCall(s, "GET", "/install/join/K7QM-X2PA.sh", "100.64.0.30", "", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "\nLMICE_JOIN='K7QM-X2PA'\n") || strings.Contains(w.Body.String(), "${LMICE_JOIN:-}") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("sh: %d %q", w.Code, w.Body.String())
	}
	w = joinCall(s, "GET", "/install/join/K7QM-X2PA.ps1", "100.64.0.30", "", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "  $join = 'K7QM-X2PA'\n") {
		t.Fatalf("ps1: %d %q", w.Code, w.Body.String())
	}
	for _, p := range []string{"/install/join/AAAA-BBBB.sh", "/install/join/ZZZZ-ZZZZ.sh", "/install/join/K7QM-X2PA.txt", "/install/join/k7qm-x2pa.sh", "/install/join/K7QM-X2PA.sh/x"} {
		if w := joinCall(s, "GET", p, "100.64.0.30", "", ""); w.Code != 404 || strings.Contains(w.Body.String(), "K7QM") {
			t.Errorf("%s: %d %q", p, w.Code, w.Body.String())
		}
	}
	if w := joinCall(s, "POST", "/install/join/K7QM-X2PA.sh", "100.64.0.30", "", ""); w.Code == 200 {
		t.Errorf("POST to the script: %d", w.Code)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("serving used the code up")
	}
	// A site built before join codes says so, whatever the code.
	os.WriteFile(filepath.Join(os.Getenv("MICEDALE_INSTALL_DIR"), "install.sh"), []byte("#!/bin/sh\n"), 0o644)
	if w := joinCall(s, "GET", "/install/join/K7QM-X2PA.sh", "100.64.0.30", "", ""); w.Code != 404 || !strings.Contains(w.Body.String(), "lmice tools installer build") {
		t.Fatalf("old site: %d %q", w.Code, w.Body.String())
	}
}

// The ask is taken once, with a good code and plain words, under the name
// Tailscale gives the caller's address, never a fleet device's; every
// refusal is the same answer, except a fleet device's name.
func TestAJoinAskIsTakenOnceUnderTheCallersTailnetName(t *testing.T) {
	linuxOnly(t, "Unix file modes")
	s, state := joinBox(t)
	path := writeJoinCode(t, state, "K7QM-X2PA", time.Now().Add(10*time.Minute))
	writeJoinCode(t, state, "AAAA-BBBB", time.Now().Add(-time.Minute))
	ask := func(code, system, user string) string {
		raw, _ := json.Marshal(map[string]string{"code": code, "os": system, "user": user, "name": "ignored-name"})
		return string(raw)
	}
	good := ask("K7QM-X2PA", "linux", "alex")
	var refusal string
	for _, c := range []struct {
		name, from, body string
	}{
		{"another code", "100.64.0.30", ask("ZZZZ-ZZZZ", "linux", "alex")},
		{"an expired code", "100.64.0.30", ask("AAAA-BBBB", "linux", "alex")},
		{"a code in other letters", "100.64.0.30", ask("k7qm-x2pa", "linux", "alex")},
		{"a machine Tailscale does not know", "100.64.0.99", good},
		{"a tailnet name that is no plain name", "100.64.0.33", good},
		{"not a tailnet address", "192.168.1.5", good},
		{"no address", "", good},
		{"a user with a shell word", "100.64.0.30", ask("K7QM-X2PA", "linux", "alex;id")},
		{"a Windows name on Linux", "100.64.0.30", ask("K7QM-X2PA", "linux", "Alex.B")},
		{"a user read as an option", "100.64.0.30", ask("K7QM-X2PA", "windows", "-oProxyCommand=x")},
		{"another system", "100.64.0.30", ask("K7QM-X2PA", "plan9", "alex")},
		{"not JSON", "100.64.0.30", "code=K7QM-X2PA"},
	} {
		w := joinCall(s, "POST", "/install/join", c.from, "application/json", c.body)
		if w.Code != 403 {
			t.Errorf("%s: %d %s", c.name, w.Code, w.Body)
			continue
		}
		if refusal == "" {
			refusal = w.Body.String()
		}
		if w.Body.String() != refusal || strings.Contains(w.Body.String(), "K7QM") {
			t.Errorf("%s: the refusal says more: %s", c.name, w.Body)
		}
		joinLimit = &joinLimiter{seen: map[string][]time.Time{}}
	}
	if w := joinCall(s, "POST", "/install/join", "100.64.0.30", "text/plain", good); w.Code != 415 {
		t.Errorf("a form a web page could send: %d", w.Code)
	}
	// A fleet device's name: said to the machine, the code kept.
	if w := joinCall(s, "POST", "/install/join", "100.64.0.32", "application/json", good); w.Code != 409 || !strings.Contains(w.Body.String(), "homeserver is a fleet device's or server's name already") || !strings.Contains(w.Body.String(), "lmice fleet join homeserver") {
		t.Errorf("a fleet device's name: %d %s", w.Code, w.Body)
	}
	// Without the fleet's names, no ask is taken.
	joinFleetNames = func(context.Context) ([]string, error) { return nil, errors.New("no lmice") }
	if w := joinCall(s, "POST", "/install/join", "100.64.0.30", "application/json", good); w.Code != 503 {
		t.Errorf("without the fleet's names: %d %s", w.Code, w.Body)
	}
	joinFleetNames = func(context.Context) ([]string, error) { return []string{"homeserver"}, nil }
	if entries, _ := os.ReadDir(filepath.Join(state, "linuxmice", "join-requests")); len(entries) != 0 {
		t.Fatalf("a refused ask was kept: %v", entries)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("a refused ask used the code up")
	}
	w := joinCall(s, "POST", "/install/join", "100.64.0.30", "application/json", good)
	var answer map[string]string
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &answer) != nil || answer["fleet_key"] != joinTestPub || answer["name"] != "server2" || len(answer) != 2 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("the code still works after its use")
	}
	request := filepath.Join(state, "linuxmice", "join-requests", "server2.json")
	info, err := os.Stat(request)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("request: %v %v", info, err)
	}
	var kept map[string]string
	raw, _ := os.ReadFile(request)
	if json.Unmarshal(raw, &kept) != nil || kept["name"] != "server2" || kept["os"] != "linux" || kept["user"] != "alex" || kept["address"] != "100.64.0.30" || kept["asked"] == "" || len(kept) != 5 {
		t.Fatalf("request: %s", raw)
	}
	if w := joinCall(s, "POST", "/install/join", "100.64.0.30", "application/json", good); w.Code != 403 {
		t.Fatalf("a second use: %d", w.Code)
	}
	// A Windows PC's account may have capitals and dots; its name is its
	// tailnet name, in lower case, whatever it sends.
	writeJoinCode(t, state, "WWWW-XXXX", time.Now().Add(time.Minute))
	w = joinCall(s, "POST", "/install/join", "100.64.0.31", "application/json", ask("WWWW-XXXX", "windows", "Alex.B"))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"name": "winpc-1"`) {
		t.Fatalf("windows: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(filepath.Join(state, "linuxmice", "join-requests", "winpc-1.json")); err != nil {
		t.Fatal("the Windows ask is not under its tailnet name")
	}
}

// Over loopback, only the proxy (root) or micedale's own account may hand
// in an ask: another local account could send any X-Forwarded-For.
func TestAJoinAskOverLoopbackComesFromTheProxyOnly(t *testing.T) {
	s, state := joinBox(t)
	good := `{"code":"K7QM-X2PA","os":"linux","user":"alex"}`
	for _, c := range []struct {
		name string
		uid  int
		ok   bool
		want int
	}{
		{"another local account", os.Getuid() + 1000, true, 403},
		{"an account that cannot be told", 0, false, 403},
		{"micedale's own account", os.Getuid(), true, 200},
	} {
		writeJoinCode(t, state, "K7QM-X2PA", time.Now().Add(time.Minute))
		joinLimit = &joinLimiter{seen: map[string][]time.Time{}}
		loopbackPeerUID = func(*http.Request) (int, bool) { return c.uid, c.ok }
		if w := joinCall(s, "POST", "/install/join", "100.64.0.30", "application/json", good); w.Code != c.want {
			t.Errorf("%s: %d %s", c.name, w.Code, w.Body)
		}
	}
}

// /proc/net/tcp's addresses, and on Linux the real table: a loopback
// connection of this test's own is this account's.
func TestTheLoopbackPeerIsReadFromTheKernelsTable(t *testing.T) {
	for field, want := range map[string]string{"0100007F:1F9B": "127.0.0.1:8091", "00000000000000000000000001000000:0016": "[::1]:22", "0000000000000000FFFF00000100007F:1B5B": "127.0.0.1:7003"} {
		got, ok := procNetAddr(field)
		if !ok || got != netip.MustParseAddrPort(want) {
			t.Errorf("%s: %v %v, want %s", field, got, ok, want)
		}
	}
	for _, bad := range []string{"", "0100007F", "zz00007F:1F9B", "0100007F:XYZ"} {
		if _, ok := procNetAddr(bad); ok {
			t.Errorf("%q read", bad)
		}
	}
	// Only an established connection's line counts: a socket its owner
	// closed at once lingers as root's (FIN_WAIT2, TIME_WAIT).
	peer, gui := netip.MustParseAddrPort("127.0.0.1:50000"), netip.MustParseAddrPort("127.0.0.1:7347")
	line := func(state, uid string) string {
		return "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
			"   0: 0100007F:1CB3 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11111 1\n" +
			"   1: 0100007F:C350 0100007F:1CB3 " + state + " 00000000:00000000 00:00000000 00000000  " + uid + "        0 22222 1\n"
	}
	for _, c := range []struct {
		state, uid string
		ok         bool
	}{{"01", "1000", true}, {"01", "0", true}, {"05", "0", false}, {"06", "0", false}, {"08", "1000", false}} {
		uid, ok := peerUIDIn(line(c.state, c.uid), peer, gui)
		if ok != c.ok || (ok && fmt.Sprint(uid) != c.uid) {
			t.Errorf("state %s uid %s: %d %v", c.state, c.uid, uid, ok)
		}
	}
	if _, ok := peerUIDIn(line("01", "1000"), netip.MustParseAddrPort("127.0.0.1:50001"), gui); ok {
		t.Error("another connection's line was read")
	}
	if runtime.GOOS != "linux" {
		t.Skip("the table is Linux's")
	}
	got := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid, ok := loopbackPeerUID(r)
		got <- fmt.Sprint(uid, ok)
	}))
	defer server.Close()
	res, err := http.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if g := <-got; g != fmt.Sprint(os.Getuid(), true) {
		t.Fatalf("this test's own connection read as %s", g)
	}
}

// The join code goes to a browser signed in to the GUI only, straight in
// the answer: the device token and a local request are refused.
func TestAJoinCodeGoesToASignedInBrowserOnly(t *testing.T) {
	linuxOnly(t, "lmice as an sh stand-in")
	server := linuxmiceTestServer(t)
	dir := t.TempDir()
	fake := filepath.Join(dir, "lmice")
	os.WriteFile(fake, []byte("#!/bin/sh\necho \"$*\" >> "+filepath.Join(dir, "calls")+"\necho '{\"code\":\"K7QM-X2PA\",\"expires\":\"2026-11-15T12:00:00Z\",\"minutes\":15,\"lines\":{\"linux\":\"curl -fsSL https://gui/install/join/K7QM-X2PA.sh | sh\"}}'\n"), 0o755)
	t.Setenv("MICEDALE_LMICE", fake)
	t.Setenv("MICEDALE_ACTIONS", "1")
	t.Setenv("INVOCATION_ID", "")
	post := func(header map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/linuxmice/fleet-code", strings.NewReader(`{"os":"linux"}`))
		req.RemoteAddr = "127.0.0.1:5000"
		req.Host = "127.0.0.1:7347"
		req.Header.Set("Content-Type", "application/json")
		for k, v := range header {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, req)
		return w
	}
	if w := post(nil); w.Code != 403 {
		t.Fatalf("a local request: %d %s", w.Code, w.Body)
	}
	if w := post(map[string]string{"Authorization": "Bearer " + server.cfg.Token}); w.Code != 403 {
		t.Fatalf("the device token: %d %s", w.Code, w.Body)
	}
	if calls, _ := os.ReadFile(filepath.Join(dir, "calls")); len(calls) != 0 {
		t.Fatalf("lmice ran for a refused request: %s", calls)
	}
	token, err := server.sessions.add(storedSession{Subject: deviceSubject, How: "link"})
	if err != nil {
		t.Fatal(err)
	}
	w := post(map[string]string{"Cookie": sessionCookie + "=" + token})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "join/K7QM-X2PA.sh") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("signed in: %d %s", w.Code, w.Body)
	}
	if calls, _ := os.ReadFile(filepath.Join(dir, "calls")); strings.TrimSpace(string(calls)) != "fleet code --os linux -y -o json" {
		t.Fatalf("lmice ran: %s", calls)
	}
	if jobs := server.linuxmice.listJobs(); len(jobs) != 0 {
		t.Fatalf("the code went into a job record: %+v", jobs)
	}
	// Letting in, refusing and starting a fleet: a signed-in browser only.
	// Setting up a server as root (ufw, sshd) too.
	for _, body := range []string{`{"kind":"fleet-let-in","id":"server2"}`, `{"kind":"fleet-refuse","id":"server2"}`, `{"kind":"fleet-start","id":"server2"}`, `{"kind":"server-setup","device":"server2"}`} {
		kind := body
		req := httptest.NewRequest(http.MethodPost, "/v1/linuxmice/jobs", strings.NewReader(body))
		req.RemoteAddr = "127.0.0.1:5000"
		req.Host = "127.0.0.1:7347"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+server.cfg.Token)
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, req)
		if w.Code != 403 {
			t.Errorf("%s with the device token: %d %s", kind, w.Code, w.Body)
		}
	}
}

// Ten tries a minute from one address, at both routes together.
func TestJoinTriesAreLimitedPerAddress(t *testing.T) {
	s, state := joinBox(t)
	writeJoinCode(t, state, "K7QM-X2PA", time.Now().Add(10*time.Minute))
	for i := 0; i < joinPerMinute; i++ {
		if w := joinCall(s, "GET", "/install/join/ZZZZ-ZZZZ.sh", "100.64.0.30", "", ""); w.Code != 404 {
			t.Fatalf("try %d: %d", i, w.Code)
		}
	}
	if w := joinCall(s, "POST", "/install/join", "100.64.0.30", "application/json", `{"code":"K7QM-X2PA","name":"server2","os":"linux","user":"alex"}`); w.Code != 429 {
		t.Fatalf("the eleventh: %d", w.Code)
	}
	// Another address has its own.
	if w := joinCall(s, "GET", "/install/join/K7QM-X2PA.sh", "100.64.0.31", "", ""); w.Code != 200 {
		t.Fatalf("another address: %d", w.Code)
	}
	// A minute later, again.
	if !joinLimit.allow(net.ParseIP("100.64.0.30"), time.Now().Add(61*time.Second)) {
		t.Fatal("the limit does not pass")
	}
}

// The Devices page's and Start a fleet's buttons are lmice commands with
// fixed words; nothing else gets through.
func TestTheJoinButtonsRunFixedCommands(t *testing.T) {
	for _, c := range []struct {
		req  LinuxMiceJobRequest
		want string
	}{
		{LinuxMiceJobRequest{Kind: "fleet-code", A: "windows"}, ""},
		{LinuxMiceJobRequest{Kind: "fleet-let-in", ID: "server2"}, "fleet asked let-in server2 -y -o json"},
		{LinuxMiceJobRequest{Kind: "fleet-refuse", ID: "server2"}, "fleet asked refuse server2 -y -o json"},
		{LinuxMiceJobRequest{Kind: "fleet-let-in", ID: "-y"}, ""},
		{LinuxMiceJobRequest{Kind: "fleet-start", ID: "home", Items: []string{"gui", "releases", "runs:plugroot"}}, "fleet standalone --new --name home --gui --releases --runs plugroot -y -o json"},
		{LinuxMiceJobRequest{Kind: "fleet-start", ID: "home"}, "fleet standalone --new --name home -y -o json"},
		{LinuxMiceJobRequest{Kind: "fleet-start", ID: "--repo"}, ""},
		{LinuxMiceJobRequest{Kind: "fleet-start", ID: "home", Items: []string{"--repo x/y"}}, ""},
		{LinuxMiceJobRequest{Kind: "fleet-start", ID: "home", Items: []string{"runs:../x"}}, ""},
	} {
		args, changes, err := linuxmiceJobArgs(c.req)
		got := strings.Join(args, " ")
		if c.want == "" {
			if err == nil {
				t.Errorf("%+v: %s was taken", c.req, got)
			}
			continue
		}
		if err != nil || got != c.want || !changes {
			t.Errorf("%+v: %q %v %v", c.req, got, changes, err)
		}
	}
}
