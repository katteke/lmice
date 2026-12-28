package gui

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const reachTestKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILvIPru4suMX6dVw0PP+yD3q5g2kLjtfmV8csLmGd00N lmice-reach@pc1"

// A PC hands in its own key through Tailscale Serve; nothing else is taken.
func TestAPCHandsInItsOwnKeyOnly(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	old, oldApprove := fleetMachine, reachApprove
	t.Cleanup(func() { fleetMachine, reachApprove = old, oldApprove })
	approved := []string{}
	reachApprove = func(_ context.Context, name string) (bool, string) {
		approved = append(approved, name)
		return name == "pc1", "stand-in"
	}
	fleetMachine = func(ip net.IP) (string, error) {
		switch ip.String() {
		case "100.64.0.30":
			return "pc1", nil
		case "100.64.0.9":
			return "winlaptop", nil
		}
		return "", errors.New("unknown")
	}
	// Tailscale Serve (root) proxies from loopback.
	oldPeer := loopbackPeerUID
	t.Cleanup(func() { loopbackPeerUID = oldPeer })
	loopbackPeerUID = func(*http.Request) (int, bool) { return 0, true }
	// The whole server as it runs: its sign-in check lets this route by.
	s := &Server{cfg: Config{Scope: "tailnet"}, mux: http.NewServeMux(), token: newTokenSource("", "")}
	s.routes()
	handler := s.Handler()
	send := func(method, from, ctype, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/install/reach", strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:50000"
		if from != "" {
			r.Header.Set("X-Forwarded-For", from)
		}
		if ctype != "" {
			r.Header.Set("Content-Type", ctype)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	body := `{"name": "PC1", "key": "` + reachTestKey + `"}`
	for _, c := range []struct {
		name, method, from, ctype, body string
		want                            int
	}{
		{"another machine under its name", "POST", "100.64.0.9", "application/json", body, 403},
		// The caller's own entry first, the proxy's (the real caller) last.
		{"a forged first entry", "POST", "100.64.0.30, 100.64.0.9", "application/json", body, 403},
		{"not a tailnet address", "POST", "192.168.1.5", "application/json", body, 403},
		{"no address at all", "POST", "", "application/json", body, 403},
		{"a form a web page could send", "POST", "100.64.0.30", "text/plain", body, 415},
		{"not an ed25519 key", "POST", "100.64.0.30", "application/json", `{"name": "pc1", "key": "ssh-rsa AAAAB3 x"}`, 400},
		{"a second line", "POST", "100.64.0.30", "application/json", `{"name": "pc1", "key": "` + reachTestKey + `\nssh-ed25519 AAAA"}`, 400},
		{"GET", "GET", "100.64.0.30", "", "", 405},
	} {
		if w := send(c.method, c.from, c.ctype, c.body); w.Code != c.want {
			t.Errorf("%s: %d %s, want %d", c.name, w.Code, w.Body, c.want)
		}
	}
	if entries, _ := os.ReadDir(ReachRequestDir()); len(entries) != 0 {
		t.Fatalf("a refused request was kept: %v", entries)
	}
	w := send("POST", "100.64.0.30", "application/json", body)
	var answer map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &answer) != nil || answer["let_in"] != true || answer["next"] != nil || len(approved) != 1 {
		t.Fatalf("%d %s %v", w.Code, w.Body, approved)
	}
	raw, err := os.ReadFile(filepath.Join(ReachRequestDir(), "pc1.json"))
	var kept map[string]string
	if err != nil || json.Unmarshal(raw, &kept) != nil || kept["key"] != reachTestKey || kept["from"] != "100.64.0.30" || kept["machine"] != "pc1" {
		t.Fatalf("kept: %s %v", raw, err)
	}
	// Sent again: the same request, no copy beside it.
	send("POST", "100.64.0.30", "application/json", body)
	if entries, _ := os.ReadDir(ReachRequestDir()); len(entries) != 1 {
		t.Fatalf("entries: %v", entries)
	}
}

// A company fleet without Tailscale: a PC on the fleet's WireGuard network
// hands in its key under the name the hub gives its address; one the hub
// does not name, or another member's name, is refused.
func TestAPCOnTheFleetsWireGuardHandsInItsKey(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	old, oldApprove := fleetMachine, reachApprove
	t.Cleanup(func() { fleetMachine, reachApprove = old, oldApprove })
	reachApprove = func(context.Context, string) (bool, string) { return false, "stand-in" }
	fleetMachine = func(ip net.IP) (string, error) {
		if ip.String() == "10.78.0.5" {
			return "laptop", nil
		}
		return "", errors.New("no member holds it")
	}
	s := &Server{cfg: Config{Scope: "private"}, mux: http.NewServeMux(), token: newTokenSource("", "")}
	s.routes()
	handler := s.Handler()
	send := func(from, name string) int {
		r := httptest.NewRequest("POST", "/install/reach", strings.NewReader(`{"name": "`+name+`", "key": "`+reachTestKey+`"}`))
		r.RemoteAddr = from + ":50000"
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	if code := send("10.78.0.6", "laptop"); code != 403 {
		t.Fatalf("an address no member holds: %d", code)
	}
	if code := send("10.78.0.5", "other"); code != 403 {
		t.Fatalf("another name: %d", code)
	}
	if code := send("10.78.0.5", "laptop"); code != 200 {
		t.Fatalf("the member itself: %d", code)
	}
	raw, err := os.ReadFile(filepath.Join(ReachRequestDir(), "laptop.json"))
	if err != nil || !strings.Contains(string(raw), `"from": "10.78.0.5"`) {
		t.Fatalf("kept: %s %v", raw, err)
	}
	// The real lookup asks nobody about an address on no network of the
	// fleet's.
	fleetMachine = old
	if _, err := fleetMachine(net.ParseIP("8.8.8.8")); err == nil || !strings.Contains(err.Error(), "no network of the fleet's") {
		t.Fatalf("a public address: %v", err)
	}
}

// fleet reach's report, when a device did not let the key in, is what the
// answer says: on a head, the owner's lines for root's file.
func TestReachNotLetInNamesTheOwnersLines(t *testing.T) {
	data := json.RawMessage(`{"pc":"laptop","devices":[{"device":"head","state":"root","detail":"head: the owner's: sudo -v, then sudo tee -a /etc/ssh/authorized_keys/lmice"},{"device":"box","state":"added","detail":"x"}]}`)
	got := reachNotLetIn(data)
	if !strings.Contains(got, "head (root)") || !strings.Contains(got, "sudo tee -a /etc/ssh/authorized_keys/lmice") || strings.Contains(got, "box") {
		t.Errorf("%q", got)
	}
	if reachNotLetIn(nil) != "" || reachNotLetIn(json.RawMessage(`{"devices":[{"device":"a","state":"already"}]}`)) != "" {
		t.Error("nothing to say")
	}
}

// A Windows PC of the fleet is told to be made a controller, as plain
// fleet reach refuses a fleet device; another PC keeps the one-way line.
func TestAFleetPCIsToldToBecomeAController(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	old, oldApprove := fleetMachine, reachApprove
	t.Cleanup(func() { fleetMachine, reachApprove = old, oldApprove })
	reachApprove = func(_ context.Context, name string) (bool, string) {
		if name == "pc1" {
			return false, "a Windows PC of the fleet: a person on the controller makes it a second controller with lmice fleet reach pc1 --controller -y"
		}
		return false, "waits for a person on the controller (not in the fleet file's reach_auto)"
	}
	fleetMachine = func(ip net.IP) (string, error) {
		return map[string]string{"100.64.0.30": "pc1", "100.64.0.31": "laptop"}[ip.String()], nil
	}
	oldPeer := loopbackPeerUID
	t.Cleanup(func() { loopbackPeerUID = oldPeer })
	loopbackPeerUID = func(*http.Request) (int, bool) { return 0, true }
	s := &Server{cfg: Config{Scope: "tailnet"}, mux: http.NewServeMux(), token: newTokenSource("", "")}
	s.routes()
	for from, want := range map[string]string{"100.64.0.30": "lmice fleet reach pc1 --controller -y", "100.64.0.31": "lmice fleet reach laptop -y"} {
		name := map[string]string{"100.64.0.30": "pc1", "100.64.0.31": "laptop"}[from]
		r := httptest.NewRequest("POST", "/install/reach", strings.NewReader(`{"name": "`+name+`", "key": "`+reachTestKey+`"}`))
		r.RemoteAddr = "127.0.0.1:50000"
		r.Header.Set("X-Forwarded-For", from)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		var answer struct{ Next string }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &answer) != nil || answer.Next != want {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	// Another local account names any address in X-Forwarded-For: not
	// taken (only the proxy's or micedale's own account counts).
	loopbackPeerUID = func(*http.Request) (int, bool) { return 4242, true }
	r := httptest.NewRequest("POST", "/install/reach", strings.NewReader(`{"name": "laptop", "key": "`+reachTestKey+`"}`))
	r.RemoteAddr = "127.0.0.1:50000"
	r.Header.Set("X-Forwarded-For", "100.64.0.31")
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("another account's X-Forwarded-For taken: %d %s", w.Code, w.Body)
	}
	if got := reachNext("pc1", "made by hand: lmice fleet reach pc2 --controller -y"); got != "lmice fleet reach pc1 -y" {
		t.Fatalf("another PC's line taken: %s", got)
	}
}
