package gui

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A company fleet's head has no Tailscale: lmice https's nginx is its front,
// its workers under their own account (www-data on Debian). A machine on
// the fleet's WireGuard network asks to join through it and is named by
// the hub; another local account sending the same request is refused, and
// nginx counts only while its settings are root's (else a code could be
// made there and never used).
func TestAJoinAskOverTheFleetsWireGuardComesThroughNginx(t *testing.T) {
	s, state := joinBox(t)
	const proxy = 33
	nginxWorkerUID = func() (int, bool) { return proxy, true }
	fleetMachine = func(ip net.IP) (string, error) {
		if ip.String() == "10.78.0.5" {
			return "laptop", nil
		}
		return "", errors.New("no member holds it")
	}
	good := `{"code":"K7QM-X2PA","os":"windows","user":"alex"}`
	for _, c := range []struct {
		name, from string
		uid        int
		want       int
	}{
		{"another local account", "10.78.0.5", proxy + 1, 403},
		{"nginx, for an address no member holds", "10.78.0.6", proxy, 403},
		{"nginx, for the laptop", "10.78.0.5", proxy, 200},
	} {
		writeJoinCode(t, state, "K7QM-X2PA", time.Now().Add(time.Minute))
		joinLimit = &joinLimiter{seen: map[string][]time.Time{}}
		loopbackPeerUID = func(*http.Request) (int, bool) { return c.uid, true }
		w := joinCall(s, "POST", "/install/join", c.from, "application/json", good)
		if w.Code != c.want {
			t.Errorf("%s: %d %s", c.name, w.Code, w.Body)
		}
		if c.want == 200 {
			var got map[string]string
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got["name"] != "laptop" || got["fleet_key"] != joinTestPub {
				t.Errorf("%s: %s", c.name, w.Body)
			}
		}
	}
	// With nginx's account unknown, root (Tailscale Serve) and micedale's
	// own account are still the only proxies.
	nginxWorkerUID = func() (int, bool) { return 0, false }
	writeJoinCode(t, state, "K7QM-X2PA", time.Now().Add(time.Minute))
	joinLimit = &joinLimiter{seen: map[string][]time.Time{}}
	loopbackPeerUID = func(*http.Request) (int, bool) { return proxy, true }
	if w := joinCall(s, "POST", "/install/join", "10.78.0.5", "application/json", good); w.Code != 403 {
		t.Errorf("without nginx's account: %d", w.Code)
	}
}

// nginx's account is its settings' user line, read only from a file root
// owns and nobody else may write.
func TestNginxsAccountIsReadFromRootsSettingsOnly(t *testing.T) {
	linuxOnly(t, "nginx's settings")
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	for conf, ok := range map[string]bool{
		"user " + me.Username + ";\nworker_processes auto;\n":     true,
		"  user " + me.Username + " " + me.Username + ";\n":       true,
		"# user " + me.Username + ";\nworker_processes auto;\n":   false,
		"worker_processes auto;\n":                                false,
		"user no-such-account-lmice;\n":                           false,
		"user " + me.Username + "; include /tmp/x;\nuser root;\n": true,
	} {
		uid, got := nginxUser(conf)
		if got != ok || (ok && strings.TrimSpace(me.Uid) != itoa(uid)) {
			t.Errorf("%q: %d %v", conf, uid, got)
		}
	}
	// This test's own file is not root's: never taken, whatever it says.
	old := nginxConf
	t.Cleanup(func() { nginxConf = old })
	nginxConf = filepath.Join(t.TempDir(), "nginx.conf")
	if err := os.WriteFile(nginxConf, []byte("user "+me.Username+";\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if os.Getuid() != 0 {
		if _, ok := nginxWorkerUID(); ok {
			t.Fatal("a file another account owns named nginx's account")
		}
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// The hub read is the interface whose network holds the caller, passed to
// lmice server members as --private; none found leaves lmice's own default.
func TestTheHubMemberIsReadOnTheCallersInterface(t *testing.T) {
	linuxOnly(t, "lmice as an sh stand-in")
	dir := t.TempDir()
	fake := filepath.Join(dir, "lmice")
	calls := filepath.Join(dir, "calls")
	os.WriteFile(fake, []byte("#!/bin/sh\necho \"$*\" >> "+calls+"\necho '{\"members\":[{\"name\":\"laptop\",\"address\":\"172.20.0.5\"}]}'\n"), 0o755)
	t.Setenv("MICEDALE_LMICE", fake)
	old := hubInterface
	t.Cleanup(func() { hubInterface = old })
	hubInterface = func(ip net.IP) string {
		if ip.String() == "172.20.0.5" {
			return "corp-wg"
		}
		return ""
	}
	if name, err := hubMember(net.ParseIP("172.20.0.5")); err != nil || name != "laptop" {
		t.Fatal(name, err)
	}
	if _, err := hubMember(net.ParseIP("10.78.0.9")); err == nil {
		t.Fatal("an address no member holds was named")
	}
	raw, _ := os.ReadFile(calls)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 || !strings.HasSuffix(lines[0], "server members --format json --private corp-wg") || strings.Contains(lines[1], "--private") {
		t.Fatalf("calls:\n%s", raw)
	}
}
