package gui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoopbackAddress(t *testing.T) {
	for _, tc := range []struct {
		listen, want string
		ok           bool
	}{
		{"127.0.0.1:7347", "127.0.0.1:7347", true},
		{"localhost:7347", "localhost:7347", true},
		{"[::1]:7347", "[::1]:7347", true},
		{"0.0.0.0:7347", "127.0.0.1:7347", true},
		{":7347", "127.0.0.1:7347", true},
		{"[::]:7347", "127.0.0.1:7347", true},
		// Another address: a request to it is not a loopback request.
		{"192.0.2.10:7347", "", false},
		{"box.example:7347", "", false},
		{"127.0.0.1:0", "", false},
		{"127.0.0.1", "", false},
		{"", "", false},
	} {
		got, ok := LoopbackAddress(tc.listen)
		if got != tc.want || ok != tc.ok {
			t.Errorf("LoopbackAddress(%q) = %q, %v; want %q, %v", tc.listen, got, ok, tc.want, tc.ok)
		}
	}
}

func TestRunningGUITakesOnlyMicedalesAnswer(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
		want       bool
	}{
		{"micedale", `{"ok":true,"version":"1.2.3"}`, http.StatusOK, true},
		{"another program", `<html>hello</html>`, http.StatusOK, false},
		{"not ok", `{"ok":false,"version":"1.2.3"}`, http.StatusOK, false},
		{"no version", `{"ok":true}`, http.StatusOK, false},
		{"an error", `{"ok":true,"version":"1.2.3"}`, http.StatusInternalServerError, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/healthz" {
					http.NotFound(w, r)
					return
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			addr := strings.TrimPrefix(srv.URL, "http://")
			got := RunningGUI(context.Background(), addr, srv.Client())
			if (got != "") != tc.want || (tc.want && got != srv.URL) {
				t.Fatalf("RunningGUI = %q, want found=%v (%s)", got, tc.want, srv.URL)
			}
		})
	}
}

func TestRunningGUIAsksOnlyLoopback(t *testing.T) {
	asked := false
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		asked = true
		return nil, context.Canceled
	})}
	if got := RunningGUI(context.Background(), "192.0.2.10:7347", client); got != "" || asked {
		t.Fatalf("RunningGUI asked another address: %q, asked=%v", got, asked)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestStartLocalServesOnLoopbackAndStops(t *testing.T) {
	dir := t.TempDir()
	setTestHome(t, dir)
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
	// No lmice here: the views it would keep warm are not made.
	t.Setenv("MICEDALE_LMICE", filepath.Join(dir, "no-lmice"))
	cfg := Config{
		Listen:  "192.0.2.10:7347", // replaced by the app's own port
		EnvFile: filepath.Join(dir, "micedale.env"),
		DataDir: filepath.Join(dir, "data"),
		Scope:   "loopback",
		Token:   strings.Repeat("t", 40),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	base, done, err := StartLocal(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(base, "http://127.0.0.1:") || strings.HasSuffix(base, ":7347") {
		t.Fatalf("base = %q, want a loopback port of its own", base)
	}
	addr := strings.TrimPrefix(base, "http://")
	if got := RunningGUI(ctx, addr, nil); got != base {
		t.Fatalf("its /healthz: RunningGUI = %q, want %q", got, base)
	}
	// The window is a direct loopback client: the page's API answers it
	// without a sign-in, exactly as it answers a browser on this machine.
	req, _ := http.NewRequest(http.MethodGet, base+"/v1/session", nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		t.Fatalf("/v1/session from loopback: %d", resp.StatusCode)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve after cancel: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not stop")
	}
}
