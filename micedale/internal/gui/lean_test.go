package gui

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// leanStandIn is an lmice that counts its runs and answers each with its
// own arguments; a run whose arguments hold FAIL answers as lmice fails.
func leanStandIn(t *testing.T) (counter string) {
	t.Helper()
	linuxOnly(t, "lmice as an sh stand-in")
	dir := t.TempDir()
	counter = filepath.Join(dir, "runs")
	fake := filepath.Join(dir, "lmice")
	script := "#!/bin/sh\necho \"$*\" >> " + counter + "\n" +
		"case \"$*\" in *FAIL*|ports*) printf '{\"error\":{\"code\":\"failed\",\"message\":\"laptop is offline\",\"hint\":\"lmice fleet status\"}}'; exit 1;; esac\n" +
		"case \"$1\" in gui) printf '{\"device\":\"laptop\",\"fleets\":[]}'; exit 0;; esac\n" +
		"printf '{\"schema_version\":\"test.v1\",\"args\":\"%s\",\"pad\":\"%0900d\"}' \"$*\" 0\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MICEDALE_LMICE", fake)
	t.Setenv("MICEDALE_RUNNER", "direct")
	return counter
}

func leanRuns(counter string) []string {
	b, _ := os.ReadFile(counter)
	return strings.Fields(strings.ReplaceAll(strings.TrimSpace(string(b)), " ", "_"))
}

// A restart makes only the warm views with no answer kept within their
// cycle: a roll starts no lmice for views a page can be shown from at once.
func TestWarmSkipsViewsKeptOnDisk(t *testing.T) {
	counter := leanStandIn(t)
	data := t.TempDir()
	cfg := Config{Listen: "127.0.0.1:0", DataDir: data, EnvFile: filepath.Join(data, "micedale.env"), DeviceID: "test-device", Scope: "private", Token: "test-token-0123456789abcdef0123456789"}
	busy := machineBusy
	machineBusy = func() bool { return false }
	t.Cleanup(func() { machineBusy = busy })
	warmOnce := func(s *Server) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { s.linuxmice.KeepWarm(ctx); close(done) }()
		time.Sleep(300 * time.Millisecond)
		waitFor(t, func() bool {
			s.linuxmice.mu.Lock()
			defer s.linuxmice.mu.Unlock()
			return len(s.linuxmice.refreshing) == 0
		})
		cancel()
		<-done
	}
	warmOnce(NewServer(cfg))
	if runs := leanRuns(counter); len(runs) != len(warmCycle) {
		t.Fatalf("the first start ran %d views, want %d: %v", len(runs), len(warmCycle), runs)
	}
	if files, _ := filepath.Glob(filepath.Join(data, "views", "*.json")); len(files) != len(warmCycle) {
		t.Fatalf("kept %d views, want %d", len(files), len(warmCycle))
	}
	warmOnce(NewServer(cfg))
	if runs := leanRuns(counter); len(runs) != len(warmCycle) {
		t.Fatalf("the second start ran lmice again: %v", runs[len(warmCycle):])
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// lmice's own JSON failure is the view's error and hint, is not kept, and
// a failure kept by an older micedale is not shown after a restart.
func TestAnLmiceFailureIsTheViewsError(t *testing.T) {
	counter := leanStandIn(t)
	s := linuxmiceTestServer(t)
	code, view := getLinuxMice(t, s, "/v1/linuxmice/ports?device=laptop")
	if code != http.StatusOK || view.Error != "laptop is offline" || view.Hint != "lmice fleet status" {
		t.Fatalf("%d %+v", code, view)
	}
	getLinuxMice(t, s, "/v1/linuxmice/ports?device=laptop")
	if runs := leanRuns(counter); len(runs) != 2 {
		t.Fatalf("a failure was kept and shown again: %v", runs)
	}
	files, _ := filepath.Glob(filepath.Join(s.cfg.DataDir, "views", "*.json"))
	if len(files) != 0 {
		t.Fatalf("a failure was kept on disk: %v", files)
	}
	// One an older micedale kept.
	args := []string{"ports", "--device", "laptop", "--format", "json"}
	key := strings.Join(args, "\x00")
	old := LinuxMiceView{View: "ports", Available: true, ExitCode: 1, GeneratedAt: time.Now().UTC().Format(time.RFC3339), Data: json.RawMessage(`{"error":{"message":"laptop is offline"}}`)}
	s.linuxmice.keep("ports", key, old)
	if _, ok := s.linuxmice.kept(key); ok {
		t.Fatal("a kept failure was read back as an answer")
	}
}

// An answer kept on disk is shown whatever its age (the page says how
// old it is) while a fresh one is made.
func TestAKeptAnswerIsShownWhateverItsAge(t *testing.T) {
	leanStandIn(t)
	s := linuxmiceTestServer(t)
	args := linuxmiceViews["servers"]
	key := strings.Join(args, "\x00")
	for _, c := range []struct {
		age  time.Duration
		kept bool
	}{{2 * time.Hour, true}, {25 * time.Hour, true}, {15 * 24 * time.Hour, true}} {
		v := LinuxMiceView{View: "servers", Available: true, GeneratedAt: time.Now().Add(-c.age).UTC().Format(time.RFC3339), Data: json.RawMessage(`{"servers":[]}`)}
		s.linuxmice.keep("servers", key, v)
		if _, ok := s.linuxmice.kept(key); ok != c.kept {
			t.Fatalf("kept %v ago: read back %v, want %v", c.age, ok, c.kept)
		}
	}
}

// Views go gzipped to a browser that takes gzip, plain otherwise.
func TestViewsAreGzippedWhenTheBrowserTakesIt(t *testing.T) {
	leanStandIn(t)
	s := linuxmiceTestServer(t)
	get := func(accept string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/v1/linuxmice/upkeep", nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Host = "127.0.0.1:7345"
		if accept != "" {
			req.Header.Set("Accept-Encoding", accept)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		return w
	}
	plain := get("")
	if plain.Header().Get("Content-Encoding") != "" || !json.Valid(plain.Body.Bytes()) {
		t.Fatalf("without gzip: %v %s", plain.Header(), plain.Body.String())
	}
	zipped := get("gzip")
	if zipped.Header().Get("Content-Encoding") != "gzip" || !strings.Contains(zipped.Header().Get("Vary"), "Accept-Encoding") {
		t.Fatalf("with gzip: %v", zipped.Header())
	}
	t.Logf("upkeep: %d bytes, %d gzipped", plain.Body.Len(), zipped.Body.Len())
	zr, err := gzip.NewReader(zipped.Body)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(zr)
	var view LinuxMiceView
	if json.Unmarshal(body, &view) != nil || !strings.Contains(string(view.Data), "upkeep --format json") {
		t.Fatalf("gzipped view: %s", body)
	}
}

// The page's device name comes from lmice gui (about 50 ms), not from
// lmice integrations (about 3 s).
func TestTheLocalNameComesFromLmiceGui(t *testing.T) {
	counter := leanStandIn(t)
	s := linuxmiceTestServer(t)
	s.linuxmiceLocal()
	waitFor(t, func() bool { return s.linuxmiceLocal() == "laptop" })
	for _, run := range leanRuns(counter) {
		if !strings.HasPrefix(run, "gui_") {
			t.Fatalf("ran lmice %s for the device name", run)
		}
	}
}

// A browser that has the page gets 304 and no body when it asks again.
func TestTheFleetPageAnswersNotModified(t *testing.T) {
	s := linuxmiceTestServer(t)
	get := func(etag string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/fleet", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		if etag != "" {
			req.Header.Set("If-None-Match", etag)
		}
		w := httptest.NewRecorder()
		s.handleFleetPage(w, req)
		return w
	}
	first := get("")
	etag := first.Header().Get("ETag")
	if first.Code != http.StatusOK || etag == "" || first.Body.Len() == 0 {
		t.Fatalf("first: %d %q", first.Code, etag)
	}
	if again := get(etag); again.Code != http.StatusNotModified || again.Body.Len() != 0 {
		t.Fatalf("again: %d, %d bytes", again.Code, again.Body.Len())
	}
	if other := get(`W/"0"`); other.Code != http.StatusOK {
		t.Fatalf("another page's tag: %d", other.Code)
	}
}
