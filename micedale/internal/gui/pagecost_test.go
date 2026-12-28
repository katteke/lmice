package gui

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The page goes gzipped to a browser that takes it, whole to one that does
// not, and says it varies with Accept-Encoding.
func TestTheFleetPageIsGzippedWhenTheBrowserTakesIt(t *testing.T) {
	s := linuxmiceTestServer(t)
	get := func(accept string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/fleet", nil)
		if accept != "" {
			req.Header.Set("Accept-Encoding", accept)
		}
		w := httptest.NewRecorder()
		s.handleFleetPage(w, req)
		return w
	}
	plain := get("")
	if plain.Header().Get("Content-Encoding") != "" || !strings.Contains(plain.Body.String(), "</html>") {
		t.Fatalf("without gzip: %v", plain.Header())
	}
	for _, accept := range []string{"gzip, deflate, br", "br;q=1.0, gzip;q=0.8"} {
		w := get(accept)
		if w.Header().Get("Content-Encoding") != "gzip" || !strings.Contains(w.Header().Get("Vary"), "Accept-Encoding") {
			t.Fatalf("%s: %v", accept, w.Header())
		}
		size := w.Body.Len()
		zr, err := gzip.NewReader(w.Body)
		if err != nil {
			t.Fatal(err)
		}
		page, err := io.ReadAll(zr)
		if err != nil || string(page) != plain.Body.String() {
			t.Fatalf("%s: the gzipped page differs (%v)", accept, err)
		}
		t.Logf("/fleet: %d bytes, %d gzipped", plain.Body.Len(), size)
	}
	if w := get("gzip;q=0, identity"); w.Header().Get("Content-Encoding") != "" {
		t.Fatal("gzip;q=0 was gzipped")
	}
}

// Capabilities never wait for lmice: before any answer the node's own
// name stands and the answer is made in the background; then it is used.
func TestCapabilitiesDoNotWaitForLmice(t *testing.T) {
	linuxOnly(t, "lmice as an sh stand-in")
	dir := t.TempDir()
	fake := filepath.Join(dir, "lmice")
	script := "#!/bin/sh\nsleep 1\nprintf '{\"device\":\"laptop\"}'\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MICEDALE_LMICE", fake)
	t.Setenv("MICEDALE_RUNNER", "direct")
	s := linuxmiceTestServer(t)
	ask := func() (string, time.Duration) {
		req := httptest.NewRequest(http.MethodGet, "/v1/linuxmice/capabilities", nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Host = "127.0.0.1:7345"
		w := httptest.NewRecorder()
		start := time.Now()
		s.Handler().ServeHTTP(w, req)
		return w.Body.String(), time.Since(start)
	}
	body, took := ask()
	if took > 500*time.Millisecond || !strings.Contains(body, `"test-device"`) {
		t.Fatalf("first ask took %v: %s", took, body)
	}
	t.Logf("capabilities with a 1 s lmice: %v", took)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if body, _ := ask(); strings.Contains(body, `"laptop"`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the answer made in the background was never used")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestFleetPageFollowsBandChanges(t *testing.T) {
	id := fleetIdentity{"demo", "First label", "#225588"}
	first := fleetPageFor(id)
	if fleetPageFor(id) != first {
		t.Fatal("an unchanged page was rebuilt")
	}
	id.Label = "Second label"
	next := fleetPageFor(id)
	if next.etag == first.etag || !strings.Contains(string(next.body), id.Label) {
		t.Fatal("the old page survived a label change")
	}
	for _, page := range []*fleetPage{first, next, fleetPageFor(fleetIdentity{})} {
		z, err := gzip.NewReader(bytes.NewReader(page.gzip()))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(z)
		z.Close()
		if err != nil || !bytes.Equal(body, page.body) {
			t.Fatal("wrong compressed page")
		}
	}
}
