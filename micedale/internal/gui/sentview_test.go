package gui

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A kept view is encoded and compressed once, not at every visit; a new
// answer, a failed refresh or its going stale is sent as it is now.
func TestAKeptViewIsEncodedOnce(t *testing.T) {
	c := &linuxmiceCache{}
	big := json.RawMessage(`{"schema_version":"test.v1","pad":"` + strings.Repeat("x", 4096) + `"}`)
	key := "deps\x00--format\x00json"
	c.put(key, LinuxMiceView{View: "deps", GeneratedAt: "2026-01-01T00:00:00Z", Data: big}, time.Minute)
	send := func(gz, stale bool) (*httptest.ResponseRecorder, *sentView) {
		req := httptest.NewRequest(http.MethodGet, "/v1/linuxmice/deps", nil)
		if gz {
			req.Header.Set("Accept-Encoding", "gzip")
		}
		view, _, ok := c.getAny(key)
		if !ok {
			t.Fatal("not in the cache")
		}
		view.Stale = stale
		w := httptest.NewRecorder()
		c.writeKept(w, req, key, view)
		c.mu.Lock()
		defer c.mu.Unlock()
		return w, c.entries[key].sent
	}
	w, first := send(true, false)
	if w.Header().Get("Content-Encoding") != "gzip" || first == nil || first.gz == nil {
		t.Fatalf("not gzipped, or the encoding is not kept: %v", w.Header())
	}
	zr, err := gzip.NewReader(w.Body)
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := io.ReadAll(zr)
	if !bytes.Equal(plain, first.body) || !json.Valid(plain) {
		t.Fatal("the gzipped answer is not the plain one")
	}
	if w, again := send(false, false); w.Header().Get("Content-Encoding") != "" || !bytes.Equal(w.Body.Bytes(), first.body) || again != first {
		t.Fatal("a browser without gzip gets the same answer, plain, not encoded again")
	}
	if _, again := send(true, false); again != first {
		t.Fatal("encoded again for the same answer")
	}
	if _, stale := send(true, true); stale == first || !bytes.Contains(stale.body, []byte(`"stale":true`)) {
		t.Fatal("a stale answer is sent as fresh")
	}
	c.failed(key, "laptop is offline")
	if _, failed := send(true, false); !bytes.Contains(failed.body, []byte("laptop is offline")) {
		t.Fatal("a failed refresh is not in the answer sent")
	}
	c.put(key, LinuxMiceView{View: "deps", GeneratedAt: "2026-01-02T00:00:00Z", Data: big}, time.Minute)
	if _, fresh := send(true, false); !bytes.Contains(fresh.body, []byte("2026-01-02")) {
		t.Fatal("a new answer is sent as the old one")
	}
}
