package gui

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A page's copy is served only for a name lmice pages declares, from the
// file lmice keeps for that name, with headers that keep it inert; anything
// else is 404, and no part of the request becomes a path.
func TestOnlyADeclaredPagesCopyIsServedAndItCannotRunAnything(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	dir := filepath.Join(home, ".local", "state", "linuxmice", "pages")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "report.html"), []byte("<p>totals</p>"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A file beside it that no page declares.
	if err := os.WriteFile(filepath.Join(dir, "other.html"), []byte("<p>secret</p>"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := declaredPage
	t.Cleanup(func() { declaredPage = old })
	declared := map[string]string{"report": filepath.Join(dir, "report.html"), "elsewhere": "/etc/passwd", "nocopy": ""}
	asked := []string{}
	declaredPage = func(_ *http.Request, name string) (string, error) {
		asked = append(asked, name)
		return declared[name], nil
	}
	s := NewServer(Config{})
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.handlePage(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}
	w := get("/v1/pages/report")
	if w.Code != http.StatusOK || w.Body.String() != "<p>totals</p>" {
		t.Fatalf("%d %q", w.Code, w.Body.String())
	}
	h := w.Header()
	if h.Get("Content-Security-Policy") != "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox; frame-ancestors 'self'" || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Content-Type") != "text/html; charset=utf-8" || h.Get("Cache-Control") != "no-store" {
		t.Errorf("headers: %v", h)
	}
	for _, path := range []string{"/v1/pages/other", "/v1/pages/nocopy", "/v1/pages/../../etc/passwd", "/v1/pages/report/x", "/v1/pages/Report", "/v1/pages/", "/v1/pages/report.html", "/v1/pages/%2e%2e"} {
		if w := get(path); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "secret") {
			t.Errorf("%s: %d %q", path, w.Code, w.Body.String())
		}
	}
	// A copy lmice names outside its own folder is refused, not served.
	if w := get("/v1/pages/elsewhere"); w.Code != http.StatusBadGateway || strings.Contains(w.Body.String(), "root:") {
		t.Errorf("elsewhere: %d %q", w.Code, w.Body.String())
	}
	// A name that is not a page's shape never reaches lmice.
	for _, name := range asked {
		if name != "other" && name != "nocopy" && name != "elsewhere" && name != "report" {
			t.Errorf("asked lmice about %q", name)
		}
	}
	w = httptest.NewRecorder()
	s.handlePage(w, httptest.NewRequest(http.MethodPost, "/v1/pages/report", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("post: %d", w.Code)
	}
	// Behind the sign-in: from the tailnet without a session, 401.
	r := httptest.NewRequest(http.MethodGet, "/v1/pages/report", nil)
	r.RemoteAddr = "100.100.1.2:5000"
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "totals") {
		t.Errorf("signed out: %d %q", w.Code, w.Body.String())
	}
}

func TestThePagesTabFramesEachCopyInASandbox(t *testing.T) {
	if got := linuxmiceViews["pages"]; strings.Join(got, " ") != "pages --format json" {
		t.Errorf("the view: %v", got)
	}
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "pages-fetch", ID: "report"})
	if err != nil || !changes || strings.Join(args, " ") != "--yes pages fetch report --format json" {
		t.Errorf("%v %v %v", args, changes, err)
	}
	if args, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "pages-fetch"}); err != nil || strings.Join(args, " ") != "--yes pages fetch --format json" {
		t.Errorf("%v %v", args, err)
	}
	for _, bad := range []string{"-y", "a b", "../x", "Report"} {
		if _, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "pages-fetch", ID: bad}); err == nil {
			t.Errorf("taken: %q", bad)
		}
	}
	for _, want := range []string{`data-tab="pages"`, `<iframe class="page-frame" sandbox="" src="/v1/pages/${encodeURIComponent(p.name)}"`, "pages: renderPages"} {
		if !strings.Contains(fleetHTML, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(fleetHTML, "allow-scripts") || strings.Contains(fleetHTML, "allow-same-origin") {
		t.Error("a frame may run scripts or keep its origin")
	}
}
