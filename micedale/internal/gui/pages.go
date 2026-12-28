package gui

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// The Pages tab (lmice pages, ADR 0129): a page a machine writes, copied
// here by lmice, shown in an <iframe sandbox> from /v1/pages/NAME. Only a
// page the fleet file declares is served, and only its copy: the name is
// looked up in `lmice pages -o json`, and the file is the one lmice keeps
// for that name in this account's ~/.local/state/linuxmice/pages, so nothing
// in the request becomes a path. The page runs no script and reaches
// nothing: its Content-Security-Policy allows inline styles and data:
// images only and sandboxes it (an opaque origin, no forms, no scripts),
// and only the GUI itself may frame it.

const (
	// pageMaxBytes is lmice pages' own limit; a larger copy is not served.
	pageMaxBytes = 5 << 20
	pageCSP      = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox; frame-ancestors 'self'"
)

var linuxmicePageName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

// declaredPage is where lmice keeps the copy of the page called name, when
// the fleet file declares it and a copy exists; "" otherwise.
var declaredPage = func(r *http.Request, name string) (string, error) {
	view := runLinuxMiceWith(r.Context(), LinuxMiceBinary(), "pages", []string{"pages", "--format", "json"}, 30*time.Second)
	if view.Data == nil {
		return "", errors.New(orText(view.Error, orText(view.Hint, "lmice pages gave no answer")))
	}
	var report struct {
		Pages []struct {
			Name string `json:"name"`
			Copy string `json:"copy"`
		} `json:"pages"`
	}
	if err := json.Unmarshal(view.Data, &report); err != nil {
		return "", err
	}
	for _, p := range report.Pages {
		if p.Name == name {
			return p.Copy, nil
		}
	}
	return "", nil
}

func orText(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

// handlePage serves a declared page's copy, read-only, with the headers
// that keep it inert.
func (s *Server) handlePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/v1/pages/")
	if !linuxmicePageName.MatchString(name) {
		http.NotFound(w, r)
		return
	}
	copyPath, err := declaredPage(r, name)
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	home, herr := os.UserHomeDir()
	if copyPath == "" || herr != nil {
		http.NotFound(w, r)
		return
	}
	// The copy lmice keeps for this name, and no other file.
	if want := filepath.Join(home, ".local", "state", "linuxmice", "pages", name+".html"); copyPath != want {
		writeError(w, http.StatusBadGateway, errors.New("lmice pages names a copy outside its own folder; nothing is served"))
		return
	}
	info, err := os.Lstat(copyPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() > pageMaxBytes {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(copyPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", pageCSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("Cache-Control", "no-store")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.Copy(w, io.LimitReader(f, pageMaxBytes))
}
