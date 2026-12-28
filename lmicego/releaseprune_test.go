package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// pruneForge is a Forgejo package registry with releases of two tools: it
// lists them a page at a time and removes a version on DELETE.
type pruneForge struct {
	mu       sync.Mutex
	packages []registryPackage
	deleted  []string
	refuse   string
}

func (f *pruneForge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "token secret-token" {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/packages/owner":
		q, page := r.URL.Query().Get("q"), r.URL.Query().Get("page")
		var match []registryPackage
		for _, p := range f.packages {
			if strings.Contains(p.Name, q) {
				match = append(match, p)
			}
		}
		var n int
		fmt.Sscan(page, &n)
		start, end := min((n-1)*50, len(match)), min(n*50, len(match))
		_ = json.NewEncoder(w).Encode(append([]registryPackage{}, match[start:end]...))
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v1/packages/owner/generic/"):
		rest := strings.TrimPrefix(r.URL.Path, "/api/v1/packages/owner/generic/")
		if rest == f.refuse {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		f.deleted = append(f.deleted, rest)
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusTeapot)
	}
}

func pruneSetup(t *testing.T) *pruneForge {
	t.Helper()
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "changes.jsonl"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	if err := os.MkdirAll(filepath.Join(home, ".config", "linuxmice"), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(home, ".config", "linuxmice", "forgejo-token"), []byte("secret-token\n"), 0o600)
	forge := &pruneForge{}
	// 60 releases of lmice (more than a page), one a day; 4 of lmice-extra,
	// whose name holds lmice's (the search is by substring).
	for i := 1; i <= 60; i++ {
		forge.packages = append(forge.packages, registryPackage{Name: "lmice", Version: fmt.Sprintf("2026.%02d.%02d-%010x", 1+i/28, 1+i%28, i), Created: fmt.Sprintf("2026-01-01T00:00:00Z+%03d", i)})
	}
	for i := 1; i <= 4; i++ {
		forge.packages = append(forge.packages, registryPackage{Name: "lmice-extra", Version: fmt.Sprintf("2026.11.0%d-aaaaaaaaaa", i), Created: fmt.Sprintf("2026-11-0%dT00:00:00Z", i)})
	}
	server := httptest.NewServer(forge)
	t.Cleanup(server.Close)
	t.Setenv("LMICE_FORGEJO_URL", server.URL)
	t.Setenv("LMICE_FORGEJO_OWNER", "owner")
	return forge
}

func TestPruneKeepsTheNewestReleasesOfEachTool(t *testing.T) {
	forge := pruneSetup(t)
	prune := func(args ...string) (PruneReport, error) {
		var out bytes.Buffer
		err := run(append([]string{"tools", "prune", "-o", "json"}, args...), &out)
		var r PruneReport
		if out.Len() > 0 {
			if jerr := json.Unmarshal(out.Bytes(), &r); jerr != nil {
				t.Fatalf("%v: %s", jerr, out.String())
			}
		}
		return r, err
	}

	// Without -y and a terminal nothing goes.
	if _, err := prune(); err != cli.ErrNeedsApproval || len(forge.deleted) != 0 {
		t.Fatalf("unapproved: %v %v", err, forge.deleted)
	}
	if _, err := prune("--keep", "2", "-y"); err == nil || len(forge.deleted) != 0 {
		t.Fatalf("--keep under a device's own three: %v", err)
	}

	// lmice alone: the 40 oldest go, the newest 20 stay; lmice-extra is
	// another tool, never counted with it.
	r, err := prune("lmice", "-y")
	if err != nil || !r.Changed || len(r.Tools) != 1 || r.Tools[0].Kept != 20 || len(r.Tools[0].Removed) != 40 {
		t.Fatalf("lmice: %+v %v", r, err)
	}
	for _, d := range forge.deleted {
		if !strings.HasPrefix(d, "lmice/") {
			t.Fatalf("removed another tool's release: %s", d)
		}
	}
	oldest, newestGone := forge.packages[0].Version, forge.packages[39].Version
	if !strings.Contains(strings.Join(forge.deleted, " "), "lmice/"+oldest) || !strings.Contains(strings.Join(forge.deleted, " "), "lmice/"+newestGone) || strings.Contains(strings.Join(forge.deleted, " "), forge.packages[40].Version) {
		t.Fatalf("not the oldest 40: %v", forge.deleted)
	}

	// Every tool, keep 3: one of lmice-extra goes; one refused is said and
	// fails the command, the rest still go.
	forge.mu.Lock()
	forge.packages = forge.packages[40:]
	forge.deleted = nil
	forge.refuse = "lmice-extra/2026.11.01-aaaaaaaaaa"
	forge.mu.Unlock()
	r, err = prune("--keep", "3", "-y")
	if err == nil || !strings.Contains(err.Error(), "1 release(s) could not be removed") {
		t.Fatalf("refused: %v", err)
	}
	if len(r.Tools) != 2 || len(r.Tools[0].Removed) != 17 || len(r.Tools[1].Failed) != 1 || len(r.Tools[1].Removed) != 0 {
		t.Fatalf("every tool: %+v", r)
	}

	// Nothing past the newest: nothing asked, exit 0.
	forge.mu.Lock()
	forge.packages = forge.packages[len(forge.packages)-3:]
	forge.mu.Unlock()
	if r, err := prune(); err != nil || r.Changed {
		t.Fatalf("nothing to do: %+v %v", r, err)
	}
}
