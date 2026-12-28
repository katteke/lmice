package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeReleaseRepo is a GitHub releases repository o/r that takes releases,
// assets and install.sh as GitHub's API does. Never the real GitHub.
type fakeReleaseRepo struct {
	mu       sync.Mutex
	tags     []string                     // in the order made
	assets   map[string]map[string][]byte // tag -> file -> bytes
	install  string                       // install.sh's content; "" none
	fail     map[string]bool              // uploads that answer 500
	requests []string                     // "METHOD /path?query"
}

func newFakeReleaseRepo() *fakeReleaseRepo {
	return &fakeReleaseRepo{assets: map[string]map[string][]byte{}, fail: map[string]bool{}}
}

func (g *fakeReleaseRepo) has(tag string, files ...string) {
	if g.assets[tag] == nil {
		g.tags = append(g.tags, tag)
		g.assets[tag] = map[string][]byte{}
	}
	for _, f := range files {
		g.assets[tag][f] = []byte("old " + f)
	}
}

func (g *fakeReleaseRepo) writes() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []string
	for _, r := range g.requests {
		if !strings.HasPrefix(r, "GET ") {
			out = append(out, r)
		}
	}
	return out
}

func (g *fakeReleaseRepo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.requests = append(g.requests, r.Method+" "+r.URL.RequestURI())
	if r.Header.Get("Authorization") != "Bearer gh-secret" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	base := "http://" + r.Host
	upload := func(tag string) string {
		return fmt.Sprintf("%s/uploads/repos/o/r/releases/%d/assets{?name,label}", base, indexOf(g.tags, tag)+1)
	}
	switch path := r.URL.Path; {
	case r.Method == http.MethodGet && path == "/repos/o/r/releases":
		type asset struct {
			Name string `json:"name"`
			URL  string `json:"url"`
		}
		list := []map[string]any{}
		if r.URL.Query().Get("page") == "1" {
			for i, tag := range g.tags {
				var names []string
				for n := range g.assets[tag] {
					names = append(names, n)
				}
				sort.Strings(names)
				assets := []asset{}
				for j, n := range names {
					assets = append(assets, asset{Name: n, URL: fmt.Sprintf("%s/repos/o/r/releases/assets/%d", base, (i+1)*100+j)})
				}
				list = append(list, map[string]any{"tag_name": tag, "published_at": fmt.Sprintf("2026-11-25T10:%02d:00Z", i), "assets": assets})
			}
		}
		_ = json.NewEncoder(w).Encode(list)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/repos/o/r/releases/tags/"):
		tag := strings.TrimPrefix(path, "/repos/o/r/releases/tags/")
		if g.assets[tag] == nil {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"upload_url": upload(tag)})
	case r.Method == http.MethodPost && path == "/repos/o/r/releases":
		var made struct {
			Tag  string `json:"tag_name"`
			Name string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&made); err != nil || made.Tag == "" || made.Name != made.Tag || g.assets[made.Tag] != nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		g.has(made.Tag)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"upload_url": upload(made.Tag)})
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/uploads/repos/o/r/releases/"):
		var id int
		fmt.Sscanf(strings.TrimPrefix(path, "/uploads/repos/o/r/releases/"), "%d", &id)
		name := r.URL.Query().Get("name")
		if id < 1 || id > len(g.tags) || name == "" || r.Header.Get("Content-Type") != "application/octet-stream" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if g.fail[name] {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		tag := g.tags[id-1]
		if _, there := g.assets[tag][name]; there {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		body, _ := io.ReadAll(r.Body)
		g.assets[tag][name] = body
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("{}"))
	case path == "/repos/o/r/contents/install.sh" && r.Method == http.MethodGet:
		if g.install == "" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"sha": ghrGitBlob(g.install)})
	case path == "/repos/o/r/contents/install.sh" && r.Method == http.MethodPut:
		var put struct{ Content, SHA string }
		if err := json.NewDecoder(r.Body).Decode(&put); err != nil || (g.install != "" && put.SHA != ghrGitBlob(g.install)) {
			w.WriteHeader(http.StatusConflict)
			return
		}
		raw, _ := base64.StdEncoding.DecodeString(put.Content)
		g.install = string(raw)
		w.WriteHeader(http.StatusOK)
	default:
		http.NotFound(w, r)
	}
}

func indexOf(list []string, s string) int {
	for i, v := range list {
		if v == s {
			return i
		}
	}
	return -1
}

// ghrWorld is the repositories' test world (githubpush_test.go) with a
// Forgejo registry and a GitHub releases repository, both fakes on this
// machine, their tokens in the test's own HOME.
func ghrWorld(t *testing.T) (*fakeForge, *fakeReleaseRepo) {
	t.Helper()
	w := newGHPWorld(t)
	for name, token := range map[string]string{"forgejo-token": "secret-token\n", "github-releases-token": "gh-secret\n"} {
		if err := os.WriteFile(filepath.Join(w.home, ".config", "linuxmice", name), []byte(token), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := newSigner(t)
	forge := &fakeForge{t: t, versions: []string{"2026.11.24-aaaaaaaaaa", "2026.11.25-bbbbbbbbbb"}, products: map[string][]string{"arbor": {"2026.11.06-cccccccccc"}}, files: map[string][]byte{}}
	forge.release(t, s, "2026.11.24-aaaaaaaaaa", "linux-x86_64", []byte("lmice old"))
	forge.release(t, s, "2026.11.25-bbbbbbbbbb", "linux-x86_64", []byte("lmice linux"))
	forge.release(t, s, "2026.11.25-bbbbbbbbbb", "windows-x86_64", []byte("lmice windows"))
	forge.releaseOf(t, s, "arbor", "2026.11.06-cccccccccc", "linux-x86_64", []byte("arbor linux"))
	fs := httptest.NewServer(forge)
	t.Cleanup(fs.Close)
	gh := newFakeReleaseRepo()
	// GitHub has the newest lmice's Linux archive and checksum, not its
	// signature; the older release whole; nothing of arbor's.
	gh.has("lmice-2026.11.25-bbbbbbbbbb", "lmice-2026.11.25-bbbbbbbbbb-linux-x86_64.tar.gz", "lmice-2026.11.25-bbbbbbbbbb-linux-x86_64.tar.gz.sha256")
	gs := httptest.NewServer(gh)
	t.Cleanup(gs.Close)
	t.Setenv("LMICE_FORGEJO_URL", fs.URL)
	t.Setenv("LMICE_FORGEJO_OWNER", "owner")
	t.Setenv("LMICE_GITHUB_RELEASES", "o/r")
	t.Setenv("LMICE_GITHUB_API", gs.URL)
	// gh is never asked: a PATH without it.
	t.Setenv("PATH", t.TempDir())
	githubReleaseRegistries = ghrRegistries
	t.Cleanup(func() {
		githubReleaseRegistries = func(string) (registry, registry, error) { return registry{}, registry{}, errNoReleasesRepo }
	})
	return forge, gh
}

func TestGitHubReleasesCopyByHandSendsOnlyWhatGitHubLacks(t *testing.T) {
	forge, gh := ghrWorld(t)
	// status says what is missing, with the repositories, and exit 4.
	out, err := ghpRun(t, cli.Options{JSON: true}, "status")
	if !errors.Is(err, cli.ErrFound) {
		t.Fatalf("status: %v\n%s", err, out)
	}
	var st GitHubStatus
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatal(err)
	}
	r := st.Releases
	// lmice: its Linux signature and the whole Windows target (4); arbor: 3;
	// install.sh: 1. micedale's "zzz" is no release; lmice's older one not asked.
	if r == nil || r.Error != "" || r.Repo != "o/r" || r.ToCopy != 8 || r.InstallSh != "missing" || len(r.Tools) != 2 {
		t.Fatalf("releases %+v", r)
	}
	if r.Tools[0].Tool != "arbor" || len(r.Tools[0].Missing) != 3 || r.Tools[1].Tool != "lmice" || r.Tools[1].Version != "2026.11.25-bbbbbbbbbb" ||
		strings.Join(r.Tools[1].Missing, ",") != "lmice-2026.11.25-bbbbbbbbbb-linux-x86_64.tar.gz.sha256.minisig,lmice-2026.11.25-bbbbbbbbbb-windows-x86_64.tar.gz,lmice-2026.11.25-bbbbbbbbbb-windows-x86_64.tar.gz.sha256,lmice-2026.11.25-bbbbbbbbbb-windows-x86_64.tar.gz.sha256.minisig" {
		t.Fatalf("tools %+v", r.Tools)
	}
	text, _ := ghpRun(t, cli.Options{}, "status")
	for _, want := range []string{"Releases on GitHub o/r", "lmice", "4 file(s) to copy", "install.sh is not there", "lmice github push --releases -n"} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}

	// -n is the plan, no -y is exit 3: nothing written either way.
	if out, err := ghpRun(t, cli.Options{DryRun: true}, "push", "--releases"); !errors.Is(err, cli.ErrPlanned) || !strings.Contains(out, "8 file(s) would go to GitHub o/r") {
		t.Fatalf("plan: %v\n%s", err, out)
	}
	if _, err := ghpRun(t, cli.Options{}, "push", "--releases"); !errors.Is(err, cli.ErrNeedsApproval) {
		t.Fatalf("without -y: %v", err)
	}
	if w := gh.writes(); len(w) != 0 {
		t.Fatalf("a plan wrote %v", w)
	}

	out, err = ghpRun(t, cli.Options{Yes: true, JSON: true}, "push", "--releases")
	if err != nil {
		t.Fatalf("copy: %v\n%s", err, out)
	}
	var rep GitHubReleaseCopy
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Copied) != 8 || len(rep.Failed) != 0 || !strings.Contains(rep.Detail, "8 of 8") {
		t.Fatalf("report %+v", rep)
	}
	// The bytes are Forgejo's, each in its release; arbor's release was made.
	for key, body := range forge.files {
		parts := strings.SplitN(key, "/", 3)
		if parts[1] == "2026.11.24-aaaaaaaaaa" {
			if gh.assets["lmice-2026.11.24-aaaaaaaaaa"] != nil {
				t.Error("an older release was copied")
			}
			continue
		}
		got := gh.assets[parts[0]+"-"+parts[1]][parts[2]]
		if strings.HasPrefix(string(got), "old ") {
			continue // there before: never sent again
		}
		if string(got) != string(body) {
			t.Errorf("%s on GitHub: %q", key, got)
		}
	}
	if gh.install != installSh {
		t.Error("install.sh is not this lmice's")
	}
	// Forgejo was read only for what went: never the archive GitHub had.
	for _, p := range forge.asked {
		if strings.HasSuffix(p, "/lmice-2026.11.25-bbbbbbbbbb-linux-x86_64.tar.gz") || strings.HasSuffix(p, "/lmice-2026.11.25-bbbbbbbbbb-linux-x86_64.tar.gz.sha256") {
			t.Errorf("read from Forgejo though GitHub had it: %s", p)
		}
	}
	for _, w := range gh.writes() {
		if strings.Contains(w, "secret") {
			t.Errorf("a token in an address: %s", w)
		}
	}
	if strings.Contains(out, "secret") {
		t.Errorf("a token in the output: %s", out)
	}

	// Again: nothing missing, nothing written, exit 0.
	before := len(gh.writes())
	if out, err := ghpRun(t, cli.Options{Yes: true}, "push", "--releases"); err != nil || !strings.Contains(out, "nothing to copy") {
		t.Fatalf("rerun: %v\n%s", err, out)
	}
	if len(gh.writes()) != before {
		t.Fatalf("a rerun wrote %v", gh.writes()[before:])
	}
	log, _ := os.ReadFile(os.Getenv("LINUXMICE_AUDIT_LOG"))
	if !strings.Contains(string(log), "github.releases") {
		t.Errorf("change log: %s", log)
	}
}

// A copy that stops after its yes, before any file (no folder to work in),
// is recorded as the failure it was, not as a success.
func TestGitHubReleasesCopyThatStopsIsRecordedAsAFailure(t *testing.T) {
	_, gh := ghrWorld(t)
	gone := filepath.Join(t.TempDir(), "gone")
	t.Setenv("TMPDIR", gone)
	t.Setenv("TMP", gone)
	t.Setenv("TEMP", gone)
	if _, err := ghpRun(t, cli.Options{Yes: true}, "push", "--releases"); err == nil {
		t.Fatal("copied without a folder to work in")
	}
	if w := gh.writes(); len(w) != 0 {
		t.Fatalf("wrote %v", w)
	}
	log, _ := os.ReadFile(os.Getenv("LINUXMICE_AUDIT_LOG"))
	if !strings.Contains(string(log), `"github.releases"`) || !strings.Contains(string(log), `"failure"`) {
		t.Errorf("change log: %s", log)
	}
}

// A file GitHub refuses is said, its target gets nothing after it, the
// rest goes on; a rerun sends only what is still missing.
func TestGitHubReleasesCopySaysAFailedFileAndGoesOn(t *testing.T) {
	_, gh := ghrWorld(t)
	wid := "arbor-2026.11.06-cccccccccc-linux-x86_64.tar.gz"
	gh.fail[wid] = true
	out, err := ghpRun(t, cli.Options{Yes: true, JSON: true}, "push", "--releases")
	if err == nil || !strings.Contains(err.Error(), wid+": GitHub answered HTTP 500") {
		t.Fatalf("copy: %v\n%s", err, out)
	}
	var rep GitHubReleaseCopy
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Copied) != 5 || len(rep.Failed) != 3 || !strings.Contains(rep.Detail, "a rerun sends what is still missing") {
		t.Fatalf("report %+v", rep)
	}
	if got := gh.assets["arbor-2026.11.06-cccccccccc"]; len(got) != 0 {
		t.Fatalf("arbor's checksum or signature went without its archive: %v", got)
	}
	if !strings.Contains(strings.Join(rep.Failed, "\n"), wid+".sha256.minisig: not sent, as "+wid+" did not go") {
		t.Errorf("failed %v", rep.Failed)
	}
	delete(gh.fail, wid)
	out, err = ghpRun(t, cli.Options{Yes: true, JSON: true}, "push", "--releases")
	if err != nil {
		t.Fatalf("rerun: %v\n%s", err, out)
	}
	rep = GitHubReleaseCopy{}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Copied) != 3 || len(gh.assets["arbor-2026.11.06-cccccccccc"]) != 3 {
		t.Fatalf("rerun %+v", rep)
	}
}

func TestGitHubReleasesCopyRefusesWhatItCannotDo(t *testing.T) {
	newGHPWorld(t)
	// No releases repository named: said, and status has no releases part.
	if _, err := ghpRun(t, cli.Options{Yes: true}, "push", "--releases"); err == nil || !strings.Contains(err.Error(), "github_releases") {
		t.Fatalf("none named: %v", err)
	}
	out, _ := ghpRun(t, cli.Options{JSON: true}, "status")
	if strings.Contains(out, `"releases"`) {
		t.Fatalf("a releases part without a repository: %s", out)
	}
	for _, words := range [][]string{{"push", "--releases", "--all"}, {"push", "--releases", "beta"}, {"push", "--releases", "--branch", "main"}} {
		if _, err := ghpRun(t, cli.Options{Yes: true}, words...); err == nil || !strings.Contains(err.Error(), "--releases takes no") {
			t.Errorf("%v: %v", words, err)
		}
	}
	// A fleet with GitHub alone has nothing to copy from.
	t.Setenv("LMICE_FORGEJO_URL", "")
	t.Setenv("LMICE_FORGEJO_OWNER", "")
	t.Setenv("LMICE_GITHUB_RELEASES", "o/r")
	githubReleaseRegistries = ghrRegistries
	t.Cleanup(func() {
		githubReleaseRegistries = func(string) (registry, registry, error) { return registry{}, registry{}, errNoReleasesRepo }
	})
	// The fleet file is not read: no lmice on PATH, a HOME of its own.
	t.Setenv("PATH", t.TempDir())
	home, _ := os.UserHomeDir()
	if err := os.WriteFile(githubTokenFile(home), []byte("gh-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ghpRun(t, cli.Options{Yes: true}, "push", "--releases"); err == nil || !strings.Contains(err.Error(), "no Forgejo") {
		t.Fatalf("GitHub alone: %v", err)
	}
}

// A fleet with no Forgejo copies from its release folder (lmice tools
// publish --key's): each tool's version folder written last, its whole
// targets only, and the folder's own install.sh, which trusts the fleet's
// key.
func TestGitHubReleasesCopyFromTheReleaseFolder(t *testing.T) {
	newGHPWorld(t)
	t.Setenv("LMICE_FORGEJO_URL", "")
	t.Setenv("LMICE_FORGEJO_OWNER", "")
	t.Setenv("LMICE_GITHUB_RELEASES", "o/r")
	gh := newFakeReleaseRepo()
	gs := httptest.NewServer(gh)
	t.Cleanup(gs.Close)
	t.Setenv("LMICE_GITHUB_API", gs.URL)
	t.Setenv("PATH", t.TempDir())
	githubReleaseRegistries = ghrRegistries
	t.Cleanup(func() {
		githubReleaseRegistries = func(string) (registry, registry, error) { return registry{}, registry{}, errNoReleasesRepo }
	})
	home, _ := os.UserHomeDir()
	if err := os.WriteFile(githubTokenFile(home), []byte("gh-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// No release folder yet: said, with the command that makes one.
	if _, err := ghpRun(t, cli.Options{Yes: true}, "push", "--releases"); err == nil || !strings.Contains(err.Error(), "lmice tools publish lmice --key") {
		t.Fatalf("no folder: %v", err)
	}

	folder := releaseFolder(home)
	files := map[string][]byte{} // TOOL/VERSION/FILE -> bytes
	write := func(tool, version, target string, signed bool) {
		archive := tool + "-" + version + "-" + target + ".tar.gz"
		names := []string{archive, archive + ".sha256"}
		if signed {
			names = append(names, archive+".sha256.minisig")
		}
		for _, n := range names {
			p := filepath.Join(folder, tool, version, n)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			body := []byte("bytes of " + n)
			if err := os.WriteFile(p, body, 0o644); err != nil {
				t.Fatal(err)
			}
			files[tool+"/"+version+"/"+n] = body
		}
	}
	write("lmice", "2026.12.03-aaaaaaaaaa", "linux-x86_64", true) // a later date, written first
	write("lmice", "2026.12.02-bbbbbbbbbb", "linux-x86_64", true)
	write("lmice", "2026.12.02-bbbbbbbbbb", "windows-x86_64", true)
	write("micedale", "2026.12.02-bbbbbbbbbb", "linux-x86_64", true)
	write("micedale", "2026.12.02-bbbbbbbbbb", "darwin-arm64", false) // not whole
	// A version folder still being written is no version.
	if err := os.MkdirAll(filepath.Join(folder, "lmice", "2026.12.04-cccccccccc.part"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(folder, "lmice", "2026.12.03-aaaaaaaaaa"), old, old); err != nil {
		t.Fatal(err)
	}
	keyed := "#!/bin/sh\n# install.sh with the fleet's own key\n"
	for name, text := range map[string]string{"install.sh": keyed, releaseKeyName: "untrusted comment: test\nRWQ\n"} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// GitHub has the newest lmice's Linux archive already.
	gh.has("lmice-2026.12.02-bbbbbbbbbb", "lmice-2026.12.02-bbbbbbbbbb-linux-x86_64.tar.gz")

	// The token file kept for another repository is not sent to this one:
	// with no gh either, there is no token to write with.
	if err := os.WriteFile(githubReleasesRecord(home), []byte("o/other\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ghpRun(t, cli.Options{Yes: true}, "push", "--releases"); err == nil || !strings.Contains(err.Error(), "needs a token") {
		t.Fatalf("another repository's token: %v", err)
	}
	if len(gh.requests) != 0 {
		t.Fatalf("GitHub was asked with another repository's token: %v", gh.requests)
	}
	if err := os.WriteFile(githubReleasesRecord(home), []byte("o/r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := ghpRun(t, cli.Options{DryRun: true, JSON: true}, "push", "--releases")
	if !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("plan: %v\n%s", err, out)
	}
	var plan GitHubReleaseCopy
	if err := json.Unmarshal([]byte(out), &plan); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"lmice-2026.12.02-bbbbbbbbbb-linux-x86_64.tar.gz.sha256", "lmice-2026.12.02-bbbbbbbbbb-linux-x86_64.tar.gz.sha256.minisig",
		"lmice-2026.12.02-bbbbbbbbbb-windows-x86_64.tar.gz", "lmice-2026.12.02-bbbbbbbbbb-windows-x86_64.tar.gz.sha256", "lmice-2026.12.02-bbbbbbbbbb-windows-x86_64.tar.gz.sha256.minisig",
		"micedale-2026.12.02-bbbbbbbbbb-linux-x86_64.tar.gz", "micedale-2026.12.02-bbbbbbbbbb-linux-x86_64.tar.gz.sha256", "micedale-2026.12.02-bbbbbbbbbb-linux-x86_64.tar.gz.sha256.minisig",
		"install.sh",
	}
	if strings.Join(plan.Planned, ",") != strings.Join(want, ",") {
		t.Fatalf("planned %v\nwant    %v", plan.Planned, want)
	}
	if w := gh.writes(); len(w) != 0 {
		t.Fatalf("a plan wrote %v", w)
	}

	if out, err := ghpRun(t, cli.Options{Yes: true}, "push", "--releases"); err != nil || !strings.Contains(out, "9 of 9 file(s) copied") {
		t.Fatalf("copy: %v\n%s", err, out)
	}
	for key, body := range files {
		parts := strings.SplitN(key, "/", 3)
		got, there := gh.assets[parts[0]+"-"+parts[1]][parts[2]]
		switch {
		case parts[1] == "2026.12.03-aaaaaaaaaa" || strings.Contains(parts[2], "darwin"):
			if there {
				t.Errorf("%s was copied", key)
			}
		case strings.HasPrefix(string(got), "old "):
		case string(got) != string(body):
			t.Errorf("%s on GitHub: %q", key, got)
		}
	}
	if gh.install != keyed {
		t.Errorf("install.sh on GitHub is not the release folder's: %q", gh.install)
	}
	before := len(gh.writes())
	if out, err := ghpRun(t, cli.Options{Yes: true}, "push", "--releases"); err != nil || !strings.Contains(out, "nothing to copy") {
		t.Fatalf("rerun: %v\n%s", err, out)
	}
	if len(gh.writes()) != before {
		t.Fatalf("a rerun wrote %v", gh.writes()[before:])
	}
}
