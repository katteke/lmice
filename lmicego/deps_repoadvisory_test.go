package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestGithubRange(t *testing.T) {
	cmp := versionCompare("npm")
	for _, c := range []struct {
		rng, patched string
		events       []map[string]string
		versions     []string
		bad          bool
	}{
		{rng: ">=8.3.0,<=8.3.6", patched: "8.3.7", events: []map[string]string{{"introduced": "8.3.0"}, {"fixed": "8.3.7"}}},
		{rng: ">= 4.0.0,<=6.4.5", patched: "6.4.6", events: []map[string]string{{"introduced": "4.0.0"}, {"fixed": "6.4.6"}}},
		{rng: "<=1.5.0", patched: "1.5.1", events: []map[string]string{{"introduced": "0"}, {"fixed": "1.5.1"}}},
		{rng: "< 2.0.0", events: []map[string]string{{"introduced": "0"}, {"fixed": "2.0.0"}}},
		{rng: "<= 3.0.0", events: []map[string]string{{"introduced": "0"}, {"last_affected": "3.0.0"}}},
		// A patched version not above the bound is not taken as the fix.
		{rng: "<= 3.0.0", patched: "2.9.0", events: []map[string]string{{"introduced": "0"}, {"last_affected": "3.0.0"}}},
		{rng: "> 1.0.0, < 1.4.0", events: []map[string]string{{"introduced": "1.0.0"}, {"fixed": "1.4.0"}}},
		{rng: "= 1.2.3", versions: []string{"1.2.3"}},
		// Semver's form, bounds apart by a space (GHSA-jg5c-8mvg-5wph).
		{rng: ">= 12.0.0 <12.10.0", patched: "12.10.0", events: []map[string]string{{"introduced": "12.0.0"}, {"fixed": "12.10.0"}}},
		{rng: ">=1.0.0 <= 1.2.0", patched: "1.2.1", events: []map[string]string{{"introduced": "1.0.0"}, {"fixed": "1.2.1"}}},
		{rng: ">=", bad: true},
		{rng: ">= 1.0.0 <", bad: true},
		{rng: "", bad: true},
		{rng: "every version", bad: true},
	} {
		r, versions, err := githubRange(c.rng, c.patched, cmp)
		if c.bad {
			if err == nil {
				t.Errorf("%q: read as %v, want an error", c.rng, r)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(r.Events, c.events) || !reflect.DeepEqual(versions, c.versions) {
			t.Errorf("%q %q: %v %v %v, want %v %v", c.rng, c.patched, r.Events, versions, err, c.events, c.versions)
		}
	}
}

// viteAdvisory is GitHub's answer for GHSA-p4f5-76q4-ffq7 as read on
// 2026-11-18, cut to what lmice reads.
const viteAdvisory = `{"ghsa_id":"GHSA-p4f5-76q4-ffq7","cve_id":null,"summary":"Remote code execution using __vite-browser-external virtual module","severity":"critical","state":"published","withdrawn_at":null,
"vulnerabilities":[
{"package":{"ecosystem":"npm","name":"vite"},"vulnerable_version_range":">=8.3.0,<=8.3.6","patched_versions":"8.3.7"},
{"package":{"ecosystem":"npm","name":"vite"},"vulnerable_version_range":">=8.2.0,<=8.2.4","patched_versions":"8.2.5"},
{"package":{"ecosystem":"npm","name":"vite"},"vulnerable_version_range":">=8.0.0,<=8.1.6","patched_versions":"8.1.7"},
{"package":{"ecosystem":"npm","name":"vite"},"vulnerable_version_range":">=7.0.0,<=7.3.7","patched_versions":"7.3.8"},
{"package":{"ecosystem":"npm","name":"vite"},"vulnerable_version_range":">= 4.0.0,<=6.4.5","patched_versions":"6.4.6"},
{"package":{"ecosystem":"npm","name":"vite-plus"},"vulnerable_version_range":"<=1.5.0","patched_versions":"1.5.1"},
{"package":{"ecosystem":"maven","name":"org.example:thing"},"vulnerable_version_range":"<1.0","patched_versions":"1.0"}]}`

func repoAdvisoryServer(t *testing.T) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/vitejs/vite/security-advisories/GHSA-p4f5-76q4-ffq7":
			if r.Header.Get("User-Agent") == "" {
				http.Error(w, "GitHub refuses a request without a User-Agent", http.StatusForbidden)
				return
			}
			w.Write([]byte(viteAdvisory))
		case "/repos/owner/repo/security-advisories/GHSA-wwww-wwww-wwww":
			w.Write([]byte(`{"ghsa_id":"GHSA-wwww-wwww-wwww","severity":"high","state":"published","withdrawn_at":"2026-11-01T00:00:00Z","vulnerabilities":[]}`))
		case "/repos/owner/repo/security-advisories/GHSA-dddd-dddd-dddd":
			w.Write([]byte(`{"ghsa_id":"GHSA-dddd-dddd-dddd","severity":"high","state":"draft","vulnerabilities":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	old := repoAdvisoryAPI
	repoAdvisoryAPI = srv.URL
	t.Cleanup(func() { repoAdvisoryAPI = old })
	t.Setenv("LINUXMICE_DEPS_SEEN", filepath.Join(t.TempDir(), "deps-seen.json"))
}

func TestRepoAdvisoryIsReadKeptAndJudged(t *testing.T) {
	repoAdvisoryServer(t)
	now := time.Date(2026, 11, 18, 19, 0, 0, 0, time.UTC)

	// Anything but a GitHub advisory's page is left to the id check.
	if _, isLink, err := keepRepoAdvisory("GHSA-p4f5-76q4-ffq7", now); isLink || err != nil {
		t.Fatalf("an id taken as a link: %v %v", isLink, err)
	}
	id, isLink, err := keepRepoAdvisory("https://github.com/vitejs/vite/security/advisories/GHSA-P4F5-76Q4-FFQ7", now)
	if err != nil || !isLink || id != "GHSA-p4f5-76q4-ffq7" {
		t.Fatalf("keep: %q %v %v", id, isLink, err)
	}
	// Read again, it replaces its copy rather than adding one.
	if _, _, err := keepRepoAdvisory("github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7/", now); err != nil {
		t.Fatal(err)
	}
	kept, err := loadKept()
	if err != nil || len(kept) != 1 {
		t.Fatalf("kept: %+v %v", kept, err)
	}
	k := kept[0]
	if k.URL != "https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7" || len(k.Packages) != 2 || k.Packages[0].Name != "vite" || k.Packages[1].Name != "vite-plus" {
		t.Fatalf("kept advisory: %+v", k)
	}
	vite := k.Packages[0].Advisory
	if vite.Severity != "CRITICAL" || len(vite.Ranges) != 5 {
		t.Fatalf("vite's entry: %+v", vite)
	}
	for version, want := range map[string]string{"8.3.5": "8.3.7", "8.3.4": "8.3.7", "8.1.6": "8.1.7", "7.3.1": "7.3.8", "4.0.0": "6.4.6"} {
		if hit, fixed := vite.affects("npm", version); !hit || fixed != want {
			t.Errorf("vite %s: %v %q, want affected, fixed in %s", version, hit, fixed, want)
		}
	}
	for _, version := range []string{"8.3.7", "8.2.5", "8.1.7", "7.3.8", "6.4.6", "3.2.11"} {
		if hit, _ := vite.affects("npm", version); hit {
			t.Errorf("vite %s raised, though not affected", version)
		}
	}

	// Judged beside OSV's lists while OSV has not got it.
	advisories := map[string]map[string][]advisory{}
	shown, inOSV := mergeKept(advisories, kept)
	if len(inOSV) != 0 || len(shown) != 1 || shown[0].InOSV || len(advisories["npm"]["vite"]) != 1 || len(advisories["npm"]["vite-plus"]) != 1 {
		t.Fatalf("merged: %+v %v %+v", shown, inOSV, advisories)
	}
	// Once OSV names it, OSV's entry is judged and the copy leaves.
	advisories = map[string]map[string][]advisory{"npm": {"vite": {{ID: "GHSA-p4f5-76q4-ffq7"}}}}
	shown, inOSV = mergeKept(advisories, kept)
	if !reflect.DeepEqual(inOSV, []string{"GHSA-p4f5-76q4-ffq7"}) || !shown[0].InOSV || len(advisories["npm"]["vite"]) != 1 || advisories["npm"]["vite-plus"] != nil {
		t.Fatalf("with OSV's copy: %+v %v %+v", shown, inOSV, advisories)
	}
}

func TestRepoAdvisoryRefusals(t *testing.T) {
	repoAdvisoryServer(t)
	now := time.Now()
	for link, want := range map[string]string{
		"https://github.com/vitejs/vite/security/advisories/GHSA-aaaa-bbbb-cccc": "has no published advisory",
		"https://github.com/owner/repo/security/advisories/GHSA-wwww-wwww-wwww":  "was withdrawn",
		"https://github.com/owner/repo/security/advisories/GHSA-dddd-dddd-dddd":  "not published",
	} {
		if _, isLink, err := keepRepoAdvisory(link, now); !isLink || err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v %v, want an error saying %q", link, isLink, err, want)
		}
	}
	if kept, err := loadKept(); err != nil || len(kept) != 0 {
		t.Fatalf("a refused advisory was kept: %+v %v", kept, err)
	}
}

func TestOSVNamesAndTheUnknownAdvisory(t *testing.T) {
	dir := t.TempDir()
	line := "vite\t2026-11-17T00:00:00Z\t{\"id\":\"GHSA-aaaa-bbbb-cccc\",\"aliases\":[\"CVE-2026-1234\"]}\n"
	if err := os.WriteFile(filepath.Join(dir, "npm.idx"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]bool{"GHSA-aaaa-bbbb-cccc": true, "GHSA-AAAA-BBBB-CCCC": true, "cve-2026-1234": true, "GHSA-p4f5-76q4-ffq7": false} {
		if got := osvNames(dir, id); got != want {
			t.Errorf("osvNames %s: %v, want %v", id, got, want)
		}
	}
	err := unknownAdvisory("GHSA-P4F5-76Q4-FFQ7", []DepsAdvisories{{Ecosystem: "npm", Synced: "2026-11-17T20:30:04Z"}})
	if err == nil || !strings.Contains(err.Error(), "in none of the advisory lists") || !strings.Contains(err.Error(), "lmice deps --advisory https://github.com/OWNER/REPO/security/advisories/GHSA-p4f5-76q4-ffq7") {
		t.Fatalf("unknown advisory: %v", err)
	}
}

func TestAnIDNoListNamesIsMatchedByOSVsAliases(t *testing.T) {
	// GHSA-jg5c-8mvg-5wph, kept from its repository, has no cve_id: its
	// CVE came from another numbering authority, so --advisory CVE-...
	// said no list names it. OSV's record of the CVE names the advisory.
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		switch r.URL.Path {
		case "/v1/vulns/CVE-2026-145650":
			w.Write([]byte(`{"id":"CVE-2026-145650","aliases":["GHSA-jg5c-8mvg-5wph"],"related":["GHSA-zzzz-zzzz-zzzz"]}`))
		case "/v1/vulns/CVE-2026-1111":
			w.Write([]byte(`{"id":"CVE-2026-1111","aliases":["GHSA-aaaa-bbbb-cccc","$(rm -rf)"]}`))
		case "/v1/vulns/CVE-2026-5000":
			http.Error(w, "busy", http.StatusServiceUnavailable)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	old := osvVulnAPI
	osvVulnAPI = srv.URL + "/v1/vulns/"
	t.Cleanup(func() { osvVulnAPI = old })
	dir := t.TempDir()
	line := "vite\t2026-11-17T00:00:00Z\t{\"id\":\"GHSA-aaaa-bbbb-cccc\"}\n"
	if err := os.WriteFile(filepath.Join(dir, "npm.idx"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	kept := []keptAdvisory{{ID: "GHSA-jg5c-8mvg-5wph"}}
	for id, want := range map[string]string{
		// A kept advisory, by OSV's aliases (a related one is not the same).
		"CVE-2026-145650": "GHSA-jg5c-8mvg-5wph",
		// OSV's own list here names the alias; a word that is no id is
		// never taken.
		"CVE-2026-1111": "GHSA-aaaa-bbbb-cccc",
		// OSV knows no such id.
		"CVE-2026-9999": "",
	} {
		got, err := advisoryByAlias(id, dir, kept)
		if err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", id, got, err, want)
		}
	}
	if got, err := advisoryByAlias("CVE-2026-5000", dir, kept); got != "" || err == nil || !strings.Contains(err.Error(), "503") {
		t.Errorf("OSV unavailable: %q %v, want the error", got, err)
	}
	if asked != 4 {
		t.Errorf("OSV asked %d times, want once per id", asked)
	}
}
