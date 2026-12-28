package main

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSemverOrder(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.3", 0},
		{"v1.2.3", "1.2.3", 0},
		{"1.2.3+build.5", "1.2.3", 0},
		{"1.2", "1.2.0", 0},
		{"1.10.0", "1.9.9", 1},
		{"0.0.0-0", "0.0.0", -1},
		{"1.0.0-alpha", "1.0.0", -1},
		{"1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"1.0.0-alpha.1", "1.0.0-alpha.beta", -1},
		{"1.0.0-beta.2", "1.0.0-beta.11", -1},
		{"1.0.0-rc.1", "1.0.0-beta.11", 1},
		{"v0.0.0-20210101000000-abcdef123456", "v0.0.0-20220101000000-abcdef123456", -1},
		{"v2.0.0+incompatible", "v2.0.0", 0},
	} {
		if got := compareSemver(c.a, c.b); got != c.want {
			t.Errorf("compareSemver(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := compareSemver(c.b, c.a); got != -c.want {
			t.Errorf("compareSemver(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

func TestPEP440Order(t *testing.T) {
	// PEP 440's own example order, with the spellings it normalises.
	order := []string{"1.0.dev456", "1.0a1", "1.0a2.dev456", "1.0a12.dev456", "1.0a12", "1.0b1.dev456", "1.0b2", "1.0b2.post345.dev456", "1.0b2.post345", "1.0rc1.dev456", "1.0rc1", "1.0", "1.0+abc.5", "1.0.post456.dev34", "1.0.post456", "1.1.dev1", "1!0.5"}
	for i := 0; i+1 < len(order); i++ {
		a, okA := parsePEP440(order[i])
		b, okB := parsePEP440(order[i+1])
		if !okA || !okB {
			t.Fatalf("not parsed: %q %v, %q %v", order[i], okA, order[i+1], okB)
		}
		want := -1
		if order[i] == "1.0" && order[i+1] == "1.0+abc.5" {
			want = 0 // a local version is the same release for matching
		}
		if got := comparePEP440(a, b); got != want {
			t.Errorf("%s vs %s = %d, want %d", order[i], order[i+1], got, want)
		}
	}
	for _, same := range [][2]string{{"1.0", "1.0.0"}, {"1.0alpha1", "1.0a1"}, {"1.0-post1", "1.0.post1"}, {"1.0-1", "1.0.post1"}, {"1.0c1", "1.0rc1"}, {"V1.0", "1.0"}} {
		if !sameVersion("PyPI", same[0], same[1]) {
			t.Errorf("%s and %s are the same version", same[0], same[1])
		}
	}
	for _, bad := range []string{"", "abc", "1..0", "1.0-", "1.0 junk"} {
		if _, ok := parsePEP440(bad); ok {
			t.Errorf("%q read as a version", bad)
		}
	}
}

func TestOSVRanges(t *testing.T) {
	r := func(events ...string) osvRange {
		var out osvRange
		for i := 0; i < len(events); i += 2 {
			out.Events = append(out.Events, map[string]string{events[i]: events[i+1]})
		}
		return out
	}
	for _, c := range []struct {
		name    string
		r       osvRange
		version string
		hit     bool
		fixed   string
	}{
		{"before the fix", r("introduced", "0", "fixed", "1.5.0"), "1.4.9", true, "1.5.0"},
		{"at the fix", r("introduced", "0", "fixed", "1.5.0"), "1.5.0", false, ""},
		{"before introduced", r("introduced", "1.2.0", "fixed", "1.5.0"), "1.1.0", false, ""},
		{"second window", r("introduced", "0", "fixed", "1.5.0", "introduced", "2.0.0", "fixed", "2.3.0"), "2.1.0", true, "2.3.0"},
		{"between windows", r("introduced", "0", "fixed", "1.5.0", "introduced", "2.0.0", "fixed", "2.3.0"), "1.9.0", false, ""},
		{"events out of order", r("fixed", "2.3.0", "introduced", "2.0.0"), "2.2.0", true, "2.3.0"},
		{"last_affected includes", r("introduced", "0", "last_affected", "0.3.24"), "0.3.24", true, ""},
		{"last_affected excludes above", r("introduced", "0", "last_affected", "0.3.24"), "0.3.25", false, ""},
		{"no fix: every version", r("introduced", "0"), "99.0.0", true, ""},
		{"limit", r("introduced", "1.0.0", "limit", "2.0.0"), "2.0.0", false, ""},
		{"pre-release before fix", r("introduced", "0.0.0-0", "fixed", "0.9.0"), "0.9.0-rc.1", true, "0.9.0"},
	} {
		hit, fixed := inRange(c.r, c.version, compareSemver)
		if hit != c.hit || fixed != c.fixed {
			t.Errorf("%s: %s = %v %q, want %v %q", c.name, c.version, hit, fixed, c.hit, c.fixed)
		}
	}
	// PyPI's ranges use PEP 440 and its versions list whatever spelling.
	a := advisory{ID: "PYSEC-1", Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "2.0"}}}}}
	if hit, _ := a.affects("PyPI", "2.0rc1"); !hit {
		t.Error("2.0rc1 is before 2.0 in PEP 440")
	}
	if hit, _ := a.affects("PyPI", "2.0.0"); hit {
		t.Error("2.0.0 is 2.0, fixed")
	}
	listed := advisory{ID: "MAL-1", Versions: []string{"0.7.0", "0.7.1"}}
	if hit, _ := listed.affects("npm", "0.7.1"); !hit {
		t.Error("a listed version is affected")
	}
	if hit, _ := listed.affects("npm", "0.7.2"); hit {
		t.Error("an unlisted version with no range is not affected")
	}
	gov := advisory{ID: "GO-1", Ranges: []osvRange{{Type: "SEMVER", Events: []map[string]string{{"introduced": "0"}, {"fixed": "0.52.0"}}}}}
	if hit, fixed := gov.affects("Go", "v0.48.0"); !hit || fixed != "0.52.0" {
		t.Errorf("Go's v-prefixed version: %v %q", hit, fixed)
	}
	// A version listed by name keeps the fix its range names (PyPI's
	// entries carry both), and one listed outside every range the lowest
	// fix above it.
	both := advisory{ID: "GHSA-p", Versions: []string{"11.2.1", "11.3.0", "12.0.0"}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "13.0.0"}}}}}
	if hit, fixed := both.affects("PyPI", "11.3.0"); !hit || fixed != "13.0.0" {
		t.Errorf("a listed version lost its fix: %v %q", hit, fixed)
	}
	outside := advisory{ID: "GHSA-q", Versions: []string{"1.0.0"}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "2.0.0"}, {"fixed": "2.4.0"}, {"introduced": "3.0.0"}, {"fixed": "3.1.0"}}}}}
	if hit, fixed := outside.affects("npm", "1.0.0"); !hit || fixed != "2.4.0" {
		t.Errorf("a listed version outside the ranges: %v %q", hit, fixed)
	}
}

// osvLines and updateOSV are the one-ecosystem forms of osvEntryLines and
// updateGroup the tests below were written against.
func osvLines(eco string, body []byte) ([]string, string, error) {
	lines, modified, _, err := osvEntryLines(body, map[string]bool{eco: true})
	return lines[eco], modified, err
}

func updateOSV(client *http.Client, base, dir, eco string, st osvState, now time.Time) (osvState, error) {
	after := updateGroup(client, base, dir, []string{eco}, map[string]osvState{eco: st}, now)[eco]
	if after.Error != "" {
		return after, errors.New(after.Error)
	}
	return after, nil
}

func osvEntry(id, eco, name, extra string) string {
	return fmt.Sprintf(`{"id":%q,"modified":"2026-11-0%sT10:00:00.5Z","summary":"about %s\nmore","affected":[{"package":{"name":%q,"ecosystem":%q},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]},{"type":"GIT","repo":"x","events":[{"introduced":"abc"}]}]},{"package":{"name":"other","ecosystem":"PyPI"}}]%s}`, id, map[bool]string{true: "6", false: "5"}[strings.HasPrefix(id, "NEW")], id, name, eco, extra)
}

func TestOSVLinesKeepOnlyWhatMatches(t *testing.T) {
	lines, modified, err := osvLines("npm", []byte(osvEntry("GHSA-aaaa", "npm", "left-pad", `,"database_specific":{"severity":"critical"}`)))
	if err != nil || len(lines) != 1 || modified != "2026-11-05T10:00:00.5Z" {
		t.Fatalf("%v %q %v", lines, modified, err)
	}
	name, rest, _ := strings.Cut(lines[0], "\t")
	if name != "left-pad" || !strings.HasPrefix(rest, "GHSA-aaaa\t") || strings.Contains(rest, `"GIT"`) || !strings.Contains(rest, `"severity":"CRITICAL"`) || strings.Contains(rest, "more") {
		t.Errorf("%q", lines[0])
	}
	if lines, _, _ := osvLines("npm", []byte(`{"id":"GHSA-x","withdrawn":"2026-01-01T00:00:00Z","affected":[{"package":{"name":"a","ecosystem":"npm"}}]}`)); len(lines) != 0 {
		t.Errorf("a withdrawn entry was kept: %v", lines)
	}
	// PyPI names are kept normalised; a name with a tab or an id that is
	// not one is refused.
	lines, _, _ = osvLines("PyPI", []byte(osvEntry("PYSEC-1", "PyPI", "Foo_Bar.baz", "")))
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "foo-bar-baz\t") {
		t.Errorf("%v", lines)
	}
	if lines, _, _ := osvLines("npm", []byte(osvEntry("GHSA-t", "npm", "a\tb", ""))); len(lines) != 0 {
		t.Errorf("a name with a tab: %v", lines)
	}
	if _, _, err := osvLines("npm", []byte(`{"id":"../../etc","affected":[]}`)); err == nil {
		t.Error("an id with a path in it was taken")
	}
	if _, _, err := osvLines("npm", []byte(`not json`)); err == nil {
		t.Error("not JSON was taken")
	}
}

// A fake OSV bucket: all.zip, modified_id.csv (honouring Range) and the
// entries one by one.
type fakeOSV struct {
	mu      sync.Mutex
	entries map[string]string // id -> JSON
	csv     string
	zips    int
	fetched []string
}

func (f *fakeOSV) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/npm/")
	switch {
	case path == "all.zip":
		f.zips++
		var buf bytes.Buffer
		z := zip.NewWriter(&buf)
		for id, body := range f.entries {
			w, _ := z.Create(id + ".json")
			w.Write([]byte(body))
		}
		z.Close()
		w.Write(buf.Bytes())
	case path == "modified_id.csv":
		if r.Header.Get("Range") != "" {
			w.WriteHeader(http.StatusPartialContent)
		}
		w.Write([]byte(f.csv))
	case strings.HasSuffix(path, ".json"):
		id := strings.TrimSuffix(path, ".json")
		f.fetched = append(f.fetched, id)
		body, ok := f.entries[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(body))
	default:
		http.NotFound(w, r)
	}
}

func TestOSVRefreshWholeThenChanges(t *testing.T) {
	needsPOSIXShell(t)
	fake := &fakeOSV{entries: map[string]string{
		"GHSA-old":  osvEntry("GHSA-old", "npm", "left-pad", ""),
		"GHSA-gone": osvEntry("GHSA-gone", "npm", "is-odd", ""),
	}}
	server := httptest.NewServer(fake)
	defer server.Close()
	dir := t.TempDir()
	client := server.Client()
	now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	st, err := updateOSV(client, server.URL, dir, "npm", osvState{}, now)
	if err != nil || st.Entries != 2 || st.Synced != "2026-11-05T10:00:00.5Z" || fake.zips != 1 {
		t.Fatalf("%+v %v zips=%d", st, err, fake.zips)
	}
	// A day later: one entry changed, one new, one removed; the list
	// (newest first, its last line cut by the range) reaches back.
	fake.entries["GHSA-old"] = osvEntry("GHSA-old", "npm", "left-pad", `,"database_specific":{"severity":"CRITICAL"}`)
	fake.entries["NEW-1"] = osvEntry("NEW-1", "npm", "evil", "")
	delete(fake.entries, "GHSA-gone")
	fake.csv = "2026-11-06T10:00:00.5Z,NEW-1\n2026-11-06T09:00:00Z,GHSA-old\n2026-11-06T08:00:00Z,GHSA-gone\n2026-11-05T10:00:00.5Z,GHSA-old\n2026-11-04T1"
	st, err = updateOSV(client, server.URL, dir, "npm", st, now.Add(25*time.Hour))
	if err != nil || fake.zips != 1 || st.Synced != "2026-11-06T10:00:00.5Z" || st.Entries != 2 {
		t.Fatalf("%+v %v zips=%d fetched=%v", st, err, fake.zips, fake.fetched)
	}
	found, err := loadAdvisories(dir, map[string]map[string]bool{"npm": {"left-pad": true, "evil": true, "is-odd": true}})
	if err != nil {
		t.Fatal(err)
	}
	if len(found["npm"]["left-pad"]) != 1 || found["npm"]["left-pad"][0].Severity != "CRITICAL" || len(found["npm"]["evil"]) != 1 || len(found["npm"]["is-odd"]) != 0 {
		t.Errorf("%+v", found)
	}
	// More changed than the part read names: the whole dump again.
	fake.csv = "2026-11-08T10:00:00Z,A\n2026-11-08T09:00:00Z,B\n2026-11-0"
	if st, err = updateOSV(client, server.URL, dir, "npm", st, now.Add(50*time.Hour)); err != nil || fake.zips != 2 {
		t.Errorf("%+v %v zips=%d", st, err, fake.zips)
	}
	// Due once a day, or when asked.
	if osvDue(st, dir, "npm", false, now.Add(51*time.Hour)) || !osvDue(st, dir, "npm", true, now.Add(51*time.Hour)) || !osvDue(st, dir, "npm", false, now.Add(75*time.Hour)) {
		t.Error("due when checked a day ago or more, or forced")
	}
	os.Remove(filepath.Join(dir, "npm.idx"))
	if !osvDue(st, dir, "npm", false, now.Add(51*time.Hour)) {
		t.Error("due when the copy is gone")
	}
}

// A run beside another that holds the lists' lock fetches nothing and says
// so: another run is refreshing them, not "could not be brought up to
// date".
func TestOSVRefreshBesideAnotherRunSaysSo(t *testing.T) {
	t.Setenv("LINUXMICE_OSV_URL", "http://127.0.0.1:1")
	dir := t.TempDir()
	now := time.Now()
	if err := os.Mkdir(filepath.Join(dir, "refresh.lock"), 0o700); err != nil {
		t.Fatal(err)
	}
	states := refreshOSV(dir, []string{"npm"}, false, now)
	if st := states["npm"]; !st.Busy || st.Entries != 0 || st.Error != "" {
		t.Fatalf("%+v", st)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "state.json")); strings.Contains(string(raw), "busy") {
		t.Fatalf("kept: %s", raw)
	}
	text := textDeps(DepsReport{Advisories: []DepsAdvisories{{Ecosystem: "npm", Busy: true}, {Ecosystem: "PyPI", Entries: 5, Busy: true}}})
	if !strings.Contains(text, "npm 0 (another lmice run is downloading it now") || !strings.Contains(text, "PyPI 5 (another lmice run is refreshing it now") || strings.Contains(text, "not refreshed") {
		t.Fatal(text)
	}
	// A lock left by a run that ended long ago is taken over.
	old := now.Add(-time.Hour)
	os.Chtimes(filepath.Join(dir, "refresh.lock"), old, old)
	if st := refreshOSV(dir, []string{"npm"}, false, now)["npm"]; st.Busy || st.Error == "" {
		t.Fatalf("stale lock: %+v", st)
	}
}

// When the cache folder cannot be created (for example, a read-only folder),
// refreshOSV records an error instead of claiming another run is refreshing.
func TestOSVRefreshReportsUnwritableDirAsError(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	states := refreshOSV(filepath.Join(blocker, "osv"), []string{"npm"}, false, time.Now())
	st := states["npm"]
	if st.Busy || st.Error == "" {
		t.Fatalf("expected error (not busy), got %+v", st)
	}
}

// Without HOME (as plain PowerShell and Task Scheduler run on Windows),
// cache and state paths fall back to the profile instead of a relative path
// in the current working directory.
func TestPathsFallBackWhenHOMEIsEmpty(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CACHE_HOME", "")
	want := fleetHome()
	if want == "" {
		t.Skip("no home directory without HOME on this OS")
	}
	for name, got := range map[string]string{
		"osvDir":           osvDir(),
		"fixStamp":         fixStamp(),
		"aptPublishedFile": aptPublishedFile(),
	} {
		if !filepath.IsAbs(got) || !strings.HasPrefix(got, want) {
			t.Errorf("%s = %q, want under %q", name, got, want)
		}
	}
}
