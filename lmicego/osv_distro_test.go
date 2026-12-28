package main

import (
	"archive/zip"
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A fake OSV bucket with folders: FOLDER/all.zip from the entries listed
// for it, FOLDER/modified_id.csv, FOLDER/ID.json.
type fakeBucket struct {
	mu      sync.Mutex
	entries map[string]string   // id -> JSON
	folders map[string][]string // folder -> ids in its all.zip
	csv     map[string]string
	got     []string
}

func (f *fakeBucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	folder, file, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	f.got = append(f.got, folder+"/"+file)
	switch {
	case file == "all.zip":
		ids, ok := f.folders[folder]
		if !ok {
			http.NotFound(w, r)
			return
		}
		var buf bytes.Buffer
		z := zip.NewWriter(&buf)
		for _, id := range ids {
			w, _ := z.Create(id + ".json")
			w.Write([]byte(f.entries[id]))
		}
		z.Close()
		w.Header().Set("Content-Length", fmt.Sprint(buf.Len()))
		w.Write(buf.Bytes())
	case file == "modified_id.csv" && f.csv[folder] != "":
		w.Write([]byte(f.csv[folder]))
	case strings.HasSuffix(file, ".json") && f.entries[strings.TrimSuffix(file, ".json")] != "":
		w.Write([]byte(f.entries[strings.TrimSuffix(file, ".json")]))
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeBucket) count(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, p := range f.got {
		if p == path {
			n++
		}
	}
	return n
}

// distroEntry is a distribution's entry as OSV writes it: no aliases, the
// CVE in upstream, one affected package per release.
func distroEntry(id, modified, cve, name string, fixed map[string]string) string {
	var affected []string
	for eco, version := range fixed {
		affected = append(affected, fmt.Sprintf(`{"package":{"name":%q,"ecosystem":%q},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":%q}]}],"versions":["0.1-1","0.2-1"]}`, name, eco, version))
	}
	return fmt.Sprintf(`{"id":%q,"modified":%q,"upstream":[%q],"summary":"about %s","affected":[%s]}`, id, modified, cve, name, strings.Join(affected, ","))
}

func TestOSVDistributionLists(t *testing.T) {
	needsPOSIXShell(t)
	bucket := &fakeBucket{
		entries: map[string]string{
			"DEBIAN-CVE-2026-1": distroEntry("DEBIAN-CVE-2026-1", "2026-11-10T10:00:00Z", "CVE-2026-1", "brotli", map[string]string{"Debian:13": "1.1.0-2+deb13u1", "Debian:12": "1.0.9-2+deb12u1"}),
			"ALPINE-CVE-2026-1": distroEntry("ALPINE-CVE-2026-1", "2026-11-09T10:00:00Z", "CVE-2026-1", "brotli", map[string]string{"Alpine:v3.23": "1.2.0-r0", "Alpine:v3.22": "1.1.0-r3"}),
			"UBUNTU-CVE-2026-1": distroEntry("UBUNTU-CVE-2026-1", "2026-11-09T10:00:00Z", "CVE-2026-1", "brotli", map[string]string{"Ubuntu:26.04:LTS": "1.1.0-2ubuntu1"}),
			"CVE-2016-1":        distroEntry("CVE-2016-1", "2024-10-04T14:58:33Z", "CVE-2016-1", "brotli", map[string]string{"Debian:13": "0.3.0-1"}),
		},
		folders: map[string][]string{
			// OSV's folders per release, frozen in 2024: never read.
			"Debian:13": {"CVE-2016-1"},
			"Debian":    {"DEBIAN-CVE-2026-1"},
			"Alpine":    {"ALPINE-CVE-2026-1"},
			"Ubuntu":    {"UBUNTU-CVE-2026-1", "ALPINE-CVE-2026-1", "DEBIAN-CVE-2026-1"},
		},
		csv: map[string]string{},
	}
	server := httptest.NewServer(bucket)
	defer server.Close()
	client := server.Client()
	dir := t.TempDir()
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	before := map[string]osvState{}

	// A distribution's releases from its one whole dump, downloaded once.
	alpine := updateGroup(client, server.URL, dir, []string{"Alpine:v3.22", "Alpine:v3.23"}, before, now)
	if alpine["Alpine:v3.22"].Entries != 1 || alpine["Alpine:v3.23"].Entries != 1 || alpine["Alpine:v3.23"].Error != "" || bucket.count("Alpine/all.zip") != 1 {
		t.Fatalf("%+v, %v", alpine, bucket.got)
	}
	debian := updateGroup(client, server.URL, dir, []string{"Debian:12", "Debian:13"}, before, now)
	if debian["Debian:13"].Entries != 1 || debian["Debian:12"].Entries != 1 || debian["Debian:13"].Synced != "2026-11-10T10:00:00Z" || bucket.count("Debian/all.zip") != 1 || bucket.count("Debian:13/all.zip") != 0 {
		t.Fatalf("%+v, %v", debian, bucket.got)
	}
	found, err := loadAdvisories(dir, map[string]map[string]bool{"Debian:13": {"brotli": true}, "Alpine:v3.22": {"brotli": true}})
	if err != nil {
		t.Fatal(err)
	}
	brotli := found["Debian:13"]["brotli"]
	if len(brotli) != 1 || strings.Join(brotli[0].Aliases, ",") != "CVE-2026-1" || brotli[0].Versions != nil {
		t.Fatalf("%+v", brotli)
	}
	if hit, fixed := brotli[0].affects("Debian:13", "1.1.0-2+b7"); !hit || fixed != "1.1.0-2+deb13u1" {
		t.Errorf("%v %q", hit, fixed)
	}
	if hit, fixed := found["Alpine:v3.22"]["brotli"][0].affects("Alpine:v3.22", "1.1.0-r2"); !hit || fixed != "1.1.0-r3" {
		t.Errorf("%v %q", hit, fixed)
	}

	// A dump past the limit is not downloaded: said.
	saved := osvZipLimit
	osvZipLimit = 64
	defer func() { osvZipLimit = saved }()
	ubuntu := updateGroup(client, server.URL, dir, []string{"Ubuntu:26.04:LTS"}, before, now)
	if e := ubuntu["Ubuntu:26.04:LTS"].Error; !strings.Contains(e, "Ubuntu's whole dump is") {
		t.Errorf("%q", e)
	}
	osvZipLimit = saved

	// A day later: the changes from the distribution's list, fetched once
	// from its folder for both releases.
	bucket.mu.Lock()
	bucket.entries["DEBIAN-CVE-2026-2"] = distroEntry("DEBIAN-CVE-2026-2", "2026-11-11T09:00:00Z", "CVE-2026-2", "openssl", map[string]string{"Debian:13": "3.5.4-1~deb13u2"})
	bucket.csv["Debian"] = "2026-11-11T09:00:00Z,DEBIAN-CVE-2026-2\n2026-11-10T10:00:00Z,DEBIAN-CVE-2026-1\n2026-11-01T10:00:00Z,DEBIAN-CVE-2025-9\n"
	bucket.mu.Unlock()
	later := updateGroup(client, server.URL, dir, []string{"Debian:12", "Debian:13"}, debian, now.Add(25*time.Hour))
	if later["Debian:13"].Entries != 2 || later["Debian:12"].Entries != 1 || later["Debian:13"].Synced != "2026-11-11T09:00:00Z" || later["Debian:13"].Error != "" {
		t.Errorf("%+v", later)
	}
	if bucket.count("Debian/DEBIAN-CVE-2026-2.json") != 1 || bucket.count("Debian/all.zip") != 1 || bucket.count("Debian/DEBIAN-CVE-2026-1.json") != 0 {
		t.Errorf("fetched %v", bucket.got)
	}

	// What a run refreshes while it reads the machines: the language lists
	// and the releases a run needed in the last 30 days.
	states := loadOSVState(dir)
	for eco, st := range later {
		states[eco] = st
	}
	for eco, st := range alpine {
		states[eco] = st
	}
	if err := saveOSVState(dir, states); err != nil {
		t.Fatal(err)
	}
	markOSVUsed(dir, []string{"Debian:13", "Alpine:v3.23"}, now)
	known := strings.Join(osvKnown(dir, now.Add(24*time.Hour), true), ",")
	if !strings.HasSuffix(known, ",Alpine:v3.23,Debian:13") || strings.Contains(known, "Debian:12") {
		t.Errorf("%s", known)
	}
	if known := strings.Join(osvKnown(dir, now.Add(31*24*time.Hour), true), ","); strings.Contains(known, "Debian:13") {
		t.Errorf("a release not needed for a month is still refreshed: %s", known)
	}
}

// Ubuntu rates its own entries (negligible to critical) in severity.
func TestOSVUbuntuSeverity(t *testing.T) {
	body := `{"id":"UBUNTU-CVE-2026-3","modified":"2026-11-10T10:00:00Z","upstream":["CVE-2026-3"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N"},{"type":"Ubuntu","score":"high"}],"affected":[{"package":{"name":"curl","ecosystem":"Ubuntu:24.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"8.5.0-2ubuntu10.7"}]}]}]}`
	lines, _, err := osvLines("Ubuntu:24.04:LTS", []byte(body))
	if err != nil || len(lines) != 1 || !strings.Contains(lines[0], `"severity":"HIGH"`) || !strings.Contains(lines[0], `"aliases":["CVE-2026-3"]`) {
		t.Errorf("%v %v", lines, err)
	}
}

// The kernel is lmice cve's: a distribution's kernel packages get no line,
// and an entry about the kernel alone is not fetched again when it changes
// (Ubuntu's kernels changed 1.9 GB of entries in one day).
func TestOSVLeavesTheKernelToCVE(t *testing.T) {
	needsPOSIXShell(t)
	for name, want := range map[string]bool{
		"linux": true, "linux-hwe-7.0": true, "linux-signed-hwe-7.0": true, "linux-main-signed-hwe-7.0": true,
		"linux-azure-fde-6.14": true, "linux-meta-hwe-7.0": true, "linux-raspi2": true, "linux-ti-omap4": true, "linux-signed-amd64": true, "linux-lts": true,
		"linux-firmware": false, "linux-firmware-intel-wireless": false, "linux-base": false, "linux-atm": false, "linuxptp": false, "linux-headers": false,
	} {
		if kernelFlavor.MatchString(name) != want {
			t.Errorf("%s: kernel %v", name, !want)
		}
	}
	two := func(id, modified, kernelName, otherName string) string {
		var affected []string
		for _, name := range []string{kernelName, otherName} {
			if name != "" {
				affected = append(affected, fmt.Sprintf(`{"package":{"name":%q,"ecosystem":"Ubuntu:24.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"9.0-1"}]}]}`, name))
			}
		}
		return fmt.Sprintf(`{"id":%q,"modified":%q,"affected":[%s]}`, id, modified, strings.Join(affected, ","))
	}
	bucket := &fakeBucket{
		entries: map[string]string{
			"UBUNTU-CVE-2026-1": two("UBUNTU-CVE-2026-1", "2026-11-10T10:00:00Z", "linux-hwe-7.0", ""),
			"UBUNTU-CVE-2026-2": two("UBUNTU-CVE-2026-2", "2026-11-10T10:00:00Z", "linux", "curl"),
			"UBUNTU-CVE-2026-3": two("UBUNTU-CVE-2026-3", "2026-11-10T10:00:00Z", "", "curl"),
		},
		folders: map[string][]string{"Ubuntu": {"UBUNTU-CVE-2026-1", "UBUNTU-CVE-2026-2", "UBUNTU-CVE-2026-3"}},
		csv:     map[string]string{},
	}
	server := httptest.NewServer(bucket)
	defer server.Close()
	dir := t.TempDir()
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	first := updateGroup(server.Client(), server.URL, dir, []string{"Ubuntu:24.04:LTS"}, map[string]osvState{}, now)
	if st := first["Ubuntu:24.04:LTS"]; st.Entries != 2 || st.Error != "" {
		t.Fatalf("%+v", st)
	}
	if ids := loadKernelIDs(dir, "Ubuntu"); len(ids) != 1 || !ids["UBUNTU-CVE-2026-1"] {
		t.Errorf("%v", ids)
	}
	bucket.mu.Lock()
	bucket.entries["UBUNTU-CVE-2026-1"] = two("UBUNTU-CVE-2026-1", "2026-11-11T10:00:00Z", "linux-hwe-7.0", "")
	bucket.entries["UBUNTU-CVE-2026-3"] = two("UBUNTU-CVE-2026-3", "2026-11-11T09:00:00Z", "", "curl")
	bucket.entries["UBUNTU-CVE-2026-4"] = two("UBUNTU-CVE-2026-4", "2026-11-11T08:00:00Z", "linux-aws-7.0", "")
	bucket.csv["Ubuntu"] = "2026-11-11T10:00:00Z,UBUNTU-CVE-2026-1\n2026-11-11T09:00:00Z,UBUNTU-CVE-2026-3\n2026-11-11T08:00:00Z,UBUNTU-CVE-2026-4\n2026-11-10T10:00:00Z,UBUNTU-CVE-2026-2\n"
	bucket.mu.Unlock()
	later := updateGroup(server.Client(), server.URL, dir, []string{"Ubuntu:24.04:LTS"}, first, now.Add(25*time.Hour))
	if st := later["Ubuntu:24.04:LTS"]; st.Entries != 2 || st.Error != "" || st.Synced != "2026-11-11T10:00:00Z" {
		t.Errorf("%+v", st)
	}
	if bucket.count("Ubuntu/UBUNTU-CVE-2026-1.json") != 0 || bucket.count("Ubuntu/UBUNTU-CVE-2026-3.json") != 1 || bucket.count("Ubuntu/UBUNTU-CVE-2026-4.json") != 1 {
		t.Errorf("fetched %v", bucket.got)
	}
	if ids := loadKernelIDs(dir, "Ubuntu"); len(ids) != 2 || !ids["UBUNTU-CVE-2026-4"] {
		t.Errorf("a new kernel entry was not learned: %v", ids)
	}
}

// A language list with no copy here is not refreshed while the machines
// are read: a new server holding no npm or PyPI package never downloads
// their dumps. A copy kept
// is refreshed as before, and an advisory asked by id reads every list.
func TestOSVKnownLanguageListsOnlyWithACopy(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)
	if known := osvKnown(dir, now, false); len(known) != 0 {
		t.Errorf("a new machine refreshes %v", known)
	}
	if known := strings.Join(osvKnown(dir, now, true), ","); known != strings.Join(osvEcosystems, ",") {
		t.Errorf("an advisory by id: %s", known)
	}
	if err := saveOSVState(dir, map[string]osvState{"Go": {Synced: "2026-11-18T10:00:00Z", Checked: "2026-11-18T10:00:00Z"}}); err != nil {
		t.Fatal(err)
	}
	if known := strings.Join(osvKnown(dir, now, false), ","); known != "Go" {
		t.Errorf("with Go's copy: %s", known)
	}
	// A language copy no run needed for 30 days is no longer brought up to
	// date, as a release's is; one a run needed in them is. A copy from
	// before the day was kept counts from its first download.
	if err := saveOSVState(dir, map[string]osvState{
		"Go":        {Synced: "2026-11-18T10:00:00Z", Checked: "2026-11-18T10:00:00Z", Full: "2026-10-01T10:00:00Z", Used: "2026-11-10"},
		"npm":       {Synced: "2026-11-18T10:00:00Z", Checked: "2026-11-18T10:00:00Z", Full: "2026-09-01T10:00:00Z", Used: "2026-10-10"},
		"PyPI":      {Synced: "2026-11-18T10:00:00Z", Checked: "2026-11-18T10:00:00Z", Full: "2026-09-01T10:00:00Z"},
		"crates.io": {Synced: "2026-11-18T10:00:00Z", Checked: "2026-11-18T10:00:00Z", Full: "2026-11-01T10:00:00Z"},
	}); err != nil {
		t.Fatal(err)
	}
	if known := strings.Join(osvKnown(dir, now, false), ","); known != "crates.io,Go" && known != "Go,crates.io" {
		t.Errorf("by the day each was needed: %s", known)
	}
	markOSVUsed(dir, []string{"npm"}, now)
	if known := osvKnown(dir, now, false); !slices.Contains(known, "npm") || slices.Contains(known, "PyPI") {
		t.Errorf("needed again: %v", known)
	}
}
