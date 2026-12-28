package main

// The advisory lists `lmice deps` matches against: OSV's public dumps per
// ecosystem (osv-vulnerabilities.storage.googleapis.com), which carry the
// known vulnerabilities (RustSec, the Go database, GitHub's, PyPA's) and
// the malicious packages (OpenSSF's MAL- entries) of crates.io, Go, npm,
// PyPI and Pub in one format. They are kept on the machine that runs the
// check, under ~/.cache/linuxmice/osv, and matched there: no package name
// of the fleet leaves it for the match.
//
// A dump is downloaded whole once (all.zip; npm's is 220 MB, 231,292
// entries, 223,207 of them malware, when measured), reduced to one line
// per advisory and package (ECOSYSTEM.idx), and then kept current at most
// once a day from the dump's modified_id.csv (newest first: the start of it
// names what changed since) and the changed entries alone, about 30 to 120
// a day for npm. A dump is downloaded whole again only when more changed
// than that list's first 512 KB names.
//
// The systems' own packages and what runs in containers are matched the
// same way, against the lists of the distribution releases the fleet runs
// (Debian:13, Ubuntu:24.04:LTS, Alpine:v3.23, as OSV names them) and
// Bitnami's for runtimes (.NET, Node, Python); only the distributions a
// run meets are fetched, and only their releases met are kept. A release's
// list is taken from its distribution's one dump (Debian 78 MB, Ubuntu
// 780 MB, Alpine 9 MB, Bitnami 10 MB when measured): OSV's folders per
// release (Debian:13, Ubuntu:24.04:LTS) stopped in October 2024 and lack
// every advisory since. The changes come from the distribution's
// modified_id.csv and entries (Debian changed 408 entries a day, about
// 2 MB; Alpine 1,230, 5 MB; Ubuntu 3,602, 1.9 GB, nearly all of them its
// kernels' advisories at 540 KB each, when measured). The kernel's
// packages are lmice cve's (kernelFlavor): their lines are left out of
// the copies (Ubuntu:24.04:LTS's 108 MB to 4 MB, 513,018 of its 534,320
// lines), and an entry known to be about the kernel alone (FOLDER.kernel,
// one id a line) is not fetched again when it changes.

import (
	"archive/zip"
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// osvEcosystems are the language ecosystems lmice deps reads on every run,
// as OSV names them; a distribution release's and Bitnami's are read when a
// machine has packages of it (osvNeeded).
var osvEcosystems = []string{"crates.io", "Go", "npm", "PyPI", "Pub"}

// osvParent is OSV's folder that carries an ecosystem's changes
// (modified_id.csv and each entry): a distribution's for one of its
// releases (Debian for Debian:13), else the ecosystem's own.
func osvParent(eco string) string {
	parent, _, _ := strings.Cut(eco, ":")
	return parent
}

// osvIndex is an ecosystem's copy on this machine (ECOSYSTEM.idx, a
// release's colons as _).
func osvIndex(dir, eco string) string {
	return filepath.Join(dir, strings.ReplaceAll(eco, ":", "_")+".idx")
}

// isDistro says whether an ecosystem is a distribution release's, whose
// fixes are the distribution's own builds (dpkg's or apk's versions).
func isDistro(eco string) bool {
	return strings.HasPrefix(eco, "Debian:") || strings.HasPrefix(eco, "Ubuntu:") || strings.HasPrefix(eco, "Alpine:")
}

// osvRange is one OSV range: its type and its events, each one of
// introduced, fixed, last_affected or limit.
type osvRange struct {
	Type   string              `json:"type"`
	Events []map[string]string `json:"events"`
}

// advisory is one OSV entry as far as one package is concerned.
type advisory struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Summary  string   `json:"summary,omitempty"`
	Severity string   `json:"severity,omitempty"`
	// Info: RustSec's informational kind (unmaintained, unsound, notice),
	// which is not a vulnerability.
	Info   string     `json:"info,omitempty"`
	Ranges []osvRange `json:"ranges,omitempty"`
	// Versions: the versions named one by one; a distribution's are
	// left out where its ranges say the same.
	Versions []string `json:"versions,omitempty"`
}

func (a advisory) malware() bool { return strings.HasPrefix(a.ID, "MAL-") }

// osvState is what is known about one ecosystem's local copy.
type osvState struct {
	// Synced is the newest modified time in the copy; Checked when it was
	// last brought up to date; Full when it was last downloaded whole.
	Synced  string `json:"synced,omitempty"`
	Checked string `json:"checked,omitempty"`
	Full    string `json:"full,omitempty"`
	// Entries: the copy's lines, one per advisory and package.
	Entries int    `json:"entries"`
	Error   string `json:"error,omitempty"`
	// Used: the last day a run needed it (a release or Bitnami); such a
	// list is refreshed beside the language ones for 30 days after.
	Used string `json:"used,omitempty"`
	// Busy: this run found another refreshing the lists and used the
	// copy as it is (never kept).
	Busy bool `json:"-"`
}

func osvDir() string {
	if dir := os.Getenv("XDG_CACHE_HOME"); filepath.IsAbs(dir) {
		return filepath.Join(dir, "linuxmice", "osv")
	}
	return filepath.Join(fleetHome(), ".cache", "linuxmice", "osv")
}

// osvBase is where the dumps are; LINUXMICE_OSV_URL stands in for it in
// tests.
func osvBase() string {
	if base := os.Getenv("LINUXMICE_OSV_URL"); base != "" {
		return strings.TrimRight(base, "/")
	}
	return "https://osv-vulnerabilities.storage.googleapis.com"
}

func loadOSVState(dir string) map[string]osvState {
	states := map[string]osvState{}
	if raw, err := os.ReadFile(filepath.Join(dir, "state.json")); err == nil {
		json.Unmarshal(raw, &states)
	}
	return states
}

func saveOSVState(dir string, states map[string]osvState) error {
	raw, err := json.MarshalIndent(states, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, "state.json"), append(raw, '\n'))
}

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	part := fmt.Sprintf("%s.%d.part", path, os.Getpid())
	if err := os.WriteFile(part, data, 0o600); err != nil {
		return err
	}
	return os.Rename(part, path)
}

// refreshOSV brings each ecosystem's copy up to date when it was last
// checked a day ago or more (or force), one run at a time per machine: a
// run that finds another refreshing uses the copies as they are. The
// releases of one distribution are brought up to date together, from one
// list of changes. It returns every ecosystem's state after.
func refreshOSV(dir string, ecos []string, force bool, now time.Time) map[string]osvState {
	states := loadOSVState(dir)
	groups := map[string][]string{}
	var parents []string
	for _, eco := range ecos {
		if !osvDue(states[eco], dir, eco, force, now) {
			continue
		}
		parent := osvParent(eco)
		if groups[parent] == nil {
			parents = append(parents, parent)
		}
		groups[parent] = append(groups[parent], eco)
	}
	if len(parents) == 0 {
		return states
	}
	fail := func(err error) map[string]osvState {
		for _, parent := range parents {
			for _, eco := range groups[parent] {
				st := states[eco]
				st.Error = err.Error()
				states[eco] = st
			}
		}
		return states
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fail(err)
	}
	lock := filepath.Join(dir, "refresh.lock")
	busy := func() map[string]osvState {
		for _, parent := range parents {
			for _, eco := range groups[parent] {
				st := states[eco]
				st.Busy = true
				states[eco] = st
			}
		}
		return states
	}
	if err := os.Mkdir(lock, 0o700); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return fail(err)
		}
		if info, statErr := os.Stat(lock); statErr == nil && now.Sub(info.ModTime()) < 30*time.Minute {
			return busy()
		}
		os.Remove(lock)
		if err := os.Mkdir(lock, 0o700); err != nil {
			if !errors.Is(err, os.ErrExist) {
				return fail(err)
			}
			return busy()
		}
	}
	defer os.Remove(lock)
	removeStaleParts(dir, now)
	client := &http.Client{Timeout: 15 * time.Minute}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, parent := range parents {
		before := map[string]osvState{}
		for _, eco := range groups[parent] {
			before[eco] = states[eco]
		}
		wg.Add(1)
		go func(ecos []string) {
			defer wg.Done()
			after := updateGroup(client, osvBase(), dir, ecos, before, now)
			mu.Lock()
			for eco, st := range after {
				states[eco] = st
			}
			mu.Unlock()
		}(groups[parent])
	}
	wg.Wait()
	if err := saveOSVState(dir, states); err != nil {
		for _, eco := range ecos {
			st := states[eco]
			st.Error = err.Error()
			states[eco] = st
		}
	}
	return states
}

// removeStaleParts removes the half-written copies (NAME.PID.part) a run
// left an hour ago or more, as one that failed or was stopped leaves them;
// it runs holding the refresh lock, so no run is writing them.
func removeStaleParts(dir string, now time.Time) {
	parts, _ := filepath.Glob(filepath.Join(dir, "*.part"))
	for _, part := range parts {
		if info, err := os.Stat(part); err == nil && info.Mode().IsRegular() && now.Sub(info.ModTime()) >= time.Hour {
			os.Remove(part)
		}
	}
}

func osvDue(st osvState, dir, eco string, force bool, now time.Time) bool {
	if force || st.Synced == "" {
		return true
	}
	if _, err := os.Stat(osvIndex(dir, eco)); err != nil {
		return true
	}
	checked, err := time.Parse(time.RFC3339, st.Checked)
	return err != nil || now.Sub(checked) >= 24*time.Hour
}

// osvKnown is what a run refreshes while the machines are read: every list
// a run needed in the last 30 days (a language ecosystem a machine has
// packages of, a release, Bitnami), and every language one with all (an
// advisory asked by id). One needed for the first time, or again after 30
// days, is refreshed after the machines are read, a language one too: a new
// server with no npm or PyPI package never downloads their dumps (npm's 220
// MB; a 2 GB head's first Attention run reached 559 MB in a test run),
// and a copy no machine needs any more is no
// longer brought up to date.
func osvKnown(dir string, now time.Time, all bool) []string {
	states := loadOSVState(dir)
	var known []string
	for _, eco := range osvEcosystems {
		if all || states[eco].Synced != "" && osvRecent(states[eco], now) {
			known = append(known, eco)
		}
	}
	var more []string
	for eco, st := range states {
		if used, err := time.Parse("2006-01-02", st.Used); err == nil && now.Sub(used) < 30*24*time.Hour && !slices.Contains(known, eco) && !slices.Contains(osvEcosystems, eco) {
			more = append(more, eco)
		}
	}
	sort.Strings(more)
	return append(known, more...)
}

// osvRecent: a run needed the list in the last 30 days; a copy from before
// lmice kept that day counts from its first download.
func osvRecent(st osvState, now time.Time) bool {
	if used, err := time.Parse("2006-01-02", st.Used); err == nil {
		return now.Sub(used) < 30*24*time.Hour
	}
	for _, at := range []string{st.Full, st.Checked} {
		if t, err := time.Parse(time.RFC3339, at); err == nil {
			return now.Sub(t) < 30*24*time.Hour
		}
	}
	return false
}

// markOSVUsed records the day a run needed each of these lists (the
// releases and Bitnami the machines named, the language ecosystems they
// have packages of).
func markOSVUsed(dir string, ecos []string, now time.Time) {
	states := loadOSVState(dir)
	today := now.Format("2006-01-02")
	changed := false
	for _, eco := range ecos {
		if st, ok := states[eco]; ok && st.Used != today {
			st.Used = today
			states[eco] = st
			changed = true
		}
	}
	if changed {
		saveOSVState(dir, states)
	}
}

// updateGroup brings the copies of the ecosystems one OSV folder carries
// (one ecosystem, or releases of one distribution) up to date: the changed
// entries alone when modified_id.csv's first 512 KB reach back to the
// oldest copy's newest entry, else each whole dump. A copy that could not
// be brought up to date keeps its state, with the error.
func updateGroup(client *http.Client, base, dir string, ecos []string, before map[string]osvState, now time.Time) map[string]osvState {
	after := map[string]osvState{}
	stamp := now.UTC().Format(time.RFC3339)
	fail := func(eco string, err error) {
		st := before[eco]
		st.Error = err.Error()
		after[eco] = st
	}
	var patch, whole []string
	var since time.Time
	sinceText := ""
	for _, eco := range ecos {
		st := before[eco]
		synced, err := time.Parse(time.RFC3339Nano, st.Synced)
		if _, statErr := os.Stat(osvIndex(dir, eco)); statErr != nil || err != nil {
			whole = append(whole, eco)
			continue
		}
		patch = append(patch, eco)
		if sinceText == "" || synced.Before(since) {
			since, sinceText = synced, st.Synced
		}
	}
	if len(patch) > 0 {
		parent := osvParent(patch[0])
		ids, newest, reached, err := osvChanged(client, base, parent, sinceText)
		switch {
		case err != nil:
			for _, eco := range patch {
				fail(eco, err)
			}
		case !reached:
			whole = append(whole, patch...)
		default:
			counts, err := patchOSV(client, base, dir, parent, patch, ids)
			for _, eco := range patch {
				if err != nil {
					fail(eco, err)
					continue
				}
				st := before[eco]
				if newest != "" {
					st.Synced = newest
				}
				st.Entries, st.Checked, st.Error = counts[eco], stamp, ""
				after[eco] = st
			}
		}
	}
	if len(whole) > 0 {
		counts, newest, err := fullOSV(client, base, dir, osvParent(whole[0]), whole)
		for _, eco := range whole {
			if err != nil {
				fail(eco, err)
				continue
			}
			after[eco] = osvState{Synced: newest, Checked: stamp, Full: stamp, Entries: counts[eco], Used: before[eco].Used}
		}
	}
	return after
}

// osvChanged reads the start of modified_id.csv ("TIME,ID", newest first)
// for the entries modified after synced; reached says the part read goes
// back that far.
func osvChanged(client *http.Client, base, eco, synced string) ([]string, string, bool, error) {
	since, err := time.Parse(time.RFC3339Nano, synced)
	if err != nil {
		return nil, "", false, nil
	}
	request, _ := http.NewRequest(http.MethodGet, base+"/"+eco+"/modified_id.csv", nil)
	request.Header.Set("Range", "bytes=0-524287")
	request.Header.Set("User-Agent", "linuxmice-deps")
	response, err := client.Do(request)
	if err != nil {
		return nil, "", false, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusPartialContent {
		return nil, "", false, fmt.Errorf("%s modified_id.csv: HTTP %d", eco, response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return nil, "", false, err
	}
	lines := strings.Split(string(body), "\n")
	if response.StatusCode == http.StatusPartialContent && len(lines) > 0 {
		// The last line of a part may be cut.
		lines = lines[:len(lines)-1]
	}
	var ids []string
	newest := ""
	for _, line := range lines {
		stamp, id, ok := strings.Cut(strings.TrimSpace(line), ",")
		if !ok {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, stamp)
		if err != nil {
			continue
		}
		if newest == "" {
			newest = stamp
		}
		if !t.After(since) {
			return ids, newest, true, nil
		}
		if osvIDPattern.MatchString(id) {
			ids = append(ids, id)
		}
	}
	// What was read does not reach back that far: the whole dump is
	// cheaper than this many entries one by one.
	return ids, newest, false, nil
}

var osvIDPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]{1,80}$`)

// patchOSV fetches the changed entries from the folder that carries them
// (parent) and rewrites each ecosystem's copy with them; an entry that is
// gone (404) leaves the copies. It returns each copy's number of lines.
func patchOSV(client *http.Client, base, dir, parent string, ecos, changedIDs []string) (map[string]int, error) {
	want := map[string]bool{}
	for _, eco := range ecos {
		want[eco] = true
	}
	kernel := loadKernelIDs(dir, parent)
	var ids []string
	for _, id := range changedIDs {
		if !kernel[id] {
			ids = append(ids, id)
		}
	}
	type fetched struct {
		lines  map[string][]string
		kernel bool
		err    error
	}
	results := make([]fetched, len(ids))
	work := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range work {
				body, status, err := httpGet(client, base+"/"+parent+"/"+ids[i]+".json", 16<<20)
				switch {
				case err != nil:
					results[i].err = err
				case status == http.StatusNotFound:
				case status != http.StatusOK:
					results[i].err = fmt.Errorf("%s %s: HTTP %d", parent, ids[i], status)
				default:
					results[i].lines, _, results[i].kernel, results[i].err = osvEntryLines(body, want)
				}
			}
		}()
	}
	for i := range ids {
		work <- i
	}
	close(work)
	wg.Wait()
	changed := map[string]bool{}
	add := map[string][]string{}
	learned := false
	for i, r := range results {
		if r.err != nil {
			return nil, r.err
		}
		changed[ids[i]] = true
		for eco, lines := range r.lines {
			add[eco] = append(add[eco], lines...)
		}
		if r.kernel && !kernel[ids[i]] {
			kernel[ids[i]], learned = true, true
		}
	}
	if learned {
		if err := saveKernelIDs(dir, parent, kernel); err != nil {
			return nil, err
		}
	}
	counts := map[string]int{}
	for _, eco := range ecos {
		if len(changed) == 0 {
			counts[eco] = countLines(osvIndex(dir, eco))
			continue
		}
		n, err := rewriteIndex(osvIndex(dir, eco), changed, add[eco])
		if err != nil {
			return nil, err
		}
		counts[eco] = n
	}
	return counts, nil
}

func countLines(path string) int {
	file, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer file.Close()
	n := 0
	reader := bufio.NewReaderSize(file, 1<<20)
	for {
		_, err := reader.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return n
		}
		n++
	}
}

// rewriteIndex writes the index without the lines of the changed entries,
// then their new lines. The old index is closed before the new one takes its
// name: Windows refuses to rename over a file that is open, and the lists
// then stayed as they were (2026-11-28, a work laptop's copies two days old).
func rewriteIndex(path string, changed map[string]bool, add []string) (int, error) {
	old, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	closed := false
	defer func() {
		if !closed {
			old.Close()
		}
	}()
	part := fmt.Sprintf("%s.%d.part", path, os.Getpid())
	out, err := os.OpenFile(part, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	w := bufio.NewWriterSize(out, 1<<20)
	n := 0
	reader := bufio.NewReaderSize(old, 1<<20)
	for {
		line, err := reader.ReadString('\n')
		if line != "" {
			_, rest, _ := strings.Cut(line, "\t")
			id, _, _ := strings.Cut(rest, "\t")
			if !changed[id] {
				w.WriteString(line)
				n++
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			out.Close()
			os.Remove(part)
			return 0, err
		}
	}
	for _, line := range add {
		w.WriteString(line + "\n")
		n++
	}
	if err := w.Flush(); err != nil {
		out.Close()
		os.Remove(part)
		return 0, err
	}
	if err := out.Close(); err != nil {
		os.Remove(part)
		return 0, err
	}
	old.Close()
	closed = true
	if err := os.Rename(part, path); err != nil {
		os.Remove(part)
		return 0, err
	}
	return n, nil
}

// osvZipLimit is the largest dump downloaded: Ubuntu's was 780 MB when
// measured, npm's 220 MB.
var osvZipLimit int64 = 2 << 30

// fullOSV writes the copies of the ecosystems one folder carries anew from
// its whole dump (a distribution's for its releases), downloaded once and
// read once for all of them.
func fullOSV(client *http.Client, base, dir, folder string, ecos []string) (map[string]int, string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", err
	}
	request, _ := http.NewRequest(http.MethodGet, base+"/"+folder+"/all.zip", nil)
	request.Header.Set("User-Agent", "linuxmice-deps")
	response, err := client.Do(request)
	if err != nil {
		return nil, "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("%s all.zip: HTTP %d", folder, response.StatusCode)
	}
	if response.ContentLength > osvZipLimit {
		return nil, "", fmt.Errorf("%s's whole dump is %d MB, more than the %d MB lmice downloads", folder, response.ContentLength>>20, osvZipLimit>>20)
	}
	zipPath := filepath.Join(dir, fmt.Sprintf("%s.zip.%d.part", folder, os.Getpid()))
	file, err := os.OpenFile(zipPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, "", err
	}
	defer os.Remove(zipPath)
	_, err = io.Copy(file, io.LimitReader(response.Body, osvZipLimit))
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return nil, "", err
	}
	return indexZip(zipPath, dir, ecos)
}

// indexZip writes the indexes of these ecosystems anew from one dump, and
// returns each one's number of lines and the dump's newest entry.
func indexZip(zipPath, dir string, ecos []string) (map[string]int, string, error) {
	archive, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, "", fmt.Errorf("%s: %w", filepath.Base(zipPath), err)
	}
	defer archive.Close()
	type index struct {
		part string
		out  *os.File
		w    *bufio.Writer
		n    int
	}
	indexes := map[string]*index{}
	want := map[string]bool{}
	fail := func(err error) (map[string]int, string, error) {
		for _, x := range indexes {
			x.out.Close()
			os.Remove(x.part)
		}
		return nil, "", err
	}
	for _, eco := range ecos {
		part := fmt.Sprintf("%s.%d.part", osvIndex(dir, eco), os.Getpid())
		out, err := os.OpenFile(part, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return fail(err)
		}
		indexes[eco] = &index{part: part, out: out, w: bufio.NewWriterSize(out, 1<<20)}
		want[eco] = true
	}
	newest, newestText := time.Time{}, ""
	kernel := map[string]bool{}
	for _, f := range archive.File {
		if !strings.HasSuffix(f.Name, ".json") || f.UncompressedSize64 > 64<<20 {
			continue
		}
		r, err := f.Open()
		if err != nil {
			return fail(err)
		}
		body, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			return fail(err)
		}
		lines, modified, kernelOnly, err := osvEntryLines(body, want)
		if err != nil {
			// One malformed entry does not hide the others.
			continue
		}
		if kernelOnly {
			kernel[strings.TrimSuffix(filepath.Base(f.Name), ".json")] = true
		}
		if t, err := time.Parse(time.RFC3339Nano, modified); err == nil && t.After(newest) {
			newest, newestText = t, modified
		}
		for eco, eLines := range lines {
			x := indexes[eco]
			for _, line := range eLines {
				x.w.WriteString(line + "\n")
				x.n++
			}
		}
	}
	if newestText == "" {
		return fail(fmt.Errorf("%s held no entry", filepath.Base(zipPath)))
	}
	counts := map[string]int{}
	for eco, x := range indexes {
		if err := x.w.Flush(); err != nil {
			return fail(err)
		}
		if err := x.out.Close(); err != nil {
			return fail(err)
		}
		counts[eco] = x.n
	}
	if len(ecos) > 0 && isDistro(ecos[0]) {
		if err := saveKernelIDs(dir, osvParent(ecos[0]), kernel); err != nil {
			return fail(err)
		}
	}
	for eco, x := range indexes {
		if err := os.Rename(x.part, osvIndex(dir, eco)); err != nil {
			return fail(err)
		}
	}
	return counts, newestText, nil
}

// kernelFlavor is a distribution's kernel source package by its name
// (linux, linux-hwe-7.0, linux-signed-hwe-7.0, linux-azure-fde-6.14,
// Alpine's linux-lts): the kernel is lmice cve's, which judges the one
// running (ADR 0094), so its advisories are left out of the copies here.
// linux-firmware, linux-base and linux-atm are not kernels; a flavor not
// named here is kept, and kernelPackages leaves it to lmice cve by its
// binary packages.
var kernelFlavor = regexp.MustCompile(`^linux(-(signed|meta|main|restricted|lts|hwe|oem|aws|azure|gcp|gke|gkeop|ibm|intel|kvm|lowlatency|nvidia|oracle|raspi|realtime|riscv|xilinx|vmware|bluefield|fips|iot|starfive|allwinner|mtk|qcom|edge|virt|latest|generic|ti|euclid|snapdragon|armadaxp|mvl|ec2|dell300x|goldfish|keystone|mako|flo|grouper|manta|maguro|exynos|omap|imx|apple|laptop)[0-9]*([-.][a-z0-9.]+)*)?$`)

// The ids of a distribution's entries about its kernel alone, which a
// daily change does not fetch again: FOLDER.kernel, one id a line.
func kernelIDsPath(dir, parent string) string {
	return filepath.Join(dir, parent+".kernel")
}

func loadKernelIDs(dir, parent string) map[string]bool {
	ids := map[string]bool{}
	data, err := os.ReadFile(kernelIDsPath(dir, parent))
	if err != nil {
		return ids
	}
	for _, id := range strings.Split(string(data), "\n") {
		if osvIDPattern.MatchString(id) {
			ids[id] = true
		}
	}
	return ids
}

func saveKernelIDs(dir, parent string, ids map[string]bool) error {
	list := make([]string, 0, len(ids))
	for id := range ids {
		list = append(list, id)
	}
	sort.Strings(list)
	path := kernelIDsPath(dir, parent)
	part := fmt.Sprintf("%s.%d.part", path, os.Getpid())
	if err := os.WriteFile(part, []byte(strings.Join(list, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(part, path)
}

// osvEntryLines reduces one OSV entry to its index lines, NAME TAB ID TAB
// JSON, one per package of each ecosystem wanted; a withdrawn entry has
// none. The ids a distribution's entry is about (its upstream, such as the
// CVE of DEBIAN-CVE-...) count as its aliases. A distribution's kernel
// packages get no line; kernelOnly says the entry is about nothing else.
func osvEntryLines(body []byte, want map[string]bool) (lines map[string][]string, modified string, kernelOnly bool, err error) {
	var entry struct {
		ID        string                     `json:"id"`
		Modified  string                     `json:"modified"`
		Withdrawn string                     `json:"withdrawn"`
		Aliases   []string                   `json:"aliases"`
		Upstream  []string                   `json:"upstream"`
		Summary   string                     `json:"summary"`
		Database  map[string]json.RawMessage `json:"database_specific"`
		Severity  []struct {
			Type  string `json:"type"`
			Score string `json:"score"`
		} `json:"severity"`
		Affected []struct {
			Package struct {
				Name      string `json:"name"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			Ranges   []osvRange                 `json:"ranges"`
			Versions []string                   `json:"versions"`
			Database map[string]json.RawMessage `json:"database_specific"`
		} `json:"affected"`
	}
	if err := json.Unmarshal(body, &entry); err != nil {
		return nil, "", false, err
	}
	if !osvIDPattern.MatchString(entry.ID) {
		return nil, "", false, fmt.Errorf("%q is not an advisory id", entry.ID)
	}
	if entry.Withdrawn != "" {
		return nil, entry.Modified, false, nil
	}
	severity := rawString(entry.Database["severity"])
	for _, s := range entry.Severity {
		// Ubuntu's own rating (negligible to critical) where no
		// database_specific one is.
		if s.Type == "Ubuntu" && severity == "" {
			severity = s.Score
		}
	}
	aliases := entry.Aliases
	for _, id := range entry.Upstream {
		if id != entry.ID && !slices.Contains(aliases, id) {
			aliases = append(aliases, id)
		}
	}
	lines = map[string][]string{}
	kernel, other := false, false
	for _, a := range entry.Affected {
		name, eco := a.Package.Name, a.Package.Ecosystem
		if isDistro(eco) && kernelFlavor.MatchString(name) {
			kernel = true
			continue
		}
		other = true
		if !want[eco] || name == "" || strings.ContainsAny(name, "\t\n\r") {
			continue
		}
		adv := advisory{ID: entry.ID, Aliases: aliases, Summary: firstLine(entry.Summary), Severity: strings.ToUpper(severity), Info: rawString(a.Database["informational"]), Versions: a.Versions}
		for _, r := range a.Ranges {
			if r.Type == "SEMVER" || r.Type == "ECOSYSTEM" {
				adv.Ranges = append(adv.Ranges, r)
			}
		}
		// A distribution's list of versions repeats its ranges (Ubuntu's
		// names every build since the release): left out.
		if isDistro(eco) && len(adv.Ranges) > 0 {
			adv.Versions = nil
		}
		raw, err := json.Marshal(adv)
		if err != nil {
			return nil, "", false, err
		}
		lines[eco] = append(lines[eco], packageKey(eco, name)+"\t"+entry.ID+"\t"+string(raw))
	}
	return lines, entry.Modified, kernel && !other, nil
}

func rawString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

// packageKey is a package's name as the index and the match compare it:
// PyPI's normalised (PEP 503), the others as they are.
func packageKey(eco, name string) string {
	if eco == "PyPI" {
		return pypiName(name)
	}
	return name
}

var pypiSeparators = regexp.MustCompile(`[-_.]+`)

func pypiName(name string) string {
	return pypiSeparators.ReplaceAllString(strings.ToLower(name), "-")
}

// loadAdvisories reads, per ecosystem, the advisories of the packages
// wanted (by packageKey), streaming the index and decoding only those.
func loadAdvisories(dir string, wanted map[string]map[string]bool) (map[string]map[string][]advisory, error) {
	found := map[string]map[string][]advisory{}
	for eco, names := range wanted {
		if len(names) == 0 {
			continue
		}
		file, err := os.Open(osvIndex(dir, eco))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		found[eco] = map[string][]advisory{}
		reader := bufio.NewReaderSize(file, 1<<20)
		for {
			line, err := reader.ReadString('\n')
			if name, rest, ok := strings.Cut(line, "\t"); ok && names[name] {
				if _, body, ok := strings.Cut(rest, "\t"); ok {
					var a advisory
					if json.Unmarshal([]byte(body), &a) == nil {
						found[eco][name] = append(found[eco][name], a)
					}
				}
			}
			if err != nil {
				break
			}
		}
		file.Close()
	}
	return found, nil
}

// affects says whether an advisory covers this version of its package,
// and the version that fixes it when a range names one. A version the
// advisory lists by name still takes its fix from the ranges (PyPI's
// entries list both: the list alone lost pillow's 13.0.0).
func (a advisory) affects(eco, version string) (bool, string) {
	cmp := versionCompare(eco)
	for _, r := range a.Ranges {
		if hit, fixed := inRange(r, version, cmp); hit {
			return true, fixed
		}
	}
	for _, v := range a.Versions {
		if sameVersion(eco, v, version) {
			// Listed, though no range covers it: the lowest fix above it.
			fixed := ""
			for _, r := range a.Ranges {
				for _, e := range r.Events {
					if at := e["fixed"]; at != "" && cmp(at, version) > 0 && (fixed == "" || cmp(at, fixed) < 0) {
						fixed = at
					}
				}
			}
			return true, fixed
		}
	}
	return false, ""
}

func sameVersion(eco, a, b string) bool {
	if isDistro(eco) {
		return versionCompare(eco)(a, b) == 0
	}
	if eco == "PyPI" {
		pa, okA := parsePEP440(a)
		pb, okB := parsePEP440(b)
		if okA && okB {
			return comparePEP440(pa, pb) == 0
		}
	}
	return strings.TrimPrefix(a, "v") == strings.TrimPrefix(b, "v")
}

// versionCompare is the order of an ecosystem's versions: PEP 440 for
// PyPI, dpkg's for Debian's and Ubuntu's releases, apk's for Alpine's
// (osv_distro.go), semantic versioning for crates.io, npm, Go, Pub and
// Bitnami.
func versionCompare(eco string) func(a, b string) int {
	switch {
	case strings.HasPrefix(eco, "Debian:"), strings.HasPrefix(eco, "Ubuntu:"):
		return compareDpkg
	case strings.HasPrefix(eco, "Alpine:"):
		return compareApk
	}
	if eco == "PyPI" {
		return func(a, b string) int {
			pa, okA := parsePEP440(a)
			pb, okB := parsePEP440(b)
			if !okA || !okB {
				return strings.Compare(a, b)
			}
			return comparePEP440(pa, pb)
		}
	}
	return compareSemver
}

// inRange evaluates an OSV range: its events in version order, the last
// one at or below the version deciding (introduced: affected from there;
// fixed and limit: not from there; last_affected: not above it).
func inRange(r osvRange, version string, cmp func(a, b string) int) (bool, string) {
	type event struct{ kind, at string }
	var events []event
	for _, e := range r.Events {
		for kind, at := range e {
			events = append(events, event{kind, at})
		}
	}
	key := func(at string) string {
		if at == "0" {
			return ""
		}
		return at
	}
	sort.SliceStable(events, func(i, j int) bool {
		a, b := key(events[i].at), key(events[j].at)
		if a == "" || b == "" {
			return a == "" && b != ""
		}
		return cmp(a, b) < 0
	})
	affected, fixed := false, ""
	for i, e := range events {
		switch e.kind {
		case "introduced":
			if e.at == "0" || cmp(version, e.at) >= 0 {
				affected, fixed = true, ""
				for _, next := range events[i+1:] {
					if next.kind == "fixed" {
						fixed = next.at
						break
					}
					if next.kind == "introduced" {
						break
					}
				}
			}
		case "fixed", "limit":
			if cmp(version, e.at) >= 0 {
				affected = false
			}
		case "last_affected":
			if cmp(version, e.at) > 0 {
				affected = false
			}
		}
	}
	if !affected {
		return false, ""
	}
	return true, fixed
}

// compareSemver orders two semantic versions: a leading v and build
// metadata (+...) are ignored, a missing minor or patch is 0, and a
// pre-release sorts before its release, identifier by identifier.
func compareSemver(a, b string) int {
	coreA, preA := splitSemver(a)
	coreB, preB := splitSemver(b)
	for i := 0; i < max(len(coreA), len(coreB)); i++ {
		x, y := partAt(coreA, i), partAt(coreB, i)
		if c := compareNumeric(x, y); c != 0 {
			return c
		}
	}
	switch {
	case preA == "" && preB == "":
		return 0
	case preA == "":
		return 1
	case preB == "":
		return -1
	}
	idsA, idsB := strings.Split(preA, "."), strings.Split(preB, ".")
	for i := 0; i < min(len(idsA), len(idsB)); i++ {
		if c := comparePrerelease(idsA[i], idsB[i]); c != 0 {
			return c
		}
	}
	return compareInt(len(idsA), len(idsB))
}

func splitSemver(v string) ([]string, string) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	v, _, _ = strings.Cut(v, "+")
	core, pre, _ := strings.Cut(v, "-")
	return strings.Split(core, "."), pre
}

func partAt(parts []string, i int) string {
	if i < len(parts) {
		return parts[i]
	}
	return "0"
}

// compareNumeric compares two version parts as numbers when both are, as
// text otherwise.
func compareNumeric(a, b string) int {
	x, errA := strconv.ParseUint(a, 10, 64)
	y, errB := strconv.ParseUint(b, 10, 64)
	if errA == nil && errB == nil {
		return compareInt64(x, y)
	}
	return strings.Compare(a, b)
}

// comparePrerelease: numeric identifiers by number and before
// alphanumeric ones, which compare as text.
func comparePrerelease(a, b string) int {
	x, errA := strconv.ParseUint(a, 10, 64)
	y, errB := strconv.ParseUint(b, 10, 64)
	switch {
	case errA == nil && errB == nil:
		return compareInt64(x, y)
	case errA == nil:
		return -1
	case errB == nil:
		return 1
	}
	return strings.Compare(a, b)
}

func compareInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func compareInt64(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// pep440 is a Python version as PEP 440 orders it.
type pep440 struct {
	epoch   int
	release []int
	// pre: 0 a, 1 b, 2 rc, -1 none; post and dev: -1 none.
	pre, preN, post, dev int
}

var pep440Pattern = regexp.MustCompile(`^v?(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+)*)(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?([0-9]+)?)?(?:-([0-9]+)|[-_.]?(post|rev|r)[-_.]?([0-9]+)?)?(?:[-_.]?(dev)[-_.]?([0-9]+)?)?(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$`)

func parsePEP440(s string) (pep440, bool) {
	m := pep440Pattern.FindStringSubmatch(strings.ToLower(strings.TrimSpace(s)))
	if m == nil {
		return pep440{}, false
	}
	num := func(s string) int {
		n, _ := strconv.Atoi(s)
		return n
	}
	v := pep440{epoch: num(m[1]), pre: -1, post: -1, dev: -1}
	for _, part := range strings.Split(m[2], ".") {
		v.release = append(v.release, num(part))
	}
	for len(v.release) > 1 && v.release[len(v.release)-1] == 0 {
		v.release = v.release[:len(v.release)-1]
	}
	switch m[3] {
	case "a", "alpha":
		v.pre = 0
	case "b", "beta":
		v.pre = 1
	case "c", "rc", "pre", "preview":
		v.pre = 2
	}
	v.preN = num(m[4])
	switch {
	case m[5] != "":
		v.post = num(m[5])
	case m[6] != "":
		v.post = num(m[7])
	}
	if m[8] != "" {
		v.dev = num(m[9])
	}
	return v, true
}

// comparePEP440 orders as PEP 440 does: epoch, release, then a dev-only
// release before its pre-releases, pre-releases (a < b < rc) before the
// release, post-releases after it, and a dev release before what it is a
// dev release of.
func comparePEP440(a, b pep440) int {
	if c := compareInt(a.epoch, b.epoch); c != 0 {
		return c
	}
	for i := 0; i < max(len(a.release), len(b.release)); i++ {
		x, y := 0, 0
		if i < len(a.release) {
			x = a.release[i]
		}
		if i < len(b.release) {
			y = b.release[i]
		}
		if c := compareInt(x, y); c != 0 {
			return c
		}
	}
	// What comes after the release, as sortable numbers: a missing part
	// sorts where PEP 440 puts it.
	const low, high = -1 << 30, 1 << 30
	preKey := func(v pep440) [2]int {
		switch {
		case v.pre < 0 && v.post < 0 && v.dev >= 0:
			return [2]int{low, 0}
		case v.pre < 0:
			return [2]int{high, 0}
		}
		return [2]int{v.pre, v.preN}
	}
	pa, pb := preKey(a), preKey(b)
	if c := compareInt(pa[0], pb[0]); c != 0 {
		return c
	}
	if c := compareInt(pa[1], pb[1]); c != 0 {
		return c
	}
	postKey := func(v pep440) int {
		if v.post < 0 {
			return low
		}
		return v.post
	}
	if c := compareInt(postKey(a), postKey(b)); c != 0 {
		return c
	}
	devKey := func(v pep440) int {
		if v.dev < 0 {
			return high
		}
		return v.dev
	}
	return compareInt(devKey(a), devKey(b))
}

// httpGet fetches a URL whole, up to limit bytes.
func httpGet(client *http.Client, url string, limit int64) ([]byte, int, error) {
	request, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	request.Header.Set("User-Agent", userAgent())
	response, err := client.Do(request)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, limit))
	return body, response.StatusCode, err
}
