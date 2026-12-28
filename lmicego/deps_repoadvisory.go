package main

// GitHub repository advisories that no OSV list carries yet.
//
// A project publishes a security advisory on its own repository; GitHub
// copies it into its advisory database, which OSV reads, only after a
// review. Until then lmice deps cannot see it: Vite's critical
// GHSA-p4f5-76q4-ffq7, published 2026-11-10, was in neither eight days on,
// and `lmice deps --advisory GHSA-p4f5-76q4-ffq7` answered with no finding.
// `lmice deps --advisory LINK` (the advisory's page on github.com) reads it
// from the repository and keeps it, so every later run, Attention's too,
// judges it beside OSV's lists until OSV's own copy names the same id.

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// repoAdvisoryAPI is GitHub's REST API; a test stands in for it.
var repoAdvisoryAPI = "https://api.github.com"

var repoAdvisoryLink = regexp.MustCompile(`^(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/security/advisories/(GHSA(?:-[A-Za-z0-9]{4}){3})/?$`)

// keptAdvisory is one repository advisory lmice deps judges beside OSV's.
type keptAdvisory struct {
	ID       string        `json:"id"`
	URL      string        `json:"url"`
	Read     string        `json:"read"`
	Packages []keptPackage `json:"packages"`
}

// keptPackage is the advisory as far as one package is concerned, in the
// shape OSV's lists give it.
type keptPackage struct {
	Ecosystem string   `json:"ecosystem"`
	Name      string   `json:"name"`
	Advisory  advisory `json:"advisory"`
}

// DepsKept is a kept advisory as the report names it.
type DepsKept struct {
	ID       string   `json:"id"`
	URL      string   `json:"url"`
	Read     string   `json:"read"`
	Packages []string `json:"packages"`
	// InOSV: OSV's list names it now, so OSV's entry is judged and this
	// copy is dropped.
	InOSV bool `json:"in_osv,omitempty"`
}

// keptAdvisoriesPath sits beside deps-seen.json (a test's own file too).
func keptAdvisoriesPath() string {
	return filepath.Join(filepath.Dir(depsSeenPath()), "deps-advisories.json")
}

func loadKept() ([]keptAdvisory, error) {
	raw, err := os.ReadFile(keptAdvisoriesPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var file struct {
		Advisories []keptAdvisory `json:"advisories"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("%s: %w", keptAdvisoriesPath(), err)
	}
	return file.Advisories, nil
}

// updateKept changes the kept list under its lock, onto what another run
// may have written.
func updateKept(change func([]keptAdvisory) []keptAdvisory) error {
	path := keptAdvisoriesPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	unlock, err := lockFile(path)
	if err != nil {
		return err
	}
	defer unlock()
	list, err := loadKept()
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(map[string]any{"advisories": change(list)}, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(raw, '\n'))
}

// keepRepoAdvisory reads the advisory a link names from its repository and
// keeps it; isLink is false for anything but such a link.
func keepRepoAdvisory(arg string, now time.Time) (id string, isLink bool, err error) {
	link := repoAdvisoryLink.FindStringSubmatch(strings.TrimSpace(arg))
	if link == nil {
		return "", false, nil
	}
	owner, repo, id := link[1], link[2], "GHSA-"+strings.ToLower(link[3][5:])
	kept, err := readRepoAdvisory(owner, repo, id, now)
	if err != nil {
		return "", true, err
	}
	err = updateKept(func(list []keptAdvisory) []keptAdvisory {
		out := []keptAdvisory{kept}
		for _, k := range list {
			if !strings.EqualFold(k.ID, id) {
				out = append(out, k)
			}
		}
		return out
	})
	return id, true, err
}

// ghRepoAdvisory is the part of GitHub's repository advisory lmice reads.
type ghRepoAdvisory struct {
	ID          string `json:"ghsa_id"`
	CVE         string `json:"cve_id"`
	Summary     string `json:"summary"`
	Severity    string `json:"severity"`
	State       string `json:"state"`
	WithdrawnAt string `json:"withdrawn_at"`
	Vulns       []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Range   string `json:"vulnerable_version_range"`
		Patched string `json:"patched_versions"`
	} `json:"vulnerabilities"`
}

func readRepoAdvisory(owner, repo, id string, now time.Time) (keptAdvisory, error) {
	page := fmt.Sprintf("https://github.com/%s/%s/security/advisories/%s", owner, repo, id)
	req, err := http.NewRequest("GET", fmt.Sprintf("%s/repos/%s/%s/security-advisories/%s", repoAdvisoryAPI, owner, repo, id), nil)
	if err != nil {
		return keptAdvisory{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "lmice")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return keptAdvisory{}, fmt.Errorf("reading %s from GitHub: %w", page, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return keptAdvisory{}, fmt.Errorf("reading %s from GitHub: %w", page, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		return keptAdvisory{}, fmt.Errorf("%s/%s has no published advisory %s (GitHub answered 404): check the link", owner, repo, id)
	}
	if resp.StatusCode != http.StatusOK {
		return keptAdvisory{}, fmt.Errorf("reading %s from GitHub: %s", page, resp.Status)
	}
	var gh ghRepoAdvisory
	if err := json.Unmarshal(body, &gh); err != nil {
		return keptAdvisory{}, fmt.Errorf("reading %s from GitHub: %w", page, err)
	}
	if gh.WithdrawnAt != "" {
		return keptAdvisory{}, fmt.Errorf("%s was withdrawn on %s: nothing to judge", id, gh.WithdrawnAt)
	}
	if gh.State != "published" {
		return keptAdvisory{}, fmt.Errorf("%s is %q, not published: nothing to judge yet", id, gh.State)
	}
	kept := keptAdvisory{ID: id, URL: page, Read: now.UTC().Format(time.RFC3339)}
	at := map[string]int{}
	var skipped []string
	for _, v := range gh.Vulns {
		eco := osvEcosystemOfGitHub(v.Package.Ecosystem)
		if eco == "" {
			skipped = append(skipped, v.Package.Ecosystem+" "+v.Package.Name)
			continue
		}
		r, versions, err := githubRange(v.Range, v.Patched, versionCompare(eco))
		if err != nil {
			return keptAdvisory{}, fmt.Errorf("%s, %s %s: %w", id, eco, v.Package.Name, err)
		}
		name := packageKey(eco, v.Package.Name)
		i, ok := at[eco+"\t"+name]
		if !ok {
			a := advisory{ID: id, Summary: gh.Summary, Severity: strings.ToUpper(gh.Severity)}
			if gh.CVE != "" {
				a.Aliases = []string{gh.CVE}
			}
			kept.Packages = append(kept.Packages, keptPackage{Ecosystem: eco, Name: name, Advisory: a})
			i = len(kept.Packages) - 1
			at[eco+"\t"+name] = i
		}
		p := &kept.Packages[i].Advisory
		if len(r.Events) > 0 {
			p.Ranges = append(p.Ranges, r)
		}
		p.Versions = append(p.Versions, versions...)
	}
	if len(kept.Packages) == 0 {
		return keptAdvisory{}, fmt.Errorf("%s names no package lmice deps reads (%s)", id, cmp.Or(strings.Join(skipped, ", "), "no package at all"))
	}
	return kept, nil
}

// githubComparator is one bound of a GitHub range: an optional operator,
// a version, then a comma or spaces before the next.
var githubComparator = regexp.MustCompile(`^(>=|<=|>|<|=)?\s*([0-9v][^\s,<>=]*)\s*,?`)

// osvEcosystemOfGitHub is OSV's name for a GitHub ecosystem that lmice
// deps reads, or "".
func osvEcosystemOfGitHub(eco string) string {
	return map[string]string{"npm": "npm", "pip": "PyPI", "go": "Go", "rust": "crates.io", "nuget": "NuGet", "pub": "Pub"}[strings.ToLower(eco)]
}

// githubRange turns GitHub's vulnerable_version_range (">= 8.3.0, <= 8.3.6",
// "< 2.0.0", "= 1.2.3", or semver's space-separated ">= 12.0.0 <12.10.0")
// into OSV's events. An upper bound GitHub gives as "<=" with a patched
// version above it becomes that fix, as OSV's own copies of GitHub's
// advisories have it; a ">" lower bound is taken as ">=", so the version
// itself is raised too rather than one missed.
func githubRange(rng, patched string, cmp func(a, b string) int) (osvRange, []string, error) {
	var introduced, upper, kind string
	var exact []string
	rest := strings.TrimSpace(rng)
	for rest != "" {
		m := githubComparator.FindStringSubmatch(rest)
		if m == nil {
			return osvRange{}, nil, fmt.Errorf("cannot read the range %q", rng)
		}
		rest = strings.TrimSpace(rest[len(m[0]):])
		op, v := m[1], m[2]
		if op == "" {
			op = "="
		}
		switch op {
		case ">=", ">":
			introduced = v
		case "<":
			upper, kind = v, "fixed"
		case "<=":
			upper, kind = v, "last_affected"
		default:
			exact = append(exact, v)
		}
	}
	if len(exact) > 0 && introduced == "" && upper == "" {
		return osvRange{}, exact, nil
	}
	if introduced == "" && upper == "" {
		return osvRange{}, nil, fmt.Errorf("cannot read the range %q", rng)
	}
	if introduced == "" {
		introduced = "0"
	}
	fix := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(patched), ">="))
	if kind == "last_affected" && fix != "" && !strings.ContainsAny(fix, " ,<>=") && cmp(fix, upper) > 0 {
		upper, kind = fix, "fixed"
	}
	events := []map[string]string{{"introduced": introduced}}
	if upper != "" {
		events = append(events, map[string]string{kind: upper})
	}
	return osvRange{Type: "SEMVER", Events: events}, exact, nil
}

// mergeKept adds the kept advisories to what OSV's lists gave for the
// packages read, and says which OSV names by now (those are judged from
// OSV's entry and leave the kept list).
func mergeKept(advisories map[string]map[string][]advisory, kept []keptAdvisory) (shown []DepsKept, inOSV []string) {
	for _, k := range kept {
		dk := DepsKept{ID: k.ID, URL: k.URL, Read: k.Read}
		for _, p := range k.Packages {
			dk.Packages = append(dk.Packages, p.Ecosystem+" "+p.Name)
			for _, a := range advisories[p.Ecosystem][p.Name] {
				for _, name := range append([]string{a.ID}, a.Aliases...) {
					dk.InOSV = dk.InOSV || strings.EqualFold(name, k.ID)
				}
			}
		}
		if dk.InOSV {
			inOSV = append(inOSV, k.ID)
		} else {
			for _, p := range k.Packages {
				if advisories[p.Ecosystem] == nil {
					advisories[p.Ecosystem] = map[string][]advisory{}
				}
				advisories[p.Ecosystem][p.Name] = append(advisories[p.Ecosystem][p.Name], p.Advisory)
			}
		}
		shown = append(shown, dk)
	}
	return shown, inOSV
}

// osvNames says whether any of OSV's local lists names the id, as an
// advisory or an alias.
func osvNames(dir, id string) bool {
	files, _ := filepath.Glob(filepath.Join(dir, "*.idx"))
	needles := []string{`"` + id + `"`, `"` + strings.ToUpper(id) + `"`}
	if len(id) > 5 && strings.EqualFold(id[:5], "GHSA-") {
		needles = append(needles, `"GHSA-`+strings.ToLower(id[5:])+`"`)
	}
	for _, name := range files {
		file, err := os.Open(name)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 1<<20), 64<<20)
		for scanner.Scan() {
			line := scanner.Text()
			for _, n := range needles {
				if strings.Contains(line, n) {
					file.Close()
					return true
				}
			}
		}
		file.Close()
	}
	return false
}

// unknownAdvisory is the error for an id no list lmice reads names: a run
// without a finding would otherwise read as "not affected".
func unknownAdvisory(id string, lists []DepsAdvisories) error {
	newest := ""
	for _, a := range lists {
		if a.Synced > newest {
			newest = a.Synced
		}
	}
	return fmt.Errorf("%s is in none of the advisory lists lmice deps reads (OSV's, newest entry %s, and the GitHub repository advisories it keeps): finding nothing would not mean that nothing is affected. A GitHub repository advisory that GitHub has not yet reviewed into its database is read from its page: lmice deps --advisory https://github.com/OWNER/REPO/security/advisories/%s; otherwise check the id",
		id, cmp.Or(shortStamp(newest), "never read"), cmp.Or(ghsaOrPlaceholder(id), "GHSA-xxxx-xxxx-xxxx"))
}

func ghsaOrPlaceholder(id string) string {
	if len(id) > 5 && strings.EqualFold(id[:5], "GHSA-") {
		return "GHSA-" + strings.ToLower(id[5:])
	}
	return ""
}

// osvVulnAPI is OSV's API for one advisory by its id; a test stands in for
// it.
var osvVulnAPI = "https://api.osv.dev/v1/vulns/"

// osvAliases asks OSV for one advisory's other names: its id and aliases
// as OSV's own record gives them. Only on an explicit ask (--advisory ID
// that no list here names): a CVE issued by another numbering authority is
// absent from a repository advisory GitHub has not filled in (its cve_id
// empty), and OSV's record of the CVE names that advisory.
func osvAliases(id string) ([]string, error) {
	req, err := http.NewRequest("GET", osvVulnAPI+url.PathEscape(id), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "lmice")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("asking OSV for %s: %w", id, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("asking OSV for %s: %s", id, resp.Status)
	}
	var v struct {
		ID      string   `json:"id"`
		Aliases []string `json:"aliases"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&v); err != nil {
		return nil, fmt.Errorf("asking OSV for %s: %w", id, err)
	}
	var out []string
	for _, a := range append([]string{v.ID}, v.Aliases...) {
		if a != "" && !strings.EqualFold(a, id) && osvIDPattern.MatchString(a) && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out, nil
}

// advisoryByAlias is, for an id that neither a kept advisory nor OSV's
// lists here name, the other name of it that one of them does, by OSV's
// record of the id; "" when there is none or OSV could not be asked (the
// error says why).
func advisoryByAlias(id, dir string, kept []keptAdvisory) (string, error) {
	aliases, err := osvAliases(id)
	if err != nil {
		return "", err
	}
	for _, a := range aliases {
		if keptHas(kept, a) {
			return a, nil
		}
	}
	for _, a := range aliases {
		if osvNames(dir, a) {
			return a, nil
		}
	}
	return "", nil
}
