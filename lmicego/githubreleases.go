package main

// A fleet whose releases are in a private GitHub repository: the fleet
// file's [fleet] github_releases = "OWNER/NAME" (LMICE_GITHUB_RELEASES
// first) and no Forgejo. `lmice tools publish` on the release host keeps it
// as a copy of the Forgejo registry: one release per tool and version,
// tagged NAME-VERSION, each file (the archive, its .sha256 and
// .sha256.minisig) an asset of it (crates/lmice/src/features/releases.rs).
// The same registry type reads it here, with GitHub's API instead of
// Forgejo's; the checks of a release are the same.

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// githubTagPattern is a release tag publish makes: NAME-YYYY.MM.DD-COMMIT.
var githubTagPattern = regexp.MustCompile(`^([a-z0-9][a-z0-9-]{0,39})-([0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9a-f]{1,40})$`)

// githubSemverTagPattern is a public semver tag on lmice's own repository: v1.0.0.
var githubSemverTagPattern = regexp.MustCompile(`^v([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z][0-9A-Za-z.-]{0,31})?)$`)

// githubToolSemverTagPattern is a tool-prefixed semver tag: NAME-1.0.0 or NAME-v1.0.0.
var githubToolSemverTagPattern = regexp.MustCompile(`^([a-z0-9][a-z0-9-]{0,39})-v?([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z][0-9A-Za-z.-]{0,31})?)$`)

// parseGitHubTag extracts (tool, version) from either a date-commit tag
// (NAME-YYYY.MM.DD-COMMIT) or a semver tag (v1.0.0 -> lmice/1.0.0, NAME-1.0.0).
func parseGitHubTag(tag string) (tool, version string, ok bool) {
	if m := githubTagPattern.FindStringSubmatch(tag); m != nil {
		return m[1], m[2], true
	}
	if m := githubSemverTagPattern.FindStringSubmatch(tag); m != nil {
		if _, _, _, _, ok := parseSemver(m[1]); ok {
			return siteTool, m[1], true
		}
	}
	if m := githubToolSemverTagPattern.FindStringSubmatch(tag); m != nil {
		if _, _, _, _, ok := parseSemver(m[2]); ok {
			return m[1], m[2], true
		}
	}
	return "", "", false
}

// githubRepoPattern is OWNER/NAME as GitHub allows it.
var githubRepoPattern = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}/[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}$`)

// githubTokenFile holds the token for the GitHub releases repository on a
// machine that reads it (0600); without it, gh's own (`gh auth token`).
func githubTokenFile(home string) string {
	return filepath.Join(home, ".config", "linuxmice", "github-releases-token")
}

// githubRegistry is the GitHub releases repository REPO as the release
// registry, its token from githubTokenFile or gh.
func githubRegistry(home, repo string) (registry, error) {
	api := strings.TrimRight(os.Getenv("LMICE_GITHUB_API"), "/")
	if api == "" {
		api = "https://api.github.com"
	}
	r := registry{url: api, github: repo, client: &http.Client{Timeout: 10 * time.Minute}, assets: map[string]string{}}
	if !githubRepoPattern.MatchString(repo) {
		return r, fmt.Errorf("github_releases %q is not OWNER/NAME", repo)
	}
	if !siteBasePattern.MatchString(api) || strings.HasPrefix(api, "file:") {
		return r, fmt.Errorf("LMICE_GITHUB_API %q is not a plain web address", api)
	}
	raw, err := os.ReadFile(githubTokenFile(home))
	r.token = strings.TrimSpace(string(raw))
	// The token file is kept for the repository the record beside it names
	// (githubReleasesRecord): it goes to no other. A machine that reads one
	// repository and copies to another (a fleet's Windows PC copying its
	// own releases) copies with gh's sign-in.
	if kept, _ := os.ReadFile(githubReleasesRecord(home)); strings.TrimSpace(string(kept)) != "" && !strings.EqualFold(strings.TrimSpace(string(kept)), repo) {
		r.token = ""
	}
	if err != nil || r.token == "" {
		if out, gerr := exec.Command("gh", "auth", "token").Output(); gerr == nil {
			r.token = strings.TrimSpace(string(out))
		}
	}
	// No token: a public repository, read as anyone reads it (lmice's own
	// releases since it went open source); a private one then answers 404,
	// and getURL says that a token is what it lacks.
	return r, nil
}

// githubRelease is one release of the GitHub listing. Its order is
// published_at's: GitHub's created_at is the date of the tag's commit, and
// every release in a builds-only repository is tagged on the same commit,
// so created_at is one date for nearly all of them (in a test run an older
// release was taken over a newer one by it).
type githubRelease struct {
	Tag       string `json:"tag_name"`
	Created   string `json:"created_at"`
	Published string `json:"published_at"`
	Assets    []struct {
		Name string `json:"name"`
		URL  string `json:"url"`
	} `json:"assets"`
}

// githubPackages are the repository's releases as the registry's packages
// (the tag names the tool and version), every page; each file's asset
// address is kept for download. An address that is not this repository's
// on this API is left out: the token goes nowhere else.
func (r registry) githubPackages() ([]registryPackage, error) {
	prefix := r.url + "/repos/" + r.github + "/releases/assets/"
	var packages []registryPackage
	for page := 1; page <= 40; page++ {
		var got []githubRelease
		if err := r.getJSON(fmt.Sprintf("/repos/%s/releases?per_page=100&page=%d", r.github, page), &got); err != nil {
			return nil, err
		}
		if len(got) == 0 {
			break
		}
		for _, rel := range got {
			tool, version, ok := parseGitHubTag(rel.Tag)
			if !ok {
				continue
			}
			when := rel.Published
			if when == "" {
				when = rel.Created
			}
			seenTools := map[string]bool{tool: true}
			packages = append(packages, registryPackage{Name: tool, Version: version, Created: when})
			for _, a := range rel.Assets {
				id, ok := strings.CutPrefix(a.URL, prefix)
				if ok && id != "" && strings.Trim(id, "0123456789") == "" {
					r.assets[a.Name] = a.URL
					// A shared semver release (v1.0.1) may also attach another
					// tool's archives (e.g. micedale-1.0.1-linux-x86_64.tar.gz).
					if strings.HasSuffix(a.Name, ".tar.gz") {
						if t, _, found := strings.Cut(a.Name, "-"+version+"-"); found && siteProductPattern.MatchString(t) && !seenTools[t] {
							seenTools[t] = true
							packages = append(packages, registryPackage{Name: t, Version: version, Created: when})
						}
					}
				}
			}
		}
	}
	return packages, nil
}

// githubFiles are the files of a tool's version in the repository.
func (r registry) githubFiles(tool, version string) ([]string, error) {
	prefix := tool + "-" + version + "-"
	find := func() []string {
		var names []string
		for name := range r.assets {
			if strings.HasPrefix(name, prefix) {
				names = append(names, name)
			}
		}
		return names
	}
	if names := find(); len(names) > 0 {
		return names, nil
	}
	if _, err := r.githubPackages(); err != nil {
		return nil, err
	}
	return find(), nil
}

// fileURL is where a published file is read: its Forgejo package path, or
// its GitHub asset's API address.
func (r registry) fileURL(tool, version, file string) (string, error) {
	if r.github == "" {
		return fmt.Sprintf("%s/api/packages/%s/generic/%s/%s/%s", r.url, r.owner, tool, version, file), nil
	}
	if _, err := r.githubFiles(tool, version); err != nil {
		return "", err
	}
	u := r.assets[file]
	if u == "" {
		return "", fmt.Errorf("%s is not in the GitHub releases repository %s: publish %s again on the release host", file, r.github, tool)
	}
	return u, nil
}

// authorize sets the token's header (never in a URL or a message) and, on
// GitHub, what a download answers with: an asset's bytes, not its record.
func (r registry) authorize(req *http.Request) {
	if r.github == "" {
		req.Header.Set("Authorization", "token "+r.token)
		return
	}
	if r.token != "" {
		req.Header.Set("Authorization", "Bearer "+r.token)
	}
	if strings.Contains(req.URL.Path, "/releases/assets/") {
		req.Header.Set("Accept", "application/octet-stream")
	} else {
		req.Header.Set("Accept", "application/vnd.github+json")
	}
}
