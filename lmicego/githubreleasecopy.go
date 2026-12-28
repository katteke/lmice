package main

// lmice github status and lmice github push --releases: the GitHub releases
// repository (the fleet file's [fleet] github_releases, for a fleet head that
// cannot reach our Forgejo) gets the signed releases only when a person says
// so, as the repositories do (githubpush.go). lmice tools publish used to
// copy every file there itself; on 2026-11-25 GitHub answered 502 and 500 and
// the roll failed twice for a copy none of our own devices reads, and
// GitHub was sent each release three times where Forgejo can carry it.
//
// The copy is Go's, here, not the Rust publish script's: it is a handful of
// HTTP requests (Forgejo's files down, GitHub's release and assets up) that
// the registry type already makes for reading (installer.go,
// githubreleases.go), run on the release host where both tokens are. Each
// tool's newest signed release on Forgejo is compared with the GitHub
// release NAME-VERSION; only the files GitHub lacks go, archive first and
// its signature last, so a target is whole on GitHub only once all three
// are there. A failed file is said and the rest go on; a rerun sends what is
// still missing. lmice's install.sh (the line a head with no lmice starts
// from) is written into the repository when it differs from this lmice's.
//
// A fleet with no Forgejo (a company fleet whose releases are built and
// signed on its Windows PC with a key of its own, releasepublish.go) copies
// from its release folder instead: each tool's newest version folder there
// (by the time it was written, as Forgejo's newest upload), its whole
// targets, and the folder's own install.sh, which trusts the fleet's key.

import (
	"bytes"
	gitsha1 "crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// GitHubReleaseTool is one tool's newest signed release on Forgejo against
// the GitHub releases repository.
type GitHubReleaseTool struct {
	Tool    string `json:"tool"`
	Version string `json:"version"`
	// same, or to-copy.
	State   string   `json:"state"`
	Missing []string `json:"missing"`
}

// GitHubReleases is the releases part of lmice github status.
type GitHubReleases struct {
	Repo   string `json:"repo"`
	Detail string `json:"detail"`
	// ToCopy counts the files GitHub lacks, install.sh among them.
	ToCopy int `json:"to_copy"`
	// InstallSh is same, differs or missing.
	InstallSh string              `json:"install_sh"`
	Tools     []GitHubReleaseTool `json:"tools"`
	Error     string              `json:"error,omitempty"`
}

// GitHubReleaseCopy is lmice github push --releases.
type GitHubReleaseCopy struct {
	SchemaVersion string   `json:"schema_version"`
	Device        string   `json:"device"`
	Repo          string   `json:"repo"`
	Detail        string   `json:"detail"`
	Planned       []string `json:"planned"`
	Copied        []string `json:"copied"`
	// Failed are the files that did not go, each "FILE: why".
	Failed []string `json:"failed"`
}

// errNoReleasesRepo: the fleet file names no GitHub releases repository.
var errNoReleasesRepo = errors.New("the fleet file's [fleet] names no github_releases (OWNER/NAME): there is no GitHub releases repository to copy to")

// githubReleaseRegistries are Forgejo's registry and the GitHub releases
// repository's; the tests replace it.
var githubReleaseRegistries = ghrRegistries

func ghrRegistries(home string) (registry, registry, error) {
	repo := os.Getenv("LMICE_GITHUB_RELEASES")
	if repo == "" {
		repo = fleetSettings()["github_releases"]
	}
	if repo == "" {
		return registry{}, registry{}, errNoReleasesRepo
	}
	forgejo, err := releaseRegistry(home)
	if err != nil {
		return registry{}, registry{}, err
	}
	if forgejo.github != "" {
		folder := releaseFolder(home)
		if _, err := os.Stat(filepath.Join(folder, releaseKeyName)); err != nil {
			return registry{}, registry{}, fmt.Errorf("this fleet has no Forgejo and no release folder of its own (%s): lmice tools publish lmice --key VAULT/NAME -y builds and signs one", folder)
		}
		forgejo = registry{folder: folder}
	}
	gh, err := githubRegistry(home, repo)
	if err != nil {
		return registry{}, registry{}, err
	}
	// Reading a public repository needs no token; copying releases into one
	// writes, so it always does.
	if gh.token == "" {
		return registry{}, registry{}, fmt.Errorf("copying releases to GitHub %s needs a token that may write its contents: ~/.config/linuxmice/github-releases-token (0600), or gh auth login", repo)
	}
	return forgejo, gh, nil
}

// ghrFiles are the files of a tool's version whole on Forgejo, per target
// the archive, its .sha256 and its .sha256.minisig, in that order.
func ghrFiles(forgejo registry, tool, version string) ([]string, error) {
	var names []string
	if forgejo.folder != "" {
		entries, err := os.ReadDir(filepath.Join(forgejo.folder, tool, version))
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if e.Type().IsRegular() {
				names = append(names, e.Name())
			}
		}
	} else {
		var listed []struct {
			Name string `json:"name"`
		}
		if err := forgejo.getJSON(fmt.Sprintf("/api/v1/packages/%s/generic/%s/%s/files", forgejo.owner, tool, version), &listed); err != nil {
			return nil, err
		}
		for _, f := range listed {
			names = append(names, f.Name)
		}
	}
	var files []string
	for _, target := range releaseTargets(tool, version, names) {
		archive := fmt.Sprintf("%s-%s-%s.tar.gz", tool, version, target)
		files = append(files, archive, archive+".sha256", archive+".sha256.minisig")
	}
	return files, nil
}

// ghrGitBlob is git's name for a file's content, as GitHub's contents API
// gives it (sha).
func ghrGitBlob(text string) string {
	return fmt.Sprintf("%x", gitsha1.Sum([]byte(fmt.Sprintf("blob %d\x00%s", len(text), text))))
}

// ghrDo makes one request to GitHub with the token in its header (never in
// a URL or a message) and gives its status and body.
func ghrDo(gh registry, method, u string, body io.Reader, size int64, contentType string) (int, []byte, error) {
	req, err := http.NewRequest(method, u, body)
	if err != nil {
		return 0, nil, err
	}
	if size >= 0 {
		req.ContentLength = size
	}
	gh.authorize(req)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := gh.client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("GitHub: %w", err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, got, err
}

// ghrInstallText is the install.sh the repository should hold: the release
// folder's (it trusts the fleet's own key), else this lmice's.
func ghrInstallText(forgejo registry) (string, error) {
	if forgejo.folder == "" {
		return installSh, nil
	}
	raw, err := os.ReadFile(filepath.Join(forgejo.folder, "install.sh"))
	if err != nil {
		return "", fmt.Errorf("the release folder's install.sh: %v", err)
	}
	return string(raw), nil
}

// ghrNewest is each tool's newest version: Forgejo's newest upload, or in a
// release folder the version folder written last. Only names a release tag
// can carry count; an unfinished folder (VERSION.part) is no version.
func ghrNewest(forgejo registry) (map[string]string, error) {
	newest := map[string]string{}
	if forgejo.folder != "" {
		tools, err := os.ReadDir(forgejo.folder)
		if err != nil {
			return nil, err
		}
		for _, tool := range tools {
			if !tool.IsDir() {
				continue
			}
			versions, err := os.ReadDir(filepath.Join(forgejo.folder, tool.Name()))
			if err != nil {
				return nil, err
			}
			var when int64
			for _, v := range versions {
				info, err := v.Info()
				if err != nil || !v.IsDir() || !githubTagPattern.MatchString(tool.Name()+"-"+v.Name()) {
					continue
				}
				if t := info.ModTime().UnixNano(); newest[tool.Name()] == "" || t > when || t == when && v.Name() > newest[tool.Name()] {
					newest[tool.Name()], when = v.Name(), t
				}
			}
		}
		return newest, nil
	}
	packages, err := forgejo.packages("")
	if err != nil {
		return nil, err
	}
	sort.SliceStable(packages, func(i, j int) bool { return packages[i].Created > packages[j].Created })
	for _, p := range packages {
		if _, seen := newest[p.Name]; seen || !githubTagPattern.MatchString(p.Name+"-"+p.Version) {
			continue
		}
		newest[p.Name] = p.Version
	}
	return newest, nil
}

// ghrInstallSh is install.sh in the repository against want: same, differs
// or missing, with the sha GitHub needs to replace it.
func ghrInstallSh(gh registry, want string) (string, string, error) {
	code, body, err := ghrDo(gh, http.MethodGet, gh.url+"/repos/"+gh.github+"/contents/install.sh", nil, -1, "")
	if err != nil {
		return "", "", err
	}
	switch code {
	case http.StatusNotFound:
		return "missing", "", nil
	case http.StatusOK:
	default:
		return "", "", fmt.Errorf("reading install.sh in %s on GitHub answered HTTP %d", gh.github, code)
	}
	var file struct {
		SHA string `json:"sha"`
	}
	if err := json.Unmarshal(body, &file); err != nil {
		return "", "", fmt.Errorf("reading install.sh in %s on GitHub: %v", gh.github, err)
	}
	if file.SHA == ghrGitBlob(want) {
		return "same", file.SHA, nil
	}
	return "differs", file.SHA, nil
}

// ghrCompare is what GitHub lacks: per tool its newest signed release on
// Forgejo (as lmice tools install picks it, the newest upload) and the
// files of it not in the repository, and install.sh. gh's assets are filled.
func ghrCompare(forgejo, gh registry) (GitHubReleases, string, error) {
	st := GitHubReleases{Repo: gh.github, Tools: []GitHubReleaseTool{}}
	newest, err := ghrNewest(forgejo)
	if err != nil {
		return st, "", err
	}
	var tools []string
	for tool := range newest {
		tools = append(tools, tool)
	}
	sort.Strings(tools)
	want, err := ghrInstallText(forgejo)
	if err != nil {
		return st, "", err
	}
	if _, err := gh.githubPackages(); err != nil {
		return st, "", err
	}
	for _, tool := range tools {
		files, err := ghrFiles(forgejo, tool, newest[tool])
		if err != nil {
			return st, "", err
		}
		if len(files) == 0 {
			continue // not a signed release: nothing a head could install
		}
		t := GitHubReleaseTool{Tool: tool, Version: newest[tool], State: "same", Missing: []string{}}
		for _, f := range files {
			if gh.assets[f] == "" {
				t.Missing = append(t.Missing, f)
			}
		}
		if len(t.Missing) > 0 {
			t.State = "to-copy"
			st.ToCopy += len(t.Missing)
		}
		st.Tools = append(st.Tools, t)
	}
	state, sha, err := ghrInstallSh(gh, want)
	if err != nil {
		return st, "", err
	}
	st.InstallSh = state
	if state != "same" {
		st.ToCopy++
	}
	behind := 0
	for _, t := range st.Tools {
		if t.State != "same" {
			behind++
		}
	}
	st.Detail = fmt.Sprintf("%d of %d tools' newest releases are not whole on GitHub %s", behind, len(st.Tools), gh.github)
	if forgejo.folder != "" {
		st.Detail += " (from the release folder " + forgejo.folder + ")"
	}
	differs := "differs from this lmice's"
	if forgejo.folder != "" {
		differs = "differs from the release folder's"
	}
	if state != "same" {
		st.Detail += "; install.sh " + map[string]string{"differs": differs, "missing": "is not there"}[state]
	}
	return st, sha, nil
}

// ghrStatus is the releases part of lmice github status: nil when the fleet
// names no GitHub releases repository; a failure is said in it, never the
// whole status's.
func ghrStatus(home string) *GitHubReleases {
	forgejo, gh, err := githubReleaseRegistries(home)
	if errors.Is(err, errNoReleasesRepo) {
		return nil
	}
	if err != nil {
		return &GitHubReleases{Tools: []GitHubReleaseTool{}, Error: err.Error(), Detail: "the releases could not be compared: " + err.Error()}
	}
	st, _, err := ghrCompare(forgejo, gh)
	if err != nil {
		st.Error, st.Detail = err.Error(), "the releases could not be compared: "+err.Error()
	}
	return &st
}

func ghrWriteStatus(out io.Writer, r *GitHubReleases) {
	if r == nil {
		return
	}
	fmt.Fprintf(out, "Releases on GitHub %s: %s\n", r.Repo, r.Detail)
	for _, t := range r.Tools {
		if t.State != "same" {
			fmt.Fprintf(out, "  %-24s %s: %d file(s) to copy\n", t.Tool, t.Version, len(t.Missing))
		}
	}
	if r.ToCopy > 0 {
		fmt.Fprintln(out, "Copy: lmice github push --releases -n (what would go), then -y")
	}
}

// ghrUploadURL is the release's upload address without its {?name,label}
// template, only on GitHub's own upload host or the API's (a test's): the
// token goes nowhere else.
func ghrUploadURL(gh registry, raw string) (string, error) {
	raw, _, _ = strings.Cut(raw, "{")
	u, err := url.Parse(raw)
	api, aerr := url.Parse(gh.url)
	if err != nil || aerr != nil {
		return "", fmt.Errorf("GitHub's release in %s names an upload address it does not trust", gh.github)
	}
	github := u.Scheme == "https" && u.Host == "uploads.github.com"
	own := u.Scheme == api.Scheme && u.Host == api.Host
	if !(github || own) || u.RawQuery != "" {
		return "", fmt.Errorf("GitHub's release in %s names an upload address it does not trust", gh.github)
	}
	return u.String(), nil
}

// ghrRelease finds the release TAG, or makes it (GitHub tags the
// repository's newest commit, so the repository needs one), and gives its
// upload address.
func ghrRelease(gh registry, tag string) (string, error) {
	code, body, err := ghrDo(gh, http.MethodGet, gh.url+"/repos/"+gh.github+"/releases/tags/"+tag, nil, -1, "")
	if err != nil {
		return "", err
	}
	if code == http.StatusNotFound {
		made, _ := json.Marshal(map[string]string{"tag_name": tag, "name": tag})
		code, body, err = ghrDo(gh, http.MethodPost, gh.url+"/repos/"+gh.github+"/releases", bytes.NewReader(made), int64(len(made)), "application/json")
		if err != nil {
			return "", err
		}
		if code != http.StatusCreated {
			return "", fmt.Errorf("GitHub did not make the release %s in %s (HTTP %d; a repository with no commit has no tags: give it one)", tag, gh.github, code)
		}
	} else if code != http.StatusOK {
		return "", fmt.Errorf("reading the release %s in %s on GitHub answered HTTP %d", tag, gh.github, code)
	}
	var release struct {
		Upload string `json:"upload_url"`
	}
	if err := json.Unmarshal(body, &release); err != nil {
		return "", fmt.Errorf("the release %s in %s on GitHub: %v", tag, gh.github, err)
	}
	return ghrUploadURL(gh, release.Upload)
}

// ghrCopyFile reads one file from Forgejo into dir (or from the release
// folder as it is) and uploads it as an asset; an asset of that name
// already there counts as there.
func ghrCopyFile(forgejo, gh registry, dir, upload, tool, version, file string) error {
	if forgejo.folder != "" {
		f, err := os.Open(filepath.Join(forgejo.folder, tool, version, file))
		if err != nil {
			return fmt.Errorf("reading it from the release folder: %v", err)
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		return ghrUpload(gh, upload, file, f, info.Size())
	}
	from, _ := forgejo.fileURL(tool, version, file)
	resp, err := forgejo.getURL(from)
	if err != nil {
		return fmt.Errorf("reading it from Forgejo: %v", err)
	}
	path := filepath.Join(dir, file)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_RDWR, 0o600)
	if err != nil {
		resp.Body.Close()
		return err
	}
	defer os.Remove(path)
	defer f.Close()
	size, err := io.Copy(f, resp.Body)
	resp.Body.Close()
	if err != nil {
		return fmt.Errorf("reading it from Forgejo: %v", err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return ghrUpload(gh, upload, file, f, size)
}

// ghrUpload sends one file as an asset of the release at upload.
func ghrUpload(gh registry, upload, file string, f io.Reader, size int64) error {
	code, _, err := ghrDo(gh, http.MethodPost, upload+"?name="+url.QueryEscape(file), f, size, "application/octet-stream")
	switch {
	case err != nil:
		return err
	case code == http.StatusCreated, code == http.StatusUnprocessableEntity:
		return nil
	}
	return fmt.Errorf("GitHub answered HTTP %d", code)
}

// ghrPutInstallSh writes text, the install.sh of lmice version, into the
// repository.
func ghrPutInstallSh(gh registry, text, version, sha string) error {
	put := map[string]string{"message": "install.sh of lmice " + version, "content": base64.StdEncoding.EncodeToString([]byte(text))}
	if sha != "" {
		put["sha"] = sha
	}
	body, _ := json.Marshal(put)
	code, _, err := ghrDo(gh, http.MethodPut, gh.url+"/repos/"+gh.github+"/contents/install.sh", bytes.NewReader(body), int64(len(body)), "application/json")
	if err != nil {
		return err
	}
	if code != http.StatusOK && code != http.StatusCreated {
		return fmt.Errorf("GitHub answered HTTP %d", code)
	}
	return nil
}

func ghrCopyCommand(opts cli.Options, out io.Writer, home string) (err error) {
	forgejo, gh, err := githubReleaseRegistries(home)
	if errors.Is(err, errNoReleasesRepo) {
		return cli.UsageError(err.Error())
	}
	if err != nil {
		return err
	}
	st, sha, err := ghrCompare(forgejo, gh)
	if err != nil {
		return err
	}
	report := GitHubReleaseCopy{SchemaVersion: ghpSchema, Device: platform.DeviceName(""), Repo: gh.github, Planned: []string{}, Copied: []string{}, Failed: []string{}}
	for _, t := range st.Tools {
		report.Planned = append(report.Planned, t.Missing...)
	}
	if st.InstallSh != "same" {
		report.Planned = append(report.Planned, "install.sh")
	}
	emit := func() error {
		if opts.JSON {
			return cli.WriteJSON(out, report)
		}
		fmt.Fprintln(out, report.Detail)
		for _, f := range report.Copied {
			fmt.Fprintf(out, "  copied %s\n", f)
		}
		for _, f := range report.Failed {
			fmt.Fprintf(out, "  failed %s\n", f)
		}
		return nil
	}
	if len(report.Planned) == 0 {
		report.Detail = "GitHub " + gh.github + " has every tool's newest signed release; nothing to copy"
		return emit()
	}
	var what []string
	for _, t := range st.Tools {
		if len(t.Missing) > 0 {
			what = append(what, fmt.Sprintf("%s %s (%d file(s))", t.Tool, t.Version, len(t.Missing)))
		}
	}
	if st.InstallSh != "same" {
		what = append(what, "install.sh")
	}
	question := fmt.Sprintf("Copy to the GitHub releases repository %s: %s?", gh.github, strings.Join(what, ", "))
	report.Detail = fmt.Sprintf("%d file(s) would go to GitHub %s", len(report.Planned), gh.github)
	if !opts.JSON {
		fmt.Fprintln(out, report.Detail)
		for _, f := range report.Planned {
			fmt.Fprintf(out, "  %s\n", f)
		}
	}
	if asked := cli.Approve(opts, question); asked != nil {
		if opts.JSON {
			if err := cli.WriteJSON(out, report); err != nil {
				return err
			}
		}
		if errors.Is(asked, cli.ErrPlanned) {
			return asked
		}
		return cli.Answered{Err: asked}
	}
	defer func() {
		failure := err // the named return: a stop before any file too
		if len(report.Failed) > 0 {
			failure = errors.New(strings.Join(report.Failed, "; "))
		}
		changes.RecordApproved("github.releases", question, failure)
	}()
	dir, err := os.MkdirTemp("", "lmice-github-releases-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	lmiceVersion := ""
	for _, t := range st.Tools {
		if t.Tool == siteTool {
			lmiceVersion = t.Version
		}
		if len(t.Missing) == 0 {
			continue
		}
		upload, err := ghrRelease(gh, t.Tool+"-"+t.Version)
		if err != nil {
			for _, f := range t.Missing {
				report.Failed = append(report.Failed, f+": "+err.Error())
			}
			continue
		}
		// A target whose archive (or checksum) did not go gets nothing
		// after it: its signature last, so it is never whole without them.
		broken := map[string]bool{}
		for _, f := range t.Missing {
			archive := strings.TrimSuffix(strings.TrimSuffix(f, ".minisig"), ".sha256")
			if broken[archive] {
				report.Failed = append(report.Failed, f+": not sent, as "+archive+" did not go")
				continue
			}
			if err := ghrCopyFile(forgejo, gh, dir, upload, t.Tool, t.Version, f); err != nil {
				broken[archive] = true
				report.Failed = append(report.Failed, f+": "+err.Error())
				continue
			}
			report.Copied = append(report.Copied, f)
		}
	}
	if st.InstallSh != "same" {
		text, err := ghrInstallText(forgejo)
		if err == nil {
			err = ghrPutInstallSh(gh, text, lmiceVersion, sha)
		}
		if err != nil {
			report.Failed = append(report.Failed, "install.sh: "+err.Error())
		} else {
			report.Copied = append(report.Copied, "install.sh")
		}
	}
	report.Detail = fmt.Sprintf("%d of %d file(s) copied to GitHub %s", len(report.Copied), len(report.Planned), gh.github)
	if len(report.Failed) > 0 {
		report.Detail += "; a rerun sends what is still missing"
	}
	if err := emit(); err != nil {
		return err
	}
	if len(report.Failed) > 0 {
		return cli.Answered{Err: fmt.Errorf("not copied: %s", strings.Join(report.Failed, "; "))}
	}
	return nil
}
