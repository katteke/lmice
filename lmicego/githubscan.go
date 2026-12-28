// lmice github scan: the GitHub copies lmice github mirror keeps
// (~/Mirrors/github/OWNER/NAME.git) read for personal data by the
// integration that answers git.rules.scan, one owner's folder at a time
// (its --mirrors DIR --github-owner OWNER: GitHub says which repositories
// are private, read as on a self-hosted host, and which are forks, of which
// only the owner's own commits are read). The integration keeps what it read,
// so a nightly run reads only new commits. It runs at the lowest CPU and
// disk priority (nice, ionice) where those are, since the device in charge
// may be someone's desktop.
//
// lmice github mirror runs it after a successful mirror. What it found in a
// public repository is kept (repository, commit, place and kind, never the
// value, which the integration masks and lmice does not keep at all) in
// ~/.local/state/linuxmice/github-scan.json, and Attention's github-scan
// source makes an item of each (attentionGithubScan).
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	githubScanSchema = "linuxmice.github-scan.v1"
	// githubScanRoot is where lmice github mirror keeps its copies, under
	// the home folder, one folder per owner.
	githubScanRoot = "Mirrors/github"
	// githubScanKept is the kept answer, under the home folder.
	githubScanKept = ".local/state/linuxmice/github-scan.json"
	// githubScanLimit bounds one owner's read: the first reads all history.
	githubScanLimit = 4 * time.Hour
	// githubScanItems is how many findings become items of their own; the
	// rest are one item that counts them.
	githubScanItems = 20
)

// GitHubScanFinding is personal data the integration found in a public
// repository's history, without its value.
type GitHubScanFinding struct {
	// OWNER/NAME.
	Repo   string `json:"repo"`
	Commit string `json:"commit"`
	// file:line, message, author or committer.
	Place string `json:"place"`
	Kind  string `json:"kind"`
	// True when GitHub could not be asked, so the repository was read as
	// public without knowing it is.
	VisibilityUnknown bool `json:"visibility_unknown,omitempty"`
}

// GitHubScanOwner is one owner's folder of copies.
type GitHubScanOwner struct {
	Owner   string `json:"owner"`
	Mirrors string `json:"mirrors"`
	// ok, missing (no copies of it here) or error.
	Status string `json:"status"`
	// What the integration said of its scan (no tailscale, gh not asked),
	// or why it failed.
	Detail       string `json:"detail,omitempty"`
	Repositories int    `json:"repositories"`
	Public       int    `json:"public"`
	Private      int    `json:"private"`
	Forks        int    `json:"forks"`
	Commits      int    `json:"commits"`
	// Copies the integration could not read.
	Unread   []string            `json:"unread"`
	Findings []GitHubScanFinding `json:"findings"`
}

// GitHubScanReport is lmice github scan's answer, and what it keeps.
type GitHubScanReport struct {
	SchemaVersion string `json:"schema_version"`
	Device        string `json:"device"`
	// ok; off (no integration answers git.rules.scan here, or it has no
	// rules file).
	Status    string            `json:"status"`
	Detail    string            `json:"detail"`
	ScannedAt int64             `json:"scanned_at"`
	Owners    []GitHubScanOwner `json:"owners"`
}

// githubScanAnswer is the part of the integration's mirrors scan read here.
type githubScanAnswer struct {
	RulesFileFound bool   `json:"rules_file_found"`
	Detail         string `json:"detail"`
	Checkouts      []struct {
		Path           string `json:"path"`
		State          string `json:"state"`
		Detail         string `json:"detail"`
		Visibility     string `json:"visibility"`
		Fork           *bool  `json:"fork"`
		PushedCommits  int    `json:"pushed_commits"`
		PushedFindings []struct {
			Commit string `json:"commit"`
			Place  string `json:"place"`
			Kind   string `json:"kind"`
		} `json:"pushed_findings"`
	} `json:"checkouts"`
}

// githubScanLowest is the command line that runs program at the lowest
// CPU and disk priority, where nice and ionice are (a variable: tests).
var githubScanLowest = func(program string, args []string) (string, []string) {
	nice, err := exec.LookPath("nice")
	if err != nil {
		return program, args
	}
	lowest := []string{"-n", "19"}
	if ionice, err := exec.LookPath("ionice"); err == nil {
		lowest = append(lowest, ionice, "-c3")
	}
	return nice, append(append(lowest, program), args...)
}

// githubScanOwners is github.toml's owners, read as the mirror reads them:
// the Forgejo part, which lmice github status and push need, is not.
func githubScanOwners(home string) ([]string, error) {
	data, err := settingsFile("github", filepath.Join(home, ghpSettings))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("no ~/%s on %s: lmice github scan reads the copies lmice github mirror keeps there", ghpSettings, platform.DeviceName(""))
		}
		return nil, err
	}
	c, err := ghpParseConfig(string(data))
	if len(c.Owners) == 0 {
		return nil, fmt.Errorf("~/%s: %v", ghpSettings, err)
	}
	return c.Owners, nil
}

// githubScan reads every owner's copies and keeps the answer.
func githubScan(home string, now time.Time) (GitHubScanReport, error) {
	r := GitHubScanReport{SchemaVersion: githubScanSchema, Device: platform.DeviceName(""), Status: "off", ScannedAt: now.Unix(), Owners: []GitHubScanOwner{}}
	owners, err := githubScanOwners(home)
	if err != nil {
		return r, err
	}
	program, a, why := hygieneIntegration()
	if why != "" {
		r.Detail = why
		return r, githubScanKeep(home, r)
	}
	r.Status = "ok"
	var found, unread int
	for _, owner := range owners {
		o := githubScanOne(program, a, home, owner)
		if o.Status == "off" {
			r.Status, r.Detail = "off", o.Detail
			r.Owners = []GitHubScanOwner{}
			return r, githubScanKeep(home, r)
		}
		found += len(o.Findings)
		unread += len(o.Unread)
		r.Owners = append(r.Owners, o)
	}
	var said []string
	for _, o := range r.Owners {
		switch o.Status {
		case "ok":
			line := fmt.Sprintf("%s: %d copies (%d public, %d private, %d forks), %d commit(s) read", o.Owner, o.Repositories, o.Public, o.Private, o.Forks, o.Commits)
			if o.Detail != "" {
				line += " (" + o.Detail + ")"
			}
			said = append(said, line)
		default:
			said = append(said, fmt.Sprintf("%s: %s", o.Owner, o.Detail))
		}
	}
	r.Detail = fmt.Sprintf("%d finding(s) in public repositories; %s", found, strings.Join(said, "; "))
	if unread > 0 {
		r.Detail += fmt.Sprintf("; %d cop(ies) could not be read", unread)
	}
	return r, githubScanKeep(home, r)
}

// githubScanOne asks the integration for one owner's folder of copies.
func githubScanOne(program string, a bridgeAnswer, home, owner string) GitHubScanOwner {
	dir := filepath.Join(home, filepath.FromSlash(githubScanRoot), owner)
	o := GitHubScanOwner{Owner: owner, Mirrors: dir, Status: "ok", Unread: []string{}, Findings: []GitHubScanFinding{}}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		o.Status, o.Detail = "missing", "no copies here yet (lmice github mirror makes them)"
		return o
	}
	args := append(append([]string{}, a.Words...), "--mirrors", dir, "--github-owner", owner, "--format", "json")
	name, line := githubScanLowest(program, args)
	raw, err := runIntegration(name, line, githubScanLimit)
	if err != nil {
		o.Status, o.Detail = "error", fmt.Sprintf("%s %s: %v", a.Command, strings.Join(a.Words, " "), err)
		return o
	}
	answer, err := githubScanRead(raw)
	if err != nil {
		o.Status, o.Detail = "error", fmt.Sprintf("%s's answer did not read: %v", a.Command, err)
		return o
	}
	if !answer.RulesFileFound {
		o.Status, o.Detail = "off", fmt.Sprintf("%s not set up: it has no rules file (rules_file in its local.toml)", a.Command)
		return o
	}
	o.Detail = strings.ReplaceAll(strings.TrimSpace(answer.Detail), "\n", "; ")
	for _, c := range answer.Checkouts {
		name := owner + "/" + strings.TrimSuffix(filepath.Base(filepath.FromSlash(c.Path)), ".git")
		o.Repositories++
		o.Commits += c.PushedCommits
		if c.Fork != nil && *c.Fork {
			o.Forks++
		}
		if c.State != "ok" {
			o.Unread = append(o.Unread, name)
			continue
		}
		// Unknown visibility was read as public: so is it said.
		switch c.Visibility {
		case "public":
			o.Public++
		case "":
		default:
			o.Private++
			continue
		}
		seen := map[string]bool{}
		for _, f := range c.PushedFindings {
			key := f.Commit + "\x00" + f.Place + "\x00" + f.Kind
			if seen[key] {
				continue
			}
			seen[key] = true
			o.Findings = append(o.Findings, GitHubScanFinding{Repo: name, Commit: f.Commit, Place: f.Place, Kind: f.Kind, VisibilityUnknown: c.Visibility == ""})
		}
	}
	return o
}

// githubScanRead reads the integration's answer: the JSON from its first {,
// and its data; its error envelope is the error.
func githubScanRead(raw []byte) (githubScanAnswer, error) {
	var answer struct {
		Data  *githubScanAnswer `json:"data"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	start := bytes.IndexByte(raw, '{')
	if start < 0 {
		return githubScanAnswer{}, fmt.Errorf("no JSON in %q", strings.TrimSpace(string(raw)))
	}
	if err := json.Unmarshal(raw[start:], &answer); err != nil {
		return githubScanAnswer{}, err
	}
	if answer.Error != nil && answer.Error.Message != "" {
		return githubScanAnswer{}, errors.New(answer.Error.Message)
	}
	if answer.Data == nil {
		return githubScanAnswer{}, errors.New("no data in the answer")
	}
	return *answer.Data, nil
}

func githubScanKeep(home string, r GitHubScanReport) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(home, filepath.FromSlash(githubScanKept)), append(data, '\n'))
}

// githubScanCommand is lmice github scan; exit 4 when a public repository
// holds personal data.
func githubScanCommand(opts cli.Options, out io.Writer, home string, rest []string) error {
	if len(rest) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice github scan takes no words (%q): %s", strings.Join(rest, " "), githubPushHelp))
	}
	r, err := githubScan(home, time.Now())
	if err != nil {
		return err
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, r); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(out, "GitHub copies on %s read for personal data: %s\n", r.Device, r.Detail)
		for _, o := range r.Owners {
			for _, f := range o.Findings {
				fmt.Fprintf(out, "  %s %s %s: %s\n", f.Repo, f.Commit, f.Place, f.Kind)
			}
		}
	}
	for _, o := range r.Owners {
		if len(o.Findings) > 0 {
			return cli.ErrFound
		}
	}
	return nil
}

// attentionGithubScan is one item per finding in a public repository, from
// the kept scan (lmice github scan, run after each mirror), never asking
// anything itself; the first githubScanItems of them, and one that counts
// the rest.
func attentionGithubScan() ([]AttentionItem, []AttentionSource) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(filepath.Join(home, filepath.FromSlash(githubScanKept)))
	if errors.Is(err, os.ErrNotExist) {
		if !attentionHomeFile(ghpSettings) {
			return nil, nil
		}
		return nil, []AttentionSource{attentionSourceLine("github-scan", "off", "the GitHub copies were not read for personal data yet: lmice github scan (lmice github mirror runs it)")}
	}
	if err != nil {
		return nil, attentionErrorSource("github-scan", err)
	}
	var r GitHubScanReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, attentionErrorSource("github-scan", fmt.Errorf("the kept scan ~/%s does not read: %v", githubScanKept, err))
	}
	items := githubScanItemsOf(r)
	if r.Status != "ok" {
		return items, []AttentionSource{attentionSourceLine("github-scan", "off", r.Detail)}
	}
	return items, []AttentionSource{attentionSourceLine("github-scan", "ok", fmt.Sprintf("read %s: %s", time.Unix(r.ScannedAt, 0).Format("2006-01-02 15:04"), r.Detail))}
}

// githubScanItemsOf is a kept scan's items: one per repository, commit and
// kind (its places in the detail), and one per owner whose copies could not
// be read.
func githubScanItemsOf(r GitHubScanReport) []AttentionItem {
	type group struct {
		f      GitHubScanFinding
		places []string
		owner  GitHubScanOwner
	}
	var order []string
	groups := map[string]*group{}
	var items []AttentionItem
	for _, o := range r.Owners {
		if o.Status == "error" {
			items = append(items, attentionItem("github-scan", r.Device, o.Owner+":error", "warn",
				fmt.Sprintf("%s: the GitHub copies of %s could not be read for personal data", r.Device, o.Owner), o.Detail,
				"lmice github scan says why"))
			continue
		}
		if o.Public == 0 && o.Private == 0 && len(o.Findings) > 0 && githubScanAllVisibilityUnknown(o.Findings) {
			items = append(items, attentionItem("github-scan", r.Device, o.Owner+":visibility", "warn",
				fmt.Sprintf("%s: GitHub visibility for %s could not be read; private copies were not judged public", r.Device, o.Owner),
				o.Detail,
				"unlock the login keyring or sign in to gh (gh auth status), then run lmice github scan"))
			continue
		}
		for _, f := range o.Findings {
			key := f.Repo + ":" + f.Commit + ":" + f.Kind
			g, ok := groups[key]
			if !ok {
				g = &group{f: f, owner: o}
				groups[key] = g
				order = append(order, key)
			}
			g.places = append(g.places, f.Place)
		}
	}
	more := 0
	for i, key := range order {
		g := groups[key]
		if i >= githubScanItems {
			more++
			continue
		}
		sort.Strings(g.places)
		detail := "at " + strings.Join(g.places, ", ")
		if g.f.VisibilityUnknown {
			detail += "; read as public: GitHub could not be asked whether it is"
		}
		items = append(items, attentionItem("github-scan", r.Device, key, "critical",
			fmt.Sprintf("personal data in public GitHub repository %s: %s in commit %s", g.f.Repo, g.f.Kind, g.f.Commit), detail,
			fmt.Sprintf("take it out of %s's history on GitHub, or put the value on the rules file's allow list when it may be public; lmice github scan names each place, and the rules integration's scan of %s shows it masked", g.f.Repo, g.owner.Mirrors)))
	}
	if more > 0 {
		items = append(items, attentionItem("github-scan", r.Device, "more", "critical",
			fmt.Sprintf("personal data in public GitHub repositories: %d more finding(s)", more), "",
			"lmice github scan lists every one"))
	}
	return items
}

func githubScanAllVisibilityUnknown(findings []GitHubScanFinding) bool {
	for _, f := range findings {
		if !f.VisibilityUnknown {
			return false
		}
	}
	return true
}
