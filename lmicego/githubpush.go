package main

// lmice github status and lmice github push: for a repository whose working
// copy lives on the fleet's Forgejo (github.toml's [forgejo] work
// organization), GitHub gets its branches only when a person says so, from
// the machine whose gh is signed in. Since ADR 0140 a repository that is on
// GitHub has GitHub as its origin (lmice checkouts origin github), and its
// Forgejo working repository is archived and left out here; push is then
// needed once, to send what Forgejo has before a checkout switches, and
// --releases stays (githubreleasecopy.go).
//
// status reads, for every repository that is both in the work organization
// and on GitHub under one of the owners, which branches Forgejo has that
// GitHub has not. push sends those branches, fast-forward only, never forced,
// through git's own push, so the pre-push hook (the guard, ADR 0113 point 3)
// reads every commit first; a refusal is said and nothing else is tried.
// lmice github mirror (Rust, ADR 0076) is the other direction, GitHub into
// ~/Mirrors/github and a separate Forgejo organization, and is not touched.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ghpSchema      = "linuxmice.github.push.v1"
	ghpSettings    = ".config/linuxmice/github.toml"
	ghpTokenFile   = ".config/linuxmice/forgejo-mirror-token"
	ghpState       = ".local/state/linuxmice/github-push"
	ghpLsTimeout   = 60 * time.Second
	ghpGitTimeout  = 30 * time.Minute
	ghpParallel    = 6
	githubPushHelp = "lmice github status [--branches] [-o json]; lmice github push REPO [--branch B] [-n|-y]; lmice github push --all [-n|-y]; lmice github push --releases [-n|-y]; lmice github scan [-o json]"
)

const githubPushOptions = "Options: status: read only, exit 4 when something is to push; status --branches: the branches of the repositories in both places alone (what Attention reads): the repositories only on Forgejo are not asked of the rules, and the releases are not read; scan: the copies lmice github mirror keeps in ~/Mirrors/github/OWNER read for personal data by the integration that answers git.rules.scan (lmice github mirror runs it after each run; GitHub says which are private and which forks), kept for Attention, exit 4 when a public repository holds some; push REPO (its name in the work organization, or OWNER/NAME): its branches Forgejo has ahead of GitHub; --branch B: that branch alone, also when GitHub has no such branch yet; --all: every repository with something to push; -n shows what would go, -y pushes (without it and without a terminal: exit 3); -o json.\nSettings: ~/.config/linuxmice/github.toml on the machine whose gh is signed in, the same file as lmice github mirror's, with the working organization under [forgejo]:\n  owners = [\"OWNER\"]\n  ssh = \"git@github.com\"   # optional: git reaches GitHub over SSH, OWNER/NAME.git at that user@host or SSH alias, instead of HTTPS\n  [forgejo]\n  url = \"http://forgejo.example:3000\"\n  ssh = \"git@forgejo\"\n  org = \"github-copies\"   # lmice github mirror's copies\n  work = \"team\"           # where the working repositories live\nThe Forgejo organization is listed with the token in ~/.config/linuxmice/forgejo-mirror-token, never shown. Only a fast-forward goes: a branch GitHub has commits of that Forgejo lacks is said, not pushed. Tags are not pushed.\nSSH: GitHub's SSH negotiates a post-quantum hybrid key exchange (sntrup761x25519, mlkem768x25519 with OpenSSH 10), github.com's HTTPS a classical one; the key ssh signs in with must be one GitHub accepts for the owners' account. Without ssh, git goes over HTTPS with gh's sign-in. Listing repositories (gh, GitHub's API) stays HTTPS.\nReleases: where the fleet file's [fleet] names github_releases = \"OWNER/NAME\" beside its Forgejo, status also says which files of each tool's newest signed release (and lmice's install.sh) that repository lacks, and push --releases copies only those, on the release host (its Forgejo token, and ~/.config/linuxmice/github-releases-token or gh's own): lmice tools publish never does.\n"

// ghpSettings is what status and push read of github.toml.
type ghpConfig struct {
	Owners     []string
	ForgejoURL string
	ForgejoSSH string
	Work       string
	// Org is [forgejo] org, where lmice github mirror copies GitHub to (lmice
	// checkouts origin mirror points a checkout there while GitHub is down).
	Org string
	// GitHubSSH is github.toml's top-level ssh: git reaches GitHub at
	// GitHubSSH:OWNER/NAME.git over SSH instead of HTTPS. Empty: HTTPS.
	GitHubSSH string
}

// GitHubBranch is one branch of a working repository against GitHub.
type GitHubBranch struct {
	Name string `json:"name"`
	// same, ahead (Forgejo has commits GitHub lacks: to push), behind
	// (GitHub has commits Forgejo lacks), diverged, new (only on Forgejo),
	// github-only.
	State   string `json:"state"`
	Ahead   int    `json:"ahead"`
	Behind  int    `json:"behind"`
	Forgejo string `json:"forgejo,omitempty"`
	GitHub  string `json:"github,omitempty"`
}

// GitHubRepoState is one repository that is in the work organization and
// on GitHub.
type GitHubRepoState struct {
	Name  string `json:"name"`
	Owner string `json:"owner"`
	// same, to-push, check (GitHub has commits Forgejo lacks), or error.
	State    string         `json:"state"`
	Detail   string         `json:"detail"`
	ToPush   int            `json:"to_push"`
	Branches []GitHubBranch `json:"branches"`
}

// GitHubStatus is lmice github status.
type GitHubStatus struct {
	SchemaVersion string            `json:"schema_version"`
	Device        string            `json:"device"`
	Work          string            `json:"work"`
	Owners        []string          `json:"owners"`
	Detail        string            `json:"detail"`
	ToPush        int               `json:"to_push"`
	Repos         []GitHubRepoState `json:"repos"`
	// ForgejoOnly are the work organization's repositories with no GitHub
	// repository of that name: making one is a person's step (gh repo create).
	ForgejoOnly []string `json:"forgejo_only"`
	// KeptOff are those of them whose rules keep them off GitHub, as the
	// integration that answers git.rules.where says: never a GitHub copy.
	KeptOff []string `json:"kept_off"`
	// Releases is the GitHub releases repository against Forgejo's newest
	// signed releases (githubreleasecopy.go); absent when the fleet names none.
	Releases *GitHubReleases `json:"releases,omitempty"`
}

// GitHubPush is one repository's part of a push.
type GitHubPush struct {
	Name     string   `json:"name"`
	Owner    string   `json:"owner"`
	Branches []string `json:"branches"`
	// Held are the branches that do not go, each with why.
	Held []string `json:"held"`
	// planned, pushed, refused, nothing.
	Result string `json:"result"`
	Detail string `json:"detail"`
}

// GitHubPushReport is lmice github push.
type GitHubPushReport struct {
	SchemaVersion string       `json:"schema_version"`
	Device        string       `json:"device"`
	Detail        string       `json:"detail"`
	Pushes        []GitHubPush `json:"pushes"`
}

// Replaced by the tests: they never ask Forgejo's API, gh or the network.
var (
	githubForgejoRepos = ghpForgejoRepos
	// githubForgejoArchived is the work organization's archived repositories
	// (lmice checkouts origin reads them as old remotes).
	githubForgejoArchived = ghpForgejoArchived
	githubGitHubRepos     = ghpGitHubRepos
	githubRemoteURL       = ghpRemoteURL
)

// cmdGithub is `lmice github` in the command table (main.go): its help and how it runs.
var cmdGithub = Command{
	Name:    "github",
	About:   "A copy of every repository you own on GitHub (on your device and optionally Forgejo), and the other direction: working repositories on Forgejo against GitHub",
	Details: "With no subcommand, reads the mirror status on this device (or --device D). `mirror` fetches every repository of the owners listed in ~/.config/linuxmice/github.toml into bare copies under ~/Mirrors/github that never lose anything, and with a Forgejo token pushes each to a private Forgejo organization; `schedule on|off` manages the nightly lmice-github timer. The other direction, by hand: `status` lists working repositories on Forgejo (github.toml's [forgejo] work) with branches GitHub lacks (exit 4 when one has) and signed release files GitHub's releases repository lacks; `push REPO` sends those branches fast-forward only through the push check (`--branch B`, `--all`, or `--releases`). `scan` reads the mirror copies for personal data with the integration answering git.rules.scan. `keys` checks and adds each device's SSH key on GitHub.",
	Example: "lmice github; lmice github --device server1; lmice github mirror -n; lmice github schedule on -d server1; lmice github status; lmice github status -o json; lmice github scan; lmice github push REPO -n; lmice github push --releases -n; lmice github keys --fleet",
	Changes: true,
	// Bare `lmice github` reads mirror status (dataMachine); databoundary.go
	// classifies mirror/schedule on/status/push/keys/scan as dataMoves and
	// schedule off / push --releases as dataSettings.
	Data:    dataMachine,
	words:   true,
	options: "Mirror options: -d/--device DEVICE (default: this one), --config PATH, -n, -y, -o json.\n" + githubPushOptions + githubKeysOptions,
	run:     runGitHub,
}

func runGitHub(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) == 0 {
		return runGitHubMirrorStatus(opts, out)
	}
	if opts.Rest[0] == "mirror" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		return runGitHubMirror(opts, out, home)
	}
	if opts.Rest[0] == "schedule" {
		return runGitHubSchedule(opts, out)
	}
	if opts.Rest[0] == "keys" {
		return runGitHubKeys(opts, out, opts.Rest[1:])
	}
	if opts.Rest[0] != "status" && opts.Rest[0] != "push" && opts.Rest[0] != "scan" {
		return cli.UsageError(fmt.Sprintf("lmice github: unknown subcommand %q (expected mirror, schedule, status, push, scan or keys)", opts.Rest[0]))
	}
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("lmice github " + opts.Rest[0] + " runs on the machine whose gh is signed in: " + githubPushHelp)
	}
	if len(opts.Devices) == 1 && opts.Devices[0] != platform.DeviceName("") {
		return fmt.Errorf("lmice github %s runs on the machine whose gh is signed in (this is %s): run it on %s", opts.Rest[0], platform.DeviceName(""), opts.Devices[0])
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	verb, rest := opts.Rest[0], opts.Rest[1:]
	if verb == "status" {
		branchesOnly := len(rest) == 1 && rest[0] == "--branches"
		if len(rest) > 0 && !branchesOnly {
			return cli.UsageError(fmt.Sprintf("lmice github status takes no words but --branches (%q): %s", strings.Join(rest, " "), githubPushHelp))
		}
		return ghpStatusCommand(opts, out, home, branchesOnly)
	}
	if verb == "scan" {
		return githubScanCommand(opts, out, home, rest)
	}
	repo, branch, all, releases := "", "", false, false
	for i := 0; i < len(rest); i++ {
		switch a := rest[i]; {
		case a == "--all":
			all = true
		case a == "--releases":
			releases = true
		case a == "--branch" && i+1 < len(rest):
			i++
			branch = rest[i]
		case strings.HasPrefix(a, "--branch="):
			branch = strings.TrimPrefix(a, "--branch=")
		case strings.HasPrefix(a, "-"):
			return cli.UsageError(fmt.Sprintf("lmice github push: %q is not an option it takes (%s)", a, githubPushHelp))
		case repo == "":
			repo = a
		default:
			return cli.UsageError(fmt.Sprintf("lmice github push takes one repository (%q): %s", a, githubPushHelp))
		}
	}
	switch {
	case releases && (all || repo != "" || branch != ""):
		return cli.UsageError("lmice github push --releases takes no repository, --all or --branch: " + githubPushHelp)
	case releases:
		return ghrCopyCommand(opts, out, home)
	case all && (repo != "" || branch != ""):
		return cli.UsageError("lmice github push --all takes no repository or --branch: " + githubPushHelp)
	case !all && repo == "":
		return cli.UsageError("lmice github push needs a repository, --all, or --releases: " + githubPushHelp)
	case branch != "" && !ghpBranchName(branch):
		return cli.UsageError(fmt.Sprintf("%q is not a branch name", branch))
	}
	return ghpPushCommand(opts, out, home, repo, branch)
}

// --- settings ----------------------------------------------------------------------

func ghpPlainName(name string) bool {
	if name == "" || len(name) > 100 || strings.HasPrefix(name, "-") || strings.HasPrefix(name, ".") {
		return false
	}
	for _, r := range name {
		if !(r == '-' || r == '_' || r == '.' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

// ghpBranchName is a branch name git takes that never reads as an option or
// a range: letters, digits, - _ . /, no "..", no leading - or /.
func ghpBranchName(name string) bool {
	if name == "" || len(name) > 200 || strings.HasPrefix(name, "-") || strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") ||
		strings.Contains(name, "..") || strings.Contains(name, "//") || strings.HasSuffix(name, ".lock") || strings.HasSuffix(name, ".") {
		return false
	}
	for _, r := range name {
		if !(r == '-' || r == '_' || r == '.' || r == '/' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

// ghpSSHTarget is an SSH destination git takes that never reads as an
// option: user@host or an SSH alias, letters, digits and @ . - _ only.
func ghpSSHTarget(s string) bool {
	return s != "" && len(s) <= 200 && !strings.HasPrefix(s, "-") && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@.-_") == ""
}

func ghpLoadConfig(home string) (ghpConfig, error) {
	path := filepath.Join(home, ghpSettings)
	data, err := settingsFile("github", path)
	if errors.Is(err, os.ErrNotExist) {
		return ghpConfig{}, fmt.Errorf("no ~/%s on %s: lmice github status and push run on the machine whose gh is signed in, the one lmice github mirror runs on", ghpSettings, platform.DeviceName(""))
	}
	if err != nil {
		return ghpConfig{}, err
	}
	c, err := ghpParseConfig(string(data))
	if err != nil {
		return c, fmt.Errorf("~/%s: %v", ghpSettings, err)
	}
	return c, nil
}

// ghpParseConfig reads github.toml as lmice github mirror's Rust does, with
// [forgejo] work besides: the keys it does not use (forks, skip, org) are
// checked by the mirror.
func ghpParseConfig(text string) (ghpConfig, error) {
	var c ghpConfig
	table, mirrorOrg := "", ""
	p := toml.NewScanner(text)
	for p.SkipBlank(); !p.Done(); p.SkipBlank() {
		if p.Peek() == '[' {
			name, err := p.Header()
			if err != nil {
				return c, err
			}
			if name != "forgejo" {
				return c, fmt.Errorf("a table it does not have: [%s] (it has [forgejo])", name)
			}
			table = name
			continue
		}
		key, value, err := p.KeyValue()
		if err != nil {
			return c, err
		}
		text, isText := value.(string)
		switch table + "." + key {
		case ".owners":
			list, ok := value.([]any)
			if !ok {
				return c, errors.New(`owners is a list: owners = ["NAME"]`)
			}
			for _, v := range list {
				name, ok := v.(string)
				if !ok || !ghpPlainName(name) {
					return c, fmt.Errorf("owners: %v is not a GitHub user or organization name", v)
				}
				c.Owners = append(c.Owners, name)
			}
		case ".ssh":
			if !isText || !ghpSSHTarget(text) {
				return c, errors.New(`ssh is where git reaches GitHub over SSH: ssh = "git@github.com" or an SSH alias, plain characters only`)
			}
			c.GitHubSSH = text
		case ".forks", ".skip":
		case "forgejo.org":
			mirrorOrg = text
			c.Org = text
		case "forgejo.url":
			if !isText {
				return c, errors.New("[forgejo] url is a quoted text")
			}
			c.ForgejoURL = strings.TrimRight(text, "/")
		case "forgejo.ssh":
			if !isText {
				return c, errors.New("[forgejo] ssh is a quoted text")
			}
			c.ForgejoSSH = text
		case "forgejo.work":
			if !isText {
				return c, errors.New("[forgejo] work is a quoted text")
			}
			c.Work = text
		default:
			if table == "" {
				return c, fmt.Errorf("a key it does not have: %s", key)
			}
			return c, fmt.Errorf("a key [%s] does not have: %s", table, key)
		}
	}
	if len(c.Owners) == 0 {
		return c, errors.New(`list at least one owner: owners = ["NAME"]`)
	}
	urlOK := (strings.HasPrefix(c.ForgejoURL, "http://") || strings.HasPrefix(c.ForgejoURL, "https://")) && !strings.ContainsAny(c.ForgejoURL, " \t\"'?#")
	sshOK := ghpSSHTarget(c.ForgejoSSH)
	if !urlOK || !sshOK {
		return c, errors.New(`[forgejo] needs url = "http(s)://host:port" and ssh = "git@host" (an SSH alias works)`)
	}
	if c.Work == "" {
		return c, errors.New(`[forgejo] has no work organization: add work = "ORG", the organization the devices fetch from and push to`)
	}
	if !ghpPlainName(c.Work) {
		return c, fmt.Errorf("[forgejo] work: %q is not an organization name", c.Work)
	}
	if strings.EqualFold(c.Work, mirrorOrg) {
		return c, fmt.Errorf("[forgejo] work is not org (%s): lmice github mirror pushes GitHub's state there with --mirror, which would undo the work", mirrorOrg)
	}
	return c, nil
}

// --- the outside: Forgejo's list, GitHub's list, the two remotes --------------------

// ghpRemoteURL is a repository's git address. GitHub's side is SSH when
// github.toml names ssh (its key exchange is post-quantum; github.com's
// HTTPS is not), HTTPS through gh's sign-in otherwise.
func ghpRemoteURL(c ghpConfig, side, owner, name string) string {
	if side == "forgejo" {
		return c.ForgejoSSH + ":" + c.Work + "/" + name + ".git"
	}
	if c.GitHubSSH != "" {
		return c.GitHubSSH + ":" + owner + "/" + name + ".git"
	}
	return "https://github.com/" + owner + "/" + name + ".git"
}

// ghpForgejoRepos lists the work organization's live repositories through
// Forgejo's API, with the token lmice github mirror uses; the token goes
// into the request alone.
func ghpForgejoRepos(c ghpConfig, home string) ([]string, error) {
	return ghpForgejoList(c, home, ghpLiveRepos)
}

// ghpForgejoArchived lists the work organization's archived repositories:
// the old homes of repositories whose origin is GitHub now (ADR 0140).
func ghpForgejoArchived(c ghpConfig, home string) ([]string, error) {
	return ghpForgejoList(c, home, ghpArchivedRepos)
}

// ghpForgejoList is the names keep takes from each page of the work
// organization's repository list.
func ghpForgejoList(c ghpConfig, home string, keep func(page []byte) []string) ([]string, error) {
	token, err := os.ReadFile(filepath.Join(home, ghpTokenFile))
	if err != nil || len(bytes.TrimSpace(token)) == 0 {
		return nil, fmt.Errorf("no Forgejo token in ~/%s (the one lmice github mirror uses), so the organization %s cannot be listed", ghpTokenFile, c.Work)
	}
	client := &http.Client{Timeout: ghpLsTimeout}
	var names []string
	for page := 1; page <= 100; page++ {
		req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/v1/orgs/%s/repos?limit=50&page=%d", c.ForgejoURL, c.Work, page), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "token "+string(bytes.TrimSpace(token)))
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("listing %s on Forgejo: %v", c.Work, err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("listing %s on Forgejo answered HTTP %d", c.Work, resp.StatusCode)
		}
		names = append(names, keep(body)...)
		var list []json.RawMessage
		if err := json.Unmarshal(body, &list); err != nil {
			return nil, fmt.Errorf("listing %s on Forgejo: %v", c.Work, err)
		}
		if len(list) < 50 {
			break
		}
	}
	return names, nil
}

// ghpLiveRepos is the names in one page of Forgejo's repository list,
// without the archived ones: an archived working repository is the old,
// read-only home of one whose origin is now GitHub (ADR 0140), with nothing
// to send to GitHub.
func ghpLiveRepos(page []byte) []string { return ghpReposArchived(page, false) }

// ghpArchivedRepos is the archived names in one page of that list.
func ghpArchivedRepos(page []byte) []string { return ghpReposArchived(page, true) }

func ghpReposArchived(page []byte, archived bool) []string {
	var list []struct {
		Name     string `json:"name"`
		Archived bool   `json:"archived"`
	}
	if json.Unmarshal(page, &list) != nil {
		return nil
	}
	var names []string
	for _, r := range list {
		if r.Archived == archived {
			names = append(names, r.Name)
		}
	}
	return names
}

// ghpGitHubRepos lists an owner's repositories with gh, signed in here.
func ghpGitHubRepos(owner string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), ghpLsTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "gh", "repo", "list", owner, "--limit", "5000", "--json", "name", "--jq", ".[].name")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	got, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("gh repo list %s: %s", owner, ghpLastLine(stderr.String(), err))
	}
	return strings.Fields(string(got)), nil
}

func ghpLastLine(text string, err error) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if last := strings.TrimSpace(lines[len(lines)-1]); last != "" {
		return last
	}
	if err != nil {
		return err.Error()
	}
	return "no message"
}

// ghpRejected is the refused refs of `git push --porcelain`, which writes them
// on standard output ("!<TAB>src:dst<TAB>[remote rejected] (reason)"), so the
// remote's reason reaches the error.
func ghpRejected(stdout string) string {
	var b strings.Builder
	for _, line := range strings.Split(stdout, "\n") {
		if strings.HasPrefix(line, "!") {
			b.WriteString("\n" + strings.Join(strings.Fields(line), " "))
		}
	}
	return b.String()
}

// ghpWhy is what git said without its generic lines, so a push check's own
// reason is what shows.
func ghpWhy(text string, err error) string {
	var kept []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "To ") || strings.HasPrefix(line, "hint:") || strings.HasPrefix(line, "error: failed to push some refs") {
			continue
		}
		kept = append(kept, line)
	}
	why := strings.Join(kept, " / ")
	if len(why) > 600 {
		why = "..." + why[len(why)-600:]
	}
	if why == "" {
		return ghpLastLine(text, err)
	}
	return why
}

// ghpGit runs git; GitHub's side signs in through gh over HTTPS (git asks a
// credential helper for HTTP(S) only, so over SSH the helper is never asked
// and the SSH key signs in). The push check is
// never turned off: LMICE_GUARD is taken out of what git and its hook see.
func ghpGit(dir string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), ghpGitTimeout)
	defer cancel()
	full := append([]string{"-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential"}, args...)
	if dir != "" {
		full = append([]string{"-C", dir}, full...)
	}
	cmd := exec.CommandContext(ctx, "git", full...)
	env := []string{"GIT_TERMINAL_PROMPT=0"}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "LMICE_GUARD=") && !strings.HasPrefix(kv, "GIT_TERMINAL_PROMPT=") {
			env = append(env, kv)
		}
	}
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), errors.New(ghpWhy(stderr.String()+ghpRejected(stdout.String()), err))
	}
	return stdout.String(), nil
}

// ghpHeads is a remote's branches and their commits (git ls-remote).
func ghpHeads(url string) (map[string]string, error) {
	// Asked outside any checkout: git reads the repository around the
	// folder it runs in first, and one it cannot read (a worktree made on
	// another system) would fail a question that needs none.
	out, err := ghpGit(os.TempDir(), "ls-remote", "--heads", url)
	if err != nil {
		return nil, err
	}
	heads := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		sha, ref, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if name, isHead := strings.CutPrefix(ref, "refs/heads/"); ok && isHead {
			heads[name] = sha
		}
	}
	return heads, nil
}

// --- status ------------------------------------------------------------------------

// ghpPair is a repository in the work organization and on GitHub.
type ghpPair struct{ Owner, Name string }

// ghpPairs pairs the work organization's repositories with the owners'
// GitHub repositories by name (the first owner that has it).
func ghpPairs(c ghpConfig, home string) ([]ghpPair, []string, error) {
	work, err := githubForgejoRepos(c, home)
	if err != nil {
		return nil, nil, err
	}
	owner := map[string]string{}
	for _, o := range c.Owners {
		names, err := githubGitHubRepos(o)
		if err != nil {
			return nil, nil, err
		}
		for _, n := range names {
			if _, seen := owner[strings.ToLower(n)]; !seen {
				owner[strings.ToLower(n)] = o
			}
		}
	}
	var pairs []ghpPair
	var only []string
	for _, n := range work {
		if !ghpPlainName(n) {
			continue
		}
		if o, ok := owner[strings.ToLower(n)]; ok {
			pairs = append(pairs, ghpPair{Owner: o, Name: n})
		} else {
			only = append(only, n)
		}
	}
	sort.Slice(pairs, func(i, j int) bool { return strings.ToLower(pairs[i].Name) < strings.ToLower(pairs[j].Name) })
	sort.Strings(only)
	return pairs, only, nil
}

// ghpCompare reads one repository: both remotes' branches, and where they
// differ, both fetched into a bare copy of its own under
// ~/.local/state/linuxmice/github-push to count the commits.
func ghpCompare(c ghpConfig, home string, p ghpPair) GitHubRepoState {
	r := GitHubRepoState{Name: p.Name, Owner: p.Owner, Branches: []GitHubBranch{}}
	fail := func(what string, err error) GitHubRepoState {
		r.State, r.Detail = "error", what+": "+err.Error()
		return r
	}
	fURL, gURL := githubRemoteURL(c, "forgejo", p.Owner, p.Name), githubRemoteURL(c, "github", p.Owner, p.Name)
	fHeads, err := ghpHeads(fURL)
	if err != nil {
		return fail("Forgejo "+c.Work+"/"+p.Name, err)
	}
	gHeads, err := ghpHeads(gURL)
	if err != nil {
		return fail("GitHub "+p.Owner+"/"+p.Name, err)
	}
	names := map[string]bool{}
	differ := len(fHeads) != len(gHeads)
	for b, sha := range fHeads {
		names[b] = true
		if gHeads[b] != sha {
			differ = true
		}
	}
	for b := range gHeads {
		names[b] = true
	}
	dir := ""
	if differ {
		dir = filepath.Join(home, ghpState, p.Owner, p.Name+".git")
		if _, err := os.Stat(dir); err != nil {
			if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
				return fail("its copy", err)
			}
			if _, err := ghpGit("", "init", "-q", "--bare", dir); err != nil {
				return fail("its copy", err)
			}
		}
		if _, err := ghpGit(dir, "fetch", "-q", "--prune", "--no-tags", fURL, "+refs/heads/*:refs/forgejo/*"); err != nil {
			return fail("fetching from Forgejo", err)
		}
		if _, err := ghpGit(dir, "fetch", "-q", "--prune", "--no-tags", gURL, "+refs/heads/*:refs/github/*"); err != nil {
			return fail("fetching from GitHub", err)
		}
	}
	sorted := make([]string, 0, len(names))
	for b := range names {
		sorted = append(sorted, b)
	}
	sort.Strings(sorted)
	behind := 0
	for _, b := range sorted {
		br := GitHubBranch{Name: b, Forgejo: ghpShort(fHeads[b]), GitHub: ghpShort(gHeads[b])}
		switch f, g := fHeads[b], gHeads[b]; {
		case f == g:
			br.State = "same"
		case g == "":
			br.State = "new"
		case f == "":
			br.State = "github-only"
		default:
			out, err := ghpGit(dir, "rev-list", "--left-right", "--count", "refs/github/"+b+"...refs/forgejo/"+b)
			if err != nil {
				return fail("comparing "+b, err)
			}
			fields := strings.Fields(out)
			if len(fields) != 2 {
				return fail("comparing "+b, errors.New("git rev-list answered "+strings.TrimSpace(out)))
			}
			br.Behind, _ = strconv.Atoi(fields[0])
			br.Ahead, _ = strconv.Atoi(fields[1])
			switch {
			case br.Behind == 0:
				br.State = "ahead"
			case br.Ahead == 0:
				br.State = "behind"
			default:
				br.State = "diverged"
			}
		}
		switch br.State {
		case "ahead":
			r.ToPush++
		case "behind", "diverged":
			behind++
		}
		r.Branches = append(r.Branches, br)
	}
	var parts []string
	if r.ToPush > 0 {
		parts = append(parts, fmt.Sprintf("%d branch(es) to push", r.ToPush))
	}
	if behind > 0 {
		parts = append(parts, fmt.Sprintf("%d branch(es) with commits on GitHub that Forgejo lacks: bring them into Forgejo first (a checkout: git pull from GitHub, then push to Forgejo)", behind))
	}
	for _, br := range r.Branches {
		if br.State == "new" {
			parts = append(parts, fmt.Sprintf("%s only on Forgejo (lmice github push %s --branch %s)", br.Name, p.Name, br.Name))
		}
	}
	switch {
	case behind > 0:
		r.State = "check"
	case r.ToPush > 0:
		r.State = "to-push"
	default:
		r.State = "same"
	}
	r.Detail = strings.Join(parts, "; ")
	if r.Detail == "" {
		r.Detail = "GitHub has what Forgejo has"
	}
	return r
}

func ghpShort(sha string) string {
	if len(sha) > 10 {
		return sha[:10]
	}
	return sha
}

// ghpWhereLimit bounds one question to the rules integration.
const ghpWhereLimit = 2 * time.Minute

// ghpKeptOff: Forgejo's work repository name has rules that keep it off
// GitHub, asked of the integration that answers git.rules.where (ADR 0114)
// with a bare copy of its Forgejo branches, as rules know a repository by
// its history. False when nothing answers here or the answer does not
// read: the push check still decides at a push.
func ghpKeptOff(c ghpConfig, home, name string) bool {
	a, ok := bridgeFor(componentsDir(), "git.rules.where", disabledIntegrations(home))
	if !ok || len(c.Owners) == 0 {
		return false
	}
	program := findProgram(home, a.Command)
	if program == "" {
		return false
	}
	dir := filepath.Join(home, ghpState, c.Work, name+".git")
	if _, err := os.Stat(dir); err != nil {
		if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
			return false
		}
		if _, err := ghpGit("", "init", "-q", "--bare", dir); err != nil {
			return false
		}
	}
	if _, err := ghpGit(dir, "fetch", "-q", "--prune", "--no-tags", githubRemoteURL(c, "forgejo", c.Owners[0], name), "+refs/heads/*:refs/forgejo/*"); err != nil {
		return false
	}
	args := append(append([]string{}, a.Words...), "--repo", dir, "github", githubRemoteURL(c, "github", c.Owners[0], name))
	raw, err := runIntegration(program, args, ghpWhereLimit)
	if err != nil {
		return false
	}
	var answer struct {
		Data struct {
			RemoteAllowed *bool `json:"remote_allowed"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &answer) != nil || answer.Data.RemoteAllowed == nil {
		return false
	}
	return !*answer.Data.RemoteAllowed
}

// ghpCompareAll reads the repositories a few at a time.
func ghpCompareAll(c ghpConfig, home string, pairs []ghpPair) []GitHubRepoState {
	out := make([]GitHubRepoState, len(pairs))
	var wg sync.WaitGroup
	slots := make(chan struct{}, ghpParallel)
	for i, p := range pairs {
		wg.Add(1)
		go func(i int, p ghpPair) {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			out[i] = ghpCompare(c, home, p)
		}(i, p)
	}
	wg.Wait()
	return out
}

// ghpStatus compares every repository in both places. With branchesOnly
// (status --branches, what Attention reads) the repositories only on
// Forgejo are not asked of the rules: ForgejoOnly and KeptOff stay empty.
func ghpStatus(c ghpConfig, home string, branchesOnly bool) (GitHubStatus, error) {
	st := GitHubStatus{SchemaVersion: ghpSchema, Device: platform.DeviceName(""), Work: c.Work, Owners: c.Owners, Repos: []GitHubRepoState{}, ForgejoOnly: []string{}, KeptOff: []string{}}
	pairs, only, err := ghpPairs(c, home)
	if err != nil {
		return st, err
	}
	if branchesOnly {
		only = nil
	}
	// Each repository only on Forgejo is asked of the rules (a fetch and a
	// check, seconds each) a few at a time, beside the comparisons: one
	// after the other they were most of the command's time.
	keptOff := make([]bool, len(only))
	var asking sync.WaitGroup
	slots := make(chan struct{}, ghpParallel)
	for i, name := range only {
		asking.Add(1)
		go func() {
			defer asking.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			keptOff[i] = ghpKeptOff(c, home, name)
		}()
	}
	st.Repos = ghpCompareAll(c, home, pairs)
	asking.Wait()
	for i, name := range only {
		if keptOff[i] {
			st.KeptOff = append(st.KeptOff, name)
		} else {
			st.ForgejoOnly = append(st.ForgejoOnly, name)
		}
	}
	check, failed := 0, 0
	for _, r := range st.Repos {
		switch r.State {
		case "check":
			check++
		case "error":
			failed++
		}
		if r.ToPush > 0 {
			st.ToPush++
		}
	}
	st.Detail = fmt.Sprintf("%d of %d repositories in %s have something to push to GitHub", st.ToPush, len(st.Repos), c.Work)
	if check > 0 {
		st.Detail += fmt.Sprintf("; %d have commits on GitHub that Forgejo lacks", check)
	}
	if failed > 0 {
		st.Detail += fmt.Sprintf("; %d could not be read", failed)
	}
	return st, nil
}

func ghpStatusCommand(opts cli.Options, out io.Writer, home string, branchesOnly bool) error {
	c, err := ghpLoadConfig(home)
	if err != nil {
		return err
	}
	st, err := ghpStatus(c, home, branchesOnly)
	if err != nil {
		return err
	}
	if !branchesOnly {
		st.Releases = ghrStatus(home)
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, st); err != nil {
			return err
		}
	} else {
		ghpWriteStatus(out, st)
	}
	if st.ToPush > 0 || st.Releases != nil && st.Releases.ToCopy > 0 {
		return cli.ErrFound
	}
	return nil
}

func ghpWriteStatus(out io.Writer, st GitHubStatus) {
	fmt.Fprintf(out, "Forgejo's %s against GitHub (%s), from %s: %s\n", st.Work, strings.Join(st.Owners, ", "), st.Device, st.Detail)
	for _, r := range st.Repos {
		if r.State == "same" {
			continue
		}
		fmt.Fprintf(out, "  %-24s %-8s %s\n", r.Name, r.State, r.Detail)
		for _, b := range r.Branches {
			if b.State == "ahead" || b.State == "behind" || b.State == "diverged" {
				fmt.Fprintf(out, "    %-22s %s: %d on Forgejo only, %d on GitHub only\n", b.Name, b.State, b.Ahead, b.Behind)
			}
		}
	}
	same := 0
	for _, r := range st.Repos {
		if r.State == "same" {
			same++
		}
	}
	if same > 0 {
		fmt.Fprintf(out, "  %d more the same on both\n", same)
	}
	if len(st.ForgejoOnly) > 0 {
		fmt.Fprintf(out, "Only on Forgejo (no GitHub repository of that name; gh repo create OWNER/NAME --private makes one): %s\n", strings.Join(st.ForgejoOnly, ", "))
	}
	if len(st.KeptOff) > 0 {
		fmt.Fprintf(out, "Only on Forgejo, kept off GitHub by their rules: %s\n", strings.Join(st.KeptOff, ", "))
	}
	if st.ToPush > 0 {
		fmt.Fprintln(out, "Push: lmice github push REPO -n (what would go), then -y; lmice github push --all -y for every one")
	}
	ghrWriteStatus(out, st.Releases)
}

// --- push --------------------------------------------------------------------------

// ghpPlanOne is what one repository's push would send: its branches ahead,
// or the one named.
func ghpPlanOne(r GitHubRepoState, branch string) GitHubPush {
	p := GitHubPush{Name: r.Name, Owner: r.Owner, Branches: []string{}, Held: []string{}, Result: "planned"}
	if r.State == "error" {
		p.Result, p.Detail = "refused", r.Detail
		return p
	}
	found := false
	for _, b := range r.Branches {
		if branch != "" && b.Name != branch {
			continue
		}
		found = true
		switch b.State {
		case "ahead":
			p.Branches = append(p.Branches, b.Name)
		case "new":
			if branch != "" {
				p.Branches = append(p.Branches, b.Name)
			} else {
				p.Held = append(p.Held, b.Name+": only on Forgejo; it goes when named (--branch "+b.Name+")")
			}
		case "behind":
			p.Held = append(p.Held, fmt.Sprintf("%s: GitHub has %d commit(s) Forgejo lacks; bring them into Forgejo first", b.Name, b.Behind))
		case "diverged":
			p.Held = append(p.Held, fmt.Sprintf("%s: diverged (%d on Forgejo only, %d on GitHub only); never forced: merge on Forgejo first", b.Name, b.Ahead, b.Behind))
		case "github-only":
			if branch != "" {
				p.Held = append(p.Held, b.Name+": only on GitHub, nothing to push")
			}
		}
	}
	switch {
	case branch != "" && !found:
		p.Result, p.Detail = "refused", fmt.Sprintf("Forgejo's %s has no branch %s", r.Name, branch)
	case len(p.Branches) == 0:
		p.Result, p.Detail = "nothing", "nothing to push"
	default:
		p.Detail = fmt.Sprintf("%s to github.com/%s/%s", strings.Join(p.Branches, ", "), r.Owner, r.Name)
	}
	return p
}

// ghpPairOf finds REPO (NAME, or OWNER/NAME) without listing everything.
func ghpPairOf(c ghpConfig, repo string) (ghpPair, error) {
	owner, name, both := strings.Cut(repo, "/")
	if !both {
		owner, name = "", repo
	}
	if !ghpPlainName(name) || both && !ghpPlainName(owner) {
		return ghpPair{}, cli.UsageError(fmt.Sprintf("%q is not a repository name (NAME or OWNER/NAME)", repo))
	}
	if owner == "" {
		if len(c.Owners) > 1 {
			return ghpPair{}, cli.UsageError(fmt.Sprintf("github.toml has several owners (%s): name the repository as OWNER/%s", strings.Join(c.Owners, ", "), name))
		}
		owner = c.Owners[0]
	}
	return ghpPair{Owner: owner, Name: name}, nil
}

func ghpPushCommand(opts cli.Options, out io.Writer, home, repo, branch string) (err error) {
	c, err := ghpLoadConfig(home)
	if err != nil {
		return err
	}
	var states []GitHubRepoState
	if repo == "" {
		st, err := ghpStatus(c, home, false)
		if err != nil {
			return err
		}
		states = st.Repos
	} else {
		pair, err := ghpPairOf(c, repo)
		if err != nil {
			return err
		}
		states = []GitHubRepoState{ghpCompare(c, home, pair)}
	}
	report := GitHubPushReport{SchemaVersion: ghpSchema, Device: platform.DeviceName(""), Pushes: []GitHubPush{}}
	var going []int
	for _, r := range states {
		p := ghpPlanOne(r, branch)
		if repo == "" && p.Result == "nothing" && len(p.Held) == 0 {
			continue
		}
		if p.Result == "planned" {
			going = append(going, len(report.Pushes))
		}
		report.Pushes = append(report.Pushes, p)
	}
	if len(going) == 0 {
		report.Detail = "nothing to push to GitHub"
		if repo != "" && len(report.Pushes) == 1 && report.Pushes[0].Result == "refused" {
			report.Detail = report.Pushes[0].Detail
		}
		if opts.JSON {
			if err := cli.WriteJSON(out, report); err != nil {
				return err
			}
		} else {
			ghpWritePush(out, report)
		}
		// A repository named and nothing of it can go: said, exit 1. A
		// branch held back on purpose (it goes when named, or is GitHub's
		// alone) is said and no failure: GitHub has all else that may go.
		if repo != "" && len(report.Pushes) == 1 && (report.Pushes[0].Result == "refused" || ghpHeldAgainst(report.Pushes[0].Held)) {
			return cli.Answered{Err: errors.New(report.Pushes[0].Name + ": " + strings.Join(append([]string{report.Pushes[0].Detail}, report.Pushes[0].Held...), "; "))}
		}
		return nil
	}
	var names []string
	for _, i := range going {
		p := report.Pushes[i]
		names = append(names, fmt.Sprintf("%s (%s)", p.Name, strings.Join(p.Branches, ", ")))
	}
	question := fmt.Sprintf("Push to GitHub from Forgejo's %s: %s? Fast-forward only, through the push check", c.Work, strings.Join(names, "; "))
	report.Detail = fmt.Sprintf("%d repository(ies) would go to GitHub", len(going))
	if !opts.JSON {
		ghpWritePush(out, report)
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
	var failures []string
	defer func() {
		var failure error
		if len(failures) > 0 {
			failure = errors.New(strings.Join(failures, "; "))
		}
		changes.RecordApproved("github.push", question, failure)
	}()
	pushed := 0
	for _, i := range going {
		p := &report.Pushes[i]
		dir := filepath.Join(home, ghpState, p.Owner, p.Name+".git")
		args := []string{"push", "--porcelain", githubRemoteURL(c, "github", p.Owner, p.Name)}
		for _, b := range p.Branches {
			args = append(args, "refs/forgejo/"+b+":refs/heads/"+b)
		}
		if _, err := ghpGit(dir, args...); err != nil {
			p.Result, p.Detail = "refused", err.Error()
			failures = append(failures, p.Name+": "+err.Error())
			continue
		}
		p.Result = "pushed"
		pushed++
	}
	report.Detail = fmt.Sprintf("%d of %d pushed to GitHub", pushed, len(going))
	if opts.JSON {
		if err := cli.WriteJSON(out, report); err != nil {
			return err
		}
	} else {
		ghpWritePush(out, report)
	}
	if len(failures) > 0 {
		return cli.Answered{Err: fmt.Errorf("not pushed: %s", strings.Join(failures, "; "))}
	}
	return nil
}

func ghpWritePush(out io.Writer, r GitHubPushReport) {
	fmt.Fprintln(out, r.Detail)
	for _, p := range r.Pushes {
		fmt.Fprintf(out, "  %-24s %-8s %s\n", p.Name, p.Result, p.Detail)
		for _, h := range p.Held {
			fmt.Fprintf(out, "    held: %s\n", h)
		}
	}
}

// ghpHeldAgainst says whether a held branch stands in the way: any but those
// held on purpose (only on Forgejo until named, or only on GitHub).
func ghpHeldAgainst(held []string) bool {
	for _, h := range held {
		if !strings.Contains(h, "it goes when named") && !strings.Contains(h, "only on GitHub, nothing to push") {
			return true
		}
	}
	return false
}
