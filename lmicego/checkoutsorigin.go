package main

// lmice checkouts origin [github|mirror] [PATH...] [-d D...|--fleet] [-n|-y]:
// where a device's checkouts push and pull (ADR 0140).
//
// A repository that exists on GitHub has GitHub as its origin; one that does
// not keeps its Forgejo origin. `origin github` switches a checkout whose
// origin is the Forgejo working organization (github.toml's [forgejo] work)
// to the same repository on GitHub, and keeps the old address as the remote
// `forgejo`, its branches copied there, so nothing is lost. It refuses a
// checkout whose Forgejo branches have commits GitHub lacks, or that has
// commits on no remote.
//
// When GitHub is down, `origin mirror` points a checkout whose origin is
// GitHub at its copy in the Forgejo organization lmice github mirror fills
// (github.toml's [forgejo] org), and keeps the GitHub address as the remote
// `github`. A checkout still on the working organization goes to that copy
// too, where Forgejo has one (the repository is on GitHub): the working
// repository no longer follows GitHub once archived. Its address stays as
// the remote `forgejo`. A device whose key may not read the copy (it reads
// the working organization with deploy keys) is told so, with lmice forgejo
// access, which lets it. `origin github` turns it back: it fetches GitHub and the mirror,
// pushes the branches the mirror has commits of that GitHub lacks (never
// forced, through the pre-push hook), and only then sets origin back. A
// branch both sides moved is refused and named; the checkout stays on the
// mirror.
//
// `origin` alone reads where each checkout points, without the network, and
// names a checkout whose origin is an archived working repository (Forgejo's
// API, read with lmice github mirror's token where it is) as on an old
// remote. Another device runs its own lmice-go with the controller's
// settings; the controller names the old remotes in its answer.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

const (
	originSchema  = "linuxmice.checkouts.origin.v1"
	originUsage   = "lmice checkouts origin [github|mirror] [PATH...] [-d D...|--fleet] [-n|-y] [-o json] [--owner NAME]... [--work ORG] [--org ORG] [--github-ssh TARGET]"
	originTimeout = 2 * time.Minute
	// originTemp is where GitHub's branches are fetched to compare; it is
	// emptied again before the command ends.
	originTemp = "refs/lmice-origin/"
)

// originGitHubURL is a repository's address on GitHub, over SSH (its key
// exchange is post-quantum; github.com's HTTPS is not). Replaced by the
// tests, which reach no network.
var originGitHubURL = func(ssh, owner, name string) string {
	return ssh + ":" + owner + "/" + name + ".git"
}

// originSettings is what the command needs to know about the forges.
type originSettings struct {
	Owners []string
	// Work is the Forgejo organization the working repositories lived in;
	// Org the one lmice github mirror copies GitHub into.
	Work, Org string
	// SSH is where git reaches GitHub (git@github.com or an SSH alias);
	// ForgejoSSH where it reaches Forgejo, used only when a checkout has no
	// Forgejo address of its own.
	SSH, ForgejoSSH string
	// Archived is the working organization's archived repositories, by
	// lower-case name: the old homes of repositories that follow GitHub
	// (ADR 0140). Nil when Forgejo's API could not be asked here.
	Archived map[string]bool
}

// OriginRow is one checkout.
type OriginRow struct {
	Path string `json:"path"`
	Name string `json:"name"`
	// Origin is its origin's address before; To what it becomes.
	Origin string `json:"origin"`
	// Kind: github, mirror (the Forgejo copy of GitHub), forgejo (the
	// working organization), other, none (no origin), missing.
	Kind string `json:"kind"`
	To   string `json:"to,omitempty"`
	// State: same (nothing to do), kept (stays where it is, as it should),
	// old (on an archived working repository, which no longer follows
	// GitHub), switch (planned), switched, refused (a precondition: nothing
	// changed), failed.
	State  string `json:"state"`
	Detail string `json:"detail"`
	// Push: the mirror's branches sent to GitHub on the way back.
	Push []string `json:"push,omitempty"`
}

// OriginReport is one device's checkouts.
type OriginReport struct {
	SchemaVersion string      `json:"schema_version"`
	Device        string      `json:"device"`
	Target        string      `json:"target"`
	DryRun        bool        `json:"dry_run"`
	Detail        string      `json:"detail,omitempty"`
	Checkouts     []OriginRow `json:"checkouts"`
}

// OriginFleet is several devices' reports.
type OriginFleet struct {
	SchemaVersion string         `json:"schema_version"`
	Target        string         `json:"target"`
	Devices       []OriginReport `json:"devices"`
}

func runCheckoutsOrigin(opts cli.Options, out io.Writer, words []string) (err error) {
	target, paths, flags, err := parseOriginWords(words)
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	s, err := originLoadSettings(home, flags)
	if err != nil {
		return err
	}
	if target == "" {
		s.Archived = originArchived(home)
	}
	if len(opts.Devices) == 0 && !opts.Fleet {
		return originHere(opts, out, home, target, paths, s)
	}
	if len(paths) > 0 {
		return cli.UsageError("lmice checkouts origin: a PATH is this device's; another device's checkouts are its fleet file entries: " + originUsage)
	}
	return originDevices(opts, out, home, target, s)
}

// parseOriginWords reads what follows `origin`.
func parseOriginWords(words []string) (target string, paths []string, flags originSettings, err error) {
	value := func(i *int, name string) (string, error) {
		if *i+1 >= len(words) {
			return "", cli.UsageError(name + " needs a value: " + originUsage)
		}
		*i++
		return words[*i], nil
	}
	for i := 0; i < len(words); i++ {
		w := words[i]
		var v string
		switch {
		case w == "--owner":
			if v, err = value(&i, w); err == nil {
				flags.Owners = append(flags.Owners, v)
			}
		case w == "--work":
			flags.Work, err = value(&i, w)
		case w == "--org":
			flags.Org, err = value(&i, w)
		case w == "--github-ssh":
			flags.SSH, err = value(&i, w)
		case strings.HasPrefix(w, "-"):
			err = cli.UsageError(fmt.Sprintf("lmice checkouts origin: %q is not an option it takes (%s)", w, originUsage))
		case target == "" && len(paths) == 0 && (w == "github" || w == "mirror"):
			target = w
		default:
			paths = append(paths, w)
		}
		if err != nil {
			return
		}
	}
	for _, o := range flags.Owners {
		if !ghpPlainName(o) {
			return "", nil, flags, cli.UsageError(fmt.Sprintf("--owner %q is not a GitHub user or organization name", o))
		}
	}
	for _, o := range []string{flags.Work, flags.Org} {
		if o != "" && !ghpPlainName(o) {
			return "", nil, flags, cli.UsageError(fmt.Sprintf("%q is not an organization name", o))
		}
	}
	if flags.SSH != "" && !ghpSSHTarget(flags.SSH) {
		return "", nil, flags, cli.UsageError("--github-ssh is git@github.com or an SSH alias, plain characters only")
	}
	return
}

// originLoadSettings fills what the flags leave out from this device's
// github.toml (or lmice.toml's [github]), where it has one.
func originLoadSettings(home string, s originSettings) (originSettings, error) {
	c, cerr := ghpLoadConfig(home)
	if cerr == nil {
		if len(s.Owners) == 0 {
			s.Owners = c.Owners
		}
		if s.Work == "" {
			s.Work = c.Work
		}
		if s.Org == "" {
			s.Org = c.Org
		}
		if s.SSH == "" {
			s.SSH = c.GitHubSSH
		}
		s.ForgejoSSH = c.ForgejoSSH
	}
	if s.SSH == "" {
		s.SSH = "git@github.com"
	}
	if len(s.Owners) == 0 || s.Work == "" || s.Org == "" {
		why := "this device has no github.toml"
		if cerr == nil {
			why = "github.toml names no [forgejo] org"
		}
		return s, fmt.Errorf("lmice checkouts origin needs the GitHub owners and both Forgejo organizations (%s): --owner NAME --work ORG --org ORG, or run it from the device with github.toml, with -d", why)
	}
	return s, nil
}

// originArchived is the working organization's archived repositories, as
// Forgejo's API says with lmice github mirror's token; nil where this
// device has no github.toml or token, or Forgejo does not answer.
func originArchived(home string) map[string]bool {
	c, err := ghpLoadConfig(home)
	if err != nil || c.ForgejoURL == "" || c.Work == "" {
		return nil
	}
	names, err := githubForgejoArchived(c, home)
	if err != nil {
		return nil
	}
	archived := map[string]bool{}
	for _, n := range names {
		archived[strings.ToLower(n)] = true
	}
	return archived
}

// originMarkOld names the checkouts of a look whose origin is an archived
// working repository: up to date with it says nothing about GitHub.
func originMarkOld(r *OriginReport, s originSettings) {
	for i, row := range r.Checkouts {
		if row.Kind != "forgejo" || row.State != "kept" || !s.Archived[strings.ToLower(row.Name)] {
			continue
		}
		r.Checkouts[i].State = "old"
		r.Checkouts[i].Detail = fmt.Sprintf("on an old remote: %s is the archived Forgejo working repository, frozen since %s moved to GitHub, so up to date with it says nothing; lmice checkouts origin github -d %s -y moves it to GitHub (lmice checkouts origin mirror -d %s -y to Forgejo's copy of GitHub, without a GitHub sign-in)", row.Origin, row.Name, r.Device, r.Device)
	}
}

// originHere is this device's checkouts: PATHs, else the fleet file's.
func originHere(opts cli.Options, out io.Writer, home, target string, paths []string, s originSettings) (err error) {
	if len(paths) == 0 {
		if paths, err = checkoutsOf(platform.DeviceName("")); err != nil {
			return err
		}
	}
	r := OriginReport{SchemaVersion: originSchema, Device: platform.DeviceName(""), Target: target, DryRun: target == "" || opts.DryRun, Checkouts: []OriginRow{}}
	for _, p := range paths {
		r.Checkouts = append(r.Checkouts, originPlan(originDir(home, p), p, target, s))
	}
	if target == "" {
		originMarkOld(&r, s)
	}
	question := originQuestion(r)
	if r.DryRun || question == "" {
		originWrite(opts, out, r)
		return originExit(r)
	}
	if err := cli.Approve(opts, question); err != nil {
		r.DryRun = true
		originWrite(opts, out, r)
		return originAnswered(err)
	}
	defer func() {
		changes.Record("checkouts.origin."+target, changes.Command(os.Args[1:]), question, r.Device, err)
	}()
	for i, row := range r.Checkouts {
		if row.State == "switch" {
			r.Checkouts[i] = originAct(originDir(home, row.Path), row, target)
		}
	}
	originWrite(opts, out, r)
	return originExit(r)
}

// originAnswered is approve's answer as this command's exit.
func originAnswered(err error) error {
	switch err {
	case cli.ErrPlanned:
		return nil
	case cli.ErrNeedsApproval:
		return cli.Answered{Err: cli.ErrNeedsApproval}
	case cli.ErrDeclined:
		return cli.Answered{Err: bareError{cli.ErrDeclined}}
	}
	return err
}

func originDir(home, p string) string {
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		return filepath.Join(home, rest)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	return abs
}

// originQuestion is the approval's question: "" when nothing would change.
func originQuestion(r OriginReport) string {
	var names []string
	for _, row := range r.Checkouts {
		if row.State == "switch" {
			names = append(names, row.Name)
		}
	}
	if len(names) == 0 {
		return ""
	}
	where := map[string]string{"github": "GitHub (the old address kept as a remote)", "mirror": "their Forgejo copy of GitHub (the old address kept as the remote github or forgejo)"}[r.Target]
	return fmt.Sprintf("Point origin of %d checkout(s) on %s (%s) at %s?", len(names), r.Device, strings.Join(names, ", "), where)
}

func originExit(r OriginReport) error {
	for _, row := range r.Checkouts {
		if row.State == "failed" || (!r.DryRun && row.State == "refused") {
			return cli.RemoteExit{Code: 1}
		}
	}
	return nil
}

// --- one checkout ---------------------------------------------------------------

// originGit runs git in dir within a timeout, never asking for a password
// (no terminal: ssh and git refuse instead of waiting).
func originGit(dir string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), originTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	cmd.Stdin = nil
	got, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		msg := err.Error()
		if errors.As(err, &exit) && len(strings.TrimSpace(string(exit.Stderr))) > 0 {
			msg = originGitWhy(strings.TrimSpace(string(exit.Stderr)))
		}
		if ctx.Err() == context.DeadlineExceeded {
			msg = "no answer within " + originTimeout.String()
		}
		return strings.TrimSpace(string(got)), errors.New(msg)
	}
	return strings.TrimSpace(string(got)), nil
}

// originGitWhy is what git's stderr says went wrong: the forge's own line
// (Forgejo: ..., Gitea: ...), which says whether the repository is missing
// or the key may not read it, where there is one; else its last two lines
// (git's "Please make sure you have the correct access rights and the
// repository exists" says neither).
func originGitWhy(stderr string) string {
	for _, line := range strings.Split(stderr, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Forgejo: ") || strings.HasPrefix(line, "Gitea: ") {
			return line
		}
	}
	return lastLinesOf(stderr, 2)
}

// originNoAccess: why (originGit's error) says the key reached the forge
// but may not read the repository, rather than that it does not exist.
func originNoAccess(why string) bool {
	lower := strings.ToLower(why)
	for _, s := range []string{"cannot find repository", "does not exist", "repository not found"} {
		if strings.Contains(lower, s) {
			return false
		}
	}
	for _, s := range []string{"not authorized", "permission denied", "access denied", "unauthorized"} {
		if strings.Contains(lower, s) {
			return true
		}
	}
	return false
}

// originMirrorNoAccess is what a checkout says when its key may not read
// Forgejo's copy of GitHub: the command that lets the device read it.
func originMirrorNoAccess(mirror, why string) string {
	return fmt.Sprintf("this device may not read Forgejo's copy of GitHub, %s (%s): its key reads the working organization only; lmice forgejo access %s -y lets it read the copies (a read-only deploy key on each; run it where the Forgejo token is), then again", mirror, why, platform.DeviceName(""))
}

// originName is a repository's name in an address: its last part, without
// .git.
func originName(url string) string {
	url = strings.TrimSuffix(strings.TrimSuffix(url, "/"), ".git")
	if i := strings.LastIndexAny(url, `/:\`); i >= 0 {
		url = url[i+1:]
	}
	return url
}

// originParent is where the part before the name starts and ends in url
// (the owner or organization), -1 when there is none.
func originParent(url string) (int, int) {
	trimmed := strings.TrimSuffix(strings.TrimSuffix(url, "/"), ".git")
	i := strings.LastIndexAny(trimmed, `/:\`)
	if i <= 0 {
		return -1, -1
	}
	j := strings.LastIndexAny(trimmed[:i], `/:\@`)
	return j + 1, i
}

// originSwapParent is url with its owner or organization replaced.
func originSwapParent(url, parent string) (string, bool) {
	start, end := originParent(url)
	if start < 0 {
		return "", false
	}
	return url[:start] + parent + url[end:], true
}

func (s originSettings) isGitHub(url string) bool {
	lower := strings.ToLower(url)
	if strings.Contains(lower, "github.com/") || strings.Contains(lower, "github.com:") || strings.HasPrefix(url, s.SSH+":") {
		return true
	}
	name := originName(url)
	for _, o := range s.Owners {
		if strings.EqualFold(url, originGitHubURL(s.SSH, o, name)) {
			return true
		}
	}
	return false
}

// kind is what an origin address is.
func (s originSettings) kind(url string) string {
	if url == "" {
		return "none"
	}
	if s.isGitHub(url) {
		return "github"
	}
	start, end := originParent(url)
	if start >= 0 {
		switch parent := url[start:end]; {
		case strings.EqualFold(parent, s.Org):
			return "mirror"
		case strings.EqualFold(parent, s.Work):
			return "forgejo"
		}
	}
	return "other"
}

// originPlan reads one checkout and says what the target would do. It may
// fetch (the remotes' branches into their remote-tracking refs, GitHub's
// into originTemp, emptied again); it changes no remote and no setting.
func originPlan(dir, path, target string, s originSettings) OriginRow {
	row := OriginRow{Path: path, Name: filepath.Base(dir), State: "same"}
	if _, err := originGit(dir, "rev-parse", "--git-dir"); err != nil {
		row.Kind, row.State, row.Detail = "missing", "kept", "not a git checkout here"
		return row
	}
	row.Origin, _ = originGit(dir, "remote", "get-url", "origin")
	row.Kind = s.kind(row.Origin)
	if row.Origin != "" {
		row.Name = originName(row.Origin)
	}
	refuse := func(detail string) OriginRow {
		row.State, row.Detail, row.To = "refused", detail, ""
		return row
	}
	defer originDropTemp(dir)
	switch {
	case target == "":
		row.State, row.Detail = "kept", map[string]string{
			"github":  "on GitHub",
			"mirror":  "on the Forgejo copy of GitHub (while GitHub is down): lmice checkouts origin github turns it back",
			"forgejo": "on the Forgejo working organization: lmice checkouts origin github moves it to GitHub where the repository is there",
			"other":   "neither GitHub nor the Forgejo organizations lmice knows",
			"none":    "no origin",
		}[row.Kind]
		return row
	case row.Kind == "none" || row.Kind == "other":
		row.State, row.Detail = "kept", "its origin is neither GitHub nor a Forgejo organization lmice knows: left as it is"
		return row
	case target == "github" && row.Kind == "github", target == "mirror" && row.Kind == "mirror":
		row.Detail = "origin is there already"
		return row
	}
	if push, _ := originGit(dir, "config", "--get", "remote.origin.pushurl"); push != "" {
		return refuse("origin has a push address of its own (" + push + "): remove it (git remote set-url --delete --push origin " + push + "), then again")
	}

	switch {
	case target == "github" && row.Kind == "forgejo":
		if got, err := originGit(dir, "remote", "get-url", "forgejo"); err == nil && got != row.Origin {
			return refuse("a remote forgejo exists already (" + got + "): rename it (git remote rename forgejo NAME), then again")
		}
		if _, err := originGit(dir, "fetch", "-q", "origin"); err != nil {
			return refuse("fetching origin failed (" + err.Error() + "): nothing changed")
		}
		gh, err := originFindGitHub(dir, row.Name, s)
		if err != nil {
			row.State, row.Detail = "kept", err.Error()
			return row
		}
		// At risk: commits GitHub lacks on a Forgejo branch the checkout
		// follows. Other Forgejo-only branches stay in the remote forgejo,
		// and local commits stay local: both are named, neither refuses.
		followed := originFollowed(dir)
		var atRisk, others []string
		for _, b := range originLacking(dir, "refs/remotes/origin/") {
			if followed[strings.SplitN(b, " ", 2)[0]] {
				atRisk = append(atRisk, b)
			} else {
				others = append(others, b)
			}
		}
		if len(atRisk) > 0 {
			return refuse("Forgejo has commits GitHub lacks on what this checkout follows (" + strings.Join(atRisk, ", ") + "): send them first (lmice github push " + row.Name + " [--branch B] -y on the device whose gh is signed in; --branch for a branch GitHub does not have yet), or stop following such a branch (git branch --unset-upstream B), then again")
		}
		row.State, row.To = "switch", gh
		row.Detail = "the repository is on GitHub with every commit Forgejo has on the branches this checkout follows; the Forgejo address stays as the remote forgejo"
		if len(others) > 0 {
			row.Detail += "; Forgejo-only branches stay there, in the remote forgejo: " + strings.Join(others, ", ")
		}
		if n, _ := originGit(dir, "rev-list", "--count", "--branches", "--not", "--remotes", "--glob="+originTemp+"*"); n != "" && n != "0" {
			row.Detail += "; " + n + " local commit(s) on no remote stay local"
		}
	case target == "mirror" && row.Kind == "github":
		if got, err := originGit(dir, "remote", "get-url", "github"); err == nil && got != row.Origin && !s.isGitHub(got) {
			return refuse("a remote github exists already and is not on GitHub (" + got + "): rename it, then again")
		}
		mirror, ok := "", false
		if fj, err := originGit(dir, "remote", "get-url", "forgejo"); err == nil && s.kind(fj) == "forgejo" {
			mirror, ok = originSwapParent(fj, s.Org)
			if ok {
				mirror, ok = originSwapName(mirror, row.Name)
			}
		}
		if !ok && s.ForgejoSSH != "" {
			mirror, ok = s.ForgejoSSH+":"+s.Org+"/"+row.Name+".git", true
		}
		if !ok {
			return refuse("where Forgejo is cannot be told from here: the checkout has no remote forgejo, and this device no github.toml")
		}
		if _, err := originGit(dir, "ls-remote", "--heads", mirror); err != nil {
			if originNoAccess(err.Error()) {
				return refuse(originMirrorNoAccess(mirror, err.Error()) + ": nothing changed")
			}
			return refuse("the Forgejo copy " + mirror + " does not answer (" + err.Error() + "): nothing changed")
		}
		row.State, row.To = "switch", mirror
		row.Detail = "pushes and pulls go to the Forgejo copy; lmice checkouts origin github sends what was pushed there to GitHub when it is up again"
	case target == "mirror" && row.Kind == "forgejo":
		// The working repository: archived once the repository follows
		// GitHub, so its copy of GitHub is where pushes and pulls go now.
		if got, err := originGit(dir, "remote", "get-url", "forgejo"); err == nil && got != row.Origin {
			return refuse("a remote forgejo exists already (" + got + "): rename it (git remote rename forgejo NAME), then again")
		}
		mirror, ok := originSwapParent(row.Origin, s.Org)
		if ok {
			mirror, ok = originSwapName(mirror, row.Name)
		}
		if !ok {
			row.State, row.Detail = "kept", "its origin is on Forgejo already, and where Forgejo's copy of GitHub would be cannot be told from its address: left as it is"
			return row
		}
		if _, err := originGit(dir, "fetch", "-q", "--no-tags", mirror, "+refs/heads/*:"+originTemp+"*"); err != nil {
			row.State, row.Detail = "kept", "its origin is on Forgejo already, and Forgejo has no copy of GitHub's "+row.Name+" ("+mirror+": "+err.Error()+"), so the repository is not on GitHub: left as it is"
			if originNoAccess(err.Error()) {
				row.Detail = "left on the working organization: " + originMirrorNoAccess(mirror, err.Error())
			}
			return row
		}
		if _, err := originGit(dir, "fetch", "-q", "origin"); err != nil {
			return refuse("fetching origin failed (" + err.Error() + "): nothing changed")
		}
		followed := originFollowed(dir)
		var atRisk []string
		for _, b := range originLacking(dir, "refs/remotes/origin/") {
			if followed[strings.SplitN(b, " ", 2)[0]] {
				atRisk = append(atRisk, b)
			}
		}
		if len(atRisk) > 0 {
			return refuse("the working repository has commits Forgejo's copy of GitHub lacks on what this checkout follows (" + strings.Join(atRisk, ", ") + "): send them to GitHub first (lmice github push " + row.Name + " -y on the device whose gh is signed in), then again")
		}
		row.State, row.To = "switch", mirror
		row.Detail = "the Forgejo working repository no longer follows GitHub; pushes and pulls go to Forgejo's copy of GitHub, which does (nightly), and the old address stays as the remote forgejo; lmice checkouts origin github moves it to GitHub itself"
	case target == "github" && row.Kind == "mirror":
		gh, err := originGit(dir, "remote", "get-url", "github")
		if err != nil || gh == "" {
			if gh, err = originFindGitHub(dir, row.Name, s); err != nil {
				return refuse(err.Error())
			}
		}
		if _, err := originGit(dir, "fetch", "-q", "origin"); err != nil {
			return refuse("fetching the Forgejo copy failed (" + err.Error() + "): nothing changed")
		}
		if _, err := originGit(dir, "fetch", "-q", "--no-tags", gh, "+refs/heads/*:"+originTemp+"*"); err != nil {
			return refuse("GitHub does not answer yet (" + err.Error() + "): the checkout stays on the Forgejo copy; again when GitHub is up")
		}
		var push, split []string
		for _, b := range originLacking(dir, "refs/remotes/origin/") {
			name := strings.SplitN(b, " ", 2)[0]
			if _, err := originGit(dir, "rev-parse", "-q", "--verify", originTemp+name); err == nil {
				if _, err := originGit(dir, "merge-base", "--is-ancestor", originTemp+name, "refs/remotes/origin/"+name); err != nil {
					split = append(split, name)
					continue
				}
			}
			push = append(push, name)
		}
		if len(split) > 0 {
			return refuse("GitHub and the Forgejo copy both have commits the other lacks on " + strings.Join(split, ", ") + ": merge GitHub's branch into it (git fetch " + gh + " BRANCH, git merge FETCH_HEAD), push it to origin, then again; the checkout stays on the Forgejo copy")
		}
		row.State, row.To, row.Push = "switch", gh, push
		row.Detail = "back to GitHub"
		if len(push) > 0 {
			row.Detail += ", after sending the copy's " + strings.Join(push, ", ") + " to GitHub (fast-forward, through the push check)"
		}
	}
	return row
}

// originSwapName is url with its last part named name (GitHub's spelling).
func originSwapName(url, name string) (string, bool) {
	trimmed := strings.TrimSuffix(url, ".git")
	i := strings.LastIndexAny(trimmed, `/:\`)
	if i < 0 {
		return "", false
	}
	return trimmed[:i+1] + name + ".git", true
}

// originFindGitHub is the repository's GitHub address under the first
// owner that has it, fetched into originTemp; an error when none has it,
// saying why: no GitHub sign-in on this device, GitHub not answering, or
// not there for the sign-in it has.
func originFindGitHub(dir, name string, s originSettings) (string, error) {
	var tried []string
	last := ""
	for _, o := range s.Owners {
		url := originGitHubURL(s.SSH, o, name)
		_, err := originGit(dir, "fetch", "-q", "--no-tags", url, "+refs/heads/*:"+originTemp+"*")
		if err == nil {
			return url, nil
		}
		tried = append(tried, o+"/"+name)
		last = err.Error()
	}
	where := strings.Join(tried, ", ")
	device := platform.DeviceName("")
	who, err := originGitHubSignIn(s.SSH)
	switch {
	case err != nil && strings.Contains(err.Error(), "Permission denied"):
		return "", fmt.Errorf("this device has no GitHub sign-in (ssh -T %s: %s), so GitHub shows it no private repository (%s): add this device's SSH key to GitHub, or point it at Forgejo's copy of GitHub, which needs none: lmice checkouts origin mirror -d %s -y; Forgejo stays its origin", s.SSH, err.Error(), where, device)
	case err != nil:
		return "", fmt.Errorf("GitHub does not answer (ssh -T %s: %s): Forgejo stays its origin; again when it does, or Forgejo's copy of GitHub: lmice checkouts origin mirror -d %s -y", s.SSH, err.Error(), device)
	}
	return "", fmt.Errorf("not on GitHub for this device's sign-in (%s; %s; git: %s): Forgejo stays its origin", where, who, last)
}

// originGitHubSignIn is who this device is to GitHub over SSH (GitHub's
// greeting), or why it is no one: `ssh -T`, which only reads. Replaced by
// the tests, which reach no network.
var originGitHubSignIn = func(ssh string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", ssh)
	cmd.Stdin = nil
	got, _ := cmd.CombinedOutput()
	text := strings.TrimSpace(string(got))
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "successfully authenticated") {
			who, _, _ := strings.Cut(strings.TrimSpace(line), "!")
			return who, nil
		}
	}
	if ctx.Err() == context.DeadlineExceeded {
		return "", errors.New("no answer within 30s")
	}
	if text == "" {
		return "", errors.New("no answer")
	}
	return "", errors.New(lastLinesOf(text, 1))
}

// originLacking is each branch under prefix with commits none of GitHub's
// branches (in originTemp) has: "NAME (N commits)".
func originLacking(dir, prefix string) []string {
	refs, _ := originGit(dir, "for-each-ref", "--format=%(refname)", prefix)
	var lacking []string
	for _, ref := range strings.Fields(refs) {
		name := strings.TrimPrefix(ref, prefix)
		if name == "HEAD" {
			continue
		}
		n, err := originGit(dir, "rev-list", "--count", ref, "--not", "--glob="+originTemp+"*")
		if err == nil && n != "0" {
			lacking = append(lacking, fmt.Sprintf("%s (%s commits)", name, n))
		}
	}
	return lacking
}

// originFollowed is the origin branches the checkout follows: its local
// branches' upstreams on origin, and origin's default branch.
func originFollowed(dir string) map[string]bool {
	followed := map[string]bool{}
	ups, _ := originGit(dir, "for-each-ref", "--format=%(upstream)", "refs/heads/")
	for _, u := range strings.Fields(ups) {
		if name, ok := strings.CutPrefix(u, "refs/remotes/origin/"); ok {
			followed[name] = true
		}
	}
	if head, err := originGit(dir, "symbolic-ref", "-q", "refs/remotes/origin/HEAD"); err == nil {
		followed[strings.TrimPrefix(head, "refs/remotes/origin/")] = true
	}
	return followed
}

// originDropTemp empties originTemp.
func originDropTemp(dir string) {
	refs, _ := originGit(dir, "for-each-ref", "--format=%(refname)", originTemp)
	for _, ref := range strings.Fields(refs) {
		_, _ = originGit(dir, "update-ref", "-d", ref)
	}
}

// originCopyRefs copies origin's remote-tracking branches to remote's.
func originCopyRefs(dir, remote string) error {
	refs, _ := originGit(dir, "for-each-ref", "--format=%(refname) %(objectname)", "refs/remotes/origin/")
	for _, line := range strings.Split(refs, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || strings.HasSuffix(f[0], "/HEAD") {
			continue
		}
		if _, err := originGit(dir, "update-ref", "refs/remotes/"+remote+"/"+strings.TrimPrefix(f[0], "refs/remotes/origin/"), f[1]); err != nil {
			return err
		}
	}
	return nil
}

// originAct carries out a planned switch.
func originAct(dir string, row OriginRow, target string) OriginRow {
	fail := func(step string, err error) OriginRow {
		row.State, row.Detail = "failed", step+" failed ("+err.Error()+")"
		return row
	}
	keep := map[string]string{"forgejo": "forgejo", "github": "github"}[row.Kind]
	if keep != "" {
		// The address origin leaves keeps a remote of its own, its branches
		// as they were, before origin changes.
		if _, err := originGit(dir, "remote", "get-url", keep); err != nil {
			if _, err := originGit(dir, "remote", "add", keep, row.Origin); err != nil {
				return fail("git remote add "+keep, err)
			}
			if err := originCopyRefs(dir, keep); err != nil {
				return fail("copying origin's branches to "+keep, err)
			}
		}
	}
	for _, b := range row.Push {
		// Never forced: the pre-push hook reads every commit.
		if _, err := originGit(dir, "push", "-q", row.To, "refs/remotes/origin/"+b+":refs/heads/"+b); err != nil {
			row.State, row.Detail = "failed", "git push of the copy's "+b+" to GitHub failed ("+err.Error()+"): the checkout stays on the Forgejo copy; fix it, then again"
			return row
		}
	}
	if _, err := originGit(dir, "remote", "set-url", "origin", row.To); err != nil {
		return fail("git remote set-url origin", err)
	}
	prune := []string{"fetch", "-q", "origin"}
	if target == "github" {
		// Every branch pruned is on GitHub (checked) and, from Forgejo, in
		// the remote forgejo.
		prune = append(prune, "--prune")
	}
	if _, err := originGit(dir, prune...); err != nil {
		row.State, row.Detail = "switched", "origin is "+row.To+"; its first fetch failed ("+err.Error()+"): git fetch origin when it answers"
		return row
	}
	row.State = "switched"
	return row
}

// --- other devices -----------------------------------------------------------------

// originDevices runs the command on each device by its own lmice-go: the
// plan first, then, once approved, the switch.
func originDevices(opts cli.Options, out io.Writer, home, target string, s originSettings) (err error) {
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	var chosen []Machine
	if opts.Fleet {
		for _, m := range machines {
			if m.Kind != "server" {
				chosen = append(chosen, m)
			}
		}
	}
	for _, d := range opts.Devices {
		m, err := findMachine(machines, d)
		if err != nil {
			return err
		}
		chosen = append(chosen, m)
	}
	words := []string{"checkouts", "origin"}
	if target != "" {
		words = append(words, target)
	}
	for _, o := range s.Owners {
		words = append(words, "--owner", o)
	}
	words = append(words, "--work", s.Work, "--org", s.Org, "--format", "json")
	fleet := OriginFleet{SchemaVersion: originSchema, Target: target, Devices: []OriginReport{}}
	run := func(m Machine, extra string) OriginReport {
		r := OriginReport{SchemaVersion: originSchema, Device: m.ID, Target: target, DryRun: extra != "--yes", Checkouts: []OriginRow{}}
		switch {
		case m.Refused != "":
			r.Detail = m.Refused
			return r
		case m.Windows && m.ID != this:
			r.Detail = "a Windows PC: run lmice checkouts origin on the PC itself"
			return r
		case extra == "--yes" && m.leftAlone() != "":
			r.Detail = m.leftAlone()
			return r
		}
		argv := append(append([]string{}, words...), extra)
		got := lmiceGoOn(m, this, argv, 10*time.Minute)
		if jerr := json.Unmarshal([]byte(got.Stdout), &r); jerr != nil || r.Device == "" {
			r.Device, r.Checkouts = m.ID, []OriginRow{}
			r.Detail = lmiceGoFailed(m, got).Error()
		}
		return r
	}
	for _, m := range chosen {
		r := run(m, "--dry-run")
		if target == "" {
			originMarkOld(&r, s)
		}
		fleet.Devices = append(fleet.Devices, r)
	}
	var parts []string
	for _, r := range fleet.Devices {
		if q := originQuestion(r); q != "" {
			parts = append(parts, strings.TrimSuffix(q, "?"))
		}
	}
	if target == "" || len(parts) == 0 || opts.DryRun {
		originWriteFleet(opts, out, fleet)
		return nil
	}
	question := strings.Join(parts, "; ") + "?"
	if err := cli.Approve(opts, question); err != nil {
		originWriteFleet(opts, out, fleet)
		return originAnswered(err)
	}
	failed := false
	for i, r := range fleet.Devices {
		if originQuestion(r) == "" {
			continue
		}
		m, _ := findMachine(machines, r.Device)
		done := run(m, "--yes")
		fleet.Devices[i] = done
		var ferr error
		if e := originExit(done); e != nil || done.Detail != "" {
			ferr, failed = errors.New("not every checkout switched"), true
		}
		changes.Record("checkouts.origin."+target, changes.Command(os.Args[1:]), originQuestion(r), r.Device, ferr)
	}
	originWriteFleet(opts, out, fleet)
	if failed {
		return cli.RemoteExit{Code: 1}
	}
	return nil
}

// --- output ----------------------------------------------------------------------

func originWrite(opts cli.Options, out io.Writer, r OriginReport) {
	if opts.JSON {
		_ = cli.WriteJSON(out, r)
		return
	}
	fmt.Fprint(out, textOrigin(r))
}

func originWriteFleet(opts cli.Options, out io.Writer, f OriginFleet) {
	if opts.JSON {
		_ = cli.WriteJSON(out, f)
		return
	}
	for _, r := range f.Devices {
		fmt.Fprint(out, textOrigin(r))
	}
}

func textOrigin(r OriginReport) string {
	head := r.Device + ": where the checkouts point"
	if r.Target != "" {
		head = fmt.Sprintf("%s: origin %s", r.Device, r.Target)
		if r.DryRun {
			head += " (plan: nothing changed)"
		}
	}
	lines := []string{head}
	if r.Detail != "" {
		lines = append(lines, "  "+r.Detail)
	}
	for _, c := range r.Checkouts {
		line := fmt.Sprintf("  %-9s %-8s %s", c.State, c.Kind, c.Path)
		if c.To != "" {
			line += " -> " + c.To
		}
		if c.Detail != "" {
			line += ": " + c.Detail
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n") + "\n"
}
