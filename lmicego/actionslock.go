package main

// lmice guard actions: GitHub Actions locked to a commit, as a procedure
// lmice holds: a standard procedure, so the next project that
// needs GitHub Actions gets the same treatment without working it out again
// (the advice passed on: `gh extension install github/gh-actions-lock`, then
// `gh actions-lock`).
//
// A workflow's `uses: owner/repo@v4` runs whatever commit the tag points
// at when the job starts; a tag moved by whoever holds that repository runs
// their code with the workflow's secrets. An action is locked here when:
//   - its ref is a full 40-hex commit, or
//   - the repository's .github/workflows/actions.lock (GitHub's lockfile,
//     written by gh actions-lock, checked again by the runner at job start)
//     lists exactly that `uses:` for that workflow: coverage, as
//     `gh actions-lock --verify-local` reads it, not provenance;
//   - a local ./ or $/ action, or a docker:// image with an @sha256 digest.
// A reusable workflow from another repository (owner/repo/.github/
// workflows/X.yml@ref) is not covered by the lockfile (GitHub's docs): only
// its full commit pins it. An expression (${{ }}) cannot be checked and is
// not locked. Composite actions under .github/actions are not followed by
// the tool either, so their remote actions need a full commit or a lockfile
// entry. Sources: GitHub's documentation of actions.lock and gh-actions-lock.
//
// Three ways in: `lmice guard actions [-d D|--fleet] [-o json]` reads every
// repository under ~/Documents on a device (guard scan's reach, the working
// tree), exit 4 when one is not locked; Attention reads the same on every
// device (guard's module); `lmice guard actions --push REMOTE URL`, with
// git's pre-push lines on stdin, is what lmice's pre-push hook asks for
// every push: a push that adds or changes a workflow (or a composite
// action) whose actions are not all locked is refused, naming each line
// and the fix; LMICE_GUARD=allow passes it once, on purpose, as guard's
// other refusals. Nothing here reaches GitHub or the network.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	actionsSchema  = "linuxmice.guard.actions.v1"
	actionsTimeout = 2 * time.Minute
	// actionsFix is the procedure, said where it is needed.
	actionsFix = "in the repository: gh extension install github/gh-actions-lock (once), gh actions-lock, then commit .github/workflows/ with its actions.lock; a reusable workflow from another repository is not in the lockfile: pin it to its full commit by hand (owner/repo/.github/workflows/X.yml@<40-hex commit> # vX)"
)

// actionsScanRoot and actionsScanDepth are guard scan's reach
// (crates/lmice guard.rs SCAN_ROOT, SCAN_DEPTH).
const (
	actionsScanRoot  = "Documents"
	actionsScanDepth = 6
)

var (
	actionsUsesLine = regexp.MustCompile(`^\s*(?:-\s+)?uses:\s*(.*)$`)
	actionsFullSHA  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	actionsDigest   = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
)

// ActionUse is one `uses:` that is not locked.
type ActionUse struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Uses string `json:"uses"`
	// Why: "a tag or branch", "a reusable workflow", "an expression",
	// "a container image without a digest", "no ref".
	Why string `json:"why"`
}

// ActionsRepo is one repository with workflows.
type ActionsRepo struct {
	Path      string      `json:"path"`
	Workflows int         `json:"workflows"`
	Uses      int         `json:"uses"`
	Lockfile  bool        `json:"lockfile"`
	Unlocked  []ActionUse `json:"unlocked"`
}

// ActionsProbe is one device's answer (`lmice-go guard actions --here`).
type ActionsProbe struct {
	Error        string        `json:"error,omitempty"`
	Repositories []ActionsRepo `json:"repositories"`
}

// ActionsDevice is one device in the report.
type ActionsDevice struct {
	Device       string        `json:"device"`
	State        string        `json:"state"` // locked, unlocked, none, unread
	Detail       string        `json:"detail"`
	Repositories []ActionsRepo `json:"repositories"`
}

// ActionsFinding is Attention's item, egress's shape.
type ActionsFinding struct {
	Device   string `json:"device"`
	Rule     string `json:"rule"`
	Key      string `json:"key"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix"`
}

// ActionsReport is `lmice guard actions`.
type ActionsReport struct {
	Schema   string           `json:"schema_version"`
	Devices  []ActionsDevice  `json:"devices"`
	Findings []ActionsFinding `json:"findings"`
}

// ActionsPush is `lmice guard actions --push`'s answer.
type ActionsPush struct {
	Schema     string      `json:"schema_version"`
	Repository string      `json:"repository"`
	Touched    bool        `json:"touched"`
	Refused    bool        `json:"refused"`
	Unlocked   []ActionUse `json:"unlocked"`
	Lines      []string    `json:"lines"`
	Fix        string      `json:"fix,omitempty"`
}

// --- reading workflows -----------------------------------------------------------

// actionsTree is what a check reads: a working tree, or one commit.
type actionsTree interface {
	files() ([]string, error)
	read(path string) ([]byte, error)
}

// isActionsFile says whether a repository path holds `uses:` lines lmice
// judges: a workflow, or a composite action under .github/actions.
func isActionsFile(path string) bool {
	path = filepath.ToSlash(path)
	ext := strings.HasSuffix(path, ".yml") || strings.HasSuffix(path, ".yaml")
	switch {
	case !ext:
		return false
	case strings.HasPrefix(path, ".github/workflows/"):
		return !strings.Contains(strings.TrimPrefix(path, ".github/workflows/"), "/")
	case strings.HasPrefix(path, ".github/actions/"):
		base := filepath.Base(path)
		return base == "action.yml" || base == "action.yaml"
	}
	return false
}

const actionsLockPath = ".github/workflows/actions.lock"

type workTree string

func (w workTree) files() ([]string, error) {
	var out []string
	root := string(w)
	for _, dir := range []string{".github/workflows", ".github/actions"} {
		base := filepath.Join(root, dir)
		if _, err := os.Stat(base); err != nil {
			continue
		}
		err := filepath.WalkDir(base, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			if rel = filepath.ToSlash(rel); isActionsFile(rel) {
				out = append(out, rel)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	return out, nil
}

func (w workTree) read(path string) ([]byte, error) {
	return os.ReadFile(filepath.Join(string(w), filepath.FromSlash(path)))
}

// commitTree is a repository at one commit, read through git.
type commitTree struct{ repo, commit string }

func (c commitTree) files() ([]string, error) {
	raw, err := actionsGit(c.repo, "ls-tree", "-r", "--name-only", c.commit, "--", ".github")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		if line = strings.TrimSpace(line); isActionsFile(line) {
			out = append(out, line)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (c commitTree) read(path string) ([]byte, error) {
	raw, err := actionsGit(c.repo, "show", c.commit+":"+path)
	return []byte(raw), err
}

// actionsGit runs git in a repository and returns its output (a variable: the
// tests use real git in temporary repositories, never the person's).
var actionsGit = actionsGitRun

func actionsGitRun(repo string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %v %s", strings.Join(args, " "), err, strings.TrimSpace(errOut.String()))
	}
	return out.String(), nil
}

// actionsLock reads actions.lock's workflows section: for each workflow
// file, the `uses:` it lists. A missing or unreadable file is no lockfile.
func actionsLock(raw []byte) map[string]map[string]bool {
	locked := map[string]map[string]bool{}
	in, current := false, ""
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(stripComment(line))
		switch {
		case trimmed == "":
			continue
		case trimmed == "workflows:":
			in = true
			continue
		case !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && !strings.HasPrefix(trimmed, "-") && strings.HasSuffix(trimmed, ":") && !strings.Contains(trimmed, ".github/"):
			// Another top-level key (dependencies:, version: ...).
			in = false
			continue
		case !in:
			continue
		case strings.HasPrefix(trimmed, "- "):
			if current != "" {
				locked[current][unquote(strings.TrimSpace(trimmed[2:]))] = true
			}
		case strings.HasSuffix(trimmed, ":"):
			current = unquote(strings.TrimSuffix(trimmed, ":"))
			if locked[current] == nil {
				locked[current] = map[string]bool{}
			}
		}
	}
	return locked
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '\'' && s[len(s)-1] == '\'' || s[0] == '"' && s[len(s)-1] == '"') {
		return s[1 : len(s)-1]
	}
	return s
}

// usesValue is a `uses:` line's value without its quotes and comment.
func usesValue(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw != "" && (raw[0] == '\'' || raw[0] == '"') {
		if end := strings.IndexByte(raw[1:], raw[0]); end >= 0 {
			return raw[1 : end+1]
		}
	}
	if i := strings.Index(raw, " #"); i >= 0 {
		raw = raw[:i]
	}
	return strings.TrimSpace(raw)
}

// judgeUse says why a `uses:` is not locked, "" when it is.
func judgeUse(uses string, listed bool) string {
	switch {
	case uses == "":
		return ""
	case strings.HasPrefix(uses, "./"), strings.HasPrefix(uses, "$/"):
		return ""
	case strings.Contains(uses, "${{"):
		return "an expression (cannot be checked)"
	case strings.HasPrefix(uses, "docker://"):
		if actionsDigest.MatchString(uses) {
			return ""
		}
		return "a container image without an @sha256 digest"
	}
	at := strings.LastIndex(uses, "@")
	if at < 0 {
		return "no ref"
	}
	if actionsFullSHA.MatchString(uses[at+1:]) {
		return ""
	}
	if strings.Contains(uses[:at], "/.github/workflows/") {
		return "a reusable workflow at a tag or branch (the lockfile does not cover it)"
	}
	if listed {
		return ""
	}
	return "a tag or branch, not in actions.lock"
}

// judgeTree reads every workflow and composite action of one tree.
func judgeTree(t actionsTree) (ActionsRepo, error) {
	var r ActionsRepo
	files, err := t.files()
	if err != nil {
		return r, err
	}
	lock := map[string]map[string]bool{}
	if raw, err := t.read(actionsLockPath); err == nil {
		r.Lockfile = true
		lock = actionsLock(raw)
	}
	anywhere := map[string]bool{}
	for _, uses := range lock {
		for u := range uses {
			anywhere[u] = true
		}
	}
	for _, f := range files {
		raw, err := t.read(f)
		if err != nil {
			return r, err
		}
		if strings.HasPrefix(f, ".github/workflows/") {
			r.Workflows++
		}
		scanner := bufio.NewScanner(bytes.NewReader(raw))
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for n := 1; scanner.Scan(); n++ {
			m := actionsUsesLine.FindStringSubmatch(scanner.Text())
			if m == nil {
				continue
			}
			uses := usesValue(m[1])
			if uses == "" {
				continue
			}
			r.Uses++
			listed := lock[f][uses]
			if strings.HasPrefix(f, ".github/actions/") {
				listed = anywhere[uses]
			}
			if why := judgeUse(uses, listed); why != "" {
				r.Unlocked = append(r.Unlocked, ActionUse{File: f, Line: n, Uses: uses, Why: why})
			}
		}
	}
	return r, nil
}

// --- a device's repositories -----------------------------------------------------

// actionsRepositories are the repositories under ~/Documents, as guard scan
// finds them: a folder with .git is one (and not descended), folders whose
// name starts with a dot are skipped.
func actionsRepositories(root string, depth int, out *[]string) {
	if _, err := os.Stat(filepath.Join(root, ".git")); err == nil {
		*out = append(*out, root)
		return
	}
	if depth == 0 {
		return
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			actionsRepositories(filepath.Join(root, e.Name()), depth-1, out)
		}
	}
}

// actionsHere reads this device's repositories (a variable: a test points it
// at its own folder).
var actionsHere = func() ActionsProbe {
	home, err := os.UserHomeDir()
	if err != nil {
		return ActionsProbe{Error: err.Error()}
	}
	var repos []string
	actionsRepositories(filepath.Join(home, actionsScanRoot), actionsScanDepth, &repos)
	p := ActionsProbe{Repositories: []ActionsRepo{}}
	for _, repo := range repos {
		r, err := judgeTree(workTree(repo))
		if err != nil || r.Workflows == 0 && len(r.Unlocked) == 0 {
			continue
		}
		r.Path = strings.Replace(repo, home, "~", 1)
		p.Repositories = append(p.Repositories, r)
	}
	return p
}

// readActions is one machine's answer: here in this process, else its own
// lmice-go over SSH.
func readActions(m Machine, this string) (ActionsProbe, string) {
	switch {
	case m.ID == this:
		return actionsHere(), ""
	case m.Kind == "server":
		return ActionsProbe{}, "a server: its code arrives by deploys; lmice guard actions reads the devices where repositories are worked on"
	case m.Windows:
		return ActionsProbe{}, "a Windows PC: lmice guard actions reads Linux and macOS"
	case m.leftAlone() != "":
		return ActionsProbe{}, m.leftAlone()
	case m.Refused != "":
		return ActionsProbe{}, m.Refused
	}
	// Marked as passed on (reachedVar): a device answers for itself or not
	// at all; an older Mac's lmice-go would otherwise pass it on to the
	// fleet's controller and report that machine's repositories as its own.
	script := `g="$HOME/.local/bin/lmice-go"
[ -x "$g" ] || g=$(command -v lmice-go 2>/dev/null) || { echo '{"error":"no lmice-go here: lmice tools roll lmice"}'; exit 0; }
` + reachedVar + `=1 "$g" guard actions --here -o json`
	r := runOn(m, this, []string{"sh", "-s"}, shellBlock(script), actionsTimeout)
	if r.TimedOut {
		return ActionsProbe{}, fmt.Sprintf("no answer within %s", actionsTimeout)
	}
	var p ActionsProbe
	if err := json.Unmarshal([]byte(r.Stdout), &p); err != nil {
		if strings.Contains(r.Stderr, "unknown command") || strings.Contains(r.Stderr, "guard") {
			return ActionsProbe{}, "its lmice-go is older than lmice guard actions: lmice tools roll lmice"
		}
		detail := firstLine(r.Stderr)
		if detail == "" && r.Err != nil {
			detail = r.Err.Error()
		}
		if detail == "" {
			// An older lmice-go that says nothing: most likely the cause.
			detail = "nothing readable came back (its lmice-go may be older than lmice guard actions: lmice tools roll lmice)"
		}
		return ActionsProbe{}, "no answer: " + detail
	}
	if p.Error != "" {
		return ActionsProbe{}, p.Error
	}
	return p, ""
}

func judgeActionsDevice(device string, p ActionsProbe, problem string) ActionsDevice {
	d := ActionsDevice{Device: device, Repositories: p.Repositories}
	if d.Repositories == nil {
		d.Repositories = []ActionsRepo{}
	}
	unlocked := 0
	for _, r := range d.Repositories {
		if len(r.Unlocked) > 0 {
			unlocked++
		}
	}
	switch {
	case problem != "":
		d.State, d.Detail = "unread", problem
	case len(d.Repositories) == 0:
		d.State, d.Detail = "none", "no repository here has GitHub Actions workflows"
	case unlocked == 0:
		d.State, d.Detail = "locked", fmt.Sprintf("%d repositories with workflows, every action locked to a commit", len(d.Repositories))
	default:
		d.State, d.Detail = "unlocked", fmt.Sprintf("%d of %d repositories with workflows run actions not locked to a commit", unlocked, len(d.Repositories))
	}
	return d
}

// actionsFindings: one Attention item per device, naming its repositories
// (one per repository would flood Attention).
func actionsFindings(d ActionsDevice) []ActionsFinding {
	var paths, counts []string
	baseCount := map[string]int{}
	total := 0
	for _, r := range d.Repositories {
		if len(r.Unlocked) == 0 {
			continue
		}
		paths = append(paths, r.Path)
		baseCount[filepath.Base(r.Path)]++
		total += len(r.Unlocked)
		counts = append(counts, fmt.Sprintf("%s %d", r.Path, len(r.Unlocked)))
	}
	if len(paths) == 0 {
		return nil
	}
	names := make([]string, len(paths))
	for i, p := range paths {
		base := filepath.Base(p)
		if baseCount[base] > 1 {
			if parent := filepath.Base(filepath.Dir(p)); parent != "" && parent != "." && parent != string(filepath.Separator) {
				base = parent + "/" + base
			}
		}
		names[i] = base
	}
	named := strings.Join(names, ", ")
	if len(names) > 3 {
		named = fmt.Sprintf("%s and %d more", strings.Join(names[:3], ", "), len(names)-3)
	}
	return []ActionsFinding{{
		Device:   d.Device,
		Rule:     "actions-unlocked",
		Key:      "repositories",
		Severity: "warn",
		Title:    fmt.Sprintf("%s: %d repositories run GitHub Actions not locked to a commit (%s)", d.Device, len(names), named),
		Detail:   fmt.Sprintf("%d step(s) at a tag or branch: %s. A tag runs whatever its owner points it at next, with the workflow's secrets.", total, strings.Join(counts, ", ")),
		Fix:      actionsFix + "; lmice guard actions -d " + d.Device + " lists every line",
	}}
}

// runGuardActions is `lmice guard actions`.
func runGuardActions(opts cli.Options, out io.Writer) error {
	words := opts.Rest[1:]
	usage := "lmice guard actions [-d D|--fleet] [-o json]; lmice guard actions --push REMOTE URL (git's pre-push lines on stdin)"
	switch {
	case len(words) == 1 && (words[0] == "--help" || words[0] == "-h"):
		fmt.Fprintf(out, "lmice guard actions: GitHub Actions locked to a commit. Every repository under ~/Documents on a device (or -d D, --fleet), each workflow's and composite action's `uses:` at a full commit or listed in GitHub's .github/workflows/actions.lock (written by gh actions-lock); a reusable workflow from another repository only at a full commit. Exit 4 when one is not locked. lmice's pre-push hook asks `--push REMOTE URL` (git's lines on stdin) and refuses a push that adds or changes a workflow that is not, naming each line and the fix; LMICE_GUARD=allow passes it once, recorded. Reads files only, offline.\n\nUsage: %s\n\nExamples:\n  lmice guard actions\n  lmice guard actions --fleet\n  lmice guard actions -d server1 -o json\n\nFix: %s\n", usage, actionsFix)
		return nil
	case len(words) == 1 && words[0] == "--here":
		return cli.WriteJSON(out, actionsHere())
	case len(words) == 3 && words[0] == "--push":
		return guardActionsPushCmd(opts, words[1], words[2], out)
	case len(words) > 0:
		return cli.UsageError(fmt.Sprintf("lmice guard actions: unexpected %q (usage: %s)", strings.Join(words, " "), usage))
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	targets, err := machinesFor(this, machines, opts)
	if err != nil {
		return err
	}
	report := ActionsReport{Schema: actionsSchema, Devices: make([]ActionsDevice, len(targets)), Findings: []ActionsFinding{}}
	var wg sync.WaitGroup
	for i, m := range targets {
		wg.Add(1)
		go func(i int, m Machine) {
			defer wg.Done()
			p, problem := readActions(m, this)
			report.Devices[i] = judgeActionsDevice(m.ID, p, problem)
		}(i, m)
	}
	wg.Wait()
	for _, d := range report.Devices {
		report.Findings = append(report.Findings, actionsFindings(d)...)
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, report); err != nil {
			return err
		}
	} else {
		printActions(out, report)
	}
	if len(report.Findings) > 0 {
		return cli.ErrFound
	}
	return nil
}

func printActions(out io.Writer, report ActionsReport) {
	fmt.Fprintln(out, "GitHub Actions locked to a commit (a full commit in the workflow, or GitHub's actions.lock):")
	for _, d := range report.Devices {
		fmt.Fprintf(out, "%-14s %s\n", d.Device, d.Detail)
		for _, r := range d.Repositories {
			lock := ""
			if r.Lockfile {
				lock = ", actions.lock"
			}
			if len(r.Unlocked) == 0 {
				fmt.Fprintf(out, "   ok  %s (%d workflow(s), %d uses%s)\n", r.Path, r.Workflows, r.Uses, lock)
				continue
			}
			fmt.Fprintf(out, " ! %s (%d workflow(s), %d uses%s): %d not locked\n", r.Path, r.Workflows, r.Uses, lock, len(r.Unlocked))
			for _, u := range r.Unlocked {
				fmt.Fprintf(out, "       %s:%d uses %s: %s\n", u.File, u.Line, u.Uses, u.Why)
			}
		}
	}
	if len(report.Findings) > 0 {
		fmt.Fprintln(out, "Fix: "+actionsFix)
	}
}

// --- the push --------------------------------------------------------------------

// guardActionsPush reads a push (git's pre-push lines) in one repository:
// when it adds or changes a workflow or composite action, every action at
// each pushed commit must be locked.
func guardActionsPush(repo string, input []byte) (ActionsPush, error) {
	p := ActionsPush{Schema: actionsSchema, Repository: repo, Unlocked: []ActionUse{}, Lines: []string{}}
	zero := func(sha string) bool { return strings.Trim(sha, "0") == "" }
	seen := map[string]bool{}
	for _, line := range strings.Split(string(input), "\n") {
		words := strings.Fields(line)
		if len(words) != 4 || zero(words[1]) {
			continue // a deletion carries nothing
		}
		local, remoteSHA := words[1], words[3]
		var changed string
		var err error
		if !zero(remoteSHA) {
			changed, err = actionsGit(repo, "diff", "--name-only", remoteSHA, local)
		}
		if zero(remoteSHA) || err != nil {
			// A new branch, or the remote's commit is not here: what is on
			// no remote yet.
			changed, err = actionsGit(repo, "log", "--name-only", "--format=", local, "--not", "--remotes")
			if err != nil {
				return p, err
			}
		}
		touched := false
		for _, f := range strings.Split(changed, "\n") {
			if f = strings.TrimSpace(f); isActionsFile(f) || f == actionsLockPath {
				touched = true
			}
		}
		if !touched || seen[local] {
			continue
		}
		seen[local] = true
		p.Touched = true
		r, err := judgeTree(commitTree{repo, local})
		if err != nil {
			return p, err
		}
		for _, u := range r.Unlocked {
			p.Unlocked = append(p.Unlocked, u)
			p.Lines = append(p.Lines, fmt.Sprintf("%s:%d uses %s: %s", u.File, u.Line, u.Uses, u.Why))
		}
	}
	if len(p.Unlocked) > 0 {
		p.Refused = true
		p.Fix = actionsFix
	}
	return p, nil
}

// actionsStdin is the hook's input (a variable for tests).
var actionsStdin io.Reader = os.Stdin

// guardActionsPushCmd: `lmice guard actions --push REMOTE URL`, asked by
// lmice's pre-push hook with git's lines on stdin; it answers (JSON with -o
// json) and leaves recording and LMICE_GUARD to the hook, which also reads
// guard's other rules. Without -o json, a refusal is exit 1.
func guardActionsPushCmd(opts cli.Options, remote, url string, out io.Writer) error {
	repo, err := actionsGit(".", "rev-parse", "--show-toplevel")
	if err != nil {
		return err
	}
	input, err := io.ReadAll(actionsStdin)
	if err != nil {
		return err
	}
	p, err := guardActionsPush(strings.TrimSpace(repo), input)
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, p)
	}
	if !p.Refused {
		return nil
	}
	for _, l := range p.Lines {
		fmt.Fprintln(out, "  "+l)
	}
	fmt.Fprintln(out, "  Fix: "+p.Fix)
	return errors.New("lmice guard: a workflow's actions are not locked to a commit (above)")
}
