package main

// lmice roll [NAME...]: the release procedure as one command, run on the
// release host in its checkout, in this order:
//
//  1. every remote the repository's ship.toml names is fetched (one the
//     checkout does not have is said and left out); a commit on its branch
//     there that HEAD lacks refuses (merge it first; never forced);
//  2. a clean tree;
//  3. the repository's own checks (ship.toml's [[check]]) for this exact
//     commit, skipped only when this commit passed them before (a record
//     keyed by the commit, checks-passed/COMMIT.repo in lmice's state
//     folder), never by a build tool's cache;
//  4. the push check for each remote (lmice guard check over the commits
//     that would leave): personal data and the words a repository may not
//     carry outside;
//  5. git push to each remote ship.toml names, then lmice github push;
//  6. lmice tools roll NAME: publish once, install everywhere; the publish
//     skips its own check for a commit step 3 passed.
//
// Each refusal stops before anything leaves and names its fix. The
// repository stays generic: what it must pass lives in its ship.toml.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
)

const (
	shipSchema = "linuxmice.roll.v1"
	// shipFile is the repository's own file naming its checks and remotes.
	shipFile = "ship.toml"
)

const rollOptions = "Options: NAME... (the tools to roll after the checks and pushes, lmice when none; all from one repository), -y, -n (fetches and reads, runs no check, pushes and installs nothing), -o json\n" +
	"ship.toml at the repository's top:\n  branch = \"main\"                 # the branch that ships\n  fetch = [\"origin\", \"forgejo\"]   # remotes fetched first; one ahead of HEAD refuses, one the checkout lacks is left out\n  push = [\"origin\"]               # git push REMOTE BRANCH, in order, never forced\n  github = false                  # true: then lmice github push NAME, for a repository whose origin is Forgejo (NAME: origin's repository)\n  [[check]]\n  name = \"go tests\"\n  run = \"tools/go-test.sh lmicego\"  # sh, in the checkout, at low priority\n"

// ShipStep is one step of a roll and how it went: ok, skipped, planned,
// refused (a precondition: nothing changed) or failed.
type ShipStep struct {
	Step   string `json:"step"`
	State  string `json:"state"`
	Detail string `json:"detail"`
	// Seconds the step took, where it ran.
	Seconds float64 `json:"seconds,omitempty"`
}

// ShipReport is lmice roll, planned or done.
type ShipReport struct {
	Schema string     `json:"schema_version"`
	Tools  []string   `json:"tools"`
	Repo   string     `json:"repo"`
	Branch string     `json:"branch"`
	Commit string     `json:"commit"`
	Steps  []ShipStep `json:"steps"`
	// Rolls: each tool's lmice tools roll, with every device's line.
	Rolls []RollReport `json:"rolls"`
	// Status: planned, ok, refused (nothing left this machine), failed.
	Status string `json:"status"`
	// Missed: the devices a roll meant to update that do not run the new
	// version ("TOOL: NAME (why)"); exit 4 when there is one.
	Missed []string `json:"missed"`
}

type shipCheck struct{ name, run string }

// shipSettings is a repository's ship.toml.
type shipSettings struct {
	branch string
	fetch  []string
	push   []string
	github bool
	checks []shipCheck
}

// readShipSettings reads repo's ship.toml.
func readShipSettings(repo string) (shipSettings, error) {
	raw, err := os.ReadFile(filepath.Join(repo, shipFile))
	if err != nil {
		return shipSettings{}, fmt.Errorf("%s has no %s: it names the branch that ships, the remotes and the checks a commit passes before it leaves (lmice help roll)", repo, shipFile)
	}
	doc, err := toml.Parse(string(raw))
	if err != nil {
		return shipSettings{}, fmt.Errorf("%s: %v", filepath.Join(repo, shipFile), err)
	}
	s := shipSettings{branch: "main", push: []string{"origin"}}
	if b, ok := doc["branch"].(string); ok && b != "" {
		s.branch = b
	}
	if l, ok := doc["fetch"].([]any); ok {
		s.fetch = anyStrings(l)
	}
	if l, ok := doc["push"].([]any); ok {
		s.push = anyStrings(l)
	}
	s.github, _ = doc["github"].(bool)
	if list, ok := doc["check"].([]any); ok {
		for _, item := range list {
			t, _ := item.(map[string]any)
			name, _ := t["name"].(string)
			run, _ := t["run"].(string)
			if name == "" || run == "" {
				return shipSettings{}, fmt.Errorf("%s: every [[check]] has a name and a run", filepath.Join(repo, shipFile))
			}
			s.checks = append(s.checks, shipCheck{name, run})
		}
	}
	for _, n := range append(append([]string{s.branch}, s.fetch...), s.push...) {
		if !ghpBranchName(n) {
			return shipSettings{}, fmt.Errorf("%s: %q is not a plain remote or branch name", filepath.Join(repo, shipFile), n)
		}
	}
	if len(s.checks) == 0 {
		return shipSettings{}, fmt.Errorf("%s names no [[check]]: a commit leaves only after the repository's own checks", filepath.Join(repo, shipFile))
	}
	return s, nil
}

// checksPassedDir holds a record per commit whose checks passed:
// COMMIT.repo after lmice roll ran ship.toml's checks, COMMIT.TOOL after a
// publish ran that tool's recipe check.
func checksPassedDir() string {
	if state := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(state) {
		return filepath.Join(state, "linuxmice", "checks-passed")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "linuxmice", "checks-passed")
}

// treeChecksPassed is when tools/checks.sh passed every one of names on
// the tree (TREE.tree in checksPassedDir: the staged tree, with nothing
// unstaged or untracked beside it), "" when it did not. The same tree is the
// same code, so a commit of it need not run them again; a record that lacks
// a check ship.toml names now counts for nothing.
func treeChecksPassed(tree string, names []string) string {
	path := filepath.Join(checksPassedDir(), tree+".tree")
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	ran := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		ran[strings.TrimSpace(line)] = true
	}
	for _, n := range names {
		if !ran[n] {
			return ""
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return info.ModTime().Format("2006-01-02 15:04")
}

// checksPassedShell is the same folder for a publish's shell.
const checksPassedShell = `case "${XDG_STATE_HOME:-}" in /*) passed="$XDG_STATE_HOME/linuxmice/checks-passed" ;; *) passed="$HOME/.local/state/linuxmice/checks-passed" ;; esac`

// Replaced by the tests: they reach no device, registry or GitHub.
var (
	// shipLmice runs this lmice with args: its output, and its exit code.
	shipLmice = func(args ...string) (string, int) {
		exe, err := os.Executable()
		if err != nil {
			return err.Error(), 1
		}
		cmd := exec.Command(exe, args...)
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		switch {
		case errors.As(err, &exit):
			return string(out), exit.ExitCode()
		case err != nil:
			return string(out) + err.Error(), 1
		}
		return string(out), 0
	}
	shipRoll = rollTool
	// shipProgress is where each step and each check's output is shown as
	// it runs.
	shipProgress io.Writer = os.Stderr
)

// shipGit runs git in repo: its trimmed output.
func shipGit(repo string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return strings.TrimSpace(out.String()), errors.New(lastLinesOf(msg, 3))
	}
	return strings.TrimSpace(out.String()), nil
}

// shipRunCheck runs one check in repo at low priority, its output shown
// as it comes; the last lines are kept for the report.
func shipRunCheck(repo, script string) (string, error) {
	argv := []string{"sh", "-c", script}
	if p, err := exec.LookPath("ionice"); err == nil {
		argv = append([]string{p, "-c3"}, argv...)
	}
	if p, err := exec.LookPath("nice"); err == nil {
		argv = append([]string{p, "-n", "10"}, argv...)
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = repo
	var tail bytes.Buffer
	w := io.MultiWriter(shipProgress, &tail)
	cmd.Stdout, cmd.Stderr = w, w
	err := cmd.Run()
	return lastLinesOf(tail.String(), 12), err
}

// cmdRoll is `lmice roll` in the command table (main.go): its help and how it runs.
var cmdRoll = Command{
	// lmice roll (roll.go): the release procedure in its order, with
	// lmice tools roll as its last step.
	Name:    "roll",
	About:   "Ship the release host's checkout to every device, in order: its remotes fetched (one with a commit the branch lacks refuses: merge it first, never forced), a clean tree, the repository's own checks from its ship.toml for this exact commit (skipped only when this commit passed them before, never by a build cache), the push check for every remote the commit goes to (ship.toml's push list, and GitHub when lmice github push sends it; personal data, words a repository may not carry outside), git push and lmice github push, then lmice tools roll NAME (publish once, install on every device at once) and each device's line; exit 4 when a device meant to update does not run the new version. A refusal stops before anything leaves and names its fix",
	Example: "lmice roll -n; lmice roll -y; lmice roll NAME -y; lmice roll NAME NAME -y; lmice roll -y -o json",
	Changes: true,
	// Its commits to the repository's remotes, release builds and the
	// tools on devices: no data of a device.
	Data:    dataSettings,
	words:   true,
	options: rollOptions,
	run:     runRoll,
}

// runRoll is lmice roll [NAME...].
func runRoll(opts cli.Options, out io.Writer) (err error) {
	names := []string{}
	for _, w := range opts.Rest {
		if strings.HasPrefix(w, "-") {
			return cli.UsageError(fmt.Sprintf("lmice roll: unexpected %q (lmice help roll)", w))
		}
		if !slices.Contains(names, w) {
			names = append(names, w)
		}
	}
	if len(names) == 0 {
		names = []string{"lmice"}
	}
	r, approved, err := shipRun(opts, newToolsFleet(opts.Config), names)
	if err != nil {
		return plain(err)
	}
	if approved != "" {
		var failure error
		if r.Status != "ok" {
			failure = errors.New(r.Status)
		}
		changes.Record("roll", changes.Command(os.Args[1:]), approved, platform.DeviceName(""), failure)
	}
	if err := toolsEmit(opts, out, r, textShip(r)); err != nil {
		return err
	}
	switch {
	case r.Status == "planned":
		return nil
	case r.Status == "unapproved":
		return cli.Answered{Err: cli.ErrNeedsApproval}
	case r.Status == "declined":
		return cli.Answered{Err: bareError{cli.ErrDeclined}}
	case r.Status != "ok":
		return cli.RemoteExit{Code: 1}
	case len(r.Missed) > 0:
		return cli.ErrFound
	}
	return nil
}

// shipRun runs the procedure: the report, and the question it was
// approved with ("" when nothing was approved).
// rollInstalledHere is each of names that this device runs a build of the
// checkout's code of already (lmice tools' "current"), with its detail.
func rollInstalledHere(f *toolsFleet, names []string) map[string]string {
	current := map[string]string{}
	recipes, err := toolRecipes()
	if err != nil {
		return current
	}
	for _, t := range toolsDevice(f, f.this, recipes).Tools {
		if slices.Contains(names, t.Name) && t.State == "current" {
			current[t.Name] = t.Detail
		}
	}
	return current
}

func shipRun(opts cli.Options, f *toolsFleet, names []string) (ShipReport, string, error) {
	repo, err := shipRepo(names)
	if err != nil {
		return ShipReport{}, "", err
	}
	if err := shipHostCheck(f, names); err != nil {
		return ShipReport{}, "", err
	}
	settings, err := readShipSettings(repo)
	if err != nil {
		return ShipReport{}, "", err
	}
	s := &shipRunState{opts: opts, f: f, names: names, repo: repo, settings: settings,
		r: ShipReport{Schema: shipSchema, Tools: names, Repo: repo, Branch: settings.branch, Steps: []ShipStep{}, Rolls: []RollReport{}, Missed: []string{}}}
	// 1. The branch, and every remote merged in. 2. A clean tree.
	if !s.fetchRemotes() || !s.cleanTree() {
		return s.r, "", nil
	}
	// What would leave, for the plan and the push check.
	s.planRolls()
	if opts.DryRun {
		return s.plan("planned")
	}
	switch err := cli.Approve(opts, s.question); {
	case err == cli.ErrPlanned:
		return s.plan("planned")
	case err == cli.ErrNeedsApproval:
		return s.plan("unapproved")
	case err == cli.ErrDeclined:
		return s.plan("declined")
	case err != nil:
		return s.r, "", err
	}
	// 3. The repository's checks, 4. the push check, 5. the pushes, then
	// 6. the publish: each stops the roll with its own status.
	if !s.runChecks() || !s.privacyCheck() || !s.pushAll() {
		return s.r, s.question, nil
	}
	s.publishAll(opts)
	return s.r, s.question, nil
}

// shipRunState is one roll's state: the repository, what it was asked to
// roll, and the report's steps as they are taken.
type shipRunState struct {
	opts       cli.Options
	f          *toolsFleet
	names      []string
	repo       string
	settings   shipSettings
	r          ShipReport
	absent     []string
	ahead      map[string]string
	commit     string
	record     string
	checkNames []string
	passed     string
	question   string
}

// shipRepo is the one repository the tools of a roll come from.
func shipRepo(names []string) (string, error) {
	repo := ""
	for _, n := range names {
		recipe, err := findToolRecipe(n)
		if err != nil {
			return "", err
		}
		home, _ := os.UserHomeDir()
		dir := inHome(home, recipe.Repo)
		if repo != "" && dir != repo {
			return "", cli.UsageError(fmt.Sprintf("lmice roll: %s and %s come from different repositories; roll each on its own", names[0], n))
		}
		repo = dir
	}
	return repo, nil
}

// shipHostCheck refuses a roll on a machine that is not the release host.
func shipHostCheck(f *toolsFleet, names []string) error {
	host := releaseHostName()
	if host != "" && host != f.this {
		return fmt.Errorf("lmice roll runs on the release host, %s, where the release key and the checkout that is built are: lmice fleet exec %s -- lmice roll %s", host, host, strings.Join(names, " "))
	}
	return nil
}

func (s *shipRunState) step(name, state, detail string, start time.Time) {
	st := ShipStep{Step: name, State: state, Detail: detail}
	if !start.IsZero() {
		st.Seconds = float64(time.Since(start).Round(100*time.Millisecond)) / float64(time.Second)
	}
	s.r.Steps = append(s.r.Steps, st)
	fmt.Fprintf(shipProgress, "roll: %-8s %-8s %s\n", name, state, detail)
}

// refuse says a step refused the roll, and stops it (false).
func (s *shipRunState) refuse(name, detail string) bool {
	s.step(name, "refused", detail, time.Time{})
	s.r.Status = "refused"
	return false
}

// fetchRemotes is step 1: the branch, and every remote merged in. false
// means the roll is refused.
func (s *shipRunState) fetchRemotes() bool {
	branch, err := shipGit(s.repo, "symbolic-ref", "--short", "HEAD")
	if err != nil || branch != s.settings.branch {
		return s.refuse("branch", fmt.Sprintf("%s is on %q, not %s: git -C %s switch %s", s.repo, branch, s.settings.branch, s.repo, s.settings.branch))
	}
	start := time.Now()
	var fetched []string
	for _, remote := range s.settings.fetch {
		if _, err := shipGit(s.repo, "remote", "get-url", remote); err != nil {
			// A remote this checkout does not have (the old Forgejo address
			// of a checkout cloned from GitHub, ADR 0140) is said, not fetched.
			s.absent = append(s.absent, remote)
			continue
		}
		if _, err := shipGit(s.repo, "fetch", "-q", remote); err != nil {
			return s.refuse("fetch", fmt.Sprintf("git fetch %s failed (%v); nothing changed: reach %s, then lmice roll again", remote, err, remote))
		}
		ref := remote + "/" + s.settings.branch
		if _, err := shipGit(s.repo, "rev-parse", "-q", "--verify", ref); err != nil {
			continue
		}
		n, err := shipGit(s.repo, "rev-list", "--count", "HEAD.."+ref)
		if err != nil {
			return s.refuse("fetch", fmt.Sprintf("comparing with %s failed: %v", ref, err))
		}
		if n != "0" {
			return s.refuse("fetch", fmt.Sprintf("%s has %s commit(s) %s lacks: git -C %s merge %s, fix what fails, commit, then lmice roll again (nothing is ever forced)", ref, n, s.settings.branch, s.repo, ref))
		}
		fetched = append(fetched, ref)
	}
	detail := "no remote to fetch"
	if len(fetched) > 0 {
		detail = "nothing on " + strings.Join(fetched, ", ") + " that " + s.settings.branch + " lacks"
	}
	if len(s.absent) > 0 {
		detail += "; not a remote here: " + strings.Join(s.absent, ", ")
	}
	s.step("fetch", "ok", detail, start)
	return true
}

// cleanTree is step 2: a clean tree, at a commit that can be read. false
// means the roll is refused.
func (s *shipRunState) cleanTree() bool {
	if status, err := shipGit(s.repo, "status", "--porcelain"); err != nil || status != "" {
		return s.refuse("clean", fmt.Sprintf("%s has uncommitted changes: commit them, or set them aside, then lmice roll again", s.repo))
	}
	commit, err := shipGit(s.repo, "rev-parse", "HEAD")
	if err != nil || len(commit) != 40 || !hexOnly(commit) {
		return s.refuse("clean", fmt.Sprintf("the commit of %s could not be read: %v", s.repo, err))
	}
	s.commit = commit
	s.r.Commit = commit
	s.step("clean", "ok", "nothing uncommitted at "+commit[:10], time.Time{})
	return true
}

// planRolls works out what would leave, whether the commit passed its checks
// already, and the question the roll asks.
func (s *shipRunState) planRolls() {
	ahead := map[string]string{}
	for _, remote := range uniqueStrings(append(append([]string{}, s.settings.push...), s.settings.fetch...)) {
		if slices.Contains(s.absent, remote) {
			continue
		}
		ref := remote + "/" + s.settings.branch
		n := "all"
		if _, err := shipGit(s.repo, "rev-parse", "-q", "--verify", ref); err == nil {
			n, _ = shipGit(s.repo, "rev-list", "--count", ref+"..HEAD")
		}
		ahead[remote] = n
	}
	s.ahead = ahead

	s.record = filepath.Join(checksPassedDir(), s.commit+".repo")
	var checkNames []string
	for _, c := range s.settings.checks {
		checkNames = append(checkNames, c.name)
	}
	s.checkNames = checkNames
	passed := ""
	if info, err := os.Stat(s.record); err == nil {
		passed = info.ModTime().Format("2006-01-02 15:04")
	} else if tree, err := shipGit(s.repo, "rev-parse", s.commit+"^{tree}"); err == nil {
		passed = treeChecksPassed(tree, checkNames)
		if passed != "" && !s.opts.DryRun {
			// The commit's own record too: the publish's recipe check
			// reads COMMIT.repo, and runs the same tests again without it.
			_ = os.WriteFile(s.record, []byte(strings.Join(checkNames, "\n")+"\n"), 0o600)
		}
	}
	s.passed = passed
	var pushes []string
	for _, remote := range s.settings.push {
		if s.ahead[remote] != "0" {
			pushes = append(pushes, remote)
		}
	}
	question := "Roll " + s.commit[:10] + ": "
	if passed == "" {
		question += "run its " + fmt.Sprint(len(s.settings.checks)) + " checks, "
	}
	if len(pushes) > 0 {
		question += "push it to " + strings.Join(pushes, ", ") + ", "
	}
	if s.settings.github {
		question += "send it to GitHub (lmice github push), "
	}
	question += "then publish " + strings.Join(s.names, ", ") + " and install it on every device?"
	s.question = question
}

// plan says what the roll would do, and returns the report with that status.
func (s *shipRunState) plan(status string) (ShipReport, string, error) {
	if s.passed != "" {
		s.step("checks", "skipped", "this commit passed them on "+s.passed, time.Time{})
	} else {
		s.step("checks", "planned", strings.Join(s.checkNames, "; "), time.Time{})
	}
	s.step("privacy", "planned", "lmice guard check for "+strings.Join(rollReaches(s.settings, s.ahead), ", "), time.Time{})
	for _, remote := range s.settings.push {
		s.step("push", "planned", remote+": "+s.ahead[remote]+" commit(s)", time.Time{})
	}
	if s.settings.github {
		s.step("github", "planned", "lmice github push "+repoName(s.repo), time.Time{})
	}
	here := rollInstalledHere(s.f, s.names)
	for _, n := range s.names {
		if detail, current := here[n]; current {
			// Already so here: the plan says it, not a publish of the same.
			s.step("publish", "already", n+" on "+s.f.this+" is built from this code already ("+detail+"): a roll publishes nothing new; lmice tools --fleet shows the devices that lack it, lmice tools roll --pending reaches them", time.Time{})
			continue
		}
		s.step("publish", "planned", "lmice tools roll "+n+": publish once, then every device", time.Time{})
	}
	s.r.Status = status
	return s.r, "", nil
}

// runChecks is step 3: the repository's checks for this commit. false means
// they failed, or the tree or HEAD moved while they ran.
func (s *shipRunState) runChecks() bool {
	if s.passed != "" {
		s.step("checks", "skipped", "this commit passed them on "+s.passed, time.Time{})
		return true
	}
	all := time.Now()
	for _, c := range s.settings.checks {
		fmt.Fprintf(shipProgress, "roll: check %s: %s\n", c.name, c.run)
		start := time.Now()
		tail, err := shipRunCheck(s.repo, c.run)
		if err != nil {
			s.step("checks", "failed", fmt.Sprintf("%s failed after %s (%v); nothing was pushed or published: fix it, commit, then lmice roll again. Its last lines: %s", c.name, time.Since(start).Round(time.Second), err, tail), all)
			s.r.Status = "failed"
			return false
		}
		fmt.Fprintf(shipProgress, "roll: check %s passed in %s\n", c.name, time.Since(start).Round(time.Second))
	}
	if status, err := shipGit(s.repo, "status", "--porcelain"); err != nil || status != "" {
		s.step("checks", "failed", "the checks left the tree changed (git status names what): a check may not write tracked files; nothing was pushed or published", all)
		s.r.Status = "failed"
		return false
	}
	if now, _ := shipGit(s.repo, "rev-parse", "HEAD"); now != s.commit {
		s.step("checks", "failed", "HEAD moved while the checks ran; nothing was pushed or published: lmice roll again", all)
		s.r.Status = "failed"
		return false
	}
	if err := os.MkdirAll(filepath.Dir(s.record), 0o700); err == nil {
		_ = os.WriteFile(s.record, []byte(strings.Join(s.checkNames, "\n")+"\n"), 0o600)
	}
	s.step("checks", "ok", fmt.Sprintf("%d passed: %s", len(s.settings.checks), strings.Join(s.checkNames, "; ")), all)
	return true
}

// privacyCheck is step 4: the push check, for every remote the commit reaches.
// false means it refused what would go out.
func (s *shipRunState) privacyCheck() bool {
	// The push check, for every remote the commit reaches: those ship.toml
	// pushes to, and GitHub when lmice github push sends it there. A remote
	// it only fetches from receives nothing, so its stale copy is not asked.
	start := time.Now()
	reaches := rollReaches(s.settings, s.ahead)
	for _, remote := range reaches {
		// guard check works out what a push to the remote would send; a
		// --range of our own is refused where a push integration holds the rules.
		args := []string{"guard", "check", s.repo, "--remote", remote}
		text, code := shipLmice(args...)
		if code != 0 {
			s.step("privacy", "refused", fmt.Sprintf("the push check refuses what would go to %s; nothing was pushed: %s", remote, lastLinesOf(strings.TrimSpace(text), 8)), start)
			s.r.Status = "refused"
			return false
		}
	}
	s.step("privacy", "ok", "lmice guard check passed for "+strings.Join(reaches, ", "), start)
	return true
}

// pushAll is step 5: the pushes, fast-forwards and never forced, and the
// GitHub push when the repository has one. false means one failed.
func (s *shipRunState) pushAll() bool {
	for _, remote := range s.settings.push {
		if s.ahead[remote] == "0" {
			s.step("push", "skipped", remote+" has "+s.commit[:10]+" already", time.Time{})
			continue
		}
		start := time.Now()
		if _, err := shipGit(s.repo, "push", remote, s.settings.branch); err != nil {
			s.step("push", "failed", fmt.Sprintf("git push %s %s failed (%v): read it, fix its cause, then lmice roll again (the checks are not run twice for this commit)", remote, s.settings.branch, err), start)
			s.r.Status = "failed"
			return false
		}
		s.step("push", "ok", remote+" has "+s.commit[:10], start)
	}
	if s.settings.github {
		start := time.Now()
		name := repoName(s.repo)
		text, code := shipLmice("github", "push", name, "-y")
		if code != 0 {
			s.step("github", "failed", fmt.Sprintf("lmice github push %s refused or failed; nothing was published: %s; fix its cause, then lmice roll again", name, lastLinesOf(strings.TrimSpace(text), 6)), start)
			s.r.Status = "failed"
			return false
		}
		s.step("github", "ok", lastLinesOf(strings.TrimSpace(text), 1), start)
	}
	return true
}

// publishAll is step 6: publish once and install everywhere, each device its
// own line.
func (s *shipRunState) publishAll(opts cli.Options) {
	s.r.Status = "ok"
	rollOpts := opts
	rollOpts.Yes, rollOpts.DryRun = true, false
	for _, n := range s.names {
		start := time.Now()
		roll, err := shipRoll(rollOpts, s.f, n)
		if err != nil {
			s.step("publish", "failed", fmt.Sprintf("lmice tools roll %s: %v", n, err), start)
			s.r.Status = "failed"
			return
		}
		s.r.Rolls = append(s.r.Rolls, roll)
		for _, m := range roll.Missed {
			s.r.Missed = append(s.r.Missed, n+": "+m)
		}
		state := "ok"
		if roll.Status != "ok" {
			state, s.r.Status = "failed", "failed"
		}
		s.step("publish", state, n+" "+roll.Published, start)
	}
}

// rollReaches is the remotes a roll sends the commit to, of those the
// checkout has: ship.toml's push list, plus github when lmice github push
// sends it there, sorted by name.
func rollReaches(settings shipSettings, ahead map[string]string) []string {
	var out []string
	for _, remote := range uniqueStrings(settings.push) {
		if _, ok := ahead[remote]; ok {
			out = append(out, remote)
		}
	}
	if _, ok := ahead["github"]; ok && settings.github && !slices.Contains(out, "github") {
		out = append(out, "github")
	}
	sort.Strings(out)
	return out
}

// repoName is the repository's name on its origin, a URL or a path of
// either system (lmice github push takes it), else its folder's.
func repoName(repo string) string {
	url, err := shipGit(repo, "remote", "get-url", "origin")
	if err != nil || url == "" {
		return filepath.Base(repo)
	}
	url = strings.TrimSuffix(strings.TrimSuffix(url, "/"), ".git")
	if i := strings.LastIndexAny(url, `/:\`); i >= 0 {
		url = url[i+1:]
	}
	return url
}

func uniqueStrings(list []string) []string {
	var out []string
	for _, s := range list {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// textShip is a roll's lines: each step, then each tool's devices.
func textShip(r ShipReport) string {
	commit := r.Commit
	if len(commit) > 10 {
		commit = commit[:10]
	}
	lines := []string{fmt.Sprintf("roll %s at %s (%s): %s", strings.Join(r.Tools, ", "), commit, r.Repo, r.Status)}
	for _, s := range r.Steps {
		took := ""
		if s.Seconds > 0 {
			took = fmt.Sprintf(" (%.0fs)", s.Seconds)
		}
		lines = append(lines, fmt.Sprintf("  %-8s %-8s %s%s", s.Step, s.State, s.Detail, took))
	}
	for _, roll := range r.Rolls {
		lines = append(lines, textRoll(roll))
	}
	return strings.Join(lines, "\n")
}
