package main

import (
	"io"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// rollWorld is a test's release host: a checkout of tool-a's repository
// with two bare remotes (origin and github), its ship.toml, and stand-ins
// for lmice's own commands (guard check, github push) and the tools roll.
type rollWorld struct {
	home, repo, origin, github string
	lmice                      *[]string
	rolls                      *int
}

func rollGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func newRollWorld(t *testing.T, checks string) rollWorld {
	t.Helper()
	home := pendingTestHome(t)
	t.Setenv("LMICE_RELEASE_HOST", "server")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(home, "gitconfig"))
	for k, v := range map[string]string{"GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.com", "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.com"} {
		t.Setenv(k, v)
	}
	w := rollWorld{home: home, repo: filepath.Join(home, "src", "tool-a"), origin: filepath.Join(home, "origin.git"), github: filepath.Join(home, "github.git")}
	for _, bare := range []string{w.origin, w.github} {
		if out, err := exec.Command("git", "init", "-q", "--bare", "-b", "main", bare).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	if out, err := exec.Command("git", "init", "-q", "-b", "main", w.repo).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	ship := "branch = \"main\"\nfetch = [\"origin\", \"github\"]\npush = [\"origin\"]\ngithub = true\n" + checks
	if err := os.WriteFile(filepath.Join(w.repo, shipFile), []byte(ship), 0o644); err != nil {
		t.Fatal(err)
	}
	rollGit(t, w.repo, "add", ".")
	rollGit(t, w.repo, "commit", "-q", "-m", "first")
	rollGit(t, w.repo, "remote", "add", "origin", w.origin)
	rollGit(t, w.repo, "remote", "add", "github", w.github)
	rollGit(t, w.repo, "push", "-q", "origin", "main")
	rollGit(t, w.repo, "push", "-q", "github", "main")
	// A new commit to ship.
	if err := os.WriteFile(filepath.Join(w.repo, "code.txt"), []byte("new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rollGit(t, w.repo, "add", ".")
	rollGit(t, w.repo, "commit", "-q", "-m", "second")

	var calls []string
	rolls := 0
	w.lmice, w.rolls = &calls, &rolls
	oldLmice, oldRoll, oldProgress := shipLmice, shipRoll, shipProgress
	t.Cleanup(func() { shipLmice, shipRoll, shipProgress = oldLmice, oldRoll, oldProgress })
	shipProgress = io.Discard
	shipLmice = func(args ...string) (string, int) {
		calls = append(calls, strings.Join(args, " "))
		return "ok", 0
	}
	shipRoll = func(opts cli.Options, _ *toolsFleet, name string) (RollReport, error) {
		if !opts.Yes || opts.DryRun {
			t.Errorf("the roll was not approved with the procedure: %+v", opts)
		}
		rolls++
		return RollReport{Schema: rollSchema, Tool: name, Published: "V2", Status: "ok", Missed: []string{}, Devices: []Rolled{{"laptop", "installed", "V2"}}}, nil
	}
	return w
}

func (w rollWorld) run(t *testing.T, opts cli.Options) ShipReport {
	t.Helper()
	cli.ChangeApproved = false
	r, _, err := shipRun(opts, &toolsFleet{this: "server", loaded: true}, []string{"tool-a"})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func shipStep(r ShipReport, name string) ShipStep {
	for _, s := range r.Steps {
		if s.Step == name {
			return s
		}
	}
	return ShipStep{}
}

const rollChecks = "[[check]]\nname = \"count\"\nrun = \"echo ran >> \\\"$HOME/ran\\\"\"\n"

// The whole procedure in its order: checks once per commit, the push
// check for every remote before any push, origin, GitHub, then the roll;
// a second roll of the same commit runs no check and pushes nothing.
func TestRollRunsTheProcedureInItsOrder(t *testing.T) {
	w := newRollWorld(t, rollChecks)
	head := rollGit(t, w.repo, "rev-parse", "HEAD")
	r := w.run(t, cli.Options{Yes: true})
	if r.Status != "ok" || r.Commit != head || len(r.Rolls) != 1 || *w.rolls != 1 {
		t.Fatalf("%+v", r)
	}
	var order []string
	for _, s := range r.Steps {
		order = append(order, s.Step+":"+s.State)
	}
	if got := strings.Join(order, " "); got != "fetch:ok clean:ok checks:ok privacy:ok push:ok github:ok publish:ok" {
		t.Fatalf("steps %s", got)
	}
	if got := rollGit(t, w.origin, "rev-parse", "main"); got != head {
		t.Fatalf("origin is at %s, not %s", got, head)
	}
	want := []string{
		"guard check " + w.repo + " --remote github",
		"guard check " + w.repo + " --remote origin",
		"github push origin -y", // origin.git: the repository's name on its origin
	}
	if strings.Join(*w.lmice, "\n") != strings.Join(want, "\n") {
		t.Fatalf("lmice was asked:\n%s", strings.Join(*w.lmice, "\n"))
	}
	if _, err := os.Stat(filepath.Join(checksPassedDir(), head+".repo")); err != nil {
		t.Fatalf("no record of the passed checks: %v", err)
	}

	r = w.run(t, cli.Options{Yes: true})
	if r.Status != "ok" || shipStep(r, "checks").State != "skipped" || shipStep(r, "push").State != "skipped" {
		t.Fatalf("%+v", r.Steps)
	}
	if raw, _ := os.ReadFile(filepath.Join(w.home, "ran")); strings.Count(string(raw), "ran") != 1 {
		t.Fatalf("the checks ran %d times", strings.Count(string(raw), "ran"))
	}
}

// A remote with a commit the branch lacks refuses before anything runs or
// leaves, naming the merge; nothing is forced.
func TestRollRefusesARemoteAhead(t *testing.T) {
	w := newRollWorld(t, rollChecks)
	other := filepath.Join(w.home, "other")
	if out, err := exec.Command("git", "clone", "-q", w.github, other).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if err := os.WriteFile(filepath.Join(other, "theirs.txt"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rollGit(t, other, "add", ".")
	rollGit(t, other, "commit", "-q", "-m", "theirs")
	rollGit(t, other, "push", "-q", "origin", "main")
	before := rollGit(t, w.origin, "rev-parse", "main")

	r := w.run(t, cli.Options{Yes: true})
	s := shipStep(r, "fetch")
	if r.Status != "refused" || s.State != "refused" || !strings.Contains(s.Detail, "github/main has 1 commit(s)") || !strings.Contains(s.Detail, "merge github/main") {
		t.Fatalf("%+v", r)
	}
	if len(*w.lmice) != 0 || *w.rolls != 0 || rollGit(t, w.origin, "rev-parse", "main") != before {
		t.Fatalf("something ran or left: %q, %d rolls", *w.lmice, *w.rolls)
	}
	if _, err := os.Stat(filepath.Join(w.home, "ran")); err == nil {
		t.Fatal("the checks ran")
	}
}

// A dirty tree, a failing check and a refusing push check each stop
// before anything is pushed or published; a failed check leaves no record.
func TestRollStopsBeforeAnythingLeaves(t *testing.T) {
	cases := []struct {
		name, checks, step, state string
		prepare                   func(w rollWorld)
	}{
		{"dirty", rollChecks, "clean", "refused", func(w rollWorld) {
			_ = os.WriteFile(filepath.Join(w.repo, "code.txt"), []byte("changed\n"), 0o644)
		}},
		{"failing check", "[[check]]\nname = \"fails\"\nrun = \"echo broken; exit 3\"\n", "checks", "failed", nil},
		{"check writes the tree", "[[check]]\nname = \"writes\"\nrun = \"echo x > code.txt\"\n", "checks", "failed", nil},
		{"push check", rollChecks, "privacy", "refused", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newRollWorld(t, c.checks)
			if c.name == "push check" {
				shipLmice = func(args ...string) (string, int) {
					*w.lmice = append(*w.lmice, strings.Join(args, " "))
					return "refused: a personal word in code.txt", 4
				}
			}
			if c.prepare != nil {
				c.prepare(w)
			}
			before := rollGit(t, w.origin, "rev-parse", "main")
			r := w.run(t, cli.Options{Yes: true})
			if s := shipStep(r, c.step); s.State != c.state || r.Status == "ok" {
				t.Fatalf("%+v", r)
			}
			if rollGit(t, w.origin, "rev-parse", "main") != before || *w.rolls != 0 {
				t.Fatal("pushed or rolled")
			}
			for _, call := range *w.lmice {
				if strings.HasPrefix(call, "github push") {
					t.Fatal("sent to GitHub")
				}
			}
			head := rollGit(t, w.repo, "rev-parse", "HEAD")
			if _, err := os.Stat(filepath.Join(checksPassedDir(), head+".repo")); err == nil && c.step != "privacy" {
				t.Fatal("a record of checks that did not pass")
			}
		})
	}
}

// -n is the plan: fetched and read, no check run, nothing pushed or
// published; without approval the same, as unapproved.
func TestRollPlanChangesNothing(t *testing.T) {
	w := newRollWorld(t, rollChecks)
	before := rollGit(t, w.origin, "rev-parse", "main")
	for _, c := range []struct {
		opts   cli.Options
		status string
	}{{cli.Options{DryRun: true}, "planned"}, {cli.Options{}, "unapproved"}} {
		r := w.run(t, c.opts)
		if r.Status != c.status || shipStep(r, "checks").State != "planned" || shipStep(r, "push").Detail != "origin: 1 commit(s)" {
			t.Fatalf("%+v", r)
		}
	}
	if _, err := os.Stat(filepath.Join(w.home, "ran")); err == nil || len(*w.lmice) != 0 || *w.rolls != 0 || rollGit(t, w.origin, "rev-parse", "main") != before {
		t.Fatal("the plan ran something")
	}
}

// lmice roll runs on the release host only, and a repository without a
// ship.toml (or one naming no check) is refused.
func TestRollNeedsTheReleaseHostAndAShipFile(t *testing.T) {
	w := newRollWorld(t, rollChecks)
	if _, _, err := shipRun(cli.Options{Yes: true}, &toolsFleet{this: "laptop", loaded: true}, []string{"tool-a"}); err == nil || !strings.Contains(err.Error(), "lmice fleet exec server -- lmice roll tool-a") {
		t.Fatalf("%v", err)
	}
	if err := os.WriteFile(filepath.Join(w.repo, shipFile), []byte("branch = \"main\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := shipRun(cli.Options{Yes: true}, &toolsFleet{this: "server", loaded: true}, []string{"tool-a"}); err == nil || !strings.Contains(err.Error(), "names no [[check]]") {
		t.Fatalf("%v", err)
	}
}

// A publish runs its tool's check once per commit: lmice roll's record of
// the repository's checks, or its own of an earlier publish, stands for it.
func TestPublishRunsItsCheckOncePerCommit(t *testing.T) {
	reg := relRegistry{host: "server", url: "http://forgejo.example", owner: "o"}
	script := publishScript(reg, toolRecipe{Name: "tool-a", Repo: "~/src/tool-a", Release: "true", Check: "make test"}, "")
	for _, want := range []string{`[ -f "$passed/$full.repo" ] || [ -f "$passed/$full.tool-a" ]`, "( make test )", `date > "$passed/$full.tool-a"`} {
		if !strings.Contains(script, want) {
			t.Fatalf("no %q in\n%s", want, script)
		}
	}
	if strings.Index(script, "( make test )") > strings.Index(script, `date > "$passed/$full.tool-a"`) {
		t.Fatal("the record is written before the check")
	}
	if script := publishScript(reg, toolRecipe{Name: "tool-a", Repo: "~/src/tool-a", Release: "true", Check: "make test"}, "/out"); strings.Contains(script, "passed") {
		t.Fatal("a build with --out reads or writes the record")
	}
}

// roll -n once planned to publish a build this device runs already: a tool
// built from the checkout's code is named so, one with newer commits is not.
func TestRollKnowsWhatThisDeviceRunsAlready(t *testing.T) {
	old := toolsRunVar
	t.Cleanup(func() { toolsRunVar = old })
	newer := "0"
	toolsRunVar = func(_ *toolsFleet, _, _ string, _ time.Duration) (bool, string, *toolsUnreached) {
		return true, "tool=lmice|/opt/lmice|100|abc1234|90|" + newer + "|0|0|0|0|0|\n", nil
	}
	f := &toolsFleet{this: "here"}
	if detail, ok := rollInstalledHere(f, []string{"lmice"})["lmice"]; !ok || detail == "" {
		t.Fatalf("current not seen: %q", detail)
	}
	newer = "3"
	if _, ok := rollInstalledHere(f, []string{"lmice"})["lmice"]; ok {
		t.Fatal("an outdated build was taken for current")
	}
}

// A repository whose origin is GitHub (ADR 0140): ship.toml fetches origin
// and the old Forgejo address, a checkout without the latter leaves it out
// and says so, pushes to origin alone, and runs no lmice github push.
func TestRollLeavesOutARemoteTheCheckoutLacks(t *testing.T) {
	w := newRollWorld(t, rollChecks)
	ship := "branch = \"main\"\nfetch = [\"origin\", \"forgejo\"]\npush = [\"origin\"]\n" + rollChecks
	if err := os.WriteFile(filepath.Join(w.repo, shipFile), []byte(ship), 0o644); err != nil {
		t.Fatal(err)
	}
	rollGit(t, w.repo, "commit", "-q", "-am", "github centred")
	head := rollGit(t, w.repo, "rev-parse", "HEAD")
	r := w.run(t, cli.Options{Yes: true})
	if r.Status != "ok" || !strings.Contains(shipStep(r, "fetch").Detail, "not a remote here: forgejo") || shipStep(r, "github").State != "" {
		t.Fatalf("%+v", r.Steps)
	}
	if strings.Join(*w.lmice, "\n") != "guard check "+w.repo+" --remote origin" {
		t.Fatalf("lmice was asked:\n%s", strings.Join(*w.lmice, "\n"))
	}
	if got := rollGit(t, w.origin, "rev-parse", "main"); got != head {
		t.Fatalf("origin is at %s, not %s", got, head)
	}
}

// A remote ship.toml only fetches from receives nothing, so the push check
// does not judge what a push there would send (an old copy behind by
// history the pushed remote has long had).
func TestRollChecksOnlyTheRemotesItPushesTo(t *testing.T) {
	w := newRollWorld(t, rollChecks)
	ship := "branch = \"main\"\nfetch = [\"origin\", \"github\"]\npush = [\"origin\"]\n" + rollChecks
	if err := os.WriteFile(filepath.Join(w.repo, shipFile), []byte(ship), 0o644); err != nil {
		t.Fatal(err)
	}
	rollGit(t, w.repo, "commit", "-q", "-am", "github fetched alone")
	r := w.run(t, cli.Options{Yes: true})
	if r.Status != "ok" || shipStep(r, "privacy").Detail != "lmice guard check passed for origin" {
		t.Fatalf("%+v", r.Steps)
	}
	if strings.Join(*w.lmice, "\n") != "guard check "+w.repo+" --remote origin" {
		t.Fatalf("lmice was asked:\n%s", strings.Join(*w.lmice, "\n"))
	}
}

// tools/checks.sh's record of a passed tree (TREE.tree) spares the roll of
// a commit of that tree its checks, but only when it names every check.
func TestRollSkipsTheChecksOfATreeChecksShPassed(t *testing.T) {
	w := newRollWorld(t, rollChecks)
	tree := rollGit(t, w.repo, "rev-parse", "HEAD^{tree}")
	record := filepath.Join(checksPassedDir(), tree+".tree")
	if err := os.MkdirAll(filepath.Dir(record), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(record, []byte("another\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := treeChecksPassed(tree, []string{"count"}); got != "" {
		t.Fatalf("a record without the check counts: %q", got)
	}
	if err := os.WriteFile(record, []byte("count\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := w.run(t, cli.Options{Yes: true})
	if r.Status != "ok" || shipStep(r, "checks").State != "skipped" {
		t.Fatalf("%+v", r.Steps)
	}
	if _, err := os.Stat(filepath.Join(w.home, "ran")); err == nil {
		t.Fatal("the checks ran")
	}
	// The publish reads the commit's record, not the tree's.
	head := rollGit(t, w.repo, "rev-parse", "HEAD")
	if _, err := os.Stat(filepath.Join(checksPassedDir(), head+".repo")); err != nil {
		t.Fatalf("no commit record for the publish: %v", err)
	}
}
