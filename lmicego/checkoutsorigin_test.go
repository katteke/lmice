package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// originWorld is a device with one checkout of app, and three fake forges
// as bare repositories: GitHub (gh/octo), the Forgejo working organization
// (fj/work) and the Forgejo copy of GitHub (fj/copies). Nothing reaches a
// network.
type originWorld struct {
	root, repo string
	s          originSettings
}

func (w originWorld) gh() string     { return filepath.Join(w.root, "gh", "octo", "app.git") }
func (w originWorld) work() string   { return filepath.Join(w.root, "fj", "work", "app.git") }
func (w originWorld) mirror() string { return filepath.Join(w.root, "fj", "copies", "app.git") }

func originCommit(t *testing.T, dir, file string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, file), []byte(file+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rollGit(t, dir, "add", ".")
	rollGit(t, dir, "commit", "-q", "-m", file)
}

func newOriginWorld(t *testing.T) originWorld {
	t.Helper()
	home := pendingTestHome(t)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(home, "gitconfig"))
	for k, v := range map[string]string{"GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.com", "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.com"} {
		t.Setenv(k, v)
	}
	w := originWorld{root: filepath.Join(home, "forges"), repo: filepath.Join(home, "src", "app")}
	w.s = originSettings{Owners: []string{"octo"}, Work: "work", Org: "copies", SSH: "git@github.com"}
	old := originGitHubURL
	t.Cleanup(func() { originGitHubURL = old })
	root := w.root
	originGitHubURL = func(_, owner, name string) string { return filepath.Join(root, "gh", owner, name+".git") }
	oldSignIn := originGitHubSignIn
	t.Cleanup(func() { originGitHubSignIn = oldSignIn })
	originGitHubSignIn = func(string) (string, error) { return "Hi octo", nil }
	for _, bare := range []string{w.gh(), w.work(), w.mirror()} {
		if out, err := exec.Command("git", "init", "-q", "--bare", "-b", "main", bare).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	if out, err := exec.Command("git", "init", "-q", "-b", "main", w.repo).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	originCommit(t, w.repo, "one")
	rollGit(t, w.repo, "remote", "add", "origin", w.work())
	rollGit(t, w.repo, "push", "-q", "-u", "origin", "main")
	// GitHub and its Forgejo copy have what Forgejo has.
	rollGit(t, w.repo, "push", "-q", w.gh(), "main")
	rollGit(t, w.repo, "push", "-q", w.mirror(), "main")
	return w
}

func originRemote(t *testing.T, dir, name string) string {
	t.Helper()
	out, _ := exec.Command("git", "-C", dir, "remote", "get-url", name).Output()
	return strings.TrimSpace(string(out))
}

func TestOriginKindsAndAddresses(t *testing.T) {
	s := originSettings{Owners: []string{"octo"}, Work: "team", Org: "copies", SSH: "git@github-push"}
	for url, want := range map[string]string{
		"ssh://git@forge.example:2222/team/app.git": "forgejo",
		"git@forge:team/app.git":                    "forgejo",
		"http://forge.example:3000/copies/app":      "mirror",
		"git@github.com:octo/app.git":               "github",
		"https://github.com/octo/app.git":           "github",
		"git@github-push:octo/app.git":              "github",
		"git@forge:someone/app.git":                 "other",
		"":                                          "none",
	} {
		if got := s.kind(url); got != want {
			t.Errorf("kind(%q) = %s, want %s", url, got, want)
		}
	}
	got, ok := originSwapParent("ssh://git@forge.example:2222/team/app.git", "copies")
	if !ok || got != "ssh://git@forge.example:2222/copies/app.git" {
		t.Errorf("swap: %q %v", got, ok)
	}
	if got, _ := originSwapName("git@forge:copies/xapp.git", "XApp"); got != "git@forge:copies/XApp.git" {
		t.Errorf("GitHub's spelling of the name: %q", got)
	}
}

func TestOriginWordsAndSettings(t *testing.T) {
	target, paths, flags, err := parseOriginWords([]string{"mirror", "~/src/app", "--owner", "octo", "--work", "team", "--org", "copies"})
	if err != nil || target != "mirror" || len(paths) != 1 || flags.Work != "team" || flags.Org != "copies" || flags.Owners[0] != "octo" {
		t.Fatalf("%q %q %+v %v", target, paths, flags, err)
	}
	if _, _, _, err := parseOriginWords([]string{"github", "--owner", "x; rm"}); err == nil {
		t.Error("an owner that is no plain name passed")
	}
	if _, _, _, err := parseOriginWords([]string{"--force"}); err == nil {
		t.Error("an unknown option passed")
	}
	home := pendingTestHome(t)
	if _, err := originLoadSettings(home, originSettings{}); err == nil || !strings.Contains(err.Error(), "--owner") {
		t.Errorf("no github.toml and no flags: %v", err)
	}
	s, err := originLoadSettings(home, flags)
	if err != nil || s.SSH != "git@github.com" {
		t.Errorf("flags alone, GitHub over SSH by default: %+v %v", s, err)
	}
}

// The whole way: Forgejo to GitHub, GitHub down (to the mirror, a commit
// pushed there), GitHub up again (the commit sent to GitHub, back on it).
func TestOriginGitHubMirrorAndBack(t *testing.T) {
	w := newOriginWorld(t)

	plan := originPlan(w.repo, "~/src/app", "github", w.s)
	if plan.State != "switch" || plan.Kind != "forgejo" || plan.To != w.gh() {
		t.Fatalf("plan to GitHub: %+v", plan)
	}
	if originRemote(t, w.repo, "origin") != w.work() {
		t.Fatal("the plan changed origin")
	}
	if refs := rollGit(t, w.repo, "for-each-ref", originTemp); refs != "" {
		t.Fatalf("the plan left its compare refs: %s", refs)
	}
	done := originAct(w.repo, plan, "github")
	if done.State != "switched" || originRemote(t, w.repo, "origin") != w.gh() || originRemote(t, w.repo, "forgejo") != w.work() {
		t.Fatalf("switch to GitHub: %+v origin=%s forgejo=%s", done, originRemote(t, w.repo, "origin"), originRemote(t, w.repo, "forgejo"))
	}
	rollGit(t, w.repo, "rev-parse", "--verify", "refs/remotes/forgejo/main")
	if again := originPlan(w.repo, "~/src/app", "github", w.s); again.State != "same" {
		t.Errorf("a second run: %+v", again)
	}

	// GitHub is down: to the Forgejo copy.
	plan = originPlan(w.repo, "~/src/app", "mirror", w.s)
	if plan.State != "switch" || plan.To != w.mirror() {
		t.Fatalf("plan to the mirror: %+v", plan)
	}
	if done = originAct(w.repo, plan, "mirror"); done.State != "switched" || originRemote(t, w.repo, "origin") != w.mirror() || originRemote(t, w.repo, "github") != w.gh() {
		t.Fatalf("switch to the mirror: %+v", done)
	}
	originCommit(t, w.repo, "made-while-down")
	rollGit(t, w.repo, "push", "-q", "origin", "main")
	made := rollGit(t, w.repo, "rev-parse", "HEAD")

	// Still down: the way back refuses and stays.
	hidden := w.gh() + ".away"
	if err := os.Rename(w.gh(), hidden); err != nil {
		t.Fatal(err)
	}
	if back := originPlan(w.repo, "~/src/app", "github", w.s); back.State != "refused" || !strings.Contains(back.Detail, "GitHub does not answer") {
		t.Fatalf("GitHub down, the way back: %+v", back)
	}
	if err := os.Rename(hidden, w.gh()); err != nil {
		t.Fatal(err)
	}

	// Up again: the commit made on the mirror goes to GitHub first.
	back := originPlan(w.repo, "~/src/app", "github", w.s)
	if back.State != "switch" || back.Kind != "mirror" || len(back.Push) != 1 || back.Push[0] != "main" {
		t.Fatalf("the way back: %+v", back)
	}
	if done = originAct(w.repo, back, "github"); done.State != "switched" || originRemote(t, w.repo, "origin") != w.gh() {
		t.Fatalf("back on GitHub: %+v", done)
	}
	if got := rollGit(t, w.gh(), "rev-parse", "main"); got != made {
		t.Errorf("GitHub's main is %s, not the commit made on the mirror %s", got, made)
	}
}

func TestOriginWayBackRefusesBranchesBothMoved(t *testing.T) {
	w := newOriginWorld(t)
	done := originAct(w.repo, originPlan(w.repo, "p", "github", w.s), "github")
	done = originAct(w.repo, originPlan(w.repo, "p", "mirror", w.s), "mirror")
	if done.State != "switched" {
		t.Fatal(done)
	}
	originCommit(t, w.repo, "on-mirror")
	rollGit(t, w.repo, "push", "-q", "origin", "main")
	// Someone pushed to GitHub meanwhile, from another clone.
	other := filepath.Join(w.root, "other")
	rollGit(t, w.root, "clone", "-q", w.gh(), other)
	originCommit(t, other, "on-github")
	rollGit(t, other, "push", "-q", "origin", "main")

	back := originPlan(w.repo, "p", "github", w.s)
	if back.State != "refused" || !strings.Contains(back.Detail, "both have commits") || !strings.Contains(back.Detail, "main") {
		t.Fatalf("diverged: %+v", back)
	}
	if originRemote(t, w.repo, "origin") != w.mirror() {
		t.Error("a refusal moved origin")
	}
}

func TestOriginRefusesWhatWouldBeAtRisk(t *testing.T) {
	t.Run("Forgejo ahead of GitHub", func(t *testing.T) {
		w := newOriginWorld(t)
		originCommit(t, w.repo, "only-on-forgejo")
		rollGit(t, w.repo, "push", "-q", "origin", "main")
		row := originPlan(w.repo, "p", "github", w.s)
		if row.State != "refused" || !strings.Contains(row.Detail, "Forgejo has commits GitHub lacks on what this checkout follows") || !strings.Contains(row.Detail, "lmice github push app") {
			t.Fatalf("%+v", row)
		}
	})
	t.Run("other Forgejo-only branches and local commits are named, not refused", func(t *testing.T) {
		w := newOriginWorld(t)
		rollGit(t, w.repo, "switch", "-q", "-c", "side")
		originCommit(t, w.repo, "side-only")
		rollGit(t, w.repo, "push", "-q", "origin", "side")
		rollGit(t, w.repo, "switch", "-q", "main")
		originCommit(t, w.repo, "local-only")
		row := originPlan(w.repo, "p", "github", w.s)
		if row.State != "switch" || !strings.Contains(row.Detail, "in the remote forgejo: side (1 commits)") || !strings.Contains(row.Detail, "1 local commit(s) on no remote stay local") {
			t.Fatalf("%+v", row)
		}
		done := originAct(w.repo, row, "github")
		if done.State != "switched" {
			t.Fatal(done)
		}
		rollGit(t, w.repo, "rev-parse", "--verify", "refs/remotes/forgejo/side")
	})
	t.Run("not on GitHub", func(t *testing.T) {
		w := newOriginWorld(t)
		if err := os.RemoveAll(w.gh()); err != nil {
			t.Fatal(err)
		}
		row := originPlan(w.repo, "p", "github", w.s)
		if row.State != "kept" || !strings.Contains(row.Detail, "Forgejo stays its origin") {
			t.Fatalf("%+v", row)
		}
	})
	t.Run("no GitHub sign-in on this device", func(t *testing.T) {
		w := newOriginWorld(t)
		if err := os.RemoveAll(w.gh()); err != nil {
			t.Fatal(err)
		}
		originGitHubSignIn = func(string) (string, error) {
			return "", errors.New("git@github.com: Permission denied (publickey).")
		}
		row := originPlan(w.repo, "p", "github", w.s)
		if row.State != "kept" || !strings.Contains(row.Detail, "no GitHub sign-in") || !strings.Contains(row.Detail, "lmice checkouts origin mirror -d ") {
			t.Fatalf("%+v", row)
		}
		originGitHubSignIn = func(string) (string, error) {
			return "", errors.New("ssh: connect to host github.com port 22: Network is unreachable")
		}
		if row := originPlan(w.repo, "p", "github", w.s); !strings.Contains(row.Detail, "GitHub does not answer") {
			t.Fatalf("%+v", row)
		}
	})
	t.Run("a remote forgejo elsewhere", func(t *testing.T) {
		w := newOriginWorld(t)
		rollGit(t, w.repo, "remote", "add", "forgejo", filepath.Join(w.root, "elsewhere.git"))
		if row := originPlan(w.repo, "p", "github", w.s); row.State != "refused" || !strings.Contains(row.Detail, "remote forgejo exists") {
			t.Fatalf("%+v", row)
		}
	})
}

// The command itself: -n plans in JSON and changes nothing; -y switches.
func TestOriginCommandPlanThenSwitch(t *testing.T) {
	w := newOriginWorld(t)
	words := []string{"origin", "github", w.repo, "--owner", "octo", "--work", "work", "--org", "copies"}
	var out bytes.Buffer
	if err := runCheckouts(cli.Options{JSON: true, DryRun: true, Rest: words}, &out); err != nil {
		t.Fatal(err)
	}
	var r OriginReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	if !r.DryRun || len(r.Checkouts) != 1 || r.Checkouts[0].State != "switch" || originRemote(t, w.repo, "origin") != w.work() {
		t.Fatalf("plan: %+v", r)
	}
	out.Reset()
	if err := runCheckouts(cli.Options{Yes: true, Rest: words}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "switched") || originRemote(t, w.repo, "origin") != w.gh() {
		t.Fatalf("switch: %s", out.String())
	}
	out.Reset()
	if err := runCheckouts(cli.Options{Rest: []string{"origin", w.repo, "--owner", "octo", "--work", "work", "--org", "copies"}}, &out); err != nil || !strings.Contains(out.String(), "kept      github") {
		t.Fatalf("the look: %v %s", err, out.String())
	}
}

// GitHub down, a checkout still on the working repository (archived since
// the repository follows GitHub): it goes to Forgejo's copy of GitHub, the
// old address kept as the remote forgejo. Without a copy (the repository
// is not on GitHub) it stays; with commits the copy lacks it refuses.
func TestOriginMirrorMovesAWorkingRepositoryCheckout(t *testing.T) {
	w := newOriginWorld(t)
	// GitHub moved on after the working repository was archived.
	other := filepath.Join(w.root, "other")
	rollGit(t, w.root, "clone", "-q", w.gh(), other)
	originCommit(t, other, "after-archive")
	rollGit(t, other, "push", "-q", "origin", "main")
	rollGit(t, other, "push", "-q", w.mirror(), "main")
	newest := rollGit(t, other, "rev-parse", "HEAD")

	plan := originPlan(w.repo, "~/src/app", "mirror", w.s)
	if plan.State != "switch" || plan.Kind != "forgejo" || plan.To != w.mirror() {
		t.Fatalf("plan: %+v", plan)
	}
	done := originAct(w.repo, plan, "mirror")
	if done.State != "switched" || originRemote(t, w.repo, "origin") != w.mirror() || originRemote(t, w.repo, "forgejo") != w.work() {
		t.Fatalf("switch: %+v", done)
	}
	if got := rollGit(t, w.repo, "rev-parse", "refs/remotes/origin/main"); got != newest {
		t.Errorf("origin/main is %s, not the copy's %s", got, newest)
	}

	t.Run("no copy: not on GitHub", func(t *testing.T) {
		w := newOriginWorld(t)
		if err := os.RemoveAll(w.mirror()); err != nil {
			t.Fatal(err)
		}
		if row := originPlan(w.repo, "p", "mirror", w.s); row.State != "kept" || !strings.Contains(row.Detail, "not on GitHub") {
			t.Fatalf("%+v", row)
		}
	})
	t.Run("commits the copy lacks", func(t *testing.T) {
		w := newOriginWorld(t)
		originCommit(t, w.repo, "only-on-forgejo")
		rollGit(t, w.repo, "push", "-q", "origin", "main")
		if row := originPlan(w.repo, "p", "mirror", w.s); row.State != "refused" || !strings.Contains(row.Detail, "lmice github push app") {
			t.Fatalf("%+v", row)
		}
	})
}

// The look names a checkout on an archived working repository as on an old
// remote, with the command that moves it; a live one stays as it was.
func TestOriginLookNamesAnArchivedWorkingRepository(t *testing.T) {
	w := newOriginWorld(t)
	r := OriginReport{Device: "box", Checkouts: []OriginRow{originPlan(w.repo, "~/src/app", "", w.s)}}
	originMarkOld(&r, w.s)
	if r.Checkouts[0].State != "kept" {
		t.Fatalf("nothing archived known: %+v", r.Checkouts[0])
	}
	w.s.Archived = map[string]bool{"app": true}
	originMarkOld(&r, w.s)
	if c := r.Checkouts[0]; c.State != "old" || !strings.Contains(c.Detail, "on an old remote") || !strings.Contains(c.Detail, "lmice checkouts origin github -d box -y") {
		t.Fatalf("archived: %+v", c)
	}
	if got := ghpArchivedRepos([]byte(`[{"name":"app","archived":true},{"name":"tool","archived":false}]`)); len(got) != 1 || got[0] != "app" {
		t.Errorf("archived names: %q", got)
	}
}
