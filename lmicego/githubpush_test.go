package main

import (
	"encoding/json"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const ghpTestSettings = `# lmice github: copies of these owners' GitHub repositories (ADR 0076).
owners = ["octo"]
forks = ["kept"]
skip = ["never"]

[forgejo]
url = "http://forgejo.example:3000"
ssh = "git@forgejo"
org = "github-octo"
work = "team"
`

func TestGitHubSettingsReadTheMirrorsFileAndItsWorkOrganization(t *testing.T) {
	c, err := ghpParseConfig(ghpTestSettings)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.Owners, ",") != "octo" || c.Work != "team" || c.ForgejoSSH != "git@forgejo" || c.ForgejoURL != "http://forgejo.example:3000" {
		t.Fatalf("read %+v", c)
	}
	for _, bad := range []struct{ text, says string }{
		{strings.Replace(ghpTestSettings, "work = \"team\"\n", "", 1), `add work = "ORG"`},
		{strings.Replace(ghpTestSettings, `work = "team"`, `work = "../x"`, 1), "not an organization name"},
		{strings.Replace(ghpTestSettings, `work = "team"`, `work = "GitHub-Octo"`, 1), "is not org (github-octo)"},
		{strings.Replace(ghpTestSettings, `owners = ["octo"]`, `owners = []`, 1), "at least one owner"},
		{strings.Replace(ghpTestSettings, `owners = ["octo"]`, `owners = ["a b"]`, 1), "not a GitHub user"},
		{strings.Replace(ghpTestSettings, `ssh = "git@forgejo"`, `ssh = "-oProxyCommand=x"`, 1), "[forgejo] needs"},
		{ghpTestSettings + "token = \"x\"\n", "[forgejo] does not have: token"},
		{ghpTestSettings + "[other]\n", "a table it does not have"},
	} {
		if _, err := ghpParseConfig(bad.text); err == nil || !strings.Contains(err.Error(), bad.says) {
			t.Errorf("%q: %v, want %q", bad.says, err, bad.says)
		}
	}
	for _, name := range []string{"main", "feature/x", "v1.2"} {
		if !ghpBranchName(name) {
			t.Errorf("%s refused", name)
		}
	}
	for _, name := range []string{"", "-f", "a..b", "/x", "x/", "a b", "x.lock", "a;b", "HEAD~1"} {
		if ghpBranchName(name) {
			t.Errorf("%q taken as a branch", name)
		}
	}
}

// With github.toml's top-level ssh, git reaches GitHub over SSH; without
// it, over HTTPS as before. Forgejo's side is the same either way.
func TestGitHubOverSSHWhenTheSettingsSaySo(t *testing.T) {
	c, err := ghpParseConfig(ghpTestSettings)
	if err != nil {
		t.Fatal(err)
	}
	if got := ghpRemoteURL(c, "github", "octo", "app"); got != "https://github.com/octo/app.git" {
		t.Errorf("without ssh: %s", got)
	}
	withSSH := `ssh = "git@github-push"` + "\n" + ghpTestSettings
	c, err = ghpParseConfig(withSSH)
	if err != nil {
		t.Fatal(err)
	}
	if c.GitHubSSH != "git@github-push" || c.ForgejoSSH != "git@forgejo" {
		t.Fatalf("read %+v", c)
	}
	if got := ghpRemoteURL(c, "github", "octo", "app"); got != "git@github-push:octo/app.git" {
		t.Errorf("with ssh: %s", got)
	}
	if got := ghpRemoteURL(c, "forgejo", "octo", "app"); got != "git@forgejo:team/app.git" {
		t.Errorf("forgejo with ssh: %s", got)
	}
	if _, err := ghpParseConfig(`ssh = "git@github.com"` + "\n" + ghpTestSettings); err != nil {
		t.Errorf("git@github.com refused: %v", err)
	}
	for _, bad := range []string{`"-oProxyCommand=x"`, `"git@github .com"`, `"git@github.com'"`, `"git@github.com\""`, `"git@github.com;id"`, `"git@github.com:x"`, `"$(id)"`, `""`, `1`} {
		if _, err := ghpParseConfig("ssh = " + bad + "\n" + ghpTestSettings); err == nil || !strings.Contains(err.Error(), "ssh is where git reaches GitHub") {
			t.Errorf("ssh = %s: %v", bad, err)
		}
	}
}

// ghpWorld is a Forgejo and a GitHub as folders of bare repositories, and
// a home with github.toml.
type ghpWorld struct {
	root, home string
}

func (w ghpWorld) remote(side, name string) string {
	return filepath.Join(w.root, side, name+".git")
}

// commit makes a commit in a fresh clone of side's NAME and pushes branch.
func (w ghpWorld) commit(t *testing.T, side, name, branch, file string) {
	t.Helper()
	work := filepath.Join(w.root, "work", side+"-"+name+"-"+branch+"-"+file)
	gitIn(t, w.root, "clone", "-q", w.remote(side, name), work)
	if out := gitIn(t, work, "branch", "-r", "--list", "origin/"+branch); out != "" {
		gitIn(t, work, "checkout", "-q", branch)
	} else {
		gitIn(t, work, "checkout", "-q", "-b", branch)
	}
	if err := os.WriteFile(filepath.Join(work, file), []byte(file), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, work, "add", file)
	gitIn(t, work, "commit", "-q", "-m", file)
	gitIn(t, work, "push", "-q", "origin", branch)
}

// copyTo pushes every branch of side's NAME to other's (the same history).
func (w ghpWorld) copyTo(t *testing.T, name string) {
	t.Helper()
	gitIn(t, w.remote("forgejo", name), "push", "-q", w.remote("github", name), "refs/heads/*:refs/heads/*")
}

func (w ghpWorld) head(t *testing.T, side, name, branch string) string {
	t.Helper()
	out := gitIn(t, w.root, "ls-remote", w.remote(side, name), "refs/heads/"+branch)
	sha, _, _ := strings.Cut(out, "\t")
	return sha
}

// newGHPWorld: alpha the same on both; beta two commits ahead on Forgejo's
// main and a branch feature only there; gamma diverged; onlyhere on
// Forgejo alone.
func newGHPWorld(t *testing.T) ghpWorld {
	t.Helper()
	w := ghpWorld{root: t.TempDir()}
	w.home = filepath.Join(w.root, "home")
	setTestHome(t, w.home)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(w.root, "events.jsonl"))
	for k, v := range map[string]string{"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"} {
		t.Setenv(k, v)
	}
	if err := os.MkdirAll(filepath.Join(w.home, ".config", "linuxmice"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.home, ghpSettings), []byte(ghpTestSettings), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alpha", "beta", "gamma", "onlyhere"} {
		for _, side := range []string{"forgejo", "github"} {
			gitIn(t, w.root, "init", "-q", "--bare", "-b", "main", w.remote(side, name))
		}
		w.commit(t, "forgejo", name, "main", "first")
		w.copyTo(t, name)
	}
	w.commit(t, "forgejo", "beta", "main", "second")
	w.commit(t, "forgejo", "beta", "main", "third")
	w.commit(t, "forgejo", "beta", "feature", "fourth")
	w.commit(t, "forgejo", "gamma", "main", "forgejo-side")
	w.commit(t, "github", "gamma", "main", "github-side")
	githubRemoteURL = func(_ ghpConfig, side, owner, name string) string {
		if owner != "octo" {
			t.Errorf("owner %q", owner)
		}
		return w.remote(side, name)
	}
	githubForgejoRepos = func(c ghpConfig, _ string) ([]string, error) {
		if c.Work != "team" {
			t.Errorf("listed %q", c.Work)
		}
		return []string{"alpha", "beta", "gamma", "onlyhere", "../evil"}, nil
	}
	githubGitHubRepos = func(owner string) ([]string, error) { return []string{"alpha", "Beta", "gamma", "unrelated"}, nil }
	// No integration answers unless a test gives one: the machine's own
	// rules tool is never asked.
	empty, oldComponents := t.TempDir(), componentsDir
	componentsDir = func() string { return empty }
	t.Cleanup(func() { componentsDir = oldComponents })
	t.Cleanup(func() {
		githubRemoteURL = func(ghpConfig, string, string, string) string { return "/nonexistent/a-test-reached-a-remote" }
		githubForgejoRepos = func(ghpConfig, string) ([]string, error) { return nil, errors.New("a test listed Forgejo") }
		githubGitHubRepos = func(string) ([]string, error) { return nil, errors.New("a test listed GitHub") }
	})
	return w
}

func ghpRun(t *testing.T, opts cli.Options, words ...string) (string, error) {
	t.Helper()
	opts.Rest = append([]string{}, words...)
	var out strings.Builder
	err := runGitHub(opts, &out)
	return out.String(), err
}

func TestGitHubStatusSaysWhatForgejoHasThatGitHubLacks(t *testing.T) {
	w := newGHPWorld(t)
	out, err := ghpRun(t, cli.Options{JSON: true}, "status")
	if !errors.Is(err, cli.ErrFound) {
		t.Fatalf("exit: %v\n%s", err, out)
	}
	var st GitHubStatus
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatal(err)
	}
	if st.SchemaVersion != ghpSchema || st.Work != "team" || st.ToPush != 1 || len(st.Repos) != 3 || strings.Join(st.ForgejoOnly, ",") != "onlyhere" {
		t.Fatalf("status %+v", st)
	}
	byName := map[string]GitHubRepoState{}
	for _, r := range st.Repos {
		byName[r.Name] = r
	}
	if r := byName["alpha"]; r.State != "same" || len(r.Branches) != 1 || r.Branches[0].State != "same" {
		t.Errorf("alpha %+v", r)
	}
	beta := byName["beta"]
	if beta.State != "to-push" || beta.ToPush != 1 || !strings.Contains(beta.Detail, "lmice github push beta --branch feature") {
		t.Errorf("beta %+v", beta)
	}
	for _, b := range beta.Branches {
		if b.Name == "main" && (b.State != "ahead" || b.Ahead != 2 || b.Behind != 0) || b.Name == "feature" && b.State != "new" {
			t.Errorf("beta's %+v", b)
		}
	}
	if g := byName["gamma"]; g.State != "check" || g.Branches[0].State != "diverged" || g.Branches[0].Ahead != 1 || g.Branches[0].Behind != 1 {
		t.Errorf("gamma %+v", g)
	}
	// A repository the same on both is never fetched: only those that differ
	// get a copy.
	if _, err := os.Stat(filepath.Join(w.home, ghpState, "octo", "alpha.git")); err == nil {
		t.Error("alpha was fetched")
	}
	text, _ := ghpRun(t, cli.Options{}, "status")
	for _, want := range []string{"1 of 3 repositories in team have something to push", "beta", "main", "2 on Forgejo only", "gamma", "1 more the same", "Only on Forgejo", "onlyhere", "lmice github push REPO -n"} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
}

func TestGitHubPushShowsThePlanAsksAndSendsFastForwardsOnly(t *testing.T) {
	w := newGHPWorld(t)
	before := w.head(t, "github", "beta", "main")
	out, err := ghpRun(t, cli.Options{DryRun: true}, "push", "beta")
	if !errors.Is(err, cli.ErrPlanned) || !strings.Contains(out, "main to github.com/octo/beta") || !strings.Contains(out, "held: feature: only on Forgejo") {
		t.Fatalf("plan: %v\n%s", err, out)
	}
	// No terminal and no -y: exit 3, nothing sent.
	if _, err := ghpRun(t, cli.Options{}, "push", "beta"); !errors.Is(err, cli.ErrNeedsApproval) {
		t.Fatalf("without -y: %v", err)
	}
	if w.head(t, "github", "beta", "main") != before {
		t.Fatal("a plan pushed")
	}
	out, err = ghpRun(t, cli.Options{Yes: true, JSON: true}, "push", "beta")
	if err != nil {
		t.Fatalf("push: %v\n%s", err, out)
	}
	var r GitHubPushReport
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Pushes) != 1 || r.Pushes[0].Result != "pushed" || strings.Join(r.Pushes[0].Branches, ",") != "main" {
		t.Fatalf("report %+v", r)
	}
	if w.head(t, "github", "beta", "main") != w.head(t, "forgejo", "beta", "main") {
		t.Fatal("main not on GitHub")
	}
	if w.head(t, "github", "beta", "feature") != "" {
		t.Fatal("a branch not named went")
	}
	// Named, a new branch goes.
	if out, err := ghpRun(t, cli.Options{Yes: true}, "push", "octo/beta", "--branch", "feature"); err != nil || !strings.Contains(out, "1 of 1 pushed") {
		t.Fatalf("branch: %v\n%s", err, out)
	}
	if w.head(t, "github", "beta", "feature") != w.head(t, "forgejo", "beta", "feature") {
		t.Fatal("feature not on GitHub")
	}
	// Diverged is never forced: said, exit 1, GitHub as it was.
	gammaBefore := w.head(t, "github", "gamma", "main")
	out, err = ghpRun(t, cli.Options{Yes: true}, "push", "gamma")
	if err == nil || !strings.Contains(err.Error(), "diverged") || !strings.Contains(out, "never forced") {
		t.Fatalf("gamma: %v\n%s", err, out)
	}
	if w.head(t, "github", "gamma", "main") != gammaBefore {
		t.Fatal("a diverged branch was pushed")
	}
	// Nothing left: --all says so.
	if out, err := ghpRun(t, cli.Options{Yes: true}, "push", "--all"); err != nil || !strings.Contains(out, "nothing to push") || !strings.Contains(out, "gamma") {
		t.Fatalf("all: %v\n%s", err, out)
	}
	// What went is in the change log.
	log, _ := os.ReadFile(filepath.Join(w.root, "events.jsonl"))
	if !strings.Contains(string(log), "github.push") {
		t.Errorf("change log: %s", log)
	}
}

// The push goes through git's own push, so the global pre-push hook (the
// push check) runs; LMICE_GUARD=allow in lmice's own surroundings never
// A repository whose rules keep it off GitHub is never offered a GitHub
// copy (gh repo create): the rules integration is asked with a bare copy of
// its Forgejo branches.
func TestGitHubStatusOffersNoCopyOfARepositoryItsRulesKeepOff(t *testing.T) {
	w := newGHPWorld(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "r.toml"), []byte("id = \"test.rules\"\n[bridge]\ncommand = \"rulestool\"\n[bridge.capabilities]\n\"git.rules.where\" = [\"rules\", \"check\", \"--format\", \"json\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(w.home, ".local", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	// The program as findProgram finds it: on a Windows PC a program is its
	// .exe (no execute bit), elsewhere the file with its execute bit. The
	// integration itself is runIntegration's stand-in below.
	tool := "rulestool"
	if runtime.GOOS == "windows" {
		tool += ".exe"
	}
	if err := os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldDir, oldRun := componentsDir, runIntegration
	t.Cleanup(func() { componentsDir, runIntegration = oldDir, oldRun })
	componentsDir = func() string { return dir }
	var asked []string
	runIntegration = func(program string, args []string, _ time.Duration) ([]byte, error) {
		asked = args
		return []byte(`{"outcome":"success","data":{"rule":"private","remote_allowed":false}}`), nil
	}
	out, err := ghpRun(t, cli.Options{JSON: true}, "status")
	if !errors.Is(err, cli.ErrFound) {
		t.Fatalf("exit: %v\n%s", err, out)
	}
	var st GitHubStatus
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatal(err)
	}
	if len(st.ForgejoOnly) != 0 || strings.Join(st.KeptOff, ",") != "onlyhere" {
		t.Fatalf("status %+v", st)
	}
	copyDir := filepath.Join(w.home, ghpState, "team", "onlyhere.git")
	if strings.Join(asked, " ") != "rules check --format json --repo "+copyDir+" github "+w.remote("github", "onlyhere") {
		t.Fatalf("asked %q", asked)
	}
	text, _ := ghpRun(t, cli.Options{}, "status")
	if strings.Contains(text, "gh repo create") || !strings.Contains(text, "kept off GitHub by their rules: onlyhere") {
		t.Fatalf("text:\n%s", text)
	}
	// A rule that allows GitHub keeps the suggestion.
	runIntegration = func(string, []string, time.Duration) ([]byte, error) {
		return []byte(`{"outcome":"success","data":{"remote_allowed":true}}`), nil
	}
	if text, _ := ghpRun(t, cli.Options{}, "status"); !strings.Contains(text, "gh repo create OWNER/NAME --private makes one): onlyhere") {
		t.Fatalf("allowed:\n%s", text)
	}
}

// status --branches (what Attention reads) compares the branches as status
// does and asks the rules about no repository only on Forgejo.
func TestGitHubStatusBranchesAsksNoRules(t *testing.T) {
	w := newGHPWorld(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "r.toml"), []byte("id = \"test.rules\"\n[bridge]\ncommand = \"rulestool\"\n[bridge.capabilities]\n\"git.rules.where\" = [\"rules\", \"check\", \"--format\", \"json\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(w.home, ".local", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	tool := "rulestool"
	if runtime.GOOS == "windows" {
		tool += ".exe"
	}
	if err := os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldDir, oldRun := componentsDir, runIntegration
	t.Cleanup(func() { componentsDir, runIntegration = oldDir, oldRun })
	componentsDir = func() string { return dir }
	runIntegration = func(string, []string, time.Duration) ([]byte, error) {
		t.Error("the rules were asked")
		return nil, errors.New("asked")
	}
	out, err := ghpRun(t, cli.Options{JSON: true}, "status", "--branches")
	if !errors.Is(err, cli.ErrFound) {
		t.Fatalf("exit: %v\n%s", err, out)
	}
	var st GitHubStatus
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatal(err)
	}
	if st.ToPush != 1 || len(st.Repos) != 3 || len(st.ForgejoOnly) != 0 || len(st.KeptOff) != 0 || st.Releases != nil {
		t.Fatalf("status %+v", st)
	}
	if _, err := os.Stat(filepath.Join(w.home, ghpState, "team", "onlyhere.git")); err == nil {
		t.Error("onlyhere was fetched")
	}
	if _, err := ghpRun(t, cli.Options{}, "status", "--branches", "x"); err == nil || !strings.Contains(err.Error(), "takes no words") {
		t.Fatalf("extra word: %v", err)
	}
}

// reaches it, and a refusal is said with the hook's words.
func TestGitHubPushGoesThroughThePushCheckAndNeverAroundIt(t *testing.T) {
	needsPOSIXShell(t)
	w := newGHPWorld(t)
	hooks := filepath.Join(w.root, "hooks")
	if err := os.MkdirAll(hooks, 0o755); err != nil {
		t.Fatal(err)
	}
	hook := "#!/bin/sh\n[ \"$LMICE_GUARD\" = allow ] && exit 0\necho 'refused by the push check: a test' >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(hooks, "pre-push"), []byte(hook), 0o755); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(w.root, "gitconfig")
	if err := os.WriteFile(config, []byte("[core]\n\thooksPath = "+hooks+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", config)
	t.Setenv("LMICE_GUARD", "allow")
	before := w.head(t, "github", "beta", "main")
	out, err := ghpRun(t, cli.Options{Yes: true}, "push", "beta")
	if err == nil || !strings.Contains(err.Error(), "refused by the push check") || !strings.Contains(out, "refused") {
		t.Fatalf("hook: %v\n%s", err, out)
	}
	if w.head(t, "github", "beta", "main") != before {
		t.Fatal("pushed past the push check")
	}
}

func TestGitHubPushRefusesWhatItCannotRead(t *testing.T) {
	newGHPWorld(t)
	for _, c := range []struct {
		words []string
		says  string
	}{
		{[]string{"bogus"}, `unknown subcommand "bogus"`},
		{[]string{"schedule"}, "lmice github schedule on|off"},
		{[]string{"push"}, "needs a repository, --all, or --releases"},
		{[]string{"push", "--all", "beta"}, "takes no repository"},
		{[]string{"push", "beta", "--branch", "-f"}, "not a branch name"},
		{[]string{"push", "beta", "--force"}, "not an option it takes"},
		{[]string{"push", "../x"}, "not a repository name"},
		{[]string{"status", "x"}, "takes no words"},
	} {
		if _, err := ghpRun(t, cli.Options{}, c.words...); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%v: %v, want %q", c.words, err, c.says)
		}
	}
	if _, err := ghpRun(t, cli.Options{Devices: []string{"elsewhere"}}, "status"); err == nil || !strings.Contains(err.Error(), "run it on elsewhere") {
		t.Errorf("-d: %v", err)
	}
	// A repository not on Forgejo is said, not pushed.
	if _, err := ghpRun(t, cli.Options{Yes: true}, "push", "missing"); err == nil || !strings.Contains(err.Error(), "Forgejo team/missing") {
		t.Errorf("missing: %v", err)
	}
	// No github.toml here: where to run it.
	os.Remove(filepath.Join(os.Getenv("HOME"), ghpSettings))
	if _, err := ghpRun(t, cli.Options{}, "status"); err == nil || !strings.Contains(err.Error(), "the machine whose gh is signed in") {
		t.Errorf("no settings: %v", err)
	}
}

func TestGhpRejectedReachesTheError(t *testing.T) {
	stdout := "To https://example.com/o/r.git\n!\trefs/heads/main:refs/heads/main\t[remote rejected] (refusing to update workflow without `workflow` scope)\nDone\n"
	why := ghpWhy("error: failed to push some refs to 'https://example.com/o/r.git'\n"+ghpRejected(stdout), nil)
	if !strings.Contains(why, "workflow` scope") {
		t.Fatalf("the remote's reason is missing: %q", why)
	}
}

func TestGitHubPushABranchHeldOnPurposeIsNoFailure(t *testing.T) {
	if ghpHeldAgainst([]string{"side: only on Forgejo; it goes when named (--branch side)", "old: only on GitHub, nothing to push"}) {
		t.Error("branches held on purpose do not stand in the way")
	}
	if !ghpHeldAgainst([]string{"main: diverged (1 on Forgejo only, 1 on GitHub only); never forced: merge on Forgejo first"}) {
		t.Error("a diverged branch does")
	}
}

// An archived working repository follows GitHub (ADR 0140): status leaves
// it out.
func TestGitHubStatusLeavesOutArchivedRepositories(t *testing.T) {
	got := ghpLiveRepos([]byte(`[{"name":"app","archived":true},{"name":"tool","archived":false},{"name":"plain"}]`))
	if strings.Join(got, ",") != "tool,plain" {
		t.Fatalf("%q", got)
	}
}
