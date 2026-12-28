package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// runToolsHere replaces how lmice tools reaches a device: every script
// runs here with sh, with env added to this test's environment, whatever
// device it names. Nothing reaches another machine.
func runToolsHere(t *testing.T, env ...string) {
	t.Helper()
	old := toolsRunVar
	t.Cleanup(func() { toolsRunVar = old })
	toolsRunVar = func(_ *toolsFleet, _ string, script string, _ time.Duration) (bool, string, *toolsUnreached) {
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		return err == nil, string(out), nil
	}
}

// forgejoRegistry is a fleet's Forgejo registry, and a GitHub releases
// repository when github is not empty.
func forgejoRegistry(github string) relRegistry {
	return relRegistry{host: "release-host", url: "http://forgejo.example:3000", owner: "owner", github: github, api: githubAPI}
}

// githubOnlyRegistry is a fleet with GitHub releases alone, read through api.
func githubOnlyRegistry(t *testing.T, api string) relRegistry {
	t.Helper()
	r := relRegistry{host: "head", github: "o/r", api: api}
	if err := r.check(); err != nil {
		t.Fatal(err)
	}
	return r
}

// homeWithGitHubToken is a HOME holding a GitHub releases token.
func homeWithGitHubToken(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".config/linuxmice"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".config/linuxmice/github-releases-token"), []byte("secret-test-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return home
}

func TestPublishPrunesWithTheHostsLmiceAndSaysAFailure(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	bin := filepath.Join(home, ".local/bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	runToolsHere(t, "HOME="+home)
	answer := func(body string) PublishReport {
		if err := os.WriteFile(filepath.Join(bin, "lmice"), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		var r PublishReport
		pruneAfterPublish(&toolsFleet{}, "release-host", "lmice", &r)
		if r.Pruned == nil {
			t.Fatal("no prune state")
		}
		return r
	}
	if r := answer(`[ "$*" = "--yes tools prune lmice" ] || exit 9; echo "removed 3 old release(s)"; echo "  lmice 3 removed"`); *r.Pruned != "removed 3 old release(s)" || r.Detail != "" {
		t.Fatalf("%q %q", *r.Pruned, r.Detail)
	}
	if r := answer(`echo "error: HTTP 403"; exit 1`); *r.Pruned != "failed: error: HTTP 403" || !strings.Contains(r.Detail, "its older releases stay in the registry") {
		t.Fatalf("%q %q", *r.Pruned, r.Detail)
	}
}

func TestLmiceOnAMacOrWindowsIsItsGoPartFromTheRelease(t *testing.T) {
	if !goOnlyTarget("lmice", "darwin-arm64") || !goOnlyTarget("lmice", "windows-x86_64") {
		t.Error("lmice on a Mac or Windows is not its Go part alone")
	}
	if goOnlyTarget("lmice", "linux-x86_64") || goOnlyTarget("micedale", "darwin-arm64") {
		t.Error("a Go part alone where it is not")
	}
}

func TestARecipeSaysWhetherItIsBuiltForWindows(t *testing.T) {
	toolsTestHome(t)
	all := "linux-x86_64 darwin-arm64 windows-x86_64"
	if got := strings.Join(targetsOf(namedRecipe(t, toolCatalog(), "lmice")), " "); got != all {
		t.Errorf("lmice: %s", got)
	}
	if got := strings.Join(targetsOf(namedRecipe(t, toolCatalog(), "micedale")), " "); got != strings.Join(releaseTargetList, " ") {
		t.Errorf("micedale: %s", got)
	}
	// An integration's recipe from its component file says it itself.
	c, err := componentTools("[bridge]\n[[bridge.tool]]\nname = \"demo\"\nbinary = \"~/.local/bin/demo\"\nrepo = \"~/x\"\nwindows = true\n")
	if err != nil || len(c.tools) != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	if got := strings.Join(targetsOf(c.tools[0]), " "); got != all {
		t.Errorf("demo: %s", got)
	}
	// A Windows PC is never a target `tools install` reads from uname.
	if got := releaseTargetOf("Windows_NT", "x86_64"); got != "" {
		t.Errorf("Windows_NT: %q", got)
	}
}

// lmice on a Mac and lmice.exe say when their commit was made, as the
// Rust lmice does, so health and Attention can tell an older build
// (a Go build that reports none has its age go unseen).
func TestTheGoOnlyBuildsCarryTheirCommitTime(t *testing.T) {
	toolsTestHome(t)
	recipe := namedRecipe(t, toolCatalog(), "lmice")
	for _, target := range []string{"windows", "darwin"} {
		_, rest, ok := strings.Cut(recipe.Release, `"$GOOS" = `+target+" ]")
		part, _, _ := strings.Cut(rest, "exit 0")
		if !ok || !strings.Contains(part, "-X main.Committed=$c") {
			t.Errorf("%s: %s", target, part)
		}
	}
	script := publishScript(forgejoRegistry(""), recipe, "")
	defined := strings.Index(script, "c=$(git log -1 --format=%ct)")
	if defined < 0 || defined > strings.Index(script, "main.Committed") {
		t.Fatal(script)
	}
}

// A release is built only after the tool's own tests pass on the
// release host; lmice's are the Go part's with PowerShell required
// (so the Windows scripts' check cannot be skipped there).
func TestAFailingReleaseCheckStopsThePublishBeforeAnyBuild(t *testing.T) {
	toolsTestHome(t)
	recipe := namedRecipe(t, toolCatalog(), "lmice")
	check := recipe.Check
	if !strings.HasPrefix(check, "(cd lmicego && go run ./cmd/owner-words && ") || !strings.Contains(check, "LMICE_REQUIRE_PWSH=1 tools/go-test.sh lmicego") || strings.Contains(check, "cargo") {
		t.Fatal(check)
	}
	micedale := namedRecipe(t, toolCatalog(), "micedale").Check
	if !strings.HasPrefix(micedale, "(cd lmicego && go run ./cmd/owner-words) && ") || !strings.Contains(micedale, "go test") {
		t.Fatal(micedale)
	}
	script := publishScript(forgejoRegistry(""), recipe, "")
	step := strings.Index(script, check)
	if step < 0 {
		t.Fatal("the check is not in the script")
	}
	if strings.Index(script, `echo "version=$v"`) > step || step > strings.Index(script, "for target in") {
		t.Fatal(script)
	}
	// A tool without a check publishes as before.
	if checkStep("") != "" {
		t.Fatal("a step for no check")
	}

	work := t.TempDir()
	run := func(check string) (int, string) {
		cmd := exec.Command("sh", "-c", "set -eu\n"+checkStep(check)+"echo built")
		cmd.Env = append(os.Environ(), "work="+work)
		out, _ := cmd.Output()
		return cmd.ProcessState.ExitCode(), string(out)
	}
	if code, out := run("echo ok"); code != 0 || out != "built\n" {
		t.Fatalf("%d %q", code, out)
	}
	code, out := run("echo '--- FAIL: TestX'; echo FAIL; exit 1")
	if code != 4 || !strings.HasPrefix(out, "error=the release check failed on ") {
		t.Fatalf("%d %q", code, out)
	}
	if !strings.Contains(out, "--- FAIL: TestX FAIL") {
		t.Fatal(out)
	}
	for _, line := range strings.Split(out, "\n") {
		if line == "built" {
			t.Fatal(out)
		}
	}
	// Modules missing from the cache: the error names go mod download.
	if _, out := run("echo 'go: example.com/m@v1.0.0: module lookup disabled by GOPROXY=off'; exit 1"); !strings.Contains(out, "run go mod download in its checkout") {
		t.Fatal(out)
	}
	if _, out := run("exit 1"); strings.Contains(out, "go mod download") {
		t.Fatal(out)
	}
	// A failing test far above the last lines is still named.
	if _, out := run("echo '--- FAIL: TestFar (0.01s)'; for i in $(seq 30); do echo noise; done; exit 1"); !strings.Contains(out, "--- FAIL: TestFar (0.01s)") {
		t.Fatal(out)
	}
}

func TestAGitHubReleasesRepositoryIsCheckedBeforeUse(t *testing.T) {
	if !githubRepoName("owner/lmice-releases") {
		t.Error("a plain repository refused")
	}
	for _, bad := range []string{"owner", "owner/", "/name", "a/b/c", "o/.git", "o/n'x", "o/n x"} {
		if githubRepoName(bad) {
			t.Errorf("%q taken", bad)
		}
	}
	with := func(url, owner, github, api string) (relRegistry, error) {
		r := relRegistry{host: "head", url: url, owner: owner, github: github, api: api}
		return r, r.check()
	}
	// GitHub alone: read there; Forgejo and GitHub: read from Forgejo.
	alone, err := with("", "", "o/r", githubAPI)
	if err != nil || !alone.readsGitHub() || alone.source() != "GitHub o/r" {
		t.Errorf("GitHub alone: %+v %v", alone, err)
	}
	if both, err := with("http://f:3000", "o", "o/r", githubAPI); err != nil || both.readsGitHub() {
		t.Errorf("Forgejo and GitHub: %+v %v", both, err)
	}
	for _, bad := range [][4]string{
		{"", "", "", githubAPI},
		{"http://f:3000", "", "o/r", githubAPI},
		{"", "", "o/r;rm", githubAPI},
		{"", "", "o/r", "file:///etc"},
		{"", "", "o/r", "https://x/$(id)"},
	} {
		if _, err := with(bad[0], bad[1], bad[2], bad[3]); err == nil {
			t.Errorf("%q taken", bad)
		}
	}
}

func TestGitHubTagsNameOneToolAndItsVersionsNewestFirst(t *testing.T) {
	if got := releaseTagVersion("lmice-2026.11.17-abcdef1234", "lmice"); got != "2026.11.17-abcdef1234" {
		t.Errorf("%q", got)
	}
	for _, tag := range [][2]string{{"demo-cli-2026.11.17-ab", "demo"}, {"lmice-2026.11.17-xyz", "lmice"}, {"lmice2026.11.17-ab", "lmice"}} {
		if got := releaseTagVersion(tag[0], tag[1]); got != "" {
			t.Errorf("%s for %s: %q", tag[0], tag[1], got)
		}
	}
	api := "https://api.github.com"
	asset := func(id, name string) string {
		return `{"url":"` + api + `/repos/o/r/releases/assets/` + id + `","name":"` + name + `"}`
	}
	listing := `[{"tag_name":"lmice-2026.11.16-aaaa","created_at":"2026-11-16T10:00:00Z","assets":[` + asset("1", "lmice-2026.11.16-aaaa-linux-x86_64.tar.gz") + `]},` +
		`{"tag_name":"lmice-2026.11.17-bbbb","created_at":"2026-11-17T09:00:00Z","assets":[` + asset("2", "lmice-2026.11.17-bbbb-linux-x86_64.tar.gz") + `,` +
		// An address elsewhere is never asked with the token.
		`{"url":"https://elsewhere.example/repos/o/r/releases/assets/3","name":"lmice-2026.11.17-bbbb-linux-x86_64.tar.gz.sha256"}]},` +
		`{"tag_name":"micedale-2026.11.18-cccc","created_at":"2026-11-18T09:00:00Z","assets":[` + asset("4", "micedale-2026.11.18-cccc-linux-x86_64.tar.gz") + `]}]` + "\n[]\n"
	versions, assets, err := githubListedVersions(listing, "lmice", api, "o/r")
	if err != nil || strings.Join(versions, " ") != "2026.11.17-bbbb 2026.11.16-aaaa" {
		t.Fatalf("%q %v", versions, err)
	}
	// As GitHub answers for a builds-only repository: created_at is the
	// tag's commit, one date for all; published_at is the order, and
	// the listing may put an older release first.
	sameCommit := `[{"tag_name":"lmice-2026.11.18-dddd","created_at":"2026-11-17T18:11:07Z","published_at":"2026-11-18T17:58:51Z"},` +
		`{"tag_name":"lmice-2026.11.18-7777","created_at":"2026-11-17T18:11:07Z","published_at":"2026-11-18T19:23:09Z"}]` + "\n"
	if v, _, err := githubListedVersions(sameCommit, "lmice", api, "o/r"); err != nil || strings.Join(v, " ") != "2026.11.18-7777 2026.11.18-dddd" {
		t.Fatalf("%q %v", v, err)
	}
	var keys []string
	for k := range assets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if strings.Join(keys, " ") != "lmice-2026.11.16-aaaa-linux-x86_64.tar.gz lmice-2026.11.17-bbbb-linux-x86_64.tar.gz" {
		t.Fatalf("%q", keys)
	}
	registry := githubOnlyRegistry(t, api)
	fetch := registry.fetchCommand(assets, "lmice", "2026.11.17-bbbb", "lmice-2026.11.17-bbbb-linux-x86_64.tar.gz")
	if !strings.Contains(fetch, "Accept: application/octet-stream") || !strings.Contains(fetch, "/releases/assets/2'") {
		t.Fatal(fetch)
	}
	if got := registry.fetchCommand(assets, "lmice", "2026.11.17-bbbb", "lmice-2026.11.17-bbbb-linux-x86_64.tar.gz.sha256"); got != "" {
		t.Fatal(got)
	}
}

// seenRequest is a request the fake GitHub saw.
type seenRequest struct{ method, path, auth string }

// fakeGitHubAPI is a GitHub API on 127.0.0.1 (httptest): answer gives the
// status and body for a request (`@BASE@` in it becomes its own
// address); every request is kept. Never the real GitHub.
func fakeGitHubAPI(t *testing.T, answer func(method, path string) (int, string)) (string, func() []seenRequest) {
	t.Helper()
	var mu sync.Mutex
	var seen []seenRequest
	var base string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, seenRequest{r.Method, r.URL.RequestURI(), r.Header.Get("Authorization")})
		mu.Unlock()
		code, body := answer(r.Method, r.URL.RequestURI())
		w.WriteHeader(code)
		_, _ = w.Write([]byte(strings.ReplaceAll(body, "@BASE@", base)))
	}))
	t.Cleanup(server.Close)
	base = server.URL
	return base, func() []seenRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]seenRequest{}, seen...)
	}
}

// A head whose token GitHub refuses says so and where a new one goes,
// and the update's closing line (the one Attention shows) carries it.
func TestARefusedGitHubTokenIsNamed(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("no curl")
	}
	for code, want := range map[int]string{
		401: "error=GitHub refused the token in",
		403: "error=GitHub answered 403 for o/r",
		404: "error=GitHub answered 404 for o/r",
	} {
		base, _ := fakeGitHubAPI(t, func(string, string) (int, string) { return code, "{}" })
		home := homeWithGitHubToken(t)
		cmd := exec.Command("sh", "-c", githubOnlyRegistry(t, base).listingScript("lmice"))
		cmd.Env = append(os.Environ(), "HOME="+home)
		out, err := cmd.Output()
		text := string(out)
		if err == nil || !strings.Contains(text, want) || strings.Contains(text, "secret-test-token") {
			t.Errorf("%d: %v %s", code, err, text)
		}
	}
	if got := updateFailedLine([]string{"head: error=GitHub refused the token in /h/.config/linuxmice/github-releases-token (401: expired or revoked)"}); !strings.Contains(got, "GitHub refused the releases token, a new one goes in ~/.config/linuxmice/github-releases-token") {
		t.Error(got)
	}
	if got := updateFailedLine([]string{"head: something else"}); got != "not every tool was updated; a failed one's previous version is still active" {
		t.Error(got)
	}
}

// The listing a head reads its releases with, run against a fake
// GitHub: every page until an empty one, the token from its file in a
// header, never in the output.
func TestAHeadReadsTheGitHubListingPageByPage(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("no curl")
	}
	base, seen := fakeGitHubAPI(t, func(_, path string) (int, string) {
		if strings.HasSuffix(path, "page=1") {
			return 200, `[{"tag_name":"lmice-2026.11.17-bbbb","created_at":"2026-11-17T09:00:00Z","assets":[{"url":"@BASE@/repos/o/r/releases/assets/7","name":"lmice-2026.11.17-bbbb-linux-x86_64.tar.gz"}]}]`
		}
		return 200, "[\n]"
	})
	home := homeWithGitHubToken(t)
	registry := githubOnlyRegistry(t, base)
	cmd := exec.Command("sh", "-c", registry.listingScript("lmice"))
	cmd.Env = append(os.Environ(), "HOME="+home)
	out, err := cmd.Output()
	text := string(out)
	if err != nil || strings.Contains(text, "secret-test-token") {
		t.Fatalf("%v %s", err, text)
	}
	versions, assets, err := githubListedVersions(text, "lmice", base, "o/r")
	if err != nil || strings.Join(versions, " ") != "2026.11.17-bbbb" || len(assets) != 1 {
		t.Fatalf("%q %v %v", versions, assets, err)
	}
	requests := seen()
	if len(requests) != 2 {
		t.Fatalf("two pages, the second empty: %+v", requests)
	}
	for _, r := range requests {
		if r.auth != "Bearer secret-test-token" {
			t.Errorf("%+v", r)
		}
	}
	// No token file: gh's own is asked (a fake gh here, never the
	// machine's); without one either, it is said and nothing is asked.
	empty := filepath.Join(home, "empty")
	bin := filepath.Join(empty, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	withGh := func(answer string) string {
		if err := os.WriteFile(filepath.Join(bin, "gh"), []byte("#!/bin/sh\n"+answer+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", registry.readPrelude()+"cat \"$g\"; echo asked")
		cmd.Env = append(os.Environ(), "HOME="+empty, "PATH="+bin+":"+os.Getenv("PATH"))
		out, _ := cmd.Output()
		return string(out)
	}
	if text := withGh(`[ "$*" = 'auth token' ] && echo gh-test-token`); text != "Authorization: Bearer gh-test-token\nasked\n" {
		t.Fatalf("%q", text)
	}
	if text := withGh("exit 1"); !strings.Contains(text, "error=no token for the GitHub releases repository") || strings.Contains(text, "asked") {
		t.Fatal(text)
	}
}

// With Forgejo, publish never reaches GitHub, even where the fleet
// names a GitHub releases repository: no token read, no address of
// GitHub's in the script (the copy is `lmice github push --releases`).
func TestPublishWithForgejoMakesNoGitHubCall(t *testing.T) {
	toolsTestHome(t)
	for _, name := range []string{"lmice", "micedale"} {
		recipe := namedRecipe(t, toolCatalog(), name)
		plain := publishScript(forgejoRegistry(""), recipe, "")
		named := publishScript(forgejoRegistry("o/r"), recipe, "")
		if plain != named {
			t.Errorf("%s: the scripts differ", name)
		}
		for _, gone := range []string{"api.github.com", "$work/github", "gh auth", "github-releases-token", "github_put"} {
			if strings.Contains(named, gone) {
				t.Errorf("%s: %s", name, gone)
			}
		}
	}
}

// A commit published before by another recipe, or before recipes were
// recorded, is let go and built again; one published by the same recipe
// is left as it is. A refused delete stops the publish.
func TestAChangedRecipeBuildsAPublishedCommitAgain(t *testing.T) {
	state, bin := t.TempDir(), t.TempDir()
	calls := filepath.Join(t.TempDir(), "calls")
	if runtime.GOOS == "windows" {
		t.Skip("the publish script is sh")
	}
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte("#!/bin/sh\necho \"$*\" >> \""+calls+"\"; printf '%s' \"${CODE:-204}\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	recipe := toolRecipe{Name: "tool-a", Release: "go build"}
	build := "true"
	run := func(r toolRecipe, code string) (int, string) {
		t.Helper()
		os.Remove(calls)
		cmd := exec.Command("sh", "-c", "set -eu\nv=2026.12.06-abcdef0123\n"+recipeStep(r)+"echo built\n$BUILD\n"+recipeLetGo(forgejoRegistry(""), r)+recipeDone)
		cmd.Env = append(os.Environ(), "XDG_STATE_HOME="+state, "PATH="+bin+":"+os.Getenv("PATH"), "CODE="+code, "h=/dev/null", "BUILD="+build)
		out, _ := cmd.Output()
		return cmd.ProcessState.ExitCode(), string(out)
	}
	// Never recorded: built again, then recorded.
	if code, out := run(recipe, "204"); code != 0 || out != "built\nrebuilt=2026.12.06-abcdef0123\n" {
		t.Fatalf("%d %q", code, out)
	}
	if b, _ := os.ReadFile(calls); !strings.Contains(string(b), "-X DELETE") || !strings.Contains(string(b), "/api/v1/packages/owner/generic/tool-a/2026.12.06-abcdef0123") {
		t.Fatalf("%s", b)
	}
	if b, _ := os.ReadFile(filepath.Join(state, "linuxmice/released/tool-a/2026.12.06-abcdef0123")); strings.TrimSpace(string(b)) != recipeHash(recipe) {
		t.Fatalf("%q", b)
	}
	// The same recipe: nothing asked of the registry.
	if code, out := run(recipe, "204"); code != 0 || out != "built\n" {
		t.Fatalf("%d %q", code, out)
	}
	if _, err := os.Stat(calls); err == nil {
		t.Fatal("the registry was asked")
	}
	// Another recipe (here a Windows target more): built again.
	changed := recipe
	changed.Windows = true
	if recipeHash(changed) == recipeHash(recipe) {
		t.Fatal("the same hash")
	}
	if code, out := run(changed, "204"); code != 0 || !strings.Contains(out, "\nrebuilt=") {
		t.Fatalf("%d %q", code, out)
	}
	// A version not in the registry yet is simply built.
	changed.Release = "go build -v"
	if code, out := run(changed, "404"); code != 0 || out != "built\n" {
		t.Fatalf("%d %q", code, out)
	}
	// A refused delete uploads nothing and records nothing.
	changed.Release = "go build -x"
	if code, out := run(changed, "403"); code != 4 || !strings.Contains(out, "error=") {
		t.Fatalf("%d %q", code, out)
	}
	if b, _ := os.ReadFile(filepath.Join(state, "linuxmice/released/tool-a/2026.12.06-abcdef0123")); strings.TrimSpace(string(b)) == recipeHash(changed) {
		t.Fatal("a refused delete was recorded")
	}
	// A build that fails asks nothing of the registry: the published
	// version stays.
	build = "exit 1"
	changed.Release = "go build -y"
	if code, _ := run(changed, "204"); code == 0 {
		t.Fatal("a failed build went on")
	}
	if b, err := os.ReadFile(calls); err == nil {
		t.Fatalf("the registry was asked: %s", b)
	}
	// Only a publish to the registry asks; a build into a folder does not.
	if strings.Contains(publishScript(forgejoRegistry(""), recipe, "/out"), "released/") || !strings.Contains(publishScript(forgejoRegistry(""), recipe, ""), recipeHash(recipe)) {
		t.Fatal("the recipe step is in the wrong script")
	}
}
