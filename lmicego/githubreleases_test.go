package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// fakeGitHub is a GitHub releases repository o/r as lmice tools publish
// copies the registry there: one release per tool and version, tagged
// NAME-VERSION, every file an asset. Never the real GitHub.
//
// As on GitHub, created_at is the date of the tag's commit, one date for
// every release of a builds-only repository; published_at is the order.
// published names tags in the order they were published (a later one is
// newer); a tag not in it is published at its version's day.
type fakeGitHub struct {
	forge     *fakeForge // the files, tool/version/file
	asked     []string
	published []string
	// public: a public repository, which answers without a token (and
	// refuses a wrong one, as GitHub does).
	public bool
}

func (g *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.asked = append(g.asked, r.URL.RequestURI())
	auth := r.Header.Get("Authorization")
	if auth != "Bearer gh-secret" && !(g.public && auth == "") {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	keys := make([]string, 0, len(g.forge.files))
	for k := range g.forge.files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	base := "http://" + r.Host
	switch {
	case r.URL.Path == "/repos/o/r/releases":
		if r.URL.Query().Get("page") != "1" || r.URL.Query().Get("per_page") != "100" {
			_, _ = w.Write([]byte("[]"))
			return
		}
		type asset struct {
			Name string `json:"name"`
			URL  string `json:"url"`
		}
		type release struct {
			Tag       string  `json:"tag_name"`
			Created   string  `json:"created_at"`
			Published string  `json:"published_at"`
			Assets    []asset `json:"assets"`
		}
		byTag := map[string]*release{}
		var order []string
		for i, k := range keys {
			parts := strings.SplitN(k, "/", 3)
			tag := parts[0] + "-" + parts[1]
			if byTag[tag] == nil {
				published := "2026-11-" + parts[1][8:10] + "T10:00:00Z"
				for n, p := range g.published {
					if p == tag {
						published = fmt.Sprintf("2026-11-%sT11:%02d:00Z", parts[1][8:10], n)
					}
				}
				byTag[tag] = &release{Tag: tag, Created: "2026-11-01T09:00:00Z", Published: published}
				order = append(order, tag)
			}
			byTag[tag].Assets = append(byTag[tag].Assets, asset{Name: parts[2], URL: fmt.Sprintf("%s/repos/o/r/releases/assets/%d", base, i+1)})
		}
		// An asset elsewhere is never asked with the token.
		list := []any{map[string]any{"tag_name": "lmice-2026.11.01-ffffffffff", "created_at": "2026-11-01T10:00:00Z", "assets": []asset{{Name: "lmice-2026.11.01-ffffffffff-linux-x86_64.tar.gz", URL: "https://elsewhere.example/a/1"}}}}
		for _, tag := range order {
			list = append(list, byTag[tag])
		}
		_ = json.NewEncoder(w).Encode(list)
	case strings.HasPrefix(r.URL.Path, "/repos/o/r/releases/assets/"):
		if r.Header.Get("Accept") != "application/octet-stream" {
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}
		var i int
		if _, err := fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/repos/o/r/releases/assets/"), "%d", &i); err != nil || i < 1 || i > len(keys) {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(g.forge.files[keys[i-1]])
	default:
		http.NotFound(w, r)
	}
}

// A fleet with no Forgejo and a GitHub releases repository builds its
// install site from there, with the same checks.
func TestInstallerBuildReadsAGitHubReleasesRepository(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "changes.jsonl"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	t.Setenv("LMICE_FORGEJO_URL", "")
	t.Setenv("LMICE_FORGEJO_OWNER", "")
	// gh is never asked here: a PATH without it.
	t.Setenv("PATH", t.TempDir())
	if err := os.MkdirAll(filepath.Join(home, ".config", "linuxmice"), 0o700); err != nil {
		t.Fatal(err)
	}
	s := newSigner(t)
	if s != nil {
		old := siteKey
		siteKey = func() string { return s.pub }
		t.Cleanup(func() { siteKey = old })
	}
	forge := &fakeForge{t: t, files: map[string][]byte{}}
	forge.release(t, s, "2026.11.07-aaaaaaaaaa", "linux-x86_64", []byte("archive one"))
	// Same day, published before bbbb and listed before it: never the newest.
	forge.release(t, s, "2026.11.08-0000000000", "linux-x86_64", []byte("archive older"))
	forge.release(t, s, "2026.11.08-bbbbbbbbbb", "linux-x86_64", []byte("archive two"))
	forge.releaseOf(t, s, "agentdesk", "2026.11.06-cccccccccc", "linux-x86_64", []byte("agentdesk"))
	gh := &fakeGitHub{forge: forge, published: []string{"lmice-2026.11.08-0000000000", "lmice-2026.11.08-bbbbbbbbbb"}}
	server := httptest.NewServer(gh)
	defer server.Close()
	t.Setenv("LMICE_GITHUB_API", server.URL)
	t.Setenv("LMICE_GITHUB_RELEASES", "o/r")
	dir := filepath.Join(home, "site")
	build := func(args ...string) error {
		var out bytes.Buffer
		return run(append([]string{"tools", "installer", "build", "--dir", dir, "--base", "https://head.example/install", "-o", "json", "-y"}, args...), &out)
	}

	// No token: it says where one goes.
	if err := build(); err == nil || !strings.Contains(err.Error(), "github-releases-token") {
		t.Fatalf("no token: %v", err)
	}
	_ = os.WriteFile(githubTokenFile(home), []byte("gh-secret\n"), 0o600)
	if err := build("--with", "agentdesk"); err != nil {
		t.Fatal(err)
	}
	read := func(name string) string {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if read("lmice/latest") != "2026.11.08-bbbbbbbbbb\nlinux-x86_64\n" || read("lmice/2026.11.08-bbbbbbbbbb/lmice-2026.11.08-bbbbbbbbbb-linux-x86_64.tar.gz") != "archive two" {
		t.Fatal("the newest build is not on the site")
	}
	if read("agentdesk/latest") != "2026.11.06-cccccccccc\nlinux-x86_64\n" {
		t.Fatal("the product is not on the site")
	}
	for _, u := range gh.asked {
		if strings.Contains(u, "secret") || strings.Contains(u, "elsewhere") {
			t.Fatalf("asked %s", u)
		}
	}

	// A file whose bytes are not the signed ones is refused; the site stays.
	forge.release(t, s, "2026.11.09-dddddddddd", "linux-x86_64", []byte("good"))
	forge.files["lmice/2026.11.09-dddddddddd/lmice-2026.11.09-dddddddddd-linux-x86_64.tar.gz"] = []byte("swapped")
	if err := build(); err == nil || !strings.Contains(err.Error(), "does not match its checksum") {
		t.Fatalf("swapped: %v", err)
	}
	if read("lmice/latest") != "2026.11.08-bbbbbbbbbb\nlinux-x86_64\n" {
		t.Fatal("a refused build changed the site")
	}

	// A repository name a URL could misread is refused.
	t.Setenv("LMICE_GITHUB_RELEASES", "o/r/../x")
	if err := build(); err == nil || !strings.Contains(err.Error(), "OWNER/NAME") {
		t.Fatalf("bad repo: %v", err)
	}
}

// install.sh from a GitHub releases repository, end to end against a fake
// GitHub into a home of its own: the token from LMICE_GITHUB_TOKEN kept in
// a 0600 file for the updates and never shown, the newest lmice for this
// machine checked as from a site, and without a token a plain stop.
func TestInstallShReadsAGitHubReleasesRepository(t *testing.T) {
	s := newSigner(t)
	if s == nil {
		t.Skip("no minisign here to sign the test builds")
	}
	if _, err := os.Stat("/usr/bin/lmice"); err == nil {
		t.Skip("a packaged lmice is here: install.sh refuses beside it")
	}
	tools := t.TempDir()
	for _, name := range []string{"sh", "curl", "tar", "gzip", "od", "head", "tail", "sed", "tr", "cut", "sha256sum", "shasum", "openssl", "minisign", "mktemp", "rm", "mkdir", "mv", "ln", "cp", "readlink", "ls", "date", "grep", "uname", "cat", "wc", "find", "awk", "sort"} {
		if path, err := exec.LookPath(name); err == nil {
			_ = os.Symlink(path, filepath.Join(tools, name))
		}
	}
	for _, need := range []string{"sh", "curl", "tar", "gzip", "awk", "sort"} {
		if _, err := os.Stat(filepath.Join(tools, need)); err != nil {
			t.Skipf("no %s here", need)
		}
	}
	_ = os.WriteFile(filepath.Join(tools, "hostname"), []byte("#!/bin/sh\necho testbox\n"), 0o755)
	_ = os.WriteFile(filepath.Join(tools, "id"), []byte("#!/bin/sh\ncase \"$1\" in -u) echo 1000 ;; *) echo tester ;; esac\n"), 0o755)

	target := shTarget()
	lmice := func(v string) []byte {
		return releaseArchive(t, map[string]string{"bin/lmice": "#!/bin/sh\ncase \"$1\" in --version) echo 'lmice " + v + "' ;; health) echo 'stand-in health' ;; esac\n"})
	}
	forge := &fakeForge{t: t, files: map[string][]byte{}}
	forge.release(t, s, "2026.11.07-aaaaaaaaaa", target, lmice("2026.11.07-aaaaaaaaaa"))
	// Same day, published before bbbb and listed before it: never the newest.
	forge.release(t, s, "2026.11.08-0000000000", target, lmice("2026.11.08-0000000000"))
	forge.release(t, s, "2026.11.08-bbbbbbbbbb", target, lmice("2026.11.08-bbbbbbbbbb"))
	// A newer build for another system only: not this machine's.
	forge.release(t, s, "2026.11.09-cccccccccc", "other-x86_64", lmice("x"))
	server := httptest.NewServer(&fakeGitHub{forge: forge, published: []string{"lmice-2026.11.08-0000000000", "lmice-2026.11.08-bbbbbbbbbb"}})
	defer server.Close()
	// The repository's copy: the script as it is in the checkout.
	script := regexp.MustCompile(`(?m)^LMICE_KEY='[^']*'$`).ReplaceAllString(installSh, "LMICE_KEY='"+s.pub+"'")
	path := filepath.Join(t.TempDir(), "install.sh")
	if err := os.WriteFile(path, []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	install := func(home string, more ...string) (string, error) {
		cmd := exec.Command(filepath.Join(tools, "sh"), path)
		cmd.Env = append([]string{"HOME=" + home, "PATH=" + tools, "TMPDIR=" + t.TempDir(), "LC_ALL=C", "LMICE_GITHUB_RELEASES=o/r", "LMICE_GITHUB_API=" + server.URL}, more...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	home := t.TempDir()
	out, err := install(home, "LMICE_GITHUB_TOKEN=gh-secret")
	if err != nil || !strings.Contains(out, "Downloading lmice 2026.11.08-bbbbbbbbbb for "+target+" from GitHub o/r") ||
		!strings.Contains(out, "Installed: ~/.local/bin/lmice -> ~/.local/opt/lmice/2026.11.08-bbbbbbbbbb") || !strings.Contains(out, `github_releases = "o/r"`) {
		t.Fatalf("install: %v\n%s", err, out)
	}
	if strings.Contains(out, "gh-secret") {
		t.Fatal("the token was shown")
	}
	info, err := os.Stat(githubTokenFile(home))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the token file: %v %v", info, err)
	}
	// Again, the token from its file: nothing to do.
	out, err = install(home)
	if err != nil || !strings.Contains(out, "lmice 2026.11.08-bbbbbbbbbb is already installed here") {
		t.Fatalf("again: %v\n%s", err, out)
	}
	// No token for a private repository: a plain stop naming where a token
	// goes, nothing installed.
	empty := t.TempDir()
	out, err = install(empty)
	if err == nil || !strings.Contains(out, "github-releases-token") || !strings.Contains(out, "without a token") {
		t.Fatalf("no token: %v\n%s", err, out)
	}
	if _, err := os.Lstat(filepath.Join(empty, ".local", "bin", "lmice")); err == nil {
		t.Fatal("installed without a token")
	}
	// A public repository: installed without a token, and none kept.
	public := httptest.NewServer(&fakeGitHub{forge: forge, public: true, published: []string{"lmice-2026.11.08-0000000000", "lmice-2026.11.08-bbbbbbbbbb"}})
	defer public.Close()
	anyone := t.TempDir()
	out, err = install(anyone, "LMICE_GITHUB_API="+public.URL)
	if err != nil || !strings.Contains(out, "Installed: ~/.local/bin/lmice -> ~/.local/opt/lmice/2026.11.08-bbbbbbbbbb") {
		t.Fatalf("a public repository without a token: %v\n%s", err, out)
	}
	if _, err := os.Stat(githubTokenFile(anyone)); err == nil {
		t.Fatal("a token file appeared for a public repository")
	}
	// A wrong token (or a password of letters and digits pasted in its
	// place): GitHub refuses with 401, the line names that and the next
	// step, and keeps nothing of it (never written to the token file
	// before GitHub has accepted it).
	wrong := t.TempDir()
	out, err = install(wrong, "LMICE_GITHUB_TOKEN=Hunter2Password")
	if err == nil || !strings.Contains(out, "401 Bad credentials") || !strings.Contains(out, "nothing of it was kept") || strings.Contains(out, "Hunter2") {
		t.Fatalf("wrong token: %v\n%s", err, out)
	}
	if _, err := os.Stat(githubTokenFile(wrong)); err == nil {
		t.Fatal("a token GitHub refused was kept")
	}
	// A wrong token given where a good one is kept: the good one stays.
	out, err = install(home, "LMICE_GITHUB_TOKEN=wrong")
	if err == nil || !strings.Contains(out, "401") {
		t.Fatalf("wrong token over a good one: %v\n%s", err, out)
	}
	if b, err := os.ReadFile(githubTokenFile(home)); err != nil || string(b) != "gh-secret\n" {
		t.Fatalf("the good token after a wrong one: %q %v", b, err)
	}
	// A token that cannot see the repository: GitHub answers 404.
	out, err = install(t.TempDir(), "LMICE_GITHUB_TOKEN=gh-secret", "LMICE_GITHUB_RELEASES=o/other")
	if err == nil || !strings.Contains(out, "cannot see that repository") {
		t.Fatalf("404: %v\n%s", err, out)
	}
	// GitHub unreachable: said as such, not as a token problem.
	down := httptest.NewServer(http.NotFoundHandler())
	downURL := down.URL
	down.Close()
	out, err = install(t.TempDir(), "LMICE_GITHUB_TOKEN=gh-secret", "LMICE_GITHUB_API="+downURL)
	if err == nil || !strings.Contains(out, "did not reach") || strings.Contains(out, "gh-secret") {
		t.Fatalf("unreachable: %v\n%s", err, out)
	}

	// --token-stdin: the token piped in (a copied install.sh run as a file,
	// so it is on no command line), a Windows line end dropped, kept 0600
	// and never shown.
	withStdin := func(home, stdin string, args ...string) (string, error) {
		cmd := exec.Command(filepath.Join(tools, "sh"), append([]string{path}, args...)...)
		cmd.Env = []string{"HOME=" + home, "PATH=" + tools, "TMPDIR=" + t.TempDir(), "LC_ALL=C", "LMICE_GITHUB_RELEASES=o/r", "LMICE_GITHUB_API=" + server.URL}
		cmd.Stdin = strings.NewReader(stdin)
		b, err := cmd.CombinedOutput()
		return string(b), err
	}
	piped := t.TempDir()
	out, err = withStdin(piped, "gh-secret\r\n", "--token-stdin")
	if err != nil || !strings.Contains(out, "Installed: ~/.local/bin/lmice") || strings.Contains(out, "gh-secret") {
		t.Fatalf("--token-stdin: %v\n%s", err, out)
	}
	if b, err := os.ReadFile(githubTokenFile(piped)); err != nil || string(b) != "gh-secret\n" {
		t.Fatalf("the piped token kept: %q %v", b, err)
	}
	// Nothing piped in: a plain stop.
	out, err = withStdin(t.TempDir(), "", "--token-stdin")
	if err == nil || !strings.Contains(out, "no token came on stdin") {
		t.Fatalf("--token-stdin, nothing: %v\n%s", err, out)
	}
	// Not a token (it would go in a request's header): refused, nothing kept.
	bad := t.TempDir()
	out, err = withStdin(bad, "gh secret: x\n", "--token-stdin")
	if err == nil || !strings.Contains(out, "not a GitHub token") || strings.Contains(out, "gh secret") {
		t.Fatalf("not a token: %v\n%s", err, out)
	}
	if _, err := os.Stat(githubTokenFile(bad)); err == nil {
		t.Fatal("a refused token was kept")
	}
	// --token-stdin without a GitHub repository named: refused, not ignored.
	cmd := exec.Command(filepath.Join(tools, "sh"), path, "--token-stdin")
	cmd.Env = []string{"HOME=" + t.TempDir(), "PATH=" + tools, "TMPDIR=" + t.TempDir(), "LC_ALL=C", "LMICE_BASE=" + server.URL}
	cmd.Stdin = strings.NewReader("gh-secret\n")
	if b, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(b), "--token-stdin is for a GitHub releases repository") {
		t.Fatalf("--token-stdin, no repository: %v\n%s", err, b)
	}
}

// install.ps1's GitHub read takes the newest published lmice, not the first
// listed of a day: GitHub's created_at is the tag's commit date, one date
// for every release of a builds-only repository, and its listing put the
// older 2026.11.18-d2ae0f7ff4 before 7c4963232f.
func TestInstallPs1TakesTheNewestPublished(t *testing.T) {
	pwsh := pwshForTests(t)
	start := strings.Index(installPs1, "  function Read-GitHubLmice(")
	end := strings.Index(installPs1, "  # github end")
	if start < 0 || end < start {
		t.Fatal("install.ps1 has no Read-GitHubLmice")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") != "1" {
			_, _ = w.Write([]byte("[]"))
			return
		}
		base := "http://" + r.Host + "/repos/o/r/releases/assets/"
		release := func(v, published string, id int) map[string]any {
			var assets []map[string]string
			for i, ext := range []string{"", ".sha256", ".sha256.minisig"} {
				assets = append(assets, map[string]string{"name": "lmice-" + v + "-windows-x86_64.tar.gz" + ext, "url": fmt.Sprintf("%s%d", base, id*10+i)})
			}
			return map[string]any{"tag_name": "lmice-" + v, "created_at": "2026-11-17T18:11:07Z", "published_at": published, "assets": assets}
		}
		_ = json.NewEncoder(w).Encode([]any{
			release("2026.11.18-d2ae0f7ff4", "2026-11-18T17:58:51Z", 1),
			release("2026.11.18-7c4963232f", "2026-11-18T19:23:09Z", 2),
			release("2026.11.17-80bc223d62", "2026-11-17T16:58:56Z", 3),
		})
	}))
	defer server.Close()
	script := "$ghApi = '" + server.URL + "'\n$gh = 'o/r'\n$ghAssets = @{}\n" + installPs1[start:end] + "\nRead-GitHubLmice 'token' 'windows-x86_64'\n"
	file := filepath.Join(t.TempDir(), "read.ps1")
	if err := os.WriteFile(file, []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := pwshRun(t, func() *exec.Cmd { return exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", file) })
	if err != nil || strings.TrimSpace(string(out)) != "2026.11.18-7c4963232f" {
		t.Fatalf("%v\n%s", err, out)
	}
}

// install.ps1 keeps a token given in LMICE_GITHUB_TOKEN only once GitHub let
// it read the repository, and says what to change when GitHub answers 404:
// a token for public repositories alone was kept, and its refusal named no
// next step (2026-11-26).
func TestInstallPs1KeepsTheTokenOnlyOnceGitHubTookIt(t *testing.T) {
	// The install keeps the token only after GitHub answered with it.
	read := strings.Index(installPs1, "try { $version = Read-GitHubLmice $ghToken $target }")
	save := strings.Index(installPs1, "      Save-GitHubToken\n")
	if read < 0 || save < read {
		t.Fatal("install.ps1 does not keep the token after GitHub's answer")
	}
	pwsh := pwshForTests(t)
	start := strings.Index(installPs1, "  $ghTokenFile = ")
	end := strings.Index(installPs1, "  # github end")
	if start < 0 || end < start {
		t.Fatal("install.ps1 has no GitHub token functions")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer good" {
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
			return
		}
		if r.URL.Query().Get("page") != "1" {
			_, _ = w.Write([]byte("[]"))
			return
		}
		base := "http://" + r.Host + "/repos/o/r/releases/assets/"
		var assets []map[string]string
		for i, ext := range []string{"", ".sha256", ".sha256.minisig"} {
			assets = append(assets, map[string]string{"name": "lmice-2026.11.26-abc-windows-x86_64.tar.gz" + ext, "url": fmt.Sprintf("%s%d", base, i+1)})
		}
		_ = json.NewEncoder(w).Encode([]any{map[string]any{"tag_name": "lmice-2026.11.26-abc", "published_at": "2026-11-26T10:00:00Z", "assets": assets}})
	}))
	defer server.Close()
	run := func(token string) (string, string) {
		home := t.TempDir()
		kept := filepath.Join(home, ".config", "linuxmice", "github-releases-token")
		if err := os.MkdirAll(filepath.Dir(kept), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(kept, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		script := "$env:USERPROFILE = '" + home + "'\n$env:LMICE_GITHUB_TOKEN = '" + token + "'\n$ghApi = '" + server.URL + "'\n$gh = 'o/r'\n$ghAssets = @{}\n" +
			installPs1[start:end] + "\ntry { $v = Read-GitHubLmice (Read-GitHubToken) 'windows-x86_64'; Save-GitHubToken; Write-Host \"version=$v\" } catch { Write-Host (GitHub-Refused $_) }\n"
		file := filepath.Join(t.TempDir(), "read.ps1")
		if err := os.WriteFile(file, []byte(script), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := pwshRun(t, func() *exec.Cmd { return exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", file) })
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		b, _ := os.ReadFile(kept)
		return string(out), string(b)
	}
	if out, kept := run("public-only"); kept != "old" || !strings.Contains(out, "404 for o/r") || !strings.Contains(out, "cannot see that repository") || !strings.Contains(out, "Only select repositories") || strings.Contains(out, "version=2") {
		t.Fatalf("a token GitHub answered 404 for: kept %q\n%s", kept, out)
	}
	if out, kept := run("good"); kept != "good" || !strings.Contains(out, "version=2026.11.26-abc") {
		t.Fatalf("a token GitHub took: kept %q\n%s", kept, out)
	}
}

// A public releases repository needs no token (lmice's own since it went
// open source, 2026-11-30): the site is built from it as anyone reads it,
// and no token file appears.
func TestInstallerBuildReadsAPublicGitHubRepositoryWithoutAToken(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "changes.jsonl"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	t.Setenv("LMICE_FORGEJO_URL", "")
	t.Setenv("LMICE_FORGEJO_OWNER", "")
	t.Setenv("PATH", t.TempDir())
	if err := os.MkdirAll(filepath.Join(home, ".config", "linuxmice"), 0o700); err != nil {
		t.Fatal(err)
	}
	s := newSigner(t)
	if s != nil {
		old := siteKey
		siteKey = func() string { return s.pub }
		t.Cleanup(func() { siteKey = old })
	}
	forge := &fakeForge{t: t, files: map[string][]byte{}}
	forge.release(t, s, "2026.11.08-bbbbbbbbbb", "linux-x86_64", []byte("archive two"))
	gh := &fakeGitHub{forge: forge, public: true}
	server := httptest.NewServer(gh)
	defer server.Close()
	t.Setenv("LMICE_GITHUB_API", server.URL)
	t.Setenv("LMICE_GITHUB_RELEASES", "o/r")
	dir := filepath.Join(home, "site")
	var out bytes.Buffer
	if err := run([]string{"tools", "installer", "build", "--dir", dir, "--base", "https://head.example/install", "-o", "json", "-y"}, &out); err != nil {
		t.Fatalf("a public repository without a token: %v", err)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "lmice", "latest")); err != nil || !strings.HasPrefix(string(raw), "2026.11.08-bbbbbbbbbb") {
		t.Fatalf("the site's latest: %q %v", raw, err)
	}
	if _, err := os.Stat(githubTokenFile(home)); err == nil {
		t.Fatal("a token file appeared")
	}
}
