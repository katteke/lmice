package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseGitHubTagAndSemverReleases(t *testing.T) {
	for _, tc := range []struct {
		tag     string
		tool    string
		version string
		ok      bool
	}{
		{"lmice-2026.12.28-abc1234567", "lmice", "2026.12.28-abc1234567", true},
		{"micedale-2026.12.28-0123456789", "micedale", "2026.12.28-0123456789", true},
		{"v1.0.0", "lmice", "1.0.0", true},
		{"v1.0.1-rc.1", "lmice", "1.0.1-rc.1", true},
		{"micedale-1.0.1", "micedale", "1.0.1", true},
		{"micedale-v1.0.1", "micedale", "1.0.1", true},
		{"lmice-2026.12.28-zzzNOTHEX", "", "", false},
		{"not-a-release", "", "", false},
	} {
		tool, version, ok := parseGitHubTag(tc.tag)
		if ok != tc.ok || tool != tc.tool || version != tc.version {
			t.Errorf("parseGitHubTag(%q) = (%q, %q, %v), want (%q, %q, %v)", tc.tag, tool, version, ok, tc.tool, tc.version, tc.ok)
		}
	}

	if got := releaseTagVersion("v1.0.0", "lmice"); got != "1.0.0" {
		t.Fatalf("releaseTagVersion(v1.0.0, lmice) = %q, want 1.0.0", got)
	}
	if got := releaseTagVersion("v1.0.0", "micedale"); got != "" {
		t.Fatalf("releaseTagVersion(v1.0.0, micedale) = %q, want empty", got)
	}

	for _, tc := range []struct {
		active, candidate string
		newer, known      bool
	}{
		{"1.0.0", "1.0.1", true, true},
		{"1.0.1", "1.0.0", false, true},
		{"1.0.9", "1.0.10", true, true},
		{"1.0.0-rc.1", "1.0.0", true, true},
		{"1.0.0", "1.0.0-rc.1", false, true},
		{"1.0.0", "1.0.0", false, true},
		{"1.0.0", "2026.12.28-abc1234567", false, false},
		{"2026.12.28-abc1234567", "1.0.0", false, false},
	} {
		newer, known := isNewer(tc.active, tc.candidate, nil)
		if known != tc.known || (known && newer != tc.newer) {
			t.Errorf("isNewer(%q, %q) = (%v, %v), want (%v, %v)", tc.active, tc.candidate, newer, known, tc.newer, tc.known)
		}
	}

	// Public GitHub releases repository with semver tags (v1.0.0, v1.0.1)
	// read without any Authorization header.
	var sawAuth bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			sawAuth = true
		}
		if r.URL.Path != "/repos/acme/lmice/releases" || r.URL.Query().Get("page") != "1" {
			_, _ = w.Write([]byte("[]"))
			return
		}
		base := "http://" + r.Host + "/repos/acme/lmice/releases/assets/"
		assetsFor := func(tool, ver, target string, id int) []map[string]string {
			var out []map[string]string
			for i, ext := range []string{"", ".sha256", ".sha256.minisig"} {
				out = append(out, map[string]string{
					"name": fmt.Sprintf("%s-%s-%s.tar.gz%s", tool, ver, target, ext),
					"url":  fmt.Sprintf("%s%d", base, id*10+i),
				})
			}
			return out
		}
		v101Assets := append(
			assetsFor("lmice", "1.0.1", "linux-x86_64", 2),
			assetsFor("micedale", "1.0.1", "linux-x86_64", 3)...,
		)
		_ = json.NewEncoder(w).Encode([]any{
			map[string]any{
				"tag_name":     "v1.0.0",
				"published_at": "2026-12-28T18:00:00Z",
				"assets":       assetsFor("lmice", "1.0.0", "linux-x86_64", 1),
			},
			map[string]any{
				"tag_name":     "v1.0.1",
				"published_at": "2026-12-29T09:00:00Z",
				"assets":       v101Assets,
			},
		})
	}))
	defer server.Close()

	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("PATH", t.TempDir())
	t.Setenv("LMICE_GITHUB_API", server.URL)
	reg, err := githubRegistry(home, "acme/lmice")
	if err != nil {
		t.Fatal(err)
	}
	if ver, err := reg.newest("lmice"); err != nil || ver != "1.0.1" {
		t.Fatalf("newest(lmice) = %q, %v; want 1.0.1", ver, err)
	}
	if ver, err := reg.newest("micedale"); err != nil || ver != "1.0.1" {
		t.Fatalf("newest(micedale) = %q, %v; want 1.0.1", ver, err)
	}
	if targets, err := reg.signedTargets("lmice", "1.0.1"); err != nil || strings.Join(targets, ",") != "linux-x86_64" {
		t.Fatalf("signedTargets(lmice, 1.0.1) = %v, %v", targets, err)
	}
	if targets, err := reg.signedTargets("micedale", "1.0.1"); err != nil || strings.Join(targets, ",") != "linux-x86_64" {
		t.Fatalf("signedTargets(micedale, 1.0.1) = %v, %v", targets, err)
	}
	if held, err := reg.held(); err != nil || strings.Join(held, ",") != "micedale" {
		t.Fatalf("held() = %v, %v; want [micedale]", held, err)
	}
	if u, err := reg.fileURL("micedale", "1.0.1", "micedale-1.0.1-linux-x86_64.tar.gz"); err != nil || !strings.HasSuffix(u, "/repos/acme/lmice/releases/assets/30") {
		t.Fatalf("fileURL(micedale, 1.0.1) = %q, %v", u, err)
	}
	if sawAuth {
		t.Fatal("sent Authorization header for a tokenless public repo")
	}

	// releaseinstall.go: githubListedVersions also matches micedale-1.0.1-*
	// assets inside a shared v1.0.1 GitHub release while skipping v1.0.0.
	resp, err := http.Get(server.URL + "/repos/acme/lmice/releases?page=1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	rawJSON, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	mVers, mAssets, err := githubListedVersions(string(rawJSON), "micedale", server.URL, "acme/lmice")
	if err != nil || strings.Join(mVers, ",") != "1.0.1" {
		t.Fatalf("githubListedVersions(micedale) = %v, %v; want [1.0.1]", mVers, err)
	}
	for _, ext := range []string{"", ".sha256", ".sha256.minisig"} {
		name := "micedale-1.0.1-linux-x86_64.tar.gz" + ext
		if mAssets[name] == "" {
			t.Errorf("githubListedVersions(micedale) missing asset %s", name)
		}
	}
	lVers, _, err := githubListedVersions(string(rawJSON), "lmice", server.URL, "acme/lmice")
	if err != nil || strings.Join(lVers, ",") != "1.0.1,1.0.0" {
		t.Fatalf("githubListedVersions(lmice) = %v, %v; want [1.0.1 1.0.0]", lVers, err)
	}
}

func TestWindowsUpdateSourceReadsInstallBaseBeforeGUI(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	local := filepath.Join(home, "AppData", "Local")
	t.Setenv("LOCALAPPDATA", local)
	t.Setenv("LMICE_GITHUB_RELEASES", "")

	dotLmice := filepath.Join(home, ".lmice")
	if err := os.MkdirAll(dotLmice, 0o755); err != nil {
		t.Fatal(err)
	}

	// Solo public install: install-base.txt holds https://lmice.net, no gui.txt.
	if err := os.WriteFile(filepath.Join(dotLmice, "install-base.txt"), []byte("https://lmice.net/\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if gh, base, err := windowsUpdateSource(home); err != nil || gh != "" || base != "https://lmice.net" {
		t.Fatalf("solo install-base: %q %q %v", gh, base, err)
	}

	// Insecure http:// or bad URL in install-base.txt is ignored; falls back to gui.txt.
	if err := os.WriteFile(filepath.Join(dotLmice, "install-base.txt"), []byte("http://insecure.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dotLmice, "gui.txt"), []byte("https://box.example:7346\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if gh, base, err := windowsUpdateSource(home); err != nil || gh != "" || base != "https://box.example:7346/install" {
		t.Fatalf("fallback to gui.txt: %q %q %v", gh, base, err)
	}
}

func TestInstallShReadsSemverFromPublicGitHub(t *testing.T) {
	needsPOSIXShell(t)
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("no curl on PATH")
	}
	if _, err := exec.LookPath("awk"); err != nil {
		t.Skip("no awk on PATH")
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.URL.Path != "/repos/acme/lmice/releases" || r.URL.Query().Get("page") != "1" {
			_, _ = w.Write([]byte("[]"))
			return
		}
		base := "http://" + r.Host + "/repos/acme/lmice/releases/assets/"
		_ = json.NewEncoder(w).Encode([]any{
			map[string]any{
				"tag_name":     "v1.0.0",
				"published_at": "2026-12-28T18:00:00Z",
				"assets": []map[string]string{
					{"name": "lmice-1.0.0-linux-x86_64.tar.gz", "url": base + "1"},
					{"name": "lmice-1.0.0-linux-x86_64.tar.gz.sha256", "url": base + "2"},
					{"name": "lmice-1.0.0-linux-x86_64.tar.gz.sha256.minisig", "url": base + "3"},
				},
			},
			map[string]any{
				"tag_name":     "v1.0.1",
				"published_at": "2026-12-29T09:00:00Z",
				"assets": []map[string]string{
					{"name": "lmice-1.0.1-linux-x86_64.tar.gz", "url": base + "4"},
					{"name": "lmice-1.0.1-linux-x86_64.tar.gz.sha256", "url": base + "5"},
					{"name": "lmice-1.0.1-linux-x86_64.tar.gz.sha256.minisig", "url": base + "6"},
					{"name": "micedale-1.0.1-linux-x86_64.tar.gz", "url": base + "7"},
					{"name": "micedale-1.0.1-linux-x86_64.tar.gz.sha256", "url": base + "8"},
					{"name": "micedale-1.0.1-linux-x86_64.tar.gz.sha256.minisig", "url": base + "9"},
				},
			},
		})
	}))
	defer server.Close()

	// Extract github_setup..github_latest and invoke github_latest directly so
	// this test runs without requiring minisign on PATH.
	start := strings.Index(installSh, "# github_setup:")
	end := strings.Index(installSh, "# fetch_checked ")
	if start < 0 || end < start {
		t.Fatal("install.sh github section moved")
	}
	home := t.TempDir()
	tmp := t.TempDir()
	script := fmt.Sprintf(`set -eu
stop() { printf 'STOP: %%s\n' "$*" >&2; exit 1; }
is_terminal() { return 1; }
HOME=%s
tmp=%s
gh_repo=acme/lmice
LMICE_GITHUB_API=%s
token_stdin=
nothing='nothing was installed'
target=linux-x86_64
%s
github_setup
github_latest
printf 'VERSION=%%s\n' "$version"
grep '^micedale-1.0.1-linux-x86_64\.tar\.gz ' "$tmp/assets"
`, shellQuote(filepath.ToSlash(home)), shellQuote(filepath.ToSlash(tmp)), shellQuote(server.URL), installSh[start:end])

	path := filepath.Join(t.TempDir(), "check.sh")
	if err := os.WriteFile(path, []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("sh", path).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "VERSION=1.0.1") || !strings.Contains(string(out), "micedale-1.0.1-linux-x86_64.tar.gz") {
		t.Fatalf("install.sh semver github_latest: %v\n%s", err, out)
	}
}

func TestInstallPs1PublicSemverTokenlessAndInstallBase(t *testing.T) {
	shell := ""
	if runtime.GOOS == "windows" {
		if p, err := exec.LookPath("powershell.exe"); err == nil {
			shell = p
		}
	}
	if shell == "" {
		shell = pwshForTests(t)
	}

	var sawAuth bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			sawAuth = true
		}
		if r.URL.Path == "/repos/o/private/releases" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.URL.Path != "/repos/acme/lmice/releases" || r.URL.Query().Get("page") != "1" {
			_, _ = w.Write([]byte("[]"))
			return
		}
		base := "http://" + r.Host + "/repos/acme/lmice/releases/assets/"
		_ = json.NewEncoder(w).Encode([]any{
			map[string]any{
				"tag_name":     "v1.0.0",
				"published_at": "",
				"assets": []map[string]string{
					{"name": "lmice-1.0.0-windows-x86_64.tar.gz", "url": base + "1"},
					{"name": "lmice-1.0.0-windows-x86_64.tar.gz.sha256", "url": base + "2"},
					{"name": "lmice-1.0.0-windows-x86_64.tar.gz.sha256.minisig", "url": base + "3"},
				},
			},
			map[string]any{
				"tag_name":     "v1.0.1",
				"published_at": "",
				"assets": []map[string]string{
					{"name": "lmice-1.0.1-windows-x86_64.tar.gz", "url": base + "4"},
					{"name": "lmice-1.0.1-windows-x86_64.tar.gz.sha256", "url": base + "5"},
					{"name": "lmice-1.0.1-windows-x86_64.tar.gz.sha256.minisig", "url": base + "6"},
				},
			},
		})
	}))
	defer server.Close()

	ghStart := strings.Index(installPs1, "  $ghTokenFile = ")
	ghEnd := strings.Index(installPs1, "  # github end")
	if ghStart < 0 || ghEnd < ghStart {
		t.Fatal("install.ps1 github helpers moved")
	}

	keptStart := strings.Index(installPs1, "    function Get-Kept {")
	keptEnd := strings.Index(installPs1, "    # An update brings its products first:")
	if keptStart < 0 || keptEnd < keptStart {
		t.Fatal("install.ps1 Get-Kept/Test-Newer moved")
	}

	menuStart := strings.Index(installPs1, "    $look.Phase = 'START MENU ENTRY'")
	menuEnd := strings.Index(installPs1, "    try {\n      $link = Join-Path ([Environment]::GetFolderPath('Programs')) 'lmice.lnk'")
	if menuStart < 0 || menuEnd < menuStart {
		t.Fatal("install.ps1 Start menu block moved")
	}

	work := t.TempDir()
	blocked := filepath.Join(work, "blocked")
	if err := os.MkdirAll(filepath.Join(blocked, "1.0.1"), 0o755); err != nil {
		t.Fatal(err)
	}
	soloDir := filepath.Join(work, "solo")
	updDir := filepath.Join(work, "upd")
	joinDir := filepath.Join(work, "join")
	localDir := filepath.Join(work, "local")
	for _, d := range []string{soloDir, updDir, joinDir, localDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	script := fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$env:USERPROFILE = '%s'
$env:LMICE_GITHUB_TOKEN = ''
$ghApi = '%s'
$gh = 'acme/lmice'
$ghAssets = @{}
%s
$v = Read-GitHubLmice '' 'windows-x86_64'
Write-Host "SEMVER=$v"
$gh = 'o/private'
try { $null = Read-GitHubLmice '' 'windows-x86_64' } catch { Write-Host "PRIVATE=$(GitHub-Refused $_)" }

$blocked = '%s'
%s
Write-Host "KEPT=$((Get-Kept | ForEach-Object { $_.Name }) -join ',')"
Write-Host "NEWER1=$(Test-Newer '1.0.1' '1.0.0')"
Write-Host "NEWER2=$(Test-Newer '1.0.0' '1.0.1')"
Write-Host "NEWER3=$(Test-Newer '1.0.0' '1.0.0-rc.1')"
Write-Host "NEWER4=$(Test-Newer '1.0.0-rc.1' '1.0.0')"

$look = @{ Phase = '' }; $gh = ''; $localBuild = $false
$dir = '%s'; $base = 'https://lmice.net'; $standalone = $true
%s
$dir = '%s'; $base = 'https://lmice.net'; $standalone = $false
%s
$dir = '%s'; $base = 'https://box.example:7346/install'; $standalone = $false
%s
$dir = '%s'; $base = 'file:///C:/tmp'; $standalone = $false; $localBuild = $true
%s
`, work, server.URL, installPs1[ghStart:ghEnd], blocked, installPs1[keptStart:keptEnd],
		soloDir, installPs1[menuStart:menuEnd],
		updDir, installPs1[menuStart:menuEnd],
		joinDir, installPs1[menuStart:menuEnd],
		localDir, installPs1[menuStart:menuEnd])

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command(shell, "-NoProfile", "-NonInteractive", "-Command", "-")
		cmd.Stdin = strings.NewReader(script + "\n")
	} else {
		psFile := filepath.Join(t.TempDir(), "check.ps1")
		if err := os.WriteFile(psFile, []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd = exec.Command(shell, "-NoProfile", "-NonInteractive", "-File", psFile)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("powershell check failed: %v\n%s", err, out)
	}
	text := string(out)
	for _, want := range []string{
		"SEMVER=1.0.1",
		"PRIVATE=GitHub answered 404 for o/private without a token",
		"KEPT=1.0.1",
		"NEWER1=True",
		"NEWER2=False",
		"NEWER3=True",
		"NEWER4=False",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in output:\n%s", want, text)
		}
	}
	if sawAuth {
		t.Error("sent Authorization header for a tokenless public repo")
	}

	readFile := func(path string) string {
		b, _ := os.ReadFile(path)
		return strings.TrimSpace(string(b))
	}
	if got := readFile(filepath.Join(soloDir, "install-base.txt")); got != "https://lmice.net" {
		t.Errorf("solo install-base.txt = %q, want https://lmice.net", got)
	}
	if got := readFile(filepath.Join(soloDir, "gui.txt")); got != "" {
		t.Errorf("solo wrote gui.txt = %q", got)
	}
	if got := readFile(filepath.Join(updDir, "install-base.txt")); got != "https://lmice.net" {
		t.Errorf("update install-base.txt = %q, want https://lmice.net", got)
	}
	if got := readFile(filepath.Join(updDir, "gui.txt")); got != "" {
		t.Errorf("lmice.net update wrote gui.txt = %q", got)
	}
	if got := readFile(filepath.Join(joinDir, "gui.txt")); got != "https://box.example:7346" {
		t.Errorf("join gui.txt = %q", got)
	}
	if got := readFile(filepath.Join(joinDir, "install-base.txt")); got != "https://box.example:7346/install" {
		t.Errorf("join install-base.txt = %q", got)
	}
	if got := readFile(filepath.Join(localDir, "install-base.txt")); got != "" {
		t.Errorf("localBuild wrote install-base.txt = %q", got)
	}
}

func TestPublicSiteAndReleaseBuilderContracts(t *testing.T) {
	root := filepath.Join("..")
	workerPath := filepath.Join(root, "site", "worker.js")
	if _, err := os.Stat(workerPath); os.IsNotExist(err) {
		t.Skip("site/ is not present in a public export")
	}

	builder, err := os.ReadFile(filepath.Join(root, "tools", "build-public-release.sh"))
	if err != nil {
		t.Fatal(err)
	}
	builderText := string(builder)
	if strings.Contains(builderText, "--format=%cI") || !strings.Contains(builderText, "--format=%ct") {
		t.Errorf("%s", "tools/build-public-release.sh must use Unix epoch (--format=%ct) for committed, not ISO")
	}
	if !strings.Contains(builderText, "--owner=0 --group=0 --numeric-owner") {
		t.Error("tools/build-public-release.sh must normalize tar ownership to 0/0")
	}
	for _, want := range []string{
		`"$export_dir/micedale"`,
		`-X linuxmice/micedale/internal/gui.Version=$ver`,
		`file="micedale-${ver}-${target}.tar.gz"`,
		`bin/micedale`,
		`build_micedale linux-x86_64 linux amd64`,
		`"$site/micedale/latest"`,
		`"$site/micedale/$ver/"`,
		`.replace("@LMICE_PRODUCTS@", "micedale")`,
		`Trusted comment: lmice release $file`,
	} {
		if !strings.Contains(builderText, want) {
			t.Errorf("tools/build-public-release.sh missing micedale release contract %q", want)
		}
	}

	headers, err := os.ReadFile(filepath.Join(root, "site", "public", "_headers"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(headers), "Strict-Transport-Security: max-age=31536000; includeSubDomains") {
		t.Error("site/public/_headers is missing Strict-Transport-Security")
	}
	if !strings.Contains(string(headers), "/micedale/latest") {
		t.Error("site/public/_headers is missing /micedale/latest")
	}
	lmiceLatest, err := os.ReadFile(filepath.Join(root, "site", "public", "lmice", "latest"))
	if err != nil {
		t.Fatal(err)
	}
	micedaleLatest, err := os.ReadFile(filepath.Join(root, "site", "public", "micedale", "latest"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Split(strings.TrimSpace(string(lmiceLatest)), "\n")[0] != strings.Split(strings.TrimSpace(string(micedaleLatest)), "\n")[0] {
		t.Error("site/public/micedale/latest version is out of sync with site/public/lmice/latest")
	}

	indexHTML, err := os.ReadFile(filepath.Join(root, "site", "public", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	indexText := string(indexHTML)
	if strings.Contains(indexText, "alongside source builds and Debian packages") {
		t.Error("site/public/index.html still claims Debian packages are attached to GitHub Releases")
	}
	if strings.Contains(indexText, `<span class="pill ok">yes</span>`) {
		t.Error("site/public/index.html still claims micedale is bundled in the public installer")
	}
	if strings.Contains(indexText, "<code>micedale</code>, built from source") || strings.Contains(indexText, `<span class="pill warn">from source</span>`) {
		t.Error("site/public/index.html still claims micedale is built from source only")
	}
	if !strings.Contains(indexText, "<code>micedale</code>, signed Linux x86_64 binary") {
		t.Error("site/public/index.html does not describe signed Linux x86_64 micedale releases")
	}

	// site/public/install.sh and site/public/install.ps1 stay rendered from lmicego/.
	// During a fleet-keyed `lmice tools publish` check, withReleaseKey re-keys
	// lmicego/{release-signing.pub,install.sh,install.ps1} to the fleet key while
	// site/public/ keeps lmice.net's public key; normalize only that single key
	// line when re-keyed so every other byte stays strictly verified.
	wantSh := renderInstaller(installSh, "https://lmice.net")
	gotSh, err := os.ReadFile(filepath.Join(root, "site", "public", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	wantPs1 := renderPowerShellFrom("https://lmice.net", "", "", nil, nil, nil, "solo")
	gotPs1, err := os.ReadFile(filepath.Join(root, "site", "public", "install.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	if curPubRaw, err := os.ReadFile(filepath.Join(root, "lmicego", "release-signing.pub")); err == nil {
		wantSh, wantPs1 = normalizeRekeyedInstallers(string(gotSh), wantSh, wantPs1, string(curPubRaw))
	}
	if strings.ReplaceAll(string(gotSh), "\r\n", "\n") != strings.ReplaceAll(wantSh, "\r\n", "\n") {
		t.Error("site/public/install.sh is out of sync with lmicego/install.sh")
	}
	if strings.ReplaceAll(string(gotPs1), "\r\n", "\n") != strings.ReplaceAll(wantPs1, "\r\n", "\n") {
		t.Error("site/public/install.ps1 is out of sync with lmicego/install.ps1")
	}

	// Verify site/worker.js routing & HTTPS/HSTS behavior directly with Node when available.
	node, err := exec.LookPath("node")
	if err != nil {
		return
	}
	absWorker, err := filepath.Abs(workerPath)
	if err != nil {
		t.Fatal(err)
	}
	cliComp, err := os.ReadFile(filepath.Join(root, "components", "linuxmice-cli.toml"))
	if err != nil {
		t.Fatal(err)
	}
	repoURL := ""
	for _, line := range strings.Split(string(cliComp), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "documentation" {
			repoURL = strings.Trim(strings.TrimSpace(v), `"`)
			break
		}
	}
	if repoURL == "" {
		t.Fatal("components/linuxmice-cli.toml missing documentation URL")
	}
	checkJS := fmt.Sprintf(`
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(%q).href);
const worker = mod.default;
const repoURL = %q;
const env = { ASSETS: { fetch: async (req) => new Response("asset:" + new URL(req.url).pathname, { status: 200 }) } };

let r = await worker.fetch(new Request("http://lmice.net/install.sh"), env);
assert.equal(r.status, 301);
assert.equal(r.headers.get("location"), "https://lmice.net/install.sh");
assert.equal(r.headers.get("strict-transport-security"), null);

r = await worker.fetch(new Request("http://www.lmice.net/install.ps1"), env);
assert.equal(r.status, 301);
assert.equal(r.headers.get("location"), "https://lmice.net/install.ps1");

r = await worker.fetch(new Request("https://www.lmice.net/"), env);
assert.equal(r.status, 301);
assert.equal(r.headers.get("location"), "https://lmice.net/");
assert.match(r.headers.get("strict-transport-security") || "", /max-age=31536000/);

r = await worker.fetch(new Request("https://lmice.net/lmice/1.0.1/lmice-1.0.1-linux-x86_64.tar.gz"), env);
assert.equal(r.status, 302);
assert.equal(r.headers.get("location"), repoURL + "/releases/download/v1.0.1/lmice-1.0.1-linux-x86_64.tar.gz");
assert.match(r.headers.get("strict-transport-security") || "", /max-age=31536000/);

r = await worker.fetch(new Request("https://lmice.net/micedale/1.0.1/micedale-1.0.1-linux-x86_64.tar.gz.sha256.minisig"), env);
assert.equal(r.status, 302);
assert.equal(r.headers.get("location"), repoURL + "/releases/download/v1.0.1/micedale-1.0.1-linux-x86_64.tar.gz.sha256.minisig");
assert.match(r.headers.get("strict-transport-security") || "", /max-age=31536000/);

r = await worker.fetch(new Request("https://lmice.net/lmice/1.0.1/micedale-1.0.1-linux-x86_64.tar.gz"), env);
assert.equal(r.status, 200);
assert.equal(await r.text(), "asset:/lmice/1.0.1/micedale-1.0.1-linux-x86_64.tar.gz");

r = await worker.fetch(new Request("https://lmice.net/"), env);
assert.equal(r.status, 200);
assert.equal(await r.text(), "asset:/");

r = await worker.fetch(new Request("http://localhost:8787/"), env);
assert.equal(r.status, 200);
assert.equal(await r.text(), "asset:/");
console.log("WORKER_OK");
`, absWorker, repoURL)
	cmd := exec.Command(node, "--input-type=module", "-e", checkJS)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "WORKER_OK") {
		t.Fatalf("site/worker.js check failed: %v\n%s", err, out)
	}
}

// normalizeRekeyedInstallers swaps the active release-signing.pub key back to
// site/public/install.sh's LMICE_KEY when a fleet-rekeyed release check runs.
func normalizeRekeyedInstallers(gotSh, wantSh, wantPs1, curPubRaw string) (string, string) {
	curLines := strings.Split(strings.TrimSpace(strings.ReplaceAll(curPubRaw, "\r\n", "\n")), "\n")
	if len(curLines) < 2 {
		return wantSh, wantPs1
	}
	curKey := strings.TrimSpace(curLines[1])
	if _, rest, ok := strings.Cut(gotSh, "LMICE_KEY='"); ok {
		if siteKey, _, ok := strings.Cut(rest, "'"); ok && siteKey != "" && curKey != "" && curKey != siteKey {
			wantSh = strings.ReplaceAll(wantSh, curKey, siteKey)
			wantPs1 = strings.ReplaceAll(wantPs1, curKey, siteKey)
		}
	}
	return wantSh, wantPs1
}

// Regression test: when withReleaseKey re-keys lmicego/{release-signing.pub,
// install.sh, install.ps1} for a fleet release check, site/public/install.sh's
// LMICE_KEY='...' is matched so both rendered scripts normalize cleanly while
// any other divergence still fails.
func TestNormalizeRekeyedInstallers(t *testing.T) {
	siteKey := "RWPublicSiteKeyExample0000000000000000000000000000000000"
	fleetKey := "RWFleetReleaseKeyExample11111111111111111111111111111111"
	gotSh := "# header\nLMICE_KEY='" + siteKey + "'\nbody=ok\n"
	wantSh := "# header\nLMICE_KEY='" + fleetKey + "'\nbody=ok\n"
	gotPs1 := "$key = '" + siteKey + "'\nbody=ok\n"
	wantPs1 := "$key = '" + fleetKey + "'\nbody=ok\n"
	pub := "untrusted comment: minisign public key 0123456789ABCDEF\n" + fleetKey + "\n"

	normSh, normPs1 := normalizeRekeyedInstallers(gotSh, wantSh, wantPs1, pub)
	if normSh != gotSh {
		t.Fatalf("normalized install.sh = %q, want %q", normSh, gotSh)
	}
	if normPs1 != gotPs1 {
		t.Fatalf("normalized install.ps1 = %q, want %q", normPs1, gotPs1)
	}
	// Non-key drift must remain visible after normalization.
	driftedSh, _ := normalizeRekeyedInstallers(gotSh, wantSh+"extra\n", wantPs1, pub)
	if driftedSh == gotSh {
		t.Fatal("non-key drift was hidden by normalization")
	}
}
