package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeGitHubReleases is a private GitHub releases repository o/r as
// GitHub's API shows it: releases with their assets, each asset's bytes
// for the token alone. It records every request's path and whether it
// carried the token.
type fakeGitHubReleases struct {
	mu       sync.Mutex
	url      string
	files    map[string][]byte // asset name -> bytes
	releases []string          // versions, newest first
	// products: another tool's versions in the same repository, newest
	// first (a product beside lmice.exe, released as NAME-VERSION).
	products map[string][]string
	ids      map[string]int // asset name -> its id
	asked    []string
}

func (g *fakeGitHubReleases) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	g.asked = append(g.asked, r.URL.Path+" "+fmt.Sprint(r.Header.Get("Authorization") != ""))
	g.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer ghp_testtokentesttokentest" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch {
	case r.URL.Path == "/repos/o/r/releases" && r.URL.Query().Get("page") == "1":
		var list []map[string]any
		tagged := []string{}
		for _, v := range g.releases {
			tagged = append(tagged, "lmice-"+v)
		}
		for tool, versions := range g.products {
			for _, v := range versions {
				tagged = append(tagged, tool+"-"+v)
			}
		}
		for _, tag := range tagged {
			cut := strings.LastIndex(tag, "-")
			v := tag[strings.LastIndex(tag[:cut], "-")+1:]
			var assets []map[string]string
			for name := range g.files {
				if strings.HasPrefix(name, tag+"-") {
					// Each asset keeps its address across listings, as on GitHub.
					if g.ids == nil {
						g.ids = map[string]int{}
					}
					if g.ids[name] == 0 {
						g.ids[name] = len(g.ids) + 1
					}
					id := g.ids[name]
					assets = append(assets, map[string]string{"name": name, "url": fmt.Sprintf("%s/repos/o/r/releases/assets/%d", g.url, id)})
					g.files[fmt.Sprint(id)] = g.files[name]
				}
			}
			// An asset whose address is elsewhere never gets the token.
			assets = append(assets, map[string]string{"name": "lmice-" + v + "-windows-x86_64.tar.gz.sha256.extra", "url": "https://elsewhere.example/x"})
			list = append(list, map[string]any{"tag_name": tag, "created_at": "2026-11-17T10:00:00Z", "assets": assets})
		}
		_ = json.NewEncoder(w).Encode(list)
	case r.URL.Path == "/repos/o/r/releases":
		_, _ = w.Write([]byte("[]"))
	case strings.HasPrefix(r.URL.Path, "/repos/o/r/releases/assets/"):
		if r.Header.Get("Accept") != "application/octet-stream" {
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}
		body, ok := g.files[strings.TrimPrefix(r.URL.Path, "/repos/o/r/releases/assets/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	default:
		http.NotFound(w, r)
	}
}

// windowsBuild is a build of lmice for Windows as the release host makes
// one: bin/lmice.exe (here a script PowerShell for Linux can start, that
// answers its version), with its checksum and signature.
func (g *fakeGitHubReleases) windowsBuild(t *testing.T, s *signer, version string) {
	g.windowsBuildWith(t, s, version, "#!/bin/sh\necho 'lmice "+version+"'\n")
}

// windowsBuildWith is windowsBuild with its lmice.exe's own script.
func (g *fakeGitHubReleases) windowsBuildWith(t *testing.T, s *signer, version, script string) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	exe := []byte(script)
	_ = tw.WriteHeader(&tar.Header{Name: "bin/", Typeflag: tar.TypeDir, Mode: 0o755})
	_ = tw.WriteHeader(&tar.Header{Name: "bin/lmice.exe", Mode: 0o755, Size: int64(len(exe))})
	_, _ = tw.Write(exe)
	_ = tw.Close()
	_ = gz.Close()
	file := "lmice-" + version + "-windows-x86_64.tar.gz"
	sum := sha256.Sum256(buf.Bytes())
	check := []byte(hex.EncodeToString(sum[:]) + "  " + file + "\n")
	g.files[file] = buf.Bytes()
	g.files[file+".sha256"] = check
	g.files[file+".sha256.minisig"] = s.sign(t, check, "lmice release "+file)
}

// lmice tools update on a Windows PC whose fleet keeps its releases in a
// GitHub repository, run end to end: the install line's own script, as
// PowerShell runs it (full and Constrained Language Mode), against a
// stand-in for GitHub's API. It takes the newest signed build, checks it,
// and installs it; run again it changes nothing; the token goes only to the
// repository's own addresses and is never printed; without a token it
// says how to keep one.
func TestLmiceExeUpdatesItselfFromGitHub(t *testing.T) {
	pwsh := pwshForTests(t)
	s := newSigner(t)
	g := &fakeGitHubReleases{files: map[string][]byte{}, releases: []string{"2026.11.17-bbbbbbbbbb", "2026.11.16-aaaaaaaaaa"}}
	g.windowsBuild(t, s, "2026.11.17-bbbbbbbbbb")
	g.windowsBuild(t, s, "2026.11.16-aaaaaaaaaa")
	server := httptest.NewServer(g)
	defer server.Close()
	g.url = server.URL

	oldNative, oldRun := platform.NativeWindows, windowsUpdateRun
	t.Cleanup(func() { platform.NativeWindows, windowsUpdateRun = oldNative, oldRun })
	platform.NativeWindows = true

	for _, mode := range []string{"FullLanguage", "ConstrainedLanguage"} {
		home, _, update, scripts, outputs := windowsUpdateFor(t, pwsh, mode, s, server.URL)

		// No token yet: it says how to keep one, and runs nothing.
		if _, err := update(""); err == nil || !strings.Contains(err.Error(), "--token-stdin") || len(*scripts) != 0 {
			t.Fatalf("%s: without a token: %v", mode, err)
		}
		if _, err := update("not a token\n", "--token-stdin"); err == nil || len(*scripts) != 0 {
			t.Fatalf("%s: a bad token was kept: %v", mode, err)
		}
		r, err := update("ghp_testtokentesttokentest\n", "--token-stdin")
		if err != nil || r.State != "installed" || r.Version != "2026.11.17-bbbbbbbbbb" || r.Running != "2026.11.17-bbbbbbbbbb" || r.Source != "github o/r" || !strings.Contains(r.Detail, "from GitHub o/r") {
			t.Fatalf("%s: update: %+v %v\n%s", mode, r, err, lastOutput(*outputs))
		}
		if raw, _ := os.ReadFile(githubTokenFile(home)); strings.TrimSpace(string(raw)) != "ghp_testtokentesttokentest" {
			t.Fatalf("%s: the token file: %q", mode, raw)
		}
		// The repository is kept with the token, so later updates need no
		// LMICE_GITHUB_RELEASES and no fleet file.
		if raw, _ := os.ReadFile(githubReleasesRecord(home)); strings.TrimSpace(string(raw)) != "o/r" {
			t.Fatalf("%s: the repository record: %q", mode, raw)
		}
		if said, _ := exec.Command(filepath.Join(home, ".lmice", "lmice.exe"), "--version").Output(); strings.TrimSpace(string(said)) != "lmice 2026.11.17-bbbbbbbbbb" {
			t.Fatalf("%s: lmice.exe answers %q", mode, said)
		}
		// Again: the same build, nothing to do.
		if r, err := update(""); err != nil || r.State != "current" {
			t.Fatalf("%s: second update: %+v %v", mode, r, err)
		}
		// A build whose checksum is not its own is refused; the one in use stays.
		g.releases = append([]string{"2026.11.18-cccccccccc"}, g.releases...)
		g.windowsBuild(t, s, "2026.11.18-cccccccccc")
		g.files["lmice-2026.11.18-cccccccccc-windows-x86_64.tar.gz"] = []byte("swapped")
		if r, err := update(""); err == nil || r.State != "failed" || !strings.Contains(r.Detail, "does not match its checksum") {
			t.Fatalf("%s: a swapped build: %+v %v", mode, r, err)
		}
		g.releases = g.releases[1:]
		// A build signed by another key is refused where minisign is on PATH.
		if _, err := exec.LookPath("minisign"); err == nil {
			g.releases = append([]string{"2026.11.19-dddddddddd"}, g.releases...)
			g.windowsBuild(t, newSigner(t), "2026.11.19-dddddddddd")
			if r, err := update(""); err == nil || r.State != "failed" || !strings.Contains(r.Detail, "signature") {
				t.Fatalf("%s: a build signed by another key: %+v %v", mode, r, err)
			}
			g.releases = g.releases[1:]
		}
	}
	for _, a := range g.asked {
		if !strings.HasPrefix(a, "/repos/o/r/releases") {
			t.Errorf("asked outside the repository: %s", a)
		}
	}
	for _, sc := range []string{"ghp_testtokentesttokentest"} {
		if strings.Contains(strings.Join(g.asked, "\n"), sc) {
			t.Error("the token went into an address")
		}
	}
}

// windowsUpdateFor runs lmice tools update as a Windows PC whose fleet
// keeps its releases in the GitHub repository o/r at url: the install
// line's own script under PowerShell in MODE, with its own HOME and
// LOCALAPPDATA; the release key is s's. It returns the PC's home, its
// LOCALAPPDATA, the update and the scripts and outputs of each run.
func windowsUpdateFor(t *testing.T, pwsh, mode string, s *signer, url string) (string, string, func(string, ...string) (windowsUpdateReport, error), *[]string, *[]string) {
	t.Helper()
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "changes.jsonl"))
	t.Setenv("LMICE_GITHUB_RELEASES", "o/r")
	t.Setenv("LMICE_GITHUB_API", url)
	local := filepath.Join(home, "AppData", "Local")
	t.Setenv("LOCALAPPDATA", local)
	var scripts, outputs []string
	windowsUpdateRun = func(script string) (string, error) {
		if s != nil {
			script = strings.Replace(script, "$key = '"+releaseKey()+"'", "$key = '"+s.pub+"'", 1)
		}
		scripts = append(scripts, script)
		file := filepath.Join(t.TempDir(), "update.ps1")
		if err := os.WriteFile(file, []byte("$ExecutionContext.SessionState.LanguageMode = '"+mode+"'\n"+script), 0o600); err != nil {
			return "", err
		}
		temp := t.TempDir()
		out, err := pwshRun(t, func() *exec.Cmd {
			cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", file)
			cmd.Env = append(os.Environ(), "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off", "NO_COLOR=1",
				"USERPROFILE="+home, "TEMP="+temp, "PROCESSOR_ARCHITECTURE=AMD64", "COMPUTERNAME=PC1")
			return cmd
		})
		outputs = append(outputs, string(out))
		return string(out), err
	}
	update := func(stdin string, args ...string) (windowsUpdateReport, error) {
		var out bytes.Buffer
		err := windowsSelfUpdate(cli.Options{JSON: true, Yes: true}, args, strings.NewReader(stdin), &out)
		var r windowsUpdateReport
		if out.Len() > 0 {
			if jerr := json.Unmarshal(out.Bytes(), &r); jerr != nil {
				t.Fatalf("%s: %v %s", mode, jerr, out.String())
			}
		}
		return r, err
	}
	return home, local, update, &scripts, &outputs
}

// Smart App Control may start a build from the download folder and refuse
// the same file once it is lmice.exe (then no lmice runs after the roll).
// The update asks the active lmice.exe again, puts the
// previous one back, keeps the build in blocked\VERSION for a later run
// and says blocked; the next run tries it again.
func TestLmiceExeRefusedOnceInPlaceGoesBack(t *testing.T) {
	pwsh := pwshForTests(t)
	s := newSigner(t)
	g := &fakeGitHubReleases{files: map[string][]byte{}, releases: []string{"2026.11.16-aaaaaaaaaa"}}
	g.windowsBuild(t, s, "2026.11.16-aaaaaaaaaa")
	server := httptest.NewServer(g)
	defer server.Close()
	g.url = server.URL
	oldNative, oldRun := platform.NativeWindows, windowsUpdateRun
	t.Cleanup(func() { platform.NativeWindows, windowsUpdateRun = oldNative, oldRun })
	platform.NativeWindows = true

	for _, mode := range []string{"FullLanguage", "ConstrainedLanguage"} {
		home, _, update, _, outputs := windowsUpdateFor(t, pwsh, mode, s, server.URL)
		_ = home
		exe := filepath.Join(home, ".lmice", "lmice.exe")
		said := func() string {
			out, _ := exec.Command(exe, "--version").Output()
			return strings.TrimSpace(string(out))
		}
		g.releases = []string{"2026.11.16-aaaaaaaaaa"}
		if r, err := update("ghp_testtokentesttokentest\n", "--token-stdin"); err != nil || r.State != "installed" || said() != "lmice 2026.11.16-aaaaaaaaaa" {
			t.Fatalf("%s: first: %+v %v\n%s", mode, r, err, lastOutput(*outputs))
		}
		// The newest answers from the download folder, refused once in place.
		g.releases = append([]string{"2026.11.17-bbbbbbbbbb"}, g.releases...)
		g.windowsBuildWith(t, s, "2026.11.17-bbbbbbbbbb", "#!/bin/sh\ncase \"$0\" in */.lmice/lmice.exe) echo 'An Application Control policy has blocked this file' >&2; exit 1 ;; esac\necho 'lmice 2026.11.17-bbbbbbbbbb'\n")
		r, _ := update("")
		if r.State != "blocked" || said() != "lmice 2026.11.16-aaaaaaaaaa" {
			t.Fatalf("%s: refused in place: %+v, lmice.exe answers %q\n%s", mode, r, said(), lastOutput(*outputs))
		}
		kept := filepath.Join(home, ".lmice", "blocked", "2026.11.17-bbbbbbbbbb")
		if _, err := os.Stat(filepath.Join(kept, "lmice.exe")); err != nil {
			t.Fatalf("%s: the refused build is not kept aside: %v", mode, err)
		}
		since, err := os.ReadFile(filepath.Join(kept, "since.txt"))
		if err != nil {
			t.Fatalf("%s: no since.txt: %v", mode, err)
		}
		if _, err := os.Stat(filepath.Join(home, ".lmice", "versions", "2026.11.17-bbbbbbbbbb")); err == nil {
			t.Errorf("%s: the refused build stayed among the versions", mode)
		}
		// Again: the newest is tried again, still refused in place; it keeps
		// its first refusal's time and the one in use stays.
		r, _ = update("")
		if r.State != "blocked" || said() != "lmice 2026.11.16-aaaaaaaaaa" {
			t.Fatalf("%s: again: %+v, lmice.exe answers %q\n%s", mode, r, said(), lastOutput(*outputs))
		}
		if again, _ := os.ReadFile(filepath.Join(kept, "since.txt")); string(again) != string(since) {
			t.Errorf("%s: since.txt %q, was %q", mode, again, since)
		}
	}
}

func lastOutput(scripts []string) string {
	if len(scripts) == 0 {
		return "(nothing ran)"
	}
	return scripts[len(scripts)-1]
}

// Without a GitHub repository, a PC installed from a fleet's site updates
// from the site its line recorded (gui.txt); with neither it says what to
// do. The source is read, nothing runs.
func TestLmiceExeUpdatesFromWhereItCameFrom(t *testing.T) {
	oldNative := platform.NativeWindows
	t.Cleanup(func() { platform.NativeWindows = oldNative })
	platform.NativeWindows = true
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LMICE_GITHUB_RELEASES", "")
	local := filepath.Join(home, "AppData", "Local")
	t.Setenv("LOCALAPPDATA", local)
	if _, _, err := windowsUpdateSource(home); err == nil || !strings.Contains(err.Error(), "github_releases") {
		t.Fatalf("no source: %v", err)
	}
	_ = os.MkdirAll(filepath.Join(local, "lmice"), 0o755)
	_ = os.WriteFile(filepath.Join(local, "lmice", "gui.txt"), []byte("https://box.example.ts.net:7346\r\n"), 0o644)
	if gh, base, err := windowsUpdateSource(home); err != nil || gh != "" || base != "https://box.example.ts.net:7346/install" {
		t.Fatalf("from the site: %q %q %v", gh, base, err)
	}
	// Installed from GitHub (install.ps1 or tools update --token-stdin left
	// the record): that repository, before the site.
	_ = os.MkdirAll(filepath.Join(home, ".config", "linuxmice"), 0o700)
	_ = os.WriteFile(githubReleasesRecord(home), []byte("o/r\r\n"), 0o600)
	if gh, base, err := windowsUpdateSource(home); err != nil || gh != "o/r" || base != "" {
		t.Fatalf("from the record: %q %q %v", gh, base, err)
	}
	_ = os.WriteFile(githubReleasesRecord(home), []byte("o/r;x\n"), 0o600)
	if _, _, err := windowsUpdateSource(home); err == nil {
		t.Fatal("a recorded repository that is not OWNER/NAME was taken")
	}
	_ = os.Remove(githubReleasesRecord(home))
	t.Setenv("LMICE_GITHUB_RELEASES", "o/r;x")
	if _, _, err := windowsUpdateSource(home); err == nil {
		t.Fatal("a repository name that is not OWNER/NAME was taken")
	}
	// The script lmice.exe runs has the repository written in, and a site's
	// keeps the placeholder's empty value.
	if ps := renderPowerShellFrom("", "o/r", "", nil, nil, nil, "update"); !strings.Contains(ps, "$gh = 'o/r'") || !strings.Contains(ps, "$ending = 'update'") {
		t.Fatal("the update script does not carry the repository")
	}
	if ps := renderPowerShell("https://box.example:7346/install", "", nil, nil, nil); !strings.Contains(ps, "$gh = ''") {
		t.Fatal("a site's script names a repository")
	}
}

// lmice tools update on lmice.exe runs on the PC itself, never sent to a
// fleet device; -d is refused.
func TestLmiceExeRunsToolsUpdateItself(t *testing.T) {
	oldNative, oldRun := platform.NativeWindows, windowsUpdateRun
	t.Cleanup(func() { platform.NativeWindows, windowsUpdateRun = oldNative, oldRun })
	platform.NativeWindows = true
	windowsUpdateRun = func(string) (string, error) {
		t.Fatal("a dry run ran the update")
		return "", nil
	}
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "changes.jsonl"))
	t.Setenv("LMICE_GITHUB_RELEASES", "o/r")
	var out strings.Builder
	// -n: the plan (on stderr) and cli.ErrPlanned, from windowsSelfUpdate here.
	if err := run([]string{"tools", "update", "-n"}, &out); !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("%v %s", err, out.String())
	}
	if err := run([]string{"tools", "update", "-d", "pc2", "-n"}, &out); err == nil {
		t.Fatal("lmice tools update -d was taken")
	}
}

// install.ps1 run from a clone as it is (Get-Content -Raw | iex, nothing
// written in): with LMICE_GITHUB_RELEASES and the token it
// installs lmice.exe from the GitHub repository, checks the build against
// lmice's release key (written in install.ps1 for that case, the same as
// install.sh's), and records the repository for lmice tools update.
func TestInstallPs1FromACloneInstallsFromGitHub(t *testing.T) {
	t.Parallel()
	if !strings.Contains(installPs1, "$key = '"+releaseKey()+"'") {
		t.Fatal("install.ps1's release key for a run from a clone is not install.sh's")
	}
	pwsh := pwshForTests(t)
	s := newSigner(t)
	g := &fakeGitHubReleases{files: map[string][]byte{}, releases: []string{"2026.11.19-eeeeeeeeee"}}
	g.windowsBuild(t, s, "2026.11.19-eeeeeeeeee")
	server := httptest.NewServer(g)
	defer server.Close()
	g.url = server.URL
	for _, mode := range []string{"FullLanguage", "ConstrainedLanguage"} {
		home := t.TempDir()
		temp := t.TempDir()
		local := filepath.Join(home, "AppData", "Local")
		// The test signs with its own key: that one stands in for the release key.
		script := strings.Replace(installPs1, "$key = '"+releaseKey()+"'", "$key = '"+s.pub+"'", 1)
		file := filepath.Join(t.TempDir(), "install.ps1")
		if err := os.WriteFile(file, []byte("$ExecutionContext.SessionState.LanguageMode = '"+mode+"'\n"+script), 0o600); err != nil {
			t.Fatal(err)
		}
		out, _ := pwshRun(t, func() *exec.Cmd {
			cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", file)
			cmd.Env = append(os.Environ(), "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off", "NO_COLOR=1",
				"HOME="+home, "USERPROFILE="+home, "LOCALAPPDATA="+local, "TEMP="+temp, "PROCESSOR_ARCHITECTURE=AMD64", "COMPUTERNAME=PC1",
				"LMICE_GITHUB_RELEASES=o/r", "LMICE_GITHUB_API="+server.URL, "LMICE_GITHUB_TOKEN=ghp_testtokentesttokentest")
			return cmd
		})
		if said, _ := exec.Command(filepath.Join(home, ".lmice", "lmice.exe"), "--version").Output(); strings.TrimSpace(string(said)) != "lmice 2026.11.19-eeeeeeeeee" {
			t.Fatalf("%s: lmice.exe answers %q\n%s", mode, said, out)
		}
		if _, err := exec.LookPath("minisign"); err == nil && !strings.Contains(string(out), "Signature and checksum checked") {
			t.Fatalf("%s: the signature was not checked:\n%s", mode, out)
		}
		if raw, _ := os.ReadFile(githubReleasesRecord(home)); strings.TrimSpace(string(raw)) != "o/r" {
			t.Fatalf("%s: the repository record: %q\n%s", mode, raw, out)
		}
		if strings.Contains(string(out), "ghp_testtokentesttokentest") {
			t.Fatalf("%s: the token was shown", mode)
		}
	}
}
