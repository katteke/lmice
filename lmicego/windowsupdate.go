package main

// lmice tools update on a Windows PC: lmice.exe updates itself (for
// a company's laptop that reaches its fleet one way, so no roll ever
// reaches it, and whose fleet keeps its releases in a private GitHub
// repository).
//
//	lmice tools update [--token-stdin] [-y|-n] [-o json]
//	lmice tools update --from-source [CHECKOUT] [-y|-n] [-o json]
//
// --from-source builds lmice.exe here from a checkout of lmice instead
// (windowsbuild.go) and keeps that checkout: later updates build from it
// too, until --from-release takes a release once more.
//
// It runs the install line's own script with its ending "update", the same
// as a roll runs over a PC's SSH (windowsroll.go), here on the PC itself,
// from where this PC takes its releases:
//
//   - the GitHub releases repository its fleet file names ([fleet]
//     github_releases = "OWNER/NAME", LMICE_GITHUB_RELEASES first), with
//     the token in %USERPROFILE%\.config\linuxmice\github-releases-token
//     (the same file and rules as githubreleases.go on Linux; never shown,
//     sent only to that repository's addresses on GitHub's API);
//     --token-stdin keeps a token read from stdin there first, so it is
//     never typed on a command line;
//   - else the install site whose GUI the install line recorded beside
//     lmice.exe (gui.txt): a home fleet's PC reads its site exactly as a
//     rerun of its line does.
//
// The products beside lmice.exe (products\NAME, from the site or the same
// GitHub repository) are brought to their newest first, and
// $env:LMICE_WITH = 'NAME' adds one.
//
// The script checks the build as it always does (its checksum, its
// signature, by the lmice.exe in use or minisign.exe), keeps a build Windows refuses
// aside, and the lmice.exe in use is moved aside, never overwritten, so it
// may run this. Nothing runs by itself: an agent or a person runs it.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const windowsUpdateSchema = "linuxmice.tools.update.windows.v1"

// githubTokenPattern is a GitHub token as GitHub makes them (ghp_...,
// github_pat_...): one plain word.
var githubTokenPattern = regexp.MustCompile(`^[A-Za-z0-9_]{20,255}$`)

// windowsUpdateReport is what lmice tools update says.
type windowsUpdateReport struct {
	Schema string `json:"schema_version"`
	// Source: "github OWNER/NAME" or the install site's address.
	Source string `json:"source"`
	windowsRolled
}

// windowsUpdateRun runs the rendered script on this PC and returns what it
// printed (a variable: a test runs PowerShell for Linux, or nothing). The
// script goes on PowerShell's stdin as every script lmice runs on Windows
// does, as the text it is: neither the execution policy nor Constrained
// Language Mode treats it differently from the install line, and nothing
// is run through Invoke-Expression (a shape Defender's ClickFix detection
// looks for).
var windowsUpdateRun = func(script string) (string, error) {
	here := Machine{ID: platform.DeviceName(""), Windows: true}
	here.Held = heldNow(here.ID)
	argv, stdin := windowsCommandOn(here, here.ID, script)
	r := runOn(here, here.ID, argv, stdin, 15*time.Minute)
	if !r.Started {
		return "", r.Err
	}
	return r.Stdout + r.Stderr, nil
}

// windowsUpdateSource is where this PC takes lmice from: OWNER/NAME of a
// GitHub releases repository, else the install site install-base.txt or
// gui.txt names.
func windowsUpdateSource(home string) (github, base string, err error) {
	github = os.Getenv("LMICE_GITHUB_RELEASES")
	if github == "" && !fleetFileIsCopy() {
		// A controller's copy of its fleet's file (controller.go) is the
		// fleet's, not this PC's: the PC keeps the source it was installed
		// from.
		github = fleetSettings()["github_releases"]
	}
	if github == "" {
		// What install.ps1 (or this command) recorded when lmice.exe came
		// from GitHub: a PC with no fleet file yet keeps its source.
		raw, _ := os.ReadFile(githubReleasesRecord(home))
		github = strings.TrimSpace(string(raw))
	}
	if github != "" {
		if !githubRepoPattern.MatchString(github) {
			return "", "", fmt.Errorf("github_releases %q is not OWNER/NAME", github)
		}
		return github, "", nil
	}
	if base := installBase(); base != "" {
		return "", base, nil
	}
	if site := installSite(); site != "" {
		return "", site + "/install", nil
	}
	return "", "", errors.New("this PC knows no place to take lmice from: a fleet that keeps its releases in a private GitHub repository names it in this PC's fleet file ([fleet] github_releases = \"OWNER/NAME\"), and a PC installed from an install site updates by running its install line again")
}

// readGitHubToken reads a token from in (one line), never printing it.
func readGitHubToken(in io.Reader) (string, error) {
	line, err := bufio.NewReader(io.LimitReader(in, 4096)).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	token := strings.TrimSpace(line)
	if !githubTokenPattern.MatchString(token) {
		return "", errors.New("--token-stdin read no GitHub token from stdin (one line, as GitHub gives it: ghp_... or github_pat_...); nothing was kept")
	}
	return token, nil
}

// windowsSelfUpdate is lmice tools update on a Windows PC.
func windowsSelfUpdate(opts cli.Options, words []string, in io.Reader, out io.Writer) (err error) {
	tokenStdin, fromSource, fromRelease, sourceDir := false, false, false, ""
	for i := 0; i < len(words); i++ {
		switch w := words[i]; w {
		case "--token-stdin":
			tokenStdin = true
		case "--from-source":
			fromSource = true
			if i+1 < len(words) && !strings.HasPrefix(words[i+1], "-") {
				sourceDir = words[i+1]
				i++
			}
		case "--from-release":
			fromRelease = true
		case "lmice":
			// lmice tools update lmice: the same.
		default:
			return cli.UsageError("usage: lmice tools update [--token-stdin | --from-source [CHECKOUT] | --from-release] [-y|-n] (lmice.exe takes its newest build from this PC's fleet's GitHub releases repository or its install site, or builds it here from a checkout of lmice)")
		}
	}
	if fromSource && (tokenStdin || fromRelease) {
		return cli.UsageError("--from-source builds lmice.exe here from a checkout: no --token-stdin or --from-release with it")
	}
	if len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("lmice tools update updates lmice.exe on this PC only: no -d or --fleet (a roll from the fleet updates its own PCs)")
	}
	// A held PC (lmice hold, or in a call: inCallHold) takes no update now,
	// a build from a checkout included (a minute of every core); the next
	// run tries again.
	if why := heldNow(platform.DeviceName("")); why != "" && !opts.DryRun {
		got := windowsRolled{Device: platform.DeviceName(""), State: "held", Running: "lmice " + Version, Detail: why + "; lmice.exe stays " + Version + ", and the next lmice tools update tries again"}
		if opts.JSON {
			return cli.WriteJSON(out, windowsUpdateReport{Schema: windowsUpdateSchema, windowsRolled: got})
		}
		fmt.Fprintf(out, "held %s\n", got.Detail)
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	// A PC that built lmice.exe from a checkout keeps building from it.
	if kept := readLmiceSource(home); !fromSource && !fromRelease && !tokenStdin && kept != "" {
		fromSource, sourceDir = true, kept
	}
	if fromSource {
		return windowsUpdateFromSource(opts, home, sourceDir, out)
	}
	github, base, err := windowsUpdateSource(home)
	if err != nil {
		return err
	}
	where, source := base, base
	if github != "" {
		where, source = "GitHub "+github, "github "+github
	}
	question := fmt.Sprintf("Update lmice.exe on this PC from %s (the install line's own script, ending update: its newest Windows build, checked on this PC by its checksum and its signature (by the lmice.exe in use, else minisign.exe where it is on PATH, else the script's own PowerShell; never unchecked); then PATH, the Settings entry and the Start entry; nothing else)?", where)
	if tokenStdin {
		question = "Keep the GitHub token read from stdin in %USERPROFILE%\\.config\\linuxmice\\github-releases-token (never shown) once GitHub has answered with it, then: " + question
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("tools.update", question, err) }()
	if tokenStdin {
		if github == "" {
			return errors.New("--token-stdin is for a fleet whose releases are in a GitHub repository: this PC's fleet file names none ([fleet] github_releases)")
		}
		token, err := readGitHubToken(in)
		if err != nil {
			return err
		}
		// Handed to the update script for this run alone: install.ps1
		// keeps it in the token file only once GitHub answered with it, so
		// a token that cannot read the repository never replaces one that
		// can (it had been written first, 2026-11-26).
		os.Setenv("LMICE_GITHUB_TOKEN", token)
		defer os.Unsetenv("LMICE_GITHUB_TOKEN")
		// The repository with it (one given by LMICE_GITHUB_RELEASES once),
		// so later updates and lmice fleet standalone know it. Its folder
		// may not be there yet on a new PC: writing the token file had made
		// it until 9f1fa57e.
		if err := os.MkdirAll(filepath.Dir(githubReleasesRecord(home)), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(githubReleasesRecord(home), []byte(github+"\n"), 0o600); err != nil {
			return err
		}
	}
	if github != "" && os.Getenv("LMICE_GITHUB_TOKEN") == "" {
		if raw, err := os.ReadFile(githubTokenFile(home)); err != nil || strings.TrimSpace(string(raw)) == "" {
			return fmt.Errorf("reading lmice's releases from %s needs a token with read access to that repository's contents: keep one with lmice tools update --token-stdin -y (it reads the token from stdin, e.g. Get-Clipboard | lmice tools update --token-stdin -y)", github)
		}
	}
	script := renderPowerShellFrom(base, github, "", nil, nil, nil, "update")
	if err := runWindowsUpdate(opts, out, script, where, source); err != nil {
		return err
	}
	if fromRelease {
		_ = os.Remove(lmiceSourceRecord(home))
	}
	return nil
}

// installedSays is the first line lmice.exe at exe prints for --version
// (a variable: tests answer for it).
var installedSays = func(exe string) string {
	out, err := exec.Command(exe, "--version").Output()
	if err != nil {
		return ""
	}
	line, _, _ := strings.Cut(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n")
	return strings.TrimSpace(line)
}

// windowsUpdateFromSource builds lmice.exe from the checkout dir (".",
// the folder lmice runs in, when none is given) and installs it with the
// install line's own script read from a folder (windowsbuild.go).
func windowsUpdateFromSource(opts cli.Options, home, dir string, out io.Writer) (err error) {
	if dir == "" {
		dir = "."
	}
	top, err := lmiceCheckout(dir)
	if err != nil {
		return cli.UsageError(fmt.Sprintf("lmice tools update --from-source builds from a checkout of lmice: %v (give its folder: lmice tools update --from-source FOLDER)", err))
	}
	version, committed, err := checkoutVersion(top)
	if err != nil {
		return err
	}
	which := "the commit checked out in " + top
	// Only what is merged into the checkout is built: its upstream's newer
	// commits are named, never taken, so code pushed from another machine
	// runs here only after someone here has read and merged it (2026-12-02).
	up, newer, note := upstreamAhead(top)
	if up != "" {
		note = fmt.Sprintf("its upstream branch has %d newer commit(s), not built: they are built once merged into the checkout (git merge --ff-only @{u}, after reading them)", newer)
	}
	if note != "" {
		which += " (" + note + ")"
	}
	// The commit already installed: nothing to build (the daily task asks
	// every day, and a build takes a minute of every core).
	if exe := installedLmiceExe(); exe != "" && installedSays(exe) == "lmice "+version {
		got := windowsRolled{Device: platform.DeviceName(""), State: "current", Version: version, Running: "lmice " + version, Detail: "already " + version + ", " + which + "; nothing was built"}
		if opts.JSON {
			return cli.WriteJSON(out, windowsUpdateReport{Schema: windowsUpdateSchema, Source: "checkout " + top, windowsRolled: got})
		}
		fmt.Fprintf(out, "current %s\n", got.Detail)
		return nil
	}
	keep := mainCheckout(top)
	step := "Build"
	if note != "" {
		step = "Build (" + note + ")"
	}
	question := fmt.Sprintf("%s lmice.exe %s on this PC from the checkout %s (as a release builds it, with go; it carries no release signature, which only the release key's holder makes) and install it with the install line's own script, ending update: its checksum checked, then PATH, the Settings entry and the Start entry; nothing else; later lmice tools update builds from %s too (--from-release takes a release once more)?", step, version, top, map[bool]string{true: "this checkout", false: "its main checkout " + keep}[keep == top])
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("tools.update", question, err) }()
	if err := os.MkdirAll(filepath.Dir(lmiceSourceRecord(home)), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(lmiceSourceRecord(home), []byte(keep+"\n"), 0o600); err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "lmice-build-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	site, err := buildLocalSite(top, version, committed, work)
	if err != nil {
		return fmt.Errorf("building lmice.exe from %s: %w", top, err)
	}
	// The install script installs a build without a release signature only
	// with this, from a folder (file://), never from a site or GitHub.
	os.Setenv("LMICE_LOCAL_BUILD", "1")
	defer os.Unsetenv("LMICE_LOCAL_BUILD")
	script := renderPowerShellFrom(fileURL(site), "", "", nil, nil, nil, "update")
	return runWindowsUpdate(opts, out, script, "this PC's own build of "+top, "checkout "+top)
}

// runWindowsUpdate runs the update script and reports what it did.
func runWindowsUpdate(opts cli.Options, out io.Writer, script, where, source string) error {
	answer, err := windowsUpdateRun(script)
	if err != nil {
		return fmt.Errorf("PowerShell could not run the update: %w", err)
	}
	version := ""
	for _, line := range strings.Split(strings.ReplaceAll(answer, "\r\n", "\n"), "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "lmice-update: "); ok {
			if word, value, _ := strings.Cut(rest, " "); word == "installed" || word == "current" || word == "blocked" {
				version = value
				break
			}
		}
	}
	got := parseWindowsRoll(platform.DeviceName(""), answer, version)
	got.Detail = strings.Replace(got.Detail, "from the install site", "from "+where, 1)
	got.Detail = strings.Replace(got.Detail, "the next roll", "the next lmice tools update", 1)
	got.Detail += productsNote(got.Products)
	report := windowsUpdateReport{Schema: windowsUpdateSchema, Source: source, windowsRolled: got}
	if opts.JSON {
		if err := cli.WriteJSON(out, report); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(out, "%s %s\n", got.State, got.Detail)
	}
	if got.State == "failed" || got.State == "blocked" {
		return cli.RemoteExit{Code: 1}
	}
	return nil
}
