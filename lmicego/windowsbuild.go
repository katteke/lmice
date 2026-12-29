// lmice tools update --from-source on lmice.exe: lmice.exe built on this PC
// from a checkout of lmice and installed by the install line's own script,
// as lmice on Linux has always built itself from its checkout (lmice tools
// update lmice). The build is laid out as an install site in a folder of
// its own (lmice/latest, the archive and its checksum, uninstall.ps1) and
// the script reads it from there (file://) with LMICE_LOCAL_BUILD=1: its
// checksum is checked, and it carries no release signature, which only the
// release key's holder makes; nowhere else does the script install a build
// without one. The checkout's own commit names the build, as a release's
// does (YYYY.MM.DD-COMMIT), so a change not committed is refused.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// lmiceSourceRecord is where the checkout lmice.exe builds from is kept:
// once given (--from-source DIR), lmice tools update builds from it again.
func lmiceSourceRecord(home string) string {
	return filepath.Join(home, ".config", "linuxmice", "lmice-source")
}

// readLmiceSource is the checkout kept, "" when none.
func readLmiceSource(home string) string {
	raw, err := os.ReadFile(lmiceSourceRecord(home))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// lmiceCheckout is DIR as a checkout of lmice: its top folder, which holds
// lmicego/go.mod of lmice's module and components/. "" with why when not.
func lmiceCheckout(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	top, err := checkoutGit(abs, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", fmt.Errorf("%s is not in a git checkout (%v)", abs, err)
	}
	top = filepath.Clean(top)
	if mod, err := moduleOf(filepath.Join(top, "lmicego")); err != nil || !strings.HasSuffix(mod, "/lmicego") {
		return "", fmt.Errorf("%s is not a checkout of lmice (no lmicego/go.mod of lmice's module)", top)
	}
	if _, err := os.Stat(filepath.Join(top, "components")); err != nil {
		return "", fmt.Errorf("%s has no components folder", top)
	}
	return top, nil
}

// mainCheckout is the checkout later updates build from: top, or for a linked
// worktree the checkout it belongs to, as a worktree goes once its work is
// merged and every update after that would fail.
func mainCheckout(top string) string {
	dir, err := checkoutGit(top, "rev-parse", "--path-format=absolute", "--git-dir")
	common, cerr := checkoutGit(top, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil || cerr != nil || samePath(dir, common) || filepath.Base(filepath.Clean(common)) != ".git" {
		return top
	}
	if main, err := lmiceCheckout(filepath.Dir(filepath.Clean(common))); err == nil {
		return main
	}
	return top
}

// checkoutGit runs git in dir and returns its output, trimmed.
var checkoutGit = func(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && len(exit.Stderr) > 0 {
			return "", errors.New(strings.TrimSpace(string(exit.Stderr)))
		}
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// checkoutVersion is the build's name as a release's: the commit's date and
// its first ten hex digits, and the commit's time (main.Committed). A
// change to a tracked file not committed is refused: the build would carry
// a commit's name without being that commit.
func checkoutVersion(top string) (version, committed string, err error) {
	dirty, err := checkoutGit(top, "status", "--porcelain", "--untracked-files=no")
	if err != nil {
		return "", "", err
	}
	if dirty != "" {
		return "", "", fmt.Errorf("%s has changes not committed (git status), so a build of it would carry a commit's name it is not: commit them first", top)
	}
	return checkoutVersionAt(top, "HEAD")
}

// checkoutVersionAt is checkoutVersion's name for one commit of the checkout.
func checkoutVersionAt(top, rev string) (version, committed string, err error) {
	day, err := checkoutGit(top, "log", "-1", "--format=%cd", "--date=format:%Y.%m.%d", rev)
	if err != nil {
		return "", "", err
	}
	short, err := checkoutGit(top, "rev-parse", "--short=10", rev)
	if err != nil {
		return "", "", err
	}
	committed, err = checkoutGit(top, "log", "-1", "--format=%ct", rev)
	if err != nil {
		return "", "", err
	}
	return day + "-" + short, committed, nil
}

// upstreamAhead fetches the checkout's upstream branch and names its commit
// and how many commits it is ahead when the checkout could follow it by a
// fast-forward; the daily update names them and does not take them (only
// what is merged here is built). A checkout without an upstream gives
// nothing; one that could not fetch, or has commits its upstream lacks,
// gives a note saying so. The fetch never asks for a password (a scheduled
// run has nobody to answer).
func upstreamAhead(top string) (commit string, newer int, note string) {
	if _, err := checkoutGit(top, "rev-parse", "-q", "--verify", "@{u}"); err != nil {
		return "", 0, ""
	}
	if _, err := checkoutGit(top, "-c", "credential.interactive=never", "fetch", "-q"); err != nil {
		return "", 0, "its upstream could not be fetched (" + err.Error() + "), so the commit checked out is built"
	}
	up, err := checkoutGit(top, "rev-parse", "@{u}")
	if err != nil {
		return "", 0, ""
	}
	head, err := checkoutGit(top, "rev-parse", "HEAD")
	if err != nil || head == up {
		return "", 0, ""
	}
	if _, err := checkoutGit(top, "merge-base", "--is-ancestor", "HEAD", up); err != nil {
		return "", 0, "the checkout has commits its upstream lacks, so the commit checked out is built"
	}
	n, _ := checkoutGit(top, "rev-list", "--count", "HEAD.."+up)
	newer, _ = strconv.Atoi(n)
	return up, newer, ""
}

// lmiceAppName is the optional Windows desktop app placed beside lmice.exe.
const lmiceAppName = "lmice-app.exe"

// goRun runs go with the environment given added, in dir.
var goRun = func(dir string, env []string, args ...string) error {
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("go %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// goRunStream runs go in dir with env added, streaming output live to stream
// (when non-nil) while capturing output for failure summaries.
var goRunStream = func(dir string, env []string, stream io.Writer, args ...string) (string, error) {
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var buf bytes.Buffer
	w := io.Writer(&buf)
	if stream != nil {
		w = io.MultiWriter(&buf, stream)
	}
	cmd.Stdout = w
	cmd.Stderr = w
	err := cmd.Run()
	return buf.String(), err
}

// installedLmiceApp returns the path to lmice-app.exe when installed beside
// lmice.exe, or "" when absent.
func installedLmiceApp() string {
	if exe := installedLmiceExe(); exe != "" {
		cand := filepath.Join(filepath.Dir(exe), lmiceAppName)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	for _, dir := range lmiceInstallDirs() {
		cand := filepath.Join(dir, lmiceAppName)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	return ""
}

// buildLmiceApp builds the optional desktop app (micedale/app) for Windows
// into out when its source module is present in checkout top.
func buildLmiceApp(top, version, out string) error {
	appDir := filepath.Join(top, "micedale", "app")
	guiDir := filepath.Join(top, "micedale")
	guiModule, err := moduleOf(guiDir)
	if err != nil {
		return fmt.Errorf("micedale/go.mod names no module: %w", err)
	}
	ldflags := "-s -w -H=windowsgui -X " + guiModule + "/internal/gui.Version=" + version
	return goRun(appDir, windowsGo, "build", "-trimpath", "-ldflags="+ldflags, "-o", out, ".")
}

// buildLocalSite builds lmice.exe from the checkout top into work and lays
// it out as an install site there: work/site/lmice/latest, the archive
// lmice-VERSION-windows-x86_64.tar.gz (bin/lmice.exe and
// share/linuxmice/components, as a release's) with its .sha256, and
// uninstall.ps1. As a release's build: lmicego copied aside so the
// version resource (cmd/winres) never lands in the checkout, then go build
// -trimpath with the version and commit time; lmicew.exe, the tasks'
// launcher, beside lmice.exe in bin. When lmice-app.exe is already installed
// beside lmice.exe and micedale/app is present in top, it is rebuilt into
// bin/lmice-app.exe too.
func buildLocalSite(top, version, committed, work string) (string, error) {
	src := filepath.Join(work, "src", "lmicego")
	if err := copyTree(filepath.Join(top, "lmicego"), src); err != nil {
		return "", err
	}
	// winres reads lmice's icon beside the checkout, so it runs there, and
	// writes into the copy only.
	if err := goRun(filepath.Join(top, "lmicego"), nil, "run", "./cmd/winres", "-version", version, "-o", filepath.Join(src, "rsrc_windows_amd64.syso")); err != nil {
		return "", err
	}
	pack := filepath.Join(work, "pack")
	exe := filepath.Join(pack, "bin", "lmice.exe")
	if err := goRun(src, windowsGo, "build", "-trimpath", "-ldflags=-s -w -X main.Version="+version+" -X main.Committed="+committed, "-o", exe, "."); err != nil {
		return "", err
	}
	if err := buildTaskLauncher(filepath.Join(top, "lmicego"), src, version, filepath.Join(pack, "bin", taskLauncherName)); err != nil {
		return "", err
	}
	if installedLmiceApp() != "" {
		if _, err := os.Stat(filepath.Join(top, "micedale", "app", "go.mod")); err == nil {
			if err := buildLmiceApp(top, version, filepath.Join(pack, "bin", lmiceAppName)); err != nil {
				return "", err
			}
		}
	}
	components, err := filepath.Glob(filepath.Join(top, "components", "*.toml"))
	if err != nil {
		return "", err
	}
	for _, c := range components {
		if err := copyFile(c, filepath.Join(pack, "share", "linuxmice", "components", filepath.Base(c))); err != nil {
			return "", err
		}
	}
	site := filepath.Join(work, "site")
	name := "lmice-" + version + "-windows-x86_64.tar.gz"
	archive := filepath.Join(site, "lmice", version, name)
	raw, err := tarGz(pack, "", nil)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(archive), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(archive, raw, 0o600); err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	if err := os.WriteFile(archive+".sha256", []byte(hex.EncodeToString(sum[:])+"  "+name+"\n"), 0o600); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(site, "lmice", "latest"), []byte(version+"\nwindows-x86_64\n"), 0o600); err != nil {
		return "", err
	}
	if err := copyFile(filepath.Join(top, "lmicego", "uninstall.ps1"), filepath.Join(site, "uninstall.ps1")); err != nil {
		return "", err
	}
	return site, nil
}

// windowsGo is the environment of a build of lmice's Windows programs.
var windowsGo = []string{"GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0"}

// buildTaskLauncher builds lmicew.exe, the launcher lmice's tasks start
// lmice.exe through (cmd/lmicew), from the lmicego copy src into out: for
// Windows' GUI subsystem (-H=windowsgui, so Windows opens no console for
// it), with a version resource of its own name, which winres writes into
// the copy from winresDir (an lmicego with lmice's icon beside it).
func buildTaskLauncher(winresDir, src, version, out string) error {
	if err := goRun(winresDir, nil, "run", "./cmd/winres", "-name", "lmicew", "-version", version, "-o", filepath.Join(src, "cmd", "lmicew", "rsrc_windows_amd64.syso")); err != nil {
		return err
	}
	return goRun(src, windowsGo, "build", "-trimpath", "-ldflags=-s -w -H=windowsgui", "-o", out, "./cmd/lmicew")
}

// fileURL is a folder as the file:// address the install script reads.
func fileURL(dir string) string {
	return "file:///" + strings.TrimPrefix(filepath.ToSlash(dir), "/")
}

// copyTree copies the regular files under from to to; links are left out.
func copyTree(from, to string) error {
	return filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, path)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(to, rel), 0o700)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		return copyFile(path, filepath.Join(to, rel))
	})
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
