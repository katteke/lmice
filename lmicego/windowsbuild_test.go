package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// lmiceCheckoutAt is a git checkout shaped as lmice's: lmicego/go.mod of
// lmice's module, a component, the uninstaller, one commit.
func lmiceCheckoutAt(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	dir := t.TempDir()
	writeAt(t, filepath.Join(dir, "lmicego", "go.mod"), "module example.invalid/lmice/lmicego\n\ngo 1.24.0\n")
	writeAt(t, filepath.Join(dir, "lmicego", "uninstall.ps1"), "# the uninstaller\n")
	writeAt(t, filepath.Join(dir, "components", "example.toml"), "id = \"example\"\n")
	for _, args := range [][]string{{"init", "-q"}, {"add", "."}, {"-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "first"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	return dir
}

func TestLmiceCheckoutKnowsLmiceFromAnotherRepository(t *testing.T) {
	dir := lmiceCheckoutAt(t)
	top, err := lmiceCheckout(filepath.Join(dir, "components"))
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := filepath.EvalSymlinks(dir); !strings.EqualFold(filepath.Clean(top), filepath.Clean(want)) && !strings.EqualFold(filepath.Clean(top), filepath.Clean(dir)) {
		t.Errorf("top %s, want %s", top, dir)
	}
	writeAt(t, filepath.Join(dir, "lmicego", "go.mod"), "module example.com/other\n")
	if _, err := lmiceCheckout(dir); err == nil || !strings.Contains(err.Error(), "not a checkout of lmice") {
		t.Errorf("another module: %v", err)
	}
	if _, err := lmiceCheckout(t.TempDir()); err == nil || !strings.Contains(err.Error(), "not in a git checkout") {
		t.Errorf("no checkout: %v", err)
	}
}

func TestCheckoutVersionIsAReleasesNameAndRefusesChanges(t *testing.T) {
	dir := lmiceCheckoutAt(t)
	version, committed, err := checkoutVersion(dir)
	if err != nil {
		t.Fatal(err)
	}
	day, hash, ok := strings.Cut(version, "-")
	if !ok || len(day) != 10 || day[4] != '.' || len(hash) != 10 || committed == "" {
		t.Errorf("version %q committed %q, want YYYY.MM.DD-COMMIT10 and a time", version, committed)
	}
	writeAt(t, filepath.Join(dir, "components", "example.toml"), "id = \"changed\"\n")
	if _, _, err := checkoutVersion(dir); err == nil || !strings.Contains(err.Error(), "not committed") {
		t.Errorf("a change not committed: %v", err)
	}
}

func TestBuildLocalSiteIsLaidOutAsASite(t *testing.T) {
	dir := lmiceCheckoutAt(t)
	var ran [][]string
	was := goRun
	defer func() { goRun = was }()
	goRun = func(at string, env []string, args ...string) error {
		ran = append(ran, append([]string{at, strings.Join(env, " ")}, args...))
		if args[0] == "build" {
			for i, a := range args {
				if a == "-o" {
					writeAt(t, args[i+1], "an exe")
				}
			}
		}
		return nil
	}
	work := t.TempDir()
	site, err := buildLocalSite(dir, "2026.11.27-abcdef0123", "1795700000", work)
	if err != nil {
		t.Fatal(err)
	}
	if len(ran) != 4 || ran[0][2] != "run" || ran[1][2] != "build" || !strings.Contains(ran[1][1], "GOOS=windows") {
		t.Fatalf("go ran %v", ran)
	}
	// lmicew.exe, the tasks' launcher: its own version resource, then a
	// build for Windows' GUI subsystem into bin beside lmice.exe.
	res, launcher := strings.Join(ran[2], " "), strings.Join(ran[3], " ")
	if ran[2][0] != filepath.Join(dir, "lmicego") || !strings.Contains(res, "run ./cmd/winres -name lmicew -version 2026.11.27-abcdef0123 -o "+filepath.Join(work, "src", "lmicego", "cmd", "lmicew", "rsrc_windows_amd64.syso")) {
		t.Errorf("the launcher's resource: %s", res)
	}
	if ran[3][0] != filepath.Join(work, "src", "lmicego") || !strings.Contains(ran[3][1], "GOOS=windows") || !strings.Contains(launcher, "-ldflags=-s -w -H=windowsgui -o "+filepath.Join(work, "pack", "bin", "lmicew.exe")+" ./cmd/lmicew") {
		t.Errorf("the launcher's build: %s", launcher)
	}
	build := strings.Join(ran[1], " ")
	if !strings.Contains(build, "-X main.Version=2026.11.27-abcdef0123 -X main.Committed=1795700000") || !strings.Contains(build, "-trimpath") {
		t.Errorf("the build is not a release's: %s", build)
	}
	if out := ran[0][len(ran[0])-1]; ran[0][0] != filepath.Join(dir, "lmicego") || !strings.HasPrefix(out, work) {
		t.Errorf("winres ran in %s writing %s: it runs in the checkout (its icon is there) and writes into the copy", ran[0][0], out)
	}
	if raw, _ := os.ReadFile(filepath.Join(site, "lmice", "latest")); string(raw) != "2026.11.27-abcdef0123\nwindows-x86_64\n" {
		t.Errorf("latest: %q", raw)
	}
	name := "lmice-2026.11.27-abcdef0123-windows-x86_64.tar.gz"
	archive := filepath.Join(site, "lmice", "2026.11.27-abcdef0123", name)
	raw, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if line, _ := os.ReadFile(archive + ".sha256"); string(line) != hex.EncodeToString(sum[:])+"  "+name+"\n" {
		t.Errorf("checksum file: %q", line)
	}
	if _, err := os.Stat(archive + ".sha256.minisig"); err == nil {
		t.Error("a local build carries a signature file")
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
	}
	sort.Strings(names)
	got := strings.Join(names, " ")
	if !strings.Contains(got, "bin/lmice.exe") || !strings.Contains(got, "bin/lmicew.exe") || !strings.Contains(got, "share/linuxmice/components/example.toml") {
		t.Errorf("archive holds %s", got)
	}
	if raw, _ := os.ReadFile(filepath.Join(site, "uninstall.ps1")); string(raw) != "# the uninstaller\n" {
		t.Errorf("uninstall.ps1: %q", raw)
	}
	if u := fileURL(site); !strings.HasPrefix(u, "file:///") || strings.Contains(u, `\`) {
		t.Errorf("file URL %s", u)
	}
}

func TestInstallScriptInstallsUnsignedOnlyFromAFolder(t *testing.T) {
	if !strings.Contains(installPs1, "$localBuild = $env:LMICE_LOCAL_BUILD -eq '1' -and -not $gh -and $base -like 'file://*'") {
		t.Fatal("a local build is not tied to a folder and to no GitHub repository")
	}
	if strings.Count(installPs1, "$localBuild") != 4 {
		t.Errorf("$localBuild is used %d times: where it skips the signature must stay the one place", strings.Count(installPs1, "$localBuild"))
	}
}

// An update built from a linked worktree is remembered as its main checkout,
// which is still there once the worktree is gone.
func TestMainCheckoutOfAWorktree(t *testing.T) {
	dir := lmiceCheckoutAt(t)
	top, err := lmiceCheckout(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := mainCheckout(top); got != top {
		t.Errorf("the main checkout: %s, want %s", got, top)
	}
	tree := filepath.Join(t.TempDir(), "tree")
	if out, err := exec.Command("git", "-C", dir, "worktree", "add", "-q", "-b", "side", tree).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	side, err := lmiceCheckout(tree)
	if err != nil {
		t.Fatal(err)
	}
	if got := mainCheckout(side); !samePath(got, top) {
		t.Errorf("a worktree's: %s, want %s", got, top)
	}
}
