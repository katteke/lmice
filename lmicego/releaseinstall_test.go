package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pipeResult is what pipeThrough answered.
type pipeResult struct {
	output         string
	received, sent bool
	err            error
}

func TestAReceiverThatStopsReadingEndsTheSender(t *testing.T) {
	// Far more than a pipe holds, to a receiver that reads none of it:
	// before pipeThrough this waited for ever. A goroutine of its own, so
	// a sender left blocked fails the test instead of hanging the run.
	told := make(chan pipeResult, 1)
	go func() {
		out, received, sent, err := pipeThrough(exec.Command("sh", "-c", "head -c 8000000 /dev/zero"), exec.Command("sh", "-c", "echo done"))
		told <- pipeResult{out, received, sent, err}
	}()
	select {
	case r := <-told:
		if r.err != nil || strings.TrimSpace(r.output) != "done" || !r.received {
			t.Fatalf("%+v", r)
		}
		if r.sent {
			t.Fatal("the sender ends on a broken pipe")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the sender was left blocked on a full pipe")
	}
}

func TestAWholeStreamReachesTheReceiver(t *testing.T) {
	out, received, sent, err := pipeThrough(exec.Command("sh", "-c", "head -c 3000000 /dev/zero"), exec.Command("sh", "-c", "wc -c | tr -d ' '"))
	if err != nil || strings.TrimSpace(out) != "3000000" || !received || !sent {
		t.Fatalf("%q %v %v %v", out, received, sent, err)
	}
}

func TestNewerBuildIsToldByDayThenByCommitTime(t *testing.T) {
	times := func(version string) (uint64, bool) {
		switch version {
		case "2026.10.31-aaaaaaaaaa", "2026.10.31-dddddddddd":
			return 1_793_451_681, true
		case "2026.10.31-bbbbbbbbbb":
			return 1_793_472_020, true
		}
		return 0, false
	}
	for _, c := range []struct {
		active, candidate string
		newer, known      bool
	}{
		// A later day is newer, whatever the commits.
		{"2026.10.31-aaaaaaaaaa", "2026.11.01-cccccccccc", true, true},
		{"2026.11.01-cccccccccc", "2026.10.31-aaaaaaaaaa", false, true},
		// The same day: the commit made later wins.
		{"2026.10.31-aaaaaaaaaa", "2026.10.31-bbbbbbbbbb", true, true},
		{"2026.10.31-bbbbbbbbbb", "2026.10.31-aaaaaaaaaa", false, true},
		// Distinct commits can have the same timestamp.
		{"2026.10.31-aaaaaaaaaa", "2026.10.31-dddddddddd", false, false},
		// The same build is not newer than itself.
		{"2026.10.31-aaaaaaaaaa", "2026.10.31-aaaaaaaaaa", false, true},
		// A commit the release host no longer has (rewritten history): unknown, so nothing changes.
		{"2026.10.31-bbbbbbbbbb", "2026.10.31-eb510cc12b", false, false},
		// Not a build name at all.
		{"0.1.0 (no git)", "2026.11.01-cccccccccc", false, false},
	} {
		newer, known := isNewer(c.active, c.candidate, times)
		if known != c.known || (known && newer != c.newer) {
			t.Errorf("%s -> %s: newer %v known %v", c.active, c.candidate, newer, known)
		}
	}
}

func TestASameDayBuildIsOrderedByTheGitHubListing(t *testing.T) {
	listed := []string{"2026.11.19-c614bd93ea", "2026.11.19-04d1d1516d"}
	if newer, known := listedNewer(listed, "2026.11.19-04d1d1516d", "2026.11.19-c614bd93ea"); !known || !newer {
		t.Error("the one listed first is newer")
	}
	if newer, known := listedNewer(listed, "2026.11.19-c614bd93ea", "2026.11.19-04d1d1516d"); !known || newer {
		t.Error("the one listed last is not newer")
	}
	// A build the listing no longer has: unknown, so nothing changes.
	if _, known := listedNewer(listed, "2026.11.19-eb510cc12b", "2026.11.19-c614bd93ea"); known {
		t.Error("a build not listed is ordered")
	}
}

// A tool with no recipe here is left as it is and said, not failed:
// the daily update on a device without the fleet folder still passes.
func TestAToolWithoutARecipeHereIsSkippedNotFailed(t *testing.T) {
	toolsTestHome(t)
	old := toolComponentFiles
	t.Cleanup(func() { toolComponentFiles = old })
	toolComponentFiles = func() []string { return nil }
	r := installSkipped("private-tool", "box")
	if r.Success == nil || !*r.Success || r.Executed || !strings.HasPrefix(r.Detail, "private-tool on box: left as it is") {
		t.Fatalf("%+v", r)
	}
	if _, err := findToolRecipe("private-tool"); err == nil {
		t.Fatal("a recipe for private-tool")
	}
}

// The tools a device has from a release are the ones its links point
// into a release folder: a version's or, on a Mac, `current`; lmice
// first, each once, and nothing else (a checkout build, a backup
// folder, a name that is not one).
func TestTheDailyUpdateKeepsTheToolsADeviceHasFromARelease(t *testing.T) {
	links := `/home/u/.local/opt/micedale/2026.11.14-fce27ad849/bin/micedale
/home/u/.local/opt/lmice/2026.11.14-d428924859/bin/lmice-go
/home/u/.local/opt/lmice/2026.11.14-d428924859/bin/lmice
/Users/u/.local/opt/agentdesk/current/bin/agentdesk
/home/u/.local/opt/fluttairbar/fluttairbar
/home/u/.local/opt/pwsh.bak-2026-11-12/7.6.9/bin/pwsh
/home/u/.local/opt/Odd/2026.11.14-abc/bin/odd
/home/u/.local/opt/x/not-a-version!/bin/x
/home/u/Documents/github/demo/target/release/demo
/usr/bin/python3`
	if got := strings.Join(releaseToolsIn(links), " "); got != "lmice agentdesk micedale" {
		t.Fatalf("%q", got)
	}
	if got := releaseToolsIn(""); len(got) != 0 {
		t.Fatalf("%q", got)
	}
}

// The daily job's last part runs each tool's own daily step on the
// device, from its recipe (a component file): a recipe without one is
// skipped, a failed one is named, and the closing line says the tools
// are current when only a daily step failed.
func TestTheDailyJobRunsEachToolsOwnDailyStep(t *testing.T) {
	runToolsHere(t)
	made := filepath.Join(t.TempDir(), "ran")
	tool := func(name, daily string) toolRecipe {
		return toolRecipe{Name: name, Binary: "~/.local/bin/" + name, Repo: "~/x", Daily: daily}
	}
	recipes := []toolRecipe{
		tool("plain", ""),
		tool("chore", fmt.Sprintf("echo kept current > '%s'; echo up to date", made)),
		tool("broken", "echo cannot reach its remote; exit 3"),
	}
	steps := dailySteps(&toolsFleet{}, "box", recipes)
	if len(steps) != 2 || steps[0].tool != "chore" || steps[1].tool != "broken" {
		t.Fatalf("%+v", steps)
	}
	if !steps[0].ok || steps[0].output != "up to date" {
		t.Fatalf("%+v", steps[0])
	}
	if raw, err := os.ReadFile(made); err != nil || string(raw) != "kept current\n" {
		t.Fatalf("%q %v", raw, err)
	}
	if steps[1].ok {
		t.Fatal("a failed step is ok")
	}
	line := steps[1].line("box")
	if line != "broken's daily step on box failed: cannot reach its remote" {
		t.Fatalf("%q", line)
	}
	if got := updateFailedLine([]string{line}); got != "the tools are current, but a daily step failed: broken's daily step on box failed: cannot reach its remote" {
		t.Fatalf("%q", got)
	}
	if got := updateFailedLine([]string{"install failed", line}); !strings.HasPrefix(got, "not every tool was updated") {
		t.Fatalf("%q", got)
	}
}

func TestTargetsAndVersionsAreReadStrictly(t *testing.T) {
	for _, c := range [][3]string{
		{"Linux\n", "x86_64", "linux-x86_64"},
		{"Darwin", "arm64", "darwin-arm64"},
		{"Linux", "aarch64", ""},
		{"FreeBSD", "amd64", ""},
	} {
		if got := releaseTargetOf(c[0], c[1]); got != c[2] {
			t.Errorf("%q %q: %q, want %q", c[0], c[1], got, c[2])
		}
	}
	if !validVersion("2026.10.15-7616379abc") {
		t.Error("a version refused")
	}
	if validVersion("1.0/../x") || validVersion("1 0") {
		t.Error("a version that is not one taken")
	}
}

func TestNewestUploadIsLatest(t *testing.T) {
	listing := `[
		{"name":"guitboard","version":"2026.10.14-aaaa","created_at":"2026-10-14T10:00:00Z"},
		{"name":"guitboard-extra","version":"9","created_at":"2026-10-16T10:00:00Z"},
		{"name":"guitboard","version":"2026.10.15-bbbb","created_at":"2026-10-15T09:00:00Z"}
	]`
	got, err := listedVersions(listing, "guitboard")
	if err != nil || strings.Join(got, " ") != "2026.10.15-bbbb 2026.10.14-aaaa" {
		t.Fatalf("%q %v", got, err)
	}
}

// A search for `guitboard` also finds micedale's versions; every page is
// read and only guitboard's own count.
func TestVersionsReadEveryPageAndOnlyTheNamedPackage(t *testing.T) {
	var micedale []string
	for i := 0; i < 50; i++ {
		micedale = append(micedale, fmt.Sprintf(`{"name":"micedale","version":"2026.11.%02d-m","created_at":"2026-11-12T00:00:%02dZ"}`, i, i))
	}
	listing := "[" + strings.Join(micedale, ",") + "]\n" + `[{"name":"guitboard","version":"2026.11.01-d","created_at":"2026-11-01T00:00:00Z"}]` + "\n[]\n"
	if got, err := listedVersions(listing, "guitboard"); err != nil || strings.Join(got, " ") != "2026.11.01-d" {
		t.Fatalf("%q %v", got, err)
	}
	if got, err := listedVersions(listing, "micedale"); err != nil || len(got) != 50 {
		t.Fatalf("%d %v", len(got), err)
	}
}

func TestTheLinkIsReadWhereTheRecipePutsTheBinary(t *testing.T) {
	toolsTestHome(t)
	want := `l=$(readlink "$HOME"/'.local/bin/guitboard');`
	for _, binary := range []string{"~/.local/bin/guitboard", "guitboard"} {
		if got := linkScript(binary); !strings.HasPrefix(got, want) {
			t.Errorf("%s: %s", binary, got)
		}
	}
	recipes := allToolRecipes(t)
	for _, name := range []string{"lmice", "guitboard", "micedale"} {
		script := linkScript(namedRecipe(t, recipes, name).Binary)
		if strings.Contains(script, ".local/bin/~") || strings.Contains(script, "bin/.local") {
			t.Errorf("%s: %s", name, script)
		}
	}
}

func TestReleaseLinkRequiresExecutableFile(t *testing.T) {
	needsPOSIXShell(t)
	home := t.TempDir()
	target := filepath.Join(home, ".local/opt/demo/2026.12.28-abc1234/bin/demo")
	link := filepath.Join(home, ".local/bin/demo")
	for _, path := range []string{target, link} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		cmd := exec.Command("sh", "-c", linkScript("demo"))
		cmd.Env = append(os.Environ(), "HOME="+home)
		out, err := cmd.Output()
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Fatalf("want %q, got %q, %v", want, out, err)
		}
	}
	check("") // Dangling link.
	if err := os.WriteFile(target, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	check("")
	if err := os.Chmod(target, 0o755); err != nil {
		t.Fatal(err)
	}
	check(target)
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	check("")
}

func TestAMacSignsWhatItUnpacksWithItsOwnIdentity(t *testing.T) {
	// macsigning.go writes the sign script; the install calls it on a
	// Mac only, before the links point at the new programs.
	script := unpackScript(toolRecipe{Name: "demo", Binary: "~/.local/bin/demo", Repo: "~/x"}, "1-abc", strings.Repeat("0", 64))
	mac := strings.Index(script, `if [ "$(uname -s)" = Darwin ]; then`)
	sign := strings.Index(script, `"$sign" "$opt/current.new"/bin/*`)
	if mac < 0 || sign < 0 || mac > sign || sign > strings.Index(script, "ln -sfn") {
		t.Fatal(script)
	}
	if !strings.Contains(script, `bindir="$opt/current/bin"`) {
		t.Fatal(script)
	}
	if !strings.Contains(script, `grep -v '/current/$'`) {
		t.Fatal("pruning keeps current")
	}
}

// On a Mac the link points at the fixed `current` folder; the version is
// read from its `.version`, so `installedVersion` still answers.
func TestAMacsCurrentFolderNamesItsVersion(t *testing.T) {
	needsPOSIXShell(t)
	home := t.TempDir()
	current := filepath.Join(home, ".local/opt/demo/current/bin")
	for _, dir := range []string{current, filepath.Join(home, ".local/bin")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(current, "demo"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".local/opt/demo/current/.version"), []byte("2026.11.12-abc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(current, "demo"), filepath.Join(home, ".local/bin/demo")); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", linkScript("~/.local/bin/demo"))
	cmd.Env = append(os.Environ(), "HOME="+home)
	out, err := cmd.Output()
	if got := strings.TrimSpace(string(out)); err != nil || got != home+"/.local/opt/demo/2026.11.12-abc/bin/demo" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestInstallRequiresVersionConfirmation(t *testing.T) {
	const version = "2026.10.15-abc1234"
	if !installConfirmed("linked=demo\ninstalled="+version+"\nwarning\n", version) {
		t.Fatal("missed confirmation before a diagnostic")
	}
	for _, out := range []string{"linked=demo\n", "installed=other\n", "installed=" + version + "0\n", "uninstalled=" + version + "\n"} {
		if installConfirmed(out, version) {
			t.Errorf("accepted %q", out)
		}
	}
}

func TestInstallChecksTheArchiveAndSwapsLinks(t *testing.T) {
	needsPOSIXShell(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	setTestHome(t, home)
	staging := filepath.Join(root, "staging/bin")
	for _, dir := range []string{staging, filepath.Join(home, ".local/bin")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(staging, "demo"), []byte("#!/bin/sh\necho new\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// An existing plain binary is kept as a backup.
	if err := os.WriteFile(filepath.Join(home, ".local/bin/demo"), []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Like lmice-go, the second binary is an alias of the first.
	if err := os.Symlink("demo", filepath.Join(staging, "demo-alias")); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "demo.tgz")
	if out, err := exec.Command("tar", "-czf", archive, "-C", filepath.Join(root, "staging"), ".").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	bytesOf, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	sumOut, err := exec.Command("sh", "-c", `(sha256sum "$0" 2>/dev/null || shasum -a 256 "$0") | cut -d' ' -f1`, archive).Output()
	if err != nil {
		t.Fatal(err)
	}
	sum := strings.TrimSpace(string(sumOut))
	recipe := toolRecipe{Name: "demo", Binary: "~/.local/bin/demo", Repo: "~/x"}
	install := func(script, home string) (bool, string) {
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = append(os.Environ(), "HOME="+home)
		cmd.Stdin = bytes.NewReader(bytesOf)
		out, err := cmd.Output()
		return err == nil, string(out)
	}
	read := func(path string) string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if _, refused := install(unpackScript(recipe, "2026.10.15-abc1234", strings.Repeat("0", 64)), home); !strings.Contains(refused, "checksum mismatch") {
		t.Fatal(refused)
	}
	if got := read(filepath.Join(home, ".local/bin/demo")); got != "old" {
		t.Fatalf("%q", got)
	}
	if _, done := install(unpackScript(recipe, "2026.10.15-abc1234", sum), home); !strings.Contains(done, "installed=2026.10.15-abc1234") {
		t.Fatal(done)
	}
	link := filepath.Join(home, ".local/bin/demo")
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("not a link: %v", err)
	}
	if !strings.Contains(read(link), "echo new") {
		t.Fatal("the link is not the new build")
	}
	if read(link+"-alias") != read(link) {
		t.Fatal("the release alias does not resolve to the new build")
	}
	entries, _ := os.ReadDir(filepath.Join(home, ".local/bin"))
	backup := false
	for _, e := range entries {
		backup = backup || strings.HasPrefix(e.Name(), "demo.bak-")
	}
	if !backup {
		t.Fatal("the plain binary before was not kept")
	}
	if got := read(filepath.Join(home, ".local/state/linuxmice/tools/demo.commit")); got != "abc1234\n" {
		t.Fatalf("%q", got)
	}

	for _, phase := range []string{"alias", "restart"} {
		t.Run(phase, func(t *testing.T) {
			dir := t.TempDir()
			incomplete := filepath.Join(dir, ".local/state/linuxmice/tools/demo.installing")
			broken := recipe
			if phase == "restart" {
				broken.Restart = "false"
			}
			const version = "2026.10.15-abc1234"
			script := unpackScript(broken, version, sum)
			if phase == "alias" {
				script = `ln() { case "$*" in *demo-alias*) return 1;; esac; command ln "$@"; }` + "\n" + script
			}
			if ok, out := install(script, dir); ok || !strings.Contains(out, "linked=demo\n") {
				t.Fatalf("expected interruption after primary link: %v %q", ok, out)
			}
			if _, err := os.Stat(incomplete); err != nil {
				t.Fatalf("interrupted install is invisible: %v", err)
			}
			if ok, out := install(unpackScript(recipe, version, sum), dir); !ok || !installConfirmed(out, version) {
				t.Fatalf("repair failed: %v %q", ok, out)
			}
			if _, err := os.Stat(incomplete); !os.IsNotExist(err) {
				t.Fatalf("repair still incomplete: %v", err)
			}
		})
	}

	for _, problem := range []string{"directory", "temporary directory", "ln failed", "ln did nothing"} {
		t.Run(problem, func(t *testing.T) {
			dir := t.TempDir()
			link := filepath.Join(dir, ".local/bin/demo")
			script := unpackScript(recipe, "2026.10.15-abc1234", sum)
			switch problem {
			case "directory", "temporary directory":
				if problem == "temporary directory" {
					link += ".lmice-new"
				}
				if err := os.MkdirAll(link, 0o755); err != nil {
					t.Fatal(err)
				}
			case "ln failed":
				script = "ln() { return 1; }\n" + script
			case "ln did nothing":
				script = "ln() { return 0; }\nmv() { case \"$*\" in *.lmice-new*) return 0;; esac; command mv \"$@\"; }\n" + script
			}
			if ok, out := install(script, dir); ok || strings.Contains(out, "linked=") || strings.Contains(out, "installed=") {
				t.Errorf("reported a broken installation: %v %q", ok, out)
			}
			if _, err := os.Stat(filepath.Join(dir, ".local/state/linuxmice/tools/demo.commit")); !os.IsNotExist(err) {
				t.Errorf("unexpected commit record: %v", err)
			}
			if strings.Contains(problem, "directory") {
				if entries, err := os.ReadDir(link); err != nil || len(entries) != 0 {
					t.Errorf("changed directory: %v %v", entries, err)
				}
			}
		})
	}

	// A device whose package installed the tool (/usr/bin, here a
	// folder of the test's): no second copy into ~/.local/bin, and
	// nothing changed; with both there, the install says so.
	system := filepath.Join(root, "usr-bin")
	if err := os.MkdirAll(system, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(system, "demo"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	packaged := filepath.Join(root, "packaged-home")
	script := strings.ReplaceAll(unpackScript(recipe, "2026.10.16-abc1235", sum), packagedBin+"/$n", system+"/$n")
	ok, refused := install(script, packaged)
	if ok || !strings.Contains(refused, "no second copy") {
		t.Fatalf("%v %s", ok, refused)
	}
	for _, gone := range []string{".local/bin/demo", ".local/opt/demo"} {
		if _, err := os.Lstat(filepath.Join(packaged, gone)); err == nil {
			t.Errorf("%s was made", gone)
		}
	}
	if ok, both := install(script, home); !ok || !strings.Contains(both, "both=demo") {
		t.Fatalf("%v %s", ok, both)
	}
}
