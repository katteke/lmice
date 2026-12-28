package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// toolsTestHome gives a test its own HOME, config folder and an empty
// fleet folder, so no recipe or setting of the person's is read.
func toolsTestHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("LMICE_FLEET", filepath.Join(home, ".config", "linuxmice", "fleet"))
	return home
}

// componentRecipes is every component file's [[bridge.tool]] recipe in
// this checkout, whatever module is on.
func componentRecipes(t *testing.T) []toolRecipe {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join("..", "components", "*.toml"))
	if len(files) == 0 {
		t.Fatal("no component files")
	}
	var out []toolRecipe
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		c, err := componentTools(string(raw))
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		out = append(out, c.tools...)
	}
	return out
}

// allToolRecipes is lmice's own recipes and every component file's.
func allToolRecipes(t *testing.T) []toolRecipe {
	return append(toolCatalog(), componentRecipes(t)...)
}

// namedRecipe is one recipe of the list by name.
func namedRecipe(t *testing.T, recipes []toolRecipe, name string) toolRecipe {
	t.Helper()
	for _, r := range recipes {
		if r.Name == name {
			return r
		}
	}
	t.Fatalf("no recipe %s", name)
	return toolRecipe{}
}

// ADR 0106: a new install knows LinuxMice's own tools; the owner's go
// with the integrations module, a viewer with the display module (a
// component file's `module`, each a module lmice-go knows: its
// TestComponentModulesAreModules).
func TestTheOwnersToolsBelongToAModule(t *testing.T) {
	toolsTestHome(t)
	own := map[string]bool{}
	for _, r := range toolCatalog() {
		own[r.Name] = true
	}
	for _, name := range []string{"lmice", "micedale"} {
		if !own[name] {
			t.Errorf("%s is not one of lmice's own tools", name)
		}
	}
	files, _ := filepath.Glob(filepath.Join("..", "components", "*.toml"))
	for _, file := range files {
		raw, _ := os.ReadFile(file)
		c, err := componentTools(string(raw))
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		for _, r := range c.tools {
			if own[r.Name] {
				t.Errorf("%s: %s is lmice's own and goes with no module", file, r.Name)
			}
			if _, err := findModule(c.module); err != nil {
				t.Errorf("%s: %s: %v", file, r.Name, err)
			}
		}
	}
}

// Tools built from one repository count only their own commits: without
// a watch path every commit to the repository made each of them
// "outdated" (micedale was 21 commits behind with none in micedale/).
func TestToolsSharingARepositoryWatchTheirOwnPaths(t *testing.T) {
	toolsTestHome(t)
	recipes := toolCatalog()
	for _, r := range recipes {
		shared := 0
		for _, other := range recipes {
			if other.Repo == r.Repo {
				shared++
			}
		}
		if shared > 1 && r.Watch == "" {
			t.Errorf("%s has no watch path", r.Name)
		}
	}
	script := toolsProbeScript(recipes)
	if !strings.Contains(script, `rev-list --count "$c..HEAD" -- micedale 2>`) {
		t.Fatal(script)
	}
}

func TestLmiceBuiltFromSourceBringsTheIntegrationsData(t *testing.T) {
	toolsTestHome(t)
	update := namedRecipe(t, toolCatalog(), "lmice").Update
	if !strings.HasSuffix(update, `c="$HOME/.local/share/linuxmice/components"; mkdir -p "$c"; cp components/*.toml "$c/"`) {
		t.Fatal(update)
	}
}

// ADR 0132: on Linux lmice is pure Go with lmice-go linked to lmice and
// lmice-root in libexec, in a release and in a build from source.
func TestLmiceForLinuxIsPureGoWithLmiceGoLink(t *testing.T) {
	toolsTestHome(t)
	lmice := namedRecipe(t, toolCatalog(), "lmice")
	if strings.Contains(lmice.Release, "lmice-rust") || strings.Contains(lmice.Release, "cargo") {
		t.Fatalf("release still mentions Rust: %s", lmice.Release)
	}
	if !strings.Contains(lmice.Release, `(cd lmicego && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.Version=$v -X main.Committed=$c" -o "$OUT/bin/lmice" .); ln -s lmice "$OUT/bin/lmice-go";`) {
		t.Fatal(lmice.Release)
	}
	if strings.Contains(lmice.Update, "lmice-rust") || strings.Contains(lmice.Update, "cargo") {
		t.Fatalf("update still mentions Rust: %s", lmice.Update)
	}
	if !strings.Contains(lmice.Update, `mv -f "$d/lmice.go-new" "$d/lmice"`) || !strings.Contains(lmice.Update, `-X main.Committed=`) {
		t.Fatal(lmice.Update)
	}
	if !strings.Contains(lmice.Update, `ln -sfn lmice "$d/lmice-go.lmice-new"`) {
		t.Fatal(lmice.Update)
	}
}

func TestLmiceForWindowsIsItsGoPartAlone(t *testing.T) {
	toolsTestHome(t)
	release := namedRecipe(t, toolCatalog(), "lmice").Release
	if !strings.HasPrefix(release, `mkdir -p "$OUT/share/linuxmice/components"; cp components/*.toml "$OUT/share/linuxmice/components/"; if [ "$GOOS" = windows ]; then s=$(mktemp -d) || exit 1; `) ||
		!strings.Contains(release, `go run ./cmd/winres -version "$v" -o "$s/lmicego/rsrc_windows_amd64.syso"`) ||
		!strings.Contains(release, `(cd "$s/lmicego" && CGO_ENABLED=0 go build -trimpath `) ||
		!strings.Contains(release, `-o "$OUT/bin/lmice.exe" .) && `) ||
		// lmicew.exe, the tasks' launcher, beside it: its own resource,
		// Windows' GUI subsystem.
		!strings.Contains(release, `go run ./cmd/winres -name lmicew -version "$v" -o "$s/lmicego/cmd/lmicew/rsrc_windows_amd64.syso"`) ||
		!strings.Contains(release, `-ldflags="-s -w -H=windowsgui" -o "$OUT/bin/lmicew.exe" ./cmd/lmicew); } || r=1; rm -rf "$s"; exit $r; fi; `) {
		t.Fatal(release)
	}
}

func TestBuildsLeaveTheBuildPathsOut(t *testing.T) {
	toolsTestHome(t)
	// The sign-in service is Go since ADR 0124 (-trimpath does it
	// there), built in its own repository: never from
	// a folder of lmice's, its own tests first (its component's recipe).
	identity := namedRecipe(t, componentRecipes(t), "lmidentityd")
	if identity.Repo != checkoutsSetting()+"/lmidentityd" {
		t.Errorf("repo %q", identity.Repo)
	}
	if identity.Watch != "" {
		t.Errorf("watch %q", identity.Watch)
	}
	if !strings.Contains(identity.Check, "go test") {
		t.Errorf("check %q", identity.Check)
	}
	for _, build := range []string{identity.Update, identity.Release} {
		if build == "" || strings.Contains(build, "cd identity") || !strings.Contains(build, "-trimpath") {
			t.Errorf("build %q", build)
		}
	}
	lmice := namedRecipe(t, toolCatalog(), "lmice")
	if !strings.Contains(lmice.Update, "-trimpath") || !strings.Contains(lmice.Release, "-trimpath") {
		t.Fatal("lmice's builds lack -trimpath")
	}
}

// toolStateOf is one tool's state in a list by name.
func toolStateOf(t *testing.T, tools []ToolState, name string) ToolState {
	t.Helper()
	for _, tool := range tools {
		if tool.Name == name {
			return tool
		}
	}
	t.Fatalf("no %s in %+v", name, tools)
	return ToolState{}
}

func TestStatesFollowInstallTimeAndCommits(t *testing.T) {
	toolsTestHome(t)
	recipes := allToolRecipes(t)
	output := "tool=fluttairbar|/home/u/.local/opt/fluttairbar/fluttairbar|1756590000|a174a60|1757929818|3|0|1|1\n" +
		"tool=lmice|/home/u/.local/bin/lmice|1791980000|4c2cc7b|1791970000|0|2|0|0\n" +
		"tool=gitpriv||||||0|0|0\n" +
		"tool=guitboard|/home/u/.local/bin/guitboard|1791980000|||0|0|1|0\n"
	tools := parseToolStates(output, recipes)
	if s := toolStateOf(t, tools, "fluttairbar"); s.State != "outdated" || !s.Running || !s.Autostart {
		t.Errorf("fluttairbar %+v", s)
	}
	if s := toolStateOf(t, tools, "lmice"); s.State != "current" || s.UncommittedChanges != 2 {
		t.Errorf("lmice %+v", s)
	}
	if s := toolStateOf(t, tools, "gitpriv"); s.State != "not-installed" {
		t.Errorf("gitpriv %+v", s)
	}
	if s := toolStateOf(t, tools, "guitboard"); s.State != "no-source" {
		t.Errorf("guitboard %+v", s)
	}

	// The package's lmice only (/usr/bin), and the package's beside
	// LinuxMice's own: each says so.
	packaged := "tool=lmice|/usr/bin/lmice|1791980000|||0|0|0|0|0|1\n" +
		"tool=guitboard|/home/u/.local/bin/guitboard|1791980000|||0|0|1|0|0|2\n"
	tools = parseToolStates(packaged, recipes)
	if s := toolStateOf(t, tools, "lmice"); s.State != "packaged" || !strings.Contains(s.Detail, "/usr/bin/lmice") {
		t.Errorf("packaged lmice %+v", s)
	}
	if s := toolStateOf(t, tools, "guitboard"); s.State != "no-source" || !strings.Contains(s.Detail, "/usr/bin/guitboard from the system package") {
		t.Errorf("guitboard beside the package %+v", s)
	}
}

// buildRelease runs a release recipe the way `lmice tools publish` does:
// in the checkout, with `$OUT/bin` made and `$TARGET` set.
func buildRelease(t *testing.T, release, checkout, target string) string {
	t.Helper()
	out := filepath.Join(checkout, "out-"+target)
	if err := os.MkdirAll(filepath.Join(out, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", release)
	cmd.Dir = checkout
	cmd.Env = append(os.Environ(), "OUT="+out, "TARGET="+target, "PATH="+filepath.Join(checkout, "fake-bin")+":"+os.Getenv("PATH"))
	if said, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s for %s: %v\n%s", release, target, err, said)
	}
	return out
}

// No device compiles from source. Mobailmux is one bash
// script: its release is that file, the
// same for every target, so a device needs no checkout for it.
func TestTheTerminalToolReleasesItsScriptForEveryTarget(t *testing.T) {
	needsPOSIXShell(t)
	toolsTestHome(t)
	release := namedRecipe(t, componentRecipes(t), "mbx").Release
	checkout := t.TempDir()
	if err := os.MkdirAll(filepath.Join(checkout, "commands", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(checkout, "commands", "bin", "mbx"), []byte("#!/bin/sh\necho mbx\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, target := range releaseTargetList {
		out := buildRelease(t, release, checkout, target)
		built := filepath.Join(out, "bin", "mbx")
		raw, err := os.ReadFile(built)
		if err != nil || string(raw) != "#!/bin/sh\necho mbx\n" {
			t.Fatalf("%s: %q %v", target, raw, err)
		}
		info, _ := os.Stat(built)
		if info.Mode().Perm() != 0o755 {
			t.Errorf("%s: mode %o", target, info.Mode().Perm())
		}
	}
}

// The tray app's release is its Linux bundle from the release host
// (Flutter builds desktop apps for its own platform only): bin/ holds a
// link into bundle/, so the app still finds its lib/ and data/ beside
// it, and the macOS target is skipped (a Mac keeps building it).
func TestTheTrayAppReleasesItsLinuxBundleOnly(t *testing.T) {
	toolsTestHome(t)
	release := namedRecipe(t, componentRecipes(t), "fluttairbar").Release
	checkout := t.TempDir()
	if err := os.MkdirAll(filepath.Join(checkout, "fake-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	flutter := "#!/bin/sh\n[ \"$1\" = build ] || exit 0\nb=build/linux/x64/release/bundle\nmkdir -p \"$b/lib\" \"$b/data\"\nprintf '#!/bin/sh\\n' > \"$b/fluttairbar\"\nchmod 755 \"$b/fluttairbar\"\nprintf x > \"$b/lib/libapp.so\"\n"
	if err := os.WriteFile(filepath.Join(checkout, "fake-bin", "flutter"), []byte(flutter), 0o755); err != nil {
		t.Fatal(err)
	}
	mac := buildRelease(t, release, checkout, "darwin-arm64")
	if entries, _ := os.ReadDir(filepath.Join(mac, "bin")); len(entries) != 0 {
		t.Fatalf("the macOS target built %d file(s)", len(entries))
	}
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
		linux := buildRelease(t, release, checkout, "linux-x86_64")
		link := filepath.Join(linux, "bin", "fluttairbar")
		if to, err := os.Readlink(link); err != nil || to != "../bundle/fluttairbar" {
			t.Fatalf("link %q %v", to, err)
		}
		a, err1 := filepath.EvalSymlinks(link)
		b, err2 := filepath.EvalSymlinks(filepath.Join(linux, "bundle", "fluttairbar"))
		if err1 != nil || err2 != nil || a != b {
			t.Fatalf("%q %q %v %v", a, b, err1, err2)
		}
		if info, err := os.Stat(filepath.Join(linux, "bundle", "lib", "libapp.so")); err != nil || !info.Mode().IsRegular() {
			t.Fatal("no bundle/lib/libapp.so")
		}
		if info, err := os.Stat(filepath.Join(linux, "bundle", "data")); err != nil || !info.IsDir() {
			t.Fatal("no bundle/data")
		}
	}
}

// afterInstall runs a recipe's after-install step as the install scripts
// do: inside `set -eu`, with a line after it that must still run, in its
// own HOME. `uname` is the fake in `HOME/fake-bin` when there is one.
func afterInstall(t *testing.T, step, home string, env ...string) (bool, string) {
	t.Helper()
	path := os.Getenv("PATH")
	if path == "" {
		path = "/usr/bin:/bin"
	}
	cmd := exec.Command("sh", "-c", "set -eu\n"+step+"\necho after-the-step")
	cmd.Env = append([]string{"HOME=" + home, "PATH=" + filepath.Join(home, "fake-bin") + ":" + path}, env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	text := stdout.String() + stderr.String()
	if !strings.HasSuffix(strings.TrimRight(stdout.String(), " \t\r\n"), "after-the-step") {
		t.Fatalf("the step stopped the install script:\n%s", text)
	}
	return err == nil, text
}

// gitdcy's component file declares its daily step: the checkout holding
// the rules file in use, fast-forwarded by gitdcy itself.
func TestTheGitToolKeepsItsRulesCurrentDaily(t *testing.T) {
	toolsTestHome(t)
	recipe := namedRecipe(t, componentRecipes(t), "gitdcy")
	if recipe.Daily != `"$HOME/.local/bin/gitdcy" checkouts update --rules` {
		t.Fatalf("daily %q", recipe.Daily)
	}
	// No other recipe has one yet; one that does declares it the same way.
	for _, r := range toolCatalog() {
		if r.Daily != "" {
			t.Errorf("%s has a daily step", r.Name)
		}
	}
}

// gitdcy on a Mac once read no rules file, since nothing put
// `rules_file` in its local.toml, so the fleet's allow list did not
// apply there. Every install and build of it now points it at the fleet
// folder's repos.toml, keeps one someone set, and never fails the
// install.
func TestInstallingTheGitToolPointsItAtTheFleetsRules(t *testing.T) {
	needsPOSIXShell(t)
	toolsTestHome(t)
	step := namedRecipe(t, componentRecipes(t), "gitdcy").Restart
	if step == "" {
		t.Fatal("gitdcy has no after-install step")
	}
	backups := func(dir string) int {
		entries, _ := os.ReadDir(dir)
		n := 0
		for _, e := range entries {
			if strings.Contains(e.Name(), ".bak-") {
				n++
			}
		}
		return n
	}
	mkdir := func(dir string) {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, text string) {
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	exists := func(path string) bool {
		_, err := os.Lstat(path)
		return err == nil
	}
	quiet := func(ok bool, said string) bool { return ok && strings.TrimSpace(said) == "after-the-step" }

	// Linux, no settings yet: local.toml with the line alone.
	home := t.TempDir()
	fleet := filepath.Join(home, ".config/linuxmice/fleet")
	mkdir(fleet)
	write(filepath.Join(fleet, "repos.toml"), "")
	rules := filepath.Join(fleet, "repos.toml")
	local := filepath.Join(home, ".config/gitdcy/local.toml")
	ok, said := afterInstall(t, step, home)
	if !ok {
		t.Fatal(said)
	}
	if got := read(local); got != "rules_file = \""+rules+"\"\n" {
		t.Fatalf("%q", got)
	}
	if !strings.Contains(said, "rules_file in") {
		t.Fatal(said)
	}
	// Twice is once: nothing more written, nothing said.
	if ok, said := afterInstall(t, step, home); !quiet(ok, said) {
		t.Fatal(said)
	}
	if n := backups(filepath.Join(home, ".config/gitdcy")); n != 0 {
		t.Fatalf("%d backups", n)
	}

	// Settings with tables and no rules_file: the line goes on top
	// (a key after a table would belong to it), the rest as it was, the
	// file before kept.
	home = t.TempDir()
	fleet = filepath.Join(home, "fleet")
	mkdir(fleet)
	write(filepath.Join(fleet, "repos.toml"), "")
	before := "# mine\nworkspace_root = \"~/code\"\n\n[identity_profiles.work]\nemail = \"a@b.c\"\n"
	mkdir(filepath.Join(home, ".config/gitdcy"))
	local = filepath.Join(home, ".config/gitdcy/local.toml")
	write(local, before)
	ok, said = afterInstall(t, step, home, "LMICE_FLEET="+fleet)
	if !ok {
		t.Fatal(said)
	}
	if got := read(local); got != "rules_file = \""+fleet+"/repos.toml\"\n"+before {
		t.Fatalf("%q", got)
	}
	if n := backups(filepath.Join(home, ".config/gitdcy")); n != 1 {
		t.Fatalf("%d backups", n)
	}

	// One someone set is kept as it is; so is everything without the
	// fleet's rules file.
	home = t.TempDir()
	fleet = filepath.Join(home, ".config/linuxmice/fleet")
	mkdir(fleet)
	mkdir(filepath.Join(home, ".config/gitdcy"))
	local = filepath.Join(home, ".config/gitdcy/local.toml")
	mine := "  rules_file = \"/elsewhere/rules.toml\"\n"
	write(local, mine)
	if ok, said := afterInstall(t, step, home); !quiet(ok, said) {
		t.Fatal(said)
	}
	write(filepath.Join(fleet, "repos.toml"), "")
	if ok, said := afterInstall(t, step, home); !quiet(ok, said) {
		t.Fatal(said)
	}
	if got := read(local); got != mine {
		t.Fatalf("%q", got)
	}
	if n := backups(filepath.Join(home, ".config/gitdcy")); n != 0 {
		t.Fatalf("%d backups", n)
	}

	home = t.TempDir()
	if ok, said := afterInstall(t, step, home); !quiet(ok, said) {
		t.Fatal(said)
	}
	if exists(filepath.Join(home, ".config/gitdcy")) {
		t.Fatal("a config folder without a fleet")
	}

	// YAML settings not converted yet: a local.toml beside them would
	// hide them, so nothing is written and it says why.
	home = t.TempDir()
	fleet = filepath.Join(home, ".config/linuxmice/fleet")
	mkdir(fleet)
	write(filepath.Join(fleet, "repos.toml"), "")
	mkdir(filepath.Join(home, ".config/gitdcy"))
	write(filepath.Join(home, ".config/gitdcy/local.yaml"), "a: b\n")
	if ok, said := afterInstall(t, step, home); !ok || !strings.Contains(said, "still YAML") {
		t.Fatal(said)
	}
	if exists(filepath.Join(home, ".config/gitdcy/local.toml")) {
		t.Fatal("a local.toml beside the YAML")
	}

	// An absolute XDG_CONFIG_HOME is gitdcy's config home; a relative
	// one is not (gitdcy's configDirFrom).
	home = t.TempDir()
	fleet = filepath.Join(home, ".config/linuxmice/fleet")
	mkdir(fleet)
	write(filepath.Join(fleet, "repos.toml"), "")
	if ok, said := afterInstall(t, step, home, "XDG_CONFIG_HOME="+filepath.Join(home, "xdg")); !ok || !exists(filepath.Join(home, "xdg/gitdcy/local.toml")) {
		t.Fatal(said)
	}
	if ok, said := afterInstall(t, step, home, "XDG_CONFIG_HOME=relative"); !ok || !exists(filepath.Join(home, ".config/gitdcy/local.toml")) {
		t.Fatal(said)
	}

	// A Mac: its config folder has a space in it.
	home = t.TempDir()
	fleet = filepath.Join(home, ".config/linuxmice/fleet")
	mkdir(fleet)
	write(filepath.Join(fleet, "repos.toml"), "")
	mkdir(filepath.Join(home, "fake-bin"))
	if err := os.WriteFile(filepath.Join(home, "fake-bin/uname"), []byte("#!/bin/sh\necho Darwin\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ok, said = afterInstall(t, step, home)
	if !ok {
		t.Fatal(said)
	}
	if got := read(filepath.Join(home, "Library/Application Support/dev.gitdcy.GitDCY/local.toml")); got != "rules_file = \""+fleet+"/repos.toml\"\n" {
		t.Fatalf("%q", got)
	}
	if exists(filepath.Join(home, ".config/gitdcy")) {
		t.Fatal("a Linux config folder on a Mac")
	}

	// It cannot write: it says so with the line to add, and the install
	// goes on.
	home = t.TempDir()
	fleet = filepath.Join(home, ".config/linuxmice/fleet")
	mkdir(fleet)
	write(filepath.Join(fleet, "repos.toml"), "")
	write(filepath.Join(home, ".config/gitdcy"), "a file, not a folder")
	ok, said = afterInstall(t, step, home)
	if !ok || !strings.Contains(said, "could not be written") {
		t.Fatal(said)
	}
	if !strings.Contains(said, "rules_file = \""+fleet+"/repos.toml\"") {
		t.Fatal(said)
	}
}

func TestRusshtviewerReleasesGoBuildsAndWritesPlatformConfig(t *testing.T) {
	if _, err := os.Stat(filepath.Join("..", "components", "russhtviewer.toml")); err != nil {
		t.Skip("components/russhtviewer.toml not present in this tree")
	}
	needsPOSIXShell(t)
	toolsTestHome(t)
	recipe := namedRecipe(t, componentRecipes(t), "russhtviewer")
	if !strings.Contains(recipe.Update, "CGO_ENABLED=0") || !strings.Contains(recipe.Update, "-trimpath") || !strings.Contains(recipe.Update, "-ldflags='-s -w'") {
		t.Fatalf("update %q", recipe.Update)
	}
	if strings.Contains(recipe.Update, "cargo") || strings.Contains(recipe.Release, "cargo") {
		t.Fatalf("still references cargo: update=%q release=%q", recipe.Update, recipe.Release)
	}

	checkout := t.TempDir()
	if err := os.MkdirAll(filepath.Join(checkout, "fake-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeGo := "#!/bin/sh\nout=\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = -o ]; then out=$2; shift 2; else shift; fi\ndone\nprintf '%s|%s|%s|%s|%s\\n' \"$GOOS\" \"$GOARCH\" \"$CGO_ENABLED\" \"$GOPROXY\" \"$GOTOOLCHAIN\" > \"$out\"\n"
	if err := os.WriteFile(filepath.Join(checkout, "fake-bin", "go"), []byte(fakeGo), 0o755); err != nil {
		t.Fatal(err)
	}
	for tc, want := range map[string]string{
		"linux-x86_64": "linux|amd64|0|off|local\n",
		"darwin-arm64": "darwin|arm64|0|off|local\n",
	} {
		out := buildRelease(t, recipe.Release, checkout, tc)
		raw, err := os.ReadFile(filepath.Join(out, "bin", "russhtviewer"))
		if err != nil {
			t.Fatalf("%s: %v", tc, err)
		}
		if string(raw) != want {
			t.Fatalf("%s: got %q, want %q", tc, string(raw), want)
		}
	}
	skipped := buildRelease(t, recipe.Release, checkout, "windows-x86_64")
	if entries, _ := os.ReadDir(filepath.Join(skipped, "bin")); len(entries) != 0 {
		t.Fatalf("unsupported target built %d file(s)", len(entries))
	}

	makeLmice := func(home, body string) {
		t.Helper()
		dir := filepath.Join(home, ".local", "bin")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "lmice"), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) string {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	// Linux controller: help fleet status succeeds.
	home := t.TempDir()
	makeLmice(home, `if [ "$1 $2 $3" = "help fleet status" ]; then exit 0; fi; exit 1`)
	ok, said := afterInstall(t, recipe.Restart, home)
	if !ok || !strings.Contains(said, "Russht Viewer lists the fleet:") {
		t.Fatalf("controller: %v %s", ok, said)
	}
	cfg := filepath.Join(home, ".config", "russhtviewer", "config")
	wantCtrl := "# Written by lmice when it installed Russht Viewer: devices and shells from the fleet.\n" +
		"devices = lmice --format json fleet status\n" +
		"connect = lmice open terminal.slots -d\n" +
		"desktop = lmice desktop\n"
	if got := read(cfg); got != wantCtrl {
		t.Fatalf("controller config:\ngot:  %q\nwant: %q", got, wantCtrl)
	}

	// Existing config is kept untouched.
	custom := "devices = custom\n"
	if err := os.WriteFile(cfg, []byte(custom), 0o644); err != nil {
		t.Fatal(err)
	}
	if ok, said := afterInstall(t, recipe.Restart, home); !ok || strings.Contains(said, "Russht Viewer lists the fleet:") {
		t.Fatalf("existing config: %v %s", ok, said)
	}
	if got := read(cfg); got != custom {
		t.Fatalf("existing config overwritten: %q", got)
	}

	// macOS / non-controller: help fleet status fails, fleet list -o json succeeds.
	home = t.TempDir()
	makeLmice(home, `if [ "$1 $2 $3 $4" = "fleet list -o json" ]; then exit 0; fi; exit 1`)
	ok, said = afterInstall(t, recipe.Restart, home)
	if !ok || !strings.Contains(said, "Russht Viewer lists the fleet:") {
		t.Fatalf("non-controller: %v %s", ok, said)
	}
	wantMac := "# Written by lmice when it installed Russht Viewer: devices and shells from the fleet.\n" +
		"devices = lmice fleet list -o json\n" +
		"connect = ssh -t\n" +
		"desktop = lmice desktop\n"
	if got := read(filepath.Join(home, ".config", "russhtviewer", "config")); got != wantMac {
		t.Fatalf("non-controller config:\ngot:  %q\nwant: %q", got, wantMac)
	}

	// Neither command succeeds: no config written.
	home = t.TempDir()
	makeLmice(home, `exit 1`)
	if ok, said := afterInstall(t, recipe.Restart, home); !ok || strings.Contains(said, "Russht Viewer lists the fleet:") {
		t.Fatalf("neither: %v %s", ok, said)
	}
	if _, err := os.Lstat(filepath.Join(home, ".config", "russhtviewer", "config")); err == nil {
		t.Fatal("config written when neither lmice command worked")
	}

	// Absolute XDG_CONFIG_HOME is honored; relative is ignored.
	home = t.TempDir()
	makeLmice(home, `if [ "$1 $2 $3 $4" = "fleet list -o json" ]; then exit 0; fi; exit 1`)
	xdg := filepath.Join(home, "xdg")
	if ok, said := afterInstall(t, recipe.Restart, home, "XDG_CONFIG_HOME="+xdg); !ok || !strings.Contains(said, xdg) {
		t.Fatalf("abs xdg: %v %s", ok, said)
	}
	if _, err := os.Stat(filepath.Join(xdg, "russhtviewer", "config")); err != nil {
		t.Fatalf("abs xdg config missing: %v", err)
	}
	if ok, said := afterInstall(t, recipe.Restart, home, "XDG_CONFIG_HOME=relative"); !ok || !strings.Contains(said, filepath.Join(home, ".config")) {
		t.Fatalf("rel xdg: %v %s", ok, said)
	}
	if _, err := os.Stat(filepath.Join(home, ".config", "russhtviewer", "config")); err != nil {
		t.Fatalf("rel xdg fallback config missing: %v", err)
	}
}

func TestMbxWebReleasesGoBuildsWatchesWebAndRestartsService(t *testing.T) {
	needsPOSIXShell(t)
	toolsTestHome(t)
	recipes := componentRecipes(t)
	mbx := namedRecipe(t, recipes, "mbx")
	web := namedRecipe(t, recipes, "mbx-web")
	if mbx.Watch != "commands" || web.Watch != "web" {
		t.Fatalf("shared repo watch paths: mbx=%q mbx-web=%q", mbx.Watch, web.Watch)
	}
	script := toolsProbeScript([]toolRecipe{mbx, web})
	if !strings.Contains(script, `rev-list --count "$c..HEAD" -- commands 2>`) || !strings.Contains(script, `rev-list --count "$c..HEAD" -- web 2>`) {
		t.Fatalf("probe script missing watch paths:\n%s", script)
	}
	if !strings.Contains(web.Update, "CGO_ENABLED=0") || !strings.Contains(web.Update, "-trimpath") || !strings.Contains(web.Update, "cd web") {
		t.Fatalf("update %q", web.Update)
	}
	if !strings.Contains(web.Check, "cd web") || !strings.Contains(web.Check, "go vet .") || !strings.Contains(web.Check, "go test -count=1 .") {
		t.Fatalf("check %q", web.Check)
	}

	checkout := t.TempDir()
	if err := os.MkdirAll(filepath.Join(checkout, "web"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(checkout, "fake-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeGo := "#!/bin/sh\nout=\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = -o ]; then out=$2; shift 2; else shift; fi\ndone\nprintf '%s|%s|%s|%s|%s|%s\\n' \"$(basename \"$PWD\")\" \"$GOOS\" \"$GOARCH\" \"$CGO_ENABLED\" \"$GOPROXY\" \"$GOTOOLCHAIN\" > \"$out\"\n"
	if err := os.WriteFile(filepath.Join(checkout, "fake-bin", "go"), []byte(fakeGo), 0o755); err != nil {
		t.Fatal(err)
	}
	for tc, want := range map[string]string{
		"linux-x86_64": "web|linux|amd64|0|off|local\n",
		"darwin-arm64": "web|darwin|arm64|0|off|local\n",
	} {
		out := buildRelease(t, web.Release, checkout, tc)
		raw, err := os.ReadFile(filepath.Join(out, "bin", "mbx-web"))
		if err != nil {
			t.Fatalf("%s: %v", tc, err)
		}
		if string(raw) != want {
			t.Fatalf("%s: got %q, want %q", tc, string(raw), want)
		}
	}
	skipped := buildRelease(t, web.Release, checkout, "windows-x86_64")
	if entries, _ := os.ReadDir(filepath.Join(skipped, "bin")); len(entries) != 0 {
		t.Fatalf("unsupported target built %d file(s)", len(entries))
	}

	// Restart sends SIGUSR1 for graceful reload on Linux and macOS when active,
	// and is a quiet no-op without signaling when inactive or when signaling fails.
	for _, tc := range []struct {
		name      string
		os        string
		ctl       string
		ctlBody   string
		wantSaid  string
		forbidOut string
		wantLog   []string
		forbidLog []string
	}{
		{
			name:      "linux active",
			os:        "Linux",
			ctl:       "systemctl",
			ctlBody:   "exit 0",
			wantSaid:  "signaled mbx-web.service (graceful reload)",
			wantLog:   []string{"--user is-active --quiet mbx-web.service", "--user kill -s USR1 --kill-who=main mbx-web.service"},
			forbidLog: []string{"try-restart"},
		},
		{
			name:      "linux inactive",
			os:        "Linux",
			ctl:       "systemctl",
			ctlBody:   "exit 3",
			forbidOut: "signaled mbx-web.service",
			wantLog:   []string{"--user is-active --quiet mbx-web.service"},
			forbidLog: []string{"kill"},
		},
		{
			name:      "linux kill fails",
			os:        "Linux",
			ctl:       "systemctl",
			ctlBody:   `case "$*" in *"is-active"*) exit 0;; *) exit 1;; esac`,
			forbidOut: "signaled mbx-web.service",
			wantLog:   []string{"--user is-active --quiet mbx-web.service", "--user kill -s USR1 --kill-who=main mbx-web.service"},
		},
		{
			name:      "darwin active",
			os:        "Darwin",
			ctl:       "launchctl",
			ctlBody:   "exit 0",
			wantSaid:  "signaled com.mobailmux.web (graceful reload)",
			wantLog:   []string{"print gui/", "/com.mobailmux.web", "kill SIGUSR1 gui/"},
			forbidLog: []string{"kickstart"},
		},
		{
			name:      "darwin inactive",
			os:        "Darwin",
			ctl:       "launchctl",
			ctlBody:   "exit 113",
			forbidOut: "signaled com.mobailmux.web",
			wantLog:   []string{"print gui/", "/com.mobailmux.web"},
			forbidLog: []string{"kill"},
		},
		{
			name:      "darwin kill fails",
			os:        "Darwin",
			ctl:       "launchctl",
			ctlBody:   `case "$*" in print*) exit 0;; *) exit 1;; esac`,
			forbidOut: "signaled com.mobailmux.web",
			wantLog:   []string{"print gui/", "kill SIGUSR1 gui/"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			fakeBin := filepath.Join(home, "fake-bin")
			if err := os.MkdirAll(fakeBin, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(fakeBin, "uname"), []byte("#!/bin/sh\necho "+tc.os+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			logPath := filepath.Join(home, tc.ctl+".log")
			script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + shellQuote(logPath) + "\n" + tc.ctlBody + "\n"
			if err := os.WriteFile(filepath.Join(fakeBin, tc.ctl), []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			ok, said := afterInstall(t, web.Restart, home)
			if !ok {
				t.Fatalf("%s: exited non-zero: %s", tc.name, said)
			}
			if tc.wantSaid != "" && !strings.Contains(said, tc.wantSaid) {
				t.Fatalf("%s: missing %q in %q", tc.name, tc.wantSaid, said)
			}
			if tc.forbidOut != "" && strings.Contains(said, tc.forbidOut) {
				t.Fatalf("%s: unexpected %q in %q", tc.name, tc.forbidOut, said)
			}
			loggedBytes, _ := os.ReadFile(logPath)
			logged := string(loggedBytes)
			for _, want := range tc.wantLog {
				if !strings.Contains(logged, want) {
					t.Fatalf("%s: missing %q in %s calls:\n%s", tc.name, want, tc.ctl, logged)
				}
			}
			for _, forbid := range tc.forbidLog {
				if strings.Contains(logged, forbid) {
					t.Fatalf("%s: unexpected %q in %s calls:\n%s", tc.name, forbid, tc.ctl, logged)
				}
			}
		})
	}
}

func TestMbxAppReleasesAllDesktopTargetsAndWatchesDesktop(t *testing.T) {
	needsPOSIXShell(t)
	toolsTestHome(t)
	recipes := componentRecipes(t)
	app := namedRecipe(t, recipes, "mbx-app")
	if app.Watch != "desktop" {
		t.Fatalf("mbx-app watch = %q, want desktop", app.Watch)
	}
	if !app.Windows {
		t.Fatalf("mbx-app windows = false, want true")
	}
	if !strings.Contains(app.Update, "cd desktop") || !strings.Contains(app.Update, "-tags gtk3") {
		t.Fatalf("update %q", app.Update)
	}
	if !strings.Contains(app.Check, "cd desktop") || !strings.Contains(app.Check, "go test") {
		t.Fatalf("check %q", app.Check)
	}

	checkout := t.TempDir()
	if err := os.MkdirAll(filepath.Join(checkout, "desktop"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(checkout, "fake-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeGo := "#!/bin/sh\nout=\ntags=\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    -o) out=$2; shift 2 ;;\n    -tags) tags=$2; shift 2 ;;\n    *) shift ;;\n  esac\ndone\nprintf '%s|%s|%s|%s|%s|%s|%s\\n' \"$(basename \"$PWD\")\" \"$GOOS\" \"$GOARCH\" \"$CGO_ENABLED\" \"$tags\" \"$GOPROXY\" \"$GOTOOLCHAIN\" > \"$out\"\n"
	if err := os.WriteFile(filepath.Join(checkout, "fake-bin", "go"), []byte(fakeGo), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		target string
		bin    string
		want   string
	}{
		{"linux-x86_64", "mbx-app", "desktop|linux|amd64|1|gtk3|off|local\n"},
		{"darwin-arm64", "mbx-app", "desktop|darwin|arm64|0|purego|off|local\n"},
		{"windows-x86_64", "mbx-app.exe", "desktop|windows|amd64|0||off|local\n"},
	} {
		out := buildRelease(t, app.Release, checkout, tc.target)
		raw, err := os.ReadFile(filepath.Join(out, "bin", tc.bin))
		if err != nil {
			t.Fatalf("%s: %v", tc.target, err)
		}
		if string(raw) != tc.want {
			t.Fatalf("%s: got %q, want %q", tc.target, string(raw), tc.want)
		}
	}
}

// `lmice tools` says per device whether a tool is an executable from a
// release or was built there, and the device's line names the ones
// built there.
func TestAToolSaysWhetherItIsAReleaseOrBuiltHere(t *testing.T) {
	toolsTestHome(t)
	recipes := allToolRecipes(t)
	output := "tool=lmice|/home/u/.local/opt/lmice/2026.11.11-147142c55a/bin/lmice|1791980000|4c2cc7b|1791970000|0|0|0|0|0|0\n" +
		"tool=mbx|/home/u/Documents/github/mobailmux/commands/bin/mbx|1791980000|4c2cc7b|1791970000|0|0|0|0|1|0\n" +
		"tool=fluttairbar|/home/u/.local/opt/fluttairbar/fluttairbar|1791980000|a174a60|1791970000|0|0|1|1|0|0\n" +
		"tool=guitboard|/home/u/.local/bin/guitboard|1791980000|abc1234|1791970000|2|0|1|0|0|0\n" +
		"tool=gitpriv|/usr/bin/gitpriv|1791980000|||0|0|0|0|0|1\n" +
		"tool=micedale|/home/u/.local/opt/micedale/old/bin/micedale|1791980000|||0|0|0|0|0|0\n" +
		"tool=rustopviewer||||||0|0|0|0|0\n"
	tools := parseToolStates(output, recipes)
	from := func(name string) string {
		s := toolStateOf(t, tools, name)
		if s.InstalledFrom == nil {
			return "<none>"
		}
		return *s.InstalledFrom
	}
	// Linked into the checkout, or the app's own installer's folder
	// under ~/.local/opt without a version: from source.
	for name, want := range map[string]string{"lmice": "release", "mbx": "source", "fluttairbar": "source", "guitboard": "source", "gitpriv": "package", "micedale": "source", "rustopviewer": "<none>"} {
		if got := from(name); got != want {
			t.Errorf("%s: installed from %s, want %s", name, got, want)
		}
	}
	if got := toolsSummary(tools); got != "6 installed, 1 with newer commits; from source here: mbx, fluttairbar, guitboard, micedale" {
		t.Fatalf("%q", got)
	}
	// The text says the same, and a tool that has releases is rolled,
	// not built again on the device.
	text := textTools(ToolsReport{SchemaVersion: toolsSchema, Device: "laptop", Status: "ok", Detail: toolsSummary(tools), Tools: parseToolStates(output, recipes)})
	for _, want := range []string{"\n  lmice         current   release", "\n  mbx           current   source", "2 newer commit(s) -> lmice tools roll guitboard"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
	raw, err := json.Marshal(tools[0])
	if err != nil {
		t.Fatal(err)
	}
	var j map[string]any
	if err := json.Unmarshal(raw, &j); err != nil || j["installed_from"] != "release" {
		t.Fatalf("%s %v", raw, err)
	}
	if fromRelease("/home/u/.local/opt/lmice/2026.11.11-147142c55a/bin/lmice", "guitboard") {
		t.Error("another tool's release folder")
	}
	if fromRelease("/home/u/.local/opt/lmice/2026.11.11-xyz/bin/lmice", "lmice") {
		t.Error("a version that is not one")
	}
}

func TestPathsExpandHomeOnly(t *testing.T) {
	if got := shellPath("~/Documents/github/x"); got != `"$HOME"/'Documents/github/x'` {
		t.Errorf("%s", got)
	}
	if got := shellPath("~/it's"); got != `"$HOME"/'it'\''s'` {
		t.Errorf("%s", got)
	}
	if validToolName("fluttairbar") != nil {
		t.Error("a plain name refused")
	}
	if validToolName("bad name") == nil {
		t.Error("a name with a space taken")
	}
}

// An update never builds a second copy beside the package's.
func TestAnUpdateStopsWhereThePackageInstalledTheTool(t *testing.T) {
	needsPOSIXShell(t)
	root := t.TempDir()
	system := filepath.Join(root, "usr-bin")
	if err := os.MkdirAll(system, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(system, "demo"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	guard := strings.ReplaceAll(besidePackage(), packagedBin, system)
	run := func(binary string) (bool, string, string) {
		cmd := exec.Command("sh", "-c", "set -eu\nTOOL_BINARY='"+binary+"'\n"+guard+"echo built")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		return err == nil, stdout.String(), stderr.String()
	}
	binary := filepath.Join(root, "home/.local/bin/demo")
	if ok, _, stderr := run(binary); ok || !strings.Contains(stderr, "no second copy") {
		t.Fatalf("refused: %v %s", ok, stderr)
	}
	if err := os.MkdirAll(filepath.Dir(binary), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binary, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if ok, stdout, stderr := run(binary); !ok || !strings.Contains(stdout, "built") {
		t.Fatalf("own: %v %s %s", ok, stdout, stderr)
	}
}

func TestTheProbeRunsHereAndOnlyReads(t *testing.T) {
	needsPOSIXShell(t)
	toolsTestHome(t)
	recipes := allToolRecipes(t)
	script := toolsProbeScript(recipes)
	for _, word := range []string{"rm ", "kill", "mv ", "> \"", "install "} {
		if strings.Contains(script, word) {
			t.Errorf("probe contains %q", word)
		}
	}
	out, _ := exec.Command("sh", "-c", script).Output()
	if tools := parseToolStates(string(out), recipes); len(tools) != len(recipes) {
		t.Fatalf("%d tools read, %d recipes\n%s", len(tools), len(recipes), out)
	}
}

// After a history rewrite the installed release's commit is no
// ancestor of HEAD: counting `c..HEAD` would name every rewritten commit as newer for a
// tool whose files had not changed. Same files: current; other
// files, or the commit gone: no count, the rewrite named.
func TestARewrittenHistoryIsNoCountOfNewerCommits(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	home := filepath.Join(root, "home")
	setTestHome(t, home)
	for _, dir := range []string{repo, filepath.Join(home, ".local/state/linuxmice/tools"), filepath.Join(home, ".local/bin")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, ".local/bin/demo"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "HOME="+home, "GIT_CONFIG_NOSYSTEM=1")
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid"}, args...)...)
		cmd.Env = env
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %q: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	recipes := []toolRecipe{{Name: "demo", Binary: filepath.Join(home, ".local/bin/demo"), Repo: repo}}
	state := func(commit string) (string, int, string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(home, ".local/state/linuxmice/tools/demo.commit"), []byte(commit), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", toolsProbeScript(recipes))
		cmd.Env = env
		out, _ := cmd.Output()
		tools := parseToolStates(string(out), recipes)
		if len(tools) != 1 {
			t.Fatalf("%s", out)
		}
		return tools[0].State, tools[0].NewerCommits, tools[0].Detail
	}
	write := func(text string) {
		if err := os.WriteFile(filepath.Join(repo, "a"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-q")
	write("1")
	git("add", "a")
	git("commit", "-qm", "one")
	one := git("rev-parse", "HEAD")
	write("2")
	git("commit", "-qam", "two")
	two := git("rev-parse", "HEAD")
	if s, n, d := state(one); s != "outdated" || n != 1 {
		t.Fatalf("one: %s %d %s", s, n, d)
	}
	// The checkout behind the release: the build is newer.
	git("checkout", "-q", "--detach", one)
	if s, _, d := state(two); s != "current" {
		t.Fatalf("behind: %s %s", s, d)
	}
	git("checkout", "-q", "--detach", two)
	// Rewritten: new ids, the same files.
	git("commit", "-q", "--amend", "-m", "two, reworded")
	if s, n, d := state(two); s != "current" || n != 0 || !strings.Contains(d, "history rewritten") {
		t.Fatalf("rewritten: %s %d %s", s, n, d)
	}
	// Rewritten and the files differ since: no count.
	write("3")
	git("commit", "-qam", "three")
	if s, n, d := state(two); s != "outdated" || n != 0 || !strings.Contains(d, "not in the history") {
		t.Fatalf("rewritten and changed: %s %d %s", s, n, d)
	}
	// The commit not in the checkout at all.
	if s, n, d := state("0123456789abcdef0123456789abcdef01234567"); s != "outdated" || n != 0 || !strings.Contains(d, "not in the history") {
		t.Fatalf("gone: %s %d %s", s, n, d)
	}
}
