package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// agentsBox is a controller PC in a temporary home: the controller's copy of
// the fleet file naming three checkouts and their sources, the skills
// settings the copy brings, Claude Desktop's folder, a fake git that clones
// by making the folders, and one integration answering the push check.
type agentsBox struct {
	*controllerBox
	git     [][]string
	appData string
}

func newAgentsBox(t *testing.T) *agentsBox {
	t.Helper()
	cb := newControllerBox(t, "")
	b := &agentsBox{controllerBox: cb, appData: filepath.Join(cb.home, "AppData", "Roaming")}
	platform.NativeWindows = true
	if runtime.GOOS == "windows" {
		// On a Windows PC the tests never start its PowerShell: the
		// junction is made with cmd's mklink /J, in the test's folder.
		old := makeJunction
		t.Cleanup(func() { makeJunction = old })
		makeJunction = func(link, target string) error {
			out, err := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"), "/c", "mklink", "/J", link, target).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%v: %s", err, out)
			}
			return nil
		}
	}
	t.Setenv("APPDATA", b.appData)
	t.Setenv("LOCALAPPDATA", "")
	path := filepath.Join(cb.folder, "home.toml")
	raw, _ := os.ReadFile(path)
	text := strings.Replace(string(raw), "[fleet]\n", "[fleet]\ncontrollers = \""+cb.this+"\"\ncheckouts = \"lmice, fleetrepo, skillsrepo\"\nsources = { plugroot = \"https://example.org/plugroot.git\", lmice = \"https://example.org/lmice.git\", fleetrepo = \"https://example.org/fleet.git\", skillsrepo = \"https://example.org/skills.git\" }\n", 1)
	os.WriteFile(path, []byte(controllerCopyMark+"box1 (test)\n"+text), 0o644)
	os.MkdirAll(filepath.Join(cb.home, ".config", "linuxmice"), 0o755)
	os.WriteFile(filepath.Join(cb.home, ".config", "linuxmice", "skills.toml"), []byte("collections = [\"~/Documents/github/skillsrepo\", \"~/Documents/github/elsewhere/skills\"]\ninstructions = \"~/Documents/github/fleetrepo/agents/AGENTS.md\"\n"), 0o644)
	os.MkdirAll(filepath.Join(b.appData, "Claude"), 0o755)
	os.WriteFile(filepath.Join(b.appData, "Claude", "claude_desktop_config.json"), []byte(`{"theme": "dark", "mcpServers": {"other": {"command": "x.exe", "args": ["<a>"]}}}`), 0o644)

	comps := t.TempDir()
	os.WriteFile(filepath.Join(comps, "checker.toml"), []byte("id = \"test.checker\"\n[bridge]\ncommand = \"checker\"\ninstall_windows = \"get checker.exe\"\n[bridge.capabilities]\n\"git.rules.check\" = [\"rules\", \"check\"]\n"), 0o644)
	t.Setenv("LMICE_COMPONENTS", comps)

	oldPath, oldRun, oldOut, oldFound := agentsGitPath, agentsGitRun, agentsGitOutput, pushCheckFound
	t.Cleanup(func() {
		agentsGitPath, agentsGitRun, agentsGitOutput, pushCheckFound = oldPath, oldRun, oldOut, oldFound
	})
	agentsGitPath = func() string { return "/fake/git" }
	pushCheckFound = func(string) bool { return true }
	hooksPath := ""
	agentsGitOutput = func(args ...string) (string, error) {
		if hooksPath == "" {
			return "", errors.New("unset")
		}
		return hooksPath, nil
	}
	agentsGitRun = func(args ...string) error {
		b.git = append(b.git, args)
		switch args[0] {
		case "config":
			hooksPath = args[len(args)-1]
		case "clone":
			dir := args[len(args)-1]
			os.MkdirAll(filepath.Join(dir, ".git"), 0o755)
			switch filepath.Base(dir) {
			case "fleetrepo":
				os.MkdirAll(filepath.Join(dir, "agents"), 0o755)
				os.WriteFile(filepath.Join(dir, "agents", "AGENTS.md"), []byte("# rules\n"), 0o644)
				os.WriteFile(filepath.Join(dir, "home.toml"), []byte(text), 0o644)
			case "skillsrepo":
				for _, s := range []string{"one", "two"} {
					os.MkdirAll(filepath.Join(dir, s), 0o755)
					os.WriteFile(filepath.Join(dir, s, "SKILL.md"), []byte("---\n"), 0o644)
				}
				os.MkdirAll(filepath.Join(dir, "notaskill"), 0o755)
			}
		}
		return nil
	}
	return b
}

func (b *agentsBox) setup(t *testing.T, args ...string) (AgentsSetup, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(append([]string{"agents", "setup", "-o", "json"}, args...), &out)
	var plan AgentsSetup
	// One JSON document, however it ended: what main adds for an error
	// that is not answered is said here too.
	if err != nil && cli.ExitCode(err) != 0 && !errors.As(err, new(cli.Answered)) {
		out.WriteString(`{"error": {}}`)
	}
	dec := json.NewDecoder(&out)
	if jerr := dec.Decode(&plan); jerr != nil {
		t.Fatalf("not JSON (%v, %v): %s", jerr, err, out.String())
	}
	if dec.More() {
		t.Fatalf("more than one JSON document (%v)", err)
	}
	return plan, err
}

func stepStatus(p AgentsSetup) map[string]string {
	out := map[string]string{}
	for _, s := range p.Steps {
		out[s.Kind+" "+s.Name] = s.Status
	}
	return out
}

// The whole setup on a fresh controller PC: planned, approved, made; run
// again, nothing to do; what was there before is kept.
func TestAgentsSetupMakesAControllerPCsAgentAsOnTheController(t *testing.T) {
	b := newAgentsBox(t)
	claude := filepath.Join(b.home, ".claude")
	os.MkdirAll(filepath.Join(claude, "skills"), 0o755)
	os.WriteFile(filepath.Join(claude, "CLAUDE.md"), []byte("my own notes\n"), 0o644)

	plan, err := b.setup(t, "-n")
	if !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("-n: %v", err)
	}
	got := stepStatus(plan)
	for k, want := range map[string]string{"checkout lmice": "add", "checkout fleetrepo": "add", "checkout skillsrepo": "add", "hook pre-push": "add", "push-check checker": "ok", "instructions CLAUDE.md": "change", "collection ~/Documents/github/skillsrepo": "missing", "collection ~/Documents/github/elsewhere/skills": "missing", "mcp Claude Code": "add", "mcp Claude Desktop": "change"} {
		if got[k] != want {
			t.Errorf("plan %s: %q, want %q (%v)", k, got[k], want, got)
		}
	}
	if len(b.git) != 0 || !strings.HasSuffix(plan.Checkouts, filepath.Join("Documents", "github")) {
		t.Fatalf("-n ran git %v or the checkouts are elsewhere: %s", b.git, plan.Checkouts)
	}
	if _, err := os.Stat(filepath.Join(b.home, ".claude.json")); err == nil {
		t.Fatal("-n wrote ~/.claude.json")
	}

	if _, err := b.setup(t); !errors.Is(err, cli.ErrNeedsApproval) {
		t.Fatalf("without -y and a terminal: %v", err)
	}

	// Something else where a skill's link goes stays.
	os.MkdirAll(filepath.Join(claude, "skills", "two"), 0o755)
	plan, err = b.setup(t, "-y")
	if err != nil {
		t.Fatal(err)
	}
	got = stepStatus(plan)
	for k, want := range map[string]string{"checkout lmice": "added", "checkout fleetrepo": "added", "hook pre-push": "added", "instructions CLAUDE.md": "changed", "collection ~/Documents/github/skillsrepo": "added", "skill one": "added", "skill two": "kept", "mcp Claude Code": "added", "mcp Claude Desktop": "changed"} {
		if got[k] != want {
			t.Errorf("done %s: %q, want %q (%v)", k, got[k], want, got)
		}
	}
	if got["collection ~/Documents/github/elsewhere/skills"] != "missing" {
		t.Errorf("a collection no checkout brings: %v", got)
	}
	wantClone := []string{"clone", "--", "https://example.org/lmice.git", filepath.Join(b.home, "Documents", "github", "lmice")}
	if strings.Join(b.git[0], " ") != strings.Join(wantClone, " ") {
		t.Fatalf("clone: %v", b.git)
	}
	if last := b.git[len(b.git)-1]; strings.Join(last, " ") != "config --global core.hooksPath ~/.config/git/hooks" {
		t.Fatalf("hooksPath: %v", b.git)
	}

	// CLAUDE.md: the person's own lines stay, the import line is added below
	// them; a copy kept too.
	raw, _ := os.ReadFile(filepath.Join(claude, "CLAUDE.md"))
	if string(raw) != "my own notes\n\n@~/Documents/github/fleetrepo/agents/AGENTS.md\n" {
		t.Fatalf("CLAUDE.md %q", raw)
	}
	baks, _ := filepath.Glob(filepath.Join(claude, "CLAUDE.md.bak-*"))
	if len(baks) != 1 {
		t.Fatalf("CLAUDE.md's copy: %v", baks)
	}
	if target, err := os.Readlink(filepath.Join(claude, "skills", "one")); err != nil || target != filepath.Join(b.home, "Documents", "github", "skillsrepo", "one") {
		t.Fatalf("skill one: %q %v", target, err)
	}
	if _, err := os.Lstat(filepath.Join(claude, "skills", "notaskill")); err == nil {
		t.Fatal("a folder without SKILL.md was linked")
	}
	hook, _ := os.ReadFile(filepath.Join(b.home, ".config", "git", "hooks", "pre-push"))
	if string(hook) != agentsHook || !strings.Contains(string(hook), `lmice guard push "$1" "$2" || exit 1`) {
		t.Fatalf("hook %q", hook)
	}

	// MCP: lmice.exe FLEET mcp in both, naming the box's fleet (home), so a
	// second fleet reached later does not stop it at start; the other keys
	// and servers kept.
	var code struct {
		MCP map[string]struct {
			Type, Command string
			Args          []string
		} `json:"mcpServers"`
	}
	raw, _ = os.ReadFile(filepath.Join(b.home, ".claude.json"))
	if json.Unmarshal(raw, &code) != nil || code.MCP["lmice"].Type != "stdio" || strings.Join(code.MCP["lmice"].Args, " ") != "mcp" || code.MCP["lmice"].Command == "" {
		t.Fatalf("~/.claude.json %s", raw)
	}
	raw, _ = os.ReadFile(filepath.Join(b.appData, "Claude", "claude_desktop_config.json"))
	var desktop map[string]any
	if json.Unmarshal(raw, &desktop) != nil || desktop["theme"] != "dark" || !strings.Contains(string(raw), `"<a>"`) || !strings.Contains(string(raw), `"lmice"`) {
		t.Fatalf("Claude Desktop's config %s", raw)
	}
	if baks, _ := filepath.Glob(filepath.Join(b.appData, "Claude", "claude_desktop_config.json.bak-*")); len(baks) != 1 {
		t.Fatalf("Desktop config's copy: %v", baks)
	}

	// The fleet file is now read from the fleet folder's checkout.
	if f, _ := nativeFleetFile(); f != filepath.Join(b.home, "Documents", "github", "fleetrepo", "home.toml") {
		t.Fatalf("fleet file %s", f)
	}

	// Again: nothing to do, nothing written.
	before := len(b.git)
	plan, err = b.setup(t, "-y")
	if err != nil || len(plan.todo()) != 0 || len(b.git) != before {
		t.Fatalf("second run: %v todo %v git %v", err, plan.todo(), b.git[before:])
	}
	if baks, _ := filepath.Glob(filepath.Join(claude, "CLAUDE.md.bak-*")); len(baks) != 1 {
		t.Fatalf("a second copy: %v", baks)
	}
}

// Without git nothing changes, and the line that installs it is said.
func TestAgentsSetupWithoutGitSaysTheLineAndChangesNothing(t *testing.T) {
	b := newAgentsBox(t)
	agentsGitPath = func() string { return "" }
	plan, err := b.setup(t, "-y")
	if err == nil || !strings.Contains(err.Error(), "winget install --id Git.Git -e") || plan.Git != "" {
		t.Fatalf("%v %+v", err, plan.Git)
	}
	if len(b.git) != 0 {
		t.Fatalf("git ran: %v", b.git)
	}
	for _, p := range []string{".claude", ".claude.json", filepath.Join("Documents", "github")} {
		if _, err := os.Stat(filepath.Join(b.home, p)); err == nil {
			t.Errorf("%s was made", p)
		}
	}
}

// A push check that is not on the PC is named: every push is refused then.
func TestAgentsSetupNamesAMissingPushCheck(t *testing.T) {
	b := newAgentsBox(t)
	pushCheckFound = func(string) bool { return false }
	plan, _ := b.setup(t, "-n")
	for _, s := range plan.Steps {
		if s.Kind == "push-check" {
			if s.Status != "missing" || !strings.Contains(s.Why, "refuses every push") || !strings.Contains(s.Why, "get checker.exe") {
				t.Fatalf("%+v", s)
			}
			return
		}
	}
	t.Fatal("no push-check step")
}

// The checkout is the fleet file only while it names this PC a controller
// as the copy does; the copy keeps saying which controller wrote it.
func TestTheFleetFileIsReadFromItsCheckoutWhileItAgrees(t *testing.T) {
	b := newAgentsBox(t)
	copyFile := filepath.Join(b.folder, "home.toml")
	if f, _ := nativeFleetFile(); f != copyFile {
		t.Fatalf("no checkout yet: %s", f)
	}
	raw, _ := os.ReadFile(copyFile)
	text := strings.TrimPrefix(string(raw), controllerCopyMark+"box1 (test)\n")
	repo := filepath.Join(b.home, "Documents", "github", "fleetrepo")
	os.MkdirAll(repo, 0o755)
	os.WriteFile(filepath.Join(repo, "home.toml"), []byte(strings.Replace(text, "controllers = \""+b.this+"\"\n", "", 1)), 0o644)
	if f, _ := nativeFleetFile(); f != copyFile {
		t.Fatalf("a checkout that does not name this PC a controller: %s", f)
	}
	os.WriteFile(filepath.Join(repo, "home.toml"), []byte(text), 0o644)
	if f, _ := nativeFleetFile(); f != filepath.Join(repo, "home.toml") {
		t.Fatalf("the checkout: %s", f)
	}
	if copiedFrom() != "box1" || !fleetFileIsCopy() || !goController() {
		t.Fatalf("copied from %q, copy %v, controller %v", copiedFrom(), fleetFileIsCopy(), goController())
	}
	// Another fleet's checkout is never taken.
	os.WriteFile(filepath.Join(repo, "home.toml"), []byte(strings.Replace(text, "name = \"home\"", "name = \"other\"", 1)), 0o644)
	if f, _ := nativeFleetFile(); f != copyFile {
		t.Fatalf("another fleet's: %s", f)
	}
}

func TestClaudeImportSourcesAndMCPEntries(t *testing.T) {
	for in, want := range map[string]string{
		"~/Documents/github/fleet/agents/AGENTS.md": "@~/Documents/github/fleet/agents/AGENTS.md",
		`C:\Users\A B\agents\AGENTS.md`:             `@C:/Users/A\ B/agents/AGENTS.md`,
	} {
		if got := claudeImport(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	src := fleetSources("[fleet]\nsources = { a = \"https://x/a.git\", \"b-c\" = \"git@host:b.git\", bad = \"x; rm -rf ~\", d = \"--upload-pack=x\" }\n[[device]]\nsources = { e = \"https://x\" }\n")
	if len(src) != 2 || src["a"] != "https://x/a.git" || src["b-c"] != "git@host:b.git" {
		t.Fatalf("sources %v", src)
	}
	entry := json.RawMessage(`{"command":"lmice.exe","args":["mcp"]}`)
	out, same, err := withMCPServer([]byte(`{"z":1,"mcpServers":{"lmice":{"args":["mcp"],"command":"lmice.exe"}}}`), entry)
	if err != nil || !same || !strings.Contains(string(out), `"z":1`) {
		t.Fatalf("same entry: %s %v %v", out, same, err)
	}
	if _, _, err := withMCPServer([]byte(`not json`), entry); err == nil {
		t.Fatal("not JSON is refused")
	}
	if out, same, err = withMCPServer(nil, entry); err != nil || same || !strings.Contains(string(out), `"lmice"`) {
		t.Fatalf("a new file: %s", out)
	}
}

// The controller's copy brings its skills settings to the PC.
func TestTheControllersCopyCarriesTheSkillsSettings(t *testing.T) {
	b := newControllerBox(t, "")
	saved := controllerSkillsSettings
	t.Cleanup(func() { controllerSkillsSettings = saved })
	controllerSkillsSettings = func() (string, bool) { return "collections = []\n", true }
	files, err := controllerCopy(filepath.Join(b.folder, "home.toml"), "[fleet]\n", b.this, "2026-11-20")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f.Path == ".config/linuxmice/skills.toml" && string(f.Data) == "collections = []\n" {
			return
		}
	}
	t.Fatal("no skills settings in the copy")
}

// The hook, run by bash as the PC's bash runs it: lmice guard push gets the
// pushed lines and the remote; its refusal stops the push.
func TestTheAgentsHookAsksLmiceGuardPush(t *testing.T) {
	needsPOSIXShell(t)
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	os.MkdirAll(bin, 0o755)
	os.WriteFile(filepath.Join(bin, "lmice"), []byte("#!/bin/sh\ncat > \"$(dirname \"$0\")/../in\"\necho \"$@\" > \"$(dirname \"$0\")/../args\"\nexit ${CODE:-0}\n"), 0o755)
	hook := filepath.Join(dir, "pre-push")
	os.WriteFile(hook, []byte(agentsHook), 0o755)
	for code, want := range map[string]bool{"0": true, "1": false} {
		cmd := exec.Command("bash", hook, "origin", "https://example.org/r.git")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "PATH="+bin+":/usr/bin:/bin", "CODE="+code)
		cmd.Stdin = strings.NewReader("refs/heads/main abc refs/heads/main def\n")
		err := cmd.Run()
		if (err == nil) != want {
			t.Fatalf("exit %s: %v", code, err)
		}
		args, _ := os.ReadFile(filepath.Join(dir, "args"))
		in, _ := os.ReadFile(filepath.Join(dir, "in"))
		if string(args) != "guard push origin https://example.org/r.git\n" || !strings.Contains(string(in), "refs/heads/main abc") {
			t.Fatalf("args %q in %q", args, in)
		}
	}
}

// On a Windows PC, controller or not, lmice.exe checks the push itself with
// the integration that answers the push check, never sends it to the fleet.
func TestAWindowsPCChecksAPushItself(t *testing.T) {
	newAgentsBox(t)
	oldRun, oldIn := pushCheckRun, guardStdin
	t.Cleanup(func() { pushCheckRun, guardStdin = oldRun, oldIn })
	guardStdin = strings.NewReader("refs/heads/main abc refs/heads/main def\n")
	var ran []string
	pushCheckRun = func(command string, args []string, stdin io.Reader) (int, error) {
		ran = append([]string{command}, args...)
		return 1, nil
	}
	if reachWanted("guard", cli.Options{Rest: []string{"push", "origin", "u"}}) || reachWanted("agents", cli.Options{Rest: []string{"setup"}}) {
		t.Fatal("sent on to the fleet")
	}
	err := run([]string{"guard", "push", "origin", "https://example.org/r.git"}, &strings.Builder{})
	if cli.ExitCode(err) != 1 || strings.Join(ran, " ") != "checker rules check origin https://example.org/r.git" {
		t.Fatalf("%v ran %v", err, ran)
	}
}

// Where Codex is, its AGENTS.md names the instructions in one line (Codex has
// no imports) and the skills are linked in ~/.agents/skills too; --without
// hook leaves the global pre-push hook out; a copy of a skill in a link's
// place is named and left.
func TestAgentsSetupCodexWithoutHookAndASkillsCopy(t *testing.T) {
	b := newAgentsBox(t)
	codex := filepath.Join(b.home, ".codex")
	os.MkdirAll(codex, 0o755)
	os.WriteFile(filepath.Join(codex, "AGENTS.md"), []byte("codex notes\n"), 0o644)
	if _, err := b.setup(t, "--without", "hook", "-y"); err != nil {
		t.Fatal(err)
	}
	// A copy of skill two, older than the collection's, in Codex's folder.
	shared := filepath.Join(b.home, ".agents", "skills")
	os.Remove(filepath.Join(shared, "two"))
	os.MkdirAll(filepath.Join(shared, "two"), 0o755)
	os.WriteFile(filepath.Join(shared, "two", "SKILL.md"), []byte("an older copy\n"), 0o644)
	plan, err := b.setup(t, "--without=hook", "-n")
	if err != nil && !errors.Is(err, cli.ErrPlanned) {
		t.Fatal(err)
	}
	byPath := map[string]AgentsStep{}
	for _, s := range plan.Steps {
		if s.Kind == "hook" || s.Kind == "push-check" || s.Kind == "setting" {
			t.Errorf("--without hook planned %s %s", s.Kind, s.Name)
		}
		byPath[s.Path] = s
	}
	if s := byPath[filepath.Join(shared, "one")]; s.Status != "ok" {
		t.Errorf("Codex's link of skill one: %+v", s)
	}
	if s := byPath[filepath.Join(shared, "two")]; s.Status != "kept" || !strings.Contains(s.Why, "different from") {
		t.Errorf("the copy of skill two: %+v", s)
	}
	if s := byPath[filepath.Join(codex, "AGENTS.md")]; s.Status != "ok" {
		t.Errorf("Codex's AGENTS.md: %+v", s)
	}
	raw, _ := os.ReadFile(filepath.Join(codex, "AGENTS.md"))
	if want := "codex notes\n\n" + codexInstructions("~/Documents/github/fleetrepo/agents/AGENTS.md") + "\n"; string(raw) != want {
		t.Fatalf("Codex's AGENTS.md %q", raw)
	}
	if _, err := os.Stat(filepath.Join(b.home, ".config", "git", "hooks", "pre-push")); err == nil {
		t.Fatal("--without hook wrote the hook")
	}
	for _, args := range b.git {
		if args[0] == "config" {
			t.Fatalf("--without hook set git's config: %v", args)
		}
	}
	if _, err := b.setup(t, "--without", "nonsense", "-n"); cli.ExitCode(err) != 2 {
		t.Fatalf("an unknown kind: %v", err)
	}
}

// TestMCPEntryNamesItsFleetOnWindows: on a machine of lmice for Windows with
// two fleets, the MCP entry names one (an entry without it stops at start,
// 2026-12-07); with one fleet, none, and on Linux, it is plain mcp, so a
// renamed fleet cannot break it.
func TestMCPEntryNamesItsFleetOnWindows(t *testing.T) {
	code, desktop := mcpEntries(`C:\lmice.exe`, []string{"work", "mcp"})
	if !strings.Contains(string(code), `"args":["work","mcp"]`) || !strings.Contains(string(desktop), `"args":["work","mcp"]`) {
		t.Fatalf("code %s desktop %s", code, desktop)
	}
	code, desktop = mcpEntries(`C:\lmice.exe`, nil)
	if !strings.Contains(string(code), `"args":["mcp"]`) || !strings.Contains(string(desktop), `"args":["mcp"]`) {
		t.Fatalf("plain: code %s desktop %s", code, desktop)
	}
	newAgentsBox(t)
	if got := mcpEntryArgs(); got != nil {
		t.Fatalf("on Windows with one fleet: %q", got)
	}
	newCompanies(t, "own", "acmefleet")
	if got := strings.Join(mcpEntryArgs(), " "); got != "workfleet mcp" {
		t.Fatalf("on Windows with two fleets: %q", got)
	}
	goOnlyAs(t, "linux")
	if got := mcpEntryArgs(); got != nil {
		t.Fatalf("on Linux: %q", got)
	}
}

// TestAgentsSetupMendsAnMCPEntryWithoutItsFleet: an entry written before
// (plain mcp) is planned as a change to the one naming the fleet.
func TestAgentsSetupMendsAnMCPEntryWithoutItsFleet(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".claude.json")
	os.WriteFile(path, []byte(`{"mcpServers":{"lmice":{"type":"stdio","command":"lmice.exe","args":["mcp"],"env":{}}}}`), 0o644)
	code, _ := mcpEntries("lmice.exe", []string{"work", "mcp"})
	if s := mcpStep("Claude Code", path, code, "2026-12-07", true); s.Status != "change" {
		t.Fatalf("status %q (%s)", s.Status, s.Why)
	}
	code, _ = mcpEntries("lmice.exe", nil)
	if s := mcpStep("Claude Code", path, code, "2026-12-07", true); s.Status != "ok" {
		t.Fatalf("same entry: status %q (%s)", s.Status, s.Why)
	}
}

// Claude Desktop from the Store: the entry goes into the file in its data
// folder as well as the old one, what else is in it kept.
func TestAgentsSetupWritesTheStoreAppsEntry(t *testing.T) {
	b := newAgentsBox(t)
	store := filepath.Join(b.home, "AppData", "Local", "Claude-Data", "claude_abc123", "claude_desktop_config.json")
	writeTestFile(t, store, `{"preferences": {"theme": "dark"}, "mcpServers": {"lmice": {"command": "old.exe", "args": ["gone", "mcp"]}}}`)
	if plan, err := b.setup(t, "-y"); err != nil {
		t.Fatalf("%+v %v", plan, err)
	}
	for _, file := range []string{store, filepath.Join(b.appData, "Claude", "claude_desktop_config.json")} {
		raw, _ := os.ReadFile(file)
		var top struct {
			Preferences map[string]string `json:"preferences"`
			Servers     map[string]struct {
				Args []string `json:"args"`
			} `json:"mcpServers"`
		}
		if json.Unmarshal(raw, &top) != nil || strings.Join(top.Servers["lmice"].Args, " ") != "mcp" || file == store && top.Preferences["theme"] != "dark" {
			t.Fatalf("%s:\n%s", file, raw)
		}
		if baks, _ := filepath.Glob(file + ".bak-*"); len(baks) != 1 {
			t.Fatalf("%s before not kept: %v", file, baks)
		}
	}
}
