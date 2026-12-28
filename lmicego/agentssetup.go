package main

// lmice agents setup: a coding agent on a Windows PC of the fleet (Claude
// Code, in a terminal or in Claude Desktop's Code tab) works as one on the
// fleet's controller does: lmice's checkout cloned in
// Documents/github/linuxmice, as on the controller.
//
// On the Linux controller an agent has the house rules as
// ~/.claude/CLAUDE.md, its skills in ~/.claude/skills, lmice's MCP server,
// lmice on PATH and the checkouts under checkout_root; there `lmice skills
// install --all` (the skills integration's command line, a component with no
// Windows build) links the first two and the rest was done by hand. lmice.exe does
// the whole of it in one command, as the PC's own (never from another
// device), each step safe to run twice:
//
//   - the checkouts the fleet file names in [fleet] checkouts ("linuxmice,
//     fleet, skills"), each cloned from its URL in [fleet] sources (the
//     map a rebuild already reads its code from) into checkout_root, with
//     Git for Windows; its sign-in is Git Credential Manager's, in the
//     browser, never lmice's;
//   - git's global pre-push hook, as `lmice guard install` writes it on
//     Linux: every push from the PC is read by `lmice guard push`;
//   - the agents' instructions as one import line added at the end of
//     ~/.claude/CLAUDE.md (the instructions setting of the skills settings,
//     as on Linux), what is in that file kept: an import, not a link, as a
//     link needs Developer Mode on Windows;
//   - each skill of the skills settings' collections as a directory
//     junction in ~/.claude/skills (no administrator needed);
//   - lmice's MCP server (lmice.exe mcp) for Claude Code at user scope
//     (~/.claude.json) and for Claude Desktop's chat
//     (claude_desktop_config.json in the Store app's data folder and in
//     %APPDATA%\Claude, claudeDesktopFiles).
//
// The skills settings (collections, instructions) are
// ~/.config/linuxmice/skills.toml, which `lmice fleet reach PC --controller`
// copies from the controller (the skills integration's settings there).
// Nothing is replaced: what a person had (their own instructions, skills,
// MCP servers) stays, lmice's part is added; a file it changes is also kept
// as .bak-DATE, something else where a skill's link goes is left as it is
// and named. Without git it
// says the one line that installs it and changes nothing; it installs no
// software itself.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/config"
	"linuxmice/lmicego/internal/fileops"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

const agentsSetupSchema = "linuxmice.agents.setup.v1"

// gitInstallLine is what the setup says when git is missing (it never
// installs software itself).
const gitInstallLine = "winget install --id Git.Git -e"

// AgentsStep is one thing the setup checks and, approved, makes.
type AgentsStep struct {
	// Kind: checkout, hook, push-check, setting (the push check's own
	// setting that it reads the fleet's rules), instructions, skill,
	// collection, mcp.
	Kind string `json:"kind"`
	Name string `json:"name"`
	Path string `json:"path"`
	// Detail: a checkout's URL, a link's target, an import line.
	Detail string `json:"detail,omitempty"`
	// Status: ok, add, change, kept (something else is there, left as it
	// is), missing (it cannot be made: Why says what makes it); after the
	// change also added, changed or failed.
	Status string `json:"status"`
	Why    string `json:"why,omitempty"`
}

// AgentsSetup is the plan and, approved, what was done.
type AgentsSetup struct {
	Schema    string       `json:"schema_version"`
	Device    string       `json:"device"`
	FleetFile string       `json:"fleet_file"`
	Checkouts string       `json:"checkouts"`
	Git       string       `json:"git"`
	Steps     []AgentsStep `json:"steps"`
	Next      []string     `json:"next,omitempty"`
}

// agentsEnv is what the setup reads; tests give their own.
type agentsEnv struct {
	home, appData, exe, date, this string
	fleetFile, fleetText           string
	// mcpArgs are lmice's arguments in its MCP entry (mcpEntryArgs); nil is
	// plain "mcp".
	mcpArgs    []string
	skillsText string
	// codexHome is Codex's folder (CODEX_HOME, else ~/.codex); Codex's
	// steps are planned only where it is.
	codexHome string
	// without: the kinds of step left out (--without KIND,...).
	without map[string]bool
}

// The setup's reach into the machine, each a variable a test replaces:
// git's path ("" when missing), git run with its output shown (a clone),
// git's answer (a setting), and a directory junction made.
var (
	agentsGitPath = func() string { p, _ := exec.LookPath("git"); return p }
	agentsGitRun  = func(args ...string) error {
		cmd := exec.Command("git", args...)
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		return cmd.Run()
	}
	agentsGitOutput = func(args ...string) (string, error) {
		out, err := exec.Command("git", args...).Output()
		return strings.TrimSpace(string(out)), err
	}
	makeJunction = func(link, target string) error {
		if runtime.GOOS != "windows" {
			return os.Symlink(target, link)
		}
		argv, stdin := windowsCommand("New-Item -ItemType Junction -Path " + psQuoted(link) + " -Target " + psQuoted(target) + " | Out-Null")
		argv[0] = localPowerShell()
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	// pushCheckFound: the push check's program is on this PC.
	pushCheckFound = func(command string) bool {
		_, err := integrationProgram(command)
		return err == nil
	}
)

// agentsSSHPath is the ssh a checkout's git starts ("" when the PC has
// none): Git for Windows' own (usr\bin\ssh.exe beside its git), else
// Windows' OpenSSH. Both read the fleet key's file and the pinned host keys
// the command names; Windows' ssh.exe, started by git in an SSH session on
// the PC (session 0), never ends, as git hands it a synchronous pipe
// (measured: a fetch hung past 15 s with it, ended in 0.6 s with Git's). A
// variable for tests.
var agentsSSHPath = func() string {
	if p := gitBundledSSH(agentsGitPath()); p != "" {
		return p
	}
	return agentsWindowsSSHPath()
}

// agentsWindowsSSHPath is Windows' own OpenSSH client ("" when the PC has
// none), the one lmice's checkouts used before. A variable for tests.
var agentsWindowsSSHPath = func() string {
	if root := os.Getenv("SystemRoot"); root != "" {
		if p := filepath.Join(root, "System32", "OpenSSH", "ssh.exe"); pathExists(p) {
			return p
		}
	}
	p, _ := sshProgram()
	return p
}

// gitBundledSSH is the ssh.exe Git for Windows ships beside git ("" when
// there is none): git in ROOT\cmd, ROOT\bin or ROOT\mingw64\bin, its ssh in
// ROOT\usr\bin.
func gitBundledSSH(git string) string {
	if git == "" {
		return ""
	}
	dir := filepath.Dir(git)
	for _, root := range []string{filepath.Dir(dir), filepath.Dir(filepath.Dir(dir))} {
		if p := filepath.Join(root, "usr", "bin", "ssh.exe"); pathExists(p) {
			return p
		}
	}
	return ""
}

// agentsSSHCommand is the core.sshCommand a checkout cloned over SSH from
// host gets: Windows' OpenSSH with this PC's fleet key alone, no config
// file, the fleet's pinned host keys only (sourcehosts.go puts the
// source's there), never a question. why says what is missing instead.
func agentsSSHCommand(host string) (command, why string) {
	return agentsSSHCommandWith(agentsSSHPath(), host)
}

// agentsSSHCommandWith is agentsSSHCommand with this ssh.
func agentsSSHCommandWith(ssh, host string) (command, why string) {
	if host == "" {
		return "", ""
	}
	key := fleetKeyPath()
	known := fleetKnownHosts(key)
	raw, _ := os.ReadFile(known)
	switch {
	case ssh == "":
		return "", "Windows' OpenSSH client (ssh.exe) is not on this PC: Settings, Optional features, add OpenSSH Client"
	case !pathExists(key):
		return "", "this PC has no fleet key (" + key + ") to clone over SSH with: lmice fleet reach PC --controller -y on the controller makes it"
	case !pinnedHost(string(raw), host):
		return "", "no host key is pinned for " + host + " in " + known + ": lmice fleet reach PC --controller -y on the controller copies the one it trusts"
	}
	// git runs it with its own sh: forward slashes, each path in quotes.
	q := func(p string) string { return `"` + strings.ReplaceAll(p, `\`, "/") + `"` }
	return q(ssh) + " -F none -i " + q(key) + " -o IdentitiesOnly=yes -o UserKnownHostsFile=" + q(known) + " -o StrictHostKeyChecking=yes -o BatchMode=yes", ""
}

// agentsSSHChange: the checkout at path still has the core.sshCommand
// lmice gave it with Windows' OpenSSH (old, its ssh), and Git for Windows'
// own ssh is there: the command it gets instead. Any other setting is the
// person's and stays. Compared without its double quotes and case, as
// Windows reads paths: a copy written through Windows PowerShell 5.1 lost
// its quotes, and SystemRoot spells C:\WINDOWS where the copy has
// C:/Windows (both seen on a PC); it starts the same ssh.
func agentsSSHChange(path, host string) (command, old string) {
	win := agentsWindowsSSHPath()
	now := agentsSSHPath()
	if host == "" || win == "" || now == "" || strings.EqualFold(win, now) {
		return "", ""
	}
	was, why := agentsSSHCommandWith(win, host)
	if why != "" {
		return "", ""
	}
	got, err := agentsGitOutput("-C", path, "config", "--local", "--get", "core.sshCommand")
	unquoted := func(s string) string { return strings.ReplaceAll(s, `"`, "") }
	if err != nil || !strings.EqualFold(unquoted(got), unquoted(was)) {
		return "", ""
	}
	command, why = agentsSSHCommandWith(now, host)
	if why != "" {
		return "", ""
	}
	return command, win
}

// runAgentsSetup is `lmice agents setup` on a Windows PC.
func runAgentsSetup(opts cli.Options, out io.Writer) (err error) {
	without, err := agentsWithout(opts.Rest[1:])
	if err != nil || len(opts.Devices) > 0 || opts.Fleet {
		if err == nil {
			err = cli.UsageError("lmice agents setup [-n] [-y] [--without KIND,...]: on this PC itself (no -d, no --fleet)")
		}
		return err
	}
	env, err := readAgentsEnv()
	if err != nil {
		return err
	}
	// The kinds left out: the skills settings' own (without = [...]) and the
	// command line's together.
	for k := range without {
		env.without[k] = true
	}
	plan := agentsSetupPlan(env)
	todo := plan.todo()
	if plan.Git == "" {
		plan.Next = append(plan.Next, "Git for Windows is not on this PC: "+gitInstallLine+", then lmice agents setup again")
	}
	// With -o json stdout is one document: the plan, or (approved) what was
	// done; an ending after the plan is said by the exit code and on stderr
	// (answered), never as a second document.
	if opts.JSON && (!opts.Yes || len(todo) == 0 || plan.Git == "") {
		if err := cli.WriteJSON(out, plan); err != nil {
			return err
		}
	} else if !opts.JSON {
		io.WriteString(out, agentsSetupText(plan))
	}
	if plan.Git == "" {
		return cli.Answered{Err: fmt.Errorf("Git for Windows is not on this PC, so nothing was changed: install it with %s, then run lmice agents setup again", gitInstallLine)}
	}
	if len(todo) == 0 {
		return nil
	}
	if strings.HasPrefix(todo[0], "clone") {
		todo = append(todo, "then, planned again, what the checkouts bring (the instructions, the skills of their collections, the push check's setting)")
	}
	question := fmt.Sprintf("Make the coding agents here work as on the fleet's controller: %s?", strings.Join(todo, "; "))
	if err := cli.Approve(opts, question); err != nil {
		if opts.JSON && err != cli.ErrPlanned {
			return cli.Answered{Err: err}
		}
		return err
	}
	defer func() { changes.RecordApproved("agents.setup", question, err) }()
	failed := agentsSetupApply(&plan, env)
	if opts.JSON {
		if err := cli.WriteJSON(out, plan); err != nil {
			return err
		}
	} else {
		io.WriteString(out, "\nDone:\n"+agentsStepsText(plan.Steps)+agentsNextText(plan.Next))
	}
	if len(failed) > 0 {
		return cli.Answered{Err: fmt.Errorf("not all done: %s", strings.Join(failed, "; "))}
	}
	return nil
}

// readAgentsEnv reads this PC: its home, Claude Desktop's folder, lmice.exe,
// the fleet file and the skills settings.
func readAgentsEnv() (agentsEnv, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return agentsEnv{}, err
	}
	env := agentsEnv{home: home, appData: os.Getenv("APPDATA"), date: time.Now().Format("2006-01-02"), this: platform.DeviceName(""), codexHome: os.Getenv("CODEX_HOME")}
	if !filepath.IsAbs(env.codexHome) {
		env.codexHome = filepath.Join(home, ".codex")
	}
	if env.appData == "" {
		env.appData = filepath.Join(home, "AppData", "Roaming")
	}
	env.exe = installedLmiceExe()
	if env.exe == "" {
		if exe, err := os.Executable(); err == nil {
			env.exe = exe
		}
	}
	env.mcpArgs = mcpEntryArgs()
	env.fleetFile, err = nativeFleetFile()
	if err != nil {
		return env, fmt.Errorf("%v (on a PC of a fleet the controller writes it: lmice fleet reach PC --controller -y there)", err)
	}
	raw, err := readFleetFile(env.fleetFile)
	if err != nil {
		return env, err
	}
	env.fleetText = string(raw)
	// The skills settings: lmice.toml's [skills] when it holds them (settings.go).
	if raw, err := config.PartText(home, "skills", filepath.Join(home, ".config", "linuxmice", "skills.toml")); err == nil {
		env.skillsText = string(raw)
	}
	if env.without, err = skillsWithout(env.skillsText); err != nil {
		return env, err
	}
	return env, nil
}

// homePath is a setting's folder on this machine: ~/x in home, an absolute
// one as it is, "" for anything else.
func homePath(home, setting string) string {
	setting = strings.TrimSpace(setting)
	if rest, ok := strings.CutPrefix(setting, "~/"); ok {
		return filepath.Join(home, filepath.FromSlash(rest))
	}
	if filepath.IsAbs(setting) || len(setting) > 2 && setting[1] == ':' {
		return setting
	}
	return ""
}

// checkoutsRootIn is the checkouts' folder a fleet file's text names
// (checkout_root, the rules paths.go holds it to), in home.
func checkoutsRootIn(fleetText, home string) string {
	return homePath(home, configuredFolder(parseFleetTable(fleetText)["checkout_root"], defaultCheckouts))
}

// fleetSources is [fleet] sources, a table of names and git URLs
// ({ name = "URL", ... }); a name or URL that is not plain is left out.
func fleetSources(fleetText string) map[string]string {
	out := map[string]string{}
	fleet, _ := tomlTable(fleetText)["fleet"].(map[string]any)
	sources, _ := fleet["sources"].(map[string]any)
	for k, v := range sources {
		if url, ok := v.(string); ok && cli.PlainName(k) && plainURL(url) {
			out[k] = url
		}
	}
	return out
}

// plainURL: a git URL with nothing a shell or a command line reads.
func plainURL(url string) bool {
	return url != "" && !strings.HasPrefix(url, "-") && !strings.ContainsAny(url, " \t\n'\"`$\\;&|<>")
}

// skillsSettings reads the skills settings: the collections and the
// instructions file, home-relative.
func skillsSettings(text string) (collections []string, instructions string) {
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(stripComment(line)), "=")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch key {
		case "collections":
			collections, _ = stringArray(value)
		case "instructions":
			instructions, _, _ = readString(value)
		}
	}
	return collections, instructions
}

// skillsWithout is the skills settings' without = ["KIND", ...]: the kinds
// of step lmice agents setup leaves out on this machine, as --without does
// (a machine whose checkouts have a push check of their own keeps git's
// global pre-push hook out with without = ["hook"]), so lmice apply, which
// runs agents setup for the [skills] part, leaves them out too.
func skillsWithout(text string) (map[string]bool, error) {
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(stripComment(line)), "=")
		if !ok || strings.TrimSpace(key) != "without" {
			continue
		}
		value = strings.TrimSpace(value)
		kinds, ok := stringArray(value)
		if !ok {
			return nil, fmt.Errorf("the skills settings' without = %s is not a list of names: without = [\"hook\"], each one of checkout, hook, instructions, skill, mcp", value)
		}
		if len(kinds) == 0 {
			break
		}
		out, err := agentsWithout([]string{"--without", strings.Join(kinds, ",")})
		if err != nil {
			return nil, fmt.Errorf("the skills settings' without = %s: each is one of checkout, hook, instructions, skill, mcp", value)
		}
		return out, nil
	}
	return map[string]bool{}, nil
}

// hasLine: text holds line as one of its lines.
func hasLine(text, line string) bool {
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) == line {
			return true
		}
	}
	return false
}

// withLine is text with line added at its end, everything there kept.
func withLine(text, line string) string {
	text = strings.TrimRight(text, "\r\n")
	if text == "" {
		return line + "\n"
	}
	return text + "\n\n" + line + "\n"
}

// claudeImport is the import line of CLAUDE.md for a file: Claude Code's
// @path, ~ for the home folder (on Windows too), forward slashes, each
// space after a backslash (as Claude Code reads an import on Windows).
func claudeImport(setting string) string {
	p := strings.ReplaceAll(strings.TrimSpace(setting), `\`, "/")
	return "@" + strings.ReplaceAll(p, " ", `\ `)
}

// agentsHook is git's global pre-push hook on a Windows PC, as `lmice guard
// install` writes it on Linux (crates/lmice guard.rs): lmice guard push
// reads every push, and a hook that was there before is kept beside it and
// run after. Git for Windows runs it with its own bash.
const agentsHook = `#!/usr/bin/env bash
# lmice guard: every push is read for personal data first, and a repository in a
# guarded folder only goes to the remotes allowed for it (lmice guard --help).
# LMICE_GUARD=allow git push ... passes once, on purpose. Written by lmice agents setup.
input="$(cat)"
if command -v lmice >/dev/null 2>&1; then
  printf '%s\n' "$input" | lmice guard push "$1" "$2" || exit 1
else
  echo "lmice guard: lmice is not installed here, so this push was not read" >&2
fi
GIT_DIR="$(git rev-parse --git-dir 2>/dev/null || true)"
if [ -n "$GIT_DIR" ]; then
  for candidate in "$(dirname "$0")/pre-push.before-lmice-guard" "$GIT_DIR/hooks/pre-push" "$(git rev-parse --show-toplevel 2>/dev/null)/.husky/pre-push"; do
    if [ -x "$candidate" ]; then printf '%s\n' "$input" | "$candidate" "$@" || exit 1
    elif [ -f "$candidate" ]; then printf '%s\n' "$input" | bash "$candidate" "$@" || exit 1
    fi
  done
fi
exit 0
`

// hookMark is in every pre-push hook lmice writes (guard.rs HOOK_MARK).
const hookMark = "lmice guard"

// mcpEntries are lmice's MCP server for Claude Code (~/.claude.json, user
// scope) and for Claude Desktop (its config file), as each documents it;
// args nil is plain "mcp".
func mcpEntries(exe string, args []string) (code, desktop json.RawMessage) {
	if len(args) == 0 {
		args = []string{"mcp"}
	}
	code, _ = json.Marshal(map[string]any{"type": "stdio", "command": exe, "args": args, "env": map[string]string{}})
	desktop, _ = json.Marshal(map[string]any{"command": exe, "args": args})
	return code, desktop
}

// mcpEntryArgs are lmice's arguments in its MCP entry. lmice for Windows and
// macOS can hold several fleets, kept apart, and once there are two a command
// that names none is refused (fleetWord): a plain "lmice mcp" entry written
// with one fleet stops at start when a second one comes (2026-12-07, a
// laptop that reached a server's fleet: its agents lost lmice's tools). So
// on a machine of several fleets the entry names one: the one the setup
// command named, else this machine's first (its own when it has one). With
// one fleet it stays plain "mcp", so renaming that fleet cannot break it;
// Attention says when an entry stops starting. The whole lmice on Linux
// holds one fleet: plain "mcp".
func mcpEntryArgs() []string {
	if !platform.GoOnly() {
		return nil
	}
	fleets, err := machineFleets()
	if err != nil || len(fleets) < 2 {
		return nil
	}
	if chosenFleet != nil {
		return []string{chosenFleet.Name, "mcp"}
	}
	return []string{fleets[0].Name, "mcp"}
}

// agentsKinds are the steps --without may leave out; hook takes the push
// check's other steps with it.
var agentsKinds = map[string][]string{
	"checkout":     {"checkout"},
	"hook":         {"hook", "push-check", "setting"},
	"instructions": {"instructions"},
	"skill":        {"skill", "collection"},
	"mcp":          {"mcp"},
}

// agentsWithout reads the words after setup: --without KIND,... (repeatable).
// A PC whose repositories have pushing rules of their own, say, keeps
// git's global pre-push hook out with --without hook.
func agentsWithout(words []string) (map[string]bool, error) {
	out := map[string]bool{}
	usage := cli.UsageError("lmice agents setup [-n] [-y] [--without KIND,...]: KIND is checkout, hook, instructions, skill or mcp")
	for i := 0; i < len(words); i++ {
		value, ok := strings.CutPrefix(words[i], "--without=")
		if !ok {
			if words[i] != "--without" || i+1 == len(words) {
				return nil, usage
			}
			i++
			value = words[i]
		}
		for _, k := range strings.Split(value, ",") {
			kinds, known := agentsKinds[strings.TrimSpace(k)]
			if !known {
				return nil, usage
			}
			for _, kind := range kinds {
				out[kind] = true
			}
		}
	}
	return out, nil
}

// agentsSetupPlan reads what is there and what each step would do.
func agentsSetupPlan(env agentsEnv) AgentsSetup {
	root := checkoutsRootIn(env.fleetText, env.home)
	plan := AgentsSetup{Schema: agentsSetupSchema, Device: env.this, FleetFile: env.fleetFile, Checkouts: root, Git: agentsGitPath(), Steps: []AgentsStep{}}
	add := func(s AgentsStep) {
		if !env.without[s.Kind] {
			plan.Steps = append(plan.Steps, s)
		}
	}

	// The checkouts.
	names := splitNames(parseFleetTable(env.fleetText)["checkouts"])
	sources := fleetSources(env.fleetText)
	if len(names) == 0 && !env.without["checkout"] {
		plan.Next = append(plan.Next, "the fleet file names no checkouts for a PC: [fleet] checkouts = \"NAME, ...\", each NAME's git URL in [fleet] sources (on a PC of a fleet, on the controller, then lmice fleet reach PC --controller -y there); a PC on its own that cloned its checkouts already needs none")
	}
	for _, n := range names {
		s := AgentsStep{Kind: "checkout", Name: n, Path: filepath.Join(root, n), Detail: sources[n]}
		host := sourceSSHHost(s.Detail)
		_, notSSH := agentsSSHCommand(host)
		switch {
		case fileops.IsDir(filepath.Join(s.Path, ".git")):
			s.Status = "ok"
			if command, old := agentsSSHChange(s.Path, host); command != "" {
				s.Status, s.Why = "change", "its core.sshCommand is Windows' OpenSSH ("+old+"), which never ends when git starts it in an SSH session on this PC; it gets "+command+", Git for Windows' own ssh with the same key and pinned host keys"
			}
		case pathExists(s.Path):
			s.Status, s.Why = "kept", "a folder that is no git checkout is there; left as it is"
		case s.Detail == "":
			s.Status, s.Why = "missing", "[fleet] sources names no git URL for it"
		case host != "" && notSSH != "":
			s.Status, s.Why = "missing", notSSH
		case host != "":
			s.Status, s.Why = "add", "over SSH to "+host+": this checkout's own core.sshCommand is Git for Windows' ssh (else Windows' OpenSSH) with this PC's fleet key and the host key pinned for it"
		default:
			s.Status = "add"
		}
		add(s)
	}

	// git's pre-push hook.
	hooksDir := filepath.Join(env.home, ".config", "git", "hooks")
	setPath := true
	if plan.Git != "" {
		if p, err := agentsGitOutput("config", "--global", "--get", "core.hooksPath"); err == nil && p != "" {
			if dir := homePath(env.home, strings.ReplaceAll(p, `\`, "/")); dir != "" {
				hooksDir, setPath = dir, false
			}
		}
	}
	hook := AgentsStep{Kind: "hook", Name: "pre-push", Path: filepath.Join(hooksDir, "pre-push"), Detail: "lmice guard push reads every push"}
	switch raw, err := os.ReadFile(hook.Path); {
	case err == nil && string(raw) == agentsHook && !setPath:
		hook.Status = "ok"
	case err == nil && !strings.Contains(string(raw), hookMark):
		hook.Status, hook.Why = "change", "the hook there is kept beside it as pre-push.before-lmice-guard and run after it"
	case err == nil:
		hook.Status, hook.Why = "change", "an older lmice hook, kept as .bak-"+env.date
	default:
		hook.Status = "add"
	}
	if setPath && hook.Status == "ok" {
		hook.Status = "change"
	}
	if setPath {
		hook.Why = strings.TrimPrefix(hook.Why+"; git's core.hooksPath set to ~/.config/git/hooks", "; ")
	}
	add(hook)
	if a, ok := bridgeFor(componentsDir(), pushCheck, disabledIntegrations(env.home)); !ok {
		add(AgentsStep{Kind: "push-check", Name: pushCheck, Status: "missing", Why: "no integration in this build answers the push check, so lmice guard push refuses every push from this PC (nothing leaves unread)"})
	} else {
		if !pushCheckFound(a.Command) {
			add(AgentsStep{Kind: "push-check", Name: a.Command, Status: "missing", Why: a.Command + " is not on this PC, so lmice guard push refuses every push from it (nothing leaves unread); " + strings.ReplaceAll(a.InstallWindows, "{device}", env.this)})
		} else {
			add(AgentsStep{Kind: "push-check", Name: a.Command, Status: "ok"})
		}
		if a.WindowsSetting.File != "" {
			add(settingStep(a, env))
		}
	}

	// The instructions: Claude Code's as one import, Codex's (where Codex
	// is) as one line naming the file, as Codex's AGENTS.md has no imports.
	collections, instructions := skillsSettings(env.skillsText)
	claudeDir := filepath.Join(env.home, ".claude")
	codex := fileops.IsDir(env.codexHome)
	if instructions == "" {
		if !env.without["instructions"] {
			plan.Next = append(plan.Next, "no skills settings here name the agents' instructions: ~/.config/linuxmice/skills.toml, with collections = [\"~/FOLDER\", ...] (folders of skills) and instructions = \"~/FOLDER/AGENTS.md\" (on a PC of a fleet lmice fleet reach PC --controller -y copies it from the controller; a PC on its own writes it)")
		}
	} else {
		add(instructionsStep("CLAUDE.md", filepath.Join(claudeDir, "CLAUDE.md"), claudeImport(instructions), "", instructions, env))
		if codex {
			add(instructionsStep("AGENTS.md (Codex)", filepath.Join(env.codexHome, "AGENTS.md"), codexInstructions(instructions), instructions, instructions, env))
		}
	}

	// The skills, one junction each, in Claude Code's folder and (where
	// Codex is) in the one Codex and other agents read, ~/.agents/skills.
	folders := []string{filepath.Join(claudeDir, "skills")}
	if codex {
		folders = append(folders, filepath.Join(env.home, ".agents", "skills"))
	}
	seen := map[string]string{}
	for _, c := range collections {
		dir := homePath(env.home, c)
		entries, err := os.ReadDir(dir)
		if dir == "" || err != nil {
			add(AgentsStep{Kind: "collection", Name: c, Path: dir, Status: "missing", Why: "not on this PC: its checkout's name in [fleet] checkouts and its URL in sources bring it"})
			continue
		}
		for _, e := range entries {
			target := filepath.Join(dir, e.Name())
			if !e.IsDir() || !pathExists(filepath.Join(target, "SKILL.md")) {
				continue
			}
			first, dup := seen[e.Name()]
			if !dup {
				seen[e.Name()] = c
			}
			for _, folder := range folders {
				s := AgentsStep{Kind: "skill", Name: e.Name(), Path: filepath.Join(folder, e.Name()), Detail: target}
				if dup {
					s.Status, s.Why = "kept", "a skill of that name comes from "+first+" already"
					add(s)
					continue
				}
				switch now, err := readLinkTarget(s.Path); {
				case err == nil && samePath(now, target):
					s.Status = "ok"
				case errors.Is(err, fs.ErrNotExist):
					s.Status = "add"
				default:
					s.Status, s.Why = "kept", skillCopyWhy(s.Path, target)
				}
				add(s)
			}
		}
	}

	// lmice's MCP server.
	code, desktop := mcpEntries(env.exe, env.mcpArgs)
	add(mcpStep("Claude Code", filepath.Join(env.home, ".claude.json"), code, env.date, true))
	for _, file := range claudeDesktopFiles(env.home, env.appData) {
		add(mcpStep("Claude Desktop", file, desktop, env.date, false))
	}
	// An entry in place that did not start at its last check (lmice mcp
	// check, which Attention runs): said, without starting it here.
	if !env.without["mcp"] {
		for _, c := range mcpCheckLast(env.home) {
			for i := range plan.Steps {
				s := &plan.Steps[i]
				if c.Status == "fails" && c.Name == "lmice" && s.Kind == "mcp" && s.Status == "ok" && samePath(s.Path, c.File) {
					s.Why = fmt.Sprintf("it did not start at its last check (%s, lmice mcp check): %s", time.Unix(c.Checked, 0).Format("2006-01-02 15:04"), c.Error)
					plan.Next = append(plan.Next, c.Agent+"'s lmice MCP entry does not start: "+c.Fix)
				}
			}
		}
	}
	return plan
}

// instructionsStep is one agent's instructions file holding line (added at
// its end, what is there kept); mention, when set, is a path whose mere
// naming in the file already counts (a line the person wrote themselves).
func instructionsStep(name, path, line, mention, instructions string, env agentsEnv) AgentsStep {
	s := AgentsStep{Kind: "instructions", Name: name, Path: path, Detail: line}
	raw, err := os.ReadFile(path)
	switch {
	case err == nil && (hasLine(string(raw), line) || mention != "" && strings.Contains(string(raw), mention)):
		s.Status = "ok"
	case err == nil:
		// Added below what is there, never in its place: a person's own
		// instructions, written before lmice came, stay first.
		s.Status, s.Why = "change", "added at the end, what is there stays; a copy kept as .bak-"+env.date
	default:
		s.Status = "add"
	}
	if target := homePath(env.home, instructions); target != "" && !pathExists(target) && s.Status != "ok" {
		s.Why = strings.TrimPrefix(s.Why+"; "+target+" is not there yet (a checkout above brings it)", "; ")
	}
	return s
}

// codexInstructions is the line of Codex's AGENTS.md that names the
// instructions file: Codex reads that file as plain text, with no imports.
func codexInstructions(instructions string) string {
	return "Read and follow " + strings.ReplaceAll(strings.TrimSpace(instructions), `\`, "/") + " before any work: the rules every coding agent on this machine follows (written by lmice agents setup)."
}

// skillCopyWhy says what is in a skill link's place: a copy of the skill
// (the same as the collection's or not, which an older copy often is) or
// something else; either is left as it is.
func skillCopyWhy(path, target string) string {
	here, err := os.ReadFile(filepath.Join(path, "SKILL.md"))
	if err != nil {
		return "something else is there; left as it is"
	}
	theirs, err := os.ReadFile(filepath.Join(target, "SKILL.md"))
	switch {
	case err == nil && bytes.Equal(here, theirs):
		return "a copy, the same as " + target + "'s; left as it is (moved out of this folder, the next run links the collection's)"
	default:
		return "a copy of its own, different from " + target + "'s SKILL.md; left as it is (moved out of this folder, the next run links the collection's)"
	}
}

// mcpStep is lmice's entry in one MCP settings file. Claude Desktop's is
// made only where Claude Desktop is (its folder).
func mcpStep(name, path string, entry json.RawMessage, date string, create bool) AgentsStep {
	s := AgentsStep{Kind: "mcp", Name: name, Path: path, Detail: "lmice: " + string(entry)}
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist) && !create && !fileops.IsDir(filepath.Dir(path)):
		s.Status, s.Why = "missing", "Claude Desktop is not installed here (no "+filepath.Dir(path)+")"
		return s
	case errors.Is(err, fs.ErrNotExist):
		s.Status = "add"
		return s
	case err != nil:
		s.Status, s.Why = "kept", err.Error()
		return s
	}
	_, same, err := withMCPServer(raw, entry)
	switch {
	case err != nil:
		s.Status, s.Why = "kept", "not readable as JSON ("+err.Error()+"); left as it is"
	case same:
		s.Status = "ok"
	default:
		s.Status, s.Why = "change", "the file before kept as .bak-"+date
	}
	return s
}

// withMCPServer is a settings file's JSON with mcpServers.lmice = entry, every
// other key kept; same when it holds that entry already.
func withMCPServer(raw []byte, entry json.RawMessage) ([]byte, bool, error) {
	top := map[string]json.RawMessage{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &top); err != nil {
			return nil, false, err
		}
	}
	servers := map[string]json.RawMessage{}
	if s, ok := top["mcpServers"]; ok && string(s) != "null" {
		if err := json.Unmarshal(s, &servers); err != nil {
			return nil, false, fmt.Errorf("mcpServers: %v", err)
		}
	}
	if now, ok := servers["lmice"]; ok && sameJSON(now, entry) {
		return raw, true, nil
	}
	servers["lmice"] = entry
	var err error
	if top["mcpServers"], err = marshalJSON(servers); err != nil {
		return nil, false, err
	}
	out, err := marshalJSON(top)
	return out, false, err
}

func marshalJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err := enc.Encode(v)
	return b.Bytes(), err
}

func sameJSON(a, b []byte) bool {
	var x, y any
	return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && reflect.DeepEqual(x, y)
}

// readLinkTarget is a link's or a junction's target (a variable for tests).
var readLinkTarget = os.Readlink

// samePath compares two paths as Windows does (no case, either slash, no
// \??\ in front of a junction's target).
func samePath(a, b string) bool {
	clean := func(p string) string {
		p = strings.TrimPrefix(p, `\??\`)
		return strings.TrimRight(strings.ReplaceAll(p, `\`, "/"), "/")
	}
	return strings.EqualFold(clean(a), clean(b))
}

func pathExists(path string) bool { _, err := os.Stat(path); return err == nil }

// has: a step of that kind and name has that status.
func (p AgentsSetup) has(kind, name, status string) bool {
	for _, s := range p.Steps {
		if s.Kind == kind && s.Name == name && s.Status == status {
			return true
		}
	}
	return false
}

// todo is what the setup would change, one phrase per kind.
func (p AgentsSetup) todo() []string {
	count := map[string]int{}
	var order []string
	for _, s := range p.Steps {
		if s.Status != "add" && s.Status != "change" {
			continue
		}
		kind := s.Kind
		if kind == "checkout" && s.Status == "change" {
			kind = "checkout-ssh" // an existing checkout's ssh setting, no clone
		}
		if count[kind] == 0 {
			order = append(order, kind)
		}
		count[kind]++
	}
	words := map[string]string{"checkout": "clone %d checkout(s)", "checkout-ssh": "give %d checkout(s) Git for Windows' own ssh", "hook": "git's pre-push hook", "setting": "the push check's setting that it reads the fleet's repository rules", "instructions": "%d instructions file(s) naming the agents' instructions (Claude Code's CLAUDE.md, Codex's AGENTS.md)", "skill": "%d skill link(s) (~/.claude/skills, and ~/.agents/skills where Codex is)", "mcp": "lmice's MCP server in %d settings file(s)"}
	out := []string{}
	for _, k := range order {
		w := words[k]
		if strings.Contains(w, "%d") {
			w = fmt.Sprintf(w, count[k])
		}
		out = append(out, w)
	}
	return out
}

// agentsSetupApply makes each step that is add or change: the checkouts
// first, then, planned again from what they brought (the instructions, the
// skills of a collection a checkout holds, the push check's setting from
// the fleet folder's checkout), the rest, so one run is enough and its
// answer is what was done. A checkout that failed leaves what depends on it
// missing, and the rest is still made. It returns what failed.
func agentsSetupApply(p *AgentsSetup, env agentsEnv) (failed []string) {
	apply := func(s *AgentsStep) {
		if s.Status != "add" && s.Status != "change" {
			return
		}
		var err error
		switch s.Kind {
		case "checkout":
			if s.Status == "change" {
				// An existing checkout: its own ssh setting, never git's global.
				command, why := agentsSSHCommand(sourceSSHHost(s.Detail))
				if why != "" {
					err = errors.New(why)
					break
				}
				err = agentsGitRun("-C", s.Path, "config", "--local", "core.sshCommand", command)
				break
			}
			err = os.MkdirAll(filepath.Dir(s.Path), 0o755)
			if err == nil {
				// git's own sign-in (Git Credential Manager in the browser)
				// asks the person; lmice never sees it.
				args := []string{"clone"}
				if host := sourceSSHHost(s.Detail); host != "" {
					command, why := agentsSSHCommand(host)
					if why != "" {
						err = errors.New(why)
						break
					}
					// In the new checkout's own config, never git's global.
					args = append(args, "-c", "core.sshCommand="+command)
				}
				err = agentsGitRun(append(args, "--", s.Detail, s.Path)...)
			}
		case "hook":
			err = writeHook(s.Path, env)
		case "setting":
			err = writeSetting(s, env)
		case "instructions":
			before, _ := os.ReadFile(s.Path)
			err = writeAside(s.Path, []byte(withLine(string(before), s.Detail)), env.date)
		case "skill":
			if pathExists(s.Detail) {
				err = os.MkdirAll(filepath.Dir(s.Path), 0o755)
				if err == nil {
					err = makeJunction(s.Path, s.Detail)
				}
			} else {
				err = fmt.Errorf("%s is not there", s.Detail)
			}
		case "mcp":
			err = writeMCP(s, env)
		}
		switch {
		case err != nil:
			s.Status, s.Why = "failed", err.Error()
			failed = append(failed, s.Kind+" "+s.Name+": "+err.Error())
		case s.Status == "add":
			s.Status = "added"
		default:
			s.Status = "changed"
		}
	}
	var checkouts, rest []AgentsStep
	cloned := false
	for _, s := range p.Steps {
		if s.Kind != "checkout" {
			rest = append(rest, s)
			continue
		}
		cloned = cloned || s.Status == "add"
		apply(&s)
		checkouts = append(checkouts, s)
	}
	if cloned {
		// The fleet folder's checkout may hold the fleet file now.
		if file, err := nativeFleetFile(); err == nil && file != env.fleetFile {
			if raw, err := readFleetFile(file); err == nil {
				env.fleetFile, env.fleetText = file, string(raw)
			}
		}
		again := agentsSetupPlan(env)
		rest = nil
		for _, s := range again.Steps {
			if s.Kind != "checkout" {
				rest = append(rest, s)
			}
		}
		// A collection the first plan missed and a checkout brought: said.
		for _, s := range p.Steps {
			if s.Kind == "collection" && s.Status == "missing" && !again.has("collection", s.Name, "missing") {
				s.Status, s.Why = "added", "a checkout above brought it"
				rest = append(rest, s)
			}
		}
		p.FleetFile, p.Next = again.FleetFile, again.Next
	}
	changedDesktop := false
	for i := range rest {
		apply(&rest[i])
		changedDesktop = changedDesktop || rest[i].Kind == "mcp" && rest[i].Name == "Claude Desktop" && (rest[i].Status == "added" || rest[i].Status == "changed")
	}
	p.Steps = append(checkouts, rest...)
	p.Next = append(p.Next, "a Claude Code session reads CLAUDE.md, its skills and its MCP servers when it starts: start a new one")
	if changedDesktop {
		p.Next = append(p.Next, "Claude Desktop reads its MCP servers when it starts: quit it (from its icon by the clock) and start it again")
	}
	return failed
}

// writeAside writes a file, the one there before kept as .bak-DATE.
func writeAside(path string, data []byte, date string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if raw, err := os.ReadFile(path); err == nil {
		if bytes.Equal(raw, data) {
			return nil
		}
		if _, err := copyAside(path, raw, date); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o600)
}

// writeHook writes git's pre-push hook: a hook that is not lmice's moves
// beside it as pre-push.before-lmice-guard (which the hook runs after its
// own check), an older lmice hook is kept as .bak-DATE; git's
// core.hooksPath is set when it named no folder.
func writeHook(path string, env agentsEnv) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if raw, err := os.ReadFile(path); err == nil && !strings.Contains(string(raw), hookMark) {
		before := filepath.Join(filepath.Dir(path), "pre-push.before-lmice-guard")
		if pathExists(before) {
			if _, err := copyAside(before, raw, env.date); err != nil {
				return err
			}
		} else if err := os.WriteFile(before, raw, 0o755); err != nil {
			return err
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	if err := writeAside(path, []byte(agentsHook), env.date); err != nil {
		return err
	}
	_ = os.Chmod(path, 0o755)
	if p, err := agentsGitOutput("config", "--global", "--get", "core.hooksPath"); err == nil && p != "" {
		return nil
	}
	return agentsGitRun("config", "--global", "core.hooksPath", "~/.config/git/hooks")
}

// writeMCP puts lmice's entry into one MCP settings file.
func writeMCP(s *AgentsStep, env agentsEnv) error {
	code, desktop := mcpEntries(env.exe, env.mcpArgs)
	entry := code
	if s.Name == "Claude Desktop" {
		entry = desktop
	}
	raw, err := os.ReadFile(s.Path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	data, same, err := withMCPServer(raw, entry)
	if err != nil || same {
		return err
	}
	return writeAside(s.Path, data, env.date)
}

// agentsSetupText is the plan for a person.
func agentsSetupText(p AgentsSetup) string {
	var b strings.Builder
	fmt.Fprintf(&b, "lmice agents setup on %s: the coding agents here (Claude Code, and Codex where it is) as on the fleet's controller.\n", p.Device)
	// The checkouts' folder only when there is a checkout to clone or keep.
	checkouts := ""
	for _, s := range p.Steps {
		if s.Kind == "checkout" {
			checkouts = "; checkouts in " + p.Checkouts
			break
		}
	}
	fmt.Fprintf(&b, "Fleet file: %s%s\n", p.FleetFile, checkouts)
	if p.Git == "" {
		fmt.Fprintf(&b, "Git for Windows: not on this PC (%s installs it)\n", gitInstallLine)
	}
	b.WriteString(agentsStepsText(p.Steps))
	b.WriteString(agentsNextText(p.Next))
	return b.String()
}

func agentsStepsText(steps []AgentsStep) string {
	var b strings.Builder
	sorted := append([]AgentsStep{}, steps...)
	order := map[string]int{"checkout": 0, "hook": 1, "push-check": 2, "setting": 3, "instructions": 4, "collection": 5, "skill": 6, "mcp": 7}
	sort.SliceStable(sorted, func(i, j int) bool { return order[sorted[i].Kind] < order[sorted[j].Kind] })
	for _, s := range sorted {
		fmt.Fprintf(&b, "  %-8s %-12s %-20s %s", s.Status, s.Kind, s.Name, s.Path)
		if s.Detail != "" && s.Kind != "mcp" {
			fmt.Fprintf(&b, " (%s)", s.Detail)
		}
		if s.Why != "" {
			fmt.Fprintf(&b, ": %s", s.Why)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func agentsNextText(next []string) string {
	var b strings.Builder
	for _, n := range next {
		fmt.Fprintf(&b, "Next: %s\n", n)
	}
	return b.String()
}

// agentsSetupAsked: the line is `lmice agents setup ...`.
func agentsSetupAsked(name string, rest []string) bool {
	return name == "agents" && len(rest) > 0 && rest[0] == "setup"
}

// agentsSetupHelp is `lmice agents setup --help`.
const agentsSetupHelp = `lmice agents setup: on a Windows PC (lmice.exe), the coding agents here (Claude Code in a terminal or Claude Desktop's Code tab, and Codex where its folder is) as on the fleet's controller: the checkouts the fleet file names in [fleet] checkouts cloned into checkout_root from their URLs in [fleet] sources (Git for Windows; its sign-in is Git Credential Manager's, in the browser), git's global pre-push hook (lmice guard push reads every push), the agents' instructions as one import line added at the end of ~/.claude/CLAUDE.md and, where Codex is, one line naming them at the end of its AGENTS.md (CODEX_HOME, else ~/.codex; Codex has no imports) (what is in each stays), each skill of the skills settings' collections as a junction in ~/.claude/skills and, where Codex is, in ~/.agents/skills (a copy of a skill already there is named, the same as the collection's or not, and left), and lmice's MCP server (lmice.exe mcp) for Claude Code (~/.claude.json, user scope) and Claude Desktop (claude_desktop_config.json in %LOCALAPPDATA%\Claude-Data\claude_PUBLISHER, the Store app's, and in %APPDATA%\Claude). Nothing is replaced: a person's own instructions, skills and MCP servers stay, a changed file is also kept as .bak-DATE, something else in a link's place is left and named. Without git it says the line that installs it (winget install --id Git.Git -e) and changes nothing. --without KIND,... leaves steps out: checkout, hook (git's global pre-push hook and the push check's setting, for a PC whose repositories keep pushing rules of their own), instructions, skill, mcp; the skills settings' without = ["hook"] leaves them out every time, lmice apply's run of it too. A PC on its own (no controller) writes the skills settings itself: lmice.toml's [skills] (or ~/.config/linuxmice/skills.toml) with collections = ["~/FOLDER"] and instructions = "~/FOLDER/AGENTS.md". Safe to run again.

Examples:
  lmice agents setup -n
  lmice agents setup -y
  lmice agents setup --without hook -y
  lmice agents setup -o json

Options: -n (show the plan, change nothing), -y (approve), --without KIND,..., -o json
Exit codes: 0 done, 1 failed, 2 usage error, 3 needs approval, 4 found something
`

// settingKey is a setting's name as TOML writes it bare.
var settingKey = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// windowsVar is %NAME% in a component's Windows path.
var windowsVar = regexp.MustCompile(`%([A-Za-z0-9_]+)%`)

// settingStep is the push check's own setting on this PC (its component's
// [bridge.windows_setting]): KEY at the top of its settings file, naming the
// fleet folder's file, as its restart recipe writes it on Linux and macOS.
// A KEY set already, to whatever, is kept.
func settingStep(a bridgeAnswer, env agentsEnv) AgentsStep {
	ws := a.WindowsSetting
	s := AgentsStep{Kind: "setting", Name: ws.Key}
	unset := ""
	file := windowsVar.ReplaceAllStringFunc(ws.File, func(v string) string {
		name := strings.Trim(v, "%")
		value := os.Getenv(name)
		if strings.EqualFold(name, "APPDATA") {
			value = env.appData
		}
		if value == "" {
			unset = v
		}
		return value
	})
	s.Path = filepath.Clean(filepath.FromSlash(file))
	fleet := filepath.Join(filepath.Dir(env.fleetFile), filepath.FromSlash(ws.FleetFile))
	s.Detail = ws.Key + " = '" + fleet + "'"
	switch {
	case !settingKey.MatchString(ws.Key) || ws.FleetFile == "" || strings.Contains(ws.FleetFile, "..") || filepath.IsAbs(ws.FleetFile):
		s.Status, s.Why = "missing", a.File+"'s [bridge.windows_setting] is not one this lmice writes (a plain key, a file of the fleet folder)"
	case unset != "" || !filepath.IsAbs(s.Path):
		s.Status, s.Why = "missing", unset+" is not set here, so "+a.Command+"'s settings file is not known"
	case strings.ContainsAny(fleet, "'\r\n"):
		s.Status, s.Why = "missing", "the fleet folder's path has a quote in it; set "+ws.Key+" in "+s.Path+" by hand"
	case settingIn(s.Path, ws.Key) != "":
		s.Status, s.Detail = "ok", settingIn(s.Path, ws.Key)
	case !pathExists(fleet):
		s.Status, s.Why = "missing", fleet+" is not here: the fleet folder's own checkout brings it (its name in [fleet] checkouts and its URL in sources); without it "+a.Command+" reads none of the fleet's repository rules"
	case pathExists(s.Path):
		s.Status, s.Why = "change", "added at the top; the file there is kept as .bak-"+env.date
	default:
		s.Status = "add"
	}
	return s
}

// settingIn is the line that sets key in a TOML file, "" when none does.
func settingIn(path, key string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		k, _, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && strings.TrimSpace(k) == key {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

// writeSetting puts the setting's line at the top of its file, the file
// before kept as .bak-DATE.
func writeSetting(s *AgentsStep, env agentsEnv) error {
	raw, err := os.ReadFile(s.Path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return writeAside(s.Path, append([]byte(s.Detail+"\n"), raw...), env.date)
}
