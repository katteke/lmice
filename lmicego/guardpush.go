package main

// lmice guard push on a Mac (ADR 0122's addendum): the
// pre-push hook `lmice guard install` writes runs `lmice guard push REMOTE
// URL` with git's lines on stdin, and on a Mac lmice is its Go part alone.
// The push is checked here, where the repository is, by the integration
// that answers the push check (git.rules.check, ADR 0113), exactly as the
// hook runs it where lmice is missing: its own words, REMOTE and URL, git's
// lines on stdin, its exit code the answer. LMICE_GUARD=allow passes a
// refusal once, on purpose. A refusal, passed or not, goes into lmice's
// change log as lmice's own does (guard.refused, guard.passed). With no
// integration to ask, the push is refused: nothing leaves unread.
//
// The integration is found as lmice's bridge finds it (ADR 0114): in the
// integrations' data shipped with this build (share/linuxmice/components in
// its release folder), unless ~/.config/linuxmice/integrations.toml turns it
// off; LinuxMice's code names no product.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

// pushCheck is the capability the pre-push check asks for.
const pushCheck = "git.rules.check"

// componentsDir is where this build's integrations' data is:
// LMICE_COMPONENTS when set (a checkout's components/ for a build from
// source), else share/ beside the binary's bin/ folder (a release on Linux
// and macOS), share/ beside lmice.exe (Windows, install.ps1), or the system
// package's (a variable, so a test points it at its own).
var componentsDir = func() string {
	if dir := os.Getenv("LMICE_COMPONENTS"); dir != "" {
		return dir
	}
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	share := filepath.Join("share", "linuxmice", "components")
	for _, dir := range []string{
		filepath.Join(filepath.Dir(filepath.Dir(exe)), share),
		filepath.Join(filepath.Dir(exe), share),
		"/usr/share/linuxmice/components",
	} {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return dir
		}
	}
	return ""
}

// bridgeAnswer is the integration that answers a capability: its id, its
// name, its command, the words that ask it and how a device gets it.
type bridgeAnswer struct {
	SpokenNames             []string
	ID, Name, Command       string
	Words                   []string
	JSON                    []string
	Text, Result            string
	Off, Update, Setup      string
	Windows                 bool
	UsageExit               int
	Install, InstallWindows string
	// File is its component file's name without .toml: the id the fleet
	// file's runs and lmice integrations name it by.
	File string
	// State and Code: where it keeps its state and its code on a device
	// ([bridge] state and code).
	State, Code string
	// Caps: the words of each capability it answers ([bridge.capabilities]).
	Caps map[string][]string
	// Copies: [bridge.copies], each value as a list (a string is one item).
	Copies map[string][]string
	// WindowsSetting: [bridge.windows_setting], the setting a Windows PC's
	// lmice agents setup writes so it reads a file of the fleet folder.
	WindowsSetting windowsSetting
}

// windowsSetting is a component's [bridge.windows_setting]: Key written at
// the top of File (%VAR% read from the environment) as the full path of
// FleetFile in the fleet folder.
type windowsSetting struct {
	File, Key, FleetFile string
}

// bridgeFor finds the integration answering capability in the components'
// data (dir), leaving out the ids disabled lists; the first by file name,
// as lmice's bridge reads them in order.
func bridgeFor(dir, capability string, disabled []string) (bridgeAnswer, bool) {
	all := bridgesFor(dir, capability, disabled)
	if len(all) == 0 {
		return bridgeAnswer{}, false
	}
	return all[0], true
}

// bridgesFor is every integration answering capability, by file name; one
// that disabled names (by its id or its file's name) is left out.
func bridgesFor(dir, capability string, disabled []string) []bridgeAnswer {
	entries, _ := os.ReadDir(dir)
	names := []string{}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".toml") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var out []bridgeAnswer
	for _, n := range names {
		raw, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			continue
		}
		a, ok := bridgeIn(string(raw), capability)
		a.File = strings.TrimSuffix(n, ".toml")
		if ok && !slices.Contains(disabled, a.ID) && !slices.Contains(disabled, a.File) {
			out = append(out, a)
		}
	}
	return out
}

// componentNamed is the integration in dir/FILE.toml (the name a fleet
// file's runs gives it); false when there is none or its command is not a
// plain name.
func componentNamed(dir, file string) (bridgeAnswer, bool) {
	if !cli.PlainName(file) {
		return bridgeAnswer{}, false
	}
	raw, err := os.ReadFile(filepath.Join(dir, file+".toml"))
	if err != nil {
		return bridgeAnswer{}, false
	}
	a := componentIn(string(raw))
	a.File = file
	return a, cli.PlainName(a.Command)
}

// bridgeIn reads one component file (componentIn) with the words of one
// capability; false when it does not answer it.
func bridgeIn(text, capability string) (bridgeAnswer, bool) {
	a := componentIn(text)
	words, found := a.Caps[capability]
	a.Words = words
	return a, found && cli.PlainName(a.Command)
}

// componentIn reads one component file: its id and display_name, [bridge]
// command, install, install_windows, state and code, [bridge.windows_setting],
// [bridge.capabilities]
// "capability" = ["word", ...] (one line each, as the files write them)
// and [bridge.copies]' one-line strings and lists.
func componentIn(text string) bridgeAnswer {
	a := bridgeAnswer{Caps: map[string][]string{}, Copies: map[string][]string{}, UsageExit: 2}
	table := ""
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(stripComment(raw))
		if strings.HasPrefix(line, "[") {
			table = line
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		str := func(to *string) { *to, _, _ = readString(value) }
		switch {
		case table == "" && key == "id":
			str(&a.ID)
		case table == "" && key == "display_name":
			str(&a.Name)
		case table == "[bridge]" && key == "spoken_names":
			a.SpokenNames, _ = stringArray(value)
		case table == "[bridge]" && key == "command":
			str(&a.Command)
		case table == "[bridge]" && key == "json":
			a.JSON, _ = stringArray(value)
		case table == "[bridge]" && key == "text":
			str(&a.Text)
		case table == "[bridge]" && key == "result":
			str(&a.Result)
		case table == "[bridge]" && key == "off":
			str(&a.Off)
		case table == "[bridge]" && key == "update":
			str(&a.Update)
		case table == "[bridge]" && key == "setup":
			str(&a.Setup)
		case table == "[bridge]" && key == "windows":
			a.Windows = value == "true"
		case table == "[bridge]" && key == "usage_exit":
			var n int
			if _, err := fmt.Sscanf(value, "%d", &n); err == nil {
				a.UsageExit = n
			}
		case table == "[bridge]" && key == "install":
			str(&a.Install)
		case table == "[bridge]" && key == "install_windows":
			str(&a.InstallWindows)
		case table == "[bridge]" && key == "state":
			str(&a.State)
		case table == "[bridge]" && key == "code":
			str(&a.Code)
		case table == "[bridge.capabilities]" && strings.HasPrefix(key, `"`):
			if k, _, err := readString(key); err == nil {
				if words, ok := stringArray(value); ok {
					a.Caps[k] = words
				}
			}
		case table == "[bridge.windows_setting]" && key == "file":
			str(&a.WindowsSetting.File)
		case table == "[bridge.windows_setting]" && key == "key":
			str(&a.WindowsSetting.Key)
		case table == "[bridge.windows_setting]" && key == "fleet_file":
			str(&a.WindowsSetting.FleetFile)
		case table == "[bridge.copies]":
			if list, ok := stringArray(value); ok {
				a.Copies[key] = list
			} else if v, rest, err := readString(value); err == nil && strings.TrimSpace(rest) == "" {
				a.Copies[key] = []string{v}
			}
		}
	}
	return a
}

// stringArray reads ["a", "b"] on one line; false for anything else.
func stringArray(text string) ([]string, bool) {
	if !strings.HasPrefix(text, "[") || !strings.HasSuffix(text, "]") {
		return nil, false
	}
	rest := strings.TrimSpace(text[1 : len(text)-1])
	out := []string{}
	for rest != "" {
		v, after, err := readString(rest)
		if err != nil {
			return nil, false
		}
		out = append(out, v)
		rest = strings.TrimSpace(after)
		if rest == "" {
			break
		}
		if !strings.HasPrefix(rest, ",") {
			return nil, false
		}
		rest = strings.TrimSpace(rest[1:])
	}
	return out, true
}

// disabledIntegrations: ~/.config/linuxmice/integrations.toml's disabled.
func disabledIntegrations(home string) []string {
	raw, err := settingsFile("integrations", filepath.Join(home, ".config", "linuxmice", "integrations.toml"))
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(raw), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(stripComment(line)), "=")
		if ok && strings.TrimSpace(key) == "disabled" {
			ids, _ := stringArray(strings.TrimSpace(value))
			return ids
		}
	}
	return nil
}

// besideLmice is the folder of the lmice running now (a variable for tests).
var besideLmice = func() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return filepath.Dir(exe)
}

// integrationProgram is where an integration's program is on this machine:
// on PATH, else beside the lmice running now (a Windows PC's install site
// puts a product's programs beside lmice.exe, install.ps1), else in
// ~/.local/bin (a roll's install on Linux and macOS). On Windows each name
// is tried with .exe too.
func integrationProgram(command string) (string, error) {
	if path, err := exec.LookPath(command); err == nil {
		return path, nil
	}
	dirs := []string{}
	if dir := besideLmice(); dir != "" {
		dirs = append(dirs, dir)
	}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(home, ".local", "bin"))
	}
	for _, dir := range dirs {
		for _, name := range []string{command + ".exe", command} {
			if name == command+".exe" && runtime.GOOS != "windows" {
				continue
			}
			path := filepath.Join(dir, name)
			if info, err := os.Stat(path); err == nil && !info.IsDir() {
				return path, nil
			}
		}
	}
	return "", fmt.Errorf("%s is not installed here", command)
}

// pushCheckRun runs the integration's check with git's lines on stdin and
// returns its exit code (a variable: a test never runs a real one).
var pushCheckRun = func(command string, args []string, stdin io.Reader) (int, error) {
	path, err := integrationProgram(command)
	if err != nil {
		return 0, err
	}
	cmd := exec.Command(path, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, os.Stderr, os.Stderr
	err = cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), nil
	}
	return 0, err
}

// pushURL is a remote's address as the change log keeps it, as lmice's
// guard writes it (normalize_url): no scheme and no user or token before
// an @, git@host:path as host/path.
func pushURL(url string) string {
	rest := strings.TrimSpace(url)
	for _, scheme := range []string{"ssh://", "https://", "http://", "git://", "file://"} {
		if after, ok := strings.CutPrefix(rest, scheme); ok {
			rest = after
			break
		}
	}
	scpLike := !strings.Contains(url, "://") && strings.Contains(rest, ":")
	if _, after, ok := strings.Cut(rest, "@"); ok {
		rest = after
	}
	if scpLike {
		return strings.Replace(rest, ":", "/", 1)
	}
	return rest
}

// guardStdin is the hook's input (a variable for tests).
var guardStdin io.Reader = os.Stdin

// guardPush: `lmice guard push REMOTE URL`, the pre-push hook's entry.
func guardPush(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) != 3 {
		return cli.UsageError("lmice guard push REMOTE URL, with git's lines on stdin: the pre-push hook's entry")
	}
	remote, url := opts.Rest[1], opts.Rest[2]
	home, _ := os.UserHomeDir()
	repo := "this repository"
	if top, err := exec.Command("git", "rev-parse", "--show-toplevel").Output(); err == nil {
		repo = strings.TrimSpace(string(top))
	}
	record := func(action, what string) {
		changes.Record(action, "git push "+remote+" "+pushURL(url), repo+": "+what, platform.DeviceName(""), nil)
	}
	allow := os.Getenv("LMICE_GUARD") == "allow"
	// git's lines are read once: the workflow check and the integration's
	// check both read them.
	input, err := io.ReadAll(guardStdin)
	if err != nil {
		return err
	}
	// GitHub Actions locked to a commit (actionslock.go), lmice's own rule
	// beside the integration's.
	if repo != "this repository" {
		p, err := guardActionsPush(repo, input)
		switch {
		case err != nil:
			fmt.Fprintln(os.Stderr, "lmice guard: the workflow check could not read this push: "+err.Error())
		case p.Refused && allow:
			record("guard.passed", "workflow actions not locked to a commit, passed on purpose (LMICE_GUARD=allow)")
			fmt.Fprintln(os.Stderr, "lmice guard: workflow actions not locked to a commit, passed on purpose (LMICE_GUARD=allow)")
		case p.Refused:
			record("guard.refused", fmt.Sprintf("%d workflow action(s) not locked to a commit", len(p.Unlocked)))
			for _, l := range p.Lines {
				fmt.Fprintln(os.Stderr, "  "+l)
			}
			fmt.Fprintln(os.Stderr, "  Fix: "+p.Fix)
			return cli.Answered{Err: errors.New("lmice guard: refused, a workflow's actions are not locked to a commit (above); LMICE_GUARD=allow git push ... passes it once, on purpose")}
		}
	}
	a, ok := bridgeFor(componentsDir(), pushCheck, disabledIntegrations(home))
	if !ok {
		what := "no integration here answers the push check (" + pushCheck + "), so this push was not read"
		if allow {
			record("guard.passed", what+"; passed on purpose (LMICE_GUARD=allow)")
			fmt.Fprintln(os.Stderr, "lmice guard: "+what+"; passed on purpose (LMICE_GUARD=allow)")
			return nil
		}
		record("guard.refused", what)
		return fmt.Errorf("lmice guard: %s and is refused; lmice integrations, on a fleet device, says how to install it here", what)
	}
	code, err := pushCheckRun(a.Command, append(append([]string{}, a.Words...), remote, url), bytes.NewReader(input))
	switch {
	case err != nil:
		record("guard.refused", a.ID+"'s check could not run: "+err.Error())
		return fmt.Errorf("lmice guard: %s's check could not run, so this push is refused: %v", a.ID, err)
	case code == 0:
		return nil
	case allow:
		record("guard.passed", "refused by "+a.ID+"'s check, passed on purpose (LMICE_GUARD=allow)")
		fmt.Fprintf(os.Stderr, "lmice guard: refused by %s, passed on purpose (LMICE_GUARD=allow)\n", a.ID)
		return nil
	}
	record("guard.refused", "refused by "+a.ID+"'s check")
	return cli.Answered{Err: fmt.Errorf("lmice guard: refused by %s's check (it said why above); LMICE_GUARD=allow git push ... passes it once, on purpose", a.ID)}
}
