package main

import (
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// lmice open on a reaching PC: a terminal on the device, its own lane, the
// pinned host key, a terminal asked for; the fleet's controller (the
// reach list's first) when no device is named.
// openTestTerminal points this build's components at a terminal
// integration of the test's: lmice names none of its own (ADR 0114).
func openTestTerminal(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	component := "id = \"example.slots\"\n\n[bridge]\ncommand = \"exampleslots\"\n\n[bridge.capabilities]\n\"terminal.slot\" = [\"r\"]\n"
	if err := os.WriteFile(filepath.Join(dir, "exampleslots.toml"), []byte(component), 0o644); err != nil {
		t.Fatal(err)
	}
	old := componentsDir
	t.Cleanup(func() { componentsDir = old })
	componentsDir = func() string { return dir }
}

func TestOpenGivesATerminalWithoutRustDesk(t *testing.T) {
	reachHome(t, twoDevices)
	openTestTerminal(t)
	reachTTY = func() bool { return true }
	var got []string
	reachExec = func(args []string) (int, error) { got = args; return 0, nil }
	if err := run([]string{"open"}, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	remote := got[len(got)-1]
	if got[len(got)-2] != "ops@100.64.0.1" || !slices.Contains(got, "-t") || !slices.Contains(got, "HostKeyAlias=homeserver") ||
		!slices.Contains(got, "StrictHostKeyChecking=yes") || !strings.Contains(remote, "if command -v exampleslots >/dev/null; then exec exampleslots 'r' a;") || !strings.Contains(remote, "tmux new -A -s a;") {
		t.Fatalf("ssh %v", got)
	}
	for _, args := range [][]string{{"open", "macbox", "c"}, {"open", "-d", "macbox", "c"}, {"open", "c", "macbox"}} {
		got = nil
		if err := run(args, &strings.Builder{}); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if got[len(got)-2] != "mac@100.64.0.2" || !strings.Contains(got[len(got)-1], "exampleslots 'r' c;") {
			t.Fatalf("%v: ssh %v", args, got)
		}
	}
	// Without a terminal integration: a tmux session of that name alone.
	componentsDir = func() string { return t.TempDir() }
	got = nil
	if err := run([]string{"open", "macbox", "d"}, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	if remote := got[len(got)-1]; strings.Contains(remote, "exampleslots") || !strings.Contains(remote, "if command -v tmux >/dev/null; then exec tmux new -A -s d;") {
		t.Fatalf("tmux alone: %q", remote)
	}
	// Its own exit code comes back; 255 says what to check.
	reachExec = func([]string) (int, error) { return 255, nil }
	var out strings.Builder
	if err := run([]string{"open", "macbox"}, &out); cli.ExitCode(err) != 255 || !strings.Contains(out.String(), "allow a terminal") {
		t.Fatalf("255: %v %q", err, out.String())
	}
}

func TestOpenRefusesWhatItCannotOpen(t *testing.T) {
	reachHome(t, twoDevices)
	reachTTY = func() bool { return true }
	reachExec = func(args []string) (int, error) { t.Fatalf("ssh started: %v", args); return 0, nil }
	for _, c := range []struct {
		args []string
		want string
		code int
	}{
		{[]string{"open", "homeserver", "macbox"}, "one device", 2},
		{[]string{"open", "a", "b"}, "one device and one lane", 2},
		{[]string{"open", "k;id"}, "unexpected", 2},
		{[]string{"open", "--fleet"}, "one device", 2},
		{[]string{"open", "sparebox"}, "not a device this machine reaches", 2},
	} {
		err := run(c.args, &strings.Builder{})
		if cli.ExitCode(err) != c.code || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: exit %d, %v", c.args, cli.ExitCode(err), err)
		}
	}
	// No terminal (another machine's lmice asking, a script): no session.
	reachTTY = func() bool { return false }
	if err := run([]string{"open"}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "terminal window") {
		t.Fatalf("no terminal: %v", err)
	}
}

// The component files this repository ships have a terminal integration
// as this reader reads them, with plain words.
func TestTheShippedComponentsHaveATerminalSlot(t *testing.T) {
	a, ok := bridgeFor(filepath.Join("..", "components"), openSlot, nil)
	if !ok || !cli.PlainName(a.Command) || len(a.Words) == 0 {
		t.Fatalf("%+v %v", a, ok)
	}
	for _, w := range a.Words {
		if !cli.PlainName(w) {
			t.Errorf("word %q", w)
		}
	}
}

// openTestViews adds integrations of the test's that answer both views
// beside the terminal slot.
func openTestViews(t *testing.T) {
	t.Helper()
	openTestTerminal(t)
	dir := componentsDir()
	files := map[string]string{
		"exampleslots.toml":  "id = \"example.slots\"\n\n[bridge]\ncommand = \"exampleslots\"\n\n[bridge.capabilities]\n\"terminal.slot\" = [\"r\"]\n\"terminal.slots\" = [\"ui\"]\n",
		"exampleshells.toml": "id = \"example.shells\"\ndisplay_name = \"Example Shells\"\n\n[bridge]\ncommand = \"exampleshells\"\n\n[bridge.capabilities]\n\"display.shells\" = []\n",
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// A view in place of a slot: the integration that answers it, its words
// alone, terminal a when the device lacks it.
func TestOpenShowsAViewInPlaceOfASlot(t *testing.T) {
	reachHome(t, twoDevices)
	openTestViews(t)
	reachTTY = func() bool { return true }
	var got []string
	reachExec = func(args []string) (int, error) { got = args; return 0, nil }
	for _, c := range []struct {
		args       []string
		host, want string
	}{
		{[]string{"open", "terminal.slots"}, "ops@100.64.0.1", "then exec exampleslots 'ui'; else echo \"$(hostname) has no exampleslots (terminal.slots): terminal a instead\" >&2; if command -v exampleslots >/dev/null; then exec exampleslots 'r' a;"},
		{[]string{"open", "display.shells", "macbox"}, "mac@100.64.0.2", "if command -v exampleshells >/dev/null; then exec exampleshells; else"},
	} {
		got = nil
		if err := run(c.args, &strings.Builder{}); err != nil {
			t.Fatalf("%v: %v", c.args, err)
		}
		if got[len(got)-2] != c.host || !strings.Contains(got[len(got)-1], c.want) {
			t.Fatalf("%v: ssh %v", c.args, got)
		}
	}
	// A view no integration here answers is refused before any login.
	componentsDir = func() string { return t.TempDir() }
	reachExec = func(args []string) (int, error) { t.Fatalf("ssh started: %v", args); return 0, nil }
	if err := run([]string{"open", "display.shells"}, &strings.Builder{}); cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "no integration") {
		t.Fatalf("no integration: %v", err)
	}
	if err := run([]string{"open", "display.shells", "c"}, &strings.Builder{}); cli.ExitCode(err) != 2 {
		t.Fatalf("a view and a lane: %v", err)
	}
}

// --start-entry: a shortcut to lmice.exe with the words, named after the
// view's integration; asks first, needs no terminal, reads it back.
func TestOpenStartEntryPointsAtLmiceItself(t *testing.T) {
	reachHome(t, twoDevices)
	openTestViews(t)
	reachExec = func(args []string) (int, error) { t.Fatalf("ssh started: %v", args); return 0, nil }
	exe, _ := os.Executable()
	var script string
	old := openEntryRun
	t.Cleanup(func() { openEntryRun = old })
	openEntryRun = func(s string) (string, error) {
		script = s
		return "made=C:\\Users\\u\\Start\\Example Shells on homeserver.lnk|" + exe + "|open homeserver display.shells\r\n", nil
	}
	// Without -y nothing is written.
	if err := run([]string{"open", "display.shells", "--start-entry"}, &strings.Builder{}); cli.ExitCode(err) != 3 || script != "" {
		t.Fatalf("without -y: %v %q", err, script)
	}
	var out strings.Builder
	if err := run([]string{"open", "display.shells", "--start-entry", "-y"}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"'Example Shells on homeserver.lnk'", "$words = 'open homeserver display.shells'", "$s.TargetPath = $exe", ".bak-$(Get-Date -Format yyyy-MM-dd)"} {
		if !strings.Contains(script, want) {
			t.Errorf("script lacks %q:\n%s", want, script)
		}
	}
	if !strings.Contains(out.String(), `"Example Shells on homeserver"`) {
		t.Errorf("out %q", out.String())
	}
	// A lane on a named device; a read-back that differs is an error.
	openEntryRun = func(s string) (string, error) { script = s; return "made=x|C:\\other.exe|open macbox c\n", nil }
	if err := run([]string{"open", "macbox", "c", "--start-entry", "-y"}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "reads back") {
		t.Fatalf("read back: %v", err)
	}
	if !strings.Contains(script, "'lmice terminal c on macbox.lnk'") {
		t.Errorf("lane title: %s", script)
	}
	// Any view with no device named: the entry names the device a click
	// picks (the reach list's first), in its title and its words, so it
	// never reads as a program of the PC itself.
	openEntryRun = func(s string) (string, error) {
		script = s
		return "made=x|" + exe + "|open homeserver terminal.slots\n", nil
	}
	if err := run([]string{"open", "terminal.slots", "--start-entry", "-y"}, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, " on homeserver.lnk'") || !strings.Contains(script, "$words = 'open homeserver terminal.slots'") {
		t.Errorf("one device's view: %s", script)
	}
}

// The shipped components answer both views with plain words.
func TestTheShippedComponentsAnswerTheViews(t *testing.T) {
	for _, view := range openViews {
		if view == "display.shells" {
			if _, err := os.Stat(filepath.Join("..", "components", "russhtviewer.toml")); err != nil {
				continue
			}
		}
		a, ok := bridgeFor(filepath.Join("..", "components"), view, nil)
		if !ok || !cli.PlainName(a.Command) {
			t.Errorf("%s: %+v %v", view, a, ok)
		}
	}
}
