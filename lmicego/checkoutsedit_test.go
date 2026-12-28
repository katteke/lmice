package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const checkoutsEditToml = `# lmice's settings, written by hand.

[setup]
files = ["~/.gitconfig"]

# Checkouts in ~/Documents/github: folder = clone URL.
[setup.repos]
"alpha" = "https://example.com/u/alpha.git"
"solo" = "https://example.com/u/solo.git"

[fleet]
# the fleet's own name
name = "testfleet"

[[device]]
checkouts = ["~/Documents/github/alpha", "~/Documents/forgejo/game"]
does = "The server" # kept as it is
name = "server1"
ssh = "u@10.0.0.1"

[[device]]
checkouts = ["~/Documents/github/alpha"]
name = "box"
role = "laptop"
ssh = "u@10.0.0.2"
`

// checkoutsHome is a home of its own with lmice.toml holding the fleet;
// it returns lmice.toml's path.
func checkoutsHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	settings := filepath.Join(home, ".config", "linuxmice", "lmice.toml")
	writeTestFile(t, settings, checkoutsEditToml)
	return settings
}

func checkoutsEdit(t *testing.T, args ...string) (CheckoutsEdit, string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(append([]string{"checkouts"}, args...), &out)
	var r CheckoutsEdit
	if strings.Contains(strings.Join(args, " "), "-o json") && out.Len() > 0 {
		if jerr := json.Unmarshal(out.Bytes(), &r); jerr != nil {
			t.Fatalf("%v: %s", jerr, out.String())
		}
	}
	return r, out.String(), err
}

func settingsText(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// Add writes one entry on the device's line, every other byte as it was,
// keeps the file before and says the next step; a second add refuses.
func TestCheckoutsAddWritesOneEntry(t *testing.T) {
	settings := checkoutsHome(t)
	audit := filepath.Join(t.TempDir(), "events.jsonl")
	t.Setenv("LINUXMICE_AUDIT_LOG", audit)
	r, _, err := checkoutsEdit(t, "add", "solo", "-d", "box", "-y", "-o", "json")
	if err != nil || !r.Done {
		t.Fatalf("%+v %v", r, err)
	}
	want := strings.Replace(checkoutsEditToml,
		"checkouts = [\"~/Documents/github/alpha\"]\nname = \"box\"",
		"checkouts = [\"~/Documents/github/alpha\", \"~/Documents/github/solo\"]\nname = \"box\"", 1)
	if got := settingsText(t, settings); got != want {
		t.Fatalf("lmice.toml:\n%s\nwant:\n%s", got, want)
	}
	if r.Kept == "" || settingsText(t, r.Kept) != checkoutsEditToml {
		t.Fatalf("kept copy %q", r.Kept)
	}
	if r.Next != "lmice checkouts update -d box" || r.Entry != "~/Documents/github/solo" {
		t.Fatalf("%+v", r)
	}
	if log := settingsText(t, audit); !strings.Contains(log, "checkouts.add") || !strings.Contains(log, "~/Documents/github/solo") {
		t.Fatalf("change log: %s", log)
	}
	if _, _, err := checkoutsEdit(t, "add", "solo", "-d", "box", "-y"); err == nil || !strings.Contains(err.Error(), "already") {
		t.Fatalf("second add: %v", err)
	}
	if got := settingsText(t, settings); got != want {
		t.Fatalf("the second add changed lmice.toml:\n%s", got)
	}
}

// A name another device's checkouts give a path takes that path.
func TestCheckoutsAddTakesTheFleetsPath(t *testing.T) {
	settings := checkoutsHome(t)
	if _, _, err := checkoutsEdit(t, "add", "game", "-d", "box", "-y"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(settingsText(t, settings), `checkouts = ["~/Documents/github/alpha", "~/Documents/forgejo/game"]
name = "box"`) {
		t.Fatal(settingsText(t, settings))
	}
}

// -n prints the line before and after and changes nothing.
func TestCheckoutsAddPlanChangesNothing(t *testing.T) {
	settings := checkoutsHome(t)
	_, out, err := checkoutsEdit(t, "add", "solo", "-d", "box", "-n")
	if err == nil {
		t.Fatal("a plan answers ErrPlanned")
	}
	if !strings.Contains(out, `- checkouts = ["~/Documents/github/alpha"]`) || !strings.Contains(out, `+ checkouts = ["~/Documents/github/alpha", "~/Documents/github/solo"]`) {
		t.Fatalf("plan:\n%s", out)
	}
	if settingsText(t, settings) != checkoutsEditToml {
		t.Fatal("-n changed lmice.toml")
	}
	if bak, _ := filepath.Glob(settings + ".bak-*"); len(bak) != 0 {
		t.Fatalf("-n kept a copy: %v", bak)
	}
	r, _, _ := checkoutsEdit(t, "add", "solo", "-d", "box", "-n", "-o", "json")
	if !r.Planned || r.Done || r.Entry != "~/Documents/github/solo" {
		t.Fatalf("%+v", r)
	}
}

// Remove takes the one entry out; an absent entry, an unknown device and an
// unknown repository refuse, the file as it was.
func TestCheckoutsRemoveAndRefusals(t *testing.T) {
	settings := checkoutsHome(t)
	for _, args := range [][]string{
		{"remove", "solo", "-d", "box", "-y"},
		{"add", "solo", "-d", "nosuch", "-y"},
		{"add", "nosuch", "-d", "box", "-y"},
	} {
		if _, _, err := checkoutsEdit(t, args...); err == nil {
			t.Fatalf("%v: no refusal", args)
		}
		if settingsText(t, settings) != checkoutsEditToml {
			t.Fatalf("%v changed lmice.toml", args)
		}
	}
	if _, _, err := checkoutsEdit(t, "remove", "game", "-d", "server1", "-y"); err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(checkoutsEditToml, `checkouts = ["~/Documents/github/alpha", "~/Documents/forgejo/game"]`, `checkouts = ["~/Documents/github/alpha"]`, 1)
	if got := settingsText(t, settings); got != want {
		t.Fatalf("lmice.toml:\n%s", got)
	}
}

// A list over several lines gains or loses one line.
func TestWithCheckoutsSeveralLines(t *testing.T) {
	text := "[[device]]\ncheckouts = [\n  \"~/a\",\n  \"~/b\"\n]\nname = \"d\"\n"
	got, _, after, err := withCheckouts(text, "d", []string{"~/a", "~/b", "~/c"})
	if err != nil || got != "[[device]]\ncheckouts = [\n  \"~/a\",\n  \"~/b\",\n  \"~/c\",\n]\nname = \"d\"\n" || after != `  "~/c",` {
		t.Fatalf("%q %q %v", got, after, err)
	}
	got, before, _, err := withCheckouts(text, "d", []string{"~/b"})
	if err != nil || got != "[[device]]\ncheckouts = [\n  \"~/b\"\n]\nname = \"d\"\n" || before != `  "~/a",` {
		t.Fatalf("%q %q %v", got, before, err)
	}
	got, _, _, err = withCheckouts("[[device]]\nname = \"d\"\n", "d", []string{"~/a"})
	if err != nil || got != "[[device]]\ncheckouts = [\"~/a\"]\nname = \"d\"\n" {
		t.Fatalf("%q %v", got, err)
	}
}
