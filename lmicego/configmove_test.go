package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/config"
	"linuxmice/lmicego/internal/fleetfile"
)

// moveHome is a home whose fleet folder is a link to a checkout elsewhere,
// as a fleet repository's is: the fleet file, its word list, the tables a
// person writes, lmice's records, files of their own format, notes, a
// report, a copy kept before an edit and git's own files; a coding agent's
// rules file linked to the checkout's page and a tool's settings naming its
// repository rules. It gives the home and the checkout.
func moveHome(t *testing.T) (string, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fleet folder as a link")
	}
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LMICE_FLEET", "")
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "events.jsonl"))
	repo := filepath.Join(home, "src", "office-fleet")
	files := map[string]string{
		"office.toml":            "[fleet]\nname = \"office\"\n# the laptop is the IT one\n[[device]]\nname = \"laptop\"\n",
		"owner-words.txt":        "ExampleCorp = 2\n",
		"hardware.toml":          "[[owned]]\nname = \"spare\"\nwhat = \"a spare box\"\n",
		"net.toml":               "# the hub\n[hub]\nssh = \"hub\"\n",
		"projects/projects.toml": "[[project]]\nid = \"tool\"\nname = \"Tool\"\nstatus = \"alive\"\n",
		"projects/README.md":     "projects\n",
		"keys.toml":              "[[key]]\nfingerprint = \"SHA256:x\"\n",
		"tweaks/laptop.toml":     "[[tweak]]\nname = \"t\"\n",
		"devices/laptop/a.conf":  "a\n",
		"components/tool.toml":   "id = \"office.tool\"\n",
		"repos.toml":             "[[repo]]\nname = \"a\"\n",
		"privacy/egress.toml":    "[[deny]]\nhost = \"x.example\"\n",
		"notes.md":               "# Notes\nRules: [rules](agents/AGENTS.md), [web](https://example.org), [here](#notes).\n",
		"agents/AGENTS.md":       "# Rules\n",
		"docs/reports/old.md":    "# An old report\n",
		"office.toml.bak-1":      "[fleet]\nname = \"office\"\n",
		".gitignore":             "*.bak-*\n",
		".git/config":            "[remote \"origin\"]\n\turl = ssh://git@forge.example/office/office-fleet.git\n",
	}
	for rel, text := range files {
		writeAt(t, filepath.Join(repo, filepath.FromSlash(rel)), text)
	}
	link := fleetfile.OldDir(home)
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(repo, link); err != nil {
		t.Fatal(err)
	}
	writeAt(t, filepath.Join(home, ".config", "linuxmice", "attention.toml"), "notify = \"desktop\"\n")
	// The agents' rules file, linked to the checkout's page.
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(repo, "agents", "AGENTS.md"), filepath.Join(home, ".claude", "CLAUDE.md")); err != nil {
		t.Fatal(err)
	}
	// A tool's settings, readable by others (no secret), naming its rules.
	tool := filepath.Join(home, ".config", "tool", "local.toml")
	writeAt(t, tool, "rules_file = \"~/src/office-fleet/repos.toml\"\n")
	if err := os.Chmod(tool, 0o644); err != nil {
		t.Fatal(err)
	}
	// A private settings file is never read, whatever it holds.
	writeAt(t, filepath.Join(home, ".config", "tool", "secret.toml"), "path = \""+repo+"/keys.toml\"\n")
	return home, repo
}

// -n names each file's place and the readers, and changes nothing.
func TestConfigMovePlansFirst(t *testing.T) {
	home, repo := moveHome(t)
	var out bytes.Buffer
	if err := run([]string{"config", "move", "-n"}, &out); !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("-n: %v\n%s", err, out.String())
	}
	text := out.String()
	for _, want := range []string{
		"[fleet] into lmice.toml", "[private] into lmice.toml", "[hardware] into lmice.toml", "[net] into lmice.toml", "[projects] into lmice.toml",
		"keys.toml: lmice's record, to " + filepath.Join(fleetfile.RecordsDir(home), "keys.toml"),
		"components: a file of its own format, to " + filepath.Join(home, ".config", "linuxmice", "components"),
		"notes.md: notes, to " + config.NotesFile(home),
		"agents: notes, to " + filepath.Join(config.NotesDir(home), "agents"),
		"stay in the old folder (git's own files, copies kept before an edit): .git, .gitignore, office.toml.bak-1",
		filepath.Join(home, ".claude", "CLAUDE.md") + ": " + filepath.Join(repo, "agents", "AGENTS.md") + ", now " + filepath.Join(config.NotesDir(home), "agents", "AGENTS.md"),
		filepath.Join(home, ".config", "tool", "local.toml") + ": " + filepath.Join(repo, "repos.toml") + ", now " + filepath.Join(home, ".config", "linuxmice", "repos.toml"),
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "secret.toml") || strings.Contains(text, "ExampleCorp") {
		t.Errorf("a private file read, or a word shown:\n%s", text)
	}
	if _, err := os.Stat(config.Path(home)); err == nil {
		t.Fatal("a plan wrote lmice.toml")
	}
	if _, err := os.Stat(fleetfile.RecordsDir(home)); err == nil {
		t.Fatal("a plan made the records folder")
	}
	if fleetfile.Dir() != fleetfile.OldDir(home) {
		t.Fatalf("the fleet folder moved on a plan: %s", fleetfile.Dir())
	}
}

// -y: lmice.toml holds the tables, the files are in their places, the old
// folder is aside with its checkout untouched, and every reader of the
// fleet finds it in the new places; lmice config names what still points at
// the old folder; run again it has nothing to move.
func TestConfigMoveMovesAndKeepsEverything(t *testing.T) {
	home, repo := moveHome(t)
	var out bytes.Buffer
	if err := run([]string{"config", "move", "-y"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	raw, err := os.ReadFile(config.Path(home))
	if err != nil {
		t.Fatal(err)
	}
	settings := string(raw)
	for _, want := range []string{"[fleet]", "# the laptop is the IT one", "[[device]]", `"ExampleCorp"`, "[[hardware.owned]]", "[net.hub]", "[[projects.project]]", "[attention]"} {
		if !strings.Contains(settings, want) {
			t.Errorf("lmice.toml lacks %q:\n%s", want, settings)
		}
	}
	records := fleetfile.RecordsDir(home)
	for path, want := range map[string]string{
		filepath.Join(records, "keys.toml"):                                    "SHA256:x",
		filepath.Join(records, "tweaks", "laptop.toml"):                        "[[tweak]]",
		filepath.Join(records, "devices", "laptop", "a.conf"):                  "a",
		filepath.Join(home, ".config", "linuxmice", "components", "tool.toml"): "office.tool",
		filepath.Join(home, ".config", "linuxmice", "repos.toml"):              "[[repo]]",
		filepath.Join(home, ".config", "linuxmice", "privacy", "egress.toml"):  "x.example",
		config.NotesFile(home):                                                 "[rules](notes/agents/AGENTS.md), [web](https://example.org), [here](#notes)",
		filepath.Join(config.NotesDir(home), "agents", "AGENTS.md"):            "# Rules",
		filepath.Join(config.NotesDir(home), "projects", "README.md"):          "projects",
		config.CountsPath(home):                                                "ExampleCorp = 2",
	} {
		got, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(got), want) {
			t.Errorf("%s: %v %q, want %q", path, err, got, want)
		}
	}
	// A report is history: read-only.
	if info, err := os.Stat(filepath.Join(config.NotesDir(home), "docs", "reports", "old.md")); err != nil || info.Mode().Perm()&0o222 != 0 {
		t.Errorf("the report: %v %v", err, info)
	}
	// The table files and the kept copies stay in the old folder alone.
	for _, p := range []string{filepath.Join(config.NotesDir(home), "office.toml.bak-1"), filepath.Join(config.NotesDir(home), "net.toml"), filepath.Join(config.NotesDir(home), ".git")} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s was copied", p)
		}
	}
	// The old folder is aside, the checkout as it was.
	if _, err := os.Lstat(fleetfile.OldDir(home)); err == nil {
		t.Fatal("the old fleet folder is still there")
	}
	if target, err := os.Readlink(fleetfile.OldDir(home) + ".bak-" + todayDate()); err != nil || target != repo {
		t.Fatalf("aside: %q %v", target, err)
	}
	if got, err := os.ReadFile(filepath.Join(repo, "office.toml")); err != nil || !strings.Contains(string(got), "IT one") {
		t.Fatalf("the checkout changed: %v", err)
	}
	// Every reader finds the fleet in its new places.
	if fleetfile.Dir() != records {
		t.Fatalf("the fleet folder is %s, want %s", fleetfile.Dir(), records)
	}
	l, err := loadFleetFile()
	if err != nil || l.From != config.Path(home) || len(l.File.Device) != 1 || l.File.Device[0].Name != "laptop" {
		t.Fatalf("the fleet: %+v %v", l, err)
	}
	if got := tweaksPath(l.Path, "laptop"); got != filepath.Join(records, "tweaks", "laptop.toml") {
		t.Fatalf("tweaks at %s", got)
	}
	if got := ownComponentsDir(fleetfile.Dir()); got != filepath.Join(home, ".config", "linuxmice", "components") {
		t.Fatalf("components at %s", got)
	}
	if got := egressListPath(); got != filepath.Join(home, ".config", "linuxmice", "privacy", "egress.toml") {
		t.Fatalf("the egress list at %s", got)
	}
	// lmice config: every part from lmice.toml, and the readers left.
	out.Reset()
	if err := run([]string{"config", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var v config.View
	if err := json.Unmarshal(out.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	sources := map[string]string{}
	for _, p := range v.Parts {
		sources[p.Name] = p.Source
	}
	for _, name := range []string{"fleet", "device", "private", "hardware", "net", "projects", "attention"} {
		if sources[name] != config.Path(home) {
			t.Errorf("[%s] from %q", name, sources[name])
		}
	}
	files := map[string]bool{}
	for _, r := range v.Readers {
		files[r.File] = true
	}
	for _, want := range []string{filepath.Join(home, ".claude", "CLAUDE.md"), filepath.Join(home, ".config", "tool", "local.toml")} {
		if !files[want] {
			t.Errorf("readers lack %s: %+v", want, v.Readers)
		}
	}
	// lmice.toml now carries the fleet's own sources line? None here; the
	// repository's URL in a setting would be named the same way.
	out.Reset()
	if err := run([]string{"config", "move", "-n"}, &out); err != nil || !strings.Contains(out.String(), "Nothing to move") {
		t.Fatalf("again: %v %s", err, out.String())
	}
}

// A difference read from the new places puts the old folder back.
func TestConfigMovePutsTheFolderBackOnADifference(t *testing.T) {
	home, _ := moveHome(t)
	was := moveCheck
	t.Cleanup(func() { moveCheck = was })
	moveCheck = func(h, d string) (config.View, error) {
		v, err := config.Load(h, d)
		v.Parts = v.Parts[1:]
		return v, err
	}
	var out bytes.Buffer
	err := run([]string{"config", "move", "-y"}, &out)
	if err == nil || !strings.Contains(err.Error(), "the old folder is back where it was") {
		t.Fatalf("%v", err)
	}
	if fleetfile.Dir() != fleetfile.OldDir(home) {
		t.Fatalf("the fleet folder is %s", fleetfile.Dir())
	}
}

// A machine with a hardware list of its own and the fleet folder's is told
// to join them first; nothing is moved.
func TestConfigMoveRefusesTwoHardwareLists(t *testing.T) {
	home, _ := moveHome(t)
	writeAt(t, filepath.Join(home, ".config", "linuxmice", "hardware.toml"), "[[owned]]\nname = \"mine\"\n")
	err := run([]string{"config", "move", "-n"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "are both there") {
		t.Fatalf("%v", err)
	}
}

func todayDate() string { return time.Now().Format("2006-01-02") }
