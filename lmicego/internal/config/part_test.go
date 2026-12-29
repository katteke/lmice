package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/toml"
)

var day = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

const attentionFile = `# Attention's settings: the why beside each.
notify = "desktop" # the desktop's own pop-ups first
lan = true

[[server]]
name = "box"
ssh = "box"

[deploy.site]
repo = "site"
`

const lmiceToml = `# lmice.toml: the fleet in one file.

# The fleet: one machine.
[fleet]
name = "office"

[[device]]
name = "laptop"
data = "local" # its data stays here

# From attention.toml.
[attention]
# Attention's settings: the why beside each.
notify = "desktop" # the desktop's own pop-ups first
lan = true

[[attention.server]]
name = "box"
ssh = "box"

[attention.deploy.site]
repo = "site"

# The words.
[private]
words = ["Example BV"]

[skills]
collections = ["~/skills"] # the house skills
`

func parsed(t *testing.T, text []byte) map[string]any {
	t.Helper()
	doc, err := toml.Parse(string(text))
	if err != nil {
		t.Fatalf("%v:\n%s", err, text)
	}
	return doc
}

// A part reads the same from its own file alone and from lmice.toml alone,
// lmice.toml's comments kept.
func TestReadPartSameFromEitherPlace(t *testing.T) {
	old := t.TempDir()
	write(t, FilePath(old, "attention"), attentionFile)
	fromOld, src, err := ReadPart(old, "attention", "")
	if err != nil || src != FilePath(old, "attention") || string(fromOld) != attentionFile {
		t.Fatalf("own file: %q %s %v", fromOld, src, err)
	}
	neu := t.TempDir()
	write(t, Path(neu), lmiceToml)
	fromNew, src, err := ReadPart(neu, "attention", "")
	if err != nil || src != Path(neu) {
		t.Fatalf("lmice.toml: %s %v", src, err)
	}
	if !same(any(parsed(t, fromOld)), any(parsed(t, fromNew))) {
		t.Fatalf("not the same:\n%s\n---\n%s", fromOld, fromNew)
	}
	for _, c := range []string{"# Attention's settings", "# the desktop's own pop-ups first", "[[server]]", "[deploy.site]"} {
		if !strings.Contains(string(fromNew), c) {
			t.Fatalf("%q lost:\n%s", c, fromNew)
		}
	}
	if strings.Contains(string(fromNew), "[attention") {
		t.Fatalf("still under the part's name:\n%s", fromNew)
	}
	// lmice.toml wins over the file it replaces.
	write(t, FilePath(neu, "attention"), "notify = \"ntfy\"\n")
	again, _, _ := ReadPart(neu, "attention", "")
	if parsed(t, again)["notify"] != "desktop" {
		t.Fatalf("the old file was read: %s", again)
	}
	// A part in neither place.
	if _, _, err := ReadPart(neu, "malware", ""); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a part in neither place: %v", err)
	}
	// backups_usb's own file is backups-usb.toml.
	if got := FilePath(neu, "backups_usb"); filepath.Base(got) != "backups-usb.toml" {
		t.Fatal(got)
	}
}

// A secret lmice.toml left out is still read, from the part's own file.
func TestReadPartTakesALeftOutSecretFromItsFile(t *testing.T) {
	home := t.TempDir()
	write(t, Path(home), "[attention]\nnotify = \"ntfy\"\n# ntfy_token: a secret, left out\n")
	write(t, FilePath(home, "attention"), "notify = \"ntfy\"\nntfy_token = \"tk\"\n")
	raw, _, err := ReadPart(home, "attention", "")
	if err != nil {
		t.Fatal(err)
	}
	doc := parsed(t, raw)
	if doc["ntfy_token"] != "tk" || doc["notify"] != "ntfy" {
		t.Fatalf("%s", raw)
	}
}

// Without lmice.toml nothing is written; with it, only the part changes,
// every other line as it was, the file before kept, and run again nothing
// changes.
func TestWritePartEditsOnlyItsPart(t *testing.T) {
	home := t.TempDir()
	if w, err := WritePart(home, "attention", "notify = \"ntfy\"\n", day); w || err != nil {
		t.Fatalf("without lmice.toml: %v %v", w, err)
	}
	if _, err := os.Stat(Path(home)); err == nil {
		t.Fatal("lmice.toml was made")
	}
	write(t, Path(home), lmiceToml)
	text := "# Changed by a command.\nnotify = \"ntfy\" # pushed to a phone\n\n[[server]]\nname = \"other\"\n"
	w, err := WritePart(home, "attention", text, day)
	if err != nil || !w {
		t.Fatalf("%v %v", w, err)
	}
	raw, _ := os.ReadFile(Path(home))
	got := string(raw)
	for _, keep := range []string{"# lmice.toml: the fleet in one file.", "# The fleet: one machine.\n[fleet]", `data = "local" # its data stays here`, "# The words.\n[private]", `collections = ["~/skills"] # the house skills`, "# pushed to a phone", "# Changed by a command."} {
		if !strings.Contains(got, keep) {
			t.Fatalf("%q lost:\n%s", keep, got)
		}
	}
	for _, gone := range []string{"# From attention.toml.", "lan = true", "attention.deploy"} {
		if strings.Contains(got, gone) {
			t.Fatalf("%q still there:\n%s", gone, got)
		}
	}
	// It stands where [attention] stood: before [private].
	if strings.Index(got, "[attention]") > strings.Index(got, "[private]") {
		t.Fatalf("moved:\n%s", got)
	}
	if bak, err := os.ReadFile(Path(home) + ".bak-2026-11-30"); err != nil || string(bak) != lmiceToml {
		t.Fatalf("the file before: %v", err)
	}
	back, _, _ := ReadPart(home, "attention", "")
	if !same(any(parsed(t, back)), any(parsed(t, []byte(text)))) {
		t.Fatalf("read back otherwise:\n%s", back)
	}
	v, err := Load(home, filepath.Join(home, "fleet"))
	if err != nil || len(v.Parts) != 5 {
		t.Fatalf("%v %+v", err, v.Parts)
	}
	// The same text again: nothing written, no second .bak.
	if w, err := WritePart(home, "attention", text, day); w || err != nil {
		t.Fatalf("again: %v %v", w, err)
	}
	if _, err := os.Stat(Path(home) + ".bak-2026-11-30-1"); err == nil {
		t.Fatal("a second .bak for no change")
	}
}

// A part lmice.toml lacks is added at its end; a secret is left out with a
// comment, never written.
func TestWritePartAddsAMissingPartWithoutItsSecret(t *testing.T) {
	home := t.TempDir()
	write(t, Path(home), lmiceToml)
	if _, err := WritePart(home, "github", "owners = [\"me\"]\ntoken = \"ghp_never\"\ntoken_file = \"~/.config/linuxmice/gh-token\"\n", day); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(Path(home))
	if strings.Contains(string(raw), "ghp_never") || !strings.Contains(string(raw), "# token: a secret, left out") {
		t.Fatalf("%s", raw)
	}
	if !strings.Contains(string(raw), `token_file = "~/.config/linuxmice/gh-token"`) {
		t.Fatalf("a path to a token is no secret:\n%s", raw)
	}
	if !strings.HasSuffix(strings.TrimSpace(string(raw)), "token_file = \"~/.config/linuxmice/gh-token\"") {
		t.Fatalf("not at the end:\n%s", raw)
	}
}

// Text that is not TOML, or that would break lmice.toml, changes nothing.
func TestWritePartRefusesWhatWouldNotReadBack(t *testing.T) {
	home := t.TempDir()
	write(t, Path(home), lmiceToml)
	if _, err := WritePart(home, "attention", "notify = \n", day); err == nil {
		t.Fatal("not TOML, yet written")
	}
	// lmice.toml holding a part inline at its top cannot be edited by tables.
	write(t, Path(home), "attention = { notify = \"x\" }\n\n[skills]\ncollections = []\n")
	if _, err := WritePart(home, "attention", "notify = \"y\"\n", day); err == nil {
		t.Fatal("an inline part, yet written")
	}
	raw, _ := os.ReadFile(Path(home))
	if !strings.HasPrefix(string(raw), "attention = { notify = \"x\" }") {
		t.Fatalf("changed: %s", raw)
	}
}

// The fleet's tables: the same from the fleet file alone and from lmice.toml
// alone, and a fleet file written goes into lmice.toml's [fleet] and
// [[device]] only.
func TestFleetTextAndWriteFleet(t *testing.T) {
	fleetFile := "# The fleet file.\n[fleet]\nname = \"office\"\n\n[[device]]\nname = \"laptop\"\ndata = \"local\" # its data stays here\n"
	old := t.TempDir()
	write(t, filepath.Join(old, "fleet", "office.toml"), fleetFile)
	a, src, err := FleetText(old, filepath.Join(old, "fleet"))
	if err != nil || !strings.HasSuffix(src, "office.toml") {
		t.Fatal(src, err)
	}
	neu := t.TempDir()
	write(t, Path(neu), lmiceToml)
	b, src, err := FleetText(neu, filepath.Join(neu, "fleet"))
	if err != nil || src != Path(neu) {
		t.Fatal(src, err)
	}
	if !same(any(parsed(t, a)), any(parsed(t, b))) {
		t.Fatalf("not the same:\n%s\n---\n%s", a, b)
	}
	if !strings.Contains(string(b), "# its data stays here") {
		t.Fatalf("comment lost:\n%s", b)
	}
	next := string(b) + "\n[[device]]\nname = \"server\"\n"
	if w, err := WriteFleet(neu, next, day); err != nil || !w {
		t.Fatal(w, err)
	}
	c, _, _ := FleetText(neu, filepath.Join(neu, "fleet"))
	if got := parsed(t, c)["device"].([]any); len(got) != 2 {
		t.Fatalf("%s", c)
	}
	raw, _ := os.ReadFile(Path(neu))
	if !strings.Contains(string(raw), "[[attention.server]]") || !strings.Contains(string(raw), "# The words.\n[private]") {
		t.Fatalf("another part changed:\n%s", raw)
	}
	// A text without [fleet] is not put in lmice.toml.
	if w, err := WriteFleet(neu, "[[device]]\nname = \"x\"\n", day); w || err != nil {
		t.Fatal(w, err)
	}
}

// A lmice.toml that holds no fleet (a machine whose fleet file git shares)
// is not given one by a fleet file's write.
func TestWriteFleetLeavesALmiceTomlWithoutTheFleetAlone(t *testing.T) {
	home := t.TempDir()
	write(t, Path(home), "[github]\nowners = [\"me\"]\n")
	if w, err := WriteFleet(home, "[fleet]\nname = \"office\"\n\n[[device]]\nname = \"box\"\n", day); w || err != nil {
		t.Fatal(w, err)
	}
	if raw, _ := os.ReadFile(Path(home)); string(raw) != "[github]\nowners = [\"me\"]\n" {
		t.Fatalf("lmice.toml changed:\n%s", raw)
	}
}

// The words: lmice.toml's when it holds [private], else owner-words.txt's.
func TestWordsFromEitherPlace(t *testing.T) {
	home := t.TempDir()
	fleet := filepath.Join(home, "fleet")
	if w, src, err := Words(home, fleet); w != nil || src != "" || err != nil {
		t.Fatal(w, src, err)
	}
	write(t, filepath.Join(fleet, "owner-words.txt"), "# words\nExample BV = 3\n")
	if w, src, _ := Words(home, fleet); len(w) != 1 || w[0] != "Example BV" || !strings.HasSuffix(src, "owner-words.txt") {
		t.Fatal(w, src)
	}
	write(t, Path(home), lmiceToml)
	if w, src, _ := Words(home, fleet); len(w) != 1 || w[0] != "Example BV" || src != Path(home) {
		t.Fatal(w, src)
	}
}

func TestKeepAndWritePrunesBackupsToFiveNewest(t *testing.T) {
	home := t.TempDir()
	p := Path(home)
	write(t, p, "[attention]\nnotify = \"v0\"\n")
	base := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	for i := 1; i <= 8; i++ {
		ts := base.Add(time.Duration(i) * 24 * time.Hour)
		bak, err := Replace(p, []byte("[attention]\nnotify = \"v"+string(rune('0'+i))+"\"\n"), ts)
		if err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		// Give each backup distinct mtime so pruning order is deterministic across filesystems.
		_ = os.Chtimes(bak, ts, ts)
	}
	baks, err := filepath.Glob(p + ".bak-*")
	if err != nil {
		t.Fatal(err)
	}
	if len(baks) != maxSettingsBackups {
		t.Fatalf("kept %d backups, want %d: %v", len(baks), maxSettingsBackups, baks)
	}
	for _, older := range []string{"2026-11-02", "2026-11-03", "2026-11-04"} {
		if _, err := os.Stat(p + ".bak-" + older); err == nil {
			t.Errorf("old backup %s should have been pruned", older)
		}
	}
	for _, newer := range []string{"2026-11-05", "2026-11-06", "2026-11-07", "2026-11-08", "2026-11-09"} {
		if _, err := os.Stat(p + ".bak-" + newer); err != nil {
			t.Errorf("newest backup %s missing: %v", newer, err)
		}
	}
}
