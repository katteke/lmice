package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/toml"
)

// sample writes a home with a settings file (comments, a table, an array of
// tables, a secret, a vault reference), one with a dash in its name, a fleet
// file and owner-words.txt; it gives the home and the fleet folder.
func sample(t *testing.T) (string, string) {
	t.Helper()
	home := t.TempDir()
	fleet := filepath.Join(home, ".config", "linuxmice", "fleet")
	dir := filepath.Join(home, ".config", "linuxmice")
	write(t, filepath.Join(dir, "attention.toml"), `# Attention's own settings.
notify = "desktop"  # 2026-11-30: the desktop first, the phone second
ntfy_token = "tk-never-in-it"
github_token = "vault:work/github"

[quiet]
# nights are quiet
from = "22:00"
until = "07:00"

[[skip]]
name = "a"
note = """
[not-a-header]
"""

[[skip]]
name = "b"
list = [
  [1, 2],
  ["x"],
]
`)
	write(t, filepath.Join(dir, "backups-usb.toml"), "[[drive]]\nname = \"usb\"\n")
	write(t, filepath.Join(fleet, "laptop.toml"), "# The fleet: one laptop.\n[fleet]\nname = \"office\"\n\n[[device]]\nname = \"laptop\"  # this one\n")
	write(t, filepath.Join(fleet, "owner-words.txt"), "# words that never leave\nExampleCorp = 3\nexample.invalid\nquote\"d = 1\n")
	return home, fleet
}

func importByName(im Import) map[string]ImportPart {
	m := map[string]ImportPart{}
	for _, p := range im.Parts {
		m[p.Name] = p
	}
	return m
}

// The plan names each part and its file; the text carries the comments
// beside their settings, the tables under the part's name, the private words
// without their counts, and no secret; read back it is the view before.
func TestImportCarriesEveryPartWithItsComments(t *testing.T) {
	home, fleet := sample(t)
	before, err := Load(home, fleet)
	if err != nil {
		t.Fatal(err)
	}
	im, err := PlanImport(home, fleet, "2026-11-30")
	if err != nil {
		t.Fatal(err)
	}
	p := importByName(im)
	for _, n := range []string{"attention", "backups_usb", "fleet", "device", "private"} {
		if _, ok := p[n]; !ok {
			t.Errorf("no %s in the plan: %+v", n, im.Parts)
		}
	}
	if a := p["attention"]; a.Plain || a.Comments < 3 || strings.Join(a.LeftOut, ",") != "attention.ntfy_token" || a.Count != 5 {
		t.Fatalf("attention: %+v", a)
	}
	if w := p["private"]; w.Count != 3 || w.Comments != 1 {
		t.Fatalf("private: %+v", w)
	}
	text := im.Text
	for _, want := range []string{
		`notify = "desktop"  # 2026-11-30: the desktop first, the phone second`,
		"[attention.quiet]\n# nights are quiet",
		"[[attention.skip]]",
		"[[backups_usb.drive]]",
		`name = "laptop"  # this one`,
		`github_token = "vault:work/github"`,
		"# ntfy_token: a secret, left out: it stays in",
		`"ExampleCorp",`,
		`"quote\"d",`,
		"# words that never leave",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	for _, never := range []string{"tk-never-in-it", "= 3", "\"quote\\\"d = 1"} {
		if strings.Contains(text, never) {
			t.Errorf("%q in:\n%s", never, text)
		}
	}
	if !strings.Contains(text, "\n[not-a-header]\n") || strings.Contains(text, "[attention.not-a-header]") {
		t.Errorf("a line in a multi-line string was read as a header:\n%s", text)
	}
	if _, err := toml.Parse(text); err != nil {
		t.Fatalf("the strict reader refuses it: %v\n%s", err, text)
	}
	write(t, Path(home), text)
	after, err := Load(home, fleet)
	if err != nil {
		t.Fatal(err)
	}
	if d := Differences(before, after); len(d) > 0 {
		t.Fatalf("the view differs: %v", d)
	}
	for _, part := range after.Parts {
		if part.Source != Path(home) || len(part.AlsoIn) != 1 {
			t.Errorf("%s: from %s, left over %v", part.Name, part.Source, part.AlsoIn)
		}
	}
	// Run again: lmice.toml holds every part, so nothing to import.
	again, err := PlanImport(home, fleet, "2026-11-30")
	if err != nil || len(again.Parts) != 0 || len(again.Kept) != len(after.Parts) {
		t.Fatalf("again: %v %+v", err, again)
	}
}

// A secret whose value runs over lines cannot be carried as text: the part
// is written from its values, the secret still left out.
func TestImportWritesPlainlyWhatItCannotCarry(t *testing.T) {
	home := t.TempDir()
	fleet := filepath.Join(home, "fleet")
	write(t, filepath.Join(home, ".config", "linuxmice", "reach.toml"), "url = \"https://box.example\"\npassword = \"\"\"\nsecret-on-two\nlines\"\"\"\n\n[tls]\nca = \"abc\"\nports = [1, 2]\nrate = 1.5\nlist = [{ a = 1 }]\n")
	before, err := Load(home, fleet)
	if err != nil {
		t.Fatal(err)
	}
	im, err := PlanImport(home, fleet, "2026-11-30")
	if err != nil {
		t.Fatal(err)
	}
	r := importByName(im)["reach"]
	if !r.Plain || strings.Join(r.LeftOut, ",") != "reach.password" {
		t.Fatalf("reach: %+v", r)
	}
	if strings.Contains(im.Text, "secret-on-two") || !strings.Contains(im.Text, "# reach.password: a secret, left out") {
		t.Fatalf("text:\n%s", im.Text)
	}
	write(t, Path(home), im.Text)
	after, err := Load(home, fleet)
	if err != nil {
		t.Fatal(err)
	}
	if d := Differences(before, after); len(d) > 0 {
		t.Fatalf("the view differs: %v\n%s", d, im.Text)
	}
}

// A lmice.toml there already keeps its parts and its text; only what it
// lacks is added after it.
func TestImportAddsOnlyWhatLmiceTomlLacks(t *testing.T) {
	home, fleet := sample(t)
	own := "[attention]\nnotify = \"phone\"  # my own\n"
	write(t, Path(home), own)
	im, err := PlanImport(home, fleet, "2026-11-30")
	if err != nil {
		t.Fatal(err)
	}
	if !im.Exists || strings.Join(im.Kept, ",") != "attention" || !strings.HasPrefix(im.Text, own) {
		t.Fatalf("kept: %+v\n%s", im, im.Text)
	}
	if _, ok := importByName(im)["attention"]; ok {
		t.Fatal("attention imported again over lmice.toml's own")
	}
}

// Differences names a value changed, a part gone or new, and a word count.
func TestDifferencesNamesEachChange(t *testing.T) {
	before := View{Parts: []Part{
		{Name: "attention", Values: map[string]any{"notify": "desktop", "ntfy_token": "(hidden)"}},
		{Name: "private", Count: 2},
		{Name: "setup", Values: map[string]any{}},
	}}
	after := View{Parts: []Part{
		{Name: "attention", Values: map[string]any{"notify": "desktop"}},
		{Name: "private", Count: 2},
		{Name: "setup", Values: map[string]any{}},
	}}
	if d := Differences(before, after); len(d) > 0 {
		t.Fatalf("a secret left out counted as a difference: %v", d)
	}
	after.Parts[0].Values = map[string]any{"notify": "phone"}
	after.Parts[1].Count = 1
	after.Parts[2].Name = "skills"
	got := strings.Join(Differences(before, after), "; ")
	for _, want := range []string{"attention's values differ", "private: 2 word(s) before, 1 after", "setup is gone", "skills is new"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
}

// Without any file there is nothing to import.
func TestImportWithNothingThere(t *testing.T) {
	home := t.TempDir()
	im, err := PlanImport(home, filepath.Join(home, "fleet"), "2026-11-30")
	if err != nil || len(im.Parts) != 0 || im.Text != "" {
		t.Fatalf("%v %+v", err, im)
	}
	if _, err := os.Stat(Path(home)); err == nil {
		t.Fatal("a plan wrote lmice.toml")
	}
}

// A fleet folder that git shares keeps its fleet file and owner-words.txt:
// the import leaves them out and says why, the other parts come in.
func TestImportLeavesAGitSharedFleetFolderWhereItIs(t *testing.T) {
	home, fleet := sample(t)
	if err := os.MkdirAll(filepath.Join(fleet, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	im, err := PlanImport(home, fleet, "2026-12-01")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range im.Parts {
		if p.Name == "fleet" || p.Name == "device" || p.Name == "private" {
			t.Fatalf("%s was brought in from a shared fleet folder", p.Name)
		}
	}
	if len(im.Skipped) != 2 || !strings.Contains(strings.Join(im.Skipped, "\n"), "git checkout") {
		t.Fatalf("skipped: %q", im.Skipped)
	}
	if strings.Contains(im.Text, "[fleet]") || strings.Contains(im.Text, "ExampleCorp") || !strings.Contains(im.Text, "[attention") {
		t.Fatalf("%s", im.Text)
	}
}

// A vault secret's name (VAULT/NAME, as the fleet file's
// forgejo_repo_token names one) is a setting, carried and shown; a token
// itself is left out and hidden.
func TestAVaultSecretsNameIsNoSecret(t *testing.T) {
	text, ip, err := carry("[fleet]\nname = \"office\"\nforgejo_repo_token = \"biz/forgejo-repo-create\"  # the vault's\napi_token = \"tk-abc123\"\n", "",
		map[string]any{"fleet": map[string]any{"name": "office", "forgejo_repo_token": "biz/forgejo-repo-create", "api_token": "tk-abc123"}}, "office.toml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, `forgejo_repo_token = "biz/forgejo-repo-create"`) || strings.Contains(text, "tk-abc123") || len(ip.LeftOut) != 1 || ip.LeftOut[0] != "fleet.api_token" {
		t.Fatalf("%+v\n%s", ip, text)
	}
	shown := Hidden(map[string]any{"forgejo_repo_token": "biz/forgejo-repo-create", "api_token": "tk-abc123", "key_token": "a/b+c=="}).(map[string]any)
	if shown["forgejo_repo_token"] != "biz/forgejo-repo-create" || shown["api_token"] != "(hidden)" || shown["key_token"] != "(hidden)" {
		t.Fatalf("%v", shown)
	}
}
