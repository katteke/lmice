package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func byName(v View) map[string]Part {
	m := map[string]Part{}
	for _, p := range v.Parts {
		m[p.Name] = p
	}
	return m
}

// Without lmice.toml every part comes from the file that holds it today; a
// secret's value is never shown and the private words only counted.
func TestEachPartFromItsOwnFileWithoutLmiceToml(t *testing.T) {
	home := t.TempDir()
	fleet := filepath.Join(home, "fleet")
	write(t, filepath.Join(home, ".config", "linuxmice", "attention.toml"), "notify = \"desktop\"\nntfy_token = \"tk-not-shown\"\n")
	write(t, filepath.Join(home, ".config", "linuxmice", "backups-usb.toml"), "[[drive]]\nname = \"usb\"\n")
	write(t, filepath.Join(fleet, "laptop.toml"), "[fleet]\nname = \"office\"\n\n[[device]]\nname = \"laptop\"\n")
	write(t, filepath.Join(fleet, "owner-words.txt"), "# words\nExampleCorp = 3\nexample.invalid\n")
	v, err := Load(home, fleet)
	if err != nil {
		t.Fatal(err)
	}
	if v.Exists {
		t.Fatal("no lmice.toml, yet it exists")
	}
	p := byName(v)
	if got := p["attention"]; !strings.HasSuffix(got.Source, "attention.toml") || got.Count != 2 {
		t.Fatalf("attention: %+v", got)
	}
	if got := p["attention"].Values.(map[string]any)["ntfy_token"]; got != "(hidden)" {
		t.Fatalf("a token was shown: %v", got)
	}
	if got := p["backups_usb"]; !strings.HasSuffix(got.Source, "backups-usb.toml") {
		t.Fatalf("backups-usb: %+v", got)
	}
	if got := p["device"]; !strings.HasSuffix(got.Source, "laptop.toml") || got.Count != 1 {
		t.Fatalf("device: %+v", got)
	}
	if got := p["private"]; got.Count != 2 || got.Values != nil {
		t.Fatalf("private words: %+v", got)
	}
}

// lmice.toml holds a part: it wins, and the older file holding the same part
// is named as left over, not read.
func TestLmiceTomlWinsAndNamesTheFileLeftOver(t *testing.T) {
	home := t.TempDir()
	fleet := filepath.Join(home, "fleet")
	write(t, filepath.Join(home, ".config", "linuxmice", "attention.toml"), "notify = \"old\"\n")
	write(t, filepath.Join(fleet, "laptop.toml"), "[fleet]\nname = \"old\"\n")
	write(t, filepath.Join(fleet, "owner-words.txt"), "Old = 1\n")
	write(t, Path(home), "# the why beside each setting\n[fleet]\nname = \"office\"  # 2026-11-30: one name\n\n[[device]]\nname = \"laptop\"\n\n[attention]\nnotify = \"desktop\"\n\n[private]\nwords = [\"ExampleCorp\", \"example.invalid\", \"Other\"]\n")
	v, err := Load(home, fleet)
	if err != nil {
		t.Fatal(err)
	}
	p := byName(v)
	for _, n := range []string{"attention", "fleet", "device", "private"} {
		if p[n].Source != Path(home) {
			t.Fatalf("%s from %s, not lmice.toml", n, p[n].Source)
		}
	}
	if got := p["attention"].Values.(map[string]any)["notify"]; got != "desktop" {
		t.Fatalf("attention read from the old file: %v", got)
	}
	if len(p["attention"].AlsoIn) != 1 || len(p["fleet"].AlsoIn) != 1 || len(p["private"].AlsoIn) != 1 {
		t.Fatalf("the files left over were not named: %+v %+v %+v", p["attention"].AlsoIn, p["fleet"].AlsoIn, p["private"].AlsoIn)
	}
	if p["private"].Count != 3 {
		t.Fatalf("private words: %+v", p["private"])
	}
}

// A table that is no part, or text that is not TOML, is refused with its
// name or line: never read loosely.
func TestLmiceTomlIsReadStrictly(t *testing.T) {
	home := t.TempDir()
	write(t, Path(home), "[atention]\nnotify = \"desktop\"\n")
	if _, err := Load(home, filepath.Join(home, "fleet")); err == nil || !strings.Contains(err.Error(), "atention is no part") {
		t.Fatalf("a typo in a table's name: %v", err)
	}
	write(t, Path(home), "[attention]\nnotify = desktop\n")
	if _, err := Load(home, filepath.Join(home, "fleet")); err == nil || !strings.Contains(err.Error(), "lmice.toml") {
		t.Fatalf("not TOML: %v", err)
	}
}

// A secret written as a vault reference is shown: it names, never holds.
func TestAVaultReferenceIsShown(t *testing.T) {
	got := Hidden(map[string]any{"token": "vault:work/releases", "nested": map[string]any{"password": "x"}}).(map[string]any)
	if got["token"] != "vault:work/releases" || got["nested"].(map[string]any)["password"] != "(hidden)" {
		t.Fatalf("%v", got)
	}
}

func TestPartNames(t *testing.T) {
	if PartName("backups-usb.toml") != "backups_usb" || PartName("attention.toml") != "attention" {
		t.Fatal(PartName("backups-usb.toml"))
	}
}
