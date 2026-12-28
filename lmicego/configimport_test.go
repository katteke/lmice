package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/config"
)

// importHome is a home with attention.toml (a comment, a secret), the fleet
// file and owner-words.txt; it gives the home and lmice.toml's place.
func importHome(t *testing.T) (string, string) {
	t.Helper()
	home := t.TempDir()
	setTestHome(t, home)
	fleet := filepath.Join(home, ".config", "linuxmice", "fleet")
	t.Setenv("LMICE_FLEET", fleet)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "events.jsonl"))
	writeAt(t, filepath.Join(home, ".config", "linuxmice", "attention.toml"), "notify = \"desktop\"  # why: at the desk\nntfy_token = \"tk-not-in-it\"\n")
	writeAt(t, filepath.Join(fleet, "laptop.toml"), "[fleet]\nname = \"office\"\n\n[[device]]\nname = \"laptop\"\n")
	writeAt(t, filepath.Join(fleet, "owner-words.txt"), "ExampleCorp = 2\n")
	return home, filepath.Join(home, ".config", "linuxmice", "lmice.toml")
}

// -n shows the plan and writes nothing; without -y (no terminal) it needs
// approval; -o json is the plan, without the words.
func TestConfigImportPlansFirst(t *testing.T) {
	_, file := importHome(t)
	var out bytes.Buffer
	if err := run([]string{"config", "import", "-n"}, &out); !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("-n: %v", err)
	}
	for _, want := range []string{"writes " + file, "[attention]", "attention.toml", "left out, a secret: attention.ntfy_token", "[private]", "1 word(s), never shown", "[device]"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
	if err := run([]string{"config", "import"}, &bytes.Buffer{}); !errors.Is(err, cli.ErrNeedsApproval) {
		t.Fatalf("without -y: %v", err)
	}
	out.Reset()
	if err := run([]string{"config", "import", "-n", "-o", "json"}, &out); !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("-n -o json: %v", err)
	}
	var im config.Import
	if err := json.Unmarshal(out.Bytes(), &im); err != nil || im.Schema != config.ImportSchema || len(im.Parts) != 4 || im.Written {
		t.Fatalf("json: %v %s", err, out.String())
	}
	if strings.Contains(out.String(), "ExampleCorp") || strings.Contains(out.String(), "tk-not-in-it") {
		t.Fatalf("a word or a secret in the plan: %s", out.String())
	}
	if _, err := os.Stat(file); err == nil {
		t.Fatal("a plan wrote lmice.toml")
	}
}

// -y writes lmice.toml, the old files untouched, recorded in the change log;
// lmice config then reads each part from it; run again it changes nothing.
func TestConfigImportWritesOnceAndLeavesTheFiles(t *testing.T) {
	home, file := importHome(t)
	attention := filepath.Join(home, ".config", "linuxmice", "attention.toml")
	was, _ := os.ReadFile(attention)
	var out bytes.Buffer
	if err := run([]string{"config", "import", "-y"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "# why: at the desk") || !strings.Contains(text, `"ExampleCorp"`) || strings.Contains(text, "tk-not-in-it") {
		t.Fatalf("lmice.toml:\n%s", text)
	}
	if now, _ := os.ReadFile(attention); !bytes.Equal(now, was) {
		t.Fatal("attention.toml changed")
	}
	log, _ := os.ReadFile(filepath.Join(home, "events.jsonl"))
	if !strings.Contains(string(log), "config.import") {
		t.Fatalf("not in the change log: %s", log)
	}
	out.Reset()
	if err := run([]string{"config"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "left over") || strings.Count(out.String(), file) < 2 {
		t.Fatalf("lmice config after:\n%s", out.String())
	}
	out.Reset()
	if err := run([]string{"config", "import", "-y"}, &out); err != nil || !strings.Contains(out.String(), "Nothing to import") {
		t.Fatalf("again: %v\n%s", err, out.String())
	}
	if again, _ := os.ReadFile(file); !bytes.Equal(again, raw) {
		t.Fatal("run again, lmice.toml changed")
	}
	if baks, _ := filepath.Glob(file + ".bak-*"); len(baks) != 0 {
		t.Fatalf("run again, a copy was made: %v", baks)
	}
}

// A lmice.toml there already is kept as .bak-DATE (a suffix when that is
// taken), and its own text stays at the top of the new one.
func TestConfigImportKeepsTheFileBefore(t *testing.T) {
	_, file := importHome(t)
	own := "[skills]\ncollections = [\"~/skills\"]  # mine\n"
	writeAt(t, file, own)
	bak := file + ".bak-" + time.Now().Format("2006-01-02")
	writeAt(t, bak, "an older copy")
	if err := run([]string{"config", "import", "-y"}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(bak); string(got) != "an older copy" {
		t.Fatal("an older copy was written over")
	}
	if got, _ := os.ReadFile(bak + "-2"); string(got) != own {
		t.Fatalf("the file before is not kept: %q", got)
	}
	if got, _ := os.ReadFile(file); !strings.HasPrefix(string(got), own) || !strings.Contains(string(got), "[attention]") {
		t.Fatalf("lmice.toml:\n%s", got)
	}
}

// When the settings read again differ, the import puts back what was there:
// the file before, or none.
func TestConfigImportRefusesADifference(t *testing.T) {
	_, file := importHome(t)
	orig := importCheck
	t.Cleanup(func() { importCheck = orig })
	importCheck = func(home, fleetDir string) (config.View, error) {
		v, err := config.Load(home, fleetDir)
		for i := range v.Parts {
			if v.Parts[i].Name == "attention" {
				v.Parts[i].Values = map[string]any{"notify": "phone"}
			}
		}
		return v, err
	}
	err := run([]string{"config", "import", "-y"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "attention's values differ") || !strings.Contains(err.Error(), "removed again") {
		t.Fatalf("a difference: %v", err)
	}
	if _, err := os.Stat(file); err == nil {
		t.Fatal("lmice.toml stayed after a difference")
	}
	own := "[skills]\ncollections = []\n"
	writeAt(t, file, own)
	err = run([]string{"config", "import", "-y"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "the file before is back") {
		t.Fatalf("a difference with a file before: %v", err)
	}
	if got, _ := os.ReadFile(file); string(got) != own {
		t.Fatalf("not put back: %q", got)
	}
}
