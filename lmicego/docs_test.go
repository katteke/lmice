package main

// docs/command-words.txt lists every first word lmice answers, from the
// command tables in the code. notetaker's doc_check.py reads it
// (docs-check.toml's commands_from), so a page that names `lmice WORD` for
// a command lmice does not have is a docs finding.

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// commandWordsFile is the list doc_check.py reads, from lmicego/.
var commandWordsFile = filepath.Join("..", "docs", "command-words.txt")

// componentWords are the words integrations answer (components/*.toml's
// [bridge.words.WORD]).
func componentWords(t *testing.T) map[string]bool {
	t.Helper()
	words := map[string]bool{}
	files, _ := filepath.Glob(filepath.Join("..", "components", "*.toml"))
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`(?m)^\[bridge\.words\.([a-z-]+)`).FindAllStringSubmatch(string(raw), -1) {
			words[m[1]] = true
		}
	}
	return words
}

// lmiceWords are every first word lmice answers: this program's commands,
// built-in words (help, commands, probe, version), the integrations' words,
// and the alias words devicesWord rewrites.
func lmiceWords(t *testing.T) []string {
	t.Helper()
	set := componentWords(t)
	for _, c := range commands {
		set[c.Name] = true
	}
	for _, w := range []string{"help", "commands", "probe", "version"} {
		set[w] = true
	}
	if !slices.Equal(devicesWord([]string{"devices"}), []string{"devices"}) {
		set["devices"] = true
	}
	var words []string
	for w := range set {
		words = append(words, w)
	}
	slices.Sort(words)
	return words
}

// TestDocsCommandWordsAreCurrent keeps docs/command-words.txt the code's
// list; LMICE_WRITE_COMMAND_WORDS=1 writes it.
func TestDocsCommandWordsAreCurrent(t *testing.T) {
	want := strings.Join(lmiceWords(t), "\n") + "\n"
	if os.Getenv("LMICE_WRITE_COMMAND_WORDS") == "1" {
		if err := os.WriteFile(commandWordsFile, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(commandWordsFile)
	if err != nil || string(raw) != want {
		t.Errorf("docs/command-words.txt is not the code's list of commands; write it with: cd lmicego && LMICE_WRITE_COMMAND_WORDS=1 go test -run TestDocsCommandWordsAreCurrent .")
	}
}

func TestDocsWordsComeFromEachPartsTable(t *testing.T) {
	words := lmiceWords(t)
	// Go's table, Rust's RISKS, an older word and the front door.
	for _, w := range []string{"health", "vault", "devices", "version"} {
		if !slices.Contains(words, w) {
			t.Errorf("lmice %s is a command, not in the words", w)
		}
	}
	for _, w := range []string{"envelope", "trust", "inspect", "workload"} {
		if slices.Contains(words, w) {
			t.Errorf("lmice %s left with the archived code (tag archive-2026-11-15), still in the words", w)
		}
	}
}

// TestMicedaleIgnoresUnknownJSONFields enforces the micedale CLI JSON wrapper contract:
// GUI views ignore unknown JSON fields so older/newer lmice binaries still render.
func TestMicedaleIgnoresUnknownJSONFields(t *testing.T) {
	err := filepath.WalkDir(filepath.Join("..", "micedale"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if strings.Contains(string(raw), "DisallowUnknownFields") {
			t.Errorf("%s calls DisallowUnknownFields; GUI views must ignore unknown CLI JSON fields", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestSpecSchemasAndExamplesAreValidJSON enforces that checked-in JSON schemas
// and example payloads under specs/ parse cleanly as JSON.
func TestSpecSchemasAndExamplesAreValidJSON(t *testing.T) {
	checked := 0
	err := filepath.WalkDir(filepath.Join("..", "specs"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Errorf("%s is not valid JSON: %v", p, err)
		}
		checked++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked == 0 {
		t.Fatal("expected JSON files under specs/")
	}
}

// TestNoBackupFilesInDocs refuses .bak* leftovers under docs/.
func TestNoBackupFilesInDocs(t *testing.T) {
	err := filepath.WalkDir(filepath.Join("..", "docs"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if strings.Contains(filepath.Base(p), ".bak") {
			t.Errorf("backup file left in docs/: %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestRootAgentsDocStaysConcise keeps root AGENTS.md under a tight byte budget
// so enforceable rules become tests/lints instead of prose bloat.
func TestRootAgentsDocStaysConcise(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "AGENTS.md"))
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 512 {
		t.Errorf("AGENTS.md is %d bytes (limit 512); convert enforceable rules into tests/lints instead of adding prose", len(raw))
	}
}
