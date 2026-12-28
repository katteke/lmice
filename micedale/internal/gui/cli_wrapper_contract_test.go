package gui

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Mechanically enforces micedale's CLI JSON wrapper invariants and stdlib-only
// boundary so those rules live as executable checks, not prose.

func TestMicedaleNeverImportsLmicego(t *testing.T) {
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		file, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if parseErr != nil {
			t.Fatalf("parse %s: %v", path, parseErr)
		}
		for _, imp := range file.Imports {
			val := strings.Trim(imp.Path.Value, `"`)
			if strings.Contains(val, "lmicego") {
				t.Errorf("%s imports %q: micedale must stay a CLI JSON wrapper and never import lmicego", path, val)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestMicedaleUsesStdlibOnly(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "require ") || trimmed == "require (" {
			t.Errorf("micedale/go.mod has external dependency (%q); micedale must use Go stdlib only", trimmed)
		}
	}
}

func TestMicedaleViewsInvokeJSONFormat(t *testing.T) {
	for name, args := range linuxmiceViews {
		hasJSON := false
		for i := 0; i < len(args)-1; i++ {
			if (args[i] == "--format" || args[i] == "-o") && args[i+1] == "json" {
				hasJSON = true
				break
			}
		}
		if !hasJSON {
			t.Errorf("linuxmiceViews[%q] = %v: every GUI view must invoke lmice with --format json (never scrape plain text)", name, args)
		}
		if slices.Contains(args, "--yes") || slices.Contains(args, "-y") {
			t.Errorf("linuxmiceViews[%q] = %v: read-only GET view must never pass -y/--yes", name, args)
		}
	}
}
