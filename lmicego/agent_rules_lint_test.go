package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Mechanically enforces repository hygiene and self-documenting CLI rules that
// were previously maintained only as unstructured prose in CONTRIBUTING.md and
// docs/architecture/.

func TestEveryGoCommandHasHelpMetadata(t *testing.T) {
	for _, c := range commands {
		if strings.TrimSpace(c.Name) == "" {
			t.Errorf("registered command with empty name: %+v", c)
		}
		if strings.TrimSpace(c.About) == "" {
			t.Errorf("command %q has empty About: lmice guide/help is the live command reference", c.Name)
		}
		if strings.TrimSpace(c.Example) == "" {
			t.Errorf("command %q has empty Example: lmice guide/help must show a runnable example", c.Name)
		}
	}
}

func TestActiveArchitectureDocsDoNotCiteArchivedBinaries(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "docs", "architecture", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	archivedRefs := []string{
		"archive/Cargo.toml",
		"cargo run -p lmd",
		"cargo run -p lmhubd",
	}
	for _, path := range files {
		if filepath.Base(path) == "code-surface-map.md" {
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		lines := strings.Split(text, "\n")
		outOfDate := false
		for i := 0; i < len(lines) && i < 12; i++ {
			if strings.Contains(lines[i], "> Out of date:") || strings.Contains(lines[i], "is parked (ADR 0055)") {
				outOfDate = true
				break
			}
		}
		if outOfDate {
			continue
		}
		for _, bad := range archivedRefs {
			if strings.Contains(text, bad) {
				t.Errorf("%s cites archived %q without marking '> Out of date:' in header", path, bad)
			}
		}
	}
}

func TestAgentInstructionsStayLean(t *testing.T) {
	// Hard byte budgets proven by the 2026-12-19 blinded ablation
	// (root AGENTS.md <= 512 B is enforced by TestRootAgentsDocStaysConcise in docs_test.go).
	budgets := map[string]int{
		filepath.Join("..", "agents", "AGENTS.md"):             1000,
		filepath.Join("..", "docs", "fleet", "how-we-work.md"): 4000,
	}
	for path, maxBytes := range budgets {
		info, err := os.Stat(path)
		if err != nil {
			if os.IsNotExist(err) {
				// Private repo docs are omitted from the public export.
				continue
			}
			t.Errorf("stat agent instruction file %s: %v", path, err)
			continue
		}
		if int(info.Size()) > maxBytes {
			t.Errorf("%s is %d bytes (budget %d): enforce rules in Go tests/lints instead of growing agent prose", path, info.Size(), maxBytes)
		}
	}
}
