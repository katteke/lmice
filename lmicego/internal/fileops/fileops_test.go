package fileops

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsDirAndRenameSoon(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !IsDir(dir) || IsDir(file) || IsDir(filepath.Join(dir, "missing")) {
		t.Fatal("IsDir: a folder is one, a file and a missing path are not")
	}
	moved := filepath.Join(dir, "b")
	if err := RenameSoon(file, moved); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(moved); err != nil || string(b) != "x" {
		t.Fatalf("after RenameSoon: %q, %v", b, err)
	}
}
