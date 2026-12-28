package vault

import (
	"os"
	"path/filepath"
	"testing"

	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/testhome"
)

// No test writes to the owner's own change log or reaches the person's
// home: the tests get a log and a home of their own (testhome.Throwaway, as
// main's TestMain, changelog_test.go and testhome_test.go).
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "lmice-vault-test-")
	if err != nil {
		panic(err)
	}
	testhome.Throwaway(dir)
	// The tests are lmice-go's on Linux unless they say otherwise, as
	// main's.
	platform.NativeWindows = false
	os.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(dir, "events.jsonl"))
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// setTestHome points every way lmice finds the home folder at dir: HOME
// (Linux and macOS) and USERPROFILE (os.UserHomeDir on Windows).
func setTestHome(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
}

func writeAt(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}
