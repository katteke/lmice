package gui

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// httptest's requests name example.com: the tests' GUI answers to it, as a
// GUI does to its MICEDALE_PUBLIC_URL (knownHost, server.go).
func TestMain(m *testing.M) {
	os.Setenv("MICEDALE_PUBLIC_URL", "http://example.com")
	// On Windows os.UserHomeDir reads USERPROFILE, not HOME: the tests get a
	// home of their own there, so none reaches the person's.
	if runtime.GOOS == "windows" {
		dir, err := os.MkdirTemp("", "micedale-home-")
		if err != nil {
			panic(err)
		}
		for _, k := range []string{"HOME", "USERPROFILE"} {
			os.Setenv(k, dir)
		}
		os.Setenv("APPDATA", filepath.Join(dir, "AppData", "Roaming"))
		os.Setenv("LOCALAPPDATA", filepath.Join(dir, "AppData", "Local"))
	}
	os.Exit(m.Run())
}

// setTestHome points HOME and USERPROFILE (which os.UserHomeDir reads on
// Windows) at dir.
func setTestHome(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
}

// linuxOnly skips on Windows a test of what the GUI does on the Linux machine
// it runs on: stand-ins for lmice written as sh scripts, Unix file modes,
// nginx's settings, the user's D-Bus. The GUI runs on Linux, where these
// tests run for real.
func linuxOnly(t *testing.T, why string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the GUI's Linux side (" + why + "): tested on Linux")
	}
}
