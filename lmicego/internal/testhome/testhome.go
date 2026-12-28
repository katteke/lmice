// Package testhome gives a test binary a home of its own, so a test that
// sets none still reaches nothing of the person's: the profile, its XDG and
// AppData folders, lmice's settings and state, the fleet's list and its
// key. Each package's TestMain calls Throwaway first; only tests import it.
//
// 2026-12-11: on Linux the tests ran with the person's real home, and a test
// that set no home of its own read the owner's real fleet and sent a status
// script to a real server over SSH.
package testhome

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Switches are the environment variables that choose which tests run (live
// tests, PowerShell's): kept when the rest of lmice's are dropped.
var Switches = map[string]bool{
	"LMICE_LIVE_TESTS":      true,
	"LMICE_PWSH_TESTS_HERE": true,
	"LMICE_REQUIRE_PWSH":    true,
}

// Marker names the throwaway home in a test binary's environment, for the
// test binaries its tests start again. Not an LMICE_ name: Throwaway drops
// those.
const Marker = "GO_TEST_THROWAWAY_HOME"

// Throwaway makes dir/home the home of the test binary and returns it:
//   - Go's build cache, module cache and go env file, and Rust's cargo and
//     rustup folders, stay where they were (named outright when unset), so a
//     test that runs go or cargo does not start from nothing;
//   - what the shell that started the tests set for lmice (LMICE_* and
//     LINUXMICE_*: a fleet folder, a broker, a log) is dropped, but for the
//     Switches; a test that needs one sets its own;
//   - HOME and USERPROFILE are dir/home, and the XDG folders are unset, so
//     they are the home's (as the XDG spec says of an empty one);
//   - on Windows, APPDATA and LOCALAPPDATA are under it, and TMP and TEMP
//     are dir/tmp (a test that set TMPDIR alone once left files in the
//     person's %TEMP%).
//
// A test binary a test started again (os.Args[0], a helper or stand-in)
// inherits the test's environment, already its own: there Throwaway changes
// nothing and reports false.
func Throwaway(dir string) (home string, fresh bool) {
	if os.Getenv(Marker) != "" {
		return os.Getenv("HOME"), false
	}
	keep := map[string]string{}
	if c, err := os.UserCacheDir(); err == nil {
		keep["GOCACHE"] = filepath.Join(c, "go-build")
	}
	if c, err := os.UserConfigDir(); err == nil {
		keep["GOENV"] = filepath.Join(c, "go", "env")
	}
	if h, err := os.UserHomeDir(); err == nil {
		keep["GOPATH"] = filepath.Join(h, "go")
		keep["CARGO_HOME"] = filepath.Join(h, ".cargo")
		keep["RUSTUP_HOME"] = filepath.Join(h, ".rustup")
	}
	for k, v := range keep {
		if os.Getenv(k) == "" {
			os.Setenv(k, v)
		}
	}
	if os.Getenv("GOMODCACHE") == "" {
		gopath := filepath.SplitList(os.Getenv("GOPATH"))
		if len(gopath) > 0 && gopath[0] != "" {
			os.Setenv("GOMODCACHE", filepath.Join(gopath[0], "pkg", "mod"))
		}
	}
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if (strings.HasPrefix(k, "LMICE_") || strings.HasPrefix(k, "LINUXMICE_")) && !Switches[k] {
			os.Unsetenv(k)
		}
	}
	home = filepath.Join(dir, "home")
	set := map[string]string{"HOME": home, "USERPROFILE": home, Marker: home}
	if runtime.GOOS == "windows" {
		set["APPDATA"] = filepath.Join(home, "AppData", "Roaming")
		set["LOCALAPPDATA"] = filepath.Join(home, "AppData", "Local")
		set["TMP"] = filepath.Join(dir, "tmp")
		set["TEMP"] = filepath.Join(dir, "tmp")
	}
	for k, v := range set {
		if err := os.MkdirAll(v, 0o755); err != nil {
			panic(err)
		}
		os.Setenv(k, v)
	}
	for _, k := range []string{"XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"} {
		os.Unsetenv(k)
	}
	return home, true
}
