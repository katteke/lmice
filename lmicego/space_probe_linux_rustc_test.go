//go:build linux

package main

// Moved from space_test.go: rustcRunning reads Linux's /proc, so the tests
// build for Windows and macOS too.

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Nothing goes from an incremental cache while rustc runs: a process called
// rustc (a copy of sleep, in the temporary folder) holds it.
func TestNoIncrementalCacheGoesWhileRustcRuns(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil || runtime.GOOS != "linux" {
		t.Skip("needs sleep and /proc")
	}
	dir := home(t)
	session := filepath.Join(dir, "Documents/app/target/debug/incremental/app-1")
	write(t, filepath.Join(dir, "Documents/app/Cargo.toml"), 10)
	write(t, filepath.Join(session, "dep-graph.bin"), 10)
	setOld(t, session, 30)
	raw, err := os.ReadFile(sleep)
	if err != nil {
		t.Fatal(err)
	}
	rustc := filepath.Join(t.TempDir(), "rustc")
	if err := os.WriteFile(rustc, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	compiler := exec.Command(rustc, "30")
	if err := compiler.Start(); err != nil {
		t.Fatal(err)
	}
	shellEnv(t, dir, false)
	r := scans(t, false, 14, nowSeconds())
	for _, e := range r.Entries {
		if e.Kind == "cargo-inc" && e.Stale {
			t.Fatalf("an incremental cache counts as unused while rustc runs: %+v", e)
		}
	}
	if text := cleans(t, "Documents/app/target/debug/incremental/app-1"); !strings.Contains(text, "skipped=") || !exists(session) {
		t.Fatalf("%s", text)
	}
	compiler.Process.Kill()
	compiler.Wait()
	// clean looks for any rustc on the machine, so a real build elsewhere
	// keeps the cache too: then the last step cannot be checked here. A
	// build that starts during the clean does the same (a cargo test
	// beside this one's run), so a skipped clean is tried again.
	for try := 1; ; try++ {
		if rustcRunning() {
			t.Skip("another rustc runs on this machine; the removal after it cannot be checked now")
		}
		text := cleans(t, "Documents/app/target/debug/incremental/app-1")
		if strings.Contains(text, "removed=") && !exists(session) {
			return
		}
		if !strings.Contains(text, "skipped=") || try == 3 {
			t.Fatalf("after rustc: %s", text)
		}
	}
}
