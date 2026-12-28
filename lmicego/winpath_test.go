package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/platform"
)

// Git Bash's PATH, as a program started from it sees it: Git's POSIX
// layers before System32. Windows' own folders come first, Git's move to
// the end in their order, and nothing is lost.
func TestWindowsOwnPathPutsWindowsFirstAndGitLast(t *testing.T) {
	path := strings.Join([]string{
		`C:\Users\a\bin`,
		`C:\Program Files\Git\ucrt64\bin`,
		`C:\Program Files\Git\usr\local\bin`,
		`C:\Program Files\Git\usr\bin`,
		`C:\Program Files\Git\usr\bin\`,
		`C:\Program Files\OpenSSH`,
		`C:\windows\system32`,
		`C:\windows`,
		`C:\Program Files\Git\cmd`,
		`C:\msys64\mingw64\bin`,
		`C:\Users\a\go\bin`,
		`C:\Program Files\Git\usr\bin\vendor_perl`,
		``,
	}, ";")
	got := strings.Split(windowsOwnPath(path, `C:\WINDOWS`, `C:\Program Files`), ";")
	want := []string{
		`C:\WINDOWS\System32`,
		`C:\WINDOWS`,
		`C:\WINDOWS\System32\Wbem`,
		`C:\WINDOWS\System32\WindowsPowerShell\v1.0`,
		`C:\Program Files\OpenSSH`,
		`C:\WINDOWS\System32\OpenSSH`,
		`C:\Users\a\bin`,
		`C:\Program Files\Git\cmd`,
		`C:\Users\a\go\bin`,
		`C:\Program Files\Git\ucrt64\bin`,
		`C:\Program Files\Git\usr\local\bin`,
		`C:\Program Files\Git\usr\bin`,
		`C:\msys64\mingw64\bin`,
		`C:\Program Files\Git\usr\bin\vendor_perl`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if windowsOwnPath(path, "", `C:\Program Files`) != path {
		t.Error("without SystemRoot the PATH changed")
	}
}

// What lmice starts on this PC, a script's PowerShell included, finds
// System32's whoami, even when the terminal that started lmice put a
// whoami.exe of a POSIX layer first (Git Bash's, which printed nothing for
// /user). Both are empty stand-ins under a stand-in SystemRoot: nothing is
// run, and nothing of this PC is read.
func TestWhatLmiceStartsFindsSystem32sWhoami(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows only")
	}
	root := t.TempDir()
	sys := filepath.Join(root, "Windows", "System32")
	git := filepath.Join(root, "Git", "usr", "bin")
	for _, dir := range []string{sys, git} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "whoami.exe"), nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Windows names its System32 the test's; %SystemRoot% says another.
	folder := windowsFolder
	t.Cleanup(func() { windowsFolder = folder })
	windowsFolder = func(name string) string {
		return map[string]string{"System": sys, "ProgramFiles": filepath.Join(root, "Program Files")}[name]
	}
	t.Setenv("SystemRoot", git)
	t.Setenv("PATH", git+";"+sys)
	if p, _ := exec.LookPath("whoami.exe"); !strings.EqualFold(filepath.Dir(p), git) {
		t.Fatalf("Git's stand-in is not first: %q", p)
	}
	was := platform.NativeWindows
	platform.NativeWindows = true
	t.Cleanup(func() { platform.NativeWindows = was })
	useWindowsOwnPath()
	// runOnce starts argv[0] by exec's lookup; the child inherits PATH.
	cmd := exec.Command("whoami.exe", "/user")
	if !strings.EqualFold(filepath.Dir(cmd.Path), sys) {
		t.Errorf("lmice starts %q", cmd.Path)
	}
	for _, kv := range cmd.Environ() {
		if k, v, _ := strings.Cut(kv, "="); strings.EqualFold(k, "PATH") && !strings.HasPrefix(strings.ToLower(v), strings.ToLower(sys)+";") {
			t.Errorf("the child's PATH starts elsewhere: %q", v)
		}
	}
}
