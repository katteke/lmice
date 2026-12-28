package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The account's own look (kindhere) answers as kindof, which runs ls for
// every path: nothing there, one file, one folder, a link (to a file and
// broken), and several there, where ls's sorted first one counts (b/file
// is a file, a is a folder: a comes first).
func TestThePresenceLookAnswersAsLsWithoutRunningIt(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	write(t, filepath.Join(dir, "b/file"), 1)
	write(t, filepath.Join(dir, "a/x"), 1)
	if err := os.Symlink(filepath.Join(dir, "b/file"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "nowhere"), filepath.Join(dir, "broken")); err != nil {
		t.Fatal(err)
	}
	cases := [][]string{{"none"}, {"b/file"}, {"a"}, {"link"}, {"broken"}, {"b/file", "a"}, {"none", "b/file", "none2"}, {"*"}}
	var script strings.Builder
	script.WriteString(presenceScript(nil))
	for _, c := range cases {
		args := ""
		for _, a := range c {
			args += " " + shellQuote(filepath.Join(dir, a))
		}
		script.WriteString("kindhere" + args + "; printf '%s=%s\\n' \"$lk_k\" \"$(kindof" + args + ")\"\n")
	}
	out := runScripts(t, script.String())
	lines := strings.Split(strings.TrimSpace(out), "\n")
	want := []string{"=", "file=file", "dir=dir", "dir=dir", "dir=dir", "dir=dir", "file=file", "="}
	if len(lines) != len(want) {
		t.Fatalf("%q", out)
	}
	for i, l := range lines {
		if l != want[i] {
			t.Errorf("%v: kindhere=kindof %q, want %q", cases[i], l, want[i])
		}
	}
}
