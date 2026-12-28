//go:build linux

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/cli"
)

func TestOutsiderRoundTrip(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	project := filepath.Join(base, "project")
	for _, p := range []string{filepath.Join(home, ".codex"), project} {
		if err := os.MkdirAll(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("PATH", base+":/usr/bin:/bin")
	t.Setenv("CODEX_THREAD_ID", "parent")
	t.Chdir(project)
	script := `#!/bin/sh
set -eu
test -z "${CODEX_THREAD_ID:-}"
test -L "$CODEX_HOME/auth.json"
test ! -e "$HOME/.codex/AGENTS.md"
test ! -e AGENTS.md
case "$*" in *--ignore-user-config*--ignore-rules*--disable\ hooks*--disable\ plugins*--disable\ apps*) ;; *) exit 2;; esac
id=11111111-1111-1111-1111-111111111111
case "$(cat)" in
 review) test "$(cat f)" = before;;
 fix) case "$*" in *"resume $id -"*) echo after >f;; *) exit 3;; esac;;
 wrong) id=22222222-2222-2222-2222-222222222222;;
 fail) exit 1;;
 *) exit 4;;
esac
echo "{\"type\":\"thread.started\",\"thread_id\":\"$id\"}"
echo '{"type":"item.completed","item":{"type":"agent_message","phase":"final_answer","text":"answer"}}'
echo '{"type":"turn.completed"}'
`
	for path, body := range map[string]string{filepath.Join(base, "codex"): script, filepath.Join(home, ".codex", "auth.json"): "{}", "f": "before", "AGENTS.md": "private"} {
		if err := os.WriteFile(path, []byte(body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	run := func(prompt string, ok bool, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		err := runOutsider(cli.Options{Rest: append([]string{"outsider"}, args...), Yes: true}, strings.NewReader(prompt), &out)
		if ok != (err == nil) {
			t.Fatalf("%v: %v %s", args, err, out.String())
		}
		return out.String()
	}
	run("review", false, "new", "--file", "AGENTS.md")
	run("review", false, "new", "--file", "../home/.codex/auth.json")
	if err := os.Symlink("f", "link"); err != nil {
		t.Fatal(err)
	}
	run("review", false, "new", "--file", "link")
	run("review", true, "new", "--file", "f")
	root, _ := outsiderRoot(false)
	dir, err := outsiderPath(root, "latest")
	if err != nil {
		t.Fatal(err)
	}
	id := filepath.Base(dir)
	run("", false, "read", id, "--phone")
	run("", false, "read", "../"+id)
	auth := filepath.Join(dir, "config", "auth.json")
	if err = os.Symlink(filepath.Join(home, ".codex", "auth.json"), auth); err != nil {
		t.Fatal(err)
	}
	lock, err := outsiderLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	run("fix", false, "resume", id)
	lock.Close()
	run("fix", true, "resume", id)
	if !strings.Contains(run("", true, "read", "latest"), "answer") {
		t.Fatal("lost result")
	}
	for name, want := range map[string]string{"f": "before", filepath.Join(dir, "work", "f"): "after\n"} {
		data, err := os.ReadFile(name)
		if err != nil || string(data) != want {
			t.Fatal(name, err)
		}
	}
	run("wrong", false, "resume", id)
	run("fail", false, "resume", id)
	if _, err := os.Lstat(filepath.Join(dir, "config", "auth.json")); !os.IsNotExist(err) {
		t.Fatal("auth reference left behind")
	}
	if err := outsiderQueue(dir, "fix", true); err != nil {
		t.Fatal(err)
	}
	if err := outsiderQueue(dir, "fix", true); err == nil {
		t.Fatal("accepted concurrent turn")
	}
}

func TestOutsiderPhoneBoundary(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	root, _ := outsiderRoot(true)
	dir, err := outsiderNew(root, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	id := filepath.Base(dir)
	if err = writeFileAtomic(filepath.Join(dir, "result"), []byte("hello")); err != nil {
		t.Fatal(err)
	}
	got, err := outsiderPhone(context.Background(), "read", id, "")
	if err != nil || !strings.Contains(got, "hello") {
		t.Fatal(got, err)
	}
	if _, err = outsiderPhone(context.Background(), "read", "../"+id, ""); err == nil {
		t.Fatal("accepted traversal")
	}
}

func TestOutsiderQueueClearsPreviousResult(t *testing.T) {
	root := t.TempDir()
	dir, err := outsiderNew(root, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "result"), []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = outsiderQueue(dir, "test", false); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(filepath.Join(dir, "pending")); err != nil {
		t.Fatal(err)
	}
	if got, err := outsiderRead(dir); err == nil || got != "" {
		t.Fatal("old answer exposed")
	}
}
