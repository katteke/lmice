//go:build !windows

// The vault on Linux (RunLinux, handed over by the Rust lmice). lmice.exe
// answers vault itself (vault.Run, main.go), so these tests, with their
// Unix file modes and the Rust lmice's recorded answers, do not run there.

package vault

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A target is a line in a settings file or a whole file, and nothing a
// shell could misread (vault.rs's a_target_is_a_line_or_a_whole_file).
func TestTargetIsALineOrAWholeFile(t *testing.T) {
	for text, want := range map[string][3]string{
		"server1:~/app/.env:API_TOKEN":       {"server1", "~/app/.env", "API_TOKEN"},
		"server1:/etc/credstore/app/api-key": {"server1", "/etc/credstore/app/api-key", ""},
	} {
		device, file, key, err := parseTarget(text)
		if err != nil || [3]string{device, file, key} != want {
			t.Errorf("%s: %q %q %q %v", text, device, file, key, err)
		}
	}
	for _, wrong := range []string{"server1", "server 1:/etc/x", ".hidden:/etc/x", ":/etc/x", "server1:etc/x", "server1:~x", "server1:/etc/../root/x", "server1:/etc/it's", "server1:/etc/\"x\"", "server1:/etc/x\ny", "server1:/etc/credstore/", "server1:/etc/x:", "server1:/etc/x:lower", "server1:/etc/x:A-B"} {
		if _, _, _, err := parseTarget(wrong); err == nil {
			t.Errorf("%q is taken", wrong)
		}
	}
}

// The whole-file write, run here: the file becomes the value exactly (no
// newline added), an old file is kept as .bak-rotate-* and its mode stays,
// a new one is 0600, the restart runs after the write, and a folder the
// login may not write goes through sudo -n (a stand-in sudo here that
// stands for root) with the value on stdin, never in an argument (vault.rs's
// a_whole_file_target_is_written_exactly).
func TestWholeFileTargetIsWrittenExactly(t *testing.T) {
	root := t.TempDir()
	bin, open, closed := filepath.Join(root, "bin"), filepath.Join(root, "open"), filepath.Join(root, "closed")
	for _, dir := range []string{bin, open, closed} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	log := filepath.Join(root, "sudo.log")
	sudo := "#!/bin/sh\n[ -n \"${REFUSE:-}\" ] && exit 1\n[ \"$1\" = -n ] && shift\necho \"$*\" >> '" + log + "'\nchmod u+w '" + closed + "'\nexec \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "sudo"), []byte(sudo), 0o755); err != nil {
		t.Fatal(err)
	}
	path := bin + ":" + os.Getenv("PATH")
	value := "s3cret-whole\nsecond line"
	write := func(file, restart string, refuse bool) (bool, string) {
		script := wholeFileScript(vaultTarget{Device: "here", File: file, Restart: restart})
		if strings.Contains(script, value) {
			t.Fatal("the value is in the script")
		}
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = append(os.Environ(), "PATH="+path)
		if refuse {
			cmd.Env = append(cmd.Env, "REFUSE=1")
		}
		cmd.Stdin = strings.NewReader(value)
		out, err := cmd.CombinedOutput()
		return err == nil, string(out)
	}
	mode := func(file string) os.FileMode {
		info, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	read := func(file string) string {
		raw, _ := os.ReadFile(file)
		return string(raw)
	}
	backups := func(dir string) []string {
		var kept []string
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if strings.Contains(e.Name(), ".bak-rotate-") {
				kept = append(kept, read(filepath.Join(dir, e.Name())))
			}
		}
		return kept
	}

	// An existing file keeps its mode; the old content is kept.
	existing := filepath.Join(open, "api-key")
	os.WriteFile(existing, []byte("old-value\n"), 0o640)
	os.Chmod(existing, 0o640)
	after := filepath.Join(root, "after")
	if ok, said := write(existing, "cp '"+existing+"' '"+after+"'", false); !ok || !strings.Contains(said, "written") {
		t.Fatal(said)
	}
	if read(existing) != value || mode(existing) != 0o640 {
		t.Fatalf("%q %v", read(existing), mode(existing))
	}
	if kept := backups(open); len(kept) != 1 || kept[0] != "old-value\n" {
		t.Fatalf("%q", kept)
	}
	if fileExists(existing + ".lmice-new") {
		t.Fatal("the new file was left")
	}
	// The restart ran after the write: it saw the new content.
	if read(after) != value {
		t.Fatalf("the restart saw %q", read(after))
	}

	// A new file is 0600.
	fresh := filepath.Join(open, "new-key")
	if ok, said := write(fresh, "", false); !ok || read(fresh) != value || mode(fresh) != 0o600 {
		t.Fatalf("%s %q %v", said, read(fresh), mode(fresh))
	}

	// No folder: refused, nothing made.
	if ok, said := write(filepath.Join(root, "none", "key"), "", false); ok || !strings.Contains(said, "no folder") || strings.Contains(said, "written") {
		t.Fatal(said)
	}
	if fileExists(filepath.Join(root, "none")) {
		t.Fatal("the folder was made")
	}

	// A symbolic link is not written through.
	os.Symlink(existing, filepath.Join(open, "link"))
	if ok, said := write(filepath.Join(open, "link"), "", false); ok || !strings.Contains(said, "not a regular file") || read(existing) != value {
		t.Fatal(said)
	}

	// A folder the login may not write: through sudo -n. As root every
	// folder is writable and sudo is never asked.
	if os.Geteuid() != 0 {
		os.Chmod(closed, 0o500)
		defer os.Chmod(closed, 0o700)
		held := filepath.Join(closed, "key")
		if ok, said := write(held, "", true); ok || !strings.Contains(said, "sudo -n was refused") || fileExists(held) {
			t.Fatal(said)
		}
		if ok, said := write(held, "", false); !ok || !strings.Contains(said, "written") || read(held) != value || mode(held) != 0o600 {
			t.Fatalf("%s %q", said, read(held))
		}
		asked := read(log)
		if !strings.Contains(asked, "lmice-write") || !strings.Contains(asked, held) || strings.Contains(asked, "s3cret") {
			t.Fatal(asked)
		}
	}
}
