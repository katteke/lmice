package main

import (
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func writeNote(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The copy takes notes.md, repos.toml, notes/agents and notes/skills, leaves
// kept copies, caches and the rest of notes/ out, and on the device writes
// what differs, keeping the old file as .bak-DATE, and leaves what is only there.
func TestConfigNotesCopiesTheAgentsNotesAndKeepsWhatDiffers(t *testing.T) {
	from := filepath.Join(t.TempDir(), ".config", "linuxmice")
	writeNote(t, filepath.Join(from, "notes.md"), "# Fleet\n")
	writeNote(t, filepath.Join(from, "repos.toml"), "[repos]\n")
	writeNote(t, filepath.Join(from, "notes", "agents", "AGENTS.md"), "rules v2\n")
	writeNote(t, filepath.Join(from, "notes", "agents", "AGENTS.md.bak-2026-01-01"), "old\n")
	writeNote(t, filepath.Join(from, "notes", "agents", "hooks", "__pycache__", "x.pyc"), "cache")
	writeNote(t, filepath.Join(from, "notes", "skills", "writer", "SKILL.md"), "skill\n")
	writeNote(t, filepath.Join(from, "notes", "docs", "report.md"), "stays here\n")
	writeNote(t, filepath.Join(from, "lmice.toml"), "[fleet]\n")

	files, err := notesFiles(from)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"notes.md", "notes/agents/AGENTS.md", "notes/skills/writer/SKILL.md", "repos.toml"}
	if !reflect.DeepEqual(files, want) {
		t.Fatalf("files %v, want %v", files, want)
	}
	archive, size, err := notesArchive(from, files)
	if err != nil || size != int64(len("# Fleet\nrules v2\nskill\n[repos]\n")) {
		t.Fatalf("archive: %d bytes, %v", size, err)
	}

	// The device: an older AGENTS.md, notes.md the same, a file of its own.
	device := t.TempDir()
	to := filepath.Join(device, ".config", "linuxmice")
	writeNote(t, filepath.Join(to, "notes.md"), "# Fleet\n")
	writeNote(t, filepath.Join(to, "notes", "agents", "AGENTS.md"), "rules v1\n")
	writeNote(t, filepath.Join(to, "notes", "agents", "mine.md"), "its own\n")
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(shellBlock(notesCopyScript(archive, "2026-01-02")))
	cmd.Env = append(os.Environ(), "HOME="+device, "TMPDIR="+t.TempDir())
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	wrote, same, failed := notesCounts(string(raw))
	if wrote != 3 || same != 1 || len(failed) != 0 {
		t.Fatalf("wrote %d same %d failed %v: %s", wrote, same, failed, raw)
	}
	for path, text := range map[string]string{
		"repos.toml":                            "[repos]\n",
		"notes/agents/AGENTS.md":                "rules v2\n",
		"notes/agents/AGENTS.md.bak-2026-01-02": "rules v1\n",
		"notes/agents/mine.md":                  "its own\n",
		"notes/skills/writer/SKILL.md":          "skill\n",
	} {
		got, err := os.ReadFile(filepath.Join(to, filepath.FromSlash(path)))
		if err != nil || string(got) != text {
			t.Errorf("%s: %q %v, want %q", path, got, err, text)
		}
	}
	if _, err := os.Stat(filepath.Join(to, "notes", "docs")); !os.IsNotExist(err) {
		t.Errorf("notes/docs reached the device: %v", err)
	}
	// The device is a Linux or macOS one, where the copy's umask keeps the
	// files its account's own; a Windows PC's files carry no such mode (Go
	// shows every one as -rw-rw-rw-), so only there is it not asked.
	if runtime.GOOS == "windows" {
		return
	}
	if info, err := os.Stat(filepath.Join(to, "notes", "skills", "writer", "SKILL.md")); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Errorf("a copied file is readable by others: %v %v", info.Mode(), err)
	}
}

func TestConfigNotesSkipsMissingReposToml(t *testing.T) {
	from := filepath.Join(t.TempDir(), ".config", "linuxmice")
	writeNote(t, filepath.Join(from, "notes.md"), "# Fleet\n")
	writeNote(t, filepath.Join(from, "notes", "agents", "AGENTS.md"), "rules\n")

	files, err := notesFiles(from)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"notes.md", "notes/agents/AGENTS.md"}
	if !reflect.DeepEqual(files, want) {
		t.Fatalf("files %v, want %v", files, want)
	}
}

func TestConfigNotesNeedsOneOtherDevice(t *testing.T) {
	if err := configNotes(cli.Options{}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "-d DEVICE") {
		t.Fatalf("no -d: %v", err)
	}
}

func TestConfigNotesFollowsSymlinkedParts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks require privilege on Windows")
	}
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "fleet-notes")
	writeNote(t, filepath.Join(repo, "notes.md"), "# Linked fleet\n")
	writeNote(t, filepath.Join(repo, "agents", "AGENTS.md"), "linked rules\n")
	writeNote(t, filepath.Join(repo, "agents", "sub", "OPEN.md"), "open list\n")
	writeNote(t, filepath.Join(repo, "agents", "AGENTS.md.bak-2026-01-01"), "old\n")
	writeNote(t, filepath.Join(repo, "agents", ".git", "config"), "[core]\n")
	writeNote(t, filepath.Join(repo, "agents", "__pycache__", "x.pyc"), "cache")
	shared := filepath.Join(tmp, "shared.md")
	writeNote(t, shared, "shared note\n")
	if err := os.Symlink(shared, filepath.Join(repo, "agents", "shared.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(tmp, "does-not-exist"), filepath.Join(repo, "agents", "broken.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(repo, "agents"), filepath.Join(repo, "agents", "loop")); err != nil {
		t.Fatal(err)
	}

	base := filepath.Join(tmp, ".config", "linuxmice")
	if err := os.MkdirAll(filepath.Join(base, "notes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(repo, "notes.md"), filepath.Join(base, "notes.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(tmp, "missing-repos.toml"), filepath.Join(base, "repos.toml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(repo, "agents"), filepath.Join(base, "notes", "agents")); err != nil {
		t.Fatal(err)
	}

	files, err := notesFiles(base)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"notes.md",
		"notes/agents/AGENTS.md",
		"notes/agents/shared.md",
		"notes/agents/sub/OPEN.md",
	}
	if !reflect.DeepEqual(files, want) {
		t.Fatalf("files %v, want %v", files, want)
	}
	wantSize := int64(len("# Linked fleet\nlinked rules\nshared note\nopen list\n"))
	archive, size, err := notesArchive(base, files)
	if err != nil || len(archive) == 0 || size != wantSize {
		t.Fatalf("archive: %d bytes (want %d), err=%v", size, wantSize, err)
	}
}
