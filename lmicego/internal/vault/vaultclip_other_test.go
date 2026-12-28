//go:build !windows

package vault

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The clipboard program gets the value on its stdin, never in its
// arguments; clear empties it only while it still holds the value; and no
// program at all is refused, naming the ones lmice uses.
func TestClipboardProgramPutsChecksAndClears(t *testing.T) {
	dir := t.TempDir()
	board := filepath.Join(dir, "board")
	args := filepath.Join(dir, "args")
	was := clipboardTool
	t.Cleanup(func() { clipboardTool = was })
	clipboardTool = func() (clipTool, error) {
		return clipTool{
			put:   []string{"sh", "-c", `printf '%s\n' "$*" >> "$1"; cat > "$2"`, "sh", args, board},
			paste: []string{"cat", board},
		}, nil
	}
	clear, err := clipboardCopy([]byte("s3cret value"))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(board); string(got) != "s3cret value" {
		t.Fatalf("the clipboard holds %q", got)
	}
	if got, _ := os.ReadFile(args); strings.Contains(string(got), "s3cret") {
		t.Errorf("the value was in the program's arguments: %q", got)
	}
	if cleared, err := clear(); err != nil || !cleared {
		t.Fatalf("clear: %v %v", cleared, err)
	}
	if got, _ := os.ReadFile(board); len(got) != 0 {
		t.Errorf("after clear the clipboard holds %q", got)
	}

	// Copied over since: left.
	clear, err = clipboardCopy([]byte("s3cret value"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(board, []byte("something else"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cleared, err := clear(); err != nil || cleared {
		t.Errorf("copied over: %v %v", cleared, err)
	}
	if got, _ := os.ReadFile(board); string(got) != "something else" {
		t.Errorf("something copied since was changed: %q", got)
	}

	// Not read back (the paste program fails): an error, never "copied
	// over", and the value is left for the person to copy over.
	clipboardTool = func() (clipTool, error) {
		return clipTool{
			put:   []string{"sh", "-c", `cat > "$1"`, "sh", board},
			paste: []string{"sh", "-c", "exit 1"},
		}, nil
	}
	clear, err = clipboardCopy([]byte("s3cret value"))
	if err != nil {
		t.Fatal(err)
	}
	if cleared, err := clear(); err == nil || cleared || !strings.Contains(err.Error(), "could not read the clipboard back") {
		t.Errorf("a failed read back: %v %v", cleared, err)
	}

	// No program: refused, naming them.
	clipboardTool = was
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("DISPLAY", "")
	t.Setenv("PATH", dir)
	if err := clipboardReady(); err == nil || !strings.Contains(err.Error(), "wl-copy") || !strings.Contains(err.Error(), "xclip") || !strings.Contains(err.Error(), "nothing was copied") {
		t.Errorf("no clipboard program: %v", err)
	}
}
