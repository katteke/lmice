package vault

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWhoAsksBlocksAgentShellEvenInPTY(t *testing.T) {
	oldStdin, oldStderr := stdinTerminal, stderrTerminal
	t.Cleanup(func() {
		stdinTerminal, stderrTerminal = oldStdin, oldStderr
	})
	stdinTerminal = func() bool { return true }
	stderrTerminal = func() bool { return true }

	for _, env := range []string{"CLAUDECODE", "CODEX_SANDBOX", "CODEX_THREAD_ID", "OPENCODE"} {
		t.Run(env, func(t *testing.T) {
			for _, k := range []string{"CLAUDECODE", "CODEX_SANDBOX", "CODEX_THREAD_ID", "OPENCODE", "LMICE_VIA", "LMICE_GUI_PROOF"} {
				t.Setenv(k, "")
				os.Unsetenv(k)
			}
			t.Setenv(env, "1")
			if got := whoAsks(); got != askAgent {
				t.Fatalf("whoAsks() with %s=1 in PTY = %v, want askAgent", env, got)
			}
		})
	}
	t.Run("unproven LMICE_VIA cannot escalate via PTY", func(t *testing.T) {
		for _, k := range []string{"CLAUDECODE", "CODEX_SANDBOX", "CODEX_THREAD_ID", "OPENCODE", "LMICE_GUI_PROOF"} {
			t.Setenv(k, "")
			os.Unsetenv(k)
		}
		t.Setenv("LMICE_VIA", "gui")
		if got := whoAsks(); got != askAgent {
			t.Fatalf("whoAsks() with unproven LMICE_VIA=gui in PTY = %v, want askAgent", got)
		}
	})
}

func TestLinuxRecipientAcceptsPostQuantumKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	dir := KeyDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// A syntactically valid post-quantum recipient (age1pq1... is > 64 chars).
	pqPub := "age1pq1" + strings.Repeat("q", 100)
	if err := os.WriteFile(PubPath("work"), []byte(pqPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := linuxRecipient("work")
	if err != nil {
		t.Fatalf("linuxRecipient(work) with PQ key failed: %v", err)
	}
	if got != pqPub {
		t.Fatalf("linuxRecipient(work) = %q, want %q", got, pqPub)
	}
}
