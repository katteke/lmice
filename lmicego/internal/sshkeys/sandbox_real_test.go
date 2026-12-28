package sshkeys

// TestSandboxProtectReal drives Protect and the agent on a real Windows, for
// tools/windows-sandbox/keys-protect-real-check.ps1: throwaway keys named by
// LMICE_SANDBOX_KEY1 and LMICE_SANDBOX_KEY2, a throwaway phrase in
// LMICE_SANDBOX_PHRASE. Skipped unless LMICE_SANDBOX_KEYS=1.

import (
	"os"
	"testing"
)

func TestSandboxProtectReal(t *testing.T) {
	if os.Getenv("LMICE_SANDBOX_KEYS") != "1" {
		t.Skip("only in Windows Sandbox, from keys-protect-real-check.ps1")
	}
	phrase := []byte(os.Getenv("LMICE_SANDBOX_PHRASE"))
	for _, p := range []string{os.Getenv("LMICE_SANDBOX_KEY1"), os.Getenv("LMICE_SANDBOX_KEY2")} {
		raw, comment, err := Protect(p, phrase)
		if err != nil {
			t.Fatalf("protect %s: %v", p, err)
		}
		conn, err := DialAgent()
		if err != nil {
			t.Fatalf("agent: %v", err)
		}
		if err := AddToAgent(AgentClient(conn), raw, comment); err != nil {
			t.Fatalf("agent add %s: %v", p, err)
		}
		conn.Close()
		t.Logf("protected and added: %s (%s)", p, comment)
	}
	// keys load's step: each protected key opens with the phrase, not with
	// another, and goes into the agent again over a connection of its own
	for _, p := range []string{os.Getenv("LMICE_SANDBOX_KEY1"), os.Getenv("LMICE_SANDBOX_KEY2")} {
		if _, err := Open(p, []byte("not the phrase")); err != ErrWrongPassphrase {
			t.Fatalf("open %s with another phrase: %v", p, err)
		}
		raw, err := Open(p, phrase)
		if err != nil {
			t.Fatalf("open %s: %v", p, err)
		}
		conn, err := DialAgent()
		if err != nil {
			t.Fatalf("agent: %v", err)
		}
		if err := AddToAgent(AgentClient(conn), raw, "loaded-again"); err != nil {
			t.Fatalf("agent add again %s: %v", p, err)
		}
		conn.Close()
	}
	if _, _, err := Protect(os.Getenv("LMICE_SANDBOX_KEY1"), phrase); err != ErrAlreadyProtected {
		t.Fatalf("a second protect: %v", err)
	}
}
