package vault

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// A process id that ran and ended: this test binary, run with no test.
func deadPID(t *testing.T) int {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	return cmd.Process.Pid
}

// One writer at a time: a lock another running lmice holds refuses add and
// remove; a lock whose process is gone is taken over; the lock is let go
// after each write.
func TestVaultLockOneWriterAtATime(t *testing.T) {
	vaultTestSetup(t, true)
	vaultAddTestSecret(t, "a", "value-a")
	lock := vaultLockPath("work")
	if Exists(lock) {
		t.Fatal("add left its lock")
	}

	// Held by a process that runs (the one that started this test).
	if err := os.WriteFile(lock, []byte(strconv.Itoa(os.Getppid())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", "work/b", "-y"}, {"remove", "work/a", "-y"}} {
		if _, err := vaultCmd(t, "value-b\n", args...); err == nil || !strings.Contains(err.Error(), "being changed by another lmice") {
			t.Errorf("%v while another lmice holds the lock: %v", args, err)
		}
	}
	secret, _ := Files("work", "a")
	if !Exists(secret) {
		t.Fatal("a refused remove removed the secret")
	}

	// Held by a process that is gone: stale, taken over.
	if err := os.WriteFile(lock, []byte(strconv.Itoa(deadPID(t))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := vaultCmd(t, "value-b\n", "add", "work/b", "-y"); err != nil {
		t.Fatalf("a stale lock: %v", err)
	}
	if Exists(lock) {
		t.Error("the stale lock was not let go after the add")
	}

	// Re-entrant within one process.
	unlock, err := vaultLock("work")
	if err != nil {
		t.Fatal(err)
	}
	if err := Store("work", "c", Payload{Password: "value-c"}, Meta{Kind: "token", Domains: []string{}}); err != nil {
		t.Errorf("a write while this process holds the lock: %v", err)
	}
	if !Exists(lock) {
		t.Error("the inner write let the outer lock go")
	}
	unlock()
	if Exists(lock) {
		t.Error("the lock was not let go")
	}
}

// While a rekey has not finished, every write but the rekey's refuses and
// names the fix.
func TestVaultWritesRefuseDuringARekey(t *testing.T) {
	home := vaultTestSetup(t, true)
	vaultAddTestSecret(t, "a", "value-a")
	keyDir := filepath.Join(home, ".config", "linuxmice", "vault")
	for _, part := range []string{
		filepath.Join(keyDir, "work.rekey-commit"),
		DataDir("work") + ".rekey-new",
		filepath.Join(keyDir, "work.pub.rekey-new.new"),
	} {
		if strings.HasSuffix(part, ".rekey-new") {
			if err := os.MkdirAll(part, 0o700); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(part, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"add", "work/b", "-y"}, {"remove", "work/a", "-y"}, {"ask", "work/a", "on", "-y"}} {
			_, err := vaultCmd(t, "value-b\n", args...)
			if err == nil || !strings.Contains(err.Error(), "a rekey of the work vault has not finished") || !strings.Contains(err.Error(), "lmice vault rekey work --pq -y") {
				t.Errorf("%s there, %v: %v", filepath.Base(part), args, err)
			}
		}
		if Exists(vaultLockPath("work")) {
			t.Errorf("a refused write left the lock (%s)", filepath.Base(part))
		}
		if err := os.RemoveAll(part); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := vaultCmd(t, "value-b\n", "add", "work/b", "-y"); err != nil {
		t.Fatalf("after the rekey's parts are gone: %v", err)
	}
}

// A rekey that stopped before its swap left WritePrivate's .new temporaries
// beside its parts: the next run removes them too.
func TestVaultRekeyRemovesStoppedTemporaries(t *testing.T) {
	home := vaultTestSetup(t, true)
	passphrase := "unused"
	rekeyStandIn(t, &passphrase)
	vaultAddTestSecret(t, "seed", "x")
	org := Org()
	if err := Store(org, "api", Payload{Password: "v"}, Meta{Kind: "token", Domains: []string{}}); err != nil {
		t.Fatal(err)
	}
	keyDir := filepath.Join(home, ".config", "linuxmice", "vault")
	left := []string{
		filepath.Join(keyDir, org+".key.rekey-new.new"),
		filepath.Join(keyDir, org+".pub.rekey-new.new"),
		filepath.Join(keyDir, org+".key.old.rekey-new.new"),
	}
	for _, p := range left {
		if err := os.WriteFile(p, []byte("stale"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	Person = func() bool { return false }
	vaultNewKey = func() ([]byte, error) { return []byte("AGE-SECRET-KEY-PQ-1NEXT"), nil }
	if _, err := vaultCmd(t, "", "rekey", org, "--pq", "-y"); err != nil {
		t.Fatal(err)
	}
	for _, p := range left {
		if Exists(p) {
			t.Errorf("%s was left", filepath.Base(p))
		}
	}
	if Exists(vaultLockPath(org)) {
		t.Error("the rekey left its lock")
	}
}
