package vault

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Every write of vault.toml goes through ConfigUpdate, which holds
// its lock: no other file of the vault calls writeVaultConfig, and the
// rest of lmice cannot (it is not exported).
func TestVaultConfigIsWrittenOnlyUnderItsLock(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "vaultconfiglock.go" {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if strings.Contains(line, "writeVaultConfig(") && !strings.HasPrefix(line, "func writeVaultConfig(") {
				t.Errorf("%s:%d writes vault.toml outside ConfigUpdate: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}

// vaultConfigTest is a vault set up with work, personal and the agents'
// vault, for a person at a terminal.
func vaultConfigTest(t *testing.T) {
	t.Helper()
	vaultTestSetup(t, true)
	vaultAddTestSecret(t, "seed", "x")
	waitWas := vaultConfigLockWait
	t.Cleanup(func() { vaultConfigLockWait = waitWas })
}

// heldByAnother writes vault.toml's lock as another live process holds it
// (this test's parent).
func heldByAnother(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(vaultConfigLockPath(), []byte(strconv.Itoa(os.Getppid())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A change of vault.toml waits while another lmice changes it, then makes
// its change to what that one wrote: neither is lost (a rekey of several
// vaults setting one's policy while lmice vault agents sets another's).
func TestVaultConfigChangeWaitsAndKeepsTheOther(t *testing.T) {
	vaultConfigTest(t)
	org := Org()
	heldByAnother(t)
	done := make(chan error, 1)
	go func() {
		_, err := vaultSetAgents(org, "ask")
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("vault agents did not wait for the lock: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	// The other lmice's change, then it lets go.
	c, err := ReadConfig()
	if err != nil {
		t.Fatal(err)
	}
	c.Agents["personal"] = "never"
	if err := writeVaultConfig(c); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(vaultConfigLockPath()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("vault agents did not take the lock once it was free")
	}
	c, err = ReadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if c.Agents["personal"] != "never" || c.Agents[org] != "ask" {
		t.Errorf("a change was lost: %v", c.Agents)
	}
	if Exists(vaultConfigLockPath()) {
		t.Error("the lock was left")
	}
}

// Held past the wait: refused, nothing changed, the lock named. Two
// setters in this process run one after the other, each change kept.
func TestVaultConfigLockRefusesAfterItsWait(t *testing.T) {
	vaultConfigTest(t)
	org := Org()
	vaultConfigLockWait = 100 * time.Millisecond
	heldByAnother(t)
	if _, err := vaultSetAgents(org, "never"); err == nil || !strings.Contains(err.Error(), "vault.toml is being changed by another lmice") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("held: %v", err)
	}
	if c, _ := ReadConfig(); c.Agents[org] == "never" {
		t.Error("a refused change was written")
	}
	if err := os.Remove(vaultConfigLockPath()); err != nil {
		t.Fatal(err)
	}
	vaultConfigLockWait = 10 * time.Second
	errs := make(chan error, 2)
	go func() { errs <- vaultConfigSetNever("personal") }()
	go func() { _, err := vaultSetAgents(org, "ask"); errs <- err }()
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if c, _ := ReadConfig(); c.Agents["personal"] != "never" || c.Agents[org] != "ask" {
		t.Errorf("in one process a change was lost: %v", c.Agents)
	}
}

// A lock whose process is gone is taken over.
func TestVaultConfigLockOfAGoneProcessIsTakenOver(t *testing.T) {
	vaultConfigTest(t)
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vaultConfigLockPath(), []byte(strconv.Itoa(cmd.Process.Pid)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vaultConfigLockWait = 2 * time.Second
	if err := vaultConfigSetNever("personal"); err != nil {
		t.Fatal(err)
	}
	if c, _ := ReadConfig(); c.Agents["personal"] != "never" {
		t.Errorf("not written: %v", c.Agents)
	}
}
