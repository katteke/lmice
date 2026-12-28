package vault

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// clipStandIn is the clipboard: what was put on it, and what clear finds
// (still held: cleared; copied over: left).
type clipStandIn struct {
	put      []string
	cleared  int
	copiedBy bool
	clearErr error
}

func clipboardStandIn(t *testing.T) *clipStandIn {
	t.Helper()
	c := &clipStandIn{}
	copyWas, readyWas, waitWas, stopWas := clipboardCopy, clipboardReady, vaultCopyWait, vaultCopyStop
	t.Cleanup(func() {
		clipboardCopy, clipboardReady, vaultCopyWait, vaultCopyStop = copyWas, readyWas, waitWas, stopWas
	})
	clipboardReady = func() error { return nil }
	clipboardCopy = func(text []byte) (func() (bool, error), error) {
		c.put = append(c.put, string(text))
		return func() (bool, error) {
			if c.clearErr != nil {
				return false, c.clearErr
			}
			if c.copiedBy {
				return false, nil
			}
			c.cleared++
			return true, nil
		}, nil
	}
	vaultCopyWait = time.Millisecond
	vaultCopyStop = func() (<-chan os.Signal, func()) { return make(chan os.Signal), func() {} }
	return c
}

// copy puts the value on the clipboard and never on the screen, records
// the use (never the value), and clears the clipboard after the wait when
// it still holds the value; something copied since is left.
func TestVaultCopyPutsTheValueOnTheClipboardOnly(t *testing.T) {
	home := vaultTestSetup(t, true)
	clip := clipboardStandIn(t)
	vaultAddTestSecret(t, "pc1", "a-long-password", "--user", "admin")

	out, err := vaultCmd(t, "", "copy", "work/pc1")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "a-long-password") || !strings.Contains(out, "The password of work/pc1 is on the clipboard, not shown") || !strings.Contains(out, "The clipboard is cleared.") {
		t.Errorf("the answer: %q", out)
	}
	if len(clip.put) != 1 || clip.put[0] != "a-long-password" || clip.cleared != 1 {
		t.Errorf("the clipboard: %+v", clip)
	}
	log, _ := os.ReadFile(filepath.Join(home, "audit.jsonl"))
	if !strings.Contains(string(log), "vault.copy") || !strings.Contains(string(log), "the password of work/pc1 given to you") || strings.Contains(string(log), "a-long-password") {
		t.Errorf("the change log: %s", log)
	}
	// A field, here the user name.
	if out, err := vaultCmd(t, "", "copy", "work/pc1:user"); err != nil || strings.Contains(out, "admin") || clip.put[1] != "admin" {
		t.Errorf("the user name: %q %v %v", out, err, clip.put)
	}
	// Something copied since: left as it is.
	clip.copiedBy = true
	if out, err := vaultCmd(t, "", "copy", "work/pc1"); err != nil || !strings.Contains(out, "Something else was copied since") {
		t.Errorf("copied over: %q %v", out, err)
	}
	// Clearing fails: said, as an error.
	clip.copiedBy, clip.clearErr = false, errors.New("held by another program")
	if _, err := vaultCmd(t, "", "copy", "work/pc1"); err == nil || !strings.Contains(err.Error(), "could not be cleared") || !strings.Contains(err.Error(), "copy something else over it now") {
		t.Errorf("a failed clear: %v", err)
	}
}

// Ctrl+C (or the window closing) clears at once, before the wait is over.
func TestVaultCopyClearsAtCtrlC(t *testing.T) {
	vaultTestSetup(t, true)
	clip := clipboardStandIn(t)
	vaultAddTestSecret(t, "pc1", "a-long-password")
	vaultCopyWait = time.Hour
	vaultCopyStop = func() (<-chan os.Signal, func()) {
		c := make(chan os.Signal, 1)
		c <- os.Interrupt
		return c, func() {}
	}
	done := make(chan error, 1)
	go func() {
		_, err := vaultCmd(t, "", "copy", "work/pc1")
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil || clip.cleared != 1 {
			t.Errorf("Ctrl+C: %v, cleared %d", err, clip.cleared)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Ctrl+C did not end the wait")
	}
}

// The window closing clears the clipboard on every system: SIGHUP (a
// terminal on Linux and macOS) is listened for with Ctrl+C and SIGTERM, and
// the listening starts before the value is on the clipboard, so a close
// right after the copy is not missed.
func TestVaultCopyListensForTheWindowClosingBeforeItCopies(t *testing.T) {
	for _, want := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} {
		found := false
		for _, s := range vaultCopySignals {
			found = found || s == want
		}
		if !found {
			t.Errorf("copy does not listen for %v", want)
		}
	}
	vaultTestSetup(t, true)
	clipboardStandIn(t)
	vaultAddTestSecret(t, "pc1", "a-long-password")
	var order []string
	copyWas := clipboardCopy
	clipboardCopy = func(text []byte) (func() (bool, error), error) {
		order = append(order, "copy")
		return copyWas(text)
	}
	vaultCopyStop = func() (<-chan os.Signal, func()) {
		order = append(order, "listen")
		c := make(chan os.Signal, 1)
		c <- syscall.SIGHUP
		return c, func() { order = append(order, "stop listening") }
	}
	if _, err := vaultCmd(t, "", "copy", "work/pc1"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, ", ") != "listen, copy, stop listening" {
		t.Errorf("the order: %v", order)
	}
	// A copy that fails still stops listening.
	order = nil
	clipboardCopy = func([]byte) (func() (bool, error), error) {
		order = append(order, "copy")
		return nil, errors.New("the clipboard program failed; nothing was copied")
	}
	if _, err := vaultCmd(t, "", "copy", "work/pc1"); err == nil || strings.Join(order, ", ") != "listen, copy, stop listening" {
		t.Errorf("a failed copy: %v, the order %v", err, order)
	}
}

// Refused before anything: an agent or a program, -o json, a desktop
// without a clipboard program (before the passphrase is asked), a field
// with nothing in it.
func TestVaultCopyRefusals(t *testing.T) {
	home := vaultTestSetup(t, true)
	passphrase := "the passphrase"
	asked := protectStandIn(t, &passphrase)
	clip := clipboardStandIn(t)
	vaultAddTestSecret(t, "pc1", "a-long-password", "--uses", "none")

	Person = func() bool { return false }
	if _, err := vaultCmd(t, "", "copy", "work/pc1"); err == nil || !strings.Contains(err.Error(), "only for a person at this terminal") {
		t.Errorf("an agent: %v", err)
	}
	Person = func() bool { return true }
	if _, err := vaultCmd(t, "", "copy", "work/pc1", "-o", "json"); err == nil || !strings.Contains(err.Error(), "no -o json") {
		t.Errorf("-o json: %v", err)
	}
	if _, err := vaultCmd(t, "", "copy", "work/pc1:user"); err == nil || !strings.Contains(err.Error(), "has no user name") {
		t.Errorf("no user name: %v", err)
	}
	if len(clip.put) != 0 {
		t.Fatalf("a refusal put something on the clipboard: %v", clip.put)
	}
	log, _ := os.ReadFile(filepath.Join(home, "audit.jsonl"))
	if strings.Contains(string(log), "vault.copy") {
		t.Errorf("a refusal was recorded as a use: %s", log)
	}

	// No clipboard program: refused before a protected vault's passphrase
	// is asked.
	if _, err := vaultCmd(t, "", "protect", "work", "-y"); err != nil {
		t.Fatal(err)
	}
	clipboardReady = func() error { return errors.New("no clipboard program here, so nothing was copied") }
	*asked = 0
	if _, err := vaultCmd(t, "", "copy", "work/pc1"); err == nil || !strings.Contains(err.Error(), "no clipboard program") {
		t.Errorf("no clipboard: %v", err)
	}
	if *asked != 0 {
		t.Errorf("age asked %d times with no clipboard to copy to", *asked)
	}
	// With one, a protected vault asks its passphrase once.
	clipboardReady = func() error { return nil }
	*asked = 0
	if _, err := vaultCmd(t, "", "copy", "work/pc1"); err != nil || *asked != 1 {
		t.Errorf("a protected vault: %v (asked %d)", err, *asked)
	}
}
