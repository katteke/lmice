package vault

// lmice vault copy VAULT/NAME[:field]: a value on the clipboard, never on
// the screen, for a person at this terminal (an agent or a program is
// refused, as for show). It stays there 30 seconds, then is cleared if the
// clipboard still holds it; Ctrl+C or the window closing clears it sooner.
// On Windows it is kept out of clipboard history and the cloud clipboard
// (vaultclip_windows.go); elsewhere the desktop's clipboard program puts it
// there (vaultclip_other.go), and without one copy is refused.
//
// Why: show prints the value in the terminal, where it stays in the
// window's scrollback and can be seen over a shoulder or in a screen share;
// a person who only pastes it needs neither.

import (
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// vaultCopyWait is how long a copied value stays on the clipboard (a
// variable: a test does not wait).
var vaultCopyWait = 30 * time.Second

// vaultCopySignals end the wait early and clear the clipboard: Ctrl+C;
// the window closing, which is SIGHUP for a terminal on Linux and macOS
// (else wl-copy or xclip keeps serving the value after lmice is gone) and
// SIGTERM for a console on Windows (Go gives its close so); and a plain
// kill. SIGHUP is never sent on Windows, where listening for it is
// harmless.
var vaultCopySignals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}

// vaultCopyStop listens for vaultCopySignals. A variable: a test sends one.
var vaultCopyStop = func() (<-chan os.Signal, func()) {
	c := make(chan os.Signal, 1)
	signal.Notify(c, vaultCopySignals...)
	return c, func() { signal.Stop(c) }
}

// vaultCopy is `lmice vault copy VAULT/NAME[:field]`.
func vaultCopy(opts cli.Options, spec string, out io.Writer) error {
	if !Person() {
		return errors.New("copy puts a value on the clipboard only for a person at this terminal; agents use lmice vault run or lmice vault http (the value stays out of their output); nothing was copied")
	}
	if opts.JSON {
		return cli.UsageError("lmice vault copy is for a person at a terminal, so it takes no -o json")
	}
	v, name, which, err := Spec(spec)
	if err != nil {
		return err
	}
	// Before the passphrase is asked: no clipboard, nothing opened.
	if err := clipboardReady(); err != nil {
		return err
	}
	value, err := vaultValue(v, name, which)
	if err != nil {
		return err
	}
	what := map[string]string{"user": "the user name", "code": "the current one-time code", "totp": "the one-time code secret", "note": "the note"}[which]
	if what == "" {
		what = "the password"
	}
	if value == "" {
		return fmt.Errorf("%s/%s has no %s to copy; nothing was copied", v, name, what[len("the "):])
	}
	if err := vaultRecordUse("copy", v, name, which); err != nil {
		return err
	}
	text := []byte(value)
	defer Wipe(text)
	// Listening before the copy: a window closed the moment the value is
	// on the clipboard still clears it, rather than ending lmice by the
	// signal's default and leaving the value there.
	stop, done := vaultCopyStop()
	defer done()
	clear, err := clipboardCopy(text)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%s of %s/%s is on the clipboard, not shown. It is cleared in %d seconds if the clipboard still holds it (Ctrl+C clears it now): keep this window open until then.\n", upperWord(what), v, name, int(vaultCopyWait/time.Second))
	timer := time.NewTimer(vaultCopyWait)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-stop:
	}
	cleared, err := clear()
	if err != nil {
		return fmt.Errorf("the clipboard could not be cleared (%v): it may still hold %s of %s/%s, so copy something else over it now", err, what, v, name)
	}
	if cleared {
		_, err = fmt.Fprintln(out, "The clipboard is cleared.")
	} else {
		_, err = fmt.Fprintln(out, "Something else was copied since, so the clipboard is left as it is.")
	}
	return err
}

// upperWord is text with its first letter upper case (ASCII).
func upperWord(text string) string {
	if text == "" || text[0] < 'a' || text[0] > 'z' {
		return text
	}
	return string(text[0]-'a'+'A') + text[1:]
}
