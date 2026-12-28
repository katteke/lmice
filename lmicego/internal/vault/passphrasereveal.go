package vault

// Showing a generated passphrase once, and clearing it after.
//
// Why: a terminal is not only the person's. A coding agent can read the
// terminal panel of the app it runs in (Claude's desktop app gives it the
// panel's text), and a terminal's scrollback keeps every line until it is
// closed. A passphrase printed there is readable by the agent and by
// whoever scrolls back later. So the passphrase is never printed in the
// terminal that ran the command, where a window of its own can be opened:
//
//   - On Windows, lmice starts itself in a new console window
//     (`lmice vault passphrase --show-once HANDLE`), hands it the text through
//     an inherited pipe (never a command line or an environment), and waits.
//     That window shows the passphrase, waits for Enter, clears itself and
//     closes; the calling terminal says only that a window opened.
//   - On Linux and macOS, a terminal emulator of the desktop cannot be handed
//     a pipe the same way on every system, so the passphrase is shown in the
//     calling terminal; after Enter the screen and its scrollback are cleared
//     (ESC[2J ESC[3J ESC[H) before anything else is asked.
//
// Either way the screen that showed it is cleared after Enter. What a
// clearing cannot undo: a terminal that logs its output to a file, a screen
// recorder, and an agent that read the screen while it showed; hence the
// window of its own where there is one.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
)

// passphraseClear clears the screen and its scrollback, cursor home.
const passphraseClear = "\x1b[2J\x1b[3J\x1b[H"

// passphraseEnter is what the screen that shows a passphrase asks last.
const passphraseEnter = "Press Enter once it is stored: this screen is then cleared."

// passphraseReveal shows text, which holds a passphrase, to the person once
// and clears it after Enter; screen is the calling terminal. A variable: a
// test is the person and opens no window.
var passphraseReveal = revealOnce

// readEnter reads up to the end of a line, one byte at a time, so nothing
// typed after it is taken from the next reader.
func readEnter(r io.Reader) error {
	b := make([]byte, 1)
	for {
		n, err := r.Read(b)
		if n == 1 && b[0] == '\n' {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// revealHere shows text on screen, waits for Enter on in, and clears the
// screen and its scrollback.
func revealHere(screen io.Writer, in io.Reader, text []byte) error {
	if _, err := screen.Write(text); err != nil {
		return err
	}
	fmt.Fprintf(screen, "\n%s ", passphraseEnter)
	err := readEnter(in)
	// Cleared even when the read failed: the text is not left on screen.
	fmt.Fprint(screen, passphraseClear)
	return err
}

// vaultShowOnce is `lmice vault passphrase --show-once HANDLE`, run by lmice
// itself in a window of its own: it reads the text from the inherited pipe,
// shows it in this console, waits for Enter, clears it and ends.
func vaultShowOnce(handle string) error {
	in, out, err := revealConsole()
	if err != nil {
		return err
	}
	defer in.Close()
	defer out.Close()
	pipe, err := inheritedPipe(handle)
	if err != nil {
		fmt.Fprintf(out, "lmice: %v\n", err)
		return err
	}
	text, err := io.ReadAll(io.LimitReader(pipe, 64<<10))
	pipe.Close()
	defer Wipe(text)
	if err != nil || len(text) == 0 {
		err = errors.Join(err, errors.New("nothing to show came through the pipe"))
		fmt.Fprintf(out, "lmice: %v\n", err)
		return err
	}
	return revealHere(out, bufio.NewReader(in), text)
}

// errNoShowOnce: --show-once is lmice's own, on Windows.
var errNoShowOnce = cli.UsageError("--show-once is lmice's own, run by lmice vault passphrase and --generate in a window of their own on Windows")
