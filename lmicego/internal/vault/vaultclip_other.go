//go:build !windows

package vault

// lmice vault copy's clipboard on Linux and macOS: the desktop's own
// program, the value on its standard input, never on a command line:
// pbcopy on macOS, wl-copy (wl-clipboard) on Wayland, xclip on X11. Whether
// the clipboard still holds the value is read back with pbpaste, wl-paste
// or xclip -o and compared in memory, then wiped. A clipboard manager of
// the desktop may keep its own copy: these programs have no way to ask it
// not to (pbcopy cannot mark it concealed, so Universal Clipboard may send
// it to the account's other Apple devices; KDE's Klipper password hint is
// not set).

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"os"
	"os/exec"
	"runtime"
)

// clipTool is the clipboard's programs here: put (text on stdin), read
// back, and clear (nil: put with no text).
type clipTool struct {
	put, paste, clear []string
}

// clipboardTool finds this desktop's clipboard program (a variable: a test
// has none, or a stand-in).
var clipboardTool = func() (clipTool, error) {
	has := func(names ...string) bool {
		for _, n := range names {
			if _, err := exec.LookPath(n); err != nil {
				return false
			}
		}
		return true
	}
	switch {
	case runtime.GOOS == "darwin" && has("pbcopy", "pbpaste"):
		return clipTool{put: []string{"pbcopy"}, paste: []string{"pbpaste"}}, nil
	case os.Getenv("WAYLAND_DISPLAY") != "" && has("wl-copy", "wl-paste"):
		return clipTool{put: []string{"wl-copy"}, paste: []string{"wl-paste", "--no-newline"}, clear: []string{"wl-copy", "--clear"}}, nil
	case os.Getenv("DISPLAY") != "" && has("xclip"):
		return clipTool{put: []string{"xclip", "-selection", "clipboard", "-in"}, paste: []string{"xclip", "-selection", "clipboard", "-out"}}, nil
	}
	return clipTool{}, errors.New("no clipboard program here, so nothing was copied: lmice vault copy uses pbcopy on macOS, wl-copy and wl-paste (wl-clipboard) on Wayland, xclip on X11, and needs the desktop's session (WAYLAND_DISPLAY or DISPLAY); lmice vault show VAULT/NAME shows the value at this terminal instead")
}

// clipboardReady: there is a clipboard program here (a variable, as
// clipboardCopy: a test says).
var clipboardReady = func() error {
	_, err := clipboardTool()
	return err
}

// clipRun runs one of the clipboard's programs with input on its stdin.
// Its output is wanted only for a read back: wl-copy and xclip leave a
// process serving the clipboard, which must not hold lmice's pipes.
func clipRun(args []string, input []byte, read bool) ([]byte, error) {
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin = bytes.NewReader(input)
	if read {
		return cmd.Output()
	}
	return nil, cmd.Run()
}

// clipboardCopy puts text on the clipboard; clear empties it later if it
// still holds the text.
var clipboardCopy = func(text []byte) (clear func() (bool, error), err error) {
	tool, err := clipboardTool()
	if err != nil {
		return nil, err
	}
	if _, err := clipRun(tool.put, text, false); err != nil {
		return nil, errors.New("the clipboard program " + tool.put[0] + " failed (" + err.Error() + "); nothing was copied")
	}
	held := bytes.Clone(text)
	return func() (bool, error) {
		defer Wipe(held)
		now, err := clipRun(tool.paste, nil, true)
		same := subtle.ConstantTimeCompare(now, held) == 1
		Wipe(now)
		if err != nil {
			// Not read back is not "copied over": the value may still be
			// there, so the error goes to the person, who copies
			// something else over it.
			return false, errors.New(tool.paste[0] + " could not read the clipboard back (" + err.Error() + ")")
		}
		if !same {
			return false, nil
		}
		if tool.clear != nil {
			_, err = clipRun(tool.clear, nil, false)
		} else {
			_, err = clipRun(tool.put, nil, false)
		}
		return err == nil, err
	}, nil
}
