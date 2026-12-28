//go:build !windows

package vault

import (
	"io"
	"os"
)

// revealOnce shows text in the calling terminal, then clears the screen and
// its scrollback after Enter (passphrasereveal.go says why no window).
func revealOnce(screen io.Writer, text []byte) error {
	return revealHere(screen, os.Stdin, text)
}

func revealConsole() (in, out *os.File, err error) { return nil, nil, errNoShowOnce }

func inheritedPipe(string) (*os.File, error) { return nil, errNoShowOnce }
