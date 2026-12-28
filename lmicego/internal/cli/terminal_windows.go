//go:build windows

package cli

import (
	"os"
	"syscall"
)

// Terminal says whether f is a console. On Windows a console and NUL both
// stat as a character device with no file ID, so os.SameFile calls them the
// same and the Unix test answered no at a real keyboard: every change
// without -y exited 3 there and ssh never got a terminal. Windows' own
// test: only a console has a console mode.
func Terminal(f *os.File) bool {
	if f == nil {
		return false
	}
	var mode uint32
	return syscall.GetConsoleMode(syscall.Handle(f.Fd()), &mode) == nil
}
