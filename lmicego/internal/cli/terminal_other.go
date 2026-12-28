//go:build !windows && !linux && !darwin && !freebsd && !openbsd && !netbsd

package cli

import "os"

// Terminal says whether f is a terminal: a character device that is not
// /dev/null (which is one too, and must never answer yes).
func Terminal(f *os.File) bool {
	if f == nil {
		return false
	}
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)
	return err == nil && !os.SameFile(info, null)
}
