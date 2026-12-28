//go:build darwin || freebsd || openbsd || netbsd

package cli

import (
	"os"
	"syscall"
	"unsafe"
)

// Terminal says whether f is a terminal using the BSD TIOCGETA ioctl.
func Terminal(f *os.File) bool {
	if f == nil {
		return false
	}
	var termios syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TIOCGETA, uintptr(unsafe.Pointer(&termios)))
	return errno == 0
}
