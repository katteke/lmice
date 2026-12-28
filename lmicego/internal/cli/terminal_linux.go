//go:build linux

package cli

import (
	"os"
	"syscall"
	"unsafe"
)

// Terminal says whether f is a terminal using Linux's TCGETS ioctl.
// Comparing f against /dev/null breaks across mount namespaces (docker exec,
// bwrap, systemd-nspawn), where an inherited /dev/null has a different
// device number than the container's /dev/null, and falsely matches other
// character devices such as /dev/zero.
func Terminal(f *os.File) bool {
	if f == nil {
		return false
	}
	var termios syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TCGETS, uintptr(unsafe.Pointer(&termios)))
	return errno == 0
}
