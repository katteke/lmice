//go:build unix

// Package filelock takes an exclusive lock on an open file as lmice does
// (flock, held until the file is closed). The change log and Attention's
// notify state use it.
package filelock

import (
	"os"
	"syscall"
)

// Lock takes the file's lock, waiting for it.
func Lock(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_EX)
}
