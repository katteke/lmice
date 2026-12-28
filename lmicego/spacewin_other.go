//go:build !windows

package main

import (
	"errors"
	"io/fs"
	"syscall"
)

// allocatedOf is a file's length: the whole-drive walk is lmice.exe's.
func allocatedOf(_ string, info fs.FileInfo) int64 { return info.Size() }

func sparseOf(fs.FileInfo) bool { return false }

// diskFreeOf is the size and free space, in KiB, of the disk path is on
// (statfs: the free space an unprivileged account may use, as df's).
func diskFreeOf(path string) (sizeKiB, freeKiB uint64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, err
	}
	block := uint64(st.Bsize)
	return uint64(st.Blocks) * block / 1024, uint64(st.Bavail) * block / 1024, nil
}

func readWSLDistros() []wslDistro { return nil }

func runningImages() []string { return nil }

func emptyRecycleBinOn(string) error { return errors.New("the recycle bin is Windows'") }
