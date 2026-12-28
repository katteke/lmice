//go:build linux && (amd64 || arm64)

package main

import (
	"os"
	"syscall"
)

// freeBytes is the room an unprivileged account may use on the file system
// that holds path.
func freeBytes(path string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

// dropCache drops the file's pages from the page cache
// (posix_fadvise POSIX_FADV_DONTNEED; after an fsync they are clean), so
// reading it again reads the drive.
func dropCache(f *os.File) {
	const dontNeed = 4
	syscall.Syscall6(syscall.SYS_FADVISE64, f.Fd(), 0, 0, dontNeed, 0, 0)
}
