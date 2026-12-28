//go:build unix

package main

import (
	"os"
	"syscall"
)

// ownedHere: this account owns the file and nobody else may write it (its
// group only when that is this account's own group, as OpenSSH allows).
func ownedHere(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	mode := info.Mode().Perm()
	return int(st.Uid) == os.Getuid() && mode&0o002 == 0 && (mode&0o020 == 0 || int(st.Gid) == os.Getgid())
}
