//go:build !windows

package vault

import (
	"os"
	"syscall"
)

// ownedByMe: the file is this account's.
func ownedByMe(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}
