//go:build unix

package gui

import (
	"os"
	"syscall"
)

// ownedByRoot: the file belongs to root.
func ownedByRoot(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}
