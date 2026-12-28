//go:build !unix

package gui

import "os"

// ownedByRoot: there is no root here, so nothing counts as root's.
func ownedByRoot(os.FileInfo) bool { return false }
