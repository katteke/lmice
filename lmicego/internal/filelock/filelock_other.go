//go:build !unix

package filelock

import "os"

// Lock: there is no flock off Unix. lmice-go's changes run on Linux and
// macOS (on Windows it only probes), so a record written here is written
// without the lock.
func Lock(*os.File) error { return nil }
