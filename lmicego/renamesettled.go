package main

import (
	"errors"
	"os"
	"runtime"
	"time"
)

// renameSettled renames a folder or file just written. On Windows a rename
// is refused ("access denied") while another program still has a file in
// it open, as Defender has right after a program is written; it is tried
// again for up to about five seconds there, never elsewhere (a test saw
// it once, 2026-11-28, renaming an install site's fresh version folder).
func renameSettled(from, to string) error {
	err := os.Rename(from, to)
	for try := 1; err != nil && runtime.GOOS == "windows" && errors.Is(err, os.ErrPermission) && try <= 10; try++ {
		time.Sleep(time.Duration(try) * 100 * time.Millisecond)
		err = os.Rename(from, to)
	}
	return err
}
