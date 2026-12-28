// Package fileops holds small file operations that many of lmice-go's
// commands share and that need nothing of lmice itself: IsDir (a path is a
// folder) and RenameSoon (a rename that tries again for a moment, because
// on Windows a virus scanner or OneDrive can hold a file just written). It
// imports only the standard library; a helper that needs the fleet, a
// device or lmice's settings does not belong here.
package fileops

import (
	"os"
	"time"
)

// IsDir: path is a folder (a link to one counts).
func IsDir(path string) bool { info, err := os.Stat(path); return err == nil && info.IsDir() }

// RenameSoon renames, a few tries: on Windows a virus scanner or OneDrive
// can hold a file it just saw written for a moment.
func RenameSoon(from, to string) error {
	var err error
	for try := 0; try < 5; try++ {
		if err = os.Rename(from, to); err == nil {
			return nil
		}
		time.Sleep(time.Duration(100*(try+1)) * time.Millisecond)
	}
	return err
}
