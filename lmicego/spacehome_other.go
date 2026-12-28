//go:build !windows

package main

import (
	"errors"
	"io/fs"
)

// spaceHomeFacts is lmice.exe's walk of a Windows profile
// (spacehome_windows.go); elsewhere space-probe.sh and spaceFacts read.
func spaceHomeFacts() ([]string, error) {
	return nil, errors.New("lmice probe space-home is lmice.exe's, on a Windows PC")
}

// infoReparse is Windows' reparse point (spacehome_windows.go); elsewhere a
// link shows in the mode bits alone.
func infoReparse(fs.FileInfo) bool { return false }
