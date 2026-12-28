//go:build !(linux && (amd64 || arm64))

package main

import (
	"errors"
	"os"
)

// freeBytes: lmice backups usb reads the room on a drive on Linux (amd64,
// arm64) only.
func freeBytes(string) (int64, error) {
	return 0, errors.New("lmice backups usb runs on Linux")
}

func dropCache(*os.File) {}
