//go:build !linux

package main

import (
	"runtime"
	"time"
)

// portsFacts has no Go version off Linux yet: macOS keeps the shell probe
// (lsof) until the Go one has run on a Mac, and a Windows PC answers in
// PowerShell.
func portsFacts(time.Duration) ([]string, error) {
	return nil, noGoProbe{"ports", runtime.GOOS}
}
