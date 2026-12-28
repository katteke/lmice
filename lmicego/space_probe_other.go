//go:build !linux

package main

import (
	"runtime"
	"time"
)

// spaceFacts has no Go version off Linux yet: macOS keeps the shell probe
// (lsof, its browser copies) until the Go one has run on a Mac, and a
// Windows PC has no Linux side to read.
func spaceFacts(bool, time.Duration) ([]string, error) {
	return nil, noGoProbe{"space", runtime.GOOS}
}
