//go:build !linux

package main

import (
	"runtime"
	"time"
)

// healthFacts has no Go version off Linux yet: macOS keeps the shell probe
// until the Go one has run on a Mac, and Windows answers in PowerShell.
func healthFacts(time.Duration) ([]string, error) {
	return nil, noGoProbe{"health", runtime.GOOS}
}
