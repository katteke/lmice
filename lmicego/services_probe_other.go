//go:build !linux

package main

import (
	"runtime"
	"time"
)

// servicesFacts has no Go version off Linux yet: macOS keeps the shell
// probe (its launchd agents) until the Go one has run on a Mac, and a
// Windows PC answers in PowerShell.
func servicesFacts(time.Duration) ([]string, error) {
	return nil, noGoProbe{"services", runtime.GOOS}
}
