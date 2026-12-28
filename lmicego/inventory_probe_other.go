//go:build !linux

package main

import (
	"runtime"
	"time"
)

// inventoryFacts has no Go version off Linux yet: macOS keeps the shell
// probe (Homebrew, /Applications, launchd agents) until the Go one has run
// on a Mac, and a Windows PC answers in PowerShell.
func inventoryFacts(time.Duration) ([]string, error) {
	return nil, noGoProbe{"inventory", runtime.GOOS}
}
