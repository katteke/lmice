//go:build !windows

package main

import (
	"io/fs"
	"strings"
)

// readPriority is Windows' alone (depswindows_read_windows.go).
func readPriority() {}

// depsNativeARM64 is Windows' alone (depswindows_read_windows.go).
func depsNativeARM64() bool { return false }

// depsHidden: an item PowerShell for Linux leaves out without -Force, a
// name starting with a dot, so the tests' PowerShell and the Go reader
// skip the same items.
func depsHidden(_ string, d fs.DirEntry) bool { return strings.HasPrefix(d.Name(), ".") }
