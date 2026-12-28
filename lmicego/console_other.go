//go:build !windows

package main

import "os"

// utf8Console is a no-op outside Windows (console_windows.go).
func utf8Console() func() { return func() {} }

// colourConsole is a no-op outside Windows, whose terminals read escape
// sequences as they are (console_windows.go).
func colourConsole() func() { return func() {} }

// ansiConsole: outside Windows a terminal reads escape sequences.
func ansiConsole(*os.File) bool { return true }

// localPowerShell is the PowerShell lmice.exe starts on its own PC; outside
// Windows (the tests) the plain name.
var localPowerShell = func() string { return "powershell" }

// ownConsole: only lmice.exe is started from the Start menu (console_windows.go).
func ownConsole() bool { return false }
