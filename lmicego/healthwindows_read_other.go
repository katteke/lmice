//go:build !windows

package main

// readWinHealth is Windows' alone (healthwindows_read_windows.go).
func readWinHealth() (winHealth, error) { return winHealth{}, errNotWindows }

// readWinServices is Windows' alone (healthwindows_read_windows.go).
func readWinServices() ([]winService, error) { return nil, errNotWindows }
