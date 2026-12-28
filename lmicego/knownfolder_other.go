//go:build !windows

package main

import "fmt"

// knownFolder is Windows' (knownfolder_windows.go); elsewhere there is none.
func knownFolder(name string) (string, error) {
	return "", fmt.Errorf("no known folder %s outside Windows", name)
}
