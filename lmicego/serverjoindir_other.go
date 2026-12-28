//go:build !windows

package main

import (
	"os"
	"os/exec"
)

// serverJoinMakeDir is Windows' (serverjoindir_windows.go); elsewhere (the
// tests) a new folder only its owner reaches, refused when it is there.
var serverJoinMakeDir = func(path, _ string) error { return os.Mkdir(path, 0o700) }

// serverJoinReader is Windows' (serverjoindir_windows.go).
func serverJoinReader() string { return "" }

// serverJoinHold is Windows' (serverjoindir_windows.go); elsewhere (the
// tests) the file opened to read.
func serverJoinHold(path string) (*os.File, error) { return os.Open(path) }

// serverJoinProgramDataCheck is Windows' (serverjoindir_windows.go);
// elsewhere (the tests) there is nothing to check.
var serverJoinProgramDataCheck = func(string) error { return nil }

// serverJoinUserEnvironment and serverJoinSystemEnvironment are Windows'
// (serverjoindir_windows.go); elsewhere there is no registry.
var serverJoinUserEnvironment = func() map[string][]string { return nil }
var serverJoinSystemEnvironment = func() []string { return nil }

// serverJoinStartTied is Windows' (serverjoindir_windows.go); elsewhere
// cmd is started as it is.
func serverJoinStartTied(cmd *exec.Cmd) (func(), error) {
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return func() {}, nil
}

// serverJoinWriteProtected writes text to a new file path (on Windows, the
// file is set to Local System and Administrators alone, serverjoindir_windows.go).
var serverJoinWriteProtected = func(path, text string) error {
	return os.WriteFile(path, []byte(text), 0o600)
}
