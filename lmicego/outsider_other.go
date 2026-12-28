//go:build !linux

package main

import (
	"os"
	"os/exec"
)

// outsiderAllowed rejects non-Linux runs.
func outsiderProcessGroup(cmd *exec.Cmd) func() error {
	return cmd.Cancel
}

func outsiderLock(string) (*os.File, error) { return nil, os.ErrInvalid }
