//go:build !unix

package main

import "os/exec"

// healthOwnGroup: Windows has no process groups to kill as one; the Rust
// lmice made none there either.
func healthOwnGroup(*exec.Cmd) {}

// healthKillGroup kills the health command itself.
func healthKillGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}
