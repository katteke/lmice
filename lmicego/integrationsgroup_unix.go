//go:build unix

package main

import (
	"os/exec"
	"syscall"
)

// healthOwnGroup starts a health command in a process group of its own,
// as the Rust lmice's run_bounded_command did (process_group(0)).
func healthOwnGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// healthKillGroup kills a health command's whole process group: the
// command and whatever it started there. A group already gone is no error.
func healthKillGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
