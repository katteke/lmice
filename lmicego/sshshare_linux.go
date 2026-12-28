//go:build linux

package main

import (
	"os/exec"
	"syscall"
)

// endWithParent has the kernel stop cmd when this process ends, also when
// it is killed: a shared SSH connection never outlives its run.
func endWithParent(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Pdeathsig = syscall.SIGTERM
}
