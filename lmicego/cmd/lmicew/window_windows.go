//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

// createNoWindow gives a console program a console with no window.
const createNoWindow = 0x08000000

// noWindow starts cmd's console program with a console that has no window.
func noWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}
