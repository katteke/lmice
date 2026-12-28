//go:build !windows

package main

import "os/exec"

// noWindow: only Windows opens a window for a console program.
func noWindow(*exec.Cmd) {}
