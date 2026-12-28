//go:build !windows

package main

import "os/exec"

// runSSHClient is cmd.Run outside Windows; on Windows it hands ssh.exe pipe ends
// it can close (sshpipe_windows.go).
func runSSHClient(cmd *exec.Cmd) error { return cmd.Run() }
