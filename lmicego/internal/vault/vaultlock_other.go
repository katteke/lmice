//go:build !windows

package vault

import "syscall"

// vaultProcessAlive: process pid runs (signal 0 checks without sending;
// EPERM is a process of another account, alive).
func vaultProcessAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}
