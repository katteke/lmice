//go:build linux

package gui

import "syscall"

// notDumpable stops other processes of this account from reading
// micedale's memory (ptrace, /proc/PID/mem) and core dumps, before an
// opened vault key is held in it. Root still can.
func notDumpable() {
	_, _, _ = syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0)
}
