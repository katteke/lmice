package vault

import "syscall"

// vaultProcessAlive: process pid runs. OpenProcess fails with
// ERROR_INVALID_PARAMETER for an id no process has; a process that ended
// but whose handle someone still holds answers an exit code other than
// STILL_ACTIVE. Access denied is a process this account may not read: alive.
func vaultProcessAlive(pid int) bool {
	const (
		processQueryLimited = 0x1000 // PROCESS_QUERY_LIMITED_INFORMATION
		stillActive         = 259
	)
	h, err := syscall.OpenProcess(processQueryLimited, false, uint32(pid))
	if err != nil {
		return err == syscall.ERROR_ACCESS_DENIED
	}
	defer syscall.CloseHandle(h)
	var code uint32
	if err := syscall.GetExitCodeProcess(h, &code); err != nil {
		return true
	}
	return code == stillActive
}
