package vault

import "syscall"

// holdPrivately keeps this process from being dumped or traced by another
// of the same account while it holds an opened key (PR_SET_DUMPABLE 0, as
// vault_key.rs's hold_privately).
func holdPrivately() {
	_, _, _ = syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0)
}
