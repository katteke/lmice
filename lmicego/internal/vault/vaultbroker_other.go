//go:build !windows

package vault

import (
	"fmt"
	"os"
	"syscall"
)

// vaultSocketPrivateOS refuses a socket folder that is not the owner's or that
// other accounts reach: the agents' account comes in through the folder's
// group, nobody through its "other" bits.
func vaultSocketPrivateOS(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return nil // the socket: its folder decides who reaches it
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s is not yours; the broker's folder is the owner's, shared with the agents' account through its group", path)
	}
	if info.Mode().Perm()&0o007 != 0 {
		return fmt.Errorf("%s is open to every account (%v); close it: chmod o-rwx %s", path, info.Mode().Perm(), path)
	}
	return nil
}

// vaultMakeSocketDir makes the socket's folder, this account's alone (the
// agents' account is let in through its group by hand).
var vaultMakeSocketDir = func(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}
