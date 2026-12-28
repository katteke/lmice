//go:build !windows

package sshkeys

import "os"

// copyPerms gives to the file of the new key the permissions of the original
// (0600 for a key made by ssh-keygen).
func copyPerms(from, to string) error {
	fi, err := os.Stat(from)
	if err != nil {
		return err
	}
	return os.Chmod(to, fi.Mode().Perm())
}
