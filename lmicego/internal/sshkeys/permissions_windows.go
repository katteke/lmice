//go:build windows

package sshkeys

import (
	"golang.org/x/sys/windows"
)

// copyPerms gives the file of the new key the original's owner and access
// list (DACL), and keeps a list that does not inherit from the folder that
// way: a new file in ~/.ssh otherwise inherits the folder's entries and an
// administrator's new file is owned by Administrators (seen in Windows
// Sandbox, 14-12), which OpenSSH reads as another file than the one it had.
func copyPerms(from, to string) error {
	sd, err := windows.GetNamedSecurityInfo(from, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	info := windows.SECURITY_INFORMATION(windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION)
	if control&windows.SE_DACL_PROTECTED != 0 {
		info |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		info |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	return windows.SetNamedSecurityInfo(to, windows.SE_FILE_OBJECT, info, owner, nil, dacl, nil)
}
