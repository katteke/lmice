package vault

// The socket's folder and the socket itself are read for who may reach
// them (the broker's one boundary): their owner and the allowing entries of
// their access list, through advapi32 with the standard library's syscall.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"syscall"
	"unsafe"
)

// The vault's own handle on advapi32.dll (vaultcred_windows.go opens its
// own as well): a lazy DLL loads once, on its first call.
var procGetSecurityInfo = syscall.NewLazyDLL("advapi32.dll").NewProc("GetSecurityInfo")

const (
	seFileObject             = 1
	ownerSecurityInformation = 0x1
	daclSecurityInformation  = 0x4
	fileFlagOpenReparsePoint = 0x00200000
	fileFlagBackupSemantics  = 0x02000000
	readControl              = 0x00020000
	aceTypeAccessAllowed     = 0
	aceTypeAccessDenied      = 1
	sidTypeUser              = 1
)

// vaultSocketPrivateOS refuses a folder or socket that an account other than
// the owner, SYSTEM, the Administrators and one other user can reach.
func vaultSocketPrivateOS(path string) error {
	owner, err := user.Current()
	if err != nil {
		return fmt.Errorf("who runs the broker can't be read: %v", err)
	}
	sd, err := vaultReadACL(path)
	if err != nil {
		return fmt.Errorf("%s: who may reach it can't be read: %v", path, err)
	}
	return vaultACLVerdict(path, sd, owner.Uid)
}

func vaultReadACL(path string) (vaultSecurity, error) {
	var sd vaultSecurity
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return sd, err
	}
	// The entry itself, not what a reparse point (an AF_UNIX socket is
	// one) leads to.
	h, err := syscall.CreateFile(p, readControl, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil, syscall.OPEN_EXISTING, fileFlagOpenReparsePoint|fileFlagBackupSemantics, 0)
	if err != nil {
		return sd, err
	}
	defer syscall.CloseHandle(h)
	var ownerSID *syscall.SID
	var dacl *byte
	var descriptor uintptr
	r, _, _ := procGetSecurityInfo.Call(uintptr(h), seFileObject, ownerSecurityInformation|daclSecurityInformation, uintptr(unsafe.Pointer(&ownerSID)), 0, uintptr(unsafe.Pointer(&dacl)), 0, uintptr(unsafe.Pointer(&descriptor)))
	if r != 0 {
		return sd, syscall.Errno(r)
	}
	defer syscall.LocalFree(syscall.Handle(descriptor))
	if ownerSID != nil {
		sd.Owner, _ = ownerSID.String()
	}
	if dacl == nil {
		sd.NullDACL = true
		return sd, nil
	}
	// ACL: revision, sbz1, size (uint16), count (uint16), sbz2; then each
	// ACE: type, flags, size (uint16), mask (uint32), SID.
	header := unsafe.Slice(dacl, 8)
	size, count := binary.LittleEndian.Uint16(header[2:]), binary.LittleEndian.Uint16(header[4:])
	raw := unsafe.Slice(dacl, size)
	off := 8
	for range count {
		if off+8 > len(raw) {
			return sd, errors.New("the access list is cut short")
		}
		aceType, aceSize := raw[off], int(binary.LittleEndian.Uint16(raw[off+2:]))
		if aceSize < 8 || off+aceSize > len(raw) {
			return sd, errors.New("the access list is cut short")
		}
		entry := vaultACE{Type: aceType}
		if aceType == aceTypeAccessAllowed || aceType == aceTypeAccessDenied {
			sid := (*syscall.SID)(unsafe.Pointer(&raw[off+8]))
			entry.SID, _ = sid.String()
			if _, _, kind, err := sid.LookupAccount(""); err == nil {
				entry.User = kind == sidTypeUser
			}
		}
		sd.ACEs = append(sd.ACEs, entry)
		off += aceSize
	}
	return sd, nil
}

// vaultMakeSocketDir makes the socket's folder with its own access list:
// inheritance off, this account and SYSTEM full control, nobody else
// (icacls, Windows' own tool; a variable: a test's folder is its own).
var vaultMakeSocketDir = func(dir string) error {
	me, err := user.Current()
	if err != nil {
		return fmt.Errorf("who runs the broker can't be read: %v", err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	if out, err := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "icacls.exe"), dir, "/inheritance:r", "/grant:r", "*"+me.Uid+":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F").CombinedOutput(); err != nil {
		os.Remove(dir)
		return fmt.Errorf("%s: its access list could not be set, so it was removed again (icacls: %v %s)", dir, err, out)
	}
	return nil
}
