//go:build windows

package vault

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"
)

// credential is Windows' CREDENTIALW, as advapi32 hands it out.
type credential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        syscall.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

// readCredential reads a generic credential of Windows Credential Manager
// (CredReadW): its user name and its secret, which is never shown. A secret
// stored as UTF-16 (what cmdkey, the Credential Manager window and .NET
// write) is read as that, else as UTF-8.
func readCredential(target string) (string, string, error) {
	advapi := syscall.NewLazyDLL("advapi32.dll")
	read, free := advapi.NewProc("CredReadW"), advapi.NewProc("CredFree")
	if read.Find() != nil || free.Find() != nil {
		return "", "", errors.New("Windows Credential Manager can't be read here")
	}
	name, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return "", "", fmt.Errorf("%q is not a credential's name", target)
	}
	var c *credential
	const generic = 1
	if ok, _, callErr := read.Call(uintptr(unsafe.Pointer(name)), generic, 0, uintptr(unsafe.Pointer(&c))); ok == 0 {
		return "", "", fmt.Errorf("no generic credential %q in Windows Credential Manager (%v)", target, callErr)
	}
	defer free.Call(uintptr(unsafe.Pointer(c)))
	blob := unsafe.Slice(c.CredentialBlob, c.CredentialBlobSize)
	value := credentialText(blob)
	user := ""
	if c.UserName != nil {
		user = utf16PtrString(c.UserName)
	}
	if value == "" {
		return "", "", fmt.Errorf("the credential %q holds no secret", target)
	}
	return user, value, nil
}

// credentialText is a credential's secret as text: UTF-16 when it reads as
// that (an even length, no NUL, valid), else UTF-8.
func credentialText(blob []byte) string {
	if len(blob)%2 == 0 && len(blob) > 0 {
		units := make([]uint16, len(blob)/2)
		ok := true
		for i := range units {
			units[i] = uint16(blob[2*i]) | uint16(blob[2*i+1])<<8
			if units[i] == 0 {
				ok = false
			}
		}
		if ok {
			text := string(utf16.Decode(units))
			if !strings.ContainsRune(text, utf8.RuneError) {
				return text
			}
		}
	}
	if utf8.Valid(blob) {
		return string(blob)
	}
	return ""
}

func utf16PtrString(p *uint16) string {
	var units []uint16
	for ptr := unsafe.Pointer(p); ; ptr = unsafe.Add(ptr, 2) {
		u := *(*uint16)(ptr)
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	return string(utf16.Decode(units))
}

// ReadHidden reads one line from this console without showing it.
func ReadHidden(f *os.File) (string, error) {
	handle := syscall.Handle(f.Fd())
	var mode uint32
	if err := syscall.GetConsoleMode(handle, &mode); err != nil {
		return "", err
	}
	const echo = 0x0004
	set := syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")
	set.Call(uintptr(handle), uintptr(mode&^echo))
	defer set.Call(uintptr(handle), uintptr(mode))
	line, err := bufio.NewReader(f).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
