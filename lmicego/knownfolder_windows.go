//go:build windows

package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

// A known folder's id (KNOWNFOLDERID), as shell32 takes it.
type knownFolderID struct {
	data1        uint32
	data2, data3 uint16
	data4        [8]byte
}

// The folders lmice starts a program from, by their ids in KnownFolders.h.
// ProgramData is not one of them (windowsProgramData): Windows expands its
// path from the environment.
var knownFolderIDs = map[string]knownFolderID{
	// FOLDERID_ProgramFiles {905e63b6-c1bf-494e-b29c-65b732d3d21a}
	"ProgramFiles": {0x905e63b6, 0xc1bf, 0x494e, [8]byte{0xb2, 0x9c, 0x65, 0xb7, 0x32, 0xd3, 0xd2, 0x1a}},
	// FOLDERID_System {1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}
	"System": {0x1ac14e77, 0x02e7, 0x4e5d, [8]byte{0xb7, 0x44, 0x2e, 0xb1, 0xae, 0x51, 0x98, 0xb7}},
}

// knownFolder is a folder as Windows itself names it (SHGetKnownFolderPath,
// or for ProgramData windowsProgramData), never an environment variable,
// which any program that starts lmice sets.
func knownFolder(name string) (string, error) {
	if name == "ProgramData" {
		return windowsProgramData()
	}
	id, ok := knownFolderIDs[name]
	if !ok {
		return "", fmt.Errorf("no known folder %s", name)
	}
	get := syscall.NewLazyDLL("shell32.dll").NewProc("SHGetKnownFolderPath")
	free := syscall.NewLazyDLL("ole32.dll").NewProc("CoTaskMemFree")
	if get.Find() != nil || free.Find() != nil {
		return "", fmt.Errorf("SHGetKnownFolderPath is not on this Windows")
	}
	var p *uint16
	hr, _, _ := get.Call(uintptr(unsafe.Pointer(&id)), 0, 0, uintptr(unsafe.Pointer(&p)))
	if p != nil {
		defer free.Call(uintptr(unsafe.Pointer(p)))
	}
	if hr != 0 || p == nil {
		return "", fmt.Errorf("Windows did not name its %s folder (HRESULT 0x%08x)", name, uint32(hr))
	}
	n := 0
	for *(*uint16)(unsafe.Add(unsafe.Pointer(p), n*2)) != 0 {
		n++
	}
	return syscall.UTF16ToString(unsafe.Slice(p, n)), nil
}

// windowsProgramData is ProgramData on the drive of Windows' own system
// folder, checked against HKLM's ProfileList (programDataOf); neither
// reads an environment variable.
func windowsProgramData() (string, error) {
	system, err := windowsSystemDirectory()
	if err != nil {
		return "", err
	}
	listed, _ := registryString(syscall.HKEY_LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`, "ProgramData")
	return programDataOf(system, listed)
}

// windowsSystemDirectory is System32 as GetSystemDirectoryW gives it, from
// the system's own record, not from %SystemRoot%.
func windowsSystemDirectory() (string, error) {
	get := syscall.NewLazyDLL("kernel32.dll").NewProc("GetSystemDirectoryW")
	b := make([]uint16, syscall.MAX_PATH)
	n, _, err := get.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	if n == 0 || int(n) >= len(b) {
		return "", fmt.Errorf("GetSystemDirectoryW: %v", err)
	}
	return syscall.UTF16ToString(b[:n]), nil
}

// registryString is a string value (REG_SZ or REG_EXPAND_SZ) as it is
// stored, nothing in it expanded, and whether it is there.
func registryString(root syscall.Handle, path, name string) (string, bool) {
	k, ok := openKey(root, path)
	if !ok {
		return "", false
	}
	defer syscall.RegCloseKey(k)
	return registryKeyString(k, name)
}

// registryKeyString is registryString on an open key.
func registryKeyString(k syscall.Handle, name string) (string, bool) {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", false
	}
	var kind, size uint32
	if syscall.RegQueryValueEx(k, p, nil, &kind, nil, &size) != nil || (kind != syscall.REG_SZ && kind != syscall.REG_EXPAND_SZ) {
		return "", false
	}
	if size == 0 {
		return "", true
	}
	b := make([]uint16, size/2+1)
	if syscall.RegQueryValueEx(k, p, nil, &kind, (*byte)(unsafe.Pointer(&b[0])), &size) != nil {
		return "", false
	}
	return syscall.UTF16ToString(b), true
}
