//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"
)

var procGetCurrentPackageFullName = syscall.NewLazyDLL("kernel32.dll").NewProc("GetCurrentPackageFullName")

// currentPackage is the packaged app whose AppData copy this process
// writes into, "" when none. Windows names the package of a program that
// has one; a program a packaged app started can have none and still write
// into its copy (seen 2026-11-27: a coding agent's desktop app's shell),
// so a file of lmice's own is written to AppData once and looked for in
// the packages' copies, then removed.
func currentPackage() string {
	if name := packageFullName(); name != "" {
		return name
	}
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		return ""
	}
	probe := fmt.Sprintf(".lmice-appdata-probe-%d-%d", os.Getpid(), time.Now().UnixNano())
	path := filepath.Join(local, probe)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		return ""
	}
	defer os.Remove(path)
	found, _ := filepath.Glob(filepath.Join(local, "Packages", "*", "LocalCache", "Local", probe))
	if len(found) == 0 {
		return ""
	}
	return filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(found[0]))))
}

// packageFullName is Windows' answer: APPMODEL_ERROR_NO_PACKAGE (15700)
// for a program without one.
func packageFullName() string {
	if procGetCurrentPackageFullName.Find() != nil {
		return ""
	}
	n := uint32(0)
	r, _, _ := procGetCurrentPackageFullName.Call(uintptr(unsafe.Pointer(&n)), 0)
	if r != 122 || n == 0 || n > 1024 { // ERROR_INSUFFICIENT_BUFFER with the length
		return ""
	}
	buf := make([]uint16, n)
	r, _, _ = procGetCurrentPackageFullName.Call(uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&buf[0])))
	if r != 0 {
		return ""
	}
	return syscall.UTF16ToString(buf)
}
