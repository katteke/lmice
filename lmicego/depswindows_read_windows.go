//go:build windows

package main

import (
	"io/fs"
	"syscall"
	"unsafe"
)

// readPriority lowers lmice.exe to below normal priority for a read (probe
// deps), as powershellReadPriority does for a read's PowerShell: a game at
// normal priority gets the CPU first. The programs it starts (node for npm
// root -g, go version -m) take the lowered priority with them. A refusal
// leaves the priority as it was.
func readPriority() {
	const belowNormal = 0x00004000 // BELOW_NORMAL_PRIORITY_CLASS
	set := syscall.NewLazyDLL("kernel32.dll").NewProc("SetPriorityClass")
	if set.Find() != nil {
		return
	}
	self, err := syscall.GetCurrentProcess()
	if err != nil {
		return
	}
	set.Call(uintptr(self), belowNormal)
}

// depsNativeARM64: Windows itself runs on ARM64, where lmice.exe (an amd64
// build) is emulated and its PROCESSOR_ARCHITECTURE says AMD64, while
// Windows PowerShell, native there, says ARM64.
func depsNativeARM64() bool {
	is := syscall.NewLazyDLL("kernel32.dll").NewProc("IsWow64Process2")
	if is.Find() != nil {
		return false
	}
	self, err := syscall.GetCurrentProcess()
	if err != nil {
		return false
	}
	var process, native uint16
	if ok, _, _ := is.Call(uintptr(self), uintptr(unsafe.Pointer(&process)), uintptr(unsafe.Pointer(&native))); ok == 0 {
		return false
	}
	return native == 0xAA64 // IMAGE_FILE_MACHINE_ARM64
}

// depsHidden: an item Get-ChildItem and Get-Item leave out without -Force,
// one with Windows' hidden attribute.
func depsHidden(_ string, d fs.DirEntry) bool {
	info, err := d.Info()
	if err != nil {
		return false
	}
	a, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return ok && a.FileAttributes&syscall.FILE_ATTRIBUTE_HIDDEN != 0
}
