//go:build windows

package main

// lmice space's and clean's reads of Windows itself (spacewin.go): what a
// file takes on disk, a drive's free space, WSL's distributions from the
// registry, the programs running and the recycle bin's own emptying.

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"syscall"
	"unsafe"
)

var (
	procGetCompressedFileSizeW = kernel32.NewProc("GetCompressedFileSizeW")
	procSHEmptyRecycleBinW     = syscall.NewLazyDLL("shell32.dll").NewProc("SHEmptyRecycleBinW")
)

// File attributes (fileapi.h): a sparse or compressed file takes less on
// disk than its length; one only in the cloud or offline takes nothing.
const (
	fileAttributeSparse     = 0x200
	fileAttributeCompressed = 0x800
)

// allocatedOf is what a file takes on disk, in bytes: its length, but for a
// sparse or compressed file what it holds (GetCompressedFileSizeW), and
// nothing for a cloud-only one.
func allocatedOf(path string, info fs.FileInfo) int64 {
	data, ok := info.Sys().(*syscall.Win32FileAttributeData)
	if !ok {
		return info.Size()
	}
	switch a := data.FileAttributes; {
	case a&fileAttributeCloudOnly != 0:
		return 0
	case a&(fileAttributeSparse|fileAttributeCompressed) != 0:
		if n, ok := compressedSize(path); ok {
			return n
		}
	}
	return info.Size()
}

// compressedSize is GetCompressedFileSizeW's answer for path.
func compressedSize(path string) (int64, bool) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, false
	}
	var high uint32
	low, _, callErr := procGetCompressedFileSizeW.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&high)))
	if uint32(low) == 0xFFFFFFFF && callErr != nil && callErr != syscall.Errno(0) {
		return 0, false
	}
	return int64(high)<<32 | int64(uint32(low)), true
}

// sparseOf: the file is sparse (it gives back what is freed in it).
func sparseOf(info fs.FileInfo) bool {
	data, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return ok && data.FileAttributes&fileAttributeSparse != 0
}

// diskFreeOf is the size and free space, in KiB, of the drive path is on
// (GetDiskFreeSpaceExW: the free space this account may use).
func diskFreeOf(path string) (sizeKiB, freeKiB uint64, err error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0, err
	}
	var avail, total, totalFree uint64
	if r, ok := call(procGetDiskFreeSpaceExW, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&avail)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&totalFree))); !ok || r == 0 {
		return 0, 0, fmt.Errorf("Windows did not say how full the drive of %s is", path)
	}
	return total / 1024, avail / 1024, nil
}

// lxssKey is where WSL lists this user's distributions, one subkey each.
const lxssKey = `Software\Microsoft\Windows\CurrentVersion\Lxss`

// readWSLDistros are this user's WSL distributions with their disk file,
// from the registry WSL keeps them in.
func readWSLDistros() []wslDistro {
	var root syscall.Handle
	name, _ := syscall.UTF16PtrFromString(lxssKey)
	if syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, name, 0, syscall.KEY_READ, &root) != nil {
		return nil
	}
	defer syscall.RegCloseKey(root)
	var out []wslDistro
	for i := uint32(0); ; i++ {
		buf := make([]uint16, 256)
		n := uint32(len(buf))
		if err := syscall.RegEnumKeyEx(root, i, &buf[0], &n, nil, nil, nil, nil); err != nil {
			break
		}
		var key syscall.Handle
		if syscall.RegOpenKeyEx(root, &buf[0], 0, syscall.KEY_READ, &key) != nil {
			continue
		}
		d := wslDistro{Name: regString(key, "DistributionName")}
		base := strings.TrimPrefix(regString(key, "BasePath"), `\\?\`)
		vhd := regString(key, "VhdFileName")
		syscall.RegCloseKey(key)
		if d.Name == "" || base == "" {
			continue
		}
		if vhd == "" {
			vhd = "ext4.vhdx"
		}
		d.Vhd = base + `\` + vhd
		out = append(out, d)
	}
	return out
}

// regString is a string value of key, "" when it has none.
func regString(key syscall.Handle, value string) string {
	name, _ := syscall.UTF16PtrFromString(value)
	var kind, size uint32
	if syscall.RegQueryValueEx(key, name, nil, &kind, nil, &size) != nil || kind != syscall.REG_SZ && kind != syscall.REG_EXPAND_SZ || size < 2 {
		return ""
	}
	buf := make([]uint16, size/2+1)
	if syscall.RegQueryValueEx(key, name, nil, &kind, (*byte)(unsafe.Pointer(&buf[0])), &size) != nil {
		return ""
	}
	return syscall.UTF16ToString(buf)
}

// runningImages are the program files of every process running.
func runningImages() []string {
	var out []string
	for pid := range processTimes() {
		if image := readProcessImage(pid); image != "" {
			out = append(out, image)
		}
	}
	return out
}

// emptyRecycleBinOn empties this user's recycle bin on drive (C:\) the way
// Explorer does (SHEmptyRecycleBinW, no question, no progress window).
func emptyRecycleBinOn(drive string) error {
	p, err := syscall.UTF16PtrFromString(drive)
	if err != nil {
		return err
	}
	if procSHEmptyRecycleBinW.Find() != nil {
		return errors.New("this Windows has no SHEmptyRecycleBinW")
	}
	const noConfirmation, noProgress, noSound = 0x1, 0x2, 0x4
	r, _, _ := procSHEmptyRecycleBinW.Call(0, uintptr(unsafe.Pointer(p)), noConfirmation|noProgress|noSound)
	if r != 0 {
		return fmt.Errorf("Windows did not empty the recycle bin (HRESULT 0x%08X)", uint32(r))
	}
	return nil
}
