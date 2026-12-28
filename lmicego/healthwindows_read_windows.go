//go:build windows

package main

// The system calls behind lmice.exe's health and services probes
// (healthwindows_read.go, serviceswindows_read.go): kernel32, ntdll,
// advapi32 and netapi32 through the standard library's syscall, nothing
// else. Each call that fails leaves its line out, as the script's
// SilentlyContinue does.

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	ntdll                    = syscall.NewLazyDLL("ntdll.dll")
	advapi32                 = syscall.NewLazyDLL("advapi32.dll")
	netapi32                 = syscall.NewLazyDLL("netapi32.dll")
	procGlobalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetTickCount64       = kernel32.NewProc("GetTickCount64")
	procGetLogicalDrives     = kernel32.NewProc("GetLogicalDrives")
	procGetDriveTypeW        = kernel32.NewProc("GetDriveTypeW")
	procGetDiskFreeSpaceExW  = kernel32.NewProc("GetDiskFreeSpaceExW")
	procGetSystemPowerStatus = kernel32.NewProc("GetSystemPowerStatus")
	procGetSystemTimes       = kernel32.NewProc("GetSystemTimes")
	procGetActiveProcCount   = kernel32.NewProc("GetActiveProcessorCount")
	procRtlGetVersion        = ntdll.NewProc("RtlGetVersion")
	procNtQuerySystemInfo    = ntdll.NewProc("NtQuerySystemInformation")
	procOpenSCManagerW       = advapi32.NewProc("OpenSCManagerW")
	procEnumServicesStatusEx = advapi32.NewProc("EnumServicesStatusExW")
	procOpenServiceW         = advapi32.NewProc("OpenServiceW")
	procQueryServiceConfigW  = advapi32.NewProc("QueryServiceConfigW")
	procCloseServiceHandle   = advapi32.NewProc("CloseServiceHandle")
	procNetUserGetInfo       = netapi32.NewProc("NetUserGetInfo")
	procNetApiBufferFree     = netapi32.NewProc("NetApiBufferFree")
)

// call is a proc's call when the proc exists in this Windows.
func call(p *syscall.LazyProc, args ...uintptr) (uintptr, bool) {
	if p.Find() != nil {
		return 0, false
	}
	r, _, _ := p.Call(args...)
	return r, true
}

func readWinHealth() (winHealth, error) {
	var w winHealth
	start := time.Now()
	idle0, busy0, cpuOK0 := systemTimes()
	procs0 := processTimes()

	type osVersion struct {
		size, major, minor, build, platform uint32
		csd                                 [128]uint16
	}
	v := osVersion{size: uint32(unsafe.Sizeof(osVersion{}))}
	if r, ok := call(procRtlGetVersion, uintptr(unsafe.Pointer(&v))); ok && r == 0 {
		w.Kernel = fmt.Sprintf("%d.%d.%d", v.major, v.minor, v.build)
	}
	w.Arch = strings.ToLower(os.Getenv("PROCESSOR_ARCHITECTURE"))
	if depsNativeARM64() {
		w.Arch = "arm64"
	}
	if n, ok := call(procGetActiveProcCount, 0xFFFF); ok { // ALL_PROCESSOR_GROUPS
		w.Cores = uint64(uint32(n))
	}
	if t, ok := call(procGetTickCount64); ok {
		w.UptimeMillis = uint64(t)
	}
	type memoryStatus struct {
		length, load                          uint32
		totalPhys, availPhys, totalPage       uint64
		availPage, totalVirtual, availVirtual uint64
		availExtended                         uint64
	}
	ms := memoryStatus{length: uint32(unsafe.Sizeof(memoryStatus{}))}
	if r, ok := call(procGlobalMemoryStatusEx, uintptr(unsafe.Pointer(&ms))); ok && r != 0 {
		w.MemoryTotal, w.MemoryFree = ms.totalPhys, ms.availPhys
	}
	if mask, ok := call(procGetLogicalDrives); ok {
		for i := 0; i < 26; i++ {
			if mask&(1<<i) == 0 {
				continue
			}
			drive := string(rune('A'+i)) + ":"
			root, _ := syscall.UTF16PtrFromString(drive + `\`)
			if t, _ := call(procGetDriveTypeW, uintptr(unsafe.Pointer(root))); t != 3 { // DRIVE_FIXED
				continue
			}
			var free, total, totalFree uint64
			if r, _ := call(procGetDiskFreeSpaceExW, uintptr(unsafe.Pointer(root)), uintptr(unsafe.Pointer(&free)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&totalFree))); r == 0 {
				// No medium or an unreadable volume: CIM's Size and
				// FreeSpace are empty, which the script writes as 0.
				total, totalFree = 0, 0
			}
			w.Disks = append(w.Disks, winDisk{Drive: drive, Size: total, Free: totalFree})
		}
	}
	type powerStatus struct {
		acLine, batteryFlag, batteryPercent, saver uint8
		lifeTime, fullLifeTime                     uint32
	}
	var ps powerStatus
	if r, ok := call(procGetSystemPowerStatus, uintptr(unsafe.Pointer(&ps))); ok && r != 0 {
		// 128: no system battery; 255: unknown status. Win32_Battery lists
		// nothing for either.
		if ps.batteryFlag != 128 && ps.batteryFlag != 255 && ps.batteryPercent <= 100 {
			// BatteryFlag 8: charging.
			w.Battery = &winBattery{Percent: uint64(ps.batteryPercent), OnAC: ps.acLine == 1, Charging: ps.batteryFlag&8 != 0}
		}
	}
	w.RebootPending = registryKeyExists(`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`) ||
		registryKeyExists(`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`) ||
		pendingFileRenames()
	w.NoPasswordAccount = noPasswordAccount()

	// The script's one second, from the first sample.
	time.Sleep(time.Second - time.Since(start))
	wall := time.Since(start)
	idle1, busy1, cpuOK1 := systemTimes()
	if cpuOK0 && cpuOK1 && busy1 > busy0 {
		w.CPUPercent = 100 * float64((busy1-busy0)-(idle1-idle0)) / float64(busy1-busy0)
		w.CPURead = true
	}
	for pid, p := range processTimes() {
		used := p.cpu
		if before, ok := procs0[pid]; ok && before.created == p.created {
			used -= before.cpu
		}
		w.Processes = append(w.Processes, winProcess{Name: p.name, PID: pid, Busy: 100 * float64(used) / float64(wall/100), PrivateBytes: p.private})
	}
	return w, nil
}

// systemTimes: idle, and kernel plus user (kernel counts idle), in 100 ns.
func systemTimes() (idle, busy uint64, ok bool) {
	var i, k, u syscall.Filetime
	r, found := call(procGetSystemTimes, uintptr(unsafe.Pointer(&i)), uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&u)))
	if !found || r == 0 {
		return 0, 0, false
	}
	ft := func(f syscall.Filetime) uint64 { return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime) }
	return ft(i), ft(k) + ft(u), true
}

type processTime struct {
	name         string
	cpu, created int64 // 100 ns
	private      uint64
	handles      uint32 // HandleCount
	parent       uint32 // InheritedFromUniqueProcessId: the process that started it
	session      uint32 // SessionId: 0 is Windows' own services' session
}

// processTimes is every process's CPU time and private working set, from
// NtQuerySystemInformation(SystemProcessInformation): one call, no handle
// to any process (so none is refused). The offsets are the 64-bit
// SYSTEM_PROCESS_INFORMATION's; a 32-bit build reads no processes.
func processTimes() map[uint32]processTime {
	out := map[uint32]processTime{}
	if unsafe.Sizeof(uintptr(0)) != 8 {
		return out
	}
	size := uint32(1 << 20)
	var buf []byte
	for tries := 0; tries < 6; tries++ {
		buf = make([]byte, size)
		var needed uint32
		r, ok := call(procNtQuerySystemInfo, 5, uintptr(unsafe.Pointer(&buf[0])), uintptr(size), uintptr(unsafe.Pointer(&needed)))
		if !ok {
			return out
		}
		if r == 0xC0000004 { // STATUS_INFO_LENGTH_MISMATCH
			size = max(size*2, needed+1<<16)
			continue
		}
		if r != 0 {
			return out
		}
		break
	}
	for off := uint32(0); int(off)+104 <= len(buf); {
		e := buf[off:]
		next := *(*uint32)(unsafe.Pointer(&e[0]))
		p := processTime{
			private: uint64(*(*int64)(unsafe.Pointer(&e[8]))),
			created: *(*int64)(unsafe.Pointer(&e[32])),
			cpu:     *(*int64)(unsafe.Pointer(&e[40])) + *(*int64)(unsafe.Pointer(&e[48])),
			handles: *(*uint32)(unsafe.Pointer(&e[96])),
			parent:  uint32(*(*uintptr)(unsafe.Pointer(&e[88]))),
			session: *(*uint32)(unsafe.Pointer(&e[100])),
		}
		if n := *(*uint16)(unsafe.Pointer(&e[56])); n > 0 {
			if name := *(**uint16)(unsafe.Pointer(&e[64])); name != nil {
				p.name = syscall.UTF16ToString(unsafe.Slice(name, n/2))
			}
		}
		out[uint32(*(*uintptr)(unsafe.Pointer(&e[80])))] = p
		if next == 0 {
			break
		}
		off += next
	}
	return out
}

// registryKeyExists: Test-Path HKLM:\KEY. A key the account may not open
// exists all the same.
func registryKeyExists(key string) bool {
	path, err := syscall.UTF16PtrFromString(key)
	if err != nil {
		return false
	}
	var h syscall.Handle
	err = syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, path, 0, syscall.KEY_READ, &h)
	if err == nil {
		syscall.RegCloseKey(h)
		return true
	}
	return err == syscall.ERROR_ACCESS_DENIED
}

// pendingFileRenames: Session Manager's PendingFileRenameOperations holds
// a file to replace or delete at the next start (an installer's file in
// use), read as the scripts read it (multiStringNonEmpty).
func pendingFileRenames() bool {
	k, ok := openKey(syscall.HKEY_LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager`)
	if !ok {
		return false
	}
	defer syscall.RegCloseKey(k)
	p, err := syscall.UTF16PtrFromString("PendingFileRenameOperations")
	if err != nil {
		return false
	}
	var kind, size uint32
	if syscall.RegQueryValueEx(k, p, nil, &kind, nil, &size) != nil || kind != syscall.REG_MULTI_SZ || size < 2 {
		return false
	}
	b := make([]uint16, size/2)
	if syscall.RegQueryValueEx(k, p, nil, &kind, (*byte)(unsafe.Pointer(&b[0])), &size) != nil {
		return false
	}
	return multiStringNonEmpty(b[:size/2])
}

// noPasswordAccount: the local account this runs as when it may sign in
// without a password (UF_PASSWD_NOTREQD, Get-LocalUser's PasswordRequired
// false); nothing for a domain account, which Get-LocalUser does not list.
func noPasswordAccount() string {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return ""
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return ""
	}
	sid, err := user.User.Sid.String()
	if err != nil || !strings.HasPrefix(sid, "S-1-5-") {
		return ""
	}
	account, domain, _, err := user.User.Sid.LookupAccount("")
	computer, cerr := syscall.ComputerName()
	if err != nil || cerr != nil || !strings.EqualFold(domain, computer) {
		return ""
	}
	name, _ := syscall.UTF16PtrFromString(account)
	type userInfo1 struct {
		name, password         *uint16
		passwordAge, privilege uint32
		homeDir, comment       *uint16
		flags                  uint32
		scriptPath             *uint16
	}
	var info *userInfo1
	if r, ok := call(procNetUserGetInfo, 0, uintptr(unsafe.Pointer(name)), 1, uintptr(unsafe.Pointer(&info))); !ok || r != 0 || info == nil {
		return ""
	}
	defer call(procNetApiBufferFree, uintptr(unsafe.Pointer(info)))
	if info.flags&0x20 == 0 { // UF_PASSWD_NOTREQD
		return ""
	}
	return utf16Ptr(info.name)
}

// wcslen is the length of a NUL-ended UTF-16 string.
func wcslen(p *uint16) int {
	n := 0
	for ; *(*uint16)(unsafe.Add(unsafe.Pointer(p), 2*n)) != 0; n++ {
	}
	return n
}

// readWinServices: every Win32 service from the service control manager,
// in its order, with its program and start type where the account may
// query them.
func readWinServices() ([]winService, error) {
	const (
		scManagerConnect   = 0x0001
		scManagerEnumerate = 0x0004
		serviceQueryConfig = 0x0001
		serviceWin32       = 0x30
		serviceStateAll    = 3
		errorMoreData      = 234
	)
	scm, ok := call(procOpenSCManagerW, 0, 0, scManagerConnect|scManagerEnumerate)
	if !ok || scm == 0 {
		return nil, fmt.Errorf("the service control manager could not be opened")
	}
	defer call(procCloseServiceHandle, scm)
	type serviceStatusProcess struct {
		serviceType, currentState, controlsAccepted, win32ExitCode uint32
		specificExitCode, checkPoint, waitHint, processID, flags   uint32
	}
	type enumEntry struct {
		name, display *uint16
		status        serviceStatusProcess
	}
	var list []winService
	var resume uint32
	buf := make([]byte, 256<<10)
	for {
		var needed, count uint32
		r, _, err := procEnumServicesStatusEx.Call(scm, 0, serviceWin32, serviceStateAll, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&needed)), uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&resume)), 0)
		more := r == 0 && err == syscall.Errno(errorMoreData)
		if r == 0 && !more {
			return nil, fmt.Errorf("the services could not be listed: %v", err)
		}
		entries := unsafe.Slice((*enumEntry)(unsafe.Pointer(&buf[0])), count)
		for _, e := range entries {
			s := winService{Name: utf16Ptr(e.name), Display: utf16Ptr(e.display), Running: e.status.currentState == 4, ExitCode: e.status.win32ExitCode, PID: e.status.processID}
			s.Path, s.StartType = serviceConfig(scm, e.name)
			list = append(list, s)
		}
		if !more {
			return list, nil
		}
		if count == 0 && int(needed) > len(buf) {
			buf = make([]byte, needed)
		}
	}
}

// serviceConfig: a service's program and start type; "" when the account
// may not query it.
func serviceConfig(scm uintptr, name *uint16) (string, uint32) {
	h, ok := call(procOpenServiceW, scm, uintptr(unsafe.Pointer(name)), 0x0001) // SERVICE_QUERY_CONFIG
	if !ok || h == 0 {
		return "", 0
	}
	defer call(procCloseServiceHandle, h)
	type serviceConfigW struct {
		serviceType, startType, errorControl uint32
		binaryPath, loadOrderGroup           *uint16
		tagID                                uint32
		dependencies, startName, display     *uint16
	}
	buf := make([]byte, 8<<10)
	var needed uint32
	r, _ := call(procQueryServiceConfigW, h, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&needed)))
	if r == 0 && int(needed) > len(buf) {
		buf = make([]byte, needed)
		r, _ = call(procQueryServiceConfigW, h, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&needed)))
	}
	if r == 0 {
		return "", 0
	}
	c := (*serviceConfigW)(unsafe.Pointer(&buf[0]))
	return utf16Ptr(c.binaryPath), c.startType
}

// utf16Ptr is a NUL-ended UTF-16 string the system gave.
func utf16Ptr(p *uint16) string {
	if p == nil {
		return ""
	}
	return syscall.UTF16ToString(unsafe.Slice(p, wcslen(p)))
}
