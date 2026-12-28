//go:build windows

package main

// The PC's side of lmice sandbox (sandbox.go): what the kernel holds,
// which sandboxes add to until a restart, and the policies an organization
// set for Sandbox. Through the standard library's syscall, as health's
// reads are (healthwindows_read_windows.go).

import (
	"syscall"
	"unsafe"
)

var procK32GetPerformanceInfo = kernel32.NewProc("K32GetPerformanceInfo")

// performanceInformation is PERFORMANCE_INFORMATION (psapi.h): sizes in
// pages.
type performanceInformation struct {
	cb                                                 uint32
	commitTotal, commitLimit, commitPeak               uintptr
	physicalTotal, physicalAvailable, systemCache      uintptr
	kernelTotal, kernelPaged, kernelNonpaged, pageSize uintptr
	handleCount, processCount, threadCount             uint32
}

func readSandboxKernel() SandboxKernel {
	var k SandboxKernel
	var p performanceInformation
	p.cb = uint32(unsafe.Sizeof(p))
	if r, ok := call(procK32GetPerformanceInfo, uintptr(unsafe.Pointer(&p)), uintptr(p.cb)); ok && r != 0 {
		k.PagedPoolMB = int64(p.kernelPaged) * int64(p.pageSize) >> 20
	}
	// The System process (process 4) holds the handles a sandbox leaves;
	// the process list gives its count without opening it, which Windows
	// refuses a standard account.
	if system, ok := processTimes()[4]; ok {
		k.SystemHandles = int(system.handles)
	}
	if ms, ok := call(procGetTickCount64); ok {
		k.UpHours = int(ms / 3600000)
	}
	return k
}

// readSandboxPolicies are the values an organization set for Sandbox:
// Group Policy's (HKLM\SOFTWARE\Policies\Microsoft\Windows\Sandbox) and
// Intune's Policy CSP (HKLM\SOFTWARE\Microsoft\PolicyManager\current\
// device\WindowsSandbox). Where both set one, the stricter holds; a value
// not set is left out.
func readSandboxPolicies() map[string]uint32 {
	set := map[string]uint32{}
	for _, path := range []string{`SOFTWARE\Policies\Microsoft\Windows\Sandbox`, `SOFTWARE\Microsoft\PolicyManager\current\device\WindowsSandbox`} {
		key, _ := syscall.UTF16PtrFromString(path)
		var h syscall.Handle
		if syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, key, 0, syscall.KEY_READ, &h) != nil {
			continue
		}
		for _, name := range sandboxPolicyNames {
			p, _ := syscall.UTF16PtrFromString(name)
			var typ, value uint32
			size := uint32(4)
			if syscall.RegQueryValueEx(h, p, nil, &typ, (*byte)(unsafe.Pointer(&value)), &size) == nil && typ == syscall.REG_DWORD {
				if was, ok := set[name]; !ok || value < was {
					set[name] = value
				}
			}
		}
		syscall.RegCloseKey(h)
	}
	return set
}
