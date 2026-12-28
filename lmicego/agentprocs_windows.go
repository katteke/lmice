//go:build windows

package main

// The process table for lmice processes --agents on Windows: every process
// from the process list (no handle), and for this account's own processes
// in this session their command line and the names of the agent
// variables they carry, read from the process's own parameters
// (PEB.ProcessParameters, the 64-bit layout) with a limited query and a
// memory read, which Windows grants for one's own processes. No value is
// kept but CLAUDE_PID's number.

import (
	"encoding/binary"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

var (
	procNtQueryInformationProcess = ntdll.NewProc("NtQueryInformationProcess")
	procReadProcessMemory         = kernel32.NewProc("ReadProcessMemory")
)

// readAgentProcessTable is every process, this account's in this session
// with its command line and agent variables.
func readAgentProcessTable() (procTable, error) {
	all := processTimes()
	self := uint32(os.Getpid())
	me, ok := all[self]
	if !ok {
		return nil, errNoProcessList
	}
	account := readProcessAccount(self)
	t := procTable{}
	for pid, p := range all {
		f := procFact{PID: pid, Parent: p.parent, Name: p.name, CPU: p.cpu}
		if p.created > 0 {
			f.Started = p.created/10_000_000 - 11_644_473_600
		}
		if p.session == me.session && pid != 0 && pid != 4 {
			if line, env, read := readProcessParameters(pid); read && account != "" && readProcessAccount(pid) == account {
				f.Own, f.Line = true, line
				f.AgentEnv, f.AgentPID = agentVariables(env)
				f.Path = readProcessImage(pid)
			}
		}
		if f.Path == "" && codingAgent(f.Name, "", "") == "" && (strings.EqualFold(f.Name, "node.exe") || strings.EqualFold(f.Name, "bun.exe")) {
			f.Path = readProcessImage(pid)
		}
		t[pid] = f
	}
	return t, nil
}

// readMemory reads len(buf) bytes at addr of process h.
func readMemory(h syscall.Handle, addr uintptr, buf []byte) bool {
	var n uintptr
	r, ok := call(procReadProcessMemory, uintptr(h), addr, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&n)))
	return ok && r != 0 && n == uintptr(len(buf))
}

// readProcessParameters is a process's command line and environment block
// (UTF-16), from RTL_USER_PROCESS_PARAMETERS: CommandLine at 0x70 (length)
// and 0x78 (buffer), Environment at 0x80, EnvironmentSize at 0x3F0.
// false when the process may not be read (another account's, an elevated
// one) or this is a 32-bit build.
func readProcessParameters(pid uint32) (string, []uint16, bool) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		return "", nil, false
	}
	const access = 0x1000 | 0x0010 // PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ
	h, err := syscall.OpenProcess(access, false, pid)
	if err != nil {
		return "", nil, false
	}
	defer syscall.CloseHandle(h)
	var basic [6]uintptr // PROCESS_BASIC_INFORMATION; PebBaseAddress is the second
	var size uint32
	r, ok := call(procNtQueryInformationProcess, uintptr(h), 0, uintptr(unsafe.Pointer(&basic[0])), unsafe.Sizeof(basic), uintptr(unsafe.Pointer(&size)))
	if !ok || r != 0 || basic[1] == 0 {
		return "", nil, false
	}
	var word [8]byte
	if !readMemory(h, basic[1]+0x20, word[:]) {
		return "", nil, false
	}
	params := uintptr(binary.LittleEndian.Uint64(word[:]))
	head := make([]byte, 0x3F8)
	if params == 0 || !readMemory(h, params, head) {
		return "", nil, false
	}
	line := ""
	if n, at := binary.LittleEndian.Uint16(head[0x70:]), uintptr(binary.LittleEndian.Uint64(head[0x78:])); n > 0 && at != 0 {
		buf := make([]byte, n&^1)
		if readMemory(h, at, buf) {
			line = utf16Bytes(buf)
		}
	}
	var env []uint16
	if at, n := uintptr(binary.LittleEndian.Uint64(head[0x80:])), binary.LittleEndian.Uint64(head[0x3F0:]); at != 0 && n >= 2 && n <= 1<<20 {
		buf := make([]byte, n&^1)
		if readMemory(h, at, buf) {
			env = make([]uint16, len(buf)/2)
			for i := range env {
				env[i] = binary.LittleEndian.Uint16(buf[2*i:])
			}
		}
	}
	return line, env, true
}

func utf16Bytes(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return syscall.UTF16ToString(append(u, 0))
}
