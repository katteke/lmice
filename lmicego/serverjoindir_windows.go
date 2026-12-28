//go:build windows

package main

import (
	"cmp"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unsafe"
)

// serverJoinMakeDir makes the administrator's step's folder, its access
// set as it is made (no moment in which another program may write in it):
// owned by the Administrators group (O:BA, named, as under the "object
// creator" owner policy the owner would be the account that made it,
// whose owner's rights include changing the access list), Local System
// and Administrators may do anything, the owner as owner gets no more
// than to read (OWNER RIGHTS, so an owner other than Administrators could
// not rewrite the list or known_hosts), nothing is inherited from
// ProgramData (whose Users may add files), and the owner's account
// (reader, his SID) may read and remove the files in it, not the folder.
// It fails when the name is there already, so a folder or link another
// program put there first is never used, and when the folder made is not
// owned by Administrators after all, which it removes again. A variable:
// a test, which runs without administrator, brings its own.
var serverJoinMakeDir = func(path, reader string) error {
	sddl := "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;OW)"
	if reader != "" {
		sddl += "(A;OIIO;FRSD;;;" + reader + ")"
	}
	return serverJoinMakeDirOwned(path, sddl, serverJoinAdministrators)
}

// serverJoinMakeDirOwned makes path with the access sddl gives it, then
// reads its owner back: a folder whose owner is not owner is removed and
// refused.
func serverJoinMakeDirOwned(path, sddl, owner string) error {
	conv := syscall.NewLazyDLL("advapi32.dll").NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	if err := conv.Find(); err != nil {
		return err
	}
	text, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return err
	}
	var sd uintptr
	if ok, _, cerr := conv.Call(uintptr(unsafe.Pointer(text)), 1, uintptr(unsafe.Pointer(&sd)), 0); ok == 0 {
		return fmt.Errorf("the folder's access list: %v", cerr)
	}
	defer syscall.LocalFree(syscall.Handle(sd))
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := syscall.SecurityAttributes{Length: uint32(unsafe.Sizeof(syscall.SecurityAttributes{})), SecurityDescriptor: sd}
	if err := syscall.CreateDirectory(name, &sa); err != nil {
		return fmt.Errorf("%s: %v", path, err)
	}
	got, err := serverJoinOwner(path)
	if err != nil || got != owner {
		syscall.RemoveDirectory(name)
		return fmt.Errorf("%s is owned by %s, not %s (%v): removed", path, cmp.Or(got, "nobody known"), owner, err)
	}
	return nil
}

// serverJoinOwner is the SID of path's owner, as Windows reads it.
func serverJoinOwner(path string) (string, error) {
	get := syscall.NewLazyDLL("advapi32.dll").NewProc("GetNamedSecurityInfoW")
	if err := get.Find(); err != nil {
		return "", err
	}
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	const fileObject, ownerInformation = 1, 1
	var owner *syscall.SID
	var sd uintptr
	if rc, _, _ := get.Call(uintptr(unsafe.Pointer(name)), fileObject, ownerInformation, uintptr(unsafe.Pointer(&owner)), 0, 0, 0, uintptr(unsafe.Pointer(&sd))); rc != 0 {
		return "", syscall.Errno(rc)
	}
	defer syscall.LocalFree(syscall.Handle(sd))
	if owner == nil {
		return "", fmt.Errorf("%s has no owner", path)
	}
	return owner.String()
}

// serverJoinHold opens path to read and holds it so that no other program
// may write, rename or remove it, nor rename a folder above it, while the
// handle is open (share read only: no FILE_SHARE_WRITE or
// FILE_SHARE_DELETE).
func serverJoinHold(path string) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ, syscall.FILE_SHARE_READ, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	return os.NewFile(uintptr(h), path), nil
}

// serverJoinReader is the SID of the account this runs as, the owner's,
// which the administrator's step lets read its result.
func serverJoinReader() string {
	t, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return ""
	}
	defer t.Close()
	u, err := t.GetTokenUser()
	if err != nil {
		return ""
	}
	sid, err := u.User.Sid.String()
	if err != nil {
		return ""
	}
	return sid
}

// serverJoinTrustedOwners are the owners ProgramData may have: Local
// System, the Administrators group and TrustedInstaller, as Windows sets
// it up. One owned by another account is that account's to rewrite.
var serverJoinTrustedOwners = []string{"S-1-5-18", serverJoinAdministrators, serverJoinTrustedInstaller}

// serverJoinProgramDataCheck refuses a ProgramData the administrator's
// step must not use: dir is not the one on Windows' own drive
// (windowsProgramData), it or a folder above it is a link (a junction or a
// symbolic link another program could point elsewhere between a check and
// a use), or its owner is not one of serverJoinTrustedOwners. A variable:
// a test's ProgramData is a folder of its own.
var serverJoinProgramDataCheck = func(dir string) error {
	want, err := windowsProgramData()
	if err != nil {
		return err
	}
	if !strings.EqualFold(filepath.Clean(dir), want) {
		return fmt.Errorf("%s is not ProgramData on Windows' own drive (%s)", dir, want)
	}
	for p := want; ; {
		name, err := syscall.UTF16PtrFromString(p)
		if err != nil {
			return err
		}
		attrs, err := syscall.GetFileAttributes(name)
		if err != nil {
			return fmt.Errorf("%s: %v", p, err)
		}
		if attrs&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return fmt.Errorf("%s is a link (a junction or symbolic link)", p)
		}
		up := filepath.Dir(p)
		if up == p {
			break
		}
		p = up
	}
	owner, err := serverJoinOwner(want)
	if err != nil {
		return err
	}
	if !slices.Contains(serverJoinTrustedOwners, owner) {
		return fmt.Errorf("%s is owned by %s, not by Local System, Administrators or TrustedInstaller", want, owner)
	}
	return nil
}

// serverJoinUserEnvironment is the owner's own environment, which Windows
// gives every process it starts as administrator from his account: the
// names of the values of HKCU\Environment, HKCU\Volatile Environment and
// its keys per session, by key. A variable: a test brings its own.
var serverJoinUserEnvironment = func() map[string][]string {
	keys := []string{`Environment`, `Volatile Environment`}
	if k, ok := openKey(syscall.HKEY_CURRENT_USER, `Volatile Environment`); ok {
		for i := uint32(0); ; i++ {
			b := make([]uint16, 256)
			n := uint32(len(b))
			if syscall.RegEnumKeyEx(k, i, &b[0], &n, nil, nil, nil, nil) != nil {
				break
			}
			keys = append(keys, `Volatile Environment\`+syscall.UTF16ToString(b[:n]))
		}
		syscall.RegCloseKey(k)
	}
	values := map[string][]string{}
	for _, key := range keys {
		values[key] = registryValueNames(syscall.HKEY_CURRENT_USER, key)
	}
	return values
}

// serverJoinSystemEnvironment is the names in Windows' own environment
// (HKLM's Session Manager\Environment). A variable: a test brings its own.
var serverJoinSystemEnvironment = func() []string {
	return registryValueNames(syscall.HKEY_LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`)
}

// registryValueNames are the names of the values of a key.
func registryValueNames(root syscall.Handle, path string) []string {
	k, ok := openKey(root, path)
	if !ok {
		return nil
	}
	defer syscall.RegCloseKey(k)
	enum := syscall.NewLazyDLL("advapi32.dll").NewProc("RegEnumValueW")
	var names []string
	for i := uint32(0); ; i++ {
		b := make([]uint16, 16384)
		n := uint32(len(b))
		if rc, _, _ := enum.Call(uintptr(k), uintptr(i), uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)), 0, 0, 0, 0); rc != 0 {
			break
		}
		names = append(names, syscall.UTF16ToString(b[:n]))
	}
	return names
}

// jobExtendedLimit is JOBOBJECT_EXTENDED_LIMIT_INFORMATION.
type jobExtendedLimit struct {
	perProcessUserTimeLimit, perJobUserTimeLimit int64
	limitFlags                                   uint32
	minimumWorkingSetSize, maximumWorkingSetSize uintptr
	activeProcessLimit                           uint32
	affinity                                     uintptr
	priorityClass, schedulingClass               uint32
	ioCounters                                   [6]uint64
	processMemoryLimit, jobMemoryLimit           uintptr
	peakProcessMemoryUsed, peakJobMemoryUsed     uintptr
}

// serverJoinNewJob is a job object that ends the processes in it when its
// last handle closes (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE): when this lmice
// ends, by itself or ended by another program, Windows closes the handle.
// A process the job's process starts leaves the job silently
// (JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK): the elevated PowerShell that
// Windows starts for the asking one, with it as its parent, is not in the
// job, so ending lmice never ends the administrator's step halfway.
func serverJoinNewJob() (syscall.Handle, error) {
	k32 := syscall.NewLazyDLL("kernel32.dll")
	job, _, err := k32.NewProc("CreateJobObjectW").Call(0, 0)
	if job == 0 {
		return 0, fmt.Errorf("CreateJobObjectW: %v", err)
	}
	const jobObjectExtendedLimitInformation, killOnJobClose, silentBreakawayOK = 9, 0x2000, 0x1000
	info := jobExtendedLimit{limitFlags: killOnJobClose | silentBreakawayOK}
	if ok, _, err := k32.NewProc("SetInformationJobObject").Call(job, jobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info)); ok == 0 {
		syscall.CloseHandle(syscall.Handle(job))
		return 0, fmt.Errorf("SetInformationJobObject: %v", err)
	}
	return syscall.Handle(job), nil
}

// serverJoinAssign puts the process pid in job.
func serverJoinAssign(job syscall.Handle, pid int) error {
	const processSetQuota, processTerminate = 0x0100, 0x0001
	p, err := syscall.OpenProcess(processSetQuota|processTerminate, false, uint32(pid))
	if err != nil {
		return fmt.Errorf("OpenProcess: %v", err)
	}
	defer syscall.CloseHandle(p)
	if ok, _, err := syscall.NewLazyDLL("kernel32.dll").NewProc("AssignProcessToJobObject").Call(uintptr(job), uintptr(p)); ok == 0 {
		return fmt.Errorf("AssignProcessToJobObject: %v", err)
	}
	return nil
}

// serverJoinResume lets the process pid, started suspended, run
// (NtResumeProcess: Go's exec keeps no handle of its first thread).
func serverJoinResume(pid int) error {
	const processSuspendResume = 0x0800
	p, err := syscall.OpenProcess(processSuspendResume, false, uint32(pid))
	if err != nil {
		return fmt.Errorf("OpenProcess: %v", err)
	}
	defer syscall.CloseHandle(p)
	if status, _, _ := syscall.NewLazyDLL("ntdll.dll").NewProc("NtResumeProcess").Call(uintptr(p)); status != 0 {
		return fmt.Errorf("NtResumeProcess: NTSTATUS 0x%08x", uint32(status))
	}
	return nil
}

// serverJoinStartTied starts cmd suspended, puts it in a job of this
// process's (serverJoinNewJob) and only then lets it run, so it runs no
// instruction outside the job; release closes the job once cmd is done.
// A process that could not be put in the job is ended before it ran.
func serverJoinStartTied(cmd *exec.Cmd) (release func(), err error) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	const createSuspended = 0x00000004
	cmd.SysProcAttr.CreationFlags |= createSuspended
	job, err := serverJoinNewJob()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		syscall.CloseHandle(job)
		return nil, err
	}
	if err := serverJoinAssign(job, cmd.Process.Pid); err == nil {
		err = serverJoinResume(cmd.Process.Pid)
	}
	if err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		syscall.CloseHandle(job)
		return nil, err
	}
	return func() { syscall.CloseHandle(job) }, nil
}

// serverJoinWriteProtected makes path, a new file, with its access list
// set as it is made: Local System and Administrators alone, nothing
// inherited from the folder (the owner's account may read the files of
// the step's folder, and the text is a tunnel's key). It holds text, and
// is removed again when the write fails. A variable: a test writes with
// os.WriteFile instead (serverjoindir_other.go).
var serverJoinWriteProtected = func(path, text string) error {
	conv := syscall.NewLazyDLL("advapi32.dll").NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	if err := conv.Find(); err != nil {
		return err
	}
	sddl, err := syscall.UTF16PtrFromString("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)")
	if err != nil {
		return err
	}
	var sd uintptr
	if ok, _, cerr := conv.Call(uintptr(unsafe.Pointer(sddl)), 1, uintptr(unsafe.Pointer(&sd)), 0); ok == 0 {
		return fmt.Errorf("the file's access list: %v", cerr)
	}
	defer syscall.LocalFree(syscall.Handle(sd))
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := syscall.SecurityAttributes{Length: uint32(unsafe.Sizeof(syscall.SecurityAttributes{})), SecurityDescriptor: sd}
	h, err := syscall.CreateFile(name, syscall.GENERIC_WRITE, 0, &sa, syscall.CREATE_NEW, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return fmt.Errorf("%s: %v", path, err)
	}
	f := os.NewFile(uintptr(h), path)
	_, err = f.WriteString(text)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}
