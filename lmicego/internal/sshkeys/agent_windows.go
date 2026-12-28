//go:build windows

package sshkeys

import (
	"io"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// dialAgent opens the OpenSSH agent's named pipe, as a file, and keeps it
// only when the process serving the pipe is the ssh-agent service that
// runs: when the service is stopped, any program may make a pipe of that
// name and would get the plain keys lmice adds.
func dialAgent() (io.ReadWriteCloser, error) {
	pid, ok := agentServicePID()
	if !ok {
		return nil, ErrNoAgent
	}
	f, err := os.OpenFile(`\\.\pipe\openssh-ssh-agent`, os.O_RDWR, 0)
	if err != nil {
		return nil, ErrNoAgent
	}
	var server uint32
	if err := windows.GetNamedPipeServerProcessId(windows.Handle(f.Fd()), &server); err != nil || server != pid {
		f.Close()
		return nil, ErrNoAgent
	}
	return f, nil
}

// agentServicePID is the process of the ssh-agent service when it runs.
func agentServicePID() (uint32, bool) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, false
	}
	defer windows.CloseServiceHandle(scm)
	name, _ := windows.UTF16PtrFromString("ssh-agent")
	svc, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0, false
	}
	defer windows.CloseServiceHandle(svc)
	var st windows.SERVICE_STATUS_PROCESS
	var need uint32
	if err := windows.QueryServiceStatusEx(svc, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&st)), uint32(unsafe.Sizeof(st)), &need); err != nil {
		return 0, false
	}
	if st.CurrentState != windows.SERVICE_RUNNING || st.ProcessId == 0 {
		return 0, false
	}
	return st.ProcessId, true
}
