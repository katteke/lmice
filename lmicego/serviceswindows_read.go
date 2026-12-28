package main

// `lmice.exe probe services`: services.ps1's read done by lmice.exe itself
// on a Windows PC, in Go, from the service control manager
// (EnumServicesStatusExW for each Win32 service's name, display name, state
// and exit code, QueryServiceConfigW for its program and start type;
// serviceswindows_read_windows.go) instead of CIM's Win32_Service, which
// reads the same manager. The same lines in the same order (the manager's,
// by name): the services whose program is not under \Windows\, each
// active (running), failed (set to start automatically and stopped with an
// exit code other than 0 and 1077, "never started") or inactive. A service
// whose program cannot be read (the account may not query it) is left out,
// as the script leaves out one whose PathName CIM could not read.

import (
	"regexp"
)

// winService is one service as the manager gave it.
type winService struct {
	Name, Display, Path string
	Running             bool
	StartType           uint32 // SERVICE_BOOT_START 0 ... SERVICE_DISABLED 4
	ExitCode            uint32 // dwWin32ExitCode
	PID                 uint32 // the process it runs in, 0 when stopped
}

// winServicesReader reads the PC; a test replaces it.
var winServicesReader = readWinServices

// windowsOwnService: a program under \Windows\, the script's -notmatch
// '\\Windows\\' (without case).
var windowsOwnService = regexp.MustCompile(`(?i)\\Windows\\`)

// servicesWindowsFacts is services.ps1's answer, read in Go.
func servicesWindowsFacts() ([]string, error) {
	list, err := winServicesReader()
	if err != nil {
		return nil, err
	}
	return servicesWindowsLines(list), nil
}

// servicesWindowsLines writes the services as the script does, probe=go
// first.
func servicesWindowsLines(list []winService) []string {
	out := []string{"probe=go"}
	for _, s := range list {
		if s.Path == "" || windowsOwnService.MatchString(s.Path) {
			continue
		}
		mode := winStartMode(s.StartType)
		state := "inactive"
		switch {
		case s.Running:
			state = "active"
		case mode == "auto" && s.ExitCode != 0 && s.ExitCode != 1077:
			state = "failed"
		}
		out = append(out, "svc=windows|"+s.Name+"|"+state+"|"+mode+": "+s.Display)
	}
	return out
}

// winStartMode is Win32_Service's StartMode for a start type, in lower case.
func winStartMode(t uint32) string {
	if t < 5 {
		return []string{"boot", "system", "auto", "manual", "disabled"}[t]
	}
	return "unknown"
}
