// lmicew starts lmice.exe, the program beside it, with the arguments it was
// given and no console window, waits for it and ends with lmice.exe's exit
// code. When lmice.exe runs, lmicew does nothing else: it reads no file,
// opens no connection and starts no other program.
//
// When lmice.exe cannot be started (it is missing, or Windows refused it,
// as when Microsoft Defender quarantines it), lmicew shows a Windows
// notification saying so, at most one in alertQuiet, and keeps the failure
// in lmice's state folder (alert.go), so the loss is seen within the hour
// and lmice schedules and Attention show it once lmice.exe is back. It
// still ends with a code that is not 0.
//
// lmice's Task Scheduler tasks start lmice.exe through it. lmicew is built
// for Windows' GUI subsystem (go build -ldflags=-H=windowsgui), so Windows
// opens no console for it; lmice.exe gets a console of its own that has no
// window (CREATE_NO_WINDOW), which the programs lmice.exe starts share, and
// standard input and output that are empty. Task Scheduler sees lmice.exe's
// own exit code.
//
// The tasks used to start lmice.exe through `conhost.exe --headless`, an
// undocumented switch of Windows' console host that detection rules read as
// a hidden window and proxy execution (docs/reference/microsoft-defender.md).
//
//	cd lmicego && GOOS=windows go build -trimpath -ldflags="-s -w -H=windowsgui" -o lmicew.exe ./cmd/lmicew
package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// cannotStart is the exit code when lmice.exe cannot be started (missing,
// refused): lmice.exe's own codes are 0 to 4.
const cannotStart = 9

func main() {
	os.Exit(run(os.Args[1:]))
}

// run starts lmice.exe beside this program with args and returns its exit
// code.
func run(args []string) int {
	self, err := os.Executable()
	if err != nil {
		return cannotStart
	}
	exe := filepath.Join(filepath.Dir(self), "lmice.exe")
	cmd := exec.Command(exe, args...)
	noWindow(cmd)
	err = cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		code := exit.ExitCode()
		if why := launchStatus(code); why != "" {
			raise(exe, args, why, time.Now())
		}
		return code
	default:
		raise(exe, args, startRefused(exe, err), time.Now())
		return cannotStart
	}
}

// launchStatus is what a Windows status code that lmice.exe ended with
// says about its start, "" for any other code: Windows ends a process with
// these when it made the process but could not load the program, and
// lmice.exe never ends with one itself.
func launchStatus(code int) string {
	switch uint32(code) {
	case 0xC0000022: // STATUS_ACCESS_DENIED
		return "was refused as it loaded (access denied), likely by Microsoft Defender"
	case 0xC0000428: // STATUS_INVALID_IMAGE_HASH
		return "was refused as it loaded: Windows' code integrity did not accept it"
	case 0xC0000135, 0xC0000142, 0xC000007B: // DLL not found, DLL init failed, bad image
		return "could not be loaded by Windows (status " + hex32(uint32(code)) + ")"
	}
	return ""
}

// startRefused says why Windows did not start lmice.exe at exe.
func startRefused(exe string, err error) string {
	if _, serr := os.Stat(exe); errors.Is(serr, os.ErrNotExist) {
		return "is missing (Microsoft Defender may have taken it, or an install did not finish)"
	}
	var en syscall.Errno
	if errors.As(err, &en) {
		switch en {
		case 225, 226: // ERROR_VIRUS_INFECTED, ERROR_VIRUS_DELETED
			return "was refused by Windows as a virus or unwanted program (Microsoft Defender)"
		case 5: // ERROR_ACCESS_DENIED
			return "was refused (access denied), likely by Microsoft Defender"
		case 1260, 4551: // ERROR_ACCESS_DISABLED_BY_POLICY, ERROR_SYSTEM_INTEGRITY_POLICY_VIOLATION
			return "was blocked by a Windows policy (App Control or Smart App Control)"
		}
	}
	msg := err.Error()
	if i := strings.LastIndex(msg, ": "); i >= 0 {
		msg = msg[i+2:]
	}
	return "could not be started: " + msg
}

// hex32 spells a status code as Windows' documentation does.
func hex32(v uint32) string {
	const digits = "0123456789ABCDEF"
	b := []byte("0x00000000")
	for i := 9; i >= 2; i-- {
		b[i] = digits[v&0xF]
		v >>= 4
	}
	return string(b)
}
