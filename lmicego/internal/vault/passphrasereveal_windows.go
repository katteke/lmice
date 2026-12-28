package vault

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"syscall"
)

// revealOnce starts lmice in a new console window to show text, handing it
// the text through a pipe whose read end the window's process inherits; the
// calling terminal shows only that a window opened. It returns when the
// window has closed: an error when it ended without Enter (closed by its X,
// or it could not show), so nothing is changed.
func revealOnce(screen io.Writer, text []byte) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close()
	// os.Pipe's handles are not inheritable; the read end is made so, and
	// given to the new process alone (Go passes it in the handle list).
	read := syscall.Handle(r.Fd())
	if err := syscall.SetHandleInformation(read, syscall.HANDLE_FLAG_INHERIT, syscall.HANDLE_FLAG_INHERIT); err != nil {
		w.Close()
		return fmt.Errorf("the passphrase's window could not be given its pipe: %v", err)
	}
	const createNewConsole = 0x00000010
	cmd := exec.Command(exe, "vault", "passphrase", "--show-once", strconv.FormatUint(uint64(read), 10))
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNewConsole, AdditionalInheritedHandles: []syscall.Handle{read}}
	if err := cmd.Start(); err != nil {
		w.Close()
		return fmt.Errorf("the passphrase's window could not be opened: %v", err)
	}
	r.Close()
	fmt.Fprintln(screen, "The passphrase is shown in a new window, not here (an agent can read this terminal, and its scrollback keeps what it shows). Store it in your password manager, then press Enter there: the window clears itself and closes.")
	_, werr := w.Write(text)
	w.Close()
	err = cmd.Wait()
	if werr != nil {
		return fmt.Errorf("the passphrase did not reach its window: %v", werr)
	}
	if err != nil {
		return fmt.Errorf("the passphrase's window ended without Enter (%v)", err)
	}
	return nil
}

// revealConsole is this process's own console, not its standard handles (which
// are NUL in the window revealOnce starts).
func revealConsole() (in, out *os.File, err error) {
	out, err = os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	in, err = os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		out.Close()
		return nil, nil, err
	}
	// ESC[3J and ESC[2J are read as VT sequences only with this mode on.
	const enableVTProcessing = 0x0004
	var mode uint32
	if syscall.GetConsoleMode(syscall.Handle(out.Fd()), &mode) == nil {
		set := syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")
		set.Call(out.Fd(), uintptr(mode|enableVTProcessing))
	}
	return in, out, nil
}

// inheritedPipe is the pipe handle revealOnce passed.
func inheritedPipe(handle string) (*os.File, error) {
	h, err := strconv.ParseUint(handle, 10, 64)
	if err != nil || h == 0 {
		return nil, errors.New("--show-once takes the handle lmice passes")
	}
	var kind uint32
	if kind, err = syscall.GetFileType(syscall.Handle(h)); err != nil || kind != syscall.FILE_TYPE_PIPE {
		return nil, errors.New("--show-once's handle is not a pipe lmice passed")
	}
	return os.NewFile(uintptr(h), "passphrase"), nil
}
