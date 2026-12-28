//go:build windows

package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// Windows' own ssh.exe (OpenSSH_for_Windows 9.5p2) never ends in an SSH
// session on the PC (session 0, no desktop) when one of its standard
// handles is a synchronous pipe, the kind CreatePipe makes and Go's
// os/exec, .NET and git hand a child: with stdout or stderr one, the
// remote command finishes, its output arrives, and ssh.exe stays in
// closing that pipe (its last log line chan_shutdown_write on that fd);
// with stdin one, the remote side never gets the end of its input. Given
// pipe ends opened for overlapped I/O, or files, it ends at once (measured
// on a PC). runSSHClient therefore hands ssh.exe such
// a pipe end for each standard handle that would be a pipe, and copies
// between it and the reader or writer the caller gave.

var (
	kernel32Pipes       = syscall.NewLazyDLL("kernel32.dll")
	procCreateNamedPipe = kernel32Pipes.NewProc("CreateNamedPipeW")
	sshPipeSeq          atomic.Int64
)

const (
	pipeAccessInbound        = 0x00000001
	pipeAccessOutbound       = 0x00000002
	fileFlagFirstPipeInst    = 0x00080000
	fileFlagOverlapped       = 0x40000000
	pipeRejectRemoteClients  = 0x00000008
	sshPipeBuffer            = 64 << 10
	fileTypePipe             = 3
	sshPipeDrainAfterExitMax = 2 * time.Second
)

// overlappedPipe is a one-way pipe between this process's end (ours,
// synchronous, as os.File reads and writes) and the child's end, opened
// for overlapped I/O; toChild: the child reads it (its stdin), else writes
// it. One instance, local clients only, made under a fresh name and
// connected at once, so nothing else can take it.
func overlappedPipe(toChild bool) (ours, child *os.File, err error) {
	name := fmt.Sprintf(`\\.\pipe\lmice-ssh-%d-%d-%d`, os.Getpid(), sshPipeSeq.Add(1), time.Now().UnixNano())
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, nil, err
	}
	access, childAccess := uintptr(pipeAccessInbound), uint32(syscall.GENERIC_WRITE)
	if toChild {
		access, childAccess = pipeAccessOutbound, syscall.GENERIC_READ
	}
	h, _, callErr := procCreateNamedPipe.Call(uintptr(unsafe.Pointer(n)),
		access|fileFlagFirstPipeInst, pipeRejectRemoteClients,
		1, sshPipeBuffer, sshPipeBuffer, 0, 0)
	if syscall.Handle(h) == syscall.InvalidHandle {
		return nil, nil, fmt.Errorf("a pipe for ssh: %v", callErr)
	}
	c, err := syscall.CreateFile(n, childAccess, 0, nil, syscall.OPEN_EXISTING, fileFlagOverlapped, 0)
	if err != nil {
		syscall.CloseHandle(syscall.Handle(h))
		return nil, nil, fmt.Errorf("a pipe for ssh: %v", err)
	}
	return os.NewFile(h, name), os.NewFile(uintptr(c), name), nil
}

// needsRelay: this standard handle would reach ssh.exe as a synchronous
// pipe (a reader or writer os/exec copies through a pipe of its own, or a
// pipe it was given). A console, a file or none goes to ssh.exe as it is.
func needsRelay(v any) bool {
	if v == nil {
		return false
	}
	f, ok := v.(*os.File)
	if !ok {
		return true
	}
	t, err := syscall.GetFileType(syscall.Handle(f.Fd()))
	return err == nil && t == fileTypePipe
}

// relayGate serializes the two copies when stdout and stderr go to one
// writer (as CombinedOutput does), and drops what comes once runSSHClient
// has returned, so the caller's writer is its own again.
type relayGate struct {
	mu      sync.Mutex
	stopped bool
}

type gatedWriter struct {
	g *relayGate
	w io.Writer
}

func (l gatedWriter) Write(p []byte) (int, error) {
	l.g.mu.Lock()
	defer l.g.mu.Unlock()
	if l.g.stopped {
		return len(p), nil
	}
	return l.w.Write(p)
}

// runSSHClient is cmd.Run for a command that starts ssh.exe, with each
// standard handle that would be a pipe handed over as an overlapped pipe
// end (above).
func runSSHClient(cmd *exec.Cmd) error {
	var (
		gate     relayGate
		copies   sync.WaitGroup
		children []*os.File
	)
	closeAll := func(files []*os.File) {
		for _, f := range files {
			f.Close()
		}
	}
	relayOut := func(w io.Writer) (io.Writer, error) {
		if w == nil || !needsRelay(w) {
			return w, nil
		}
		ours, child, err := overlappedPipe(false)
		if err != nil {
			return nil, err
		}
		children = append(children, child)
		copies.Add(1)
		go func() {
			defer copies.Done()
			// Ends when every holder of the child's end has closed it.
			io.Copy(gatedWriter{&gate, w}, ours)
			ours.Close()
		}()
		return child, nil
	}
	var err error
	if cmd.Stdin != nil && needsRelay(cmd.Stdin) {
		ours, child, perr := overlappedPipe(true)
		if perr != nil {
			return perr
		}
		children = append(children, child)
		in := cmd.Stdin
		// Its end closed when the input ends, or a write fails once the
		// child has gone; not waited for, as a pipe given in may never end.
		go func() {
			io.Copy(ours, in)
			ours.Close()
		}()
		cmd.Stdin = child
	}
	if cmd.Stdout, err = relayOut(cmd.Stdout); err == nil {
		cmd.Stderr, err = relayOut(cmd.Stderr)
	}
	if err != nil {
		closeAll(children)
		return err
	}
	err = cmd.Start()
	// The child has its own copies now; ours would keep the pipes open.
	closeAll(children)
	if err == nil {
		err = cmd.Wait()
	}
	// What ssh.exe started (a ProxyCommand's ssh) could hold an end open
	// after it ended: copy what came, then stop waiting. A copy still
	// reading ends with that holder; closing its end here would wait for
	// the read too, so it is left to end by itself, writing nowhere.
	done := make(chan struct{})
	go func() { copies.Wait(); close(done) }()
	wait := cmd.WaitDelay
	if wait <= 0 || wait > sshPipeDrainAfterExitMax {
		wait = sshPipeDrainAfterExitMax
	}
	select {
	case <-done:
	case <-time.After(wait):
		gate.mu.Lock()
		gate.stopped = true
		gate.mu.Unlock()
	}
	return err
}
