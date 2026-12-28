package vault

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
)

// The pipe revealOnce hands its window reaches the new process as the
// handle on its command line, and inheritedPipe reads it there; a handle
// that is no pipe is refused. (The window itself waits for a person's
// Enter, so it is not opened here.)
func TestRevealPipeReachesTheWindowsProcess(t *testing.T) {
	if h := os.Getenv("LMICE_TEST_REVEAL_PIPE"); h != "" {
		pipe, err := inheritedPipe(h)
		if err != nil {
			fmt.Print("error: ", err)
			os.Exit(3)
		}
		text, _ := io.ReadAll(pipe)
		fmt.Printf("read: %s", text)
		os.Exit(0)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	read := syscall.Handle(r.Fd())
	if err := syscall.SetHandleInformation(read, syscall.HANDLE_FLAG_INHERIT, syscall.HANDLE_FLAG_INHERIT); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestRevealPipeReachesTheWindowsProcess$")
	cmd.Env = append(os.Environ(), "LMICE_TEST_REVEAL_PIPE="+strconv.FormatUint(uint64(read), 10))
	cmd.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: []syscall.Handle{read}}
	var out []byte
	done := make(chan error, 1)
	go func() {
		var err error
		out, err = cmd.Output()
		done <- err
	}()
	if _, err := w.Write([]byte("alpha bravo charlie")); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if err := <-done; err != nil || string(out) != "read: alpha bravo charlie" {
		t.Fatalf("the child read %q (%v)", out, err)
	}

	// A file handle is not a pipe.
	f, err := os.CreateTemp(t.TempDir(), "x")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := inheritedPipe(strconv.FormatUint(uint64(f.Fd()), 10)); err == nil {
		t.Error("a file's handle was taken as the pipe")
	}
}
