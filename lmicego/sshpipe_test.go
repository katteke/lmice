package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestSSHClientHelper is the program runSSHClient starts in the test below
// (this test binary again, in place of ssh): reads its stdin to the end, 3
// MB on stdout in lines, a line on stderr saying how much it read, exit 7.
func TestSSHClientHelper(t *testing.T) {
	if os.Getenv("LMICE_SSHPIPE_HELPER") != "1" {
		t.Skip("run by TestRunSSHClientCopiesEverythingAndTheExitCode")
	}
	in, _ := io.ReadAll(os.Stdin)
	line := strings.Repeat("x", 99) + "\n"
	for i := 0; i < 30000; i++ {
		os.Stdout.WriteString(line)
	}
	fmt.Fprintf(os.Stderr, "said on stderr, read %d\n", len(in))
	helperExit(7)
}

// runSSHClient passes on the whole input, output and the exit code, from a
// reader and to writers of the caller's (relayed through pipe ends ssh.exe
// can close on Windows), and to one writer for both, as CombinedOutput does.
func TestRunSSHClientCopiesEverythingAndTheExitCode(t *testing.T) {
	cmd := func() *exec.Cmd {
		c := exec.Command(os.Args[0], "-test.run=^TestSSHClientHelper$")
		c.Env = append(os.Environ(), "LMICE_SSHPIPE_HELPER=1")
		return c
	}
	var out, errs bytes.Buffer
	c := cmd()
	c.Stdin = strings.NewReader(strings.Repeat("y", 1<<20))
	c.Stdout, c.Stderr = &out, &errs
	err := runSSHClient(c)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 7 {
		t.Fatalf("exit: %v", err)
	}
	if out.Len() != 30000*100 || strings.Count(out.String(), "\n") != 30000 {
		t.Fatalf("stdout %d bytes", out.Len())
	}
	if !strings.Contains(errs.String(), "said on stderr, read 1048576") {
		t.Fatalf("stderr %q", errs.String())
	}

	var both bytes.Buffer
	c = cmd()
	c.Stdout, c.Stderr = &both, &both
	err = runSSHClient(c)
	if !errors.As(err, &exit) || exit.ExitCode() != 7 {
		t.Fatalf("combined exit: %v", err)
	}
	// Stdout and stderr write concurrently to &both, so stderr may land
	// mid-line between stdout chunks; removing the one stderr line rejoins
	// the exact stdout stream and still fails if any byte is dropped.
	const wantStderr = "said on stderr, read 0\n"
	combined := both.String()
	withoutStderr := strings.Replace(combined, wantStderr, "", 1)
	if combined == withoutStderr || len(withoutStderr) != 30000*100 || strings.Count(withoutStderr, strings.Repeat("x", 99)+"\n") != 30000 {
		t.Fatalf("combined %d bytes (without stderr %d bytes)", both.Len(), len(withoutStderr))
	}

	c = cmd()
	c.Path = os.Args[0] + "-not-there"
	if err := runSSHClient(c); err == nil {
		t.Fatal("a program that is not there started")
	}
}
