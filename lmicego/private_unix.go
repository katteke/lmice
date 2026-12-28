//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// privateSelf is this program's own path, links resolved, for the close
// it schedules.
func privateSelf() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}

// privateSleeperName is the sleeper's name in ps, so a close stops only
// its own sleeper, never a process that took its number later.
const privateSleeperName = "lmice-private-close"

// privateSleeper starts a detached shell, in a session of its own so a
// closed terminal does not stop it, that sleeps and then runs lmice private
// close -y in its place.
func privateSleeper(exe string, after time.Duration) (string, error) {
	cmd := exec.Command("/bin/sh", "-c", `sleep "$1" && exec "$2" private close -y`, privateSleeperName, strconv.Itoa(int(after.Seconds())), exe)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return "", err
	}
	defer null.Close()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = null, null, null
	if err := cmd.Start(); err != nil {
		return "", err
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	return fmt.Sprintf("pid:%d", pid), nil
}

// privateStopSleeper stops the sleeper a handle names, when it is still
// that sleeper and not this run itself (the sleeper becomes the close).
func privateStopSleeper(handle string) {
	pid, err := strconv.Atoi(strings.TrimPrefix(handle, "pid:"))
	if err != nil || pid <= 1 || pid == os.Getpid() {
		return
	}
	out, err := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "command=").Output()
	if err != nil || !strings.Contains(string(out), privateSleeperName) {
		return
	}
	_ = syscall.Kill(pid, syscall.SIGTERM)
}
