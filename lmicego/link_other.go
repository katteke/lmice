//go:build !windows

package main

// lmice link outside Windows (link.go): the device's end runs here; the
// PC's end is lmice.exe's, so its power and task parts do nothing here
// and a test can run a session.

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

// awakeHold keeps nothing awake outside Windows.
type awakeHold struct{ on bool }

func (a *awakeHold) set(bool) {}

// locksAfter is not read outside Windows.
func locksAfter() uint32 { return 0 }

// pluggedIn is not read outside Windows.
func pluggedIn() bool { return false }

// linkSingle holds a lock file beside the reach key; running: another link
// holds it.
func linkSingle() (release func(), running bool) {
	f, err := os.OpenFile(filepath.Join(fleetStateDir(), "link.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return func() {}, false
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return func() {}, true
	}
	return func() { f.Close() }, false
}

func hideWindow(*exec.Cmd) {}

func linkDetach() (bool, error) { return false, nil }

func linkTaskThere() bool { return false }

func linkTaskAdd() error { return nil }

func linkTaskRemove() error { return nil }

// Task Scheduler is Windows'; outside it these are never reached.
func taskUser() (string, string, error) { return "", "", errors.New("Task Scheduler is Windows'") }

var taskAdd = func(string, string, bool) error { return errors.New("Task Scheduler is Windows'") }

var taskRemove = func(string) error { return nil }

var taskStart = func(string) error { return errors.New("Task Scheduler is Windows'") }

// linkStop: outside Windows no link runs as a task's child.
func linkStop() {}
