package main

// lmice's front door on Linux (ADR 0132): every command runs natively in
// Go. Before dispatching a command line, the front door expands short
// aliases (`devices`, `emergency`, `switch`, `map`), enforces site-level
// LAN restrictions, and refuses commands whose module is switched off on
// this device (modules.go).
//
// `lmice-go` is kept as a symlink to `lmice` for remote probes, systemd
// timers, and scripts that still invoke it by that name; invoked as
// `lmice-go`, it runs directly without module refusals.

import (
	"os"
	"path/filepath"
	"strings"
)

// frontDoorExe is this program's own path, links resolved (a variable for
// tests).
var frontDoorExe = func() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}

// frontDoorName is the name this program was started by (a variable for
// tests).
var frontDoorName = func() string { return os.Args[0] }

// setupSub is lmice setup's subcommand in rest: its first word that is no
// option and no value of --like or --for.
func setupSub(rest []string) string {
	for i := 0; i < len(rest); i++ {
		switch a := rest[i]; {
		case a == "--":
			return ""
		case a == "--like" || a == "--for":
			i++
		case !strings.HasPrefix(a, "-"):
			return a
		}
	}
	return ""
}

// frontDoor runs the pre-dispatch checks for `lmice` on Linux and returns
// the normalized arguments for run.
func frontDoor(args []string) ([]string, error) {
	if filepath.Base(frontDoorName()) == "lmice-go" {
		// lmice-go is kept as an alias for fleet probes and timers.
		return args, nil
	}
	args = devicesWord(args)
	// lmice lan's sweep is refused on a company site (serversite.go),
	// whether its module is on or not.
	if err := siteLanRefusal(args); err != nil {
		return nil, err
	}
	// A command of a module that is off here is refused first (modules.go).
	if err := moduleRefusal(commandWord(args)); err != nil {
		return nil, err
	}
	return args, nil
}

// devicesWord expands lmice's short command aliases (`devices`, `emergency`,
// `switch`, `map`) to their canonical command paths.
func devicesWord(args []string) []string {
	if len(args) == 0 {
		return args
	}
	if args[0] == "emergency" {
		return append([]string{"rescue", "status"}, args[1:]...)
	}
	if args[0] == "switch" {
		return append([]string{"workspace", "switch"}, args[1:]...)
	}
	if args[0] == "map" {
		return append([]string{"workspace", "map"}, args[1:]...)
	}
	if args[0] != "devices" {
		return args
	}
	if len(args) > 1 && (args[1] == "check" || args[1] == "status") {
		return append([]string{"fleet", "status"}, args[2:]...)
	}
	return append([]string{"fleet", "list"}, args[1:]...)
}
