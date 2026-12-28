// The data boundary (ADR 0120): a device whose data stays on it.
//
// `data = "local"` on a device in the fleet file keeps its data on it while
// LinuxMice still manages it. Every command says what it does with data
// (Command.Data, a test fails when one does not), a command that shows a
// local device's work answers only at that device's own keyboard, one that
// moves data does not run on it, and inventory leaves a local device's
// repositories out.
package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"linuxmice/lmicego/internal/platform"
)

// The fleet file's value for a device whose data stays on it.
const dataLocal = "local"

// What a command does with a device's data, as lmice's DATA table says it.
const (
	// dataMachine reads facts about the machine or changes how it runs.
	dataMachine = "machine"
	// dataSettings brings configuration, tools or settings onto a device.
	dataSettings = "settings"
	// dataShows shows the work on a device (files and their names,
	// repositories, history, screen) to whoever asked.
	dataShows = "shows"
	// dataMoves copies data from one device to another.
	dataMoves = "moves"
)

// running is what the command being run does with data, and its name
// (set by run).
var running, runningName = dataMachine, ""

// overSSH: this run was started over SSH, or by a PC's link (link.go), so
// what it prints goes to another device.
func overSSH() bool {
	return os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_CLIENT") != "" || os.Getenv(linkVar) != ""
}

// dataRefusal is the refusal for a command (`lmice NAME`) that would show or
// move m's data, as lmice words it.
func dataRefusal(data, command, device string, askedOverSSH bool) string {
	what := fmt.Sprintf("`lmice %s` would show its files, repositories or screen on another device", command)
	switch {
	case data == dataMoves:
		what = fmt.Sprintf("`lmice %s` copies data between devices, so it does not run with %s at either end", command, device)
	case askedOverSSH:
		what = fmt.Sprintf("`lmice %s` shows its files, repositories or screen and was asked over SSH, so its answer would leave it; at %s's own keyboard it answers", command, device)
	}
	return fmt.Sprintf("%s keeps its data on it (data = \"local\" %s): %s. Nothing was read or copied. lmice still manages %s: lmice health -d %s, lmice inventory -d %s, lmice services -d %s, lmice tweaks -d %s",
		device, fleetDataSource(platform.DeviceName(""), device), what, device, device, device, device, device)
}

// commandSubject returns the command name shown in a data-boundary refusal
// (for example "fleet fetch" rather than bare "fleet").
func commandSubject(c Command, rest []string) string {
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		switch c.Name {
		case "fleet", "files", "workspace", "backups", "agents", "github", "checkouts", "handover":
			return c.Name + " " + rest[0]
		case "space":
			if len(rest) > 1 && rest[0] == "data" && !strings.HasPrefix(rest[1], "-") {
				return "space data " + rest[1]
			}
			return c.Name + " " + rest[0]
		}
	}
	return c.Name
}

// boundary says why the running command may not read machine m, or "".
func boundary(data, command string, m Machine, this string, askedOverSSH bool) string {
	if m.Data != dataLocal {
		return ""
	}
	here := m.ID == this
	switch {
	case data == dataMoves:
	case data == dataShows && !(here && !askedOverSSH):
	default:
		return ""
	}
	return dataRefusal(data, command, m.ID, here && data == dataShows)
}

// commandData is what this run of c does with data: c.Data, except for
// `lmice space data save` (moves) and `lmice github push --releases`, which copies lmice's own signed release
// files (what lmice tools publish built, from lmice's code) to the fleet's
// GitHub releases repository and nothing of a device: settings, as lmice
// tools is. githubpush.go refuses --releases beside a repository, --all or
// --branch, so no repository travels with it.
func commandData(c Command, rest []string) string {
	// lmice harden on lmice.exe shows the PC's security settings and its
	// firewall's rules (hardenwindows.go); on Linux it reads and sets the
	// kernel's network hardening.
	if c.Name == "harden" && platform.NativeWindows {
		return dataShows
	}
	// lmice net and net conf only read the hub (nethub.go); join, add,
	// remove, policy and a Mac's member side change settings.
	if c.Name == "net" && (len(rest) == 0 || strings.HasPrefix(rest[0], "-") || rest[0] == "conf") {
		return dataMachine
	}
	// lmice setup on Linux (setuplinux.go) reads a device and its setup
	// file, save and confirm write that file; apply adds packages, files
	// and checkouts, as the Rust lmice's DATA table had them. lmice.exe's
	// keeps its own.
	if c.Name == "setup" && !platform.NativeWindows && setupSub(rest) != "apply" {
		return dataMachine
	}
	if c.Name == "checkouts" {
		switch {
		case len(rest) == 0 || strings.HasPrefix(rest[0], "-") || rest[0] == "update":
			return dataShows
		case len(rest) > 0 && rest[0] == "origin":
			return dataMoves
		default:
			return dataSettings
		}
	}
	// lmice integrations only reads; enable and disable change settings.
	if c.Name == "integrations" && (len(rest) == 0 || strings.HasPrefix(rest[0], "-")) {
		return dataMachine
	}
	// lmice https reads status; its subcommands change settings on the serving
	// or target device.
	if c.Name == "https" && len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		return dataSettings
	}
	// lmice browsers reads browsers, profiles and extensions (on lmice.exe
	// it shows the PC's); add, stage and update put your extensions on a
	// device.
	if c.Name == "browsers" && (len(rest) == 0 || strings.HasPrefix(rest[0], "-")) {
		if platform.NativeWindows {
			return dataShows
		}
		return dataMachine
	}
	// lmice windows on lmice.exe shows the PC's programs and startup
	// entries; on Linux it reads a PC's facts, space and run show a PC's
	// folders and output (they check the boundary themselves,
	// windowsfleet.go), ssh changes its settings and ssh status reads them.
	if c.Name == "windows" {
		switch {
		case platform.NativeWindows:
			return dataShows
		case len(rest) > 0 && (rest[0] == "space" || rest[0] == "run"):
			return dataShows
		case len(rest) > 1 && rest[0] == "ssh" && rest[1] == "status":
			return dataMachine
		case len(rest) > 0 && rest[0] == "ssh":
			return dataSettings
		}
		return dataMachine
	}
	if c.Name == "vault" {
		switch {
		case len(rest) == 0 || strings.HasPrefix(rest[0], "-") || rest[0] == "list" || rest[0] == "find":
			return dataMachine
		case rest[0] == "sudo":
			return dataShows
		}
		return dataSettings
	}
	if c.Name == "servers" {
		if len(rest) > 0 && rest[0] == "update" {
			return dataSettings
		}
		return dataMachine
	}
	if c.Name == "github" {
		switch {
		case len(rest) == 0:
			// Read-only mirror status, matching Rust's ("github", Machine).
			return dataMachine
		case rest[0] == "schedule" && len(rest) > 1 && rest[1] == "off":
			return dataSettings
		case rest[0] == "push" && slices.Contains(rest, "--releases"):
			return dataSettings
		default:
			return dataMoves
		}
	}
	if c.Name == "backups" {
		switch {
		case len(rest) == 0 || strings.HasPrefix(rest[0], "-") || rest[0] == "verify":
			return dataMachine
		case rest[0] == "schedule" && len(rest) > 1 && rest[1] == "off":
			return dataSettings
		default:
			return dataMoves
		}
	}
	if c.Name == "agents" {
		switch {
		case len(rest) == 0 || strings.HasPrefix(rest[0], "-"):
			return dataMachine
		case rest[0] == "start" || rest[0] == "box" || rest[0] == "chat" || rest[0] == "outsider":
			return dataMoves
		case rest[0] == "desktop":
			sub := ""
			for _, a := range rest[1:] {
				if !strings.HasPrefix(a, "-") {
					sub = a
					break
				}
			}
			switch sub {
			case "", "mcp", "profiles":
				return dataMachine
			case "connect":
				return dataMoves
			default:
				return dataSettings
			}
		default:
			return dataSettings
		}
	}
	// lmice space data save copies a device's data to this machine, restore
	// puts it on a device, pull copies its backups here.
	if c.Name == "space" && len(rest) > 1 && rest[0] == "data" && (rest[1] == "save" || rest[1] == "restore" || rest[1] == "pull") {
		return dataMoves
	}
	if c.Name == "files" && len(rest) > 0 && rest[0] == "copy" {
		return dataMoves
	}
	if c.Name == "workspace" && len(rest) > 0 && (rest[0] == "carry" || rest[0] == "switch" || rest[0] == "sync") {
		return dataMoves
	}
	if c.Name == "app" && len(rest) > 0 && (rest[0] == "apply" || rest[0] == "update" || rest[0] == "open" || rest[0] == "remove") {
		return dataSettings
	}
	if c.Name == "rescue" && len(rest) > 0 && rest[0] == "action" {
		return dataSettings
	}
	if c.Name == "org" && len(rest) > 0 && rest[0] == "fix" {
		return dataSettings
	}
	if c.Name == "guard" {
		switch {
		case len(rest) > 0 && rest[0] == "install":
			return dataSettings
		case len(rest) > 0 && rest[0] == "push":
			return dataMachine
		default:
			return dataShows
		}
	}
	if c.Name == "handover" {
		var sub, sub2 string
		for _, a := range rest {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if sub == "" {
				sub = a
			} else {
				sub2 = a
				break
			}
		}
		switch sub {
		case "pack":
			return dataMoves
		case "receipt":
			return dataSettings
		case "clear", "purge":
			return dataMachine
		case "here":
			switch sub2 {
			case "pack":
				return dataMoves
			case "clear", "purge":
				return dataMachine
			default:
				return dataShows
			}
		default:
			return dataShows
		}
	}
	if c.Name == "fleet" && len(rest) > 0 {
		switch rest[0] {
		case "list", "file", "status", "capture", "diff":
			return dataMachine
		case "send", "fetch", "restore":
			return dataMoves
		case "exec":
			return dataShows
		default:
			return dataSettings
		}
	}
	return c.Data
}

// localDevices returns the devices whose data stays on them (data = "local"):
// this device when it carries its own mark (~/.config/linuxmice/data.toml),
// plus every device marked data = "local" in the fleet file.
func localDevices() []string {
	var local []string
	if dataMarkedHere() {
		local = append(local, platform.DeviceName(""))
	}
	if l, err := loadFleetFile(); err == nil {
		for _, d := range l.File.Device {
			if d.Data == dataLocal && !slices.Contains(local, d.Name) {
				local = append(local, d.Name)
			}
		}
	}
	return local
}

// moveGuard refuses a command that moves data (inbox: files arrive here)
// on a device whose data stays on it; it works on this device only. The
// device's own mark (data.toml) is read first, as Rust's stays() does, so a
// marked device keeps its boundary when its fleet file cannot be read; a
// run its link asked for keeps the data here too (link.go, nativeFleet).
func moveGuard(c Command) error {
	if c.Data != dataMoves {
		return nil
	}
	if dataMarkedHere() || os.Getenv(linkVar) != "" {
		return errors.New(dataRefusal(dataMoves, c.Name, platform.DeviceName(""), false))
	}
	this, machines, err := loadMachines()
	if err != nil {
		// A fleet file that cannot be read, and no own mark: nothing marked.
		return nil
	}
	for _, m := range machines {
		if m.ID == this && m.Data == dataLocal {
			return errors.New(dataRefusal(dataMoves, c.Name, this, false))
		}
	}
	return nil
}

// withholdsWork: m's work (its repositories' names, for inventory) is left
// out of what is read from it, unless this is its own keyboard.
func withholdsWork(m Machine, this string) bool {
	return m.Data == dataLocal && (m.ID != this || overSSH())
}

// workWithheld is what a probe gets in front of its script for a machine
// whose work is withheld: the probe leaves the work out on the machine
// itself, so it never crosses.
const workWithheld = "LMICE_DATA=local; export LMICE_DATA\n"

// probeWithholds: the probe was told to leave the work out.
func probeWithholds() bool {
	return os.Getenv("LMICE_DATA") == dataLocal
}
