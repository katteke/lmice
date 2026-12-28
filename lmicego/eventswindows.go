package main

// lmice events on a Windows PC: Windows keeps an event log, not a journal,
// so events-windows.ps1 counts what the System and Application logs say
// happened (an unexpected stop, a blue screen, a program or service that
// died, a disk error, heat, low memory, a failed update) and prints the
// same lines as the Linux probe: a rule, a short key, a count, the first
// and the last time, never a message. They are judged by these rules, in
// Windows' own words.

import (
	"cmp"
	_ "embed"
	"fmt"
	"time"
)

//go:embed events-windows.ps1
var eventsWindowsScript string

// windowsEventRules are the rules a Windows PC is judged by, in the order
// they are shown.
var windowsEventRules = []eventRule{
	{
		Name: "unclean-stop", About: "Windows restarted without shutting down cleanly (Kernel-Power 41: a power cut, a hard reset, a hang or a crash)",
		Threshold: 1, Severity: "warn",
		title: "{device}: Windows stopped without shutting down {count} time(s) in {hours} h, last back {last}",
		why:   "Windows came back {count} time(s) without having shut down first (Kernel-Power 41): the power went, the PC was held off, it hung or it crashed. Open work may be lost; programs usually come back by themselves.",
		fix:   "lmice events --device {device} (a blue screen or a disk error at the same time names the cause); lmice health --device {device}",
	},
	{
		Name: "bugcheck", About: "Windows stopped with a blue screen (a bugcheck)",
		Threshold: 1, Severity: "critical",
		title: "{device}: a blue screen {count} time(s) in {hours} h",
		why:   "Windows stopped with a blue screen {count} time(s) (a bugcheck): a driver or the hardware failed. One may be chance; more than one points at a driver, the memory or the disk.",
		fix:   "update Windows and the PC maker's drivers (lmice deps --device {device} lists what is behind); Windows' Reliability Monitor (perfmon /rel) names the driver",
	},
	{
		Name: "crash", About: "a program stopped on an error (Application Error 1000)",
		Threshold: 3, PerKey: true, Severity: "warn",
		title: "{device}: {key} crashed {count} times in {hours} h",
		why:   "{key} stopped on an error {count} times; each crash ends what it was doing.",
		fix:   "update {key} (lmice inventory --device {device} shows its version); Windows' Reliability Monitor (perfmon /rel) shows each crash",
	},
	{
		Name: "unit-failed", About: "a Windows service stopped unexpectedly (Service Control Manager 7031, 7034)",
		Threshold: 3, PerKey: true, Severity: "warn",
		title: "{device}: the service {key} stopped unexpectedly {count} times in {hours} h",
		why:   "{key} ended unexpectedly {count} times; lmice services shows only whether it runs right now.",
		fix:   "lmice services logs \"{key}\" --device {device}",
	},
	{
		Name: "storage", About: "Windows logged a disk or file system error (disk 7, 11, 51, 153; Ntfs 55; stornvme 11), counted per disk",
		Threshold: 1, PerKey: true, Severity: "critical",
		title: "{device}: disk errors from {key} ({count} in {hours} h)",
		why:   "Windows logged {count} read, write or file system error(s) from {key}: a failing disk, cable or controller, or a file system that needs repair.",
		fix:   "make sure a recent backup can be read first; then lmice health --device {device} and the disk's own check (chkdsk /scan in an administrator's PowerShell)",
	},
	{
		// The disk driver's warnings about a file-backed virtual disk (bus
		// type 15 in Windows' partition log): an image file Windows Sandbox,
		// WSL or a mounted .vhdx attaches, most often as it is attached or
		// detached at startup. No physical disk is involved.
		Name: "storage-virtual", About: "Windows logged a disk error from a virtual disk (an image file such as Windows Sandbox, WSL or a mounted .vhdx use), not from a physical disk",
		Threshold: 1, PerKey: true, Severity: "info",
		title: "{device}: {count} warning(s) from a virtual disk, {key}, in {hours} h",
		why:   "Windows logged {count} read or paging warning(s) from {key}, an image file attached as a disk, not hardware; at the moment it is attached or detached this is harmless.",
		fix:   "nothing when it happens as Windows starts or an image is attached; if it repeats while the image is in use, lmice events --device {device} --hours 168 shows how often",
	},
	{
		Name: "thermal", About: "the processor slowed itself down (Kernel-Processor-Power 37)",
		Threshold: 1, Severity: "warn",
		title: "{device}: the processor was slowed down {count} times in {hours} h",
		why:   "the firmware limited the processor's speed {count} time(s): heat, or a power limit on battery.",
		fix:   "lmice health --device {device} (temperature, battery); keep the vents free and clean them",
	},
	{
		Name: "oom", About: "Windows ran low on memory (Resource-Exhaustion-Detector 2004)",
		Threshold: 1, Severity: "warn",
		title: "{device}: low on memory {count} time(s) in {hours} h",
		why:   "Windows ran low on memory {count} time(s) and may have closed programs to go on.",
		fix:   "lmice health --device {device} shows memory now and the busiest processes",
	},
	{
		Name: "update-failed", About: "an update failed to install (WindowsUpdateClient 20), counted per update",
		Threshold: 3, PerKey: true, Severity: "info",
		title: "{device}: the update {key} failed {count} times in {hours} h",
		why:   "Windows Update tried {key} {count} times and failed; for a Store app the usual cause is the app being open while it updates.",
		fix:   "close the program and let Windows Update try again (Settings, Windows Update); a managed PC's updates are its IT's",
	},
}

// readWindowsEvents reads a Windows PC's event log for the last hours.
func readWindowsEvents(m Machine, this string, hours int) DeviceEvents {
	d := DeviceEvents{Device: m.ID, Events: []Event{}}
	if m.ID != this && m.leftAlone() != "" {
		// Offline: in the words a Linux device's read gives (runProbe).
		d.Status, d.Detail = "unreachable", m.ID+": "+m.leftAlone()
		return d
	}
	argv, stdin := windowsCommandOn(m, this, fmt.Sprintf("$hours = %d\n", hours)+eventsWindowsScript)
	r := runOn(m, this, argv, stdin, 90*time.Second)
	if !r.Started || r.Code != 0 {
		why := r.Stderr
		if why == "" && r.Err != nil {
			why = r.Err.Error()
		}
		d.Status, d.Detail = "unreachable", cmp.Or(why, "PowerShell gave no answer")
		return d
	}
	return parseEventsWith(m.ID, r.Stdout, hours, windowsEventRules)
}
