//go:build windows

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

// enableVirtualTerminalProcessing is the console mode in which a console
// reads escape sequences (colour) rather than showing them.
const enableVirtualTerminalProcessing = 0x0004

// colourConsole turns escape sequences on in the console of stdout and of
// stderr, where Windows lets it, and returns what puts each back. Windows
// Terminal has them on; the old console host (conhost: a plain PowerShell
// or cmd window) has them off until a program asks, and showed lmice's
// fleet name as raw codes. A console that refuses keeps its mode, and
// ansiConsole then says no colour for it.
func colourConsole() func() {
	set := syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")
	if set.Find() != nil {
		return func() {}
	}
	var back []func()
	for _, f := range []*os.File{os.Stdout, os.Stderr} {
		h := syscall.Handle(f.Fd())
		var mode uint32
		if syscall.GetConsoleMode(h, &mode) != nil || mode&enableVirtualTerminalProcessing != 0 {
			continue
		}
		if ok, _, _ := set.Call(uintptr(h), uintptr(mode|enableVirtualTerminalProcessing)); ok != 0 {
			back = append(back, func() { set.Call(uintptr(h), uintptr(mode)) })
		}
	}
	return func() {
		for i := len(back) - 1; i >= 0; i-- {
			back[i]()
		}
	}
}

// ansiConsole: f is a console that reads escape sequences (its mode has
// them on, by colourConsole or by itself).
func ansiConsole(f *os.File) bool {
	var mode uint32
	return syscall.GetConsoleMode(syscall.Handle(f.Fd()), &mode) == nil && mode&enableVirtualTerminalProcessing != 0
}

// utf8Console sets this console's output code page to UTF-8 while lmice.exe
// runs, and returns what puts it back. Windows PowerShell writes redirected
// output in the console's code page (the OEM one, 850 or 437), which turned
// é and ë into U+FFFD in file, program and profile names; Constrained
// Language Mode forbids setting [Console]::OutputEncoding in the script, so
// it is set here. Without a console, or when it
// is UTF-8 already, nothing changes.
func utf8Console() func() {
	kernel := syscall.NewLazyDLL("kernel32.dll")
	get, set := kernel.NewProc("GetConsoleOutputCP"), kernel.NewProc("SetConsoleOutputCP")
	if get.Find() != nil || set.Find() != nil {
		return func() {}
	}
	old, _, _ := get.Call()
	if old == 0 || old == 65001 {
		return func() {}
	}
	if ok, _, _ := set.Call(65001); ok == 0 {
		return func() {}
	}
	return func() { set.Call(old) }
}

// ownConsole: lmice.exe is the only program in its console, so Windows made
// the console for it: it was started from the Start menu, Explorer or a
// shortcut, not typed in a terminal (where the shell shares the console).
func ownConsole() bool {
	list := syscall.NewLazyDLL("kernel32.dll").NewProc("GetConsoleProcessList")
	if list.Find() != nil {
		return false
	}
	var pids [2]uint32
	n, _, _ := list.Call(uintptr(unsafe.Pointer(&pids[0])), 2)
	return n == 1
}

// localPowerShell is Windows' own powershell.exe, so a powershell.exe that
// another program put earlier on PATH never reads this PC. Its folder is
// Windows' System folder as Windows names it (windowsFolder), not
// %SystemRoot%, which the program that started lmice sets; never PATH.
var localPowerShell = func() string {
	return filepath.Join(windowsFolder("System"), "WindowsPowerShell", "v1.0", "powershell.exe")
}
