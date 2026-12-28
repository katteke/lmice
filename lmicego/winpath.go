package main

import (
	"os"
	"path/filepath"
	"strings"

	"linuxmice/lmicego/internal/platform"
)

// lmice.exe puts Windows' own folders first on its PATH when it starts
// (useWindowsOwnPath, called once in main), so every program it starts,
// and every name Go's exec looks up (ssh, ssh-keygen, scp, tar, whoami,
// curl), is Windows' own, whichever terminal started lmice.exe.
//
// Git Bash, and an agent's shell that is Git Bash, put Git for Windows'
// usr\bin and mingw64 (or ucrt64) bin before System32. Its whoami, ssh,
// ssh-keygen, scp, tar, find, sort and timeout share the names of
// Windows' own and take other flags, other config and other known_hosts
// handling. On 2026-12-07 `lmice checkouts schedule on` from Git Bash
// failed with "You cannot call a method on a null-valued expression": the
// task script's `whoami.exe /user` was GNU whoami ("extra operand"), which
// printed nothing. The order is fixed here, at the one place every child
// inherits it from, not in each caller: Go's exec resolves a bare name
// against lmice's own PATH, not the child's environment.
//
// Nothing is removed: Git's folders move to the end, so a name only Git
// has (sh, git's helpers) is still found.

// useWindowsOwnPath sets this process's PATH to windowsOwnPath of it, on
// Windows; elsewhere it does nothing. Windows' folders are those Windows
// names (windowsFolder), not %SystemRoot% or %ProgramFiles%: lmice run as
// administrator (server join's step) gets the owner's own variables from
// HKCU\Environment, which his programs may write.
func useWindowsOwnPath() {
	if !platform.NativeWindows {
		return
	}
	_ = os.Setenv("PATH", windowsOwnPath(os.Getenv("PATH"), filepath.Dir(windowsFolder("System")), windowsFolder("ProgramFiles")))
}

// windowsOwnPath is path (a Windows PATH, ;-separated) with Windows' own
// folders first: System32, the Windows folder, Wbem, Windows PowerShell,
// the Win32-OpenSSH install in Program Files (a newer OpenSSH, which
// reachSiteProgram prefers too), then System32\OpenSSH; then the rest in
// its order, with the POSIX layers of Git for Windows and MSYS2 (posixLayer)
// last. A folder named twice keeps its first place. Without systemRoot the
// path is returned as it is.
func windowsOwnPath(path, systemRoot, programFiles string) string {
	if systemRoot == "" {
		return path
	}
	sys := strings.TrimRight(systemRoot, `\/`) + `\System32`
	own := []string{sys, strings.TrimRight(systemRoot, `\/`), sys + `\Wbem`, sys + `\WindowsPowerShell\v1.0`}
	if programFiles != "" {
		own = append(own, strings.TrimRight(programFiles, `\/`)+`\OpenSSH`)
	}
	own = append(own, sys+`\OpenSSH`)
	var first, last []string
	seen := map[string]bool{}
	add := func(to *[]string, dir string) {
		key := pathKey(dir)
		if key == "" || seen[key] {
			return
		}
		seen[key] = true
		*to = append(*to, dir)
	}
	for _, dir := range own {
		add(&first, dir)
	}
	for _, dir := range strings.Split(path, ";") {
		if posixLayer(dir) {
			add(&last, dir)
		} else {
			add(&first, dir)
		}
	}
	return strings.Join(append(first, last...), ";")
}

// pathKey is a PATH folder as Windows compares it: case and the
// separator's form ignored, no trailing separator.
func pathKey(dir string) string {
	return strings.TrimRight(strings.ToLower(strings.ReplaceAll(strings.TrimSpace(dir), "/", `\`)), `\`)
}

// posixLayer: dir is a folder of a POSIX layer on Windows (Git for
// Windows, MSYS2), whose programs share names with Windows' own: a usr\bin
// or usr\local\bin (and folders under them), or the bin of mingw64,
// mingw32, ucrt64, clang64 or clangarm64.
func posixLayer(dir string) bool {
	parts := strings.Split(pathKey(dir), `\`)
	for i, p := range parts {
		if p != "usr" {
			continue
		}
		for _, q := range parts[i+1:] {
			if q == "bin" {
				return true
			}
		}
	}
	if n := len(parts); n >= 2 && parts[n-1] == "bin" {
		switch parts[n-2] {
		case "mingw64", "mingw32", "ucrt64", "clang64", "clangarm64":
			return true
		}
	}
	return false
}
