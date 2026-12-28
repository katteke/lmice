package main

// `lmice deps` on a Windows PC: lmice.exe on the PC reads it in Go (probe
// deps, depswindows_read.go), and deps-probe.ps1 is the fallback in the
// same login (exefirst.go); either prints the lines deps-probe.sh prints on
// Linux and macOS, so parseDeps and judgeDeps read it as any machine. It
// reads what is installed for the account and the .NET runtimes; a PC's
// projects are not read yet, and the probe says so (unread=). A PC that is
// off is "offline", as any device: read on the first run after it is back.

import (
	_ "embed"
	"fmt"
	"time"
)

//go:embed deps-probe.ps1
var depsWindowsProbe string

// The .NET runtimes are matched as the runtime packs NuGet's advisories name
// (Microsoft.NETCore.App.Runtime.win-x64), so NuGet's list is kept with the
// others.
func init() {
	depsEcosystem["dotnet-runtime"] = "NuGet"
	osvEcosystems = append(osvEcosystems, "NuGet")
}

// readDepsWindows reads a Windows PC's packages; readDeps has turned away a
// PC the data boundary refuses. lmice.exe's probe deps answers first, and
// deps-probe.ps1 on PowerShell when it does not, in the same login
// (exeFirstRun). Probe says which reader answered: go (lmice.exe) or
// powershell, with why lmice.exe did not in ProbeNote.
func readDepsWindows(m Machine, this string) DepsDevice {
	d := DepsDevice{Device: m.ID, Sources: []DepsSource{}, Findings: []DepsFinding{}}
	if m.ID != this && m.leftAlone() != "" {
		d.Status, d.Detail = "offline", m.ID+": "+m.leftAlone()
		return d
	}
	stdout, stderr, r, err := ranOutput(m, this, exeFirstRun(m, this, "deps", depsWindowsProbe, 120*time.Second))
	if err == nil && (r.TimedOut || r.Truncated) {
		lines := rustLines(stdout + stderr)
		err = fmt.Errorf("%s: %s", m.ID, lines[len(lines)-1])
	}
	if err != nil {
		d.Status, d.Detail = "unreachable", err.Error()
		return d
	}
	d = parseDeps(m.ID, stdout+stderr)
	if d.Probe == "" {
		d.Probe, d.ProbeNote = "powershell", exeFallbackNote("deps", stderr)
	}
	if d.Status == "ok" {
		d.Unread = append(d.Unread, "language runtimes and trust stores (lmice reads mise's and nvm's runtimes and compares trust stores on Linux and macOS; Windows' own root store and the copies programs carry are not read)")
	}
	return d
}
