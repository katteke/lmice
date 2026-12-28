package main

import (
	"fmt"
	"path/filepath"
	"strings"
)

// windowsFolder is one of Windows' own folders by its known-folder name
// (ProgramFiles, System, ProgramData), as Windows names it, never from an
// environment variable: a program that starts lmice sets those as it likes,
// and an administrator's step must not start a program from a folder a
// user's program chose. Without an answer (outside Windows) it is Windows'
// default place. A variable: a test brings its own folders.
var windowsFolder = func(name string) string {
	if p, err := knownFolder(name); err == nil && p != "" {
		return p
	}
	return map[string]string{"ProgramFiles": `C:\Program Files`, "System": `C:\Windows\System32`, "ProgramData": `C:\ProgramData`}[name]
}

// windowsSystemProgram is a program of Windows' own System32 (sc.exe), by
// its whole path, so no program earlier on PATH runs in its place.
func windowsSystemProgram(name string) string {
	return filepath.Join(windowsFolder("System"), name)
}

// programDataOf is ProgramData on the drive of Windows' own system folder
// (system, as GetSystemDirectoryW gives it), checked against listed, the
// ProgramData value of HKLM's ProfileList as it is stored
// ("%SystemDrive%\ProgramData", unexpanded; "" when it could not be read).
//
// It is not SHGetKnownFolderPath's FOLDERID_ProgramData: Windows expands
// that one's %SystemDrive% from the calling process's environment, which
// the program that started lmice sets, and an elevated process's from
// HKCU\Environment, which every program of the owner's account may write.
// Here %SystemDrive% is the system folder's own drive, read from Windows
// itself; a ProfileList that names another ProgramData is refused, as lmice
// uses no ProgramData but the one on Windows' own drive.
func programDataOf(system, listed string) (string, error) {
	if len(system) < 3 || system[1] != ':' || system[2] != '\\' || !(system[0] >= 'A' && system[0] <= 'Z' || system[0] >= 'a' && system[0] <= 'z') {
		return "", fmt.Errorf("Windows' system folder %q is not on a drive", system)
	}
	drive := system[:2]
	programData := drive + `\ProgramData`
	if listed == "" {
		return programData, nil
	}
	const variable = "%systemdrive%"
	expanded := listed
	if i := strings.Index(strings.ToLower(expanded), variable); i >= 0 {
		expanded = expanded[:i] + drive + expanded[i+len(variable):]
	}
	if strings.Contains(expanded, "%") || !strings.EqualFold(strings.TrimRight(expanded, `\`), programData) {
		return "", fmt.Errorf("HKLM's ProfileList names ProgramData %q, not %s on Windows' own drive: lmice uses no other", listed, programData)
	}
	return programData, nil
}
