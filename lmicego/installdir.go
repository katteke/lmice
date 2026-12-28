package main

import (
	"os"
	"path/filepath"
)

// lmiceInstallDirs: where the Windows install line puts lmice.exe, the
// current place first: %USERPROFILE%\.lmice, then %LOCALAPPDATA%\lmice,
// where it went before. Not AppData, because Windows hides what a
// packaged app (an MSIX app such as a coding agent's desktop app) or a
// program it starts writes under AppData: a new file goes to that app's
// own copy, which no other program sees, so an install or update started
// from inside one left the person's own PowerShell without lmice.exe
// (learn.microsoft.com/windows/msix/desktop/desktop-to-uwp-behind-the-scenes).
// An environment variable that is not set gives no place.
func lmiceInstallDirs() []string {
	var dirs []string
	if home := os.Getenv("USERPROFILE"); home != "" {
		dirs = append(dirs, filepath.Join(home, ".lmice"))
	}
	if local := os.Getenv("LOCALAPPDATA"); local != "" {
		dirs = append(dirs, filepath.Join(local, "lmice"))
	}
	return dirs
}

// installedLmiceExe is the lmice.exe the install line put in place, the
// first of lmiceInstallDirs that has one; "" when none has.
func installedLmiceExe() string {
	for _, dir := range lmiceInstallDirs() {
		exe := filepath.Join(dir, "lmice.exe")
		if _, err := os.Stat(exe); err == nil {
			return exe
		}
	}
	return ""
}

// copyOnce copies from to to when to is not there and from is: a file that
// moved to a new place keeps what it held, and the old one stays as it
// was. Nothing happens when either step fails; the next call tries again.
func copyOnce(from, to string) {
	if _, err := os.Stat(to); err == nil {
		return
	}
	raw, err := os.ReadFile(from)
	if err != nil {
		return
	}
	if os.MkdirAll(filepath.Dir(to), 0o700) != nil {
		return
	}
	_ = writeFileAtomic(to, raw)
}
