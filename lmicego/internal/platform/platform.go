// What this machine is to lmice: the system lmice runs on here (lmice.exe
// on Windows and lmice on macOS are this program alone, with no Rust lmice
// beside it), this device's name, and the name of the fleet it keeps.
//
// The package holds only what needs nothing else of lmice-go. Reading the
// fleets themselves (the fleet folder and the reach lists) stays in the
// main package, which sets the FleetHere hook (fleetword.go).
package platform

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
)

// NativeWindows: lmice runs here as lmice.exe alone (a variable, so a test
// on Linux takes the Windows paths).
var NativeWindows = runtime.GOOS == "windows"

// NativeMac: lmice runs here as lmice on macOS, this program alone (a
// variable, so a test on Linux takes the Mac's paths).
var NativeMac = runtime.GOOS == "darwin"

// GoOnly: lmice here is this program alone, with no Rust lmice beside it to
// ask (lmice.exe on Windows, lmice on macOS).
func GoOnly() bool { return NativeWindows || NativeMac }

// GoOnlyName is what lmice here is called in messages.
func GoOnlyName() string {
	if NativeWindows {
		return "lmice for Windows (lmice.exe)"
	}
	return "lmice on macOS (its Go part alone)"
}

// macLocalHostName is a Mac's name as lmice knows it (scutil's
// LocalHostName, as lmice's device_name reads it; the host name is often
// the router's, such as Mac.home); "" elsewhere. Asked once.
var macLocalHostName = sync.OnceValue(func() string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	raw, err := exec.Command("/usr/sbin/scutil", "--get", "LocalHostName").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
})

// DeviceName is this device's name for the change log: the fleet's (this,
// when the caller knows it), else the short host name (lmice's
// `hostname -s`).
func DeviceName(this string) string {
	if this != "" {
		return this
	}
	if name := macLocalHostName(); name != "" {
		// A Mac's, as lmice reads it.
		return name
	}
	host, _ := os.Hostname()
	if host, _, _ = strings.Cut(host, "."); host == "" {
		return "local"
	}
	if NativeWindows {
		// Windows names are the same in any case and written in capitals
		// (LAPTOP1); a fleet names its devices in small letters.
		return strings.ToLower(host)
	}
	return host
}

// FleetHere is this machine's first fleet as the main package reads it
// (machineFleets): its name and kind, "own" (this machine keeps the fleet:
// its fleet folder's file), "member" (the same fleet, run through its
// controller) or "reached"; "", "" when there is none or the fleets cannot
// be read. Main sets it; the default knows no fleet.
var FleetHere = func() (name, kind string) { return "", "" }

// OwnFleetName is the name of the fleet this machine keeps itself (its
// fleet folder's file), "" when it has none.
func OwnFleetName() string {
	if name, kind := FleetHere(); kind == "own" {
		return name
	}
	return ""
}
