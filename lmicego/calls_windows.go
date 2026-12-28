//go:build windows

package main

import (
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// micCamInUse reads Windows' own record of which apps use the microphone
// and the camera (Settings, Privacy & security: the "recent activity" list),
// HKCU\...\CapabilityAccessManager\ConsentStore\{microphone,webcam}: per app
// a key with LastUsedTimeStart and LastUsedTimeStop; an app using it now has
// a start and a stop of 0. Packaged apps (Teams) are keys of their own,
// other programs keys under NonPackaged named by their path with # for \.
// A start older than callStale is left out: an app that ended without
// writing its stop would otherwise hold lmice off for good. The answer
// names the device and the program, "" when none is in use.
func micCamInUse(now time.Time) string {
	const store = `Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\`
	var using []string
	for _, kind := range []struct{ key, what string }{{"microphone", "microphone"}, {"webcam", "camera"}} {
		for _, app := range inUseUnder(store+kind.key, now) {
			using = append(using, "the "+kind.what+" ("+app+")")
		}
		for _, app := range inUseUnder(store+kind.key+`\NonPackaged`, now) {
			using = append(using, "the "+kind.what+" ("+app+")")
		}
	}
	return strings.Join(using, " and ")
}

// callStale is how old a start may be and still count as in use.
const callStale = 12 * time.Hour

// inUseUnder lists the apps under key whose use started and has not stopped.
func inUseUnder(key string, now time.Time) []string {
	k, ok := openKey(syscall.HKEY_CURRENT_USER, key)
	if !ok {
		return nil
	}
	defer syscall.RegCloseKey(k)
	var apps []string
	for i := uint32(0); ; i++ {
		name := make([]uint16, 512)
		n := uint32(len(name))
		if syscall.RegEnumKeyEx(k, i, &name[0], &n, nil, nil, nil, nil) != nil {
			break
		}
		sub := syscall.UTF16ToString(name[:n])
		if sub == "NonPackaged" {
			continue
		}
		app, ok := openKey(k, sub)
		if !ok {
			continue
		}
		start, stop := qword(app, "LastUsedTimeStart"), qword(app, "LastUsedTimeStop")
		syscall.RegCloseKey(app)
		if start == 0 || stop != 0 {
			continue
		}
		if began := filetimeToTime(start); now.Sub(began) > callStale {
			continue
		}
		apps = append(apps, callAppName(sub))
	}
	return apps
}

// callAppName is a key's app as a person knows it: a packaged app's name
// without its publisher (MicrosoftTeams_8wekyb3d8bbwe: MicrosoftTeams), a
// program's file name (C:#Program Files#App#app.exe: app.exe).
func callAppName(key string) string {
	if i := strings.LastIndex(key, "#"); i >= 0 {
		return key[i+1:]
	}
	if i := strings.LastIndex(key, "_"); i > 0 {
		return key[:i]
	}
	return key
}

func openKey(parent syscall.Handle, path string) (syscall.Handle, bool) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, false
	}
	var k syscall.Handle
	if syscall.RegOpenKeyEx(parent, p, 0, syscall.KEY_READ, &k) != nil {
		return 0, false
	}
	return k, true
}

// qword is a REG_QWORD value, 0 when it is not there or not one.
func qword(k syscall.Handle, name string) uint64 {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0
	}
	var kind uint32
	var v uint64
	n := uint32(8)
	if syscall.RegQueryValueEx(k, p, nil, &kind, (*byte)(unsafe.Pointer(&v)), &n) != nil || kind != syscall.REG_QWORD {
		return 0
	}
	return v
}

// filetimeToTime: 100-nanosecond steps since 1601-01-01 UTC.
func filetimeToTime(ft uint64) time.Time {
	f := syscall.Filetime{LowDateTime: uint32(ft), HighDateTime: uint32(ft >> 32)}
	return time.Unix(0, f.Nanoseconds())
}
