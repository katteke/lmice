//go:build windows

package main

// The Windows parts of lmice link (link.go): the power request that keeps
// the PC awake at home, whether it is plugged in, one link at a time, no
// window, and the logon task. Each is Windows' own documented mechanism,
// as this user and without administrator.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	linkKernel      = syscall.NewLazyDLL("kernel32.dll")
	powerCreate     = linkKernel.NewProc("PowerCreateRequest")
	powerSet        = linkKernel.NewProc("PowerSetRequest")
	powerClear      = linkKernel.NewProc("PowerClearRequest")
	systemPower     = linkKernel.NewProc("GetSystemPowerStatus")
	createMutex     = linkKernel.NewProc("CreateMutexW")
	linkReasonText  = "lmice link: at home and plugged in, so the fleet's controller can reach this PC; elsewhere or on battery it sleeps as usual"
	createNoWindow  = uint32(0x08000000)
	powerSystemNeed = uintptr(1) // PowerRequestSystemRequired
)

// reasonContext is REASON_CONTEXT with a simple reason string (its union is
// 24 bytes on 64-bit Windows).
type reasonContext struct {
	Version uint32
	Flags   uint32
	Reason  *uint16
	_       [16]byte
}

// awakeHold is a power request: while set, Windows does not sleep when
// idle; the screen still turns off and locks.
type awakeHold struct {
	handle syscall.Handle
	on     bool
}

func (a *awakeHold) set(on bool) {
	if on == a.on {
		return
	}
	if a.handle == 0 {
		reason, err := syscall.UTF16PtrFromString(linkReasonText)
		if err != nil {
			return
		}
		ctx := reasonContext{Version: 0, Flags: 1, Reason: reason}
		h, _, _ := powerCreate.Call(uintptr(unsafe.Pointer(&ctx)))
		if h == 0 || syscall.Handle(h) == syscall.InvalidHandle {
			return
		}
		a.handle = syscall.Handle(h)
	}
	proc := powerClear
	if on {
		proc = powerSet
	}
	if ok, _, _ := proc.Call(uintptr(a.handle), powerSystemNeed); ok != 0 {
		a.on = on
	}
}

// pluggedIn: the PC runs on mains power (a desktop always does).
func pluggedIn() bool {
	var status struct {
		ACLineStatus, BatteryFlag, BatteryLifePercent, SystemStatusFlag byte
		BatteryLifeTime, BatteryFullLifeTime                            uint32
	}
	if ok, _, _ := systemPower.Call(uintptr(unsafe.Pointer(&status))); ok == 0 {
		return false
	}
	return status.ACLineStatus == 1
}

// locksAfter is the machine inactivity limit: after how many seconds
// without input Windows locks itself (0: none set). Intune's Interactive
// Logon Machine Inactivity Limit writes this value.
func locksAfter() uint32 {
	key, _ := syscall.UTF16PtrFromString(`SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`)
	name, _ := syscall.UTF16PtrFromString("InactivityTimeoutSecs")
	var h syscall.Handle
	if syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, key, 0, syscall.KEY_READ, &h) != nil {
		return 0
	}
	defer syscall.RegCloseKey(h)
	var typ, value uint32
	size := uint32(4)
	if syscall.RegQueryValueEx(h, name, nil, &typ, (*byte)(unsafe.Pointer(&value)), &size) != nil || typ != syscall.REG_DWORD {
		return 0
	}
	return value
}

// linkSingle holds the link's own mutex for this logon session; running:
// another link holds it.
func linkSingle() (release func(), running bool) {
	name, _ := syscall.UTF16PtrFromString(`Local\lmice-link`)
	h, _, err := createMutex.Call(0, 0, uintptr(unsafe.Pointer(name)))
	if h == 0 {
		return func() {}, false
	}
	if errors.Is(err, syscall.ERROR_ALREADY_EXISTS) {
		syscall.CloseHandle(syscall.Handle(h))
		return func() {}, true
	}
	return func() { syscall.CloseHandle(syscall.Handle(h)) }, false
}

// hideWindow starts a console program without a window (its own children
// share that hidden console).
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}

// linkDetach starts the link again without a window and reports that it
// did: Task Scheduler starts lmice.exe in a console window, which closes as
// soon as this process ends.
func linkDetach() (bool, error) {
	if os.Getenv("LMICE_LINK_CHILD") != "" {
		return false, nil
	}
	self, err := os.Executable()
	if err != nil {
		return false, err
	}
	cmd := exec.Command(self, linkRunArgs()...)
	cmd.Env = append(os.Environ(), "LMICE_LINK_CHILD=1")
	hideWindow(cmd)
	if err := cmd.Start(); err != nil {
		return false, err
	}
	return true, cmd.Process.Release()
}

// linkTaskThere: the logon task is registered.
func linkTaskThere() bool {
	cmd := exec.Command("schtasks.exe", "/Query", "/TN", linkTaskName)
	hideWindow(cmd)
	return cmd.Run() == nil
}

// taskUser is this user's SID and lmice.exe's own path, for a task that
// runs it as this user.
func taskUser() (sid, exe string, err error) {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return "", "", err
	}
	defer tok.Close()
	user, err := tok.GetTokenUser()
	if err != nil {
		return "", "", err
	}
	if sid, err = user.User.Sid.String(); err != nil {
		return "", "", err
	}
	exe, err = os.Executable()
	return sid, exe, err
}

// taskAdd registers a task with Windows' own schtasks (UTF-16, as it reads
// a task file), and starts it when run.
var taskAdd = func(name, xml string, run bool) error {
	raw := taskFile(xml)
	f, err := os.CreateTemp("", "lmice-task-*.xml")
	if err != nil {
		return err
	}
	file := f.Name()
	defer os.Remove(file)
	_, err = f.Write(raw)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	steps := [][]string{{"/Create", "/TN", name, "/XML", file, "/F"}}
	if run {
		steps = append(steps, []string{"/Run", "/TN", name})
	}
	for _, args := range steps {
		cmd := exec.Command("schtasks.exe", args...)
		hideWindow(cmd)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("schtasks %s: %v: %s", args[0], err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// taskStart starts a registered task now (schtasks /Run).
var taskStart = func(name string) error {
	cmd := exec.Command("schtasks.exe", "/Run", "/TN", name)
	hideWindow(cmd)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("schtasks /Run: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// taskRemove deletes a task; one that is not there is no error.
var taskRemove = func(name string) error {
	cmd := exec.Command("schtasks.exe", "/Delete", "/TN", name, "/F")
	hideWindow(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		q := exec.Command("schtasks.exe", "/Query", "/TN", name)
		hideWindow(q)
		if q.Run() == nil {
			return fmt.Errorf("schtasks /Delete: %v: %s", err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// linkTaskAdd registers the link's task and starts it.
func linkTaskAdd() error {
	sid, exe, err := taskUser()
	if err != nil {
		return err
	}
	// A link already running (an older build) makes way for this one.
	linkStop()
	return taskAdd(linkTaskName, linkTaskXML(sid, exe), true)
}

// linkTaskRemove deletes the task and stops the link that runs.
func linkTaskRemove() error {
	if err := taskRemove(linkTaskName); err != nil {
		return err
	}
	linkStop()
	return nil
}

// linkStop stops the link that runs (it reported in the last 3 minutes),
// so a new build takes over and its power request ends with it.
func linkStop() {
	var s linkState
	raw, err := os.ReadFile(linkHereFile())
	if err != nil || json.Unmarshal(raw, &s) != nil || s.PID <= 0 {
		return
	}
	seen, _ := time.Parse(time.RFC3339, s.Seen)
	if time.Since(seen) < 3*time.Minute {
		if p, err := os.FindProcess(s.PID); err == nil {
			p.Kill()
			p.Wait()
		}
	}
	s.Connected, s.Awake = false, false
	linkSaveHere(s)
}
