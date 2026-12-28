package main

// lmice power on a Windows PC (ADR 0122, point 5: "the laptop running while
// locked with the screen off"): closing the lid turns the screen off and
// leaves the laptop on, still usable over SSH.
//
// Windows has no power profiles as power-profiles-daemon has; what a person
// sets there is what closing the lid does and when the PC sleeps. Both are
// read from the active power plan with Windows' own powercfg
// (power-windows.ps1) and changed with it, for when the PC is plugged in
// only: on battery a closed laptop keeps sleeping, since one running in a
// bag overheats. A value a policy fixes (Intune, Group Policy) is shown as
// the policy's and never changed here: that is changed where the policy is
// made (ADR 0122, point 4).
//
//	lmice power                       what the lid does, when it sleeps
//	lmice power lid stay-on|sleep     closing the lid, plugged in
//	lmice power sleep never|MINUTES   sleeping when idle, plugged in
//	lmice power screen never|MINUTES  screen off when idle, plugged in

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/probe"
	"slices"
	"strconv"
	"strings"
	"time"
)

//go:embed power-windows.ps1
var powerWindowsProbe string

// lidActions are powercfg's values for closing the lid.
var lidActions = []string{"stays on", "sleeps", "hibernates", "shuts down"}

// windowsPower is a Windows PC's answer. Lid is an index of lidActions,
// Sleep and Display are seconds without input (0: never); each is the
// plugged-in value, then the battery one. Nil: the PC has no such setting
// (a desktop has no lid).
type windowsPower struct {
	Lid     []uint64 `json:"lid,omitempty"`
	Sleep   []uint64 `json:"sleep_seconds,omitempty"`
	Display []uint64 `json:"display_seconds,omitempty"`
	// Policy names what a policy fixes: "lid plugged in", "sleep on battery".
	Policy []string `json:"policy,omitempty"`
	// Lock is after how many seconds without input Windows locks itself
	// (0: no such limit is set).
	Lock uint64 `json:"lock_seconds,omitempty"`
	// Chassis: the PC's chassis types (Win32_SystemEnclosure; 3 a desktop),
	// none when not read. Battery: how many batteries it has, nil when not
	// read. A PC known to have no lid has no Lid; one without a battery is
	// said plugged in only.
	Chassis []int `json:"chassis,omitempty"`
	Battery *int  `json:"battery,omitempty"`
}

// portableChassis are the chassis types with a lid: portable, laptop,
// notebook, hand held, sub notebook, tablet, convertible, detachable.
var portableChassis = []int{8, 9, 10, 11, 14, 30, 31, 32}

// noBattery: the PC is known to have no battery.
func (p windowsPower) noBattery() bool { return p.Battery != nil && *p.Battery == 0 }

// powerPair says a plugged-in and a battery value, or the plugged-in one
// alone on a PC without a battery.
func (p windowsPower) powerPair(ac, dc string) string {
	if p.noBattery() {
		return ac
	}
	return ac + " plugged in, " + dc + " on battery"
}

// parseWindowsPower reads the probe's lines.
func parseWindowsPower(answer string) windowsPower {
	var p windowsPower
	for _, kv := range probe.TrimmedLines(answer) {
		key, value := kv.Key, kv.Value
		switch key {
		case "lid":
			p.Lid = hexPair(value)
		case "sleep":
			p.Sleep = hexPair(value)
		case "display":
			p.Display = hexPair(value)
		case "lock":
			p.Lock, _ = strconv.ParseUint(value, 10, 32)
		case "chassis":
			for _, f := range strings.Split(value, ",") {
				if n, err := strconv.Atoi(strings.TrimSpace(f)); err == nil {
					p.Chassis = append(p.Chassis, n)
				}
			}
		case "battery":
			if n, err := strconv.Atoi(value); err == nil {
				p.Battery = &n
			}
		case "policy":
			if f := strings.Split(value, "|"); len(f) == 3 {
				when := "plugged in"
				if f[1] == "dc" {
					when = "on battery"
				}
				p.Policy = append(p.Policy, f[0]+" "+when)
			}
		}
	}
	// powercfg lists a lid setting on a desktop too: a PC whose chassis is
	// known and has no lid has none.
	if len(p.Chassis) > 0 && !slices.ContainsFunc(p.Chassis, func(c int) bool { return slices.Contains(portableChassis, c) }) {
		p.Lid = nil
	}
	return p
}

// hexPair reads "0x00000001|0x00000000"; nil when it is not two values.
func hexPair(value string) []uint64 {
	ac, dc, ok := strings.Cut(value, "|")
	a, errA := strconv.ParseUint(strings.TrimPrefix(ac, "0x"), 16, 32)
	d, errD := strconv.ParseUint(strings.TrimPrefix(dc, "0x"), 16, 32)
	if !ok || errA != nil || errD != nil {
		return nil
	}
	return []uint64{a, d}
}

// fixed says whether a policy fixes a setting when plugged in.
func (p windowsPower) fixed(setting string) bool {
	return slices.Contains(p.Policy, setting+" plugged in")
}

func lidAction(index uint64) string {
	if index < uint64(len(lidActions)) {
		return lidActions[index]
	}
	return fmt.Sprintf("does something lmice does not know (%d)", index)
}

func idle(seconds uint64) string {
	switch {
	case seconds == 0:
		return "never"
	case seconds%60 == 0:
		return fmt.Sprintf("after %d min", seconds/60)
	}
	return fmt.Sprintf("after %d s", seconds)
}

// textWindowsPower is a Windows PC's lines of `lmice power`.
func textWindowsPower(device string, p windowsPower) string {
	var lines []string
	if p.Lid != nil {
		lines = append(lines, "lid closed: "+p.powerPair(lidAction(p.Lid[0]), lidAction(p.Lid[1])))
	}
	if p.Sleep != nil {
		lines = append(lines, "sleeps when idle: "+p.powerPair(idle(p.Sleep[0]), idle(p.Sleep[1])))
	}
	if p.Display != nil {
		lines = append(lines, "screen off: "+p.powerPair(idle(p.Display[0]), idle(p.Display[1])))
	}
	if len(lines) == 0 {
		return fmt.Sprintf("%-14s powercfg gave no power plan here", device)
	}
	if p.Lock > 0 {
		lines = append(lines, "inactivity policy: lock on screen off or "+idle(p.Lock)+" without input")
	} else if p.Lid != nil {
		lines = append(lines, "does not lock itself when idle, and closing the lid does not lock it unless it sleeps: lock it first (Windows+L)")
	}
	if len(p.Policy) > 0 {
		lines = append(lines, "fixed by a policy (changed where the policy is made, not here): "+strings.Join(p.Policy, ", "))
	}
	var hints []string
	if p.Lid != nil && !p.fixed("lid") {
		if p.Lid[0] == 0 {
			hints = append(hints, "lmice power lid sleep")
		} else {
			hints = append(hints, "lmice power lid stay-on")
		}
	}
	if p.Sleep != nil && !p.fixed("sleep") {
		if p.Sleep[0] == 0 {
			hints = append(hints, "lmice power sleep MINUTES")
		} else {
			hints = append(hints, "lmice power sleep never")
		}
	}
	if p.Display != nil && !p.fixed("display") {
		if p.Display[0] == 0 {
			hints = append(hints, "lmice power screen MINUTES")
		} else {
			hints = append(hints, "lmice power screen never")
		}
	}
	if len(hints) > 0 {
		lines = append(lines, "("+strings.Join(hints, "; ")+"; plugged in only)")
	}
	return fmt.Sprintf("%-14s %s", device, strings.Join(lines, "\n"+strings.Repeat(" ", 15)))
}

// readWindowsPower asks a Windows PC.
func readWindowsPower(m Machine, this string) (windowsPower, error) {
	answer, err := wholeAnswer(m, this, "", powerWindowsProbe, 60*time.Second)
	if err != nil {
		return windowsPower{}, err
	}
	return parseWindowsPower(answer), nil
}

// windowsPowerChange is one setting to write: powercfg's names, the value,
// and the words for the question and the answer.
type windowsPowerChange struct {
	setting string // "lid", "sleep", or "display", as the probe names it
	sub     string
	name    string
	value   uint64
	now     func(windowsPower) []uint64
	say     func(uint64) string
}

// windowsPowerWord reads `lid stay-on|sleep` and `sleep never|MINUTES`.
func windowsPowerWord(words []string) (windowsPowerChange, error) {
	usage := errors.New("usage: lmice power lid stay-on|sleep [--device D] | lmice power sleep|screen never|MINUTES [--device D]")
	if len(words) != 2 {
		return windowsPowerChange{}, usage
	}
	switch words[0] {
	case "lid":
		c := windowsPowerChange{setting: "lid", sub: "SUB_BUTTONS", name: "LIDACTION",
			now: func(p windowsPower) []uint64 { return p.Lid },
			say: func(v uint64) string { return "with its lid closed it " + lidAction(v) }}
		switch words[1] {
		case "stay-on":
			c.value = 0
		case "sleep":
			c.value = 1
		default:
			return c, usage
		}
		return c, nil
	case "sleep", "screen":
		c := windowsPowerChange{setting: "sleep", sub: "SUB_SLEEP", name: "STANDBYIDLE",
			now: func(p windowsPower) []uint64 { return p.Sleep },
			say: func(v uint64) string { return "it sleeps " + idle(v) + " when idle" }}
		if words[0] == "screen" {
			c = windowsPowerChange{setting: "display", sub: "SUB_VIDEO", name: "VIDEOIDLE",
				now: func(p windowsPower) []uint64 { return p.Display },
				say: func(v uint64) string { return "its screen turns off " + idle(v) + " when idle" }}
		}
		if words[1] == "never" {
			return c, nil
		}
		// A day at most: a typo must not become a year.
		minutes, err := strconv.ParseUint(words[1], 10, 32)
		if err != nil || minutes == 0 || minutes > 24*60 {
			return c, usage
		}
		c.value = minutes * 60
		return c, nil
	}
	return windowsPowerChange{}, usage
}

// setWindowsPower changes one setting of a Windows PC's active power plan,
// for when it is plugged in.
func setWindowsPower(opts cli.Options, words []string, out io.Writer) (err error) {
	words, why, err := macPowerArgs(words)
	if err != nil {
		return err
	}
	battery := len(words) == 3 && words[0] == "screen" && words[2] == "--battery"
	if battery {
		words = words[:2]
	}
	acOnly := len(words) == 2 && words[0] == "lid" && words[1] == "ac-only"
	var c windowsPowerChange
	if !acOnly {
		c, err = windowsPowerWord(words)
		if err != nil {
			return err
		}
	}
	if len(opts.Devices) > 1 || opts.Fleet {
		return errors.New("lmice power " + words[0] + " changes one device: --device D")
	}
	this, m, err := oneMachine(opts)
	if err != nil {
		return err
	}
	if acOnly {
		if m.Windows {
			return errors.New("on Windows, lmice power lid stay-on already applies only when plugged in")
		}
		return setMacPower(opts, this, m, windowsPowerChange{setting: "lid-ac-only"}, "lid ac-only", why, out)
	}
	if battery {
		if m.Windows {
			return errors.New("screen --battery requires a Mac")
		}
		c.setting = "battery-display"
		return setMacPower(opts, this, m, c, strings.Join(words, " ")+" --battery", why, out)
	}
	if !m.Windows {
		// A Mac takes the same words (powermac.go); another system says so.
		return setMacPower(opts, this, m, c, strings.Join(words, " "), why, out)
	}
	before, err := readWindowsPower(m, this)
	if err != nil {
		return err
	}
	was := c.now(before)
	switch {
	case was == nil:
		return fmt.Errorf("%s has no such setting (powercfg names none, or the PC has no lid: a desktop's lid setting does nothing)", m.ID)
	case before.fixed(c.setting):
		return fmt.Errorf("%s: a policy (Intune or Group Policy) fixes this setting, so Windows would ignore a change here; it is changed where the policy is made. Nothing was changed", m.ID)
	case was[0] == c.value:
		if opts.JSON {
			return cli.WriteJSON(out, map[string]any{"device": m.ID, "setting": c.setting, "plugged_in": c.value, "was": was[0], "changed": false})
		}
		fmt.Fprintf(out, "%s: already so: plugged in, %s\n", m.ID, c.say(c.value))
		return nil
	}
	question := fmt.Sprintf("Change %s's power plan so that, plugged in, %s (now: %s; on battery it stays as it is)?", m.ID, c.say(c.value), c.say(was[0]))
	if before.noBattery() {
		question = fmt.Sprintf("Change %s's power plan so that %s (now: %s)?", m.ID, c.say(c.value), c.say(was[0]))
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("power."+c.setting, question, err) }()
	// Over the fleet's own SSH, as power set: not through `lmice fleet
	// exec`, which is off for a device whose data stays on it (ADR 0120).
	script := fmt.Sprintf("powercfg /setacvalueindex SCHEME_CURRENT %s %s %d\npowercfg /setactive SCHEME_CURRENT\n", c.sub, c.name, c.value) + powerWindowsProbe
	answer, r, err := scriptOn(m, this, "", script, 60*time.Second)
	after := parseWindowsPower(answer)
	if now := c.now(after); err != nil || now == nil || now[0] != c.value {
		return fmt.Errorf("%s: the setting did not change: %v %s (Windows may want an administrator for this power plan, or a policy holds it)", m.ID, err, firstLine(r.Stderr))
	}
	// A change from a stock install has a name and a reason (ADR 0112), as
	// on a Mac: the tweak power-lid or power-sleep, with the way back.
	tweakSetting := c.setting
	if tweakSetting == "display" {
		tweakSetting = "screen"
	}
	t := Tweak{Name: "power-" + tweakSetting, What: fmt.Sprintf("plugged in, %s (lmice power %s); before: %s", c.say(c.value), strings.Join(words, " "), c.say(was[0])),
		Why: why, Since: backupDate(), Undo: fmt.Sprintf("lmice power %s -d %s -y", windowsPowerUndo(c.setting, was[0]), m.ID)}
	// The tweak's own way back puts the setting as it was before it: the
	// tweak is closed (kept as a comment), not written again as a change.
	undone := powerTweakUndone(m.ID, t.Name, strings.Join(words, " "))
	var saved string
	if undone {
		saved = "undone, " + retireTweak(m.ID, t.Name, fmt.Sprintf("undone %s: lmice power %s", backupDate(), strings.Join(words, " ")), "lmice power")
	} else {
		saved = saveTweak(m.ID, t, "lmice power", true)
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"device": m.ID, "setting": c.setting, "plugged_in": c.value, "was": was[0], "power": after, "tweak": t.Name, "recorded": saved, "undone": undone})
	}
	fmt.Fprintf(out, "%s: plugged in, %s (was: %s); it stays after restarts; tweak %s %s\n", m.ID, c.say(c.value), c.say(was[0]), t.Name, saved)
	if c.setting == "lid" && c.value == 0 {
		if after.Sleep != nil && after.Sleep[0] != 0 {
			fmt.Fprintf(out, "  it still sleeps %s when idle, lid closed or not: lmice power sleep never\n", idle(after.Sleep[0]))
		}
		if after.Lock == 0 {
			fmt.Fprintln(out, "  closing the lid no longer locks it: lock it first (Windows+L)")
		}
	}
	return nil
}

// powerTweakUndone: words (lid sleep, sleep 30, ...) are the way back the
// machine's tweak name records, so they put the setting as it was before.
func powerTweakUndone(machine, name, words string) bool {
	fleetFile, err := fleetFilePath()
	if err != nil {
		return false
	}
	tweaks, err := loadTweaks(fleetFile, machine)
	if err != nil {
		return false
	}
	for _, t := range tweaks {
		if t.Name == name && strings.HasPrefix(t.Undo, "lmice power "+words+" -d ") {
			return true
		}
	}
	return false
}

// windowsPowerUndo is the words that put a setting back to its value before
// (lmice power's own words; a lid that hibernated or shut down comes back as
// sleep, the nearest of them).
func windowsPowerUndo(setting string, was uint64) string {
	switch {
	case setting == "lid" && was == 0:
		return "lid stay-on"
	case setting == "lid":
		return "lid sleep"
	}
	if setting == "display" {
		setting = "screen"
	}
	if was == 0 {
		return setting + " never"
	}
	return fmt.Sprintf("%s %d", setting, max(was/60, 1))
}

// Windows locks on display power-off when Machine inactivity limit is
// configured. Keep the independent input-only limit long so a movie can
// inhibit display sleep without hitting a second five-minute timer.
const windowsDisplayLock = `
$ErrorActionPreference = 'Stop'
$pc = Get-CimInstance Win32_ComputerSystem
if ($pc.PartOfDomain -ne $false -or $pc.PCSystemType -ne 1 -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts\*')) {
    throw 'Only an unmanaged standalone desktop can opt into this setting.'
}
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
if ($null -ne (Get-ItemProperty $key).InactivityTimeoutSecs) { throw 'Existing inactivity policy left alone.' }
New-ItemProperty -Path $key -Name InactivityTimeoutSecs -PropertyType DWord -Value 86400 | Out-Null
`

func displayLockReady(p windowsPower) bool {
	return p.noBattery() && len(p.Display) > 0 && p.Display[0] > 0 && !p.fixed("display") && p.Lock == 0
}

func setWindowsDisplayLock(opts cli.Options, m Machine, this string, out io.Writer) (err error) {
	p, err := readWindowsPower(m, this)
	if err != nil {
		return err
	}
	if p.Lock > 0 {
		if opts.JSON {
			return cli.WriteJSON(out, map[string]any{"device": m.ID, "changed": false, "lock_seconds": p.Lock})
		}
		fmt.Fprintf(out, "%s: already has an inactivity policy (%d seconds), left unchanged\n", m.ID, p.Lock)
		return nil
	}
	if !displayLockReady(p) {
		return errors.New("requires a desktop without a battery and an active, unmanaged display timeout")
	}
	question := fmt.Sprintf("%s: lock Windows for all users on display power-off (currently %s idle) with a 24-hour inactivity limit, effective after the next restart?", m.ID, idle(p.Display[0]))
	if err = cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("power.lock", question, err) }()
	if _, _, err = scriptOn(m, this, "", windowsDisplayLock, 30*time.Second); err != nil {
		return err
	}
	after, err := readWindowsPower(m, this)
	if err != nil {
		return err
	}
	if after.Lock != 86400 {
		return errors.New("Windows did not confirm the requested inactivity policy")
	}
	t := Tweak{Name: "power-lock", What: "Lock Windows on display power-off, with a 24-hour inactivity limit (restart required)", Why: "Respect playback display requests while locking an idle desktop", Since: backupDate(), Undo: `Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name InactivityTimeoutSecs # restart afterward`}
	saved := saveTweak(m.ID, t, "lmice power", true)
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"device": m.ID, "changed": true, "restart_required": true, "recorded": saved})
	}
	fmt.Fprintf(out, "%s: %s; %s\n", m.ID, t.What, saved)
	return nil
}
