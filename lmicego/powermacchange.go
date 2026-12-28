package main

// lmice power's changes on a Mac: lid and sleep (powermac.go) and Low Power
// Mode, each made with pmset as root and recorded as a tweak with the value
// it replaced.
//
//	lmice power lowpower on|off [--battery|--always]   pmset -b|-a lowpowermode 1|0
//
// Low Power Mode is set per power source,
// as System Settings' Energy Mode is: --battery (the default) only on
// battery, --always plugged in too. Apple's pages say it reduces energy use;
// none says it changes the network, timers or SSH, and nothing here was
// measured with it on.

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"maps"
	"strings"
	"time"
)

// setMacPower changes a Mac's lid, idle sleep or idle screen timeout with
// pmset and records it as a tweak.
func setMacPower(opts cli.Options, this string, m Machine, c windowsPowerChange, word, why string, out io.Writer) error {
	return applyMacPower(opts, this, m, word, why, out, func(p MacPower) (macPowerChange, error) {
		if (c.setting == "display" && p.Settings["ac"]["displaysleep"] == "") || (c.setting == "battery-display" && p.Settings["battery"]["displaysleep"] == "") {
			return macPowerChange{}, fmt.Errorf("%s: pmset has no display timer for this power source", m.ID)
		}
		ch := macChangeFor(c, p)
		if c.setting == "lid" && c.value == 0 {
			ch.note = "; macOS has one switch for both, so a closed Mac in a bag stays on too and warms up"
		}
		if c.setting == "sleep" && p.SleepDisabled {
			ch.note = "; sleep is off altogether now, so this counts once lmice power lid sleep turns it on again"
		}
		return ch, nil
	})
}

// macSources are pmset's power sources in the order lmice names them.
var macSources = []struct{ key, words string }{{"ac", "plugged in"}, {"battery", "on battery"}, {"ups", "on a UPS"}}

// lowPower is Low Power Mode per power source as words: "on on battery,
// off plugged in"; "" when macOS names no lowpowermode (a Mac or a macOS
// without it).
func (p MacPower) lowPower() string {
	var on, off []string
	for _, s := range macSources {
		switch p.Settings[s.key]["lowpowermode"] {
		case "1":
			on = append(on, s.words)
		case "0":
			off = append(off, s.words)
		}
	}
	switch {
	case len(on) == 0 && len(off) == 0:
		return ""
	case len(on) == 0:
		return "off"
	case len(off) == 0:
		return "on, " + strings.Join(on, " and ")
	}
	return "on " + strings.Join(on, " and ") + ", off " + strings.Join(off, " and ")
}

// lowPowerArgs reads `lowpower on|off [--battery|--always]`.
func lowPowerArgs(words []string) (on, always bool, err error) {
	usage := cli.UsageError("usage: lmice power lowpower on|off [--battery|--always] -d MAC (--battery, the default: only on battery; --always: plugged in too)")
	if len(words) < 2 || len(words) > 3 || words[0] != "lowpower" {
		return false, false, usage
	}
	switch words[1] {
	case "on":
		on = true
	case "off":
	default:
		return false, false, usage
	}
	if len(words) == 3 {
		switch words[2] {
		case "--battery":
		case "--always":
			always = true
		default:
			return false, false, usage
		}
	}
	return on, always, nil
}

// macLowPowerChange is pmset's change for Low Power Mode, built from what
// the Mac has now.
func macLowPowerChange(device string, on, always bool, p MacPower) (macPowerChange, error) {
	if p.lowPower() == "" {
		return macPowerChange{}, fmt.Errorf("%s: pmset names no lowpowermode (pmset -g custom), so this Mac or its macOS has no Low Power Mode to set. Nothing was changed", device)
	}
	value, flag, scope := "0", "-b", []string{"battery"}
	if on {
		value = "1"
	}
	if always {
		flag, scope = "-a", nil
		for _, s := range macSources {
			if _, ok := p.Settings[s.key]["lowpowermode"]; ok {
				scope = append(scope, s.key)
			}
		}
	}
	if _, ok := p.Settings["battery"]["lowpowermode"]; !ok && !always {
		return macPowerChange{}, fmt.Errorf("%s has no battery setting for Low Power Mode (a Mac without a battery): lmice power lowpower %s --always -d %s", device, map[bool]string{true: "on", false: "off"}[on], device)
	}
	after := p
	after.Settings = maps.Clone(p.Settings)
	for _, s := range scope {
		after.Settings[s] = maps.Clone(p.Settings[s])
		after.Settings[s]["lowpowermode"] = value
	}
	// The way back: the value each source had before.
	old := func(key string) string {
		if p.Settings[key]["lowpowermode"] == "1" {
			return "on"
		}
		return "off"
	}
	undo := "lowpower " + old("battery") + " --battery"
	undoLine := ""
	if always {
		undo = "lowpower " + old("ac") + " --always"
		if _, ok := p.Settings["battery"]["lowpowermode"]; ok && old("battery") != old("ac") {
			undoLine = fmt.Sprintf("lmice power lowpower %s --always -d %s -y; lmice power lowpower %s --battery -d %s -y", old("ac"), device, old("battery"), device)
		}
	}
	note := ""
	if on {
		note = "; Apple says it reduces energy use to increase battery life, and names no change to the network, timers or SSH"
	}
	return macPowerChange{
		tweak: "power-lowpower", pmset: []string{flag, "lowpowermode", value}, mac: []string{"pmset:lowpowermode"},
		now: "Low Power Mode " + after.lowPower(), was: "Low Power Mode " + p.lowPower(), undo: undo, undoLine: undoLine,
		defaultNow: !on && after.lowPower() == "off", note: note, foundUndo: "lowpower off --always",
		done: func(q MacPower) bool {
			for _, s := range scope {
				if q.Settings[s]["lowpowermode"] != value {
					return false
				}
			}
			return true
		},
	}, nil
}

// setMacLowPower is `lmice power lowpower on|off [--battery|--always]`.
func setMacLowPower(opts cli.Options, words []string, out io.Writer) error {
	words, why, err := macPowerArgs(words)
	if err != nil {
		return err
	}
	on, always, err := lowPowerArgs(words)
	if err != nil {
		return err
	}
	if len(opts.Devices) > 1 || opts.Fleet {
		return errors.New("lmice power lowpower changes one Mac: --device D")
	}
	this, m, err := oneMachine(opts)
	if err != nil {
		return err
	}
	if m.Windows {
		return fmt.Errorf("lmice power lowpower is a Mac's Low Power Mode; %s is a Windows PC (lmice power lid and sleep are its settings)", m.ID)
	}
	return applyMacPower(opts, this, m, strings.Join(words, " "), why, out, func(p MacPower) (macPowerChange, error) {
		return macLowPowerChange(m.ID, on, always, p)
	})
}

// applyMacPower reads a Mac, builds its change from what it reads, makes it
// with pmset as root and records it as a tweak with the value it replaced.
func applyMacPower(opts cli.Options, this string, m Machine, word, why string, out io.Writer, build func(MacPower) (macPowerChange, error)) (err error) {
	setting := strings.Fields(word)[0]
	report := readHealth(m, this)
	switch {
	case report.Status == "offline" || report.Status == "error" || report.Status == "locked":
		return fmt.Errorf("%s: %s", m.ID, report.Detail)
	case report.MacPower == nil && (setting == "screen" && !strings.HasSuffix(word, " --battery") || setting == "sleep") && report.OS == "Linux":
		return setLinuxIdle(opts, m, this, strings.Fields(word), why, out)
	case report.MacPower == nil && setting == "lowpower":
		return fmt.Errorf("lmice power lowpower is a Mac's Low Power Mode; %s runs %s", m.ID, cmp.Or(report.OS, "another system"))
	case report.MacPower == nil:
		return fmt.Errorf("lmice power %s is for a Windows PC or a Mac; %s runs %s (lmice power set PROFILE is its setting)", setting, m.ID, cmp.Or(report.OS, "another system"))
	}
	before := *report.MacPower
	if before.ManagedBy != "" {
		// lmice goes alongside an MDM, never against it.
		return fmt.Errorf("%s: a configuration profile (%s, the organisation's MDM) sets its power settings, and macOS takes the profile's values over pmset's; it is changed where the profile is made. Nothing was changed", m.ID, before.ManagedBy)
	}
	ch, err := build(before)
	if err != nil {
		return err
	}
	if ch.done(before) {
		var recorded bool
		for _, t := range tweaksReader()(m.ID) {
			recorded = recorded || t.Name == ch.tweak
		}
		if recorded || ch.defaultNow {
			if opts.JSON {
				return cli.WriteJSON(out, map[string]any{"device": m.ID, "setting": setting, "changed": false, "now": ch.now})
			}
			fmt.Fprintf(out, "%s: already so: %s\n", m.ID, ch.now)
			return nil
		}
		question := fmt.Sprintf("%s already: %s, in no tweak: record it as tweak %s?", m.ID, ch.now, ch.tweak)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		t := Tweak{Name: ch.tweak, What: fmt.Sprintf("%s; found so on %s, set before lmice recorded it", ch.now, backupDate()), Why: why, Mac: ch.mac,
			Undo: fmt.Sprintf("lmice power %s -d %s -y", ch.foundUndo, m.ID)}
		saved := saveTweak(m.ID, t, "lmice power", true)
		if opts.JSON {
			return cli.WriteJSON(out, map[string]any{"device": m.ID, "setting": setting, "changed": false, "tweak": ch.tweak, "recorded": saved})
		}
		fmt.Fprintf(out, "%s: already so: %s; tweak %s %s\n", m.ID, ch.now, ch.tweak, saved)
		return nil
	}
	question := fmt.Sprintf("Change %s with pmset %s: %s (now: %s)%s, and record the tweak %s?", m.ID, strings.Join(ch.pmset, " "), ch.now, ch.was, ch.note, ch.tweak)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("power."+setting, question, err) }()
	// Over the fleet's own SSH, as power set: not through `lmice fleet
	// exec`, which is off for a device whose data stays on it (ADR 0120).
	script := ch.script
	if script == "" {
		script = macPowerScript(ch.pmset)
	}
	output, _, err := scriptOn(m, this, script, "", 60*time.Second)
	if err != nil {
		return err
	}
	if lineValues(output)["error"] == "root" {
		manual := ch.manualCmd
		if manual == "" {
			manual = "sudo pmset " + strings.Join(ch.pmset, " ")
		}
		return fmt.Errorf("%s: pmset needs root there, and sudo -n did not let the account in without a password. In a terminal on %s: %s; then `lmice power %s -d %s -y` again records it as tweak %s. Nothing changed", m.ID, m.ID, manual, word, m.ID, ch.tweak)
	}
	after := parseHealth(output).MacPower
	if after == nil || !ch.done(*after) {
		said := ""
		if s := lineValues(output)["pmset_said"]; s != "" {
			said = ": pmset said " + s
		}
		return fmt.Errorf("%s: the setting did not change (pmset %s)%s", m.ID, strings.Join(ch.pmset, " "), said)
	}
	undo := ch.undoLine
	if undo == "" {
		undo = fmt.Sprintf("lmice power %s -d %s -y", ch.undo, m.ID)
	}
	t := Tweak{Name: ch.tweak, What: fmt.Sprintf("%s (lmice power %s); before: %s", ch.now, word, ch.was), Why: why, Since: backupDate(), Mac: ch.mac, Undo: undo}
	saved := saveTweak(m.ID, t, "lmice power", true)
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"device": m.ID, "setting": setting, "changed": true, "pmset": strings.Join(ch.pmset, " "), "now": ch.now, "was": ch.was, "tweak": ch.tweak, "recorded": saved, "mac": after})
	}
	fmt.Fprintf(out, "%s: %s (was: %s); it stays after restarts; tweak %s %s\n", m.ID, ch.now, ch.was, ch.tweak, saved)
	if setting == "lid" && after.SleepDisabled && after.ScreenLock == "off" {
		fmt.Fprintln(out, "  it asks for no password after the screen sleeps: lock it yourself (Control+Command+Q) before closing the lid")
	}
	return nil
}
