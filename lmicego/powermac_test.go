package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// macboxHealth is health's shell probe as a Mac laptop answers it (made-up
// values in a real probe's shape): lid closed, sleep off altogether, a
// remote-desktop app connected.
func macboxHealth(t *testing.T) HealthReport {
	t.Helper()
	raw, err := os.ReadFile("testdata/macos/macbox-health.txt")
	if err != nil {
		t.Fatal(err)
	}
	r := parseHealth(string(raw))
	r.Device = "macbox"
	evaluateHealth(&r)
	return r
}

func TestAMacsMemoryIsItsPressureCompressionAndSwap(t *testing.T) {
	r := macboxHealth(t)
	if r.MemoryPressure != "normal" || r.CompressedKiB == nil || *r.CompressedKiB != 1046656 || r.Swap != nil {
		t.Fatalf("pressure %q, compressed %v, swap %+v", r.MemoryPressure, r.CompressedKiB, r.Swap)
	}
	text := textHealth(r)
	if !strings.Contains(text, "memory   pressure normal: 10.7 GB free of 16.0 GB, 1022.1 MB compressed, no swap in use") {
		t.Fatalf("memory line: %s", text)
	}
	for _, p := range r.TopProcesses {
		if strings.HasPrefix(p.Command, "sshd-session") || p.Command == "sh" {
			t.Fatalf("the probe's own session among the busiest: %+v", r.TopProcesses)
		}
	}
	// Used 90% would have warned on a Mac before; its pressure decides now.
	squeezed := r
	squeezed.Memory = &Capacity{TotalKiB: 8388608, AvailableKiB: 400000, UsedPercent: 95.2}
	squeezed.MemoryPressure = "warn"
	swapped := uint64(2500000)
	squeezed.Swap = &Capacity{TotalKiB: 3145728, AvailableKiB: 3145728 - swapped}
	evaluateHealth(&squeezed)
	var codes []string
	for _, f := range squeezed.Findings {
		codes = append(codes, f.Code)
	}
	if !slices.Contains(codes, "memory-pressure") || !slices.Contains(codes, "swapping") || slices.Contains(codes, "memory-low") || squeezed.Status != "warn" {
		t.Fatalf("a squeezed Mac: %v (%s)", codes, squeezed.Detail)
	}
	squeezed.MemoryPressure = "critical"
	evaluateHealth(&squeezed)
	if squeezed.Status != "critical" {
		t.Fatalf("critical pressure: %s %s", squeezed.Status, squeezed.Detail)
	}
}

func TestAMacsPowerIsReadFromPmset(t *testing.T) {
	r := macboxHealth(t)
	p := r.MacPower
	if p == nil || !p.SleepDisabled || p.LidClosed == nil || !*p.LidClosed || p.Source != "AC Power" || p.ScreenLock != "immediately" {
		t.Fatalf("mac power: %+v", p)
	}
	if p.Settings["ac"]["sleep"] != "1" || p.Settings["battery"]["displaysleep"] != "0" || p.Settings["ac"]["Sleep On Power Button"] != "1" || p.Settings["ac"]["hibernatefile"] != "/var/vm/sleepimage" {
		t.Fatalf("settings: %v", p.Settings)
	}
	if got := p.keptAwakeBy(); !slices.Equal(got, []string{"ExampleRemote (idle sleep, screen off)", "coreaudiod (idle sleep)"}) {
		t.Fatalf("kept awake by %q", got)
	}
	rows := powerRows([]HealthReport{r})
	if rows[0].Mac == nil || rows[0].Detail != "" {
		t.Fatalf("power row: %+v", rows[0])
	}
	text := textMacPower("macbox", *p)
	for _, want := range []string{"sleep is off altogether", "the lid is closed now", "once sleep is on again it sleeps when idle: after 1 min plugged in, after 1 min on battery", "screen off: never plugged in, never on battery", "asks for its password immediately", "lmice power lid sleep;"} {
		if !strings.Contains(text, want) {
			t.Fatalf("lacks %q: %s", want, text)
		}
	}
	if !strings.Contains(textHealth(r), "power    sleep off altogether: stays on with the lid closed, on battery too; the lid is closed now") {
		t.Fatalf("health's power line: %s", textHealth(r))
	}
	// On battery, lid closed, never sleeping: a Mac in a bag.
	bag := *p
	bag.Source = "Battery Power"
	r.MacPower = &bag
	evaluateHealth(&r)
	if !strings.Contains(r.Detail, "in a bag it warms up") {
		t.Fatalf("closed on battery with sleep off: %s", r.Detail)
	}
	// A Linux machine has none of it.
	linux := parseHealth("os=Linux\nmemory=1000|500\npower=balanced|balanced,performance\n")
	if linux.MacPower != nil || linux.MemoryPressure != "" {
		t.Fatalf("linux: %+v", linux)
	}
}

func TestAMacsLidAndSleepWordsArePmsetsOwn(t *testing.T) {
	p := *macboxHealth(t).MacPower
	word := func(words ...string) windowsPowerChange {
		c, err := windowsPowerWord(words)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	sleep := macChangeFor(word("lid", "sleep"), p)
	if strings.Join(sleep.pmset, " ") != "-a disablesleep 0" || sleep.tweak != "power-lid" || !sleep.defaultNow || sleep.undo != "lid stay-on" || sleep.done(p) {
		t.Fatalf("lid sleep: %+v", sleep)
	}
	stay := macChangeFor(word("lid", "stay-on"), p)
	if strings.Join(stay.pmset, " ") != "-a disablesleep 1" || stay.defaultNow || !stay.done(p) {
		t.Fatalf("lid stay-on: %+v", stay)
	}
	never := macChangeFor(word("sleep", "never"), p)
	if strings.Join(never.pmset, " ") != "-c sleep 0" || never.tweak != "power-sleep" || never.undo != "sleep 1" || never.done(p) {
		t.Fatalf("sleep never: %+v", never)
	}
	if ten := macChangeFor(word("sleep", "10"), p); strings.Join(ten.pmset, " ") != "-c sleep 10" || ten.now != "plugged in, it sleeps after 10 min idle" {
		t.Fatalf("sleep 10: %+v", ten)
	}
	screenPower := p
	screenPower.Settings = map[string]map[string]string{"ac": {"displaysleep": "10"}, "battery": {"displaysleep": p.Settings["battery"]["displaysleep"]}}
	screenNever := macChangeFor(word("screen", "never"), screenPower)
	if strings.Join(screenNever.pmset, " ") != "-c displaysleep 0" || screenNever.tweak != "power-screen" || screenNever.undo != "screen 10" || screenNever.done(screenPower) {
		t.Fatalf("screen never: %+v", screenNever)
	}
	if ten := macChangeFor(word("screen", "10"), screenPower); strings.Join(ten.pmset, " ") != "-c displaysleep 10" || ten.now != "plugged in, the screen turns off after 10 min idle" {
		t.Fatalf("screen 10: %+v", ten)
	}
	// Mac screen changes check and target only the plugged-in display timer.
	afterScreen := p
	afterScreen.Settings = map[string]map[string]string{"ac": {"displaysleep": "0"}, "battery": {"displaysleep": "5"}}
	battery := macChangeFor(windowsPowerChange{setting: "battery-display", value: 180}, afterScreen)
	if strings.Join(battery.pmset, " ") != "-b displaysleep 3" || battery.undo != "screen 5 --battery" || battery.done(afterScreen) {
		t.Fatalf("battery only: %+v", battery)
	}
	if !screenNever.done(afterScreen) {
		t.Fatalf("screen never must not depend on the battery timer: %+v", afterScreen.Settings)
	}
	for _, value := range []string{"0", "1441", "tomorrow"} {
		if _, err := windowsPowerWord([]string{"screen", value}); err == nil {
			t.Fatalf("screen %q was accepted", value)
		}
	}
	words, why, err := macPowerArgs([]string{"lid", "stay-on", "--why", "Alex: reach it over RustDesk with the lid closed"})
	if err != nil || !slices.Equal(words, []string{"lid", "stay-on"}) || why != "Alex: reach it over RustDesk with the lid closed" {
		t.Fatalf("--why: %q %q %v", words, why, err)
	}
	if _, _, err := macPowerArgs([]string{"lid", "sleep", "--why"}); err == nil {
		t.Fatal("--why without a reason")
	}
}

// Without root and without passwordless sudo the script stops before pmset
// and says so; pmset never runs (a fake sudo refuses, a fake pmset would
// leave a mark).
func TestAMacsPmsetChangeStopsWithoutRoot(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("runs as root: there is no sudo to refuse")
	}
	dir := t.TempDir()
	mark := filepath.Join(dir, "pmset-ran")
	for name, body := range map[string]string{"sudo": "exit 1", "pmset": "touch " + mark} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("sh", "-c", macPowerScript([]string{"-a", "disablesleep", "1"}))
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
	out, err := cmd.Output()
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 3 || lineValues(string(out))["error"] != "root" {
		t.Fatalf("exit %v, output %q", err, out)
	}
	if _, err := os.Stat(mark); err == nil {
		t.Fatal("pmset ran without root")
	}
}

// A Mac's ports probe (made-up values in a real probe's shape): the
// application firewall on, signed apps let in, stealth mode off.
func TestAMacsFirewallIsItsApplicationFirewall(t *testing.T) {
	raw, err := os.ReadFile("testdata/macos/macbox-ports.txt")
	if err != nil {
		t.Fatal(err)
	}
	r := parsePorts("macbox", string(raw))
	if r.Firewall != "macOS firewall on, signed apps (built-in and downloaded) let in by themselves, stealth mode off" || len(r.Ports) != 4 {
		t.Fatalf("%q, %d ports", r.Firewall, len(r.Ports))
	}
	if r.Ports[3].Reach != "tailnet" || r.Ports[0].Reach != "every interface" {
		t.Fatalf("reach: %+v", r.Ports)
	}
	for value, want := range map[string]string{
		"0|off|disabled|ENABLED|ENABLED":   "macOS firewall off: every app that listens can be reached",
		"2|on|enabled|ENABLED|DISABLED":    "macOS firewall on, blocking all incoming but essential services, stealth mode on",
		"1|on|disabled|ENABLED|DISABLED":   "macOS firewall on, signed apps (built-in) let in by themselves, stealth mode on",
		"1|off|disabled|DISABLED|DISABLED": "macOS firewall on, stealth mode off",
		"|||":                              "macOS firewall: its state could not be read",
	} {
		if got := macFirewall(value); got != want {
			t.Fatalf("%q: %q, want %q", value, got, want)
		}
	}
}

func TestAMacsLidACOnlyMode(t *testing.T) {
	closed := true
	p := MacPower{SleepDisabled: true, LidClosed: &closed, Source: "AC Power", Settings: map[string]map[string]string{"ac": {"sleep": "1"}, "battery": {"sleep": "1"}}}
	ch := macChangeFor(windowsPowerChange{setting: "lid-ac-only"}, p)
	if ch.tweak != "power-lid" || ch.undo != "lid stay-on" || ch.script == "" || ch.manualCmd != "sudo ~/.local/bin/lmice power lid ac-only -y" {
		t.Fatalf("lid-ac-only change: %+v", ch)
	}
	if ch.done(p) {
		t.Fatal("lid-ac-only done before daemon is loaded")
	}
	r := parseHealth("mac_sleep_disabled=Yes\nmac_lid_ac_only=Yes\nmac_lid_closed=Yes\npower_source=Battery Power\npmset=battery|sleep|1\n")
	if r.MacPower == nil || !r.MacPower.LidACOnly || !ch.done(*r.MacPower) {
		t.Fatalf("parsed LidACOnly: %+v", r.MacPower)
	}
	if got := macPowerSummary(*r.MacPower); got != "lid closed: stays on plugged in, sleeps on battery; the lid is closed now" {
		t.Fatalf("summary: %q", got)
	}
	if got := textMacPower("macbox", *r.MacPower); !strings.Contains(got, "com.linuxmice.lid-ac") || !strings.Contains(got, "lmice power lid sleep") {
		t.Fatalf("textMacPower: %s", got)
	}
	r.Device = "macbox"
	for _, f := range healthMachineFindings(&r) {
		if f.Code == "lid-closed-awake" {
			t.Fatalf("unexpected lid-closed-awake warning when LidACOnly is active: %+v", f)
		}
	}
	back := macChangeFor(windowsPowerChange{setting: "lid", value: 1}, *r.MacPower)
	if back.undo != "lid ac-only" || !strings.Contains(back.script, "bootout system/com.linuxmice.lid-ac") || back.done(*r.MacPower) {
		t.Fatalf("lid sleep from ac-only: %+v", back)
	}
}
