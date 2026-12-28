package main

import (
	"io"
	"linuxmice/lmicego/internal/cli"
	"slices"
	"strings"
	"testing"
)

// Low Power Mode is pmset's lowpowermode per power source: --battery (the
// default) is -b, --always -a; refused words and a Mac without it change
// nothing.
func TestAMacsLowPowerModeIsPmsetsLowpowermode(t *testing.T) {
	p := *macboxHealth(t).MacPower
	if got := p.lowPower(); got != "off" {
		t.Fatalf("macbox's Low Power Mode: %q", got)
	}
	if text := textMacPower("macbox", p); !strings.Contains(text, "Low Power Mode: off") {
		t.Fatalf("lmice power lacks it: %s", text)
	}
	on, always, err := lowPowerArgs([]string{"lowpower", "on"})
	if err != nil || !on || always {
		t.Fatalf("lowpower on: %v %v %v", on, always, err)
	}
	ch, err := macLowPowerChange("macbox", true, false, p)
	if err != nil || strings.Join(ch.pmset, " ") != "-b lowpowermode 1" || ch.tweak != "power-lowpower" || ch.undo != "lowpower off --battery" || ch.done(p) {
		t.Fatalf("lowpower on: %+v %v", ch, err)
	}
	if ch.now != "Low Power Mode on on battery, off plugged in" || ch.was != "Low Power Mode off" || !slices.Equal(ch.mac, []string{"pmset:lowpowermode"}) {
		t.Fatalf("lowpower on says %q, was %q", ch.now, ch.was)
	}
	// The change must not reach into the settings it read.
	if p.Settings["battery"]["lowpowermode"] != "0" {
		t.Fatal("the change wrote into the settings it read")
	}
	after := p
	after.Settings = map[string]map[string]string{"ac": {"lowpowermode": "0"}, "battery": {"lowpowermode": "1"}}
	if !ch.done(after) {
		t.Fatal("battery on is done")
	}
	// --always from a split setting: the way back is two commands.
	all, err := macLowPowerChange("macbox", true, true, after)
	if err != nil || strings.Join(all.pmset, " ") != "-a lowpowermode 1" || all.now != "Low Power Mode on, plugged in and on battery" || !strings.Contains(all.undoLine, "lowpower off --always -d macbox -y; lmice power lowpower on --battery") {
		t.Fatalf("lowpower on --always: %+v %v", all, err)
	}
	if all.done(after) {
		t.Fatal("plugged in is still off")
	}
	off, _ := macLowPowerChange("macbox", false, true, p)
	if !off.done(p) || !off.defaultNow {
		t.Fatalf("off everywhere is macOS's default and done: %+v", off)
	}
	for _, words := range [][]string{{"lowpower"}, {"lowpower", "maybe"}, {"lowpower", "on", "--sometimes"}, {"lowpower", "on", "--battery", "x"}} {
		if _, _, err := lowPowerArgs(words); err == nil {
			t.Fatalf("%q was taken", words)
		}
	}
	// A Mac whose pmset names no lowpowermode.
	none := p
	none.Settings = map[string]map[string]string{"ac": {"sleep": "1"}}
	if _, err := macLowPowerChange("old", true, false, none); err == nil || !strings.Contains(err.Error(), "no Low Power Mode") {
		t.Fatalf("no lowpowermode: %v", err)
	}
	// A desktop Mac (no battery): --battery is refused with the --always line.
	desk := p
	desk.Settings = map[string]map[string]string{"ac": {"lowpowermode": "0"}}
	if _, err := macLowPowerChange("desk", true, false, desk); err == nil || !strings.Contains(err.Error(), "lowpower on --always -d desk") {
		t.Fatalf("a desktop Mac: %v", err)
	}
}

// Refused inputs stop before any device is asked.
func TestLowPowerRefusesBadWords(t *testing.T) {
	err := runPower(cli.Options{Rest: []string{"lowpower", "on", "--battery", "--why"}}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "--why needs a reason") {
		t.Fatalf("--why without a reason: %v", err)
	}
	err = runPower(cli.Options{Rest: []string{"lowpower", "sometimes"}}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "usage: lmice power lowpower on|off") {
		t.Fatalf("a refused word: %v", err)
	}
	err = runPower(cli.Options{Rest: []string{"lowpower", "on"}, Devices: []string{"a", "b"}}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "one Mac") {
		t.Fatalf("two devices: %v", err)
	}
}
