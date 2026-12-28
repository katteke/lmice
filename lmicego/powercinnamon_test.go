package main

import (
	"io"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/cli"
)

func TestCinnamonTimersAreIndependent(t *testing.T) {
	p, err := parseCinnamonIdle("1800\n0\nuint32 0\nuint32 0\nfalse\ntrue\n")
	if err != nil || p.Screen != 1800 || p.Sleep != 0 || p.lockText() != "off on idle" {
		t.Fatalf("%+v %v", p, err)
	}
	for _, bad := range []string{"1800\n0\nuint32 0\nuint32 0\ntrue\ntrue\nextra", "", "1800\n0", "-1\n0\nuint32 0\nuint32 0\nfalse\ntrue"} {
		if _, err := parseCinnamonIdle(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	screen, script, undo := p.idleChange("screen", 300)
	want := *p
	want.Screen = 300
	if screen != want || !strings.HasSuffix(script, "sleep-display-ac 300") || !strings.HasSuffix(undo, "sleep-display-ac 1800") || strings.Contains(script, "battery") {
		t.Fatalf("%+v %s %s", screen, script, undo)
	}
	sleep, script, _ := screen.idleChange("sleep", 600)
	want.Sleep = 600
	if sleep != want || !strings.HasSuffix(script, "sleep-inactive-ac-timeout 600") {
		t.Fatalf("%+v %s", sleep, script)
	}
	locked, script, undo := screen.idleChange("lock", 300)
	if locked.lockText() != "after 5 min" || locked.Sleep != 0 || locked.Screen != 300 || !strings.Contains(script, "idle-activation-enabled=true") || !strings.Contains(script, "disable-lock-screen") || !strings.Contains(undo, "idle-activation-enabled=false") {
		t.Fatalf("%+v %s", locked, script)
	}
	if same, _, _ := locked.idleChange("lock", 300); same != locked {
		t.Fatal("lock changed twice")
	}
	ts, err := parseTweaks(writeTweaks("box", []Tweak{{Name: "power-lock", Undo: undo}}))
	if err != nil || len(ts) != 1 || ts[0].Undo != undo {
		t.Fatalf("undo did not survive: %+v %v", ts, err)
	}
}

func TestIdleRefusesFleetAndInvalidTimeout(t *testing.T) {
	for _, words := range [][]string{{"screen"}, {"screen", "0"}, {"screen", "10"}, {"lock", "5"}, {"lock", "never"}} {
		if err := runPower(cli.Options{Rest: words, Fleet: true, Yes: true}, io.Discard); err == nil {
			t.Fatalf("fleet accepted %v", words)
		}
	}
}
