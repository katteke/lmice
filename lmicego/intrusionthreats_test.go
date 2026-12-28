package main

import (
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An explained detection Defender stopped is not raised; the same threat
// detected at another time is, and one Defender did not stop or that ran
// is raised whether explained or not.
func TestAnExplainedDetectionIsNoLongerRaised(t *testing.T) {
	stopped := Threat{Name: "Trojan:Win32/ClickFix.PM!MTB", Detected: "2026-11-21 00:31", Status: "Quarantined", Handled: true}
	again := stopped
	again.Detected = "2026-11-24 09:10"
	ran := stopped
	ran.Executed = true
	known := []KnownThreat{{Machine: "pc1", Name: stopped.Name, Detected: stopped.Detected, Why: "our own dev-tools script"}}
	rules := func(threats ...Threat) map[string]int {
		devices := []IntrusionDevice{{Device: "pc1", System: "windows", Threats: threats}}
		markKnownThreats(devices, known)
		judgeThreats(&devices[0])
		got := map[string]int{}
		for _, f := range devices[0].Findings {
			got[f.Rule]++
		}
		return got
	}
	if got := rules(stopped); len(got) != 0 {
		t.Errorf("the explained detection was raised: %v", got)
	}
	if got := rules(stopped, again); got["defender-caught"] != 1 {
		t.Errorf("the same threat detected again was not raised: %v", got)
	}
	if got := rules(ran); got["defender-threat"] != 1 {
		t.Errorf("an explained detection that ran was not raised: %v", got)
	}
	// Another machine's detection of the same name is not this one.
	devices := []IntrusionDevice{{Device: "pc2", System: "windows", Threats: []Threat{stopped}}}
	markKnownThreats(devices, known)
	judgeThreats(&devices[0])
	if len(devices[0].Findings) != 1 || !strings.Contains(devices[0].Findings[0].Fix, "lmice intrusion known --threat 'Trojan:Win32/ClickFix.PM!MTB' -d pc2 --detected '2026-11-21 00:31' --why") {
		t.Errorf("%+v", devices[0].Findings)
	}
}

func TestKnownThreatsFile(t *testing.T) {
	text := renderKnownThreats([]KnownThreat{
		{Machine: "pc1", Name: "Trojan:Win32/ClickFix.PM!MTB", Detected: "2026-11-21 00:31", Why: `our "dev-tools" script`, Confirmed: "2026-11-25"},
		{Machine: "gamepc-wsl/windows", Name: "HackTool:Win32/Example", Detected: "2026-11-20 10:00", Why: "a tool meant to run"},
	})
	threats, err := parseKnownThreats(text)
	if err != nil || len(threats) != 2 || threats[0].Why != `our "dev-tools" script` || threats[1].Machine != "gamepc-wsl/windows" {
		t.Fatalf("%v %+v\n%s", err, threats, text)
	}
	for _, bad := range []string{
		"name = \"x\"",
		"[[threat]]\nmachine = \"pc1\"\nname = \"x\"\ndetected = \"2026-11-21 00:31\"",
		"[[threat]]\nmachine = \"pc1\"\nname = \"x\"\ndetected = \"yesterday\"\nwhy = \"y\"",
		"[[threat]]\nmachine = \"pc 1\"\nname = \"x\"\ndetected = \"2026-11-21 00:31\"\nwhy = \"y\"",
		"[[threat]]\nmachine = \"pc1\"\nname = \"x\"\ndetected = \"2026-11-21 00:31\"\nwhy = \"y\"\nholder = \"z\"",
	} {
		if _, err := parseKnownThreats(bad); err == nil {
			t.Errorf("read: %q", bad)
		}
	}
}

func TestAnExplainedDetectionIsAskedAndChecked(t *testing.T) {
	needsPOSIXShell(t)
	dir := fakeFleet(t)
	for _, args := range [][]string{
		{"intrusion", "known", "--threat"},
		{"intrusion", "known", "--threat", "T", "--detected", "2026-11-21 00:31", "--why", "x"},
		{"intrusion", "known", "--threat", "T", "-d", "sparebox", "--why", "x"},
		{"intrusion", "known", "--threat", "T", "-d", "sparebox", "--detected", "21 Nov", "--why", "x"},
		{"intrusion", "known", "--threat", "T", "-d", "sparebox", "--detected", "2026-11-21 00:31"},
		{"intrusion", "known", "--threat", "T", "-d", "sparebox", "--detected", "2026-11-21 00:31", "--why", "a\nb"},
		{"intrusion", "known", "--threat", "T", "-d", "nosuch", "--detected", "2026-11-21 00:31", "--why", "x", "-y"},
	} {
		if err := run(args, new(strings.Builder)); cli.ExitCode(err) != 2 {
			t.Errorf("%q: %v", args, err)
		}
	}
	opts := cli.Options{Devices: []string{"sparebox"}}
	args := []string{"--threat", "Trojan:Win32/ClickFix.PM!MTB", "--detected", "2026-11-21 00:31", "--why", "our own dev-tools script"}
	if err := confirmThreat(opts, args, new(strings.Builder)); cli.ExitCode(err) != 3 {
		t.Fatalf("not asked first: %v", err)
	}
	opts.Yes = true
	if err := confirmThreat(opts, args, new(strings.Builder)); err != nil {
		t.Fatal(err)
	}
	threats, err := loadKnownThreats()
	if err != nil || len(threats) != 1 || threats[0].Machine != "sparebox" || threats[0].Detected != "2026-11-21 00:31" {
		t.Fatalf("%v %+v", err, threats)
	}
	if _, err := os.Stat(filepath.Join(dir, "intrusion", "threats.toml")); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := confirmThreat(opts, args, &out); err != nil || !strings.Contains(out.String(), "already explained") {
		t.Errorf("%v %s", err, out.String())
	}
}
