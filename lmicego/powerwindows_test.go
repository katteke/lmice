package main

import (
	"errors"
	"io"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A laptop as Windows ships it: closing the lid sleeps, idle sleep after
// 30 minutes plugged in and 15 on battery, screen off after 10 and 5.
const stockLaptopPower = "lid=0x00000001|0x00000001\nsleep=0x00000708|0x00000384\ndisplay=0x00000258|0x0000012c\n"

func TestWindowsPowerIsReadWhateverTheDisplayLanguage(t *testing.T) {
	p := parseWindowsPower(stockLaptopPower + "lock=900\npolicy=sleep|dc|600\n")
	if p.Lid[0] != 1 || p.Sleep[0] != 1800 || p.Sleep[1] != 900 || p.Display[1] != 300 || p.Lock != 900 {
		t.Fatalf("%+v", p)
	}
	if p.fixed("sleep") || !slices.Contains(p.Policy, "sleep on battery") {
		t.Fatalf("a battery policy is not a plugged-in one: %+v", p.Policy)
	}
	text := textWindowsPower("pc", p)
	for _, want := range []string{"lid closed: sleeps plugged in", "after 30 min plugged in, after 15 min on battery", "lock on screen off or after 15 min", "lmice power lid stay-on", "lmice power sleep never"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in:\n%s", want, text)
		}
	}
	// The reader keys on the values, never on powercfg's translated labels.
	for _, label := range []string{"Current AC", "Index:"} {
		if strings.Contains(powerWindowsProbe, "'"+label) {
			t.Fatalf("the probe matches powercfg's English label %q", label)
		}
	}
	// A desktop: no lid, and nothing to say about one.
	if desktop := textWindowsPower("pc", parseWindowsPower("lid=\nsleep=0x00000000|0x00000000\n")); strings.Contains(desktop, "lid") {
		t.Fatalf("a PC without a lid:\n%s", desktop)
	}
	// A desktop whose powercfg lists a lid setting all the same (chassis 3,
	// no battery): no lid and no battery values; a laptop keeps both.
	desktop := parseWindowsPower(stockLaptopPower + "chassis=3\nbattery=0\n")
	text = textWindowsPower("pc", desktop)
	if desktop.Lid != nil || strings.Contains(text, "lid") || strings.Contains(text, "battery") || !strings.Contains(text, "sleeps when idle: after 30 min\n") {
		t.Fatalf("a desktop:\n%s", text)
	}
	if laptop := parseWindowsPower(stockLaptopPower + "chassis=10\nbattery=1\n"); laptop.Lid == nil || !strings.Contains(textWindowsPower("pc", laptop), "on battery") {
		t.Fatalf("a laptop: %+v", laptop)
	}
}

func TestWindowsPowerRefusesWordsBeforeTouchingAnything(t *testing.T) {
	_, log := asWindows(t, stockLaptopPower)
	for _, words := range [][]string{{"lid"}, {"lid", "off"}, {"lid", "stay-on; shutdown /s"}, {"sleep", "0"}, {"sleep", "-5"}, {"sleep", "99999"}, {"sleep", "never", "ever"}} {
		err := setWindowsPower(cli.Options{Yes: true}, words, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "usage") {
			t.Fatalf("%q: %v", words, err)
		}
	}
	if err := setWindowsPower(cli.Options{Yes: true, Fleet: true}, []string{"lid", "stay-on"}, io.Discard); err == nil {
		t.Fatal("power lid must change one device, not the fleet")
	}
	if _, err := os.Stat(log); err == nil {
		t.Fatal("PowerShell ran for a refused word")
	}
}

func TestWindowsPowerLidAsksThenChangesPluggedInOnly(t *testing.T) {
	home, log := asWindows(t, stockLaptopPower)
	// Without approval nothing is written: the one run is the read.
	err := setWindowsPower(cli.Options{}, []string{"lid", "stay-on"}, io.Discard)
	if !errors.Is(err, cli.ErrNeedsApproval) {
		t.Fatalf("no -y and no terminal: %v", err)
	}
	if script := handed(t, log); strings.Contains(script, "/setacvalueindex") {
		t.Fatalf("changed before it was approved:\n%s", script)
	}
	// Approved: a stand-in that reads as before, then answers as the PC
	// would after the change.
	bin := filepath.Join(home, "bin")
	for _, name := range []string{"powershell", "powershell.exe"} {
		if err := os.Remove(filepath.Join(bin, name)); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	standIn(t, bin, "powershell", standInSpec{Answers: []standInAnswer{
		{Stdout: stockLaptopPower},
		{Stdout: strings.Replace(stockLaptopPower, "lid=0x00000001|", "lid=0x00000000|", 1)},
	}})
	fleet := filepath.Join(home, ".config", "linuxmice", "fleet")
	if err := os.MkdirAll(fleet, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fleet, "test.toml"), []byte("[fleet]\nname = \"test\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := setWindowsPower(cli.Options{Yes: true}, []string{"lid", "stay-on"}, &out); err != nil {
		t.Fatal(err)
	}
	calls := standInCalls(t, bin, "powershell")
	last := calls[len(calls)-1]
	if strings.Join(last.Args, "\n") != strings.Join(powershellArgv()[1:], "\n") {
		t.Fatalf("powershell was not started to read its script from stdin: %q", last.Args)
	}
	script := last.Stdin
	if !strings.Contains(script, "powercfg /setacvalueindex SCHEME_CURRENT SUB_BUTTONS LIDACTION 0\npowercfg /setactive SCHEME_CURRENT") {
		t.Fatalf("the change:\n%s", script)
	}
	if strings.Contains(script, "setdcvalueindex") {
		t.Fatal("the battery setting was touched: a closed laptop in a bag must keep sleeping")
	}
	for _, want := range []string{"with its lid closed it stays on (was: with its lid closed it sleeps)", "it still sleeps after 30 min when idle", "lmice power sleep never", "Windows+L"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in:\n%s", want, out.String())
		}
	}
	record, _ := os.ReadFile(filepath.Join(home, "changes.jsonl"))
	if !strings.Contains(string(record), "power.lid") {
		t.Fatalf("the change is not in the change log: %s", record)
	}
	// A change from a stock install is a tweak with its way back (ADR 0112).
	files, _ := filepath.Glob(filepath.Join(home, ".config", "linuxmice", "fleet", "tweaks", "*.toml"))
	if len(files) != 1 {
		t.Fatalf("tweak files: %v\n%s", files, out.String())
	}
	tweaks, _ := os.ReadFile(files[0])
	for _, want := range []string{`name = "power-lid"`, "plugged in, with its lid closed it stays on (lmice power lid stay-on); before: with its lid closed it sleeps", "lmice power lid sleep -d "} {
		if !strings.Contains(string(tweaks), want) {
			t.Fatalf("missing %q in the tweak:\n%s", want, tweaks)
		}
	}
	if !strings.Contains(out.String(), "tweak power-lid recorded") {
		t.Fatalf("the answer does not name the tweak:\n%s", out.String())
	}
}

func TestAWindowsPowerChangeSaysItsWayBack(t *testing.T) {
	for _, c := range []struct {
		setting string
		was     uint64
		want    string
	}{{"lid", 1, "lid sleep"}, {"lid", 2, "lid sleep"}, {"lid", 0, "lid stay-on"}, {"sleep", 0, "sleep never"}, {"sleep", 1800, "sleep 30"}, {"sleep", 20, "sleep 1"}} {
		if got := windowsPowerUndo(c.setting, c.was); got != c.want {
			t.Errorf("%s was %d: %q, want %q", c.setting, c.was, got, c.want)
		}
	}
}

func TestWindowsPowerLeavesAPolicysSettingAlone(t *testing.T) {
	_, log := asWindows(t, stockLaptopPower+"policy=lid|ac|1\n")
	err := setWindowsPower(cli.Options{Yes: true}, []string{"lid", "stay-on"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "policy") {
		t.Fatalf("a setting Intune fixes: %v", err)
	}
	if script := handed(t, log); strings.Contains(script, "/setacvalueindex") {
		t.Fatal("wrote a setting a policy fixes")
	}
	// And one Windows does not take says so instead of "done".
	asWindows(t, stockLaptopPower)
	err = setWindowsPower(cli.Options{Yes: true}, []string{"sleep", "never"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "did not change") {
		t.Fatalf("a change that did not take: %v", err)
	}
}

func TestPowerOnWindowsShowsTheLidNotAProfile(t *testing.T) {
	asWindows(t, stockLaptopPower)
	var out strings.Builder
	if err := run([]string{"power"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "lid closed: sleeps") || strings.Contains(out.String(), "power-profiles-daemon") {
		t.Fatal(out.String())
	}
}

func TestWindowsScreenPowerChange(t *testing.T) {
	for _, tc := range []struct {
		word string
		want uint64
	}{{"never", 0}, {"5", 300}, {"1440", 86400}} {
		c, err := windowsPowerWord([]string{"screen", tc.word})
		if err != nil || c.setting != "display" || c.sub != "SUB_VIDEO" || c.name != "VIDEOIDLE" || c.value != tc.want {
			t.Fatalf("screen %s: %+v, %v", tc.word, c, err)
		}
	}
	for _, word := range []string{"0", "-1", "1441", "5; shutdown"} {
		if _, err := windowsPowerWord([]string{"screen", word}); err == nil {
			t.Fatalf("accepted screen %q", word)
		}
	}
	for _, tc := range []struct {
		before uint64
		want   string
	}{{0, "screen never"}, {600, "screen 10"}} {
		if got := windowsPowerUndo("display", tc.before); got != tc.want {
			t.Fatalf("undo display %d: %s", tc.before, got)
		}
	}
	_, log := asWindows(t, stockLaptopPower+"policy=display|ac|600\n")
	if err := setWindowsPower(cli.Options{Yes: true}, []string{"screen", "never"}, io.Discard); err == nil || !strings.Contains(err.Error(), "policy") {
		t.Fatalf("display policy: %v", err)
	}
	if strings.Contains(handed(t, log), "/setacvalueindex") {
		t.Fatal("changed a policy-controlled display timeout")
	}
	if strings.Contains(textWindowsPower("pc", parseWindowsPower(stockLaptopPower+"policy=display|ac|600\n")), "lmice power screen") {
		t.Fatal("offered to change a policy-controlled display timeout")
	}
}

func TestWindowsScreenChangesACOnly(t *testing.T) {
	home, _ := asWindows(t, stockLaptopPower)
	bin := filepath.Join(home, "bin")
	for _, name := range []string{"powershell", "powershell.exe"} {
		if err := os.Remove(filepath.Join(bin, name)); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	standIn(t, bin, "powershell", standInSpec{Answers: []standInAnswer{
		{Stdout: stockLaptopPower},
		{Stdout: strings.Replace(stockLaptopPower, "display=0x00000258|", "display=0x00000000|", 1)},
	}})
	fleet := filepath.Join(home, ".config", "linuxmice", "fleet")
	if err := os.MkdirAll(fleet, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fleet, "test.toml"), []byte("[fleet]\nname = \"test\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := setWindowsPower(cli.Options{Yes: true}, []string{"screen", "never"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	calls := standInCalls(t, bin, "powershell")
	script := calls[len(calls)-1].Stdin
	if !strings.Contains(script, "powercfg /setacvalueindex SCHEME_CURRENT SUB_VIDEO VIDEOIDLE 0") || strings.Contains(script, "setdcvalueindex") {
		t.Fatalf("incorrect display change: %s", script)
	}
	files, _ := filepath.Glob(filepath.Join(fleet, "tweaks", "*.toml"))
	if len(files) != 1 {
		t.Fatalf("tweaks: %v", files)
	}
	tweak, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(tweak), "power-screen") || !strings.Contains(string(tweak), "lmice power screen 10 -d ") {
		t.Fatalf("screen undo missing: %s", tweak)
	}
}

func TestDisplayLockRequiresUnmanagedDisplayOnACDesktop(t *testing.T) {
	p := parseWindowsPower("battery=0\ndisplay=0x0000012c|0x00000000\n")
	if !displayLockReady(p) {
		t.Fatalf("desktop: %+v", p)
	}
	for _, s := range []string{"battery=1", "battery=0\npolicy=display|ac|300", "battery=0\nlock=120", "battery=0\ndisplay=0x0|0x0", ""} {
		if displayLockReady(parseWindowsPower("display=0x0000012c|0x00000000\n" + s + "\n")) {
			t.Errorf("accepted %q", s)
		}
	}
}
