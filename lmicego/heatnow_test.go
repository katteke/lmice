package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"strings"
	"sync"
	"testing"
	"time"
)

// heatFleetBox is a fleet of its own: the machines lmice lists and what each
// answers, with no SSH and no real machine read.
func heatFleetBox(t *testing.T, machines []Machine, answers map[string]string) *[]string {
	t.Helper()
	oldMachines, oldScript, oldLinux, oldSleep := heatMachines, heatScript, heatLinuxHere, heatSleep
	t.Cleanup(func() {
		heatMachines, heatScript, heatLinuxHere, heatSleep = oldMachines, oldScript, oldLinux, oldSleep
	})
	heatMachines = func(string) (string, []Machine, error) { return "box", machines, nil }
	heatLinuxHere = true
	asked := &[]string{}
	// runHeat asks the devices in parallel, so the record of who was asked
	// takes a lock (without it one ask was lost now and then).
	var mu sync.Mutex
	heatScript = func(m Machine, this, sh, ps string, timeout time.Duration) (string, ran, error) {
		script := sh
		if m.Windows {
			script = ps
		}
		mu.Lock()
		*asked = append(*asked, m.ID+": "+firstLine(script))
		mu.Unlock()
		answer, ok := answers[m.ID]
		if !ok {
			return "", ran{}, errors.New(m.ID + ": no answer within 50s")
		}
		if strings.HasPrefix(answer, "report:") {
			// The first call reads the record, any later one the reading.
			parts := strings.SplitN(strings.TrimPrefix(answer, "report:"), "\n---\n", 2)
			if strings.Contains(sh, "probe heat-now") {
				return parts[1], ran{}, nil
			}
			return parts[0], ran{}, nil
		}
		return answer, ran{}, nil
	}
	return asked
}

// The recorder's own reading, twice: units, how busy, the temperature.
func TestHeatNowReadsThisLinuxMachineTwice(t *testing.T) {
	b := newHeatBox(t)
	heatFleetBox(t, []Machine{{ID: "box", Kind: "device"}}, nil)
	build := "user.slice/user-1000.slice/user@1000.service/tmux-spawn-a18c4235-1111.scope"
	b.state(1000, 1000, 60, map[string]int64{build: 0, "system.slice/cron.service": 0})
	b.write("sys/fs/cgroup/"+build+"/cgroup.procs", "11\n12\n13\n")
	b.write("proc/11/comm", "rustc\n")
	b.write("proc/12/comm", "rustc\n")
	b.write("proc/13/comm", "bash\n")
	heatSleep = func(d time.Duration) {
		b.now = b.now.Add(d)
		// 4 CPUs x 3 s = 12 s: the build used 6 s, cron 0.06 s (under 1%).
		b.state(1900, 1100, 72, map[string]int64{build: 6_000_000, "system.slice/cron.service": 60_000})
	}
	var out bytes.Buffer
	if err := runHeat(cli.Options{JSON: true, Rest: []string{"--now", "3"}}, &out); err != nil {
		t.Fatal(err, out.String())
	}
	var r HeatNow
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Device != "box" || r.Status != "ok" || r.OS != "linux" || r.Busy != 0.9 || r.TempC != 72 || r.Seconds != 3 || r.By != "unit" {
		t.Fatalf("reading: %+v", r)
	}
	if len(r.Users) != 1 || r.Users[0].Name != "tmux a18c4235" || r.Users[0].CPU != 0.5 || strings.Join(r.Users[0].Procs, ",") != "rustc" {
		t.Errorf("users: %+v", r.Users)
	}
	out.Reset()
	b.state(1000, 1000, 60, map[string]int64{build: 0})
	runHeat(cli.Options{Rest: []string{"--now"}}, &out)
	if !strings.HasPrefix(out.String(), "box: CPU ") || !strings.Contains(out.String(), "°C (the CPU sensor); by unit: ") {
		t.Errorf("text: %s", out.String())
	}
}

const heatMacAnswer = `os=darwin
cpus=8
temp-none=macOS shows the CPU's temperature to no reader without root
--a
    1   0:10.00 /sbin/launchd
  500   1:00.00 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome
  501   0:05.00 /Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer)
  600   1:02:03.00 /usr/libexec/logd
  700   0:01.00 /usr/bin/old
--b
    1   0:10.00 /sbin/launchd
  500   1:02.00 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome
  501   0:09.00 /Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer)
  600   1:02:05.00 /usr/libexec/logd
  700   0:00.50 /usr/bin/new
  800   0:01.00 /opt/tool
`

const heatWindowsAnswer = "cpus=4\r\ntemp-acpi=3332\r\n--a\r\n0|5000|Idle\r\n10|100.5|chrome\r\n11|20|chrome\r\n12|3|Code\r\n--b\r\n0|5010|Idle\r\n10|102.5|chrome\r\n11|21|chrome\r\n12|3.02|Code\r\nelapsed=5\r\n"

// A Mac by app (a browser's helpers count for it), a Windows PC by program
// (Idle left out, a program's processes added up), the same shape.
func TestHeatNowParsesAMacAndAWindowsPC(t *testing.T) {
	mac := heatParseNow("mac", heatMacAnswer, 5)
	// 40 CPU seconds: Chrome 6 s (15%), logd 2 s (5%), pid 700 is a new
	// program on an old number (0.5 s), /opt/tool new (1 s).
	if mac.Status != "ok" || mac.OS != "darwin" || mac.By != "app" || mac.TempC != 0 || !strings.Contains(mac.Temp, "without root") {
		t.Fatalf("mac: %+v", mac)
	}
	if len(mac.Users) != 4 || mac.Users[0].Name != "Google Chrome" || mac.Users[0].CPU != 0.15 || mac.Users[1].Name != "logd" || mac.Users[1].CPU != 0.05 {
		t.Errorf("mac users: %+v", mac.Users)
	}
	if strings.Join(mac.Users[0].Procs, ",") != "Google Chrome Helper (Renderer)" {
		t.Errorf("chrome's programs: %v", mac.Users[0].Procs)
	}
	if mac.Busy < 0.237 || mac.Busy > 0.238 {
		t.Errorf("mac busy %v", mac.Busy)
	}
	win := heatParseNow("pc", heatWindowsAnswer, 5)
	// 20 CPU seconds: chrome 3 s (15%), Code 0.01 s (under 1%).
	if win.Status != "ok" || win.OS != "windows" || win.By != "program" || len(win.Users) != 1 || win.Users[0].Name != "chrome" || win.Users[0].CPU != 0.15 || win.Busy != 0.151 {
		t.Fatalf("windows: %+v", win)
	}
	if win.TempC < 60 || win.TempC > 60.1 || !strings.Contains(win.Temp, "ACPI") {
		t.Errorf("windows temperature: %v %q", win.TempC, win.Temp)
	}
	// An lmice-go from before --now, and a machine without one.
	if r := heatParseNow("old", "lmice-go: usage: lmice-go probe health|space [--disk]|services|ports|inventory [-o json]\n", 5); r.Status != "error" || !strings.Contains(r.Detail, "lmice tools roll lmice") {
		t.Errorf("old: %+v", r)
	}
	if r := heatParseNow("bare", "error=no lmice-go on this machine (lmice tools roll lmice)\n", 5); r.Status != "error" || !strings.Contains(r.Detail, "no lmice-go") {
		t.Errorf("bare: %+v", r)
	}
	if r := heatParseNow("lnx", `{"error":{"code":"usage","message":"lmice-go probe heat-now: x"}}`, 5); r.Status != "error" {
		t.Errorf("json error: %+v", r)
	}
	// A warning before lmice-go's answer and one after it.
	if r := heatParseNow("lnx", "warning: x\n{\"status\":\"ok\",\"os\":\"linux\",\"busy\":0.5}\nanother line\n", 5); r.Status != "ok" || r.Busy != 0.5 || r.Device != "lnx" {
		t.Errorf("around a warning: %+v", r)
	}
	for _, v := range []string{"1:00.00", "1:02:03.50", "2-01:00:00.00"} {
		if _, ok := heatPsTime(v); !ok {
			t.Errorf("ps time %s", v)
		}
	}
	if s, _ := heatPsTime("2-01:00:00"); s != 2*86400+3600 {
		t.Errorf("days: %v", s)
	}
}

// The fleet: every device at once, one line each, held, offline, refused
// and servers named without being asked, a device that does not answer
// listed as such.
func TestHeatFleetIsOneLinePerDevice(t *testing.T) {
	newHeatBox(t)
	linux := `{"schema":"linuxmice.heat.now.v1","device":"its-own-name","status":"ok","os":"linux","seconds":5,"cpus":4,"busy":0.4,"temp_c":55,"temp":"the CPU sensor","by":"unit","users":[{"name":"jellyfin.service","cpu":0.3}]}`
	asked := heatFleetBox(t, []Machine{
		{ID: "lin", Kind: "device", SSH: []string{"ssh"}},
		{ID: "mac", Kind: "device", SSH: []string{"ssh"}},
		{ID: "pc", Kind: "device", Windows: true, SSH: []string{"ssh"}},
		{ID: "tv", Kind: "device", Windows: true, Offline: "tv is held until further notice (the TV's): lmice leaves it alone; lmice hold off -d tv ends it"},
		{ID: "away", Kind: "device", Offline: "away is offline (Tailscale; last seen 2026-10-06)"},
		{ID: "work", Kind: "device", Refused: "work keeps its data on it"},
		{ID: "vps", Kind: "server", SSH: []string{"ssh"}},
		{ID: "mute", Kind: "device", SSH: []string{"ssh"}},
	}, map[string]string{"lin": linux, "mac": heatMacAnswer, "pc": heatWindowsAnswer})
	heatSleep = func(time.Duration) { t.Error("this device is not in the fleet: nothing sleeps here") }
	var out bytes.Buffer
	if err := runHeat(cli.Options{Fleet: true, JSON: true}, &out); err != nil {
		t.Fatal(err)
	}
	var f HeatFleet
	if err := json.Unmarshal(out.Bytes(), &f); err != nil {
		t.Fatal(err)
	}
	status := map[string]string{}
	for _, d := range f.Devices {
		status[d.Device] = d.Status
	}
	want := map[string]string{"lin": "ok", "mac": "ok", "pc": "ok", "tv": "held", "away": "offline", "work": "refused", "vps": "server", "mute": "error"}
	for name, s := range want {
		if status[name] != s {
			t.Errorf("%s: %q, want %q", name, status[name], s)
		}
	}
	if f.Devices[0].Users[0].Name != "jellyfin.service" || f.Seconds != 5 {
		t.Errorf("linux device: %+v", f.Devices[0])
	}
	// Only the four that could answer were asked: each with its own script.
	if len(*asked) != 4 {
		t.Errorf("asked: %v", *asked)
	}
	for _, a := range *asked {
		if strings.HasPrefix(a, "pc: ") != strings.HasPrefix(a, "pc: $seconds = 5") {
			t.Errorf("the Windows PC's script: %s", a)
		}
	}
	out.Reset()
	runHeat(cli.Options{Fleet: true}, &out)
	for _, line := range []string{"lin: CPU 40% busy over 5 s, 55 °C (the CPU sensor); by unit: jellyfin.service 30%", "tv: held: tv is held", "mute: error: mute: no answer", "mac: CPU 24% busy over 5 s, temperature not readable"} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("text lacks %q:\n%s", line, out.String())
		}
	}
	// Several -d: the same lines, for those.
	out.Reset()
	if err := runHeat(cli.Options{Devices: []string{"pc", "mac"}}, &out); err != nil || strings.Count(out.String(), "\n") != 2 {
		t.Errorf("two devices: %v\n%s", err, out.String())
	}
}

// -d D: the device's own record when it keeps one; with its timer off, the
// command that starts it there and what uses the CPU now.
func TestHeatOtherDeviceRecordOrLive(t *testing.T) {
	newHeatBox(t)
	off := `{"schema":"linuxmice.heat.v1","device":"x","recording":"off","minutes":0,"runs":[],"hot_units":[],"detail":"not recording: lmice heat schedule on -y"}`
	live := `{"schema":"linuxmice.heat.now.v1","device":"x","status":"ok","os":"linux","seconds":5,"cpus":2,"busy":0.2,"temp_c":0,"temp":"no CPU sensor readable here (hwmon, thermal zones)","by":"unit","users":[]}`
	on := `{"schema":"linuxmice.heat.v1","device":"x","recording":"on","minutes":30,"runs":[],"hot_units":[],"detail":"never 70 °C or more in 30 minutes; hottest 50 °C"}`
	asked := heatFleetBox(t, []Machine{{ID: "box", Kind: "device"}, {ID: "lin", Kind: "device", SSH: []string{"ssh"}}, {ID: "rec", Kind: "device", SSH: []string{"ssh"}}, {ID: "mac", Kind: "device", SSH: []string{"ssh"}}, {ID: "pc", Kind: "device", Windows: true, SSH: []string{"ssh"}}},
		map[string]string{"lin": "report:" + off + "\n---\n" + live, "rec": on, "mac": heatMacAnswer, "pc": heatWindowsAnswer})
	var out bytes.Buffer
	if err := runHeat(cli.Options{Devices: []string{"lin"}, Rest: []string{"--since", "7d", "--at", "03:41"}}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "lmice heat schedule on -d lin -y") || !strings.Contains(out.String(), "  lin: CPU 20% busy") {
		t.Errorf("off:\n%s", out.String())
	}
	if !strings.Contains((*asked)[0], "case") || len(*asked) != 2 {
		t.Errorf("asked: %v", *asked)
	}
	var r HeatReport
	out.Reset()
	runHeat(cli.Options{JSON: true, Devices: []string{"rec"}}, &out)
	if json.Unmarshal(out.Bytes(), &r); r.Device != "rec" || r.Recording != "on" || r.Minutes != 30 || r.Live != nil {
		t.Errorf("on: %+v", r)
	}
	for _, d := range []string{"mac", "pc"} {
		out.Reset()
		runHeat(cli.Options{JSON: true, Devices: []string{d}}, &out)
		r = HeatReport{}
		if json.Unmarshal(out.Bytes(), &r); r.Recording != "none" || r.Live == nil || r.Live.Status != "ok" || r.Live.Device != d {
			t.Errorf("%s: %+v", d, r)
		}
	}
	// The remote record's arguments are lmice's own words and numbers.
	script := heatShellScript("heat --since 168h --hot 70 -o json --at 03:41", 5)
	if !strings.Contains(script, `"$g" heat --since 168h --hot 70 -o json --at 03:41 2>&1`) || !strings.Contains(script, "secs=5\n") {
		t.Errorf("script:\n%s", script)
	}
}

func TestHeatNowArgsRefuse(t *testing.T) {
	newHeatBox(t)
	heatFleetBox(t, []Machine{{ID: "box", Kind: "device"}}, nil)
	for _, c := range []struct {
		opts cli.Options
	}{
		{cli.Options{Rest: []string{"--now", "0"}}},
		{cli.Options{Rest: []string{"--now", "61"}}},
		{cli.Options{Rest: []string{"--now", "5", "--since", "24h"}}},
		{cli.Options{Fleet: true, Rest: []string{"--since", "24h"}}},
		{cli.Options{Fleet: true, Rest: []string{"--at", "03:41"}}},
		{cli.Options{Devices: []string{"a", "b"}, Rest: []string{"--hot", "80"}}},
		{cli.Options{Devices: []string{"box"}, Rest: []string{"sample"}}},
		{cli.Options{Rest: []string{"--now", "five"}}},
	} {
		var out bytes.Buffer
		var u cli.UsageError
		if err := runHeat(c.opts, &out); err == nil || !errors.As(err, &u) {
			t.Errorf("%+v: %v", c.opts, err)
		}
	}
	var out bytes.Buffer
	if err := runProbes(cli.Options{Rest: []string{"heat-now", "0"}}, &out); err == nil {
		t.Error("probe heat-now 0 was taken")
	}
}
