package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// heatBox is a machine of its own: /proc/stat, cgroups and sensors in a
// folder, a clock, and a HOME.
type heatBox struct {
	t    *testing.T
	root string
	home string
	now  time.Time
}

func newHeatBox(t *testing.T) *heatBox {
	b := &heatBox{t: t, root: t.TempDir(), home: t.TempDir(), now: time.Date(2026, 11, 16, 14, 0, 0, 0, time.Local)}
	oldRoot, oldNow, oldNames, oldThis := heatRoot, heatNow, heatContainers, heatThis
	heatRoot, heatNow = b.root, func() time.Time { return b.now }
	heatThis = func(string) string { return "box" }
	heatContainers = func() map[string]string { return map[string]string{strings.Repeat("ab", 32): "selfhost-jellyfin"} }
	oldMachines, oldScript, oldSleep := heatMachines, heatScript, heatSleep
	t.Cleanup(func() {
		heatRoot, heatNow, heatContainers, heatThis = oldRoot, oldNow, oldNames, oldThis
		heatMachines, heatScript, heatSleep = oldMachines, oldScript, oldSleep
	})
	// The fleet is this box alone, nothing is reached and nothing waits.
	heatMachines = func(string) (string, []Machine, error) { return "box", []Machine{{ID: "box", Kind: "device"}}, nil }
	heatScript = func(m Machine, _, _, _ string, _ time.Duration) (string, ran, error) {
		return "", ran{}, errors.New(m.ID + ": not reached in a test")
	}
	heatSleep = func(d time.Duration) { b.now = b.now.Add(d) }
	setTestHome(t, b.home)
	// systemctl answers for this box, not for the machine running the test
	// (whose own minute job may be on).
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte("#!/bin/sh\necho disabled\necho disabled\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	b.write("sys/class/hwmon/hwmon0/name", "acpitz\n")
	b.write("sys/class/hwmon/hwmon0/temp1_input", "99000\n") // not a CPU sensor
	b.write("sys/class/hwmon/hwmon3/name", "coretemp\n")
	return b
}

func (b *heatBox) write(rel, text string) {
	p := filepath.Join(b.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		b.t.Fatal(err)
	}
}

// state sets the machine's counters: busy and idle ticks on four CPUs, each
// cgroup's usage_usec, and the package's temperature.
func (b *heatBox) state(busy, idle int, temp int, usage map[string]int64) {
	b.write("proc/stat", "cpu  "+itoa(busy)+" 0 0 "+itoa(idle)+" 0 0 0 0 0 0\ncpu0 1 0 0 1 0 0 0 0 0 0\ncpu1 1 0 0 1\ncpu2 1 0 0 1\ncpu3 1 0 0 1\nintr 5\n")
	b.write("sys/class/hwmon/hwmon3/temp1_input", itoa(temp*1000)+"\n")
	b.write("sys/class/hwmon/hwmon3/temp2_input", itoa((temp-3)*1000)+"\n")
	for rel, n := range usage {
		b.write("sys/fs/cgroup/"+rel+"/cpu.stat", "usage_usec "+itoa(int(n))+"\nuser_usec 1\n")
	}
}

func (b *heatBox) sample() {
	if err := heatRecord(b.home); err != nil {
		b.t.Fatal(err)
	}
}

func (b *heatBox) samples() []heatSample {
	return heatLoad(heatDir(b.home), b.now.Add(-48*time.Hour), b.now.Add(time.Hour))
}

func TestHeatSamplesNameWhatUsedTheCPU(t *testing.T) {
	needsPOSIXShell(t)
	b := newHeatBox(t)
	build := "user.slice/user-1000.slice/session-4.scope"
	holder := "user.slice/user-1000.slice/user@1000.service"
	app := holder + "/app.slice/app-terminal.scope"
	jelly := "system.slice/docker-" + strings.Repeat("ab", 32) + ".scope"
	b.state(1000, 9000, 50, map[string]int64{build: 0, holder: 0, app: 0, jelly: 0, "system.slice/cron.service": 0})
	b.sample()
	if got := b.samples(); len(got) != 0 {
		t.Fatalf("the first sample only sets the counters: %+v", got)
	}
	// A minute: of 4 CPUs x 60 s, the build used 120 s (50%), the
	// container 24 s (10%), the terminal 2.4 s (1%), cron almost nothing.
	b.now = b.now.Add(time.Minute)
	b.state(1000+1800, 9000+600, 78, map[string]int64{build: 120e6, holder: 999e6, app: 2.4e6, jelly: 24e6, "system.slice/cron.service": 1e5})
	// The build's login holds a shell, a cargo and three compilers; a pid
	// that ended between the two reads has no comm.
	b.write("sys/fs/cgroup/"+build+"/cgroup.procs", "10\n11\n12\n13\n14\n15\n99\n")
	for pid, comm := range map[string]string{"10": "sshd-session", "11": "bash", "12": "cargo", "13": "rustc", "14": "rustc", "15": "rustc"} {
		b.write("proc/"+pid+"/comm", comm+"\n")
	}
	b.sample()
	got := b.samples()
	if len(got) != 1 {
		t.Fatalf("samples: %+v", got)
	}
	s := got[0]
	if s.TempC != 78 || s.Busy != 0.75 {
		t.Errorf("temperature %v (the hottest CPU sensor, not acpitz), busy %v", s.TempC, s.Busy)
	}
	want := []heatUnit{{Name: build, CPU: 0.5, Procs: []string{"rustc", "cargo"}}, {Name: jelly, CPU: 0.1}, {Name: app, CPU: 0.01}}
	if len(s.Units) != len(want) {
		t.Fatalf("units: %+v", s.Units)
	}
	for i := range want {
		if s.Units[i].Name != want[i].Name || s.Units[i].CPU != want[i].CPU || strings.Join(s.Units[i].Procs, ",") != strings.Join(want[i].Procs, ",") {
			t.Errorf("unit %d: %+v, want %+v (user@1000.service holds units, so it is not counted; shells are left out)", i, s.Units[i], want[i])
		}
	}
	// After the machine was off, the counters start again, nothing made up.
	b.now = b.now.Add(3 * time.Hour)
	b.state(1, 1, 40, map[string]int64{build: 5})
	b.sample()
	if n := len(b.samples()); n != 1 {
		t.Errorf("a gap made a sample: %d", n)
	}
}

func TestHeatReportGroupsHotMinutes(t *testing.T) {
	b := newHeatBox(t)
	dir := heatDir(b.home)
	os.MkdirAll(dir, 0o700)
	start := b.now.Add(-2 * time.Hour)
	var lines []string
	backup := "system.slice/plugroot-backup-export.service"
	jelly := "system.slice/docker-" + strings.Repeat("ab", 32) + ".scope"
	tmux := "user.slice/user-1000.slice/user@1000.service/app.slice/tmux-spawn-a18c4235-1db7-4ad0-a705-83b85380f0b7.scope"
	for i := 0; i < 30; i++ {
		s := heatSample{T: start.Add(time.Duration(i) * time.Minute).UTC(), TempC: 48, Busy: 0.05}
		switch {
		case i >= 5 && i < 9: // a backup run
			s.TempC, s.Busy, s.Units = 80, 0.9, []heatUnit{{Name: backup, CPU: 0.8}, {Name: jelly, CPU: 0.05}}
		case i >= 20 && i < 22: // a container
			s.TempC, s.Busy, s.Units = 72, 0.5, []heatUnit{{Name: jelly, CPU: 0.45}}
		case i == 25: // a build in a tmux session
			s.TempC, s.Busy, s.Units = 75, 0.6, []heatUnit{{Name: tmux, CPU: 0.55, Procs: []string{"rustc", "cargo"}}}
		}
		raw, _ := json.Marshal(s)
		lines = append(lines, string(raw))
	}
	day := start.Format("2006-01-02")
	os.WriteFile(filepath.Join(dir, day+".jsonl"), []byte(strings.Join(lines, "\n")+"\n"), 0o600)

	var out bytes.Buffer
	if err := runHeat(cli.Options{JSON: true}, &out); err != nil {
		t.Fatal(err)
	}
	var r HeatReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err, out.String())
	}
	if r.Minutes != 30 || len(r.Runs) != 3 || r.MaxC != 80 || r.MedianC != 48 {
		t.Fatalf("report: %+v", r)
	}
	first := r.Runs[0]
	if first.Minutes != 4 || first.Units[0].Name != "plugroot-backup-export.service" || first.Units[0].CPU != 0.8 || first.Busy != 0.9 {
		t.Errorf("the backup's run: %+v", first)
	}
	if r.Runs[1].Units[0].Name != "container selfhost-jellyfin" {
		t.Errorf("the container's name: %+v", r.Runs[1])
	}
	// Over all seven hot minutes: the backup 4 x 0.8 / 7, the container
	// (4 x 0.05 + 2 x 0.45) / 7, the tmux build 0.55 / 7, with its programs.
	if r.HotUnits[0].Name != "plugroot-backup-export.service" || r.HotUnits[0].CPU != 0.457 || r.HotUnits[1].CPU != 0.157 {
		t.Errorf("hot units: %+v", r.HotUnits)
	}
	if u := r.Runs[2].Units[0]; u.Name != "tmux a18c4235" || strings.Join(u.Procs, ",") != "rustc,cargo" || r.HotUnits[2].CPU != 0.079 {
		t.Errorf("the tmux build: %+v, %+v", u, r.HotUnits)
	}
	// A higher line: one run.
	out.Reset()
	runHeat(cli.Options{JSON: true, Rest: []string{"--hot", "75"}}, &out)
	json.Unmarshal(out.Bytes(), &r)
	if len(r.Runs) != 2 {
		t.Errorf("--hot 75: %+v", r.Runs)
	}
	// --at: the minutes around a moment, with names.
	out.Reset()
	at := start.Add(6 * time.Minute).Format("15:04")
	if err := runHeat(cli.Options{Rest: []string{"--at", at}}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "plugroot-backup-export.service 80%") || strings.Count(out.String(), " °C ") < 10 {
		t.Errorf("--at %s:\n%s", at, out.String())
	}
	// The text names the run and the way to look closer.
	out.Reset()
	runHeat(cli.Options{}, &out)
	for _, want := range []string{"7 hot minute(s) in 3 run(s)", "tmux a18c4235 (rustc, cargo) 55%", "hot (70 °C or more)", "4 min, up to 80 °C, CPU 90%", "--at HH:MM", "no fan sensor"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("text lacks %q:\n%s", want, out.String())
		}
	}
}

// A machine with no CPU sensor (a virtual machine) records minutes without
// a temperature: the report says so, never "0 °C" (sweep 2026-12-06).
func TestHeatWithoutASensorSaysSoNotZero(t *testing.T) {
	b := newHeatBox(t)
	dir := heatDir(b.home)
	os.MkdirAll(dir, 0o700)
	start := b.now.Add(-time.Hour)
	var lines []string
	for i := 0; i < 10; i++ {
		raw, _ := json.Marshal(heatSample{T: start.Add(time.Duration(i) * time.Minute).UTC(), Busy: 0.1})
		lines = append(lines, string(raw))
	}
	os.WriteFile(filepath.Join(dir, start.Format("2006-01-02")+".jsonl"), []byte(strings.Join(lines, "\n")+"\n"), 0o600)
	var out bytes.Buffer
	if err := runHeat(cli.Options{}, &out); err != nil {
		t.Fatal(err)
	}
	if text := out.String(); strings.Contains(text, "0 °C") || !strings.Contains(text, "no temperature sensor here") || !strings.Contains(text, "no CPU temperature read") {
		t.Fatalf("no sensor:\n%s", text)
	}
	out.Reset()
	runHeat(cli.Options{JSON: true}, &out)
	if !strings.Contains(out.String(), `"no_sensor": true`) {
		t.Fatalf("json: %s", out.String())
	}
}

func TestHeatKeepsFourteenDays(t *testing.T) {
	b := newHeatBox(t)
	dir := heatDir(b.home)
	os.MkdirAll(dir, 0o700)
	old := b.now.AddDate(0, 0, -15).Format("2006-01-02") + ".jsonl"
	kept := b.now.AddDate(0, 0, -13).Format("2006-01-02") + ".jsonl"
	for _, f := range []string{old, kept, "notes.txt"} {
		os.WriteFile(filepath.Join(dir, f), []byte("{}\n"), 0o600)
	}
	heatPrune(dir, b.now)
	if _, err := os.Stat(filepath.Join(dir, old)); err == nil {
		t.Error("a day past 14 stayed")
	}
	for _, f := range []string{kept, "notes.txt"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("%s went", f)
		}
	}
}

func TestHeatArgsRefuse(t *testing.T) {
	newHeatBox(t)
	for _, args := range [][]string{{"--since", "30d"}, {"--since", "x"}, {"--hot", "500"}, {"--at", "25:99"}, {"loud"}, {"schedule", "maybe"}, {"--since"}} {
		var out bytes.Buffer
		err := runHeat(cli.Options{Rest: args}, &out)
		var u cli.UsageError
		if err == nil || !errors.As(err, &u) {
			t.Errorf("%v: %v", args, err)
		}
	}
	var out bytes.Buffer
	// Nothing recorded: the report says how to start.
	out.Reset()
	if err := runHeat(cli.Options{}, &out); err != nil || !strings.Contains(out.String(), "lmice heat schedule on -y") || !strings.Contains(out.String(), "what uses the CPU now: (recording off)\n  box: ") {
		t.Errorf("empty: %v %s", err, out.String())
	}
}

func TestHeatJobIsSandboxedAndLight(t *testing.T) {
	needsPOSIXShell(t)
	j, err := heatJob("/home/x")
	if err != nil {
		t.Fatal(err)
	}
	if j.Every != time.Minute || strings.Join(j.Args, " ") != "heat sample" {
		t.Errorf("job: %+v", j)
	}
	for _, want := range []string{"Nice=10", "CPUWeight=20", "PrivateNetwork=yes", "ProtectSystem=strict", "NoNewPrivileges=yes", `ReadWritePaths="/home/x/.local/state/linuxmice/heat"`} {
		if !strings.Contains(j.Service, want) {
			t.Errorf("the service lacks %s:\n%s", want, j.Service)
		}
	}
}
