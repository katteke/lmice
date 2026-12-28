package main

import (
	"bytes"
	"encoding/json"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Two readings next to each other in one boot, at most energyGap apart,
// are the energy between them; a counter that started again from 0 past
// its range counts what it ran up to and from 0; a new boot, a gap, or a
// reading outside the window counts nothing; no pair is nil.
func TestTheCPUsPowerIsWorkedOutFromItsReadings(t *testing.T) {
	at := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	t0 := at.Unix()
	reading := func(minutes int64, boot string, uj uint64) energyReading {
		return energyReading{T: t0 + minutes*60, Boot: boot, UJ: uj, MaxUJ: 20000e6}
	}
	// 15 minutes at 10 W (9,000 J), then 15 at 20 W across the counter's
	// range (18,000 J: 11,000 to its top, then 7,000 from 0), shuffled.
	readings := []energyReading{reading(30, "b1", 7000e6), reading(0, "b1", 0), reading(15, "b1", 9000e6)}
	p := energyPower(readings, at, at.Add(time.Hour))
	if p == nil || p.Watts != 15 || p.LowWatts != 10 || p.Hours != 0.5 {
		t.Fatalf("%+v", p)
	}
	// A new boot and a 50-minute gap count nothing; the window leaves out
	// what is outside it.
	more := append(readings, reading(40, "b2", 5), reading(90, "b2", 6e9))
	if p := energyPower(more, at, at.Add(2*time.Hour)); p == nil || p.Hours != 0.5 || p.Watts != 15 {
		t.Fatalf("%+v", p)
	}
	if p := energyPower(readings, at.Add(10*time.Minute), at.Add(time.Hour)); p == nil || p.Hours != 0.3 || p.Watts != 20 {
		t.Fatalf("%+v", p)
	}
	if p := energyPower(readings[:1], at, at.Add(time.Hour)); p != nil {
		t.Fatalf("%+v", p)
	}
	// A counter that went down with no range known is left out.
	if p := energyPower([]energyReading{{T: t0, Boot: "b", UJ: 5e9}, {T: t0 + 900, Boot: "b", UJ: 1e9}}, at, at.Add(time.Hour)); p != nil {
		t.Fatalf("%+v", p)
	}
	if _, ok := energyLine(`{"t":5,"boot":"b","uj":1}`); !ok {
		t.Fatal("a reading")
	}
	for _, bad := range []string{``, `{"t":0,"boot":"b"}`, `{"t":5}`, `not json`} {
		if _, ok := energyLine(bad); ok {
			t.Fatalf("%q", bad)
		}
	}
}

// What is measured says so, and where nothing is, why, with the step that
// changes it.
func TestMeasuredPowerSaysWhyNot(t *testing.T) {
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		system string
		has    []string
		want   string
	}{
		{"windows", nil, "Windows gives lmice no energy counter to read"},
		{"linux", []string{"wsl"}, "Windows gives lmice no energy counter to read"},
		{"macos", nil, "macOS gives lmice no energy counter to read"},
		{"linux", nil, "no CPU energy counter here (none in a virtual machine, nor on a CPU without RAPL)"},
		{"linux", []string{"rapl"}, "lmice root install -d box --probe -y (a person's step, once)"},
		{"linux", []string{"rapl", "probe"}, "lmice heat schedule on -d box -y"},
		{"linux", []string{"rapl", "probe", "heat"}, "no two readings recorded yet"},
	}
	for _, c := range cases {
		has := map[string]bool{}
		for _, h := range c.has {
			has[h] = true
		}
		p := measuredPower("box", c.system, has, nil, now)
		if p.Measured != "" || !strings.Contains(p.Why, c.want) {
			t.Errorf("%s %v: %+v", c.system, c.has, p)
		}
	}
	readings := []energyReading{{T: now.Unix() - 26*3600, Boot: "b", UJ: 0}, {T: now.Unix() - 26*3600 + 900, Boot: "b", UJ: 9000e6}, {T: now.Unix() - 900, Boot: "b", UJ: 10000e6}, {T: now.Unix(), Boot: "b", UJ: 14500e6}}
	p := measuredPower("box", "linux", nil, readings, now)
	if p.Measured != "cpu package" || p.Why != "" || p.CPU24h == nil || p.CPU24h.Watts != 5 || p.CPU7d == nil || p.CPU7d.Watts != 7.5 || p.CPU7d.LowWatts != 5 {
		t.Fatalf("%+v %+v %+v", p, p.CPU24h, p.CPU7d)
	}
	// The wall: the model's idle figure with the CPU's quietest stretch
	// taken out and its average put in; nothing without a model.
	known := &HardwareModel{IdleWatts: 12}
	if w := wallEstimate(known, p.CPU7d); w == nil || *w != 14.5 {
		t.Fatalf("%v", w)
	}
	if w := wallEstimate(nil, p.CPU7d); w != nil {
		t.Fatal(*w)
	}
	if w := wallEstimate(known, nil); w != nil {
		t.Fatal(*w)
	}
}

// lmice heat's minute job records each new reading of the probe service
// once; the first sample after a gap only sets the counters, so a reading
// then waits; lmice heat shows the average.
func TestHeatRecordsTheEnergyCounter(t *testing.T) {
	b := newHeatBox(t)
	old := energyPath
	file := filepath.Join(t.TempDir(), "cpu-energy")
	energyPath = func() string { return file }
	t.Cleanup(func() { energyPath = old })
	energy := func(at time.Time, uj uint64) {
		raw, _ := json.Marshal(energyReading{T: at.Unix(), Boot: "b1", UJ: uj, MaxUJ: 262143328850})
		if err := os.WriteFile(file, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tick := func(n int) {
		b.now = b.now.Add(time.Minute)
		b.state(1000+n*100, 9000+n*100, 50, nil)
		b.sample()
	}
	energy(b.now.Add(-time.Second), 1e9)
	b.state(1000, 9000, 50, nil)
	b.sample()
	tick(1)
	tick(2)
	energy(b.now.Add(-time.Second), 1e9+1440e6)
	tick(3)
	var got []energyReading
	for _, s := range b.samples() {
		if s.CPUEnergy != nil {
			got = append(got, *s.CPUEnergy)
		}
	}
	if len(got) != 2 || got[0].UJ != 1e9 || got[1].UJ != 1e9+1440e6 {
		t.Fatalf("%+v", got)
	}
	var out bytes.Buffer
	if err := runHeat(cli.Options{JSON: true}, &out); err != nil {
		t.Fatal(err)
	}
	var r HeatReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.CPUPower == nil || r.CPUPower.Watts != 12 {
		t.Fatalf("%v %s", err, out.String())
	}
	out.Reset()
	runHeat(cli.Options{}, &out)
	if !strings.Contains(out.String(), "the CPU package drew 12 W on average over 0 h measured") {
		t.Fatalf("%s", out.String())
	}
	// No reading where the probe service keeps none: nothing recorded.
	os.Remove(file)
	tick(4)
	if s := b.samples(); s[len(s)-1].CPUEnergy != nil {
		t.Fatalf("%+v", s[len(s)-1])
	}
}
