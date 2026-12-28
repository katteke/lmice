package main

// The CPU's measured power (ADR 0009: what is measured stays
// apart from what is estimated). The CPU package's energy counter (Intel
// RAPL) is root's; the probe service reads it every 15 minutes
// (lmiceroot.EnergyFile), lmice heat's minute job records each new reading
// in its day files (heat.go), and here two readings next to each other
// become the energy used between them. lmice heat shows the average over its
// window; lmice hardware over the last day and week, and from it an
// estimate of the whole machine at the wall.
//
// The idle figure alone says little: a machine is not always idle, so what
// it really consumes is measured.

import (
	"encoding/json"
	"math"
	"sort"
	"time"
)

// cpuPower is the CPU package's average power over the readings in a
// window: Watts over the Hours they cover, LowWatts the quietest stretch
// between two readings (the machine near idle).
type cpuPower struct {
	Watts    decimal `json:"watts"`
	LowWatts decimal `json:"low_watts"`
	Hours    decimal `json:"hours"`
}

// energyGap is the longest stretch between two readings that counts. The
// probe reads every 15 minutes; past 40 minutes a stretch is left out, as
// the counter may have started again more than once in it (above 109 W on
// Intel's range).
const energyGap = 40 * time.Minute

// energyPower averages the readings taken between from and to: each two
// readings next to each other in one boot, at most energyGap apart, add
// the energy between them and their time. nil when no two do.
func energyPower(readings []energyReading, from, to time.Time) *cpuPower {
	r := append([]energyReading(nil), readings...)
	sort.Slice(r, func(i, j int) bool { return r[i].T < r[j].T })
	var joules, seconds float64
	low := math.Inf(1)
	for i := 1; i < len(r); i++ {
		a, b := r[i-1], r[i]
		dt := b.T - a.T
		if a.T < from.Unix() || b.T > to.Unix() || a.Boot != b.Boot || dt <= 0 || time.Duration(dt)*time.Second > energyGap {
			continue
		}
		var uj uint64
		switch {
		case b.UJ >= a.UJ:
			uj = b.UJ - a.UJ
		case a.MaxUJ > a.UJ:
			// It started again from 0 past its range.
			uj = a.MaxUJ - a.UJ + b.UJ
		default:
			continue
		}
		j := float64(uj) / 1e6
		joules += j
		seconds += float64(dt)
		if w := j / float64(dt); dt >= 5*60 && w < low {
			low = w
		}
	}
	if seconds == 0 {
		return nil
	}
	avg := joules / seconds
	if math.IsInf(low, 1) {
		low = avg
	}
	return &cpuPower{Watts: decimal(round1(avg)), LowWatts: decimal(round1(low)), Hours: decimal(round1(seconds / 3600))}
}

// energyLine reads one reading as lmice heat records it: the JSON object of
// a sample's cpu_energy, which the hardware probe sends as energy=OBJECT.
func energyLine(text string) (energyReading, bool) {
	var e energyReading
	if json.Unmarshal([]byte(text), &e) != nil || e.T <= 0 || e.Boot == "" {
		return e, false
	}
	return e, true
}
