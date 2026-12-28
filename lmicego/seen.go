package main

// The seen record: which devices answered each lmice health run, so lmice
// hardware can say how much of the time a device is on and cost a year at
// that instead of at 24/7 (a device's idle draw does not mean it is always
// at idle; often only a server runs all day, the rest when used).
// Nothing kept this before: Tailscale knows only when it last saw a device.
// Attention runs health over the fleet every 30 minutes on the machine that
// watches it, so the record comes from runs that reach every device anyway:
// no process on a device that is off by choice. One line a run in
// ~/.local/state/linuxmice/seen/YYYY-MM-DD.jsonl on the machine that ran
// it, seenKeep days kept.

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// seenKeep is how many days of the record stay: a month and a few days.
const seenKeep = 35

// seenHold is how long one run's answer stands for: Attention's runs are 30
// minutes apart; past 45 minutes without a run, nothing is known.
const seenHold = 45 * time.Minute

// seenEvery is the least time between two lines: the GUI's health page
// asks every minute while it is open, and a line a minute says no more.
const seenEvery = 10 * time.Minute

// seenDir is where the record is kept (tests point it elsewhere).
var seenDir = func() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "linuxmice", "seen")
}

// seenLine is one health run: the devices that answered (on) and those
// Tailscale had not seen for an hour or SSH could not reach (off).
type seenLine struct {
	T   int64    `json:"t"`
	On  []string `json:"on,omitempty"`
	Off []string `json:"off,omitempty"`
}

// OnTime is how much of the time a device was on, as lmice health saw it:
// the share of the hours known in the last 7 and 30 days, 0 to 1, and how
// many hours the record covers in each.
type OnTime struct {
	Share7d       decimal `json:"share_7d"`
	KnownHours7d  decimal `json:"known_hours_7d"`
	Share30d      decimal `json:"share_30d"`
	KnownHours30d decimal `json:"known_hours_30d"`
}

// recordSeen adds a run of lmice health --fleet's line, at most one every
// seenEvery. A device held (lmice hold) or not read (an error, a refusal)
// is left out: nothing was learnt of it.
func recordSeen(reports []HealthReport, now time.Time) {
	held := map[string]bool{}
	for _, h := range loadHolds(now) {
		held[h.Device] = true
	}
	line := seenLine{T: now.Unix()}
	for _, r := range reports {
		switch {
		case held[r.Device]:
		case r.Status == "offline":
			line.Off = append(line.Off, r.Device)
		case slices.Contains([]string{"ok", "warn", "critical", "locked"}, r.Status):
			line.On = append(line.On, r.Device)
		}
	}
	if len(line.On)+len(line.Off) == 0 {
		return
	}
	dir := seenDir()
	if os.MkdirAll(dir, 0o700) != nil {
		return
	}
	day := filepath.Join(dir, now.Format("2006-01-02")+".jsonl")
	if today, err := os.ReadFile(day); err == nil {
		last := strings.TrimSpace(string(today))
		var l seenLine
		if json.Unmarshal([]byte(last[strings.LastIndexByte(last, '\n')+1:]), &l) == nil && l.T <= now.Unix() && now.Sub(time.Unix(l.T, 0)) < seenEvery {
			return
		}
	}
	f, err := os.OpenFile(day, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	raw, _ := json.Marshal(line)
	f.Write(append(raw, '\n'))
	f.Close()
	entries, _ := os.ReadDir(dir)
	cut := now.AddDate(0, 0, -seenKeep).Format("2006-01-02")
	for _, e := range entries {
		if day, ok := strings.CutSuffix(e.Name(), ".jsonl"); ok && len(day) == 10 && day < cut {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// loadSeen is the record's lines from the last 30 days, oldest first.
func loadSeen(now time.Time) []seenLine {
	var lines []seenLine
	from := now.AddDate(0, 0, -30)
	for day := from.AddDate(0, 0, -1); !day.After(now.AddDate(0, 0, 1)); day = day.AddDate(0, 0, 1) {
		f, err := os.Open(filepath.Join(seenDir(), day.Format("2006-01-02")+".jsonl"))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var l seenLine
			if json.Unmarshal(sc.Bytes(), &l) == nil && l.T >= from.Unix() && l.T <= now.Unix() {
				lines = append(lines, l)
			}
		}
		f.Close()
	}
	sort.SliceStable(lines, func(i, j int) bool { return lines[i].T < lines[j].T })
	return lines
}

// seenEnough is the least record a share is given for: one run alone
// covers no time, and gave "100% of the 0 h" (or 0% for a device off, its
// yearly cost 0) on the day the record started.
const seenEnough = time.Hour

// onTimes is each device's OnTime from the record; a device it never
// names, or names for less than seenEnough, has none.
func onTimes(now time.Time) map[string]*OnTime {
	lines := loadSeen(now)
	times := map[string]*OnTime{}
	done := map[string]bool{}
	for _, l := range lines {
		for _, d := range append(append([]string{}, l.On...), l.Off...) {
			if done[d] {
				continue
			}
			done[d] = true
			share30, known30 := onShare(lines, d, now.AddDate(0, 0, -30), now)
			if known30 < seenEnough {
				continue
			}
			share7, known7 := onShare(lines, d, now.AddDate(0, 0, -7), now)
			times[d] = &OnTime{Share7d: decimal(round2(share7)), KnownHours7d: decimal(round1(known7.Hours())), Share30d: decimal(round2(share30)), KnownHours30d: decimal(round1(known30.Hours()))}
		}
	}
	return times
}

// onShare is the part of the known time between from and to that device
// was on, and how long that known time is: each run's answer stands until
// the next run or seenHold, whichever comes first.
func onShare(lines []seenLine, device string, from, to time.Time) (float64, time.Duration) {
	var on, off time.Duration
	for i, l := range lines {
		isOn, isOff := slices.Contains(l.On, device), slices.Contains(l.Off, device)
		t := time.Unix(l.T, 0)
		if !isOn && !isOff || t.Before(from) || t.After(to) {
			continue
		}
		end := t.Add(seenHold)
		if i+1 < len(lines) {
			if next := time.Unix(lines[i+1].T, 0); next.Before(end) {
				end = next
			}
		}
		if end.After(to) {
			end = to
		}
		if isOn {
			on += end.Sub(t)
		} else {
			off += end.Sub(t)
		}
	}
	if on+off == 0 {
		return 0, 0
	}
	return float64(on) / float64(on+off), on + off
}

func round2(v float64) float64 { return float64(int64(v*100+0.5)) / 100 }
