// Package disktrend estimates free space loss and ranks folder growth from saved measurements.
package disktrend

import (
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	rateWindow = 6 * time.Hour
	noiseKiB   = 1024 * 1024
)

// Reading records the free space in KiB at a Unix timestamp in seconds.
type Reading struct {
	At      int64  `json:"at"`
	FreeKiB uint64 `json:"free_kib"`
}

// Growth is the increase in size of a folder relative to the drive root.
type Growth struct {
	Path string `json:"path"`
	KiB  uint64 `json:"kib"`
}

// Judge is what the free space fell in the last hour, and in how many
// hours it runs out at the last 6 hours' rate (0 when it does not fall).
func Judge(readings []Reading, free uint64, now time.Time) (fell uint64, hoursLeft float64) {
	at := now.Unix()
	var hour, window *Reading
	for i := range readings {
		r := &readings[i]
		age := at - r.At
		if age > 60 && age <= int64(65*time.Minute/time.Second) && (hour == nil || r.At < hour.At) {
			hour = r
		}
		if age >= int64(20*time.Minute/time.Second) && age <= int64(rateWindow/time.Second) && (window == nil || r.At < window.At) {
			window = r
		}
	}
	if hour != nil && hour.FreeKiB > free {
		fell = hour.FreeKiB - free
	}
	if window != nil && window.FreeKiB > free && window.FreeKiB-free >= noiseKiB {
		perSecond := float64(window.FreeKiB-free) / float64(at-window.At)
		hoursLeft = float64(free) / perSecond / 3600
	}
	return fell, hoursLeft
}

// GrewMost follows the largest child of each of the three fastest growing
// top-level folders while it accounts for at least half the original gain.
func GrewMost(before, after map[string]uint64) []Growth {
	var tops []Growth
	// Index immediate children once, so descending through a deep path
	// never needs another scan of the drive.
	best := make(map[string]Growth)
	for path, size := range after {
		if size <= before[path] {
			continue
		}
		gain := Growth{Path: path, KiB: size - before[path]}
		i := strings.LastIndexByte(path, filepath.Separator)
		if i < 0 {
			tops = append(tops, gain)
		} else if parent := path[:i]; larger(gain, best[parent]) {
			best[parent] = gain
		}
	}
	sort.Slice(tops, func(i, j int) bool { return larger(tops[i], tops[j]) })
	tops = tops[:min(3, len(tops))]
	for i, top := range tops {
		half := top.KiB/2 + top.KiB%2
		for child := best[top.Path]; child.KiB >= half; child = best[child.Path] {
			tops[i] = child
		}
	}
	return tops
}

// Equal increases use the same path order at every depth.
func larger(a, b Growth) bool {
	return a.KiB > b.KiB || a.KiB == b.KiB && a.Path < b.Path
}
