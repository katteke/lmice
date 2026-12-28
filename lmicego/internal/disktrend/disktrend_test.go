package disktrend

import (
	"encoding/json"
	"math"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestJudgeTrendAndWhatGrew(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	at := func(ago time.Duration, freeGiB uint64) Reading {
		return Reading{At: now.Add(-ago).Unix(), FreeKiB: freeGiB << 20}
	}
	fell, left := Judge([]Reading{at(5*time.Hour, 80), at(time.Hour, 70), at(30*time.Minute, 65)}, 55<<20, now)
	if fell != 15<<20 || left <= 0 || left > 24 {
		t.Errorf("fell %d, %.1f h left", fell, left)
	}
	fell, left = Judge([]Reading{at(3*time.Hour, 60), at(time.Hour, 60)}, 60<<20, now)
	if fell != 0 || left != 0 {
		t.Errorf("steady: fell %d, %.1f h left", fell, left)
	}
	sep := string(filepath.Separator)
	before := map[string]uint64{"Users": 100, "Users" + sep + "pc": 100}
	after := map[string]uint64{"Users": 900, "Users" + sep + "pc": 900, "Users" + sep + "pc" + sep + "wsl": 790, "Users" + sep + "pc" + sep + "wsl" + sep + "d": 790, "Windows": 50}
	grew := GrewMost(before, after)
	if len(grew) != 2 || grew[0].Path != "Users"+sep+"pc"+sep+"wsl"+sep+"d" || grew[0].KiB != 790 || grew[1].Path != "Windows" {
		t.Errorf("%+v", grew)
	}
}

func TestGrowthThresholdAndTies(t *testing.T) {
	sep := string(filepath.Separator)
	tests := []struct {
		name  string
		after map[string]uint64
		want  string
	}{
		{"odd below half", map[string]uint64{"a": 5, "a" + sep + "child": 2}, "a"},
		{"odd above half", map[string]uint64{"a": 5, "a" + sep + "child": 3}, "a" + sep + "child"},
		{"even at half", map[string]uint64{"a": 6, "a" + sep + "child": 3}, "a" + sep + "child"},
		{"even below half", map[string]uint64{"a": 6, "a" + sep + "child": 2}, "a"},
		{"equal children", map[string]uint64{"a": 6, "a" + sep + "z": 3, "a" + sep + "b": 3}, "a" + sep + "b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for i := 0; i < 100; i++ {
				got := GrewMost(nil, tt.after)
				if len(got) != 1 || got[0].Path != tt.want {
					t.Fatalf("got %+v, want %s", got, tt.want)
				}
			}
		})
	}
}

func TestJudgeBoundaries(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	const noise = 1024 * 1024
	for _, tt := range []struct {
		name               string
		age                time.Duration
		delta              uint64
		wantFall, wantRate bool
	}{
		{"one minute", time.Minute, noise, false, false},
		{"over one minute", time.Minute + time.Second, noise, true, false},
		{"below twenty minutes", 20*time.Minute - time.Second, noise, true, false},
		{"twenty minutes", 20 * time.Minute, noise, true, true},
		{"below noise", 20 * time.Minute, noise - 1, true, false},
		{"sixty five minutes", 65 * time.Minute, noise, true, true},
		{"over sixty five minutes", 65*time.Minute + time.Second, noise, false, true},
		{"six hours", 6 * time.Hour, noise, false, true},
		{"over six hours", 6*time.Hour + time.Second, noise, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fell, left := Judge([]Reading{{At: now.Add(-tt.age).Unix(), FreeKiB: noise + tt.delta}}, noise, now)
			if (fell > 0) != tt.wantFall || (left > 0) != tt.wantRate {
				t.Fatalf("fell %d, hours left %v", fell, left)
			}
		})
	}
}

func TestGrowthUsesTheOriginalThresholdAndKeepsThreeRoots(t *testing.T) {
	child := filepath.Join("a", "b")
	grandchild := filepath.Join(child, "c")
	before := map[string]uint64{"a": 100, child: 75, "old": 100}
	after := map[string]uint64{"a": 200, child: 135, grandchild: 40, "old": 50, "x": 20, "y": 20, "z": 20}
	want := []Growth{{child, 60}, {"x", 20}, {"y", 20}}
	if got := GrewMost(before, after); !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestLargeCountersDoNotWrap(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	readings := []Reading{{At: now.Add(-time.Hour).Unix(), FreeKiB: math.MaxUint64 - 1}}
	if fell, left := Judge(readings, math.MaxUint64, now); fell != 0 || left != 0 {
		t.Fatalf("space increased, got %d and %v", fell, left)
	}
	growth := GrewMost(nil, map[string]uint64{"a": math.MaxUint64, filepath.Join("a", "b"): math.MaxUint64 / 2})
	if len(growth) != 1 || growth[0].Path != "a" {
		t.Fatalf("less than half: %+v", growth)
	}
}

func TestReadingAndGrowthJSON(t *testing.T) {
	raw, err := json.Marshal([]any{Reading{At: 1, FreeKiB: 2}, Growth{Path: "folder", KiB: 3}})
	if err != nil || string(raw) != `[{"at":1,"free_kib":2},{"path":"folder","kib":3}]` {
		t.Fatalf("got %s, %v", raw, err)
	}
}

func TestDeepGrowthNeedsAnUnbrokenChain(t *testing.T) {
	after := map[string]uint64{"root": 10, filepath.Join("missing", "child"): 100}
	path := "root"
	for range 200 {
		path = filepath.Join(path, "x")
		after[path] = 5
	}
	// A deeper gain cannot jump over a missing parent or add to the root.
	after[filepath.Join(path, "gap", "leaf")] = 10
	if got := GrewMost(nil, after); !slices.Equal(got, []Growth{{path, 5}}) {
		t.Fatalf("unexpected growth: %+v", got)
	}
}
