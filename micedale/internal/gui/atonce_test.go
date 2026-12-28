package gui

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeLmice puts a script in place of lmice (MICEDALE_LMICE) and gives n
// slots for the test.
func fakeLmice(t *testing.T, n int, script string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "lmice")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MICEDALE_LMICE", path)
	t.Setenv("INVOCATION_ID", "")
	lmiceSlotChan()
	old := lmiceSlots.ch
	lmiceSlots.ch = make(chan struct{}, n)
	t.Cleanup(func() { lmiceSlots.ch = old })
	return dir
}

// mostAtOnce reads the start and end lines the fake lmice wrote and
// returns how many ran at the same time at most.
func mostAtOnce(t *testing.T, log string) (most, ended int) {
	t.Helper()
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	type event struct {
		at    int64
		delta int
	}
	var events []event
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatalf("log line %q", line)
		}
		at, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		delta := 1
		if fields[0] == "end" {
			delta = -1
			ended++
		}
		events = append(events, event{at, delta})
	}
	// An end at the same moment as a start counts first.
	sort.Slice(events, func(i, j int) bool {
		if events[i].at != events[j].at {
			return events[i].at < events[j].at
		}
		return events[i].delta < events[j].delta
	})
	now := 0
	for _, e := range events {
		now += e.delta
		most = max(most, now)
	}
	return most, ended
}

func TestLmiceRunsAtOnceNeverAboveTheCap(t *testing.T) {
	linuxOnly(t, "lmice as an sh stand-in")
	const n = 2
	dir := fakeLmice(t, n, `echo "start $(date +%s%N)" >> "$LOG"
sleep 0.4
echo "end $(date +%s%N)" >> "$LOG"
echo '{}'
`)
	log := filepath.Join(dir, "log")
	t.Setenv("LOG", log)
	var wg sync.WaitGroup
	// Room for every send: n+1 rounds of two runs, so a run that fails
	// says so instead of blocking wg.Wait.
	errs := make(chan error, 2*(n+1))
	for i := 0; i < n+1; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _, err := runLmice(t.Context(), []string{"vault"}, nil, false, 30*time.Second)
			errs <- err
		}()
		go func() {
			defer wg.Done()
			view := runLinuxMiceWith(t.Context(), LinuxMiceBinary(), "x", []string{"x"}, 30*time.Second)
			if view.Error != "" {
				errs <- os.ErrInvalid
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("a run failed: %v", err)
		}
	}
	most, ended := mostAtOnce(t, log)
	if ended != 2*(n+1) {
		t.Fatalf("%d runs ended, want %d", ended, 2*(n+1))
	}
	if most > n {
		t.Fatalf("%d lmice ran at once, the cap is %d", most, n)
	}
	if most < n {
		t.Fatalf("at most %d ran at once: the cap of %d was never used", most, n)
	}
}

func TestLmiceCancelledRunGivesItsSlotBack(t *testing.T) {
	linuxOnly(t, "lmice as an sh stand-in")
	dir := fakeLmice(t, 1, `echo "start $(date +%s%N)" >> "$LOG"
exec sleep 30
`)
	log := filepath.Join(dir, "log")
	t.Setenv("LOG", log)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runLmice(ctx, []string{"slow"}, nil, false, time.Minute)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if data, _ := os.ReadFile(log); len(data) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the fake lmice never started")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(lmiceSlots.ch) != 1 {
		t.Fatalf("slots taken while running: %d", len(lmiceSlots.ch))
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the cancelled run did not return")
	}
	if len(lmiceSlots.ch) != 0 {
		t.Fatalf("slots taken after the cancelled run: %d", len(lmiceSlots.ch))
	}
	// The slot is free for the next run at once.
	lmiceSlotWait = 100 * time.Millisecond
	t.Cleanup(func() { lmiceSlotWait = 30 * time.Second })
	release, err := takeLmiceSlot(t.Context())
	if err != nil {
		t.Fatalf("next run: %v", err)
	}
	release()
}

func TestLmiceNoFreeSlotSaysWhatToDo(t *testing.T) {
	fakeLmice(t, 1, "echo '{}'\n")
	lmiceSlotWait = 100 * time.Millisecond
	t.Cleanup(func() { lmiceSlotWait = 30 * time.Second })
	release, err := takeLmiceSlot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	start := time.Now()
	view := runLinuxMiceWith(t.Context(), LinuxMiceBinary(), "x", []string{"x"}, time.Minute)
	if !strings.Contains(view.Error, "try again") || !strings.Contains(view.Error, lmiceAtOnceKey) || view.Hint == "" {
		t.Fatalf("view: error %q hint %q", view.Error, view.Hint)
	}
	if waited := time.Since(start); waited > 5*time.Second {
		t.Fatalf("waited %s for a slot", waited)
	}

	// A request that goes away while it waits takes no slot.
	ctx, cancel := context.WithCancel(t.Context())
	lmiceSlotWait = time.Minute
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	if _, _, err := runLmice(ctx, []string{"x"}, nil, false, time.Minute); err == nil || !strings.Contains(err.Error(), lmiceAtOnceKey) {
		t.Fatalf("cancelled wait: %v", err)
	}
	if len(lmiceSlots.ch) != 1 {
		t.Fatalf("slots taken: %d, want only the held one", len(lmiceSlots.ch))
	}
}

func TestLmiceAtOnceSetting(t *testing.T) {
	t.Setenv(lmiceAtOnceKey, "")
	if n := lmiceAtOnce(); n < 2 {
		t.Fatalf("default %d, want at least 2", n)
	}
	t.Setenv(lmiceAtOnceKey, "3")
	if n := lmiceAtOnce(); n != 3 {
		t.Fatalf("set 3, got %d", n)
	}
	t.Setenv(lmiceAtOnceKey, "none")
	if n := lmiceAtOnce(); n < 2 {
		t.Fatalf("bad value gave %d", n)
	}
}
