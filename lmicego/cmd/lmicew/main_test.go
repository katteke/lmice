package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The test binary stands in for lmice.exe: copied beside itself under that
// name, it ends with LMICEW_TEST_EXIT when that is set, after writing its
// arguments to LMICEW_TEST_ARGS.
func TestMain(m *testing.M) {
	if code := os.Getenv("LMICEW_TEST_EXIT"); code != "" {
		n, _ := strconv.Atoi(code)
		if f := os.Getenv("LMICEW_TEST_ARGS"); f != "" {
			var b []byte
			for _, a := range os.Args[1:] {
				b = append(b, a...)
				b = append(b, 0)
			}
			os.WriteFile(f, b, 0o600)
		}
		os.Exit(n)
	}
	// No test shows a notification or writes the profile's state folder:
	// a test that wants either sets its own (noToasts).
	notify = func(title, body string) error { return errors.New("no notification from a test") }
	state, err := os.MkdirTemp("", "lmicew-state")
	if err != nil {
		panic(err)
	}
	os.Setenv("XDG_STATE_HOME", state)
	code := m.Run()
	os.RemoveAll(state)
	os.Exit(code)
}

// standIn puts the test binary beside itself as lmice.exe and removes it
// when the test ends.
func standIn(t *testing.T) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	to := filepath.Join(filepath.Dir(self), "lmice.exe")
	if _, err := os.Stat(to); err == nil {
		t.Fatalf("%s is there already", to)
	}
	in, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(to) })
}

func TestItEndsWithLmiceExitCodeAndPassesItsWords(t *testing.T) {
	standIn(t)
	args := filepath.Join(t.TempDir(), "args")
	t.Setenv("LMICEW_TEST_ARGS", args)
	for _, code := range []int{0, 1, 4} {
		t.Setenv("LMICEW_TEST_EXIT", strconv.Itoa(code))
		words := []string{"attention", "--in", "a fleet", `C:\a "b"`}
		if got := run(words); got != code {
			t.Errorf("lmice.exe ended with %d, lmicew with %d", code, got)
		}
		raw, err := os.ReadFile(args)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for len(raw) > 0 {
			i := slices.Index(raw, 0)
			got = append(got, string(raw[:i]))
			raw = raw[i+1:]
		}
		if !slices.Equal(got, words) {
			t.Errorf("lmice.exe was given %q, want %q", got, words)
		}
	}
}

func TestNoLmiceBesideIt(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(self), "lmice.exe")); err == nil {
		t.Skip("an lmice.exe is beside the test binary")
	}
	if got := run([]string{"attention"}); got != cannotStart {
		t.Errorf("with no lmice.exe beside it lmicew ended with %d, want %d", got, cannotStart)
	}
}

// noToasts makes notify count instead of show, and the state folder a
// temporary one; it returns the bodies notify was given.
func noToasts(t *testing.T) *[]string {
	t.Helper()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	var shown []string
	old := notify
	notify = func(title, body string) error {
		shown = append(shown, title+"\n"+body)
		return nil
	}
	t.Cleanup(func() { notify = old })
	return &shown
}

func readFailure(t *testing.T) failure {
	t.Helper()
	raw, err := os.ReadFile(failurePath())
	if err != nil {
		t.Fatal(err)
	}
	var f failure
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestAMissingLmiceIsSaidOnceAnHourAndKept(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(self), "lmice.exe")); err == nil {
		t.Skip("an lmice.exe is beside the test binary")
	}
	shown := noToasts(t)
	if got := run([]string{"attention", "notify"}); got != cannotStart {
		t.Fatalf("lmicew ended with %d, want %d", got, cannotStart)
	}
	if got := run([]string{"clean", "--yes"}); got != cannotStart {
		t.Fatalf("lmicew ended with %d, want %d", got, cannotStart)
	}
	if len(*shown) != 1 {
		t.Fatalf("%d notifications for two failed starts in a minute, want 1: %q", len(*shown), *shown)
	}
	if !strings.Contains((*shown)[0], "is missing") || !strings.Contains((*shown)[0], "Protection history") {
		t.Errorf("the notification does not say what happened and where to look: %q", (*shown)[0])
	}
	f := readFailure(t)
	if f.Runs != 2 || f.Args != "clean --yes" || !strings.Contains(f.Why, "missing") || f.Notified == "" || f.Since == "" {
		t.Errorf("the record is %+v", f)
	}
}

func TestTheQuietPeriodEnds(t *testing.T) {
	shown := noToasts(t)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	exe := `C:\x\lmice.exe`
	raise(exe, []string{"attention", "notify"}, "is missing", now)
	raise(exe, []string{"attention", "notify"}, "is missing", now.Add(30*time.Minute))
	raise(exe, []string{"attention", "notify"}, "is missing", now.Add(alertQuiet+time.Minute))
	if len(*shown) != 2 {
		t.Errorf("%d notifications over 51 minutes, want 2", len(*shown))
	}
	f := readFailure(t)
	if f.Runs != 3 || f.Since != now.Format(time.RFC3339) {
		t.Errorf("the record is %+v", f)
	}
	// A day later it is a new failure: counted from 1 again.
	raise(exe, []string{"attention", "notify"}, "is missing", now.Add(26*time.Hour))
	if f := readFailure(t); f.Runs != 1 || f.Since != now.Add(26*time.Hour).Format(time.RFC3339) {
		t.Errorf("a failure a day after the last is not a new one: %+v", f)
	}
}

func TestANotificationThatFailsIsTriedAgain(t *testing.T) {
	noToasts(t)
	tries := 0
	notify = func(title, body string) error { tries++; return errors.New("no desktop") }
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	raise(`C:\x\lmice.exe`, nil, "is missing", now)
	raise(`C:\x\lmice.exe`, nil, "is missing", now.Add(time.Minute))
	if tries != 2 {
		t.Errorf("a notification that was not shown was tried %d times in two runs, want 2", tries)
	}
	if f := readFailure(t); f.NotifyError != "no desktop" || f.Notified != "" {
		t.Errorf("the record is %+v", f)
	}
}

func TestLaunchStatusesAreNamedAndLmiceOwnCodesAreNot(t *testing.T) {
	for _, code := range []int{0, 1, 2, 3, 4, 9, 0xC0000005} {
		if why := launchStatus(code); why != "" {
			t.Errorf("exit %d read as a failed start: %s", code, why)
		}
	}
	for _, code := range []uint32{0xC0000022, 0xC0000428, 0xC0000135, 0xC0000142, 0xC000007B} {
		if launchStatus(int(code)) == "" {
			t.Errorf("status %s is not read as a failed start", hex32(code))
		}
	}
	if got := hex32(0xC0000022); got != "0xC0000022" {
		t.Errorf("hex32 = %s", got)
	}
}

// TestShowToastByHand shows a real notification, only when asked:
// LMICEW_SHOW_TOAST=1 go test -run TestShowToastByHand ./cmd/lmicew
func TestShowToastByHand(t *testing.T) {
	if os.Getenv("LMICEW_SHOW_TOAST") != "1" {
		t.Skip("set LMICEW_SHOW_TOAST=1 to show a notification")
	}
	if err := showToast(alertTitle, alertBody(`C:\Users\someone\.lmice\lmice.exe`, "is missing, likely removed by Microsoft Defender")); err != nil {
		t.Fatal(err)
	}
}
