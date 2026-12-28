package gui

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// warmStandIn is an lmice that logs "start ARGS" and "end ARGS" around each
// run, sleeps as long as the file sleep says, and fails while the file fail
// exists.
func warmStandIn(t *testing.T) (dir string) {
	t.Helper()
	linuxOnly(t, "lmice as an sh stand-in")
	dir = t.TempDir()
	fake := filepath.Join(dir, "lmice")
	script := "#!/bin/sh\n" +
		"echo \"start $*\" >> " + filepath.Join(dir, "log") + "\n" +
		"[ -f " + filepath.Join(dir, "sleep") + " ] && sleep \"$(cat " + filepath.Join(dir, "sleep") + ")\"\n" +
		"echo \"end $*\" >> " + filepath.Join(dir, "log") + "\n" +
		"if [ -f " + filepath.Join(dir, "fail") + " ]; then printf '{\"error\":{\"code\":\"failed\",\"message\":\"laptop is offline\"}}'; exit 1; fi\n" +
		"printf '{\"schema_version\":\"test.v1\",\"args\":\"%s\"}' \"$*\"\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MICEDALE_LMICE", fake)
	t.Setenv("MICEDALE_RUNNER", "direct")
	return dir
}

// warmLog is the stand-in's log, a line each.
func warmLog(dir string) []string {
	b, _ := os.ReadFile(filepath.Join(dir, "log"))
	return strings.FieldsFunc(string(b), func(r rune) bool { return r == '\n' })
}

func warmStarts(dir string) []string {
	var starts []string
	for _, line := range warmLog(dir) {
		if strings.HasPrefix(line, "start ") {
			starts = append(starts, strings.TrimPrefix(line, "start "))
		}
	}
	return starts
}

// keepOld keeps an answer for a view as made long ago.
func keepOld(t *testing.T, s *Server, name string, age time.Duration) string {
	t.Helper()
	args := linuxmiceViews[name]
	key := strings.Join(args, "\x00")
	s.linuxmice.keep(name, key, LinuxMiceView{View: name, Available: true, Command: "lmice " + strings.Join(args, " "), GeneratedAt: time.Now().Add(-age).UTC().Format(time.RFC3339), Data: json.RawMessage(`{"schema_version":"test.v1","old":true}`)})
	return key
}

// An answer kept two weeks ago is shown at once, and made again once.
func TestAnOldKeptAnswerIsShownAtOnceAndRefreshedOnce(t *testing.T) {
	dir := warmStandIn(t)
	s := linuxmiceTestServer(t)
	key := keepOld(t, s, "upkeep", 15*24*time.Hour)
	fresh := NewServer(s.cfg)
	started := time.Now()
	code, v := getLinuxMice(t, fresh, "/v1/linuxmice/upkeep")
	if code != http.StatusOK || !v.Stale || !strings.Contains(string(v.Data), `"old":true`) || time.Since(started) > time.Second {
		t.Fatalf("%d %+v after %v", code, v, time.Since(started))
	}
	waitFor(t, func() bool { _, ok, _ := fresh.linuxmice.getAny(key); return ok })
	if starts := warmStarts(dir); len(starts) != 1 {
		t.Fatalf("lmice ran %v, want one refresh", starts)
	}
	if _, v := getLinuxMice(t, fresh, "/v1/linuxmice/upkeep"); v.Stale || !strings.Contains(string(v.Data), "upkeep --format json") {
		t.Fatalf("after the refresh: %+v", v)
	}
}

// Two visitors of a view past its time start one refresh between them.
func TestTwoVisitorsStartOneRefresh(t *testing.T) {
	dir := warmStandIn(t)
	if err := os.WriteFile(filepath.Join(dir, "sleep"), []byte("0.5"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := linuxmiceTestServer(t)
	key := keepOld(t, s, "health", 2*time.Hour)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, v := getLinuxMice(t, s, "/v1/linuxmice/health"); !v.Stale {
				t.Errorf("a visitor waited for the refresh: %+v", v)
			}
		}()
	}
	wg.Wait()
	waitFor(t, func() bool { _, ok, _ := s.linuxmice.getAny(key); return ok })
	if starts := warmStarts(dir); len(starts) != 1 {
		t.Fatalf("lmice ran %v, want one refresh for both", starts)
	}
}

// A refresh that fails keeps the last answer and says why beside it,
// without the page asking again until the retry.
func TestAFailedRefreshKeepsTheOldAnswer(t *testing.T) {
	dir := warmStandIn(t)
	if err := os.WriteFile(filepath.Join(dir, "fail"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s := linuxmiceTestServer(t)
	keepOld(t, s, "tools", 3*time.Hour)
	if _, v := getLinuxMice(t, s, "/v1/linuxmice/tools"); !v.Stale {
		t.Fatalf("first: %+v", v)
	}
	waitFor(t, func() bool {
		_, v := getLinuxMice(t, s, "/v1/linuxmice/tools")
		return v.RefreshError != ""
	})
	_, v := getLinuxMice(t, s, "/v1/linuxmice/tools")
	if v.Stale || v.RefreshError != "laptop is offline" || !strings.Contains(string(v.Data), `"old":true`) {
		t.Fatalf("after a failed refresh: %+v", v)
	}
	if starts := warmStarts(dir); len(starts) != 1 {
		t.Fatalf("lmice ran %v, want one refresh until the retry", starts)
	}
	// The kept answer on disk is the old one still.
	if kept, ok := s.linuxmice.kept(strings.Join(linuxmiceViews["tools"], "\x00")); !ok || !strings.Contains(string(kept.Data), `"old":true`) {
		t.Fatalf("kept: %+v %v", kept, ok)
	}
}

// A view never kept is made while the visitor waits, as before.
func TestANeverKeptViewIsMadeOnTheVisit(t *testing.T) {
	dir := warmStandIn(t)
	s := linuxmiceTestServer(t)
	code, v := getLinuxMice(t, s, "/v1/linuxmice/servers")
	if code != http.StatusOK || v.Stale || !strings.Contains(string(v.Data), "servers --format json") {
		t.Fatalf("%d %+v", code, v)
	}
	if starts := warmStarts(dir); len(starts) != 1 {
		t.Fatalf("lmice ran %v", starts)
	}
}

// An answer an older lmice kept with another schema than the lmice
// installed now gives is not drawn: the view says it is updating.
func TestAKeptAnswerOfAnotherSchemaIsUpdating(t *testing.T) {
	warmStandIn(t)
	s := linuxmiceTestServer(t)
	key := strings.Join(linuxmiceViews["backups"], "\x00")
	stored, _ := json.Marshal(keptView{Key: key, Build: "older", Schema: `"test.v0"`, View: LinuxMiceView{View: "backups", Available: true, GeneratedAt: time.Now().UTC().Format(time.RFC3339), Data: json.RawMessage(`{"schema_version":"test.v0"}`)}})
	if err := os.MkdirAll(s.linuxmice.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.linuxmice.keptPath(key), stored, 0o600); err != nil {
		t.Fatal(err)
	}
	// Unknown yet what the new lmice answers: the old answer is shown.
	if v, ok := s.linuxmice.kept(key); !ok || v.Updating || len(v.Data) == 0 {
		t.Fatalf("before the new schema is known: %+v", v)
	}
	s.linuxmice.mu.Lock()
	s.linuxmice.learnSchemaLocked("backups", `"test.v1"`)
	s.linuxmice.mu.Unlock()
	if v, ok := s.linuxmice.kept(key); !ok || !v.Updating || len(v.Data) != 0 {
		t.Fatalf("with another schema: %+v", v)
	}
}

// The warm cycle makes Attention first, at most two views at once, only
// Attention while the machine is busy, and stops with the server.
func TestTheWarmCycle(t *testing.T) {
	dir := warmStandIn(t)
	if err := os.WriteFile(filepath.Join(dir, "sleep"), []byte("0.3"), 0o600); err != nil {
		t.Fatal(err)
	}
	cycle, tick, busy := warmCycle, warmTick, machineBusy
	t.Cleanup(func() { warmCycle, warmTick, machineBusy = cycle, tick, busy })
	warmCycle = warmCycle[:0:0]
	for _, name := range []string{"attention", "devices", "health", "tools", "deps", "ssh"} {
		warmCycle = append(warmCycle, struct {
			name  string
			every time.Duration
		}{name, time.Hour})
	}
	warmTick = 50 * time.Millisecond

	// Busy: Attention only.
	var loaded atomic.Bool
	loaded.Store(true)
	machineBusy = loaded.Load
	s := linuxmiceTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.linuxmice.KeepWarm(ctx); close(done) }()
	waitFor(t, func() bool { return len(warmLog(dir)) == 2 })
	time.Sleep(200 * time.Millisecond)
	if starts := warmStarts(dir); len(starts) != 1 || !strings.HasPrefix(starts[0], "attention ") {
		t.Fatalf("busy: ran %v, want Attention alone", starts)
	}

	// Not busy: the rest, two at a time.
	loaded.Store(false)
	waitFor(t, func() bool { return len(warmLog(dir)) == 2*len(warmCycle) })
	running, most := 0, 0
	for _, line := range warmLog(dir) {
		if strings.HasPrefix(line, "start ") {
			running++
		} else {
			running--
		}
		most = max(most, running)
	}
	if most != warmBuildsAtOnce {
		t.Fatalf("at most %d ran at once, want %d: %v", most, warmBuildsAtOnce, warmLog(dir))
	}
	// The two after Attention start together, in either order.
	if starts := warmStarts(dir); !strings.HasPrefix(starts[1], "fleet status") && !strings.HasPrefix(starts[2], "fleet status") {
		t.Fatalf("the cycle's order: %v", starts)
	}

	// Each made within its hour: nothing runs again; the server's end
	// stops the cycle.
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the cycle did not stop with the server")
	}
	if n := len(warmStarts(dir)); n != len(warmCycle) {
		t.Fatalf("ran %d builds, want %d", n, len(warmCycle))
	}
}

// The cycle, past its time again, starts Attention first.
func TestTheWarmCycleStartsAttentionFirst(t *testing.T) {
	dir := warmStandIn(t)
	if err := os.WriteFile(filepath.Join(dir, "sleep"), []byte("0.3"), 0o600); err != nil {
		t.Fatal(err)
	}
	cycle, busy := warmCycle, machineBusy
	t.Cleanup(func() { warmCycle, machineBusy = cycle, busy })
	machineBusy = func() bool { return false }
	warmCycle = warmCycle[:3]
	s := linuxmiceTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.linuxmice.KeepWarm(ctx); close(done) }()
	waitFor(t, func() bool { return len(warmStarts(dir)) == 3 })
	cancel()
	<-done
	// Attention is in the first two, which start together; the third
	// waits for a free slot.
	if starts := warmStarts(dir); !strings.HasPrefix(starts[0], "attention ") && !strings.HasPrefix(starts[1], "attention ") {
		t.Fatalf("first: %v", starts)
	}
	if log := warmLog(dir); !strings.HasPrefix(log[2], "end ") {
		t.Fatalf("a third started before a slot was free: %v", log)
	}
}

// The views lmice must run through the user manager (handover, identity,
// sso) are served from the last answer like any other: the Handover page
// waited minutes on every visit before. Only handover is kept on disk; the
// sign-in service's accounts and apps stay in memory.
func TestUserManagerViewsAreServedFromTheLastAnswer(t *testing.T) {
	dir := warmStandIn(t)
	s := linuxmiceTestServer(t)
	for _, name := range []string{"handover", "identity", "sso"} {
		if !userManagerView(name) {
			t.Fatalf("%s runs directly", name)
		}
		code, v := getLinuxMice(t, s, "/v1/linuxmice/"+name)
		if code != http.StatusOK || v.Stale || !strings.Contains(string(v.Data), name+" --format json") {
			t.Fatalf("%s: %d %+v", name, code, v)
		}
		if _, v = getLinuxMice(t, s, "/v1/linuxmice/"+name); !strings.Contains(string(v.Data), name+" --format json") {
			t.Fatalf("%s again: %+v", name, v)
		}
		_, onDisk := s.linuxmice.kept(strings.Join([]string{name, "--format", "json"}, "\x00"))
		if onDisk != (name == "handover") {
			t.Fatalf("%s kept on disk: %v", name, onDisk)
		}
	}
	if starts := warmStarts(dir); len(starts) != 3 {
		t.Fatalf("lmice ran %v, want once each", starts)
	}
	if viewTimeout("handover") != linuxmicePlanTimeout || viewTimeout("upkeep") != linuxmiceTimeout {
		t.Fatal("handover hashes every file: it has the plans' time")
	}
	// An old handover answer is shown at once and made again behind it.
	key := strings.Join([]string{"handover", "--format", "json"}, "\x00")
	s.linuxmice.keep("handover", key, LinuxMiceView{View: "handover", Available: true, GeneratedAt: time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339), Data: json.RawMessage(`{"schema_version":"test.v1","old":true}`)})
	fresh := NewServer(s.cfg)
	if _, v := getLinuxMice(t, fresh, "/v1/linuxmice/handover"); !v.Stale || !strings.Contains(string(v.Data), `"old":true`) {
		t.Fatalf("kept handover: %+v", v)
	}
	waitFor(t, func() bool { _, ok, _ := fresh.linuxmice.getAny(key); return ok })
}
