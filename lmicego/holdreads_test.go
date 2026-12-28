package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A timed hold keeps changes off a device, not reads (a hold is only
// there to keep disruptive changes off, say during a game); one kept until
// hold off keeps both off.

func holdFor(t *testing.T, holds ...Hold) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "holds.json")
	t.Setenv("LINUXMICE_HOLDS", path)
	if err := saveHolds(holds); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.ChangeApproved = false })
}

func TestATimedHoldLetsReadsThroughAndStopsChanges(t *testing.T) {
	needsPOSIXShell(t)
	setTestHome(t, t.TempDir())
	holdFor(t, Hold{Device: "pc", Until: time.Now().Add(2 * time.Hour).Unix(), UntilLocal: "18:00", Why: "gaming"})
	ssh := sshStub(t, "echo read")
	m := Machine{ID: "pc", Kind: "device", SSH: ssh, Held: heldNow("pc")}
	if !strings.Contains(m.Held, "reads only") {
		t.Fatalf("held: %q", m.Held)
	}
	cli.ChangeApproved = false
	if r := runOn(m, "here", []string{"x"}, "", 5*time.Second); r.Err != nil || strings.TrimSpace(r.Stdout) != "read" {
		t.Fatalf("a read was stopped: %+v", r)
	}
	if why := m.leftAlone(); why != "" {
		t.Fatalf("left alone for a read: %s", why)
	}
	cli.ChangeApproved = true
	if r := runOn(m, "here", []string{"x"}, "", 5*time.Second); r.Err == nil || !strings.Contains(r.Err.Error(), "pc is held until 18:00 (gaming)") {
		t.Fatalf("a change reached it: %+v", r)
	}
	if why := m.leftAlone(); !strings.Contains(why, "held") {
		t.Fatalf("not left alone after approval: %q", why)
	}
	// Without the list's field, runOn reads the holds file itself.
	m.Held = ""
	if r := runOn(m, "here", []string{"x"}, "", 5*time.Second); r.Err == nil {
		t.Fatalf("a change reached it without Held: %+v", r)
	}
}

func TestAHoldUntilHoldOffStopsReadsToo(t *testing.T) {
	setTestHome(t, t.TempDir())
	holdFor(t, Hold{Device: "tv", Until: holdAlways, UntilLocal: "further notice"})
	cli.ChangeApproved = false
	m := Machine{ID: "tv", Kind: "device", SSH: sshStub(t, "echo read")}
	if r := runOn(m, "here", []string{"x"}, "", 5*time.Second); r.Err == nil || !strings.Contains(r.Err.Error(), "lmice leaves it alone") {
		t.Fatalf("a read reached tv: %+v", r)
	}
	if heldAway("TV") == "" || heldAway("pc") != "" {
		t.Fatal("heldAway")
	}
}

func TestApprovalMarksTheRunsChange(t *testing.T) {
	t.Cleanup(func() { cli.ChangeApproved = false })
	cli.ChangeApproved = false
	if err := cli.Approve(cli.Options{Yes: true}, "do it?"); err != nil || !cli.ChangeApproved {
		t.Fatalf("approve -y: %v %v", err, cli.ChangeApproved)
	}
	cli.ChangeApproved = false
	if err := cli.Approve(cli.Options{}, "do it?"); err == nil || cli.ChangeApproved {
		t.Fatalf("unapproved: %v %v", err, cli.ChangeApproved)
	}
}

func TestABatchAnswersEachReaderOnceWhileFresh(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(batchEnv, dir)
	writeText(t, filepath.Join(dir, batchReady), "")
	m := Machine{ID: "pc", Kind: "device", Windows: true}
	argv, stdin := windowsBatchScripts()[2].command(m, "here")
	if _, ok := batchedAnswer(m, "here", argv, stdin); ok {
		t.Fatal("an answer from nothing")
	}
	path := filepath.Join(dir, batchKey("pc", argv, stdin)+".json")
	writeText(t, path, fmt.Sprintf(`{"at": %d, "stdout": "hello\n"}`, time.Now().Unix()))
	r, ok := batchedAnswer(m, "here", argv, stdin)
	if !ok || r.Stdout != "hello\n" || r.Err != nil {
		t.Fatalf("%+v %v", r, ok)
	}
	if _, ok := batchedAnswer(m, "here", argv, stdin); ok {
		t.Fatal("an answer used twice")
	}
	writeText(t, path, fmt.Sprintf(`{"at": %d, "stdout": "old"}`, time.Now().Add(-batchFresh-time.Minute).Unix()))
	if _, ok := batchedAnswer(m, "here", argv, stdin); ok {
		t.Fatal("a stale answer")
	}
	if batchKey("pc", argv, stdin) == batchKey("pc2", argv, stdin) || batchKey("pc", argv, "x") == batchKey("pc", argv, stdin) {
		t.Fatal("keys collide")
	}
}

// The batch runs beside the other reads: a Windows PC's reader waits until
// it has ended, and none waits for a folder that went.
func TestAReaderWaitsForTheBatch(t *testing.T) {
	old := batchWaitStep
	batchWaitStep = 5 * time.Millisecond
	t.Cleanup(func() { batchWaitStep = old })
	dir := t.TempDir()
	t.Setenv(batchEnv, dir)
	m := Machine{ID: "pc", Kind: "device", Windows: true}
	argv, stdin := windowsBatchScripts()[2].command(m, "here")
	go func() {
		time.Sleep(100 * time.Millisecond)
		os.WriteFile(filepath.Join(dir, batchKey("pc", argv, stdin)+".json"), []byte(fmt.Sprintf(`{"at": %d, "stdout": "late\n"}`, time.Now().Unix())), 0o600)
		os.WriteFile(filepath.Join(dir, batchReady), nil, 0o600)
	}()
	if r, ok := batchedAnswer(m, "here", argv, stdin); !ok || r.Stdout != "late\n" {
		t.Fatalf("%+v %v", r, ok)
	}
	// A Linux machine never waits for it.
	gone := filepath.Join(t.TempDir(), "gone")
	os.Mkdir(gone, 0o700)
	t.Setenv(batchEnv, gone)
	start := time.Now()
	if _, ok := batchedAnswer(Machine{ID: "box", Kind: "device"}, "here", argv, stdin); ok {
		t.Fatal("a Linux machine's answer")
	}
	go func() {
		time.Sleep(50 * time.Millisecond)
		os.RemoveAll(gone)
	}()
	if _, ok := batchedAnswer(m, "here", argv, stdin); ok || time.Since(start) > 5*time.Second {
		t.Fatalf("waited %s for a folder that went", time.Since(start))
	}
	// A command the batch does not read never waits for it.
	t.Setenv(batchEnv, t.TempDir())
	start = time.Now()
	if _, ok := batchedAnswer(m, "here", []string{"powershell", "-Command", "-"}, "abc"); ok || time.Since(start) > time.Second {
		t.Fatalf("a command the batch does not read waited %s", time.Since(start))
	}
}

// The scheduled run's batch keeps each PC's answers; a run a person
// started takes them while young instead of reading the PC, never for a PC
// that is off now, and the scheduled run always reads the PC.
func TestABatchKeepsAnswersForARunAPersonStarted(t *testing.T) {
	m := Machine{ID: "pc", Kind: "device", Windows: true}
	keys := batchKeys(m, "here")
	kept := filepath.Join(t.TempDir(), "kept")
	reads := 0
	read := func(parts int) func(Machine, string, string, time.Time) (int, string) {
		return func(m Machine, this, dir string, now time.Time) (int, string) {
			reads++
			for _, k := range keys[:parts] {
				writeText(t, filepath.Join(dir, k+".json"), fmt.Sprintf(`{"at": %d, "stdout": "read %d\n"}`, now.Unix(), reads))
			}
			return parts, ""
		}
	}
	t0 := time.Now().Add(-time.Hour)
	// The scheduled run reads the PC and keeps what it read.
	if l := batchOne(m, "here", t.TempDir(), kept, false, t0, read(3)); reads != 1 || l.Answers != 3 || l.KeptAt != 0 {
		t.Fatalf("scheduled: %+v, %d reads", l, reads)
	}
	// A person's run 20 minutes later takes the kept answers, marked as
	// read now for its readers, and says when they were read.
	t1 := t0.Add(20 * time.Minute)
	dir := t.TempDir()
	l := batchOne(m, "here", dir, kept, true, t1, read(3))
	if reads != 1 || l.Answers != 3 || l.KeptAt != t0.Unix() {
		t.Fatalf("kept: %+v, %d reads", l, reads)
	}
	for _, k := range keys {
		a, ok := readBatchAnswer(filepath.Join(dir, k+".json"))
		if !ok || a.At != t1.Unix() || a.Stdout != "read 1\n" {
			t.Fatalf("kept answer in the run's folder: %+v %v", a, ok)
		}
	}
	// Not for a PC that is off now, nor when the answers are too old, nor
	// for the scheduled run.
	off := m
	off.Offline = "not seen for 2 hours"
	if l := batchOne(off, "here", t.TempDir(), kept, true, t1, read(3)); reads != 2 || l.KeptAt != 0 {
		t.Fatalf("offline: %+v, %d reads", l, reads)
	}
	if l := batchOne(m, "here", t.TempDir(), kept, true, time.Now().Add(batchKeptFor+time.Minute), read(3)); reads != 3 || l.KeptAt != 0 {
		t.Fatalf("stale: %+v, %d reads", l, reads)
	}
	// A batch that got one part leaves no older answer kept for the others.
	t2 := time.Now()
	if l := batchOne(m, "here", t.TempDir(), kept, false, t2, read(1)); reads != 4 || l.Answers != 1 {
		t.Fatalf("partial: %+v, %d reads", l, reads)
	}
	dir = t.TempDir()
	if l := batchOne(m, "here", dir, kept, true, t2, read(3)); reads != 4 || l.Answers != 1 {
		t.Fatalf("after a partial batch: %+v, %d reads", l, reads)
	}
	if _, ok := readBatchAnswer(filepath.Join(dir, keys[1]+".json")); ok {
		t.Fatal("an older batch's answer was kept")
	}
	// A batch that read nothing keeps what was kept.
	none := func(Machine, string, string, time.Time) (int, string) { reads++; return 0, "off" }
	batchOne(m, "here", t.TempDir(), kept, false, t2, none)
	if _, ok := readBatchAnswer(filepath.Join(kept, keys[0]+".json")); !ok {
		t.Fatal("a failed batch dropped the kept answer")
	}
}

// A PC SSH could not connect to is tried once a run, by its batch: every
// reader of the run, the batch's own and the rest, gets SSH's answer at
// once; a run a person started takes the kept one while young and does not
// try the PC; the scheduled run tries it, and an answer forgets it.
func TestAPCSSHCouldNotReachIsTriedOnceARun(t *testing.T) {
	m := Machine{ID: "pc", Kind: "device", Windows: true, SSH: []string{"false"}}
	said := "ssh: connect to host 100.64.0.9 port 22: Connection timed out\r\n"
	if !batchUnreached(ran{Started: true, Code: 255, Stderr: said}) ||
		batchUnreached(ran{Started: true, Code: 255, Stderr: "Connection to pc closed by remote host."}) ||
		batchUnreached(ran{Started: true, Code: 255, Stdout: "half", Stderr: said}) ||
		batchUnreached(ran{Started: true, Code: 1, Stderr: said}) {
		t.Fatal("batchUnreached")
	}
	kept := filepath.Join(t.TempDir(), "kept")
	reads := 0
	unreachable := func(m Machine, this, dir string, now time.Time) (int, string) {
		reads++
		batchUnreachedWrite(dir, batchAnswer{At: now.Unix(), Stderr: said, Code: 255, Device: m.ID})
		return 0, "no answer"
	}
	t0 := time.Now().Add(-20 * time.Minute)
	run := t.TempDir()
	batchOne(m, "here", run, kept, false, t0, unreachable)
	// The scheduled run's other readers get the batch's answer.
	t.Setenv(batchEnv, run)
	os.WriteFile(filepath.Join(run, batchReady), nil, 0o600)
	writeText(t, batchUnreachedPath(run, m.ID), fmt.Sprintf(`{"at": %d, "stderr": %q, "code": 255, "device": "pc"}`, time.Now().Unix(), said))
	for _, argv := range [][]string{{"events"}, {"deps"}} {
		r := runOn(m, "here", argv, "", time.Minute)
		if !r.Started || r.Code != 255 || r.Stderr != said || r.Stdout != "" {
			t.Fatalf("%v: %+v", argv, r)
		}
	}
	// A run a person started: the kept answer, in the run's folder before
	// any reader starts, and the batch does not try the PC.
	t1 := t0.Add(20 * time.Minute)
	dir := t.TempDir()
	if got := batchUnreachedFromKept(kept, dir, t1); !slices.Equal(got, []string{"pc"}) {
		t.Fatal(got)
	}
	l := batchOne(m, "here", dir, kept, true, t1, unreachable)
	if reads != 1 || l.KeptAt != t0.Unix() || l.Detail != unreachedDetail {
		t.Fatalf("kept: %+v, %d reads", l, reads)
	}
	if a, ok := readBatchAnswer(batchUnreachedPath(dir, "pc")); !ok || a.At != t1.Unix() || a.Stderr != said {
		t.Fatalf("%+v", a)
	}
	// Too old, or not for a run a person started: tried.
	if got := batchUnreachedFromKept(kept, t.TempDir(), t0.Add(batchKeptFor+time.Minute)); len(got) != 0 {
		t.Fatal(got)
	}
	// The PC answers again: what was kept goes.
	answers := func(m Machine, this, dir string, now time.Time) (int, string) {
		reads++
		for _, k := range batchKeys(m, this) {
			writeText(t, filepath.Join(dir, k+".json"), fmt.Sprintf(`{"at": %d, "stdout": "ok\n"}`, now.Unix()))
		}
		return 3, ""
	}
	batchOne(m, "here", t.TempDir(), kept, false, t1, answers)
	if reads != 2 {
		t.Fatal(reads)
	}
	if _, err := os.Stat(batchUnreachedPath(kept, "pc")); err == nil {
		t.Fatal("an answer left the PC as unreachable")
	}
	// Outside a run nothing is taken from a folder.
	t.Setenv(batchEnv, "")
	if _, ok := unreachedInRun(m, "here"); ok {
		t.Fatal("outside a run")
	}
}

// A source's answer with a lookup item is kept when the input names that
// machine as one SSH could not connect to, and only then.
func TestAKeptAnswerExplainedByAnUnreachedMachineHolds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deps.json")
	runs := 0
	run := func() ([]AttentionItem, []AttentionSource) {
		runs++
		return []AttentionItem{attentionItem("deps", "pc", "lookup", "info", "pc: not read", "", "")},
			[]AttentionSource{{Name: "deps", Status: "ok", Detail: "1 machine(s) read"}}
	}
	input := "x unreached="
	attentionKeptAt(path, time.Hour, &input, 1, 100, nil, run)
	attentionKeptAt(path, time.Hour, &input, 1, 160, nil, run)
	if runs != 2 {
		t.Fatal("a lookup item no input explains was kept", runs)
	}
	input = "x unreached=pc"
	attentionKeptAt(path, time.Hour, &input, 1, 200, []string{"pc"}, run)
	items, _ := attentionKeptAt(path, time.Hour, &input, 1, 260, []string{"pc"}, run)
	if runs != 3 || len(items) != 1 || items[0].ID != "deps:pc:lookup" {
		t.Fatal(runs, items)
	}
}

// Attention marks its batch ended whether it worked or not; a batch that
// failed leaves no answers, so each reader reads the PC itself.
func TestAttentionMarksItsBatchEnded(t *testing.T) {
	old := attentionGoJSON
	t.Cleanup(func() { attentionGoJSON = old })
	for _, fails := range []bool{false, true} {
		dir := t.TempDir()
		attentionGoJSON = func(args []string, _ time.Duration, _ any) error {
			os.WriteFile(filepath.Join(dir, "answer.json"), []byte("{}"), 0o600)
			if fails {
				return fmt.Errorf("lmice-go %s timed out", strings.Join(args, " "))
			}
			return nil
		}
		attentionWindowsBatch("", dir, false)
		_, ready := os.Stat(filepath.Join(dir, batchReady))
		_, answer := os.Stat(filepath.Join(dir, "answer.json"))
		if ready != nil || (answer == nil) == fails {
			t.Fatalf("fails=%v: ready %v, answer %v", fails, ready, answer)
		}
	}
	// A person's run asks for kept answers and says which PCs it took them
	// for and how old they are; the scheduled run does not ask.
	for _, kept := range []bool{false, true} {
		var asked []string
		attentionGoJSON = func(args []string, _ time.Duration, v any) error {
			asked = args
			return json.Unmarshal([]byte(fmt.Sprintf(`{"devices": [{"device": "pc", "answers": 3, "kept_at": %d}, {"device": "pc2", "answers": 3}]}`, time.Now().Add(-12*time.Minute).Unix())), v)
		}
		line := attentionWindowsBatch("", t.TempDir(), kept)
		if slices.Contains(asked, "--kept") != kept {
			t.Fatalf("kept=%v asked %v", kept, asked)
		}
		if len(line) != 1 || line[0].Name != "windows" || !strings.Contains(line[0].Detail, "pc as read 12 min ago") || strings.Contains(line[0].Detail, "pc2") {
			t.Fatalf("kept=%v: %+v", kept, line)
		}
	}
}

func TestABatchAnswerIsParsed(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	out := "noise\nlmice-batch 0 " + b64("one\n") + " " + b64("warn\n") + "\nlmice-batch 1 " + b64("two\n") + "\n"
	parts := parseBatch(out, 2)
	if len(parts) != 2 || parts[0].Stdout != "one\n" || parts[0].Stderr != "warn\n" || parts[1].Stdout != "two\n" || parts[1].Stderr != "" {
		t.Fatalf("%+v", parts)
	}
}

func TestAKeptReadAnswersWhileFreshAndFallsBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c", "browsers.json")
	reads := 0
	read := func(answer string) func() ([]byte, error) {
		return func() ([]byte, error) { reads++; return []byte(answer), nil }
	}
	now := time.Now()
	if got := string(keptRead(path, time.Hour, now, read(`{"a":1}`))); got != `{"a":1}` || reads != 1 {
		t.Fatalf("first: %s %d", got, reads)
	}
	if got := string(keptRead(path, time.Hour, now, read(`{"a":2}`))); got != `{"a":1}` || reads != 1 {
		t.Fatalf("fresh: %s %d", got, reads)
	}
	later := now.Add(2 * time.Hour)
	if got := string(keptRead(path, time.Hour, later, read(`not json`))); got != `{"a":1}` || reads != 2 {
		t.Fatalf("bad answer: %s %d", got, reads)
	}
	if got := string(keptRead(path, time.Hour, later, read(`{"a":3}`))); got != `{"a":3}` || reads != 3 {
		t.Fatalf("stale: %s %d", got, reads)
	}
}

// A read's PowerShell lowers its own priority as its first statement after
// the prelude, so a game keeps the CPU; once the run's change is approved
// every step keeps normal priority.
func TestAReadRunsBelowNormalAndAChangeDoesNot(t *testing.T) {
	t.Cleanup(func() { cli.ChangeApproved = false })
	cli.ChangeApproved = false
	if _, stdin := windowsCommand(servicesWindowsProbe); !strings.HasPrefix(stdin, "& {\n"+powershellPrelude+powershellReadPriority) {
		t.Fatalf("a read without the priority line: %.200q", stdin)
	}
	cli.ChangeApproved = true
	if _, stdin := windowsCommand(windowsUnitScript("Spooler", "restart", 1)); strings.Contains(stdin, "PriorityClass") {
		t.Fatalf("a change with the priority line: %.200q", stdin)
	}
}

func TestBatchRefreshesAfterControllerUpgrade(t *testing.T) {
	pc := Machine{ID: "pc", Kind: "device", Windows: true}
	kept, now := t.TempDir(), time.Now()
	key := batchKeys(pc, "here")[0]
	read := func(m Machine, this, dir string, at time.Time) (int, string) {
		writeBatchAnswer(filepath.Join(dir, key+".json"), batchAnswer{At: at.Unix(), Stdout: "reading"})
		return 1, ""
	}
	defer func(old string) { Version = old }(Version)
	for _, tc := range []struct {
		version string
		reuse   bool
	}{{"old", false}, {"old", true}, {"new", false}, {"new", true}} {
		Version = tc.version
		line := batchOne(pc, "here", t.TempDir(), kept, true, now, read)
		if line.Answers != 1 || (line.KeptAt != 0) != tc.reuse {
			t.Fatalf("release %s, expected reuse %t: %+v", tc.version, tc.reuse, line)
		}
	}
}
