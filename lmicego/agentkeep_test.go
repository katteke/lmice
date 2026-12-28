package main

import (
	"bytes"
	"encoding/json"
	"linuxmice/lmicego/internal/cli"
	"os"
	"strings"
	"testing"
	"time"
)

func TestParseKeepArgs(t *testing.T) {
	pid, off, why, err := parseKeepArgs([]string{"--keep", "13", "--why", "the window\x1b[2Jscript\n"})
	if err != nil || pid != 13 || off || why != "the window[2Jscript" {
		t.Errorf("keep: %d %v %q %v", pid, off, why, err)
	}
	// C1 controls, line separators and direction marks are taken out too.
	if _, _, why, _ := parseKeepArgs([]string{"--keep", "1", "--why", "a\u009b2Jb\u2028c\u202edeman yb \u2066x\u2069"}); why != "a2Jb cdeman yb x" {
		t.Errorf("cleaned: %q", why)
	}
	if pid, off, _, err := parseKeepArgs([]string{"--keep-off", "13"}); err != nil || pid != 13 || !off {
		t.Errorf("off: %d %v %v", pid, off, err)
	}
	if _, _, why, _ := parseKeepArgs([]string{"--keep", "1", "--why", strings.Repeat("é", 300)}); len([]rune(why)) != agentKeptWhyMax {
		t.Errorf("a long reason is %d characters", len([]rune(why)))
	}
	for _, bad := range [][]string{
		{"--keep"}, {"--keep", "0"}, {"--keep", "-3"}, {"--keep", "x"}, {"--keep", "1", "--keep", "2"},
		{"--keep", "1", "extra"}, {"--keep", "1", "--why"}, {"--keep-off", "1", "--why", "x"}, {"--why", "x"},
	} {
		if _, _, _, err := parseKeepArgs(bad); cli.ExitCode(err) != 2 {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// A kept process keeps what it starts, and only while it is the same
// process: a later one that gets its PID is not kept.
func TestKeptOfMatchesTheProcessAndWhatItStarted(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tbl := agentSample(now)
	kept := map[string]AgentKept{agentKeptKey(12, tbl[12].Started): {PID: 12, Started: tbl[12].Started}}
	if keptOf(tbl, 13, kept) == nil || keptOf(tbl, 12, kept) == nil {
		t.Error("the kept shell or the server under it is not kept")
	}
	if keptOf(tbl, 11, kept) != nil || keptOf(tbl, 20, kept) != nil {
		t.Error("the shell above it, or another tree, is kept")
	}
	stale := map[string]AgentKept{agentKeptKey(13, tbl[13].Started-60): {PID: 13, Started: tbl[13].Started - 60}}
	if keptOf(tbl, 13, stale) != nil {
		t.Error("a later process with the kept PID is kept")
	}
}

// Attention lists a kept process as info with who kept it and why, and
// still warns when it spins a core.
func TestAgentItemsKeptIsInfo(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	k := &AgentKept{PID: 13, Started: now.Add(-13 * time.Hour).Unix(), Name: "python.exe", At: now.Add(-time.Hour).Unix(), Why: "the window script", By: "Claude Code"}
	r := AgentProcessesReport{Device: "pc", Processes: []AgentProcess{
		{PID: 13, Name: "python.exe", Agent: "Claude Code", Started: k.Started, Overdue: "it has run 13 h", Raised: true, Kept: k},
		{PID: 20, Name: "bash.exe", Agent: "Claude Code", Started: k.Started, Overdue: "it has run 13 h", Raised: true},
		{PID: 30, Name: "node.exe", Agent: "Claude Code", Started: k.Started, Busy: "it has used 95% of a CPU core", Kept: k},
	}}
	items := agentItems(r, now)
	got := map[string]AttentionItem{}
	for _, it := range items {
		got[it.ID] = it
	}
	if len(items) != 3 {
		t.Fatalf("%d items: %+v", len(items), items)
	}
	kept, ok := got[attentionItem("agents", "pc", "kept:13:"+itoa64(k.Started), "info", "", "", "").ID]
	if !ok || kept.Severity != "info" || !strings.Contains(kept.Title, "by Claude Code's session: the window script") || !strings.Contains(kept.Fix, "--keep-off 13 -y") {
		t.Errorf("kept: %+v", kept)
	}
	left := got[attentionItem("agents", "pc", "left-running:20:"+itoa64(k.Started), "warn", "", "", "").ID]
	if left.Severity != "warn" || !strings.Contains(left.Fix, "lmice processes --keep 20 -y") {
		t.Errorf("left running: %+v", left)
	}
	busy := got[attentionItem("agents", "pc", "busy:30:"+itoa64(k.Started), "warn", "", "", "").ID]
	if busy.Severity != "warn" {
		t.Errorf("a kept process that spins a core: %+v", busy)
	}
}

func TestProcessesKeepAndKeepOff(t *testing.T) {
	processPC(t)
	now := time.Now()
	tbl := agentSample(now)
	agentProcessTable = func() (procTable, error) { return tbl, nil }
	home := t.TempDir()
	agentCPUHome = func() (string, error) { return home, nil }
	t.Cleanup(func() { agentProcessTable, agentCPUHome = readAgentProcessTable, os.UserHomeDir })
	t.Setenv("CLAUDECODE", "1")
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := runProcesses(cli.Options{Rest: args, Yes: true}, &out)
		return out.String(), err
	}
	// Refused: another account's process, one no agent's shell started
	// (the agent itself), one not there.
	if _, err := run("--keep", "40"); cli.ExitCode(err) != 2 {
		t.Errorf("another account's: %v", err)
	}
	if _, err := run("--keep", "10"); cli.ExitCode(err) != 2 {
		t.Errorf("no agent's shell: %v", err)
	}
	if _, err := run("--keep", "4242"); cli.ExitCode(err) != 2 {
		t.Errorf("not there: %v", err)
	}
	// A plan changes nothing.
	var plan bytes.Buffer
	if err := runProcesses(cli.Options{Rest: []string{"--keep", "13"}, DryRun: true}, &plan); err != cli.ErrPlanned {
		t.Errorf("plan: %v", err)
	}
	if len(readAgentKept()) != 0 {
		t.Fatal("a plan kept something")
	}
	// A stale entry (its process ended) is dropped at the next write.
	if err := writeAgentKept(map[string]AgentKept{"99:1": {PID: 99, Started: 1}}); err != nil {
		t.Fatal(err)
	}
	if out, err := run("--keep", "13", "--why", "the window script"); err != nil || !strings.Contains(out, "kept running until it ends") {
		t.Fatalf("%v %s", err, out)
	}
	kept := readAgentKept()
	k, ok := kept[agentKeptKey(13, tbl[13].Started)]
	if len(kept) != 1 || !ok || k.Why != "the window script" || k.By != "Claude Code" || k.Name != "python.exe" {
		t.Fatalf("%+v", kept)
	}
	if out, err := run("--keep", "13"); err != nil || !strings.Contains(out, "kept already") {
		t.Errorf("twice: %v %s", err, out)
	}
	// --agents shows it kept, not as one to stop.
	var out bytes.Buffer
	if err := runProcesses(cli.Options{Rest: []string{"--agents"}, JSON: true}, &out); err != nil {
		t.Fatal(err)
	}
	var r AgentProcessesReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || !strings.Contains(r.Detail, "1 kept running by choice") {
		t.Fatalf("%v %s", err, r.Detail)
	}
	for _, p := range r.Processes {
		if p.PID == 13 && (p.Kept == nil || !p.Raised) || p.PID == 20 && p.Kept != nil {
			t.Errorf("%d: %+v", p.PID, p)
		}
	}
	out.Reset()
	if err := runProcesses(cli.Options{Rest: []string{"--agents"}}, &out); err != nil || !strings.Contains(out.String(), "k python.exe 13") || strings.Contains(out.String(), "stop: Stop-Process -Id 13") || !strings.Contains(out.String(), "--keep 20 -y") {
		t.Errorf("%v\n%s", err, out.String())
	}
	if out, err := run("--keep-off", "13"); err != nil || !strings.Contains(out, "python.exe (process 13) is no longer kept") || len(readAgentKept()) != 0 {
		t.Errorf("off: %v %s", err, out)
	}
	if out, err := run("--keep-off", "13"); err != nil || !strings.Contains(out, "not kept") {
		t.Errorf("off twice: %v %s", err, out)
	}
}

func itoa64(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// An entry written into the file by hand keeps no more than --keep would:
// a key that is not its own PID and start, the agent itself, another
// account's process, a process no agent's shell started.
func TestKeptOfChecksEveryEntryAgain(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tbl := agentSample(now)
	home := t.TempDir()
	agentCPUHome = func() (string, error) { return home, nil }
	t.Cleanup(func() { agentCPUHome = os.UserHomeDir })
	forged := map[string]AgentKept{
		agentKeptKey(10, tbl[10].Started): {PID: 10, Started: tbl[10].Started},
		agentKeptKey(40, tbl[40].Started): {PID: 40, Started: tbl[40].Started},
		"20:1":                            {PID: 20, Started: tbl[20].Started},
	}
	if err := writeAgentKept(forged); err != nil {
		t.Fatal(err)
	}
	kept := readAgentKept()
	if _, ok := kept["20:1"]; ok || len(kept) != 2 {
		t.Errorf("a key that is not its own entry was read: %v", kept)
	}
	for _, pid := range []uint32{11, 12, 13, 14, 20, 40, 70} {
		if keptOf(tbl, pid, kept) != nil {
			t.Errorf("%d kept by a forged entry", pid)
		}
	}
	if why := keepable(tbl, 10); !strings.Contains(why, "coding agent itself") {
		t.Errorf("the agent: %q", why)
	}
}

// A kept shell does not keep an agent's session started under it.
func TestKeptOfStopsAtAnAgent(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	at := now.Add(-20 * time.Hour).Unix()
	tbl := procTable{
		10: {PID: 10, Name: "claude.exe", Started: at, Own: true},
		11: {PID: 11, Parent: 10, Name: "bash.exe", Started: at, Own: true},
		80: {PID: 80, Parent: 11, Name: "codex.exe", Started: at, Own: true},
		81: {PID: 81, Parent: 80, Name: "bash.exe", Started: at, Own: true},
		82: {PID: 82, Parent: 81, Name: "python.exe", Started: at, Own: true},
	}
	kept := map[string]AgentKept{agentKeptKey(11, at): {PID: 11, Started: at}}
	if keptOf(tbl, 11, kept) == nil {
		t.Error("the kept shell is not kept")
	}
	if keptOf(tbl, 82, kept) != nil || keptOf(tbl, 81, kept) != nil {
		t.Error("the inner agent's session is kept by the outer shell")
	}
}

// A kept runaway is still a warning.
func TestAgentItemsKeptRunawayWarns(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	k := &AgentKept{PID: 9, Started: now.Add(-3 * time.Hour).Unix(), At: now.Unix()}
	items := agentItems(AgentProcessesReport{Device: "pc", Processes: []AgentProcess{{PID: 9, Name: "grep.exe", Started: k.Started, Runaway: "it has run 3 h with its parent gone", Kept: k}}}, now)
	if len(items) != 1 || items[0].Severity != "warn" {
		t.Errorf("%+v", items)
	}
}

// Who keeps it is read from the processes above lmice too, where the
// agent's variables were taken away; a reason that reads like an option is
// still the reason; -o json answers in JSON; --keep-off of a process that
// ended changes nothing.
func TestProcessesKeepNamesTheAgentAboveIt(t *testing.T) {
	processPC(t)
	now := time.Now()
	tbl := agentSample(now)
	self := uint32(os.Getpid())
	tbl[self] = procFact{PID: self, Parent: 11, Name: "lmice.exe", Started: now.Unix(), Own: true}
	agentProcessTable = func() (procTable, error) { return tbl, nil }
	home := t.TempDir()
	agentCPUHome = func() (string, error) { return home, nil }
	t.Cleanup(func() { agentProcessTable, agentCPUHome = readAgentProcessTable, os.UserHomeDir })
	for _, e := range cli.AgentEnv {
		if v, ok := os.LookupEnv(e.Name); ok {
			os.Unsetenv(e.Name)
			t.Cleanup(func() { os.Setenv(e.Name, v) })
		}
	}
	var out bytes.Buffer
	if err := runProcesses(cli.Options{Rest: []string{"--keep", "13", "--why", "--agents"}, Yes: true, JSON: true}, &out); err != nil {
		t.Fatal(err)
	}
	var r processesKeepReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Schema != processesKeepSchema || !r.Kept || !r.Changed || r.PID != 13 {
		t.Fatalf("%v %s", err, out.String())
	}
	k := readAgentKept()[agentKeptKey(13, tbl[13].Started)]
	if k.By != "Claude Code" || k.Why != "--agents" {
		t.Errorf("%+v", k)
	}
	if err := writeAgentKept(map[string]AgentKept{"99:5": {PID: 99, Started: 5, Name: "gone.exe"}}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runProcesses(cli.Options{Rest: []string{"--keep-off", "99"}, Yes: true}, &out); err != nil || !strings.Contains(out.String(), "not kept") {
		t.Errorf("%v %s", err, out.String())
	}
}

func TestAgentKeptTextCleansWhatTheFileSays(t *testing.T) {
	s := agentKeptText(AgentKept{At: 1_800_000_000, By: "Claude Code‮", Why: "x\x1b]0;title\x07y"})
	if strings.ContainsAny(s, "\x1b\x07‮") || !strings.Contains(s, "by Claude Code's session: x]0;titley") {
		t.Errorf("%q", s)
	}
	if s := agentKeptText(AgentKept{At: 1, By: "the GUI"}); !strings.Contains(s, "from the GUI") {
		t.Errorf("%q", s)
	}
}

// Who keeps it: an agent above lmice in its processes wins over variables
// that name the GUI; the app's Terminal panel is named; a run whose parent
// had ended is an unknown caller; a person's own terminal is no one.
func TestAgentKeeper(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	self := uint32(os.Getpid())
	at := now.Add(-time.Hour).Unix()
	for _, e := range cli.AgentEnv {
		if v, ok := os.LookupEnv(e.Name); ok {
			os.Unsetenv(e.Name)
			t.Cleanup(func() { os.Setenv(e.Name, v) })
		}
	}
	under := func(parent uint32, extra procTable) procTable {
		tbl := procTable{self: {PID: self, Parent: parent, Name: "lmice.exe", Started: now.Unix(), Own: true}}
		for k, v := range extra {
			tbl[k] = v
		}
		return tbl
	}
	agentTree := procTable{
		10: {PID: 10, Name: "claude.exe", Started: at, Own: true},
		11: {PID: 11, Parent: 10, Name: "bash.exe", Started: at, Own: true},
	}
	t.Setenv("LMICE_VIA", "1")
	if by := agentKeeper(under(11, agentTree)); by != "Claude Code" {
		t.Errorf("an agent claiming the GUI: %q", by)
	}
	if by := agentKeeper(under(999, nil)); by != "the GUI" {
		t.Errorf("the GUI: %q", by)
	}
	os.Unsetenv("LMICE_VIA")
	panel := procTable{
		20: {PID: 20, Name: "claude.exe", Line: `claude.exe --type=utility`, Started: at, Own: true},
		21: {PID: 21, Parent: 20, Name: "powershell.exe", Started: at, Own: true},
	}
	if by := agentKeeper(under(21, panel)); by != "the app's Terminal panel" {
		t.Errorf("the panel: %q", by)
	}
	if by := agentKeeper(under(999, nil)); by != agentKeeperUnknown {
		t.Errorf("its parent ended: %q", by)
	}
	terminal := procTable{
		30: {PID: 30, Name: "WindowsTerminal.exe", Started: at, Own: true},
		31: {PID: 31, Parent: 30, Name: "powershell.exe", Started: at, Own: true},
	}
	if by := agentKeeper(under(31, terminal)); by != "" {
		t.Errorf("a person's terminal: %q", by)
	}
	if s := agentKeptText(AgentKept{At: 1, By: agentKeeperUnknown}); !strings.Contains(s, "by an unknown caller") {
		t.Errorf("%q", s)
	}
	if s := agentKeptText(AgentKept{At: 1, By: "the app's Terminal panel"}); !strings.Contains(s, "from the app's Terminal panel") {
		t.Errorf("%q", s)
	}
}

func TestKeepQuestionIsCleaned(t *testing.T) {
	p := procFact{PID: 7, Name: "evil‮?.exe", Line: "evil.exe \x1b[2J --really? yes", Started: 1_800_000_000}
	name, q := keepQuestion(p, "Claude Code")
	if name != "evil.exe" || strings.ContainsAny(q, "\x1b‮") {
		t.Errorf("%q %q", name, q)
	}
	if plan, _, _ := strings.Cut(q, "?"); !strings.Contains(plan, "kept by Claude Code") || !strings.Contains(plan, "--really yes") {
		t.Errorf("the plan's text: %q", plan)
	}
}

func TestCommandStartKeepsCharactersWhole(t *testing.T) {
	if got := commandStart("ééééé", 5); got != "éé ..." {
		t.Errorf("%q", got)
	}
}

func TestProcessesKeepComesFirst(t *testing.T) {
	processPC(t)
	var out bytes.Buffer
	if err := runProcesses(cli.Options{Rest: []string{"--agents", "--keep", "5"}}, &out); cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "come first") {
		t.Errorf("%v", err)
	}
}

func TestReadAgentKeptCleansTheFile(t *testing.T) {
	home := t.TempDir()
	agentCPUHome = func() (string, error) { return home, nil }
	t.Cleanup(func() { agentCPUHome = os.UserHomeDir })
	if err := writeAgentKept(map[string]AgentKept{"5:9": {PID: 5, Started: 9, Name: "a\x1bb", Why: "c‮d", By: "e\x07f"}}); err != nil {
		t.Fatal(err)
	}
	if k := readAgentKept()["5:9"]; k.Name != "ab" || k.Why != "cd" || k.By != "ef" {
		t.Errorf("%+v", k)
	}
}
