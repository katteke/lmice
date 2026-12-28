package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// The agent's processes an hour apart: a preview server under the
// agent's shells, a loop whose shell outlived its agent with a fresh
// command under it, an MCP server the agent started itself, another
// account's process, lmice itself, and a console window.
func agentSample(now time.Time) procTable {
	at := func(hoursAgo float64) int64 { return now.Add(-time.Duration(hoursAgo * float64(time.Hour))).Unix() }
	return procTable{
		10: {PID: 10, Name: "claude.exe", Started: at(30), Own: true},
		11: {PID: 11, Parent: 10, Name: "bash.exe", Started: at(13), Own: true, Line: "bash -c python -m http.server"},
		12: {PID: 12, Parent: 11, Name: "bash.exe", Started: at(13), Own: true},
		13: {PID: 13, Parent: 12, Name: "python.exe", Started: at(13), Own: true, Line: "python -m http.server 8791 --password hunter2"},
		14: {PID: 14, Parent: 13, Name: "python.exe", Started: at(13), Own: true},
		15: {PID: 15, Parent: 12, Name: "conhost.exe", Started: at(13), Own: true},
		20: {PID: 20, Parent: 999, Name: "bash.exe", Started: at(5), Own: true, AgentEnv: "Claude Code", AgentPID: 77},
		21: {PID: 21, Parent: 20, Name: "sleep.exe", Started: at(0.01), Own: true},
		30: {PID: 30, Parent: 10, Name: "node.exe", Started: at(20), Own: true, Line: "mcp.js"},
		40: {PID: 40, Parent: 11, Name: "python.exe", Started: at(14)},
		50: {PID: 50, Parent: 11, Name: "lmice.exe", Started: at(13), Own: true},
		60: {PID: 60, Parent: 999, Name: "node.exe", Started: at(3), Own: true, AgentEnv: "Codex"},
		70: {PID: 70, Parent: 11, Name: "node.exe", Started: at(1), Own: true},
	}
}

func TestAgentProcessesRaiseWhatWasLeftRunning(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	got, _ := agentProcesses(agentSample(now), now, 50, nil)
	raised := map[uint32]string{}
	listed := map[uint32]bool{}
	for _, p := range got {
		listed[p.PID] = true
		if p.Raised {
			raised[p.PID] = p.Overdue
		}
	}
	// The server (not its shells, not its child), and the loop's shell
	// (its agent gone, its command too fresh to count).
	if len(raised) != 2 || raised[13] != "it has run 13 h" || raised[20] != "it has run 5 h and its agent no longer runs" {
		t.Fatalf("raised %v", raised)
	}
	for _, pid := range []uint32{10, 15, 30, 40, 50} {
		if listed[pid] {
			t.Errorf("%d listed", pid)
		}
	}
	for _, pid := range []uint32{11, 12, 14, 21, 60, 70} {
		if !listed[pid] {
			t.Errorf("%d not listed", pid)
		}
	}
	for _, p := range got {
		switch p.PID {
		case 13:
			if p.Agent != "Claude Code" || !p.AgentRunning || p.AgentPID != 10 || p.CommandLine != "python -m http.server 8791 --password ***" || strings.Join(p.Chain, " < ") != "bash.exe 12 < bash.exe 11 < claude.exe 10" {
				t.Errorf("13: %+v", p)
			}
		case 60:
			if p.Overdue != "" || p.AgentRunning {
				t.Errorf("60: three hours, agent unknown: %+v", p)
			}
		}
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].Started > got[i].Started {
			t.Fatal("not oldest first")
		}
	}

	items := agentItems(AgentProcessesReport{Device: "pc", Processes: got}, now)
	if len(items) != 2 || items[0].Severity != "warn" || !strings.Contains(items[0].Title, "python.exe (process 13), started by Claude Code's shell, still runs: it has run 13 h") || !strings.HasPrefix(items[0].Fix, "Stop-Process -Id 13") || strings.Contains(items[0].Detail, "hunter2") {
		t.Errorf("items %+v", items)
	}
	// The id is the process and its start: a new process that takes the
	// id later is another item.
	if want := fmt.Sprintf("agents:pc:left-running:13:%d", agentSample(now)[13].Started); items[0].ID != want {
		t.Errorf("id %s, want %s", items[0].ID, want)
	}
}

func TestAgentVariablesReadNamesAndThePIDOnly(t *testing.T) {
	block := utf16.Encode([]rune("=C:=C:\\\x00PATH=C:\\x\x00CLAUDECODE=1\x00CLAUDE_PID=4242\x00SECRET_TOKEN=abc\x00\x00"))
	if agent, pid := agentVariables(block); agent != "Claude Code" || pid != 4242 {
		t.Errorf("%q %d", agent, pid)
	}
	for _, env := range []string{"", "LMICE_VIA=gui\x00", "CODEX_THREAD_ID=x\x00CLAUDE_PID=abc\x00", "=\x00x\x00"} {
		agent, pid := agentVariables(utf16.Encode([]rune(env)))
		if env == "CODEX_THREAD_ID=x\x00CLAUDE_PID=abc\x00" {
			if agent != "Codex" || pid != 0 {
				t.Errorf("%q: %q %d", env, agent, pid)
			}
			continue
		}
		if agent != "" || pid != 0 {
			t.Errorf("%q: %q %d", env, agent, pid)
		}
	}
}

func TestProcessesAgentsSaysWhatItFound(t *testing.T) {
	processPC(t)
	now := time.Now()
	agentProcessTable = func() (procTable, error) { return agentSample(now), nil }
	home := t.TempDir()
	agentCPUHome = func() (string, error) { return home, nil }
	t.Cleanup(func() { agentProcessTable, agentCPUHome = readAgentProcessTable, os.UserHomeDir })
	var out bytes.Buffer
	if err := runProcesses(cli.Options{Rest: []string{"--agents"}, JSON: true}, &out); err != nil {
		t.Fatal(err)
	}
	var r AgentProcessesReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Schema != "linuxmice.processes.agents.v1" || !strings.Contains(r.Detail, "left running too long") {
		t.Fatalf("%v %+v", err, r)
	}
	out.Reset()
	if err := runProcesses(cli.Options{Rest: []string{"--agents"}}, &out); err != nil || !strings.Contains(out.String(), "stop: Stop-Process -Id 13") || strings.Contains(out.String(), "hunter2") {
		t.Errorf("%v\n%s", err, out.String())
	}
	if err := runProcesses(cli.Options{Rest: []string{"--agents", "x"}}, &out); cli.ExitCode(err) != 2 {
		t.Errorf("an extra word: %v", err)
	}
	// Each run keeps the CPU times for the next, in the home folder.
	if marks := readCPUMarks(); len(marks) == 0 {
		t.Error("no CPU marks kept")
	}
}

// A script spinning a core is raised whatever its age, measured since the
// last run's mark when that is half an hour old, else since it started.
func TestABusyProcessFromAnAgentsShellIsRaised(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	const core = int64(1e7) // a second of CPU time
	tbl := procTable{
		1: {PID: 1, Name: "claude.exe", Started: now.Add(-48 * time.Hour).Unix(), Own: true},
		2: {PID: 2, Parent: 1, Name: "bash.exe", Started: now.Add(-2 * time.Hour).Unix(), Own: true},
		// Spun since it started 40 minutes ago: raised on its first run.
		3: {PID: 3, Parent: 2, Name: "python.exe", Started: now.Add(-40 * time.Minute).Unix(), CPU: 39 * 60 * core, Own: true, Line: "python -"},
		// Idle for an hour and a half, then a core for the last half hour:
		// its average is low, the mark of 30 minutes ago tells.
		4: {PID: 4, Parent: 2, Name: "node.exe", Started: now.Add(-2 * time.Hour).Unix(), CPU: 31 * 60 * core, Own: true},
		// Busy, but for 20 minutes only.
		5: {PID: 5, Parent: 2, Name: "ruby.exe", Started: now.Add(-20 * time.Minute).Unix(), CPU: 20 * 60 * core, Own: true},
		// Half a core: not most of one.
		6: {PID: 6, Parent: 2, Name: "java.exe", Started: now.Add(-2 * time.Hour).Unix(), CPU: 60 * 60 * core, Own: true},
	}
	marks := map[string]cpuMark{
		fmt.Sprintf("4:%d", tbl[4].Started): {CPU: 1 * 60 * core, At: now.Add(-30 * time.Minute).Unix()},
		fmt.Sprintf("6:%d", tbl[6].Started): {CPU: 59 * 60 * core, At: now.Add(-10 * time.Minute).Unix()},
		"999:1":                             {CPU: 1, At: 1},
	}
	got, next := agentProcesses(tbl, now, 0, marks)
	busy := map[uint32]string{}
	for _, p := range got {
		if p.Busy != "" {
			busy[p.PID] = p.Busy
		}
	}
	if len(busy) != 2 || busy[3] != "it has used 98% of a CPU core over the last 40 min (39 min of CPU time)" || busy[4] != "it has used 100% of a CPU core over the last 30 min (31 min of CPU time)" {
		t.Fatalf("busy %v", busy)
	}
	// A mark younger than half an hour is kept for the next run; a gone
	// process's mark is dropped; a new one gets one now.
	if m := next[fmt.Sprintf("6:%d", tbl[6].Started)]; m.At != now.Add(-10*time.Minute).Unix() {
		t.Errorf("a young mark replaced: %+v", m)
	}
	if _, there := next["999:1"]; there || next[fmt.Sprintf("3:%d", tbl[3].Started)].At != now.Unix() {
		t.Errorf("marks %+v", next)
	}
	items := agentItems(AgentProcessesReport{Device: "pc", Processes: got}, now)
	if len(items) != 2 || !strings.Contains(items[0].ID, "agents:pc:busy:") || items[0].Severity != "warn" || !strings.Contains(items[0].Title, "of a CPU core") || !strings.HasPrefix(items[0].Fix, "Stop-Process -Id ") {
		t.Errorf("items %+v", items)
	}
}

// A runaway: a shell tool or interpreter of this account whose parent is
// gone (or whose parent's id a younger process took), an hour old or
// more, that has spent over half its age on a core, raised whether an
// agent's shell started it or not. A vendor's program, Windows' own, a
// program that is no shell tool, another account's, a young one, an idle
// one and one whose parent still runs are not.
func TestARunawayWhoseParentIsGoneIsRaised(t *testing.T) {
	// Now, as the text's run below reads the table at its own now.
	now := time.Now()
	at := func(hoursAgo float64) int64 { return now.Add(-time.Duration(hoursAgo * float64(time.Hour))).Unix() }
	cpu := func(hours float64) int64 { return int64(hours * 3600 * 1e7) }
	grep := `"C:\Program Files\Git\usr\bin\grep.exe" -rIl --exclude-dir=.git --exclude-dir=node_modules -e notes/benchmark -e notes\benchmark projects archive`
	tbl := procTable{
		1:   {PID: 1, Name: "explorer.exe", Started: at(48), Own: true},
		100: {PID: 100, Parent: 21044, Name: "grep.exe", Path: `C:\Program Files\Git\usr\bin\grep.exe`, Line: grep, Started: at(14), CPU: cpu(13), Own: true},
		200: {PID: 200, Parent: 1, Name: "notepad.exe", Started: at(1), Own: true},
		101: {PID: 101, Parent: 200, Name: "python.exe", Path: `C:\Users\u\AppData\Local\Programs\Python\Python312\python.exe`, Line: "python loop.py --token ghp_abcdefghijklmnopqrstuvwxyz0123456789", Started: at(2), CPU: cpu(1.5), Own: true},
		102: {PID: 102, Parent: 21044, Name: "grep.exe", Started: at(5), CPU: cpu(1), Own: true},
		103: {PID: 103, Parent: 21044, Name: "grep.exe", Started: at(0.7), CPU: cpu(0.7), Own: true},
		104: {PID: 104, Parent: 21044, Name: "node.exe", Path: `C:\Program Files\Vendor App\resources\node.exe`, Started: at(9), CPU: cpu(8), Own: true},
		105: {PID: 105, Parent: 21044, Name: "OneDrive.exe", Started: at(9), CPU: cpu(8), Own: true},
		106: {PID: 106, Parent: 21044, Name: "grep.exe", Started: at(9), CPU: cpu(8)},
		107: {PID: 107, Parent: 1, Name: "python.exe", Started: at(9), CPU: cpu(8), Own: true},
		108: {PID: 108, Parent: 21044, Name: "powershell.exe", Path: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, Started: at(3), CPU: cpu(2), Own: true},
		109: {PID: 109, Parent: 21044, Name: "findstr.exe", Path: `C:\Windows\System32\findstr.exe`, Started: at(3), CPU: cpu(2), Own: true},
		110: {PID: 110, Parent: 999, Name: "bash.exe", Started: at(3), CPU: cpu(2), Own: true, AgentEnv: "Claude Code", AgentPID: 77},
		111: {PID: 111, Parent: 21044, Name: "node.exe", Path: `C:\Users\u\AppData\Local\Programs\Some Editor\node.exe`, Started: at(9), CPU: cpu(8), Own: true},
	}
	got, _ := agentProcesses(tbl, now, 0, nil)
	runaway := map[uint32]AgentProcess{}
	for _, p := range got {
		if p.Runaway != "" {
			runaway[p.PID] = p
		}
		if p.Agent == "" && (p.Raised || p.Busy != "" || p.Overdue != "") {
			t.Errorf("a runaway judged as an agent's: %+v", p)
		}
	}
	if len(runaway) != 4 || runaway[100].PID == 0 || runaway[101].PID == 0 || runaway[108].PID == 0 || runaway[110].PID == 0 {
		t.Fatalf("runaways %v", runaway)
	}
	if g := runaway[100]; g.Agent != "" || g.Runaway != "it has run 14 h with its parent gone and used 13 h of CPU time (93% of a core)" {
		t.Errorf("grep: %+v", g)
	}
	if b := runaway[110]; b.Agent != "Claude Code" || b.Busy != "" {
		t.Errorf("an agent's runaway: %+v", b)
	}
	items := agentItems(AgentProcessesReport{Device: "pc", Processes: got}, now)
	byID := map[string]AttentionItem{}
	for _, it := range items {
		byID[it.ID] = it
	}
	if len(items) != 4 {
		t.Fatalf("items %+v", items)
	}
	it := byID[fmt.Sprintf("agents:pc:runaway:100:%d", tbl[100].Started)]
	if it.Severity != "warn" || it.Title != `pc: grep.exe (process 100) is a runaway: it has run 14 h with its parent gone and used 13 h of CPU time (93% of a core): "C:\Program Files\Git\usr\bin\grep.exe" -rIl ...` || !strings.HasPrefix(it.Fix, "Stop-Process -Id 100") {
		t.Errorf("grep's item: %+v", it)
	}
	if py := byID[fmt.Sprintf("agents:pc:runaway:101:%d", tbl[101].Started)]; strings.Contains(py.Title+py.Detail, "ghp_") || !strings.Contains(py.Title, "python loop.py --token ***") {
		t.Errorf("python's item: %+v", py)
	}
	// The text names it, with the command that stops it.
	processPC(t)
	agentProcessTable = func() (procTable, error) { return tbl, nil }
	home := t.TempDir()
	agentCPUHome = func() (string, error) { return home, nil }
	t.Cleanup(func() { agentProcessTable, agentCPUHome = readAgentProcessTable, os.UserHomeDir })
	var out bytes.Buffer
	if err := runProcesses(cli.Options{Rest: []string{"--agents"}}, &out); err != nil || !strings.Contains(out.String(), "; 4 runaway(s) whose parent is gone") || !strings.Contains(out.String(), "grep.exe 100, a runaway, ") || !strings.Contains(out.String(), "stop: Stop-Process -Id 100") {
		t.Errorf("%v\n%s", err, out.String())
	}
}

func TestVendorProgramsAndRunawayTools(t *testing.T) {
	for path, vendor := range map[string]bool{
		`C:\Program Files\Git\usr\bin\grep.exe`:                            false,
		`C:\Program Files\Go\bin\go.exe`:                                   false,
		`C:\Program Files\nodejs\node.exe`:                                 false,
		`C:\Program Files\PowerShell\7\pwsh.exe`:                           false,
		`C:\Program Files\Python312\python.exe`:                            false,
		`C:\Users\u\AppData\Local\Programs\Python\Python312\python.exe`:    false,
		`C:\Users\u\scoop\apps\ripgrep\current\rg.exe`:                     false,
		`C:\Program Files (x86)\Vendor\python\python.exe`:                  true,
		`C:\ProgramData\Vendor\node.exe`:                                   true,
		`C:\Users\u\AppData\Local\Programs\Some Editor\resources\node.exe`: true,
		`C:\Windows\System32\findstr.exe`:                                  true,
	} {
		if got := vendorProgram(path, path[strings.LastIndex(path, `\`)+1:]); got != vendor {
			t.Errorf("%s: vendor %v", path, got)
		}
	}
	if vendorProgram(`C:\Windows\System32\cmd.exe`, "cmd.exe") || vendorProgram("", "grep.exe") {
		t.Error("cmd.exe taken for Windows' own, or no path for a vendor's")
	}
	for name, tool := range map[string]bool{"grep.exe": true, "rg.exe": true, "bash.exe": true, "python3.12.exe": true, "node.exe": true, "go.exe": true, "git.exe": true, "OneDrive.exe": false, "chrome.exe": false, "svchost.exe": false} {
		if runawayTool(name) != tool {
			t.Errorf("%s: tool %v", name, !tool)
		}
	}
}
