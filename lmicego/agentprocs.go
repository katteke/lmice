// lmice processes --agents: the processes of this account that a coding
// agent's shell started (Claude Code, Codex, OpenCode), how long each has
// run, and whether its agent still runs. A server or loop an agent starts
// in the background outlives the command, and often the session: an
// agent's loops were once left running 11 to 36 hours, and a preview
// server it started stayed reachable from the network for 11 hours. One
// that runs longer than agentLeftLongest, or longer than agentLeftAfterEnd
// once its agent no longer runs, is raised (Attention, attentionexposed.go).
// So is one that has used most of a CPU core (agentBusyShare) for at least
// agentBusyFor, whatever its age: a script an agent's shell left reading
// a broken heredoc once spun one core for 11.5 hours and slowed every
// build on the PC. Its CPU time is compared with the last run's (a small
// file under lmice's state), or with its age when there is no mark yet.
// A runaway is raised too, an agent's or not: a shell tool or interpreter
// whose parent is gone, an hour old or more, that has used CPU time over
// half its age (runawayOf); a recursive grep whose shell had ended once
// ran 13 hours on one core unseen, as no chain led to an agent.
//
// A process belongs to an agent's shell when a shell (bash, sh, cmd,
// PowerShell) with an agent above it is it or above it, or, once that
// chain is broken (the shell ended and left it), when it carries an
// agent's variables (CLAUDECODE, CODEX_THREAD_ID, ...; only their names
// are read, and CLAUDE_PID's number). When the session ended is not
// recorded anywhere, so the process's own age stands for it. Windows only
// for now: lmice.exe reads its own account's processes without opening
// another account's.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	processesAgentsSchema = "linuxmice.processes.agents.v1"
	// agentLeftAfterEnd: a process an agent's shell started that still
	// runs this long after it started, its agent gone, is raised.
	agentLeftAfterEnd = 4 * time.Hour
	// agentLeftLongest: one that runs this long is raised while its agent
	// still runs too.
	agentLeftLongest = 12 * time.Hour
	// agentPIDVariable names Claude Code's own process in its shells.
	agentPIDVariable = "CLAUDE_PID"
	// agentBusyShare of one CPU core, used for agentBusyFor or longer,
	// raises a process whatever its age.
	agentBusyShare = 0.75
	agentBusyFor   = 30 * time.Minute
	// agentCPUState keeps each process's CPU time at the last run, under
	// the home folder.
	agentCPUState = ".local/state/linuxmice/agent-cpu.json"
	// runawayAfter, runawayShare: a shell tool or interpreter of this
	// account whose parent is gone, running runawayAfter or longer with
	// CPU time over runawayShare of its age, is a runaway (runawayOf).
	runawayAfter = time.Hour
	runawayShare = 0.5
)

// runawayTools are the programs a runaway is: shells, the command-line
// tools a shell runs over files (Git for Windows' grep and find among
// them), and interpreters (interpreters, python3.12 too). A program of
// its own that is meant to run long (a vendor's agent, a sync client, a
// browser) is none of these, so it is never one; neither is a server a
// person started on purpose, unless it spins a core with nothing above
// it.
var runawayTools = []string{"grep", "egrep", "fgrep", "rg", "find", "xargs", "sed", "awk", "gawk", "sort", "cat", "tail", "head", "wc", "tr", "cut", "diff", "ls", "du", "yes", "sleep", "timeout", "watch", "go", "git", "make", "py"}

// runawayTool: name is a shell, a tool of runawayTools or an interpreter.
func runawayTool(name string) bool {
	n := strings.TrimSuffix(strings.ToLower(name), ".exe")
	return isShell(n) || slices.Contains(runawayTools, n) || interpreterOf(n) != ""
}

// vendorProgram: path is a program a vendor installed with its own
// program, which runs it as long as it means to (an app's bundled
// node.exe or python.exe): under Windows' own folder (but a shell there:
// cmd, Windows PowerShell), or under Program Files, Program Files (x86),
// ProgramData or the account's AppData\Local\Programs in a folder that is
// not one of the tools' own (Git, Go, nodejs, PowerShell, Python).
func vendorProgram(path, name string) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "/", `\`))
	if p == "" {
		return false
	}
	if strings.Contains(p, `:\windows\`) {
		return !isShell(name)
	}
	for _, root := range []string{`\program files\`, `\program files (x86)\`, `:\programdata\`, `\appdata\local\programs\`} {
		at := strings.Index(p, root)
		if at < 0 {
			continue
		}
		top, _, _ := strings.Cut(p[at+len(root):], `\`)
		switch {
		case top == "git", top == "go", top == "nodejs", top == "powershell", strings.HasPrefix(top, "python"):
			return false
		}
		return true
	}
	return false
}

// runawayOf says why p is a runaway, "" when it is not: a process of this
// account, a shell tool or interpreter (runawayTool) but a vendor's
// (vendorProgram), whose parent no longer runs (or whose parent's id
// was taken by a younger process), that has run runawayAfter or longer
// and used CPU time over runawayShare of its age. A runaway is what the
// agent check cannot follow to an agent's shell: a recursive grep whose
// shell had ended ran 13 hours on one core (2026-12-08), found by hand.
func runawayOf(t procTable, p procFact, now time.Time) string {
	if !p.Own || p.Started <= 0 || !runawayTool(p.Name) || vendorProgram(p.Path, p.Name) {
		return ""
	}
	age := now.Sub(time.Unix(p.Started, 0))
	if age < runawayAfter {
		return ""
	}
	if parent, there := t[p.Parent]; there && parent.PID != p.PID && (parent.Started <= p.Started || parent.Started <= 0) {
		return ""
	}
	cpu := time.Duration(p.CPU) * 100
	if cpu.Seconds() <= runawayShare*age.Seconds() {
		return ""
	}
	return fmt.Sprintf("it has run %s with its parent gone and used %s of CPU time (%d%% of a core)", roundAge(age), roundAge(cpu), int(cpu.Seconds()/age.Seconds()*100+0.5))
}

// cpuMark is a process's CPU time (100 ns) when a run read it (Unix
// seconds), keyed PID:STARTED in agentCPUState.
type cpuMark struct {
	CPU int64 `json:"cpu"`
	At  int64 `json:"at"`
}

// AgentProcess is a process a coding agent's shell started.
type AgentProcess struct {
	PID          uint32   `json:"pid"`
	Name         string   `json:"name"`
	Path         string   `json:"path,omitempty"`
	CommandLine  string   `json:"command_line,omitempty"`
	Started      int64    `json:"started"`
	Hours        float64  `json:"hours"`
	Agent        string   `json:"agent"`
	AgentPID     uint32   `json:"agent_pid,omitempty"`
	AgentRunning bool     `json:"agent_running"`
	Chain        []string `json:"chain,omitempty"`
	// CPUSeconds is the CPU time it has used, every core together.
	CPUSeconds float64 `json:"cpu_seconds"`
	// Overdue says why it has run too long, "" when it has not.
	Overdue string `json:"overdue,omitempty"`
	// Busy says how much of a core it has used and over how long, when
	// that is agentBusyShare for agentBusyFor or more; raised on its own.
	Busy string `json:"busy,omitempty"`
	// Runaway says why it is a runaway (runawayOf), whether an agent's
	// shell started it or not (Agent ""); raised on its own.
	Runaway string `json:"runaway,omitempty"`
	// Raised: the one Attention names for its tree (the top server of a
	// chain, or the shell of a loop), not each process under it.
	Raised bool `json:"raised"`
	// Kept: the person chose to keep it, or a process above it, running
	// (lmice processes --keep, agentkeep.go); a raised one kept is info.
	Kept *AgentKept `json:"kept,omitempty"`
}

type AgentProcessesReport struct {
	Schema    string         `json:"schema_version"`
	Device    string         `json:"device"`
	Processes []AgentProcess `json:"processes"`
	Detail    string         `json:"detail"`
}

// errNoProcessList: the process list could not be read.
var errNoProcessList = errors.New("this PC's process list could not be read (lmice processes --agents reads a Windows PC)")

// agentCPUHome is the home folder agentCPUState is under; a test
// replaces it.
var agentCPUHome = os.UserHomeDir

// agentProcessTable is this PC's processes for agentProcesses; a test
// replaces it.
var agentProcessTable = readAgentProcessTable

// agentProcesses are the processes of this account that an agent's shell
// started, oldest first, but self (lmice's own process). Of those overdue,
// the one raised for a tree is a program that is not a shell (python
// under bash) whose parent is not one too, or a shell (a loop) with no
// overdue program under it, whose parent is not overdue. marks are the
// last run's CPU times; the marks for the next run come back.
func agentProcesses(t procTable, now time.Time, self uint32, marks map[string]cpuMark) ([]AgentProcess, map[string]cpuMark) {
	var out []AgentProcess
	byPID := map[uint32]int{}
	next := map[string]cpuMark{}
	for pid, p := range t {
		// conhost.exe is the console window of the shell above it, not a
		// program of its own.
		if !p.Own || pid == self || strings.EqualFold(p.Name, "conhost.exe") {
			continue
		}
		agent, running, agentPID := t.agentShellOf(pid)
		runaway := runawayOf(t, p, now)
		if agent == "" && runaway == "" {
			continue
		}
		age := now.Sub(time.Unix(p.Started, 0))
		a := AgentProcess{PID: pid, Name: p.Name, Path: p.Path, CommandLine: safeCommandLine(p.Line), Started: p.Started, Hours: float64(int(age.Hours()*10)) / 10, Agent: agent, AgentPID: agentPID, AgentRunning: running, Runaway: runaway}
		for _, up := range t.chain(pid)[1:] {
			a.Chain = append(a.Chain, fmt.Sprintf("%s %d", up.Name, up.PID))
		}
		// A runaway no agent's shell started is that alone: not overdue,
		// nor busy, which speak of an agent's shell.
		switch {
		case agent == "":
		case p.Started <= 0:
		case age > agentLeftLongest:
			a.Overdue = fmt.Sprintf("it has run %s", roundAge(age))
		case !running && age > agentLeftAfterEnd:
			a.Overdue = fmt.Sprintf("it has run %s and its agent no longer runs", roundAge(age))
		}
		a.CPUSeconds = float64(p.CPU) / 1e7
		a.Busy, next[fmt.Sprintf("%d:%d", pid, p.Started)] = busyOver(p, now, marks[fmt.Sprintf("%d:%d", pid, p.Started)])
		if agent == "" {
			a.Busy = ""
		}
		byPID[pid] = len(out)
		out = append(out, a)
	}
	overdue := func(pid uint32) bool { i, ok := byPID[pid]; return ok && out[i].Overdue != "" }
	covered := map[uint32]bool{}
	for _, a := range out {
		if a.Overdue == "" || isShell(a.Name) {
			continue
		}
		for _, up := range t.chain(a.PID)[1:] {
			covered[up.PID] = true
		}
	}
	for i, a := range out {
		parent := t[a.PID].Parent
		switch {
		case a.Overdue == "":
		case !isShell(a.Name):
			out[i].Raised = !(overdue(parent) && !isShell(t[parent].Name))
		default:
			out[i].Raised = !covered[a.PID] && !overdue(parent)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Started != out[j].Started {
			return out[i].Started < out[j].Started
		}
		return out[i].PID < out[j].PID
	})
	return out, next
}

// busyOver says how much of a core p has used, when it is agentBusyShare
// or more over agentBusyFor or longer: since the last mark when that is
// old enough, else since p started. The mark kept for the next run is the
// old one until it is agentBusyFor old, so runs closer together than that
// (a person's own between two scheduled ones) still measure a whole
// window.
func busyOver(p procFact, now time.Time, last cpuMark) (string, cpuMark) {
	mark := cpuMark{CPU: p.CPU, At: now.Unix()}
	window := time.Duration(0)
	used := int64(0)
	switch {
	case last.At > 0 && last.CPU <= p.CPU && now.Sub(time.Unix(last.At, 0)) >= agentBusyFor:
		window, used = now.Sub(time.Unix(last.At, 0)), p.CPU-last.CPU
	case p.Started > 0:
		window, used = now.Sub(time.Unix(p.Started, 0)), p.CPU
		if last.At > 0 && last.CPU <= p.CPU {
			mark = last
		}
	}
	if window < agentBusyFor {
		return "", mark
	}
	share := float64(used) / 1e7 / window.Seconds()
	if share < agentBusyShare {
		return "", mark
	}
	return fmt.Sprintf("it has used %d%% of a CPU core over the last %s (%s of CPU time)", int(share*100+0.5), roundAge(window), roundAge(time.Duration(p.CPU)*100)), mark
}

// readCPUMarks and writeCPUMarks keep agentCPUState; an unreadable file
// is no marks (each process is then measured over its age).
func readCPUMarks() map[string]cpuMark {
	marks := map[string]cpuMark{}
	home, err := agentCPUHome()
	if err != nil {
		return marks
	}
	if raw, err := os.ReadFile(filepath.Join(home, agentCPUState)); err == nil {
		_ = json.Unmarshal(raw, &marks)
	}
	return marks
}

func writeCPUMarks(marks map[string]cpuMark) {
	home, err := agentCPUHome()
	if err != nil {
		return
	}
	path := filepath.Join(home, agentCPUState)
	raw, err := json.Marshal(marks)
	if err == nil && os.MkdirAll(filepath.Dir(path), 0o700) == nil {
		_ = writeFileAtomic(path, raw)
	}
}

// agentStopFix is the command that stops one.
func agentStopFix(pid uint32) string {
	return fmt.Sprintf("Stop-Process -Id %d, if it is no longer wanted (taskkill /PID %d /T stops what it started too)", pid, pid)
}

func runProcessesAgents(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 1 {
		return cli.UsageError("lmice processes --agents takes nothing else")
	}
	t, err := agentProcessTable()
	if err != nil {
		return err
	}
	procs, marks := agentProcesses(t, time.Now(), uint32(os.Getpid()), readCPUMarks())
	writeCPUMarks(marks)
	kept := readAgentKept()
	for i := range procs {
		procs[i].Kept = keptOf(t, procs[i].PID, kept)
	}
	r := AgentProcessesReport{Schema: processesAgentsSchema, Device: platform.DeviceName(""), Processes: procs}
	agents, raised, keptN, busy, runaways := 0, 0, 0, 0, 0
	for _, p := range r.Processes {
		if p.Agent != "" {
			agents++
		}
		switch {
		case p.Raised && p.Kept != nil:
			keptN++
		case p.Raised:
			raised++
		}
		if p.Busy != "" {
			busy++
		}
		if p.Runaway != "" {
			runaways++
		}
	}
	r.Detail = fmt.Sprintf("%d process(es) of this account started by a coding agent's shell, %d left running too long, %d kept running by choice, %d using most of a CPU core; %d runaway(s) whose parent is gone", agents, raised, keptN, busy, runaways)
	if r.Processes == nil {
		r.Processes = []AgentProcess{}
	}
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	lines := []string{r.Device + ": " + r.Detail}
	for _, p := range r.Processes {
		shown := p.Raised && p.Kept == nil || p.Busy != "" || p.Runaway != ""
		mark := " "
		switch {
		case shown:
			mark = "!"
		case p.Kept != nil:
			mark = "k"
		}
		by, state := p.Agent, "its agent runs"
		switch {
		case p.Agent == "":
			by, state = "a runaway", "no agent's shell above it"
		case !p.AgentRunning:
			state = "its agent no longer runs"
		}
		lines = append(lines, fmt.Sprintf("  %s %s %d, %s, started %s (%s ago), %s", mark, p.Name, p.PID, by, time.Unix(p.Started, 0).Local().Format("2006-01-02 15:04"), roundAge(time.Since(time.Unix(p.Started, 0))), state))
		for _, why := range []string{p.Busy, p.Runaway} {
			if why != "" {
				lines = append(lines, "      "+why)
			}
		}
		if p.Kept != nil {
			lines = append(lines, "      "+agentKeptText(*p.Kept))
		}
		if shown {
			if p.CommandLine != "" {
				lines = append(lines, "      command line: "+p.CommandLine)
			}
			lines = append(lines, "      stop: "+agentStopFix(p.PID))
			if p.Raised && p.Kept == nil && p.Agent != "" {
				lines = append(lines, "      keep it running: "+fleetNamed(fmt.Sprintf("lmice processes --keep %d -y", p.PID)))
			}
		}
	}
	_, err = fmt.Fprintln(out, strings.Join(lines, "\n"))
	return err
}

// markAgentListeners names the agent of each listener's process on this
// PC where only the variables the process carries tell (its shell ended
// and left it), from this PC's own process table.
func markAgentListeners(ports []Port) {
	t, err := agentProcessTable()
	if err != nil {
		return
	}
	for i, p := range ports {
		if p.Owner == nil || p.Owner.Agent != "" {
			continue
		}
		if agent, _, _ := t.agentShellOf(p.PID); agent != "" {
			ports[i].Owner.Agent = agent
		}
	}
}

// agentVariables reads an environment block (NAME=VALUE, each ended by a
// zero): the agent whose variables it holds (serverAgentEnv's, the GUI's
// left out), and the process CLAUDE_PID names. No other value is looked
// at.
func agentVariables(block []uint16) (string, uint32) {
	agent, pid := "", uint32(0)
	for _, entry := range strings.Split(string(utf16.Decode(block)), "\x00") {
		name, value, ok := strings.Cut(entry, "=")
		if !ok || name == "" {
			continue
		}
		if name == agentPIDVariable {
			if n, err := strconv.ParseUint(value, 10, 32); err == nil {
				pid = uint32(n)
			}
			continue
		}
		for _, e := range cli.AgentEnv {
			if e.Name == name && e.Name != "LMICE_VIA" && agent == "" {
				agent = e.Who
			}
		}
	}
	return agent, pid
}
