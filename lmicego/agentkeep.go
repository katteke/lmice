// lmice processes --keep PID: a process an agent's shell started that the
// person chose to keep running. Attention then lists it as info, kept,
// instead of warning every day that it was left running; one that spins a
// core (busy) or a runaway is still raised as a warning. The choice is for
// that process alone and what it starts, up to the coding agent above it:
// it is kept by its PID and the time it started, so it ends with the
// process and never passes to a later one that gets the same PID. What
// kept it is written with it and shown: an agent's session (by the
// processes above lmice first, then its variables), the app's Terminal
// panel, or a caller whose shell had ended; nothing for a person's own
// terminal. Any program of the account can still write the file itself,
// without the question or a line in lmice changes, and with no keeper; such
// an entry is held to the same checks. The list is state (agentKeptState under
// the home folder), not a setting; every entry is checked again when it is
// read (its key, its process, an agent's shell above it), so one written
// into the file by hand keeps no more than --keep would. An entry whose
// process has ended is dropped at the next write.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// agentKeptState holds the kept processes, keyed PID:STARTED, under the
// home folder.
const agentKeptState = ".local/state/linuxmice/agent-kept.json"

// agentKeptWhyMax is the longest reason kept, in characters.
const agentKeptWhyMax = 200

const processesKeepSchema = "linuxmice.processes.keep.v1"

// AgentKept is why and since when a process is kept running.
type AgentKept struct {
	PID     uint32 `json:"pid"`
	Started int64  `json:"started"`
	Name    string `json:"name"`
	// At is when it was kept (Unix seconds); Why the reason given, if any.
	At  int64  `json:"at"`
	Why string `json:"why,omitempty"`
	// By is the agent whose session kept it ("Claude Code", "the GUI"), ""
	// for a person's own shell.
	By string `json:"by,omitempty"`
}

func agentKeptKey(pid uint32, started int64) string {
	return fmt.Sprintf("%d:%d", pid, started)
}

// readAgentKept is the kept list; an unreadable file is none kept, and an
// entry whose key is not its own PID and start is left out.
func readAgentKept() map[string]AgentKept {
	kept := map[string]AgentKept{}
	home, err := agentCPUHome()
	if err != nil {
		return kept
	}
	raw, err := os.ReadFile(filepath.Join(home, agentKeptState))
	if err != nil || json.Unmarshal(raw, &kept) != nil {
		return map[string]AgentKept{}
	}
	for key, k := range kept {
		if k.Started <= 0 || key != agentKeptKey(k.PID, k.Started) {
			delete(kept, key)
			continue
		}
		k.Name, k.Why, k.By = agentKeptClean(k.Name), agentKeptClean(k.Why), agentKeptClean(k.By)
		kept[key] = k
	}
	return kept
}

func writeAgentKept(kept map[string]AgentKept) error {
	home, err := agentCPUHome()
	if err != nil {
		return err
	}
	path := filepath.Join(home, agentKeptState)
	raw, err := json.MarshalIndent(kept, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writeFileAtomic(path, append(raw, '\n'))
}

// keepable says why process pid cannot be kept, "" when it can: a process
// of this account that runs now, with a known start, started by a coding
// agent's shell, and not a coding agent itself.
func keepable(t procTable, pid uint32) string {
	p, ok := t[pid]
	switch {
	case !ok || !p.Own:
		return fmt.Sprintf("process %d is not a process of this account that runs now; lmice processes --agents lists those an agent's shell started", pid)
	case codingAgent(p.Name, p.Path, p.Line) != "":
		return fmt.Sprintf("process %d (%s) is a coding agent itself; keeping it would keep everything it starts", pid, p.Name)
	case p.Started <= 0:
		return fmt.Sprintf("process %d's start time could not be read, so it cannot be told from a later process with its PID", pid)
	}
	if agent, _, _ := t.agentShellOf(pid); agent == "" {
		return fmt.Sprintf("process %d (%s) was not started by a coding agent's shell, so Attention does not raise it as left running; nothing to keep", pid, p.Name)
	}
	return ""
}

// keptOf is the entry that keeps pid: its own, or that of a process above
// it, each matched by its start time too and keepable now. The walk stops
// at the first coding agent: a kept shell never covers an agent's session
// started under it, nor what is above the agent.
func keptOf(t procTable, pid uint32, kept map[string]AgentKept) *AgentKept {
	if len(kept) == 0 {
		return nil
	}
	for _, p := range t.chain(pid) {
		if codingAgent(p.Name, p.Path, p.Line) != "" {
			return nil
		}
		if k, ok := kept[agentKeptKey(p.PID, p.Started)]; ok && keepable(t, p.PID) == "" {
			return &k
		}
	}
	return nil
}

// parseKeepArgs reads --keep PID or --keep-off PID, and --why TEXT.
func parseKeepArgs(rest []string) (pid uint32, off bool, why string, err error) {
	const usage = "lmice processes --keep PID [--why TEXT] -y, or --keep-off PID -y"
	seen := false
	for i := 0; i < len(rest); i++ {
		switch a := rest[i]; a {
		case "--keep", "--keep-off":
			if seen || i+1 >= len(rest) {
				return 0, false, "", cli.UsageError(usage)
			}
			n, convErr := strconv.ParseUint(rest[i+1], 10, 32)
			if convErr != nil || n == 0 {
				return 0, false, "", cli.UsageError(a + " takes a process id: " + usage)
			}
			pid, off, seen = uint32(n), a == "--keep-off", true
			i++
		case "--why":
			if i+1 >= len(rest) {
				return 0, false, "", cli.UsageError("--why takes a reason: " + usage)
			}
			why = rest[i+1]
			i++
		default:
			return 0, false, "", cli.UsageError("lmice processes --keep does not take " + a + ": " + usage)
		}
	}
	switch {
	case !seen:
		return 0, false, "", cli.UsageError(usage)
	case off && why != "":
		return 0, false, "", cli.UsageError("--why goes with --keep, not --keep-off")
	}
	return pid, off, agentKeptClean(why), nil
}

// agentKeptClean is text of the kept list as lmice shows it: no control
// characters or direction marks (cleanText), at most agentKeptWhyMax
// characters.
func agentKeptClean(s string) string {
	s = strings.TrimSpace(cleanText(s))
	if r := []rune(s); len(r) > agentKeptWhyMax {
		s = string(r[:agentKeptWhyMax])
	}
	return s
}

// agentKeeperUnknown is the keeper of a run whose parent had ended: an
// agent can start lmice detached, its variables taken away.
const agentKeeperUnknown = "an unknown caller (lmice's parent had ended)"

// agentKeeper names who runs lmice, "" for a person's own terminal: an
// agent above it in its processes first (its variables can be taken away,
// or a GUI's put in their place), the app's Terminal panel (where an agent
// can type too), the agent or GUI its variables name, or
// agentKeeperUnknown when nothing above lmice runs any more.
func agentKeeper(t procTable) string {
	self := uint32(os.Getpid())
	if agent, _, _ := t.agentShellOf(self); agent != "" {
		return agent
	}
	chain := t.chain(self)
	for _, p := range chain {
		if appHelper(p.Name, p.Line) {
			return "the app's Terminal panel"
		}
	}
	if who := cli.AgentShell(); who != "" {
		return who
	}
	if len(chain) == 1 {
		return agentKeeperUnknown
	}
	return ""
}

type processesKeepReport struct {
	Schema  string `json:"schema_version"`
	PID     uint32 `json:"pid"`
	Kept    bool   `json:"kept"`
	Changed bool   `json:"changed"`
	Message string `json:"message"`
}

// runProcessesKeep keeps a process an agent's shell started running, or
// takes that back.
func runProcessesKeep(opts cli.Options, out io.Writer) (err error) {
	pid, off, why, err := parseKeepArgs(opts.Rest)
	if err != nil {
		return err
	}
	t, err := agentProcessTable()
	if err != nil {
		return err
	}
	say := func(kept, changed bool, msg string) error {
		if opts.JSON {
			return cli.WriteJSON(out, processesKeepReport{processesKeepSchema, pid, kept, changed, fleetNamed(msg)})
		}
		_, err := fmt.Fprintln(out, fleetNamed(msg))
		return err
	}
	kept := readAgentKept()
	// Entries whose process has ended, or whose PID another process took,
	// are dropped.
	for key, k := range kept {
		if p, ok := t[k.PID]; !ok || p.Started != k.Started {
			delete(kept, key)
		}
	}
	if off {
		key := ""
		for k, e := range kept {
			if e.PID == pid {
				key = k
			}
		}
		if key == "" {
			return say(false, false, fmt.Sprintf("Process %d is not kept; nothing changed.", pid))
		}
		name := agentKeptClean(kept[key].Name)
		question := fmt.Sprintf("Stop keeping %s (process %d)? Attention warns again that it was left running; the process itself is not stopped", name, pid)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		defer func() { changes.RecordApproved("processes.keep-off", question, err) }()
		delete(kept, key)
		if err := writeAgentKept(kept); err != nil {
			return err
		}
		return say(false, true, fmt.Sprintf("%s (process %d) is no longer kept.", name, pid))
	}
	if why := keepable(t, pid); why != "" {
		return cli.UsageError(why)
	}
	p := t[pid]
	key := agentKeptKey(pid, p.Started)
	if _, there := kept[key]; there {
		return say(true, false, fmt.Sprintf("%s (process %d) is kept already; nothing changed.", agentKeptClean(p.Name), pid))
	}
	by := agentKeeper(t)
	name, question := keepQuestion(p, by)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("processes.keep", question, err) }()
	kept[key] = AgentKept{PID: pid, Started: p.Started, Name: name, At: time.Now().Unix(), Why: why, By: by}
	if err := writeAgentKept(kept); err != nil {
		return err
	}
	return say(true, true, fmt.Sprintf("%s (process %d) is kept running until it ends; lmice processes --keep-off %d -y takes that back.", name, pid, pid))
}

// keepQuestion is the name kept and the question --keep asks. The
// process's own name and command line are cleaned first: they could move
// the cursor or turn the text around, and a ? would end the plan's text
// (-n) before the keeper.
func keepQuestion(p procFact, by string) (string, string) {
	line := ""
	if p.Line != "" {
		line = ": " + strings.ReplaceAll(cleanText(commandStart(safeCommandLine(p.Line), 80)), "?", "")
	}
	keeper := ""
	if by != "" {
		keeper = ", kept by " + by
	}
	name := strings.ReplaceAll(agentKeptClean(p.Name), "?", "")
	return name, fmt.Sprintf("Keep %s (process %d, started %s)%s running%s? Attention then lists it as kept (info) instead of left running, until it ends; spinning a CPU core is still a warning", name, p.PID, time.Unix(p.Started, 0).Local().Format("2006-01-02 15:04"), line, keeper)
}

// agentKeptText says since when and by whom a process is kept, and why.
func agentKeptText(k AgentKept) string {
	s := "kept running since " + time.Unix(k.At, 0).Local().Format("2006-01-02 15:04")
	switch by := agentKeptClean(k.By); {
	case by == "":
	case strings.HasPrefix(by, "the "):
		s += " from " + by
	case by == agentKeeperUnknown:
		s += " by " + by
	default:
		s += " by " + by + "'s session"
	}
	if why := agentKeptClean(k.Why); why != "" {
		s += ": " + why
	}
	return s
}
