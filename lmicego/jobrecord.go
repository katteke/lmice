// How lmice's own Task Scheduler jobs on a Windows PC really ended. A task
// registered before 2026-12-13 starts lmice.exe through conhost.exe
// --headless, which ends with 0 whatever lmice.exe ended with, so Task
// Scheduler shows every run as a success; one registered since starts it
// through lmicew.exe (schedulejobs.go), which ends with lmice.exe's own
// code. Either way lmice.exe keeps each job's last run itself, in its state
// folder (jobs\NAME.json), and lmice schedules (and so Attention) reads
// that instead.
package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/platform"
)

// jobRecord is one job's last run, as lmice.exe ended it.
type jobRecord struct {
	Task  string `json:"task"`
	At    string `json:"at"`
	Exit  int    `json:"exit"`
	Error string `json:"error,omitempty"`
}

// jobRecordTask is the task whose command line args are (as Task Scheduler
// starts lmice.exe with them, word for word), "" when they are no job's.
func jobRecordTask(args []string) string {
	line := strings.Join(args, " ")
	for _, j := range []taskJob{attentionJob, toolsUpdateJob, setupJob, cleanTaskJob} {
		if line == j.Args {
			return j.Name
		}
	}
	// The head's pull (serverbackup.go), as pullTaskArgs writes it: with
	// the reached fleet's name on a machine of several fleets.
	if line == "server backup pull --yes" {
		return pullTaskName
	}
	if name, ok := strings.CutPrefix(line, "server backup pull --in "); ok {
		if name, ok = strings.CutSuffix(name, " --yes"); ok && name != "" && !strings.Contains(name, " ") {
			return pullTaskName
		}
	}
	return ""
}

// jobRecordPath is the record of task (its name without the folder).
func jobRecordPath(task string) string {
	leaf := task[strings.LastIndex(task, `\`)+1:]
	leaf = strings.NewReplacer(" ", "-", "/", "-", ":", "-").Replace(leaf)
	return filepath.Join(filepath.Dir(holdsPath()), "jobs", leaf+".json")
}

// recordJobRun keeps how a job's run ended, on a Windows PC; nothing for a
// command line that is no job's. A record that cannot be written changes
// nothing of the run.
func recordJobRun(args []string, code int, err error, now time.Time) {
	if !platform.NativeWindows {
		return
	}
	task := jobRecordTask(args)
	if task == "" {
		return
	}
	r := jobRecord{Task: task, At: now.Format(time.RFC3339), Exit: code}
	if err != nil && code != 0 && code != 4 {
		r.Error = err.Error()
		if len(r.Error) > 400 {
			r.Error = r.Error[:400] + "..."
		}
	}
	raw, merr := json.MarshalIndent(r, "", "  ")
	if merr != nil {
		return
	}
	path := jobRecordPath(task)
	if os.MkdirAll(filepath.Dir(path), 0o700) != nil {
		return
	}
	tmp := path + ".tmp"
	if os.WriteFile(tmp, append(raw, '\n'), 0o600) == nil {
		_ = os.Rename(tmp, path)
	}
}

// readJobRecord is task's last record, false when it has none.
func readJobRecord(task string) (jobRecord, bool) {
	raw, err := os.ReadFile(jobRecordPath(task))
	if err != nil {
		return jobRecord{}, false
	}
	var r jobRecord
	if json.Unmarshal(raw, &r) != nil || r.At == "" {
		return jobRecord{}, false
	}
	return r, true
}

// exeInstalled is when this lmice.exe was written (its install or update),
// zero when it cannot be told.
func exeInstalled() time.Time {
	exe, err := os.Executable()
	if err != nil {
		return time.Time{}
	}
	info, err := os.Stat(exe)
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

// jobRecordTasks are the tasks lmice.exe keeps a record for.
func jobRecordTasks() []string {
	return []string{attentionJob.Name, toolsUpdateJob.Name, setupJob.Name, cleanTaskJob.Name, pullTaskName}
}

// jobResult is a task's last result from lmice.exe's own record, given
// Task Scheduler's last run (last, yyyy-mm-dd hh:mm, local time), what
// Task Scheduler said and when this lmice.exe was installed: Task
// Scheduler's word stands for a task lmice keeps no record of, for one that
// never ran, and while it runs.
func jobResult(task, last, scheduler string, installed time.Time) string {
	if !slices.Contains(jobRecordTasks(), task) || last == "" || scheduler == "running" || scheduler == "stopped" {
		return scheduler
	}
	ran, err := time.ParseInLocation("2006-01-02 15:04", last, time.Local)
	if err != nil {
		return scheduler
	}
	r, ok := readJobRecord(task)
	if !ok {
		if installed.IsZero() || ran.Before(installed.Add(time.Minute)) {
			// None yet: an lmice.exe that kept no record ran it.
			return "unknown (lmice.exe keeps its own result from its next run; a task registered before 2026-12-13 shows conhost's exit, not lmice.exe's)"
		}
		// Run by Task Scheduler since this lmice.exe was installed, and
		// never kept: lmice.exe does not start (moved, missing) or is
		// stopped every time.
		return "failed (lmice.exe kept no result of any run since it was installed " + installed.Format("2006-01-02 15:04") + "; run the task's command by hand to see why)"
	}
	at, perr := time.Parse(time.RFC3339, r.At)
	if perr != nil || at.Before(ran.Add(-time.Minute)) {
		// Task Scheduler started it, and lmice.exe kept nothing of that
		// run: it did not start, was stopped, or is older than this record.
		return "failed (lmice.exe kept no result of this run; run the task's command by hand to see why)"
	}
	if r.Exit != 0 && r.Exit != 4 {
		why := r.Error
		if why == "" {
			why = "no message"
		}
		return "failed (lmice.exe exit " + strconv.Itoa(r.Exit) + ": " + why + ")"
	}
	return "success"
}
