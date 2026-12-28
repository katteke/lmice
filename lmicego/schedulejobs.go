// lmice's recurring jobs on a Windows PC, as Task Scheduler tasks in its
// folder \LinuxMice\ (uninstall removes every task there): Attention every
// 30 minutes (lmice attention schedule) and lmice.exe's own update every day
// (lmice tools update schedule). Each runs as the signed-in user with the
// least rights (no administrator, no stored password: only while signed
// in), started by lmicew.exe beside lmice.exe so no window opens (it
// starts lmice.exe with a console that has no window, cmd/lmicew), one at
// a time, caught up when the PC was off. lmice schedules lists them.
package main

import (
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"strings"
	"time"
)

const (
	attentionTaskName   = `\LinuxMice\lmice attention`
	toolsUpdateTaskName = `\LinuxMice\lmice tools update`
)

// taskJob is one recurring job.
type taskJob struct {
	Name, About, Args string
	// Every is the repeat (PT30M); Daily runs it once a day at Start's
	// time instead.
	Every string
	Daily bool
	// LogonDelay starts it this long after each sign-in too (PT5M).
	LogonDelay string
	// Limit stops a run that takes longer (PT20M).
	Limit string
	// Network: only while the PC is on a network (an update).
	Network bool
	// Ask is the question that turns it on, Off the one that turns it off,
	// Action the change log's name for both (.on, .off appended).
	Ask, Off, Action string
	// Done is said once it is on.
	Done string
	// Switch is the command that turns it on or off (... on|off -y).
	Switch string
	// Notifies: it shows notifications, under lmice's own name
	// (toastAppSet), registered with it and taken off with it.
	Notifies bool
}

var attentionJob = taskJob{
	Name: attentionTaskName, Args: "attention notify", Switch: "lmice attention schedule", Notifies: true,
	About: "lmice attention notify: checks what needs you on this PC every 30 minutes, keeps every item that appears or is resolved in lmice attention log, and shows a notification for a new critical one. lmice attention schedule off -y removes this task.",
	Every: "PT30M", LogonDelay: "PT5M", Limit: "PT20M",
	Ask:    "Check what needs you on this PC every 30 minutes and 5 minutes after each sign-in, as this user (Task Scheduler, " + attentionTaskName + ", no administrator, no window): every item that appears or is resolved goes into lmice attention log, and a new critical one shows a notification, under the name lmice (registered for this user only: HKCU\\Software\\Classes\\AppUserModelId\\" + toastAppID + ")?",
	Off:    "Remove Attention's task (" + attentionTaskName + ") and lmice's name for notifications? Its logbook stays.",
	Action: "attention.schedule",
	Done:   "Attention runs every 30 minutes and after each sign-in; lmice attention log shows what it found, lmice attention checks now.",
}

var toolsUpdateJob = taskJob{
	Name: toolsUpdateTaskName, Args: "tools update --yes", Switch: "lmice tools update schedule",
	About: "lmice tools update: takes lmice.exe's newest signed build every day, checked before it is installed; nothing changes when it is current. lmice tools update schedule off -y removes this task.",
	Daily: true, LogonDelay: "PT15M", Limit: "PT30M", Network: true,
	Ask:    "Update lmice.exe every day at 12:00 and 15 minutes after each sign-in, as this user (Task Scheduler, " + toolsUpdateTaskName + ", no administrator, no window), from where it came from, each build's signature and checksum checked before it is installed?",
	Off:    "Remove the daily update's task (" + toolsUpdateTaskName + ")? lmice tools update -y still updates by hand.",
	Action: "tools.update.schedule",
	Done:   "lmice.exe updates itself every day at 12:00 and after each sign-in; lmice schedules shows when it last ran.",
}

// lmiceTaskXML is a job's task for this user (its SID) and lmice.exe (exe),
// its first run at start (yyyy-mm-ddThh:mm:ss, local time).
func lmiceTaskXML(j taskJob, sid, exe, start string) string {
	return taskXML(schedTask{
		About:      j.About,
		User:       sid,
		Start:      start,
		Every:      j.Every,
		Daily:      j.Daily,
		LogonDelay: j.LogonDelay,
		Limit:      j.Limit,
		Missed:     true,
		Network:    fmt.Sprint(j.Network),
		Command:    taskLauncher(exe),
		Args:       taskEscape(j.Args),
	})
}

// taskLauncherName is the program beside lmice.exe that lmice's tasks start
// lmice.exe through, with no window (cmd/lmicew). It replaced
// `conhost.exe --headless`, which detection rules read as a hidden window
// and proxy execution (docs/reference/microsoft-defender.md).
const taskLauncherName = "lmicew.exe"

// taskLauncher is lmicew.exe beside lmice.exe (exe, a Windows path).
func taskLauncher(exe string) string {
	return exe[:strings.LastIndexAny(exe, `\/`)+1] + taskLauncherName
}

// jobTaskUser is taskUser for a job's task: lmicew.exe must be beside
// lmice.exe, as an install since 2026-12-13 puts it, or the task could not
// start.
func jobTaskUser() (sid, exe string, err error) {
	if sid, exe, err = taskUser(); err != nil {
		return "", "", err
	}
	if _, serr := os.Stat(taskLauncher(exe)); serr != nil {
		return "", "", fmt.Errorf("%s, which starts lmice's tasks with no window, is not beside %s (%v); lmice tools update -y installs it with lmice.exe", taskLauncherName, exe, serr)
	}
	return sid, exe, nil
}

// switchTaskJob turns a job on (on: registered again, rewritten) or off
// (its task removed), after asking.
func switchTaskJob(opts cli.Options, j taskJob, words []string, out io.Writer) (err error) {
	if !platform.NativeWindows {
		return cli.UsageError("this schedule is a Task Scheduler task on a Windows PC; on Linux and macOS it is the whole lmice's (lmice schedules)")
	}
	if len(words) != 1 || words[0] != "on" && words[0] != "off" {
		return cli.UsageError("usage: " + j.Switch + " on|off -y")
	}
	on := words[0] == "on"
	question := j.Ask
	if !on {
		question = j.Off
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved(j.Action+"."+words[0], question, err) }()
	if !on {
		if err := taskRemove(j.Name); err != nil {
			return err
		}
		if j.Notifies {
			if err := toastAppSet(false); err != nil {
				fmt.Fprintln(out, "lmice's name for notifications stays registered:", err)
			}
		}
		_, err = fmt.Fprintf(out, "%s is off.\n", j.Name)
		return err
	}
	sid, exe, err := jobTaskUser()
	if err != nil {
		return err
	}
	start := time.Now().Add(2 * time.Minute)
	if j.Daily {
		start = time.Date(start.Year(), start.Month(), start.Day(), 12, 0, 0, 0, time.Local)
	}
	if err := taskAdd(j.Name, lmiceTaskXML(j, sid, exe, start.Format("2006-01-02T15:04:05")), false); err != nil {
		return err
	}
	if j.Notifies {
		// Without its name a notification still shows, as Windows
		// PowerShell's.
		if err := toastAppSet(true); err != nil {
			fmt.Fprintln(out, "Notifications show as Windows PowerShell's:", err)
		}
	}
	_, err = fmt.Fprintln(out, j.Done)
	return err
}
