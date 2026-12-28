package main

import (
	"encoding/json"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// noFleetChosen: no fleet chosen by an earlier test (run sets it, fleetWord
// alone does not reset it), and none left for a later one.
func noFleetChosen(t *testing.T) {
	reset := func() { chosenFleet, fleetScope.scoped, fleetScope.fleet = nil, false, nil }
	reset()
	t.Cleanup(reset)
}

// A PC's own scheduled jobs name no fleet (their tasks were made while it
// had one). Once it has two, they run in its own fleet; before, each was
// refused with exit 2 and Task Scheduler showed a success (found
// 2026-12-07: three days without Attention, setup save or lmice.exe's
// update on a laptop that had reached a server's fleet).
func TestOwnJobsRunInTheOwnFleet(t *testing.T) {
	newCompanies(t, "own", "acmefleet")
	noFleetChosen(t)
	for _, line := range []string{attentionJob.Args, toolsUpdateJob.Args, setupJob.Args, cleanTaskJob.Args} {
		args := strings.Fields(line)
		name, opts, err := cli.Parse(args)
		if err != nil {
			t.Fatal(err)
		}
		chosenFleet, fleetScope.scoped, fleetScope.fleet = nil, false, nil
		if _, _, _, err := fleetWord(args, name, opts); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		if chosenFleet == nil || chosenFleet.Name != "workfleet" || !fleetScope.scoped || fleetScope.fleet != nil {
			t.Fatalf("%s ran in %+v (scope %+v)", line, chosenFleet, fleetScope)
		}
	}
	// Typed by a person they still name the fleet, as every command.
	for _, line := range []string{"health", "setup", "attention", "tools update --yes -d kctl", "setup save --yes --in acmefleet"} {
		args := strings.Fields(line)
		name, opts, _ := cli.Parse(args)
		chosenFleet = nil
		_, _, _, err := fleetWord(args, name, opts)
		if line == "setup save --yes --in acmefleet" {
			if err != nil || chosenFleet == nil || chosenFleet.Name != "acmefleet" {
				t.Fatalf("%s: %v %+v", line, err, chosenFleet)
			}
			continue
		}
		if err == nil && (chosenFleet == nil || chosenFleet.Name != "workfleet") {
			// tools update -d kctl is refused later (not a device of it).
			t.Fatalf("%s was not refused: %+v", line, chosenFleet)
		}
	}
}

// A machine of reached fleets only: its own job reads no fleet.
func TestOwnJobsWithNoOwnFleet(t *testing.T) {
	newCompanies(t, "acmefleet", "workfleet")
	noFleetChosen(t)
	args := strings.Fields(setupJob.Args)
	name, opts, _ := cli.Parse(args)
	if _, _, _, err := fleetWord(args, name, opts); err != nil {
		t.Fatal(err)
	}
	if chosenFleet != nil || !fleetScope.scoped || fleetScope.fleet != nil {
		t.Fatalf("%+v %+v", chosenFleet, fleetScope)
	}
}

// In the own fleet, this PC's own Attention and its readers run here, each
// reader with the fleet's word; nothing is sent to another fleet.
func TestOwnFleetAttentionRunsHere(t *testing.T) {
	c := newCompanies(t, "own", "acmefleet")
	noFleetChosen(t)
	if got := strings.Join(attentionReaderArgs([]string{"health"}), " "); got != "health -o json" {
		t.Fatalf("no fleet named: %s", got)
	}
	old := attentionRun
	t.Cleanup(func() { attentionRun = old })
	// Attention runs its readers at the same time: one lock for the list.
	var asked [][]string
	var mu sync.Mutex
	attentionRun = func(args []string) ([]byte, error) {
		line := attentionReaderArgs(args)
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, line)
		return nil, errors.New("a test")
	}
	c.calls = nil
	if err := run([]string{"workfleet", "attention", "-o", "json"}, &strings.Builder{}); err != nil && err != cli.ErrFound {
		t.Fatal(err)
	}
	if len(c.calls) != 0 || len(asked) == 0 {
		t.Fatalf("ssh %v, readers %v", c.calls, asked)
	}
	for _, a := range asked {
		if a[0] != "workfleet" || a[len(a)-1] != "json" {
			t.Fatalf("a reader without the fleet's word: %v", a)
		}
	}
	// One the controller answers is still refused, never sent on.
	c.refused(t, "never sent to another fleet", "workfleet", "agents")
}

// lmice server join is this PC's own step, in whichever fleet the server
// is, and its administrator's step names no fleet.
func TestServerJoinStaysHere(t *testing.T) {
	newCompanies(t, "own", "acmefleet")
	noFleetChosen(t)
	for _, line := range []string{"server join --elevated C:/x/request.json", "acmefleet server join root@192.0.2.1", "workfleet server join root@192.0.2.1"} {
		args := strings.Fields(line)
		name, opts, err := cli.Parse(args)
		if err != nil {
			t.Fatal(err)
		}
		chosenFleet = nil
		_, name, opts, err = fleetWord(args, name, opts)
		if err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		if reachWanted(name, opts) || chosenFleet != nil && !fleetHere(name, opts) && chosenFleet.Kind == "reached" {
			t.Fatalf("%s would be sent to a fleet", line)
		}
	}
}

// A fleet's word before windows run leaves the script its own: its -n, -y
// and -d are the script's, as without the word.
func TestAFleetsWordKeepsWindowsRunsScriptItsOwn(t *testing.T) {
	newCompanies(t, "own", "acmefleet")
	noFleetChosen(t)
	for line, rest := range map[string][]string{
		"acmefleet windows run -d knode Get-Process -n x -y":      {"run", "Get-Process", "-n", "x", "-y"},
		"acmefleet windows run -d knode -- Get-ChildItem -d C:\\": {"run", "--", "Get-ChildItem", "-d", "C:\\"},
		"acmefleet windows -d knode run Get-Service -o json":      {"run", "Get-Service", "-o", "json"},
	} {
		args := strings.Fields(line)
		name, opts, err := cli.ParseExecAware(args)
		if err != nil {
			t.Fatal(err)
		}
		chosenFleet = nil
		_, name, opts, err = fleetWord(args, name, opts)
		if err != nil || name != "windows" || opts.DryRun || opts.Yes || opts.JSON || !slices.Equal(opts.Devices, []string{"knode"}) || !slices.Equal(opts.Rest, rest) {
			t.Errorf("%s: %s %+v %v", line, name, opts, err)
		}
	}
}

func TestJobRecordTask(t *testing.T) {
	for line, want := range map[string]string{
		"attention notify":                       attentionTaskName,
		"tools update --yes":                     toolsUpdateTaskName,
		"setup save --yes":                       setupJob.Name,
		"server backup pull --in company --yes":  pullTaskName,
		"server backup pull --yes":               pullTaskName,
		"server backup pull --in --yes":          "",
		"server backup pull -y":                  "",
		"setup save -y":                          "",
		"workfleet setup save --yes":             "",
		"attention":                              "",
		"server backup pull --in a --yes --more": "",
	} {
		if got := jobRecordTask(strings.Fields(line)); got != want {
			t.Fatalf("%q: %q, want %q", line, got, want)
		}
	}
}

// lmice.exe's own record decides how a job's last run ended; Task
// Scheduler's "success" may be conhost's (a task from before lmicew.exe).
func TestJobResultFromLmicesOwnRecord(t *testing.T) {
	asWindows(t, "")
	t.Setenv("LINUXMICE_HOLDS", filepath.Join(t.TempDir(), "holds.json"))
	ran := time.Date(2026, 12, 7, 12, 0, 0, 0, time.Local)
	last := ran.Format("2006-01-02 15:04")
	task := setupJob.Name
	// No record: unknown while the runs are older than this lmice.exe,
	// failed once one ran it after its install and it kept nothing.
	if got := jobResult(task, last, "success", ran.Add(time.Hour)); !strings.HasPrefix(got, "unknown (") {
		t.Fatalf("no record: %s", got)
	}
	if got := jobResult(task, last, "success", time.Time{}); !strings.HasPrefix(got, "unknown (") {
		t.Fatalf("no record, no install time: %s", got)
	}
	if got := jobResult(task, last, "success", ran.Add(-2*time.Hour)); !strings.HasPrefix(got, "failed (lmice.exe kept no result of any run since it was installed") {
		t.Fatalf("never started since the install: %s", got)
	}
	recordJobRun(strings.Fields(setupJob.Args), 2, cli.UsageError("this machine has 2 fleets"), ran.Add(time.Second))
	if got := jobResult(task, last, "success", ran.Add(-time.Hour)); got != "failed (lmice.exe exit 2: this machine has 2 fleets)" {
		t.Fatalf("exit 2: %s", got)
	}
	recordJobRun(strings.Fields(attentionJob.Args), 4, cli.ErrFound, ran.Add(time.Second))
	if got := jobResult(attentionJob.Name, last, "success", ran.Add(-time.Hour)); got != "success" {
		t.Fatalf("exit 4: %s", got)
	}
	recordJobRun(strings.Fields(setupJob.Args), 0, nil, ran.Add(time.Second))
	if got := jobResult(task, last, "success", ran.Add(-time.Hour)); got != "success" {
		t.Fatalf("exit 0: %s", got)
	}
	// Task Scheduler ran it again, and lmice.exe kept nothing of that run.
	if got := jobResult(task, ran.Add(24*time.Hour).Format("2006-01-02 15:04"), "success", ran.Add(-time.Hour)); !strings.HasPrefix(got, "failed (lmice.exe kept no result") {
		t.Fatalf("an older record: %s", got)
	}
	for _, s := range []string{"running", "stopped"} {
		if got := jobResult(task, last, s, ran.Add(-time.Hour)); got != s {
			t.Fatalf("%s: %s", s, got)
		}
	}
	if got := jobResult(`\LinuxMice\Restart sshd`, last, "success", ran.Add(-time.Hour)); got != "success" {
		t.Fatalf("not lmice's job: %s", got)
	}
	if got := jobResult(task, "", "", ran.Add(-time.Hour)); got != "" {
		t.Fatalf("never ran: %s", got)
	}
	raw, err := os.ReadFile(jobRecordPath(task))
	if err != nil || !strings.Contains(string(raw), `"exit": 0`) {
		t.Fatalf("%s %v", raw, err)
	}
	// A hand-typed line is no job's run.
	before := raw
	recordJobRun([]string{"setup", "save", "-y"}, 1, errors.New("x"), ran)
	if raw, _ := os.ReadFile(jobRecordPath(task)); string(raw) != string(before) {
		t.Fatal("a hand-typed line was kept as the job's")
	}
}

func TestSchedulesItems(t *testing.T) {
	r := SchedulesReport{Device: "pc", Status: "warn", Detail: "2 schedule(s), 2 on, 1 failed last time", Schedules: []Schedule{
		{Name: setupJob.Name, On: true, Last: "2026-12-07 12:00", LastResult: "failed (lmice.exe exit 2: x)"},
		{Name: attentionTaskName, On: true, Last: "2026-12-07 12:00", LastResult: "success"},
		{Name: toolsUpdateTaskName, On: false, Last: "2026-12-07 12:00", LastResult: "failed (0x1)"},
	}}
	raw, _ := json.Marshal(r)
	items, _, err := schedulesItems(raw)
	if err != nil || len(items) != 1 || items[0].Severity != "warn" || items[0].ID != "schedules:pc:task-failed:lmice setup save" || !strings.Contains(items[0].Title, "exit 2") {
		t.Fatalf("%v %+v", err, items)
	}
}

// lmice FLEET help CMD is CMD's own help, as lmice help CMD is.
func TestHelpAfterTheFleetWord(t *testing.T) {
	newCompanies(t, "own", "acmefleet")
	noFleetChosen(t)
	var out strings.Builder
	if err := run([]string{"workfleet", "help", "changes"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "lmice changes:") {
		t.Fatalf("not changes' help: %.200s", out.String())
	}
}

// A power change that is its tweak's way back closes the tweak (found
// 2026-12-07: the lid set to stay on and back to sleep minutes later still
// showed as a change from stock, its reason not recorded).
func TestPowerTweakUndone(t *testing.T) {
	newCompanies(t, "own")
	this := platform.DeviceName("")
	saveTweak(this, Tweak{Name: "power-lid", What: "plugged in, with its lid closed it stays on", Undo: "lmice power lid sleep -d " + this + " -y"}, "lmice power", true)
	if !powerTweakUndone(this, "power-lid", "lid sleep") || powerTweakUndone(this, "power-lid", "lid stay-on") || powerTweakUndone(this, "power-sleep", "lid sleep") {
		t.Fatal("the way back not told apart")
	}
	retireTweak(this, "power-lid", "undone", "lmice power")
	fleetFile, _ := fleetFilePath()
	if tweaks, err := loadTweaks(fleetFile, this); err != nil || len(tweaks) != 0 {
		t.Fatalf("still a tweak: %+v %v", tweaks, err)
	}
}
