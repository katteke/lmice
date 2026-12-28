package main

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// schedulesFromLinux is a Linux controller whose fleet list has a Linux
// device, a native Windows PC and an offline one; the PC's SSH command is a
// stand-in that keeps its arguments and the script on its stdin and prints
// answer, so nothing reaches a device.
func schedulesFromLinux(t *testing.T, answer string) (log string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the SSH stand-in is a shell script")
	}
	asRead(t)
	old := platform.NativeWindows
	platform.NativeWindows = false
	t.Cleanup(func() { platform.NativeWindows = old })
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	t.Setenv("LMICE_FLEET", "")
	log = filepath.Join(home, "ssh.log")
	if err := os.WriteFile(filepath.Join(home, "answer"), []byte(answer), 0o644); err != nil {
		t.Fatal(err)
	}
	ssh := filepath.Join(home, "ssh")
	stand := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > '" + log + "'; cat > '" + log + ".stdin'\ncat '" + filepath.Join(home, "answer") + "'\n"
	if err := os.WriteFile(ssh, []byte(stand), 0o755); err != nil {
		t.Fatal(err)
	}
	useFleetList(t, `{"this_device": "here", "machines": [`+
		`{"id": "here", "kind": "device", "windows": false, "ssh": ["false"]},`+
		`{"id": "box", "kind": "device", "windows": false, "ssh": ["false"]},`+
		`{"id": "pc", "kind": "device", "windows": true, "ssh": ["`+ssh+`", "alex@192.0.2.10"]},`+
		`{"id": "gone", "kind": "device", "windows": true, "ssh": ["`+ssh+`", "alex@192.0.2.11"], "offline": "DESKTOP-9 is offline (Tailscale; last seen 2026-11-01)"}]}`)
	return log
}

// The Linux lmice reads a native Windows device's Task Scheduler tasks with
// lmice.exe's own script, sent over the device's SSH to Windows PowerShell
// on its stdin, in the same report (linuxmice.schedules.v1).
func TestSchedulesReadsAWindowsDeviceFromLinux(t *testing.T) {
	log := schedulesFromLinux(t, `[{"name":"\\LinuxMice\\lmice attention","about":"x","on":true,"next":"2026-12-05 16:30","last":"2026-12-05 16:00","last_result":"success"}]`)
	var out strings.Builder
	if err := run([]string{"schedules", "-d", "pc", "-o", "json"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	var r SchedulesReport
	if err := json.Unmarshal([]byte(out.String()), &r); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	if r.SchemaVersion != schedulesSchema || r.Device != "pc" || r.Status != "ok" || len(r.Schedules) != 1 || r.Schedules[0].Switch != "lmice attention schedule" {
		t.Fatalf("%+v", r)
	}
	args, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if want := "alex@192.0.2.10\n" + strings.Join(powershellArgv(), "\n") + "\n"; string(args) != want {
		t.Fatalf("ssh was started with %q, want %q", args, want)
	}
	script, err := os.ReadFile(log + ".stdin")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), `Get-ScheduledTask -TaskPath '\LinuxMice\'`) {
		t.Fatalf("the script handed over: %s", script)
	}
	if why := powershellStdinRefusal(schedulesWindowsScript); why != "" {
		t.Fatal(why)
	}
	// An offline PC is not tried, and says why.
	out.Reset()
	if err := run([]string{"schedules", "-d", "gone"}, &out); err != nil || !strings.Contains(out.String(), "gone: could not read") || !strings.Contains(out.String(), "offline") {
		t.Fatalf("%v: %s", err, out.String())
	}
}

// lmice schedules answers as the Linux lmice's Rust part did: the goldens
// in testdata/schedules are its output for the same answers of the timers
// script (a device's thirteen timers; four made-up ones, one failed, one
// not lmice's, one off, with linger off and the module schedules a fresh
// device has off left out of "not set up here"; a name the fleet does not
// know).
func TestSchedulesAnswersAsTheRustPartDid(t *testing.T) {
	setTestHome(t, t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("LMICE_FLEET", "")
	fleet := &toolsFleet{this: "box1", loaded: true, machines: []Machine{{ID: "box1", Kind: "device"}}}
	for _, c := range []struct{ golden, answer, device string }{
		{"plain.txt", "timers.txt", "box1"},
		{"plain.json", "timers.txt", "box1"},
		{"linger.txt", "linger-timers.txt", "box1"},
		{"linger.json", "linger-timers.txt", "box1"},
		{"unknown.txt", "", "nosuch"},
		{"unknown.json", "", "nosuch"},
	} {
		t.Run(c.golden, func(t *testing.T) {
			report := deviceSchedules(fleet, c.device)
			if c.answer != "" {
				raw, err := os.ReadFile(filepath.Join("testdata", "schedules", c.answer))
				if err != nil {
					t.Fatal(err)
				}
				report = parseTimers(c.device, string(raw))
			}
			var got strings.Builder
			if err := writeSchedules(cli.Options{JSON: strings.HasSuffix(c.golden, ".json")}, report, &got); err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(filepath.Join("testdata", "schedules", c.golden))
			if err != nil {
				t.Fatal(err)
			}
			if got.String() != string(want) {
				t.Errorf("got:\n%s\nwant:\n%s", got.String(), want)
			}
		})
	}
}

// A server lists LinuxMice's timers and those of the projects that own
// part of it, each marked; a project or prefix that is not a plain word
// never reaches the script. systemctl is a stand-in.
func TestSchedulesOfAServerMarkTheirProject(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the systemctl stand-in is a shell script")
	}
	dir := t.TempDir()
	fake := "#!/bin/sh\ncase \"$1\" in\n  list-unit-files) printf 'lmice-harden.timer enabled enabled\\nwebapps-backup.timer enabled enabled\\napt-daily.timer enabled enabled\\n' ;;\n  is-enabled) exit 0 ;;\n  show) case \"$4\" in Unit) echo \"${2%.timer}.service\" ;; Description) echo \"Backup of $2\" ;; Result) echo success ;; LastTriggerUSec) echo 'Tue 2026-11-03 07:00 UTC' ;; *) echo ;; esac ;;\nesac\n"
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	script := serverTimersScript([]Owner{{Project: "webapps", Prefix: []string{"webapps", "/srv/webapps"}}, {Project: "x; reboot", Prefix: []string{"apt"}}})
	if strings.Contains(script, "reboot") || strings.Contains(script, "/srv/webapps*") {
		t.Fatal(script)
	}
	out, err := exec.Command("sh", "-c", script).Output()
	if err != nil {
		t.Fatal(err)
	}
	r := parseTimers("vps1", string(out))
	if len(r.Schedules) != 2 || r.Schedules[0].Name != "harden" || r.Schedules[0].About != "Backup of lmice-harden.service" ||
		r.Schedules[1].Name != "webapps-backup" || r.Schedules[1].About != "Backup of webapps-backup.service [webapps]" || !r.Schedules[0].On || !r.Schedules[1].On {
		t.Fatalf("%+v", r.Schedules)
	}
	r.Server = true
	if strings.Contains(timersText(r), "not set up here") {
		t.Fatal(timersText(r))
	}
}

// on|off asks first (-n changes nothing), runs the job's own schedule
// on|off through lmice with --yes, its "yes:" and "audit:" lines left out,
// and records the change; a name lmice does not switch is refused after
// the question, as before; a missing name and a word it does not know are
// usage errors.
func TestSchedulesSwitchRunsTheJobsOwnCommand(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "events.jsonl"))
	var asked [][]string
	old := schedulesSwitchRun
	t.Cleanup(func() { schedulesSwitchRun, cli.PendingPlan = old, nil })
	schedulesSwitchRun = func(args []string) (string, error) {
		asked = append(asked, args)
		return "yes: approved\nthe tests schedule is off on box\naudit: recorded\n", nil
	}
	var out strings.Builder
	if err := fleetSchedules(cli.Options{DryRun: true, Devices: []string{"box"}, Rest: []string{"off", "tests"}}, &out); err != cli.ErrPlanned || len(asked) != 0 {
		t.Fatalf("-n: %v %v", err, asked)
	}
	if err := fleetSchedules(cli.Options{Yes: true, JSON: true, Devices: []string{"box"}, Rest: []string{"off", "tests"}}, &out); err != nil {
		t.Fatal(err)
	}
	if want := [][]string{{"--yes", "tests", "schedule", "off", "--device", "box"}}; !slices.EqualFunc(asked, want, slices.Equal) {
		t.Fatalf("ran %q", asked)
	}
	if want := "{\n  \"schema_version\": \"linuxmice.message.v1\",\n  \"detail\": \"the tests schedule is off on box\"\n}\n"; out.String() != want {
		t.Fatalf("%q", out.String())
	}
	log, err := os.ReadFile(filepath.Join(home, "events.jsonl"))
	if err != nil || !strings.Contains(string(log), `"action":"schedules.off"`) || !strings.Contains(string(log), "Turn the tests schedule off on box?") {
		t.Fatalf("%v: %s", err, log)
	}
	if err := fleetSchedules(cli.Options{Yes: true, Rest: []string{"on", "rm"}}, &out); err == nil || cli.ExitCode(err) != 1 || !strings.HasPrefix(err.Error(), "rm is not a schedule lmice switches; these are: attention, backups") {
		t.Fatalf("%v", err)
	}
	// A name that is no schedule is refused before the question: no plan
	// for it, and nothing in the change log.
	before, _ := os.ReadFile(filepath.Join(home, "events.jsonl"))
	if err := fleetSchedules(cli.Options{DryRun: true, Rest: []string{"on", "bogus"}}, &out); err == nil || cli.ExitCode(err) != 1 || !strings.HasPrefix(err.Error(), "bogus is not a schedule lmice switches") {
		t.Fatalf("%v", err)
	}
	if after, _ := os.ReadFile(filepath.Join(home, "events.jsonl")); len(after) != len(before) {
		t.Fatalf("a refused name was recorded: %s", after[len(before):])
	}
	for _, rest := range [][]string{{"on"}, {"bogus"}, {"on", "a", "b"}} {
		if err := fleetSchedules(cli.Options{Rest: rest}, &out); cli.ExitCode(err) != 2 {
			t.Errorf("%v: %v", rest, err)
		}
	}
	if err := fleetSchedules(cli.Options{Rest: []string{"on"}}, &out); err.Error() != "name the job: lmice schedules on NAME (attention, backups, github, tests, fleet or https)" {
		t.Fatal(err)
	}
	if err := fleetSchedules(cli.Options{Fleet: true}, &out); cli.ExitCode(err) != 2 {
		t.Fatal(err)
	}
	if len(asked) != 1 {
		t.Fatalf("ran %q", asked)
	}
}

// A job that moves data is not turned on with a device that keeps its data
// at either end, -n included, before the question; turning it off, and a
// job that moves nothing, are asked as any other.
func TestSchedulesKeepsADevicesDataOnIt(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LINUXMICE_DATA_CONFIG", filepath.Join(t.TempDir(), "none.toml"))
	fleet := filepath.Join(home, "fleet")
	os.MkdirAll(fleet, 0o755)
	os.WriteFile(filepath.Join(fleet, "t.toml"), []byte("[fleet]\nname = \"t\"\n\n[[device]]\nname = \"laptop\"\ndata = \"local\"\n\n[[device]]\nname = \"box\"\n"), 0o644)
	t.Setenv("LMICE_FLEET", fleet)
	t.Cleanup(func() { cli.PendingPlan = nil })
	err := fleetSchedules(cli.Options{DryRun: true, Devices: []string{"laptop"}, Rest: []string{"on", "backups"}}, &strings.Builder{})
	if err == nil || cli.ExitCode(err) != 1 || err.Error() != "laptop keeps its data on it (data = \"local\" in the fleet file): `lmice backups schedule` turns on a timer that copies data between devices, so it is not turned on with laptop at either end. Nothing was read or copied. lmice still manages laptop: lmice health -d laptop, lmice inventory -d laptop, lmice services -d laptop, lmice tweaks -d laptop" {
		t.Fatalf("%v", err)
	}
	for _, rest := range [][]string{{"off", "backups"}, {"on", "tests"}} {
		if err := fleetSchedules(cli.Options{DryRun: true, Devices: []string{"laptop"}, Rest: rest}, &strings.Builder{}); err != cli.ErrPlanned {
			t.Errorf("%v: %v", rest, err)
		}
	}
	if err := fleetSchedules(cli.Options{DryRun: true, Devices: []string{"box"}, Rest: []string{"on", "github"}}, &strings.Builder{}); err != cli.ErrPlanned {
		t.Errorf("box: %v", err)
	}
}

// Each job's task reads as Task Scheduler's XML: this user, least rights,
// no window (lmicew.exe beside lmice.exe), the job's words, its
// repeat or its daily run, and after each sign-in.
func TestTheRecurringJobsAreTaskSchedulerTasks(t *testing.T) {
	for _, j := range []taskJob{attentionJob, toolsUpdateJob} {
		raw := lmiceTaskXML(j, "S-1-5-21-1", `C:\Users\a&b\lmice.exe`, "2026-11-26T12:00:00")
		var task struct {
			Repeat  string `xml:"Triggers>TimeTrigger>Repetition>Interval"`
			Days    int    `xml:"Triggers>CalendarTrigger>ScheduleByDay>DaysInterval"`
			Logon   string `xml:"Triggers>LogonTrigger>Delay"`
			User    string `xml:"Principals>Principal>UserId"`
			Level   string `xml:"Principals>Principal>RunLevel"`
			Logon2  string `xml:"Principals>Principal>LogonType"`
			Command string `xml:"Actions>Exec>Command"`
			Args    string `xml:"Actions>Exec>Arguments"`
			Many    string `xml:"Settings>MultipleInstancesPolicy"`
		}
		// Go's XML reader takes UTF-8; the file goes to schtasks as UTF-16.
		if err := xml.Unmarshal([]byte(strings.Replace(raw, `encoding="UTF-16"`, `encoding="UTF-8"`, 1)), &task); err != nil {
			t.Fatalf("%s: %v", j.Name, err)
		}
		if task.User != "S-1-5-21-1" || task.Level != "LeastPrivilege" || task.Logon2 != "InteractiveToken" || task.Many != "IgnoreNew" || task.Logon == "" {
			t.Errorf("%s: %+v", j.Name, task)
		}
		if task.Command != `C:\Users\a&b\lmicew.exe` || task.Args != j.Args {
			t.Errorf("%s: %s %s", j.Name, task.Command, task.Args)
		}
		if j.Daily != (task.Days == 1) || !j.Daily && task.Repeat != "PT30M" {
			t.Errorf("%s: repeat %q, days %d", j.Name, task.Repeat, task.Days)
		}
		if !strings.HasPrefix(j.Name, `\LinuxMice\`) {
			t.Errorf("%s is not in lmice's folder, which uninstall clears", j.Name)
		}
	}
}

func TestAScheduleIsAWindowsTask(t *testing.T) {
	old := platform.NativeWindows
	platform.NativeWindows = false
	t.Cleanup(func() { platform.NativeWindows = old })
	if err := switchTaskJob(cli.Options{Yes: true}, attentionJob, []string{"on"}, &strings.Builder{}); cli.ExitCode(err) != 2 {
		t.Fatalf("not Windows: %v", err)
	}
	platform.NativeWindows = true
	if err := switchTaskJob(cli.Options{Yes: true}, attentionJob, []string{"maybe"}, &strings.Builder{}); cli.ExitCode(err) != 2 {
		t.Fatalf("a word not on or off: %v", err)
	}
}

// An item is new once and resolved once it is gone two runs in a row; a
// reader that could not be asked keeps its items.
func TestAttentionNotifyWritesWhatAppearedAndWhatWasResolved(t *testing.T) {
	ok := []AttentionSource{{Name: "deps", Status: "ok"}, {Name: "health", Status: "ok"}}
	run := func(open map[string]attentionOpen, at int64, sources []AttentionSource, items ...AttentionItem) ([]attentionEvent, map[string]attentionOpen) {
		return attentionDiff(open, AttentionReport{GeneratedAt: at, Sources: sources, Items: items})
	}
	flaw := AttentionItem{ID: "deps:pc:vulnerability", Severity: "warn", Title: "pc: a flaw"}
	events, open := run(map[string]attentionOpen{}, 100, ok, flaw)
	if len(events) != 1 || events[0].Kind != "new" || open[flaw.ID].Since != 100 {
		t.Fatalf("%+v %+v", events, open)
	}
	if events, open = run(open, 200, ok, flaw); len(events) != 0 || open[flaw.ID].Since != 100 {
		t.Fatalf("seen again: %+v", events)
	}
	if events, open = run(open, 300, ok); len(events) != 0 || open[flaw.ID].Missed != 1 {
		t.Fatalf("gone once: %+v %+v", events, open)
	}
	unread := []AttentionSource{{Name: "deps", Status: "error"}}
	if events, open = run(open, 400, unread); len(events) != 0 || open[flaw.ID].Missed != 1 {
		t.Fatalf("its reader unread: %+v %+v", events, open)
	}
	if events, open = run(open, 500, ok); len(events) != 1 || events[0].Kind != "resolved" || len(open) != 0 {
		t.Fatalf("gone twice: %+v %+v", events, open)
	}
}

func TestSchedulesReadsTaskSchedulersAnswer(t *testing.T) {
	r := schedulesReport("pc", ran{Started: true, Stdout: `[{"name":"\\LinuxMice\\lmice attention","about":"x","on":true,"next":"2026-11-26 16:30","last":"2026-11-26 16:00","last_result":"success"},{"name":"\\LinuxMice\\lmice tools update","on":true,"last_result":"failed (0x1)"}]`})
	if r.Status != "warn" || len(r.Schedules) != 2 || r.Schedules[0].Switch != "lmice attention schedule" || !r.Schedules[0].Switchable {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(schedulesText(r), "1 failed last time") {
		t.Fatal(schedulesText(r))
	}
	if r := schedulesReport("pc", ran{Started: true, Code: 1, Stderr: "Access denied"}); r.Status != "error" || r.Detail != "Access denied" {
		t.Fatalf("%+v", r)
	}
}

// The notification's text reaches PowerShell as plain ASCII and as XML
// text, never as a command.
func TestTheNotificationsTextIsData(t *testing.T) {
	script := toastScript("lmice: needs you", `pc: an administrator "x' & <y> was added é`)
	if powershellStdinRefusal(script) != "" {
		t.Fatal(powershellStdinRefusal(script))
	}
	if strings.Contains(script, "<y>") || !strings.Contains(script, "&lt;y&gt;") {
		t.Fatal(script)
	}
}

// A wrong word names the command to use; lmice schedules reads this PC
// alone and says so for --fleet; Attention's exit 4 is cli.ErrFound itself, so
// main prints no "error:" line after the answer.
func TestSchedulesRefusalsNameTheCommand(t *testing.T) {
	err := switchTaskJob(cli.Options{Yes: true}, attentionJob, []string{"maybe"}, &strings.Builder{})
	if old := platform.NativeWindows; !old {
		platform.NativeWindows = true
		t.Cleanup(func() { platform.NativeWindows = old })
		err = switchTaskJob(cli.Options{Yes: true}, attentionJob, []string{"maybe"}, &strings.Builder{})
	}
	if cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "lmice attention schedule on|off -y") {
		t.Fatalf("%v", err)
	}
	if err := runSchedules(cli.Options{Fleet: true}, &strings.Builder{}); cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "--fleet") {
		t.Fatalf("--fleet: %v", err)
	}
}

// An open item that turns critical is raised once, and a title's control
// characters never reach PowerShell as a line end.
func TestAttentionRaisesAnItemThatTurnsCritical(t *testing.T) {
	ok := []AttentionSource{{Name: "intrusion", Status: "ok"}}
	item := AttentionItem{ID: "intrusion:pc:x", Severity: "warn", Title: "pc: x"}
	_, open := attentionDiff(map[string]attentionOpen{}, AttentionReport{GeneratedAt: 1, Sources: ok, Items: []AttentionItem{item}})
	item.Severity = "critical"
	events, open := attentionDiff(open, AttentionReport{GeneratedAt: 2, Sources: ok, Items: []AttentionItem{item}})
	if len(events) != 1 || events[0].Kind != "raised" || open[item.ID].Since != 1 {
		t.Fatalf("%+v %+v", events, open)
	}
	if events, _ := attentionDiff(open, AttentionReport{GeneratedAt: 3, Sources: ok, Items: []AttentionItem{item}}); len(events) != 0 {
		t.Fatalf("raised again: %+v", events)
	}
	if script := toastScript("a\rb", "c\r\rd\x00e"); strings.ContainsAny(script[strings.Index(script, "LoadXml"):], "\r\x00") {
		t.Fatalf("a control character reached the script: %q", script)
	}
}

// Notifications go under lmice's own name once it is registered, else as
// Windows PowerShell's; the scripts that write and take off that name, the
// user's own key alone, reach PowerShell as plain text.
func TestNotificationsUseLmicesOwnName(t *testing.T) {
	script := toastScript("t", "b")
	if !strings.Contains(script, "$app = '"+toastAppID+"'") || !strings.Contains(script, `WindowsPowerShell\v1.0\powershell.exe`) {
		t.Fatal(script)
	}
	for _, s := range []string{toastAppOn, toastAppOff} {
		if why := powershellStdinRefusal(s); why != "" || !strings.Contains(s, `HKCU:\Software\Classes\AppUserModelId\LinuxMice.lmice`) || strings.Contains(s, "HKLM") {
			t.Fatalf("%q: %s", s, why)
		}
	}
	if !attentionJob.Notifies || toolsUpdateJob.Notifies || !strings.Contains(attentionJob.Ask, toastAppID) {
		t.Fatal("only Attention's task registers the name, and its question says so")
	}
}

// A switch is one record in the change log: the job's own (what it wrote,
// who started it), not a second one of lmice schedules; a run that ends
// before the job records anything is recorded once, with its reason; -n
// records nothing.
func TestSchedulesSwitchIsRecordedOnce(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	logPath := filepath.Join(home, "events.jsonl")
	t.Setenv("LINUXMICE_AUDIT_LOG", logPath)
	t.Setenv("USER", "someone")
	t.Setenv("CLAUDECODE", "1")
	old := schedulesSwitchRun
	t.Cleanup(func() { schedulesSwitchRun, cli.PendingPlan = old, nil })
	// The job's own lmice: records its change as lmice does, or fails
	// before it records anything.
	var fail, failRecorded bool
	schedulesSwitchRun = func(args []string) (string, error) {
		if fail && !failRecorded {
			return "lmice: tests: no such command", errors.New("exit status 2")
		}
		var failure error
		if fail {
			failure = errors.New("the timer would not start")
		}
		if err := changes.Append(logPath, args[1]+".schedule."+args[3], changes.Command(args), "Turn lmice-"+args[1]+".timer "+args[3]+"?", "", failure, time.Now()); err != nil {
			t.Fatal(err)
		}
		if fail {
			return "the timer would not start", errors.New("exit status 1")
		}
		return "the tests schedule is " + args[3], nil
	}
	// The records, newest first.
	records := func() []LoggedChange {
		raw, _ := os.ReadFile(logPath)
		lines := changeLines(string(raw))
		r, _ := parseChangeLines("here", lines, len(lines)+1, true)
		slices.Reverse(r)
		return r
	}
	var out strings.Builder
	if err := fleetSchedules(cli.Options{DryRun: true, Rest: []string{"on", "tests"}}, &out); err != cli.ErrPlanned || len(records()) != 0 {
		t.Fatalf("-n: %v %+v", err, records())
	}
	if err := fleetSchedules(cli.Options{Yes: true, Rest: []string{"on", "tests"}}, &out); err != nil {
		t.Fatal(err)
	}
	if r := records(); len(r) != 1 || r[0].Action != "tests.schedule.on" || r[0].Outcome != "success" || r[0].Command != "lmice tests schedule on" || r[0].User != "someone" || r[0].Via != "claude" {
		t.Fatalf("on: %+v", r)
	}
	fail = true
	if err := fleetSchedules(cli.Options{Yes: true, Rest: []string{"off", "tests"}}, &out); err == nil || err.Error() != "lmice: tests: no such command" {
		t.Fatal(err)
	}
	if r := records(); len(r) != 2 || r[0].Action != "schedules.off" || r[0].Outcome != "failure" || r[0].Error != "lmice: tests: no such command" || r[0].Change != "Turn the tests schedule off?" || r[0].User != "someone" {
		t.Fatalf("failed before its record: %+v", r)
	}
	failRecorded = true
	if err := fleetSchedules(cli.Options{Yes: true, Rest: []string{"off", "tests"}}, &out); err == nil {
		t.Fatal("no error")
	}
	if r := records(); len(r) != 3 || r[0].Action != "tests.schedule.off" || r[0].Outcome != "failure" || r[0].Error != "the timer would not start" {
		t.Fatalf("failed after its record: %+v", r)
	}
}

func TestSchedulesLaunchAgentSwitchableAndToggle(t *testing.T) {
	r := parseTimers("mac1", "timer=custom-pull|1|||success|launchd agent com.linuxmice.custom-pull\n")
	if len(r.Schedules) != 1 || !r.Schedules[0].Switchable || !r.Schedules[0].On || r.Schedules[0].Name != "custom-pull" {
		t.Fatalf("parseTimers: %+v", r.Schedules)
	}
	rOff := parseTimers("mac1", "timer=custom-pull|0||||launchd agent com.linuxmice.custom-pull\n")
	if len(rOff.Schedules) != 1 || !rOff.Schedules[0].Switchable || rOff.Schedules[0].On {
		t.Fatalf("parseTimers off: %+v", rOff.Schedules)
	}

	home := t.TempDir()
	setTestHome(t, home)
	logPath := filepath.Join(home, "events.jsonl")
	t.Setenv("LINUXMICE_AUDIT_LOG", logPath)
	old := launchAgentRun
	t.Cleanup(func() { launchAgentRun, cli.PendingPlan = old, nil })
	var ran []string
	launchAgentRun = func(config, device, script string) (bool, string, error) {
		if device != "mac1" {
			return false, "", nil
		}
		if strings.Contains(script, "echo found") {
			if strings.Contains(script, "com.linuxmice.custom-pull.plist") {
				return true, "found\n", nil
			}
			return true, "", nil
		}
		ran = append(ran, script)
		if strings.Contains(script, "launchctl disable") {
			return true, "the custom-pull schedule is off (launchd agent com.linuxmice.custom-pull disabled)\n", nil
		}
		return true, "the custom-pull schedule is on (launchd agent com.linuxmice.custom-pull enabled)\n", nil
	}

	var out strings.Builder
	// Unknown schedule on the Mac still returns the standard refusal.
	if err := fleetSchedules(cli.Options{DryRun: true, Devices: []string{"mac1"}, Rest: []string{"off", "bogus"}}, &out); err == nil || !strings.HasPrefix(err.Error(), "bogus is not a schedule lmice switches") {
		t.Fatalf("bogus: %v", err)
	}
	// Dry run asks and runs no toggle script.
	if err := fleetSchedules(cli.Options{DryRun: true, Devices: []string{"mac1"}, Rest: []string{"off", "custom-pull"}}, &out); err != cli.ErrPlanned || len(ran) != 0 {
		t.Fatalf("-n: %v %v", err, ran)
	}
	// Off runs disable/bootout and records the change.
	out.Reset()
	if err := fleetSchedules(cli.Options{Yes: true, Devices: []string{"mac1"}, Rest: []string{"off", "custom-pull"}}, &out); err != nil {
		t.Fatalf("off: %v", err)
	}
	if len(ran) != 1 || !strings.Contains(ran[0], `launchctl disable "gui/$uid/$label"`) || !strings.Contains(ran[0], `launchctl bootout "gui/$uid/$label"`) {
		t.Fatalf("off script: %v", ran)
	}
	if !strings.Contains(out.String(), "custom-pull schedule is off") {
		t.Fatalf("off out: %q", out.String())
	}
	// On runs enable/bootstrap.
	out.Reset()
	if err := fleetSchedules(cli.Options{Yes: true, Devices: []string{"mac1"}, Rest: []string{"on", "custom-pull"}}, &out); err != nil {
		t.Fatalf("on: %v", err)
	}
	if len(ran) != 2 || !strings.Contains(ran[1], `launchctl enable "gui/$uid/$label"`) || !strings.Contains(ran[1], `launchctl bootstrap "gui/$uid" "$plist"`) {
		t.Fatalf("on script: %v", ran)
	}
	log, err := os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(log), `"action":"schedules.off"`) || !strings.Contains(string(log), `"action":"schedules.on"`) {
		t.Fatalf("audit log: %v %s", err, log)
	}
}
