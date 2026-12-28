package main

import (
	"errors"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The job that moved onto the helper writes the units it wrote before,
// byte for byte (the router's moved out of lmice with the router watch, an
// integration now) (the texts as installed on a server, with the home
// folder as /home/u), so moving them changes nothing on a
// machine.
func TestTheMovedJobsWriteTheSameUnitsAsBefore(t *testing.T) {
	needsPOSIXShell(t)
	t.Setenv("LINUXMICE_MALWARE_STATE", "")
	cfg := malwareConfig{Path: "/home/u/.config/linuxmice/malware.toml", Folders: []string{"/home/u/Downloads", "/home/u/Documents/Inbox", "/home/u/.thunderbird"}}
	malware := malwareJobFor("/home/u", "%h/.local/bin/lmice-go", cfg).units("%h/.local/bin/lmice-go")
	want := map[string]string{
		"lmice-malware.service": `[Unit]
Description=LinuxMice: scan the folders where files arrive for known malware (lmice malware run)

[Service]
Type=oneshot
Nice=10
CPUWeight=20
IOSchedulingClass=idle
Environment=PATH=/usr/bin:/bin
ExecStart=%h/.local/bin/lmice-go malware run
Nice=19
IOSchedulingClass=idle
MemoryMax=3G
TimeoutStartSec=130min
# Exit 4 is a scan that found something: it worked; Attention raises it.
SuccessExitStatus=4
# clamscan opens untrusted files: it sees only the folders it scans.
NoNewPrivileges=yes
PrivateNetwork=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=tmpfs
BindReadOnlyPaths="-/home/u/Downloads"
BindReadOnlyPaths="-/home/u/Documents/Inbox"
BindReadOnlyPaths="-/home/u/.thunderbird"
BindReadOnlyPaths="/home/u/.local/bin/lmice-go" "/home/u/.config/linuxmice/malware.toml"
BindPaths="/home/u/.local/state/linuxmice/malware"
`,
		"lmice-malware.timer": `[Unit]
Description=LinuxMice: scan the folders where files arrive every day (lmice malware schedule)

[Timer]
OnCalendar=*-*-* 01:30
RandomizedDelaySec=20min
Persistent=true

[Install]
WantedBy=timers.target
`,
	}
	for name, text := range want {
		if got := malware[name]; got != text {
			t.Errorf("%s:\n%s\nwant:\n%s", name, malware[name], text)
		}
	}
}

// The disk check: every 5 minutes, lmice clean --emergency --auto, as the
// person, without the network and with the system read-only.
func TestTheDiskCheckIsAJobEveryFiveMinutes(t *testing.T) {
	j, err := cleanJob("/home/u")
	if err != nil || j.check() != nil {
		t.Fatal(err, j.check())
	}
	units := j.units("%h/.local/bin/lmice-go")
	if want := `[Unit]
Description=LinuxMice: clear rebuildable build output when the disk is critical, and old program copies once a day (lmice clean --emergency --auto)

[Service]
Type=oneshot
Nice=10
CPUWeight=20
IOSchedulingClass=idle
Environment=PATH=%h/.local/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=%h/.local/bin/lmice-go clean --emergency --auto --yes
TimeoutStartSec=15min
# It removes rebuildable build output and old program copies in the home
# folder and nothing else.
NoNewPrivileges=yes
PrivateNetwork=yes
PrivateTmp=yes
ProtectSystem=strict
`; units["lmice-clean.service"] != want {
		t.Errorf("service:\n%s", units["lmice-clean.service"])
	}
	if want := `[Unit]
Description=LinuxMice: check the disk every 5 minutes (lmice clean schedule)

[Timer]
OnBootSec=2min
OnActiveSec=2min
OnUnitActiveSec=5min
AccuracySec=30s

[Install]
WantedBy=timers.target
`; units["lmice-clean.timer"] != want {
		t.Errorf("timer:\n%s", units["lmice-clean.timer"])
	}
}

// A declaration that is not a whole job, or whose words could carry
// another command, is refused before anything is written.
func TestADeclarationThatIsNotAWholeJobIsRefused(t *testing.T) {
	good := job{Name: "x", Does: "d", When: "w", Args: []string{"health"}, Every: 5 * time.Minute, Boot: time.Minute}
	if err := good.check(); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]func(j *job){
		"no name":         func(j *job) { j.Name = "" },
		"a path as name":  func(j *job) { j.Name = "../x" },
		"no words":        func(j *job) { j.Args = nil },
		"a space":         func(j *job) { j.Args = []string{"health; rm -rf ~"} },
		"a shell word":    func(j *job) { j.Args = []string{"$(curl)"} },
		"a specifier":     func(j *job) { j.Args = []string{"%h"} },
		"both times":      func(j *job) { j.Calendar = "daily" },
		"no time":         func(j *job) { j.Every = 0 },
		"every 10s":       func(j *job) { j.Every = 10 * time.Second },
		"no boot run":     func(j *job) { j.Boot = 0 },
		"unended service": func(j *job) { j.Service = "Nice=10" },
	} {
		j := good
		bad(&j)
		if j.check() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if unitDuration(30*time.Second) != "30s" || unitDuration(20*time.Minute) != "20min" || unitDuration(90*time.Second) != "90s" {
		t.Error("unit durations")
	}
}

// fakeSystemctl puts a systemctl on PATH that logs its arguments and
// answers is-enabled with state.
func fakeSystemctl(t *testing.T, state string) string {
	t.Helper()
	bin := t.TempDir()
	log := filepath.Join(bin, "calls")
	script := "#!/bin/sh\necho \"$*\" >> " + log + "\ncase \"$*\" in *is-enabled*) echo " + state + " ;; esac\n"
	if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	return log
}

// Switching asks first (-n changes nothing), writes both units and starts
// the timer, records it, says "on already" when run again with the same
// units, and off stops the timer and keeps the files.
func TestSwitchingAJobAsksWritesRecordsAndKeepsItsFiles(t *testing.T) {
	needsPOSIXShell(t)
	home := t.TempDir()
	setTestHome(t, home)
	audit := filepath.Join(home, "audit.jsonl")
	t.Setenv("LINUXMICE_AUDIT_LOG", audit)
	calls := fakeSystemctl(t, "enabled")
	j, _ := cleanJob(home)
	unitDir := filepath.Join(home, ".config/systemd/user")
	var out strings.Builder
	if err := switchJob(cli.Options{DryRun: true}, &out, j, home, true); !errors.Is(err, cli.ErrPlanned) || exists(filepath.Join(unitDir, "lmice-clean.timer")) {
		t.Fatalf("-n: %v", err)
	}
	if log, _ := os.ReadFile(calls); strings.Contains(string(log), "enable --now") || strings.Contains(string(log), "daemon-reload") {
		t.Fatalf("-n changed systemd:\n%s", log)
	}
	os.Remove(calls)
	for range 2 {
		if err := switchJob(cli.Options{Yes: true}, &out, j, home, true); err != nil {
			t.Fatal(err)
		}
	}
	service, _ := os.ReadFile(filepath.Join(unitDir, "lmice-clean.service"))
	if string(service) != j.units(unitLmiceGo(home))["lmice-clean.service"] || exists(filepath.Join(unitDir, "lmice-clean.service.part")) {
		t.Fatalf("service:\n%s", service)
	}
	if err := switchJob(cli.Options{Yes: true}, &out, job{Name: "clean"}, home, false); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(calls)
	var log []string
	for _, line := range strings.Split(string(raw), "\n") {
		if line != "" && !strings.Contains(line, "is-enabled") {
			log = append(log, line)
		}
	}
	if strings.Join(log, "\n") != "--user daemon-reload\n--user enable --now lmice-clean.timer\n--user disable --now lmice-clean.timer" {
		t.Fatalf("systemctl:\n%s", raw)
	}
	if !exists(filepath.Join(unitDir, "lmice-clean.timer")) {
		t.Fatal("off removed the timer file")
	}
	record, _ := os.ReadFile(audit)
	if strings.Count(string(record), `"action":"clean.schedule.on"`) != 1 || strings.Count(string(record), `"action":"clean.schedule.off"`) != 1 || !strings.Contains(string(record), "Check the disk the home folder is on every 5 minutes") {
		t.Fatalf("change log:\n%s", record)
	}
	if !strings.Contains(out.String(), "clean on: check the disk every 5 minutes") || !strings.Contains(out.String(), "clean is on already: check the disk every 5 minutes (lmice clean schedule); its units are the same, nothing to do") || !strings.Contains(out.String(), "clean off: lmice-clean.timer no longer runs by itself") {
		t.Fatal(out.String())
	}
	if on, _ := jobOn(job{Name: "clean"}, home); !on || jobStateOn(Machine{ID: "here"}, "here", "clean") != "on" {
		t.Error("the state is not read")
	}
}

// `lmice clean schedule` alone says whether the timer is on (it was a
// usage error).
func TestTheScheduleWordAloneSaysItsState(t *testing.T) {
	needsPOSIXShell(t)
	home := t.TempDir()
	setTestHome(t, home)
	fakeSystemctl(t, "enabled")
	var out strings.Builder
	if err := run([]string{"clean", "schedule"}, &out); err != nil || !strings.Contains(out.String(), "lmice-clean.timer on ") || !strings.Contains(out.String(), " is on (lmice clean schedule on|off)") {
		t.Fatalf("%v %q", err, out.String())
	}
	if err := run([]string{"clean", "schedule", "daily"}, &out); cli.ExitCode(err) != 2 {
		t.Fatalf("a word it does not take: %v", err)
	}
}

// attention schedule off when its timer is not enabled is already so.
func TestAttentionChecksThatAreOffSaySo(t *testing.T) {
	needsPOSIXShell(t)
	home := t.TempDir()
	setTestHome(t, home)
	calls := fakeSystemctl(t, "disabled")
	var out strings.Builder
	if err := run([]string{"attention", "schedule", "off", "-y"}, &out); err != nil || !strings.Contains(out.String(), "attention checks are off already; nothing to do") {
		t.Fatalf("%v %q", err, out.String())
	}
	if log, _ := os.ReadFile(calls); strings.Contains(string(log), "disable") {
		t.Fatalf("systemctl:\n%s", log)
	}
}

// Off when the timer is not enabled is already so: nothing asked, no
// systemctl change, said in one line (-o json: a message).
func TestAJobThatIsOffAlreadySaysSo(t *testing.T) {
	needsPOSIXShell(t)
	home := t.TempDir()
	setTestHome(t, home)
	calls := fakeSystemctl(t, "disabled")
	var out strings.Builder
	if err := switchJob(cli.Options{JSON: true}, &out, job{Name: "clean"}, home, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"detail": "clean is off already (lmice-clean.timer is not enabled); nothing to do"`) {
		t.Fatal(out.String())
	}
	if log, _ := os.ReadFile(calls); strings.Contains(string(log), "disable") {
		t.Fatalf("systemctl:\n%s", log)
	}
}

// One device at a time, and only on|off: anything else is a usage error
// (exit 2) before a machine is asked.
func TestTheScheduleWordsAreOnOrOffForOneDevice(t *testing.T) {
	never := func(string) (job, error) { t.Fatal("built"); return job{}, nil }
	for _, opts := range []cli.Options{{Fleet: true}, {Devices: []string{"a", "b"}}} {
		if err := scheduleCommand(opts, &strings.Builder{}, "clean", true, never); cli.ExitCode(err) != 2 {
			t.Errorf("%+v: %v", opts, err)
		}
	}
	for _, rest := range [][]string{{"schedule", "every"}, {"schedule", "on", "now"}} {
		if err := runClean(cli.Options{Rest: rest}, &strings.Builder{}); cli.ExitCode(err) != 2 {
			t.Errorf("%v: %v", rest, err)
		}
	}
}
