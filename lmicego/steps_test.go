package main

import (
	"errors"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The component files' [[step]] tables are read with their words; a step
// that lacks what it needs, or names a session lmice does not know, is
// refused with the file's name.
func TestTheComponentFilesStepsAreRead(t *testing.T) {
	// Whichever component files the checkout holds load without a refusal.
	if _, err := loadComponentSteps(filepath.Join("..", "components")); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "viewer.toml"), []byte("id = \"x.viewer\"\n[[step]]\nid = \"mac-host\"\nplatforms = [\"macos\"]\npresent = 'test -x \"$HOME/.local/bin/viewer\"'\ndone = 'test -s \"$HOME/.config/viewer/key\"'\nrun = '\"$HOME/.local/bin/viewer\" install'\nsession = \"desktop\"\nwait_seconds = 600\ntitle = \"Let Viewer show {device}'s screen\"\nlabel = \"Set up Viewer on {device}\"\n"), 0o600)
	steps, err := loadComponentSteps(dir)
	if err != nil || len(steps) != 1 {
		t.Fatal(steps, err)
	}
	mac := steps[0]
	if mac.key() != "viewer/mac-host" || mac.Session != "desktop" || mac.Wait != 600 || strings.Join(mac.Platforms, ",") != "macos" || !strings.Contains(mac.Run, "viewer\" install") || mac.words(mac.Title, "box") != "Let Viewer show box's screen" {
		t.Fatalf("%+v", mac)
	}
	os.WriteFile(filepath.Join(dir, "thing.toml"), []byte("id = \"x\"\n[[step]]\nid = \"one\"\nrun = 'true'\ntitle = \"T\"\nlabel = \"L\"\nsession = \"root\"\ndone = 'true'\n"), 0o600)
	if _, err := loadComponentSteps(dir); err == nil || !strings.Contains(err.Error(), "thing.toml") {
		t.Fatalf("a root session was taken: %v", err)
	}
	os.WriteFile(filepath.Join(dir, "thing.toml"), []byte("[[step]]\nid = \"one\"\ntitle = \"T\"\n"), 0o600)
	if _, err := loadComponentSteps(dir); err == nil {
		t.Fatal("a step without done, run and label was taken")
	}
}

// One read per device: its system, whether sudo is open to lmice, a Mac's
// signing, its SSH server's settings and each step that applies there.
func TestADevicesStepsAreReadFromOneProbe(t *testing.T) {
	steps := []componentStep{{Component: "viewer", ID: "mac-host", Platforms: []string{"macos"}, Present: "test -x x", Done: "test -s y", Run: "x install", Title: "T", Label: "L"}}
	probe := stepsProbe(steps)
	for _, want := range []string{"lmr_reads=1\n", "codesign -dv", "ssh_done=ok", "case \"$os\" in Darwin) true", "(test -x x)", "(test -s y)", "step=viewer/mac-host done", "step=viewer/mac-host todo"} {
		if !strings.Contains(probe, want) {
			t.Errorf("the probe lacks %q", want)
		}
	}
	if strings.Contains(probe, "x install") {
		t.Error("the read runs a step")
	}
	raw := strings.Join([]string{
		"os=Darwin", "sudo=password",
		"signing_identity=none", "signing_trusted=no", "signing_tool=lmice unsigned",
		"ssh_as=account",
		"ssh_server=host|launchd:com.openssh.sshd|OpenSSH_9.9p2|",
		"ssh_conf=host|/etc/ssh/sshd_config|12|Include /etc/ssh/sshd_config.d/*",
		"ssh_done=ok",
		"step=viewer/mac-host todo",
	}, "\n")
	d := parseStepsDevice("mac", raw)
	if d.OS != "Darwin" || d.SudoOpen || d.Signing == nil || d.Signing.Trusted || !d.Passwords || d.Steps["viewer/mac-host"] != "todo" {
		t.Fatalf("%+v", d)
	}
	// Linux with sudo open and passwords off: no signing, no keys-only step.
	d = parseStepsDevice("box", "os=Linux\nsudo=open\nssh_as=root\nssh_server=host|/usr/sbin/sshd|OpenSSH_9.6p1|\nssh_t=host|passwordauthentication|no\nssh_t=host|kbdinteractiveauthentication|no\nssh_done=ok\n")
	if d.Signing != nil || !d.SudoOpen || d.Passwords {
		t.Fatalf("%+v", d)
	}
	// From the probe service's snapshot (ADR 0123 part a) sudo was not
	// asked: with passwords off it decides nothing and stays unasked; with
	// passwords on stepsRead asks it once more.
	for _, pw := range []string{"no", "yes"} {
		d = parseStepsDevice("box", "os=Linux\nssh_as=snapshot\nssh_server=host|/usr/sbin/sshd|OpenSSH_9.6p1|\nssh_t=host|passwordauthentication|"+pw+"\nssh_t=host|kbdinteractiveauthentication|no\nssh_done=ok\n")
		if d.SudoOpen || !d.SudoNotAsked || d.Passwords != (pw == "yes") {
			t.Fatalf("passwords %s: %+v", pw, d)
		}
	}
	if strings.Count(probe, "sudo -n true") != strings.Count(sshRead(true), "sudo -n true") {
		t.Error("the probe asks sudo -n true beyond caller.sh's access check and the wrapper's")
	}
}

// Each step left is a reminder with its job (a job of fixed words the GUI
// runs), except what only a person types: a device's login password goes
// into the vault on the Vault page. Each goes once its fact says done.
func TestStepsLeftBecomeRemindersWithTheirJobs(t *testing.T) {
	steps := []componentStep{{Component: "viewer", ID: "mac-host", Title: "Let it show {device}'s screen", Detail: "d {device}", Label: "Set it up on {device}…", Note: "System Settings opens on {device}", Run: "x", Done: "y"}}
	mac := stepsDevice{Device: "mac", Status: "ok", OS: "Darwin", Passwords: true, Signing: &macSigning{Tools: map[string]string{"lmice": "unsigned"}}, Steps: map[string]string{"viewer/mac-host": "todo"}}
	off := stepsDevice{Device: "gone", Status: "unreachable", Passwords: true, Steps: map[string]string{"viewer/mac-host": "todo"}}
	got := stepsReminders([]stepsDevice{mac, off}, steps, map[string]bool{agentsVaultKey + "agents": true})
	var titles []string
	for _, r := range got {
		titles = append(titles, r.Title)
	}
	if strings.Join(titles, " | ") != "Keep mac's permissions across updates | Give lmice mac's login password for root steps | Let it show mac's screen" {
		t.Fatal(titles)
	}
	if j := got[0].Job; j == nil || j.Kind != "tools-signing" || j.Device != "mac" || j.Command != "lmice tools signing -d mac -y" || !strings.Contains(j.Note, "password dialog") {
		t.Fatalf("%+v", got[0].Job)
	}
	if got[1].Job != nil || got[1].Page != "vault" || got[1].Section != "sudo" || !strings.Contains(got[1].Detail, "agents/mac-login") {
		t.Fatalf("the password is the person's to type, on the Vault page: %+v", got[1])
	}
	if j := got[2].Job; j == nil || j.Kind != "steps-run" || j.ID != "viewer/mac-host" || j.Label != "Set it up on mac…" || j.Note != "System Settings opens on mac" {
		t.Fatalf("%+v", got[2].Job)
	}
	// The password in the vault: keys only is the button now.
	got = stepsReminders([]stepsDevice{mac}, nil, map[string]bool{"personal/mac-login": true})
	if len(got) != 2 || got[1].Job == nil || got[1].Job.Kind != "ssh-keys-only-sudo" || got[1].Job.Command != "lmice vault sudo personal/mac-login -d mac -y -- lmice ssh keys-only -d mac -y" {
		t.Fatalf("%+v", got)
	}
	if got[1].Job.ID != "personal" {
		t.Fatalf("the job names the vault that holds it: %+v", got[1].Job)
	}
	// In the agents' vault (ADR 0107 phase 1), the job names that one.
	got = stepsReminders([]stepsDevice{mac}, nil, map[string]bool{agentsVaultKey + "agents": true, "agents/mac-login": true})
	if len(got) != 2 || got[1].Job == nil || got[1].Job.ID != "agents" || !strings.Contains(got[1].Job.Command, "vault sudo agents/mac-login") {
		t.Fatalf("%+v", got)
	}
	// Done: signed and trusted, passwords off, the step done.
	mac.Signing = &macSigning{Identity: "AB12", Trusted: true, Tools: map[string]string{"lmice": "signed"}}
	mac.Passwords, mac.Steps["viewer/mac-host"] = false, "done"
	if got = stepsReminders([]stepsDevice{mac}, steps, nil); len(got) != 0 {
		t.Fatal(got)
	}
	// sudo open to lmice: keys only is lmice ssh keys-only's own, no step.
	mac.Passwords, mac.SudoOpen = true, true
	if got = stepsReminders([]stepsDevice{mac}, steps, nil); len(got) != 0 {
		t.Fatal(got)
	}
}

// steps run asks, runs the step on the device, and says how it went: done
// records a tweak; nobody signed in, a wait that ran out or no answer are
// failures with what to do.
func TestAStepRunsOnceAskedAndSaysHowItWent(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "viewer.toml"), []byte("[[step]]\nid = \"mac-host\"\nplatforms = [\"macos\"]\ndone = 'test -s y'\nrun = 'x install'\nsession = \"desktop\"\ntitle = \"T {device}\"\nlabel = \"L\"\nnote = \"N {device}\"\nwait_seconds = 60\n"), 0o600)
	t.Setenv("LMICE_COMPONENTS", dir)
	defer func(m func(cli.Options) (string, Machine, error), r func(Machine, string, componentStep) (string, error), w func(string, Tweak, string, bool) string) {
		stepsMachine, stepsRunOn, stepsTweak = m, r, w
	}(stepsMachine, stepsRunOn, stepsTweak)
	stepsMachine = func(cli.Options) (string, Machine, error) { return "here", Machine{ID: "mac"}, nil }
	oldRead := stepsRead
	t.Cleanup(func() { stepsRead = oldRead })
	stepsRead = func(m Machine, _ string, steps []componentStep) stepsDevice {
		return parseStepsDevice(m.ID, "os=Darwin\nstep=viewer/mac-host todo\n")
	}
	answer, ran, tweaked := "", 0, ""
	stepsRunOn = func(m Machine, _ string, s componentStep) (string, error) {
		ran++
		if !strings.Contains(stepsRunScript(s), "launchctl bootstrap") {
			t.Error("a desktop step runs in the person's session")
		}
		return answer, nil
	}
	stepsTweak = func(machine string, tw Tweak, _ string, _ bool) string {
		tweaked = machine + " " + tw.Name
		return "recorded"
	}
	if err := stepsRun(cli.Options{}, []string{"viewer/mac-host"}, &strings.Builder{}); !errors.Is(err, cli.ErrNeedsApproval) || ran != 0 {
		t.Fatal(err, ran)
	}
	answer = "step=started\nstep=done\nsaid=Done\n"
	var out strings.Builder
	if err := stepsRun(cli.Options{Yes: true}, []string{"viewer/mac-host"}, &out); err != nil || tweaked != "mac viewer-mac-host" || !strings.Contains(out.String(), "N mac") {
		t.Fatalf("%v %q %s", err, tweaked, out.String())
	}
	for said, want := range map[string]string{"step=nobody\n": "nobody is signed in", "step=started\nstep=waited\nsaid=x\n": "not done within 60 seconds", "": "did not say"} {
		answer = said
		if err := stepsRun(cli.Options{Yes: true}, []string{"viewer/mac-host"}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", said, err)
		}
	}
	if err := stepsRun(cli.Options{Yes: true}, []string{"viewer/other"}, &strings.Builder{}); cli.ExitCode(err) != 2 {
		t.Fatal(err)
	}
}

// steps run reads the device before it plans: a step for another system,
// one whose check says it is not there, or one done already is said at
// once, with no plan and no run.
func TestAStepThatDoesNotApplyIsRefusedBeforeItsPlan(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "viewer.toml"), []byte("[[step]]\nid = \"mac-host\"\nplatforms = [\"macos\"]\ndone = 'test -s y'\nrun = 'x install'\nsession = \"desktop\"\ntitle = \"T\"\nlabel = \"L\"\nwait_seconds = 600\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "desk.toml"), []byte("[[step]]\nid = \"unit\"\npresent = 'command -v desk'\ndone = 'test -s z'\nrun = 'desk unit'\ntitle = \"T\"\nlabel = \"L\"\nwait_seconds = 600\n"), 0o600)
	t.Setenv("LMICE_COMPONENTS", dir)
	oldMachine, oldRun, oldRead := stepsMachine, stepsRunOn, stepsRead
	t.Cleanup(func() { stepsMachine, stepsRunOn, stepsRead = oldMachine, oldRun, oldRead })
	stepsMachine = func(cli.Options) (string, Machine, error) { return "here", Machine{ID: "box"}, nil }
	ran := 0
	stepsRunOn = func(Machine, string, componentStep) (string, error) { ran++; return "step=done\n", nil }
	probe := "os=Linux\n"
	stepsRead = func(m Machine, _ string, steps []componentStep) stepsDevice { return parseStepsDevice(m.ID, probe) }
	for key, want := range map[string]string{"viewer/mac-host": "a step for macos; box runs Linux", "desk/unit": "its check (command -v desk)"} {
		for _, opts := range []cli.Options{{DryRun: true}, {Yes: true}} {
			var err error
			plan := captureStderr(t, func() { err = stepsRun(opts, []string{key}, &strings.Builder{}) })
			if err == nil || !strings.Contains(err.Error(), want) || plan != "" || ran != 0 {
				t.Fatalf("%s %+v: %v, plan %q, ran %d", key, opts, err, plan, ran)
			}
		}
	}
	probe = "os=Linux\nstep=desk/unit done\n"
	var out strings.Builder
	if err := stepsRun(cli.Options{Yes: true}, []string{"desk/unit"}, &out); err != nil || ran != 0 || !strings.Contains(out.String(), "done already") {
		t.Fatalf("done already: %v %d %q", err, ran, out.String())
	}
}

// A login password kept as DEVICE-sudo (lmice net join --sudo) counts as
// the device's, as DEVICE-login (the Vault page's name) does.
func TestStepsLoginSecretTakesTheSudoName(t *testing.T) {
	if got := stepsLoginSecret("mac", map[string]bool{"personal/mac-sudo": true}); got != "personal/mac-sudo" {
		t.Fatalf("got %q", got)
	}
	if got := stepsLoginSecret("mac", map[string]bool{"personal/mac-sudo": true, "personal/mac-login": true}); got != "personal/mac-login" {
		t.Fatalf("got %q", got)
	}
	if got := stepsLoginSecret("mac", map[string]bool{"personal/macbook-sudo": true}); got != "business/mac-login" {
		t.Fatalf("got %q", got)
	}
}
