package main

import (
	"linuxmice/lmicego/internal/cli"
	"strings"
	"testing"
	"time"
)

// A Mac's update job: a calendar time and login, then it exits; its
// command names the Mac as the fleet does, and the plist stays XML.
func TestAMacUpdatesByALaunchAgentThatExits(t *testing.T) {
	plist := updateAgentPlist("laptop")
	for _, want := range []string{
		"<string>com.linuxmice.lmice-tools</string>",
		"<key>StartCalendarInterval</key>",
		"<key>RunAtLoad</key>\n\t<true/>",
		"--yes tools install lmice --update -d laptop;",
		// The other tools are the ones a Mac has from a release, named by
		// no list here (releaseToolsOn).
		"--yes tools install --update -d laptop",
		"2&gt;&amp;1",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("no %q in\n%s", want, plist)
		}
	}
	for _, gone := range []string{"KeepAlive", "micedale", "2>&1"} {
		if strings.Contains(plist, gone) {
			t.Errorf("%q in\n%s", gone, plist)
		}
	}
	_, rest, ok := strings.Cut(plist, "<string>-c</string>\n\t\t<string>")
	job, _, _ := strings.Cut(rest, "</string>")
	if !ok || strings.ContainsAny(job, "<'") {
		t.Fatalf("%q", job)
	}
	on := updateAgentScript("laptop", true, false)
	if !strings.HasPrefix(on, `if [ "$(uname -s)" = Darwin ]; then`) || !strings.Contains(on, `launchctl bootstrap "gui/$u"`) || !strings.HasSuffix(strings.TrimRight(on, " \t\n"), "exit 0\nfi") {
		t.Fatal(on)
	}
	// The plist is replaced (and the job reloaded) only when it differs;
	// with --if-on a job that is off stays off.
	if !strings.Contains(on, "if cmp -s") {
		t.Fatal(on)
	}
	if !strings.Contains(updateAgentScript("laptop", true, true), "if [ 1 = 1 ] && { [ ! -f") {
		t.Fatal("--if-on does not leave an off job off")
	}
	off := updateAgentScript("laptop", false, false)
	if !strings.Contains(off, "launchctl disable") || strings.Contains(off, "rm ") {
		t.Fatal(off)
	}
	// A name that is not one never reaches the job.
	for _, bad := range []string{"a b", "x;id"} {
		if _, err := updateSchedule(&toolsFleet{}, bad, true, false); err == nil {
			t.Errorf("%q taken", bad)
		}
	}
}

// The schedule's state is read first: the word alone says it, off when it
// is off changes nothing, and on when it is on says so in its plan.
func TestTheToolsScheduleSaysWhatIsAlreadySo(t *testing.T) {
	old := toolsRunVar
	t.Cleanup(func() { toolsRunVar, cli.PendingPlan = old, nil })
	state, changed := "off", false
	toolsRunVar = func(_ *toolsFleet, _, script string, _ time.Duration) (bool, string, *toolsUnreached) {
		if strings.Contains(script, "echo state=on") {
			return true, "state=" + state + "\n", nil
		}
		changed = true
		return true, "", nil
	}
	f := &toolsFleet{}
	var out strings.Builder
	if err := toolsScheduleCmd(cli.Options{}, f, nil, &out); err != nil || !strings.Contains(out.String(), "is off (lmice tools schedule on|off)") {
		t.Fatalf("%v %q", err, out.String())
	}
	out.Reset()
	if err := toolsScheduleCmd(cli.Options{Yes: true}, f, []string{"off"}, &out); err != nil || !strings.Contains(out.String(), "off already; nothing to do") || changed {
		t.Fatalf("%v %q changed=%v", err, out.String(), changed)
	}
	state = "on"
	if err := toolsScheduleCmd(cli.Options{DryRun: true, JSON: true}, f, []string{"on"}, &out); err != cli.ErrPlanned || cli.PendingPlan == nil || !strings.Contains(cli.PendingPlan.Question, "(it is on already: ") || changed {
		t.Fatalf("%v %+v changed=%v", err, cli.PendingPlan, changed)
	}
}
