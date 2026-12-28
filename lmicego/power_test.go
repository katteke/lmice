package main

import (
	"fmt"
	"io"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/cli"
)

func TestPowerRowsSayWhatEachDeviceHas(t *testing.T) {
	quiet := HealthReport{Device: "homeserver", Status: "ok"}
	quiet.Power = &Power{"power-saver", []string{"performance", "balanced", "power-saver"}}
	rows := powerRows([]HealthReport{
		quiet,
		{Device: "web-vps", Status: "ok"},
		{Device: "macbox", Status: "offline", Detail: "last seen 2026-10-31"},
	})
	if rows[0].Profile != "power-saver" || len(rows[0].Available) != 3 {
		t.Fatalf("homeserver: %+v", rows[0])
	}
	if !strings.Contains(rows[1].Detail, "not installed") {
		t.Fatalf("a server without the daemon: %+v", rows[1])
	}
	if rows[2].Detail != "offline: last seen 2026-10-31" {
		t.Fatalf("offline: %+v", rows[2])
	}
}

func TestPowerSetRefusesWhatIsNotAProfileBeforeTouchingAnything(t *testing.T) {
	for _, bad := range []string{"turbo", "", "power-saver; reboot", "--yes"} {
		err := setPower(cli.Options{Yes: true}, bad, "", io.Discard)
		if err == nil || !strings.Contains(err.Error(), "not a power profile") {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	if err := setPower(cli.Options{Yes: true, Fleet: true}, "balanced", "", io.Discard); err == nil {
		t.Fatal("power set must change one device, not the fleet")
	}
}

func TestLastLineSkipsFleetExecsOwnLines(t *testing.T) {
	out := "homeserver [success] exit=0 \npower-saver\naudit: lm-audit-1 -> events.jsonl\n"
	if got := lastLine(out); got != "power-saver" {
		t.Fatalf("got %q", got)
	}
}

func TestPowerTakesWordsOtherCommandsDoNot(t *testing.T) {
	if err := run([]string{"eol", "extra"}, io.Discard); err == nil || !strings.Contains(err.Error(), "unexpected") {
		t.Fatalf("eol with a word: %v", err)
	}
	if err := run([]string{"power", "sideways"}, io.Discard); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("power with a wrong word: %v", err)
	}
}

func TestEveryCommandAnswersHelpWithoutRunning(t *testing.T) {
	for _, c := range commands {
		var out strings.Builder
		// --help comes before anything the command would do (power would ask).
		if err := run([]string{c.Name, "--help"}, &out); err != nil {
			t.Fatalf("%s --help: %v", c.Name, err)
		}
		if !strings.Contains(out.String(), c.About) || !strings.Contains(out.String(), c.Details) {
			t.Fatalf("%s --help: %q", c.Name, out.String())
		}
		// About is one line in every list; the rest of the help is Details.
		if len(c.About) > 1500 || strings.Contains(c.About, "\n") {
			t.Errorf("%s: About has %d characters; move all but its summary into Details", c.Name, len(c.About))
		}
		for _, example := range strings.Split(c.Example, "; ") {
			if !strings.Contains(out.String(), "\n  "+example+"\n") {
				t.Fatalf("%s --help lacks the example %q: %q", c.Name, example, out.String())
			}
		}
	}
}

// -n must never change anything, also with -y: it used to be dropped, so
// `power set performance --dry-run --yes` changed the profile.
// It says what it would do and ends with exit 0; without a terminal and
// without -y a change ends with exit 3 (ADR 0111).
func TestTheApprovalIsLmices(t *testing.T) {
	if err := cli.Approve(cli.Options{DryRun: true, Yes: true}, "Set x's power profile to y?"); err != cli.ErrPlanned || cli.ExitCode(err) != 0 {
		t.Fatalf("-n -y: %v (exit %d)", err, cli.ExitCode(err))
	}
	// go test has no terminal on stdin.
	if err := cli.Approve(cli.Options{}, "Set x's power profile to y?"); err != cli.ErrNeedsApproval || cli.ExitCode(err) != 3 {
		t.Fatalf("no terminal, no -y: %v (exit %d)", err, cli.ExitCode(err))
	}
	if err := cli.Approve(cli.Options{Yes: true}, "Set x's power profile to y?"); err != nil {
		t.Fatalf("-y: %v", err)
	}
	if code := cli.ExitCode(run([]string{"nosuch"}, io.Discard)); code != 2 {
		t.Fatalf("an unknown command exits %d, want 2", code)
	}
	_, opts, err := cli.Parse([]string{"power", "set", "balanced", "-d", "sparebox", "-y", "-n", "-o", "json"})
	if err != nil || !opts.Yes || !opts.DryRun || !opts.JSON || len(opts.Devices) != 1 {
		t.Fatalf("short flags: %+v %v", opts, err)
	}
	// The plain words ADR 0111 replaced are refused with their new form
	// (for 1.0), as lmice refuses them.
	for old, now := range map[string]string{"confirm": "-y", "preview": "-n", "json": "-o json"} {
		_, _, err := cli.Parse([]string{"power", "set", "balanced", old})
		if cli.ExitCode(err) != 2 || !strings.Contains(fmt.Sprint(err), "did you mean "+now+"?") {
			t.Fatalf("%s: %v (exit %d)", old, err, cli.ExitCode(err))
		}
	}
}
