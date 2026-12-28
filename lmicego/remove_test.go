package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"strings"
	"testing"
	"time"
)

func TestRemoveNamesArePlainAndLifelinesAreProtected(t *testing.T) {
	if err := checkRemoveName("mytool"); err != nil {
		t.Fatalf("mytool refused: %v", err)
	}
	if err := checkRemoveName("node-gyp"); err != nil {
		t.Fatalf("node-gyp refused: %v", err)
	}
	for _, bad := range []string{"", "-rf", ".hidden", "../x", "a b", "x;y", "lmice", "sshd", "tailscale", "sudo"} {
		if err := checkRemoveName(bad); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestRemovePlansAndResultsAreRead(t *testing.T) {
	plan := parseDeviceRemoval(
		"box",
		"copy=/home/u/.local/bin/mytool|/home/u/.local/agent-tools/mytool/lib/node_modules/mytool-cli/bin/mytool.exe|npm|/home/u/.local/agent-tools/mytool/lib/node_modules/mytool-cli\ndata=/home/u/.config/mytool|12\nrunning=4242 mytool\n",
	)
	if plan.Status != "running" {
		t.Fatalf("status: got %q, want running", plan.Status)
	}
	if len(plan.Copies) != 1 || plan.Copies[0].How != "npm" {
		t.Fatalf("copies: %+v", plan.Copies)
	}
	if len(plan.Data) != 1 || plan.Data[0].KiB != 12 {
		t.Fatalf("data: %+v", plan.Data)
	}
	done := parseDeviceRemoval(
		"box",
		"copy=/usr/bin/x|/usr/bin/x|apt|x\ndone=apt-get remove x (settings kept)\nkept=/home/u/.local/share/linuxmice/retired/remove-x-1\nresult=removed\n",
	)
	if done.Status != "removed" {
		t.Fatalf("done status: got %q, want removed", done.Status)
	}
	text := textRemove(RemoveReport{Name: "x", Executed: true, Devices: []DeviceRemoval{done}})
	if !strings.Contains(text, "restore.sh") {
		t.Fatalf("text missing restore.sh:\n%s", text)
	}
	if absent := parseDeviceRemoval("box", ""); absent.Status != "absent" {
		t.Fatalf("absent status: got %q, want absent", absent.Status)
	}
	if sz := removeSize(2 * 1024 * 1024); sz != "2.0 GB" {
		t.Fatalf("size GB: %q", sz)
	}
	if sz := removeSize(2048); sz != "2 MB" {
		t.Fatalf("size MB: %q", sz)
	}
}

func TestRemoveScriptMovesInsteadOfDeleting(t *testing.T) {
	script := removeScript("mytool", true, false)
	if strings.Contains(script, `rm -rf "$`) {
		t.Fatal("script contains destructive rm -rf")
	}
	if strings.Contains(script, "purge") {
		t.Fatal("script contains purge")
	}
	if !strings.Contains(script, "restore.sh") {
		t.Fatal("script missing restore.sh")
	}
	if !strings.Contains(script, "name='mytool'") {
		t.Fatal("script missing quoted name")
	}
}

func TestRemoveCLIFlowAndExitCodes(t *testing.T) {
	oldExec := removeExec
	t.Cleanup(func() { removeExec = oldExec })
	t.Setenv("LINUXMICE_AUDIT_LOG", t.TempDir()+"/events.jsonl")

	// Missing program name -> usage error (exit 2).
	if err := run([]string{"remove"}, &bytes.Buffer{}); cli.ExitCode(err) != 2 {
		t.Fatalf("missing name exit: %d (%v)", cli.ExitCode(err), err)
	}

	// Protected program -> exit 1.
	if err := run([]string{"remove", "lmice"}, &bytes.Buffer{}); cli.ExitCode(err) != 1 {
		t.Fatalf("protected exit: %d (%v)", cli.ExitCode(err), err)
	}

	// JSON without -y or -n -> prints plan, exits 3.
	calls := 0
	removeExec = func(_, device, script string, _ time.Duration) (string, error) {
		calls++
		if strings.Contains(script, "apply=0") {
			return "copy=/usr/bin/mytool|/usr/bin/mytool|apt|mytool\n", nil
		}
		return "copy=/usr/bin/mytool|/usr/bin/mytool|apt|mytool\ndone=apt-get remove mytool (settings kept)\nkept=/home/u/.local/share/linuxmice/retired/remove-mytool-1\nresult=removed\n", nil
	}
	var out bytes.Buffer
	err := run([]string{"remove", "mytool", "-d", "box", "-o", "json"}, &out)
	if cli.ExitCode(err) != 3 {
		t.Fatalf("json unapproved exit: %d (%v)", cli.ExitCode(err), err)
	}
	var report RemoveReport
	if jerr := json.Unmarshal(out.Bytes(), &report); jerr != nil {
		t.Fatalf("json parse: %v\n%s", jerr, out.String())
	}
	if report.SchemaVersion != removeSchema || report.Executed || len(report.Devices) != 1 || report.Devices[0].Status != "found" {
		t.Fatalf("unexpected plan report: %+v", report)
	}

	// JSON with -n -> prints plan, exits 0.
	out.Reset()
	if err := run([]string{"remove", "mytool", "-d", "box", "-n", "-o", "json"}, &out); err != nil {
		t.Fatalf("json dry-run: %v", err)
	}

	// JSON with -y -> applies and exits 0.
	out.Reset()
	calls = 0
	if err := run([]string{"remove", "mytool", "-d", "box", "-y", "-o", "json"}, &out); err != nil {
		t.Fatalf("json apply: %v", err)
	}
	if calls != 2 {
		t.Fatalf("expected plan+apply (2 calls), got %d", calls)
	}
	if jerr := json.Unmarshal(out.Bytes(), &report); jerr != nil {
		t.Fatalf("apply json parse: %v", jerr)
	}
	if !report.Executed || report.Devices[0].Status != "removed" {
		t.Fatalf("unexpected apply report: %+v", report)
	}

	// Running program -> exits 1.
	removeExec = func(_, _, _ string, _ time.Duration) (string, error) {
		return "copy=/usr/bin/mytool|/usr/bin/mytool|file|/usr/bin/mytool\nrunning=99 mytool\n", nil
	}
	out.Reset()
	if err := run([]string{"remove", "mytool", "-d", "box", "-y", "-o", "json"}, &out); cli.ExitCode(err) != 1 {
		t.Fatalf("running exit: %d (%v)", cli.ExitCode(err), err)
	}

	// Unreachable device -> absent/unreachable reported, exit 0 on plan.
	removeExec = func(_, _, _ string, _ time.Duration) (string, error) {
		return "", errors.New("connection refused")
	}
	out.Reset()
	if err := run([]string{"remove", "mytool", "-d", "box", "-o", "json"}, &out); err != nil {
		t.Fatalf("unreachable plan exit: %v", err)
	}
	if jerr := json.Unmarshal(out.Bytes(), &report); jerr != nil || report.Devices[0].Status != "unreachable" {
		t.Fatalf("unreachable report: %+v (%v)", report, jerr)
	}
}
