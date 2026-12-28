package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// fakeWSB stands in for wsb.exe: one sandbox at a time, each call kept.
type fakeWSB struct {
	running []string
	calls   []string
	config  string
	// exec answers wsb exec: its output and exit code; seen is what the
	// in folder held when it ran.
	exec      func(ctx context.Context, runAs string) (string, uint32)
	seen      []string
	connected []string
	stopFails bool
}

var hostFolders = regexp.MustCompile(`<HostFolder>([^<]*)</HostFolder>`)

func (f *fakeWSB) run(ctx context.Context, args ...string) (string, uint32, error) {
	f.calls = append(f.calls, args[0])
	switch args[0] {
	case "--version":
		return "0.8.114.0\n", 0, nil
	case "list":
		b, _ := json.Marshal(map[string]any{"WindowsSandboxEnvironments": func() []map[string]string {
			l := []map[string]string{}
			for _, id := range f.running {
				l = append(l, map[string]string{"Id": id})
			}
			return l
		}()})
		return string(b), 0, nil
	case "start":
		if len(f.running) > 0 {
			return "Application cannot be run more than once (0x800401F6)", 0x800401F6, nil
		}
		f.config = args[len(args)-1]
		f.running = []string{"sandbox-1"}
		return `{ "Id": "sandbox-1" }`, 0, nil
	case "exec":
		in := hostFolders.FindAllStringSubmatch(f.config, -1)[0][1]
		entries, _ := os.ReadDir(in)
		f.seen = nil
		for _, e := range entries {
			f.seen = append(f.seen, e.Name())
		}
		runAs := ""
		for i, a := range args {
			if a == "-r" {
				runAs = args[i+1]
			}
		}
		text, code := f.exec(ctx, runAs)
		return text, code, nil
	case "stop":
		if f.stopFails {
			return "no such sandbox", 1, nil
		}
		f.running = nil
		return "", 0, nil
	}
	return "", 1, nil
}

func (f *fakeWSB) count(call string) int {
	n := 0
	for _, c := range f.calls {
		if c == call {
			n++
		}
	}
	return n
}

// sandboxPC is a Windows PC with Sandbox on, in a temporary home.
func sandboxPC(t *testing.T) *fakeWSB {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "events.jsonl"))
	f := &fakeWSB{}
	was := []any{platform.NativeWindows, sandboxWSB, sandboxConnect, sandboxInstalled, sandboxKernel, sandboxPolicies, sandboxRetry, sandboxSignInWait, sandboxInterrupt, sandboxStartWait, sandboxStopWait}
	t.Cleanup(func() {
		platform.NativeWindows = was[0].(bool)
		sandboxWSB = was[1].(func(context.Context, ...string) (string, uint32, error))
		sandboxConnect = was[2].(func(string) error)
		sandboxInstalled = was[3].(func() (bool, bool))
		sandboxKernel = was[4].(func() SandboxKernel)
		sandboxPolicies = was[5].(func() map[string]uint32)
		sandboxRetry = was[6].(time.Duration)
		sandboxSignInWait = was[7].(time.Duration)
		sandboxInterrupt = was[8].(func() (<-chan os.Signal, func()))
		sandboxStartWait = was[9].(time.Duration)
		sandboxStopWait = was[10].(time.Duration)
	})
	// No Ctrl+C reaches a test unless it sends one.
	sandboxInterrupt = func() (<-chan os.Signal, func()) { return make(chan os.Signal), func() {} }
	platform.NativeWindows = true
	sandboxWSB = f.run
	sandboxConnect = func(id string) error { f.connected = append(f.connected, id); return nil }
	sandboxInstalled = func() (bool, bool) { return true, true }
	handles := 1000
	sandboxKernel = func() SandboxKernel {
		handles += 500
		return SandboxKernel{SystemHandles: handles, PagedPoolMB: 1700, UpHours: 4}
	}
	sandboxPolicies = func() map[string]uint32 { return map[string]uint32{} }
	sandboxRetry = 0
	return f
}

// writeScript makes a script (and files to hand in) in a temporary folder.
func writeScript(t *testing.T, names ...string) []string {
	t.Helper()
	dir := t.TempDir()
	var paths []string
	for _, n := range names {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, []byte("param($Out)\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	return paths
}

// outOf is the folder the sandbox writes, from the configuration given.
func outOf(f *fakeWSB) string {
	return hostFolders.FindAllStringSubmatch(f.config, -1)[1][1]
}

func TestSandboxRunHandsTheScriptInAndPassesItsCodeOn(t *testing.T) {
	f := sandboxPC(t)
	files := writeScript(t, "check.ps1", "lmice.exe")
	f.exec = func(ctx context.Context, runAs string) (string, uint32) {
		if runAs != "System" {
			t.Errorf("runs as %q, want System", runAs)
		}
		_ = os.WriteFile(filepath.Join(outOf(f), "result.txt"), []byte("PASS one\nFAIL two\n"), 0o600)
		return `{ "ExitCode": 3 }`, 0
	}
	out := new(bytes.Buffer)
	err := runSandbox(cli.Options{Rest: []string{"run", files[0], "--with", files[1]}}, out)
	var code cli.CommandExit
	if !errors.As(err, &code) || code.Code != 3 {
		t.Fatalf("err = %v, want the script's own exit 3", err)
	}
	if strings.Join(f.seen, ",") != "lmice.exe,run.ps1" {
		t.Errorf("the sandbox read %v, want the script as run.ps1 and lmice.exe", f.seen)
	}
	for _, want := range []string{"<Networking>Disable</Networking>", "<AudioInput>Disable</AudioInput>", "<VideoInput>Disable</VideoInput>", "<vGPU>Disable</vGPU>", "<ClipboardRedirection>Disable</ClipboardRedirection>", "<PrinterRedirection>Disable</PrinterRedirection>", `<SandboxFolder>C:\tryout\in</SandboxFolder><ReadOnly>true</ReadOnly>`, `<SandboxFolder>C:\tryout\out</SandboxFolder><ReadOnly>false</ReadOnly>`} {
		if !strings.Contains(f.config, want) {
			t.Errorf("the configuration lacks %s: %s", want, f.config)
		}
	}
	if f.count("stop") != 1 || len(f.running) != 0 {
		t.Errorf("stops %d, running %v: the sandbox is always stopped once", f.count("stop"), f.running)
	}
	if !strings.Contains(out.String(), "FAIL two") || !strings.Contains(out.String(), "exit 3") || !strings.Contains(out.String(), "500 more handles") {
		t.Errorf("the run says:\n%s", out)
	}
	runs := sandboxLastRuns(os.Getenv("HOME"), 5)
	if len(runs) != 1 || runs[0].ExitCode == nil || *runs[0].ExitCode != 3 || !strings.Contains(runs[0].Result, "PASS one") || strings.Join(runs[0].With, ",") != "lmice.exe" {
		t.Fatalf("the run's record: %+v", runs)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(runs[0].Out), "in")); !os.IsNotExist(err) {
		t.Error("the copies handed in are left behind")
	}
	if _, err := os.Stat(filepath.Join(runs[0].Out, "result.txt")); err != nil {
		t.Error("the results are not kept")
	}
}

func TestSandboxRunWithJSONSaysItOnce(t *testing.T) {
	f := sandboxPC(t)
	files := writeScript(t, "check.ps1")
	f.exec = func(context.Context, string) (string, uint32) { return `{"ExitCode": 1}`, 0 }
	out := new(bytes.Buffer)
	err := runSandbox(cli.Options{JSON: true, Rest: []string{"run", files[0], "--network"}}, out)
	if !errors.As(err, new(cli.Answered)) || cli.ExitCode(err) != 1 {
		t.Fatalf("err = %v (exit %d), want the run's own document alone and exit 1", err, cli.ExitCode(err))
	}
	var run SandboxRun
	if json.Unmarshal(out.Bytes(), &run) != nil || run.Schema != sandboxRunSchema || run.ExitCode == nil || *run.ExitCode != 1 || !run.Network {
		t.Fatalf("stdout: %s", out)
	}
	if !strings.Contains(f.config, "<Networking>Enable</Networking>") {
		t.Error("--network does not turn the network on")
	}
}

func TestSandboxRunAsUserWaitsForTheSignIn(t *testing.T) {
	f := sandboxPC(t)
	files := writeScript(t, "account.ps1")
	tries := 0
	f.exec = func(ctx context.Context, runAs string) (string, uint32) {
		if runAs != "ExistingLogin" {
			t.Errorf("runs as %q, want ExistingLogin", runAs)
		}
		tries++
		if tries < 3 {
			return "the logon session does not exist", sandboxNoSignIn
		}
		return `{"ExitCode": 0}`, 0
	}
	if err := runSandbox(cli.Options{Rest: []string{"run", files[0], "--as-user"}}, new(bytes.Buffer)); err != nil {
		t.Fatal(err)
	}
	if tries != 3 || len(f.connected) != 1 {
		t.Errorf("tries %d, connected %v: it signs in once and asks until the user is there", tries, f.connected)
	}
}

func TestSandboxRunStopsAtTheTimeout(t *testing.T) {
	f := sandboxPC(t)
	f.exec = func(ctx context.Context, _ string) (string, uint32) {
		<-ctx.Done()
		return "", 1
	}
	_, timedOut, err := sandboxExec(sandboxArgs{timeout: 20 * time.Millisecond}, t.TempDir(), t.TempDir())
	if !timedOut || err == nil || !strings.Contains(err.Error(), "did not finish") {
		t.Fatalf("timed out %v, err %v", timedOut, err)
	}
	if f.count("stop") != 1 {
		t.Error("a script that hangs leaves its sandbox running")
	}
}

func TestSandboxRunSaysWhatWentWrong(t *testing.T) {
	f := sandboxPC(t)
	files := writeScript(t, "check.ps1")
	f.exec = func(context.Context, string) (string, uint32) {
		return "The system cannot find the file specified. (0x80070002)", 0x80070002
	}
	err := runSandbox(cli.Options{Rest: []string{"run", files[0]}}, new(bytes.Buffer))
	if err == nil || !strings.Contains(err.Error(), "0x80070002") || cli.ExitCode(err) != 1 {
		t.Fatalf("err = %v", err)
	}
	f.stopFails = true
	f.exec = func(context.Context, string) (string, uint32) { return `{"ExitCode": 0}`, 0 }
	err = runSandbox(cli.Options{Rest: []string{"run", files[0]}}, new(bytes.Buffer))
	if err == nil || !strings.Contains(err.Error(), "lmice sandbox stop -y") {
		t.Fatalf("a sandbox that would not stop: %v", err)
	}
}

func TestSandboxRunRefuses(t *testing.T) {
	f := sandboxPC(t)
	files := writeScript(t, "check.ps1", "notes.txt", "run.ps1")
	other := writeScript(t, "notes.txt")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"run"}, "which script?"},
		{[]string{"run", files[1]}, "PowerShell script"},
		{[]string{"run", filepath.Join(t.TempDir(), "gone.ps1")}, "is not there"},
		{[]string{"run", files[0], "--with", files[2]}, "the script's own name"},
		{[]string{"run", files[0], "--with", files[1], "--with", other[0]}, "handed in already"},
		{[]string{"run", files[0], "--with", t.TempDir()}, "is a folder"},
		{[]string{"run", files[0], "--timeout", "30s"}, "1m to 2h"},
		{[]string{"run", files[0], "--timeout"}, "takes a value"},
		{[]string{"run", files[0], "--yes-please"}, "does not take"},
		{[]string{"run", files[0], files[0]}, "one script at a time"},
		{[]string{"start"}, "lmice sandbox run SCRIPT.ps1"},
	} {
		err := runSandbox(cli.Options{Rest: c.args}, new(bytes.Buffer))
		if err == nil || !strings.Contains(err.Error(), c.want) || cli.ExitCode(err) != 2 {
			t.Errorf("%v: %v, want a usage error saying %q", c.args, err, c.want)
		}
	}
	if f.count("start") != 0 {
		t.Error("a refused command line started a sandbox")
	}

	f.running = []string{"left-over"}
	err := runSandbox(cli.Options{Rest: []string{"run", files[0]}}, new(bytes.Buffer))
	if err == nil || !strings.Contains(err.Error(), "runs already (left-over)") {
		t.Fatalf("while one runs: %v", err)
	}
	f.running = nil
	sandboxPolicies = func() map[string]uint32 { return map[string]uint32{"AllowWriteToMappedFolders": 0} }
	err = runSandbox(cli.Options{Rest: []string{"run", files[0]}}, new(bytes.Buffer))
	if err == nil || !strings.Contains(err.Error(), "AllowWriteToMappedFolders 0") {
		t.Fatalf("under a policy forbidding writes: %v", err)
	}
	if f.count("start") != 0 {
		t.Error("a sandbox started that could not work")
	}
	platform.NativeWindows = false
	if err := runSandbox(cli.Options{}, new(bytes.Buffer)); cli.ExitCode(err) != 2 {
		t.Errorf("off Windows: %v", err)
	}
}

func TestSandboxStatus(t *testing.T) {
	f := sandboxPC(t)
	out := new(bytes.Buffer)
	if err := runSandbox(cli.Options{}, out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), ": ok (wsb 0.8.114.0)") || !strings.Contains(out.String(), "handles in the System process") {
		t.Errorf("ready:\n%s", out)
	}

	files := writeScript(t, "check.ps1")
	f.exec = func(context.Context, string) (string, uint32) { return `{"ExitCode": 0}`, 0 }
	if err := runSandbox(cli.Options{Rest: []string{"run", files[0]}}, new(bytes.Buffer)); err != nil {
		t.Fatal(err)
	}
	f.running = []string{"left-over"}
	out.Reset()
	err := runSandbox(cli.Options{JSON: true}, out)
	var r SandboxReport
	if err != cli.ErrFound || json.Unmarshal(out.Bytes(), &r) != nil || r.Status != "warn" || len(r.Running) != 1 || len(r.Runs) != 1 || r.Runs[0].Script != "check.ps1" {
		t.Fatalf("one left running: %v %s", err, out)
	}

	sandboxInstalled = func() (bool, bool) { return false, false }
	out.Reset()
	// Off is how the PC is set up: exit 0, with how to turn it on.
	if err := runSandbox(cli.Options{}, out); err != nil || !strings.Contains(out.String(), "Containers-DisposableClientVM") {
		t.Errorf("Sandbox off: %v\n%s", err, out)
	}
	sandboxInstalled = func() (bool, bool) { return false, true }
	out.Reset()
	if err := runSandbox(cli.Options{}, out); err != cli.ErrFound || !strings.Contains(out.String(), "has no command line") {
		t.Errorf("the old Sandbox: %v\n%s", err, out)
	}
}

func TestSandboxStopAsksFirst(t *testing.T) {
	f := sandboxPC(t)
	out := new(bytes.Buffer)
	if err := runSandbox(cli.Options{Rest: []string{"stop"}}, out); err != nil || !strings.Contains(out.String(), "nothing to stop") {
		t.Fatalf("none running: %v %s", err, out)
	}
	f.running = []string{"left-over"}
	if err := runSandbox(cli.Options{DryRun: true, Rest: []string{"stop"}}, new(bytes.Buffer)); err != cli.ErrPlanned || f.count("stop") != 0 {
		t.Fatalf("-n: %v, stops %d", err, f.count("stop"))
	}
	if err := runSandbox(cli.Options{Yes: true, Rest: []string{"stop"}}, new(bytes.Buffer)); err != nil || len(f.running) != 0 {
		t.Fatalf("-y: %v, running %v", err, f.running)
	}
	log, _ := os.ReadFile(os.Getenv("LINUXMICE_AUDIT_LOG"))
	if !strings.Contains(string(log), `"sandbox.stop"`) {
		t.Errorf("the stop is not in the change log: %s", log)
	}
}

func TestSandboxConfigEscapesItsFolders(t *testing.T) {
	c := sandboxConfig(`C:\a&b\in`, `C:\<x>\out`, false)
	if !strings.Contains(c, `C:\a&amp;b\in`) || !strings.Contains(c, `C:\&lt;x&gt;\out`) {
		t.Errorf("not escaped: %s", c)
	}
	if strings.Contains(c, "Enable</Networking>") {
		t.Error("the network is on without --network")
	}
}

func TestACommandsOwnExitThreeIsNoQuestion(t *testing.T) {
	err := cli.CommandExit{Code: 3, Msg: "the script exited 3 in the sandbox"}
	if cli.ExitCode(err) != 3 || cli.ExitCode(cli.Answered{Err: err}) != 3 {
		t.Errorf("exit %d", cli.ExitCode(err))
	}
	_ = fmt.Sprint(err)
}

func TestSandboxRunDryRunStartsNothing(t *testing.T) {
	f := sandboxPC(t)
	files := writeScript(t, "check.ps1")
	err := runSandbox(cli.Options{DryRun: true, Rest: []string{"run", files[0], "--network"}}, new(bytes.Buffer))
	if err != cli.ErrPlanned || f.count("start") != 0 {
		t.Fatalf("-n: %v, starts %d", err, f.count("start"))
	}
	if runs := sandboxLastRuns(os.Getenv("HOME"), 5); len(runs) != 0 {
		t.Errorf("-n kept a run: %+v", runs)
	}
}

func TestSandboxRunHonoursTheNetworkPolicy(t *testing.T) {
	f := sandboxPC(t)
	files := writeScript(t, "check.ps1")
	sandboxPolicies = func() map[string]uint32 { return map[string]uint32{"AllowNetworking": 0} }
	err := runSandbox(cli.Options{Rest: []string{"run", files[0], "--network"}}, new(bytes.Buffer))
	if err == nil || !strings.Contains(err.Error(), "AllowNetworking 0") || f.count("start") != 0 {
		t.Fatalf("--network under a policy forbidding it: %v, starts %d", err, f.count("start"))
	}
}

func TestSandboxRunStopsWhatAStartItCannotReadLeft(t *testing.T) {
	f := sandboxPC(t)
	files := writeScript(t, "check.ps1")
	start := f.run
	sandboxWSB = func(ctx context.Context, args ...string) (string, uint32, error) {
		if args[0] == "start" {
			_, _, _ = start(ctx, args...)
			return "Started.", 0, nil
		}
		return start(ctx, args...)
	}
	err := runSandbox(cli.Options{Rest: []string{"run", files[0]}}, new(bytes.Buffer))
	if err == nil || !strings.Contains(err.Error(), "cannot read") || f.count("exec") != 0 {
		t.Fatalf("err %v, execs %d", err, f.count("exec"))
	}
	if len(f.running) != 0 {
		t.Errorf("the sandbox it started is left running: %v", f.running)
	}
}

func TestSandboxRunGivesUpOnTheSignIn(t *testing.T) {
	f := sandboxPC(t)
	sandboxSignInWait = 0
	f.exec = func(context.Context, string) (string, uint32) { return "no logon session", sandboxNoSignIn }
	_, _, err := sandboxExec(sandboxArgs{asUser: true, timeout: time.Minute}, t.TempDir(), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "did not sign in in time") || len(f.running) != 0 {
		t.Fatalf("err %v, running %v", err, f.running)
	}
}

func TestSandboxRunStopsAtCtrlC(t *testing.T) {
	f := sandboxPC(t)
	c := make(chan os.Signal, 1)
	sandboxInterrupt = func() (<-chan os.Signal, func()) { return c, func() {} }
	f.exec = func(ctx context.Context, _ string) (string, uint32) {
		c <- os.Interrupt
		<-ctx.Done()
		return "", 1
	}
	code, timedOut, err := sandboxExec(sandboxArgs{timeout: time.Hour}, t.TempDir(), t.TempDir())
	if code != nil || timedOut || err == nil || !strings.Contains(err.Error(), "Ctrl+C") {
		t.Fatalf("code %v, timed out %v, err %v", code, timedOut, err)
	}
	if len(f.running) != 0 {
		t.Error("Ctrl+C leaves the sandbox running")
	}
}

func TestSandboxRunNamesTheStopWhenATimeoutsStopFails(t *testing.T) {
	f := sandboxPC(t)
	f.stopFails = true
	f.exec = func(ctx context.Context, _ string) (string, uint32) {
		<-ctx.Done()
		return "", 1
	}
	_, timedOut, err := sandboxExec(sandboxArgs{timeout: 20 * time.Millisecond}, t.TempDir(), t.TempDir())
	if !timedOut || err == nil || !strings.Contains(err.Error(), "did not finish") || !strings.Contains(err.Error(), "lmice sandbox stop -y") {
		t.Fatalf("timed out %v, err %v", timedOut, err)
	}
}

func TestSandboxResultIsReadAsUntrusted(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "result.txt")
	if err := os.WriteFile(big, bytes.Repeat([]byte("x"), sandboxResultLimit+10), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := sandboxReadResult(big); len(r) > sandboxResultLimit+200 || !strings.Contains(r, "cut at 64 KB") {
		t.Errorf("an oversized result: %d bytes", len(r))
	}
	if r := sandboxReadResult(dir); !strings.Contains(r, "not a plain file") {
		t.Errorf("a folder: %q", r)
	}
	if r := sandboxReadResult(filepath.Join(dir, "gone.txt")); r != "" {
		t.Errorf("none: %q", r)
	}
	if got := cli.Printable("PASS a\r\n\x1b[2Jtab\there\x07\u009b"); got != "PASS a\n?[2Jtab\there??" {
		t.Errorf("printable: %q", got)
	}
}

func TestSandboxStopWithJSON(t *testing.T) {
	f := sandboxPC(t)
	f.running = []string{"left-over"}
	out := new(bytes.Buffer)
	if err := runSandbox(cli.Options{JSON: true, Yes: true, Rest: []string{"stop"}}, out); err != nil {
		t.Fatal(err)
	}
	var r struct {
		Schema  string   `json:"schema_version"`
		Running []string `json:"running"`
		Stopped []string `json:"stopped"`
	}
	if json.Unmarshal(out.Bytes(), &r) != nil || r.Schema != "linuxmice.sandbox.stop.v1" || len(r.Stopped) != 1 || r.Stopped[0] != "left-over" {
		t.Fatalf("stdout: %s", out)
	}
}
