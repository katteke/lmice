// lmice sandbox on lmice.exe: Windows Sandbox, a throwaway Windows that
// boots from the PC's own Windows in seconds and is discarded when it
// stops, as the place to try a change before it reaches the PC.
//
//   - lmice sandbox: whether Sandbox is usable here (on, its version, the
//     IT policies that limit it), a sandbox left running, what sandboxes
//     cost the PC's kernel until a restart, and the last runs.
//   - lmice sandbox run SCRIPT.ps1: the script in a fresh sandbox, with no
//     network, clipboard, microphone, camera, printer or GPU of the PC; it
//     reads one folder (the script and the --with files) and writes one
//     (its results, kept under lmice's state); lmice exits with the
//     script's own exit code.
//   - lmice sandbox stop: a sandbox left running, stopped after the
//     question (what is inside it is discarded).
//
// lmice drives Sandbox with wsb.exe, its own command line (Windows 11 24H2
// and later, learn.microsoft.com/.../windows-sandbox/windows-sandbox-cli,
// read 2026-12-02): wsb start with the configuration as text, wsb exec to
// run the script (it waits and prints {"ExitCode": N}; it passes no input
// or output, so the script writes its results to the folder), and always
// wsb stop. A sandbox ended by killing its processes left its session
// behind, and the next start failed with "too many sessions" (2026-12-02).
// docs/reference/windows-sandbox.md has the facts, docs/architecture/
// windows-sandbox.md what this command is for and how to use it.
package main

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

const (
	sandboxSchema    = "linuxmice.sandbox.v1"
	sandboxRunSchema = "linuxmice.sandbox.run.v1"
	// The folders a script sees in the sandbox: it reads the first and
	// writes the second.
	sandboxIn  = `C:\tryout\in`
	sandboxOut = `C:\tryout\out`
	// sandboxNoSignIn is wsb exec's code while the sandbox's user is not
	// signed in yet (0x80070520, "the logon session does not exist").
	sandboxNoSignIn = 0x80070520
	// sandboxIssueLeak: each sandbox leaves file handles in the PC's
	// kernel (the System process) until a restart.
	sandboxIssueLeak = "https://github.com/microsoft/Windows-Sandbox/issues/126"
)

// sandboxPolicyNames are the Group Policy values (HKLM\SOFTWARE\Policies\
// Microsoft\Windows\Sandbox) an organization may set; 0 forbids.
var sandboxPolicyNames = []string{"AllowNetworking", "AllowMappedFolders", "AllowWriteToMappedFolders", "AllowClipboardRedirection", "AllowAudioInput", "AllowVideoInput", "AllowPrinterRedirection", "AllowVGPU"}

// SandboxKernel is what the PC's kernel holds now; sandboxes add to it
// until a restart (sandboxIssueLeak).
type SandboxKernel struct {
	SystemHandles int   `json:"system_handles,omitempty"`
	PagedPoolMB   int64 `json:"paged_pool_mb,omitempty"`
	UpHours       int   `json:"up_hours,omitempty"`
}

// SandboxRun is one run's record, kept as run.json beside its results.
type SandboxRun struct {
	Schema   string   `json:"schema_version"`
	Script   string   `json:"script"`
	With     []string `json:"with"`
	AsUser   bool     `json:"as_user"`
	Network  bool     `json:"network"`
	Started  string   `json:"started"`
	Seconds  int      `json:"seconds"`
	ExitCode *int     `json:"exit_code"`
	TimedOut bool     `json:"timed_out,omitempty"`
	Error    string   `json:"error,omitempty"`
	// Out is the folder the script wrote (C:\tryout\out inside).
	Out    string        `json:"out"`
	Before SandboxKernel `json:"kernel_before"`
	After  SandboxKernel `json:"kernel_after"`
	// Result is result.txt, the script's own report, when it wrote one.
	Result string `json:"result,omitempty"`
}

// SandboxReport is lmice sandbox's answer.
type SandboxReport struct {
	Schema  string `json:"schema_version"`
	Device  string `json:"device"`
	Status  string `json:"status"`
	Detail  string `json:"detail"`
	Version string `json:"version,omitempty"`
	// Running are the ids of sandboxes running now (Windows runs one).
	Running  []string          `json:"running"`
	Policies map[string]uint32 `json:"policies"`
	Kernel   SandboxKernel     `json:"kernel"`
	Runs     []SandboxRun      `json:"runs"`
}

// sandboxWSB runs wsb.exe and returns what it printed and its exit code;
// err only when it could not start (a variable: a test stands in).
var sandboxWSB = func(ctx context.Context, args ...string) (string, uint32, error) {
	cmd := exec.CommandContext(ctx, "wsb.exe", args...)
	// A child that keeps wsb's output open does not hold lmice past the
	// context's end.
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState == nil {
		return string(out), 0, err
	}
	return string(out), uint32(cmd.ProcessState.ExitCode()), nil
}

// sandboxConnect opens the sandbox's window, which signs its user in. wsb
// connect may not return while the window is open, so it is not waited
// for; wsb stop closes the window.
var sandboxConnect = func(id string) error {
	cmd := exec.Command("wsb.exe", "connect", "--id", id)
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}

// sandboxInstalled: wsb.exe is there (the Sandbox app, Windows 11 24H2 and
// later), and Windows' optional feature is on (WindowsSandbox.exe).
var sandboxInstalled = func() (wsb, feature bool) {
	_, err := exec.LookPath("wsb.exe")
	feature = sandboxExists(filepath.Join(os.Getenv("WINDIR"), "System32", "WindowsSandbox.exe"))
	return err == nil, feature
}

// sandboxSignInWait is how long an --as-user run waits for the sandbox's
// user to sign in; sandboxRetry how often it asks.
var sandboxSignInWait, sandboxRetry = 2 * time.Minute, 3 * time.Second

func sandboxHome() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", errors.New("the home folder is not known (USERPROFILE is not set)")
	}
	return home, nil
}

func sandboxRunsDir(home string) string {
	return filepath.Join(home, ".local", "state", "linuxmice", "sandbox", "runs")
}

// cmdSandbox is `lmice sandbox` in the command table (main.go): its help and how it runs.
var cmdSandbox = Command{
	Name:       "sandbox",
	About:      "Windows Sandbox, a throwaway Windows made from this PC's own in seconds and discarded when it stops, as the place to try a change before it reaches the PC: whether it is usable here (on, its version, an organization's policies), a sandbox left running, what sandboxes leave in the kernel until a restart, and the last runs; run SCRIPT.ps1 runs a script in a fresh one with nothing of the PC shared but one folder it reads (the script and --with files, as C:\\tryout\\in) and one it writes (C:\\tryout\\out, kept under lmice's state) and exits with the script's own code; stop stops one left running. Exit 4 when Sandbox is off or a sandbox runs",
	Example:    "lmice sandbox; lmice sandbox run check.ps1 --with lmice.exe; lmice sandbox run account-check.ps1 --as-user; lmice sandbox stop -y",
	Data:       dataShows,
	words:      true,
	options:    "Options: -o json; run SCRIPT.ps1 [--with FILE]... (repeatable), --as-user (as the sandbox's signed-in user, an administrator there, its window open; else as SYSTEM, no window), --network (the sandbox reaches the network, the PC's too), --timeout 10m (1m to 2h); stop -n, -y\n",
	run:        runSandbox,
	ownMachine: true,
	Systems:    []string{"windows"},
}

func runSandbox(opts cli.Options, out io.Writer) error {
	if !platform.NativeWindows {
		return cli.UsageError("lmice sandbox is lmice.exe's: it runs a try-out in Windows Sandbox on a Windows PC")
	}
	if opts.Fleet || len(opts.Devices) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice sandbox on %s uses this PC's own Windows Sandbox", platform.GoOnlyName()))
	}
	home, err := sandboxHome()
	if err != nil {
		return err
	}
	switch {
	case len(opts.Rest) == 0:
		return sandboxStatus(opts, out, home)
	case opts.Rest[0] == "run":
		return sandboxRunCommand(opts, out, home, opts.Rest[1:])
	case opts.Rest[0] == "stop" && len(opts.Rest) == 1:
		return sandboxStop(opts, out)
	}
	return cli.UsageError("lmice sandbox shows Windows Sandbox here; lmice sandbox run SCRIPT.ps1 [--with FILE]... [--as-user] [--network] [--timeout 10m]; lmice sandbox stop -y")
}

// sandboxRunning: the ids wsb list gives.
func sandboxRunning() ([]string, error) {
	text, code, err := sandboxWSB(context.Background(), "list", "--raw")
	if err != nil || code != 0 {
		return nil, fmt.Errorf("wsb list failed: %s", strings.TrimSpace(text+" "+errText(err)))
	}
	var list struct {
		Environments []struct{ Id string } `json:"WindowsSandboxEnvironments"`
	}
	if err := json.Unmarshal([]byte(jsonPart(text)), &list); err != nil {
		return nil, fmt.Errorf("wsb list said what lmice cannot read: %s", strings.TrimSpace(text))
	}
	ids := []string{}
	for _, e := range list.Environments {
		ids = append(ids, e.Id)
	}
	return ids, nil
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// jsonPart is the JSON document in wsb's output: --raw prints it alone, but
// a line of the CLI's own may stand before it.
func jsonPart(text string) string {
	if i := strings.Index(text, "{"); i >= 0 {
		return text[i:]
	}
	return text
}

const sandboxOffHint = "an administrator turns Windows Sandbox on once, then restarts: Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All (Windows 10/11 Pro, Enterprise or Education, with virtualization on in the firmware)"

// sandboxUsable says why Sandbox cannot run here, "" when it can.
func sandboxUsable() string {
	wsb, feature := sandboxInstalled()
	switch {
	case wsb:
		return ""
	case feature:
		return "Windows Sandbox is on but has no command line (wsb.exe): the Sandbox app from the Microsoft Store brings it on Windows 11 24H2 and later; start Windows Sandbox once from Start and it updates itself"
	}
	return "Windows Sandbox is not on here: " + sandboxOffHint
}

func sandboxStatus(opts cli.Options, out io.Writer, home string) error {
	r := SandboxReport{Schema: sandboxSchema, Device: platform.DeviceName(""), Running: []string{}, Policies: sandboxPolicies(), Kernel: sandboxKernel(), Runs: sandboxLastRuns(home, 5)}
	if why := sandboxUsable(); why != "" {
		r.Status, r.Detail = "off", why
	} else {
		if text, code, err := sandboxWSB(context.Background(), "--version"); err == nil && code == 0 {
			r.Version = strings.TrimSpace(text)
		}
		running, err := sandboxRunning()
		switch {
		case err != nil:
			r.Status, r.Detail = "warn", err.Error()
		case len(running) > 0:
			r.Running = running
			r.Status, r.Detail = "warn", fmt.Sprintf("a sandbox runs (%s): lmice sandbox run starts only when none does; stop it with lmice sandbox stop -y, which discards what is in it", strings.Join(running, ", "))
		default:
			r.Status, r.Detail = "ok", "Windows Sandbox is ready: lmice sandbox run SCRIPT.ps1 tries a script in a fresh one"
		}
		if blocked := sandboxBlocked(r.Policies); blocked != "" && r.Status == "ok" {
			r.Status, r.Detail = "warn", blocked
		}
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, r); err != nil {
			return err
		}
	} else {
		sandboxPrintStatus(out, r)
	}
	// Sandbox not turned on is how the PC is set up, not a finding (exit 0;
	// it gave 4, which lmice windows run passed on as a failure); one on
	// but unusable, or a policy or a sandbox in the way, is.
	if r.Status != "ok" && !strings.HasPrefix(r.Detail, "Windows Sandbox is not on here") {
		return cli.ErrFound
	}
	return nil
}

// sandboxBlocked says which policy keeps lmice sandbox run from working.
func sandboxBlocked(policies map[string]uint32) string {
	if v, ok := policies["AllowMappedFolders"]; ok && v == 0 {
		return "an organization's policy forbids mapping folders into Windows Sandbox (AllowMappedFolders 0), so lmice sandbox run cannot hand a script in"
	}
	if v, ok := policies["AllowWriteToMappedFolders"]; ok && v == 0 {
		return "an organization's policy forbids writing to mapped folders (AllowWriteToMappedFolders 0), so a script in the sandbox cannot hand its results back"
	}
	return ""
}

func sandboxPrintStatus(out io.Writer, r SandboxReport) {
	version := ""
	if r.Version != "" {
		version = " (wsb " + r.Version + ")"
	}
	fmt.Fprintf(out, "Windows Sandbox on %s: %s%s\n", r.Device, r.Status, version)
	fmt.Fprintf(out, "  %s\n", r.Detail)
	if len(r.Policies) > 0 {
		var set []string
		for _, name := range sandboxPolicyNames {
			if v, ok := r.Policies[name]; ok {
				set = append(set, fmt.Sprintf("%s %d", name, v))
			}
		}
		fmt.Fprintf(out, "  set by policy: %s\n", strings.Join(set, ", "))
	}
	if line := sandboxKernelLine(r.Kernel); line != "" {
		fmt.Fprintf(out, "  the kernel now: %s; each sandbox leaves some of this until a restart (%s)\n", line, sandboxIssueLeak)
	}
	if len(r.Runs) > 0 {
		fmt.Fprintln(out, "  last runs:")
		for _, run := range r.Runs {
			fmt.Fprintf(out, "    %s  %s\n", run.Started, sandboxRunLine(run))
		}
	}
}

// sandboxRunLine is one run said briefly: the script, how it ended, where
// its results are.
func sandboxRunLine(run SandboxRun) string {
	end := "no exit code"
	switch {
	case run.TimedOut:
		end = "timed out"
	case run.ExitCode != nil:
		end = fmt.Sprintf("exit %d", *run.ExitCode)
	case run.Error != "":
		end = "failed: " + run.Error
	}
	return fmt.Sprintf("%s  %s  %d s  %s", run.Script, end, run.Seconds, run.Out)
}

// sandboxLastRuns are the newest n runs' records.
func sandboxLastRuns(home string, n int) []SandboxRun {
	dirs, _ := os.ReadDir(sandboxRunsDir(home))
	names := []string{}
	for _, d := range dirs {
		if d.IsDir() {
			names = append(names, d.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	runs := []SandboxRun{}
	for _, name := range names {
		if len(runs) == n {
			break
		}
		data, err := os.ReadFile(filepath.Join(sandboxRunsDir(home), name, "run.json"))
		var run SandboxRun
		if err == nil && json.Unmarshal(data, &run) == nil {
			runs = append(runs, run)
		}
	}
	return runs
}

// sandboxArgs is lmice sandbox run's command line.
type sandboxArgs struct {
	script  string
	with    []string
	asUser  bool
	network bool
	timeout time.Duration
}

func parseSandboxArgs(rest []string) (sandboxArgs, error) {
	a := sandboxArgs{timeout: 10 * time.Minute}
	usage := "lmice sandbox run SCRIPT.ps1 [--with FILE]... [--as-user] [--network] [--timeout 10m]"
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		value := func() (string, error) {
			if i+1 >= len(rest) {
				return "", cli.UsageError(w + " takes a value: " + usage)
			}
			i++
			return rest[i], nil
		}
		switch {
		case w == "--with":
			v, err := value()
			if err != nil {
				return a, err
			}
			a.with = append(a.with, v)
		case w == "--as-user":
			a.asUser = true
		case w == "--network":
			a.network = true
		case w == "--timeout":
			v, err := value()
			if err != nil {
				return a, err
			}
			d, err := time.ParseDuration(v)
			if err != nil || d < time.Minute || d > 2*time.Hour {
				return a, cli.UsageError("--timeout takes 1m to 2h, as 10m or 1h30m")
			}
			a.timeout = d
		case strings.HasPrefix(w, "-"):
			return a, cli.UsageError("lmice sandbox run does not take " + w + ": " + usage)
		case a.script == "":
			a.script = w
		default:
			return a, cli.UsageError("one script at a time: " + usage)
		}
	}
	if a.script == "" {
		return a, cli.UsageError("which script? " + usage)
	}
	if !strings.EqualFold(filepath.Ext(a.script), ".ps1") {
		return a, cli.UsageError("the script is a PowerShell script (.ps1), run as powershell -File SCRIPT -Out " + sandboxOut)
	}
	if !sandboxExists(a.script) {
		return a, cli.UsageError(a.script + " is not there")
	}
	seen := map[string]bool{"run.ps1": true}
	for _, f := range a.with {
		base := strings.ToLower(filepath.Base(f))
		info, err := os.Stat(f)
		switch {
		case err != nil:
			return a, cli.UsageError("--with " + f + ": it is not there")
		case info.IsDir():
			return a, cli.UsageError("--with " + f + " is a folder: --with takes files, each once")
		case base == "run.ps1":
			return a, cli.UsageError("--with " + f + ": run.ps1 is the script's own name in the sandbox")
		case seen[base]:
			return a, cli.UsageError("--with " + f + ": a file of that name is handed in already")
		}
		seen[base] = true
	}
	return a, nil
}

// sandboxConfig is the sandbox's configuration, as a .wsb file holds it:
// nothing of the PC is shared but the two folders (no network unless
// asked, no clipboard, microphone, camera, printer or GPU), and the window
// an --as-user run opens is Protected Client's (AppContainer).
func sandboxConfig(in, outDir string, network bool) string {
	esc := func(s string) string {
		var b strings.Builder
		_ = xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	net := "Disable"
	if network {
		net = "Enable"
	}
	return "<Configuration>" +
		"<Networking>" + net + "</Networking><vGPU>Disable</vGPU><AudioInput>Disable</AudioInput><VideoInput>Disable</VideoInput>" +
		"<ClipboardRedirection>Disable</ClipboardRedirection><PrinterRedirection>Disable</PrinterRedirection><ProtectedClient>Enable</ProtectedClient>" +
		"<MappedFolders>" +
		"<MappedFolder><HostFolder>" + esc(in) + "</HostFolder><SandboxFolder>" + sandboxIn + "</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>" +
		"<MappedFolder><HostFolder>" + esc(outDir) + "</HostFolder><SandboxFolder>" + sandboxOut + "</SandboxFolder><ReadOnly>false</ReadOnly></MappedFolder>" +
		"</MappedFolders></Configuration>"
}

var sandboxNameChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// sandboxResultLimit is how much of result.txt lmice reads: the script
// writes it, so it is read as untrusted text, a plain file only.
const sandboxResultLimit = 64 << 10

func sandboxRunCommand(opts cli.Options, out io.Writer, home string, rest []string) error {
	a, err := parseSandboxArgs(rest)
	if err != nil {
		return err
	}
	if why := sandboxUsable(); why != "" {
		return errors.New(why)
	}
	policies := sandboxPolicies()
	if blocked := sandboxBlocked(policies); blocked != "" {
		return errors.New(blocked)
	}
	if v, ok := policies["AllowNetworking"]; ok && v == 0 && a.network {
		return errors.New("an organization's policy forbids the sandbox's network (AllowNetworking 0), so --network cannot give it one")
	}
	running, err := sandboxRunning()
	if err != nil {
		return err
	}
	if len(running) > 0 {
		return fmt.Errorf("a sandbox runs already (%s) and Windows runs one at a time: stop it with lmice sandbox stop -y, which discards what is in it", strings.Join(running, ", "))
	}
	if opts.DryRun {
		fmt.Fprintln(os.Stderr, fleetTag(os.Stderr)+"dry run, would: "+sandboxPlan(a, sandboxRunsDir(home)))
		return cli.ErrPlanned
	}

	started := time.Now()
	name := strings.TrimSuffix(filepath.Base(a.script), filepath.Ext(a.script))
	if err := os.MkdirAll(sandboxRunsDir(home), 0o700); err != nil {
		return err
	}
	// A folder of its own per run, even for two in the same second.
	dir, err := os.MkdirTemp(sandboxRunsDir(home), started.Format("20060102-150405")+"-"+sandboxNameChars.ReplaceAllString(name, "_")+"-")
	if err != nil {
		return err
	}
	in, outDir := filepath.Join(dir, "in"), filepath.Join(dir, "out")
	for _, d := range []string{in, outDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return err
		}
	}
	// in holds copies only, made for this run: removed when it ends.
	defer os.RemoveAll(in)
	if err := copyFile(a.script, filepath.Join(in, "run.ps1")); err != nil {
		return err
	}
	with := []string{}
	for _, f := range a.with {
		if err := copyFile(f, filepath.Join(in, filepath.Base(f))); err != nil {
			return err
		}
		with = append(with, filepath.Base(f))
	}

	run := SandboxRun{Schema: sandboxRunSchema, Script: filepath.Base(a.script), With: with, AsUser: a.asUser, Network: a.network, Started: started.Format("2006-01-02 15:04:05"), Out: outDir, Before: sandboxKernel()}
	if !opts.JSON {
		fmt.Fprintf(out, "Starting a fresh Windows Sandbox for %s (results in %s)\n", run.Script, outDir)
	}
	code, timedOut, runErr := sandboxExec(a, in, outDir)
	run.Seconds = int(time.Since(started).Seconds())
	run.TimedOut = timedOut
	run.ExitCode = code
	if runErr != nil {
		run.Error = runErr.Error()
	}
	run.After = sandboxKernel()
	run.Result = sandboxReadResult(filepath.Join(outDir, "result.txt"))
	if data, err := json.MarshalIndent(run, "", "  "); err == nil {
		if err := os.WriteFile(filepath.Join(dir, "run.json"), append(data, '\n'), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "the run's record was not kept: %v\n", err)
		}
	}

	if opts.JSON {
		if err := cli.WriteJSON(out, run); err != nil {
			return err
		}
	} else {
		if run.Result != "" {
			fmt.Fprint(out, cli.Printable(strings.TrimRight(run.Result, "\r\n"))+"\n")
		}
		left := ""
		if b, a := run.Before.SystemHandles, run.After.SystemHandles; b > 0 && a > b {
			left = fmt.Sprintf("; the kernel holds %d more handles until a restart (%s)", a-b, sandboxIssueLeak)
		}
		fmt.Fprintf(out, "Sandbox ended: %s%s\n", sandboxRunLine(run), left)
	}
	var ended error
	switch {
	case runErr != nil:
		ended = runErr
	case code != nil && *code != 0:
		ended = cli.CommandExit{Code: *code, Msg: fmt.Sprintf("the script exited %d in the sandbox", *code)}
	}
	if ended != nil && opts.JSON {
		// The run's record said it on stdout, its exit code included.
		return cli.Answered{Err: ended}
	}
	return ended
}

// sandboxPlan is what a run would do, as -n says it.
func sandboxPlan(a sandboxArgs, runs string) string {
	as, net, with := "as SYSTEM, with no window", "no network", ""
	if a.asUser {
		as = "as the sandbox's signed-in user, its window open"
	}
	if a.network {
		net = "the network on (the PC's own network too)"
	}
	if len(a.with) > 0 {
		names := []string{}
		for _, f := range a.with {
			names = append(names, filepath.Base(f))
		}
		with = ", handing in " + strings.Join(names, ", ")
	}
	return fmt.Sprintf("Run %s in a fresh Windows Sandbox %s, %s, no clipboard, microphone, camera, printer or GPU of this PC%s; stop it after %s at most; keep what it writes in a new folder under %s", filepath.Base(a.script), as, net, with, a.timeout, runs)
}

// sandboxReadResult is result.txt as the script wrote it: a plain file
// only (not a link out of the folder), at most sandboxResultLimit of it.
func sandboxReadResult(path string) string {
	info, err := os.Lstat(path)
	switch {
	case err != nil:
		return ""
	case !info.Mode().IsRegular():
		return "(result.txt is not a plain file; lmice did not read it)"
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	data, _ := io.ReadAll(io.LimitReader(f, sandboxResultLimit+1))
	if len(data) > sandboxResultLimit {
		return string(data[:sandboxResultLimit]) + fmt.Sprintf("\n(cut at %d KB; the whole file is in the results folder)", sandboxResultLimit>>10)
	}
	return string(data)
}

// sandboxStartWait and sandboxStopWait bound wsb start and wsb stop, which
// --timeout does not cover.
var sandboxStartWait, sandboxStopWait = 3 * time.Minute, 2 * time.Minute

// sandboxInterrupt is Ctrl+C at lmice's console (a variable: a test sends
// one).
var sandboxInterrupt = func() (<-chan os.Signal, func()) {
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt)
	return c, func() { signal.Stop(c) }
}

// sandboxExec starts the sandbox, runs the script, and stops the sandbox
// on every way out: a failure, the timeout, Ctrl+C. code is the script's,
// nil when it did not end on its own.
func sandboxExec(a sandboxArgs, in, outDir string) (code *int, timedOut bool, err error) {
	life, cancel := context.WithCancel(context.Background())
	defer cancel()
	interrupts, release := sandboxInterrupt()
	defer release()
	var interrupted atomic.Bool
	go func() {
		select {
		case <-interrupts:
			interrupted.Store(true)
			cancel()
		case <-life.Done():
		}
	}()

	startCtx, startDone := context.WithTimeout(life, sandboxStartWait)
	text, status, err := sandboxWSB(startCtx, "start", "--raw", "--config", sandboxConfig(in, outDir, a.network))
	startDone()
	var started struct{ Id string }
	if err != nil || status != 0 || json.Unmarshal([]byte(jsonPart(text)), &started) != nil || started.Id == "" {
		failed := fmt.Errorf("wsb start failed: %s", strings.TrimSpace(text+" "+errText(err)))
		if err == nil && status == 0 {
			failed = fmt.Errorf("wsb start said what lmice cannot read: %s", strings.TrimSpace(text))
		}
		// None ran before this start, so one running now is its own.
		return nil, false, errors.Join(failed, sandboxStopAll())
	}
	defer func() {
		err = errors.Join(err, sandboxStopOne(started.Id))
	}()

	runAs := "System"
	if a.asUser {
		if err := sandboxConnect(started.Id); err != nil {
			return nil, false, fmt.Errorf("wsb connect failed: %v", err)
		}
		runAs = "ExistingLogin"
	}
	ctx, done := context.WithTimeout(life, a.timeout)
	defer done()
	command := "powershell.exe -NoProfile -ExecutionPolicy Bypass -File " + sandboxIn + `\run.ps1 -Out ` + sandboxOut
	signInBy := time.Now().Add(sandboxSignInWait)
	for {
		text, status, err = sandboxWSB(ctx, "exec", "--raw", "--id", started.Id, "-r", runAs, "-c", command)
		switch {
		case interrupted.Load():
			return nil, false, errors.New("interrupted (Ctrl+C)")
		case ctx.Err() != nil:
			return nil, true, fmt.Errorf("the script did not finish within %s", a.timeout)
		case err != nil:
			return nil, false, fmt.Errorf("wsb exec failed: %v", err)
		case status == sandboxNoSignIn && a.asUser && time.Now().Before(signInBy):
			time.Sleep(sandboxRetry)
			continue
		case status == sandboxNoSignIn:
			return nil, false, errors.New("the sandbox's user did not sign in in time (wsb exec: the logon session does not exist)")
		case status != 0:
			return nil, false, fmt.Errorf("wsb exec could not run the script (0x%08X): %s", status, strings.TrimSpace(text))
		}
		var result struct{ ExitCode *int }
		if json.Unmarshal([]byte(jsonPart(text)), &result) != nil || result.ExitCode == nil {
			return nil, false, fmt.Errorf("wsb exec said what lmice cannot read: %s", strings.TrimSpace(text))
		}
		return result.ExitCode, false, nil
	}
}

// sandboxStopOne stops one sandbox, within sandboxStopWait.
func sandboxStopOne(id string) error {
	ctx, done := context.WithTimeout(context.Background(), sandboxStopWait)
	defer done()
	text, status, err := sandboxWSB(ctx, "stop", "--id", id)
	if err != nil || status != 0 {
		return fmt.Errorf("wsb stop --id %s failed (%s): the sandbox may still run; lmice sandbox stop -y stops it", id, strings.TrimSpace(text+" "+errText(err)))
	}
	return nil
}

// sandboxStopAll stops every sandbox wsb list shows.
func sandboxStopAll() error {
	running, err := sandboxRunning()
	if err != nil {
		return err
	}
	var failed error
	for _, id := range running {
		failed = errors.Join(failed, sandboxStopOne(id))
	}
	return failed
}

func sandboxStop(opts cli.Options, out io.Writer) error {
	if why := sandboxUsable(); why != "" {
		return errors.New(why)
	}
	running, err := sandboxRunning()
	if err != nil {
		return err
	}
	report := map[string]any{"schema_version": "linuxmice.sandbox.stop.v1", "running": running, "stopped": []string{}}
	if len(running) == 0 {
		if opts.JSON {
			return cli.WriteJSON(out, report)
		}
		fmt.Fprintln(out, "No sandbox runs; nothing to stop.")
		return nil
	}
	question := fmt.Sprintf("Stop the Windows Sandbox %s with wsb stop, discarding everything inside it (what it wrote to a mapped folder stays)?", strings.Join(running, ", "))
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	var failed error
	stopped := []string{}
	for _, id := range running {
		if err := sandboxStopOne(id); err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		stopped = append(stopped, id)
		if !opts.JSON {
			fmt.Fprintf(out, "stopped %s\n", id)
		}
	}
	changes.RecordApproved("sandbox.stop", question, failed)
	if opts.JSON {
		report["stopped"] = stopped
		if err := cli.WriteJSON(out, report); err != nil {
			return err
		}
		if failed != nil {
			return cli.Answered{Err: failed}
		}
	}
	return failed
}

func sandboxExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// sandboxKernel and sandboxPolicies read this PC (sandbox_windows.go);
// variables, so a test stands in.
var (
	sandboxKernel   = readSandboxKernel
	sandboxPolicies = readSandboxPolicies
)

// sandboxKernelLine says what was read of the kernel, "" when nothing was.
func sandboxKernelLine(k SandboxKernel) string {
	var parts []string
	if k.SystemHandles > 0 {
		parts = append(parts, fmt.Sprintf("%d handles in the System process", k.SystemHandles))
	}
	if k.PagedPoolMB > 0 {
		parts = append(parts, fmt.Sprintf("paged pool %d MB", k.PagedPoolMB))
	}
	if len(parts) > 0 && k.UpHours >= 0 {
		parts = append(parts, fmt.Sprintf("up %d h", k.UpHours))
	}
	return strings.Join(parts, ", ")
}
