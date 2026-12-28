package main

import (
	"bytes"
	"errors"
	"io"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// What the stand-in PCs answer: the Rust lmice's windows.rs was recorded
// against the same answers (testdata/windows).
const (
	windowsPCAnswer = `windows=Microsoft Windows 11 Pro |26100|52
machine=Example Computers Inc. Laptop 15 G2
restart_pending=1
defender=1|0
firewall_off=Public
disk_c=510000000000|40000000000
memory=17000000000|6000000000
cpu_load=7
battery=81|True
top=MsMpEng|400000000
top=explorer|200000000
startup=SecurityHealth
startup=OneDrive
task=LinuxMice WSL|Ready
fast_startup=1
gpu=NVIDIA GeForce RTX 3070 Laptop GPU, 610.88, 86, 14.32, P8, 3, 120, 8192
`
	windowsWSLAnswer = `windows=Microsoft Windows 11 Home|26200|5
machine=LENOVO ThinkBook 15 G2 ITL
restart_pending=0
defender=0|3
firewall_off=
disk_c=1000000000000|500000000000
memory=16000000000|8000000000
wsl_memory=800000000
wsl_memory=100000000
cpu_load=3
top=vmmemWSL|800000000
startup=Steam
fast_startup=0
gpu=bad line
`
	windowsSpaceAnswer = `C: 120.5 GB free of 475.7 GB

Boot loggers writing into user folders (they start at every boot):
  none

WSL disks:
     40.2 GB  Ubuntu

Big folders:
      3.1 GB  C:\Users\alice\AppData\Local\Temp
     12.0 GB  C:\Users\alice\Downloads

Largest in Temp:
      1.0 GB  setup.log
`
	windowsOwnKeyText = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMadeUpMadeUpMadeUpMadeUpMadeUpMadeUpMadeUp alice@box1\n"
	windowsGUIKeyText = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGuiGuiGuiGuiGuiGuiGuiGuiGuiGuiGuiGuiGuiGuiGui alice@box-wsl\n"
)

// windowsAsked is one command line a stand-in device was given.
type windowsAsked struct {
	device string
	argv   []string
	stdin  string
}

// windowsStandIn answers as the fleet's devices would: pc1 and pc2 are PCs
// with their own SSH, box-wsl a WSL device, box1 this one (its scripts run
// in sh here, with a kernel that is not WSL's). mode picks an answer:
// status (pc, wsl, bare), door (locked), log (none).
func windowsStandIn(t *testing.T, mode map[string]string, asked *[]windowsAsked) func(Machine, string, []string, string, time.Duration) ran {
	osrelease := filepath.Join(t.TempDir(), "osrelease")
	if err := os.WriteFile(osrelease, []byte("6.8.0-generic\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return func(m Machine, this string, argv []string, stdin string, _ time.Duration) ran {
		*asked = append(*asked, windowsAsked{m.ID, argv, stdin})
		if m.ID == this {
			cmd := exec.Command(argv[0], argv[1:]...)
			cmd.Stdin = strings.NewReader(strings.ReplaceAll(stdin, "/proc/sys/kernel/osrelease", osrelease))
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			return ran{Stdout: stdout.String(), Stderr: stderr.String(), Started: true, Code: cmd.ProcessState.ExitCode(), Err: err}
		}
		ok := func(stdout string) ran { return ran{Stdout: stdout, Started: true} }
		failed := func(stdout, stderr string, code int) ran {
			return ran{Stdout: stdout, Stderr: stderr, Started: true, Code: code, Err: errors.New("exit status " + strconv.Itoa(code))}
		}
		last := argv[len(argv)-1]
		if m.Windows {
			switch last {
			case "linuxmice-door open 0":
				return ok("opened\n")
			case "linuxmice-door status":
				if mode["door"] == "locked" {
					return ok("state=locked\nlog=2026-12-01T10:00:00 locked\nlog=2026-12-02T09:00:00 refused: Get-Process (from 100.64.0.20)\n")
				}
				return failed("", "linuxmice-door : The term 'linuxmice-door' is not recognized as the name of a cmdlet\n", 1)
			}
		}
		text := last + "\n" + stdin
		switch {
		case strings.Contains(text, "& (Join-Path $dir 'lock.ps1')"):
			return ok("something\nlocked\n")
		case strings.Contains(text, "'installed'"):
			return ok("installed\n")
		case strings.Contains(text, "Let LinuxMice in"):
			return ok("asked\n")
		case strings.Contains(text, "ssh-setup.txt"):
			return ok("ok=alice\n")
		case strings.Contains(text, "id_ed25519.pub"):
			return ok(windowsGUIKeyText)
		case strings.Contains(text, "restart_pending="):
			return ok(map[string]string{"": windowsPCAnswer, "wsl": windowsWSLAnswer, "bare": "restart_pending=0\n"}[mode["status"]])
		case strings.Contains(text, "Boot loggers"):
			return ok(windowsSpaceAnswer)
		case strings.Contains(text, "Get-Service sshd"):
			if mode["log"] == "none" {
				return ok("sshd=Running, starts Automatic\n")
			}
			return ok("sshd=Running, starts Automatic\nlog=2026-12-01T10:00:00 locked (from 100.64.0.20)\nlog=2026-12-02T09:00:00 opened (from 100.64.0.20)\n")
		case strings.Contains(text, "FAKE-ERR"):
			return failed("before\nerror: The term 'nosuch' is not recognized\n", "", 1)
		case strings.Contains(text, "FAKE-EXIT4"):
			return failed("found 2\n", "", 4)
		case strings.Contains(text, "FAKE-DOWN"):
			return failed("", "ssh: connect to host 100.64.0.21 port 22: Connection timed out\n", 255)
		case strings.Contains(text, "FAKE-SILENT"):
			return failed("", "", 1)
		}
		return ok("ran:\nStatus   Name   DisplayName\nRunning  sshd   OpenSSH SSH Server\n")
	}
}

// windowsHere makes this device box1 of a made-up fleet (alice's home, a
// throwaway one) whose devices are stand-ins, and gives what they were
// asked.
func windowsHere(t *testing.T, mode map[string]string) *[]windowsAsked {
	t.Helper()
	needsPOSIXShell(t)
	home := filepath.Join(t.TempDir(), "home")
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_CLIENT", "")
	asked := &[]windowsAsked{}
	oldThis, oldMachines, oldRunOn, oldKey, oldSettings, oldSleep := windowsThisDevice, windowsFleetMachines, windowsRunOn, windowsOwnKey, windowsFleetSettings, windowsSleep
	t.Cleanup(func() {
		windowsThisDevice, windowsFleetMachines, windowsRunOn, windowsOwnKey, windowsFleetSettings, windowsSleep = oldThis, oldMachines, oldRunOn, oldKey, oldSettings, oldSleep
		cli.ChangeApproved = false
	})
	windowsThisDevice = func() string { return "box1" }
	windowsFleetMachines = func(string) (string, []Machine, error) {
		ssh := func(addr string) []string { return []string{"ssh", "alice@" + addr} }
		return "box1", []Machine{
			{ID: "box1", Kind: "device", SSH: ssh("100.64.0.20")},
			{ID: "pc1", Kind: "device", Windows: true, SSH: ssh("100.64.0.21")},
			{ID: "box-wsl", Kind: "device", SSH: ssh("100.64.0.22")},
			{ID: "pc2", Kind: "device", Windows: true, SSH: ssh("100.64.0.23"), Data: dataLocal},
		}, nil
	}
	windowsRunOn = windowsStandIn(t, mode, asked)
	windowsOwnKey = func() string { return windowsOwnKeyText }
	windowsFleetSettings = func() map[string]string {
		return map[string]string{"name": "t", "networks": "100.64.0.0/10, 10.78.0.0/24", "gui_device": "box-wsl"}
	}
	windowsSleep = func(time.Duration) {}
	return asked
}

// The lines the Rust lmice's windows.rs answered, against the same
// stand-ins (a made-up home and fleet, a stand-in ssh): testdata/windows
// holds its output, its error and its exit code. lmice-go gives them byte
// for byte.
func TestWindowsAnswersAsTheRustLmiceDid(t *testing.T) {
	lines := map[string]struct {
		mode map[string]string
		args []string
	}{
		"status-pc":          {nil, []string{"windows", "-d", "pc1"}},
		"status-pc-json":     {nil, []string{"windows", "-d", "pc1", "-o", "json"}},
		"status-wsl":         {map[string]string{"status": "wsl"}, []string{"windows", "-d", "box-wsl"}},
		"status-wsl-json":    {map[string]string{"status": "wsl"}, []string{"windows", "--device=box-wsl", "--format", "json"}},
		"status-bare":        {map[string]string{"status": "bare"}, []string{"windows", "-d", "pc1"}},
		"status-bare-json":   {map[string]string{"status": "bare"}, []string{"windows", "-d", "pc1", "-o", "json"}},
		"status-here":        {nil, []string{"windows"}},
		"status-unknown":     {nil, []string{"windows", "-d", "nosuch"}},
		"status-locked-data": {nil, []string{"windows", "-d", "pc2"}},
		"space-pc":           {nil, []string{"windows", "space", "-d", "pc1"}},
		"space-pc-json":      {nil, []string{"windows", "space", "-d", "pc1", "-o", "json"}},
		"space-wsl":          {nil, []string{"windows", "-d", "box-wsl", "space"}},
		"space-local":        {nil, []string{"windows", "space", "-d", "pc2"}},
		"space-silent":       {nil, []string{"windows", "space", "-d", "nosuch"}},
		"run-pc":             {nil, []string{"windows", "run", "-d", "pc1", "--", "Get-Service", "sshd"}},
		"run-nodash":         {nil, []string{"windows", "run", "-d", "pc1", "Get-Service", "-Name", "sshd"}},
		"run-err":            {nil, []string{"windows", "run", "-d", "pc1", "--", "FAKE-ERR"}},
		"run-exit4":          {nil, []string{"windows", "run", "-d", "pc1", "--", "FAKE-EXIT4"}},
		"run-down":           {nil, []string{"windows", "run", "-d", "pc1", "--", "FAKE-DOWN"}},
		"run-silent":         {nil, []string{"windows", "run", "-d", "pc1", "--", "FAKE-SILENT"}},
		"run-wsl":            {nil, []string{"windows", "run", "-d", "box-wsl", "--", "Get-Service", "sshd"}},
		"run-wsl-err":        {nil, []string{"windows", "run", "-d", "box-wsl", "--", "FAKE-ERR"}},
		"run-here":           {nil, []string{"windows", "run", "--", "Get-Service", "sshd"}},
		"run-local":          {nil, []string{"windows", "run", "-d", "pc2", "--", "Get-Service", "sshd"}},
		"ssh-status":         {nil, []string{"windows", "ssh", "status", "-d", "pc1"}},
		"ssh-status-nolog":   {map[string]string{"log": "none"}, []string{"windows", "ssh", "status", "-d", "pc1"}},
		"ssh-status-locked":  {map[string]string{"door": "locked"}, []string{"windows", "ssh", "status", "-d", "pc1"}},
		"ssh-status-json":    {nil, []string{"windows", "ssh", "status", "-d", "pc1", "-o", "json"}},
		"ssh-status-wsl":     {nil, []string{"windows", "ssh", "status", "-d", "box-wsl"}},
		"ssh-status-unknown": {nil, []string{"windows", "ssh", "status", "-d", "nosuch"}},
		"y-on-pc":            {nil, []string{"windows", "ssh", "on", "-d", "pc1", "-y"}},
		"y-on-pc-locked":     {map[string]string{"door": "locked"}, []string{"windows", "ssh", "on", "-d", "pc1", "-y"}},
		"y-off-pc":           {nil, []string{"windows", "ssh", "off", "-d", "pc1", "-y"}},
		"y-off-pc-locked":    {map[string]string{"door": "locked"}, []string{"windows", "ssh", "off", "-d", "pc1", "-y"}},
		"y-on-wsl":           {nil, []string{"windows", "ssh", "-d", "box-wsl", "-y"}},
		"y-on-pc-json":       {nil, []string{"windows", "ssh", "-d", "pc1", "-y", "-o", "json"}},
		"y-run-pc":           {nil, []string{"windows", "run", "-d", "pc1", "--", `if ($x) { "a" } else { $y }`}},
		"y-run-wsl":          {nil, []string{"windows", "run", "-d", "box-wsl", "--", "Get-Service", "sshd"}},
		"y-space-wsl":        {nil, []string{"windows", "space", "-d", "box-wsl"}},
		"y-status-wsl":       {map[string]string{"status": "wsl"}, []string{"windows", "-d", "box-wsl"}},
		"y-status-pc":        {nil, []string{"windows", "-d", "pc1"}},
	}
	exits, err := os.ReadFile(filepath.Join("testdata", "windows", "exits.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(exits)), "\n") {
		name, code, _ := strings.Cut(line, " ")
		c, ok := lines[name]
		if !ok {
			t.Fatalf("no command line for %s", name)
		}
		t.Run(name, func(t *testing.T) {
			windowsHere(t, c.mode)
			var out bytes.Buffer
			err := run(c.args, &out)
			said := ""
			if err != nil {
				said = err.Error() + "\n"
			}
			for _, f := range []struct{ ext, got string }{{".out", out.String()}, {".err", said}} {
				want, _ := os.ReadFile(filepath.Join("testdata", "windows", name+f.ext))
				if f.got != string(want) {
					t.Errorf("%s%s (lmice %s):\ngot:\n%s\nwant:\n%s", name, f.ext, strings.Join(c.args, " "), f.got, want)
				}
			}
			if got := strconv.Itoa(cli.ExitCode(err)); got != code {
				t.Errorf("exit %s, want %s (%v)", got, code, err)
			}
		})
	}
}

// What a device is sent is what the Rust lmice sent (compared byte for
// byte when the goldens were recorded): a PC's script on PowerShell's stdin
// after the prelude, never encoded; a WSL device's sh, its PowerShell in a
// quoted here-document; the door's lines as they are.
func TestWindowsSendsEachDeviceItsScriptAsText(t *testing.T) {
	asked := windowsHere(t, nil)
	if err := run([]string{"windows", "run", "-d", "pc1", "--", "Get-Service", "sshd"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	a := (*asked)[0]
	if !slices.Equal(a.argv, powershellArgv()) || a.stdin != powershellStdin(powershellPrelude+windowsRunWrapper("Get-Service sshd")) {
		t.Errorf("pc1 was sent %q\n%s", a.argv, a.stdin)
	}
	*asked = nil
	if err := run([]string{"windows", "-d", "box-wsl"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	a = (*asked)[0]
	if !slices.Equal(a.argv, []string{"sh", "-s"}) || a.stdin != shellBlock(windowsStatusShell()) || strings.Contains(a.stdin, "EncodedCommand") {
		t.Errorf("box-wsl was sent %q\n%s", a.argv, a.stdin)
	}
	*asked = nil
	if err := run([]string{"windows", "ssh", "status", "-d", "pc1"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if a := (*asked)[0]; !slices.Equal(a.argv, []string{"linuxmice-door status"}) || a.stdin != "" {
		t.Errorf("the door was asked %q %q", a.argv, a.stdin)
	}
}

// The shell a WSL device runs, in sh itself, with stand-ins for WSL's
// kernel, its interop and Windows' PowerShell: every { } and here-document
// does what it should. PowerShell gets the script byte for byte as a PC
// gets it; its answer comes back without carriage returns; a run's exit
// code is the script's; off WSL each says so and exits 3.
func TestWindowsWSLShellsRunInSh(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	got := filepath.Join(dir, "stdin")
	// powershell.exe: keeps its stdin, answers with \r\n, exits as asked.
	ps := "#!/bin/sh\ncat > '" + got + "'\nprintf 'windows=Microsoft Windows 11 Pro|26100|5\\r\\nfast_startup=0\\r\\n'\nexit ${PS_EXIT:-0}\n"
	if err := os.WriteFile(filepath.Join(bin, "powershell.exe"), []byte(ps), 0o755); err != nil {
		t.Fatal(err)
	}
	wsl, notWSL, binfmt := filepath.Join(dir, "wsl"), filepath.Join(dir, "linux"), filepath.Join(dir, "binfmt")
	os.WriteFile(wsl, []byte("6.6.87.2-microsoft-standard-WSL2\n"), 0o644)
	os.WriteFile(notWSL, []byte("6.8.0-generic\n"), 0o644)
	// WSL's interop is registered: nothing is put back (no sudo).
	os.MkdirAll(binfmt, 0o755)
	os.WriteFile(filepath.Join(binfmt, "WSLInterop"), nil, 0o644)
	sh := func(script, kernel string, env ...string) (string, int) {
		script = strings.NewReplacer("/proc/sys/kernel/osrelease", kernel, "/proc/sys/fs/binfmt_misc", binfmt).Replace(script)
		if out, err := exec.Command("sh", "-n", "-c", script).CombinedOutput(); err != nil {
			t.Fatalf("sh -n: %v %s", err, out)
		}
		cmd := exec.Command("sh", "-s")
		cmd.Stdin = strings.NewReader(shellBlock(script))
		cmd.Env = append(os.Environ(), append(env, "PATH="+bin+":"+os.Getenv("PATH"), "WSL_INTEROP=/run/WSL/1_interop")...)
		out, _ := cmd.CombinedOutput()
		return string(out), cmd.ProcessState.ExitCode()
	}
	out, code := sh(windowsStatusShell(), wsl)
	sent, _ := os.ReadFile(got)
	if code != 0 || out != "windows=Microsoft Windows 11 Pro|26100|5\nfast_startup=0\n" {
		t.Errorf("status: %d %q", code, out)
	}
	// $( ) drops the trailing newlines; everything else is as sent.
	if want := powershellStdin(powershellPrelude + windowsWSLStatusScript); string(sent) != want {
		t.Errorf("PowerShell got:\n%s\nwant:\n%s", sent, want)
	}
	if out, code := sh(windowsStatusShell(), notWSL); code != 3 || !strings.Contains(out, "error=not WSL") {
		t.Errorf("status off WSL: %d %q", code, out)
	}
	script := `if ($x) { 'it''s' }` + "\n\nelse { \"$env:USERNAME `$\" }"
	out, code = sh(windowsRunShell(windowsRunWrapper(script)), wsl, "PS_EXIT=4")
	sent, _ = os.ReadFile(got)
	if code != 4 || strings.Contains(out, "\r") || !strings.HasPrefix(out, "windows=") {
		t.Errorf("run: %d %q", code, out)
	}
	if want := powershellStdin(powershellPrelude + windowsRunWrapper(script)); string(sent) != want {
		t.Errorf("PowerShell got:\n%s\nwant:\n%s", sent, want)
	}
	if out, code := sh(windowsRunShell(windowsRunWrapper("x")), notWSL); code != 3 || !strings.Contains(out, "error=not WSL: lmice windows run needs a WSL device") {
		t.Errorf("run off WSL: %d %q", code, out)
	}
}

// lmice windows run's wrapper as a PC runs it (inside powershellStdin's
// & { }): an error line exits 1, a command's own exit code comes back as it
// is. Run with pwsh where it is installed.
func TestWindowsRunFailsOnAnErrorAndKeepsTheExitCode(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("no pwsh here")
	}
	code := func(script string) (int, string) {
		cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", "-")
		cmd.Stdin = strings.NewReader(powershellStdin(windowsRunWrapper(script)))
		out, _ := cmd.Output()
		return cmd.ProcessState.ExitCode(), string(out)
	}
	if c, said := code("'before'; nosuchcommandxyz"); c != 1 || !strings.Contains(said, "error: ") || !strings.Contains(said, "before") {
		t.Errorf("an error: %d %q", c, said)
	}
	if runtime.GOOS != "windows" {
		if c, said := code("sh -c 'exit 4'"); c != 4 {
			t.Errorf("exit 4: %d %q", c, said)
		}
	}
	if c, said := code("'fine'"); c != 0 {
		t.Errorf("fine: %d %q", c, said)
	}
}

// The administrator step through WSL and the door's scripts go as the
// text they are, in here-strings stdin can carry (no blank line in one):
// no Base64, no -Command, run with -File.
func TestWindowsChangesGoAsPlainText(t *testing.T) {
	steps := strings.NewReplacer(windowsKeysMark, "'ssh-ed25519 AAAA k'", windowsNetworksMark, "'100.64.0.0/10'").Replace(windowsSSHSteps)
	screen := windowsOnScreen(steps)
	if strings.Contains(screen, "Base64") || strings.Contains(screen, "-Command") || !strings.Contains(screen, "-File `\"$ask`\"") {
		t.Errorf("the on-screen step:\n%s", screen)
	}
	install := windowsDoorInstall()
	if strings.Contains(install, "FromBase64String") || !strings.Contains(install, "-Value @'\n$ErrorActionPreference = 'Stop'\n") || !strings.Contains(install, "/inheritance:r") {
		t.Errorf("the door's install:\n%s", install)
	}
	for name, script := range map[string]string{"on screen": screen, "door": install, "status": windowsDoorStatusScript, "run": windowsRunWrapper("Get-Process")} {
		if why := powershellStdinRefusal(script); why != "" {
			t.Errorf("%s: %s", name, why)
		}
	}
	if !strings.Contains(windowsDoorScript, `'^linuxmice-door open( \d+)?$'`) || !strings.Contains(windowsDoorScript, "exit 3") || strings.Contains(windowsDoorScript, "ScheduledTask -TaskName 'Lock") {
		t.Error("the door does more than open and tell")
	}
	// Locked keys can run nothing but the door.
	if !strings.Contains(windowsDoorLockScript, "restrict,command=") {
		t.Error("the lock does not restrict the keys")
	}
	if got := windowsScope("100.64.0.0/10, 10.78.0.0/24 8.8.8.0/24"); got != "'100.64.0.0/10', '10.78.0.0/24'" {
		t.Errorf("scope: %s", got)
	}
	if got := windowsScope(""); got != "'100.64.0.0/10'" {
		t.Errorf("scope: %s", got)
	}
}

// lmice windows run's script is its own from its first word, -- or not:
// lmice's own options come before it.
func TestWindowsRunsScriptIsItsOwn(t *testing.T) {
	for _, c := range []struct {
		args []string
		rest []string
		yes  bool
	}{
		{[]string{"windows", "run", "-d", "pc", "--", "Get-Process", "-n", "x", "-y"}, []string{"run", "--", "Get-Process", "-n", "x", "-y"}, false},
		{[]string{"windows", "-d", "pc", "run", "Get-ChildItem", "-o", "json"}, []string{"run", "Get-ChildItem", "-o", "json"}, false},
		{[]string{"windows", "run", "-y", "-d", "pc", "Get-Service", "-Name", "sshd"}, []string{"run", "Get-Service", "-Name", "sshd"}, true},
		{[]string{"windows", "space", "-d", "pc"}, []string{"space"}, false},
	} {
		name, opts, err := cli.ParseExecAware(c.args)
		if err != nil || name != "windows" || !slices.Equal(opts.Rest, c.rest) || opts.Yes != c.yes || !slices.Equal(opts.Devices, []string{"pc"}) {
			t.Errorf("%q: %s %+v %v", c.args, name, opts, err)
		}
	}
}

// What lmice windows run brings back has a private key in it withheld, as
// fleet exec's has (the front door withheld it while Rust answered), and
// the run is in the change log.
func TestWindowsRunWithholdsAKeyAndIsLogged(t *testing.T) {
	windowsHere(t, nil)
	audit := filepath.Join(t.TempDir(), "events.jsonl")
	t.Setenv("LINUXMICE_AUDIT_LOG", audit)
	runOn := windowsRunOn
	windowsRunOn = func(m Machine, this string, argv []string, stdin string, timeout time.Duration) ran {
		if strings.Contains(stdin, "cat-key") {
			return ran{Stdout: "Name\n" + fakeWG + "\n", Started: true}
		}
		return runOn(m, this, argv, stdin, timeout)
	}
	var out bytes.Buffer
	stderr := captureStderr(t, func() {
		if err := run([]string{"windows", "run", "-d", "pc1", "--", "cat-key"}, &out); err != nil {
			t.Error(err)
		}
	})
	noSecretLeft(t, out.String())
	if !strings.HasPrefix(out.String(), "Name\n"+withheldMark) || !strings.Contains(stderr, withheldNote(1)) {
		t.Errorf("%q %q", out.String(), stderr)
	}
	raw, err := os.ReadFile(audit)
	if err != nil || !strings.Contains(string(raw), `"windows.run"`) {
		t.Errorf("the change log: %v %s", err, raw)
	}
}

// windowsAsRunOn puts runOn's own first step (an offline or held device
// takes no step: runOnAway) in front of the stand-ins.
func windowsAsRunOn(t *testing.T) {
	standIn := windowsRunOn
	windowsRunOn = func(m Machine, this string, argv []string, stdin string, timeout time.Duration) ran {
		if why := runOnAway(m, this); why != "" {
			return ran{Code: -1, Err: errors.New(why)}
		}
		return standIn(m, this, argv, stdin, timeout)
	}
}

// The GUI device's fleet key is read for windows ssh on also while that
// device is held (a hold lets reads through), and one that cannot be read
// stops the change, said, never authorizing fewer keys without a word.
func TestWindowsSSHOnReadsTheGUIKeyOfAHeldDeviceAndSaysAMissingOne(t *testing.T) {
	asked := windowsHere(t, nil)
	windowsAsRunOn(t)
	holds := filepath.Join(t.TempDir(), "holds.json")
	t.Setenv("LINUXMICE_HOLDS", holds)
	until := time.Now().Add(time.Hour).Unix()
	if err := os.WriteFile(holds, []byte(`{"schema_version":"linuxmice.holds.v1","holds":[{"device":"box-wsl","until":`+strconv.FormatInt(until, 10)+`,"until_local":"18:00","why":"a call","since":"2026-12-11"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run([]string{"windows", "ssh", "on", "-d", "pc1", "-y"}, &out); err != nil || !strings.Contains(out.String(), "with 2 fleet key(s)") {
		t.Errorf("held GUI device: %v %s", err, out.String())
	}
	// Offline: the key cannot be read, so nothing is changed and it says so.
	machines := windowsFleetMachines
	windowsFleetMachines = func(config string) (string, []Machine, error) {
		this, ms, err := machines(config)
		for i := range ms {
			if ms[i].ID == "box-wsl" {
				ms[i].Offline = "box-wsl is offline (Tailscale last saw it 2 hours ago)"
			}
		}
		return this, ms, err
	}
	*asked = nil
	out.Reset()
	err := run([]string{"windows", "ssh", "on", "-d", "pc1", "-y"}, &out)
	if err == nil || !strings.Contains(err.Error(), "box-wsl") || !strings.Contains(err.Error(), "offline") {
		t.Errorf("offline GUI device: %v %s", err, out.String())
	}
	for _, a := range *asked {
		if strings.Contains(a.stdin, windowsOwnKeyText[:40]) || slices.ContainsFunc(a.argv, func(s string) bool { return strings.Contains(s, windowsOwnKeyText[:40]) }) {
			t.Errorf("keys went to %s with the GUI device's missing", a.device)
		}
	}
}

// windows ssh on through a WSL device waits up to 10 minutes of real time
// for the person to allow it, however long each look takes, as the Rust
// lmice's Instant did (not the sum of its sleeps).
func TestWindowsSSHOnWaitsTenMinutesOfRealTime(t *testing.T) {
	windowsHere(t, nil)
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	oldNow := windowsNow
	t.Cleanup(func() { windowsNow = oldNow })
	windowsNow = func() time.Time { return now }
	windowsSleep = func(d time.Duration) { now = now.Add(d) }
	standIn := windowsRunOn
	looks := 0
	windowsRunOn = func(m Machine, this string, argv []string, stdin string, timeout time.Duration) ran {
		if text := argv[len(argv)-1] + stdin; strings.Contains(text, "ssh-setup.txt') -ErrorAction SilentlyContinue") && !strings.Contains(text, "Let LinuxMice in") {
			// Nobody allowed it yet; each look takes 55 seconds.
			looks++
			now = now.Add(55 * time.Second)
			return ran{Started: true}
		}
		return standIn(m, this, argv, stdin, timeout)
	}
	err := run([]string{"windows", "ssh", "on", "-d", "box-wsl", "-y"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "nobody allowed it within 10 minutes") {
		t.Fatalf("%v", err)
	}
	if looks > 11 {
		t.Errorf("%d looks of a minute each: more than 10 minutes", looks)
	}
}
