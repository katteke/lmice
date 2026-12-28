package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// Every PowerShell script lmice-go ships is a file in this folder, embedded
// by the feature that runs it, and listed here with what it is: a probe (a
// read-only reader run on the PC in whatever language mode it enforces,
// locally by lmice.exe or over the PC's SSH), the install script (a template
// the install site renders) or the SSH steps (a template install.ps1 and
// `lmice windows ssh` fill in). The tests below hand each one, as it runs,
// to PowerShell itself.

// windowsProbes are the probes by name. An organisation's managed Windows
// (WDAC or AppLocker) holds them to Constrained Language Mode, which refuses
// .NET types outside its short list.
func windowsProbes() map[string]string {
	return map[string]string{"health": healthWindowsProbe, "hardware": hardwareWindowsProbe, "intrusion": intrusionWindowsProbe, "inventory": inventoryWindowsProbe, "ports": portsWindowsProbe, "power": powerWindowsProbe, "services": servicesWindowsProbe, "space": spaceWindowsProbe, "ssh": sshWindowsProbe, "tweaks": tweaksWindowsProbe, "heat": heatWindowsProbe, "deps": depsWindowsProbe, "vpn": vpnWindowsScript}
}

// windowsScriptFiles are the .ps1 files the list above and the templates
// cover, by file name.
func windowsScriptFiles() map[string]string {
	files := map[string]string{"install.ps1": installPs1, "uninstall.ps1": uninstallPs1, "windows-ssh.ps1": windowsSSHSteps, "wsl-stop.ps1": wslStopScript, "dotnet-fix.ps1": dotnetFixScript, "reach-key.ps1": reachKeyScript, "checkouts-task.ps1": checkoutsTaskPs1, "rename-windows.ps1": renameWindowsScript, "debloat-windows.ps1": debloatWindowsScript, "schedules-windows.ps1": schedulesWindowsScript, "events-windows.ps1": eventsWindowsScript, "displaywindows.ps1": displayWindowsScript, "harden-windows.ps1": hardenWindowsScript, "windows-status.ps1": windowsStatusScript, "github-keys.ps1": githubKeysScript, "firewall-rules.ps1": firewallRulesScript, "browsers-windows.ps1": browsersWindowsProbe, "windows-wsl-status.ps1": windowsWSLStatusScript, "windows-space.ps1": windowsSpaceScript, "windows-door.ps1": windowsDoorScript, "windows-door-lock.ps1": windowsDoorLockScript}
	for _, f := range []struct{ file, text string }{
		{"health-probe.ps1", healthProbeBase}, {"health-security.ps1", healthSecurityProbe}, {"hardware.ps1", hardwareWindowsProbe}, {"intrusion-windows.ps1", intrusionWindowsProbe},
		{"inventory.ps1", inventoryWindowsProbe}, {"ports.ps1", portsWindowsScript}, {"power-windows.ps1", powerWindowsProbe},
		{"services.ps1", servicesWindowsProbe}, {"space-windows.ps1", spaceWindowsProbe}, {"ssh-windows.ps1", sshWindowsProbe}, {"tweaks-windows.ps1", tweaksWindowsProbe}, {"heat-windows.ps1", heatWindowsProbe}, {"deps-probe.ps1", depsWindowsProbe}, {"vpn-windows.ps1", vpnWindowsScript},
	} {
		files[f.file] = f.text
	}
	return files
}

// A script added to lmicego without a place in the lists above would ship
// unread by PowerShell: refused here, and each listed file is the one
// embedded.
func TestEveryWindowsScriptIsListed(t *testing.T) {
	needsPOSIXShell(t)
	listed := windowsScriptFiles()
	if len(listed) != len(windowsProbes())+22 {
		t.Fatalf("%d files listed for %d probes and twenty-two scripts of their own (health's security part, the firewall's rules, install, uninstall, the SSH steps, the WSL stop, deps fix's .NET installers, fleet reach's key on a PC, the checkouts task, fleet rename, debloat, schedules, events, display, harden, windows status, github keys, browsers, the Linux lmice windows' read and space, the door and its lock)", len(listed), len(windowsProbes()))
	}
	on, err := filepath.Glob("*.ps1")
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(on)
	for _, file := range on {
		text, ok := listed[file]
		if !ok {
			t.Errorf("%s is not listed in windowsscripts_test.go, so PowerShell never reads it in the tests", file)
			continue
		}
		raw, err := os.ReadFile(file)
		if err != nil || string(raw) != text {
			t.Errorf("%s: the listed text is not the file (%v)", file, err)
		}
	}
	if len(on) != len(listed) {
		t.Errorf("listed %d, found %d: %v", len(listed), len(on), on)
	}
}

// Windows PowerShell 5.1 reads a file without a byte-order mark in the PC's
// ANSI code page (Get-Content -Raw from a clone, as the company runbook's
// install runs install.ps1), and a pipe or a site can hand the text on in
// another: every script stays ASCII, so no code page changes a byte of it.
// A character beyond ASCII is made from its code point ([char]0x2554).
func TestEveryWindowsScriptIsASCII(t *testing.T) {
	for file, text := range windowsScriptFiles() {
		for i, r := range text {
			if r > 127 {
				t.Errorf("%s: byte %d is %q, beyond ASCII", file, i, r)
				break
			}
		}
	}
}

// [math] in the health probe made every process line vanish behind
// SilentlyContinue. This is the check for a
// machine without PowerShell; the next test asks PowerShell itself.
func TestTheWindowsProbesUseNoTypeConstrainedModeRefuses(t *testing.T) {
	for name, script := range windowsProbes() {
		for _, banned := range []string{"[math]", "[Math]", "[IO.", "[System.", "[Text.Encoding]", "[Convert]", "[ScriptBlock]", "[Console]"} {
			if strings.Contains(script, banned) {
				t.Fatalf("the %s probe uses %s, which Constrained Language Mode refuses", name, banned)
			}
		}
	}
}

// pwshCheck reads each script it is given as PowerShell itself does: a line
// per parse error, per piece of PowerShell 7 syntax (the PC runs 5.1), and
// for a probe-*.ps1 per .NET type it names that Constrained Language Mode
// refuses, tried in that mode once all are read (a static property read is
// allowed on any type, so it is not tried). [ordered] is syntax, not a type.
const pwshCheck = `param([Parameter(ValueFromRemainingArguments)][string[]]$Paths)
$types = @{}
foreach ($p in $Paths) {
  $name = Split-Path -Leaf $p
  $tokens = $null; $errors = $null
  $ast = [System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$tokens, [ref]$errors)
  foreach ($e in $errors) { '{0} line {1}: {2}' -f $name, $e.Extent.StartLineNumber, ($e.Message -replace '\s+', ' ') }
  if ($errors.Count) { continue }
  # Windows' own powershell.exe is 5.1, which refuses PowerShell 7's ternary,
  # pipeline chains (&& ||), ?? and ??=, and ?. and ?[].
  $seven = $ast.FindAll({ param($n)
    $n -is [System.Management.Automation.Language.TernaryExpressionAst] -or
    $n -is [System.Management.Automation.Language.PipelineChainAst] -or
    ($n -is [System.Management.Automation.Language.BinaryExpressionAst] -and $n.Operator -eq 'QuestionQuestion') -or
    ($n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Operator -eq 'QuestionQuestionEquals') -or
    ($n -is [System.Management.Automation.Language.MemberExpressionAst] -and $n.NullConditional) -or
    ($n -is [System.Management.Automation.Language.IndexExpressionAst] -and $n.NullConditional) }, $true)
  foreach ($n in $seven) { '{0} line {1}: {2} is PowerShell 7 only; Windows PowerShell 5.1 refuses it' -f $name, $n.Extent.StartLineNumber, $n.Extent.Text }
  if ($name -notlike 'probe-*') { continue }
  $named = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.TypeExpressionAst] -or $n -is [System.Management.Automation.Language.TypeConstraintAst] }, $true)
  # A static property read ([Environment]::SystemDirectory) is allowed on any
  # type; a method call or a conversion is allowed only on the core types.
  $named = @($named | Where-Object { -not ($_.Parent -is [System.Management.Automation.Language.MemberExpressionAst] -and $_.Parent -isnot [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $_.Parent.Expression -eq $_) })
  foreach ($n in $named) { $types[$n.TypeName.FullName] += @('{0} line {1}' -f $name, $n.Extent.StartLineNumber) }
  $made = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'New-Object' }, $true)
  foreach ($n in $made) {
    $words = @($n.CommandElements | Select-Object -Skip 1 | ForEach-Object { $_.Extent.Text })
    $type = @($words | Where-Object { $_ -notlike '-*' })
    if ($words -notcontains '-ComObject' -and $type.Count) { $types[$type[0]] += @('{0} line {1}' -f $name, $n.Extent.StartLineNumber) }
  }
}
$ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'
foreach ($t in $types.Keys) {
  if ($t -eq 'ordered') { continue }
  try { $null = Invoke-Expression ('[{0}]::ReferenceEquals($null, $null)' -f $t) }
  catch { '{0}: [{1}] is refused in Constrained Language Mode' -f ($types[$t] -join ', '), $t }
}
`

// pwshForTests is PowerShell for Linux: on PATH, else the one this
// repository's mise.toml pins (`mise install` once in the checkout). Where
// LMICE_REQUIRE_PWSH is set (the release check of `lmice tools publish
// lmice`) a missing one fails the test instead of skipping it.
func pwshForTests(t *testing.T) string {
	t.Helper()
	// These tests run lmice's Windows scripts (install, uninstall, debloat,
	// the .NET fix, WSL's stop) with stand-ins that hold only where Windows'
	// own cmdlets are missing. On a Windows PC the real ones answer: the
	// registry, Task Scheduler and services of the person's own machine. So
	// there they run only in a throwaway machine that says so.
	if runtime.GOOS == "windows" && os.Getenv("LMICE_PWSH_TESTS_HERE") != "1" {
		t.Skip("runs lmice's Windows scripts, which on this PC would reach Windows itself: run on Linux with pwsh, or in a throwaway Windows VM with LMICE_PWSH_TESTS_HERE=1")
	}
	if pwsh, err := exec.LookPath("pwsh"); err == nil {
		return pwsh
	}
	if mise, err := exec.LookPath("mise"); err == nil {
		if out, err := exec.Command(mise, "which", "pwsh").Output(); err == nil {
			if pwsh := strings.TrimSpace(string(out)); pwsh != "" {
				return pwsh
			}
		}
	}
	const how = "no PowerShell (pwsh) here: `mise install` in the linuxmice checkout installs the one its mise.toml pins"
	if os.Getenv("LMICE_REQUIRE_PWSH") != "" {
		t.Fatal(how)
	}
	t.Skip(how)
	return ""
}

// pwshStartFailures are what .NET prints when it dies before a script runs:
// an assembly it cannot load, or a runtime that stops on its own start-up.
var pwshStartFailures = [][]byte{
	[]byte("System.IO.FileLoadException"),
	[]byte("An error has occurred that was not properly handled"),
}

// pwshCrashedAtStart reports whether a pwsh run died before its script ran:
// killed by a signal (its exit code is -1), or with one of .NET's start-up
// failures in its output. A script's own non-zero exit is not this.
func pwshCrashedAtStart(err error, out []byte) bool {
	var exitErr *exec.ExitError
	if err == nil || !errors.As(err, &exitErr) {
		return false
	}
	if exitErr.ExitCode() == -1 {
		return true
	}
	for _, m := range pwshStartFailures {
		if bytes.Contains(out, m) {
			return true
		}
	}
	return false
}

// pwshQuiet silences PowerShell's Linux/macOS syslog and journald logging
// during tests (by default pwsh logs every startup and every compiled script
// block matching suspicious keywords at Warning level, which adds gigabytes
// of test scripts to /var/log/syslog across runs). Tests often override HOME,
// so pass -SettingsFile explicitly instead of relying on ~/.config/powershell.
func pwshQuiet(t *testing.T, cmd *exec.Cmd) *exec.Cmd {
	t.Helper()
	if runtime.GOOS == "windows" || len(cmd.Args) == 0 {
		return cmd
	}
	for _, a := range cmd.Args[1:] {
		if strings.EqualFold(a, "-SettingsFile") {
			return cmd
		}
	}
	cfg := filepath.Join(t.TempDir(), "powershell.config.json")
	if err := os.WriteFile(cfg, []byte("{\"LogLevel\":\"Error\",\"LogChannels\":\"Operational\"}\n"), 0o600); err != nil {
		t.Fatalf("write pwsh settings: %v", err)
	}
	cmd.Args = append([]string{cmd.Args[0], "-SettingsFile", cfg}, cmd.Args[1:]...)
	return cmd
}

// pwshRun is the one way a test runs pwsh: build makes a fresh command each
// time it is called. A run that crashed at its start (pwshCrashedAtStart) is
// run once more; a second crash returns both outputs as the output and the
// second error. Any other result, the script's own failure included, is
// returned as it is and never run again. Nothing is skipped for a crash.
func pwshRun(t *testing.T, build func() *exec.Cmd) ([]byte, error) {
	t.Helper()
	out, err := pwshQuiet(t, build()).CombinedOutput()
	if err == nil || !pwshCrashedAtStart(err, out) {
		return out, err
	}
	t.Logf("pwsh crashed before its script ran (%v); running it once more", err)
	again, err2 := pwshQuiet(t, build()).CombinedOutput()
	if err2 == nil || !pwshCrashedAtStart(err2, again) {
		return again, err2
	}
	return []byte(fmt.Sprintf("first run: %v\n%s\nsecond run: %v\n%s", err, out, err2, again)), err2
}

// Every Windows script lmice ships, as it runs, read by PowerShell itself:
// each parses, uses nothing Windows PowerShell 5.1 lacks, and no probe names
// a type Constrained Language Mode refuses. Three planted scripts prove the
// check still finds each.
func TestTheWindowsScriptsAsPowerShellReadsThem(t *testing.T) {
	pwsh := pwshForTests(t)
	dir := t.TempDir()
	write := func(name, text string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	args := []string{"-NoProfile", "-NonInteractive", "-File", write("check.ps1", pwshCheck)}
	for name, probe := range windowsProbes() {
		args = append(args, write("probe-"+name+".ps1", probe))
	}
	// install.ps1 as the install site serves it, with each ending.
	reach := []string{"fleet example", "box alex@100.64.0.1 ssh-ed25519 AAAAhost"}
	for _, ending := range []string{"join", "solo", "reach"} {
		// The fleet's networks: the tailnet and a WireGuard network of its own.
		controller, list, nets := "box", reach, []netip.Prefix{tailnetPrefix, netip.MustParsePrefix("10.78.0.0/24")}
		if ending == "solo" {
			// As the site renders it: no device of the fleet, no reach list.
			controller, list, nets = "", nil, nil
		}
		args = append(args, write("install-"+ending+".ps1", renderPowerShell("https://box.example:7346/install", controller, list, []string{"widget", "other-tool"}, nets, strings.TrimPrefix(ending, "join"))))
	}
	// The uninstaller as the site serves it and install.ps1 puts it beside lmice.exe.
	args = append(args, write("uninstall.ps1", uninstallPs1))
	// The SSH steps as install.ps1 hands them on, its key list written in.
	args = append(args, write("windows-ssh.ps1", sshStepsFor("'ssh-ed25519 AAAAkey'", "'100.64.0.0/10', '10.78.0.0/24'")))
	// lmice fleet move's WSL step, filled in both ways; named probe-* so it
	// is held to Constrained Language Mode's types like a probe.
	args = append(args, write("probe-wsl-stop-read.ps1", wslStopFor(false, nil)), write("probe-wsl-stop-apply.ps1", wslStopFor(true, []string{"LinuxMice", "Ubuntu-24.04"})))
	// The intrusion and SSH readers as one call sends them: put together,
	// without comments and indentation.
	args = append(args, write("probe-intrusion-ssh.ps1", windowsIntrusionReader(7)))
	// A service's logs and restart, which lmice-go writes out per name.
	args = append(args, write("probe-service-logs.ps1", windowsUnitScript("Spooler", "logs", 50)), write("service-restart.ps1", windowsUnitScript("Spooler", "restart", 1)))
	// lmice deps fix's .NET installers, filled in both ways as it sends them.
	files := []FixFile{{Name: "aspnetcore-runtime-win-x86.exe", URL: "https://builds.dotnet.microsoft.com/dotnet/aspnetcore/Runtime/8.0.34/aspnetcore-runtime-8.0.34-win-x86.exe", SHA512: strings.Repeat("a", 128)}}
	args = append(args, write("dotnet-fix-look.ps1", dotnetFixFor(false, nil, "2026-11-17")), write("dotnet-fix-apply.ps1", dotnetFixFor(true, files, "2026-11-17")))
	// fleet reach --controller's key on a PC, read and made as it sends
	// them; held to Constrained Language Mode's types like a probe.
	args = append(args, write("probe-reach-key-read.ps1", reachKeyFor(false, "pc1")), write("probe-reach-key-make.ps1", reachKeyFor(true, "pc1")))
	// lmice checkouts schedule's task on a PC, on and off as it sends them;
	// held to Constrained Language Mode's types like a probe.
	args = append(args, write("probe-checkouts-task-on.ps1", checkoutsTaskFor(true, "gitdcy", []string{"checkouts", "update"}, []string{"~/Documents/forgejo/a b"})), write("probe-checkouts-task-off.ps1", checkoutsTaskFor(false, "gitdcy", nil, nil)))
	// lmice debloat's reads and changes, filled in both ways as it sends
	// them, every kind of step; held to Constrained Language Mode's types
	// like a probe.
	debloatAll := []debloatStep{{Kind: "reg", Target: `HKLM\SOFTWARE\Policies\X\Y`, Set: "dword:0"}, {Kind: "reg", Target: `HKCU\Software\X\Y`, Set: "sz:it's"},
		{Kind: "policy", Target: `HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\System\AllowTelemetry`}, {Kind: "service", Target: "DiagTrack", Set: "disabled"},
		{Kind: "task", Target: `\Microsoft\Windows\X\Y`, Set: "disabled"}, {Kind: "appx", Target: "Microsoft.BingNews", Set: "installed", Store: "9WZDNCRFHVFW"}, {Kind: "feature", Target: "Recall", Set: "off"},
		{Kind: "uninstall", Target: "OneDriveSetup.exe", Set: "absent"}, {Kind: "uninstall", Target: "OneDriveSetup.exe", Set: "installed", Store: "Microsoft.OneDrive"}}
	args = append(args, write("probe-debloat-read.ps1", debloatScriptFor(false, debloatAll)), write("probe-debloat-apply.ps1", debloatScriptFor(true, debloatAll)))
	// lmice github keys' three steps as it sends them (its probe starts
	// ssh.exe through a .NET type, so it is no probe-*: Constrained
	// Language Mode leaves its answer empty, as the script says).
	args = append(args, write("github-keys-probe.ps1", ghkProbeScript(true, "git@github.com")), write("github-keys-keygen.ps1", ghkKeygenScript(true, `C:\Users\a b\.ssh\id_ed25519`, "pc1")), write("github-keys-knownhosts.ps1", ghkKnownHostsScript(true, []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"}, "2026-12-06")))
	args = append(args, write("probe-planted.ps1", "$x = [IO.File]::Exists('a')\n"), write("planted-parse.ps1", "foreach ($x in {\n"), write("planted-seven.ps1", "$y = $x ?? 'none'\n"))
	out, err := pwshRun(t, func() *exec.Cmd {
		cmd := exec.Command(pwsh, args...)
		// Never Microsoft's telemetry or update check from a test, whichever
		// PowerShell this is.
		cmd.Env = append(os.Environ(), "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off")
		return cmd
	})
	if err != nil {
		t.Fatalf("pwsh: %v\n%s", err, out)
	}
	found := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		switch {
		case strings.HasPrefix(line, "probe-planted.ps1 line 1: [IO.File] is refused"):
			found["type"] = true
		case strings.HasPrefix(line, "planted-parse.ps1 line "):
			found["parse"] = true
		case strings.HasPrefix(line, "planted-seven.ps1 line 1: $x ?? 'none' is PowerShell 7 only"):
			found["seven"] = true
		default:
			t.Errorf("%s", line)
		}
	}
	if !found["type"] || !found["parse"] || !found["seven"] {
		t.Fatalf("the check no longer finds a planted fault: %v\n%s", found, out)
	}
}

// The inventory probe asks each runtime its version the runtime's own way:
// `go --version` is a usage error, so a PC with Go showed no Go. A
// stand-in go answers only `go version`.
func TestTheInventoryProbeAsksGoForItsVersionAsGoWantsIt(t *testing.T) {
	t.Parallel()
	pwsh := pwshForTests(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	goStub := "#!/bin/sh\n[ \"$1\" = version ] && echo 'go version go1.27.0 windows/amd64' && exit 0\necho 'flag provided but not defined: -version' >&2\nexit 2\n"
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(goStub), 0o700); err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(dir, "inventory.ps1")
	if err := os.WriteFile(probe, []byte(inventoryWindowsProbe), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ := pwshRun(t, func() *exec.Cmd {
		cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", probe)
		cmd.Env = []string{"PATH=" + bin, "HOME=" + dir, "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off"}
		return cmd
	})
	if !strings.Contains(string(out), "runtimes=go|1.27.0") {
		t.Fatalf("no Go in:\n%s", out)
	}
}

// The prelude every script runs behind (powershellPrelude), and the
// priority line a read adds (powershellReadPriority): in full language the
// output is UTF-8, and in Constrained Language Mode, which refuses their
// types and the property, the script still runs and prints nothing of the
// refusal.
func TestThePowerShellPreludeRunsInEitherLanguageMode(t *testing.T) {
	pwsh := pwshForTests(t)
	for mode, after := range map[string]string{"FullLanguage": "[Console]::OutputEncoding.WebName", "ConstrainedLanguage": "'ran'"} {
		want := map[string]string{"FullLanguage": "utf-8", "ConstrainedLanguage": "ran"}[mode]
		script := "$ExecutionContext.SessionState.LanguageMode = '" + mode + "'\n" + powershellPrelude + powershellReadPriority + after + "\n"
		out, err := pwshRun(t, func() *exec.Cmd {
			cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", script)
			cmd.Env = append(os.Environ(), "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off")
			return cmd
		})
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Errorf("%s: %v %q, want %q", mode, err, out, want)
		}
	}
}

// lmice debloat's uninstall step as PowerShell runs it, with stand-ins for
// the registry read, Start-Process and winget: only the uninstaller Windows
// registered for the program, under this account's app data, with switches
// alone, is started; anything else is refused with its reason; an undo where
// winget does not run says the command to type at the PC.
func TestTheDebloatUninstallStepRunsOnlyTheRegisteredUninstaller(t *testing.T) {
	t.Parallel()
	pwsh := pwshForTests(t)
	dir := t.TempDir()
	lad := filepath.Join(dir, "lad")
	setup := filepath.Join(lad, "Microsoft", "OneDrive", "26.212")
	apps := filepath.Join(lad, "Microsoft", "WindowsApps")
	for _, d := range []string{setup, apps, filepath.Join(lad, "Other")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(setup, "OneDriveSetup.exe"), filepath.Join(lad, "Other", "evil.exe")} {
		if err := os.WriteFile(f, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	stubs := `$script:line = $env:FAKE_LINE
function Get-ItemProperty { [CmdletBinding()] param([string]$LiteralPath, [string]$Path)
  if ($script:line -ne '' -and $LiteralPath -like '*\Uninstall\OneDriveSetup.exe') { [pscustomobject]@{ UninstallString = $script:line } } }
function Start-Process { [CmdletBinding()] param([string]$FilePath, [string[]]$ArgumentList, [switch]$Wait, [switch]$PassThru)
  Write-Host "started=$FilePath|$($ArgumentList -join ' ')"; $script:line = ''; [pscustomobject]@{ ExitCode = 0 } }
`
	runIt := func(apply bool, set, store, line, winget string) string {
		t.Helper()
		_ = os.Remove(filepath.Join(apps, "winget.exe"))
		if winget != "" {
			if err := os.WriteFile(filepath.Join(apps, "winget.exe"), []byte(winget), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		script := stubs + debloatScriptFor(apply, []debloatStep{{Kind: "uninstall", Target: "OneDriveSetup.exe", Set: set, Store: store}})
		path := filepath.Join(dir, "step.ps1")
		if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := pwshRun(t, func() *exec.Cmd {
			cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", path)
			// No winget on PATH: only the stand-in in this account's app data.
			cmd.Env = append(os.Environ(), "LOCALAPPDATA="+lad, "FAKE_LINE="+line, "PATH=/usr/bin:/bin", "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off")
			return cmd
		})
		if err != nil || !strings.Contains(string(out), "debloat=ok") {
			t.Fatalf("pwsh: %v\n%s", err, out)
		}
		return string(out)
	}
	good := `"` + lad + `\Microsoft\OneDrive\26.212\OneDriveSetup.exe" /uninstall`
	if out := runIt(false, "", "", good, ""); !strings.Contains(out, "now=0|installed") || strings.Contains(out, "started=") {
		t.Fatalf("a read started something, or did not see it installed:\n%s", out)
	}
	if out := runIt(true, "absent", "", good, ""); !strings.Contains(out, `started=`+lad+`\Microsoft\OneDrive\26.212\OneDriveSetup.exe|/uninstall`) || strings.Contains(out, "error=") || !strings.Contains(out, "now=0|absent") {
		t.Fatalf("the registered uninstaller:\n%s", out)
	}
	for name, line := range map[string]string{
		"another folder":   `"/elsewhere\OneDriveSetup.exe" /uninstall`,
		"another program":  `"` + lad + `\Other\evil.exe" /uninstall`,
		"a command after":  `"` + lad + `\Microsoft\OneDrive\26.212\OneDriveSetup.exe" /uninstall & calc`,
		"not quoted":       lad + `\Microsoft\OneDrive\26.212\OneDriveSetup.exe /uninstall`,
		"a parent folder":  `"` + lad + `\Other\..\Microsoft\OneDrive\26.212\OneDriveSetup.exe" /uninstall`,
		"not there at all": `"` + lad + `\Microsoft\OneDrive\1.0\OneDriveSetup.exe" /uninstall`,
	} {
		if out := runIt(true, "absent", "", line, ""); strings.Contains(out, "started=") || !strings.Contains(out, "error=0|") || !strings.Contains(out, "now=0|installed") {
			t.Errorf("%s was not refused:\n%s", name, out)
		}
	}
	hand := "at the PC, signed in as this account, run: winget install --id Microsoft.OneDrive --exact --source winget"
	if out := runIt(true, "installed", "Microsoft.OneDrive", "", ""); !strings.Contains(out, "error=0|winget is not on this PC") || !strings.Contains(out, hand) {
		t.Fatalf("no winget:\n%s", out)
	}
	// winget that will not run here (over SSH): its answer and the command.
	if out := runIt(true, "installed", "Microsoft.OneDrive", "", "#!/bin/sh\necho \"Failed in attempting to update the source: winget\"\nexit 1\n"); !strings.Contains(out, "error=0|winget did not install it in this session") || !strings.Contains(out, "update the source") || !strings.Contains(out, hand) {
		t.Fatalf("winget failing:\n%s", out)
	}
	args := filepath.Join(dir, "winget-args")
	if out := runIt(true, "installed", "Microsoft.OneDrive", "", "#!/bin/sh\necho \"$*\" > '"+args+"'\n"); strings.Contains(out, "error=") {
		t.Fatalf("winget answering 0:\n%s", out)
	}
	if got, _ := os.ReadFile(args); !strings.HasPrefix(string(got), "install --id Microsoft.OneDrive --exact --source winget ") {
		t.Fatalf("winget was asked: %q", got)
	}
}

// The retry rule with a fake program in place of pwsh: each case's script
// counts its runs in a file. SIGTERM tests signal death without creating
// crash dumps that would appear as genuine PowerShell failures.
func TestPwshRunRunsACrashAtStartOnceMore(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a shell script stands in for pwsh")
	}
	const fileLoad = "echo 'System.IO.FileLoadException: The given assembly name was invalid' >&2"
	for _, c := range []struct {
		name, body string
		wantErr    bool
		runs       int
		wantOut    []string
	}{
		{"killed by a signal, then fine", "if [ $n -eq 1 ]; then kill -TERM $$; fi; echo 'script ok'", false, 2, []string{"script ok"}},
		{"start-up failure, then fine", "if [ $n -eq 1 ]; then " + fileLoad + "; exit 134; fi; echo 'script ok'", false, 2, []string{"script ok"}},
		{"the script's own failure is not run again", "echo 'wrong answer'; exit 3", true, 1, []string{"wrong answer"}},
		{"a clean exit that names the start-up error is the script's", "echo 'System.IO.FileLoadException printed by the script'; exit 0", false, 1, []string{"printed by the script"}},
		{"crashes twice: both outputs", "echo \"run $n\"; " + fileLoad + "; kill -TERM $$", true, 2, []string{"run 1", "run 2", "FileLoadException"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			counter := filepath.Join(dir, "counter")
			fake := filepath.Join(dir, "pwsh")
			script := "#!/bin/sh\nn=0\n[ -f '" + counter + "' ] && n=$(cat '" + counter + "')\nn=$((n+1))\necho $n > '" + counter + "'\n" + c.body + "\n"
			if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			out, err := pwshRun(t, func() *exec.Cmd { return exec.Command(fake, "-File", "x.ps1") })
			if (err != nil) != c.wantErr {
				t.Fatalf("err = %v, want error %v; output:\n%s", err, c.wantErr, out)
			}
			raw, _ := os.ReadFile(counter)
			if got := strings.TrimSpace(string(raw)); got != fmt.Sprint(c.runs) {
				t.Fatalf("ran %s times, want %d", got, c.runs)
			}
			for _, want := range c.wantOut {
				if !strings.Contains(string(out), want) {
					t.Fatalf("output has no %q:\n%s", want, out)
				}
			}
		})
	}
}
