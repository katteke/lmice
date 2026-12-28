package main

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The installer checks builds against the key lmice has built in.
func TestInstallerKeyIsTheReleaseKey(t *testing.T) {
	raw, err := os.ReadFile("release-signing.pub")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.TrimSpace(strings.Split(string(raw), "\n")[1])
	if got := releaseKey(); got != want {
		t.Fatalf("install.sh's key %q is not lmicego/release-signing.pub's %q", got, want)
	}
}

func TestInstallerScriptsTakeTheirBase(t *testing.T) {
	for name, script := range map[string]string{"install.sh": installSh, "install.ps1": installPs1} {
		if n := strings.Count(script, basePlaceholder); n != 1 {
			t.Fatalf("%s holds the base placeholder %d times, want once", name, n)
		}
		got := renderInstaller(script, "https://box.example:7346/install")
		if strings.Contains(got, basePlaceholder) || !strings.Contains(got, "'https://box.example:7346/install'") {
			t.Fatalf("%s: the base is not written in", name)
		}
	}
	// Its last lines name the commands that exist.
	for _, want := range []string{"lmice fleet standalone --local -y", "lmice fleet join", "lmice setup windows DIR"} {
		if !strings.Contains(installSh, want) {
			t.Fatalf("install.sh does not name %q", want)
		}
	}
	unix, windows, standalone, reach := installLines("https://box.example:7346/install")
	// One short line each, nothing to set first.
	if unix != "curl -fsSL https://box.example:7346/install/install.sh | sh" || windows != "irm https://box.example:7346/join | iex" ||
		standalone != "irm https://box.example:7346/solo | iex" || reach != "irm https://box.example:7346/reach | iex" {
		t.Fatalf("lines: %q, %q, %q, %q", unix, windows, standalone, reach)
	}
	// A base without /install names the files themselves.
	if _, w, _, r := installLines("https://box.example/x"); w != "irm https://box.example/x/install.ps1 | iex" || r != "irm https://box.example/x/reach.ps1 | iex" {
		t.Fatalf("other base: %q %q", w, r)
	}
	for _, bad := range []string{"https://x/a b", "https://x/'a", "ftp://x", "https://x/$(id)", "https://x/a\"b", "javascript:alert(1)"} {
		if siteBasePattern.MatchString(bad) {
			t.Fatalf("%q was taken as a base", bad)
		}
	}
}

// The PowerShell part, read the way lean rule 8 asks: ASCII (PowerShell 5.1
// reads a page without a charset as its own code page), no WSL anywhere,
// one script block that ends with return, never `exit` (iex runs in the
// person's own window, which exit would close), and each administrator
// step handed over as a .ps1 file run with -File: never encoded (the shape
// Defender's ClickFix detection looks for), never as a quoted command line.
func TestInstallPs1IsNativeAndPlain(t *testing.T) {
	reachLine := "homeserver ops@100.64.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILvIPru4suMX6dVw0PP+yD3q5g2kLjtfmV8csLmGd00N"
	rendered := renderPowerShell("https://box.example:7346/install", "homeserver", []string{reachLine}, []string{"widget"}, nil)
	for i, b := range []byte(rendered) {
		if b > 0x7e || b < 0x20 && b != '\n' {
			t.Fatalf("install.ps1 (with the SSH steps) has a non-ASCII byte at %d", i)
		}
	}
	// The launcher Windows' prompt starts is a script of its own, ending
	// with exit; install.ps1's own code is the rest.
	code := strings.Join(nonComment(withoutHereString(installPs1, "$lmiceLauncher = @'")), "\n")
	for _, banned := range []string{"wsl", "WSL", "Invoke-Expression", "iex ", "Add-Type", "Set-ExecutionPolicy", "bash -c", "sh -c", "-Command '", "-Command \"", "-Command $", "\nexit", " exit ", "[ScriptBlock]"} {
		if strings.Contains(code, banned) {
			t.Fatalf("install.ps1 uses %q", banned)
		}
	}
	if !strings.HasPrefix(strings.TrimSpace(code), "& {") {
		t.Fatal("install.ps1 is not one script block (return must end it, not exit)")
	}
	// The administrator steps: the join's SSH steps and the reach ending's
	// ssh-agent, each handed to Start-LmiceElevated, the one place that
	// asks Windows for administrator: a launcher file run with -File, never
	// encoded nor a quoted command line; ssh-keygen and ssh-add run as the
	// person.
	runAs := 0
	for _, line := range strings.Split(code, "\n") {
		if strings.Contains(line, "-Verb RunAs") {
			runAs++
			if !strings.Contains(line, "-ArgumentList $arguments -ErrorAction Stop") || strings.Contains(line, "EncodedCommand") || strings.Contains(line, "'-Command'") {
				t.Fatalf("an administrator step is not a file run with -File: %s", strings.TrimSpace(line))
			}
		}
		if strings.Contains(line, "$keygen.Source") && strings.Contains(line, "RunAs") {
			t.Fatalf("ssh-keygen runs as administrator: %s", strings.TrimSpace(line))
		}
	}
	// The join's step runs on while this window shows its progress (-PassThru,
	// then WaitForExit on the handle Windows gave).
	if runAs != 1 || !strings.Contains(code, "$arguments = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', \"`\"$($run.Work)\\launch.ps1`\"\", \"`\"$($run.Work)\\steps.ps1`\"\", $sum, $run.Id, $me)") ||
		!strings.Contains(code, "$elevatedRun = Start-LmiceElevated (\"try {`n& {`n\" + $stepsText + ") || !strings.Contains(code, "$agentRun = Complete-LmiceElevated (Start-LmiceElevated (\"try {`n& {`n\" + $agentSteps + ") ||
		!strings.Contains(code, "while (-not $admin.WaitForExit(250)) {") ||
		!strings.Contains(code, "Start-Process -FilePath $keygen.Source -ArgumentList \"-q -t ed25519 -N `\"`\" -C lmice-reach@$name -f `\"$own`\"\" -NoNewWindow -Wait") {
		t.Fatal("install.ps1 does not hand its steps to administrator PowerShell as a file, and run ssh-keygen as the person")
	}
	// What the administrator's PowerShell runs is made where no program of
	// this account can change it (OWNER RIGHTS: read and add a file), in
	// ProgramData, never in TEMP (which HKCU\Environment names); the answer
	// is read through the handle that made its file, only after a run the
	// launcher did not refuse (seen in Windows Sandbox, 2026-12-08: another
	// account's folder of that name, a planted answer).
	for _, want := range []string{
		"$work = [IO.Path]::Combine($windowsProgramData, 'lmice-launch-' + $run.Id)",
		"$access = 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200ab;;;OW)'",
		// Compared as .NET wrote it: Windows reads it back in canonical
		// order, OWNER RIGHTS first (Windows Sandbox, a standard account).
		"-ne $folder.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access)) {",
		"$file.SetSecurityDescriptorSddlForm('D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;OW)')",
		"[IO.FileStream]::new($path, [IO.FileMode]::CreateNew, $rights, [IO.FileShare]::ReadWrite, 4096, [IO.FileOptions]::None, $file)",
		"if ($run.Said -and $run.Answer -and @(120, 121, 122, 123) -notcontains $code) {",
	} {
		if !strings.Contains(code, want) {
			t.Fatalf("install.ps1's hand-off to an administrator lacks %s", want)
		}
	}
	if part := elevatedPart(code); strings.Contains(part, "GetTempPath") || strings.Contains(part, "env:TMP") || strings.Contains(part, "env:TEMP") {
		t.Fatal("install.ps1 makes what an administrator runs in TEMP, which the account's environment names")
	}
	// The launcher deletes nothing in a folder the account could have made:
	// listing such a folder and deleting what is in it by path let a program
	// of the account swap the folder for a junction (an oplock on the first
	// file) and steer an administrator's deletion (the second review,
	// 2026-12-08). Only its own lmice-elevated-ID copy goes.
	launcher := hereStringOf(installPs1, "$lmiceLauncher = @'")
	if strings.Contains(launcher, "GetDirectories(") || strings.Contains(launcher, "GetFiles(") || strings.Count(launcher, "::Delete(") != 2 || !strings.Contains(launcher, "if ($copy) { try { [IO.File]::Delete($copy) } catch { } }") || !strings.Contains(launcher, "if ($ours) { try { [IO.Directory]::Delete($dir) } catch { } }") {
		t.Fatal("the launcher deletes something besides its own copy of the steps and its own folder")
	}
	// The join's outcome is the launcher's answer, never ssh-setup.txt: the
	// account could have left an ok=USER there before LinuxMice was locked.
	if strings.Contains(code, "Get-Content $status") || strings.Contains(code, "'LinuxMice\\ssh-setup.txt'") ||
		!strings.Contains(code, "if (-not $elevatedDone.Why) { $state = \"$(@($elevatedDone.Lines | Where-Object { \"$_\" -match '^(ok|error)=' }) | Select-Object -Last 1)\".Trim() }") ||
		!strings.Contains(code, "if ($state -notlike 'ok=*' -or $elevatedDone.Code -ne 0) {") {
		t.Fatal("install.ps1 reads the join's outcome from a file the account can write, not from the administrator step's answer")
	}
	// The step shown while the setup runs comes from a file: printable text
	// alone, so no escape sequence of the account's reaches the window.
	if !strings.Contains(code, `if ($last) { $step = ("$last".Substring(5) -replace '[^\x20-\x7e]', '') }`) {
		t.Fatal("install.ps1 prints the setup's step file without taking out control characters")
	}
	if !strings.Contains(windowsSSHSteps, "  \"ok=$env:USERNAME\"\n") {
		t.Fatal("windows-ssh.ps1 does not say ok= in its answer")
	}
	// The reach key is offered a passphrase, held by Windows' ssh-agent.
	if !strings.Contains(code, "-p -q -P `\"`\" -f `\"$own`\"") || !strings.Contains(code, "ssh-add.exe") {
		t.Fatal("install.ps1's reach ending does not offer the key a passphrase")
	}
	// The reach ending ends before anything that lets a device in: no
	// fleet.pub read, no SSH server, before the join ending's code.
	reachAt, joinAt := strings.Index(code, "if ($reachEnding) {"), strings.Index(code, "Get-Site 'fleet.pub'")
	if reachAt < 0 || joinAt < reachAt || !strings.Contains(code[reachAt:joinAt], "lmice fleet reach $name --key '$pub' --from $address -y") || strings.Contains(code[reachAt:joinAt], "sshd") {
		t.Fatal("install.ps1's reach ending is not whole and first")
	}
	// It starts nothing that keeps running (no logon task, no
	// process unless asked): lmice link is named with its cost and its
	// command, at the end of both ways the ending can go.
	reach := code[reachAt:joinAt]
	if regexp.MustCompile(`&\s*\$exe\b[^\n]*\blink\b`).MatchString(reach) || !strings.Contains(reach, "Not started: lmice link") || !strings.Contains(reach, `Write-Host "  $linkOn" @copy`) || strings.Count(reach, "Show-Link\n") != 2 {
		t.Fatal("install.ps1's reach ending starts lmice link, or does not name its command")
	}
	if !strings.Contains(rendered, "$reach = @'\n"+reachLine+"\n'@\n") {
		t.Fatal("install.ps1 does not carry the reach lines")
	}
	for _, p := range []string{basePlaceholder, keyPlaceholder, controllerPlaceholder, stepsPlaceholder, reachPlaceholder, networksPlaceholder} {
		if strings.Count(installPs1, p) != 1 {
			t.Fatalf("install.ps1 holds %s %d times, want once", p, strings.Count(installPs1, p))
		}
	}
	if strings.Contains(rendered, "@LMICE_") || !strings.Contains(rendered, "$key = '"+releaseKey()+"'") || !strings.Contains(rendered, "$controller = 'homeserver'") {
		t.Fatal("install.ps1 is not filled in")
	}
	// The steps are windows-ssh.ps1 as it is, in a here-string they cannot
	// close early (no line of theirs starts with '@).
	if !strings.Contains(rendered, "$steps = @'\n"+windowsSSHSteps+"'@\n") {
		t.Fatal("install.ps1 does not carry windows-ssh.ps1 whole")
	}
	for _, line := range strings.Split(windowsSSHSteps, "\n") {
		if strings.HasPrefix(line, "'@") {
			t.Fatal("windows-ssh.ps1 has a line that would close install.ps1's here-string")
		}
	}
	for _, want := range []string{"tailnet", "100.64.0.0/10", "lmice fleet join $name --target $user@$address -y", "lmice fleet standalone --local -y", "LMICE_STANDALONE", "LOCALAPPDATA", "Get-FileHash", "minisign", "& $exe health", "LinuxMice\\ssh-setup-step.txt"} {
		if !strings.Contains(installPs1, want) {
			t.Fatalf("install.ps1 does not say %q", want)
		}
	}
	// The join command is the last line the join ending prints, on its own,
	// so it can be copied: nothing is written after it.
	join := strings.Index(code, `Write-Host "  lmice fleet join $name --target $user@$address -y"`)
	end := join + strings.Index(code[max(join, 0):], "} finally {")
	if join < 0 || end < join || strings.Count(code[join:end], "Write-Host") != 1 || strings.Contains(code[join:end], "Show-") {
		t.Fatal("install.ps1 prints something after the join command")
	}
}

// sshStepsFor is windows-ssh.ps1 as install.ps1 hands it on: its key list
// and the fleet's networks written in.
func sshStepsFor(keys, networks string) string {
	return strings.NewReplacer("@KEYS@", keys, "@NETWORKS@", networks).Replace(windowsSSHSteps)
}

// sshStandIns stand in for what only Windows has, for windows-ssh.ps1 in
// PowerShell for Linux: a first install takes a while (INSTALL_SECONDS),
// starting the server writes its settings, and every install is logged.
const sshStandIns = `function Get-Service { if (Test-Path (Join-Path $lmiceProgramData 'sshd.installed')) { [pscustomobject]@{ Name = 'sshd' } } }
function Get-WindowsCapability { [pscustomobject]@{ Name = 'OpenSSH.Server~~~~0.0.1.0' } }
function Add-WindowsCapability { 'install' | Add-Content (Join-Path $lmiceProgramData 'installs'); Start-Sleep -Seconds ([int]$env:INSTALL_SECONDS); New-Item -ItemType File -Force (Join-Path $lmiceProgramData 'sshd.installed') | Out-Null }
function Set-Service { }
function Start-Service { $cfg = Join-Path $lmiceProgramData 'ssh\sshd_config'; if (-not (Test-Path $cfg)) { New-Item -ItemType Directory -Force (Split-Path $cfg) | Out-Null; '#PasswordAuthentication yes' | Set-Content $cfg } }
function Restart-Service { }
function Get-NetFirewallRule { }
function New-NetFirewallRule { }
function Get-Process { if ($args[0] -eq '-Id') { Microsoft.PowerShell.Management\Get-Process -Id $args[1] -ErrorAction SilentlyContinue } else { [pscustomobject]@{ StartTime = (Get-Date).AddDays(1) } } }
`

// The SSH steps say what they are doing in a file of their own, the status
// file keeps its one line, and a second run while a first is still going
// waits for it and then finds the server installed: what the install line
// promises before its wait ("Running the line again is safe").
func TestTheSSHStepsSayWhatTheyDoAndWaitForAnEarlierRun(t *testing.T) {
	t.Parallel()
	pwsh := pwshForTests(t)
	dir := t.TempDir()
	data := filepath.Join(dir, "ProgramData")
	system := standInSystem(t, dir)
	script := filepath.Join(dir, "steps.ps1")
	text := windowsFoldersFor(t, sshStepsFor("'ssh-ed25519 AAAAkey'", "'100.64.0.0/10'"), testWindowsFolders{System: system, ProgramData: data})
	if err := os.WriteFile(script, []byte(sshStandIns+text), 0o600); err != nil {
		t.Fatal(err)
	}
	start := func() *exec.Cmd {
		cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", script)
		cmd.Env = append(os.Environ(), "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off", "USERNAME=user1", "SSH_CLIENT=", "INSTALL_SECONDS=3")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return cmd
	}
	read := func(name string) string {
		raw, _ := os.ReadFile(filepath.Join(data, "LinuxMice", name))
		return string(raw)
	}
	first := start()
	for i := 0; i < 100 && !strings.Contains(read("ssh-setup-step.txt"), "step=installing"); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if !strings.HasPrefix(read("ssh-setup-step.txt"), fmt.Sprintf("pid=%d\n", first.Process.Pid)) || read("ssh-setup.txt") != "working\n" {
		t.Fatalf("while installing: status %q, steps %q", read("ssh-setup.txt"), read("ssh-setup-step.txt"))
	}
	second := start()
	firstErr := first.Wait()
	if err := second.Wait(); err != nil || firstErr != nil {
		t.Fatalf("pwsh: %v, %v", firstErr, err)
	}
	// Had the second not waited, it would have found no server and
	// installed one too.
	installs, _ := os.ReadFile(filepath.Join(data, "installs"))
	if strings.Count(string(installs), "install") != 1 {
		t.Fatalf("the second run installed the server again instead of waiting: %q", installs)
	}
	if got := read("ssh-setup.txt"); got != "ok=user1\n" {
		t.Fatalf("status %q, want the one line ok=user1", got)
	}
	steps := read("ssh-setup-step.txt")
	// The first run installed the server and changed its settings, so the
	// second neither installs nor restarts.
	want := fmt.Sprintf("pid=%d\nstep=checking for Windows' SSH server\nstep=starting the SSH server, with Windows from now on\nstep=adding the fleet key\nstep=firewall: 100.64.0.0/10 only\nstep=keys only, no passwords\n", second.Process.Pid)
	if steps != want {
		t.Fatalf("the second run's steps:\n%s\nwant:\n%s", steps, want)
	}
	cfg, _ := os.ReadFile(filepath.Join(data, "ssh\\sshd_config"))
	if !strings.HasPrefix(string(cfg), "PasswordAuthentication no\nKbdInteractiveAuthentication no\n") {
		cfg, _ = os.ReadFile(filepath.Join(data, "ssh", "sshd_config"))
		if !strings.HasPrefix(string(cfg), "PasswordAuthentication no\nKbdInteractiveAuthentication no\n") {
			t.Fatalf("sshd_config: %q", cfg)
		}
	}
}

// A PC counts as its organisation's for an enrollment of another provider
// than Windows' own only: a stock personal Windows 11 lists 'Local
// Authority' and 'Cloud Authority', and 'Deploy Authority'
// after an update. The line as PowerShell
// runs it, with stand-ins for the registry.
func TestInstallPs1TellsAnOrganisationFromWindowsOwnEnrollments(t *testing.T) {
	pwsh := pwshForTests(t)
	line := ""
	for _, l := range strings.Split(installPs1, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "$managed = @(Get-ChildItem 'HKLM:") {
			line = l
		}
	}
	if line == "" {
		t.Fatal("install.ps1 no longer reads the enrollments")
	}
	var script strings.Builder
	script.WriteString("function Get-ChildItem { [CmdletBinding()] param($Path) foreach ($p in $script:providers) { [pscustomobject]@{ PSPath = $p } } }\n")
	script.WriteString("function Get-ItemProperty { [CmdletBinding()] param($Path) [pscustomobject]@{ ProviderID = $Path } }\n")
	cases := map[string]string{"nothing": "False", "windows": "False", "intune": "True"}
	for name, providers := range map[string]string{"nothing": "", "windows": "'Local Authority', 'Cloud Authority', 'Deploy Authority', ''", "intune": "'Local Authority', 'MS DM Server'"} {
		fmt.Fprintf(&script, "$script:providers = @(%s)\n%s\nWrite-Output ('%s|' + $managed)\n", providers, line, name)
	}
	file := filepath.Join(t.TempDir(), "managed.ps1")
	if err := os.WriteFile(file, []byte(script.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := pwshRun(t, func() *exec.Cmd {
		cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", file)
		cmd.Env = append(os.Environ(), "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off")
		return cmd
	})
	if err != nil {
		t.Fatalf("pwsh: %v\n%s", err, out)
	}
	for name, want := range cases {
		if !strings.Contains(string(out), name+"|"+want+"\n") {
			t.Errorf("%s: want managed %s\n%s", name, want, out)
		}
	}
}

// The look of the install line, as PowerShell runs it: in a window (full and
// Constrained Language Mode) a banner, phases and panels within 78 columns;
// with NO_COLOR or LMICE_PLAIN nothing at all, so the lines are those of
// before. A window is stood in for by answering "not redirected".
func TestTheInstallLineLooksTheSameEverywhere(t *testing.T) {
	pwsh := pwshForTests(t)
	begin, end := strings.Index(installPs1, "# look begin"), strings.Index(installPs1, "# look end")
	if begin < 0 || end < begin {
		t.Fatal("install.ps1 has no look block")
	}
	block := installPs1[begin:end]
	if !strings.Contains(block, "[Console]::IsOutputRedirected") {
		t.Fatal("the look no longer asks whether the output goes to a window")
	}
	run := func(name, mode, env string) string {
		t.Helper()
		var s strings.Builder
		s.WriteString("$ErrorActionPreference = 'Stop'\n")
		if mode == "constrained" {
			s.WriteString("$ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'\n")
		}
		standalone := "$false"
		if name == "solo" {
			standalone = "$true"
		}
		s.WriteString("$controller = 'server1'; $reachEnding = $false; $standalone = " + standalone + "; $env:COMPUTERNAME = 'PC1'\n")
		s.WriteString(strings.Replace(block, "[Console]::IsOutputRedirected", "$false", 1) + "\n")
		s.WriteString("Show-Phase 'OK' 'DOWNLOAD'\n$look.Phase = 'INSTALL'\nShow-Phase 'FAIL'\nShow-Busy '  [PHASE 3] busy'\nShow-Busy ''\nShow-Panel @('NEXT STEP') 'Green'\nShow-Stripe 'Red'\n")
		file := filepath.Join(t.TempDir(), name+".ps1")
		if err := os.WriteFile(file, []byte(s.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := pwshRun(t, func() *exec.Cmd {
			cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", file)
			cmd.Env = append(os.Environ(), "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off", "NO_COLOR=", "LMICE_PLAIN=")
			if env != "" {
				cmd.Env = append(cmd.Env, env)
			}
			return cmd
		})
		if err != nil {
			t.Fatalf("%s: pwsh: %v\n%s", name, err, out)
		}
		return regexp.MustCompile(`\x1b\[[0-9;]*m`).ReplaceAllString(string(out), "")
	}
	for _, mode := range []string{"full", "constrained"} {
		out := run(mode, mode, "")
		for _, want := range []string{"LMICE FLEET LINK // UNIT PC1 // CONTROLLER SERVER1", "MODE JOIN", "  [PHASE 1] DOWNLOAD ....", "... OK\n", "  [PHASE 2] INSTALL ....", "... FAIL\n", "NEXT STEP"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: the look lacks %q\n%s", mode, want, out)
			}
		}
		for _, line := range strings.Split(out, "\n") {
			for _, part := range strings.Split(line, "\r") {
				if n := len([]rune(part)); n > 78 {
					t.Errorf("%s: a line of %d columns: %q", mode, n, part)
				}
			}
		}
	}
	// The solo line names no fleet it came from.
	if out := run("solo", "constrained", ""); !strings.Contains(out, "LMICE // UNIT PC1 // ON ITS OWN") || !strings.Contains(out, "MODE SOLO") || strings.Contains(out, "SERVER1") {
		t.Errorf("solo: the banner names the fleet it came from\n%s", out)
	}
	for _, env := range []string{"NO_COLOR=1", "LMICE_PLAIN=1"} {
		if out := run("plain", "full", env); strings.TrimSpace(out) != "" {
			t.Errorf("%s: the look printed\n%s", env, out)
		}
	}
}

// One definition of the SSH steps: lmice windows ssh (windowsdoor.go) and
// lmice setup windows' kit (setupkit.go) share windowsSSHSteps (embedded from
// windows-ssh.ps1) that install.ps1 carries, tailnet-only and keys-only.
func TestWindowsSSHStepsAreShared(t *testing.T) {
	raw, err := os.ReadFile("setupkit.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "windowsSSHSteps") {
		t.Fatal("lmice setup windows does not use windowsSSHSteps")
	}
	// The status file keeps one line (working, then ok= or error=) for every
	// reader; what it is doing goes to a file of its own.
	for _, want := range []string{"@KEYS@", "$scope = @(@NETWORKS@)", "-RemoteAddress $scope", "'PasswordAuthentication', 'KbdInteractiveAuthentication'", "Set-Service sshd -StartupType Automatic", "Add-WindowsCapability -Online", "ok=$env:USERNAME",
		"'working' | Set-Content $status", "\"error=$($_.Exception.Message)\" | Set-Content $status", "$stepFile = Join-Path $lmiceData 'ssh-setup-step.txt'", "-Value \"step=$what\"", "\"pid=$PID\" | Set-Content $stepFile"} {
		if !strings.Contains(windowsSSHSteps, want) {
			t.Fatalf("windows-ssh.ps1 does not hold %q", want)
		}
	}
}

// Only a public ed25519 key lmice takes goes on the site; the private half
// is never read.
func TestFleetPublicKeyIsThePublicHalfOnly(t *testing.T) {
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	t.Setenv("LINUXMICE_FLEET_KEY", "")
	dir := filepath.Join(state, "linuxmice", "fleet")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if fleetPublicKey() != "" {
		t.Fatal("a key without a file")
	}
	// The private half is unreadable: reading it would fail the test.
	_ = os.WriteFile(filepath.Join(dir, "id_ed25519"), []byte("PRIVATE"), 0o000)
	pub := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDummyDummyDummyDummyDummyDummyDummyDummyDu linuxmice-fleet@device"
	_ = os.WriteFile(filepath.Join(dir, "id_ed25519.pub"), []byte(pub+"\n"), 0o644)
	if got := fleetPublicKey(); got != pub {
		t.Fatalf("got %q", got)
	}
	for _, bad := range []string{"ssh-rsa AAAAB3 x", "ssh-ed25519 AAAA'; Remove-Item C:\\", "ssh-ed25519 AAAA\nssh-ed25519 BBBB", "ssh-ed25519 " + strings.Repeat("A", 200)} {
		_ = os.WriteFile(filepath.Join(dir, "id_ed25519.pub"), []byte(bad), 0o644)
		if got := fleetPublicKey(); got != "" {
			t.Fatalf("%q was taken: %q", bad, got)
		}
	}
}

func nonComment(script string) []string {
	var out []string
	for _, line := range strings.Split(script, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			out = append(out, line)
		}
	}
	return out
}

func TestReleaseTargetsAreWholeOnes(t *testing.T) {
	files := []string{
		"lmice-v1-linux-x86_64.tar.gz", "lmice-v1-linux-x86_64.tar.gz.sha256", "lmice-v1-linux-x86_64.tar.gz.sha256.minisig",
		// Unsigned: left out.
		"lmice-v1-darwin-arm64.tar.gz", "lmice-v1-darwin-arm64.tar.gz.sha256",
		// Another tool's, and another version's.
		"lmicex-v1-linux-x86_64.tar.gz", "lmice-v2-linux-arm64.tar.gz",
	}
	if got := releaseTargets("lmice", "v1", files); strings.Join(got, ",") != "linux-x86_64" {
		t.Fatalf("targets: %v", got)
	}
	if latestFile("v1", []string{"linux-x86_64", "darwin-arm64"}) != "v1\nlinux-x86_64\ndarwin-arm64\n" {
		t.Fatal("latest file")
	}
	settings := parseFleetTable("[fleet]\nname = \"k\"\nforgejo_url = \"http://forge:3000\" # here\n\n[[device]]\nforgejo_url = \"no\"\n")
	if settings["forgejo_url"] != "http://forge:3000" || settings["name"] != "k" {
		t.Fatalf("fleet table: %v", settings)
	}
}

// fakeForge is the release registry as lmice tools publish leaves it.
type fakeForge struct {
	t        *testing.T
	versions []string            // lmice's, oldest first
	products map[string][]string // another tool's versions, oldest first
	files    map[string][]byte   // tool/version/file -> bytes
	asked    []string
}

func (f *fakeForge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "token secret-token" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	f.asked = append(f.asked, r.URL.Path)
	switch {
	case r.URL.Path == "/api/v1/packages/owner" && r.URL.Query().Get("page") != "1":
		// Like Forgejo: past the last page, an empty one.
		_, _ = w.Write([]byte("[]"))
	case r.URL.Path == "/api/v1/packages/owner":
		var list []map[string]string
		for i, v := range f.versions {
			list = append(list, map[string]string{"name": "lmice", "version": v, "created_at": fmt.Sprintf("2026-11-0%dT10:00:00Z", i+1)})
		}
		for name, versions := range f.products {
			for i, v := range versions {
				list = append(list, map[string]string{"name": name, "version": v, "created_at": fmt.Sprintf("2026-11-0%dT11:00:00Z", i+1)})
			}
		}
		list = append(list, map[string]string{"name": "micedale", "version": "zzz", "created_at": "2026-12-01T10:00:00Z"})
		_ = json.NewEncoder(w).Encode(list)
	case strings.HasPrefix(r.URL.Path, "/api/v1/packages/owner/generic/") && strings.HasSuffix(r.URL.Path, "/files"):
		toolVersion := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/packages/owner/generic/"), "/files") + "/"
		var list []map[string]string
		for key := range f.files {
			if name, ok := strings.CutPrefix(key, toolVersion); ok {
				list = append(list, map[string]string{"name": name})
			}
		}
		_ = json.NewEncoder(w).Encode(list)
	case strings.HasPrefix(r.URL.Path, "/api/packages/owner/generic/"):
		body, ok := f.files[strings.TrimPrefix(r.URL.Path, "/api/packages/owner/generic/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	default:
		http.NotFound(w, r)
	}
}

// release adds a signed build of one target of lmice to the forge.
func (f *fakeForge) release(t *testing.T, s *signer, version, target string, archive []byte) {
	f.releaseOf(t, s, "lmice", version, target, archive)
}

// releaseOf adds a signed build of one target of a tool, as lmice tools
// publish signs every tool's: the trusted comment names the file.
func (f *fakeForge) releaseOf(t *testing.T, s *signer, tool, version, target string, archive []byte) {
	file := fmt.Sprintf("%s-%s-%s.tar.gz", tool, version, target)
	sum := sha256.Sum256(archive)
	check := []byte(hex.EncodeToString(sum[:]) + "  " + file + "\n")
	key := tool + "/" + version + "/" + file
	f.files[key] = archive
	f.files[key+".sha256"] = check
	f.files[key+".sha256.minisig"] = s.sign(t, check, "lmice release "+file)
}

func TestInstallerBuildWritesTheSiteFromTheRegistry(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "changes.jsonl"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	if err := os.MkdirAll(filepath.Join(home, ".config", "linuxmice"), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(home, ".config", "linuxmice", "forgejo-token"), []byte("secret-token\n"), 0o600)
	s := newSigner(t)
	if s != nil {
		old := siteKey
		siteKey = func() string { return s.pub }
		t.Cleanup(func() { siteKey = old })
	}
	pub := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestTestTestTestTestTestTestTestTestTestTe linuxmice-fleet@device"
	oldKey := fleetPublicKey
	fleetPublicKey = func() string { return pub }
	t.Cleanup(func() { fleetPublicKey = oldKey })
	forge := &fakeForge{t: t, versions: []string{"2026.11.07-aaaaaaaaaa"}, files: map[string][]byte{}}
	forge.release(t, s, "2026.11.07-aaaaaaaaaa", "linux-x86_64", []byte("archive one"))
	forge.release(t, s, "2026.11.07-aaaaaaaaaa", "windows-x86_64", []byte("archive windows"))
	server := httptest.NewServer(forge)
	defer server.Close()
	t.Setenv("LMICE_FORGEJO_URL", server.URL)
	t.Setenv("LMICE_FORGEJO_OWNER", "owner")
	dir := filepath.Join(home, "site")
	build := func(args ...string) (InstallerReport, error) {
		var out bytes.Buffer
		err := run(append([]string{"tools", "installer", "build", "--dir", dir, "-o", "json"}, args...), &out)
		var r InstallerReport
		if err == nil {
			if jerr := json.Unmarshal(out.Bytes(), &r); jerr != nil {
				t.Fatalf("%v: %s", jerr, out.String())
			}
		}
		return r, err
	}

	// The first build needs the address; without -y and a terminal it only asks.
	if _, err := build(); err == nil || !strings.Contains(err.Error(), "--base URL") {
		t.Fatalf("no base: %v", err)
	}
	if _, err := build("--base", "https://box.example:7346/install"); err != cli.ErrNeedsApproval {
		t.Fatalf("unapproved: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("an unapproved build wrote the folder")
	}
	r, err := build("--base", "https://box.example:7346/install/", "-y")
	if err != nil || !r.Changed || r.Version != "2026.11.07-aaaaaaaaaa" || strings.Join(r.Targets, ",") != "linux-x86_64,windows-x86_64" || !r.Join {
		t.Fatalf("build: %+v %v", r, err)
	}
	if r.Unix != "curl -fsSL https://box.example:7346/install/install.sh | sh" {
		t.Fatalf("line: %q", r.Unix)
	}
	read := func(name string) string {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if !strings.Contains(read("install.sh"), "LMICE_DEFAULT_BASE='https://box.example:7346/install'") || !strings.Contains(read("install.ps1"), "$base = 'https://box.example:7346/install'") {
		t.Fatal("the scripts do not carry the base")
	}
	// The uninstaller the install line puts beside lmice.exe, and irm SITE/uninstall serves.
	if read("uninstall.ps1") != uninstallPs1 || r.WindowsUninstall != "irm https://box.example:7346/uninstall | iex" {
		t.Fatalf("the uninstaller is not on the site: %q", r.WindowsUninstall)
	}
	if read("lmice/latest") != "2026.11.07-aaaaaaaaaa\nlinux-x86_64\nwindows-x86_64\n" || read("lmice/2026.11.07-aaaaaaaaaa/lmice-2026.11.07-aaaaaaaaaa-linux-x86_64.tar.gz") != "archive one" ||
		read("lmice/2026.11.07-aaaaaaaaaa/lmice-2026.11.07-aaaaaaaaaa-windows-x86_64.tar.gz") != "archive windows" {
		t.Fatal("the builds are not in the folder")
	}
	if read("fleet.pub") != pub+"\n" || !strings.Contains(read("install.ps1"), "$controller = '"+platform.DeviceName("")+"'") {
		t.Fatal("fleet.pub or the controller's name is not on the site")
	}
	for _, path := range forge.asked {
		if strings.Contains(path, "secret") {
			t.Fatal("the token went into a URL")
		}
	}

	// The short lines' scripts: the same script, each with its ending.
	for name, ending := range map[string]string{"install.ps1": "''", "solo.ps1": "'solo'"} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !strings.Contains(string(raw), "$ending = "+ending+"\n") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// The solo line names no device of this fleet and carries no reach
	// list.
	if solo := read("solo.ps1"); !strings.Contains(solo, "$controller = ''\n") || !strings.Contains(solo, "$reach = @'\n'@") {
		t.Fatal("solo.ps1 carries this fleet's controller or reach list")
	}

	// The same again: nothing to do, no question asked; the address is kept.
	r, err = build()
	if err != nil || r.Changed || !strings.Contains(r.Detail, "nothing changed") {
		t.Fatalf("second build: %+v %v", r, err)
	}
	var shown bytes.Buffer
	if err := run([]string{"tools", "installer", "--dir", dir}, &shown); err != nil || !strings.Contains(shown.String(), "  curl -fsSL https://box.example:7346/install/install.sh | sh\n") || !strings.Contains(shown.String(), "  irm https://box.example:7346/join | iex\n") ||
		!strings.Contains(shown.String(), "then it joins this fleet") || !strings.Contains(shown.String(), "  irm https://box.example:7346/solo | iex\n") {
		t.Fatalf("show: %v %s", err, shown.String())
	}

	// A new fleet key is a new site.
	pub = strings.Replace(pub, "ITest", "INext", 1)
	if r, err = build("-y"); err != nil || !r.Changed || read("fleet.pub") != pub+"\n" {
		t.Fatalf("new key: %+v %v", r, err)
	}

	// Two newer versions: the one offered and the one before it stay.
	for _, v := range []string{"2026.11.08-bbbbbbbbbb", "2026.11.09-cccccccccc"} {
		forge.versions = append(forge.versions, v)
		forge.release(t, s, v, "linux-x86_64", []byte("archive "+v))
		if _, err := build("-y"); err != nil {
			t.Fatal(err)
		}
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "lmice"))
	var kept []string
	for _, e := range entries {
		if e.IsDir() {
			kept = append(kept, e.Name())
		}
	}
	if strings.Join(kept, ",") != "2026.11.08-bbbbbbbbbb,2026.11.09-cccccccccc" {
		t.Fatalf("kept: %v", kept)
	}

	// A build that does not match its checksum is refused; the site stays.
	forge.versions = append(forge.versions, "2026.11.10-dddddddddd")
	forge.release(t, s, "2026.11.10-dddddddddd", "linux-x86_64", []byte("good"))
	forge.files["lmice/2026.11.10-dddddddddd/lmice-2026.11.10-dddddddddd-linux-x86_64.tar.gz"] = []byte("swapped")
	if _, err := build("-y"); err == nil || !strings.Contains(err.Error(), "does not match its checksum") {
		t.Fatalf("swapped archive: %v", err)
	}
	if read("lmice/latest") != "2026.11.09-cccccccccc\nlinux-x86_64\n" {
		t.Fatal("a refused build changed the site")
	}

	// Signed with another key: refused (where minisign can tell).
	if s != nil {
		other := newSigner(t)
		forge.versions = append(forge.versions, "2026.11.11-eeeeeeeeee")
		forge.release(t, other, "2026.11.11-eeeeeeeeee", "linux-x86_64", []byte("other key"))
		if _, err := build("-y"); err == nil || !strings.Contains(err.Error(), "not the release key's") {
			t.Fatalf("other key: %v", err)
		}
	}

	// Without the token (another machine): it says where to run it.
	_ = os.Remove(filepath.Join(home, ".config", "linuxmice", "forgejo-token"))
	if _, err := build("-y"); err == nil || !strings.Contains(err.Error(), "release host") {
		t.Fatalf("no token: %v", err)
	}
}

func TestInstallerShowWithoutASite(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	var out bytes.Buffer
	if err := run([]string{"tools", "installer", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var r InstallerReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Built || r.Unix != "" || !strings.Contains(r.Detail, "lmice tools installer build --base URL -y") || r.Dir != filepath.Join(home, ".local", "share", "linuxmice", "install") {
		t.Fatalf("%+v %v", r, err)
	}
	if err := run([]string{"tools", "publish", "x"}, &out); err == nil {
		t.Fatal("lmice-go took a tools word that is lmice's")
	}
}

// installShLib is install.sh without its last line, to call its functions.
func installShLib(t *testing.T, key string) string {
	lib := strings.TrimSuffix(strings.TrimSpace(installSh), `main "$@"`)
	if key != "" {
		lib = regexp.MustCompile(`(?m)^LMICE_KEY='[^']*'$`).ReplaceAllString(lib, "LMICE_KEY='"+key+"'")
	}
	path := filepath.Join(t.TempDir(), "lib.sh")
	if err := os.WriteFile(path, []byte(lib), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// The installer's signature check, both ways it can run, against a real
// signature of lmice's release key (the fixture lmice's own test uses) and
// against changed files.
func TestInstallShChecksTheReleaseKey(t *testing.T) {
	sig, err := os.ReadFile("testdata/fixture-release.minisig")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	file := "demo-2026.10.15-abc-linux-x86_64.tar.gz"
	_ = os.WriteFile(filepath.Join(dir, "x.sha256"), []byte(strings.Repeat("0", 64)+"  "+file+"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "bad.sha256"), []byte(strings.Repeat("1", 64)+"  "+file+"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "x.minisig"), sig, 0o644)
	// The fixture's key named, not the one install.sh carries: in a fleet's
	// release check, the copy's install.sh carries the fleet's own key.
	lib := installShLib(t, testOldKey)
	ways := map[string]string{}
	if _, err := exec.LookPath("minisign"); err == nil {
		ways["minisign"] = ""
	}
	if out, err := exec.Command("openssl", "version").Output(); err == nil && regexp.MustCompile(`^OpenSSL ([3-9]|[1-9][0-9])\.`).Match(out) {
		// minisign hidden: the OpenSSL way.
		ways["openssl"] = `command() { if [ "$2" = minisign ]; then return 1; fi; builtin command "$@"; }; `
	}
	if len(ways) == 0 {
		t.Skip("neither minisign nor OpenSSL 3 or newer here")
	}
	for way, prelude := range ways {
		check := func(sum, comment string) (string, error) {
			script := prelude + `. "$1"; tmp=$(mktemp -d); trap 'rm -rf "$tmp"' 0; verify_minisig "$2" "$3" "$4"`
			cmd := exec.Command("bash", "-c", script, "check", lib, filepath.Join(dir, sum), filepath.Join(dir, "x.minisig"), comment)
			out, err := cmd.CombinedOutput()
			return string(out), err
		}
		if out, err := check("x.sha256", "lmice release "+file); err != nil {
			t.Fatalf("%s: the release key's signature was refused: %s", way, out)
		}
		if out, err := check("bad.sha256", "lmice release "+file); err == nil || !strings.Contains(out, "not valid") {
			t.Fatalf("%s: a changed checksum was taken: %s", way, out)
		}
		if out, err := check("x.sha256", "lmice release other.tar.gz"); err == nil || !strings.Contains(out, "not \"lmice release other.tar.gz\"") {
			t.Fatalf("%s: a signature for another file was taken: %s", way, out)
		}
	}
}

// Which openssl the installer checks a signature with: OpenSSL 3 and newer
// (Arch Linux ships OpenSSL 4), never OpenSSL 1.1 or LibreSSL.
func TestInstallShOpenSSLVersions(t *testing.T) {
	lib := installShLib(t, "")
	for version, want := range map[string]bool{
		"OpenSSL 3.0.13 30 Jan 2024":                         true,
		"OpenSSL 3.5.4 30 Sep 2025":                          true,
		"OpenSSL 4.1.0 23 Oct 2026 (Library: OpenSSL 4.1.0)": true,
		"OpenSSL 10.0.0 1 Jan 2040":                          true,
		"OpenSSL 1.1.1w  11 Sep 2023":                        false,
		"LibreSSL 3.3.6":                                     false,
	} {
		bin := t.TempDir()
		stub := "#!/bin/sh\nprintf '%s\\n' '" + version + "'\n"
		if err := os.WriteFile(filepath.Join(bin, "openssl"), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", `. "$1"; openssl_can_verify`, "check", lib)
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
		err := cmd.Run()
		if got := err == nil; got != want {
			t.Errorf("openssl version %q: can verify %v, want %v", version, got, want)
		}
	}
}

// The installer's own name for this machine comes from uname -n, as Arch
// Linux has no hostname command unless inetutils is installed: the line
// ended with exit 127 there after lmice was installed.
func TestInstallShNamesTheMachineWithoutHostname(t *testing.T) {
	if regexp.MustCompile(`\$\(hostname|\bhostname -s`).MatchString(installSh) {
		t.Fatal("install.sh runs hostname, which Arch Linux lacks; use short_host")
	}
	lib := installShLib(t, "")
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "uname"), []byte("#!/bin/sh\necho box.example.org\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", `. "$1"; short_host`, "check", lib)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "box" {
		t.Fatalf("short_host: %q, %v; want box", out, err)
	}
}

// The products the site carries beside lmice (build --with): only names the
// registry holds, each at its newest signed release in NAME/latest and
// NAME/VERSION/, written into both scripts and kept for the next build.
func TestInstallerBuildCarriesProducts(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "changes.jsonl"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	if err := os.MkdirAll(filepath.Join(home, ".config", "linuxmice"), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(home, ".config", "linuxmice", "forgejo-token"), []byte("secret-token\n"), 0o600)
	s := newSigner(t)
	if s != nil {
		old := siteKey
		siteKey = func() string { return s.pub }
		t.Cleanup(func() { siteKey = old })
	}
	oldKey := fleetPublicKey
	fleetPublicKey = func() string { return "" }
	t.Cleanup(func() { fleetPublicKey = oldKey })
	lv, wv, gv, sv := "2026.11.07-aaaaaaaaaa", "2026.11.06-bbbbbbbbbb", "2026.11.05-cccccccccc", "2026.11.01-dddddddddd"
	forge := &fakeForge{t: t, versions: []string{lv}, products: map[string][]string{"widget": {wv}, "gadget": {gv}, "spare": {sv}}, files: map[string][]byte{}}
	forge.release(t, s, lv, "linux-x86_64", []byte("lmice linux"))
	forge.releaseOf(t, s, "widget", wv, "linux-x86_64", []byte("widget linux"))
	forge.releaseOf(t, s, "widget", wv, "darwin-arm64", []byte("widget mac"))
	forge.releaseOf(t, s, "gadget", gv, "linux-x86_64", []byte("gadget linux"))
	// Published without its checksum and signature.
	forge.files["spare/"+sv+"/spare-"+sv+"-linux-x86_64.tar.gz"] = []byte("unsigned")
	server := httptest.NewServer(forge)
	defer server.Close()
	t.Setenv("LMICE_FORGEJO_URL", server.URL)
	t.Setenv("LMICE_FORGEJO_OWNER", "owner")
	dir := filepath.Join(home, "site")
	base := "https://box.example:7346/install"
	build := func(args ...string) (InstallerReport, error) {
		var out bytes.Buffer
		err := run(append([]string{"tools", "installer", "build", "--dir", dir, "-o", "json"}, args...), &out)
		var r InstallerReport
		if err == nil {
			if jerr := json.Unmarshal(out.Bytes(), &r); jerr != nil {
				t.Fatalf("%v: %s", jerr, out.String())
			}
		}
		return r, err
	}
	read := func(name string) string {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	// Each name is checked before it reaches the registry, a folder or a script.
	asked := len(forge.asked)
	for _, bad := range []string{"lmice", "Widget", "a;b", "../x", "-x", ",", "widget,lmice"} {
		if _, err := build("--base", base, "--with", bad, "-y"); err == nil {
			t.Fatalf("--with %q was taken", bad)
		}
	}
	if len(forge.asked) != asked {
		t.Fatalf("a refused name reached the registry: %v", forge.asked[asked:])
	}
	// A name the registry holds no release of: refused, with what it holds.
	if _, err := build("--base", base, "--with", "widget,nothere", "-y"); err == nil || !strings.Contains(err.Error(), "holds no release of nothere") || !strings.Contains(err.Error(), "it holds: gadget, micedale, spare, widget") {
		t.Fatalf("unknown product: %v", err)
	}
	if _, err := build("--base", base, "--with", "spare", "-y"); err == nil || !strings.Contains(err.Error(), "spare "+sv+" has no signed build") {
		t.Fatalf("unsigned product: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("a refused build wrote the folder")
	}

	r, err := build("--base", base, "--with", "widget,gadget,widget", "-y")
	if err != nil || !r.Changed || len(r.Products) != 2 || r.Products[0].Name != "widget" || r.Products[0].Version != wv ||
		strings.Join(r.Products[0].Targets, ",") != "darwin-arm64,linux-x86_64" || r.Products[1].Name != "gadget" || strings.Join(r.Products[1].Targets, ",") != "linux-x86_64" {
		t.Fatalf("build: %+v %v", r, err)
	}
	if read("widget/latest") != wv+"\ndarwin-arm64\nlinux-x86_64\n" || read("widget/"+wv+"/widget-"+wv+"-darwin-arm64.tar.gz") != "widget mac" ||
		read("gadget/"+gv+"/gadget-"+gv+"-linux-x86_64.tar.gz") != "gadget linux" || read("widget/"+wv+"/widget-"+wv+"-linux-x86_64.tar.gz.sha256.minisig") == "" {
		t.Fatal("the products' builds are not on the site")
	}
	for _, name := range []string{"install.ps1", "solo.ps1"} {
		if !strings.Contains(read(name), "$offer = @('widget gadget' -split ' '") {
			t.Fatalf("%s does not offer the products", name)
		}
	}
	if !strings.Contains(read("install.sh"), "\nLMICE_PRODUCTS='widget gadget'\n") {
		t.Fatal("install.sh does not offer the products")
	}
	if r.UnixWith != "curl -fsSL "+base+"/install.sh | sh -s -- --with widget,gadget" || r.WindowsWith != "$env:LMICE_WITH = 'widget,gadget'; irm https://box.example:7346/join | iex" {
		t.Fatalf("the lines with products: %q %q", r.UnixWith, r.WindowsWith)
	}
	if !strings.Contains(read("site.json"), `"name": "gadget"`) {
		t.Fatal("site.json does not keep the products")
	}

	// Kept: the next build carries them again, and nothing changed.
	if r, err = build(); err != nil || r.Changed || len(r.Products) != 2 || !strings.Contains(r.Detail, "with widget, gadget beside it at "+base+"; nothing changed") {
		t.Fatalf("second build: %+v %v", r, err)
	}
	var shown bytes.Buffer
	if err := run([]string{"tools", "installer", "--dir", dir}, &shown); err != nil || !strings.Contains(shown.String(), "Products the lines offer beside lmice") ||
		!strings.Contains(shown.String(), "  widget "+wv+", for darwin-arm64, linux-x86_64\n") || !strings.Contains(shown.String(), "  "+r.UnixWith+"\n") || !strings.Contains(shown.String(), "  "+r.WindowsWith+"\n") {
		t.Fatalf("show: %v %s", err, shown.String())
	}
	var asJSON bytes.Buffer
	var report InstallerReport
	if err := run([]string{"tools", "installer", "--dir", dir, "-o", "json"}, &asJSON); err != nil || json.Unmarshal(asJSON.Bytes(), &report) != nil || len(report.Products) != 2 || report.Products[1].Version != gv || report.UnixWith != r.UnixWith {
		t.Fatalf("show json: %v %s", err, asJSON.String())
	}

	// A product's newer release comes with the next build; the one before stays.
	newer := "2026.11.08-eeeeeeeeee"
	forge.products["widget"] = append(forge.products["widget"], newer)
	forge.releaseOf(t, s, "widget", newer, "linux-x86_64", []byte("widget newer"))
	if r, err = build("-y"); err != nil || !r.Changed || r.Products[0].Version != newer || read("widget/latest") != newer+"\nlinux-x86_64\n" {
		t.Fatalf("newer product: %+v %v", r, err)
	}
	for _, v := range []string{wv, newer} {
		if _, err := os.Stat(filepath.Join(dir, "widget", v)); err != nil {
			t.Fatalf("widget %s is not kept: %v", v, err)
		}
	}

	// A product's build that does not match its checksum: refused, the site stays.
	bad := "2026.11.09-ffffffffff"
	forge.products["gadget"] = append(forge.products["gadget"], bad)
	forge.releaseOf(t, s, "gadget", bad, "linux-x86_64", []byte("good"))
	forge.files["gadget/"+bad+"/gadget-"+bad+"-linux-x86_64.tar.gz"] = []byte("swapped")
	if _, err := build("-y"); err == nil || !strings.Contains(err.Error(), "does not match its checksum") {
		t.Fatalf("swapped product: %v", err)
	}
	if read("gadget/latest") != gv+"\nlinux-x86_64\n" || !strings.Contains(read("install.sh"), "LMICE_PRODUCTS='widget gadget'") {
		t.Fatal("a refused build changed the site")
	}
	forge.products["gadget"] = forge.products["gadget"][:1]

	// --with none: the lines offer nothing beside lmice, and keep that; the
	// products' folders stay where they are.
	if r, err = build("--with", "none", "-y"); err != nil || !r.Changed || len(r.Products) != 0 || r.UnixWith != "" || !strings.Contains(read("install.sh"), "\nLMICE_PRODUCTS=''\n") {
		t.Fatalf("none: %+v %v", r, err)
	}
	if r, err = build(); err != nil || r.Changed || len(r.Products) != 0 || read("widget/latest") != newer+"\nlinux-x86_64\n" {
		t.Fatalf("none kept: %+v %v", r, err)
	}
}

// shTarget is install.sh's name for this machine's system.
func shTarget() string {
	arch := runtime.GOARCH
	if arch == "amd64" {
		arch = "x86_64"
	}
	return runtime.GOOS + "-" + arch
}

// releaseArchive is a release archive as lmice tools publish packs one, its
// programs under bin/.
func releaseArchive(t *testing.T, files map[string]string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// siteBuild puts one signed build of a tool into a site folder as the
// site build leaves it.
func siteBuild(t *testing.T, s *signer, dir, tool, version, target string, archive []byte) {
	file := fmt.Sprintf("%s-%s-%s.tar.gz", tool, version, target)
	folder := filepath.Join(dir, tool, version)
	if err := os.MkdirAll(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(archive)
	check := []byte(hex.EncodeToString(sum[:]) + "  " + file + "\n")
	for name, data := range map[string][]byte{file: archive, file + ".sha256": check, file + ".sha256.minisig": s.sign(t, check, "lmice release "+file)} {
		if err := os.WriteFile(filepath.Join(folder, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// install.sh itself, end to end from a site folder (file://, no network)
// into a home of its own: lmice alone by default, the products --with or
// LMICE_WITH names, or those picked in a terminal; each checked as lmice is,
// one without a build for this machine skipped with a line, one refused
// stopping only itself.
func TestInstallShAddsTheProductsPicked(t *testing.T) {
	s := newSigner(t)
	if s == nil {
		t.Skip("no minisign here to sign the test builds")
	}
	if _, err := os.Stat("/usr/bin/lmice"); err == nil {
		t.Skip("a packaged lmice is here: install.sh refuses beside it")
	}
	// The tools install.sh uses, and a host name and account of the test's
	// own (and no tailscale: next_steps reads nothing of this machine).
	tools := t.TempDir()
	for _, name := range []string{"sh", "curl", "tar", "gzip", "od", "head", "tail", "sed", "tr", "cut", "sha256sum", "shasum", "openssl", "minisign", "mktemp", "rm", "mkdir", "mv", "ln", "cp", "readlink", "ls", "date", "grep", "uname", "cat", "wc", "find"} {
		if path, err := exec.LookPath(name); err == nil {
			_ = os.Symlink(path, filepath.Join(tools, name))
		}
	}
	for _, need := range []string{"sh", "curl", "tar", "gzip"} {
		if _, err := os.Stat(filepath.Join(tools, need)); err != nil {
			t.Skipf("no %s here", need)
		}
	}
	_ = os.WriteFile(filepath.Join(tools, "hostname"), []byte("#!/bin/sh\necho testbox\n"), 0o755)
	_ = os.WriteFile(filepath.Join(tools, "id"), []byte("#!/bin/sh\ncase \"$1\" in -u) echo 1000 ;; *) echo tester ;; esac\n"), 0o755)

	target := shTarget()
	site := t.TempDir()
	lv, wv, gv, ov := "2026.11.07-aaaaaaaaaa", "2026.11.06-bbbbbbbbbb", "2026.11.05-cccccccccc", "2026.11.04-dddddddddd"
	siteBuild(t, s, site, "lmice", lv, target, releaseArchive(t, map[string]string{"bin/lmice": "#!/bin/sh\ncase \"$1\" in --version) echo 'lmice " + lv + "' ;; health) echo 'stand-in health' ;; esac\n"}))
	siteBuild(t, s, site, "widget", wv, target, releaseArchive(t, map[string]string{"bin/widget": "#!/bin/sh\necho widget runs\n"}))
	// gadget has a build for another system only.
	siteBuild(t, s, site, "gadget", gv, "other-x86_64", releaseArchive(t, map[string]string{"bin/gadget": "#!/bin/sh\n"}))
	// odd is signed with another key than the script's.
	siteBuild(t, newSigner(t), site, "odd", ov, target, releaseArchive(t, map[string]string{"bin/odd": "#!/bin/sh\n"}))
	for tool, latest := range map[string]string{"lmice": latestFile(lv, []string{target}), "widget": latestFile(wv, []string{target}), "gadget": latestFile(gv, []string{"other-x86_64"}), "odd": latestFile(ov, []string{target})} {
		_ = os.WriteFile(filepath.Join(site, tool, "latest"), []byte(latest), 0o644)
	}
	script := renderInstaller(installSh, "file://"+site, "widget", "gadget", "odd")
	script = regexp.MustCompile(`(?m)^LMICE_KEY='[^']*'$`).ReplaceAllString(script, "LMICE_KEY='"+s.pub+"'")
	if err := os.WriteFile(filepath.Join(site, "install.sh"), []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	env := func(home string, more ...string) []string {
		return append([]string{"HOME=" + home, "PATH=" + tools, "TMPDIR=" + t.TempDir(), "LC_ALL=C"}, more...)
	}
	install := func(home string, more []string, args ...string) (string, error) {
		cmd := exec.Command(filepath.Join(tools, "sh"), append([]string{filepath.Join(site, "install.sh")}, args...)...)
		cmd.Env = env(home, more...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	linked := func(home, tool, version string) bool {
		got, err := os.Readlink(filepath.Join(home, ".local", "bin", tool))
		return err == nil && got == filepath.Join(home, ".local", "opt", tool, version, "bin", tool)
	}
	tree := func(home string) string {
		var b strings.Builder
		_ = filepath.Walk(filepath.Join(home, ".local"), func(path string, info os.FileInfo, err error) error {
			if err == nil {
				fmt.Fprintf(&b, "%s %d %s\n", path, info.Size(), info.ModTime())
			}
			return nil
		})
		return b.String()
	}

	// The default: lmice alone, no question where there is no terminal.
	plain := t.TempDir()
	out, err := install(plain, nil)
	if err != nil || !strings.Contains(out, "Installed: ~/.local/bin/lmice -> ~/.local/opt/lmice/"+lv) || !strings.Contains(out, "stand-in health") ||
		strings.Contains(out, "widget") || strings.Contains(out, "offers") || !linked(plain, "lmice", lv) {
		t.Fatalf("the default: %v\n%s", err, out)
	}
	if _, err := os.Lstat(filepath.Join(plain, ".local", "bin", "widget")); err == nil {
		t.Fatal("the default installed a product")
	}

	// Named: widget installed as lmice is; gadget has no build for this
	// machine, nope is not on the site: one line each, and no failure.
	home := t.TempDir()
	out, err = install(home, nil, "--with", "widget,gadget,nope")
	if err != nil || !linked(home, "widget", wv) || !strings.Contains(out, "Installed: widget "+wv) ||
		!strings.Contains(out, "gadget has no build for "+target+", only for: other-x86_64; skipped") ||
		!strings.Contains(out, "nope is not offered on this install site (it offers: widget gadget odd); skipped") {
		t.Fatalf("--with: %v\n%s", err, out)
	}
	if ran, err := exec.Command(filepath.Join(home, ".local", "bin", "widget")).Output(); err != nil || string(ran) != "widget runs\n" {
		t.Fatalf("the installed widget: %v %q", err, ran)
	}
	if commit, _ := os.ReadFile(filepath.Join(home, ".local", "state", "linuxmice", "tools", "widget.commit")); string(commit) != "bbbbbbbbbb\n" {
		t.Fatalf("widget.commit: %q", commit)
	}

	// Again, through LMICE_WITH: nothing changed.
	before := tree(home)
	out, err = install(home, []string{"LMICE_WITH=widget"})
	if err != nil || !strings.Contains(out, "lmice "+lv+" is already installed here") || !strings.Contains(out, "widget "+wv+" is already installed here ("+target+"); nothing changed.") || tree(home) != before {
		t.Fatalf("again: %v\n%s", err, out)
	}

	// Signed with another key: that product is refused, lmice stays, the
	// closing lines still come, and the line ends with exit 1.
	out, err = install(home, nil, "--with", "odd")
	if err == nil || !strings.Contains(out, "odd was not installed (lmice is)") || !strings.Contains(out, "This machine is a fleet of one") ||
		!strings.Contains(out, "lmice is installed; not installed: odd (why: above)") || !linked(home, "lmice", lv) {
		t.Fatalf("other key: %v\n%s", err, out)
	}
	if entries, _ := os.ReadDir(filepath.Join(home, ".local", "opt", "odd")); len(entries) != 0 {
		t.Fatalf("a refused product left %v", entries)
	}

	// What the line takes is checked before it reaches a shell or a path.
	for _, args := range [][]string{{"--with", "a;b"}, {"--with", "*"}, {"--other"}, {"--with"}} {
		if out, err := install(t.TempDir(), nil, args...); err == nil || !strings.Contains(out, "lmice install: ") {
			t.Fatalf("%q was taken: %s", args, out)
		}
	}

	// In a terminal: one question, offering what has a build for this
	// machine; the answer is installed, Enter adds none.
	scriptCmd, err := exec.LookPath("script")
	if err != nil || runtime.GOOS != "linux" {
		t.Log("no util-linux script here: the question in a terminal is not tried")
		return
	}
	for answer, want := range map[string]bool{"widget\n": true, "\n": false} {
		asked := t.TempDir()
		cmd := exec.Command(scriptCmd, "-qec", "sh "+filepath.Join(site, "install.sh"), "/dev/null")
		cmd.Env = env(asked, "SHELL="+filepath.Join(tools, "sh"))
		cmd.Stdin = strings.NewReader(answer)
		raw, err := cmd.CombinedOutput()
		out := string(raw)
		if err != nil || !strings.Contains(out, "This site also offers, each a product of its own with its own signed release for "+target+":") ||
			!strings.Contains(out, "  widget odd") || strings.Contains(out, "gadget") || linked(asked, "widget", wv) != want || !linked(asked, "lmice", lv) {
			t.Fatalf("in a terminal, answering %q: %v\n%s", answer, err, out)
		}
	}
}

// The solo line records no GUI address beside lmice.exe and moves one an
// earlier install line left aside, kept (a PC that was joined before, then
// started a fleet of its own); a join still records it. The
// script's own block, as PowerShell runs it, in both language modes.
func TestTheSoloLineRecordsNoGUIAndKeepsAnOldOneAside(t *testing.T) {
	pwsh := pwshForTests(t)
	begin := strings.Index(installPs1, "    $look.Phase = 'START MENU ENTRY'")
	end := strings.Index(installPs1, "    try {\n      $link = Join-Path ([Environment]::GetFolderPath('Programs')) 'lmice.lnk'")
	if begin < 0 || end < begin {
		t.Fatal("install.ps1's Start menu block moved")
	}
	block := installPs1[begin:end]
	read := func(path string) string {
		raw, _ := os.ReadFile(path)
		return strings.TrimSpace(string(raw))
	}
	for _, mode := range []string{"full", "constrained"} {
		dir := t.TempDir()
		gui := filepath.Join(dir, "gui.txt")
		run := func(standalone string) string {
			t.Helper()
			var s strings.Builder
			s.WriteString("$ErrorActionPreference = 'Stop'\n")
			if mode == "constrained" {
				s.WriteString("$ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'\n")
			}
			fmt.Fprintf(&s, "$look = @{ Phase = '' }; $dir = '%s'; $base = 'https://box.example:7346/install'; $standalone = %s\n", dir, standalone)
			s.WriteString(block)
			file := filepath.Join(t.TempDir(), "gui.ps1")
			if err := os.WriteFile(file, []byte(s.String()), 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := pwshRun(t, func() *exec.Cmd {
				cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", file)
				cmd.Env = append(os.Environ(), "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off")
				return cmd
			})
			if err != nil {
				t.Fatalf("%s: pwsh: %v\n%s", mode, err, out)
			}
			return string(out)
		}
		if run("$false"); read(gui) != "https://box.example:7346" {
			t.Fatalf("%s: a join does not record the GUI: %q", mode, read(gui))
		}
		today := time.Now().Format("2006-01-02")
		if out := run("$true"); !strings.Contains(out, "kept aside") || read(gui) != "" || read(gui+".bak-"+today) != "https://box.example:7346" {
			t.Fatalf("%s: solo kept the GUI: %s", mode, out)
		}
		run("$false")
		run("$true")
		if read(gui) != "" || read(gui+".bak-"+today) != "https://box.example:7346" || read(gui+".bak-"+today+"-2") != "https://box.example:7346" {
			t.Fatalf("%s: a second move aside replaced the first", mode)
		}
		if out := run("$true"); strings.Contains(out, "kept aside") {
			t.Fatalf("%s: solo with nothing to move: %s", mode, out)
		}
	}
}

// The reach line with a key that has a passphrase already (the company
// setup may make the reach key first): lmice.exe runs ssh in
// batch mode, so the key must be in Windows' ssh-agent. The line adds it
// when the agent does not hold it, and leaves it when it does; before the
// fix it checked the agent only for a key it had just protected itself.
// runPs1Section runs one marked section of install.ps1 after prelude, in
// pwsh, and returns what it printed.
func runPs1Section(t *testing.T, section, prelude, after string) string {
	t.Helper()
	pwsh := pwshForTests(t)
	begin, end := strings.Index(installPs1, "# "+section+" begin"), strings.Index(installPs1, "# "+section+" end")
	if begin < 0 || end < begin {
		t.Fatalf("install.ps1 has no %s section", section)
	}
	file := filepath.Join(t.TempDir(), section+".ps1")
	_ = os.WriteFile(file, []byte(prelude+"\n"+installPs1[begin:end]+"\n"+after+"\n"), 0o600)
	out, err := pwshRun(t, func() *exec.Cmd {
		cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", file)
		cmd.Env = append(os.Environ(), "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off")
		return cmd
	})
	if err != nil {
		t.Fatalf("%s: %v\n%s", section, err, out)
	}
	return string(out)
}

// The reach key the person made first (the company runbook's step 4)
// carries ssh-keygen's default comment, ACCOUNT@PC: on a PC signed in with
// a work account a backslash (azuread\name), or letters beyond ASCII. The
// line hands in the key with a comment of its own, which the head's
// micedale takes (its reachKey pattern), and refuses a file with no key.
func TestTheReachLineHandsInTheKeyWithAPlainComment(t *testing.T) {
	t.Parallel()
	const key = "AAAAC3NzaC1lZDI1NTE5AAAAIGq0b9Ue0sBv3XAjQZcR3u8Yb2o8xSxk2V9G1q8Yb2o8"
	micedaleKey := regexp.MustCompile(`^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5[A-Za-z0-9+/]{48}( [A-Za-z0-9 +/=@._-]{0,100})?$`)
	for comment, ok := range map[string]bool{
		`azuread\workname@WORKPC01`: true,
		"gébruiker@workpc01":        true,
		"jan x@workpc01":            true,
		"":                          true,
		"#not a key":                false,
	} {
		dir := t.TempDir()
		own := filepath.Join(dir, "id_ed25519")
		line := "ssh-ed25519 " + key + " " + comment
		if !ok {
			line = comment
		}
		_ = os.WriteFile(own+".pub", []byte(line+"\r\n"), 0o600)
		out := runPs1Section(t, "reach-pub", "$own = '"+own+"'\n$name = 'workpc01'", `"pub=$pub"`)
		got := strings.TrimSpace(out[strings.LastIndex(out, "pub=")+4:])
		switch {
		case ok && got != "ssh-ed25519 "+key+" lmice-reach@workpc01":
			t.Fatalf("%q: handed in %q", comment, got)
		case ok && !micedaleKey.MatchString(got):
			t.Fatalf("%q: micedale would refuse %q", comment, got)
		case !ok && got != "":
			t.Fatalf("%q: took %q for a key", comment, got)
		}
	}
}

// The line's last step is the controller's own "next" when it is the
// controller line for this PC (a Windows PC of the fleet, micedale's
// reach.go), and the one-way line for anything else it says.
func TestTheReachLineTakesOnlyTheControllerLineFromItsAnswer(t *testing.T) {
	t.Parallel()
	for next, want := range map[string]string{
		"lmice fleet reach pc1 --controller -y":          "lmice fleet reach pc1 --controller -y",
		"lmice fleet reach pc1 -y":                       "lmice fleet reach pc1 -y",
		"lmice fleet reach pc2 --controller -y":          "lmice fleet reach pc1 -y",
		"lmice fleet reach pc1 --controller -y; rm -r ~": "lmice fleet reach pc1 -y",
		"": "lmice fleet reach pc1 -y",
	} {
		out := runPs1Section(t, "reach-next", "$name = 'pc1'\n$handed = $true\n$answer = [pscustomobject]@{ next = '"+strings.ReplaceAll(next, "'", "''")+"' }", "\"next=$next\"")
		if !strings.Contains(out, "next="+want+"\n") {
			t.Errorf("%q: %s", next, out)
		}
	}
}

// The controller refuses the key (a PC name its network knows otherwise):
// the line says why in the controller's own words, as plain text.
func TestTheReachLineSaysWhyTheControllerRefused(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"10.78.0.2 is the machine \"admin-laptop\" on the fleet's network, not \"workpc01\": a PC hands in its own key only"}`))
	}))
	defer site.Close()
	out := runPs1Section(t, "reach-refusal",
		"$refusal = ''\ntry { Invoke-RestMethod -UseBasicParsing -Method Post -Uri '"+site.URL+"/install/reach' -ContentType 'application/json' -Body '{}' -ErrorAction Stop } catch {",
		"}\n\"refusal=$refusal\"")
	if !strings.Contains(out, "refusal=10.78.0.2 is the machine admin-laptop on the fleet's network, not workpc01: a PC hands in its own key only") {
		t.Fatalf("the controller's words not said:\n%s", out)
	}
}

// Windows' administrator prompt refused (No, or an account that may not
// elevate), Constrained Language Mode, or an account's environment that
// would act in the administrator's PowerShell before its first line (then
// Windows' prompt is never asked for): the line names the administrator's
// one line and does not ask for the passphrase for an agent that is off.
func TestTheReachLineGoesOnWhenSSHAgentCannotBeStarted(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	bin := filepath.Join(dir, "bin")
	_ = os.MkdirAll(bin, 0o755)
	keygen := "#!/bin/sh\ncase \"$1\" in -l) echo '256 SHA256:AbCdEf0123 lmice-reach@pc1 (ED25519)' ;; esac\n"
	add := "#!/bin/sh\necho \"ssh-add $*\" >>'" + log + "'\nexit 2\n"
	_ = os.WriteFile(filepath.Join(bin, "ssh-keygen.exe"), []byte(keygen), 0o755)
	_ = os.WriteFile(filepath.Join(bin, "ssh-add.exe"), []byte(add), 0o755)
	// install.ps1's own words for an environment it refuses.
	at := strings.Index(installPs1, "  function Get-LmiceUnsafeWords(")
	end := strings.Index(installPs1[max(at, 0):], "\n  }\n") + max(at, 0)
	if at < 0 || end < at {
		t.Fatal("install.ps1 has no Get-LmiceUnsafeWords")
	}
	words := installPs1[at : end+5]
	// And the real Start-LmiceElevated, which refuses Constrained Language
	// Mode and asks Windows' prompt (Start-Process -Verb RunAs, here a stand-in).
	from, to := strings.Index(installPs1, "  # lmice-elevated begin\n"), strings.Index(installPs1, "  # lmice-elevated end\n")
	if from < 0 || to < from {
		t.Fatal("install.ps1 has no lmice-elevated part")
	}
	words += installPs1[from:to]
	// Its folder in ProgramData and its permissions are Windows' alone (the
	// Sandbox try-out has them): here its first line, the refusal of
	// Constrained Language Mode, then Windows' prompt.
	clm := "    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { throw 'PowerShell here is held to Constrained Language Mode, which refuses what makes and checks the steps lmice hands an administrator' }\n"
	if !strings.Contains(words, clm) {
		t.Fatal("Start-LmiceElevated no longer refuses Constrained Language Mode first")
	}
	words += "  function Start-LmiceElevated([string]$Text, [switch]$Answer, [switch]$Already) {\n" + clm + "    [pscustomobject]@{ Process = (Start-Process -FilePath $windowsPowerShell -Verb RunAs -PassThru -ArgumentList @('-File', 'launch.ps1')) }\n  }\n"
	for _, mode := range []string{"FullLanguage", "ConstrainedLanguage", "unsafe"} {
		_ = os.Remove(log)
		unsafe, language := "", mode
		if mode == "unsafe" {
			unsafe, language = "'HKCU\\Environment\\SystemRoot'", "FullLanguage"
		}
		// The stand-ins for Windows' own cmdlets are made in Full Language
		// Mode, as Windows' are trusted; install.ps1's own functions after
		// the language mode is set: a function made in Full Language Mode
		// runs in it wherever it is called from, where on Windows the whole
		// of install.ps1 is held to Constrained Language Mode.
		prelude := "$state = '" + dir + "'\n$windowsPowerShell = 'powershell.exe'\n$keygen = Get-Command '" + filepath.Join(bin, "ssh-keygen.exe") + "'\n$own = '" + filepath.Join(dir, "id_ed25519") + "'\n$open = $false\n" +
			"function Get-Service { [pscustomobject]@{ StartType = 'Disabled'; Status = 'Stopped' } }\n" +
			"function Start-Process { [CmdletBinding()] param($FilePath, $Verb, [switch]$Wait, [switch]$PassThru, $WindowStyle, $ArgumentList, [switch]$NoNewWindow) if ($Verb) { Add-Content -Path '" + log + "' -Value 'asked'; throw 'The operation was canceled by the user' }; & $FilePath $ArgumentList }\n" +
			"$ExecutionContext.SessionState.LanguageMode = '" + language + "'\n" +
			"function Get-LmiceUnsafeEnvironment { " + unsafe + " }\n" + words
		out := runPs1Section(t, "reach-agent", prelude, "")
		if !strings.Contains(out, "Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service") {
			t.Fatalf("%s: no administrator's line:\n%s", mode, out)
		}
		calls, _ := os.ReadFile(log)
		if strings.Contains(string(calls), "ssh-add "+filepath.Join(dir, "id_ed25519")) || strings.Contains(out, "passphrase once more") {
			t.Fatalf("%s: asked for the passphrase for an agent that is off:\n%s\n%s", mode, calls, out)
		}
		if asked := strings.Contains(string(calls), "asked"); asked != (mode == "FullLanguage") {
			t.Fatalf("%s: Windows' prompt asked for %v:\n%s", mode, asked, out)
		}
		if mode == "unsafe" && !strings.Contains(strings.Join(strings.Fields(out), " "), `holds HKCU\Environment\SystemRoot, which Windows hands a PowerShell run as administrator`) {
			t.Fatalf("unsafe: the refusal does not name the value:\n%s", out)
		}
	}
}

func TestTheReachLineAddsAKeyWithAPassphraseToSSHAgent(t *testing.T) {
	t.Parallel()
	pwsh := pwshForTests(t)
	begin, end := strings.Index(installPs1, "      # reach-agent begin"), strings.Index(installPs1, "      # reach-agent end")
	if begin < 0 || end < begin {
		t.Fatal("install.ps1 has no reach-agent section")
	}
	for _, held := range []bool{false, true} {
		dir := t.TempDir()
		bin := filepath.Join(dir, "bin")
		_ = os.MkdirAll(bin, 0o755)
		log := filepath.Join(dir, "calls")
		listed := ""
		if held {
			listed = "echo '256 SHA256:AbCdEf0123 lmice-reach@pc1 (ED25519)'"
		}
		keygen := "#!/bin/sh\necho \"keygen $*\" >>'" + log + "'\ncase \"$1\" in -l) echo '256 SHA256:AbCdEf0123 lmice-reach@pc1 (ED25519)' ;; esac\n"
		add := "#!/bin/sh\necho \"ssh-add $*\" >>'" + log + "'\ncase \"$1\" in -l) " + cmp.Or(listed, "echo 'The agent has no identities.'; exit 1") + " ;; esac\n"
		_ = os.WriteFile(filepath.Join(bin, "ssh-keygen.exe"), []byte(keygen), 0o755)
		_ = os.WriteFile(filepath.Join(bin, "ssh-add.exe"), []byte(add), 0o755)
		script := "$keygen = Get-Command '" + filepath.Join(bin, "ssh-keygen.exe") + "'\n$own = '" + filepath.Join(dir, "id_ed25519") + "'\n$open = $false\n" +
			"function Get-Service { }\n" + installPs1[begin:end]
		file := filepath.Join(dir, "agent.ps1")
		_ = os.WriteFile(file, []byte(script), 0o600)
		out, err := pwshRun(t, func() *exec.Cmd {
			cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", file)
			cmd.Env = append(os.Environ(), "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off")
			return cmd
		})
		if err != nil {
			t.Fatalf("held %v: %v %s", held, err, out)
		}
		calls, _ := os.ReadFile(log)
		added := strings.Contains(string(calls), "ssh-add "+filepath.Join(dir, "id_ed25519"))
		if added == held {
			t.Fatalf("held %v: the key was added %v; calls:\n%s\n%s", held, added, calls, out)
		}
	}
}

// Every install script lmice renders goes on PowerShell's stdin as it is
// (a roll sends the update one): none may hold what
// powershellStdin refuses, such as a blank line inside a here-string, which
// an empty reach list once left and which stopped the roll on a PC.
func TestRenderedInstallScriptsGoOnStdin(t *testing.T) {
	nets := []netip.Prefix{netip.MustParsePrefix("10.66.0.0/24")}
	for _, ending := range []string{"", "update", "solo", "reach"} {
		for _, reach := range [][]string{nil, {"fleet acme", "hub admin@100.64.0.1"}} {
			for _, products := range [][]string{nil, {"gitdcy"}} {
				s := renderPowerShellFrom("https://hub.example:7346", "", "hub", reach, products, nets, ending)
				if why := powershellStdinRefusal(powershellPrelude + s); why != "" {
					t.Errorf("ending %q, reach %v, products %v: %s", ending, reach, products, why)
				}
			}
		}
	}
	for name, s := range map[string]string{"uninstall.ps1": uninstallPs1} {
		if why := powershellStdinRefusal(powershellPrelude + s); why != "" {
			t.Errorf("%s: %s", name, why)
		}
	}
}

// withoutHereString is text without the here-string that opens with the
// line ending in opener (its lines and its closing '@).
func withoutHereString(text, opener string) string {
	at := strings.Index(text, opener+"\n")
	if at < 0 {
		return text
	}
	end := strings.Index(text[at:], "\n'@")
	if end < 0 {
		return text
	}
	return text[:at] + text[at+end+len("\n'@"):]
}
