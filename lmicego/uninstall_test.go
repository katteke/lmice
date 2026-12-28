package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestUninstallPs1IsPlain(t *testing.T) {
	for i, b := range []byte(uninstallPs1) {
		if b > 0x7e || b < 0x20 && b != '\n' {
			t.Fatalf("uninstall.ps1 has a non-ASCII byte at %d (Windows PowerShell reads a file without a BOM as the ANSI code page)", i)
		}
	}
	// The launcher Windows' prompt starts is a script of its own, ending
	// with exit; uninstall.ps1's own code is the rest.
	code := strings.Join(nonComment(withoutHereString(uninstallPs1, "$lmiceLauncher = @'")), "\n")
	for _, banned := range []string{"Invoke-Expression", "iex ", "Add-Type", "Set-ExecutionPolicy", "Bypass", "[ScriptBlock]", "\nexit", " exit ", "wsl"} {
		if strings.Contains(code, banned) {
			t.Fatalf("uninstall.ps1 uses %q", banned)
		}
	}
	if !strings.HasPrefix(strings.TrimSpace(code), "$lmiceFromSettings = @($args) -contains 'settings'\n$lmicePlan = @($args) -contains 'plan'\n$lmiceLines = @($args) -contains 'lines'\n& {") {
		t.Fatal("uninstall.ps1 is not one script block after reading its arguments (irm | iex leaves nothing in the window)")
	}
	// Settings, Apps runs the copy beside lmice.exe; install.ps1 registers it.
	for _, want := range []string{`Uninstall\lmice`, "uninstall.ps1", "-ExecutionPolicy RemoteSigned -File", "settings\"", "NoModify", "DisplayName     = 'lmice'"} {
		if !strings.Contains(installPs1, want) {
			t.Fatalf("install.ps1 does not register the uninstaller in Settings, Apps: missing %q", want)
		}
	}
	if got := uninstallLine("https://box.example/x"); got != "irm https://box.example/x/uninstall.ps1 | iex" {
		t.Fatalf("a site without /install: %q", got)
	}
}

// The uninstaller run by PowerShell against a made-up profile: what an
// install put there leaves, the settings are kept in one folder, a second
// run finds nothing. Windows' schtasks.exe and ssh-add.exe are stand-ins
// that write down how they were called.
func TestUninstallTakesOffWhatTheInstallPut(t *testing.T) {
	pwsh := pwshForTests(t)
	root := t.TempDir()
	home, local, bin := filepath.Join(root, "home"), filepath.Join(root, "local"), filepath.Join(root, "bin")
	calls := filepath.Join(root, "calls")
	files := map[string]string{
		filepath.Join(local, "lmice", "lmice.exe"):                                     "exe",
		filepath.Join(local, "lmice", "versions", "v1", "lmice.exe"):                   "exe",
		filepath.Join(local, "LinuxMice", "audit", "events.jsonl"):                     "{}",
		filepath.Join(home, ".config", "linuxmice", "reach.toml"):                      "[fleet]",
		filepath.Join(home, ".local", "state", "linuxmice", "fleet", "id_ed25519"):     "key",
		filepath.Join(home, ".local", "state", "linuxmice", "fleet", "id_ed25519.pub"): "pub",
		filepath.Join(home, ".config", "other", "keep.txt"):                            "another program's",
		filepath.Join(root, "Windows", "System32", "schtasks.exe"): "#!/bin/sh\necho \"schtasks $*\" >> '" + calls + "'\n" +
			"case \"$1\" in /Query) [ -e '" + calls + ".gone' ] || echo '\"\\LinuxMice\\lmice link\",\"N/A\",\"Ready\"'; echo '\"\\Other\\task\",\"N/A\",\"Ready\"' ;; /Delete) : > '" + calls + ".gone' ;; esac\n",
		filepath.Join(bin, "ssh-add.exe"): "#!/bin/sh\necho \"ssh-add $*\" >> '" + calls + "'\n",
	}
	for path, text := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script := filepath.Join(root, "uninstall.ps1")
	folders := testWindowsFolders{System: filepath.Join(root, "Windows", "System32"), ProgramData: filepath.Join(root, "programdata")}
	if err := os.WriteFile(script, []byte(windowsFoldersFor(t, uninstallPs1, folders)), 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(words ...string) string {
		out, err := pwshRun(t, func() *exec.Cmd {
			cmd := exec.Command(pwsh, append([]string{"-NoProfile", "-NonInteractive", "-File", script}, words...)...)
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "USERPROFILE="+home, "LOCALAPPDATA="+local, "APPDATA="+filepath.Join(home, "AppData"),
				"TEMP="+filepath.Join(root, "tmp"), "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off")
			return cmd
		})
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return string(out)
	}
	// The plan first: every item, as text and as lmice uninstall reads it,
	// and nothing changed (no task removed, every file where it was).
	plan := run("plan")
	for _, want := range []string{"lmice uninstall would, on this PC:", "remove: \\LinuxMice\\lmice link", "remove: " + filepath.Join(local, "lmice"), "take out of Windows' ssh-agent: " + filepath.Join(home, ".local", "state", "linuxmice", "fleet", "id_ed25519"), "keep, in ", "Nothing changed."} {
		if !strings.Contains(plan, want) {
			t.Fatalf("the plan has no %q:\n%s", want, plan)
		}
	}
	lines := run("plan", "lines")
	if !strings.Contains(lines, "item=remove|program|"+filepath.Join(local, "lmice")+"|") || !strings.Contains(lines, "kept="+filepath.Join(home, "lmice-removed-")) {
		t.Fatalf("the plan's lines:\n%s", lines)
	}
	var r UninstallReport
	r.System = "windows"
	readUninstallLines(&r, lines)
	if len(r.Items) < 5 || !strings.HasPrefix(r.DeleteKept, "Remove-Item -Recurse -Force '") {
		t.Fatalf("lmice uninstall reads: %+v", r)
	}
	if said, _ := os.ReadFile(calls); strings.Contains(string(said), "/Delete") || strings.Contains(string(said), "ssh-add") {
		t.Fatalf("the plan changed something: %s", said)
	}
	for path := range files {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("the plan moved %s", path)
		}
	}

	out := run()
	if !strings.HasSuffix(strings.TrimSpace(out), "lmice is off this PC.") {
		t.Fatalf("the answer:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(local, "lmice")); !os.IsNotExist(err) {
		t.Fatalf("lmice.exe's folder is still there: %v", err)
	}
	kept, _ := filepath.Glob(filepath.Join(home, "lmice-removed-*"))
	if len(kept) != 1 {
		t.Fatalf("the settings were not kept in one folder: %v\n%s", kept, out)
	}
	for _, rel := range []string{"config/reach.toml", "state/fleet/id_ed25519", "data/audit/events.jsonl"} {
		if _, err := os.Stat(filepath.Join(kept[0], filepath.FromSlash(rel))); err != nil {
			t.Fatalf("%s was not kept: %v", rel, err)
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".config", "other", "keep.txt")); err != nil {
		t.Fatal("another program's settings went too")
	}
	if _, err := os.Stat(filepath.Join(home, ".local")); !os.IsNotExist(err) {
		t.Fatal("the empty .local folder stayed")
	}
	said, _ := os.ReadFile(calls)
	for _, want := range []string{"schtasks /Delete /TN \\LinuxMice\\lmice link /F", "ssh-add -d " + filepath.Join(home, ".local", "state", "linuxmice", "fleet", "id_ed25519")} {
		if !strings.Contains(string(said), want) {
			t.Fatalf("missing %q in:\n%s", want, said)
		}
	}
	if strings.Contains(string(said), "\\Other\\task") && strings.Contains(string(said), "/Delete /TN \\Other") {
		t.Fatal("a task outside \\LinuxMice\\ was removed")
	}
	if again := run(); !strings.Contains(again, "lmice is not on this PC: nothing of it was found, nothing changed.") {
		t.Fatalf("run again:\n%s", again)
	}
}

// recordStandIns stand in for what only Windows has, for the join's SSH
// steps, the reach line's ssh-agent step and the uninstall's administrator
// part in PowerShell for Linux: the SSH firewall rule (fw.txt, "PROFILE|
// ADDRESSES", read back as Windows reads a.b.c.d/N, as a.b.c.d/MASK, and in
// another order than given), ssh-agent
// (agent.txt, "STARTTYPE|STATUS"), sshd (there when sshd.installed is), the
// owner Get-Acl gives (STANDIN_OWNER), Set-Service refusing
// (STANDIN_FAIL=Set-Service), and calls written to calls.txt.
const recordStandIns = `function Get-Acl { [CmdletBinding()] param([string]$LiteralPath) [pscustomobject]@{ Sddl = "O:$($env:STANDIN_OWNER)G:SYD:(A;;FA;;;BA)" } }
function Get-NetFirewallRule { [CmdletBinding()] param($Name) $p = Join-Path $lmiceProgramData 'fw.txt'; if (Test-Path $p) { $l = "$(Get-Content $p)".Split('|'); [pscustomobject]@{ Name = $Name; Profile = $l[0]; Addresses = $l[1] } } }
function Get-NetFirewallAddressFilter { [CmdletBinding()] param([Parameter(ValueFromPipeline)]$InputObject) process { [pscustomobject]@{ RemoteAddress = @("$($InputObject.Addresses)".Split(',')) } } }
function Read-Back($list) { $m = @{ '100.64.0.0/10' = '100.64.0.0/255.192.0.0'; '10.78.0.0/24' = '10.78.0.0/255.255.255.0' }; $r = @($list | ForEach-Object { if ($m.ContainsKey("$_")) { $m["$_"] } else { "$_" } }); [array]::Reverse($r); $r -join ',' }
function Set-NetFirewallRule { [CmdletBinding()] param([Parameter(ValueFromPipeline)]$InputObject, $RemoteAddress, $Profile) process { "$(@($Profile) -join ', ')|$(Read-Back $RemoteAddress)" | Set-Content (Join-Path $lmiceProgramData 'fw.txt') } }
function New-NetFirewallRule { [CmdletBinding()] param($Name, $DisplayName, $Direction, $Protocol, $LocalPort, $Action, $RemoteAddress, $Profile) "Any|$(Read-Back $RemoteAddress)" | Set-Content (Join-Path $lmiceProgramData 'fw.txt') }
function Remove-NetFirewallRule { [CmdletBinding()] param($Name) "remove-rule $Name" | Add-Content (Join-Path $lmiceProgramData 'calls.txt'); Remove-Item (Join-Path $lmiceProgramData 'fw.txt') -ErrorAction SilentlyContinue }
function Get-Agent { "$(Get-Content (Join-Path $lmiceProgramData 'agent.txt'))".Split('|') }
function Get-Service { [CmdletBinding()] param([Parameter(Position = 0)]$Name) if ($Name -eq 'ssh-agent') { $l = Get-Agent; [pscustomobject]@{ Name = $Name; StartType = $l[0]; Status = $l[1] } } elseif (Test-Path (Join-Path $lmiceProgramData 'sshd.installed')) { [pscustomobject]@{ Name = 'sshd' } } }
function Set-Service { [CmdletBinding()] param([Parameter(Position = 0)]$Name, $StartupType) if ($env:STANDIN_FAIL -eq 'Set-Service') { throw 'Access is denied' } if ($Name -eq 'ssh-agent') { "$StartupType|$((Get-Agent)[1])" | Set-Content (Join-Path $lmiceProgramData 'agent.txt') } }
function Start-Service { [CmdletBinding()] param([Parameter(Position = 0)]$Name) if ($Name -eq 'ssh-agent') { "$((Get-Agent)[0])|Running" | Set-Content (Join-Path $lmiceProgramData 'agent.txt') } }
function Stop-Service { [CmdletBinding()] param([Parameter(Position = 0)]$Name, [switch]$Force) if ($Name -eq 'ssh-agent') { "$((Get-Agent)[0])|Stopped" | Set-Content (Join-Path $lmiceProgramData 'agent.txt') } else { "stop $Name" | Add-Content (Join-Path $lmiceProgramData 'calls.txt') } }
function Restart-Service { [CmdletBinding()] param([Parameter(Position = 0)]$Name, [switch]$Force) "restart $Name" | Add-Content (Join-Path $lmiceProgramData 'calls.txt') }
function Get-WindowsCapability { [CmdletBinding()] param([switch]$Online) 'capabilities' | Add-Content (Join-Path $lmiceProgramData 'calls.txt') }
function Get-Process { if ($args[0] -eq '-Id') { Microsoft.PowerShell.Management\Get-Process -Id $args[1] -ErrorAction SilentlyContinue } else { [pscustomobject]@{ StartTime = (Get-Date).AddDays(1) } } }
`

// A PC whose SSH server was there before lmice, joined, reached (its
// ssh-agent set to start with Windows), then lmice taken off: what the join
// and the reach line changed is back as it was, from lmice's record
// (everything lmice adds is removable), and a second run finds
// nothing. The record is not followed where a thing was changed since, or
// where a standard account wrote it.
func TestTheUninstallPutsBackWhatTheRecordNames(t *testing.T) {
	t.Parallel()
	pwsh := pwshForTests(t)
	const original = "#PasswordAuthentication yes\nPort 22\n"
	const own = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwnOwnOwnOwnOwnOwnOwnOwnOwnOwnOwnOwnOwnOwn me@pc"
	keys := "'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFleetFleetFleetFleetFleetFleetFleetFleet linuxmice-fleet@box', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMeshMeshMeshMeshMeshMeshMeshMeshMeshMesh other@laptop'"
	type pc struct{ root, data, home, local, bin, standins string }
	setup := func() pc {
		root := t.TempDir()
		p := pc{root: root, data: filepath.Join(root, "programdata"), home: filepath.Join(root, "home"), local: filepath.Join(root, "local"), bin: filepath.Join(root, "bin"), standins: filepath.Join(root, "standins.ps1")}
		files := map[string]string{
			filepath.Join(p.data, "ssh", "sshd_config"):                    original,
			filepath.Join(p.data, "ssh", "administrators_authorized_keys"): own + "\n",
			filepath.Join(p.data, "fw.txt"):                                "Domain, Private|Any\n",
			filepath.Join(p.data, "agent.txt"):                             "Disabled|Stopped\n",
			filepath.Join(p.data, "sshd.installed"):                        "",
			filepath.Join(p.home, "keep"):                                  "",
			p.standins:                                                     sshStandIns + recordStandIns,
			filepath.Join(p.root, "windows", "System32", "whoami.exe"):     "#!/bin/sh\necho 'Mandatory Label\\High Mandatory Level Label S-1-16-12288'\n",
			filepath.Join(p.root, "windows", "System32", "icacls.exe"):     "#!/bin/sh\n:\n",
			filepath.Join(p.root, "windows", "System32", "schtasks.exe"):   "#!/bin/sh\n:\n",
			// Windows PowerShell, which the uninstall hands its administrator
			// part to: PowerShell for Linux with the stand-ins first.
			filepath.Join(root, "windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe"): "#!/bin/sh\nwhile [ $# -gt 0 ]; do [ \"$1\" = -File ] && f=$2; shift; done\nexec '" + pwsh + "' -NoProfile -NonInteractive -Command \". '" + filepath.Join(root, "standins.ps1") + "'; & '$f'\"\n",
		}
		for path, text := range files {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		return p
	}
	env := func(p pc, extra ...string) []string {
		return append(append(os.Environ(), "PATH="+p.bin+string(os.PathListSeparator)+os.Getenv("PATH"), "USERPROFILE="+p.home, "LOCALAPPDATA="+p.local, "APPDATA="+filepath.Join(p.home, "AppData"),
			"TEMP="+p.root, "USERNAME=alex", "SSH_CLIENT=", "INSTALL_SECONDS=0", "STANDIN_OWNER=BA", "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off"), extra...)
	}
	// folders are the PC's Windows folders, as its scripts are given them.
	folders := func(p pc) testWindowsFolders {
		return testWindowsFolders{System: filepath.Join(p.root, "windows", "System32"), ProgramData: p.data}
	}
	// ps runs a script with the stand-ins first (the join's steps, the
	// reach line's ssh-agent step).
	ps := func(p pc, name, script string) {
		t.Helper()
		file := filepath.Join(p.root, name)
		if err := os.WriteFile(file, []byte(". '"+p.standins+"'\n"+windowsFoldersFor(t, script, folders(p))), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := pwshRun(t, func() *exec.Cmd {
			cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", file)
			cmd.Env = env(p)
			return cmd
		}); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
	}
	uninstall := func(p pc, extra []string, words ...string) string {
		t.Helper()
		script := filepath.Join(p.root, "uninstall.ps1")
		if err := os.WriteFile(script, []byte(windowsFoldersFor(t, uninstallPs1, folders(p))), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := pwshRun(t, func() *exec.Cmd {
			cmd := exec.Command(pwsh, append([]string{"-NoProfile", "-NonInteractive", "-File", script}, words...)...)
			cmd.Dir, cmd.Env = p.root, env(p, extra...)
			return cmd
		})
		if err != nil {
			t.Fatalf("uninstall: %v\n%s", err, out)
		}
		return string(out)
	}
	read := func(p pc, rel string) string {
		raw, _ := os.ReadFile(filepath.Join(p.data, filepath.FromSlash(rel)))
		return string(raw)
	}
	// The reach line's ssh-agent step, as install.ps1 hands it to the
	// administrator's PowerShell.
	agentStep := hereStringOf(installPs1, "$agentSteps = @'")
	if agentStep == "" {
		t.Fatal("install.ps1 has no ssh-agent step as a here-string")
	}
	// The fleet's networks the join's steps are given: the tailnet's, as a
	// fleet file without [fleet] networks renders them.
	networks := "'100.64.0.0/10'"
	join := func(p pc) {
		t.Helper()
		ps(p, "steps.ps1", sshStepsFor(keys, networks))
		if got := read(p, "LinuxMice/ssh-setup.txt"); got != "ok=alex\n" {
			t.Fatalf("the SSH steps: %q", got)
		}
		// The join restarts sshd with its settings; only the removal's calls count.
		os.Remove(filepath.Join(p.data, "calls.txt"))
	}

	p := setup()
	join(p)
	join(p)
	ps(p, "agent.ps1", agentStep)
	ps(p, "agent.ps1", agentStep)
	// The record: the two keys lmice added (the person's own was there),
	// the firewall rule as it was and the scope lmice set, sshd_config as it
	// was, ssh-agent as it started, each once; no SSH server lmice
	// installed.
	record := strings.Split(strings.TrimSpace(read(p, "LinuxMice/added.txt")), "\n")
	baks, _ := filepath.Glob(filepath.Join(p.data, "ssh", "sshd_config.bak-*"))
	if len(record) != 6 || len(baks) != 1 || read(p, "ssh/"+filepath.Base(baks[0])) != original ||
		record[0] != "key ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFleetFleetFleetFleetFleetFleetFleetFleet linuxmice-fleet@box" ||
		record[1] != "key ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMeshMeshMeshMeshMeshMeshMeshMeshMeshMesh other@laptop" ||
		record[2] != "firewall OpenSSH-Server-In-TCP Domain,Private Any" ||
		record[3] != "scope OpenSSH-Server-In-TCP 100.64.0.0/10" ||
		!regexp.MustCompile(`^config sshd_config `+regexp.QuoteMeta(filepath.Base(baks[0]))+` [0-9a-f]{64}$`).MatchString(record[4]) ||
		record[5] != "service ssh-agent Disabled Stopped" {
		t.Fatalf("the record:\n%s\nbackups %v", strings.Join(record, "\n"), baks)
	}
	if read(p, "fw.txt") != "Any|100.64.0.0/255.192.0.0\n" || read(p, "agent.txt") != "Automatic|Running\n" || !strings.HasPrefix(read(p, "ssh/sshd_config"), "PasswordAuthentication no\n") {
		t.Fatalf("lmice's changes: firewall %q, ssh-agent %q", read(p, "fw.txt"), read(p, "agent.txt"))
	}
	plan := uninstall(p, nil, "plan")
	for _, want := range []string{"after one administrator prompt", "sshd_config as it was before lmice", "its firewall rule as it was before lmice narrowed it", "Windows' ssh-agent back to starting Disabled"} {
		if !strings.Contains(plan, want) {
			t.Fatalf("the plan has no %q:\n%s", want, plan)
		}
	}
	out := uninstall(p, nil)
	for _, want := range []string{"the fleet's keys out of Windows' SSH server (2;", "sshd_config as it was before lmice", "the firewall rule for SSH as it was before lmice: from Any, profile Domain, Private", "Windows' SSH server restarted with them", "Windows' ssh-agent as it was before lmice's reach line: starts Disabled, stopped", "removed lmice's record and status files"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the removal did not say %q:\n%s", want, out)
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(out), "lmice is off this PC.") {
		t.Fatalf("the removal left something:\n%s", out)
	}
	if read(p, "ssh/sshd_config") != original || read(p, "ssh/administrators_authorized_keys") != own+"\n" || read(p, "fw.txt") != "Domain, Private|Any\n" || read(p, "agent.txt") != "Disabled|Stopped\n" ||
		!strings.Contains(read(p, "calls.txt"), "restart sshd") || strings.Contains(read(p, "calls.txt"), "capabilities") {
		t.Fatalf("not as before lmice: sshd_config %q, keys %q, firewall %q, ssh-agent %q, calls %q", read(p, "ssh/sshd_config"), read(p, "ssh/administrators_authorized_keys"), read(p, "fw.txt"), read(p, "agent.txt"), read(p, "calls.txt"))
	}
	if kept, _ := filepath.Glob(filepath.Join(p.data, "ssh", "sshd_config.bak-*")); len(kept) != 2 {
		t.Fatalf("lmice's sshd_config was not kept beside the one put back: %v", kept)
	}
	if _, err := os.Stat(filepath.Join(p.data, "LinuxMice")); !os.IsNotExist(err) {
		t.Fatalf("lmice's record stayed: %v", err)
	}
	if again := uninstall(p, nil); !strings.Contains(again, "lmice is not on this PC: nothing of it was found, nothing changed.") {
		t.Fatalf("run again:\n%s", again)
	}

	// Changed since lmice: the person's sshd_config, firewall rule and
	// ssh-agent stay as they are, and each is named.
	p = setup()
	join(p)
	ps(p, "agent.ps1", agentStep)
	for rel, text := range map[string]string{"ssh/sshd_config": "PasswordAuthentication no\nPort 2222\n", "fw.txt": "Any|LocalSubnet\n", "agent.txt": "Manual|Running\n"} {
		if err := os.WriteFile(filepath.Join(p.data, filepath.FromSlash(rel)), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out = uninstall(p, nil)
	for _, want := range []string{"sshd_config was changed after lmice changed it, so it stays as it is", "the firewall rule OpenSSH-Server-In-TCP was changed after lmice narrowed it (it allows LocalSubnet now)", "Windows' ssh-agent starts Manual now"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the removal did not say %q:\n%s", want, out)
		}
	}
	if read(p, "ssh/sshd_config") != "PasswordAuthentication no\nPort 2222\n" || read(p, "fw.txt") != "Any|LocalSubnet\n" || read(p, "agent.txt") != "Manual|Running\n" || strings.Contains(read(p, "calls.txt"), "restart") {
		t.Fatal("the removal changed what was changed after lmice")
	}

	// A record a standard account wrote (it may add files in ProgramData)
	// is not followed: nothing is put back from it.
	p = setup()
	join(p)
	out = uninstall(p, []string{"STANDIN_OWNER=S-1-5-21-1-2-3-1001"})
	if !strings.Contains(out, "added.txt was not written by an administrator, so it was not read") || read(p, "fw.txt") != "Any|100.64.0.0/255.192.0.0\n" || !strings.HasPrefix(read(p, "ssh/sshd_config"), "PasswordAuthentication no\n") {
		t.Fatalf("a record not an administrator's was followed:\n%s", out)
	}

	// A step Windows refuses is named and keeps the record, so the next run
	// finishes it instead of forgetting how it was.
	p = setup()
	join(p)
	ps(p, "agent.ps1", agentStep)
	out = uninstall(p, []string{"STANDIN_FAIL=Set-Service"})
	if !strings.Contains(out, "Windows' ssh-agent still starts with Windows (Access is denied): run this again; before lmice's reach line it started Disabled") || strings.Contains(out, "removed lmice's record") ||
		!strings.Contains(read(p, "LinuxMice/added.txt"), "service ssh-agent Disabled Stopped") || read(p, "agent.txt") != "Automatic|Running\n" || read(p, "ssh/sshd_config") != original {
		t.Fatalf("a refused step was not kept for the next run:\n%s", out)
	}
	out = uninstall(p, nil)
	if !strings.Contains(out, "Windows' ssh-agent as it was before lmice's reach line: starts Disabled, stopped") || !strings.Contains(out, "removed lmice's record") || read(p, "agent.txt") != "Disabled|Stopped\n" {
		t.Fatalf("the next run did not finish it:\n%s", out)
	}

	// A fleet that adds its own WireGuard network ([fleet] networks): the
	// line run again widens the rule to both networks, the rule from before
	// lmice stays the one recorded (the tailnet-only rule is lmice's), and
	// the uninstall still knows the rule as lmice's, in Windows' form and
	// order, and puts it back.
	p = setup()
	networks = "'100.64.0.0/10'"
	join(p)
	networks = "'100.64.0.0/10', '10.78.0.0/24'"
	join(p)
	got := read(p, "LinuxMice/added.txt")
	if read(p, "fw.txt") != "Any|10.78.0.0/255.255.255.0,100.64.0.0/255.192.0.0\n" || strings.Count(got, "firewall OpenSSH-Server-In-TCP") != 1 || !strings.Contains(got, "firewall OpenSSH-Server-In-TCP Domain,Private Any\n") ||
		!strings.Contains(got, "scope OpenSSH-Server-In-TCP 100.64.0.0/10\n") || !strings.Contains(got, "scope OpenSSH-Server-In-TCP 100.64.0.0/10,10.78.0.0/24\n") {
		t.Fatalf("the rule %q, the record:\n%s", read(p, "fw.txt"), got)
	}
	out = uninstall(p, nil)
	if !strings.Contains(out, "the firewall rule for SSH as it was before lmice: from Any, profile Domain, Private") || read(p, "fw.txt") != "Domain, Private|Any\n" {
		t.Fatalf("the rule over both networks was not put back (%q):\n%s", read(p, "fw.txt"), out)
	}
}
