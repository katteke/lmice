package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The data block's refusals stop the script it is in, though that script set
// $ErrorActionPreference = 'SilentlyContinue' before it (dotnet-fix.ps1 does):
// under SilentlyContinue a throw outside try/catch runs on, so a LinuxMice
// another account owns would be used anyway. Run here, in Windows
// PowerShell, as the administrator it takes itself for: the account's own
// LinuxMice is refused, one it may not make administrators' (no
// administrator here) too, and the line after the block never runs.
func TestTheDataBlockStopsItsScriptOnARefusal(t *testing.T) {
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	if _, err := os.Stat(ps); err != nil {
		t.Skip("no Windows PowerShell here")
	}
	from := strings.Index(dotnetFixScript, "$lmiceData = $lmiceProgramData + '\\LinuxMice'")
	stop := "if ($lmiceStop) { \"error=folder|$lmiceData|$lmiceStop\"; return }"
	to := strings.Index(dotnetFixScript, stop)
	if from < 0 || to < from {
		t.Fatal("dotnet-fix.ps1's data block not found")
	}
	block := dotnetFixScript[from : to+len(stop)]
	asAdmin := "try { $lmiceAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { $lmiceAdmin = $null }"
	if !strings.Contains(block, asAdmin) {
		t.Fatal("the data block no longer asks WindowsPrincipal whether it is an administrator's")
	}
	// An administrator's, or neither WindowsPrincipal nor whoami answering
	// (a System32 without whoami.exe stands in): refused, not run unlocked.
	for _, c := range []struct {
		name  string
		make  bool
		admin string
	}{
		{"the account's own LinuxMice", true, "$lmiceAdmin = $true"},
		{"no LinuxMice, and no right to make one administrators'", false, "$lmiceAdmin = $true"},
		{"whether it is an administrator's unreadable", false, "$lmiceAdmin = $null; $lmiceSystem = $lmiceProgramData"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if c.make {
				if err := os.MkdirAll(filepath.Join(dir, "LinuxMice"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "LinuxMice", "planted.txt"), []byte("x"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			script := strings.Join([]string{
				"$ErrorActionPreference = 'SilentlyContinue'",
				"$lmiceSystem = [Environment]::SystemDirectory",
				"$lmiceProgramData = '" + strings.ReplaceAll(dir, "'", "''") + "'",
				strings.Replace(block, asAdmin, c.admin, 1),
				"'dir=reached'",
				"\"temp=$env:TEMP\"",
			}, "\r\n")
			file := filepath.Join(dir, "block.ps1")
			if err := os.WriteFile(file, []byte(script), 0o644); err != nil {
				t.Fatal(err)
			}
			out, _ := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned", "-File", file).CombinedOutput()
			text := string(out)
			if !strings.Contains(text, "error=folder|"+filepath.Join(dir, "LinuxMice")+"|") {
				t.Errorf("no refusal:\n%s", text)
			}
			if strings.Contains(text, "dir=reached") || strings.Contains(text, filepath.Join(dir, "LinuxMice", "tmp")) {
				t.Errorf("the script ran on after the refusal:\n%s", text)
			}
			if c.make {
				if _, err := os.Stat(filepath.Join(dir, "LinuxMice", "planted.txt")); err != nil {
					t.Errorf("the account's LinuxMice was changed: %v", err)
				}
			}
		})
	}
}

// Windows' folders' lines refuse a ProgramData that HKLM's ProfileList puts
// elsewhere, and that refusal stops the script though it set
// SilentlyContinue first (dotnet-fix.ps1 and intrusion-windows.ps1 do),
// where a throw ran on (the second review, 2026-12-08). ProfileList is
// stood in for by its reg.exe line.
func TestWindowsFoldersRefusalStopsItsScript(t *testing.T) {
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	if _, err := os.Stat(ps); err != nil {
		t.Skip("no Windows PowerShell here")
	}
	read := "$lmiceListed = \"$(& ($lmiceSystem + '\\reg.exe') query 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList' /v ProgramData 2>$null)\""
	for name, script := range map[string]string{"dotnet-fix.ps1": dotnetFixScript, "intrusion-windows.ps1": intrusionWindowsProbe} {
		from := strings.Index(script, "$lmiceSystem = [Environment]::SystemDirectory")
		to := strings.Index(script, "$lmiceProgramFiles = ''")
		if from < 0 || to < from || !strings.Contains(script[from:to], read) {
			t.Fatalf("%s: Windows' folders' lines not found", name)
		}
		block := strings.Replace(script[from:to], read, "$lmiceListed = '    ProgramData    REG_EXPAND_SZ    D:\\Elsewhere'", 1)
		file := filepath.Join(t.TempDir(), "folders.ps1")
		if err := os.WriteFile(file, []byte("$ErrorActionPreference = 'SilentlyContinue'\r\n"+block+"\r\n'ran=on'\r\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		out, _ := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned", "-File", file).CombinedOutput()
		if text := string(out); !strings.Contains(text, "error=folder|") || !strings.Contains(text, `names ProgramData D:\Elsewhere`) || strings.Contains(text, "ran=on") {
			t.Errorf("%s: %s", name, text)
		}
	}
	d := parseIntrusion("pc", "os=windows\nerror=folder|C:\\ProgramData|HKLM's ProfileList names ProgramData D:\\Elsewhere, not C:\\ProgramData on Windows' own drive: lmice uses no other\n")
	if d.Status != "error" || !strings.Contains(d.Detail, "stopped before reading anything: HKLM's ProfileList names ProgramData") {
		t.Errorf("intrusion: %s %s", d.Status, d.Detail)
	}
}

// server join's block rule is left unset only for an allow rule that lets
// the SSH server in from the tunnel: its ports hold 22 (22, any, a range
// around it), its program and service are sshd's or any. A rule for port 22
// alone was looked at before (the 2026-12-08 review): one for any port or a
// range was missed. One for another program on any port lets no SSH in.
func TestServerJoinSeesEveryRuleThatLetsSSHIn(t *testing.T) {
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	if _, err := os.Stat(ps); err != nil {
		t.Skip("no Windows PowerShell here")
	}
	from := strings.Index(serverJoinBlockScript, "function Number(")
	to := strings.Index(serverJoinBlockScript, "$sshd = Get-Service")
	if from < 0 || to < from {
		t.Fatal("server join's port and program checks not found")
	}
	script := serverJoinBlockScript[from:to] + `
foreach ($c in @(@('22'), @('Any'), @('20-30'), @('80', '22'), @('2222'), @('23-30'), @('RPC'), @('80'))) { "port=$($c -join ',')|$(PortHas22 $c)" }
foreach ($c in @('Any', '%SystemRoot%\system32\OpenSSH\sshd.exe', 'C:\Program Files\OpenSSH\sshd.exe', 'C:\Program Files\node\node.exe', 'C:\x\notsshd.exe.bak')) { "program=$c|$(Lets $c '\\sshd\.exe$')" }
foreach ($c in @('Any', 'sshd', 'ssh-agent')) { "service=$c|$(Lets $c '^sshd$')" }
$any = [pscustomobject]@{ Program = 'Any'; Package = '' }
$anyService = [pscustomobject]@{ Service = 'Any' }
$everyone = [pscustomobject]@{ LocalUser = 'Any' }
"rule=plain|$(ForSshd ([pscustomobject]@{ Owner = '' }) $any $anyService $everyone)"
"rule=package|$(ForSshd ([pscustomobject]@{ Owner = 'S-1-5-18' }) ([pscustomobject]@{ Program = 'Any'; Package = 'S-1-15-2-1' }) $anyService $everyone)"
"rule=owner|$(ForSshd ([pscustomobject]@{ Owner = 'S-1-5-18' }) $any $anyService $everyone)"
"rule=one-account|$(ForSshd ([pscustomobject]@{ Owner = '' }) $any $anyService ([pscustomobject]@{ LocalUser = 'O:LSD:(A;;CC;;;S-1-5-21-1-2-3-1004)' }))"
"rule=another-service|$(ForSshd ([pscustomobject]@{ Owner = '' }) $any ([pscustomobject]@{ Service = 'ssh-agent' }) $everyone)"
"rule=sshd-service|$(ForSshd ([pscustomobject]@{ Owner = '' }) $any ([pscustomobject]@{ Service = 'sshd' }) $everyone)"
"rule=ipsec|$(ForSshd ([pscustomobject]@{ Owner = '' }) $any $anyService ([pscustomobject]@{ LocalUser = 'Any'; Authentication = 'Required'; Encryption = 'NotRequired' }))"
"rule=encrypted|$(ForSshd ([pscustomobject]@{ Owner = '' }) $any $anyService ([pscustomobject]@{ LocalUser = 'Any'; Authentication = 'NotRequired'; Encryption = 'Required' }))"
"rule=remote-machine|$(ForSshd ([pscustomobject]@{ Owner = '' }) $any $anyService ([pscustomobject]@{ LocalUser = 'Any'; RemoteMachine = 'O:LSD:(A;;CC;;;S-1-5-21-1-2-3-515)' }))"
"rule=no-ipsec|$(ForSshd ([pscustomobject]@{ Owner = '' }) $any $anyService ([pscustomobject]@{ LocalUser = 'Any'; RemoteUser = 'Any'; RemoteMachine = 'Any'; Authentication = 'NotRequired'; Encryption = 'NotRequired' }))"
foreach ($c in @(@('Any', 'Public'), @('Domain, Private', 'Public'), @('Domain, Private', 'Private'), @('Public', ''), @('Private', 'Domain'))) { "profile=$($c[0] -replace ' ', '')@$($c[1])|$(OnCategory ([pscustomobject]@{ Profile = $c[0] }) $c[1])" }
foreach ($c in @(@('Any'), @('10.78.0.2'), @('10.78.0.0/24'), @('192.168.1.5'), @('192.168.1.0/24', 'fe80::1'), @('LocalSubnet'), @('10.78.0.1-10.78.0.9'))) { "local=$($c -join ',')|$(Holds $c '10.78.0.2')" }
foreach ($c in @(@('Any'), @('1024-65535'), @('32768-65535'), @('22'), @('49152-65535'), @('80', '443'))) { "remote=$($c -join ',')|$(FromAnyPort $c)" }
`
	file := filepath.Join(t.TempDir(), "ports.ps1")
	if err := os.WriteFile(file, []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned", "-File", file).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := []string{"port=22|True", "port=Any|True", "port=20-30|True", "port=80,22|True", "port=2222|False", "port=23-30|False", "port=RPC|False", "port=80|False",
		"program=Any|True", `program=%SystemRoot%\system32\OpenSSH\sshd.exe|True`, `program=C:\Program Files\OpenSSH\sshd.exe|True`, `program=C:\Program Files\node\node.exe|False`, `program=C:\x\notsshd.exe.bak|False`,
		"service=Any|True", "service=sshd|True", "service=ssh-agent|False",
		"rule=plain|True", "rule=package|False", "rule=owner|False", "rule=one-account|False",
		// The service is in its own filter (Get-NetFirewallServiceFilter), not
		// the application filter: read from there, a rule for ssh-agent on any
		// port counted as sshd's (Windows Sandbox, 2026-12-08).
		"rule=another-service|False", "rule=sshd-service|True",
		// A rule that asks for IPsec (authentication, encryption, a named
		// remote machine or user) lets in no plain SSH over the tunnel.
		"rule=ipsec|False", "rule=encrypted|False", "rule=remote-machine|False", "rule=no-ipsec|True",
		// The tunnel's profile is the rule's or any; unread, every profile counts.
		"profile=Any@Public|True", "profile=Domain,Private@Public|False", "profile=Domain,Private@Private|True", "profile=Public@|True", "profile=Private@Domain|False",
		"local=Any|True", "local=10.78.0.2|True", "local=10.78.0.0/24|True", "local=192.168.1.5|False", "local=192.168.1.0/24,fe80::1|False", "local=LocalSubnet|True", "local=10.78.0.1-10.78.0.9|True",
		// An SSH client's own port is one its system picks (32768 and up on
		// Linux, 49152 and up on Windows).
		"remote=Any|True", "remote=1024-65535|True", "remote=32768-65535|True", "remote=22|False", "remote=49152-65535|False", "remote=80,443|False"}
	got := strings.Fields(strings.ReplaceAll(string(out), "\r", ""))
	text := strings.Join(got, "\n")
	for _, w := range want {
		if !strings.Contains("\n"+strings.ReplaceAll(string(out), "\r", ""), "\n"+w+"\n") {
			t.Errorf("want %s in:\n%s", w, text)
		}
	}
}

// An account not signed in has no registry loaded: intrusion still reads its
// default Startup folder, and says where that account's registry may have
// moved it was not read, rather than take the default for the place. The
// account running the test is signed in, so no such line for it.
func TestTheStartupFolderOfAnAccountNotSignedInIsSaidUnread(t *testing.T) {
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	if _, err := os.Stat(ps); err != nil {
		t.Skip("no Windows PowerShell here")
	}
	me, err := exec.Command(ps, "-NoProfile", "-NonInteractive", "-Command", "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value").Output()
	if err != nil {
		t.Skip("the account's SID could not be read")
	}
	from := strings.Index(intrusionWindowsProbe, "function ShellFolder(")
	to := strings.Index(intrusionWindowsProbe, "# A Startup folder's shortcuts and scripts")
	if from < 0 || to < from {
		t.Fatal("intrusion-windows.ps1's Startup folder part not found")
	}
	dir := t.TempDir()
	gone := "S-1-5-21-1111111111-2222222222-3333333333-1001"
	script := strings.Join([]string{
		"$lmiceSystem = [Environment]::SystemDirectory",
		"$lmiceProgramData = '" + strings.ReplaceAll(dir, "'", "''") + "'",
		"function Clean($s) { \"$s\" }",
		"$profiles = @{ '" + gone + "' = 'C:\\Users\\guest'; '" + strings.TrimSpace(string(me)) + "' = $env:USERPROFILE }",
		withoutComments(intrusionWindowsProbe[from:to]),
		"$startups | ForEach-Object { \"startup=$_\" }",
	}, "\r\n")
	file := filepath.Join(dir, "startup.ps1")
	if err := os.WriteFile(file, []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	out, _ := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned", "-File", file).CombinedOutput()
	text := string(out)
	if strings.Count(text, "run-unread=") != 1 || !strings.Contains(text, "run-unread=where the Startup folder of "+gone+" is") {
		t.Errorf("not one unread line, for the account not signed in:\n%s", text)
	}
	if !strings.Contains(text, `startup=C:\Users\guest\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`) {
		t.Errorf("the default Startup folder of the account not signed in was not read:\n%s", text)
	}
}
