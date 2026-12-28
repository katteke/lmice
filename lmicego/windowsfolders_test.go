package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// lmice's PowerShell scripts that run as administrator (the join's SSH
// steps, the reach line's ssh-agent step, the uninstall's administrator
// part, the .NET fix, the virtual display, and the intrusion read over an
// administrator's SSH session) take Windows' own folders from Windows
// itself: an administrator's PowerShell gets the account's own variables
// (HKCU\Environment), which every program of that account may write. Each
// begins with the same lines, windowsFoldersCode, before any cmdlet; a
// test of one hands it folders of its own through windowsFoldersFor, never
// through the environment, so a script that read the environment again
// would not find the test's files.

// windowsFoldersCode is those lines, as each script holds them (comments
// aside).
const windowsFoldersCode = `$lmiceSystem = [Environment]::SystemDirectory
$lmiceProgramData = $lmiceSystem.Substring(0, 2) + '\ProgramData'
$lmiceListed = "$(& ($lmiceSystem + '\reg.exe') query 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' /v ProgramData 2>$null)"
if ($lmiceListed -match 'REG_(EXPAND_)?SZ\s+(.*\S)' -and ($Matches[2] -replace '%SystemDrive%', $lmiceSystem.Substring(0, 2)).TrimEnd('\') -ne $lmiceProgramData) { "error=folder|$lmiceProgramData|HKLM's ProfileList names ProgramData $($Matches[2]), not $lmiceProgramData on Windows' own drive: lmice uses no other"; return }
$lmiceProgramFiles = ''
$lmiceProgramFilesX86 = ''
foreach ($lmiceLine in @(& ($lmiceSystem + '\reg.exe') query 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion' /reg:64 2>$null)) { if ($lmiceLine -match '^\s+ProgramFilesDir\s+REG_SZ\s+(.*\S)') { $lmiceProgramFiles = $Matches[1] } elseif ($lmiceLine -match '^\s+ProgramFilesDir \(x86\)\s+REG_SZ\s+(.*\S)') { $lmiceProgramFilesX86 = $Matches[1] } }
$env:PSModulePath = $lmiceSystem + '\WindowsPowerShell\v1.0\Modules'
$env:SystemRoot = $lmiceSystem.Substring(0, $lmiceSystem.LastIndexOf('\'))
$env:windir = $env:SystemRoot
$env:SystemDrive = $lmiceSystem.Substring(0, 2)
$env:ProgramData = $lmiceProgramData
$env:ALLUSERSPROFILE = $lmiceProgramData
`

// windowsDataCode follows windowsFoldersCode in each script run as
// administrator that writes (all but intrusion's read): lmice's own folder
// in ProgramData, LinuxMice, made or locked so that only SYSTEM and
// Administrators may change it, its tmp the administrator's alone, and TEMP
// and TMP pointed there (indentation taken off, comments aside).
const windowsDataCode = `$lmiceData = $lmiceProgramData + '\LinuxMice'
$lmiceTemp = $lmiceData + '\tmp'
$lmiceTrusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
function Test-LmiceAdminFolder([string]$Path) {
if ([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) { return "$Path is a link" }
$acl = [IO.Directory]::GetAccessControl($Path)
$owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
if ($lmiceTrusted -notcontains $owner) { return "$Path is owned by $owner, not by Administrators or SYSTEM" }
foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
if ("$($rule.AccessControlType)" -eq 'Allow' -and $lmiceTrusted -notcontains $rule.IdentityReference.Value -and ([int64]$rule.FileSystemRights -band 0x500D0156)) { return "$Path lets $($rule.IdentityReference.Value) add to it or change it" }
}
if (-not $acl.AreAccessRulesProtected) { return "$Path takes its permissions from the folder above it" }
''
}
function New-LmiceAdminFolder([string]$Path, [string]$Readers) {
if ([IO.Directory]::Exists($Path) -or [IO.File]::Exists($Path)) { throw "$Path is there already, and lmice makes it new: nothing was changed" }
$made = [Security.AccessControl.DirectorySecurity]::new()
$made.SetSecurityDescriptorSddlForm('O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)' + $Readers)
$null = [IO.Directory]::CreateDirectory($Path, $made)
$why = Test-LmiceAdminFolder $Path
if ($why) { throw "$why, though lmice just made it: nothing was changed" }
}
function Test-LmiceAdminTree([string]$Path, [bool]$Rewrite) {
$todo = [Collections.Generic.Queue[string]]::new()
$todo.Enqueue($Path)
while ($todo.Count) {
foreach ($entry in [IO.Directory]::GetFileSystemEntries($todo.Dequeue())) {
$attributes = [IO.File]::GetAttributes($entry)
if ($attributes -band [IO.FileAttributes]::ReparsePoint) { return "$entry is a link" }
if ($attributes -band [IO.FileAttributes]::Directory) { $owner = [IO.Directory]::GetAccessControl($entry).GetOwner([Security.Principal.SecurityIdentifier]).Value }
else { $owner = [IO.File]::GetAccessControl($entry).GetOwner([Security.Principal.SecurityIdentifier]).Value }
if ($lmiceTrusted -notcontains $owner) { return "$entry is owned by $owner" }
if ($attributes -band [IO.FileAttributes]::Directory) { $todo.Enqueue($entry) }
elseif ($Rewrite) {
$bytes = [IO.File]::ReadAllBytes($entry)
[IO.File]::Delete($entry)
[IO.File]::WriteAllBytes($entry, $bytes)
}
}
}
''
}
$lmiceAdmin = $null
try { $lmiceAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { $lmiceAdmin = $null }
if ($null -eq $lmiceAdmin) {
$lmiceGroups = "$(& ($lmiceSystem + '\whoami.exe') /groups 2>$null)"
if ($lmiceGroups -match 'S-1-16-[0-9]+') { $lmiceAdmin = $lmiceGroups -match 'S-1-16-(12288|16384)\b' }
}
$lmiceStop = ''
if ($null -eq $lmiceAdmin) { $lmiceStop = "whether this PowerShell is an administrator's could not be read (WindowsPrincipal, whoami /groups), so $lmiceData was not checked: nothing was changed" }
elseif ($lmiceAdmin) {
$lmiceStop = & {
$ErrorActionPreference = 'Stop'
try {
$null = & {
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { throw "PowerShell here is held to Constrained Language Mode, which refuses what makes $lmiceData administrators' alone: nothing was changed" }
$lmiceRefuse = "another account made it or put something in it, so lmice does not use it. Look at what is in it; then, in an administrator PowerShell: Rename-Item -LiteralPath '$lmiceData' -NewName 'LinuxMice.not-lmice', and run this again"
if (-not [IO.Directory]::Exists($lmiceData)) { New-LmiceAdminFolder $lmiceData '(A;OICI;0x1200a9;;;BU)' }
elseif (Test-LmiceAdminFolder $lmiceData) {
$lmiceAcl = [IO.Directory]::GetAccessControl($lmiceData)
$lmiceOwner = $lmiceAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value
if (([IO.File]::GetAttributes($lmiceData) -band [IO.FileAttributes]::ReparsePoint) -or @('S-1-5-18', 'S-1-5-32-544') -notcontains $lmiceOwner) { throw "$lmiceData is a link or owned by ${lmiceOwner}: $lmiceRefuse" }
$lmiceAcl.SetSecurityDescriptorSddlForm('D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)', [Security.AccessControl.AccessControlSections]::Access)
[IO.Directory]::SetAccessControl($lmiceData, $lmiceAcl)
$lmiceWhy = Test-LmiceAdminTree $lmiceData $true
if ($lmiceWhy) { throw "${lmiceWhy}: $lmiceRefuse" }
if ([IO.Directory]::GetFileSystemEntries($lmiceData).Count) { $lmiceSaid = & { $ErrorActionPreference = 'Continue'; & ($lmiceSystem + '\icacls.exe') ($lmiceData + '\*') /reset /T /C /Q 2>&1 }; if ($LASTEXITCODE -ne 0) { throw "icacls could not give what is in $lmiceData its permissions ($("$lmiceSaid".Trim())): run this again; if it says so again, look at what is in it" } }
if ([IO.Directory]::Exists($lmiceTemp)) { [IO.Directory]::Delete($lmiceTemp, $true) }
$lmiceWhy = Test-LmiceAdminFolder $lmiceData
if ($lmiceWhy) { throw "${lmiceWhy}: $lmiceRefuse" }
} else {
$lmiceWhy = Test-LmiceAdminTree $lmiceData $false
if ($lmiceWhy) { throw "${lmiceWhy}: $lmiceRefuse" }
}
if (-not [IO.Directory]::Exists($lmiceTemp)) { New-LmiceAdminFolder $lmiceTemp '' }
$lmiceWhy = Test-LmiceAdminFolder $lmiceTemp
if ($lmiceWhy) { throw "${lmiceWhy}: lmice keeps no temporary file there. In an administrator PowerShell: Rename-Item -LiteralPath '$lmiceTemp' -NewName 'tmp.not-lmice', and run this again" }
$env:TEMP = $lmiceTemp
$env:TMP = $lmiceTemp
}
''
} catch { "$($_.Exception.Message)" }
}
}
if ($lmiceStop) { "error=folder|$lmiceData|$lmiceStop"; return }
`

// The lines of install.ps1 and uninstall.ps1 themselves (which run as the
// account and start the administrator's PowerShell) that name System32 and
// ProgramData the same way, without changing the account's own session.
const (
	windowsSystemLine      = `$windowsSystem = "$([Environment]::SystemDirectory)"`
	windowsProgramDataLine = `$windowsProgramData = ($windowsSystem -replace '^([A-Za-z]:).*$', '$1') + '\ProgramData'`
)

// unsafeEnvironmentCode is the function install.ps1 and uninstall.ps1 ask
// before Windows' administrator prompt: what of the account's environment
// acts before an elevated PowerShell's first line (Windows' own folder named
// again, a .NET setting), which no script can ignore.
const unsafeEnvironmentCode = `function Get-LmiceUnsafeEnvironment {
$keys = @('HKCU:\Environment', 'HKCU:\Volatile Environment') + @(Get-ChildItem -LiteralPath 'HKCU:\Volatile Environment' -ErrorAction SilentlyContinue | ForEach-Object { 'HKCU:\Volatile Environment\' + $_.PSChildName })
foreach ($key in $keys) {
foreach ($name in @((Get-Item -LiteralPath $key -ErrorAction SilentlyContinue).Property)) {
if ($name -match '^(SystemRoot|windir|COR_.+|COMPlus_.+)$') { ($key -replace ':', '') + '\' + $name }
}
}
}
`

// testWindowsFolders are a test's own Windows folders.
type testWindowsFolders struct{ System, ProgramData, ProgramFiles, ProgramFilesX86 string }

// windowsFoldersFor is script with its Windows folders given by the test
// (windowsFoldersCode, windowsSystemLine and windowsProgramDataLine
// replaced, wherever and however indented): none from the environment, as
// the script itself takes none. windowsDataCode becomes LinuxMice in the
// test's ProgramData, made as an ordinary folder (a test has no
// administrator and PowerShell for Linux no Windows permissions).
func windowsFoldersFor(t *testing.T, script string, f testWindowsFolders) string {
	t.Helper()
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	// The hand-off to an administrator (its folder in ProgramData, made with
	// Windows' permissions, tried in Windows Sandbox) becomes running the
	// steps with the PC's Windows PowerShell, so a test reads what the steps
	// do.
	if part := elevatedPart(script); part != "" {
		script = strings.Replace(script, part, elevatedStandIn, 1)
	}
	lines := strings.Split(script, "\n")
	var out []string
	found := 0
	// at says whether lines[i:] starts with block, however indented and
	// with comment lines between its lines, and how many lines it takes.
	at := func(i int, block string) int {
		code := strings.Split(strings.TrimSuffix(block, "\n"), "\n")
		n := 0
		for j := range code {
			for j > 0 && i+n < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i+n]), "#") {
				n++
			}
			if i+n >= len(lines) || strings.TrimSpace(lines[i+n]) != code[j] {
				return 0
			}
			n++
		}
		return n
	}
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if n := at(i, windowsFoldersCode); n > 0 {
			out = append(out, "$lmiceSystem = "+q(f.System), "$lmiceProgramData = "+q(f.ProgramData), "$lmiceProgramFiles = "+q(f.ProgramFiles), "$lmiceProgramFilesX86 = "+q(f.ProgramFilesX86))
			i += n - 1
			found++
			continue
		}
		if n := at(i, windowsDataCode); n > 0 {
			out = append(out, "$lmiceData = "+q(filepath.Join(f.ProgramData, "LinuxMice")), "$lmiceTemp = "+q(filepath.Join(f.ProgramData, "LinuxMice", "tmp")),
				"function New-LmiceAdminFolder([string]$Path, [string]$Readers) { if (Test-Path -LiteralPath $Path) { throw \"$Path is there already\" }; $null = New-Item -ItemType Directory -Path $Path }",
				"$null = New-Item -ItemType Directory -Force -Path $lmiceTemp")
			i += n - 1
			continue
		}
		switch trimmed {
		case windowsSystemLine:
			out = append(out, "$windowsSystem = "+q(f.System))
			found++
		case windowsProgramDataLine:
			out = append(out, "$windowsProgramData = "+q(f.ProgramData))
			found++
		default:
			out = append(out, lines[i])
		}
	}
	if found == 0 {
		t.Fatal("the script does not take its Windows folders as windowsFoldersCode does")
	}
	return strings.Join(out, "\n")
}

// standInSystem is a test's System32 under dir, for PowerShell for Linux:
// icacls.exe and net.exe there do nothing, and programs given in more
// (name and sh script) do what their script says.
func standInSystem(t *testing.T, dir string, more ...string) string {
	t.Helper()
	system := filepath.Join(dir, "Windows", "System32")
	programs := append([]string{"icacls.exe", "#!/bin/sh\n:\n", "net.exe", "#!/bin/sh\n:\n"}, more...)
	for i := 0; i+1 < len(programs); i += 2 {
		path := filepath.Join(system, programs[i])
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(programs[i+1]), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return system
}

// trimmedLines is text with each line's indentation taken off.
func trimmedLines(text string) string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		out = append(out, strings.TrimSpace(l))
	}
	return strings.Join(out, "\n")
}

// adminScripts are the scripts that run as administrator, as lmice holds
// them: each with how many times it holds windowsFoldersCode and
// windowsDataCode. The launcher install.ps1 and uninstall.ps1 hand Windows'
// prompt takes no folder but from .NET, and intrusion's read writes
// nothing and compiles nothing, so it needs no LinuxMice or TEMP of its
// own.
func adminScripts() map[string]struct {
	text         string
	blocks, data int
} {
	return map[string]struct {
		text         string
		blocks, data int
	}{
		"windows-ssh.ps1":                      {windowsSSHSteps, 1, 1},
		"install.ps1's ssh-agent step":         {hereStringOf(installPs1, "$agentSteps = @'"), 1, 1},
		"uninstall.ps1's administrator's part": {hereStringOf(uninstallPs1, "$system = @'"), 1, 1},
		"the launcher":                         {hereStringOf(installPs1, "$lmiceLauncher = @'"), 0, 0},
		"displaywindows.ps1":                   {displayWindowsScript, 1, 1},
		"dotnet-fix.ps1":                       {dotnetFixScript, 1, 1},
		"intrusion-windows.ps1":                {intrusionWindowsProbe, 1, 0},
	}
}

// hereStringOf is the here-string of text that opens with the line ending in
// opener, "" when there is none.
func hereStringOf(text, opener string) string {
	at := strings.Index(text, opener+"\n")
	if at < 0 {
		return ""
	}
	body := text[at+len(opener)+1:]
	end := strings.Index(body, "\n'@")
	if end < 0 {
		return ""
	}
	return body[:end+1]
}

// elevatedPart is install.ps1's or uninstall.ps1's Start-LmiceElevated with
// its launcher, between its marks.
func elevatedPart(text string) string {
	from, to := strings.Index(text, "# lmice-elevated begin\n"), strings.Index(text, "# lmice-elevated end\n")
	if from < 0 || to < from {
		return ""
	}
	return text[from:to]
}

// elevatedStandIn is what windowsFoldersFor puts in place of the hand-off:
// the steps run by the PC's Windows PowerShell ($windowsPowerShell), their
// output the answer.
const elevatedStandIn = `# lmice-elevated begin (a test's stand-in)
  function Start-LmiceElevated([string]$Text, [switch]$Answer, [switch]$Already) {
    $f = [IO.Path]::Combine([IO.Path]::GetTempPath(), 'lmice-standin-' + [Guid]::NewGuid().ToString('N') + '.ps1')
    [IO.File]::WriteAllText($f, $Text)
    $said = @(& $windowsPowerShell -NoProfile -NonInteractive -File $f)
    [pscustomobject]@{ Lines = $said; Code = $LASTEXITCODE; File = $f; Process = $null }
  }
  function Complete-LmiceElevated($run) {
    [IO.File]::Delete($run.File)
    [pscustomobject]@{ Code = $run.Code; Why = ''; Lines = @($run.Lines | ForEach-Object { "$_" }) }
  }
  `

// userOwnVariables are the variables install.ps1's and uninstall.ps1's own
// part may read: it runs as the account, and they name the account's own
// folders, where it keeps and removes lmice's files of that account. No
// part run as administrator reads them (envFolder).
var userOwnVariables = regexp.MustCompile(`(?i)\$\{?env:(TEMP|TMP|LOCALAPPDATA|APPDATA|USERPROFILE)\b`)

// Every script that runs as administrator takes Windows' own folders from
// Windows, in the same lines, before any cmdlet or program runs; reads no
// folder of Windows' from the environment after them; and starts Windows'
// own programs by their whole path.
func TestScriptsRunAsAdministratorTakeWindowsFoldersFromWindows(t *testing.T) {
	envFolder := regexp.MustCompile(`(?i)\$\{?env:(ProgramData|SystemRoot|windir|ProgramFiles|ProgramW6432|CommonProgramFiles|ALLUSERSPROFILE|SystemDrive|PSModulePath|TEMP|TMP|LOCALAPPDATA|APPDATA|USERPROFILE|ComSpec)\b`)
	bare := regexp.MustCompile(`(?im)(^|[;{(|]\s*|@\(\s*|\$\(\s*)(icacls|schtasks|whoami|netsh|net|reg|sc|takeown|powershell)(\.exe)?\s`)
	before := regexp.MustCompile(`^(\$(ErrorActionPreference|ProgressPreference) = '\w+'|)$`)
	for name, s := range adminScripts() {
		code := trimmedLines(strings.Join(nonComment(s.text), "\n"))
		if code == "" {
			t.Errorf("%s: not found", name)
			continue
		}
		if got := strings.Count(code, windowsFoldersCode); got != s.blocks {
			t.Errorf("%s holds windowsFoldersCode %d times, want %d", name, got, s.blocks)
			continue
		}
		if got := strings.Count(code, windowsDataCode); got != s.data || s.data > 0 && !strings.Contains(code, windowsFoldersCode+windowsDataCode) {
			t.Errorf("%s holds windowsDataCode %d times, want %d, right after windowsFoldersCode", name, got, s.data)
			continue
		}
		// Before the lines: the script's start, or its here-string's, and
		// nothing that runs a cmdlet or a program.
		lines := strings.Split(code, "\n")
		first := strings.SplitN(windowsFoldersCode, "\n", 2)[0]
		for i, l := range lines {
			if l != first {
				continue
			}
			for j := i - 1; j >= 0 && !strings.HasSuffix(lines[j], "@'"); j-- {
				if !before.MatchString(lines[j]) {
					t.Errorf("%s runs %q before it takes Windows' folders", name, lines[j])
				}
			}
		}
		rest := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(code, windowsFoldersCode, ""), windowsDataCode, ""), userModulesLine, "")
		if m := envFolder.FindString(rest); m != "" {
			t.Errorf("%s reads %s, which the account's own environment sets", name, m)
		}
		if m := bare.FindString(rest); m != "" {
			t.Errorf("%s starts %q by its name, not by its whole path in System32", name, strings.TrimSpace(m))
		}
	}
	// The lines of install.ps1 and uninstall.ps1 that start the
	// administrator's PowerShell: one place, Start-LmiceElevated, the same in
	// both, which starts Windows' own by its whole path on the launcher;
	// each step handed to it after the account's environment was asked.
	if a, b := trimmedLines(elevatedPart(installPs1)), trimmedLines(elevatedPart(uninstallPs1)); a == "" || a != b {
		t.Error("install.ps1 and uninstall.ps1 do not hold the same lmice-elevated part")
	}
	for name, s := range map[string]string{"install.ps1": installPs1, "uninstall.ps1": uninstallPs1} {
		code := trimmedLines(strings.Join(nonComment(s), "\n"))
		if !strings.Contains(code, unsafeEnvironmentCode) || !strings.Contains(code, windowsSystemLine+"\n") || !strings.Contains(code, windowsProgramDataLine+"\n") {
			t.Errorf("%s does not name Windows' folders or ask the account's environment as windowsfolders_test.go holds it", name)
		}
		if runs := strings.Count(code, "-Verb RunAs"); runs != 1 || !strings.Contains(code, "else { $run.Process = Start-Process -FilePath $windowsPowerShell -Verb RunAs -PassThru -WindowStyle Hidden -ArgumentList $arguments -ErrorAction Stop }") {
			t.Errorf("%s asks Windows for administrator %d times, or not in Start-LmiceElevated", name, runs)
		}
		if asks, hands := strings.Count(code, "$unsafe = @(Get-LmiceUnsafeEnvironment)"), strings.Count(code, "(Start-LmiceElevated ")+strings.Count(code, "= Start-LmiceElevated "); asks < hands || hands == 0 {
			t.Errorf("%s hands %d step(s) to an administrator and asks the account's environment %d times", name, hands, asks)
		}
		// Its own part, the here-strings run as administrator aside.
		own := withoutHereString(withoutHereString(withoutHereString(s, "$lmiceLauncher = @'"), "$agentSteps = @'"), "$system = @'")
		own = trimmedLines(strings.Join(nonComment(own), "\n"))
		// Run by irm | iex, it shares the person's PowerShell: their module
		// path is kept first and put back however the script ends.
		start := strings.SplitN(code, "\n& {\n", 2)
		if len(start) != 2 || !strings.HasPrefix(start[1], userModulesSaved+"\ntry {\n& {\n") || !strings.HasSuffix(strings.TrimRight(code, "\n"), "\n}\n"+userModulesRestored+"\n}") {
			end := strings.TrimRight(code, "\n")
			t.Errorf("%s does not put the person's PSModulePath back when it ends: %.80q ... %q", name, start[len(start)-1], end[max(0, len(end)-80):])
		}
		own = strings.ReplaceAll(strings.ReplaceAll(own, userModulesSaved, ""), userModulesRestored, "")
		if m := envFolder.FindString(userOwnVariables.ReplaceAllString(strings.ReplaceAll(own, userModulesLine, ""), "")); m != "" {
			t.Errorf("%s reads %s, which the account's own environment sets", name, m)
		}
		// Its own part may run as administrator too (an administrator's
		// PowerShell or SSH session): modules from System32 before its
		// first cmdlet. A planted Join-Path ran there in Windows Sandbox
		// (2026-12-08) before this line.
		if !strings.Contains(code, "\n& {\n"+userModulesLine+"\n$ProgressPreference = 'SilentlyContinue'\n") {
			t.Errorf("%s does not start with %s", name, userModulesLine)
		}
	}
}

// userModulesLine starts install.ps1's and uninstall.ps1's own part; the
// same as powershellPrelude's first line.
const userModulesLine = `if ([Environment]::SystemDirectory) { $env:PSModulePath = [Environment]::SystemDirectory + '\WindowsPowerShell\v1.0\Modules' }`

// userModulesSaved and userModulesRestored keep the person's PSModulePath
// around install.ps1's and uninstall.ps1's own part.
const (
	userModulesSaved    = `$lmiceModulePath = $env:PSModulePath`
	userModulesRestored = `} finally { $env:PSModulePath = $lmiceModulePath }`
)

// Get-LmiceUnsafeEnvironment names Windows' own folder and .NET's settings
// in the account's environment and its keys per session, and nothing else:
// the rest the administrator's steps ignore.
func TestTheAccountsEnvironmentIsAskedBeforeTheAdministratorPrompt(t *testing.T) {
	pwsh := pwshForTests(t)
	standIns := `function Get-ChildItem { [CmdletBinding()] param($LiteralPath) [pscustomobject]@{ PSChildName = '1' } }
function Get-Item { [CmdletBinding()] param($LiteralPath) [pscustomobject]@{ Property = $script:values[$LiteralPath] } }
$script:values = @{ 'HKCU:\Environment' = @('Path', 'TEMP', 'PSModulePath', 'ProgramData', 'SystemRoot', 'OneDrive'); 'HKCU:\Volatile Environment' = @('USERPROFILE', 'APPDATA'); 'HKCU:\Volatile Environment\1' = @('COR_PROFILER_PATH', 'complus_JitName', 'CLIENTNAME') }
`
	file := filepath.Join(t.TempDir(), "unsafe.ps1")
	if err := os.WriteFile(file, []byte(standIns+unsafeEnvironmentCode+"(@(Get-LmiceUnsafeEnvironment) -join ',')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := pwshRun(t, func() *exec.Cmd {
		cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", file)
		cmd.Env = append(os.Environ(), "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off")
		return cmd
	})
	if want := `HKCU\Environment\SystemRoot,HKCU\Volatile Environment\1\COR_PROFILER_PATH,HKCU\Volatile Environment\1\complus_JitName`; err != nil || strings.TrimSpace(string(out)) != want {
		t.Fatalf("%v %q, want %q", err, out, want)
	}
}
