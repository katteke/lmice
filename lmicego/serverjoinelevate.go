package main

// The administrator's step of lmice server join runs lmice.exe as
// administrator. lmice.exe lives where its own account installed it
// (%USERPROFILE%\.lmice), which every program of that account may write:
// one of them could put another program in its place between the owner's
// yes and Windows' prompt, and that program would get administrator. So
// what Windows' prompt starts is Windows' own powershell.exe (System32,
// by its fixed path) with a short script of this run's, and that script,
// as administrator:
//
//  1. checks that ProgramData is the one on the drive of Windows' own
//     system folder, as .NET reads that folder from Windows (never
//     %SystemDrive% or %ProgramData%, which the owner's account sets in
//     HKCU\Environment), the same as the asking lmice named it; that
//     neither it nor a folder above it is a link; and that ProgramData and
//     the drive's root are owned by Local System, Administrators or
//     TrustedInstaller and let no other account remove, rename or re-own
//     what is in them (delete, delete-child, change the access list or the
//     owner);
//  2. makes a folder of this run's alone in it, lmice-elevated-GUID, a name
//     no program could know before, with its access list set as it is
//     made: owned by the Administrators group, Local System and
//     Administrators alone in it, nothing inherited; it reads that back
//     once, right after. As no other account may remove or rename anything
//     in ProgramData, nobody can swap that folder for a link afterwards;
//  3. copies lmice.exe into it, hashes the copy (SHA-256) and compares that
//     with the hash this lmice computed of itself before it asked, refusing
//     on a difference;
//  4. runs only that copy, which no program of the owner's account can
//     change, with the step's arguments, and when it ends (and on every
//     refusal or failure) removes the copy and then the empty folder, each
//     by itself, never a whole tree.
//
// A folder of this run's left by a step that was ended halfway stays, as
// only an administrator could remove it; it is the Administrators group's
// alone and holds a copy of lmice.exe.
//
// The hash is of the bytes this process read through a handle that lets
// nobody write, rename or remove lmice.exe while it is held (open until
// the step ends), so a lmice.exe swapped between the owner's yes and the
// copy is a file whose hash differs. The script itself is written to this
// run's own temporary folder and held the same way, then read back and
// compared, before Windows' prompt starts PowerShell on it. The asking
// PowerShell is started suspended, put in a job object of this lmice's that
// ends it when lmice ends, and only then let run (serverJoinStartTied); the
// job lets the processes it starts leave it silently, so the elevated
// PowerShell Windows starts on its behalf is never in it and is not ended
// halfway with it.
//
// What this guards against is lmice.exe or the script being changed while
// this lmice runs and holds them. It is no guard against a program of the
// owner's account that ends this lmice while Windows' prompt is open:
// the prompt is Windows' own (its AppInfo service), it may stay open after
// the asking PowerShell ended, and the script is held no longer, so that
// program could rewrite the script before the owner's yes. Nor is it one
// against a program of his account that changes his environment (below)
// after lmice read it. Code of his account running alongside lmice is in
// the same class as code of his account that ran before lmice started:
// what lmice leaves to it is what that account could always do.
//
// The script uses .NET alone, no cmdlet, and starts its one program by its
// whole path: an elevated PowerShell gets the owner's own environment,
// whose PSModulePath names a folder of his, from which a cmdlet's module
// would load, and whose PATH names his. That environment (HKCU\Environment
// and HKCU\Volatile Environment, both his account's to write) can also
// make a program Windows starts as administrator load a DLL of his
// account's before the script's first line, which no script can undo:
// .NET's profiler variables (COR_*), and Windows' own folders named again
// (SystemRoot and windir: CryptoAPI loads its providers from
// %SystemRoot%\system32). lmice reads those places before it asks and
// refuses the join while they hold one (serverJoinCheckUserEnvironment); a
// setup of the owner's own has none.
//
// The administrator's step writes nothing in WireGuard's store: that folder
// opens to Local System alone once WireGuard's manager has run. Its writes
// there are store steps (serverjoinstore.go), each a run of a one-time task
// as Local System that starts the same copy of lmice.exe in this folder,
// with the step's ops. The text a run takes (a tunnel's file, with its key)
// is held in this folder in a file only Administrators and Local System
// read; the run removes it, and writes its result back here without a key.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
)

// serverJoinElevatedFolder is the start of the name of the admin-only
// folder of each run in ProgramData that the copy of lmice.exe runs from.
const serverJoinElevatedFolder = "lmice-elevated-"

// serverJoinAdministrators is the SID of the Administrators group, the
// owner of that folder.
const serverJoinAdministrators = "S-1-5-32-544"

// serverJoinTrustedInstaller is the SID of NT SERVICE\TrustedInstaller,
// which owns Windows' own folders (the drive's root among them).
const serverJoinTrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// The elevated script's own exit codes, beyond lmice's.
const (
	serverJoinExitHash   = 120
	serverJoinExitFolder = 121
	serverJoinExitFailed = 122
)

// serverJoinProgramDataScript is how the elevated script names ProgramData:
// on the drive of Windows' own system folder, as .NET reads it from
// Windows (GetSystemDirectory), never from the environment.
const serverJoinProgramDataScript = "[IO.Path]::Combine([IO.Path]::GetPathRoot([Environment]::SystemDirectory), 'ProgramData')"

// The owner's own environment, as Windows gives it to a program it starts
// as administrator from his account, must not name again:
var (
	// Windows' own folders and settings, whatever Windows' own environment
	// (HKLM's) holds: a DLL Windows loads from one of them, a module
	// PowerShell loads, a program a shell finds.
	serverJoinWindowsVariables = []string{
		"SystemRoot", "windir", "SystemDrive", "ProgramData", "ALLUSERSPROFILE",
		"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "CommonProgramFiles", "CommonProgramFiles(x86)", "CommonProgramW6432",
		"PSModulePath", "ComSpec", "__PSLockdownPolicy",
	}
	// .NET's settings: the profiler (a DLL), and every other one, which
	// .NET reads from the environment.
	serverJoinLoaderPrefixes = []string{"COR_", "CORECLR_", "COMPlus_", "DOTNET_"}
	// Never refused: a PATH, TEMP and TMP of his own are what an account
	// has, and so is a PATHEXT an installer extended (Ruby adds .RB;.RBW).
	// The script and the copy start every program by its whole path with
	// its extension, so neither PATH nor PATHEXT picks what runs.
	serverJoinOwnVariables = []string{"PATH", "TEMP", "TMP", "PATHEXT"}
	// Windows' own values of each logon in HKCU\Volatile Environment.
	serverJoinVolatileVariables = []string{
		"LOGONSERVER", "USERDOMAIN", "USERNAME", "USERPROFILE", "HOMEPATH", "HOMEDRIVE", "HOMESHARE",
		"APPDATA", "LOCALAPPDATA", "USERDOMAIN_ROAMINGPROFILE", "SESSIONNAME", "CLIENTNAME",
	}
)

// serverJoinRefusedVariables are the values of the owner's environment
// the administrator's step refuses, "HKCU\KEY\NAME" each: user is each of
// his keys (Environment, Volatile Environment and its keys per session)
// with the names of its values, system the names in Windows' own
// environment (HKLM's Session Manager\Environment).
func serverJoinRefusedVariables(user map[string][]string, system []string) []string {
	is := func(list []string, name string) bool {
		return slices.ContainsFunc(list, func(n string) bool { return strings.EqualFold(n, name) })
	}
	var found []string
	for key, names := range user {
		volatile := strings.HasPrefix(strings.ToLower(key), "volatile environment")
		for _, name := range names {
			if is(serverJoinOwnVariables, name) || volatile && is(serverJoinVolatileVariables, name) {
				continue
			}
			loader := slices.ContainsFunc(serverJoinLoaderPrefixes, func(p string) bool {
				return len(name) >= len(p) && strings.EqualFold(name[:len(p)], p)
			})
			if loader || is(serverJoinWindowsVariables, name) || is(system, name) {
				found = append(found, `HKCU\`+key+`\`+name)
			}
		}
	}
	sort.Strings(found)
	return found
}

// serverJoinCheckUserEnvironment refuses the administrator's step while
// the owner's own environment holds a value serverJoinRefusedVariables
// names, naming each and the command that removes it.
func serverJoinCheckUserEnvironment() error {
	found := serverJoinRefusedVariables(serverJoinUserEnvironment(), serverJoinSystemEnvironment())
	if len(found) == 0 {
		return nil
	}
	var remove []string
	for _, f := range found {
		i := strings.LastIndex(f, `\`)
		remove = append(remove, fmt.Sprintf(`reg delete "%s" /v %s /f`, f[:i], f[i+1:]))
	}
	return fmt.Errorf("your account's environment holds %s, which Windows gives the administrator's PowerShell and which could make it load a program of your account's (a .NET setting, or one of Windows' own folders or settings named again): nothing was run as administrator and nothing was changed. Remove each in your own terminal (%s), sign out and in again, then run this again", strings.Join(found, ", "), strings.Join(remove, "; "))
}

// serverJoinElevateScript is the elevated PowerShell's script: named is
// ProgramData as the asking lmice names it, source lmice.exe, sum its
// SHA-256 (hex), args the copy's command line, owner the SID that must own
// the folder of the run (the Administrators group), parent the folder
// that folder is made in ("" is ProgramData as Windows names it,
// serverJoinProgramDataScript) and root the drive's root checked with it
// ("" is parent's own root). A test, which has no administrator, brings
// its own SID as owner and folders of its own as parent and root.
//
// Started with the one argument check (serverJoinElevateCheck), the
// script makes every check of ProgramData, the root and the folders above,
// then ends (exit 0) and makes nothing: the asking lmice runs it so, as
// the owner's own account, before Windows' prompt, so the rules are those
// of this one script, as administrator and before.
func serverJoinElevateScript(named, source, sum, args, owner, parent, root string) (string, error) {
	for _, v := range []string{named, source, sum, args, owner, parent, root} {
		if strings.ContainsAny(v, "\r\n\x00") {
			return "", errors.New("a value of the administrator's step holds a line break")
		}
	}
	if len(sum) != 64 || strings.Trim(sum, "0123456789abcdef") != "" {
		return "", errors.New("lmice.exe's SHA-256 is not one")
	}
	if !serverJoinSID.MatchString(owner) {
		return "", errors.New("the folder's owner is not a SID")
	}
	programData := serverJoinProgramDataScript
	if parent != "" {
		programData = psQuoted(parent)
	}
	rootLiteral := psQuoted(root)
	return fmt.Sprintf(`# lmice server join's administrator's step, written for this run alone
# (lmicego/serverjoinelevate.go): lmice.exe copied into a folder of this
# run's that only administrators may change, checked against its SHA-256,
# that copy run, then it and the folder removed.
$ErrorActionPreference = 'Stop'
$named = %s
$source = %s
$want = %s
$arguments = %s
$owner = %s
$system = 'S-1-5-18'
$administrators = '%s'
$installer = '%s'
$link = [IO.FileAttributes]::ReparsePoint
$sid = [Security.Principal.SecurityIdentifier]
$allow = [Security.AccessControl.AccessControlType]::Allow
$inheritOnly = [Security.AccessControl.PropagationFlags]::InheritOnly
# What lets another account rename, remove or re-own what is in a folder:
# on ProgramData delete (it would be renamed), delete-child, change the
# access list, change the owner, all; on the drive's root, which can be
# neither renamed nor removed, all but delete.
$strongHere = 0x10000 -bor 0x40 -bor 0x40000 -bor 0x80000 -bor 0x10000000
$strongRoot = 0x40 -bor 0x40000 -bor 0x80000 -bor 0x10000000
# ProgramData as Windows names it, not as the environment says.
$programData = %s
$root = %s
# check: the checks alone, as the owner's account, before Windows' prompt.
$checkOnly = ($args.Count -eq 1 -and $args[0] -eq 'check')
$dir = $null
$ours = $false
$copy = $null
function Trusted($who) {
  return ($who -eq $system -or $who -eq $administrators -or $who -eq $installer -or $who -eq $owner)
}
# Owned by a trusted account, and no other account may remove, rename or
# re-own what is in it.
function Guarded($path, $strong) {
  $acl = [IO.Directory]::GetAccessControl($path)
  if (-not (Trusted $acl.GetOwner($sid).Value)) { return $false }
  foreach ($rule in $acl.GetAccessRules($true, $true, $sid)) {
    if ($rule.AccessControlType -ne $allow -or ($rule.PropagationFlags -band $inheritOnly)) { continue }
    if (-not (Trusted $rule.IdentityReference.Value) -and (([int]$rule.FileSystemRights) -band $strong)) { return $false }
  }
  return $true
}
# The owner's alone: owned by it, its list protected, no other account
# allowed in but Local System.
function AdminOnly($path) {
  $acl = [IO.Directory]::GetAccessControl($path)
  if ($acl.GetOwner($sid).Value -ne $owner) { return $false }
  if (-not $acl.AreAccessRulesProtected) { return $false }
  foreach ($rule in $acl.GetAccessRules($true, $true, $sid)) {
    $who = $rule.IdentityReference.Value
    if ($rule.AccessControlType -eq $allow -and $who -ne $owner -and $who -ne $system) { return $false }
  }
  return $true
}
try {
  $programData = [IO.Path]::GetFullPath($programData)
  if (-not $root) { $root = [IO.Path]::GetPathRoot($programData) }
  if (-not [string]::Equals([IO.Path]::GetFullPath($named), $programData, [StringComparison]::OrdinalIgnoreCase)) { exit %d }
  for ($up = [IO.DirectoryInfo]::new($programData); $up; $up = $up.Parent) {
    if ($up.Attributes -band $link) { exit %d }
  }
  if (-not (Guarded $programData $strongHere) -or -not (Guarded $root $strongRoot)) { exit %d }
  if ($checkOnly) { exit 0 }
  $dir = [IO.Path]::Combine($programData, '%s' + [Guid]::NewGuid().ToString('N'))
  if ([IO.Directory]::Exists($dir) -or [IO.File]::Exists($dir)) { exit %d }
  $made = [Security.AccessControl.DirectorySecurity]::new()
  $made.SetSecurityDescriptorSddlForm('O:' + $owner + 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;' + $owner + ')')
  $null = [IO.Directory]::CreateDirectory($dir, $made)
  if (([IO.File]::GetAttributes($dir) -band $link) -or -not (AdminOnly $dir)) { exit %d }
  $ours = $true
  $copy = [IO.Path]::Combine($dir, 'lmice.exe')
  [IO.File]::Copy($source, $copy, $false)
  $stream = [IO.File]::Open($copy, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
  try {
    $sum = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($stream)).Replace('-', '').ToLowerInvariant()
  } finally { $stream.Dispose() }
  if ($sum -ne $want) { exit %d }
  $start = [Diagnostics.ProcessStartInfo]::new($copy, $arguments)
  $start.UseShellExecute = $false
  $start.CreateNoWindow = $true
  $run = [Diagnostics.Process]::Start($start)
  $run.WaitForExit()
  exit $run.ExitCode
} catch {
  exit %d
} finally {
  if ($copy) { try { [IO.File]::Delete($copy) } catch { } }
  if ($ours) { try { [IO.Directory]::Delete($dir) } catch { } }
}
`, psQuoted(named), psQuoted(source), psQuoted(sum), psQuoted(args), psQuoted(owner), serverJoinAdministrators, serverJoinTrustedInstaller, programData, rootLiteral,
		serverJoinExitFolder, serverJoinExitFolder, serverJoinExitFolder, serverJoinElevatedFolder, serverJoinExitFolder, serverJoinExitFolder, serverJoinExitHash, serverJoinExitFailed), nil
}

// serverJoinHash is the SHA-256 of what f holds, read from its start.
func serverJoinHash(f *os.File) (string, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// serverJoinWriteHeld writes text to path, a new file, and holds it
// (serverJoinHold) once it reads back as written: a file another program
// changed or put there between is refused.
func serverJoinWriteHeld(path, text string) (*os.File, error) {
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		return nil, err
	}
	f, err := serverJoinHold(path)
	if err != nil {
		return nil, err
	}
	got, err := io.ReadAll(f)
	if err != nil || string(got) != text {
		f.Close()
		return nil, fmt.Errorf("%s changed after it was written: nothing was run", path)
	}
	return f, nil
}

// serverJoinElevateCopy is serverJoinElevate's work: the owner's
// environment and ProgramData checked, lmice.exe held and hashed, the
// script written and held, Windows' prompt for the System32 powershell.exe
// on it, and the script's answer read.
func serverJoinElevateCopy(args []string) error {
	if err := serverJoinCheckUserEnvironment(); err != nil {
		return err
	}
	programData, err := serverJoinProgramData()
	if err != nil {
		return fmt.Errorf("%v: nothing was run as administrator and nothing was changed", err)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	self, err := serverJoinHold(exe)
	if err != nil {
		return fmt.Errorf("%s could not be held for the administrator's step (%v): nothing was changed", exe, err)
	}
	defer self.Close()
	sum, err := serverJoinHash(self)
	if err != nil {
		return fmt.Errorf("%s: %v: nothing was changed", exe, err)
	}
	script, err := serverJoinElevateScript(programData, exe, sum, windowsCommandLine(args), serverJoinAdministrators, "", "")
	if err != nil {
		return fmt.Errorf("%v: nothing was changed", err)
	}
	work, err := os.MkdirTemp("", "lmice-elevate-")
	if err != nil {
		return err
	}
	// Removed after the held files are closed (defers run last first).
	defer os.RemoveAll(work)
	path := filepath.Join(work, "elevated.ps1")
	held, err := serverJoinWriteHeld(path, script)
	if err != nil {
		return err
	}
	defer held.Close()
	// The same script's checks, as this account, before Windows' prompt: a
	// ProgramData it would refuse is refused before the owner says yes.
	if err := serverJoinElevateCheck(path); err != nil {
		return err
	}
	ask := "$ErrorActionPreference = 'Stop'\n" +
		"try {\n" +
		"  $p = Start-Process -FilePath $env:LMICE_JOIN_PS -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', \"`\"$env:LMICE_JOIN_SCRIPT`\"\"\n" +
		"  'exit=' + $p.ExitCode\n" +
		"} catch { 'declined=' + $_.Exception.Message }\n"
	argv, stdin := windowsCommand(ask)
	argv[0] = localPowerShell()
	cmd := exec.Command(argv[0], argv[1:]...)
	hideWindow(cmd)
	cmd.Env = append(serverJoinSSHEnv(), "LMICE_JOIN_PS="+localPowerShell(), "LMICE_JOIN_SCRIPT="+path)
	cmd.Stdin = strings.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout = &out
	// The asking PowerShell ends with this lmice, so none is left waiting
	// on a script nobody holds any more.
	release, err := serverJoinStartTied(cmd)
	if err != nil {
		return fmt.Errorf("the administrator's step did not start (%v): nothing was run as administrator and nothing was changed", err)
	}
	defer release()
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("the administrator's step did not start: %v", err)
	}
	return serverJoinElevateAnswer(out.String())
}

// serverJoinElevateCheck runs the script at path with its one argument
// check (serverJoinElevateScript) as this account, Windows' own
// powershell.exe by its whole path with the join's fixed environment: the
// checks of ProgramData, the drive's root and the folders above, nothing
// made. Reading an access list needs no administrator.
func serverJoinElevateCheck(path string) error {
	cmd := exec.Command(localPowerShell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path, "check")
	hideWindow(cmd)
	cmd.Env = serverJoinSSHEnv()
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &exit) && exit.ExitCode() == serverJoinExitFolder:
		return serverJoinElevateAnswer(fmt.Sprintf("exit=%d", serverJoinExitFolder))
	}
	return fmt.Errorf("the administrator's step's checks did not run (%v %s): nothing was run as administrator and nothing was changed", err, strings.TrimSpace(string(out)))
}

// serverJoinProgramData is ProgramData as windowsFolder names it, or, on
// Windows, the reason Windows' own could not be named (a ProfileList that
// names another ProgramData, both named), never Windows' default in its
// place. Only a Windows build can name it, so the check follows the build,
// not platform.NativeWindows (which a test sets elsewhere, its folders its own).
func serverJoinProgramData() (string, error) {
	if runtime.GOOS == "windows" {
		if _, err := knownFolder("ProgramData"); err != nil {
			return "", err
		}
	}
	return windowsFolder("ProgramData"), nil
}

// serverJoinElevateAnswer reads the asking PowerShell's last line: the
// prompt declined, or the elevated script's exit code (its own codes for
// a refusal, else the copy's, whose result file says what it did).
func serverJoinElevateAnswer(out string) error {
	text := strings.TrimSpace(strings.ReplaceAll(out, "\r", ""))
	last := lastNonEmpty(text)
	if v, ok := strings.CutPrefix(last, "declined="); ok {
		return fmt.Errorf("Windows' prompt was not approved (%s): nothing was changed", strings.TrimSpace(v))
	}
	code, ok := strings.CutPrefix(last, "exit=")
	if !ok {
		return fmt.Errorf("the administrator's step said nothing: %s", text)
	}
	folder := filepath.Join(windowsFolder("ProgramData"), serverJoinElevatedFolder+"GUID")
	switch code {
	case fmt.Sprint(serverJoinExitHash):
		return fmt.Errorf("the copy of lmice.exe in %s is not the lmice.exe that asked (SHA-256): a program changed it in between; nothing was run as administrator and nothing was changed", folder)
	case fmt.Sprint(serverJoinExitFolder):
		return fmt.Errorf("%s was not made the Administrators group's alone (ProgramData is not the one Windows names, it or a folder above it is a link, or it or the drive's root has another owner or lets another account remove, rename or re-own what is in it): nothing was run as administrator and nothing was changed", folder)
	case fmt.Sprint(serverJoinExitFailed):
		return fmt.Errorf("lmice.exe was not copied into %s and run from there as administrator: nothing was changed", folder)
	}
	return nil
}
