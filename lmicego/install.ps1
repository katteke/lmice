# lmice in one line on Windows, in PowerShell (SITE is BASE without its
# /install; micedale serves the short names):
#
#   irm SITE/join | iex     and join the fleet          (BASE/install.ps1)
#   irm SITE/reach | iex    and reach the fleet one way (BASE/reach.ps1)
#   irm SITE/solo | iex     and keep it on its own      (BASE/solo.ps1)
#
# The three are this one script with its ending written in by the site
# build (@LMICE_ENDING@), so nothing is set in the person's window; the old
# $env:LMICE_REACH and $env:LMICE_STANDALONE still choose an ending.
#
# It installs lmice.exe natively: no WSL, no administrator. It downloads the
# newest windows-x86_64 build from BASE, checks it against its checksum and
# its signature against lmice's release key below: by the lmice.exe already
# here (lmice tools verify) on an update, else by minisign.exe where it is on
# PATH, else by this PowerShell itself (Test-Minisign; never unchecked), puts
# it in %USERPROFILE%\.lmice and on your PATH, and runs `lmice health`: this PC, a
# fleet of one. Not AppData: Windows keeps a new file that a packaged app (an
# MSIX app such as a coding agent's desktop app) or a program it starts
# writes under AppData in that app's own copy, which no other program sees,
# so an install started from inside one left no lmice.exe for anyone else
# (lmice appdata lists such files). An install in %LOCALAPPDATA%\lmice from
# before is copied here and taken off PATH, and the old folder renamed
# lmice.moved-DATE once nothing runs from it. Then one of three endings:
#
#   join, the default when BASE offers fleet.pub (the controller's public
#     fleet key): after one administrator prompt (UAC), Windows' own OpenSSH
#     server, installed through Windows' optional features, started with
#     Windows, reachable from the fleet's own networks only (the fleet
#     file's [fleet] networks; the tailnet's 100.64.0.0/10 when it names
#     none, or a WireGuard network of the fleet's such as lmice server's
#     10.78.0.0/24), keys only, with that key (the steps of `lmice windows
#     ssh`, lmicego/windows-ssh.ps1);
#     then the one command to run on the controller;
#   standalone: the command that keeps its settings in a git repository on
#     this PC (lmice fleet standalone --local);
#   reach (ADR 0106's controller-only trust): this PC reaches the fleet, the
#     fleet never reaches it. Its own key, made here with Windows' own
#     ssh-keygen (no administrator); the devices it runs lmice on, in order,
#     with their host keys as the fleet pinned them (written in at build);
#     then the one command that lets the key in on those devices, from this
#     PC's address on the fleet's networks only. Nothing that would let a device in here: no
#     SSH server, no fleet key.
#
# Joining with a code (lmice fleet code, the GUI's Devices page, Add a
# device): the GUI serves this script at BASE/join/CODE.ps1 with the code
# written into $join below (irm BASE/join/CODE.ps1 | iex), and the join
# ending, after Windows' SSH server is on with the fleet's key, asks the GUI
# it came from to join (POST /install/join, once: the code, this PC's
# system and account; the GUI takes it only from an address of the fleet's
# networks, under the name the tailnet or the fleet's WireGuard hub gives
# it) instead of printing a command for the controller. Then the PC
# waits: a person lets it in on the GUI's Devices page. The code works once.
#
# Products beside lmice: the site may offer others, each its own product
# with its own signed release. In a console the line asks once which to add
# (none by default); $env:LMICE_WITH = 'NAME,NAME' first adds those without
# asking. Each is downloaded for this PC's system only, checked as lmice.exe
# is, and installed beside it (its versions in products\NAME\VERSION, its
# programs beside lmice.exe, on the same PATH), so Settings, Apps, lmice,
# Uninstall takes them off with lmice. A product with no Windows build is
# not offered here.
#
# From a private GitHub releases repository instead of a site (a company
# fleet with no site to reach): $env:LMICE_GITHUB_RELEASES = 'OWNER/NAME'
# and, once, $env:LMICE_GITHUB_TOKEN (kept in the profile for the updates,
# never shown); lmice alone, kept on its own. lmice tools update on the PC
# runs this script so (lmicego/windowsupdate.go).
#
# The reach ending also runs from a clone of lmice as it is, after a first
# reach: $env:LMICE_BASE = 'SITE/install'; $env:LMICE_REACH = '1'; then
# Get-Content -Raw lmicego\install.ps1 | iex. Its reach list comes from
# BASE/reach.txt as data, never as code.
#
# Run again, it updates lmice.exe or changes nothing, and the join ending
# leaves what is already set as it is. Settings, Apps, lmice, Uninstall takes
# everything off again (uninstall.ps1, the same as irm SITE/uninstall | iex). It never bypasses UAC, Intune or a
# policy.
#
# Made by `lmice tools installer build` (lmicego/install.ps1 in lmice's
# repository), which writes BASE, the release key, the controller's name and
# the SSH steps into it; $env:LMICE_BASE overrides BASE. The install uses
# cmdlets and plain arguments only, so it also runs where PowerShell is held
# to Constrained Language Mode; the join ending needs full PowerShell to hand
# its steps to an administrator PowerShell, and says so where it is held.

& {
  # The person's own module path comes back when the script ends: run by
  # irm | iex it shares their PowerShell, whose next Import-Module would
  # otherwise find Windows' own modules alone.
  $lmiceModulePath = $env:PSModulePath
  try {
& {
  # Cmdlets' modules from System32 alone, before the first cmdlet: this
  # account's PSModulePath (HKCU\Environment) may name a folder any of its
  # programs writes, and this script may run as administrator (an
  # administrator's PowerShell or SSH session).
  if ([Environment]::SystemDirectory) { $env:PSModulePath = [Environment]::SystemDirectory + '\WindowsPowerShell\v1.0\Modules' }
  $ProgressPreference = 'SilentlyContinue'
  # Windows PowerShell 5.1 can offer TLS 1.0 alone where .NET keeps its old
  # defaults, and the install site takes TLS 1.2 and later: TLS 1.2 is added
  # for this script's downloads (a roll runs it in a PowerShell of its own).
  # Windows' own choice (SystemDefault, which a Windows 11 PC reports) stays
  # as it is; Constrained Language Mode refuses the setting.
  try { if ("$([Net.ServicePointManager]::SecurityProtocol)" -ne 'SystemDefault') { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072 } } catch { }
  # Windows' build: 22000 and later is Windows 11; lmice.exe and this line
  # are for Windows 10 1809 (17763) and later.
  $windowsBuild = 0
  try { $windowsBuild = [int]"$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).CurrentBuildNumber)" } catch { $windowsBuild = 0 }
  # Windows' own System32 and ProgramData, as .NET reads System32 from
  # Windows, never %SystemRoot% or %ProgramData%, which every program of this
  # account may set (HKCU\Environment): what runs as administrator is
  # Windows' own PowerShell, and the administrator's steps answer in
  # ProgramData on Windows' drive (their own first lines,
  # windowsfolders_test.go).
  $windowsSystem = "$([Environment]::SystemDirectory)"
  $windowsPowerShell = $windowsSystem + '\WindowsPowerShell\v1.0\powershell.exe'
  $windowsProgramData = ($windowsSystem -replace '^([A-Za-z]:).*$', '$1') + '\ProgramData'
  # Get-LmiceUnsafeEnvironment names what of the account's own environment
  # (HKCU\Environment, HKCU\Volatile Environment and its keys per session)
  # Windows hands a PowerShell it starts as administrator and what acts
  # before that PowerShell's first line, which no script can undo: Windows'
  # own folder named again (SystemRoot, windir: PowerShell then does not
  # start, or loads a DLL from there) or a .NET setting (COR_*, COMPlus_*: a
  # profiler DLL). Every other variable the administrator's steps ignore
  # (windowsfolders_test.go).
  function Get-LmiceUnsafeEnvironment {
    $keys = @('HKCU:\Environment', 'HKCU:\Volatile Environment') + @(Get-ChildItem -LiteralPath 'HKCU:\Volatile Environment' -ErrorAction SilentlyContinue | ForEach-Object { 'HKCU:\Volatile Environment\' + $_.PSChildName })
    foreach ($key in $keys) {
      foreach ($name in @((Get-Item -LiteralPath $key -ErrorAction SilentlyContinue).Property)) {
        if ($name -match '^(SystemRoot|windir|COR_.+|COMPlus_.+)$') { ($key -replace ':', '') + '\' + $name }
      }
    }
  }
  # lmice-elevated begin
  # How lmice hands a step to an administrator's PowerShell (the same lines
  # in install.ps1 and uninstall.ps1, windowsfolders_test.go). What Windows'
  # prompt starts is Windows' own powershell.exe on a launcher file, and
  # while the prompt is open any program of this account may run: so the
  # launcher, the steps and the file their answer comes back in are made
  # where no program of this account can change them, though this account
  # makes them. lmice-launch-ID in ProgramData on Windows' own drive (no
  # link on the way), made with its permissions: SYSTEM and Administrators
  # full control, and OWNER RIGHTS (this account, as the folder's owner)
  # reading and adding a file, nothing else: no change, removal, rename or
  # new permissions, of the folder or of what is in it. Each file is made
  # new in it with the same rule for itself (written through the handle
  # that made it), so no file of another name or content can be put in its
  # place; ProgramData lets no account remove or rename what another made.
  # The folder is read back before anything is written in it, and refused
  # when it is not as made. This PowerShell keeps the answer file open, and
  # reads the answer through that handle.
  # The launcher, as administrator, with .NET alone (no cmdlet, whose module
  # the account's PSModulePath would pick):
  #  1. checks the account's environment again (Windows' own folder named
  #     again, a .NET Framework setting, which loads code into Windows
  #     PowerShell) in its own process and in the account's keys, as
  #     Get-LmiceUnsafeEnvironment does before the prompt (exit 123);
  #  2. runs only from its own lmice-launch-ID; checks that ProgramData and
  #     that drive's root are no link and let no other account remove,
  #     rename or re-own what is in them, and makes lmice-elevated-ID there,
  #     Administrators' and SYSTEM's alone (exit 121);
  #  3. reads the steps (their data alone, no stream beside it such as a
  #     download mark), compares their SHA-256 with the asking PowerShell's
  #     (exit 120), writes them to its own folder and runs only that copy, by
  #     Windows' own powershell.exe, its output written to the answer file
  #     (exit 122 when it could not run it);
  #  4. removes its copy and its own folder, and lets this account remove
  #     lmice-launch-ID; it deletes nothing in a folder this account made,
  #     where a program of the account could swap what a path leads to (an
  #     oplock, then a junction) and steer an administrator's deletion. A
  #     lmice-launch folder of a prompt that was refused stays: its three
  #     small files hold no secret, and an administrator may remove it.
  # What this leaves to a program of the account's: a .NET profiler or
  # Windows' folder named again in the account's environment, which acts
  # before the launcher's first line, so its check as administrator limits
  # what follows and the check before the prompt is advisory. Code of the
  # account running alongside is in the same class as code of the account
  # that ran before: what lmice leaves to it is what that account could
  # always do. That code may also copy this PowerShell's handle on the
  # answer file and write through it, or run inside this PowerShell, so
  # the answer this PowerShell reads, and what it shows, may still lie; the
  # steps that ran as administrator are the ones checked by their SHA-256.
  $lmiceLauncher = @'
param([string]$Steps, [string]$Want, [string]$Id, [string]$Reader)
$ErrorActionPreference = 'Stop'
$system = 'S-1-5-18'
$administrators = 'S-1-5-32-544'
$installer = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$link = [IO.FileAttributes]::ReparsePoint
$sid = [Security.Principal.SecurityIdentifier]
$allow = [Security.AccessControl.AccessControlType]::Allow
$inheritOnly = [Security.AccessControl.PropagationFlags]::InheritOnly
$strongHere = 0x10000 -bor 0x40 -bor 0x40000 -bor 0x80000 -bor 0x10000000
$strongRoot = 0x40 -bor 0x40000 -bor 0x80000 -bor 0x10000000
$windowsSystem = [Environment]::SystemDirectory
$windowsRoot = [IO.Path]::GetDirectoryName($windowsSystem)
$root = [IO.Path]::GetPathRoot($windowsSystem)
$programData = [IO.Path]::Combine($root, 'ProgramData')
$launch = $null
$dir = $null
$ours = $false
$copy = $null
function Trusted($who) { return ($who -eq $system -or $who -eq $administrators -or $who -eq $installer) }
function Guarded($path, $strong) {
  $acl = [IO.Directory]::GetAccessControl($path)
  if (-not (Trusted $acl.GetOwner($sid).Value)) { return $false }
  foreach ($rule in $acl.GetAccessRules($true, $true, $sid)) {
    if ($rule.AccessControlType -ne $allow -or ($rule.PropagationFlags -band $inheritOnly)) { continue }
    if (-not (Trusted $rule.IdentityReference.Value) -and (([int64]$rule.FileSystemRights) -band $strong)) { return $false }
  }
  return $true
}
function AdminOnly($path) {
  $acl = [IO.Directory]::GetAccessControl($path)
  if ($acl.GetOwner($sid).Value -ne $administrators -or -not $acl.AreAccessRulesProtected) { return $false }
  foreach ($rule in $acl.GetAccessRules($true, $true, $sid)) {
    if ($rule.AccessControlType -eq $allow -and $rule.IdentityReference.Value -ne $administrators -and $rule.IdentityReference.Value -ne $system) { return $false }
  }
  return $true
}
try {
  if ($Want -notmatch '^[0-9a-f]{64}$' -or $Id -notmatch '^[0-9a-f]{32}$' -or $Reader -notmatch '^S-1-[0-9]+(-[0-9]+)+$') { exit 122 }
  foreach ($name in @('SystemRoot', 'windir')) {
    $value = [Environment]::GetEnvironmentVariable($name)
    if ($value -and -not [string]::Equals($value.TrimEnd('\'), $windowsRoot, [StringComparison]::OrdinalIgnoreCase)) { exit 123 }
  }
  foreach ($name in [Environment]::GetEnvironmentVariables().Keys) { if ("$name" -match '^(COR_|COMPlus_)') { exit 123 } }
  $user = [Microsoft.Win32.Registry]::CurrentUser
  $keys = @('Environment', 'Volatile Environment')
  $volatile = $user.OpenSubKey('Volatile Environment')
  if ($volatile) { foreach ($k in $volatile.GetSubKeyNames()) { $keys += 'Volatile Environment\' + $k }; $volatile.Dispose() }
  foreach ($k in $keys) {
    $key = $user.OpenSubKey($k)
    if (-not $key) { continue }
    foreach ($name in $key.GetValueNames()) { if ($name -match '^(SystemRoot|windir|COR_.+|COMPlus_.+)$') { exit 123 } }
    $key.Dispose()
  }
  for ($up = [IO.DirectoryInfo]::new($programData); $up; $up = $up.Parent) { if ($up.Attributes -band $link) { exit 121 } }
  if (-not (Guarded $programData $strongHere) -or -not (Guarded $root $strongRoot)) { exit 121 }
  $launch = [IO.Path]::Combine($programData, 'lmice-launch-' + $Id)
  if (-not [string]::Equals($PSCommandPath, [IO.Path]::Combine($launch, 'launch.ps1'), [StringComparison]::OrdinalIgnoreCase) -or -not [string]::Equals($Steps, [IO.Path]::Combine($launch, 'steps.ps1'), [StringComparison]::OrdinalIgnoreCase)) { exit 121 }
  if ([IO.File]::GetAttributes($launch) -band $link) { exit 121 }
  $dir = [IO.Path]::Combine($programData, 'lmice-elevated-' + $Id)
  if ([IO.Directory]::Exists($dir) -or [IO.File]::Exists($dir)) { exit 121 }
  $made = [Security.AccessControl.DirectorySecurity]::new()
  $made.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
  $null = [IO.Directory]::CreateDirectory($dir, $made)
  if (([IO.File]::GetAttributes($dir) -band $link) -or -not (AdminOnly $dir)) { exit 121 }
  $ours = $true
  $bytes = [IO.File]::ReadAllBytes($Steps)
  $sum = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
  if ($sum -ne $Want) { exit 120 }
  $copy = [IO.Path]::Combine($dir, 'steps.ps1')
  [IO.File]::WriteAllBytes($copy, $bytes)
  $start = [Diagnostics.ProcessStartInfo]::new($windowsSystem + '\WindowsPowerShell\v1.0\powershell.exe', '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "' + $copy + '"')
  $start.UseShellExecute = $false
  $start.CreateNoWindow = $true
  $start.RedirectStandardOutput = $true
  $run = [Diagnostics.Process]::Start($start)
  $said = [Text.Encoding]::UTF8.GetBytes($run.StandardOutput.ReadToEnd())
  $run.WaitForExit()
  try {
    $answer = [IO.FileStream]::new([IO.Path]::Combine($launch, 'answer.txt'), [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
    try { $answer.SetLength(0); $answer.Write($said, 0, $said.Length) } finally { $answer.Dispose() }
  } catch { }
  exit $run.ExitCode
} catch {
  exit 122
} finally {
  if ($copy) { try { [IO.File]::Delete($copy) } catch { } }
  if ($ours) { try { [IO.Directory]::Delete($dir) } catch { } }
  if ($launch -and [IO.Directory]::Exists($launch) -and -not ([IO.File]::GetAttributes($launch) -band $link)) {
    try {
      $acl = [IO.Directory]::GetAccessControl($launch)
      # Only to the account that owns the folder: where an administrator's
      # PowerShell made it (-Already) its owner is Administrators, and a
      # right given to the account's own SID would let a filtered token of
      # it swap the folder under the elevated delete that follows.
      if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $Reader) { throw 'not the account''s folder' }
      $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($Reader), [Security.AccessControl.FileSystemRights]0x10040, [Security.AccessControl.InheritanceFlags]::None, [Security.AccessControl.PropagationFlags]::None, $allow))
      [IO.Directory]::SetAccessControl($launch, $acl)
    } catch { }
  }
}
'@
  # Start-LmiceElevated makes lmice-launch-ID with the steps (Text), the
  # launcher and the answer file, and starts the launcher as administrator:
  # through Windows' prompt, or where this PowerShell is an administrator's
  # already (Already) without one. Answer: the steps' output is read back.
  # It returns the run, for Complete-LmiceElevated.
  function Start-LmiceElevated([string]$Text, [switch]$Answer, [switch]$Already) {
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { throw 'PowerShell here is held to Constrained Language Mode, which refuses what makes and checks the steps lmice hands an administrator' }
    $run = [pscustomobject]@{ Id = [Guid]::NewGuid().ToString('N'); Work = $null; Said = $null; Answer = [bool]$Answer; Process = $null }
    try {
      $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
      for ($up = [IO.DirectoryInfo]::new($windowsProgramData); $up; $up = $up.Parent) {
        if ($up.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$($up.FullName) is a link: nothing was run as administrator" }
      }
      $work = [IO.Path]::Combine($windowsProgramData, 'lmice-launch-' + $run.Id)
      if ([IO.Directory]::Exists($work) -or [IO.File]::Exists($work)) { throw "$work is there already: nothing was run as administrator" }
      # Read back as .NET writes it, in canonical order (OWNER RIGHTS, which
      # is not inherited, first: seen as a standard account in Windows
      # Sandbox, 2026-12-08), not as the line below spells it.
      $access = 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200ab;;;OW)'
      $folder = [Security.AccessControl.DirectorySecurity]::new()
      $folder.SetSecurityDescriptorSddlForm($access)
      $null = [IO.Directory]::CreateDirectory($work, $folder)
      $run.Work = $work
      $acl = [IO.Directory]::GetAccessControl($work)
      # An administrator's PowerShell (Already) makes what is owned by
      # Administrators, not by its account; taken as made only when this
      # PowerShell is an administrator's indeed.
      $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
      $mine = $owner -eq $me
      if (-not $mine -and $Already -and $owner -eq 'S-1-5-32-544') { $mine = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
      if (([IO.File]::GetAttributes($work) -band [IO.FileAttributes]::ReparsePoint) -or -not $mine -or $acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access) -ne $folder.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access)) { throw "$work is not as this PowerShell made it (owner $($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value), permissions $($acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access))): nothing was run as administrator" }
      $file = [Security.AccessControl.FileSecurity]::new()
      $file.SetSecurityDescriptorSddlForm('D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;OW)')
      $rights = [Security.AccessControl.FileSystemRights]([int][Security.AccessControl.FileSystemRights]::Read -bor [int][Security.AccessControl.FileSystemRights]::Write)
      $utf8 = [Text.UTF8Encoding]::new($true)
      $sum = ''
      foreach ($part in @(@('steps.ps1', $Text), @('launch.ps1', $lmiceLauncher), @('answer.txt', $null))) {
        $path = [IO.Path]::Combine($work, $part[0])
        $bytes = [byte[]]@()
        if ($null -ne $part[1]) { $bytes = [byte[]]($utf8.GetPreamble() + $utf8.GetBytes($part[1])) }
        $made = [IO.FileStream]::new($path, [IO.FileMode]::CreateNew, $rights, [IO.FileShare]::ReadWrite, 4096, [IO.FileOptions]::None, $file)
        if ($part[0] -eq 'answer.txt') { $run.Said = $made; continue }
        try { $made.Write($bytes, 0, $bytes.Length) } finally { $made.Dispose() }
        $read = [IO.File]::ReadAllBytes($path)
        if ($read.Length -ne $bytes.Length -or [Text.Encoding]::UTF8.GetString($read) -cne [Text.Encoding]::UTF8.GetString($bytes)) { throw "$path changed after it was written: nothing was run as administrator" }
        if ($part[0] -eq 'steps.ps1') { $sum = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($bytes)).Replace('-', '').ToLowerInvariant() }
      }
      $arguments = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', "`"$($run.Work)\launch.ps1`"", "`"$($run.Work)\steps.ps1`"", $sum, $run.Id, $me)
      if ($Already) { $run.Process = Start-Process -FilePath $windowsPowerShell -PassThru -WindowStyle Hidden -ArgumentList $arguments -ErrorAction Stop }
      else { $run.Process = Start-Process -FilePath $windowsPowerShell -Verb RunAs -PassThru -WindowStyle Hidden -ArgumentList $arguments -ErrorAction Stop }
    } catch {
      $null = Complete-LmiceElevated $run
      throw
    }
    $run
  }
  # Complete-LmiceElevated waits for the run's launcher, says what came of
  # it (the steps' exit code, why nothing ran where the launcher refused, and
  # the answer, read through the handle kept on it) and removes the run's
  # folder, which the launcher let this account remove once it ran (a folder
  # of a prompt that was refused stays).
  function Complete-LmiceElevated($run) {
    $code = $null
    $why = ''
    $lines = @()
    try {
      if ($run.Process) {
        $run.Process.WaitForExit()
        $code = $run.Process.ExitCode
        if ($code -eq 120) { $why = "the steps as administrator were not what this PowerShell wrote: nothing was run as administrator" }
        elseif ($code -eq 121) { $why = "ProgramData, the folder of this run in it, or the launcher's place is not as lmice made it (a link, or an account that may remove, rename or re-own what is in it): nothing was run as administrator" }
        elseif ($code -eq 122) { $why = 'the administrator PowerShell could not run its checked copy of the steps' }
        elseif ($code -eq 123) { $why = "as administrator, the account's environment held Windows' own folder named again or a .NET setting ($(@(Get-LmiceUnsafeEnvironment) -join ', ')): nothing was run as administrator. Remove each in your own terminal (reg delete `"KEY`" /v NAME /f), sign out and in again" }
        if ($run.Said -and $run.Answer -and @(120, 121, 122, 123) -notcontains $code) {
          $run.Said.Position = 0
          $text = [IO.StreamReader]::new($run.Said, [Text.Encoding]::UTF8, $true, 4096, $true).ReadToEnd()
          $lines = @($text -split "`r?`n" | Where-Object { $_ -ne '' })
        }
      }
    } finally {
      if ($run.Said) { $run.Said.Dispose() }
      if ($run.Work) { try { [IO.Directory]::Delete($run.Work, $true) } catch { } }
    }
    [pscustomobject]@{ Code = $code; Why = $why; Lines = $lines }
  }
  # lmice-elevated end
  # Get-LmiceUnsafeWords: why the administrator's step was not asked for, and
  # the command that removes each value Get-LmiceUnsafeEnvironment named.
  function Get-LmiceUnsafeWords($unsafe) {
    $remove = @($unsafe | ForEach-Object { "reg delete `"$(Split-Path $_)`" /v $(Split-Path $_ -Leaf) /f" }) -join '; '
    "your account's environment holds $($unsafe -join ', '), which Windows hands a PowerShell run as administrator and which could make it load a program of your account's; nothing was run as administrator. Remove each in your own terminal ($remove), sign out and in again, then run the line again"
  }
  $base = '@LMICE_BASE@'
  if ($env:LMICE_BASE) { $base = $env:LMICE_BASE }
  $base = $base.TrimEnd('/')
  # github begin
  # From a private GitHub releases repository instead of an install site (a
  # fleet that cannot reach another fleet's install site):
  # OWNER/NAME, written in by lmice tools update (lmicego/windowsupdate.go)
  # or $env:LMICE_GITHUB_RELEASES. Its token is
  # %USERPROFILE%\.config\linuxmice\github-releases-token, where
  # $env:LMICE_GITHUB_TOKEN is kept once for the updates; never shown, and
  # sent only to that repository's own addresses on GitHub's API (Windows
  # drops it when GitHub hands a download on to its storage). Only lmice is
  # installed that way, kept on its own; the checks are a site's.
  $gh = '@LMICE_GITHUB@'
  if ($env:LMICE_GITHUB_RELEASES) { $gh = "$env:LMICE_GITHUB_RELEASES" }
  if ($gh -cnotmatch '^[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}/[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}$') {
    if ($env:LMICE_GITHUB_RELEASES) {
      Write-Host "lmice install: LMICE_GITHUB_RELEASES is not OWNER/NAME: $gh; nothing was installed."
      return
    }
    $gh = ''
  }
  $ghApi = 'https://api.github.com'
  if ($env:LMICE_GITHUB_API) { $ghApi = "$env:LMICE_GITHUB_API".TrimEnd('/') }
  if ($gh -and $ghApi -notmatch '^https?://[A-Za-z0-9._~:/%+@=-]+$') {
    Write-Host "lmice install: LMICE_GITHUB_API is not a plain web address: $ghApi; nothing was installed."
    return
  }
  $ghToken = ''
  $ghAssets = @{}
  # Read-GitHubToken: LMICE_GITHUB_TOKEN, or the token file. A token given
  # now is kept in that file for the updates only once GitHub has answered
  # with it (Save-GitHubToken), as install.sh does: one that cannot read the
  # repository is never left behind.
  $ghTokenFile = Join-Path $env:USERPROFILE '.config\linuxmice\github-releases-token'
  function Read-GitHubToken {
    if ($env:LMICE_GITHUB_TOKEN) { return "$env:LMICE_GITHUB_TOKEN".Trim() }
    "$(Get-Content -LiteralPath $ghTokenFile -TotalCount 1 -ErrorAction SilentlyContinue)".Trim()
  }
  function Save-GitHubToken {
    if (-not $env:LMICE_GITHUB_TOKEN) { return }
    New-Item -ItemType Directory -Force (Split-Path $ghTokenFile) | Out-Null
    Set-Content -LiteralPath $ghTokenFile -Value "$env:LMICE_GITHUB_TOKEN".Trim() -Encoding ascii -NoNewline
  }
  # GitHub-Refused ERROR: why GitHub's answer stopped the line, and the next
  # step (a private repository the token cannot see answers 404, not 403).
  function GitHub-Refused($err) {
    $code = 0
    try { $code = [int]$err.Exception.Response.StatusCode } catch { }
    $hasToken = [bool](Read-GitHubToken)
    if (-not $hasToken) {
      switch ($code) {
        401 { return "GitHub answered 401 for $gh without a token: it is private, or not there. A private releases repository needs a token with read access to its contents: in $ghTokenFile, or given once as `$env:LMICE_GITHUB_TOKEN (lmice tools update --token-stdin keeps one there without showing it)" }
        404 { return "GitHub answered 404 for $gh without a token: it is private, or not there. A private releases repository needs a token with read access to its contents: in $ghTokenFile, or given once as `$env:LMICE_GITHUB_TOKEN (lmice tools update --token-stdin keeps one there without showing it)" }
        403 { return "GitHub answered 403 for $gh without a token: the rate limit for reading without one (60 an hour from one address); wait an hour, or give a token" }
        429 { return "GitHub answered 429 for $gh without a token: the rate limit for reading without one (60 an hour from one address); wait an hour, or give a token" }
      }
    }
    $kept = "the token in $ghTokenFile"
    if ($env:LMICE_GITHUB_TOKEN) { $kept = 'the token given (nothing of it was kept)' }
    switch ($code) {
      401 { "GitHub refused $kept`: 401 Bad credentials (mistyped, expired or revoked). Make a new fine-grained token for $gh alone (Contents: Read-only) and run the line again with it" }
      403 { "GitHub answered 403 for $gh with $kept`: its rate limit (wait an hour) or a token without Contents read access to that repository" }
      404 { "GitHub answered 404 for $gh with $kept`: the token cannot see that repository. A fine-grained token names it under Repository access (Only select repositories, not Public repositories), made with the account that owns it as Resource owner; edit the token on github.com (Settings, Developer settings) or make a new one" }
      default { "could not read the releases of $gh ($($err.Exception.Message)): check $kept (read access to that repository's contents) and that this PC reaches $ghApi" }
    }
  }
  # Read-GitHubLmice TOKEN TARGET [TOOL]: the repository's lmice builds (or
  # TOOL's, a product beside it) for this PC, each
  # file's asset address kept in $ghAssets (only this repository's own on
  # this API), and the newest version with all three files: the newest
  # published (created_at is the tag's commit date, one date for every
  # release of a builds-only repository), by day or semver when GitHub gives none.
  function Read-GitHubLmice([string]$token, [string]$target, [string]$tool = 'lmice') {
    $prefix = "$ghApi/repos/$gh/releases/assets/"
    $order = @()
    $when = @{}
    $headers = @{ Accept = 'application/vnd.github+json' }
    if ($token) { $headers['Authorization'] = "Bearer $token" }
    for ($page = 1; $page -le 10; $page++) {
      $got = @(Invoke-RestMethod -UseBasicParsing -Uri "$ghApi/repos/$gh/releases?per_page=100&page=$page" -Headers $headers -ErrorAction Stop | ForEach-Object { $_ })
      if ($got.Count -eq 0) { break }
      foreach ($r in $got) {
        foreach ($a in @($r.assets | ForEach-Object { $_ })) {
          $n = "$($a.name)"
          $u = "$($a.url)"
          if ($n -notmatch "^$tool-([0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9a-f]{1,40}|[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z][0-9A-Za-z.-]{0,31})?)-$target\.tar\.gz(\.sha256(\.minisig)?)?$") { continue }
          $v = $Matches[1]
          if ($u.StartsWith($prefix) -and $u.Substring($prefix.Length) -match '^[0-9]+$') {
            $ghAssets[$n] = $u
            if ($order -notcontains $v) { $order += $v }
            # ConvertFrom-Json may give a date: written back in one sortable form.
            $p = $r.published_at
            if ($p -is [datetime]) { $p = $p.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") }
            if ("$p") { $when[$v] = "$p" }
            elseif ($v -match '^([0-9]{4}\.[0-9]{2}\.[0-9]{2})-') { $when[$v] = $Matches[1].Replace('.', '-') }
            elseif ($v -match '^([0-9]+)\.([0-9]+)\.([0-9]+)') { $when[$v] = ('0000000000' + $Matches[1]).Substring($Matches[1].Length) + '.' + ('0000000000' + $Matches[2]).Substring($Matches[2].Length) + '.' + ('0000000000' + $Matches[3]).Substring($Matches[3].Length) }
            else { $when[$v] = $v }
          }
        }
      }
    }
    $newest = ''
    foreach ($v in $order) {
      $f = "$tool-$v-$target.tar.gz"
      if (-not ($ghAssets[$f] -and $ghAssets["$f.sha256"] -and $ghAssets["$f.sha256.minisig"])) { continue }
      if (-not $newest -or [string]::CompareOrdinal($when[$v], $when[$newest]) -gt 0) { $newest = $v }
    }
    $newest
  }
  # github end
  if (-not $gh -and $base -notmatch '^(https?|file)://[A-Za-z0-9._~:/%+@=-]+$') {
    Write-Host 'lmice install: this copy of install.ps1 does not know where the lmice builds are; set $env:LMICE_BASE to the address and run it again.'
    return
  }
  # A build made on this PC from its own checkout (lmice tools update
  # --from-source, lmicego/windowsbuild.go): lmice.exe lays it out as a site
  # in a folder, reads it from there (file://) and sets LMICE_LOCAL_BUILD. It
  # has a checksum and no release signature, which only the release key's
  # holder makes; no build from a site or GitHub is ever installed without one.
  $localBuild = $env:LMICE_LOCAL_BUILD -eq '1' -and -not $gh -and $base -like 'file://*'
  # The minisign public key lmice's releases are signed with (ADR 0060), the
  # same as install.sh's.
  $key = '@LMICE_KEY@'
  # Run from a clone as it is (Get-Content -Raw lmicego\install.ps1 | iex,
  # with LMICE_GITHUB_RELEASES), nothing was written in: lmice's release
  # key, the same as install.sh's (a test keeps the two equal).
  if ($key -like '@*@') { $key = 'RWTRwYXo5Cn3wlPNCldXWnkNV9rfGYkSD69a7oTj/51aNJ/TO9XgyP1B' }
  $controller = '@LMICE_CONTROLLER@'
  # From a clone, the reach ending reads the controller's name from the site.
  if ($controller -like '@*@') { $controller = 'the controller' }
  $ending = '@LMICE_ENDING@'
  # The fleet's own networks (its fleet file's [fleet] networks, written in
  # by the site build; the tailnet's 100.64.0.0/10 when it names none): the
  # reach and join endings take this PC's address on one of them, and
  # Windows' SSH server answers them only.
  $networks = @('@LMICE_NETWORKS@' -split ' ' | Where-Object { $_ -match '^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$' })
  if (-not $networks) { $networks = @('100.64.0.0/10') }
  # networks begin
  # How a message names them: the tailnet, or the fleet's WireGuard network.
  function Get-NetworksText([string[]]$nets) {
    (@($nets | ForEach-Object { if ($_ -eq '100.64.0.0/10') { "the tailnet ($_)" } else { "the fleet's WireGuard network $_" } })) -join ' or '
  }
  # This PC's first IPv4 address on one of them, in the list's order; plain
  # arithmetic on [long], so it runs where PowerShell is held to Constrained
  # Language Mode.
  function Get-FleetAddress([string[]]$nets, [string[]]$ips) {
    foreach ($n in $nets) {
      $p = @($n -split '/')
      $b = @($p[0] -split '\.')
      $size = [long]1
      for ($i = [int]$p[1]; $i -lt 32; $i++) { $size = $size * 2 }
      $y = [long]0
      for ($i = 0; $i -lt 4; $i++) { $y = $y * 256 + [long]$b[$i] }
      foreach ($ip in $ips) {
        $a = @("$ip" -split '\.')
        if ($a.Count -ne 4) { continue }
        $x = [long]0
        for ($i = 0; $i -lt 4; $i++) { $x = $x * 256 + [long]$a[$i] }
        if (($x - $x % $size) -eq ($y - $y % $size)) { return "$ip" }
      }
    }
    return ''
  }
  # networks end
  $networksText = Get-NetworksText $networks
  $standalone = $env:LMICE_STANDALONE -eq '1' -or $ending -eq 'solo'
  # The solo line keeps the PC on its own whatever the environment says: it
  # carries no fleet to reach or join.
  $reachEnding = $ending -eq 'reach' -or ($env:LMICE_REACH -eq '1' -and $ending -ne 'solo')
  # update: a roll (lmice tools roll lmice, lmice tools install lmice -d PC,
  # lmicego/windowsroll.go) runs this script over the PC's own SSH: what a
  # rerun of the line brings (lmice.exe, PATH, the Settings entry, gui.txt,
  # the Start entry) and nothing else: no products, no health, no ending;
  # its "lmice-update:" lines are the roll's answer.
  $update = $ending -eq 'update'
  # A join code (lmice fleet code), written in by the GUI when it serves this
  # script at /install/join/CODE.ps1; $env:LMICE_JOIN does the same. With
  # one, the join ending asks the GUI to join.
  $join = "$env:LMICE_JOIN"
  # '1' is its meaning from before join codes (join a managed PC anyway):
  # joining is the default, so it asks for nothing more.
  if ($join -eq '1' -or $ending -eq 'solo') { $join = '' }
  if ($join) {
    if ($join -cnotmatch '^[A-HJKMNP-Z2-9]{4}-[A-HJKMNP-Z2-9]{4}$') {
      Write-Host 'lmice install: LMICE_JOIN is not a join code (8 characters like K7QM-X2PA, from lmice fleet code); nothing was installed.'
      return
    }
    $standalone = $false
    $reachEnding = $false
  }
  # The products the site offers beside lmice, by name (none where the site
  # wrote none in).
  $offer = @('@LMICE_PRODUCTS@' -split ' ' | Where-Object { $_ -match '^[a-z0-9][a-z0-9-]{0,39}$' -and $_ -ne 'lmice' })
  # From GitHub: lmice alone, kept on its own (a join or reach goes to a
  # fleet's own install site, whose GUI takes the ask).
  if ($gh) {
    if ($join -or $reachEnding) {
      Write-Host "lmice install: a join or reach line comes from the fleet's own install site, not from GitHub $gh; nothing was installed."
      return
    }
    $offer = @()
    if (-not $update) { $standalone = $true }
  }
  # look begin
  # The look: a command centre's terminal of lmice's own, in the sixteen
  # colours every Windows console has. It adds lines around the messages and
  # never changes one, and adds none where NO_COLOR or LMICE_PLAIN is set or
  # the output goes to a file. Box and block characters are made from their
  # code points, so this file stays ASCII.
  $look = @{ Plain = [bool]($env:NO_COLOR -or $env:LMICE_PLAIN -or $Host.Name -like '*ISE*'); Phase = ''; No = 0; Busy = $false; Amber = 'DarkYellow' }
  if (-not $look.Plain) { try { $look.Plain = [bool][Console]::IsOutputRedirected } catch { $look.Plain = $true } }
  # Its lines are 78 columns: a narrower window would break them.
  try { $cols = $Host.UI.RawUI.WindowSize.Width; if ($cols -gt 0 -and $cols -lt 80) { $look.Plain = $true } } catch { }
  # Windows PowerShell's own blue window shows DarkYellow as its white text.
  if ("$($Host.UI.RawUI.BackgroundColor)" -eq 'DarkMagenta') { $look.Amber = 'Yellow' }
  # A command to copy stands out; its text is the same either way.
  $copy = @{}
  if (-not $look.Plain) { $copy = @{ ForegroundColor = 'Yellow' } }
  function Show-Stripe([string]$color) {
    if (-not $look.Plain) { Write-Host '  ' -NoNewline; Write-Host (' // ' * 19) -ForegroundColor Black -BackgroundColor $color }
  }
  function Show-Panel([string[]]$lines, [string]$color) {
    if ($look.Plain) { return }
    $w = 72
    foreach ($l in $lines) { if ($l.Length -gt $w) { $w = $l.Length } }
    Write-Host ('  ' + [char]0x2554 + ("$([char]0x2550)" * ($w + 2)) + [char]0x2557) -ForegroundColor Magenta
    foreach ($l in $lines) {
      Write-Host ('  ' + [char]0x2551 + ' ') -ForegroundColor Magenta -NoNewline
      Write-Host $l.PadRight($w) -ForegroundColor $color -NoNewline
      Write-Host (' ' + [char]0x2551) -ForegroundColor Magenta
    }
    Write-Host ('  ' + [char]0x255A + ("$([char]0x2550)" * ($w + 2)) + [char]0x255D) -ForegroundColor Magenta
  }
  # [PHASE n] NAME ....... STATUS, for the phase begun ($look.Phase = NAME)
  # or the one named; a phase begun and never shown failed (finally, below).
  function Show-Phase([string]$status = 'OK', [string]$what = $look.Phase) {
    $look.Phase = ''
    if ($look.Plain) { return }
    $look.No = $look.No + 1
    $tag = "  [PHASE $($look.No)] "
    $dots = 76 - $tag.Length - $what.Length - $status.Length
    if ($dots -lt 3) { $dots = 3 }
    $color = $look.Amber
    if ($status -eq 'OK') { $color = 'Green' } elseif ($status -eq 'FAIL') { $color = 'Red' }
    Write-Host $tag -ForegroundColor Magenta -NoNewline
    Write-Host "$what " -ForegroundColor $look.Amber -NoNewline
    Write-Host ('.' * $dots) -ForegroundColor DarkGray -NoNewline
    Write-Host " $status" -ForegroundColor $color
  }
  # One line rewritten in place while something runs; an empty one clears it.
  function Show-Busy([string]$text) {
    if ($look.Plain) { return }
    if ($text.Length -gt 78) { $text = $text.Substring(0, 78) }
    Write-Host ("`r" + $text.PadRight(78) + "`r") -ForegroundColor $look.Amber -NoNewline
    $look.Busy = $text -ne ''
  }
  if (-not $look.Plain) {
    $mode = 'JOIN'
    if ($reachEnding) { $mode = 'REACH, ONE WAY' } elseif ($standalone) { $mode = 'SOLO' }
    Write-Host ''
    Show-Stripe $look.Amber
    Write-Host ''
    foreach ($row in '        ##       ###    ###  ##   ######  #######', '       ##       ####  ####  ##  ##       ##', '      ##       ## #### ##  ##  ##       #####', '     ##       ##  ##  ##  ##  ##       ##', '    ######## ##      ##  ##   ######  #######') {
      Write-Host $row.Replace('#', "$([char]0x2588)") -ForegroundColor $look.Amber
    }
    Write-Host ('    ' + ("$([char]0x2593)" * 16) + ("$([char]0x2592)" * 16) + ("$([char]0x2591)" * 16)) -ForegroundColor Magenta
    Write-Host ''
    $head = "LMICE FLEET LINK // UNIT $("$env:COMPUTERNAME".ToUpper()) // CONTROLLER $($controller.ToUpper())"
    if ($standalone) { $head = "LMICE // UNIT $("$env:COMPUTERNAME".ToUpper()) // ON ITS OWN" }
    Show-Panel @($head, "MODE $mode // NATIVE WINDOWS BUILD") $look.Amber
    Show-Stripe $look.Amber
    Write-Host ''
  }
  # look end
  # A PC an organisation manages (an MDM enrollment such as Intune, a work
  # or school directory, a domain) gets lmice like any other: lmice works
  # alongside its management, never against it. It is only said, so the person knows lmice reads the
  # organisation's settings as the organisation's and leaves those it
  # enforces alone. LMICE_MANAGED stands in for the signs in tests.
  # Windows writes enrollments of its own on a stock personal PC too, each
  # named '... Authority': 'Local Authority' and 'Cloud Authority'
  # (a PC with a Microsoft account only), 'Deploy Authority' after an
  # update. Only another provider is an organisation
  # (Intune's is 'MS DM Server').
  $managed = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' -ErrorAction SilentlyContinue | Where-Object { $p = "$((Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).ProviderID)"; $p -ne '' -and $p -notlike '* Authority' }).Count -gt 0
  if (Get-Command dsregcmd.exe -ErrorAction SilentlyContinue) {
    if (@(dsregcmd.exe /status 2>$null | Where-Object { $_ -match '^\s*(AzureAdJoined|DomainJoined)\s*:\s*YES' }).Count -gt 0) { $managed = $true }
  }
  if ($env:LMICE_MANAGED -eq '1') { $managed = $true }
  $name = "$env:COMPUTERNAME".ToLower()
  $target = 'windows-x86_64'
  if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
    Write-Host "lmice install: there is no lmice build for $env:PROCESSOR_ARCHITECTURE Windows yet, only for x86-64 (AMD64); nothing was installed."
    return
  }
  # Where the builds come from, as the messages name it.
  $where = $base
  if ($gh) { $where = "GitHub $gh" }
  if ($localBuild) { $where = "this PC's own build ($base)" }
  function Get-Site($path, $file) {
    if ($gh) {
      # From GitHub: a build's file by its name, at its own asset address.
      $u = $ghAssets[@("$path" -split '/')[-1]]
      if (-not $u) { return $false }
      $headers = @{ Accept = 'application/octet-stream' }
      if ($ghToken) { $headers['Authorization'] = "Bearer $ghToken" }
      try { Invoke-WebRequest -UseBasicParsing -Uri $u -Headers $headers -OutFile $file -ErrorAction Stop; return $true } catch { return $false }
    }
    try { Invoke-WebRequest -UseBasicParsing -Uri "$base/$path" -OutFile $file -ErrorAction Stop; $true } catch { $false }
  }
  function Get-Said($exe) {
    # A program Windows refuses to start (Smart App Control, AppLocker,
    # WDAC) throws rather than answers: its message is the answer.
    try { "$(& $exe --version 2>$null | Select-Object -First 1)".Trim() } catch { "$($_.Exception.Message)".Trim() }
  }
  # sigcheck begin
  # Test-Minisign KEY DATA SIGTEXT: lmice's release signature checked in
  # this PowerShell itself, for a PC with no lmice.exe yet and no
  # minisign.exe (a first install): minisign's format as lmice-go's
  # minisignVerify reads it (minisign.go), Ed25519 (RFC 8032) and BLAKE2b-512
  # (RFC 7693) over .NET's BigInteger, SHA-512 from .NET. Full Language Mode
  # only (Constrained has no SHA-512). The trusted comment, or a throw that
  # says why the signature is refused.
  $edP = [bigint]::Subtract([bigint]::Pow(2, 255), 19)
  $edL = [bigint]::Add([bigint]::Pow(2, 252), [bigint]::Parse('27742317777372353535851937790883648493'))
  function Get-LeInt([byte[]]$b) { [bigint]::new([byte[]](@($b) + @([byte]0))) }
  function Get-LeBytes([bigint]$n, [int]$size) {
    $raw = $n.ToByteArray(); $out = [byte[]]::new($size)
    for ($i = 0; $i -lt $size -and $i -lt $raw.Length; $i++) { $out[$i] = $raw[$i] }
    , $out
  }
  function EdM([bigint]$a) { $r = [bigint]::Remainder($a, $edP); if ($r.Sign -lt 0) { $r = [bigint]::Add($r, $edP) }; $r }
  function EdMul([bigint]$a, [bigint]$b) { EdM ([bigint]::Multiply($a, $b)) }
  function EdInv([bigint]$a) { [bigint]::ModPow($a, [bigint]::Subtract($edP, 2), $edP) }
  $edD = EdMul (EdM ([bigint]::Negate(121665))) (EdInv 121666)
  $edI = [bigint]::ModPow(2, [bigint]::Divide([bigint]::Subtract($edP, 1), 4), $edP)
  # A point is X, Y, Z, T (extended coordinates); one formula adds and doubles.
  function EdAdd($p, $q) {
    $a = EdMul ([bigint]::Subtract($p[1], $p[0])) ([bigint]::Subtract($q[1], $q[0]))
    $b = EdMul ([bigint]::Add($p[1], $p[0])) ([bigint]::Add($q[1], $q[0]))
    $c = EdMul (EdMul (EdMul 2 $edD) $p[3]) $q[3]
    $d = EdMul (EdMul 2 $p[2]) $q[2]
    $e = EdM ([bigint]::Subtract($b, $a)); $f = EdM ([bigint]::Subtract($d, $c))
    $g = EdM ([bigint]::Add($d, $c)); $h = EdM ([bigint]::Add($b, $a))
    , @((EdMul $e $f), (EdMul $g $h), (EdMul $f $g), (EdMul $e $h))
  }
  function EdTimes($pt, [bigint]$s) {
    $q = @([bigint]::Zero, [bigint]::One, [bigint]::One, [bigint]::Zero)
    $bits = Get-LeBytes $s 32
    for ($i = 255; $i -ge 0; $i--) {
      $q = EdAdd $q $q
      if ((($bits[$i -shr 3] -shr ($i -band 7)) -band 1) -eq 1) { $q = EdAdd $q $pt }
    }
    , $q
  }
  function EdEncode($pt) {
    $zi = EdInv $pt[2]
    $out = Get-LeBytes (EdMul $pt[1] $zi) 32
    if (-not (EdMul $pt[0] $zi).IsEven) { $out[31] = $out[31] -bor 0x80 }
    , $out
  }
  function EdDecode([byte[]]$b) {
    $c = [byte[]]$b.Clone()
    $sign = $c[31] -shr 7
    $c[31] = $c[31] -band 0x7f
    $y = Get-LeInt $c
    if ([bigint]::Compare($y, $edP) -ge 0) { throw 'not a curve point' }
    $y2 = EdMul $y $y
    $u = EdM ([bigint]::Subtract($y2, 1))
    $v = EdM ([bigint]::Add((EdMul $edD $y2), 1))
    $v3 = EdMul (EdMul $v $v) $v
    $v7 = EdMul (EdMul $v3 $v3) $v
    $x = EdMul (EdMul $u $v3) ([bigint]::ModPow((EdMul $u $v7), [bigint]::Divide([bigint]::Subtract($edP, 5), 8), $edP))
    $vx2 = EdMul $v (EdMul $x $x)
    if (-not $vx2.Equals($u)) {
      if ($vx2.Equals((EdM ([bigint]::Negate($u))))) { $x = EdMul $x $edI } else { throw 'not a curve point' }
    }
    if ($x.IsZero -and $sign -eq 1) { throw 'not a curve point' }
    if ([int](-not $x.IsEven) -ne $sign) { $x = EdM ([bigint]::Subtract($edP, $x)) }
    , @($x, $y, [bigint]::One, (EdMul $x $y))
  }
  $edB = EdDecode (Get-LeBytes (EdMul 4 (EdInv 5)) 32)
  function Test-Ed25519([byte[]]$pk, [byte[]]$msg, [byte[]]$sig) {
    $s = Get-LeInt ([byte[]]$sig[32..63])
    if ([bigint]::Compare($s, $edL) -ge 0) { return $false }
    try { $a = EdDecode $pk; $r = EdDecode ([byte[]]$sig[0..31]) } catch { return $false }
    $sha = [Security.Cryptography.SHA512]::Create()
    $h = [bigint]::Remainder((Get-LeInt $sha.ComputeHash([byte[]](@($sig[0..31]) + @($pk) + @($msg)))), $edL)
    $left = EdEncode (EdTimes $edB $s)
    $right = EdEncode (EdAdd $r (EdTimes $a $h))
    [Convert]::ToBase64String($left) -ceq [Convert]::ToBase64String($right)
  }
  function Get-Blake2b512([byte[]]$data) {
    $m64 = [bigint]::Subtract([bigint]::Pow(2, 64), 1)
    $iv = @('6a09e667f3bcc908', 'bb67ae8584caa73b', '3c6ef372fe94f82b', 'a54ff53a5f1d36f1', '510e527fade682d1', '9b05688c2b3e6c1f', '1f83d9abfb41bd6b', '5be0cd19137e2179') | ForEach-Object { [bigint]::Parse("0$_", [Globalization.NumberStyles]::AllowHexSpecifier) }
    $sigma = @('0123456789abcdef', 'ea489fd61c02b753', 'b8c052fdae367194', '7931dcbe265a40f8', '905724afe1bc683d', '2c6a0b834d75fe19', 'c51fed4a0763928b', 'db7ec13950f4862a', '6fe9b308c2d714a5', 'a2847615fb9e3cd0')
    $sigma += $sigma[0..1]
    $rounds = @(@(0, 4, 8, 12), @(1, 5, 9, 13), @(2, 6, 10, 14), @(3, 7, 11, 15), @(0, 5, 10, 15), @(1, 6, 11, 12), @(2, 7, 8, 13), @(3, 4, 9, 14))
    function Rot([bigint]$x, [int]$n) { [bigint]::op_BitwiseOr([bigint]::op_RightShift($x, $n), [bigint]::op_BitwiseAnd([bigint]::op_LeftShift($x, 64 - $n), $m64)) }
    function Add3($a, $b, $c) { [bigint]::op_BitwiseAnd([bigint]::Add([bigint]::Add($a, $b), $c), $m64) }
    $h = @($iv)
    $h[0] = [bigint]::op_ExclusiveOr($h[0], [bigint]0x01010040)
    $blocks = [Math]::Max(1, [Math]::Ceiling($data.Length / 128))
    for ($n = 0; $n -lt $blocks; $n++) {
      $block = [byte[]]::new(128)
      for ($i = 0; $i -lt 128 -and $n * 128 + $i -lt $data.Length; $i++) { $block[$i] = $data[$n * 128 + $i] }
      $last = $n -eq $blocks - 1
      $counter = [Math]::Min($data.Length, ($n + 1) * 128)
      $m = @(for ($i = 0; $i -lt 16; $i++) { Get-LeInt ([byte[]]$block[(8 * $i)..(8 * $i + 7)]) })
      $v = @($h) + @($iv)
      $v[12] = [bigint]::op_ExclusiveOr($v[12], [bigint]$counter)
      if ($last) { $v[14] = [bigint]::op_ExclusiveOr($v[14], $m64) }
      foreach ($s in $sigma) {
        for ($g = 0; $g -lt 8; $g++) {
          $a, $b, $c, $d = $rounds[$g]
          $x = $m[[Convert]::ToInt32($s[2 * $g], 16)]; $y = $m[[Convert]::ToInt32($s[2 * $g + 1], 16)]
          $v[$a] = Add3 $v[$a] $v[$b] $x; $v[$d] = Rot ([bigint]::op_ExclusiveOr($v[$d], $v[$a])) 32
          $v[$c] = Add3 $v[$c] $v[$d] 0; $v[$b] = Rot ([bigint]::op_ExclusiveOr($v[$b], $v[$c])) 24
          $v[$a] = Add3 $v[$a] $v[$b] $y; $v[$d] = Rot ([bigint]::op_ExclusiveOr($v[$d], $v[$a])) 16
          $v[$c] = Add3 $v[$c] $v[$d] 0; $v[$b] = Rot ([bigint]::op_ExclusiveOr($v[$b], $v[$c])) 63
        }
      }
      for ($i = 0; $i -lt 8; $i++) { $h[$i] = [bigint]::op_ExclusiveOr($h[$i], [bigint]::op_ExclusiveOr($v[$i], $v[$i + 8])) }
    }
    , [byte[]]@($h | ForEach-Object { Get-LeBytes $_ 8 } | ForEach-Object { $_ })
  }
  function Test-Minisign([string]$keyLine, [byte[]]$data, [string]$sigText) {
    $pk = [Convert]::FromBase64String($keyLine.Trim())
    if ($pk.Length -ne 42 -or $pk[0] -ne 0x45 -or $pk[1] -ne 0x64) { throw "the release key is not a minisign Ed25519 key" }
    $lines = @($sigText -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($lines.Count -lt 4 -or -not $lines[0].StartsWith('untrusted comment:')) { throw 'the signature file is not a minisign signature' }
    $raw = [Convert]::FromBase64String($lines[1])
    if ($raw.Length -ne 74) { throw 'the signature line is not a minisign signature' }
    if ([Convert]::ToBase64String([byte[]]$raw[2..9]) -cne [Convert]::ToBase64String([byte[]]$pk[2..9])) { throw "signed with another key than lmice's release key" }
    if ($raw[0] -ne 0x45) { throw "the signature's algorithm is not one minisign makes" }
    if ($raw[1] -eq 0x64) { throw "a legacy (not prehashed) minisign signature; lmice releases are signed prehashed" }
    if ($raw[1] -ne 0x44) { throw "the signature's algorithm is not one minisign makes" }
    $message = Get-Blake2b512 $data
    $pub = [byte[]]$pk[10..41]
    $sig = [byte[]]$raw[10..73]
    if (-not (Test-Ed25519 $pub $message $sig)) { throw 'the signature does not match the file' }
    if (-not $lines[2].StartsWith('trusted comment: ')) { throw 'the signature has no trusted comment' }
    $comment = $lines[2].Substring(17)
    $global = [Convert]::FromBase64String($lines[3])
    if ($global.Length -ne 64) { throw "the signature's global signature is not 64 bytes" }
    if (-not (Test-Ed25519 $pub ([byte[]](@($sig) + @([Text.Encoding]::UTF8.GetBytes($comment)))) $global)) { throw 'the trusted comment was changed' }
    $comment
  }
  # sigcheck end
  # Get-Build TOOL VERSION NOTHING: TOOL's build for this PC from BASE, its
  # checksum checked and its signature against lmice's release key where
  # (the lmice.exe in use, else minisign.exe, else this PowerShell; never
  # unchecked); the archive's path, or nothing after one
  # line saying why, ending in NOTHING (what was left uninstalled).
  function Get-Build([string]$tool, [string]$version, [string]$nothing) {
    $file = "$tool-$version-$target.tar.gz"
    $archive = Join-Path $work $file
    Write-Host "Downloading $tool $version for $target from $where"
    $parts = @('', '.sha256', '.sha256.minisig')
    if ($localBuild) { $parts = @('', '.sha256') }
    foreach ($part in $parts) {
      if (-not (Get-Site "$tool/$version/$file$part" "$archive$part")) {
        Write-Host "lmice install: could not download $file$part from $where; $nothing."
        return
      }
    }
    Show-Phase
    $look.Phase = 'CHECKSUM + SIGNATURE'
    $sum = @("$(Get-Content "$archive.sha256" -TotalCount 1)".Trim() -split '\s+')
    if ($sum.Count -ne 2 -or $sum[1] -ne $file -or $sum[0] -notmatch '^[0-9a-f]{64}$') {
      Write-Host "lmice install: the checksum file does not name $file with a checksum; $nothing."
      return
    }
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLower() -ne $sum[0]) {
      Write-Host "lmice install: $file does not match its checksum; $nothing."
      return
    }
    if ($localBuild) {
      Write-Host "Checksum checked; built on this PC from its own checkout, which lmice's release key does not sign."
      Show-Phase
      return $archive
    }
    # The signature: by the lmice.exe in use (lmice tools verify, in-process
    # with lmice's release key built in), else by minisign.exe on PATH, else
    # by this PowerShell (Test-Minisign); where none can (Constrained
    # Language Mode, nothing installed yet) nothing is installed. An older
    # lmice.exe, without that word, answers no report.
    $verdict = ''
    $inUse = Join-Path (Join-Path $env:USERPROFILE '.lmice') 'lmice.exe'
    if (-not (Test-Path -LiteralPath $inUse)) { $inUse = Join-Path (Join-Path $env:LOCALAPPDATA 'lmice') 'lmice.exe' }
    if (Test-Path -LiteralPath $inUse) {
      $said = ''
      try { $said = & $inUse tools verify $archive -o json 2>$null | Out-String } catch { $said = '' }
      if ($said -match '"schema_version":\s*"linuxmice\.tools\.verify\.v1"') {
        if ($said -match '"checked":\s*"ok"') { $verdict = 'ok' }
        elseif ($said -match '"checked":\s*"refused"') {
          $why = ''
          if ($said -match '"detail":\s*"([^"]*)"') { $why = $Matches[1] }
          Write-Host "lmice install: the lmice.exe in use refused the signature of ${file} ($why); $nothing."
          return
        }
      }
    }
    $minisign = Get-Command minisign -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($verdict -eq 'ok') {
      Write-Host "Signature and checksum checked (lmice's release key, by the lmice.exe in use)."
      Show-Phase
    } elseif ($minisign) {
      $said = & $minisign.Source -V -P $key -m "$archive.sha256" -x "$archive.sha256.minisig" 2>&1 | Out-String
      if ($LASTEXITCODE -ne 0) {
        Write-Host "lmice install: the signature of $file is not lmice's release key's (minisign: $(($said.Trim() -split "`n" | Select-Object -Last 1).Trim())); $nothing."
        return
      }
      if (-not $said.Contains("Trusted comment: lmice release $file")) {
        Write-Host "lmice install: the signature is for another file than $file; $nothing."
        return
      }
      Write-Host "Signature and checksum checked (lmice's release key, with $($minisign.Source))."
      Show-Phase
    } elseif ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage') {
      # No lmice.exe and no minisign.exe here (a first install): this
      # PowerShell checks it itself (Test-Minisign). Nothing is installed
      # unchecked, from the install site or GitHub alike.
      Show-Busy 'Checking the signature in PowerShell (a few seconds)'
      try {
        $comment = Test-Minisign $key ([IO.File]::ReadAllBytes("$archive.sha256")) ([IO.File]::ReadAllText("$archive.sha256.minisig"))
      } catch {
        Show-Busy ''
        Write-Host "lmice install: the signature of $file is not lmice's release key's ($($_.Exception.Message)); $nothing."
        return
      }
      Show-Busy ''
      if ($comment -cne "lmice release $file") {
        Write-Host "lmice install: the signature is for another file than $file; $nothing."
        return
      }
      Write-Host "Signature and checksum checked (lmice's release key, by this PowerShell)."
      Show-Phase
    } else {
      Write-Host "lmice install: the signature of $file could not be checked on this PC: this PowerShell runs in $($ExecutionContext.SessionState.LanguageMode) mode, which cannot check it, no lmice.exe is here yet and minisign.exe is not on PATH. Put minisign.exe on PATH (jedisct1.github.io/minisign) and run the line again; $nothing."
      return
    }
    $archive
  }
  # Read-Product NAME: BASE/NAME/latest read (from GitHub: the repository's
  # newest signed build of NAME for this PC); 'here' when it has a build for
  # this PC, 'none' when not, 'unread' when it cannot be read.
  function Read-Product([string]$p) {
    if ($gh) {
      $v = ''
      try { $v = Read-GitHubLmice $ghToken $target $p } catch { return 'unread' }
      if (-not $v) { return 'none' }
      $productVersion[$p] = $v
      $productTargets[$p] = $target
      return 'here'
    }
    $f = Join-Path $work "$p.latest"
    if (-not (Get-Site "$p/latest" $f)) { return 'unread' }
    $l = @(Get-Content $f | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $v = "$($l | Select-Object -First 1)"
    if ($v -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$') { return 'unread' }
    $productVersion[$p] = $v
    $productTargets[$p] = @($l | Select-Object -Skip 1) -join ', '
    if (@($l | Select-Object -Skip 1) -contains $target) { return 'here' }
    'none'
  }
  # Test-Placed FOLDER: every program in FOLDER is beside lmice.exe already.
  function Test-Placed([string]$from) {
    $files = @(Get-ChildItem -Path $from -File -ErrorAction SilentlyContinue)
    if (-not $files) { return $false }
    foreach ($f in $files) {
      $to = Join-Path $dir $f.Name
      if (-not (Test-Path $to) -or (Get-FileHash -LiteralPath $to).Hash -ne (Get-FileHash -LiteralPath $f.FullName).Hash) { return $false }
    }
    $true
  }

  $work = Join-Path $env:TEMP "lmice-install-$(Get-Random)"
  New-Item -ItemType Directory -Force $work | Out-Null
  try {
    $look.Phase = 'DOWNLOAD'
    if ($gh) {
      $ghToken = Read-GitHubToken
      $version = ''
      try { $version = Read-GitHubLmice $ghToken $target } catch {
        Write-Host "lmice install: $(GitHub-Refused $_); nothing was installed."
        return
      }
      Save-GitHubToken
      if (-not $version) {
        Write-Host "lmice install: $gh holds no signed lmice build for Windows ($target); nothing was installed."
        return
      }
      $latest = @($version, $target)
      # Where it came from, as install.sh records it: lmice tools update and
      # lmice fleet standalone read it (github_releases), so a PC installed
      # from GitHub keeps updating from there.
      try {
        $ghRecord = Join-Path $env:USERPROFILE '.config\linuxmice\github-releases'
        New-Item -ItemType Directory -Force (Split-Path $ghRecord) | Out-Null
        Set-Content -LiteralPath $ghRecord -Value $gh -Encoding ascii -ErrorAction Stop
      } catch { }
    } elseif (-not (Get-Site 'lmice/latest' (Join-Path $work 'latest'))) {
      Write-Host "lmice install: could not read $base/lmice/latest; check that this PC reaches that address (on the fleet's network: is Tailscale signed in, or the fleet's WireGuard tunnel up, here?)."
      return
    } else {
      $latest = @(Get-Content (Join-Path $work 'latest') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    }
    $version = "$($latest | Select-Object -First 1)"
    $targets = @($latest | Select-Object -Skip 1)
    if ($version -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$') {
      Write-Host "lmice install: $base/lmice/latest does not name a version; nothing was installed."
      return
    }
    if ($targets -notcontains $target) {
      Write-Host "lmice install: there is no lmice build for Windows ($target) at $base yet, only for: $($targets -join ', '); nothing was installed."
      return
    }

    # Which products to add, before anything is downloaded: those
    # $env:LMICE_WITH names, else in a console the ones picked from what
    # this site offers for this PC; none otherwise, and then nothing is read
    # from the site for them.
    $picked = @()
    $productVersion = @{}
    $productTargets = @{}
    if ($update) {
      # An update (a roll, lmice tools update) brings the products already
      # installed beside lmice.exe (products\NAME), those a roll names
      # (written in as the offer) and those LMICE_WITH names, each its newest
      # build for this PC: a product reaches a PC and keeps up as lmice.exe
      # does. One the site or the repository has no build of is said and
      # left as it is.
      $want = @()
      $want += @(Get-ChildItem -Path (Join-Path $env:USERPROFILE '.lmice\products'), (Join-Path $env:LOCALAPPDATA 'lmice\products') -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.Name } | Select-Object -Unique)
      $want += $offer
      $want += @("$env:LMICE_WITH" -split '[,\s]+' | Where-Object { $_ })
      foreach ($p in $want) {
        if ($p -notmatch '^[a-z0-9][a-z0-9-]{0,39}$' -or $p -eq 'lmice' -or $picked -contains $p) { continue }
        $found = Read-Product $p
        if ($found -eq 'here') { $picked += $p }
        else { Write-Host "lmice-update: product $p $found" }
      }
    } elseif ($env:LMICE_WITH) {
      foreach ($p in @("$env:LMICE_WITH" -split '[,\s]+' | Where-Object { $_ })) {
        if ($p -notmatch '^[a-z0-9][a-z0-9-]{0,39}$' -or $offer -notcontains $p) {
          $offers = 'nothing beside lmice'
          if ($offer) { $offers = $offer -join ', ' }
          Write-Host "$p is not offered on this install site (it offers: $offers); skipped."
          continue
        }
        if ($picked -contains $p) { continue }
        $found = Read-Product $p
        if ($found -eq 'here') { $picked += $p }
        elseif ($found -eq 'none') { Write-Host "$p has no build for $target, only for: $($productTargets[$p]); skipped." }
        else { Write-Host "Could not read $base/$p/latest; $p skipped." }
      }
    } elseif ($offer) {
      $ask = $false
      try { $ask = -not [Console]::IsInputRedirected -and -not [Console]::IsOutputRedirected } catch { $ask = $false }
      if ($ask) {
        $here = @($offer | Where-Object { (Read-Product $_) -eq 'here' })
        if ($here) {
          Write-Host "This site also offers, each a product of its own with its own signed release for ${target}: $($here -join ', ')"
          $answer = ''
          try { $answer = "$(Read-Host 'Add which of them beside lmice? Their names, or Enter for none')" } catch { $answer = '' }
          foreach ($p in @($answer -split '[,\s]+' | Where-Object { $_ })) {
            if ($here -contains $p) { if ($picked -notcontains $p) { $picked += $p } }
            else { Write-Host "$p is not offered here; skipped." }
          }
        }
      }
    }

    $dir = Join-Path $env:USERPROFILE '.lmice'
    $exe = Join-Path $dir 'lmice.exe'
    # The folder an install before put lmice in (see the top): copied here
    # once, everything in it (its versions, products, gui.txt, uninstaller),
    # so this run updates it in its new place; the old one stays until it is
    # renamed below, once nothing runs from it.
    $oldDir = Join-Path $env:LOCALAPPDATA 'lmice'
    if ($env:LOCALAPPDATA -and -not (Test-Path -LiteralPath $exe) -and (Test-Path -LiteralPath (Join-Path $oldDir 'lmice.exe'))) {
      try {
        New-Item -ItemType Directory -Force $dir | Out-Null
        Get-ChildItem -LiteralPath $oldDir -Force | Copy-Item -Destination $dir -Recurse -Force -ErrorAction Stop
        Write-Host "lmice moves from $oldDir to $dir (Windows hides a new file a packaged app writes under AppData)."
      } catch {
        Write-Host "Could not copy $oldDir to ${dir} ($($_.Exception.Message)); lmice is installed there anew."
      }
    }
    # Windows' own tar.exe: a GNU tar earlier on PATH (Git for Windows) reads C:\... as a host.
    $tar = $windowsSystem + '\tar.exe'
    if (-not (Test-Path $tar)) { $tar = 'tar' }
    # Install-Lmice BIN SHARE VERSION: a build that runs here made the
    # active lmice.exe, as install.sh does: each version in its own folder,
    # the three newest kept (the previous one is the way back). BIN is moved
    # into versions\VERSION; SHARE (the integrations' data, or nothing)
    # goes beside lmice.exe, where it reads it: share\linuxmice\components.
    # True when the build runs as the active lmice.exe; false when Windows
    # refused it once in place, the previous lmice.exe put back and the
    # build kept aside in blocked\VERSION (with SHARE), as a build refused
    # in the download folder is.
    # $swap: why the last Install-Lmice could not put the build in place
    # (Error: lmice.exe could not be swapped, which is no refusal) or what
    # the build in place answered when Windows refused it (Said).
    $swap = @{ Error = ''; Said = '' }
    function Install-Lmice([string]$bin, [string]$share, [string]$v) {
      $swap.Error = ''
      $swap.Said = ''
      $versions = Join-Path $dir 'versions'
      $dest = Join-Path $versions $v
      New-Item -ItemType Directory -Force $versions | Out-Null
      if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
      Move-Item $bin $dest
      Copy-Item (Join-Path $dest 'lmice.exe') "$exe.new" -Force
      # A running lmice.exe cannot be replaced, but it can be moved aside, to
      # lmice.exe.old. One an earlier update left there goes first: deleted,
      # or, while it still runs (an MCP server, the link), renamed, which
      # Windows allows, and deleted by a later update (a leftover
      # lmice.exe.old once made every update fail to swap, which the roll took for
      # Smart App Control, and putting "the previous" back would have put
      # that older build in place).
      Get-ChildItem -LiteralPath $dir -Filter 'lmice.exe.old*' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
      if (Test-Path "$exe.old") { Rename-Item -LiteralPath "$exe.old" "lmice.exe.old-$(Get-Random)" -ErrorAction SilentlyContinue }
      $moved = $false
      try {
        if (Test-Path $exe) { Move-Item -Force $exe "$exe.old" -ErrorAction Stop; $moved = $true }
        Move-Item "$exe.new" $exe -ErrorAction Stop
      } catch {
        # Not a refusal: the lmice.exe in use stays (or comes back) and the
        # build waits in versions\VERSION for the next run.
        $swap.Error = "$($_.Exception.Message)".Trim()
        if ($moved -and -not (Test-Path $exe)) { Move-Item "$exe.old" $exe -ErrorAction SilentlyContinue }
        Remove-Item "$exe.new" -ErrorAction SilentlyContinue
        return $false
      }
      # Smart App Control may start a build from the download folder and
      # refuse the same file once it is in place (seen on a test PC: the
      # check before the move passed, then "An Application Control policy
      # has blocked this file" and no lmice at all): asked again here, a
      # refused one goes and the previous lmice.exe comes back.
      $said = Get-Said $exe
      if ($said -ne "lmice $v" -and (Test-Path "$exe.old")) {
        $swap.Said = $said
        Move-Item -Force "$exe.old" $exe
        $place = Join-Path $blocked $v
        New-Item -ItemType Directory -Force $blocked | Out-Null
        if (Test-Path (Join-Path $place 'lmice.exe')) {
          Remove-Item -Recurse -Force $dest
        } else {
          Remove-Item -Recurse -Force $place -ErrorAction SilentlyContinue
          Move-Item $dest $place
          # A build kept aside before keeps its first refusal's time.
          if (-not (Test-Path (Join-Path $place 'since.txt'))) { Set-Content -Encoding ascii -Path (Join-Path $place 'since.txt') -Value (Get-Date).ToString('yyyy-MM-dd HH:mm') }
        }
        if ($share -and (Test-Path $share) -and -not (Test-Path (Join-Path $place 'share'))) { Move-Item $share (Join-Path $place 'share') -ErrorAction SilentlyContinue }
        return $false
      }
      Remove-Item "$exe.old" -ErrorAction SilentlyContinue
      # The build's other programs (lmicew.exe, which lmice's tasks start
      # lmice.exe through with no window) go beside lmice.exe, a running one
      # moved aside as lmice.exe is; one that cannot be swapped stays as it
      # was, and the next update tries again.
      foreach ($prog in @(Get-ChildItem -LiteralPath $dest -File -Filter '*.exe' | Where-Object { $_.Name -ne 'lmice.exe' })) {
        $to = Join-Path $dir $prog.Name
        Get-ChildItem -LiteralPath $dir -Filter "$($prog.Name).old*" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath "$to.old") { Rename-Item -LiteralPath "$to.old" "$($prog.Name).old-$(Get-Random)" -ErrorAction SilentlyContinue }
        try {
          Copy-Item -LiteralPath $prog.FullName "$to.new" -Force -ErrorAction Stop
          if (Test-Path -LiteralPath $to) { Move-Item -Force -LiteralPath $to "$to.old" -ErrorAction Stop }
          Move-Item -LiteralPath "$to.new" $to -ErrorAction Stop
          Remove-Item -LiteralPath "$to.old" -ErrorAction SilentlyContinue
        } catch {
          Write-Host "Could not put $($prog.Name) beside lmice.exe ($("$($_.Exception.Message)".Trim())); the one there stays."
          if (-not (Test-Path -LiteralPath $to) -and (Test-Path -LiteralPath "$to.old")) { Move-Item -LiteralPath "$to.old" $to -ErrorAction SilentlyContinue }
          Remove-Item -LiteralPath "$to.new" -ErrorAction SilentlyContinue
        }
      }
      if ($share -and (Test-Path $share)) {
        $here = Join-Path $dir 'share'
        Remove-Item -Recurse -Force "$here.old" -ErrorAction SilentlyContinue
        if (Test-Path $here) { Move-Item $here "$here.old" }
        Move-Item $share $here
        Remove-Item -Recurse -Force "$here.old" -ErrorAction SilentlyContinue
      }
      Get-ChildItem $versions -Directory | Sort-Object LastWriteTime -Descending | Select-Object -Skip 3 | Where-Object { $_.FullName -ne $dest } | Remove-Item -Recurse -Force
      Remove-Item (Join-Path $dest 'since.txt') -ErrorAction SilentlyContinue
      Write-Host "Installed: $exe (lmice $v)"
      return $true
    }
    # Add-Product NAME: the product picked, installed as lmice.exe is: its
    # versions in products\NAME\VERSION (the three newest kept), its
    # programs beside lmice.exe (a running one moved aside, never
    # overwritten), so on the same PATH and taken off with lmice; checked as
    # lmice is (Get-Build). Its answer: current, installed or failed; in an
    # update also as a line, "lmice-update: product NAME STATE VERSION". A
    # refusal stops that product only.
    function Add-Product([string]$p) {
      $look.Phase = "DOWNLOAD $($p.ToUpper())"
      $pv = $productVersion[$p]
      $pdir = Join-Path (Join-Path $dir 'products') $p
      $pdest = Join-Path $pdir $pv
      $refused = "$p was not installed (lmice is)"
      if ($update) { $refused = "$p was not installed or replaced" }
      $state = 'failed'
      if ((Test-Path $pdest) -and (Test-Placed $pdest)) {
        Write-Host "$p $pv is already installed here ($target); nothing changed."
        Show-Phase 'CURRENT' "$($p.ToUpper()) $pv"
        $state = 'current'
      } else {
        $archive = Get-Build $p $pv $refused
        $programs = @()
        $clash = @()
        $untar = 1
        if ($archive) {
          $look.Phase = "INSTALL $($p.ToUpper())"
          $x = Join-Path $work "x-$p"
          New-Item -ItemType Directory -Force $x | Out-Null
          & $tar -xzf $archive -C $x | Out-Null
          $untar = $LASTEXITCODE
          $pbin = Join-Path $x 'bin'
          $programs = @(Get-ChildItem -Path $pbin -File -ErrorAction SilentlyContinue)
          $clash = @($programs | Where-Object { $_.Name -like 'lmice*' -or $_.Name -eq 'uninstall.ps1' })
          if ($untar -ne 0 -or -not $programs) {
            Write-Host "lmice install: the build of $p has no programs in bin (tar answered $untar); $refused."
          } elseif ($clash) {
            Write-Host "lmice install: the build of $p holds $($clash[0].Name), a name of lmice's own beside lmice.exe; $refused."
          }
        }
        if (-not $archive -or $untar -ne 0 -or -not $programs -or $clash) {
          Show-Phase 'FAIL'
        } else {
          New-Item -ItemType Directory -Force $pdir | Out-Null
          if (Test-Path $pdest) { Remove-Item -Recurse -Force $pdest }
          Move-Item $pbin $pdest
          foreach ($prog in @(Get-ChildItem -Path $pdest -File)) {
            $to = Join-Path $dir $prog.Name
            Copy-Item $prog.FullName "$to.new" -Force
            Remove-Item "$to.old" -ErrorAction SilentlyContinue
            if (Test-Path $to) { Move-Item -Force $to "$to.old" }
            Move-Item "$to.new" $to
            Remove-Item "$to.old" -ErrorAction SilentlyContinue
          }
          Get-ChildItem $pdir -Directory | Sort-Object LastWriteTime -Descending | Select-Object -Skip 3 | Where-Object { $_.FullName -ne $pdest } | Remove-Item -Recurse -Force
          Write-Host "Installed: $p $pv beside lmice.exe ($(@(Get-ChildItem -Path $pdest -File | ForEach-Object { $_.Name }) -join ', '))"
          Show-Phase
          $state = 'installed'
        }
      }
      if ($update) { Write-Host "lmice-update: product $p $state $pv" }
      $state
    }
    Remove-Item (Join-Path $dir 'lmice.exe.old') -ErrorAction SilentlyContinue
    # Builds Windows refused before (blocked\VERSION, two at most: the one
    # waiting longest and the newest) are tried once more when the site's
    # newest is refused too, the one waiting longest first. When the newest
    # runs they are not needed, and trying one still refused is one more
    # block and one more Windows notice. Smart App Control lets a build
    # through hours after its first block (blocked 06:45, the same file ran
    # 12:50), while each release is a new file, so keeping only the newest
    # restarted its clock at every roll (a build waiting three hours was
    # replaced by the next one) and a PC never caught up. One is
    # taken when it is newer than the lmice.exe in use (a later day, or the
    # same day and another build) and runs now; since.txt in its folder is
    # when it was first refused.
    $blocked = Join-Path $dir 'blocked'
    $running = ''
    $asideIn = ''
    if (Test-Path $exe) { $running = "$(Get-Said $exe)" -replace '^lmice ', '' }
    function Get-Since($folder) {
      $s = "$(Get-Content (Join-Path $folder.FullName 'since.txt') -TotalCount 1 -ErrorAction SilentlyContinue)".Trim()
      if ($s -match '^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}$') { return $s }
      $folder.LastWriteTime.ToString('yyyy-MM-dd HH:mm')
    }
    function Get-Kept {
      @(Get-ChildItem $blocked -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^([0-9]{4}\.[0-9]{2}\.[0-9]{2}-[A-Za-z0-9]+|[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z][0-9A-Za-z.-]{0,31})?)$' })
    }
    # NEWER A B: build A is newer than build B (or B is no build's version).
    function Test-Newer([string]$a, [string]$b) {
      if ($a -eq $b) { return $false }
      if ($a -match '^[0-9]{4}\.[0-9]{2}\.[0-9]{2}-' -and $b -match '^[0-9]{4}\.[0-9]{2}\.[0-9]{2}-') {
        return $a.Substring(0, 10) -ge $b.Substring(0, 10)
      }
      if ($a -match '^([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([0-9A-Za-z.-]+))?$' -and $b -match '^([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([0-9A-Za-z.-]+))?$') {
        $am = @($a -replace '-.*$', '' -split '\.'); $bm = @($b -replace '-.*$', '' -split '\.')
        for ($i = 0; $i -lt 3; $i++) { if ([int]$am[$i] -ne [int]$bm[$i]) { return [int]$am[$i] -gt [int]$bm[$i] } }
        $ap = ($a -split '-', 2)[1]; $bp = ($b -split '-', 2)[1]
        if (-not $ap -and $bp) { return $true }
        if ($ap -and -not $bp) { return $false }
        return [string]::CompareOrdinal("$ap", "$bp") -gt 0
      }
      $true
    }
    # An update brings its products first: lmice.exe's own update may stop
    # (a build Windows refuses), and a product's does not wait for it.
    if ($update) {
      foreach ($p in $picked) { $null = Add-Product $p }
    }
    if ((Test-Path $exe) -and (Get-Said $exe) -eq "lmice $version") {
      Write-Host "lmice $version is already installed here ($target); nothing changed."
      if ($update) { Write-Host "lmice-update: current $version" }
      Remove-Item -Recurse -Force $blocked -ErrorAction SilentlyContinue
      Show-Phase 'CURRENT' "LMICE $version"
    } else {
      $archive = Get-Build 'lmice' $version 'nothing was installed'
      if (-not $archive) { return }
      $look.Phase = 'INSTALL'
      $x = Join-Path $work 'x'
      New-Item -ItemType Directory -Force $x | Out-Null
      & $tar -xzf $archive -C $x
      $bin = Join-Path $x 'bin'
      $new = Join-Path $bin 'lmice.exe'
      if ($LASTEXITCODE -ne 0 -or -not (Test-Path $new)) {
        Write-Host "lmice install: the build has no bin\lmice.exe (tar answered $LASTEXITCODE); nothing was installed."
        return
      }
      # A build this Windows cannot start (or a policy that stops programs in
      # your own folders, AppLocker or WDAC) says so before anything moves.
      $said = Get-Said $new
      if ($said -ne "lmice $version") {
        # The newest is refused: a build kept aside before may run now.
        foreach ($kept in @(Get-Kept | Sort-Object { Get-Since $_ }, Name)) {
          if ($kept.Name -eq $version -or -not (Test-Newer $kept.Name $running)) { continue }
          $since = Get-Since $kept
          if ((Get-Said (Join-Path $kept.FullName 'lmice.exe')) -eq "lmice $($kept.Name)") {
            $look.Phase = 'INSTALL KEPT ASIDE'
            $keptShare = Join-Path $work "kept-share-$($kept.Name)"
            if (Test-Path (Join-Path $kept.FullName 'share')) { Move-Item (Join-Path $kept.FullName 'share') $keptShare } else { $keptShare = '' }
            if (Install-Lmice $kept.FullName $keptShare $kept.Name) {
              $asideIn = $kept.Name
              $running = $kept.Name
              Write-Host "lmice $($kept.Name), kept aside since $since because Windows refused to start it then, runs now and is installed."
              if ($update) { Write-Host "lmice-update: aside-installed $($kept.Name) $since" }
              Show-Phase
            } elseif ($swap.Error) {
              Write-Host "lmice install: the build kept aside since $since ($($kept.Name)) runs, but could not take lmice.exe's place ($($swap.Error)); the lmice.exe in use stays, and the next run tries again."
            } else {
              Write-Host "The build kept aside since $since ($($kept.Name)) ran from its folder but Windows refused it once in place (it answered: '$($swap.Said)'); the lmice.exe in use was put back."
              if ($update) { Write-Host "lmice-update: aside-blocked $($kept.Name) $since" }
            }
          } else {
            Write-Host "The build kept aside since $since ($($kept.Name)) is still refused here."
            if ($update) { Write-Host "lmice-update: aside-blocked $($kept.Name) $since" }
          }
        }
        # Once one runs, the builds kept aside that are not newer than it go.
        if ($asideIn) { Get-Kept | Where-Object { -not (Test-Newer $_.Name $asideIn) } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue }

        # The refused build kept aside (blocked\VERSION with its share and
        # since.txt), so a later run tries it first; already there, it keeps
        # its first refusal's time. Two at most: the one waiting longest and
        # this newest. The lmice.exe in use stays as it is.
        $aside = "nothing was installed or replaced"
        try {
          $place = Join-Path $blocked $version
          New-Item -ItemType Directory -Force $blocked | Out-Null
          if (-not (Test-Path (Join-Path $place 'lmice.exe'))) {
            Remove-Item -Recurse -Force $place -ErrorAction SilentlyContinue
            Move-Item $bin $place -ErrorAction Stop
            if (Test-Path (Join-Path $x 'share')) { Move-Item (Join-Path $x 'share') (Join-Path $place 'share') -ErrorAction SilentlyContinue }
            Set-Content -Encoding ascii -Path (Join-Path $place 'since.txt') -Value (Get-Date).ToString('yyyy-MM-dd HH:mm')
          }
          $longest = Get-Kept | Where-Object { $_.Name -ne $version } | Sort-Object { Get-Since $_ }, Name | Select-Object -First 1
          Get-Kept | Where-Object { $_.Name -ne $version -and (-not $longest -or $_.Name -ne $longest.Name) } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
          $aside = "nothing was replaced; the refused build is kept aside in $place"
          if ($longest) { $aside += ", beside $($longest.Name), waiting since $(Get-Since $longest)" }
        } catch { }
        # Smart App Control is Windows 11's (build 22000 on): on Windows 10
        # it is not named.
        $why = "an employer's policy (AppLocker, WDAC) can stop programs in your own folders, and an antivirus a program it does not know"
        if ($windowsBuild -ge 22000) { $why = "Windows' Smart App Control stops a program that is not signed and new to Microsoft (Settings, Privacy & security, Windows Security, App & browser control), and $why" }
        Write-Host "lmice install: this build of lmice does not run on this PC (it answered: '$said'); $why; $aside."
        if ($update) { Write-Host "lmice-update: said $said"; Write-Host "lmice-update: blocked $version" }
        if (-not $asideIn) {
          if ($update -and (Test-Path $exe)) { Write-Host "lmice-update: running $(Get-Said $exe)" }
          return
        }
        # The build kept aside before runs now and stays in use: the rest
        # (PATH, the Settings entry, the Start entry) is done for it.
        $version = $asideIn
        Show-Phase 'KEPT ASIDE'
      } elseif (Install-Lmice $bin (Join-Path $x 'share') $version) {
        # The newest runs: a build kept aside before it is not needed any more.
        Remove-Item -Recurse -Force $blocked -ErrorAction SilentlyContinue
        if ($update) { Write-Host "lmice-update: installed $version" }
        Show-Phase
      } elseif ($swap.Error) {
        # No refusal: lmice.exe could not be swapped (a file in the way, a
        # disk error). The roll reads this as failed, with this line as why.
        Write-Host "lmice install: lmice $version runs here, but could not take lmice.exe's place ($($swap.Error)); the lmice.exe in use stays ($running), and the next run tries again."
        if ($update) { Write-Host "lmice-update: running $(Get-Said $exe)" }
        return
      } else {
        Write-Host "lmice install: lmice $version ran from the download folder, but Windows refused it once in place (it answered: '$($swap.Said)'; Smart App Control, or a policy for programs in your own folders); the lmice.exe in use was put back ($running) and the build is kept aside in $(Join-Path $blocked $version), tried again at the next run."
        if ($update) { Write-Host "lmice-update: said $($swap.Said)"; Write-Host "lmice-update: blocked $version"; Write-Host "lmice-update: running $(Get-Said $exe)" }
        return
      }
    }

    # On your PATH: for this window now, and for new ones through your
    # account's own Path (no administrator, nobody else's PATH).
    $look.Phase = 'PATH'
    $onPath = 'OK'
    # The folder before (%LOCALAPPDATA%\lmice) leaves PATH, so its lmice.exe
    # is not the one found first.
    $gone = @($oldDir, "$oldDir\")
    $env:Path = (@($env:Path -split ';' | Where-Object { $_ -and $gone -notcontains $_ }) -join ';')
    if (@($env:Path -split ';') -notcontains $dir) { $env:Path = "$env:Path;$dir" }
    try {
      # Your Path as written (its %VARIABLE% entries kept as they are, never
      # expanded), written back the same kind (REG_EXPAND_SZ); then a
      # variable of lmice's own set and cleared, whose notice tells Explorer
      # and new terminals that the environment changed.
      $user = "$((Get-Item -LiteralPath 'HKCU:\Environment').GetValue('Path', '', 'DoNotExpandEnvironmentNames'))"
      $kept = @($user -split ';' | Where-Object { $_ -and $gone -notcontains $_ })
      if ($kept -notcontains $dir -or $kept.Count -ne @($user -split ';' | Where-Object { $_ }).Count) {
        Set-ItemProperty -Path 'HKCU:\Environment' -Name Path -Value ((@($kept | Where-Object { $_ -ne $dir }) + $dir) -join ';') -Type ExpandString -ErrorAction Stop
        [Environment]::SetEnvironmentVariable('LMICE_PATH_CHANGED', '1', 'User')
        [Environment]::SetEnvironmentVariable('LMICE_PATH_CHANGED', $null, 'User')
        Write-Host "Put $dir on your PATH (new terminals have it)."
      }
    } catch {
      # Constrained Language Mode: the value Windows reads at sign-in.
      $user = "$((Get-ItemProperty -Path 'HKCU:\Environment' -Name Path -ErrorAction SilentlyContinue).Path)"
      $kept = @($user -split ';' | Where-Object { $_ -and $gone -notcontains $_ })
      if ($kept -notcontains $dir -or $kept.Count -ne @($user -split ';' | Where-Object { $_ }).Count) {
        try {
          Set-ItemProperty -Path 'HKCU:\Environment' -Name Path -Value ((@($kept | Where-Object { $_ -ne $dir }) + $dir) -join ';') -Type ExpandString -ErrorAction Stop
          Write-Host "Added $dir to your PATH; terminals have it after you sign out and in again (this one has it now)."
        } catch {
          Write-Host "Could not add $dir to your PATH ($($_.Exception.Message)); add it in Settings (Edit environment variables for your account)."
          $onPath = 'BY HAND'
        }
      }
    }
    Show-Phase $onPath

    # Settings, Apps, lmice, Uninstall (removing lmice the way Windows
    # removes any app): the uninstaller beside lmice.exe, registered
    # for this account only (no administrator).
    # A policy the organisation sets for scripts still decides; irm
    # SITE/uninstall | iex is the same script.
    $look.Phase = 'SETTINGS > APPS ENTRY'
    $listed = 'BY HAND'
    $uninstaller = Join-Path $dir 'uninstall.ps1'
    # From GitHub, which holds builds only: the uninstaller an install line
    # put beside lmice.exe stays the one the entry runs.
    $fetched = $false
    if ($gh) {
      if (Test-Path -LiteralPath $uninstaller) { Copy-Item -LiteralPath $uninstaller (Join-Path $work 'uninstall.ps1'); $fetched = $true }
    } else {
      $fetched = Get-Site 'uninstall.ps1' (Join-Path $work 'uninstall.ps1')
    }
    if ($fetched) {
      try {
        Copy-Item (Join-Path $work 'uninstall.ps1') $uninstaller -Force -ErrorAction Stop
        $apps = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\lmice'
        if (-not (Test-Path $apps)) { New-Item -Path $apps -Force -ErrorAction Stop | Out-Null }
        $shell = $windowsPowerShell
        $values = @{
          DisplayName     = 'lmice'
          DisplayVersion  = $version
          Publisher       = 'lmice'
          InstallLocation = $dir
          DisplayIcon     = $exe
          UninstallString = "`"$shell`" -NoProfile -ExecutionPolicy RemoteSigned -File `"$uninstaller`" settings"
        }
        foreach ($n in $values.Keys) { New-ItemProperty -Path $apps -Name $n -Value $values[$n] -PropertyType String -Force -ErrorAction Stop | Out-Null }
        foreach ($n in 'NoModify', 'NoRepair') { New-ItemProperty -Path $apps -Name $n -Value 1 -PropertyType DWord -Force -ErrorAction Stop | Out-Null }
        $size = (Get-ChildItem -Path $dir -Recurse -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
        New-ItemProperty -Path $apps -Name EstimatedSize -Value ([int]($size / 1024)) -PropertyType DWord -Force -ErrorAction Stop | Out-Null
        $listed = 'OK'
      } catch {
        Write-Host "Could not add lmice to Settings, Apps ($($_.Exception.Message)); the uninstall line on lmice's install page ($($base -replace '/install$', '')/uninstall) takes it off this PC."
      }
    } elseif ($gh) {
      Write-Host "No uninstaller beside lmice.exe (GitHub $gh holds builds only), so Settings, Apps has no entry for lmice; lmice uninstall -y takes it off this PC."
    } else {
      Write-Host "Could not download the uninstaller from $base, so Settings, Apps has no entry for lmice yet; run the line again later."
    }
    Show-Phase $listed

    # The Start menu (typing lmice there once found lmice.exe on PATH
    # as a bare "Run command" whose console closed at once): an entry named
    # lmice with lmice.exe's own icon, starting lmice.exe itself (never a
    # script), which opens the GUI when started with no words; and this
    # site's address beside lmice.exe (gui.txt), the GUI it opens. Shortcuts
    # are made through Windows' own WScript.Shell, which Constrained
    # Language Mode does not allow: then lmice is found on PATH as before.
    $look.Phase = 'START MENU ENTRY'
    $menu = 'OK'
    $site = $base -replace '/install$', ''
    if ($standalone) {
      # A PC on its own opens no other fleet's GUI: the solo line records no
      # address, and one an earlier install line left (a PC that was joined
      # or reached a fleet before) is moved aside, kept.
      $old = Join-Path $dir 'gui.txt'
      if (Test-Path -LiteralPath $old) {
        $aside = "$old.bak-$(Get-Date -Format yyyy-MM-dd)"
        $n = 1
        while (Test-Path -LiteralPath $aside) { $n++; $aside = "$old.bak-$(Get-Date -Format yyyy-MM-dd)-$n" }
        try { Move-Item -LiteralPath $old -Destination $aside -ErrorAction Stop; Write-Host "This PC is on its own: the GUI address an earlier install line left is kept aside as $aside." } catch { Write-Host "Could not move the earlier GUI address aside ($($_.Exception.Message)); a click on lmice may still open that GUI." }
      }
    } elseif (-not $gh -and $base -match '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/install$') {
      try { Set-Content -Encoding ascii -Path (Join-Path $dir 'gui.txt') -Value $site -ErrorAction Stop } catch { Write-Host "Could not record the GUI's address beside lmice.exe ($($_.Exception.Message))." }
    }
    # Record the HTTPS install site base URL (including solo installs such as
    # https://lmice.net) so `lmice tools update` knows where to fetch updates
    # without giving a solo PC a fleet GUI address.
    if (-not $gh -and $base -match '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$') {
      try { Set-Content -Encoding ascii -Path (Join-Path $dir 'install-base.txt') -Value $base -ErrorAction Stop } catch { }
    }
    try {
      $link = Join-Path ([Environment]::GetFolderPath('Programs')) 'lmice.lnk'
      $s = (New-Object -ComObject WScript.Shell).CreateShortcut($link)
      $s.TargetPath = $exe
      $s.WorkingDirectory = $env:USERPROFILE
      $s.IconLocation = "$exe,0"
      $s.Description = 'lmice: opens its GUI'
      $s.Save()
    } catch {
      Write-Host "No Start menu entry for lmice ($($_.Exception.Message)); typing lmice in Start still finds lmice.exe on your PATH."
      $menu = 'BY HAND'
    }
    Show-Phase $menu
    # The folder before, copied here at the start: renamed lmice.moved-DATE
    # and kept, once nothing runs from it (a running lmice.exe holds it; the
    # next run tries again).
    if ($env:LOCALAPPDATA -and (Test-Path -LiteralPath $exe) -and (Test-Path -LiteralPath (Join-Path $oldDir 'lmice.exe'))) {
      $movedName = "lmice.moved-$(Get-Date -Format yyyy-MM-dd)"
      $n = 1
      while (Test-Path -LiteralPath (Join-Path $env:LOCALAPPDATA $movedName)) { $n++; $movedName = "lmice.moved-$(Get-Date -Format yyyy-MM-dd)-$n" }
      try {
        Rename-Item -LiteralPath $oldDir $movedName -ErrorAction Stop
        Write-Host "lmice's folder before is kept as $(Join-Path $env:LOCALAPPDATA $movedName)."
      } catch {
        Write-Host "$oldDir stays while a program runs from it; the next update renames it."
      }
    }
    if ($update) {
      # What the Start entry starts, read back: lmice.exe itself, no words.
      try {
        $s = (New-Object -ComObject WScript.Shell).CreateShortcut($link)
        Write-Host "lmice-update: start $($s.TargetPath)|$($s.Arguments)"
      } catch { Write-Host 'lmice-update: start none' }
      Write-Host "lmice-update: running $(Get-Said $exe)"
      return
    }

    # The products picked, each installed as lmice.exe is (Add-Product).
    $notInstalled = @()
    foreach ($p in $picked) {
      if ((Add-Product $p) -eq 'failed') { $notInstalled += $p }
    }
    if ($notInstalled) { Write-Host "lmice is installed; not installed: $($notInstalled -join ', ') (why: above)." }

    Write-Host ''
    if (-not $look.Plain) { Write-Host ('  ' + ("$([char]0x2500)" * 3) + '[ UNIT SELF-CHECK: lmice health ]' + ("$([char]0x2500)" * 40)) -ForegroundColor Magenta }
    # This PC's own fleet, when it has one, by its name: on a PC of several
    # fleets every command names its fleet (lmice's fleet word).
    $ownFleet = $null
    try { $ownFleet = (& $exe fleet standalone -o json 2>$null | Out-String | ConvertFrom-Json).name } catch { $ownFleet = $null }
    if ($ownFleet -and $ownFleet -match '^[A-Za-z0-9._-]+$') { & $exe $ownFleet health } else { & $exe health }
    if ($managed) {
      Write-Host ''
      Write-Host 'An organisation manages this PC (an MDM enrollment such as Intune, a work directory or a domain). lmice works alongside it: it shows the settings the organisation sets as theirs and leaves the ones it enforces alone.'
    }
    if (-not $look.Plain) { Write-Host ('  ' + ("$([char]0x2500)" * 76)) -ForegroundColor Magenta }

    if ($reachEnding) {
      $look.Phase = 'PREFLIGHT'
$reach = @'
@LMICE_REACH@
'@
      # reach-data begin
      # Run from a clone as it is (Get-Content -Raw lmicego\install.ps1 | iex,
      # with LMICE_BASE and LMICE_REACH), nothing was written in: the reach
      # list, the controller's name and the fleet's networks are read from
      # the site as data (BASE/reach.txt, which lmice tools installer build
      # writes beside reach.ps1), every line held to the same patterns as
      # below, so no code of the site's runs on this PC (a security
      # review's finding).
      if ("$reach".Trim() -like '@*@') {
        $reach = ''
        $reachData = Join-Path $work 'reach.txt'
        if (Get-Site 'reach.txt' $reachData) { $reach = "$(Get-Content -LiteralPath $reachData -Raw -ErrorAction SilentlyContinue)" }
        $reachLines = @($reach -split "`n" | ForEach-Object { $_.Trim() })
        $said = @($reachLines | Where-Object { $_ -match '^controller [A-Za-z0-9._-]{1,64}$' } | ForEach-Object { $_.Substring(11) }) | Select-Object -First 1
        if ($said) { $controller = $said }
        $said = @($reachLines | Where-Object { $_ -match '^networks [0-9./ ]{9,400}$' } | ForEach-Object { @($_.Substring(9) -split ' ') } | Where-Object { $_ -match '^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$' })
        if ($said) { $networks = @($said); $networksText = Get-NetworksText $networks }
      }
      # reach-data end
      $devices = @($reach -split "`n"| ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[A-Za-z0-9._-]+ [A-Za-z0-9._-]+@[A-Za-z0-9.:_-]+ ssh-ed25519 [A-Za-z0-9+/=]+$' })
      # The fleet's name ("fleet NAME", first): a PC may reach several fleets, each by name.
      $fleetName = @($reach -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^fleet [A-Za-z0-9._-]+$' } | ForEach-Object { $_.Substring(6) }) | Select-Object -First 1
      # How the fleet is shown, so it is never hidden which one a command or a page is of.
      $fleetColor = @($reach -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^color #[0-9a-fA-F]{6}$' } | ForEach-Object { $_.Substring(6) }) | Select-Object -First 1
      $fleetLabel = @($reach -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^label [A-Za-z0-9 ._-]{1,40}$' } | ForEach-Object { $_.Substring(6) }) | Select-Object -First 1
      if (-not $devices) {
        Write-Host ''
        Write-Host "lmice install: $base names no fleet devices to reach (lmice tools installer build on $controller writes them in, from its fleet file's [fleet] reach); lmice is installed, nothing else changed."
        return
      }
      $keygen = Get-Command ssh-keygen.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
      if (-not $keygen -or -not (Get-Command ssh.exe -CommandType Application -ErrorAction SilentlyContinue)) {
        Write-Host ''
        Write-Host "lmice install: Windows' OpenSSH client (ssh.exe and ssh-keygen.exe) is not on this PC: Settings, Optional features (under System on Windows 11, under Apps on Windows 10), add OpenSSH Client, then run the line again. lmice is installed; nothing else changed."
        return
      }
      $address = Get-FleetAddress $networks @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.IPAddress)" })
      if (-not $address) {
        Write-Host ''
        Write-Host "lmice install: this PC has no address on $networksText, so it cannot reach $controller's fleet: sign in to Tailscale or bring the fleet's WireGuard tunnel up here, and run the line again. lmice is installed; nothing else changed."
        return
      }
      $settings = Join-Path $env:USERPROFILE '.config\linuxmice'
      # reach-place begin
      # Where this fleet's reach list, key and pinned host keys go: the first
      # fleet's in reach.toml and state\linuxmice\fleet; another fleet's beside
      # them, in reach\NAME.toml and state\linuxmice\reach\NAME, so no key or
      # list of one fleet serves another and a second fleet's line never
      # replaces the first's (lmice's fleets by name, reachfleets.go).
      function Get-LmiceReachPlace([string]$settings, [string]$stateRoot, [string]$fleetName, [string]$firstDevice) {
        $firstList = Join-Path $settings 'reach.toml'
        $firstPlace = @{ List = $firstList; State = (Join-Path $stateRoot 'fleet'); Refused = '' }
        $named = $null
        if ($fleetName) {
          $named = @{ List = (Join-Path (Join-Path $settings 'reach') "$fleetName.toml"); State = (Join-Path (Join-Path $stateRoot 'reach') $fleetName); Refused = '' }
          if (Test-Path $named.List) { return $named }
        }
        if (-not (Test-Path $firstList)) { return $firstPlace }
        $was = ''
        $wasDevice = ''
        $section = ''
        foreach ($line in @(Get-Content $firstList)) {
          $l = "$line".Trim()
          if ($l -eq '[fleet]') { $section = 'fleet'; continue }
          if ($l -eq '[[device]]') { $section = 'device'; continue }
          if ($l -match '^name = "([A-Za-z0-9._-]+)"$') {
            if ($section -eq 'fleet' -and -not $was) { $was = $Matches[1] }
            elseif ($section -eq 'device' -and -not $wasDevice) { $wasDevice = $Matches[1] }
          }
        }
        if (($was -and $fleetName -and $was -eq $fleetName) -or (-not $was -and $wasDevice -eq $firstDevice)) { return $firstPlace }
        if ($named) { return $named }
        return @{ List = ''; State = ''; Refused = "this PC reaches another fleet already ($firstList), and this install site names no fleet; each fleet keeps a list and a key of its own, so its controller's fleet file needs [fleet] name first" }
      }
      # reach-place end
      $place = Get-LmiceReachPlace $settings (Join-Path $env:USERPROFILE '.local\state\linuxmice') $fleetName (@($devices[0] -split ' ')[0])
      if ($place.Refused) {
        Write-Host ''
        Write-Host "lmice install: $($place.Refused). lmice is installed; nothing else changed."
        return
      }
      Show-Phase
      $look.Phase = 'KEY'
      $state = $place.State
      New-Item -ItemType Directory -Force $state, (Split-Path $place.List) | Out-Null
      $own = Join-Path $state 'id_ed25519'
      if (-not (Test-Path $own)) {
        # One argument string, so the empty passphrase reaches ssh-keygen
        # as "" in every PowerShell (a separate '' argument does not).
        Start-Process -FilePath $keygen.Source -ArgumentList "-q -t ed25519 -N `"`" -C lmice-reach@$name -f `"$own`"" -NoNewWindow -Wait
      }
      # reach-pub begin
      # The key alone, with a comment of lmice's own: a key the person made
      # first (a runbook's step) carries ssh-keygen's default
      # comment, ACCOUNT@PC, which on a PC signed in with a work account can
      # hold a backslash (azuread\name) or letters beyond ASCII, and the head
      # takes plain comments only. The key itself is what lets it in.
      $pubParts = @("$(Get-Content "$own.pub" -TotalCount 1 -ErrorAction SilentlyContinue)".Trim() -split '\s+')
      $pub = ''
      if ($pubParts.Count -ge 2 -and $pubParts[0] -ceq 'ssh-ed25519' -and $pubParts[1] -cmatch '^AAAAC3NzaC1lZDI1NTE5[A-Za-z0-9+/]{48}$') { $pub = "ssh-ed25519 $($pubParts[1]) lmice-reach@$name" }
      # reach-pub end
      if (-not $pub) {
        Write-Host "lmice install: ssh-keygen made no key at $own; lmice is installed, nothing else changed."
        return
      }
      # The key opens a command line on the fleet's devices: it is offered
      # a passphrase, which Windows' ssh-agent then holds while this account
      # is logged in, so a copy of the file alone is useless. Enter twice leaves it as it is.
      $check = @{ RedirectStandardOutput = (Join-Path $state 'key.check'); RedirectStandardError = (Join-Path $state 'key.err') }
      $open = (Start-Process -FilePath $keygen.Source -ArgumentList "-y -P `"`" -f `"$own`"" -NoNewWindow -Wait -PassThru @check).ExitCode -eq 0
      if ($open) {
        Write-Host ''
        Write-Host "This PC's key opens a command line on $controller's fleet and has no passphrase. Type one to protect it (asked twice; Windows keeps it unlocked while you are logged in), or press Enter twice to leave it as it is."
        Start-Process -FilePath $keygen.Source -ArgumentList "-p -q -P `"`" -f `"$own`"" -NoNewWindow -Wait
        $open = (Start-Process -FilePath $keygen.Source -ArgumentList "-y -P `"`" -f `"$own`"" -NoNewWindow -Wait -PassThru @check).ExitCode -eq 0
      }
      # A key with a passphrase works only from Windows' ssh-agent: lmice.exe
      # runs ssh in batch mode, which never asks for one. That holds for a
      # key made with a passphrase before this line too (a runbook may make
      # the reach key first), so the agent is
      # checked whenever the key is not open, and the key added when the
      # agent does not hold it yet.
      # reach-agent begin
      if (-not $open) {
        $sshAdd = Join-Path (Split-Path $keygen.Source) 'ssh-add.exe'
        $print = "$(@("$(& $keygen.Source -l -E sha256 -f "$own.pub" 2>$null)" -split ' ') | Where-Object { $_ -like 'SHA256:*' } | Select-Object -First 1)"
        $held = $false
        $agentRefused = $false
        if ($print -and (Test-Path $sshAdd)) { $held = @(& $sshAdd -l -E sha256 2>$null | Where-Object { "$_" -like "* $print *" }).Count -gt 0 }
        if (-not $held) {
          $agent = Get-Service ssh-agent -ErrorAction SilentlyContinue
          if ($agent -and ($agent.StartType -ne 'Automatic' -or $agent.Status -ne 'Running')) {
            Write-Host "Windows asks for administrator rights once, to keep its ssh-agent running: click Yes."
            # How it started before goes into lmice's record first (the
            # first time only), so lmice's uninstall puts it back. The step
            # is a .ps1 file run with -File, as the text it is (never
            # encoded: Defender's ClickFix detection looks for that), held
            # and checked on its way (Start-LmiceElevated). A refused prompt
            # (No, or an account that may not elevate) or a refused check
            # throws: then it says the one line an administrator runs, and
            # goes on.
            try {
              # Before Windows' prompt; advisory, as the launcher asks again as administrator.
              $unsafe = @(Get-LmiceUnsafeEnvironment)
              if ($unsafe.Count) { throw (Get-LmiceUnsafeWords $unsafe) }
              $agentSteps = @'
# Windows' own folders, from Windows itself, never from the environment: a
# PowerShell run as administrator gets the account's own variables
# (HKCU\Environment), which every program of that account may write. System32
# as .NET reads it from Windows, ProgramData on its drive as HKLM's
# ProfileList names it, Program Files as HKLM names it (reg.exe: Constrained
# Language Mode refuses .NET's GetFolderPath); set before any cmdlet runs, so
# a cmdlet's module loads from Windows' own folder only, and every program
# started here gets them. The same lines in every script lmice runs as
# administrator (windowsfolders_test.go).
$lmiceSystem = [Environment]::SystemDirectory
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
# lmice's own folder in ProgramData, LinuxMice, and the administrator's
# temporary folder in it, tmp: only SYSTEM and Administrators may change
# them (every account may read LinuxMice, where the asking PowerShell reads
# a step's answer; none may read tmp). Each is made with these permissions
# as it is made. A LinuxMice an older lmice made (with ProgramData's own,
# which let every account add to it) is locked, then everything in it is
# checked (no link, nothing another account owns) and written anew (so no
# hard link stays); one another account made, or holding such a thing, is
# refused, naming the fix. A LinuxMice locked already is checked the same
# way at every run (not written anew), so a refusal, or a run cut short
# after the lock, stays refused. TEMP and TMP point to tmp: what PowerShell
# compiles and loads (Add-Type) and whatever else a step starts writes to
# TEMP (DISM, an installer) is never in a folder
# of the account's own. Only as administrator; the same lines in every
# script lmice runs as administrator that writes (windowsfolders_test.go).
$lmiceData = $lmiceProgramData + '\LinuxMice'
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
# Whether this is an administrator's PowerShell: Windows' own answer
# (WindowsPrincipal; Constrained Language Mode refuses it), else whoami's
# integrity level. When neither answers, it refuses rather than run unlocked.
# Every refusal below stops the script whatever $ErrorActionPreference it set
# (SilentlyContinue would let a throw run on): an error=folder line, and
# nothing after it runs.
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
$a = Join-Path $lmiceData 'added.txt'
$s = Get-Service ssh-agent
if (-not @(Get-Content $a -ErrorAction SilentlyContinue | Where-Object { "$_" -like 'service ssh-agent *' }).Count) { Add-Content -Path $a -Value "service ssh-agent $($s.StartType) $($s.Status)" }
Set-Service ssh-agent -StartupType Automatic
Start-Service ssh-agent
'@
              # Its own refusal (lmice's folder in ProgramData not lmice's) comes back as an error= line.
              $agentRun = Complete-LmiceElevated (Start-LmiceElevated ("try {`n& {`n" + $agentSteps + "`n} *>&1`n} catch { 'error=' + `$_.Exception.Message }`n") -Answer)
              if ($agentRun.Why) { throw $agentRun.Why }
              $agentError = @($agentRun.Lines | Where-Object { "$_" -like 'error=*' }) | Select-Object -First 1
              if ($agentError) { throw "$agentError".Substring(6) }
              if ($agentRun.Code -ne 0) { throw "the administrator's step ended with code $($agentRun.Code)" }
            } catch {
              Write-Host "Windows' ssh-agent was not set to run ($($_.Exception.Message)). An administrator runs, once, in an administrator PowerShell: Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service; then, in yours: ssh-add `"$own`""
              $agentRefused = $true
            }
          }
          if (-not $agentRefused) {
            Write-Host "Type the key's passphrase once more, for Windows' ssh-agent (it then holds the key while you are logged in, also for lmice's own tasks):"
            Start-Process -FilePath $sshAdd -ArgumentList "`"$own`"" -NoNewWindow -Wait
          }
        }
      }
      # reach-agent end
      Remove-Item (Join-Path $state 'key.check'), (Join-Path $state 'key.err') -ErrorAction SilentlyContinue
      $list = @('# The fleet devices lmice.exe runs lmice on, the first that answers first (the install line with LMICE_REACH writes this file anew).')
      # [fleet]: its name, how it is shown, and its GUI (this site's own address).
      $gui = $base -replace '/install$', ''
      $table = @()
      if ($fleetName) { $table += "name = `"$fleetName`"" }
      if ($fleetLabel) { $table += "label = `"$fleetLabel`"" }
      if ($fleetColor) { $table += "color = `"$fleetColor`"" }
      if ($gui -match '^https://[A-Za-z0-9._:-]+$') { $table += "gui = `"$gui`"" }
      if ($table) { $list += @('', '[fleet]') + $table }
      $known = @()
      foreach ($d in $devices) {
        $f = @($d -split ' ')
        $list += '', '[[device]]', "name = `"$($f[0])`"", "ssh = `"$($f[1])`""
        $known += "$($f[0]) $($f[2]) $($f[3])"
      }
      Set-Content -Encoding ascii -Path $place.List -Value $list
      Set-Content -Encoding ascii -Path (Join-Path $state 'known_hosts') -Value $known
      Show-Phase
      # The link (lmice link) is never started by the line (nothing runs
      # here that was not asked): it is named, with what it
      # costs, and the one command that starts it. On a PC of several fleets
      # every command names its fleet (lmice's fleet word): the link is this
      # fleet's.
      $linkOn = 'lmice link on -y'
      if ($fleetName) { $linkOn = "lmice $fleetName link on -y" }
      function Show-Link {
        Write-Host ''
        Write-Host "Not started: lmice link, which lets $controller read this PC's health, power, hardware and version and keeps it awake at home when plugged in, at the cost of a task at each logon and lmice.exe and ssh.exe running while you are signed in. Only if you want that:"
        Write-Host "  $linkOn" @copy
      }
      $names = (@($devices | ForEach-Object { @($_ -split ' ')[0] })) -join ', '
      Write-Host ''
      # The public key goes to the controller itself, so nobody copies it
      # across: micedale keeps it as a request (only from this PC's own
      # address on the fleet's networks, under the name the tailnet or the
      # fleet's WireGuard hub gives it) and lets nothing in by itself.
      # A PC the fleet file names (reach_auto) is let in there at once.
      $handed = $false
      $letIn = $false
      $refusal = ''
      Show-Busy "  [PHASE $($look.No + 1)] handing this PC's key to $controller (up to 3 minutes)"
      try {
        $answer = Invoke-RestMethod -UseBasicParsing -Method Post -Uri "$base/reach" -ContentType 'application/json' -Body ('{"name": "' + $name + '", "key": "' + $pub + '"}') -TimeoutSec 180 -ErrorAction Stop
        $handed = [bool]$answer.ok
        $letIn = [bool]$answer.let_in
      } catch {
        # reach-refusal begin
        # Why the controller did not take it, in its own words where it gave
        # some (a PC name the fleet's network knows otherwise, an address
        # off its networks), as plain text only.
        $refusal = "$($_.Exception.Message)"
        try { $said = "$((ConvertFrom-Json "$($_.ErrorDetails.Message)").error)"; if ($said) { $refusal = $said } } catch { }
        $refusal = $refusal -replace "[^A-Za-z0-9 .,:;@/()_='-]", ''
        if ($refusal.Length -gt 400) { $refusal = $refusal.Substring(0, 400) }
        # reach-refusal end
      }
      Show-Busy ''
      # The controller names the command: a Windows PC of its fleet becomes
      # a second controller (its key on every device), any other PC reaches
      # it one way; only one of those two lines is taken from its answer.
      # reach-next begin
      $next = "lmice fleet reach $name -y"
      if ($handed -and "$($answer.next)" -ceq "lmice fleet reach $name --controller -y") { $next = "$($answer.next)" }
      # reach-next end
      if ($next -notlike '* --controller -y') {
        Write-Host "This PC reaches $controller's fleet one way: every lmice command it does not run here runs with the whole lmice of the first of $names that answers. Nothing here lets a device in (no SSH server, no fleet key)."
        Write-Host ''
      }
      if ($letIn) {
        Show-Phase 'OK' 'REACH'
        Show-Panel @("$([char]0x25A0) LINK ESTABLISHED // ONE WAY, THIS PC TO $($controller.ToUpper())'S FLEET") 'Green'
        Write-Host "Done: $controller let this PC in on $names, from $address only. Nothing else to do."
        Write-Host ''
        Write-Host 'Try: lmice health --fleet   (and lmice guide: every command, and the ssh.exe and scp.exe lines for each device)'
        Show-Link
        return
      }
      Show-Phase "ON $($controller.ToUpper())" 'REACH'
      Show-Panel @("$([char]0x25B6) NEXT STEP // RUN THIS ON $($controller.ToUpper())") $look.Amber
      if ($next -like '* --controller -y') {
        Write-Host "Last step, on ${controller}: it has this PC's key now, and this PC is a device of its fleet; this command there makes it a second controller of the fleet (its key on every device, from $address only; it warns first if this PC's Windows account needs no password or C: is not encrypted):"
        Write-Host "  $next" @copy
      } elseif ($handed) {
        Write-Host "Last step, on ${controller}: it has this PC's key now; this command there lets it in on $names, from $address only:"
        Write-Host "  $next" @copy
      } else {
        if ($refusal) { Write-Host "$controller did not take this PC's key: $refusal" }
        Write-Host "Last step, on $controller (it lets this PC's key in on $names, from $address only):"
        Write-Host "  lmice fleet reach $name --key '$pub' --from $address -y" @copy
      }
      Write-Host ''
      Write-Host 'Then here: lmice attention, lmice health --fleet, lmice fleet exec DEVICE -- COMMAND, lmice guide --fleet'
      Show-Link
      return
    }

    if ($join -and -not (Get-Site 'fleet.pub' (Join-Path $work 'fleet.pub'))) {
      Write-Host "lmice install: $base offers no fleet.pub (the fleet's key), so this PC cannot ask to join it; lmice is installed."
      return
    }
    if ($standalone -or -not (Get-Site 'fleet.pub' (Join-Path $work 'fleet.pub'))) {
      Write-Host ''
      Show-Panel @("$([char]0x25B6) NEXT STEP // A FLEET OF ONE, ON THIS PC") $look.Amber
      Write-Host 'This PC is a fleet of one. Start with: lmice guide'
      if (-not $standalone) { Write-Host "($base offers no fleet to join: it has no fleet.pub.)" }
      Write-Host ''
      Write-Host 'To keep it on its own, its settings in a git repository on this PC (needs git), its data staying on it too:'
      Write-Host '  lmice fleet standalone --local -y' @copy
      if ($managed) { Write-Host '(this PC is managed: its settings are its organization''s, so they stay on it; a backup only in a private repository of that organization: add --repo ORG/NAME)' }
      else { Write-Host '(a private GitHub backup besides: add --repo OWNER/NAME, naming the account or organization it belongs to)' }
      if ($gh) {
        Write-Host ''
        if ($ghToken) {
          Write-Host "Its updates come from $gh, with the token kept in $env:USERPROFILE\.config\linuxmice\github-releases-token: lmice tools update -y (lmice fleet standalone writes github_releases = `"$gh`" into this PC's fleet file as well)"
        } else {
          Write-Host "Its updates come from $gh (public repository, no token needed): rerun this install line to update (lmice fleet standalone writes github_releases = `"$gh`" into this PC's fleet file as well)"
        }
      }
      return
    }

    # The join ending: Windows' own SSH server, so the controller reaches
    # this PC and its lmice.exe.
    $look.Phase = 'PREFLIGHT'
    $keys = @(Get-Content (Join-Path $work 'fleet.pub') | ForEach-Object { $_.Trim() } | Where-Object { $_.Length -lt 200 -and $_ -match '^ssh-ed25519 [A-Za-z0-9+/=]+( [A-Za-z0-9 +/=@._-]*)?$' })
    if (-not $keys) {
      Write-Host "lmice install: $base/fleet.pub holds no key lmice takes (one ssh-ed25519 line); lmice is installed, nothing was changed for joining."
      return
    }
    $address = Get-FleetAddress $networks @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.IPAddress)" })
    if (-not $address) {
      Write-Host ''
      Write-Host "lmice install: this PC has no address on $networksText, so $controller could not reach it: sign in to Tailscale or bring the fleet's WireGuard tunnel up here, and run the line again. lmice is installed; nothing was changed for joining."
      return
    }
$steps = @'
@LMICE_SSH_STEPS@
'@
    $list = ($keys | ForEach-Object { "'$_'" }) -join ', '
    # Windows' firewall lets SSH in from the fleet's networks only.
    $scope = ($networks | ForEach-Object { "'$_'" }) -join ', '
    # The administrator step is a .ps1 file run with -File, as the text it
    # is (never encoded: Defender's ClickFix detection looks for that), held
    # and checked on its way (Start-LmiceElevated).
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
      Write-Host ''
      Write-Host "lmice install: PowerShell here is held to Constrained Language Mode, so it cannot hold and check the SSH setup it hands an administrator PowerShell. lmice is installed; nothing was changed for joining. To keep this PC on its own: lmice fleet standalone --repo linuxmice-$name -y"
      return
    }
    $stepsText = "`$ProgressPreference = 'SilentlyContinue'`n" + $steps.Replace('@KEYS@', $list).Replace('@NETWORKS@', $scope)
    # Before Windows' prompt; advisory, as the launcher asks again as administrator.
    $unsafe = @(Get-LmiceUnsafeEnvironment)
    if ($unsafe.Count) {
      Write-Host ''
      Write-Host "lmice install: $(Get-LmiceUnsafeWords $unsafe). lmice is installed; nothing was changed for joining."
      return
    }
    Show-Phase
    Write-Host ''
    Write-Host "Joining $controller's fleet: Windows' own OpenSSH server, started with Windows, reachable from $networksText only, keys only, with $controller's fleet key."
    Write-Host 'Windows asks for administrator rights now: click Yes. The first time, installing the SSH server can take a few minutes.'
    $look.Phase = 'SSH SERVER'
    # What the administrator step is doing, newest last (windows-ssh.ps1).
    $stepFile = Join-Path $windowsProgramData 'LinuxMice\ssh-setup-step.txt'
    $started = (Get-Date).AddSeconds(-2)
    try {
      # A refusal before the setup's own status file (lmice's folder in ProgramData not lmice's) comes back as an error= line.
      $elevatedRun = Start-LmiceElevated ("try {`n& {`n" + $stepsText + "`n} *>&1`n} catch { 'error=' + `$_.Exception.Message }`n") -Answer
      $admin = $elevatedRun.Process
    } catch {
      Write-Host "lmice install: the administrator step did not start ($($_.Exception.Message)); nothing was changed for joining. Run the line again and click Yes, or keep this PC on its own: lmice fleet standalone --repo linuxmice-$name -y"
      return
    }
    # The setup is its own hidden administrator PowerShell (a first
    # install once sat minutes with nothing moving): this window shows its step and the time until it
    # ends, through the handle Windows gave Start-Process (an elevated
    # process opened by its id alone can refuse a plain one). Stopping here
    # stops only the showing, so the phase is no failure meanwhile.
    Write-Host 'Ctrl+C or closing this window does not stop the setup: it runs in its own administrator PowerShell. Running the line again is safe: it waits for a setup still running, and checks the SSH server, the key and the settings before it changes them.'
    $look.Phase = ''
    $begun = Get-Date
    $shown = 0
    $tick = 0
    while (-not $admin.WaitForExit(250)) {
      $step = 'starting an administrator PowerShell'
      if ((Test-Path $stepFile) -and (Get-Item $stepFile).LastWriteTime -ge $started) {
        $last = @(Get-Content $stepFile -ErrorAction SilentlyContinue | Where-Object { $_ -like 'step=*' }) | Select-Object -Last 1
        # A file the account may have written before LinuxMice was locked:
        # printable text alone reaches the window (no escape sequence), cut short.
        if ($last) { $step = ("$last".Substring(5) -replace '[^\x20-\x7e]', '') }
        if ($step.Length -gt 80) { $step = $step.Substring(0, 80) }
      }
      $t = New-TimeSpan -Start $begun
      $took = '{0}:{1:00}' -f ($t.Days * 1440 + $t.Hours * 60 + $t.Minutes), $t.Seconds
      if ($look.Plain) {
        if ($t.TotalSeconds -ge $shown + 30) { $shown = $shown + 30; Write-Host "Windows' SSH server setup, $took so far: $step" }
      } else {
        # A scanner sweeping back and forth: alive, without claiming a share done.
        $at = $tick % 8
        if ($at -gt 4) { $at = 8 - $at }
        Show-Busy ("  [PHASE $($look.No + 1)] " + ("$([char]0x2591)" * $at) + ("$([char]0x2593)" * 2) + ("$([char]0x2591)" * (4 - $at)) + ' ' + $took.PadLeft(5) + '  ' + $step)
      }
      $tick = $tick + 1
    }
    Show-Busy ''
    $look.Phase = 'SSH SERVER'
    $elevatedDone = Complete-LmiceElevated $elevatedRun
    # The outcome only from the answer the launcher wrote, after a run it did
    # not refuse: ssh-setup.txt is for a person to read, and a program of
    # this account could have put one there before an earlier lmice locked
    # LinuxMice.
    $state = ''
    if (-not $elevatedDone.Why) { $state = "$(@($elevatedDone.Lines | Where-Object { "$_" -match '^(ok|error)=' }) | Select-Object -Last 1)".Trim() }
    if ($state -notlike 'ok=*' -or $elevatedDone.Code -ne 0) {
      $why = 'the administrator step left no answer'
      if ($elevatedDone.Why) { $why = $elevatedDone.Why }
      elseif ($elevatedDone.Code -ne 0) { $why = "the administrator step ended with code $($elevatedDone.Code)" }
      if ($state -like 'error=folder|*') { $why = $state.Split('|', 3)[2] }
      elseif ($state -like 'error=*') { $why = $state.Substring(6) }
      Write-Host "lmice install: Windows' SSH server could not be set up: $why. lmice is installed; run the line again once that is fixed."
      return
    }
    $user = $state.Substring(3)
    Write-Host "Windows' SSH server is on: started with Windows, from $networksText only, keys only; $controller's fleet key may log in as $user, and after the join the fleet's other Linux and Mac devices' keys too, so lmice still works from them when $controller is down."
    Show-Phase
    if ($join) {
      # The ask, to the GUI this script came from (POST /install/join), sent
      # once (the code works once): it is taken only from an address of the
      # fleet's networks, under the name the tailnet (or the fleet's
      # WireGuard hub) gives this PC, which the GUI answers with
      # (Windows' own name can be longer or another than that). The fleet
      # key it answers with is the one the SSH steps let in.
      $look.Phase = 'ASK TO JOIN'
      $origin = ''
      if ($base -match '^(https?://[^/]+)') { $origin = $Matches[1] }
      if (-not $origin) {
        Write-Host "lmice install: a join code goes to the GUI that served this line, and $base is no web address; lmice is installed and its SSH server on."
        return
      }
      if ($user -notmatch '^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$') {
        Write-Host "lmice install: this PC's account ($user) is not one the fleet takes (letters, digits, . _ -); lmice is installed and its SSH server on."
        return
      }
      Write-Host "Asking $origin to join (windows, account $user)"
      $asked = $null
      $answered = 0
      $why = ''
      try {
        $asked = Invoke-RestMethod -UseBasicParsing -Method Post -Uri "$origin/install/join" -ContentType 'application/json' -Body ('{"code":"' + $join + '","os":"windows","user":"' + $user + '"}') -ErrorAction Stop
      } catch {
        $why = "$($_.Exception.Message)"
        try { $answered = [int]$_.Exception.Response.StatusCode } catch { $answered = 0 }
        # The GUI's own words, where it gave some (a name that is a fleet device's).
        try { $said = "$((ConvertFrom-Json "$($_.ErrorDetails.Message)").error)"; if ($said) { $why = $said } } catch { }
      }
      # What a server said is shown as plain text only, as install.sh shows it.
      $why = $why -replace "[^A-Za-z0-9 .,:;@/()_='-]", ''
      if ($why.Length -gt 400) { $why = $why.Substring(0, 400) }
      if (-not $asked) {
        if ($answered -eq 403) { Write-Host "lmice install: $origin did not take the ask. A line works once and for its minutes, from the PC itself while it is on the fleet's network: make a new one on the GUI's Devices page and run it here. lmice is installed and its SSH server on." }
        elseif ($answered -eq 409) { Write-Host "lmice install: $why. lmice is installed and its SSH server on." }
        elseif ($answered -eq 429) { Write-Host "lmice install: too many tries at $origin from this address; wait a minute and run the line again." }
        else { Write-Host "lmice install: $origin did not take the ask ($why); lmice is installed and its SSH server on." }
        return
      }
      if ($keys -cnotcontains "$($asked.fleet_key)") {
        Write-Host "lmice install: $origin took the ask, but answered another fleet key than the one this line let in (fleet.pub); let it in from the GUI anyway, or run a new line."
        return
      }
      Show-Phase
      Show-Phase 'ON THE GUI' 'LET IT IN'
      Write-Host ''
      Show-Panel @("$([char]0x25B6) NEXT STEP // LET IT IN ON THE GUI'S DEVICES PAGE") $look.Amber
      $joinedAs = "$($asked.name)"
      if ($joinedAs -cnotmatch '^[a-z0-9][a-z0-9-]{0,62}$') { $joinedAs = 'NAME' }
      Write-Host "Asked to join as $joinedAs (its name on the fleet's network). Let it in on the GUI's Devices page ($origin/fleet#devices/add), or there:"
      Write-Host "  lmice fleet asked let-in $joinedAs -y" @copy
      return
    }
    Show-Phase "ON $($controller.ToUpper())" 'JOIN'
    Write-Host ''
    Show-Panel @("$([char]0x25B6) NEXT STEP // RUN THIS ON $($controller.ToUpper())") $look.Amber
    Write-Host "Last step, on $controller (it adds this PC to the fleet and checks that it answers):"
    Write-Host "  lmice fleet join $name --target $user@$address -y" @copy
  } finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
    # Ctrl+C while a line was being rewritten: the prompt starts on a clean one.
    if ($look.Busy) { Show-Busy '' }
    if ($look.Phase) { Show-Phase 'FAIL'; Show-Stripe 'Red' }
  }
}
  } finally { $env:PSModulePath = $lmiceModulePath }
}
