# lmice off a Windows PC: everything its install line put there. One script,
# three ways in:
#
#   Settings, Apps, Installed apps, lmice, Uninstall   (each install line
#     registers it there, with this script beside lmice.exe)
#   lmice uninstall -y                                  (lmice.exe runs this
#     same script, built in, in a window of its own: lmice.exe cannot
#     remove itself while it runs; lmice uninstall -n is its plan)
#   irm SITE/uninstall | iex                            (an install from
#     before that entry; SITE is the address the install line came from)
#
# What it removes, each only where it is:
#   - lmice link and every task in Task Scheduler's \LinuxMice\ folder
#   - lmice.exe, its versions and the products its line added beside it
#     (%USERPROFILE%\.lmice, or %LOCALAPPDATA%\lmice from before), its place on your PATH, its Start menu entry
#     and its entry in Settings, Apps
#   - this PC's reach key out of Windows' ssh-agent
#   - after one administrator prompt, what lmice's record names
#     (%ProgramData%\LinuxMice\added.txt, written by the join's SSH steps,
#     the reach line and lmice fleet join; read only where an administrator
#     wrote it): the fleet's keys out of Windows' SSH server; that server
#     itself where lmice's join installed it (not over SSH: the session would
#     end halfway), else its sshd_config and firewall rule as they were
#     before lmice, while each is still as lmice left it; Windows' ssh-agent
#     back to how it started before the reach line set it to start with
#     Windows; lmice's record and status files
# What it keeps: your settings, keys and change log (%USERPROFILE%\.config\
# linuxmice, %USERPROFILE%\.local\state\linuxmice, %LOCALAPPDATA%\LinuxMice)
# move into one folder, %USERPROFILE%\lmice-removed-DATE; delete that folder
# when you no longer need what was in it.
#
# Its words: plan (what it would do, nothing changed), lines (one line per
# item, for lmice uninstall to read), settings (wait for Enter at the end,
# for the window Settings or lmice.exe opened). Run again, it finds nothing
# and says so. Its own part uses cmdlets and Windows' own programs only, so
# it runs where PowerShell is held to Constrained Language Mode; there the
# administrator's part is not handed on (Start-LmiceElevated holds and
# checks it with .NET, which that mode refuses), and it says so. It never bypasses UAC,
# Intune or a policy. (lmicego/uninstall.ps1 in lmice's repository.)

$lmiceFromSettings = @($args) -contains 'settings'
$lmicePlan = @($args) -contains 'plan'
$lmiceLines = @($args) -contains 'lines'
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
  # Windows' own System32 and ProgramData, as .NET reads System32 from
  # Windows, never %SystemRoot% or %ProgramData%, which every program of this
  # account may set (HKCU\Environment): what runs as administrator is
  # Windows' own PowerShell, and the administrator's part takes its folders
  # from Windows too (its own first lines, windowsfolders_test.go).
  $windowsSystem = "$([Environment]::SystemDirectory)"
  $windowsProgramData = ($windowsSystem -replace '^([A-Za-z]:).*$', '$1') + '\ProgramData'
  $windowsPowerShell = $windowsSystem + '\WindowsPowerShell\v1.0\powershell.exe'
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
  $stamp = Get-Date -Format 'yyyy-MM-dd-HHmmss'
  $dir = Join-Path $env:USERPROFILE '.lmice'
  if (-not (Test-Path -LiteralPath (Join-Path $dir 'lmice.exe')) -and $env:LOCALAPPDATA -and (Test-Path -LiteralPath (Join-Path $env:LOCALAPPDATA 'lmice\lmice.exe'))) { $dir = Join-Path $env:LOCALAPPDATA 'lmice' }
  $settings = Join-Path $env:USERPROFILE '.config\linuxmice'
  $state = Join-Path $env:USERPROFILE '.local\state\linuxmice'
  $data = Join-Path $env:LOCALAPPDATA 'LinuxMice'
  $programData = Join-Path $windowsProgramData 'LinuxMice'
  $entry = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\lmice'
  $removed = Join-Path $env:USERPROFILE "lmice-removed-$stamp"
  $done = @()
  $left = @()
  Set-Location $env:USERPROFILE

  # What is here, read once: the plan lists it, the removal takes it off.
  # lmice link and any other program running from its folder (lmice's, and
  # a product its install line put beside it).
  $running = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { "$($_.Path)" -like "$dir\*" })
  $tasks = @(& (Join-Path $windowsSystem 'schtasks.exe') /Query /FO CSV /NH 2>$null | ForEach-Object { "$_".Split(',')[0].Trim('"') } | Where-Object { $_ -like '\LinuxMice\*' } | Sort-Object -Unique)
  $sshAdd = Get-Command ssh-add.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
  $agentKeys = @()
  if ($sshAdd -and (Test-Path $state)) {
    $agentKeys = @(Get-ChildItem -Path $state -Recurse -File -Filter 'id_ed25519' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
  }
  $viaRegistry = $false
  try { $user = "$([Environment]::GetEnvironmentVariable('Path', 'User'))" }
  catch {
    # Constrained Language Mode: the value Windows reads at sign-in.
    $viaRegistry = $true
    $user = "$((Get-ItemProperty -Path 'HKCU:\Environment' -Name Path -ErrorAction SilentlyContinue).Path)"
  }
  $parts = @($user -split ';' | Where-Object { $_ })
  try { $menu = Join-Path ([Environment]::GetFolderPath('Programs')) 'lmice.lnk' } catch { $menu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\lmice.lnk' }

  if ($lmicePlan) {
    # Each item: what is done with it, its kind, what, and a detail.
    $items = @()
    if ($running) { $items += "stop|process|lmice, running|$($running.Count) program(s) from $dir" }
    foreach ($t in $tasks) { $items += "remove|job|$t|a task in Task Scheduler (a system one after the administrator prompt)" }
    foreach ($k in $agentKeys) { $items += "take out of Windows' ssh-agent|key|$k|this PC's key for the fleet it reaches" }
    if ($parts -contains $dir) { $items += "take off your PATH|path|$dir|for new terminals" }
    if (Test-Path $programData) {
      # What lmice's record names (the removal reads it only where an
      # administrator wrote it).
      $record = @(Get-Content (Join-Path $programData 'added.txt') -ErrorAction SilentlyContinue)
      $ours = (Test-Path (Join-Path $programData 'sshd-installed.txt')) -or @($record | Where-Object { "$_" -like 'capability OpenSSH.Server*' }).Count -gt 0
      $what = "the fleet's keys out of Windows' SSH server and lmice's status files"
      if ($ours) { $what += ", and Windows' SSH server, which lmice's join installed (at the PC itself, not over SSH)" }
      else {
        if (@($record | Where-Object { "$_" -like 'config sshd_config *' }).Count) { $what += ", sshd_config as it was before lmice where it is still lmice's version" }
        if (@($record | Where-Object { "$_" -like 'firewall OpenSSH-Server-In-TCP *' }).Count) { $what += ", its firewall rule as it was before lmice narrowed it where it is still lmice's" }
      }
      $agentWas = @($record | Where-Object { "$_" -match '^service ssh-agent [A-Za-z]+ [A-Za-z]+$' }) | Select-Object -First 1
      if ($agentWas) { $what += ", Windows' ssh-agent back to starting $("$agentWas".Split(' ')[2]) as before the reach line" }
      $items += "after one administrator prompt|admin|$programData|$what"
    }
    if (Test-Path $dir) { $items += "remove|program|$dir|lmice.exe, its versions and the products its line added beside it" }
    if (Test-Path -LiteralPath $menu) { $items += "remove|entry|$menu|its Start menu entry" }
    if (Test-Path $entry) { $items += "remove|entry|Settings, Apps, lmice|its entry there" }
    foreach ($p in @(@($settings, 'your settings and the fleet folder'), @($state, 'keys and holds'), @($data, 'its change log'))) {
      if (Test-Path $p[0]) { $items += "keep, in $removed|keep|$($p[0])|$($p[1])" }
    }
    if ($lmiceLines) {
      if (-not $items) { 'nothing=yes' }
      foreach ($i in $items) { "item=$i" }
      if (@($items | Where-Object { "$_" -like '*|keep|*' })) { "kept=$removed" }
    } elseif (-not $items) {
      Write-Host 'lmice is not on this PC: nothing of it was found, nothing changed.'
    } else {
      Write-Host 'lmice uninstall would, on this PC:'
      foreach ($i in $items) {
        $f = "$i".Split('|')
        Write-Host "  - $($f[0]): $($f[2]) ($($f[3]))"
      }
      Write-Host ''
      Write-Host 'Nothing changed. lmice uninstall -y, or Settings, Apps, lmice, Uninstall, takes it off.'
    }
    return
  }

  Write-Host 'lmice uninstall: taking lmice off this PC'
  if ($running) {
    $running | Stop-Process -Force -ErrorAction SilentlyContinue
    $done += "stopped lmice ($($running.Count) running)"
  }

  # Its tasks: the link's is this account's; a system one needs the
  # administrator step below.
  $systemTasks = @()
  foreach ($t in $tasks) {
    & (Join-Path $windowsSystem 'schtasks.exe') /Delete /TN $t /F 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { $done += "removed the task $t" } else { $systemTasks += $t }
  }

  # The reach key out of Windows' ssh-agent, before its file moves.
  foreach ($k in $agentKeys) {
    & $sshAdd.Source -d $k 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { $done += "the key $k out of Windows' ssh-agent" }
  }

  # Off your PATH: your account's own Path, as the install line put it there.
  if ($parts -contains $dir) {
    $rest = @($parts | Where-Object { $_ -ne $dir }) -join ';'
    try {
      if ($viaRegistry) { Set-ItemProperty -Path 'HKCU:\Environment' -Name Path -Value $rest -Type ExpandString -ErrorAction Stop }
      else { [Environment]::SetEnvironmentVariable('Path', $rest, 'User') }
      $done += "$dir off your PATH (new terminals)"
    } catch { $left += "$dir is still on your PATH ($($_.Exception.Message)): Settings, Edit environment variables for your account" }
  }

  # What lmice changed outside its own folders, after one administrator
  # prompt (administrator files): the fleet's keys out of Windows' SSH
  # server; that server removed where lmice's join installed it, else its
  # sshd_config and firewall rule as they were before lmice; Windows'
  # ssh-agent as it was before the reach line; lmice's system task and
  # status files. Each from lmice's record (added.txt, windows-ssh.ps1), and
  # for a join from before it, keys.txt and sshd-installed.txt. In an
  # administrator PowerShell: this one when it is one (an administrator's
  # SSH session), else after one UAC prompt.
  if ((Test-Path $programData) -or $systemTasks) {
    $system = @'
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
$stamp = '@STAMP@'
$programData = $lmiceData
$ssh = Join-Path $lmiceProgramData 'ssh'
$f = Join-Path $ssh 'administrators_authorized_keys'
$cfg = Join-Path $ssh 'sshd_config'
# Read only where an administrator wrote it: a standard account may add
# files in ProgramData, and this runs as an administrator.
$record = @()
$listed = @()
$ours = $false
# A step that fails keeps lmice's record, so a later run can finish it.
$keep = $false
foreach ($n in 'added.txt', 'keys.txt', 'sshd-installed.txt') {
  $p = Join-Path $programData $n
  if (-not (Test-Path -LiteralPath $p)) { continue }
  if ("$((Get-Acl -LiteralPath $p).Sddl)" -notmatch '^O:(BA|SY)') { "left=$p was not written by an administrator, so it was not read"; continue }
  if ($n -eq 'added.txt') { $record = @(Get-Content -LiteralPath $p) } elseif ($n -eq 'keys.txt') { $listed = @(Get-Content -LiteralPath $p) } else { $ours = $true }
}
$listed += @($record | Where-Object { "$_".StartsWith('key ') } | ForEach-Object { "$_".Substring(4) })
if (@($record | Where-Object { "$_" -match '^capability OpenSSH\.Server~' }).Count) { $ours = $true }
if (Test-Path $f) {
  $lines = @(Get-Content $f)
  $kept = @($lines | Where-Object { $_ -notmatch ' linuxmice-fleet@' -and $listed -notcontains $_ })
  if ($kept.Count -ne $lines.Count) {
    try {
      Copy-Item $f "$f.bak-$stamp" -ErrorAction Stop
      Set-Content -Path $f -Value $kept -Encoding ascii -ErrorAction Stop
      "done=the fleet's keys out of Windows' SSH server ($($lines.Count - $kept.Count); the file before is kept as administrators_authorized_keys.bak-$stamp)"
    } catch { $keep = $true; "left=the fleet's keys are still in $f ($($_.Exception.Message)): run this again" }
  }
}
foreach ($t in @(& (Join-Path $lmiceSystem 'schtasks.exe') /Query /FO CSV /NH 2>$null | ForEach-Object { "$_".Split(',')[0].Trim('"') } | Where-Object { $_ -like '\LinuxMice\*' } | Sort-Object -Unique)) {
  & (Join-Path $lmiceSystem 'schtasks.exe') /Delete /TN $t /F 2>$null | Out-Null
  if ($LASTEXITCODE -eq 0) { "done=removed the task $t" } else { "left=the task ${t}: Task Scheduler, LinuxMice, delete it" }
}
# An SSH server that was there before lmice stays: its sshd_config and its
# firewall rule go back to how they were, each only while it is still as
# lmice left it (a change made since stays), and nothing is said when it is
# as it was already (a second run).
$restart = $false
if (-not $ours) {
  $configs = @($record | Where-Object { "$_" -match '^config sshd_config sshd_config\.bak-[0-9]{8}-[0-9]{6} [0-9a-f]{64}$' })
  if ($configs) {
    # The copy from before lmice's first change; lmice's version as its last change left it.
    $before = Join-Path $ssh ("$($configs[0])".Split(' ')[2])
    $mine = "$($configs[-1])".Split(' ')[3]
    $now = ''
    if (Test-Path -LiteralPath $cfg) { $now = (Get-FileHash -Algorithm SHA256 -LiteralPath $cfg).Hash.ToLower() }
    if (-not (Test-Path -LiteralPath $before)) { "left=sshd_config keeps lmice's settings: its copy from before lmice ($before) is not there any more" }
    elseif ($now -eq (Get-FileHash -Algorithm SHA256 -LiteralPath $before).Hash.ToLower()) { }
    elseif ($now -ne $mine) { "left=sshd_config was changed after lmice changed it, so it stays as it is; its copy from before lmice is $before" }
    else {
      try {
        Copy-Item -LiteralPath $cfg "$cfg.bak-$stamp" -ErrorAction Stop
        Copy-Item -LiteralPath $before $cfg -Force -ErrorAction Stop
        $restart = $true
        "done=sshd_config as it was before lmice (from $before; lmice's version kept as sshd_config.bak-$stamp)"
      } catch { $keep = $true; "left=sshd_config keeps lmice's settings ($($_.Exception.Message)): run this again; its copy from before lmice is $before" }
    }
  } elseif ((Test-Path -LiteralPath $cfg) -and (@(Get-Content -LiteralPath $cfg -TotalCount 2) -join '|') -eq 'PasswordAuthentication no|KbdInteractiveAuthentication no') {
    "left=sshd_config starts with lmice's two keys-only lines, and lmice's record names no copy from before (a join by an older lmice), so it stays as it is; its earlier copies are beside it as sshd_config.bak-*"
  }
  $wall = @($record | Where-Object { "$_" -match '^firewall OpenSSH-Server-In-TCP (new|[A-Za-z,]+ [A-Za-z0-9.:/,-]+)$' }) | Select-Object -First 1
  $rule = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue
  $allows = ''
  if ($rule) { $allows = @(($rule | Get-NetFirewallAddressFilter).RemoteAddress) -join ',' }
  # The rule is still lmice's while it allows a scope lmice set: the
  # tailnet's 100.64.0.0/10 (every join before 2026-11-17) or one the
  # record names (scope LIST, the fleet's networks then). Windows reads
  # a.b.c.d/N back as a.b.c.d/MASK (100.64.0.0/10 as
  # 100.64.0.0/255.192.0.0), so both sides are compared in that form,
  # sorted (windows-ssh.ps1's Get-ScopeRead).
  function Get-ScopeRead([string[]]$cidrs) {
    (@($cidrs | ForEach-Object {
      $p = @("$_" -split '/')
      if ($p.Count -ne 2 -or "$($p[1])".Contains('.')) { "$_" } else {
        $bits = [int]$p[1]
        $mask = @(0..3 | ForEach-Object { $b = $bits - 8 * $_; if ($b -ge 8) { 255 } elseif ($b -le 0) { 0 } else { 256 - @(128, 64, 32, 16, 8, 4, 2)[$b - 1] } })
        "$($p[0])/$($mask -join '.')"
      }
    }) | Sort-Object) -join ','
  }
  $scopes = @(Get-ScopeRead @('100.64.0.0/10')) + @($record | Where-Object { "$_" -match '^scope OpenSSH-Server-In-TCP [0-9./,]+$' } | ForEach-Object { Get-ScopeRead @("$_".Split(' ')[2] -split ',') })
  $narrowed = [bool]$rule -and (Get-ScopeRead @($allows -split ',')) -in $scopes
  if ($wall -and $rule) {
    $was = @("$wall".Split(' '))
    if ($was[2] -eq 'new') {
      if ($narrowed) {
        try { Remove-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction Stop; "done=removed the firewall rule for SSH that lmice's join made" }
        catch { $keep = $true; "left=the firewall rule OpenSSH-Server-In-TCP that lmice's join made ($($_.Exception.Message)): run this again" }
      }
      else { "left=the firewall rule OpenSSH-Server-In-TCP, which lmice's join made, was changed after (it allows $allows now), so it stays" }
    } elseif ($narrowed) {
      try {
        $rule | Set-NetFirewallRule -Profile ($was[2] -split ',') -RemoteAddress ($was[3] -split ',') -ErrorAction Stop
        "done=the firewall rule for SSH as it was before lmice: from $($was[3] -replace ',', ', '), profile $($was[2] -replace ',', ', ')"
      } catch { $keep = $true; "left=the firewall rule OpenSSH-Server-In-TCP stays open to $allows only ($($_.Exception.Message)): run this again; before lmice it allowed $($was[3])" }
    } elseif ($allows -ne $was[3]) {
      "left=the firewall rule OpenSSH-Server-In-TCP was changed after lmice narrowed it (it allows $allows now), so it stays as it is; before lmice it allowed $($was[3])"
    }
  } elseif ($rule -and $narrowed) {
    "left=the firewall rule OpenSSH-Server-In-TCP stays open to $allows only: lmice narrowed it before it kept a record (a join by an older lmice), so what it allowed before is not known"
  }
}
if ($restart) {
  if ($env:SSH_CLIENT) { "left=Windows' SSH server uses its settings from before lmice once it restarts: Restart-Service sshd at the PC itself (over SSH the session would end halfway), or the PC's next restart" }
  else {
    try { Restart-Service sshd -Force -ErrorAction Stop; "done=Windows' SSH server restarted with them" }
    catch { "left=Windows' SSH server uses its settings from before lmice once it restarts ($($_.Exception.Message)): Restart-Service sshd as an administrator, or the PC's next restart" }
  }
}
# Windows' ssh-agent as it was before the reach line set it to start with
# Windows, while it still does.
$agentWas = @($record | Where-Object { "$_" -match '^service ssh-agent (Automatic|Manual|Disabled) (Running|Stopped)$' }) | Select-Object -First 1
$agent = Get-Service ssh-agent -ErrorAction SilentlyContinue
if ($agentWas -and $agent) {
  $was = @("$agentWas".Split(' '))
  if ("$($agent.StartType)" -eq $was[2]) { }
  elseif ("$($agent.StartType)" -ne 'Automatic') { "left=Windows' ssh-agent starts $($agent.StartType) now, set so after lmice's reach line, so it stays as it is" }
  else {
    try {
      Set-Service ssh-agent -StartupType $was[2] -ErrorAction Stop
      if ($was[3] -eq 'Stopped') { Stop-Service ssh-agent -Force -ErrorAction SilentlyContinue }
      "done=Windows' ssh-agent as it was before lmice's reach line: starts $($was[2]), $($was[3].ToLower())"
    } catch { $keep = $true; "left=Windows' ssh-agent still starts with Windows ($($_.Exception.Message)): run this again; before lmice's reach line it started $($was[2])" }
  }
}
# The SSH server lmice's join installed: removed at the PC itself. Over SSH
# the record stays, so a run at the PC finds it.
if ($ours) {
  if ($env:SSH_CLIENT) {
    "left=Windows' SSH server, which lmice's join installed: run this at the PC itself to remove it too (over SSH the session would end halfway)"
    $keep = $true
  } else {
    Stop-Service sshd -Force -ErrorAction SilentlyContinue
    $cap = Get-WindowsCapability -Online | Where-Object { $_.Name -like 'OpenSSH.Server*' -and "$($_.State)" -eq 'Installed' } | Select-Object -First 1
    if ($cap) { Remove-WindowsCapability -Online -Name $cap.Name | Out-Null }
    Remove-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue
    "done=Windows' SSH server removed (lmice's join had installed it)"
  }
}
if (-not $keep) {
  Remove-Item $programData -Recurse -Force -ErrorAction SilentlyContinue
  if (-not (Test-Path $programData)) { "done=removed lmice's record and status files ($programData)" }
}
'@
    # One way for both: the steps handed to Windows PowerShell as
    # administrator through Start-LmiceElevated (held, copied into a folder
    # only administrators may change, checked, then run), with no prompt
    # when this already is an administrator's (an SSH session), else after
    # one UAC prompt. Their answer comes back in that folder.
    # Windows' own answer (WindowsPrincipal), else whoami's integrity level,
    # as the data block asks; neither answering means a prompt.
    $elevated = $null
    try { $elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { $elevated = $null }
    if ($null -eq $elevated) { $elevated = "$(& (Join-Path $windowsSystem 'whoami.exe') /groups 2>$null)" -match 'S-1-16-(12288|16384)\b' }
    $said = @()
    try {
      if (-not $elevated) {
        # What Windows would hand the administrator's PowerShell from this
        # account's environment and what acts before its first line: refused
        # here, before the prompt (advisory: the launcher asks again as
        # administrator).
        $unsafe = @(Get-LmiceUnsafeEnvironment)
        if ($unsafe.Count) {
          $remove = @($unsafe | ForEach-Object { "reg delete `"$(Split-Path $_)`" /v $(Split-Path $_ -Leaf) /f" }) -join '; '
          throw "your account's environment holds $($unsafe -join ', '), which Windows hands a PowerShell run as administrator and which could make it load a program of your account's. Remove each in your own terminal ($remove), sign out and in again"
        }
        Write-Host 'Windows asks for administrator rights once, for the fleet keys in its SSH server: click Yes.'
      }
      # A refusal of its own (lmice's folder in ProgramData not lmice's)
      # comes back as a left= line.
      $systemRun = Complete-LmiceElevated (Start-LmiceElevated ("try {`n& {`n" + $system.Replace('@STAMP@', $stamp) + "`n} *>&1`n} catch { 'left=the administrator part stopped: ' + `$_.Exception.Message }`n") -Answer -Already:$elevated)
      if ($systemRun.Why) { throw $systemRun.Why }
      $said = $systemRun.Lines
      if (-not @($said | Where-Object { "$_" -match '^(done|left|error)=' }).Count -and $systemRun.Code -ne 0) { throw "it ended with code $($systemRun.Code) and said nothing" }
    } catch {
      $left += "the administrator part was not run ($($_.Exception.Message)): run this again and click Yes, so the fleet's keys leave Windows' SSH server"
    }
    foreach ($l in $said) {
      if ("$l" -like 'done=*') { $done += "$l".Substring(5) } elseif ("$l" -like 'left=*') { $left += "$l".Substring(5) } elseif ("$l" -like 'error=folder|*') { $left += "the administrator part stopped: " + "$l".Split('|', 3)[2] }
    }
  }

  # Your settings, keys and change log, kept in one folder.
  $keptTo = @()
  foreach ($p in @(@($settings, 'config'), @($state, 'state'), @($data, 'data'))) {
    if (Test-Path $p[0]) {
      New-Item -ItemType Directory -Force $removed | Out-Null
      try {
        Move-Item -Path $p[0] -Destination (Join-Path $removed $p[1]) -ErrorAction Stop
        $keptTo += $p[0]
      } catch { $left += "$($p[0]) stayed ($($_.Exception.Message))" }
    }
  }
  # Their parent folders go too when nothing else is in them.
  foreach ($parent in @((Join-Path $env:USERPROFILE '.local\state'), (Join-Path $env:USERPROFILE '.local'), (Join-Path $env:USERPROFILE '.config'))) {
    if ((Test-Path $parent) -and -not (Get-ChildItem -Path $parent -Force -ErrorAction SilentlyContinue)) { Remove-Item $parent -Force -ErrorAction SilentlyContinue }
  }

  # lmice.exe and its versions, then its entry in Settings, Apps (kept when
  # the folder stayed, so Uninstall there can finish it).
  if (Test-Path $dir) {
    try {
      Remove-Item -Path $dir -Recurse -Force -ErrorAction Stop
      $done += "removed $dir (lmice.exe and its versions)"
    } catch { $left += "$dir stayed ($($_.Exception.Message)): close what uses it and run this again" }
  }
  # The Start menu entry the install line made (lmice.lnk to lmice.exe).
  if (Test-Path -LiteralPath $menu) {
    Remove-Item -LiteralPath $menu -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $menu) { $left += "the Start menu entry $menu stayed: delete it" } else { $done += 'its Start menu entry' }
  }
  if ((Test-Path $entry) -and -not (Test-Path $dir)) {
    Remove-Item -Path $entry -Recurse -ErrorAction SilentlyContinue
    $done += 'its entry in Settings, Apps'
  }

  if (-not $done -and -not $keptTo -and -not $left) {
    Write-Host 'lmice is not on this PC: nothing of it was found, nothing changed.'
  } else {
    foreach ($d in $done) { Write-Host "  - $d" }
    if ($keptTo) {
      Write-Host "  - kept in $removed`: your settings, keys and change log ($($keptTo -join ', ')); delete that folder when you no longer need them:"
      Write-Host "      Remove-Item -Recurse -Force '$removed'"
    }
    Write-Host ''
    if ($left) {
      Write-Host 'lmice is off this PC, except:'
      foreach ($l in $left) { Write-Host "  - $l" }
    } else {
      Write-Host 'lmice is off this PC.'
    }
  }
  # The copy lmice uninstall -y started from the temporary folder goes too.
  if ($PSCommandPath -and (Split-Path -Leaf $PSCommandPath) -like 'lmice-uninstall-run-*.ps1') {
    Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue
  }
  if ($lmiceFromSettings) {
    try { $null = Read-Host 'Press Enter to close' } catch { }
  }
}
  } finally { $env:PSModulePath = $lmiceModulePath }
}
