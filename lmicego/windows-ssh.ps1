$ErrorActionPreference = 'Stop'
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
$status = Join-Path $lmiceData 'ssh-setup.txt'
# What it is doing, newest last, for the install line to show while it
# waits; the status file keeps its one line (working, then ok= or error=).
$stepFile = Join-Path $lmiceData 'ssh-setup-step.txt'
function Step($what) { Add-Content -Path $stepFile -Value "step=$what" -ErrorAction SilentlyContinue }
# lmice's record of what it changed on this PC outside its own folders,
# %ProgramData%\LinuxMice\added.txt, one line each, each written once, so
# its uninstall (uninstall.ps1) puts back exactly that: "key LINE" (a line it
# added to administrators_authorized_keys), "capability NAME" (the SSH server,
# where it installed it), "config sshd_config BACKUP SHA256" (the file before,
# kept beside it, and lmice's version), "firewall NAME PROFILE ADDRESSES" (the
# rule before lmice narrowed it, or "new"), and from the reach line "service
# NAME STARTTYPE STATUS". The same record as ~/.local/state/linuxmice/added.txt
# on Linux, machine-wide here: what it names needs an administrator.
$record = Join-Path (Split-Path $status) 'added.txt'
function Add-Record([string]$line) { if (@(Get-Content $record -ErrorAction SilentlyContinue) -notcontains $line) { Add-Content -Path $record -Value $line } }
function Test-Recorded([string]$kind) { @(Get-Content $record -ErrorAction SilentlyContinue | Where-Object { "$_".StartsWith("$kind ") }).Count -gt 0 }
# A setup an earlier run started goes on when its window is closed; run
# again, the line waits for it instead of racing it. It is the process the
# step file names, started before that file was last written (an id used
# again later belongs to a newer process).
try {
  if ("$(Get-Content $stepFile -TotalCount 1 -ErrorAction SilentlyContinue)" -match '^pid=(\d+)$' -and [int]$Matches[1] -ne $PID) {
    $earlier = Get-Process -Id ([int]$Matches[1]) -ErrorAction SilentlyContinue
    if ($earlier -and $earlier.StartTime -le (Get-Item $stepFile).LastWriteTime) {
      Step 'waiting for the setup an earlier run started'
      $earlier | Wait-Process -Timeout 1200
    }
  }
} catch { }
'working' | Set-Content $status
"pid=$PID" | Set-Content $stepFile -ErrorAction SilentlyContinue
try {
  Step "checking for Windows' SSH server"
  # Listing Windows' optional features is slow, so only when sshd is missing.
  if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
    Step "installing Windows' OpenSSH server, can take minutes"
    $cap = Get-WindowsCapability -Online | Where-Object Name -like 'OpenSSH.Server*' | Select-Object -First 1
    Add-WindowsCapability -Online -Name $cap.Name | Out-Null
    # lmice installed it, so lmice's uninstall removes it again.
    Add-Record "capability $($cap.Name)"
  }
  Step 'starting the SSH server, with Windows from now on'
  Set-Service sshd -StartupType Automatic
  Start-Service sshd
  Step 'adding the fleet key'
  $f = Join-Path $lmiceProgramData 'ssh\administrators_authorized_keys'
  foreach ($k in @(@KEYS@)) {
    # A key lmice adds is recorded, so its uninstall takes out that one and
    # leaves a key that was there before.
    if (-not (Test-Path $f) -or -not (Select-String -Path $f -SimpleMatch $k -Quiet)) { Add-Content -Path $f -Value $k; Add-Record "key $k" }
  }
  & (Join-Path $lmiceSystem 'icacls.exe') $f /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F' | Out-Null
  # The fleet's own networks (its fleet file's [fleet] networks: the
  # tailnet's 100.64.0.0/10 by default, or a WireGuard network of the
  # fleet's), the only addresses SSH is let in from.
  $scope = @(@NETWORKS@)
  Step "firewall: $($scope -join ', ') only"
  # A scope as Windows reads it back: each a.b.c.d/N as a.b.c.d/MASK
  # (100.64.0.0/10 as 100.64.0.0/255.192.0.0), sorted, joined by commas.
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
  # lmice's own scopes: this one, the tailnet's (every join before
  # 2026-11-17), and each one recorded.
  $ours = @((Get-ScopeRead $scope), (Get-ScopeRead @('100.64.0.0/10'))) + @(Get-Content $record -ErrorAction SilentlyContinue | Where-Object { "$_" -match '^scope OpenSSH-Server-In-TCP [0-9./,]+$' } | ForEach-Object { Get-ScopeRead @("$_".Split(' ')[2] -split ',') })
  # The rule as it was is recorded the first time lmice narrows it, and the
  # scope lmice sets each time, so the uninstall knows the rule is still
  # lmice's.
  $rule = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue
  if ($rule) {
    $now = @(($rule | Get-NetFirewallAddressFilter).RemoteAddress)
    if (-not (Test-Recorded 'firewall') -and (Get-ScopeRead $now) -notin $ours) { Add-Record "firewall OpenSSH-Server-In-TCP $("$($rule.Profile)" -replace ',\s*', ',') $($now -join ',')" }
    $rule | Set-NetFirewallRule -RemoteAddress $scope -Profile Any
  } else {
    if (-not (Test-Recorded 'firewall')) { Add-Record 'firewall OpenSSH-Server-In-TCP new' }
    New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH Server (sshd)' -Direction Inbound -Protocol TCP -LocalPort 22 -Action Allow -RemoteAddress $scope -Profile Any | Out-Null
  }
  Add-Record "scope OpenSSH-Server-In-TCP $($scope -join ',')"
  # Keys only, like the Linux devices: Windows' sshd accepts passwords (and
  # keyboard-interactive, which asks for one) by default. Settings go first
  # in the file (sshd takes the first); the old config is kept next to it.
  Step 'keys only, no passwords'
  $cfg = Join-Path $lmiceProgramData 'ssh\sshd_config'
  # A first start writes the settings file a moment after Start-Service
  # returns (a fresh install's race): wait for it.
  for ($i = 0; $i -lt 30 -and -not (Test-Path $cfg); $i++) { Start-Sleep -Milliseconds 500 }
  if (-not (Test-Path $cfg)) { throw "Windows' SSH server has not written $cfg yet; run the line again in a minute" }
  $restart = $false
  $want = 'PasswordAuthentication', 'KbdInteractiveAuthentication'
  $missing = $want | Where-Object { -not (Select-String -Path $cfg -Pattern "^\s*$_\s+no" -Quiet) }
  if ($missing) {
    # The file before is kept beside it, and recorded with lmice's version,
    # so the uninstall puts it back while the file is still lmice's.
    $bak = "sshd_config.bak-$(Get-Date -Format yyyyMMdd-HHmmss)"
    Copy-Item $cfg (Join-Path (Split-Path $cfg) $bak)
    $lines = Get-Content $cfg | ForEach-Object { $line = $_; if ($want | Where-Object { $line -match "^\s*#?\s*$_\s" }) { "# $line" } else { $line } }
    Set-Content -Path $cfg -Value (($want | ForEach-Object { "$_ no" }) + $lines) -Encoding ascii
    Add-Record "config sshd_config $bak $((Get-FileHash -Algorithm SHA256 -LiteralPath $cfg).Hash.ToLower())"
    $restart = $true
  }
  "ok=$env:USERNAME" | Set-Content $status
  "ok=$env:USERNAME"
  if ($restart -or ((Get-Process sshd | Sort-Object StartTime | Select-Object -First 1).StartTime -lt (Get-Item $cfg).LastWriteTime)) {
    Step 'restarting the SSH server with these settings'
    if ($env:SSH_CLIENT) {
      # Over SSH a one-off system task restarts it: what the session starts dies with it.
      $when = (Get-Date).AddSeconds(10)
      $trigger = New-ScheduledTaskTrigger -Once -At $when
      $trigger.EndBoundary = $when.AddMinutes(5).ToString('s')
      # Two actions, run one after the other: net.exe waits for the stop. No PowerShell command line nested in a task.
      $action = @((New-ScheduledTaskAction -Execute (Join-Path $lmiceSystem 'net.exe') -Argument 'stop sshd'), (New-ScheduledTaskAction -Execute (Join-Path $lmiceSystem 'net.exe') -Argument 'start sshd'))
      $settings = New-ScheduledTaskSettingsSet -DeleteExpiredTaskAfter (New-TimeSpan -Minutes 10)
      Register-ScheduledTask -TaskName 'Restart sshd' -TaskPath '\LinuxMice\' -Action $action -Trigger $trigger -Settings $settings -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    } else {
      Restart-Service sshd -Force
    }
  }
} catch { "error=$($_.Exception.Message)" | Set-Content $status; "error=$($_.Exception.Message)" }
