# lmice deps fix on a Windows PC: the .NET runtimes moved on by Microsoft's
# own installers, the newest patch of the same major.minor (depsfix_dotnet.go
# fills in $apply, $day and the files, each NAME|URL|SHA512 as Microsoft's
# release metadata names them, read and checked by lmice before they reach
# this script). Without $apply it only reads: whether this session may
# install (an administrator's SSH session is elevated), the processes that
# run on a runtime folder of Program Files' dotnet\shared, and the runtimes
# the PC lists. With $apply, as the account lmice logs in with: every file
# downloaded into %LOCALAPPDATA%\lmice\dotnet-fix-DAY (a folder of that name
# already gets a suffix, never reused), every file checked, its SHA-512
# against the metadata's and a valid Authenticode signature whose subject
# names O=Microsoft Corporation, and on any failure nothing is installed;
# then the processes on a runtime folder read, each installer run with
# /install /quiet /norestart, where exit 0 is done and 3010 done with a
# restart wanted, and the processes read before compared with the folders
# that are left. An installer removes the older patch's folder while a
# program started before it keeps running on it, and that program's next
# load from the folder fails (a graphics vendor's service once
# crashed at shutdown, unable to load netstandard from a removed .NET
# 10.0.10). Such a process still running is stranded: a Windows service
# (its process id is a Win32_Service's ProcessId) is restarted with
# Restart-Service, so it loads the new patch, and checked Running, once and
# no further when it fails; any other program still running after those
# restarts is never stopped by lmice, only named, and the PC wants a
# restart, or that program closed and opened again, before its next
# shutdown. The modules are read twice: by this PowerShell, then what it
# could not read, above all the 32-bit processes of which a 64-bit session
# is shown only WOW64's own modules (an x86 runtime's users, such as a
# vendor's 32-bit services), by 32-bit PowerShell from SysWOW64, handed
# the same read function as plain text on its stdin (@READ32@, filled in
# by lmice, as powershellStdin shapes it; a native command and cmdlets
# only, so it runs in Constrained Language Mode too). A
# process neither read returns (PowerShell reads such a property as $null,
# never as an error: a protected process; or a 32-bit one when 32-bit
# PowerShell could not run or finish, which read32= says with its reason)
# is counted and named as unread, never taken as fine. The files stay in
# the folder.
# Cmdlets, whoami.exe, dotnet.exe and 32-bit powershell.exe; the TLS line
# is install.ps1's. It prints key=value lines, which lmice reads:
#   admin=yes|no             whether this session is elevated
#   uses=NAME|PID|FRAMEWORK|VERSION|SHARED|SERVICES
#                            without $apply: a process on SHARED\FRAMEWORK\VERSION
#                            (SHARED a Program Files dotnet\shared), and the
#                            Windows services it is, comma-separated, if any
#   unread=COUNT|NAMES       the processes neither read returned
#   read32=ok|COUNT          32-bit PowerShell read COUNT this one could not, or
#   read32=none|             this one read every process, so no second read, or
#   read32=failed|WHY|NAMES  it could not, and these 32-bit processes are unread
#   dir=PATH                 the folder the files went into
#   checked=NAME|SUBJECT     a file whose hash and signature are right
#   installed=NAME|CODE      an installer's exit code
#   stranded=NAME|PID|FRAMEWORK|VERSION
#                            after the installers: a process still running on
#                            a runtime folder that is gone
#   restarted=SERVICE|ok     a stranded service restarted and Running, or
#   restarted=SERVICE|failed DETAIL
#   restart=wanted|NAMES     a program that is not a service is stranded and
#                            still runs after the services' restarts (its
#                            names), or an installer exited 3010
#   runtime=LINE             dotnet --list-runtimes, Program Files' and the 32-bit one's
#   error=KIND|NAME|DETAIL   admin, file, folder, download, hash, signature or
#                            install; no installer after it ran (after an
#                            install error the processes are still compared
#                            and the stranded services restarted)
$ErrorActionPreference = 'SilentlyContinue'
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
$apply = @APPLY@
$day = '@DAY@'
$named = @'
@FILES@
'@
$files = @($named -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })
function One($text) { "$text" -replace '[\r\n|]+', ' ' }
$admin = 'no'
if ("$(& (Join-Path $lmiceSystem 'whoami.exe') /groups 2>$null)" -match 'S-1-16-12288|S-1-16-16384') { $admin = 'yes' }
"admin=$admin"
$roots = @("$lmiceProgramFiles\dotnet\shared", "$lmiceProgramFilesX86\dotnet\shared")
$code32 = @'
@READ32@
'@
$ps32 = (Split-Path $lmiceSystem) + '\SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
$unread = @()
$read32 = 'none|'
# ReadModules: the modules of every process this PowerShell is shown, one
# line each: read=PID (read), on=NAME|PID|FRAMEWORK|VERSION|SHARED (it runs
# on a runtime folder under one of $roots), not=PID|NAME (no modules shown)
# and, with $wow, wow=PID|NAME (a 32-bit process of which only WOW64's own
# modules are shown). lmice also sends this function to 32-bit PowerShell.
function ReadModules($roots, $wow) {
  foreach ($p in @(Get-Process)) {
    $mods = $p.Modules
    if ($null -eq $mods) { "not=$($p.Id)|$(One $p.ProcessName)"; continue }
    $paths = @(foreach ($m in $mods) { "$($m.FileName)" })
    if ($wow -and ($paths -match '\\wow64(cpu|win)?\.dll$') -and -not ($paths -match '\\SysWOW64\\')) { "wow=$($p.Id)|$(One $p.ProcessName)"; continue }
    "read=$($p.Id)"
    $seen = @{}
    foreach ($f in $paths) {
      if ($f -notmatch '^(.*\\dotnet\\shared)\\([^\\]+)\\([0-9][^\\]*)\\' -or $roots -notcontains $Matches[1]) { continue }
      $k = "$(One $Matches[2])|$(One $Matches[3])|$(One $Matches[1])"
      if ($seen[$k]) { continue }
      $seen[$k] = 1
      "on=$(One $p.ProcessName)|$($p.Id)|$k"
    }
  }
}
# Read32: ReadModules in 32-bit PowerShell, $roots handed over in its
# environment; its lines and errors (Windows PowerShell writes those as
# CLIXML when its stderr is redirected; Uses takes the first error's
# text), then exit32=CODE, or start32=WHY when it could not start (a
# policy refusing it).
function Read32 {
  $ErrorActionPreference = 'Continue'
  $env:LMICE_DOTNET_SHARED = $roots -join ';'
  try {
    @($code32, '') | & $ps32 -NoProfile -NonInteractive -OutputFormat Text -Command - 2>&1 | ForEach-Object { "$_" }
    "exit32=$LASTEXITCODE"
  } catch { "start32=$(One $_.Exception.Message)" }
  Remove-Item -LiteralPath Env:LMICE_DOTNET_SHARED
}
# Uses: each process on a runtime folder, NAME|PID|FRAMEWORK|VERSION|SHARED|SERVICES,
# what this PowerShell could not read from 32-bit PowerShell; the
# processes neither read in $unread, and how the 32-bit read went in
# $read32.
function Uses {
  $svc = @{}
  foreach ($s in @(Get-CimInstance -ClassName Win32_Service)) {
    $k = "$($s.ProcessId)"
    if ($k -eq '' -or $k -eq '0') { continue }
    if ($svc[$k]) { $svc[$k] = "$($svc[$k]),$(One $s.Name)" } else { $svc[$k] = One $s.Name }
  }
  $script:unread = @()
  $script:read32 = 'none|'
  $on = @()
  $wow = @()
  $not = @()
  foreach ($l in @(ReadModules $roots $true)) {
    $k, $v = $l -split '=', 2
    if ($k -eq 'on') { $on += $v } elseif ($k -eq 'wow') { $wow += $v } elseif ($k -eq 'not') { $not += $v }
  }
  if ($wow.Count -or $not.Count) {
    $got = @{}
    $on32 = @()
    $why = ''
    $first = ''
    $done = $false
    if (Test-Path -LiteralPath $ps32 -PathType Leaf) {
      foreach ($l in @(Read32)) {
        $k, $v = $l -split '=', 2
        if ($k -eq 'read') { $got[$v] = 1 } elseif ($k -eq 'on') { $on32 += $v } elseif ($k -eq 'done32') { $done = $true }
        elseif ($k -eq 'start32') { $why = "it could not start: $v" } elseif ($k -eq 'exit32') { if ($v -ne '0' -and -not $why) { $why = "exit $v" } }
        elseif (-not $first -and $l -match '<S S="Error">(.*?)</S>') { $first = "$(One ($Matches[1] -replace '_x000D__x000A_', ' '))".Trim() }
        elseif (-not $first -and $k -ne 'not' -and "$l".Trim() -and $l -notmatch '^(#< CLIXML|<Objs)') { $first = "$l".Trim() }
      }
      if (-not $why -and -not $done) { $why = 'its read did not finish' }
      if ($why -and $first) { $why = "${why}: $first" }
    } else { $why = "no 32-bit PowerShell at $ps32" }
    if (-not $why) { $on += $on32 }
    # What this read left unread and the 32-bit read returned is read; the
    # 32-bit ones it did not return are named for a failed read.
    $n = 0
    $left = @()
    foreach ($w in $wow + $not) {
      $id, $name = $w -split '\|', 2
      if (-not $why -and $got[$id]) { $n++; continue }
      $script:unread += $name
      if ($wow -contains $w) { $left += $name }
    }
    if ($why) { $script:read32 = "failed|$(One $why)|$(@($left | Sort-Object) -join ', ')" } else { $script:read32 = "ok|$n" }
  }
  $script:unread = @($script:unread | Sort-Object)
  foreach ($u in $on) { "$u|$($svc[($u -split '\|')[1]])" }
}
function Unread {
  "unread=$($script:unread.Count)|$($script:unread -join ', ')"
  "read32=$script:read32"
}
# Settle: the processes read before the installers whose folder is gone and
# that still run, each service among them restarted; a program still
# running after those restarts (a service's own child ends with it) wants
# the PC restarted.
function Running($name, $id) {
  $now = Get-Process -Id $id
  $null -ne $now -and (One $now.ProcessName) -eq $name
}
function Settle($before, $wanted) {
  $services = @()
  $programs = @()
  foreach ($u in $before) {
    $name, $id, $fw, $ver, $shared, $svcs = $u -split '\|'
    if ((Test-Path -LiteralPath "$shared\$fw\$ver" -PathType Container) -or -not (Running $name $id)) { continue }
    "stranded=$name|$id|$fw|$ver"
    if ($svcs) {
      foreach ($s in $svcs -split ',') { if ($services -notcontains $s) { $services += $s } }
    } elseif ($programs -notcontains "$name|$id") { $programs += "$name|$id" }
  }
  foreach ($s in $services) {
    try { Restart-Service -Name $s -ErrorAction Stop -WarningAction SilentlyContinue } catch { "restarted=$s|failed $(One $_.Exception.Message)"; continue }
    $state = "$((Get-Service -Name $s).Status)"
    if ($state -eq 'Running') { "restarted=$s|ok" } else { "restarted=$s|failed it is $(One $state) after its restart, not Running" }
  }
  $left = @()
  foreach ($e in $programs) {
    $name, $id = $e -split '\|'
    if ((Running $name $id) -and $left -notcontains $name) { $left += $name }
  }
  if ($left.Count -or $wanted) { "restart=wanted|$($left -join ', ')" }
}
function Fix {
  if ($admin -ne 'yes') { 'error=admin||this session is not elevated'; return }
  if (-not $files.Count) { 'error=file||no file was named'; return }
  foreach ($line in $files) {
    $name, $url, $hash = $line -split '\|'
    if ($name -notmatch '^[a-z]+(-[a-z]+)*-win-(x64|x86|arm64)\.exe$' -or $url -notmatch '^https?://' -or $hash -notmatch '^[0-9a-f]{128}$') { "error=file|$(One $name)|not a file lmice installs"; return }
  }
  try { if ("$([Net.ServicePointManager]::SecurityProtocol)" -ne 'SystemDefault') { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072 } } catch { }
  # A folder made new for this run in lmice's own (LinuxMice, above), its
  # permissions set as it is made: only SYSTEM and Administrators may
  # change it, so no program of the account's can swap an installer, or put
  # a DLL beside it, between its checks and its run. Never a folder of the
  # account's own (%LOCALAPPDATA%).
  $base = "$lmiceData\dotnet-fix-$day"
  $dir = $base
  $n = 1
  while (Test-Path -LiteralPath $dir) { $dir = "$base-$n"; $n++ }
  try { New-LmiceAdminFolder $dir '' } catch { "error=folder|$dir|$(One $_.Exception.Message)"; return }
  "dir=$dir"
  foreach ($line in $files) {
    $name, $url, $hash = $line -split '\|'
    try { Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile "$dir\$name" -ErrorAction Stop } catch { "error=download|$name|$(One $_.Exception.Message)"; return }
  }
  foreach ($line in $files) {
    $name, $url, $hash = $line -split '\|'
    $got = "$((Get-FileHash -Algorithm SHA512 -LiteralPath "$dir\$name").Hash)"
    if ($got -ne $hash) { "error=hash|$name|$got"; return }
    $sig = Get-AuthenticodeSignature -LiteralPath "$dir\$name"
    $who = One $sig.SignerCertificate.Subject
    if ("$($sig.Status)" -ne 'Valid' -or $who -notmatch '(^|, )O=Microsoft Corporation(,|$)') { "error=signature|$name|$($sig.Status) $who"; return }
    "checked=$name|$who"
  }
  $before = @(Uses)
  Unread
  $wanted = $false
  $stop = ''
  foreach ($line in $files) {
    $name, $url, $hash = $line -split '\|'
    try { $p = Start-Process -FilePath "$dir\$name" -ArgumentList '/install', '/quiet', '/norestart' -Wait -PassThru -ErrorAction Stop } catch { $stop = "error=install|$name|$(One $_.Exception.Message)"; break }
    $code = "$($p.ExitCode)"
    "installed=$name|$code"
    if ($code -eq '3010') { $wanted = $true } elseif ($code -ne '0') { $stop = "error=install|$name|exit $code"; break }
  }
  Settle $before $wanted
  if ($stop) { $stop }
}
if ($apply) { Fix } else {
  foreach ($u in @(Uses)) { "uses=$u" }
  Unread
}
foreach ($d in "$lmiceProgramFiles\dotnet", "$lmiceProgramFilesX86\dotnet") {
  if (-not (Test-Path -LiteralPath "$d\dotnet.exe" -PathType Leaf)) { continue }
  & "$d\dotnet.exe" --list-runtimes 2>$null | ForEach-Object { "runtime=$(One $_)" }
}
'done=ok'
