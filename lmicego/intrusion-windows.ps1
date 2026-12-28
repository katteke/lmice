# lmice intrusion on Windows (read-only): the signs a break-in leaves, one
# fact a line as intrusion-probe.sh prints them on Linux (fields split by |).
# lmice-go sets $days above this line. Cmdlets and property reads only, so it
# also runs under Constrained Language Mode; no administrator needed except
# where a line says what it could not read. Only fingerprints, names, paths,
# addresses and counts leave the PC: never a key, a command's arguments or a
# file's content. Sources: Microsoft's documentation of each log and cmdlet.
#   os=windows  now=EPOCH  since=EPOCH  user=NAME
#   own=FINGERPRINT|PATH        this PC's own public keys (who it is elsewhere)
#   journal=ok|no-access|none   the OpenSSH server's log (OpenSSH/Operational)
#   logons=ok|no-access         the Security log's Remote Desktop logons (4624, type 10)
#   login=METHOD|USER|SOURCE|KEY_FINGERPRINT|COUNT|FIRST|LAST  (METHOD rdp: Remote Desktop)
#   key=FILE|FINGERPRINT|COMMENT|TYPE|FILE_MTIME   keys-unread=PATH   keys-unread-tool=WHY
#   admin=Administrators|NAME|MARKS (builtin, disabled)   admins-unread=WHY
#   defender=MODE|REALTIME|ANTIVIRUS|SIGNATURE_AGE_DAYS   defender-unread=WHY
#   threats=ok|no-access   threat=EPOCH|NAME|RESOURCE|STATUS_ID|SEVERITY_ID|EXECUTED
#   start=WHERE|WHAT            a scheduled task, service or Run key that starts a
#                               program from a temporary folder, Downloads or the
#                               Public folder
#   run=KIND|WHERE|AUTHOR|CREATED|RUNAS|COMMAND   a start-up place that runs a
#                               script host (KIND task, run key, startup, service,
#                               wmi; COMMAND last, it may hold |): lmice judges it
#                               against the ClickFix shapes (clickfix.go) and shows
#                               only a shortened form, Base64 and secrets withheld
#   run-unread=WHAT             a start-up place this account may not read
#   envload=KEY|NAME|VALUE      an account's own environment value (KEY under
#                               HKU) that names Windows' folder again or sets
#                               .NET's loader (a profiler DLL)
#   done=ok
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
function Clean($s) { (("$s" -replace '[|\t\r\n]+', ' ') -replace '\s+$', '') -replace '^\s+', '' }
$epoch0 = [datetime]'1970-01-01'
function Epoch($t) { if ($t) { [int64]((Get-Date $t).ToUniversalTime() - $epoch0).TotalSeconds } else { 0 } }
$now = Get-Date
$since = $now.AddDays(-$days)
'os=windows'
"now=$(Epoch $now)"
"since=$(Epoch $since)"
"user=$(Clean $env:USERNAME)"

# The profiles, from HKLM's ProfileList, never from %USERPROFILE% or
# %APPDATA%, which every program of the account may set: the folder they
# are made in (ProfilesDirectory) and each account's own folder
# (ProfileImagePath). An account of a person has a SID S-1-5-21- (local or
# domain) or S-1-12-1- (Microsoft Entra). reg.exe prints each value as it
# is stored; only %SystemDrive% and %SystemRoot% are filled in, by
# Windows' own (set above).
$profileDir = ''
$profiles = @{}
$allProfiles = @{}
$sid = ''
foreach ($l in @(& ($lmiceSystem + '\reg.exe') query 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' /s 2>$null)) {
  if ("$l" -match '\\ProfileList\\(S-[0-9-]+)(\.bak)?$') { $sid = $Matches[1] }
  elseif ("$l" -match '\\ProfileList$') { $sid = '' }
  elseif ("$l" -match '^\s+(ProfilesDirectory|ProfileImagePath)\s+REG_(EXPAND_)?SZ\s+(.*\S)') {
    $path = (($Matches[3] -replace '%SystemDrive%', $lmiceSystem.Substring(0, 2)) -replace '%SystemRoot%', $lmiceSystem.Substring(0, $lmiceSystem.LastIndexOf('\'))).TrimEnd('\')
    if ($Matches[1] -eq 'ProfilesDirectory' -and -not $sid) { $profileDir = $path }
    elseif ($Matches[1] -eq 'ProfileImagePath' -and $sid) {
      $allProfiles[$sid] = $path
      if ($sid -match '^S-1-(5-21|12-1)-') { $profiles[$sid] = $path }
    }
  }
}
# This account's own profile, by its SID as whoami.exe names it.
$mySid = ''
if ("$(& ($lmiceSystem + '\whoami.exe') /user /fo csv /nh 2>$null)" -match '"(S-1-[0-9-]+)"') { $mySid = $Matches[1] }
$myProfile = $allProfiles[$mySid]

# ssh-keygen.exe (the OpenSSH client, in Windows since 1809) names each key
# as on Linux: BITS FINGERPRINT COMMENT (TYPE).
# Windows' own by its whole path (the OpenSSH install in Program Files, a
# newer one, first), never one on PATH: this read runs as administrator too.
$kg = @("$lmiceProgramFiles\OpenSSH\ssh-keygen.exe", "$lmiceSystem\OpenSSH\ssh-keygen.exe") | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if ($kg -and $myProfile) {
  foreach ($pub in @(Get-ChildItem -LiteralPath (Join-Path $myProfile '.ssh') -Filter '*.pub' -File)) {
    if (-not (Test-Path ($pub.FullName -replace '\.pub$', ''))) { continue }
    foreach ($l in @(& $kg -lf $pub.FullName 2>$null)) {
      if ("$l" -match '^\d+ (SHA256:[A-Za-z0-9+/]+) ') { "own=$($Matches[1])|$(Clean $pub.FullName)" }
    }
  }
}

# Logins that worked, counted per method, user, source and key.
$logins = @{}
function Count($method, $user, $source, $key, $t) {
  $k = (Clean $method) + '|' + (Clean $user) + '|' + (Clean $source) + '|' + (Clean $key)
  $e = Epoch $t
  if (-not $logins.ContainsKey($k)) { $logins[$k] = @(0, $e, $e) }
  $v = $logins[$k]
  $v[0]++
  if ($e -lt $v[1]) { $v[1] = $e }
  if ($e -gt $v[2]) { $v[2] = $e }
}
# OpenSSH for Windows logs to ETW, OpenSSH/Operational, with sshd's own
# syslog text ("Accepted publickey for USER from ADDRESS port N ssh2: TYPE SHA256:...").
if (-not (Get-WinEvent -ListLog 'OpenSSH/Operational')) { 'journal=none' } else {
  $events = @()
  try { $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'OpenSSH/Operational'; StartTime = $since } -ErrorAction Stop); 'journal=ok' }
  catch { if ("$($_.FullyQualifiedErrorId)" -match 'NoMatchingEventsFound') { 'journal=ok' } else { 'journal=no-access' } }
  foreach ($e in $events) {
    $text = "$($e.Message)"
    if (-not $text) { $text = (@($e.Properties) | ForEach-Object { "$($_.Value)" }) -join ' ' }
    if ($text -match 'Accepted (\S+) for (.+?) from (\S+) port \d+') {
      $method, $user, $source = $Matches[1], $Matches[2], $Matches[3]
      $key = ''
      if ($text -match '(SHA256:[A-Za-z0-9+/]+)') { $key = $Matches[1] }
      Count $method $user $source $key $e.TimeCreated
    }
  }
}
# Remote Desktop logons: event 4624 with logon type 10 in the Security log,
# which only administrators and Event Log Readers may read. Its data in
# order: TargetUserName is the 6th value, TargetDomainName the 7th,
# IpAddress the 19th.
$events = @()
try {
  $xp = "*[System[EventID=4624 and TimeCreated[timediff(@SystemTime) <= $([int64]$days * 86400000)]]] and *[EventData[Data[@Name='LogonType']='10']]"
  $events = @(Get-WinEvent -LogName Security -FilterXPath $xp -ErrorAction Stop); 'logons=ok'
} catch { if ("$($_.FullyQualifiedErrorId)" -match 'NoMatchingEventsFound') { 'logons=ok' } else { 'logons=no-access' } }
foreach ($e in $events) {
  $p = @($e.Properties)
  if ($p.Count -gt 18) { Count 'rdp' "$($p[6].Value)\$($p[5].Value)" "$($p[18].Value)" '' $e.TimeCreated }
}
foreach ($k in $logins.Keys) { $v = $logins[$k]; "login=$k|$($v[0])|$($v[1])|$($v[2])" }

# Keys that may log in: an administrator's in administrators_authorized_keys
# (only Administrators and SYSTEM may read it), everyone else's in their
# profile's .ssh\authorized_keys. A profile this account cannot look into is
# named, never skipped quietly.
if (-not $kg) { 'keys-unread-tool=ssh-keygen.exe (the OpenSSH client) is not installed here, so they are not listed' } else {
  $files = @(Join-Path $lmiceProgramData 'ssh\administrators_authorized_keys')
  # Every account's own folder, and every folder in the profiles' folder
  # (a profile ProfileList no longer names keeps its files).
  $folders = @($profiles.Values)
  if ($profileDir) { $folders += @(Get-ChildItem -LiteralPath $profileDir -Directory | Where-Object { $_.Name -ne 'Public' } | ForEach-Object { $_.FullName }) }
  foreach ($p in @($folders | Sort-Object -Unique)) {
    if (-not (Test-Path -LiteralPath $p -PathType Container)) { continue }
    try { $null = Get-ChildItem -LiteralPath $p -Force -ErrorAction Stop } catch { "keys-unread=$(Clean $p)"; continue }
    $files += Join-Path $p '.ssh\authorized_keys'
  }
  foreach ($f in $files) {
    if (-not (Test-Path -LiteralPath $f)) { continue }
    try { $null = Get-Content -LiteralPath $f -TotalCount 1 -ErrorAction Stop } catch { "keys-unread=$(Clean $f)"; continue }
    $m = Epoch (Get-Item -LiteralPath $f -Force).LastWriteTimeUtc
    foreach ($l in @(& $kg -lf $f 2>$null)) {
      if ("$l" -match '^\d+ (SHA256:[A-Za-z0-9+/]+) (.*) \(([A-Za-z0-9-]+)\)$') { "key=$(Clean $f)|$($Matches[1])|$(Clean $Matches[2])|$($Matches[3])|$m" }
    }
  }
}

# The local Administrators group, by its well-known SID (its name differs per
# language). Get-LocalGroupMember stops at a member it cannot resolve; net
# localgroup lists them all, local accounts without the PC's name before them.
# Each local account is marked as it is: builtin for the built-in
# Administrator (its SID ends in -500, its name differs per language and may
# be renamed), disabled for one that cannot sign in (the built-in
# Administrator, off on a stock Windows). A disabled one administers nothing
# and is listed, not judged; turned on, it is (admin-new, admin-builtin).
$admins = @()
try {
  $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { "$($_.Name)" -replace ('^' + $env:COMPUTERNAME + '\\'), '' })
} catch {
  $why = Clean $_.Exception.Message
  $lines = @(); $after = $false
  foreach ($l in @(& (Join-Path $lmiceSystem 'net.exe') localgroup "$((Get-LocalGroup -SID 'S-1-5-32-544').Name)" 2>$null)) {
    if ($after -and "$l".Trim()) { $lines += "$l".Trim() } elseif ("$l" -match '^-{20,}') { $after = $true }
  }
  # Its last line says the command completed.
  if ($lines.Count -gt 1) { $admins = $lines[0..($lines.Count - 2)] }
  if (-not $after) { "admins-unread=$why" }
}
foreach ($a in $admins) {
  $marks = @()
  $u = $null; if ("$a" -notmatch '\\') { $u = @(Get-LocalUser -Name "$a" -ErrorAction SilentlyContinue)[0] }
  if ($u -and "$($u.SID)" -match '-500$') { $marks += 'builtin' }
  if ($u -and $u.Enabled -eq $false) { $marks += 'disabled' }
  "admin=Administrators|$(Clean $a)|$($marks -join ',')"
}

# Windows Defender: its state, and what it detected in the window (or
# before it, while not removed, quarantined or blocked).
# Asked of Defender's own CIM classes, which its cmdlets wrap: the module
# costs about half a second of CPU to load (measured on a PC).
$mp = 'root/Microsoft/Windows/Defender'
try {
  $m = Get-CimInstance -Namespace $mp MSFT_MpComputerStatus -ErrorAction Stop
  "defender=$(Clean $m.AMRunningMode)|$($m.RealTimeProtectionEnabled)|$($m.AntivirusEnabled)|$($m.AntivirusSignatureAge)"
} catch { "defender-unread=$(Clean $_.Exception.Message)" }
$threats = @{}
foreach ($t in @(Get-CimInstance -Namespace $mp MSFT_MpThreat)) { $threats["$($t.ThreatID)"] = $t }
$found = @()
try { $found = @(Get-CimInstance -Namespace $mp MSFT_MpThreatDetection -ErrorAction Stop); 'threats=ok' } catch { 'threats=no-access' }
foreach ($d in $found) {
  $handled = @(2, 3, 4, 6) -contains [int]$d.ThreatStatusID
  if ($handled -and $d.InitialDetectionTime -lt $since -and $d.LastThreatStatusChangeTime -lt $since) { continue }
  $t = $threats["$($d.ThreatID)"]
  $res = "$(@($d.Resources)[0])" -replace '^[A-Za-z]+:_', ''
  "threat=$(Epoch $d.InitialDetectionTime)|$(Clean $t.ThreatName)|$(Clean $res)|$([int]$d.ThreatStatusID)|$([int]$t.SeverityID)|$($t.DidThreatExecute)"
}

# The start-up places: what each starts. A program in a temporary folder is
# judged here (start=); a file in such a folder counts in the arguments of a
# script host only (a program's log file in %TEMP% is not a sign). What a
# script host runs goes to lmice (run=), which judges it against the
# ClickFix shapes, the one list of them (clickfix.go), and shows only a
# shortened form of it.
$writable = '\\appdata\\local\\temp\\|^[a-z]:\\windows\\temp\\|^[a-z]:\\(temp|tmp)\\|\\downloads\\|^[a-z]:\\users\\public\\|%te?mp%'
$hosts = @('powershell', 'pwsh', 'cmd', 'wscript', 'cscript', 'mshta', 'rundll32', 'regsvr32', 'conhost', 'certutil', 'bitsadmin', 'forfiles')
$label = @{ 'task' = 'scheduled task'; 'run key' = 'Run key'; 'service' = 'service'; 'startup' = 'Startup folder file'; 'wmi' = 'WMI subscription' }
function Expand($s) {
  $x = "$s"
  for ($i = 0; $i -lt 5 -and $x -match '%([^%]+)%'; $i++) { $v = (Get-Item ('env:' + $Matches[1])).Value; if (-not $v) { break }; $x = $x.Replace($Matches[0], $v) }
  $x
}
function ExeOf($c) {
  $c = Clean $c
  if ($c.StartsWith('"')) { return ($c.Substring(1) -split '"')[0] }
  if ($c -match '^(.+?\.(exe|com|bat|cmd|ps1|vbs|js))(\s|$)') { return $Matches[1] }
  ($c -split ' ')[0]
}
# A command as one line for lmice to judge, at most 4000 characters.
function Line($s) { $l = ("$s" -replace '[\t\r\n]+', ' ').Trim(); if ($l.Length -gt 4000) { $l = $l.Substring(0, 4000) }; $l }
function HostOf($command) { $l = ((Split-Path (Expand (ExeOf $command)) -Leaf) -replace '\.exe$', '').ToLower(); if ($hosts -contains $l) { $l } }
function Check($kind, $where, $command, $author, $made, $runas) {
  $exe = Expand (ExeOf $command)
  $all = ("$command " + (Expand $command)).ToLower()
  $script = HostOf $command
  if ($script) { "run=$kind|$(Clean $where)|$(Clean $author)|$made|$(Clean $runas)|$(Line $command)" }
  $what = ''
  if ($exe.ToLower() -match $writable) { $what = "a program started from a temporary folder, Downloads or the Public folder ($(Clean $exe))" }
  elseif ($script -and $all -match $writable) { $what = "$(Clean (Split-Path $exe -Leaf)) started with a file in a temporary folder, Downloads or the Public folder" }
  if ($what) { "start=$($label[$kind]) $(Clean $where)|$what" }
}
# Task Scheduler's own CIM class, which Get-ScheduledTask wraps (its module
# costs about 0.4 s of CPU to load). When a task was made: its registration
# date, which a task made by the ScheduledTasks cmdlets lacks, else when its
# file under System32\Tasks was made (readable without an administrator).
foreach ($task in @(Get-CimInstance -Namespace Root/Microsoft/Windows/TaskScheduler MSFT_ScheduledTask)) {
  $where = "$($task.TaskPath)$($task.TaskName)"
  foreach ($a in @($task.Actions)) {
    if (-not $a.Execute) { continue }
    $command = "`"$($a.Execute.Trim('"'))`" $($a.Arguments)"
    $made = 0
    if (HostOf $command) {
      $made = Epoch $task.Date
      if (-not $made) { $made = Epoch (Get-Item -LiteralPath (Join-Path $lmiceSystem ('Tasks' + $where)) -Force).CreationTime }
    }
    Check 'task' $where $command $task.Author $made $task.Principal.UserId
  }
}
foreach ($s in @(Get-CimInstance Win32_Service)) { if ($s.PathName) { Check 'service' $s.Name $s.PathName '' 0 $s.StartName } }
foreach ($run in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce')) {
  $key = Get-Item $run
  if (-not $key) { continue }
  $props = Get-ItemProperty $run
  foreach ($name in @($key.Property)) { Check 'run key' "$($run -replace ':', '')\$name" $props.$name '' 0 '' }
}
# Each account's Startup folder: where its own registry puts it (User Shell
# Folders, in HKEY_USERS while the account is signed in), filled in from
# that account's own profile folder, else where Windows puts it by default;
# and the one of all accounts, in ProgramData.
function ShellFolder($sid, $folder, $name, $default, $appData) {
  $v = ''
  foreach ($l in @(& ($lmiceSystem + '\reg.exe') query "HKU\$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v $name 2>$null)) {
    if ("$l" -match ('^\s+' + $name + '\s+REG_(EXPAND_)?SZ\s+(.*\S)')) { $v = $Matches[2] }
  }
  if (-not $v) { return (Join-Path $folder $default) }
  $v = (($v -replace '%USERPROFILE%', $folder.Replace('$', '$$')) -replace '%APPDATA%', "$appData".Replace('$', '$$')) -replace '%SystemDrive%', $lmiceSystem.Substring(0, 2)
  if ($v -match '%') { "run-unread=the Startup folder of $sid, which its registry names $(Clean $v)" } else { $v }
}
$startups = @(Join-Path $lmiceProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp')
foreach ($sid in @($profiles.Keys)) {
  # An account not signed in has no registry in HKEY_USERS: its default
  # Startup folder is still read, and a folder its registry moved elsewhere
  # is said to be unread rather than taken for the default.
  if (-not (Test-Path -LiteralPath "Registry::HKEY_USERS\$sid")) { "run-unread=where the Startup folder of $sid is, as its registry is not loaded (it is not signed in); its default folder was read" }
  $appData = ShellFolder $sid $profiles[$sid] 'AppData' 'AppData\Roaming' ''
  if ("$appData" -match '^run-unread=') { $appData; continue }
  $startups += ShellFolder $sid $profiles[$sid] 'Startup' 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' $appData
}
# A Startup folder's shortcuts and scripts: a shortcut's target and
# arguments are text in the file (no COM under Constrained Language Mode),
# a script's text is what it runs.
foreach ($dir in @($startups | Sort-Object -Unique)) {
  if ("$dir" -match '^run-unread=') { $dir; continue }
  foreach ($f in @(Get-ChildItem -LiteralPath $dir -File)) {
    if ($f.Length -gt 1048576 -or @('.lnk', '.cmd', '.bat', '.ps1', '.vbs', '.js', '.hta') -notcontains $f.Extension.ToLower()) { continue }
    $text = ((Get-Content -LiteralPath $f.FullName -Raw -Encoding Ascii) -replace '\x00', '') -replace '[^\x20-\x7e]+', ' '
    "run=startup|$(Clean $f.FullName)||$(Epoch $f.CreationTime)||$(Line $text)"
  }
}
# WMI event subscriptions run a command or a script on an event; their
# namespace is readable without an administrator on a stock Windows 11.
try {
  foreach ($c in @(Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -ErrorAction Stop)) { "run=wmi|$(Clean $c.Name)||0||$(Line "$($c.ExecutablePath) $($c.CommandLineTemplate)")" }
  foreach ($c in @(Get-CimInstance -Namespace root/subscription -ClassName ActiveScriptEventConsumer -ErrorAction Stop)) { "run=wmi|$(Clean $c.Name)||0||$(Line "$($c.ScriptingEngine) $($c.ScriptFileName) $($c.ScriptText)")" }
} catch { "run-unread=WMI event subscriptions (root/subscription): $(Clean $_.Exception.Message)" }
# Each signed-in account's own environment (HKEY_USERS\SID\Environment,
# Volatile Environment and its keys per session), which Windows gives every
# program the account starts, a PowerShell run as administrator from it
# too: Windows' own folder named again (SystemRoot, windir) or a .NET
# setting (COR_*, CORECLR_*, COMPlus_*, DOTNET_*: a profiler DLL is loaded
# before PowerShell's first line). An account of a person's that this one
# may not read is named; a service's is not.
foreach ($hive in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -notmatch '_Classes$' })) {
  $envBase = 'Registry::HKEY_USERS\' + $hive.PSChildName
  $envKeys = @("$envBase\Environment", "$envBase\Volatile Environment") + @(Get-ChildItem -LiteralPath "$envBase\Volatile Environment" | ForEach-Object { "$envBase\Volatile Environment\$($_.PSChildName)" })
  foreach ($envKey in $envKeys) {
    $shown = $envKey -replace '^Registry::HKEY_USERS', 'HKU'
    try { $item = Get-Item -LiteralPath $envKey -ErrorAction Stop } catch {
      if ("$($_.FullyQualifiedErrorId)" -notmatch 'PathNotFound' -and $hive.PSChildName -match '^S-1-(5-21|12-1)-') { "run-unread=the environment in $(Clean $shown) (this account may not read it)" }
      continue
    }
    foreach ($name in @($item.Property)) {
      if ($name -match '^(SystemRoot|windir|COR_.+|CORECLR_.+|COMPlus_.+|DOTNET_.+)$') {
        $value = Clean (Get-ItemProperty -LiteralPath $envKey).$name
        if ($value.Length -gt 300) { $value = $value.Substring(0, 300) }
        "envload=$(Clean $shown)|$(Clean $name)|$value"
      }
    }
  }
}
'done=ok'
