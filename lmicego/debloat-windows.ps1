# lmice debloat on a Windows PC (debloat.go, ADR 0131): reads, and with
# $apply sets, the values a catalogue item or a recorded tweak names. lmice
# fills in $apply and the steps, each a line of plain data made by psQuoted
# (never code): index, kind, target, the value to set ('' only reads), and an
# appx's Store id. Kinds: reg (HKLM\... or HKCU\..., the last part the value's
# name; HKCU is the account lmice logs in with), policy (a registry value read
# only: present means a policy decides; under PolicyManager only when an MDM
# set it, its _WinningProvider there), service, task, appx, feature,
# uninstall (a program installed for this account: HKCU's Uninstall\NAME;
# removed by the UninstallString Windows registered for it, checked first,
# and put back with winget by the id in the fifth field).
# Windows' own tools only: reg.exe, sc.exe, the ScheduledTasks, Appx, DISM
# cmdlets and winget (an app's undo, from the Store); cmdlets and property
# reads, so it runs in Constrained Language Mode. With $apply each step that
# has a value is set first, then every step is read again, so lmice compares
# what Windows holds with what it asked for. It prints key=value lines:
#   admin=yes|no         whether this session is elevated
#   user=DOMAIN\NAME     the account (HKCU is its)
#   mdm=PROVIDER         an MDM enrollment (Intune: MS DM Server)
#   now=INDEX|VALUE      a step's value: absent, REG_TYPE DATA (reg, policy),
#                        boot|system|auto|delayed-auto|manual|disabled (service),
#                        enabled|disabled (task), installed,provisioned (appx,
#                        either or both), on|off (feature), installed
#                        (uninstall: registered), unread (needs an
#                        administrator to read)
#   error=INDEX|DETAIL   a step that could not be set
#   debloat=ok           the last line: it ran to its end
$ErrorActionPreference = 'SilentlyContinue'
$apply = @APPLY@
$steps = @()
@STEPS@
function One($text) { "$text" -replace '[\r\n|]+', ' ' }
$admin = 'no'
if ("$(whoami /groups 2>$null)" -match 'S-1-16-12288|S-1-16-16384') { $admin = 'yes' }
"admin=$admin"
"user=$(One (whoami))"
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' | ForEach-Object {
  $e = Get-ItemProperty $_.PSPath
  # Windows' own enrollments (Deploy, Local and Cloud Authority) are on every
  # PC; an MDM is any other provider, Intune's MS DM Server among them (the
  # same rule as install.ps1's; seen on a stock PC 2026-11-24).
  $p = "$($e.ProviderID)"
  if ($p -ne '' -and $p -notlike '* Authority' -and ($p -eq 'MS DM Server' -or $e.EnrollmentState -eq 1)) { "mdm=$(One $p)" }
}

function Split($path) {
  $i = $path.LastIndexOf('\')
  @($path.Substring(0, $i), $path.Substring($i + 1))
}
function RegNow($path) {
  $kv = Split $path
  $out = @(& reg.exe query $kv[0] /v $kv[1] 2>$null)
  if ($LASTEXITCODE -ne 0) { return 'absent' }
  foreach ($line in $out) {
    if ("$line" -match '^\s+(.+?)\s+(REG_[A-Z_]+)\s*(.*)$' -and $Matches[1] -eq $kv[1]) { return $Matches[2] + ' ' + $Matches[3] }
  }
  'absent'
}
function PolicyNow($path) {
  $now = RegNow $path
  if ($now -eq 'absent' -or $path -notlike '*\PolicyManager\*') { return $now }
  # PolicyManager: Windows writes some values itself; only one an MDM set
  # names its provider.
  if ((RegNow ($path + '_WinningProvider')) -eq 'absent') { return 'absent' }
  $now
}
function ServiceNow($name) {
  $p = Get-ItemProperty ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $name)
  if (-not $p -or $null -eq $p.Start) { return 'absent' }
  switch ([int]$p.Start) {
    0 { 'boot' } 1 { 'system' } 3 { 'manual' } 4 { 'disabled' }
    2 { if ($p.DelayedAutostart -eq 1) { 'delayed-auto' } else { 'auto' } }
    default { 'other:' + $p.Start }
  }
}
function TaskNow($path) {
  $kv = Split $path
  $task = Get-ScheduledTask -TaskPath ($kv[0] + '\') -TaskName $kv[1]
  if (-not $task) { return 'absent' }
  if ("$($task.State)" -eq 'Disabled') { return 'disabled' }
  'enabled'
}
function AppxNow($name) {
  if ($admin -ne 'yes') { return 'unread' }
  $parts = @()
  if (@(Get-AppxPackage -AllUsers -Name $name).Count -gt 0) { $parts += 'installed' }
  if (@(Get-AppxProvisionedPackage -Online | Where-Object { $_.DisplayName -eq $name }).Count -gt 0) { $parts += 'provisioned' }
  if ($parts.Count -eq 0) { return 'absent' }
  $parts -join ','
}
function FeatureNow($name) {
  if ($admin -ne 'yes') { return 'unread' }
  $f = Get-WindowsOptionalFeature -Online -FeatureName $name
  if (-not $f) { return 'absent' }
  if ("$($f.State)" -eq 'Enabled') { return 'on' }
  'off'
}
function UninstallLine($name) {
  $p = Get-ItemProperty -LiteralPath ('HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\' + $name)
  if (-not $p) { return '' }
  "$($p.UninstallString)"
}
function UninstallNow($name) {
  if ((UninstallLine $name) -eq '') { return 'absent' }
  'installed'
}
function Now($kind, $target) {
  switch ($kind) {
    'reg' { RegNow $target } 'policy' { PolicyNow $target } 'service' { ServiceNow $target }
    'task' { TaskNow $target } 'appx' { AppxNow $target } 'feature' { FeatureNow $target }
    'uninstall' { UninstallNow $target }
  }
}
function Winget {
  $w = (Get-Command winget.exe).Source
  if (-not $w) { $w = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\winget.exe' }
  if (Test-Path $w) { return $w }
  ''
}

# Sets one value; prints nothing when done, the reason when not.
function Set-Step($kind, $target, $value, $store) {
  switch ($kind) {
    'reg' {
      $kv = Split $target
      if ($value -eq 'absent') {
        if ((RegNow $target) -eq 'absent') { return }
        $out = & reg.exe delete $kv[0] /v $kv[1] /f 2>&1
      } else {
        $type, $data = $value -split ':', 2
        $regType = @{ dword = 'REG_DWORD'; qword = 'REG_QWORD'; sz = 'REG_SZ'; expandsz = 'REG_EXPAND_SZ' }[$type]
        if (-not $regType) { return "lmice does not write a value of type $type" }
        if ($data -like '*"*') {
          # Windows PowerShell does not escape a " inside an argument to a
          # program, so reg.exe would get a quoted path (a Run entry's) cut
          # up: the registry provider writes the text as it is.
          $hive = @{ HKLM = 'HKEY_LOCAL_MACHINE'; HKCU = 'HKEY_CURRENT_USER' }[$kv[0].Split('\')[0]]
          $key = 'Registry::' + $hive + $kv[0].Substring($kv[0].IndexOf('\'))
          try {
            if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force -ErrorAction Stop | Out-Null }
            New-ItemProperty -LiteralPath $key -Name $kv[1] -Value $data -PropertyType @{ REG_SZ = 'String'; REG_EXPAND_SZ = 'ExpandString' }[$regType] -Force -ErrorAction Stop | Out-Null
          } catch { return "$($_.Exception.Message)" }
          return
        }
        # reg.exe add without /d writes an empty value: Windows PowerShell
        # drops an empty argument to a program.
        if ($data -eq '') { $out = & reg.exe add $kv[0] /v $kv[1] /t $regType /f 2>&1 }
        else { $out = & reg.exe add $kv[0] /v $kv[1] /t $regType /d $data /f 2>&1 }
      }
      if ($LASTEXITCODE -ne 0) { return "reg.exe: $out" }
    }
    'service' {
      $start = @{ boot = 'boot'; system = 'system'; auto = 'auto'; 'delayed-auto' = 'delayed-auto'; manual = 'demand'; disabled = 'disabled' }[$value]
      if (-not $start) { return "lmice does not set a service to $value" }
      $out = & sc.exe config $target start= $start 2>&1
      if ($LASTEXITCODE -ne 0) { return "sc.exe: $out" }
    }
    'task' {
      $kv = Split $target
      try {
        if ($value -eq 'disabled') { Disable-ScheduledTask -TaskPath ($kv[0] + '\') -TaskName $kv[1] -ErrorAction Stop | Out-Null }
        else { Enable-ScheduledTask -TaskPath ($kv[0] + '\') -TaskName $kv[1] -ErrorAction Stop | Out-Null }
      } catch { return "$($_.Exception.Message)" }
    }
    'appx' {
      if ($value -eq 'absent') {
        try {
          Get-AppxPackage -AllUsers -Name $target | Remove-AppxPackage -AllUsers -ErrorAction Stop
          Get-AppxProvisionedPackage -Online | Where-Object { $_.DisplayName -eq $target } | Remove-AppxProvisionedPackage -Online -ErrorAction Stop | Out-Null
        } catch { return "$($_.Exception.Message)" }
        return
      }
      # Back from the Store: the provisioned copy is not, so a new account
      # gets it from the Store itself.
      if (-not $store) { return 'no Store id is known for it: install it from the Microsoft Store' }
      $winget = Winget
      if (-not $winget) { return 'winget is not on this PC (App Installer): install it from the Microsoft Store' }
      $out = & $winget install --id $store --source msstore --accept-package-agreements --accept-source-agreements --disable-interactivity 2>&1
      if ($LASTEXITCODE -ne 0) { return "winget: $(@($out) | Select-Object -Last 1)" }
    }
    'uninstall' {
      if ($value -eq 'absent') {
        $line = UninstallLine $target
        if ($line -eq '') { return }
        # Only what Windows registered, and only when it is the program the
        # entry is named after, under this account's own app data, with
        # switches alone after it: never another command line.
        if ($line -notmatch '^"([^"]+)"\s*(.*)$') { return "its UninstallString is not a quoted program: $line" }
        $exe = $Matches[1].Replace('%LOCALAPPDATA%', $env:LOCALAPPDATA)
        $switches = @("$($Matches[2])".Trim() -split '\s+' | Where-Object { $_ -ne '' })
        if ((Split-Path -Leaf $exe) -ne $target -or $exe -notlike ($env:LOCALAPPDATA + '\*') -or $exe -like '*\..\*') { return "its UninstallString names $exe, not $target under $env:LOCALAPPDATA" }
        foreach ($sw in $switches) { if ($sw -notmatch '^/[A-Za-z]+$') { return "its UninstallString passes $sw, not a switch" } }
        if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { return "$exe is not there" }
        try {
          if ($switches.Count -gt 0) { $p = Start-Process -FilePath $exe -ArgumentList $switches -Wait -PassThru -ErrorAction Stop }
          else { $p = Start-Process -FilePath $exe -Wait -PassThru -ErrorAction Stop }
        } catch { return "$($_.Exception.Message)" }
        if ($p.ExitCode -ne 0) { return "$target exited $($p.ExitCode)" }
        return
      }
      # Back with winget, as this account (a program installed per user).
      $hand = "at the PC, signed in as this account, run: winget install --id $store --exact --source winget"
      $winget = Winget
      if (-not $winget) { return "winget is not on this PC (App Installer); $hand" }
      # Over SSH winget.exe may not start at all ("Access is denied"): that
      # is an answer too, not the end of the script.
      try {
        $out = & $winget install --id $store --exact --source winget --accept-package-agreements --accept-source-agreements --disable-interactivity 2>&1
        $code = $LASTEXITCODE
      } catch { $out, $code = "$($_.Exception.Message)", 1 }
      if ($code -ne 0) { return "winget did not install it in this session (over SSH it often cannot): $(@($out) | Select-Object -Last 1); $hand" }
    }
    'feature' {
      try {
        if ($value -eq 'off') { Disable-WindowsOptionalFeature -Online -FeatureName $target -NoRestart -ErrorAction Stop | Out-Null }
        else { Enable-WindowsOptionalFeature -Online -FeatureName $target -NoRestart -ErrorAction Stop | Out-Null }
      } catch { return "$($_.Exception.Message)" }
    }
  }
}

if ($apply) {
  foreach ($s in $steps) {
    if ($s[3] -eq '') { continue }
    $why = Set-Step $s[1] $s[2] $s[3] $s[4]
    if ($why) { "error=$($s[0])|$(One $why)" }
  }
}
# A value keeps its | (lmice reads up to the first one); only line ends go.
foreach ($s in $steps) { "now=$($s[0])|$("$(Now $s[1] $s[2])" -replace '[\r\n]+', ' ')" }
'debloat=ok'
