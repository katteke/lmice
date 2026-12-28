$ErrorActionPreference = 'SilentlyContinue'
$o = Get-CimInstance Win32_OperatingSystem
$p = @(Get-CimInstance Win32_Processor)
"os=Windows"
"kernel=$($o.Version)"
"arch=$($env:PROCESSOR_ARCHITECTURE.ToLower())"
"cores=$(($p | Measure-Object NumberOfLogicalProcessors -Sum).Sum)"
"uptime_seconds=$([int]((Get-Date) - $o.LastBootUpTime).TotalSeconds)"
"memory=$($o.TotalVisibleMemorySize)|$($o.FreePhysicalMemory)"
# lmice.exe where the Windows install line put it (lmice VERSION):
# USERPROFILE\.lmice, else LOCALAPPDATA\lmice, where it went before.
$l = ''
foreach ($ld in @("$env:USERPROFILE\.lmice", "$env:LOCALAPPDATA\lmice")) { if (-not $l -and $ld -notlike '\*' -and (Test-Path -LiteralPath "$ld\lmice.exe")) { $l = "$ld\lmice.exe" } }
# Its second line, committed N, is when its commit was made.
if ($l) {
  $v = @(& $l --version 2>$null)
  "lmice=$((("$($v | Select-Object -First 1)").Trim() -split ' ')[-1])"
  $c = $v | Where-Object { "$_" -like 'committed *' } | Select-Object -First 1
  if ($c) { "lmice_committed=$(("$c".Trim() -split ' ')[-1])" }
  # The build Windows has refused longest, kept aside by the install line: its version and since when (since.txt).
  $k = @(Get-ChildItem (Join-Path (Split-Path -Parent $l) 'blocked') -Directory -ErrorAction SilentlyContinue | ForEach-Object {
    $s = "$(Get-Content (Join-Path $_.FullName 'since.txt') -TotalCount 1 -ErrorAction SilentlyContinue)".Trim()
    if (-not $s) { $s = '{0:yyyy-MM-dd} {0:HH:mm}' -f $_.LastWriteTime }
    "$s|$($_.Name)"
  } | Sort-Object) | Select-Object -First 1
  if ($k) { $s, $n = $k -split '\|', 2; "lmice_kept_aside=$n|$s" }
}
Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { "disk=$($_.DeviceID)|$([int64]($_.Size / 1KB))|$([int64]($_.FreeSpace / 1KB))" }
$b = Get-CimInstance Win32_Battery
# BatteryStatus 6 to 9 charge; 2 (on AC power) and 3 (full) do not.
if ($b) { "battery=$($b.EstimatedChargeRemaining)|$(if ($b.BatteryStatus -ge 6 -and $b.BatteryStatus -le 9) { 'Charging' } elseif ($b.BatteryStatus -eq 2 -or $b.BatteryStatus -eq 3) { 'Not charging' } else { 'Discharging' })" }
# A restart waits: Windows Update's or servicing's key, or a file to
# replace or delete at the next start (an installer's file in use).
$renames = @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager').PendingFileRenameOperations | Where-Object { $_ })
$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or $renames.Count -gt 0
if ($pending) { "reboot_required=0|" }
# Measured last, after a second, so PowerShell starting up (this probe)
# is not what the CPU looks busy with; the probe's own processes are left out.
Start-Sleep -Seconds 1
"cpu_percent=$([int](Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'").PercentProcessorTime)"
# Whether the account this runs as may sign in without a password (a local
# account whose PasswordRequired is false: UF_PASSWD_NOTREQD); not said for
# an account Get-LocalUser does not list (a domain or Microsoft account).
$sid = "$(@(whoami.exe /user /fo csv /nh 2>$null) | Select-Object -First 1)".Split(',')[-1].Trim('"')
if ($sid -like 'S-1-5-*') {
  $u = Get-LocalUser -SID $sid -ErrorAction SilentlyContinue
  if ($u -and -not $u.PasswordRequired) { "sign_in=nopassword|$($u.Name)" }
}
$n = [int]$env:NUMBER_OF_PROCESSORS
if ($n -lt 1) { $n = 1 }
Get-CimInstance Win32_PerfFormattedData_PerfProc_Process | Where-Object { $_.Name -notin '_Total', 'Idle' -and $_.Name -notmatch '^(powershell|WmiPrvSE|sshd|conhost)(#\d+)?$' } | Sort-Object PercentProcessorTime -Descending | Select-Object -First 6 | ForEach-Object { "process=$([int]($_.PercentProcessorTime * 10 / $n) / 10)|$([int64]($_.WorkingSetPrivate / 1KB))|$($_.Name -replace '#\d+$','')" }
