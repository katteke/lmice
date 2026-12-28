# lmice fleet move: the WSL distribution lmice used to manage this PC
# through, and the tasks in \LinuxMice\ that keep a distribution running
# (lmice's WSL setup registered one that starts it at every boot and again
# every 5 minutes). Listed; with $apply, those tasks disabled and their
# distributions stopped, so WSL no longer runs all the time. Nothing is
# unregistered or uninstalled: `wsl --unregister` deletes a distribution's
# disk, and that is the person's call. Runs without administrator rights; a
# task only an administrator may change says so, with the command for an
# administrator PowerShell. Cmdlets and wsl.exe only, no .NET type, so it
# also runs where PowerShell is held to Constrained Language Mode. It prints
# key=value lines, which lmice reads:
#   task=NAME|STATE         a \LinuxMice\ task that starts wsl.exe; STATE is
#                           Windows' own, or disabled-now, or denied
#   distro=NAME|STATE       running, stopped, stopped-now or absent
#   running=NAME,NAME       every distribution running after it
$ErrorActionPreference = 'SilentlyContinue'
$apply = @APPLY@
$named = @'
@DISTROS@
'@
# wsl.exe writes UTF-16: its NULs go, and names have no spaces (a sentence
# such as "There are no running distributions." is no name).
function Get-Names($lines) {
  $lines | ForEach-Object { ("$_" -replace "`0", "").Trim() } | Where-Object { $_ -and $_ -notmatch '\s' }
}
$distros = @($named -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })
foreach ($t in @(Get-ScheduledTask -TaskPath '\LinuxMice\')) {
  $starts = $false
  foreach ($a in @($t.Actions)) {
    if ("$($a.Execute)" -match 'wsl(\.exe)?"?$') {
      $starts = $true
      if ("$($a.Arguments)" -match '(^|\s)-d\s+"?([^\s"]+)') { $distros += $Matches[2] }
    }
  }
  if (-not $starts) { continue }
  $state = "$($t.State)"
  if ($apply -and $state -ne 'Disabled') {
    Disable-ScheduledTask -TaskPath '\LinuxMice\' -TaskName $t.TaskName | Out-Null
    # A task whose instance runs reads Running until that instance ends,
    # disabled or not: its Enabled setting says whether it was disabled.
    $after = Get-ScheduledTask -TaskPath '\LinuxMice\' -TaskName $t.TaskName
    if ("$($after.State)" -eq 'Disabled' -or ($after -and $after.Settings.Enabled -eq $false)) { $state = 'disabled-now' } else { $state = 'denied' }
  }
  "task=$($t.TaskName)|$state"
}
$all = @(Get-Names (& wsl.exe --list --quiet 2>$null))
$running = @(Get-Names (& wsl.exe --list --running --quiet 2>$null))
foreach ($d in @($distros | Select-Object -Unique)) {
  if ($all -notcontains $d) { "distro=$d|absent"; continue }
  $state = 'stopped'
  if ($running -contains $d) {
    $state = 'running'
    if ($apply) {
      & wsl.exe --terminate $d 2>$null | Out-Null
      $state = 'stopped-now'
    }
  }
  "distro=$d|$state"
}
$running = @(Get-Names (& wsl.exe --list --running --quiet 2>$null))
"running=$($running -join ',')"
