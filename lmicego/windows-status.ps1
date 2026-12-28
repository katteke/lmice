$ErrorActionPreference = 'SilentlyContinue'
# lmice windows on lmice.exe: the lines of the Linux lmice's status read
# (lmicego/windows-wsl-status.ps1) and GPU read (windowsGPUScript in
# lmicego/windowsfleet.go), then the version as
# Settings names it and Windows Update's own answer: the updates waiting
# and the last one installed. Read only; nothing is downloaded or installed.
$o = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
"windows=$($o.Caption)|$($o.BuildNumber)|$([int]((Get-Date) - $o.LastBootUpTime).TotalHours)"
$v = "$((Get-CimInstance Win32_ComputerSystemProduct).Version)".Trim()
"machine=$($cs.Manufacturer) $(if ($cs.Manufacturer -match '^LENOVO' -and $v -and $v -notmatch '^(1\.0|None|Not Specified)$') { $v } else { $cs.Model })"
# A restart waits: Windows Update's or servicing's key, or a file to
# replace or delete at the next start (an installer's file in use).
$renames = @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager').PendingFileRenameOperations | Where-Object { $_ })
$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or $renames.Count -gt 0
"restart_pending=$([int]$pending)"
$m = Get-MpComputerStatus
if ($m) { "defender=$([int]$m.RealTimeProtectionEnabled)|$($m.AntivirusSignatureAge)" } else { "defender=unknown" }
"firewall_off=$((Get-NetFirewallProfile | Where-Object { -not $_.Enabled } | ForEach-Object Name) -join ',')"
$c = Get-PSDrive C
"disk_c=$($c.Used + $c.Free)|$($c.Free)"
"memory=$($o.TotalVisibleMemorySize * 1024)|$($o.FreePhysicalMemory * 1024)"
Get-Process vmmem* | ForEach-Object { "wsl_memory=$($_.WorkingSet64)" }
"cpu_load=$([int](Get-CimInstance Win32_Processor | Measure-Object LoadPercentage -Average).Average)"
$b = Get-CimInstance Win32_Battery
if ($b) { "battery=$($b.EstimatedChargeRemaining)|$($b.BatteryStatus -eq 2)" }
Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 6 | ForEach-Object { "top=$($_.ProcessName)|$($_.WorkingSet64)" }
# What starts at sign-in as Task Manager's Startup apps lists it, each
# startup=NAME|on or off|run, folder or package: the Run keys and the
# Startup folders, turned off there when the first byte of the entry's
# StartupApproved value is odd; packaged apps' startup tasks (their
# manifests' windows.startupTask), in the state Windows keeps for each
# (StartupTaskState: 2 enabled, 4 enabled by policy; the manifest's
# Enabled before the app first ran).
function StartupOn($hive, $list, $name) {
  $a = (Get-ItemProperty "${hive}:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\$list").$name
  if ($a -and ($a[0] % 2) -eq 1) { 'off' } else { 'on' }
}
function StartupLine($name, $state, $kind) { "startup=$("$name" -replace '[|\r\n]', '/')|$state|$kind" }
foreach ($run in @(@('HKCU', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'Run'), @('HKLM', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'Run'), @('HKLM', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'Run32'))) {
  # Properties, not .NET methods: it also runs under Constrained Language Mode.
  $key = Get-Item $run[1]
  if ($key) { foreach ($n in @($key.Property)) { if ($n -and $n -ne '(default)') { StartupLine $n (StartupOn $run[0] $run[2] $n) 'run' } } }
}
foreach ($folder in @(@('HKCU', (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup')), @('HKLM', (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp')))) {
  Get-ChildItem -File $folder[1] | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object { StartupLine $_.BaseName (StartupOn $folder[0] 'StartupFolder' $_.Name) 'folder' }
}
$taskStates = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData'
foreach ($p in Get-AppxPackage) {
  if ($p.IsFramework -or $p.IsResourcePackage -or -not $p.InstallLocation) { continue }
  $manifest = Join-Path $p.InstallLocation 'AppxManifest.xml'
  if (-not (Test-Path -LiteralPath $manifest)) { continue }
  $m = [xml](Get-Content -LiteralPath $manifest -Raw -Encoding UTF8)
  foreach ($e in @($m.Package.Applications.Application.Extensions.Extension | Where-Object { $_.Category -eq 'windows.startupTask' })) {
    $task = $e.StartupTask
    if (-not $task.TaskId) { continue }
    $name = @("$($task.DisplayName)", "$($m.Package.Properties.DisplayName)", $p.Name) | Where-Object { $_ -and $_ -notlike 'ms-resource:*' } | Select-Object -First 1
    $state = (Get-ItemProperty "$taskStates\$($p.PackageFamilyName)\$($task.TaskId)").State
    $on = if ($null -ne $state) { $state -eq 2 -or $state -eq 4 } else { "$($task.Enabled)" -eq 'true' }
    StartupLine $name $(if ($on) { 'on' } else { 'off' }) 'package'
  }
}
Get-ScheduledTask -TaskPath '\LinuxMice\' | ForEach-Object { "task=$($_.TaskName)|$($_.State)" }
"fast_startup=$((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power').HiberbootEnabled)"
$smi = Get-Command nvidia-smi -ErrorAction SilentlyContinue
if ($smi) { & $smi.Source --query-gpu=name,driver_version,temperature.gpu,power.draw,pstate,utilization.gpu,memory.used,memory.total --format=csv,noheader,nounits 2>$null | ForEach-Object { "gpu=$_" } }
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
"version=$($cv.DisplayVersion)|$($cv.CurrentBuild).$($cv.UBR)"
# Windows Update, as this account asks it (no administrator): what waits,
# not hidden, and the newest update it installed.
try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $searcher = $session.CreateUpdateSearcher()
  $found = $searcher.Search('IsInstalled=0 and IsHidden=0')
  foreach ($u in $found.Updates) {
    $kb = (@($u.KBArticleIDs) | ForEach-Object { "KB$_" }) -join ','
    $cats = (@($u.Categories) | ForEach-Object { $_.Name }) -join ','
    "update=$($u.Title -replace '\|', '/')|$kb|$($cats -replace '\|', '/')|$([int]$u.IsDownloaded)|$($u.MsrcSeverity)"
  }
  $count = $searcher.GetTotalHistoryCount()
  if ($count -gt 0) {
    $last = @($searcher.QueryHistory(0, [Math]::Min($count, 50)) | Where-Object { $_.ResultCode -eq 2 } | Sort-Object Date -Descending | Select-Object -First 1)
    # The history's Date is UTC; the PC's own time is shown.
    if ($last) { "update_last=$($last[0].Date.ToLocalTime().ToString('yyyy-MM-dd HH:mm'))|$($last[0].Title -replace '\|', '/')" }
  }
  'updates=ok'
} catch {
  "updates=error|$(("$($_.Exception.Message)" -replace '[\r\n|]+', ' ').Trim())"
}
