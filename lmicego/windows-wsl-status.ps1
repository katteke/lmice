$ErrorActionPreference = 'SilentlyContinue'
$o = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
"windows=$($o.Caption)|$($o.BuildNumber)|$([int]((Get-Date) - $o.LastBootUpTime).TotalHours)"
# A Lenovo's model is its product's version (ThinkBook 15 G2 ITL); its
# Model is the machine type (20VE), as lmice hardware reads it.
$v = "$((Get-CimInstance Win32_ComputerSystemProduct).Version)".Trim()
"machine=$($cs.Manufacturer) $(if ($cs.Manufacturer -match '^LENOVO' -and $v -and $v -notmatch '^(1\.0|None|Not Specified)$') { $v } else { $cs.Model })"
$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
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
Get-CimInstance Win32_StartupCommand | Select-Object -ExpandProperty Name -Unique | ForEach-Object { "startup=$_" }
Get-ScheduledTask -TaskPath '\LinuxMice\' | ForEach-Object { "task=$($_.TaskName)|$($_.State)" }
"fast_startup=$((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power').HiberbootEnabled)"
