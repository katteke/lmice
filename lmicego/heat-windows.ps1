# lmice heat --now on a Windows PC: what uses the CPU right now, by process,
# from Get-Process read twice $seconds seconds apart (each process's CPU time
# so far); lmice adds up a program's processes. Read-only. A temperature is
# read from Windows' ACPI thermal zones (WMI, else their performance
# counters, which answer any account; not every PC has one, and it is the
# firmware's zone, not always the CPU's). Cmdlets
# and property reads only, so it runs in Constrained Language Mode. lmice
# sets $seconds before this.
if (-not $seconds) { $seconds = 1 }
"cpus=$env:NUMBER_OF_PROCESSORS"
$zone = @(Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction SilentlyContinue | Where-Object { $_.CurrentTemperature -gt 0 } | ForEach-Object { $_.CurrentTemperature })
# MSAcpi_ThermalZoneTemperature answers an administrator only; the same
# zones' performance counters (tenths of a kelvin too) answer any account.
# A zone at 0 degrees Celsius (2732) is one the firmware does not fill.
if (-not $zone.Count) { $zone = @(Get-CimInstance -ClassName Win32_PerfFormattedData_Counters_ThermalZoneInformation -ErrorAction SilentlyContinue | Where-Object { $_.HighPrecisionTemperature -gt 2732 } | ForEach-Object { $_.HighPrecisionTemperature }) }
if ($zone.Count) { "temp-acpi=$(($zone | Measure-Object -Maximum).Maximum)" } else { "temp-none=Windows answers this account no temperature (no ACPI thermal zone)" }
$t0 = Get-Date
"--a"
Get-Process -ErrorAction SilentlyContinue | ForEach-Object { if ($null -ne $_.CPU) { "$($_.Id)|$($_.CPU)|$($_.ProcessName)" } }
Start-Sleep -Seconds $seconds
$t1 = Get-Date
"--b"
Get-Process -ErrorAction SilentlyContinue | ForEach-Object { if ($null -ne $_.CPU) { "$($_.Id)|$($_.CPU)|$($_.ProcessName)" } }
"elapsed=$(($t1 - $t0).TotalSeconds)"
