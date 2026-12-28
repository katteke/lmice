# health-security.ps1: the part of a Windows PC's health only WMI and COM
# tell: temperatures, Defender's status, C:'s BitLocker state and whether
# the firewall is off. health-probe.ps1 runs it at its end (the whole
# fallback), and after lmice.exe's probe health it runs alone, so these
# findings never go quiet because lmice.exe answered (health.go).
$ErrorActionPreference = 'SilentlyContinue'
$zones = @(Get-CimInstance -Namespace root/wmi MSAcpi_ThermalZoneTemperature)
$zones | ForEach-Object { "temp=$($_.InstanceName)|$([int](($_.CurrentTemperature / 10 - 273.15) * 1000))|$([int](($_.CriticalTripPoint / 10 - 273.15) * 1000))" }
# That class answers an administrator only; the same zones' performance
# counters answer any account, without their trip point. A zone at 0 degrees Celsius
# (2732 tenths of a kelvin) is one the firmware does not fill.
if (-not $zones.Count) {
  Get-CimInstance Win32_PerfFormattedData_Counters_ThermalZoneInformation | Where-Object { $_.HighPrecisionTemperature -gt 2732 } | ForEach-Object { "temp=ACPI\ThermalZone\$($_.Name.TrimStart('\'))|$([int](($_.HighPrecisionTemperature / 10 - 273.15) * 1000))|0" }
}
# Defender's own CIM class, which Get-MpComputerStatus wraps: its module
# costs about half a second of CPU to load (measured on a PC).
$m = Get-CimInstance -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpComputerStatus
if ($m -and -not $m.RealTimeProtectionEnabled) { "security=Defender's real-time protection is off" }
if ($m -and $m.AntivirusSignatureAge -gt 7) { "security=Defender's virus definitions are $($m.AntivirusSignatureAge) days old" }
# Whether C: is encrypted (BitLocker, or Windows Home's device encryption),
# read without administrator: 1 and 6 on, 2 off, 3 encrypting, 4
# decrypting, 5 suspended, 8 waiting for activation (its key not protected:
# Windows Home's device encryption before a Microsoft account signs in, or
# BitLocker on Pro with a recovery password and no TPM protector, as seen
# on a PC).
# Constrained Language Mode refuses the COM object: then it is not said.
$bl = $null
try { $bl = (New-Object -ComObject Shell.Application -ErrorAction Stop).NameSpace('C:').Self.ExtendedProperty('System.Volume.BitLockerProtection') } catch { }
switch ($bl) {
  { $_ -in 1, 6 } { "encryption=on|C: BitLocker" }
  3 { "encryption=encrypting|C: BitLocker encrypting" }
  { $_ -in 0, 2 } { "encryption=off|C: not encrypted" }
  4 { "encryption=decrypting|C: BitLocker decrypting" }
  5 { "encryption=suspended|C: BitLocker suspended" }
  8 { "encryption=waiting|C: BitLocker waiting for activation (its key is kept in the clear on the disk until a protector is added)" }
  default { if ($null -ne $bl) { "encryption=unknown|C: BitLocker state $bl" } }
}
# What applies now (Intune's and the local policy merged), else the local
# settings. Only the cmdlet reads the active store in Constrained Language
# Mode (CIM's options object is refused there), so it stays, though its
# module costs about a second of CPU (measured on a PC).
$fw = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction SilentlyContinue)
if (-not $fw) { $fw = @(Get-NetFirewallProfile) }
$off = @($fw | Where-Object { -not $_.Enabled } | ForEach-Object Name)
if ($off.Count) { "security=the firewall is off for $($off -join ', ')" }
