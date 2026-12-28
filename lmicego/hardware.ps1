$ErrorActionPreference = 'SilentlyContinue'
$cs = Get-CimInstance Win32_ComputerSystem
$p = Get-CimInstance Win32_Processor | Select-Object -First 1
"dmi_sys_vendor=$($cs.Manufacturer)"
"dmi_product_name=$($cs.Model)"
# The SMBIOS field Linux reads as product_version, for a Lenovo: its model is
# there ("ThinkBook 15 G2 ITL"), its product name is the machine type (20VE).
# Other makers put a board revision there (an MSI's "REV:1.0").
if ("$($cs.Manufacturer)" -match '^LENOVO') { "dmi_product_version=$((Get-CimInstance Win32_ComputerSystemProduct).Version)" }
"cpu=$($p.Name.Trim())"
"cores=$($p.NumberOfCores)"
"threads=$($p.NumberOfLogicalProcessors)"
# AVX2 from Windows' own IsProcessorFeaturePresent (40 is
# PF_AVX2_INSTRUCTIONS_AVAILABLE), the line only when it is there, as the
# Linux probe. Add-Type needs Full Language Mode: under Constrained Language
# Mode (a managed PC) no line, so AVX2 stays unknown. A type already added in
# this session is used again, never added twice.
if ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage') {
  try {
    $feature = 'LmiceHardware.CpuFeature' -as 'type'
    if (-not $feature) { $feature = Add-Type -Namespace LmiceHardware -Name CpuFeature -MemberDefinition '[DllImport("kernel32.dll")] public static extern bool IsProcessorFeaturePresent(uint f);' -PassThru -ErrorAction Stop }
    if ($feature::IsProcessorFeaturePresent(40)) { 'avx2=1' }
  } catch {}
}
"memory_bytes=$($cs.TotalPhysicalMemory)"
$a = Get-CimInstance Win32_PhysicalMemoryArray | Select-Object -First 1
if ($a.MaxCapacityEx) { "memory_max=$([int]($a.MaxCapacityEx / 1MB)) GB" }
$kinds = @{ 24 = 'DDR3'; 26 = 'DDR4'; 34 = 'DDR5'; 35 = 'LPDDR5' }
$sticks = @(Get-CimInstance Win32_PhysicalMemory)
foreach ($m in $sticks) { "slot=$($m.DeviceLocator)|$([int]($m.Capacity / 1GB)) GB|$($kinds[[int]$m.SMBIOSMemoryType])|$($m.ConfiguredClockSpeed) MT/s" }
for ($i = $sticks.Count; $i -lt $a.MemoryDevices; $i++) { "slot=empty $i|No Module Installed|Unknown|Unknown" }
Get-PhysicalDisk | ForEach-Object { "disk=disk$($_.DeviceId)|$($_.Size)|$([int]($_.MediaType -eq 'HDD'))|$($_.BusType)|$($_.FriendlyName)" }
Get-CimInstance Win32_VideoController | ForEach-Object { "gpu=$($_.Name)" }
