# lmice tweaks on Windows (ADR 0112, ADR 0122): what differs from a stock
# Windows, read-only; its lines are described in windowstweaks.go.
$ErrorActionPreference = 'SilentlyContinue'
$tab = "`t"
function Clean($s) { (("$s" -replace '[\t\r\n]+', ' ') -replace '\s+$', '') -replace '^\s+', '' }
function Say($kind, $item, $detail, $source, $group) {
  $d = Clean $detail
  if ($d.Length -gt 120) { $d = $d.Substring(0, 120) + '...' }
  'change' + $tab + (Clean $kind) + $tab + (Clean $item) + $tab + $d + $tab + (Clean $source) + $tab + (Clean $group)
}

# Folders programs install to (AppData too: per-user installers): what runs
# from there is software; from elsewhere, or a script host's script, a person's.
$installed = @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:LOCALAPPDATA, $env:APPDATA) |
  Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\').ToLower() + '\' }
$scriptHosts = @('powershell.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'wsl.exe', 'bash.exe', 'mshta.exe', 'conhost.exe')
function ExeOf($command) {
  $c = (Clean $command)
  if ($c.StartsWith('"')) { return ($c.Substring(1) -split '"')[0] }
  if ($c -match '^(.+?\.(exe|com|bat|cmd|ps1|vbs|js))(\s|$)') { return $Matches[1] }
  return ($c -split ' ')[0]
}
function Persons($command) {
  $exe = ExeOf $command
  # %VAR% by hand: no .NET calls under Constrained Language Mode.
  for ($i = 0; $i -lt 5 -and $exe -match '%([^%]+)%'; $i++) {
    $exe = $exe.Replace($Matches[0], "$((Get-Item ('env:' + $Matches[1])).Value)")
  }
  if (-not $exe) { return $false }
  $leaf = (Split-Path $exe -Leaf).ToLower()
  if ($scriptHosts -contains $leaf) { return $true }
  if (-not $exe.Contains('\')) { return $false }
  $low = $exe.ToLower()
  foreach ($root in $installed) { if ($low.StartsWith($root)) { return $false } }
  return $true
}

# A sign-in entry run from a folder an installed program names (its
# InstallLocation, icon or uninstaller) came with that app: SOURCE app:NAME.
$uninstall = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
$apps = @{}; $appNames = @()
foreach ($u in $uninstall) { Get-ChildItem $u | ForEach-Object {
  $p = Get-ItemProperty $_.PSPath
  if ($p.DisplayName) { $appNames += Clean $p.DisplayName; foreach ($d in @($p.InstallLocation, (Split-Path (ExeOf ($p.DisplayIcon -replace ',-?\d+$')) -Parent), (Split-Path (ExeOf $p.UninstallString) -Parent))) {
    $d = "$d".Trim('"').TrimEnd('\').ToLower() + '\'
    if ($d.Length -gt 4 -and $installed -notcontains $d -and -not $d.StartsWith($installed[0])) { $apps[$d] = Clean $p.DisplayName } } } } }
function AppOf($exe) {
  $low = "$exe".ToLower(); $best = ''
  foreach ($d in $apps.Keys) { if ($low.StartsWith($d) -and $d.Length -gt $best.Length) { $best = $d } }
  if ($best) { return 'app:' + $apps[$best] }
  # In an installed folder (an MSI records none): the program named like it.
  if ($exe -and -not (Persons $exe) -and -not $low.StartsWith($installed[0])) { foreach ($r in $installed) { if ($low.StartsWith($r)) {
    $f = ($low.Substring($r.Length) -split '\\')[0]
    $n = @($appNames | Where-Object { $f.Length -gt 3 -and $_.ToLower().Contains($f) })[0]
    if ($n) { return 'app:' + $n } } } }
}

# Intune's enrollments.
$intune = @{}
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' | ForEach-Object {
  if ((Get-ItemProperty $_.PSPath).ProviderID -eq 'MS DM Server') { $intune[$_.PSChildName.ToUpper()] = $true }
}
if ($intune.Count -gt 0) { 'intune=enrolled' }

# MDM settings (PolicyManager\current, per scope and area); _WinningProvider
# names the enrollment that set each.
foreach ($scope in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current')) {
  $who = $scope.PSChildName
  foreach ($area in @(Get-ChildItem $scope.PSPath)) {
    $props = Get-ItemProperty $area.PSPath
    foreach ($name in @($area.Property)) {
      if ($name -match '_(ProviderSet|WinningProvider|LastWrite|ADMXInstanceData)$') { continue }
      $winner = "$($props.($name + '_WinningProvider'))".ToUpper()
      # No provider named: Windows set it (as seen on a PC in no MDM).
      $source = 'windows'
      if ($intune[$winner]) { $source = 'intune' } elseif ($winner) { $source = 'mdm' }
      $scopeWord = 'device'
      if ($who -ne 'device') { $scopeWord = 'user' }
      Say 'policy' "$scopeWord/$($area.PSChildName)/$name" $props.$name $source "$scopeWord/$($area.PSChildName)"
    }
  }
}

# Values under a Policies key (whoever wrote them): a change where it
# differs from Windows' own.
$stock = @{
  'Peernet\Disabled' = '0'; 'TPM\OSManagedAuthLevel' = '5'
  'Windows\Appx\MdmHosts' = '^(?:[^\/]*)\.MANAGE[^\.]*\.(MICROSOFT\.(COM|US)|MICROSOFTONLINE\.CN)$'
  'Windows\CurrentVersion\Internet Settings\CallLegacyWCMPolicies' = '0'
  'Windows\EnhancedStorageDevices\TCGSecurityActivationDisabled' = '0'
  'Windows\Network Connections\NC_PersonalFirewallConfig' = '0'; 'Windows\WcmSvc\Local\WCMPresent' = '1'
  'Windows\safer\codeidentifiers\authenticodeenabled' = '0'
  'Windows NT\Printers\DriverRanking\UseWindowsReadyPrintDriverRanking' = '1'
  'Windows NT\Terminal Services\Client\UsbBlockDeviceBySetupClasses\1000' = '{3376f4ce-ff8d-40a2-a80f-bb4359d1415c}'
  'Windows NT\Terminal Services\Client\UsbSelectDeviceByInterfaces\1000' = '{6bdd1fc6-810f-11d0-bec7-08002be2092f}'
  'Windows NT\Terminal Services\Client\fEnableUsbBlockDeviceBySetupClass' = '1'
  'Windows NT\Terminal Services\Client\fEnableUsbNoAckIsochWriteToDevice' = '80'
  'Windows NT\Terminal Services\Client\fEnableUsbSelectDeviceByInterface' = '1'
  'Windows NT\Windows File Protection\KnownDllList' = 'nlhtml.dll'
}
foreach ($root in @('HKLM:\SOFTWARE\Policies', 'HKCU:\SOFTWARE\Policies')) {
  $short = $root -replace ':', ''
  foreach ($key in @(Get-Item $root) + @(Get-ChildItem $root -Recurse)) {
    $names = @($key.Property)
    if ($names.Count -eq 0) { continue }
    $props = Get-ItemProperty $key.PSPath
    $path = $short + ($key.Name -replace '^HKEY_[A-Z_]+\\SOFTWARE(\\WOW6432Node)?\\Policies', '')
    $group = (($path -split '\\') | Select-Object -First 5) -join '\'
    $rel = $path -replace '^HKLM\\SOFTWARE\\Policies\\Microsoft\\', ''
    foreach ($name in $names) {
      $value = "$($props.$name)"
      # An empty (default) value is a key's placeholder, not a setting.
      if ($name -eq '(default)' -and $value -eq '') { continue }
      $source = 'registry'
      if ($rel -ne $path -and $stock.ContainsKey("$rel\$name") -and $stock["$rel\$name"] -eq $value) { $source = 'windows' }
      Say 'policy' "$path\$name" $value $source $group
    }
  }
}

# Services that run a person's program (sc.exe create, nssm ...); Has: the rest.
function Has($kind, $item) { 'has' + $tab + $kind + $tab + (Clean $item) }
Get-CimInstance Win32_Service | ForEach-Object {
  if ($_.PathName -and (Persons $_.PathName)) { Say 'service' $_.Name "$($_.StartMode): $($_.PathName)" '' '' } else { Has 'service' $_.Name }
}

# Scheduled tasks outside Microsoft's folder whose action is a person's.
Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
  $task = $_
  $mine = $false
  $what = @()
  foreach ($a in @($task.Actions)) {
    if ($a.Execute) {
      $what += (Clean "$($a.Execute) $($a.Arguments)")
      if (Persons "`"$($a.Execute)`" $($a.Arguments)") { $mine = $true }
    }
  }
  if ($task.TaskPath -like '\LinuxMice\*') { $mine = $true }
  $folder = 'scheduled tasks'
  if ($task.TaskPath -ne '\') { $folder = "scheduled tasks in $($task.TaskPath)" }
  if ($mine) { Say 'task' "$($task.TaskPath)$($task.TaskName)" ("$($task.State): " + ($what -join '; ')) '' $folder } else { Has 'task' "$($task.TaskPath)$($task.TaskName)" }
}

# Programs started at sign-in: Run keys pointing at a person's program, and
# anything in a Startup folder.
foreach ($run in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce')) {
  $key = Get-Item $run
  if (-not $key) { continue }
  $props = Get-ItemProperty $run
  foreach ($name in @($key.Property)) {
    if (Persons $props.$name) { Say 'startup' "$($run -replace ':', '')\$name" $props.$name (AppOf (ExeOf $props.$name)) 'Run keys' } else { Has 'startup' "$($run -replace ':', '')\$name" }
  }
}
foreach ($dir in @((Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'), (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp'))) {
  Get-ChildItem $dir -File | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object {
    # A shortcut's target is text in the file (no COM under CLM); one with
    # folder names only is the app it is named after when they hold its name.
    $raw = ((Get-Content $_.FullName -Raw -Encoding Ascii) -replace '\x00').ToLower(); $base = $_.BaseName.ToLower()
    $t = ''; if ($_.Extension -eq '.lnk' -and $raw -match '[a-z]:\\[^\x00-\x1f"<>|]+?\.exe') { $t = $Matches[0] }
    $app = AppOf $t
    if (-not $t -and $_.Extension -eq '.lnk') { $n = @($appNames | Where-Object { $_.Length -gt 3 -and $base.StartsWith($_.ToLower()) -and $raw.Contains($_.ToLower()) })[0]; if ($n) { $app = 'app:' + $n } }
    Say 'startup' $_.FullName $t $app 'Startup folders' }
}

# Switches off on a stock Windows.
$watch = @('Microsoft-Windows-Subsystem-Linux', 'VirtualMachinePlatform', 'Microsoft-Hyper-V-All', 'HypervisorPlatform',
  'Containers', 'Containers-DisposableClientVM', 'SMB1Protocol', 'TelnetClient', 'TFTP', 'IIS-WebServerRole', 'NetFx3')
Get-CimInstance Win32_OptionalFeature | Where-Object { $_.InstallState -eq 1 -and $watch -contains $_.Name } | ForEach-Object { Say 'feature' $_.Name 'on' '' 'features' }
$sshd = Get-Service sshd
if ($sshd) { Say 'feature' 'OpenSSH.Server' "$($sshd.StartType), $($sshd.Status)" '' 'features' }
if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections -eq 0) { Say 'feature' 'RemoteDesktop' 'on' '' 'features' }

# Files a person writes.
$wslconfig = Join-Path $env:USERPROFILE '.wslconfig'
if (Test-Path $wslconfig) { Say 'file' '%USERPROFILE%\.wslconfig' '' '' 'files' }
$entries = @(Get-Content (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts') | Where-Object { $_ -match '^\s*[^#\s]' })
if ($entries.Count -gt 0) { Say 'file' '%SystemRoot%\System32\drivers\etc\hosts' "$($entries.Count) entries" '' 'files' }

# Programs: counted, not listed (software is setup's, not a tweak).
$programs = @()
foreach ($u in $uninstall) {
  Get-ChildItem $u | ForEach-Object {
    $p = Get-ItemProperty $_.PSPath
    if ($p.DisplayName -and $p.SystemComponent -ne 1 -and -not $p.ParentKeyName) { $programs += $p.DisplayName }
  }
}
"programs=$(@($programs | Sort-Object -Unique).Count)"
'windows=ok'
