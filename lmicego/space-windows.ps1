$ErrorActionPreference = 'SilentlyContinue'
# lmice space on Windows: the facts space-probe.sh prints for its disk part,
# read with cmdlets and property reads only (so Constrained Language Mode
# runs it). disk=USED|SIZE|FREE in KiB for the drive the profile is on;
# home=KIB|NAME for each file and folder directly in the profile. A junction
# or link is not followed (what it points to is counted where it lives), and
# a OneDrive file that is only in the cloud counts as nothing here.
$d = $null
foreach ($p in @(Get-PSDrive -PSProvider FileSystem)) {
  if ($p.Root -and $HOME.ToLower().StartsWith($p.Root.ToLower()) -and (-not $d -or $p.Root.Length -gt $d.Root.Length)) { $d = $p }
}
if ($d -and $null -ne $d.Free) { "disk=$([int64]($d.Used / 1KB))|$([int64](($d.Used + $d.Free) / 1KB))|$([int64]($d.Free / 1KB))" }
# 1024 a reparse point (junction, link); 0x441000 offline or only in the cloud.
function SizeOf($item) {
  if ($item.Attributes -band 1024) { return 0 }
  if (-not $item.PSIsContainer) {
    if ($item.Attributes -band 0x441000) { return 0 }
    return [int64]$item.Length
  }
  $n = [int64]0
  foreach ($e in @(Get-ChildItem -LiteralPath $item.FullName -Force)) { $n += SizeOf $e }
  $n
}
foreach ($e in @(Get-ChildItem -LiteralPath $HOME -Force)) {
  if ($e.Attributes -band 1024) { continue }
  "home=$([int64]((SizeOf $e) / 1KB))|$($e.Name)"
}
# What a PC low on space needs besides its profile: every fixed
# drive, the places that grow by themselves, the games and the programs.
# Read-only and without administrator rights, so a place only an
# administrator can open counts what this account can read.
# Drive letters only (PowerShell 7 adds a Temp: drive).
$letters = @(Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Root -match '^[A-Za-z]:\\$' -and $null -ne $_.Free -and $null -ne $_.Used })
foreach ($p in $letters) {
  if (($p.Used + $p.Free) -gt 0) { "drive=$($p.Name)|$([int64]($p.Used / 1KB))|$([int64](($p.Used + $p.Free) / 1KB))|$([int64]($p.Free / 1KB))" }
}
function Place($kind, $path) {
  if (-not $path -or -not (Test-Path -LiteralPath $path)) { return }
  "place=$([int64]((SizeOf (Get-Item -LiteralPath $path -Force)) / 1KB))|$kind|$path"
}
Place 'temp' $env:TEMP
Place 'temp' (Join-Path $env:SystemRoot 'Temp')
Place 'update-cache' (Join-Path $env:SystemRoot 'SoftwareDistribution\Download')
Place 'windows-old' "$env:SystemDrive\Windows.old"
foreach ($f in 'hiberfil.sys', 'pagefile.sys', 'swapfile.sys') { Place 'system-file' "$env:SystemDrive\$f" }
foreach ($c in 'NVIDIA\DXCache', 'NVIDIA\GLCache', 'D3DSCache', 'AMD\DxCache', 'AMD\GLCache') { Place 'shader-cache' (Join-Path $env:LOCALAPPDATA $c) }
foreach ($v in @(Get-ChildItem -Path (Join-Path $env:LOCALAPPDATA 'Packages\*\LocalState\ext4.vhdx'), (Join-Path $env:LOCALAPPDATA 'wsl\*\ext4.vhdx'), (Join-Path $env:LOCALAPPDATA 'Docker\wsl\*\*.vhdx') -Force)) { Place 'virtual-disk' $v.FullName }
$roots = @($letters | ForEach-Object { $_.Root })
foreach ($r in $roots) { Place 'recycle-bin' (Join-Path $r '$Recycle.Bin') }
# Games: Steam's and Epic's own records say each game's size (no walk through
# their files); Riot's and Xbox's folders are measured.
$steam = Join-Path ${env:ProgramFiles(x86)} 'Steam\steamapps'
$libraries = @($steam)
$folders = Join-Path $steam 'libraryfolders.vdf'
if (Test-Path -LiteralPath $folders) {
  foreach ($l in @(Get-Content -LiteralPath $folders)) { if ($l -match '"path"\s+"(.+)"') { $libraries += (Join-Path ($Matches[1] -replace '\\\\', '\') 'steamapps') } }
}
foreach ($lib in @($libraries | Select-Object -Unique)) {
  foreach ($m in @(Get-ChildItem -Path (Join-Path $lib 'appmanifest_*.acf') -Force)) {
    $name = ''; $size = [int64]0; $dir = ''
    foreach ($l in @(Get-Content -LiteralPath $m.FullName)) {
      if ($l -match '^\s*"name"\s+"(.+)"') { $name = $Matches[1] }
      elseif ($l -match '^\s*"SizeOnDisk"\s+"(\d+)"') { $size = [int64]$Matches[1] }
      elseif ($l -match '^\s*"installdir"\s+"(.+)"') { $dir = $Matches[1] }
    }
    if ($name) { "game=$([int64]($size / 1KB))|Steam|$name|$(Join-Path $lib "common\$dir")" }
  }
}
foreach ($m in @(Get-ChildItem -Path (Join-Path $env:ProgramData 'Epic\EpicGamesLauncher\Data\Manifests\*.item') -Force)) {
  $j = Get-Content -Raw -LiteralPath $m.FullName | ConvertFrom-Json
  if ($j.DisplayName) { "game=$([int64]([int64]$j.InstallSize / 1KB))|Epic|$($j.DisplayName)|$($j.InstallLocation)" }
}
foreach ($r in $roots) {
  foreach ($store in @(@('Riot', 'Riot Games'), @('Xbox', 'XboxGames'))) {
    foreach ($g in @(Get-ChildItem -LiteralPath (Join-Path $r $store[1]) -Directory -Force)) { "game=$([int64]((SizeOf $g) / 1KB))|$($store[0])|$($g.Name)|$($g.FullName)" }
  }
}
# Installed programs by the size their installer recorded (EstimatedSize, KiB).
$seen = @{}
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*') {
  foreach ($p in @(Get-ItemProperty -Path $k)) {
    if ($p.DisplayName -and $p.EstimatedSize -and -not $seen[$p.DisplayName]) { $seen[$p.DisplayName] = $true; "program=$([int64]$p.EstimatedSize)|$($p.DisplayName)" }
  }
}
