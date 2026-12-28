$ErrorActionPreference = 'SilentlyContinue'
"system=windows"
"os=$((Get-CimInstance Win32_OperatingSystem).Caption)"
$keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
$programs = Get-ItemProperty $keys | Where-Object { $_.DisplayName -and -not $_.SystemComponent -and -not $_.ParentKeyName -and $_.ReleaseType -notin 'Update', 'Hotfix', 'Security Update' } | Sort-Object DisplayName -Unique
"total=$(@($programs).Count)"
$programs | ForEach-Object { "packages=$($_.DisplayName -replace '\|', '/')|$($_.DisplayVersion)" }
# Packaged apps (MSIX, the Store's and others', such as Teams and Windows
# Terminal) this account has, by package name, with their version and
# publisher (packaged=NAME|PUBLISHER, the manifest's name for it, else the
# certificate's); frameworks, resource packages and Windows' own (signature
# kind System) left out.
Get-AppxPackage | Where-Object { -not $_.IsFramework -and -not $_.IsResourcePackage -and $_.SignatureKind -ne 'System' } | ForEach-Object {
  $publisher = ''
  if ($_.InstallLocation) {
    $manifest = Join-Path $_.InstallLocation 'AppxManifest.xml'
    if (Test-Path -LiteralPath $manifest) { $publisher = "$(([xml](Get-Content -LiteralPath $manifest -Raw -Encoding UTF8)).Package.Properties.PublisherDisplayName)" }
  }
  if (-not $publisher -or $publisher -like 'ms-resource:*') { $publisher = ("$($_.Publisher)" -split ',')[0] -replace '^CN=', '' }
  "apps=$($_.Name)|$($_.Version)"
  "packaged=$($_.Name)|$(($publisher -replace '[|\r\n]', '/').Trim())"
}
Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.PathName -notmatch '\\Windows\\' -and $_.StartMode -ne 'Disabled' } | ForEach-Object { "services=$($_.Name)|$($_.StartMode.ToLower())" }
foreach ($root in "$HOME\Documents\github", "$HOME\source\repos", "$HOME\code") {
  Get-ChildItem -Directory $root | Where-Object { Test-Path (Join-Path $_.FullName '.git') } | ForEach-Object { "repos=$($_.Name)|" }
}
# Each says its version to --version, java to -version and go to `go
# version` (go --version is a usage error, so Go went unlisted).
foreach ($r in 'node', 'bun', 'deno', 'python', 'php', 'go', 'java', 'dotnet', 'rustc', 'ruby') {
  $c = Get-Command $r -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
  if (-not $c) { continue }
  $flag = switch ($r) { 'java' { '-version' } 'go' { 'version' } default { '--version' } }
  $out = (& $c.Source $flag 2>&1 | Out-String)
  $m = [regex]::Match($out, '\d+\.\d+(\.\d+)*')
  if ($m.Success) { "runtimes=$r|$($m.Value)" }
}
# Chromium builds that tools download for themselves (Playwright, Puppeteer)
# get security fixes only when that tool updates. Playwright lists the
# installs that use its builds in ROOT\.links; a build none of them lists no
# longer runs, so it is left out. The version is the program's own version
# resource, else the VERSION.manifest beside it; nothing is started.
$seen = @{}
foreach ($root in $env:PLAYWRIGHT_BROWSERS_PATH, "$env:LOCALAPPDATA\ms-playwright", "$HOME\.cache\puppeteer") {
  if (-not $root -or -not (Test-Path $root)) { continue }
  $revs = $null
  if (Test-Path "$root\.links") {
    $revs = @(Get-ChildItem -File "$root\.links" | ForEach-Object {
      $p = ([string](Get-Content $_.FullName -TotalCount 1)).Trim()
      if ($p -and (Test-Path "$p\browsers.json")) { [regex]::Matches((Get-Content -Raw "$p\browsers.json"), '"(\d+)"') | ForEach-Object { $_.Groups[1].Value } }
    })
  }
  foreach ($f in Get-ChildItem -File -Recurse -Depth 5 -Include 'chrome.exe', 'chrome-headless-shell.exe', 'headless_shell.exe' -Path $root) {
    if ($seen[$f.FullName]) { continue }
    $seen[$f.FullName] = $true
    $build = $f.FullName.Substring($root.Length).TrimStart('\').Split('\')[0]
    if ($null -ne $revs -and $build.Split('-')[-1] -notin $revs) { continue }
    $v = [string]$f.VersionInfo.ProductVersion
    if ($v -notmatch '^\d+\.\d+\.\d+\.\d+') { $v = [string](Get-ChildItem -File -Name $f.DirectoryName | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+\.manifest$' } | Select-Object -First 1) }
    if ($v -match '^\d+\.\d+\.\d+\.\d+') { "runtimes=chromium @$($f.DirectoryName.Replace($HOME, '~'))|$($Matches[0])" }
  }
}
# Electron apps carry their own Chromium and get its fixes only when the app
# updates. An app folder (or a Squirrel app-X.Y.Z folder in it) has V8's
# snapshot and an app bundle under resources\; the Electron version is in its
# `version` file or the Electron/X.Y.Z string in its largest .exe, found by
# Select-String up to its first match (no .NET file or encoding types, which
# Constrained Language Mode refuses). The app is never started to ask.
function ElectronIn($path) {
  $m = Select-String -LiteralPath $path -Pattern 'Electron/(\d+\.\d+\.\d+)' -Encoding ascii -List | Select-Object -First 1
  if ($m) { return $m.Matches[0].Groups[1].Value }
  return ''
}
foreach ($root in "$env:LOCALAPPDATA\Programs", $env:LOCALAPPDATA, $env:ProgramFiles, ${env:ProgramFiles(x86)}) {
  if (-not $root -or -not (Test-Path $root)) { continue }
  foreach ($top in Get-ChildItem -Directory $root) {
    $dirs = @($top.FullName) + @(Get-ChildItem -Directory -Filter 'app-*' $top.FullName | ForEach-Object { $_.FullName })
    foreach ($dir in $dirs) {
      if (-not ((Test-Path "$dir\v8_context_snapshot.bin") -or (Test-Path "$dir\snapshot_blob.bin"))) { continue }
      if (-not ((Test-Path "$dir\resources\app.asar") -or (Test-Path "$dir\resources\app\package.json"))) { continue }
      $v = ''
      if (Test-Path "$dir\version") { $v = [string](Get-Content "$dir\version" -TotalCount 1) }
      if ($v -notmatch '^\d+\.\d+\.\d+') {
        $exe = Get-ChildItem -File -Filter *.exe $dir | Sort-Object Length -Descending | Select-Object -First 1
        $v = if ($exe) { ElectronIn $exe.FullName } else { '' }
      }
      if ($v -match '^\d+\.\d+\.\d+') { "runtimes=electron @$($dir.Replace($HOME, '~'))|$($Matches[0])" }
    }
  }
}
