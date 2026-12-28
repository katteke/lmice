# lmice deps probe for a Windows PC (read-only, as the account lmice logs in
# with): the lines deps-probe.sh prints on Linux and macOS, so lmice deps
# reads both alike. Nothing is installed, built or changed, and no file's
# content leaves the PC: package names, versions, the paths they were read
# from and a few named settings (never a whole .npmrc, which can hold a
# token). Windows PowerShell 5.1 in either language mode: no .NET types.
#
# Read: what is installed for the account (npm's, bun's and pnpm's global
# packages, pipx and uv tool environments, pip install --user, cargo
# install, the modules and Go of the Go programs when go is here to read
# them) and the .NET runtimes, as the runtime packs NuGet's advisories name
# (Microsoft.NETCore.App 8.0.14 is Microsoft.NETCore.App.Runtime.win-x64
# 8.0.14). Not read: projects' lockfiles, said as unread=.
$ErrorActionPreference = 'SilentlyContinue'
"user=$env:USERNAME"
"home=$HOME"
# PowerShell for Linux runs this in the tests, where PATH takes ':'.
$sep = ';'
if ($env:OS -ne 'Windows_NT') { $sep = ':' }
$env:PATH = (@("$HOME\.cargo\bin", "$HOME\go\bin", "$HOME\.local\bin", "$HOME\.bun\bin", $env:PATH) -join $sep)
function Tool($name) { Get-Command $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1 }
foreach ($t in 'npm', 'bun', 'pnpm', 'uv', 'pipx', 'cargo', 'go', 'pip') { if (Tool $t) { "tool=$t" } }

# Settings, by key only: npm's in ~\.npmrc, pnpm's in its config folder,
# bun's in ~\.bunfig.toml, uv's in its uv.toml.
function Said($file, $tool, $key, $pattern) {
  Select-String -CaseSensitive -LiteralPath $file -Pattern $pattern | ForEach-Object { "setting=$tool|$key|$($_.Matches[0].Groups[1].Value)" }
}
Said "$HOME\.npmrc" npm ignore-scripts '^\s*ignore-scripts\s*=\s*([^\s;#|]*)'
Said "$HOME\.npmrc" npm min-release-age '^\s*min-release-age\s*=\s*([^\s;#|]*)'
$pc = "$env:LOCALAPPDATA\pnpm\config"
if ($env:XDG_CONFIG_HOME) { $pc = "$env:XDG_CONFIG_HOME\pnpm" }
Said "$pc\config.yaml" pnpm minimumReleaseAge '^minimumReleaseAge:\s*([0-9]*)'
Said "$pc\rc" pnpm minimumReleaseAge '^\s*minimum-release-age\s*=\s*([0-9]*)'
Said "$HOME\.bunfig.toml" bun minimumReleaseAge '^\s*minimumReleaseAge\s*=\s*([0-9]*)'
Said "$env:APPDATA\uv\uv.toml" uv exclude-newer '^\s*exclude-newer\s*=\s*"([^"|]*)"'

# A Node's global node_modules: each package's folder is its name, the
# first "version" in its package.json its version.
function NodeModules($root) {
  Get-ChildItem -LiteralPath $root -Recurse -Depth 24 -File -Filter package.json | ForEach-Object {
    if ($_.FullName -match '[\\/]node_modules[\\/]((@[^\\/]+[\\/])?[^\\/@.][^\\/]*)[\\/]package\.json$') {
      $n = $Matches[1] -replace '\\', '/'
      $v = Select-String -CaseSensitive -LiteralPath $_.FullName -Pattern '^\s*"version"\s*:\s*"([^"]+)"' -List
      if ($v) { "p=$n|$($v.Matches[0].Groups[1].Value)" }
    }
  } | Sort-Object -Unique -CaseSensitive
}
# bun.lock: each package is a key holding ["NAME@VERSION", ...].
function BunLock($file) {
  Select-String -CaseSensitive -LiteralPath $file -Pattern '^    "[^"]+": \["(@?[^@"]+)@([0-9][^"]*)"' | ForEach-Object { "p=$($_.Matches[0].Groups[1].Value)|$($_.Matches[0].Groups[2].Value)" } | Sort-Object -Unique -CaseSensitive
}
# pnpm-lock.yaml 6 and 9: keys under packages: like /NAME@VERSION or
# 'NAME@VERSION(peer)'.
function PnpmLock($file) {
  $in = $false
  $(foreach ($line in Get-Content -LiteralPath $file) {
    if ($line -cmatch '^packages:') { $in = $true; continue }
    if ($line -cmatch '^[a-zA-Z]') { $in = $false }
    if (-not $in -or $line -notmatch '^  [^ ]') { continue }
    $k = $line.Substring(2) -replace "[`"']", '' -replace ':$', '' -replace '^/', '' -replace '\(.*', ''
    $i = $k.LastIndexOf('@')
    if ($i -gt 0 -and $k.Substring($i + 1) -match '^[0-9]') { "p=$($k.Substring(0, $i))|$($k.Substring($i + 1))" }
  }) | Sort-Object -Unique -CaseSensitive
}
# Python: NAME-VERSION.dist-info folders.
function Dist($site) {
  Get-ChildItem -LiteralPath $site -Directory -Filter *.dist-info | ForEach-Object {
    $b = $_.Name -replace '\.dist-info$', ''
    $i = $b.IndexOf('-')
    if ($i -gt 0) { "p=$($b.Substring(0, $i))|$($b.Substring($i + 1))" }
  } | Sort-Object -Unique -CaseSensitive
}

# npm: npm's own global folder, Node's (npm itself), nvm's versions (not
# the link to the one in use) and mise's.
$roots = @()
$npm = Tool npm
if ($npm) { $roots += [string](& $npm.Source root -g 2>$null) }
$roots += "$env:APPDATA\npm\node_modules", "$env:ProgramFiles\nodejs\node_modules"
$more = @("$env:LOCALAPPDATA\mise\installs\node\*\node_modules")
if ($env:NVM_HOME) { $more += "$env:NVM_HOME\v*\node_modules" }
$roots += @(Get-Item -Path $more | ForEach-Object { $_.FullName })
$seen = @{}
foreach ($r in $roots) {
  if (-not $r -or -not (Test-Path -LiteralPath $r -PathType Container)) { continue }
  if ($env:NVM_SYMLINK -and $r -like "$env:NVM_SYMLINK\*") { continue }
  $key = $r.TrimEnd('\').ToLower()
  if ($seen[$key]) { continue }
  $seen[$key] = $true
  "source=npm-global|$r"
  NodeModules $r
}
$f = "$HOME\.bun\install\global\bun.lock"
if (Test-Path -LiteralPath $f) { "source=bun-global|$HOME\.bun\install\global"; BunLock $f }
$ph = "$env:LOCALAPPDATA\pnpm"
if ($env:PNPM_HOME) { $ph = $env:PNPM_HOME }
foreach ($f in Get-Item -Path "$ph\global\*\pnpm-lock.yaml", "$ph\global\*\*\pnpm-lock.yaml") {
  "source=pnpm-global|$($f.DirectoryName)"
  PnpmLock $f.FullName
}
# Python: each pipx and uv tool environment, and pip install --user.
$homes = @($env:PIPX_HOME, "$env:LOCALAPPDATA\pipx\pipx", "$HOME\pipx", "$HOME\.local\pipx") | Where-Object { $_ } | Select-Object -Unique
foreach ($v in Get-Item -Path ($homes | ForEach-Object { "$_\venvs\*" })) {
  if (-not $v.PSIsContainer) { continue }
  "source=pipx|$($v.FullName)"
  Dist "$($v.FullName)\Lib\site-packages"
}
$tools = "$env:APPDATA\uv\data\tools"
if ($env:UV_TOOL_DIR) { $tools = $env:UV_TOOL_DIR }
foreach ($v in Get-Item -Path "$tools\*") {
  if (-not $v.PSIsContainer) { continue }
  "source=uv-tool|$($v.FullName)"
  Dist "$($v.FullName)\Lib\site-packages"
}
foreach ($s in Get-Item -Path "$env:APPDATA\Python\Python3*\site-packages") {
  "source=pip-user|$($s.FullName)"
  Dist $s.FullName
}
# cargo install: the crates installed from crates.io (cargo does not record
# their own dependencies).
$f = "$HOME\.cargo\.crates.toml"
if (Test-Path -LiteralPath $f) {
  "source=cargo-install|$f"
  Select-String -CaseSensitive -LiteralPath $f -Pattern '^"(\S+) (\S+) \(registry\+' | ForEach-Object { "p=$($_.Matches[0].Groups[1].Value)|$($_.Matches[0].Groups[2].Value)" } | Sort-Object -Unique -CaseSensitive
}
# Go programs (~\go\bin, ~\.local\bin, lmice's own folder): the modules each
# was built with, and its Go as the stdlib, from the program itself.
$exes = @(Get-Item -Path "$HOME\go\bin\*.exe", "$HOME\.local\bin\*.exe", "$HOME\.lmice\*.exe", "$env:LOCALAPPDATA\lmice\*.exe" | Where-Object { $_.Name -notmatch '\.(bak|old|new)' } | ForEach-Object { $_.FullName })
$go = Tool go
if ($go -and $exes.Count) {
  foreach ($line in & $go.Source version -m $exes 2>$null) {
    if ($line -match '^(\S.*): go([0-9]\S*)') { "source=go-binary|$($Matches[1])"; "p=stdlib|$($Matches[2])"; continue }
    if ($line -match '^\s+(dep|=>)\s+(\S+)\s+(v\S+)') { "p=$($Matches[2])|$($Matches[3])" }
  }
} elseif ($exes.Count) {
  "unread=the Go programs' modules (no go here to read them with)"
}
# .NET runtimes: Program Files' (and a 32-bit one's), and one installed for
# the account, by their shared\NAME\VERSION folders; nothing is started.
$arch = 'x64'
if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { $arch = 'arm64' }
if ($env:PROCESSOR_ARCHITECTURE -eq 'x86') { $arch = 'x86' }
foreach ($d in "$env:ProgramFiles\dotnet|$arch", "${env:ProgramFiles(x86)}\dotnet|x86", "$HOME\.dotnet|$arch") {
  $dir, $a = $d -split '\|'
  $vers = @(Get-Item -Path "$dir\shared\Microsoft.*.App\*" | Where-Object { $_.PSIsContainer -and $_.Name -match '^[0-9]' })
  if (-not $vers.Count) { continue }
  "source=dotnet-runtime|$dir\shared"
  $vers | ForEach-Object { "p=$($_.Parent.Name).Runtime.win-$a|$($_.Name)" } | Sort-Object -Unique -CaseSensitive
}
"unread=projects' lockfiles (on a Windows PC only what is installed for the account and the .NET runtimes are read)"
"done=ok"
