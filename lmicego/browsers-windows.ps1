$ErrorActionPreference = 'SilentlyContinue'
Add-Type -AssemblyName System.Web.Extensions
$js = New-Object System.Web.Script.Serialization.JavaScriptSerializer
$js.MaxJsonLength = 2147483647
function ReadJson($p) { if (Test-Path -LiteralPath $p) { try { return $js.DeserializeObject([IO.File]::ReadAllText($p)) } catch {} } return $null }
function Val($o, $k) { if ($o -is [System.Collections.IDictionary] -and $o.ContainsKey($k)) { return $o[$k] } return $null }
function Manifest($dir) {
  $m = ReadJson (Join-Path $dir 'manifest.json'); if ($m -eq $null) { return $null }
  $name = [string](Val $m 'name')
  if ($name -like '__MSG_*__') {
    $key = $name.Substring(6, $name.Length - 8); $loc = Val $m 'default_locale'; if (-not $loc) { $loc = 'en' }
    $msgs = ReadJson (Join-Path $dir "_locales\$loc\messages.json")
    if ($msgs -is [System.Collections.IDictionary]) { foreach ($k in $msgs.Keys) { if ($k -ieq $key) { $t = Val $msgs[$k] 'message'; if ($t) { $name = [string]$t } } } }
  }
  return @{ name = $name; version = [string](Val $m 'version') }
}
$la = $env:LOCALAPPDATA
$chromium = @(@('brave','Brave',"$la\BraveSoftware\Brave-Browser\User Data"), @('brave-origin','Brave Origin',"$la\BraveSoftware\Brave-Origin\User Data"), @('chrome','Google Chrome',"$la\Google\Chrome\User Data"), @('edge','Microsoft Edge',"$la\Microsoft\Edge\User Data"), @('chromium','Chromium',"$la\Chromium\User Data"), @('vivaldi','Vivaldi',"$la\Vivaldi\User Data"))
$kinds = @{ 1 = 'store'; 2 = 'external'; 3 = 'external'; 4 = 'unpacked'; 6 = 'external'; 7 = 'policy'; 8 = 'temporary'; 9 = 'policy' }
$browsers = New-Object System.Collections.ArrayList
foreach ($b in $chromium) {
  $dir = $b[2]; $cache = Val (Val (ReadJson (Join-Path $dir 'Local State')) 'profile') 'info_cache'
  if ($cache -isnot [System.Collections.IDictionary]) { continue }
  $profiles = New-Object System.Collections.ArrayList
  foreach ($id in $cache.Keys) {
    $pdir = Join-Path $dir $id; $seen = @{}; $exts = New-Object System.Collections.ArrayList; $dev = $false
    foreach ($file in 'Secure Preferences', 'Preferences') {
      $prefs = ReadJson (Join-Path $pdir $file)
      if ((Val (Val (Val $prefs 'extensions') 'ui') 'developer_mode') -eq $true) { $dev = $true }
      $settings = Val (Val $prefs 'extensions') 'settings'
      if ($settings -isnot [System.Collections.IDictionary]) { continue }
      foreach ($eid in $settings.Keys) {
        if ($seen.ContainsKey($eid)) { continue }
        $s = $settings[$eid]; $kind = $kinds[[int](Val $s 'location')]; if (-not $kind) { continue }
        $seen[$eid] = 1; $raw = [string](Val $s 'path')
        if ($kind -in 'unpacked', 'temporary') { $folder = $raw } else {
          $folder = Get-ChildItem -Directory (Join-Path $pdir "Extensions\$eid") | Sort-Object { try { [version]($_.Name -replace '_.*$', '') } catch { [version]'0.0' } } | Select-Object -Last 1 -ExpandProperty FullName }
        $man = Manifest $folder
        if ($man -eq $null) { $man = @{ name = [string](Val (Val $s 'manifest') 'name'); version = [string](Val (Val $s 'manifest') 'version') }; if (-not $man.name) { $man.name = $eid } }
        $dr = Val $s 'disable_reasons'; $off = ($dr -is [int] -and $dr -ne 0) -or ($dr -is [array] -and $dr.Count -gt 0) -or ((Val $s 'state') -eq 0)
        [void]$exts.Add(@{ id = $eid; name = $man.name; version = $man.version; enabled = -not $off; kind = $kind; path = $(if ($kind -in 'unpacked', 'temporary') { $raw } else { '' }); gecko_id = '' })
      }
    }
    [void]$profiles.Add(@{ id = $id; name = [string](Val $cache[$id] 'name'); path = $pdir; developer_mode = $dev; extensions = $exts })
  }
  [void]$browsers.Add(@{ id = $b[0]; name = $b[1]; engine = 'chromium'; variant = 'windows'; data_dir = $dir; profiles = $profiles })
}
foreach ($f in @(@('firefox', 'Firefox', "$env:APPDATA\Mozilla\Firefox"), @('librewolf', 'LibreWolf', "$env:APPDATA\librewolf"))) {
  $ini = Join-Path $f[2] 'profiles.ini'; if (-not (Test-Path $ini)) { continue }
  $profiles = New-Object System.Collections.ArrayList; $cur = $null
  foreach ($line in (Get-Content $ini) + '[end]') {
    if ($line -match '^\[') { if ($cur -and $cur.Path) { $profiles.Add($cur) | Out-Null }; $cur = $null; if ($line -match '^\[Profile') { $cur = @{ Name = ''; Path = ''; Rel = $true } }; continue }
    if ($cur -and $line -match '^(\w+)=(.*)$') { if ($matches[1] -eq 'Name') { $cur.Name = $matches[2] } elseif ($matches[1] -eq 'Path') { $cur.Path = $matches[2] } elseif ($matches[1] -eq 'IsRelative') { $cur.Rel = $matches[2] -ne '0' } }
  }
  $out = New-Object System.Collections.ArrayList
  foreach ($p in $profiles) {
    $pdir = if ($p.Rel) { Join-Path $f[2] ($p.Path -replace '/', '\') } else { $p.Path }
    if (-not (Test-Path $pdir)) { continue }
    $exts = New-Object System.Collections.ArrayList
    foreach ($a in @(Val (ReadJson (Join-Path $pdir 'extensions.json')) 'addons')) {
      if ((Val $a 'type') -ne 'extension') { continue }
      $kind = @{ 'app-profile' = 'profile'; 'app-temporary' = 'temporary'; 'app-system-share' = 'external'; 'app-system-local' = 'external'; 'app-system-user' = 'external' }[[string](Val $a 'location')]
      if (-not $kind) { continue }
      $aid = [string](Val $a 'id'); $nm = [string](Val (Val $a 'defaultLocale') 'name'); if (-not $nm) { $nm = $aid }
      [void]$exts.Add(@{ id = $aid; name = $nm; version = [string](Val $a 'version'); enabled = [bool](Val $a 'active'); kind = $kind; path = $(if ($kind -eq 'temporary') { [string](Val $a 'path') } else { '' }); gecko_id = $aid })
    }
    [void]$out.Add(@{ id = ($p.Path -split '/')[-1]; name = $(if ($p.Name) { $p.Name } else { $p.Path }); path = $pdir; developer_mode = $false; extensions = $exts })
  }
  if ($out.Count) { [void]$browsers.Add(@{ id = $f[0]; name = $f[1]; engine = 'firefox'; variant = 'windows'; data_dir = $f[2]; profiles = $out }) }
}
$staged = New-Object System.Collections.ArrayList
foreach ($d in Get-ChildItem -Directory "$la\LinuxMice\extensions") {
  $s = ReadJson (Join-Path $d.FullName '.linuxmice-stage.json'); if ($s -eq $null) { continue }
  [void]$staged.Add(@{ extension = [string](Val $s 'extension'); version = [string](Val $s 'version'); hash = [string](Val $s 'hash'); staged_at_unix_seconds = [long](Val $s 'staged_at_unix_seconds'); path = $d.FullName })
}
'json=' + (ConvertTo-Json -InputObject @{ os = 'windows'; status = 'ok'; browsers = $browsers; staged = $staged } -Depth 8 -Compress)
