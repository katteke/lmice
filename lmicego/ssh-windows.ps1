# lmice ssh on a Windows PC: Windows' own OpenSSH server, read-only, in the
# lines ssh-server.sh prints on Linux (fields split by |), after ports.ps1's
# (who can reach port 22). As an administrator (an elevated session, as
# Windows' sshd gives a key in administrators_authorized_keys) it reads
# `sshd -T`, the settings sshd itself would use; else only the config files.
# No key and no file other than sshd's config leaves the PC. Cmdlets and
# Windows' own programs only, for Constrained Language Mode.
#   ssh_as=root|account     root: elevated, so sshd -T can load the host keys
#   ssh_none=host           no sshd service
#   ssh_server=host|BINARY|VERSION|
#   ssh_unit=host|sshd (Windows service)
#   ssh_t=host|KEYWORD|VALUE, ssh_t_error=host|WHY
#   ssh_conf=host|FILE|LINE|TEXT, ssh_include=host|FILE|LINE|READ, ssh_unread=host|FILE
$ErrorActionPreference = 'SilentlyContinue'
$sshAs = 'account'
if ("$(whoami.exe /groups)" -match 'S-1-16-12288') { $sshAs = 'root' }
"ssh_as=$sshAs"
$sshSvc = Get-CimInstance Win32_Service -Filter "Name='sshd'"
if (-not $sshSvc) {
  'ssh_none=host'
} else {
  # The service's program, without quotes and arguments.
  $sshBin = "$($sshSvc.PathName)".Trim()
  if ($sshBin -match '^"([^"]+)"') { $sshBin = $Matches[1] } else { $sshBin = ($sshBin -split '\s+-')[0] }
  # Its version resource says "OpenSSH_9.5p2 for Windows"; sshd -V says it
  # on stderr, which SilentlyContinue drops, so it asks with Continue.
  $sshVer = ''
  $sshV = "$((Get-Item -LiteralPath $sshBin).VersionInfo.ProductVersion) $(& { $ErrorActionPreference = 'Continue'; & $sshBin -V 2>&1 | ForEach-Object { "$_" } })"
  if ($sshV -match '(OpenSSH_[^,\s]+)') { $sshVer = $Matches[1] }
  "ssh_server=host|$sshBin|$sshVer|"
  'ssh_unit=host|sshd (Windows service)'
  $sshT = @(& $sshBin -T 2>&1 | ForEach-Object { "$_" })
  if ($LASTEXITCODE -eq 0) {
    foreach ($l in $sshT) {
      $k, $v = $l -split ' ', 2
      if ($k -match '^(port|listenaddress|passwordauthentication|kbdinteractiveauthentication|permitrootlogin|permitemptypasswords|usepam|authenticationmethods|pubkeyauthentication)$') { "ssh_t=host|$k|$($v -replace '\|', '/')" }
    }
  } else {
    "ssh_t_error=host|$((($sshT | Select-Object -First 1) -replace '[|\r]', ''))"
  }
  # The config files as sshd reads them: the main file and, in its place,
  # every file an Include line names (relative to the ssh folder; sorted, as
  # sshd's glob), at most 16 deep. Only the lines of the settings lmice
  # judges, the Include lines and the Match lines leave.
  $sshDir = Join-Path $env:ProgramData 'ssh'
  function SshDump($file, $depth) {
    if (-not (Test-Path -LiteralPath $file)) { return }
    try { $lines = @(Get-Content -LiteralPath $file -ErrorAction Stop) } catch { "ssh_unread=host|$file"; return }
    $n = 0
    foreach ($raw in $lines) {
      $n++
      $l = "$raw".Trim()
      if (-not $l -or $l.StartsWith('#')) { continue }
      $k = ($l -split '[\s=]', 2)[0].ToLower()
      if ($k -notmatch '^(include|match|port|listenaddress|passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication|permitrootlogin|permitemptypasswords|usepam|authenticationmethods)$') { continue }
      $t = $l -replace '[|\t]', ' '
      if ($t.Length -gt 300) { $t = $t.Substring(0, 300) }
      "ssh_conf=host|$file|$n|$t"
      if ($k -ne 'include' -or $depth -ge 16) { continue }
      foreach ($pat in (($l -split '[\s=]+', 2)[1] -replace '"', '' -split '\s+')) {
        if (-not $pat) { continue }
        $pat = $pat -replace '__PROGRAMDATA__', $env:ProgramData -replace '/', '\'
        if ($pat -notmatch '^[A-Za-z]:\\') { $pat = Join-Path $sshDir $pat }
        foreach ($m in @(Get-ChildItem -Path $pat -File -ErrorAction SilentlyContinue | Sort-Object Name)) {
          "ssh_include=host|$file|$n|$($m.FullName)"
          SshDump $m.FullName ($depth + 1)
        }
      }
    }
  }
  SshDump (Join-Path $sshDir 'sshd_config') 0
}
'ssh_done=ok'
