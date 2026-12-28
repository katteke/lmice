# lmice github keys on a Windows PC (githubkeys.go): one step of three, as
# $step says. It prints TAB-separated lines, which lmice reads as it reads
# the sh steps' on Linux and macOS.
#   probe       the key ssh.exe offers for $t (only its .pub is read), the
#               key exchange it offers, and GitHub's answer to its ssh -T:
#               nossh, ssh, host, kex, idfile PATH KEY PUB, pub PATH LINE,
#               auth LINE
#   keygen      an ed25519 key at $f, never over one that is there, no
#               passphrase (nobody is here to type one), comment $c; the key
#               stays here and only its .pub line is printed: pub PATH LINE
#   knownhosts  $lines (github.com's published host keys) into the
#               account's known_hosts where missing, the file kept as
#               .bak-$date first: changed PATH
# ssh.exe started from a PowerShell over SSH printed GitHub's refusal and
# then did not end (OpenSSH for Windows 9.5, 2026-12-06), and ssh.exe -G
# with 2>$null did not end either: ssh -T is started as a process of its
# own, its first line of answer read, and stopped; -G's stderr is left
# alone. That process needs a .NET type Constrained Language Mode refuses:
# there the answer stays empty and lmice says it was not read.
$ErrorActionPreference = 'Continue'
$step = @STEP@
$t = @TARGET@
$f = @FILE@
$c = @NAME@
$date = @DATE@
$lines = @(@LINES@)
if (-not (Get-Command ssh.exe -ErrorAction SilentlyContinue)) { 'nossh'; exit 0 }
if ($step -eq 'probe') {
  $v = @(& ssh.exe -V 2>&1 | ForEach-Object { "$_" }) | Select-Object -First 1
  "ssh`t$v"
  foreach ($line in @(& ssh.exe -G $t)) {
    $k, $val = "$line" -split ' ', 2
    if ($k -eq 'hostname') { "host`t$val" }
    elseif ($k -eq 'kexalgorithms') { "kex`t$val" }
    elseif ($k -eq 'identityfile') {
      $path = $val
      if ($path.StartsWith('~/') -or $path.StartsWith('~\')) { $path = Join-Path $HOME $path.Substring(2) }
      $path = $path -replace '/', '\'
      $e = 0; $p = 0
      if (Test-Path -LiteralPath $path -PathType Leaf) { $e = 1 }
      if (Test-Path -LiteralPath ($path + '.pub') -PathType Leaf) { $p = 1 }
      "idfile`t$path`t$e`t$p"
      if ($e -eq 1 -and $p -eq 1) { "pub`t$path`t" + (Get-Content -LiteralPath ($path + '.pub') -TotalCount 1) }
    }
  }
  $a = ''
  try {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = (Get-Command ssh.exe).Source
    $psi.Arguments = '-T -o BatchMode=yes -o ConnectTimeout=10 ' + $t
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardError = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    $proc.StandardInput.Close()
    $deadline = (Get-Date).AddSeconds(25)
    while ($a -eq '' -and (Get-Date) -lt $deadline) {
      $task = $proc.StandardError.ReadLineAsync()
      while (-not $task.Wait(250) -and (Get-Date) -lt $deadline) { }
      if (-not $task.IsCompleted -or $null -eq $task.Result) { break }
      if ($task.Result -notmatch '^(Pseudo-terminal|$)') { $a = $task.Result }
    }
    if (-not $proc.HasExited) { try { $proc.Kill() } catch { } }
  } catch { $a = '' }
  "auth`t$a"
  exit 0
}
if ($step -eq 'keygen') {
  if (Test-Path -LiteralPath $f) { Write-Error "$f is there already: lmice makes no key over it"; exit 1 }
  $d = Split-Path -Parent $f
  if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Force $d | Out-Null }
  $keygen = (Get-Command ssh-keygen.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1)
  if (-not $keygen) { Write-Error "Windows' OpenSSH client (ssh-keygen.exe) is not on this PC: Settings, Optional features, add OpenSSH Client"; exit 1 }
  # One argument string, so the empty passphrase reaches ssh-keygen as ""
  # (as reach-key.ps1 and install.ps1 do).
  Start-Process -FilePath $keygen.Source -ArgumentList "-q -t ed25519 -N `"`" -C $c -f `"$f`"" -NoNewWindow -Wait
  if (-not (Test-Path -LiteralPath ($f + '.pub'))) { Write-Error "ssh-keygen made no key at $f"; exit 1 }
  "pub`t$f`t" + (Get-Content -LiteralPath ($f + '.pub') -TotalCount 1)
  exit 0
}
if ($step -eq 'knownhosts') {
  $d = Join-Path $HOME '.ssh'
  $kh = Join-Path $d 'known_hosts'
  if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Force $d | Out-Null }
  if ((Test-Path -LiteralPath $kh) -and -not (Test-Path -LiteralPath ($kh + '.bak-' + $date))) { Copy-Item -LiteralPath $kh -Destination ($kh + '.bak-' + $date) }
  $have = @()
  if (Test-Path -LiteralPath $kh) { $have = @(Get-Content -LiteralPath $kh) }
  foreach ($l in $lines) { if ($have -notcontains $l) { Add-Content -LiteralPath $kh -Value $l -Encoding ascii } }
  "changed`t$kh"
  exit 0
}
Write-Error "no such step: $step"
exit 1
