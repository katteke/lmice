# lmice fleet rename on a Windows PC. On the PC being renamed ($rename) it
# reads the computer's name (and the one Windows takes at its next restart)
# and its name on the tailnet; with $apply it renames both: Rename-Computer
# (Windows uses the name after a restart, which lmice never starts) and
# tailscale set --hostname. On every PC, with $apply, this account's own
# device list (~\.config\linuxmice\fleet.toml) names the device NEW, a
# .bak-DATE kept beside it. Needs an administrator for the computer's name;
# without one it says so, with the command. Cmdlets only, no .NET type, so it
# also runs where PowerShell is held to Constrained Language Mode. It prints
# key=value lines, which lmice reads:
#   computer=NAME            the name Windows uses now
#   pending=NAME             the name it takes at its next restart
#   tailnet=NAME             its name on the tailnet (MagicDNS's first label)
#   computer-now=NAME        renamed, or denied|COMMAND
#   tailnet-now=NAME         renamed, or denied|COMMAND
#   list=renamed|BAK         its own list renamed it; none; skipped|WHY
$ErrorActionPreference = 'SilentlyContinue'
$apply = @APPLY@
$rename = @RENAME@
$old = '@OLD@'
$new = '@NEW@'
$date = '@DATE@'
$ts = Join-Path $env:ProgramFiles 'Tailscale\tailscale.exe'
if ($rename) {
  $pending = "$((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName').ComputerName)"
  "computer=$env:COMPUTERNAME"
  "pending=$pending"
  $tailnet = ''
  if (Test-Path -LiteralPath $ts) {
    $s = & $ts status --self --peers=false --json | ConvertFrom-Json
    $tailnet = ("$($s.Self.DNSName)" -split '\.')[0]
    "tailnet=$tailnet"
  }
  if ($apply) {
    if ($pending -eq $new) {
      "computer-now=$new"
    } else {
      Rename-Computer -NewName $new -Force -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
      if ($?) { "computer-now=$new" } else { "computer-now=denied|Rename-Computer -NewName $new -Force (in an administrator PowerShell)" }
    }
    if (Test-Path -LiteralPath $ts) {
      if ($tailnet -eq $new) {
        "tailnet-now=$new"
      } else {
        & $ts set "--hostname=$new" 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { "tailnet-now=$new" } else { "tailnet-now=denied|tailscale set --hostname=$new (in an administrator PowerShell)" }
      }
    }
  }
}
if ($apply -and $old -cne $new) {
  $f = Join-Path $env:USERPROFILE '.config\linuxmice\fleet.toml'
  $line = 'id = "' + $old + '"'
  if (-not (Test-Path -LiteralPath $f)) {
    'list=none'
  } elseif ((Get-Content -LiteralPath $f -Raw) -match '[^\x00-\x7F]') {
    'list=skipped|it holds a character beyond ASCII: rename it there by hand'
  } else {
    $lines = @(Get-Content -LiteralPath $f)
    if ($lines -ccontains $line) {
      $b = "$f.bak-$date"
      $n = 1
      while (Test-Path -LiteralPath $b) { $n++; $b = "$f.bak-$date-$n" }
      Copy-Item -LiteralPath $f -Destination $b
      $out = $lines | ForEach-Object { if ($_ -ceq $line) { 'id = "' + $new + '"' } else { $_ } }
      Set-Content -LiteralPath $f -Value $out -Encoding ASCII
      "list=renamed|$b"
    } else {
      'list=none'
    }
  }
}
