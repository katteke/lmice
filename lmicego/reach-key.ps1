# lmice fleet reach PC --controller, for a Windows PC of the fleet that
# handed in no key (reachkey.go): the PC's own key, made here as the reach
# line makes it (install.ps1: Windows' own ssh-keygen, ed25519, comment
# lmice-reach@NAME, in %USERPROFILE%\.local\state\linuxmice\fleet), so
# nobody has to sit at the PC for it. A key there already is never
# replaced, and with $make off nothing is made. The private key stays here:
# only the .pub line is printed. No passphrase: there is nobody here to type
# one (the reach line, run at the PC, offers it). Cmdlets and ssh-keygen.exe
# only, no .NET type, so it also runs where PowerShell is held to
# Constrained Language Mode. It prints key=value lines, which lmice reads:
#   ip=ADDRESS     each IPv4 address of this PC (lmice picks the one on the
#                  fleet's networks)
#   none=PATH      no key there, and $make is off
#   made=PATH      made by this run
#   pub=LINE       the key's public line, made now or there before
#   error=TEXT     why not
$ErrorActionPreference = 'Stop'
$make = @MAKE@
$name = '@NAME@'
try {
  foreach ($a in @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)) { "ip=$($a.IPAddress)" }
  $state = Join-Path $env:USERPROFILE '.local\state\linuxmice\fleet'
  $own = Join-Path $state 'id_ed25519'
  if (-not (Test-Path -LiteralPath "$own.pub")) {
    if (Test-Path -LiteralPath $own) { "error=$own is there without its .pub, so it was left as it is: ssh-keygen -y -f $own writes the public line on the PC"; exit 0 }
    if (-not $make) { "none=$own"; exit 0 }
    $keygen = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh-keygen.exe'
    if (-not (Test-Path -LiteralPath $keygen)) {
      $found = Get-Command ssh-keygen.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
      if (-not $found) { "error=Windows' OpenSSH client (ssh-keygen.exe) is not on this PC: Settings, Optional features, add OpenSSH Client"; exit 0 }
      $keygen = $found.Source
    }
    New-Item -ItemType Directory -Force $state | Out-Null
    # One argument string, so the empty passphrase reaches ssh-keygen as ""
    # (as install.ps1 does).
    Start-Process -FilePath $keygen -ArgumentList "-q -t ed25519 -N `"`" -C lmice-reach@$name -f `"$own`"" -NoNewWindow -Wait
    if (-not (Test-Path -LiteralPath "$own.pub")) { "error=ssh-keygen made no key at $own"; exit 0 }
    "made=$own"
  }
  "pub=$("$(Get-Content -LiteralPath "$own.pub" -TotalCount 1)".Trim())"
} catch { "error=$($_.Exception.Message)" }
