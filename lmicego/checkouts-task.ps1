# lmice checkouts schedule on|off on a Windows PC (checkouts.go): the task
# lmice-checkouts for the signed-in user, which pulls the git checkouts the
# fleet file lists for this PC at sign-in (after 2 minutes) and every hour
# while signed in, fast-forward only, in that user's own session. On finds
# the git integration's Windows build as lmice's bridge does (PATH, then
# %LOCALAPPDATA%\lmice beside lmice.exe), fills the task's user, conhost.exe
# and that program into the task XML lmice sends and registers it
# (InteractiveToken: no password is stored, it runs only while the user is
# signed in); on again rewrites it. Off disables the task and keeps it.
# Cmdlets only, no .NET type, so it also runs where PowerShell is held to
# Constrained Language Mode. It prints one line, which lmice reads:
#   ok=TEXT       done (on: the program the task runs)
#   missing       on: the integration's Windows build is not on this PC
#   absent        off: there is no such task
#   error=TEXT    why not
#
# The ScheduledTasks cmdlets are script-module functions, which do not take
# this script's $ErrorActionPreference: each gets -ErrorAction Stop itself,
# else a refused registration goes on to print ok.
$ErrorActionPreference = 'Stop'
$on = @ON@
$command = '@COMMAND@'
$task = 'lmice-checkouts'
try {
  if (-not $on) {
    if (-not (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue)) { 'absent'; exit 0 }
    Disable-ScheduledTask -TaskName $task -ErrorAction Stop | Out-Null
    'ok=disabled'
    exit 0
  }
  $b = (Get-Command $command -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Path
  if (-not $b -and $env:USERPROFILE) {
    $f = Join-Path $env:USERPROFILE ".lmice\$command.exe"
    if (Test-Path $f) { $b = $f }
  }
  if (-not $b -and $env:LOCALAPPDATA) {
    $f = Join-Path $env:LOCALAPPDATA "lmice\$command.exe"
    if (Test-Path $f) { $b = $f }
  }
  if (-not $b) { 'missing'; exit 0 }
  $esc = { param($s) $s.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;').Replace('"', '&quot;') }
  # The user by its SID: in an SSH session USERDOMAIN is WORKGROUP, not the
  # PC's name, and Task Scheduler cannot map WORKGROUP\name to an account
  # (seen on a PC); a SID names a local, domain or Entra account alike.
  # whoami.exe, not a .NET type, for Constrained Language Mode. Read as a
  # string, so a whoami that prints nothing (Git Bash's, before lmice put
  # Windows' own first on PATH) ends in the error below, not a null.
  $user = "$(@(whoami.exe /user /fo csv /nh 2>$null) | Select-Object -First 1)".Split(',')[-1].Trim().Trim('"')
  if ($user -notmatch '^S-1-[0-9-]+$') { "error=this account's SID could not be read (whoami /user gave: $user)"; exit 0 }
  $conhost = Join-Path $env:SystemRoot 'System32\conhost.exe'
  # The hourly repeat starts from now: a sign-in trigger's repeat would
  # start only at the next sign-in, so a task registered while the user is
  # signed in would not pull until then. InteractiveToken: it runs only
  # while the user is signed in.
  $start = (Get-Date).AddMinutes(2).ToString('s')
  $xml = @'
@XML@
'@
  $xml = $xml.Replace('__USER__', (& $esc $user)).Replace('__CONHOST__', (& $esc $conhost)).Replace('__PROGRAM__', (& $esc $b)).Replace('__START__', $start)
  Register-ScheduledTask -TaskName $task -Xml $xml -Force -ErrorAction Stop | Out-Null
  # ok only for a task Task Scheduler holds now.
  Get-ScheduledTask -TaskName $task -ErrorAction Stop | Out-Null
  "ok=$b"
} catch { "error=$($_.Exception.Message)" }
