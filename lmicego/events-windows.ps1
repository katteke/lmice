# lmice events on a Windows PC (events.go): what happened in the last HOURS
# hours, counted here from Windows' own System and Application logs, as the
# Linux probe counts the journal. Only counts leave the machine: a rule, a
# short key (a program, a service, a disk driver), how often, the first and
# the last time. Never a message. lmice sets $hours above this line.
# Cmdlets and core types only, so Constrained Language Mode runs it too.
#
# Output, one per line, as events-probe.sh prints it:
#   now=EPOCH  since=EPOCH  user=NAME  journal=ok
#   event=RULE|KEY|COUNT|FIRST_EPOCH|LAST_EPOCH
$ErrorActionPreference = 'Stop'
$epoch = [datetime]'1970-01-01'
$toEpoch = { param($t) [int64]($t.ToUniversalTime() - $epoch).TotalSeconds }
$start = (Get-Date).AddHours(-$hours)
"now=$(& $toEpoch (Get-Date))"
"since=$(& $toEpoch $start)"
"user=$env:USERNAME"
"journal=ok"
# The disks Windows' partition log saw (its newest 500 arrivals): per disk
# number when it came and what it was, so a disk driver's warning is told by
# what that number named then. Bus type 15 is a file-backed virtual disk (an
# image file: Windows Sandbox, WSL, a mounted .vhdx), not hardware. Without
# that log, every disk counts as real.
$disks = @()
try {
  foreach ($p in @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Partition/Diagnostic'; Id = 1006 } -MaxEvents 500 -ErrorAction Stop)) {
    $d = @{}
    foreach ($n in ([xml]$p.ToXml()).Event.EventData.Data) { $d[[string]$n.Name] = [string]$n.'#text' }
    $disks += @{ At = $p.TimeCreated; Number = $d['DiskNumber']; Bus = $d['BusType']; Model = ([string]$d['Model']).Trim() }
  }
} catch { }
# The disk \Device\HarddiskN named at time at: the newest arrival of that
# number up to then; $null when the log has none.
$diskAt = {
  param($device, $at)
  if ([string]$device -notmatch 'Harddisk([0-9]+)') { return $null }
  $number = $Matches[1]
  $best = $null
  foreach ($k in $disks) {
    if ($k.Number -eq $number -and $k.At -le $at.AddSeconds(5) -and ($null -eq $best -or $k.At -gt $best.At)) { $best = $k }
  }
  if ($null -eq $best) { return @{ Number = $number; Bus = ''; Model = '' } }
  return $best
}
# Each rule: which log, which provider and which event ids, and the key its
# events are counted by: one of the event's values by its place (0, 1),
# the provider, the disk it names ('disk': a virtual one counted as
# storage-virtual), or none.
$rules = @(
  @{ Rule = 'unclean-stop'; Log = 'System'; Provider = 'Microsoft-Windows-Kernel-Power'; Ids = @(41); Key = '' },
  @{ Rule = 'bugcheck'; Log = 'System'; Provider = 'Microsoft-Windows-WER-SystemErrorReporting'; Ids = @(1001); Key = '' },
  @{ Rule = 'crash'; Log = 'Application'; Provider = 'Application Error'; Ids = @(1000); Key = 0 },
  @{ Rule = 'unit-failed'; Log = 'System'; Provider = 'Service Control Manager'; Ids = @(7031, 7034); Key = 0 },
  @{ Rule = 'storage'; Log = 'System'; Provider = 'disk'; Ids = @(7, 11, 51, 153); Key = 'disk' },
  @{ Rule = 'storage'; Log = 'System'; Provider = 'Ntfs'; Ids = @(55); Key = 'provider' },
  @{ Rule = 'storage'; Log = 'System'; Provider = 'stornvme'; Ids = @(11); Key = 'provider' },
  @{ Rule = 'thermal'; Log = 'System'; Provider = 'Microsoft-Windows-Kernel-Processor-Power'; Ids = @(37); Key = '' },
  @{ Rule = 'oom'; Log = 'System'; Provider = 'Microsoft-Windows-Resource-Exhaustion-Detector'; Ids = @(2004); Key = '' },
  @{ Rule = 'update-failed'; Log = 'System'; Provider = 'Microsoft-Windows-WindowsUpdateClient'; Ids = @(20); Key = 1 }
)
$counts = @{}
foreach ($r in $rules) {
  $events = @()
  try {
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = $r.Log; ProviderName = $r.Provider; Id = $r.Ids; StartTime = $start } -ErrorAction Stop)
  } catch {
    # No such event in the window (or no such provider here): nothing to count.
    if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { "unread=$($r.Rule) $($r.Provider): $($_.Exception.Message -replace '[\r\n|=]', ' ')" }
    continue
  }
  foreach ($e in $events) {
    $key = ''
    $rule = $r.Rule
    # A number first: 0 -eq 'provider' would make 'provider' a number.
    if ($r.Key -is [int]) { if ($e.Properties.Count -gt $r.Key) { $key = [string]$e.Properties[$r.Key].Value } }
    elseif ($r.Key -eq 'provider') { $key = $r.Provider }
    elseif ($r.Key -eq 'disk') {
      # The disk the warning names (\Device\HarddiskN\DRN), by number and model.
      $k = $null
      if ($e.Properties.Count -gt 0) { $k = & $diskAt $e.Properties[0].Value $e.TimeCreated }
      if ($null -eq $k) { $key = $r.Provider }
      else {
        $key = 'disk ' + $k.Number
        if ($k.Model) { $key += ' (' + $k.Model + ')' }
        if ($k.Bus -eq '15') { $rule = 'storage-virtual' }
      }
    }
    # A key: no separators, long numbers folded, at most 60 characters.
    $key = ($key -replace '[|=\r\n]', '/') -replace '[0-9]{4,}', 'N'
    if ($key.Length -gt 60) { $key = $key.Substring(0, 60) }
    $at = & $toEpoch $e.TimeCreated
    $id = $rule + '|' + $key
    if (-not $counts.ContainsKey($id)) { $counts[$id] = @{ N = 0; First = $at; Last = $at } }
    $c = $counts[$id]
    $c.N++
    if ($at -lt $c.First) { $c.First = $at }
    if ($at -gt $c.Last) { $c.Last = $at }
  }
}
foreach ($id in $counts.Keys) {
  $c = $counts[$id]
  "event=$id|$($c.N)|$($c.First)|$($c.Last)"
}
