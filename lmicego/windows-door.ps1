$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:ProgramData 'LinuxMice\door'
$log = Join-Path $dir 'door.log'
$keys = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
$full = Join-Path $dir 'administrators_authorized_keys.full'
$asked = "$env:SSH_ORIGINAL_COMMAND".Trim()
$from = ("$env:SSH_CLIENT" -split ' ')[0]
function Note($text) { Add-Content -Path $log -Value ('{0:s} {1} (from {2})' -f (Get-Date), $text, $from) }
if ($asked -eq '' -or $asked -eq 'exit 0') { 'locked'; exit 0 }
if ($asked -eq 'linuxmice-door status') {
  'state=locked'
  Get-Content $log -Tail 5 -ErrorAction SilentlyContinue | ForEach-Object { "log=$_" }
  exit 0
}
if ($asked -match '^linuxmice-door open( \d+)?$') {
  Copy-Item $full $keys -Force
  icacls $keys /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F' | Out-Null
  Note 'opened'
  'opened'
  exit 0
}
$short = if ($asked.Length -gt 60) { $asked.Substring(0, 60) + '...' } else { $asked }
Note "refused: $short"
'locked: lmice access to this PC is locked; open it with: lmice windows ssh on --device NAME'
exit 3
