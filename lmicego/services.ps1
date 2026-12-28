$ErrorActionPreference = 'SilentlyContinue'
Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.PathName -notmatch '\\Windows\\' } | ForEach-Object {
  $state = if ($_.State -eq 'Running') { 'active' } elseif ($_.StartMode -eq 'Auto' -and $_.ExitCode -ne 0 -and $_.ExitCode -ne 1077) { 'failed' } else { 'inactive' }
  "svc=windows|$($_.Name)|$state|$($_.StartMode.ToLower()): $($_.DisplayName)"
}
