$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:ProgramData 'LinuxMice\door'
$keys = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
$full = Join-Path $dir 'administrators_authorized_keys.full'
$door = Join-Path $dir 'door.ps1'
$lines = @(Get-Content $keys | Where-Object { $_.Trim() })
# Only an unlocked list is kept as the full one (locking twice keeps it).
if (-not ($lines | Where-Object { $_ -like '*door.ps1*' })) { Set-Content -Path $full -Value $lines -Encoding ascii }
icacls $full /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F' | Out-Null
$forced = 'restrict,command="powershell.exe -NoProfile -ExecutionPolicy Bypass -File ' + $door + '"'
$restricted = Get-Content $full | Where-Object { $_ -match '^(ssh-|ecdsa-)' } | ForEach-Object { "$forced $_" }
Set-Content -Path $keys -Value $restricted -Encoding ascii
icacls $keys /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F' | Out-Null
Unregister-ScheduledTask -TaskPath '\LinuxMice\' -TaskName 'Lock SSH' -Confirm:$false -ErrorAction SilentlyContinue
Add-Content -Path (Join-Path $dir 'door.log') -Value ('{0:s} locked' -f (Get-Date))
'locked'
