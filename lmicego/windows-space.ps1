$ErrorActionPreference = 'SilentlyContinue'
$c = Get-PSDrive C
"C: {0:N1} GB free of {1:N1} GB" -f ($c.Free/1GB), (($c.Used+$c.Free)/1GB)
""
"Boot loggers writing into user folders (they start at every boot):"
$loggers = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger\*' | Where-Object { $_.Start -eq 1 -and $_.FileName -and $_.FileName -like "$env:SystemDrive\Users\*" }
if (-not $loggers) { "  none" }
foreach ($l in $loggers) { $size = if (Test-Path $l.FileName) { (Get-Item $l.FileName).Length/1GB } else { 0 }; "  {0,7:N1} GB  {1}  ->  {2}" -f $size, $l.PSChildName, $l.FileName }
""
"WSL disks:"
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss\*' | ForEach-Object { $v = Join-Path ($_.BasePath -replace '^\\\\\?\\','') 'ext4.vhdx'; if (Test-Path $v) { "  {0,7:N1} GB  {1}" -f ((Get-Item $v).Length/1GB), $_.DistributionName } }
""
"Big folders:"
foreach ($p in @($env:TEMP, "$HOME\Downloads", "$HOME\.ollama", "$env:LOCALAPPDATA\Docker", "C:\`$Recycle.Bin")) {
  if (Test-Path $p) { "  {0,7:N1} GB  {1}" -f (((Get-ChildItem $p -Recurse -Force -File | Measure-Object Length -Sum).Sum)/1GB), $p }
}
""
"Largest in Temp:"
Get-ChildItem $env:TEMP -Force | ForEach-Object { $s = if ($_.PSIsContainer) { (Get-ChildItem $_.FullName -Recurse -Force -File | Measure-Object Length -Sum).Sum } else { $_.Length }; [pscustomobject]@{ GB = $s/1GB; Name = $_.Name } } | Sort-Object GB -Descending | Select-Object -First 5 | ForEach-Object { "  {0,7:N1} GB  {1}" -f $_.GB, $_.Name }
