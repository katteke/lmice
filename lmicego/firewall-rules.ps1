$ErrorActionPreference = 'SilentlyContinue'
# Windows Firewall's inbound rules that are on, as the firewall keeps them
# in the registry, which a standard account reads in a fraction of a
# second (Get-NetFirewallRule's port and program filters take about a
# second a rule): fwrule=STORE|ID|RULE, RULE as Windows writes it
# (v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Public|App=...).
# STORE: local (this PC's own rules), policy (Group Policy's), mdm (an MDM
# such as Intune, where this account may read it). Then the folders a
# rule's program path may start with (%SystemRoot%\...). Read only.
$fwBase = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy'
$fwStores = ('local', "$fwBase\FirewallRules"), ('policy', 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules'), ('mdm', "$fwBase\Mdm\FirewallRules")
foreach ($fwStore in $fwStores) {
  $fwKey = Get-Item -LiteralPath $fwStore[1] -ErrorAction SilentlyContinue
  if (-not $fwKey) { continue }
  foreach ($fwName in $fwKey.GetValueNames()) {
    $fwRule = "$($fwKey.GetValue($fwName))"
    if ($fwRule -like '*|Dir=In|*' -and $fwRule -like '*|Active=TRUE|*') { "fwrule=$($fwStore[0])|$fwName|$fwRule" }
  }
}
# The PC's network interfaces, each name with its GUID (fwif=NAME|{GUID}):
# an interface rule names the GUID.
$fwNet = 'HKLM:\SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}'
foreach ($fwIf in @(Get-ChildItem -LiteralPath $fwNet -ErrorAction SilentlyContinue)) {
  if ($fwIf.PSChildName -notlike '{*}') { continue }
  $fwIfName = "$((Get-ItemProperty -LiteralPath (Join-Path $fwIf.PSPath 'Connection') -ErrorAction SilentlyContinue).Name)"
  if ($fwIfName) { "fwif=$fwIfName|$($fwIf.PSChildName)" }
}
foreach ($fwVar in 'SystemRoot', 'windir', 'SystemDrive', 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'ProgramData') { "fwenv=$fwVar|$((Get-Item -LiteralPath "Env:$fwVar" -ErrorAction SilentlyContinue).Value)" }
