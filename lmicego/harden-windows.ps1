$ErrorActionPreference = 'SilentlyContinue'
# lmice harden on lmice.exe: Windows' security settings an attacker counts
# on, each read as the account lmice runs as (no administrator): one line
# per check, check=ID|VALUE, VALUE as Windows keeps it ('' when not set).
# Read only.
function Reg($path, $name) { $v = (Get-ItemProperty -LiteralPath $path -Name $name -ErrorAction SilentlyContinue).$name; if ($null -eq $v) { '' } else { "$v" } }
$hklm = 'HKLM:\SYSTEM\CurrentControlSet'
# SMBv1: its client driver's service is there only while SMB 1.0 is
# installed (Start 4: disabled); the server's own switch.
$smb1 = Get-ItemProperty -LiteralPath "$hklm\Services\mrxsmb10" -ErrorAction SilentlyContinue
"check=smb1_client|$(if ($smb1) { $smb1.Start } else { 'absent' })"
"check=smb1_server|$(Reg "$hklm\Services\LanmanServer\Parameters" 'SMB1')"
# LLMNR: off only by policy (EnableMulticast 0).
"check=llmnr|$(Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast')"
# NetBIOS over TCP/IP per network adapter: 0 the DHCP server decides, 1 on,
# 2 off. Counted: adapters not off, of all.
$nb = @(Get-ChildItem "$hklm\Services\NetBT\Parameters\Interfaces" -ErrorAction SilentlyContinue | ForEach-Object { "$((Get-ItemProperty -LiteralPath $_.PSPath -Name NetbiosOptions -ErrorAction SilentlyContinue).NetbiosOptions)" })
"check=netbios|$(@($nb | Where-Object { $_ -ne '2' }).Count)/$($nb.Count)"
# Remote Desktop: fDenyTSConnections 1 is off.
"check=rdp|$(Reg "$hklm\Control\Terminal Server" 'fDenyTSConnections')"
$sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
"check=uac|$(Reg $sys 'EnableLUA'),$(Reg $sys 'ConsentPromptBehaviorAdmin'),$(Reg $sys 'PromptOnSecureDesktop')"
"check=secure_boot|$(Reg "$hklm\Control\SecureBoot\State" 'UEFISecureBootEnabled')"
# Virtualization-based security: its status (2 running) and the services
# running (1 Credential Guard, 2 memory integrity).
$dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace 'root\Microsoft\Windows\DeviceGuard' -ErrorAction SilentlyContinue
if ($dg) { "check=vbs|$($dg.VirtualizationBasedSecurityStatus),$((@($dg.SecurityServicesRunning) | ForEach-Object { "$_" }) -join ' ')" } else { 'check=vbs|unread' }
"check=lsa_protection|$(Reg "$hklm\Control\Lsa" 'RunAsPPL')"
"check=wdigest|$(Reg "$hklm\Control\SecurityProviders\WDigest" 'UseLogonCredential')"
# Smart App Control: 0 off, 1 on, 2 evaluating.
"check=smart_app_control|$(Reg "$hklm\Control\CI\Policy" 'VerifiedAndReputablePolicyState')"
$mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
"check=tamper_protection|$(if ($mp) { [int][bool]$mp.IsTamperProtected } else { 'unread' })"
$guest = @(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.SID -like '*-501' })
"check=guest|$(if ($guest.Count) { [int][bool]$guest[0].Enabled } else { 'unread' })"
# The PowerShell 2.0 engine, which logs and checks nothing a later one does:
# its key is there while it is installed.
"check=powershell2|$(Reg 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine' 'PowerShellVersion')"
"check=script_host|$(Reg 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings' 'Enabled')"
"check=firewall_off|$((Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { -not $_.Enabled } | ForEach-Object Name) -join ' ')"
$mdm = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' -ErrorAction SilentlyContinue | Where-Object { "$((Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).ProviderID)" -eq 'MS DM Server' }).Count -gt 0
"managed=$([int]$mdm)"
'harden=ok'
