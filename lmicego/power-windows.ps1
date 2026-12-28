# lmice power on a Windows PC: what closing the lid does, when it sleeps and
# when the screen goes off, plugged in and on battery, read from the active
# power plan with Windows' own powercfg; which of these a policy (Intune,
# Group Policy) fixes; and after how long without input Windows locks itself.
# Read-only, no administrator. Cmdlets, native programs and property reads
# only, so it runs in Constrained Language Mode.
#
# powercfg's labels follow the display language; the values do not: the last
# two lines ending in 0x........ are the plugged-in and the battery value.
# /qh also lists a setting the PC's maker hid: /query leaves it out, and a
# laptop with S0 standby hid its lid setting that way; /query is
# the way back where /qh is unknown.
function Setting($key, $sub, $name) {
    $v = @()
    foreach ($q in '/qh', '/query') {
        $v = @(powercfg $q SCHEME_CURRENT $sub $name 2>$null | ForEach-Object { if ($_ -match '(0x[0-9a-fA-F]{8})\s*$') { $Matches[1] } })
        if ($v.Count -ge 2) { break }
    }
    if ($v.Count -ge 2) { "$key=$($v[-2])|$($v[-1])" } else { "$key=" }
}
Setting 'lid' 'SUB_BUTTONS' 'LIDACTION'
Setting 'sleep' 'SUB_SLEEP' 'STANDBYIDLE'
Setting 'display' 'SUB_VIDEO' 'VIDEOIDLE'
$policies = @{
    lid     = '5ca83367-6e45-459f-a27b-476b1d01c936'
    sleep   = '29f6c1db-86da-48c5-9fdb-f2b67b1f44da'
    display = '3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e'
}
foreach ($key in 'lid', 'sleep', 'display') {
    $p = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\$($policies[$key])" -ErrorAction SilentlyContinue
    if ($null -ne $p) {
        if ($null -ne $p.ACSettingIndex) { "policy=$key|ac|$($p.ACSettingIndex)" }
        if ($null -ne $p.DCSettingIndex) { "policy=$key|dc|$($p.DCSettingIndex)" }
    }
}
$system = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue
if ($null -ne $system -and $null -ne $system.InactivityTimeoutSecs) { "lock=$($system.InactivityTimeoutSecs)" }
# What the PC is: its chassis types (a desktop's 3 has no lid; 8, 9, 10,
# 14 and 30 to 32 are portables) and whether it has a battery, so a
# desktop's lid and battery values, which powercfg lists all the same, are
# not said.
$chassis = @(Get-CimInstance -ClassName Win32_SystemEnclosure -ErrorAction SilentlyContinue | ForEach-Object { $_.ChassisTypes })
"chassis=$($chassis -join ',')"
"battery=$(@(Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue).Count)"
