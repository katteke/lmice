$ErrorActionPreference = 'SilentlyContinue'
$names = @{}; Get-Process | ForEach-Object { $names[$_.Id] = $_.ProcessName }
# Asked of CIM itself (root/StandardCimv2), which Get-NetTCPConnection,
# Get-NetUDPEndpoint and Get-NetFirewallProfile wrap: their modules cost
# about a second of CPU to load, a tenth of that this way (measured on a
# PC). State 2 is Listen. Each line ends in the process id; $listen keeps
# the processes listening on an address other than loopback.
$net = 'root/StandardCimv2'
$listen = @{}
# Ports from 49152 up are Windows' dynamic range (RPC and the like), handed
# out at random and shielded by the firewall; they are left out.
Get-CimInstance -Namespace $net MSFT_NetTCPConnection -Filter 'State = 2' | Where-Object { $_.LocalPort -lt 49152 } | ForEach-Object {
  $a = if ($_.LocalAddress -match ':') { "[$($_.LocalAddress)]" } else { $_.LocalAddress }
  if ($_.LocalAddress -notlike '127.*' -and $_.LocalAddress -ne '::1') { $listen[[int]$_.OwningProcess] = 1 }
  "port=tcp|${a}:$($_.LocalPort)|$($names[[int]$_.OwningProcess])|$($_.OwningProcess)"
}
Get-CimInstance -Namespace $net MSFT_NetUDPEndpoint | Where-Object { $_.LocalPort -lt 49152 -and $_.LocalAddress -ne '127.0.0.1' -and $_.LocalAddress -ne '::1' } | ForEach-Object {
  $a = if ($_.LocalAddress -match ':') { "[$($_.LocalAddress)]" } else { $_.LocalAddress }
  $listen[[int]$_.OwningProcess] = 1
  "port=udp|${a}:$($_.LocalPort)|$($names[[int]$_.OwningProcess])|$($_.OwningProcess)"
}
# DefaultInboundAction: 2 allow; 4 block and 0, not configured, Windows'
# default, block.
$p = @(Get-CimInstance -Namespace $net MSFT_NetFirewallProfile)
$inbound = if ([int]($p | Select-Object -First 1).DefaultInboundAction -eq 2) { 'Allow' } else { 'blocked unless a rule allows it' }
"windows_firewall=" + (($p | ForEach-Object { "$($_.Name) $(if ($_.Enabled) { 'on' } else { 'OFF' })" }) -join ', ') + "; incoming $inbound"
# Each profile in numbers: fwprofile=NAME|ENABLED|DEFAULTINBOUND|LOCALRULES
# (Enabled 0 is off; AllowLocalFirewallRules 0: a policy ignores this PC's
# own rules).
$p | ForEach-Object { "fwprofile=$($_.Name)|$([int]$_.Enabled)|$([int]$_.DefaultInboundAction)|$([int]$_.AllowLocalFirewallRules)" }
# The profile of each network connected now: 0 Public, 1 Private, 2 Domain,
# and its interface's addresses (a tunnel's say whether it is the fleet's
# own network): netprofile=ALIAS|CATEGORY|ADDRESS,ADDRESS.
$ips = @{}
Get-CimInstance -Namespace $net MSFT_NetIPAddress | ForEach-Object { $i = [int]$_.InterfaceIndex; if (-not $ips.ContainsKey($i)) { $ips[$i] = @() }; $ips[$i] += "$($_.IPAddress)" }
Get-CimInstance -Namespace $net MSFT_NetConnectionProfile | ForEach-Object { "netprofile=$($_.InterfaceAlias)|$([int]$_.NetworkCategory)|$(@($ips[[int]$_.InterfaceIndex]) -join ',')" }
# What each listener on an address other than loopback is and what started
# it: lproc=PID|PARENT|STARTED|PATH|NAME|COMMANDLINE for it and the
# processes above it (a parent younger than its child is another process
# that took the id). Another account's path and command line are empty to
# a standard account. STARTED is in seconds since 1970, UTC.
$procs = @{}; Get-CimInstance Win32_Process | ForEach-Object { $procs[[int]$_.ProcessId] = $_ }
$epoch = [datetime]'1970-01-01'
$shown = @{}
foreach ($id in @($listen.Keys)) {
  $c = $procs[$id]; $n = 0
  while ($c -and $n -lt 10 -and -not $shown[[int]$c.ProcessId]) {
    $shown[[int]$c.ProcessId] = 1
    $start = if ($c.CreationDate) { [int64]($c.CreationDate.ToUniversalTime() - $epoch).TotalSeconds } else { 0 }
    "lproc=$($c.ProcessId)|$($c.ParentProcessId)|$start|$($c.ExecutablePath)|$($c.Name)|$("$($c.CommandLine)" -replace '[\r\n]+', ' ')"
    $up = $procs[[int]$c.ParentProcessId]
    if ($up -and $c.CreationDate -and $up.CreationDate -le $c.CreationDate -and $up.ProcessId -ne $c.ProcessId) { $c = $up } else { $c = $null }
    $n++
  }
}
# The services running in a listening process (a rule may name one).
Get-CimInstance Win32_Service -Filter "State = 'Running'" | Where-Object { $listen[[int]$_.ProcessId] } | ForEach-Object { "lsvc=$($_.ProcessId)|$($_.Name)" }
