# lmice vpn's read of a Windows PC (vpnwindows.go): one KEY=VALUE a line.
# Read-only. 192.0.2.1 stands for the internet (a documentation network:
# only a default route covers it). With $lmiceVpnExit set it asks an outside
# address service which address the internet sees.
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
'os=Windows'
function Get-RouteAlias([string]$address) {
	$found = @(Find-NetRoute -RemoteIPAddress $address -ErrorAction SilentlyContinue)
	if ($found.Count -eq 0) { return 'none' }
	$a = Get-NetAdapter -InterfaceIndex $found[0].InterfaceIndex -IncludeHidden -ErrorAction SilentlyContinue
	if ($a) { return $a.Name }
	return [string]$found[0].InterfaceAlias
}
$internet = @(Find-NetRoute -RemoteIPAddress '192.0.2.1' -ErrorAction SilentlyContinue)
if ($internet.Count -gt 0) {
	$a = Get-NetAdapter -InterfaceIndex $internet[0].InterfaceIndex -IncludeHidden -ErrorAction SilentlyContinue
	"internet_if=$($a.Name)"
	"internet_desc=$($a.InterfaceDescription)"
	"internet_hw=$([int][bool]$a.HardwareInterface)"
} else {
	'internet_if=none'
}
# The physical way: a default route through a gateway, on a hardware
# adapter, the one with the lowest metric.
$phys = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue |
	Where-Object { $_.NextHop -ne '0.0.0.0' } |
	ForEach-Object {
		$ad = Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue
		$ip = Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
		if ($ad -and $ad.HardwareInterface) {
			[pscustomobject]@{ Name = $ad.Name; Gateway = $_.NextHop; Metric = $_.RouteMetric + $ip.InterfaceMetric }
		}
	} | Sort-Object Metric | Select-Object -First 1
if ($phys) {
	"phys=$($phys.Name)"
	"gateway=$($phys.Gateway)"
	"route_lan=$(Get-RouteAlias $phys.Gateway)"
	if (Test-Connection -ComputerName $phys.Gateway -Count 1 -Quiet -ErrorAction SilentlyContinue) { 'lan=Success' } else { 'lan=TimedOut' }
}
$ts = Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue |
	Where-Object { $_.InterfaceDescription -like 'Tailscale*' -or $_.Name -eq 'Tailscale' } | Select-Object -First 1
if ($ts) {
	"tailscale_if=$($ts.Name)"
	$exe = Join-Path $env:ProgramFiles 'Tailscale\tailscale.exe'
	if (Test-Path -LiteralPath $exe) {
		$st = (& $exe status --json 2>$null | Out-String) | ConvertFrom-Json
		if ($st) {
			if ($st.ExitNodeStatus) { 'exit_node=1' }
			$peer = @($st.Peer.PSObject.Properties | ForEach-Object { $_.Value } | Where-Object { $_.Online -and $_.TailscaleIPs }) | Select-Object -First 1
			if ($peer) {
				$ip = @($peer.TailscaleIPs | Where-Object { $_ -match '^100\.' }) | Select-Object -First 1
				"tailnet_peer=$ip"
				"route_tailnet=$(Get-RouteAlias $ip)"
				$pong = & $exe ping -c 1 --timeout 5s $ip 2>&1 | Out-String
				if ($pong -match 'pong') { 'tailnet_ping=ok' } else { 'tailnet_ping=fail' }
			}
			$name = ([string]$st.Self.DNSName).TrimEnd('.')
			if ($name) {
				$answer = Resolve-DnsName -Name $name -Server 100.100.100.100 -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue
				if ($answer) { 'magicdns=ok' } else { 'magicdns=fail' }
			}
		}
	}
}
if ($lmiceVpnExit) {
	try { "exit=$(([string](Invoke-RestMethod -Uri 'https://icanhazip.com' -TimeoutSec 8 -UseBasicParsing)).Trim())" } catch { 'exit=' }
}
