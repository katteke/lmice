package main

// Windows Firewall's rule that blocks every inbound connection on the
// tunnel lmice server join makes (lmice0): the PC reaches the fleet over
// it, and nothing on the fleet's network starts a connection to the PC.
// Windows Firewall keeps state, so the answers to the PC's own
// connections (SSH to the hub, the hub's HTTPS) still come in; a block
// rule outranks every allow rule, a program's own included, so no
// listener of the PC is reachable on the tunnel whatever lets it in on
// other networks. WireGuard's own UDP goes over the PC's other networks
// and is not on the tunnel.
//
// The administrator's step sets it after the tunnel's service is
// installed (join) or the tunnel took its preshared key (join --psk), so a
// PC joined before the rule existed gets it from join --psk. It is set
// again each time, removed and made anew, so it names the tunnel's
// interface as it is now: Windows keeps an interface rule by the
// interface's GUID, and a tunnel made again may have another. lmice ports
// shows whether lmice's rule covers the tunnel's interface, and Attention
// raises a tunnel it does not (portswindows.go, attentionexposed.go).

import (
	"cmp"
	"fmt"
	"strings"

	"linuxmice/lmicego/internal/platform"
)

// serverJoinBlockRulePrefix starts the name (the rule's ID) of lmice's own
// block rule for a tunnel's interface: lmice-block-in-lmice0.
const serverJoinBlockRulePrefix = "lmice-block-in-"

// serverJoinBlockRule is that rule's name for iface.
func serverJoinBlockRule(iface string) string { return serverJoinBlockRulePrefix + iface }

// serverJoinBlockScript sets the rule for @IFACE@ (a checked interface
// name, serverIface) as Windows' own PowerShell runs it as administrator,
// on its stdin (powershellStdin). Its first line, before any cmdlet, takes
// cmdlets' modules from System32 alone, as every script lmice sends does
// (powershellPrelude): the join's environment names System32's already,
// to which PowerShell adds Program Files' (seen in Windows Sandbox,
// 2026-12-08), and the line keeps it so whatever environment the step
// is given. It waits up to 30 seconds for the interface, which the
// tunnel's service makes as it starts. The rules read are the ones in
// force (the active store), so a rule a policy sets (Group Policy, Intune)
// counts as the PC's own does, and the rule named says which store it came
// from. An allow rule lets the SSH server in when its protocol is TCP or
// any, its local ports hold 22 (22, any, or a range around it), its remote
// ports are any or hold the ports an SSH client picks (32768 to 65535), its
// program and service are sshd's or any, it is for no app package and no
// account of its own, it asks for no IPsec (authentication, encryption, a
// named remote machine or user), its profiles hold the tunnel's network
// category (any, when that is not read), its local addresses hold the
// tunnel's address, and it is for no interface but the tunnel's, if for
// any: a rule for another program on any port does not, nor a packaged
// app's (Windows has one for any port and protocol from any address, the
// AAD broker's, seen in Windows Sandbox 2026-12-08), which lets that
// package's processes in alone.
const serverJoinBlockScript = `$env:PSModulePath = [Environment]::SystemDirectory + '\WindowsPowerShell\v1.0\Modules'
$ErrorActionPreference = 'Stop'
$alias = '@IFACE@'
$name = 'lmice-block-in-' + $alias
$found = $null
for ($i = 0; $i -lt 60 -and -not $found; $i++) { $found = Get-NetAdapter -Name $alias -ErrorAction SilentlyContinue; if (-not $found) { Start-Sleep -Milliseconds 500 } }
if (-not $found) { throw "this PC has no network interface $alias" }
$tunnel = @(Get-NetIPAddress -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction SilentlyContinue)
function Number($ip) { $b = ([Net.IPAddress]::Parse($ip)).GetAddressBytes(); return ([int64]$b[0] * 16777216 + [int64]$b[1] * 65536 + [int64]$b[2] * 256 + [int64]$b[3]) }
function Span($text) {
  if ($text -match '^(\d+\.\d+\.\d+\.\d+)/(\d+)$') { $size = [int64][math]::Pow(2, 32 - [int]$Matches[2]) }
  elseif ($text -match '^(\d+\.\d+\.\d+\.\d+)/(\d+\.\d+\.\d+\.\d+)$') { $size = 4294967296 - (Number $Matches[2]) }
  elseif ($text -match '^(\d+\.\d+\.\d+\.\d+)$') { $v = Number $Matches[1]; return @($v, $v) }
  elseif ($text -match '^(\d+\.\d+\.\d+\.\d+)-(\d+\.\d+\.\d+\.\d+)$') { return @((Number $Matches[1]), (Number $Matches[2])) }
  else { return $null }
  $low = [int64][math]::Floor((Number $Matches[1]) / $size) * $size
  return @($low, ($low + $size - 1))
}
function PortHas22($ports) {
  foreach ($p in @($ports)) {
    if ("$p" -eq 'Any' -or "$p" -eq '22') { return $true }
    if ("$p" -match '^(\d+)-(\d+)$' -and [int]$Matches[1] -le 22 -and 22 -le [int]$Matches[2]) { return $true }
  }
  return $false
}
function Lets($value, $pattern) { return ("$value" -eq 'Any' -or "$value" -eq '' -or "$value" -match $pattern) }
function ForSshd($rule, $app, $svc, $sec) {
  if ("$($rule.Owner)" -or "$($app.Package)" -match '^(\*|S-1-15-)') { return $false }
  if ("$($sec.LocalUser)" -and "$($sec.LocalUser)" -ne 'Any') { return $false }
  foreach ($need in @($sec.RemoteUser, $sec.RemoteMachine)) { if ("$need" -and "$need" -ne 'Any') { return $false } }
  foreach ($need in @($sec.Authentication, $sec.Encryption)) { if ("$need" -and "$need" -ne 'NotRequired') { return $false } }
  return ((Lets $app.Program '\\sshd\.exe$') -and (Lets $svc.Service '^sshd$'))
}
function OnCategory($rule, $category) {
  $p = "$($rule.Profile)"
  if (-not $category -or $p -eq '' -or $p -eq 'Any' -or $p -eq '0') { return $true }
  return (@($p -split ',\s*') -contains $category)
}
function Holds($addresses, $ip) {
  foreach ($a in @($addresses)) {
    if ("$a" -eq 'Any' -or "$a" -eq '') { return $true }
    if ("$a" -match ':') { continue }
    $span = Span "$a"
    if (-not $span) { return $true }
    $v = Number $ip
    if ($span[0] -le $v -and $v -le $span[1]) { return $true }
  }
  return $false
}
function FromAnyPort($ports) {
  foreach ($p in @($ports)) {
    if ("$p" -eq 'Any' -or "$p" -eq '') { return $true }
    if ("$p" -match '^(\d+)-(\d+)$' -and [int]$Matches[1] -le 32768 -and [int]$Matches[2] -ge 65535) { return $true }
  }
  return $false
}
$sshd = Get-Service sshd -ErrorAction SilentlyContinue
if ($sshd -and "$($sshd.StartType)" -ne 'Disabled' -and $tunnel.Count) {
  $size = [int64][math]::Pow(2, 32 - [int]$tunnel[0].PrefixLength)
  $low = [int64][math]::Floor((Number "$($tunnel[0].IPAddress)") / $size) * $size
  $high = $low + $size - 1
  $category = ''
  $connection = @(Get-NetConnectionProfile -InterfaceAlias $alias -ErrorAction SilentlyContinue)
  if ($connection.Count) { $category = @{ 'DomainAuthenticated' = 'Domain'; 'Private' = 'Private'; 'Public' = 'Public' }["$($connection[0].NetworkCategory)"] }
  foreach ($filter in @(Get-NetFirewallPortFilter -PolicyStore ActiveStore | Where-Object { @('TCP', '6', 'Any') -contains "$($_.Protocol)" -and (PortHas22 $_.LocalPort) -and (FromAnyPort $_.RemotePort) })) {
    $allow = @($filter | Get-NetFirewallRule | Where-Object { "$($_.Enabled)" -eq 'True' -and "$($_.Direction)" -eq 'Inbound' -and "$($_.Action)" -eq 'Allow' })
    foreach ($rule in $allow) {
      if (-not (OnCategory $rule $category)) { continue }
      if (-not (ForSshd $rule ($rule | Get-NetFirewallApplicationFilter) ($rule | Get-NetFirewallServiceFilter) ($rule | Get-NetFirewallSecurityFilter))) { continue }
      $only = @(($rule | Get-NetFirewallInterfaceFilter).InterfaceAlias | Where-Object { "$_" -and "$_" -ne 'Any' })
      if ($only.Count -and $only -notcontains $alias) { continue }
      $addresses = $rule | Get-NetFirewallAddressFilter
      if (-not (Holds $addresses.LocalAddress "$($tunnel[0].IPAddress)")) { continue }
      $from = @($addresses.RemoteAddress)
      $reaches = $false
      foreach ($a in $from) {
        if ("$a" -match ':') { continue }
        $span = Span "$a"
        if (-not $span -or ($span[0] -le $high -and $low -le $span[1])) { $reaches = $true }
      }
      if ($reaches) { "ssh=$("$($rule.Name) ($($rule.PolicyStoreSourceType) $($rule.PolicyStoreSource))" -replace '\|', '/')|$($from -join ',')|$(@(Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue).Count)"; return }
    }
  }
}
Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -Name $name -DisplayName "lmice: block inbound on $alias" -Description "lmice server join: no connection from the fleet's network starts on $alias; the answers to this PC's own connections still come in" -Group 'lmice' -Direction Inbound -Action Block -InterfaceAlias $alias -Profile Any -Enabled True | Out-Null
$rule = @(Get-NetFirewallRule -Name $name)
$on = @($rule | Get-NetFirewallInterfaceFilter | ForEach-Object { $_.InterfaceAlias })
if ($rule.Count -ne 1 -or "$($rule[0].Action)" -ne 'Block' -or "$($rule[0].Direction)" -ne 'Inbound' -or "$($rule[0].Enabled)" -ne 'True' -or $on -notcontains $alias) { throw "Windows Firewall's rule $name reads back as $($rule.Count) rule(s), $($rule[0].Action) $($rule[0].Direction) on $($on -join ', ')" }
# Set is not in force where a policy (Intune, Group Policy) leaves this
# PC's own rules out (AllowLocalFirewallRules off): read it among the rules
# in force.
if (@(Get-NetFirewallRule -Name $name -PolicyStore ActiveStore -ErrorAction SilentlyContinue).Count -ne 1) { throw "Windows Firewall's rule $name is set but not in force: a policy leaves this PC's own rules out (AllowLocalFirewallRules)" }
"blocked=$name|$($found.InterfaceGuid)"
`

// serverJoinBlockByHand is the same rule as a person sets it in an
// administrator's PowerShell.
func serverJoinBlockByHand(iface string) string {
	name := serverJoinBlockRule(iface)
	return fmt.Sprintf("Remove-NetFirewallRule -Name %s -ErrorAction SilentlyContinue; New-NetFirewallRule -Name %s -DisplayName 'lmice: block inbound on %s' -Group lmice -Direction Inbound -Action Block -InterfaceAlias %s -Profile Any", name, name, iface, iface)
}

// serverJoinFirewall runs serverJoinBlockScript for iface with Windows'
// own powershell.exe by its whole path, in the join's small fixed
// environment (serverJoinProgram), and gives its output.
var serverJoinFirewall = func(iface string) (string, error) {
	argv := powershellArgv()
	cmd := serverJoinProgram(windowsSystemProgram(`WindowsPowerShell\v1.0\powershell.exe`), argv[1:]...)
	cmd.Stdin = strings.NewReader(powershellStdin(strings.ReplaceAll(serverJoinBlockScript, "@IFACE@", iface)))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// serverJoinBlockInbound sets the rule for iface in the administrator's
// step and says so in res; a rule not set is a problem of the result, not
// a failed join: the tunnel works, and the problem names the line that
// sets the rule by hand.
func serverJoinBlockInbound(iface string, res *ServerJoinResult) {
	if !serverIface.MatchString(iface) {
		return
	}
	out, err := serverJoinFirewall(iface)
	if strings.Contains(out, "blocked="+serverJoinBlockRule(iface)+"|") {
		res.BlockedInbound = true
		return
	}
	if ssh := lineValues(out)["ssh"]; ssh != "" {
		f := strings.SplitN(ssh, "|", 3)
		for len(f) < 3 {
			f = append(f, "")
		}
		was := "no rule of lmice's blocks it"
		if f[2] != "" && f[2] != "0" {
			was = fmt.Sprintf("the rule %s an earlier join set is left as it is, and blocks that SSH already: Remove-NetFirewallRule -Name %s lets it in again", serverJoinBlockRule(iface), serverJoinBlockRule(iface))
		}
		res.Problems = append(res.Problems, fmt.Sprintf("Windows Firewall's rule %s was not set: this PC's SSH server lets the tunnel's network in (rule %s, from %s), so the fleet reaches this PC's SSH over %s, and a block rule outranks every allow rule, so it would cut that SSH; %s. To block %s, reach this PC's SSH another way (the tailnet) first, then in an administrator's PowerShell: %s", serverJoinBlockRule(iface), cleanText(f[0]), cleanText(cmp.Or(f[1], "any address")), iface, was, iface, serverJoinBlockByHand(iface)))
		return
	}
	why := cleanText(lastNonEmpty(out))
	if why == "" && err != nil {
		why = err.Error()
	}
	res.Problems = append(res.Problems, fmt.Sprintf("Windows Firewall's rule %s, which blocks every inbound connection on %s, was not set (%s): connections from the fleet's network to this PC are let in as the firewall's rules for %s's profile say; in an administrator's PowerShell: %s", serverJoinBlockRule(iface), iface, cmp.Or(why, "no answer"), iface, serverJoinBlockByHand(iface)))
}

// serverJoinBlockTweak records the rule as a change from a stock Windows.
func serverJoinBlockTweak(iface, by string) string {
	return saveTweak(platform.DeviceName(""), Tweak{
		Name: "firewall-" + serverJoinBlockRule(iface),
		What: fmt.Sprintf("Windows Firewall's rule %s (group lmice): every inbound connection on the tunnel's interface %s blocked, on every profile; the answers to this PC's own connections still come in", serverJoinBlockRule(iface), iface),
		Why:  "lmice server join: nothing on the fleet's WireGuard network starts a connection to this PC",
		Undo: fmt.Sprintf("in an administrator's PowerShell: Remove-NetFirewallRule -Name %s", serverJoinBlockRule(iface)),
	}, by, false)
}
