package main

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// testTunnelGUID is the stand-in interface lmice0's GUID, as Windows
// Firewall wrote it in its rule in Windows Sandbox.
const testTunnelGUID = "{3A742B0B-C478-4A82-AD8C-787753B7473B}"

func TestServerJoinBlockInboundSaysWhatItDid(t *testing.T) {
	keep := serverJoinFirewall
	t.Cleanup(func() { serverJoinFirewall = keep })
	var asked []string
	says, fails := "blocked=lmice-block-in-lmice0|"+testTunnelGUID+"\n", error(nil)
	serverJoinFirewall = func(iface string) (string, error) {
		asked = append(asked, iface)
		return says, fails
	}
	var res ServerJoinResult
	serverJoinBlockInbound("lmice0", &res)
	if !res.BlockedInbound || len(res.Problems) != 0 || len(asked) != 1 || asked[0] != "lmice0" {
		t.Fatalf("%+v, asked %v", res, asked)
	}
	// Not set: a problem with the reason and the line that sets it by hand;
	// the join goes on.
	says, fails = "Get-NetAdapter : nothing\nthis PC has no network interface lmice0\n", errors.New("exit status 1")
	res = ServerJoinResult{}
	serverJoinBlockInbound("lmice0", &res)
	if res.BlockedInbound || len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "no network interface lmice0") || !strings.Contains(res.Problems[0], "New-NetFirewallRule -Name lmice-block-in-lmice0 ") || !strings.Contains(res.Problems[0], "-InterfaceAlias lmice0") {
		t.Errorf("%+v", res)
	}
	// Another rule's line is no answer for this one.
	says, fails = "blocked=lmice-block-in-lmice01|"+testTunnelGUID+"\n", nil
	res = ServerJoinResult{}
	serverJoinBlockInbound("lmice0", &res)
	if res.BlockedInbound || len(res.Problems) != 1 {
		t.Errorf("%+v", res)
	}
	// The PC's SSH server lets the tunnel's network in: no block, which
	// would outrank that rule and cut the fleet's SSH over the tunnel; the
	// problem names the rule, and an earlier block left as it is.
	for _, c := range []struct{ says, want string }{
		{"ssh=OpenSSH-Server-In-TCP|100.64.0.0/255.192.0.0,10.78.0.0/255.255.255.0|0\n", "no rule of lmice's blocks it"},
		{"ssh=OpenSSH-Server-In-TCP||1\n", "an earlier join set is left as it is"},
	} {
		says, fails = c.says, nil
		res = ServerJoinResult{}
		serverJoinBlockInbound("lmice0", &res)
		if res.BlockedInbound || len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "lets the tunnel's network in (rule OpenSSH-Server-In-TCP") || !strings.Contains(res.Problems[0], "would cut that SSH") || !strings.Contains(res.Problems[0], c.want) {
			t.Errorf("%+v", res)
		}
	}
	// A name that is no interface name never reaches PowerShell.
	asked = nil
	serverJoinBlockInbound("lmice0';calc", &res)
	if len(asked) != 0 {
		t.Errorf("asked for %v", asked)
	}
}

// The script goes on Windows PowerShell's stdin as lmice sends every
// script, its modules from System32 before any cmdlet, and reads no
// Windows folder from the environment.
func TestServerJoinBlockScriptIsSentAsLmiceSendsScripts(t *testing.T) {
	script := strings.ReplaceAll(serverJoinBlockScript, "@IFACE@", "lmice0")
	if why := powershellStdinRefusal(script); why != "" {
		t.Fatal(why)
	}
	lines := strings.Split(script, "\n")
	if lines[0] != `$env:PSModulePath = [Environment]::SystemDirectory + '\WindowsPowerShell\v1.0\Modules'` {
		t.Errorf("first line %q", lines[0])
	}
	if strings.Count(script, "$env:") != 1 {
		t.Errorf("reads the environment:\n%s", script)
	}
	for _, want := range []string{"-Direction Inbound -Action Block -InterfaceAlias $alias -Profile Any -Enabled True", "Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule", `"blocked=$name|$($found.InterfaceGuid)"`} {
		if !strings.Contains(script, want) {
			t.Errorf("lacks %q", want)
		}
	}
	// The SSH server's rules are read before any rule is changed.
	if ssh, change := strings.Index(script, `"ssh=$("$($rule.Name) ($($rule.PolicyStoreSourceType) $($rule.PolicyStoreSource))" -replace`), strings.Index(script, "| Remove-NetFirewallRule"); ssh < 0 || change < ssh {
		t.Error("the SSH check does not come before the rule is changed")
	}
	if !strings.Contains(script, "$alias = 'lmice0'") || serverJoinBlockRule("lmice0") != "lmice-block-in-lmice0" {
		t.Error("the rule's name")
	}
}

func TestServerJoinSetsTheBlockRuleAndSaysSo(t *testing.T) {
	f := newJoinFakes(t)
	f.firewallSays = "this PC has no network interface lmice0\n"
	res, err := runJoinStep(t, serverJoinRequest{Target: "admin@192.0.2.10", Name: "laptop", Private: "lmice0"})
	if err != nil {
		t.Fatal(err)
	}
	// The tunnel is joined; the rule not set is a problem of its own.
	if !res.Stored || res.Service == "" || res.BlockedInbound || len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "lmice-block-in-lmice0") {
		t.Errorf("%+v", res)
	}
	text := textServerJoin(res)
	if !strings.Contains(text, "inbound on lmice0 blocked no") {
		t.Errorf("%s", text)
	}
	if !strings.Contains(textServerJoin(ServerJoinResult{Private: "lmice0", BlockedInbound: true}), "inbound on lmice0 blocked yes") || !strings.Contains(textServerJoinPSK(ServerJoinResult{Private: "lmice0", BlockedInbound: true}), "inbound on lmice0 blocked yes") {
		t.Error("text")
	}
}

func TestServerJoinPSKSetsTheBlockRuleForAPCJoinedBefore(t *testing.T) {
	f := newPSKFakes(t, false)
	res, err := runJoinStep(t, pskRequest())
	if err != nil {
		t.Fatal(err)
	}
	if !res.PresharedKey || !res.BlockedInbound || len(f.firewall) != 1 || !strings.HasPrefix(f.firewall[0], "lmice0 ") {
		t.Errorf("%+v, firewall %v", res, f.firewall)
	}
	// A refused step changes nothing, the rule neither.
	f = newPSKFakes(t, false)
	f.tunnel = false
	if _, err := runJoinStep(t, pskRequest()); err == nil || len(f.firewall) != 0 {
		t.Errorf("%v, firewall %v", err, f.firewall)
	}
}

// The rule as Windows Firewall keeps it, read in Windows Sandbox with
// firewall-rules.ps1: it closes no listener on the PC's other networks,
// and lmice ports and Attention say whether it covers the tunnel.
const testBlockRuleLine = "fwrule=local|lmice-block-in-lmice0|v2.33|Action=Block|Active=TRUE|Dir=In|IF=" + testTunnelGUID + "|Name=lmice: block inbound on lmice0|Desc=lmice server join: no connection from the fleet's network starts on lmice0; the answers to this PC's own connections still come in|EmbedCtxt=lmice|\r\n"

func TestPortsSaysWhetherLmicesTunnelIsBlocked(t *testing.T) {
	base := "port=tcp|0.0.0.0:3000|node|77\nwindows_firewall=x\nlproc=77|1|100|C:\\n\\node.exe|node.exe|node server.js\n" +
		"fwrule=local|N|v2.33|Action=Allow|Active=TRUE|Dir=In|App=C:\\n\\node.exe|Name=Node|\n" +
		"fwif=Wi-Fi|{11111111-2222-3333-4444-555555555555}\n"
	// Read in another case than the rule names it: the same GUID.
	tunnel := "fwif=lmice0|" + strings.ToLower(testTunnelGUID) + "\n"
	// The firewall on for every profile, read; a later line for a profile
	// takes its place.
	on := "fwprofile=Domain|1|4|1\nfwprofile=Private|1|4|1\nfwprofile=Public|1|4|1\n"
	for _, c := range []struct {
		name, facts      string
		present, blocked bool
		why              string
	}{
		{"blocked", on + tunnel + testBlockRuleLine, true, true, "every inbound connection blocked"},
		{"no rule", on + tunnel, true, false, "has no rule lmice-block-in-lmice0"},
		{"a tunnel made again", on + strings.Replace(tunnel, "473b}", "473c}", 1) + testBlockRuleLine, true, false, "names another interface"},
		{"only some ports", on + tunnel + strings.Replace(testBlockRuleLine, "|IF=", "|Protocol=6|LPort=22|IF=", 1), true, false, "blocks only some connections"},
		{"one profile", on + tunnel + strings.Replace(testBlockRuleLine, "|IF=", "|Profile=Public|IF=", 1), true, false, "blocks only some connections"},
		{"a policy ignores local rules", on + "fwprofile=Public|1|0|0\n" + tunnel + testBlockRuleLine, true, false, "ignore this PC's own rules on Public"},
		{"the tunnel is off", on + testBlockRuleLine, false, false, "no interface lmice0"},
		{"the firewall is off for Public", on + "fwprofile=Public|0|0|2\n" + tunnel + testBlockRuleLine, true, false, "Windows Firewall is off for Public"},
		// A profile not read could be off: no block is claimed (an unread
		// profile was counted as on, 2026-12-08 review).
		{"Public not read", "fwprofile=Domain|1|4|1\nfwprofile=Private|1|4|1\n" + tunnel + testBlockRuleLine, true, false, "could not be read"},
	} {
		r := parsePorts("pc", base+c.facts)
		// The block is on lmice0 alone: node stays let in everywhere (but
		// on Public, where the policy leaves out this PC's own rules).
		want := "Domain,Private,Public"
		if strings.Contains(c.facts, "fwprofile=Public|1|0|0") {
			want = "Domain,Private"
		}
		if got := strings.Join(r.Ports[0].LetIn, ","); got != want {
			t.Errorf("%s: node let in on %q", c.name, got)
		}
		if len(r.TunnelBlocks) != 1 {
			t.Fatalf("%s: %+v", c.name, r.TunnelBlocks)
		}
		b := r.TunnelBlocks[0]
		if b.Interface != "lmice0" || b.Rule != "lmice-block-in-lmice0" || b.Present != c.present || b.Blocked != c.blocked || !strings.Contains(b.Why, c.why) {
			t.Errorf("%s: %+v", c.name, b)
		}
		items, _, _ := exposedItems(r, time.Now())
		raised := false
		for _, it := range items {
			if strings.Contains(it.ID, "tunnel-in:lmice0") {
				raised = true
				if it.Severity != "warn" || !strings.Contains(it.Fix, "New-NetFirewallRule -Name lmice-block-in-lmice0") || !strings.Contains(it.Fix, "lmice server join --psk") {
					t.Errorf("%s: %+v", c.name, it)
				}
			}
		}
		if raised != (c.present && !c.blocked) {
			t.Errorf("%s: raised %v", c.name, raised)
		}
		text := textPorts(r)
		mark := map[bool]string{true: "  - lmice0, lmice's tunnel: ", false: "  ! lmice0, lmice's tunnel: "}[c.blocked || !c.present]
		if !strings.Contains(text, mark+b.Why) {
			t.Errorf("%s: text\n%s", c.name, text)
		}
	}
	// No tunnel and no rule of lmice's: nothing said.
	if r := parsePorts("pc", base); len(r.TunnelBlocks) != 0 {
		t.Errorf("%+v", r.TunnelBlocks)
	}
}
