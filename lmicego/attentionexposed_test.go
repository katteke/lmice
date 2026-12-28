package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/platform"
)

func TestAListenerLetInOnAPublicNetworkIsCritical(t *testing.T) {
	r := parsePorts("pc", windowsPortsSample)
	now := time.Unix(1796630400+11*3600, 0)
	items, detail, err := exposedItems(r, now)
	if err != nil || len(items) != 1 || detail != "5 listener(s) the firewall lets in from the network, 4 of them by design" {
		t.Fatalf("%v %q %+v", err, detail, items)
	}
	it := items[0]
	if it.Severity != "critical" || it.ID != "exposed:pc:let-in:python:8791/tcp" || it.Title != "pc: python listens on every address at 8791/tcp and the firewall lets it in on Domain, Private, Public" {
		t.Errorf("%+v", it)
	}
	for _, want := range []string{"process 5100", "11 h ago", "started by a coding agent's shell (Claude Code)", "under bash.exe 5000 < claude.exe 4900", "let in by: Tailscale-In", "python.exe (Private, Public)", "connected now: Wi-Fi Public, Tailscale Private"} {
		if !strings.Contains(it.Detail, want) {
			t.Errorf("detail lacks %q: %s", want, it.Detail)
		}
	}
	if strings.Contains(it.Detail, "ghp_") {
		t.Error("a secret argument shown")
	}
	if !strings.HasPrefix(it.Fix, "Stop-Process -Id 5100 stops it") || !strings.Contains(it.Fix, "python -m http.server 8791 --bind 127.0.0.1") {
		t.Errorf("fix %q", it.Fix)
	}

	// The same listener with no Public network connected, or let in on
	// Private alone, is warn; a program that is no interpreter gets no bind
	// line of python's.
	private := strings.ReplaceAll(windowsPortsSample, "netprofile=Wi-Fi|0", "netprofile=Wi-Fi|1")
	if items, _, _ := exposedItems(parsePorts("pc", private), now); len(items) != 1 || items[0].Severity != "warn" {
		t.Errorf("on a Private network: %+v", items)
	}
	other := strings.ReplaceAll(strings.ReplaceAll(windowsPortsSample, "|python|5100", "|myserver|5100"), "python.exe|python -m", "myserver.exe|myserver -m")
	if items, _, _ := exposedItems(parsePorts("pc", other), now); len(items) != 1 || items[0].Fix == "" || strings.Contains(items[0].Fix, "http.server") || !strings.Contains(items[0].Fix, "127.0.0.1") {
		t.Errorf("another program: %+v", items)
	}
	// Not a Windows PC: nothing judged.
	if items, detail, err := exposedItems(PortsReport{Firewall: "ufw active"}, now); err != nil || items != nil || !strings.Contains(detail, "nothing judged") {
		t.Errorf("%v %q %v", items, detail, err)
	}
}

// A PC on a cafe's Wi-Fi (Public) with the fleet's WireGuard tunnel
// (Public) and Tailscale (Private, the fleet's own: every address of its
// interface in the tailnet): RustDesk's own rule lets it in on Domain and
// Private, a program of its own only by Tailscale's rule for its address.
const windowsPortsOnTheRoad = "port=udp|0.0.0.0:21119|RustDesk|6100\r\n" +
	"port=tcp|0.0.0.0:8000|myapp|6200\r\n" +
	"windows_firewall=Domain on, Private on, Public on; incoming blocked unless a rule allows it\r\n" +
	"fwprofile=Domain|1|0|2\r\nfwprofile=Private|1|0|2\r\nfwprofile=Public|1|0|2\r\n" +
	"netprofile=lmice0|0|fe80::7c83:5f8d:e971:405c%58,10.78.0.2\r\n" +
	"netprofile=Wi-Fi|0|fe80::4f31:8454:a74:c067%10,192.168.1.84\r\n" +
	"netprofile=Tailscale|1|fe80::7c83:5f8d:e971:405c%31,fd7a:115c:a1e0::ab01:2,100.70.1.20\r\n" +
	"lproc=6100|700|1796600010|C:\\Program Files\\RustDesk\\rustdesk.exe|RustDesk.exe|rustdesk --service\r\n" +
	"lproc=6200|700|1796600010|C:\\apps\\myapp.exe|myapp.exe|myapp\r\n" +
	"fwrule=local|RD|v2.33|Action=Allow|Active=TRUE|Dir=In|Profile=Domain|Profile=Private|App=C:\\Program Files\\RustDesk\\rustdesk.exe|Name=RustDesk Service|\r\n" +
	"fwrule=local|{T2}|v2.33|Action=Allow|Active=TRUE|Dir=In|Profile=Domain|Profile=Private|LA4=100.70.1.20|Name=Tailscale-In|\r\n" +
	"fwrule=local|{T3}|v2.33|Action=Allow|Active=TRUE|Dir=In|Profile=Domain|Profile=Private|LA6=fd7a:115c:a1e0::ab01:2|Name=Tailscale-In|\r\n"

// A listener is judged against the networks connected now: let in on
// profiles no network has now but the fleet's own, it is info naming
// where it would open; a network the PC sits on with such a profile makes
// it a warning; let in only by rules for the fleet's own networks, it is
// info wherever the PC is.
func TestAListenerIsJudgedAgainstTheNetworksConnectedNow(t *testing.T) {
	withNetworks(t, "")
	now := time.Unix(1796630400, 0)
	judge := func(t *testing.T, sample string) map[string]AttentionItem {
		t.Helper()
		items, _, err := exposedItems(parsePorts("pc", sample), now)
		if err != nil || len(items) != 2 {
			t.Fatalf("%v %+v", err, items)
		}
		byPort := map[string]AttentionItem{}
		for _, it := range items {
			byPort[strings.TrimPrefix(it.ID, "exposed:pc:let-in:")] = it
		}
		return byPort
	}
	got := judge(t, windowsPortsOnTheRoad)
	rd := got["rustdesk:21119/udp"]
	if rd.Severity != "info" || rd.Title != "pc: RustDesk listens on every address at 21119/udp and the firewall would let it in on a Domain or Private network; none is connected now but the fleet's own (Tailscale Private)" {
		t.Errorf("RustDesk on the road: %+v", rd)
	}
	if !strings.Contains(rd.Detail, "connected now: lmice0 Public, Wi-Fi Public, Tailscale Private (the fleet's own)") {
		t.Errorf("detail: %s", rd.Detail)
	}
	app := got["myapp:8000/tcp"]
	if app.Severity != "info" || !strings.HasSuffix(app.Title, "the firewall lets it in from the fleet's own networks only") {
		t.Errorf("the tailnet's alone: %+v", app)
	}

	// At the office, its Wi-Fi Private: RustDesk is reachable there.
	office := judge(t, strings.ReplaceAll(windowsPortsOnTheRoad, "netprofile=Wi-Fi|0", "netprofile=Wi-Fi|1"))
	if rd := office["rustdesk:21119/udp"]; rd.Severity != "warn" || rd.Title != "pc: RustDesk listens on every address at 21119/udp and the firewall lets it in on Domain, Private" {
		t.Errorf("RustDesk at the office: %+v", rd)
	}
	if app := office["myapp:8000/tcp"]; app.Severity != "info" {
		t.Errorf("the tailnet's alone at the office: %+v", app)
	}

	// A fleet without the tailnet: Tailscale's network is one the PC sits
	// on like any other, and its rule no limit of the fleet's.
	withNetworks(t, "10.78.0.0/24")
	other := judge(t, windowsPortsOnTheRoad)
	if rd := other["rustdesk:21119/udp"]; rd.Severity != "warn" || !strings.Contains(rd.Detail, "connected now: lmice0 Public (the fleet's own), Wi-Fi Public, Tailscale Private") {
		t.Errorf("RustDesk, Tailscale not the fleet's: %+v", rd)
	}
	if app := other["myapp:8000/tcp"]; app.Severity != "warn" {
		t.Errorf("myapp, Tailscale not the fleet's: %+v", app)
	}
}

// A rule's addresses are the fleet's when each lies in one of its
// networks, as Windows writes them: an address, a range, a network by its
// length or its mask; a keyword never is.
func TestARulesAddressesAreTheFleetsOwn(t *testing.T) {
	nets, _ := parseFleetNetworks("100.64.0.0/10, 10.78.0.0/24")
	for specs, want := range map[string]bool{
		"10.78.0.0/24":             true,
		"10.78.0.0/255.255.255.0":  true,
		"10.78.0.5-10.78.0.9":      true,
		"100.70.1.20":              true,
		"fd7a:115c:a1e0::ab01:2":   true,
		"fd7a:115c:a1e0::/48":      true,
		"10.78.0.0/16":             false,
		"10.78.0.5-10.79.0.9":      false,
		"10.78.0.2,192.168.1.0/24": false,
		"LocalSubnet":              false,
		"10.78.0.0/255.0.255.0":    false,
		"fd7a:115c::/32":           false,
	} {
		if got := allInFleetNetworks(strings.Split(specs, ","), nets); got != want {
			t.Errorf("%s: %v", specs, got)
		}
	}
	if fleetOnly(nil, nets) || !fleetOnly([]PortLimit{{To: []string{"100.70.1.20"}}, {From: []string{"10.78.0.0/24"}, To: []string{"192.168.1.84"}}}, nets) || fleetOnly([]PortLimit{{To: []string{"100.70.1.20"}}, {From: []string{"LocalSubnet"}}}, nets) {
		t.Error("fleetOnly")
	}
	n := WindowsNetwork{Interface: "Tailscale", Profile: "Private", Addresses: []string{"fe80::1%31", "100.70.1.20"}}
	if !n.fleetOwn(nets) || (WindowsNetwork{Addresses: []string{"fe80::1%31"}}).fleetOwn(nets) || (WindowsNetwork{Addresses: []string{"100.70.1.20", "192.168.1.84"}}).fleetOwn(nets) {
		t.Error("fleetOwn")
	}
}

func TestTheWindowsAttentionSourcesReadTheirCommands(t *testing.T) {
	was := platform.NativeWindows
	t.Cleanup(func() { platform.NativeWindows = was })
	platform.NativeWindows = true
	names := map[string][]string{}
	for _, s := range attentionSources("pc") {
		names[s.name] = s.args
	}
	if strings.Join(names["exposed"], " ") != "ports" || strings.Join(names["agents"], " ") != "processes --agents" {
		t.Fatalf("%v", names)
	}
	platform.NativeWindows = false
	for _, s := range attentionSources("pc") {
		if s.name == "exposed" || s.name == "agents" {
			t.Errorf("%s off Windows", s.name)
		}
	}
	// The sources read their commands' JSON, and refuse what is not.
	raw, _ := json.Marshal(parsePorts("pc", windowsPortsSample))
	for _, s := range windowsAttentionSources() {
		if _, _, err := s.collect([]byte("not json")); err == nil {
			t.Errorf("%s took no JSON", s.name)
		}
		if s.name == "exposed" {
			if items, _, err := s.collect(raw); err != nil || len(items) != 1 {
				t.Errorf("exposed: %v %+v", err, items)
			}
		}
	}
}

func TestHardenNamesAnInterpreterLetInOnPublic(t *testing.T) {
	rules := "fwrule=local|TCP Query User{1}C:\\py\\python.exe|v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Private|Profile=Public|App=C:\\py\\python.exe|Name=python.exe|\n" +
		"fwrule=local|N's|v2.33|Action=Allow|Active=TRUE|Dir=In|Profile=Public|App=C:\\node\\node.exe|Name=Node.js|\n" +
		"fwrule=policy|GPO-Java|v2.33|Action=Allow|Active=TRUE|Dir=In|App=C:\\j\\java.exe|Name=Java|\n" +
		"fwrule=local|Private-only|v2.33|Action=Allow|Active=TRUE|Dir=In|Profile=Private|App=C:\\py\\python.exe|Name=python.exe|\n" +
		"fwrule=local|Blocked|v2.33|Action=Block|Active=TRUE|Dir=In|App=C:\\py\\ruby.exe|Name=ruby|\n" +
		"fwrule=local|Editor|v2.33|Action=Allow|Active=TRUE|Dir=In|App=C:\\code\\Code.exe|Name=Code|\n"
	r := parseHardenWindows("pc1", rules+hardenSample)
	var c HardenCheck
	for _, check := range r.Checks {
		if check.ID == "interpreter_rules" {
			c = check
		}
	}
	if c.State != "weak" || c.Severity != "warn" || !strings.Contains(c.Detail, "3 inbound rule(s)") {
		t.Fatalf("%+v", c)
	}
	for _, want := range []string{
		"Set-NetFirewallRule -Name 'TCP Query User{1}C:\\py\\python.exe' -Profile Private",
		"Disable-NetFirewallRule -Name 'N''s'",
		"the policy rule 'GPO-Java' is set by a policy",
		"by Intune's administrator",
	} {
		if !strings.Contains(c.Fix, want) {
			t.Errorf("fix lacks %q: %s", want, c.Fix)
		}
	}
	if strings.Contains(c.Fix, "Private-only") || strings.Contains(c.Fix, "Blocked") || strings.Contains(c.Fix, "Editor") {
		t.Errorf("fix names a rule it should not: %s", c.Fix)
	}
	// PowerShell ends a quoted string at ’ too: a rule named with one
	// stays one value in the line pasted.
	_, fixes := interpreterRules([]fwRule{{ID: "N’s; Remove-Item x", Store: "local", Allow: true, App: `C:\node\node.exe`, Profiles: []string{"Public"}}})
	if want := "Disable-NetFirewallRule -Name ('N' + [char]0x2019 + 's; Remove-Item x')"; len(fixes) != 1 || fixes[0] != want {
		t.Errorf("%q, want %q", fixes, want)
	}
	if ok := parseHardenWindows("pc1", "fwrule=local|Private-only|v2.33|Action=Allow|Active=TRUE|Dir=In|Profile=Private|App=C:\\py\\python.exe|Name=p|\n"+hardenSample); hardenStates(ok)["interpreter_rules"] != "ok/" {
		t.Errorf("no interpreter on Public: %v", hardenStates(ok))
	}
	// No rule read at all: the check is left out, as for a setting not read.
	if _, there := hardenStates(parseHardenWindows("pc1", hardenSample))["interpreter_rules"]; there {
		t.Error("judged without a rule read")
	}
}
