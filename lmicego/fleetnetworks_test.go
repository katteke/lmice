package main

import (
	"linuxmice/lmicego/internal/cli"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// withNetworks sets the fleet's networks for one test, as the fleet file's
// [fleet] networks would.
func withNetworks(t *testing.T, text string) []netip.Prefix {
	t.Helper()
	nets, err := parseFleetNetworks(text)
	if err != nil {
		t.Fatal(err)
	}
	old := fleetNetworks
	fleetNetworks = func() ([]netip.Prefix, error) { return nets, nil }
	t.Cleanup(func() { fleetNetworks = old })
	return nets
}

// Without [fleet] networks the list is the tailnet alone, as before; a
// fleet names its own private networks; anything else is refused.
func TestTheFleetsNetworksAreTheTailnetUnlessTheFleetFileNamesOthers(t *testing.T) {
	for text, want := range map[string]string{
		"":                              "100.64.0.0/10",
		"10.78.0.0/24":                  "10.78.0.0/24",
		"100.64.0.0/10, 10.78.0.0/24":   "100.64.0.0/10 10.78.0.0/24",
		"10.78.0.0/24 10.78.0.0/24":     "10.78.0.0/24",
		"192.168.10.0/24,172.20.0.0/16": "192.168.10.0/24 172.20.0.0/16",
	} {
		nets, err := parseFleetNetworks(text)
		if err != nil || networksList(nets) != want {
			t.Errorf("%q: %v %v", text, networksList(nets), err)
		}
	}
	// Public, too wide or narrow, not its network address, IPv6, no prefix.
	for _, text := range []string{"8.8.8.0/24", "10.0.0.0/7", "10.78.0.0/31", "10.78.0.1/24", "fd00::/64", "10.78.0.5", "tailnet", "10.78.0.0/24; rm"} {
		if _, err := parseFleetNetworks(text); err == nil || !strings.Contains(err.Error(), "[fleet] networks") {
			t.Errorf("%q taken: %v", text, err)
		}
	}
	tailnet := withNetworks(t, "")
	both, _ := parseFleetNetworks("100.64.0.0/10, 10.78.0.0/24")
	wireguard, _ := parseFleetNetworks("10.78.0.0/24")
	for _, c := range []struct {
		nets []netip.Prefix
		addr string
		want bool
	}{
		{tailnet, "100.64.0.7", true}, {tailnet, "fd7a:115c:a1e0::5", true}, {tailnet, "10.78.0.5", false},
		{both, "10.78.0.5", true}, {both, "100.64.0.7", true}, {both, "10.78.1.5", false},
		// Tailscale's IPv6 range comes with its IPv4 one only.
		{wireguard, "10.78.0.5", true}, {wireguard, "100.64.0.7", false}, {wireguard, "fd7a:115c:a1e0::5", false},
	} {
		if fleetAddress(c.nets, net.ParseIP(c.addr)) != c.want {
			t.Errorf("%s in %s: %v", c.addr, networksList(c.nets), !c.want)
		}
	}
	if got := networksText(both); got != "the tailnet (100.64.0.0/10 or fd7a:115c:a1e0::/48) or the fleet's WireGuard network 10.78.0.0/24" {
		t.Errorf("text: %s", got)
	}
}

// lmice fleet reach takes a PC's address on the fleet's WireGuard network
// once the fleet file names it, and not before; reach_auto pins one there.
func TestFleetReachTakesAnAddressOfTheFleetsWireGuard(t *testing.T) {
	withNetworks(t, "")
	err := fleetReach(cli.Options{Yes: true}, []string{"pc", "--key", reachTestKey, "--from", "10.78.0.5"}, &strings.Builder{})
	if cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "--from") || !strings.Contains(err.Error(), "the tailnet (100.64.0.0/10") {
		t.Fatalf("a WireGuard address taken by a tailnet fleet: %v", err)
	}
	nets := withNetworks(t, "10.78.0.0/24")
	// Past the address: --fleet is the next refusal, so the address was taken.
	err = fleetReach(cli.Options{Yes: true, Fleet: true}, []string{"pc", "--key", reachTestKey, "--from", "10.78.0.5"}, &strings.Builder{})
	if cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "--fleet") {
		t.Fatalf("a WireGuard address refused: %v", err)
	}
	for _, from := range []string{"100.64.0.7", "10.78.1.5", "192.168.1.5"} {
		err = fleetReach(cli.Options{Yes: true}, []string{"pc", "--key", reachTestKey, "--from", from}, &strings.Builder{})
		if cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "the fleet's WireGuard network 10.78.0.0/24") {
			t.Fatalf("%s taken: %v", from, err)
		}
	}
	entries := []string{"pc1@100.64.0.30", "pc2@10.78.0.6", "pc3"}
	if reachAutoAddress(entries, "pc2", nets) != "10.78.0.6" || reachAutoAddress(entries, "pc1", nets) != "" || reachAutoAddress(entries, "pc3", nets) != "" {
		t.Fatal("reach_auto read against the fleet's networks")
	}
}

// A join ask from the fleet's WireGuard network names a target once the
// fleet file names that network.
func TestAJoinAskFromTheFleetsWireGuard(t *testing.T) {
	r := joinRequest{Name: "server2", OS: "linux", User: "alex", Address: "10.78.0.9"}
	withNetworks(t, "")
	if _, err := r.target(); err == nil {
		t.Fatal("a WireGuard address taken by a tailnet fleet")
	}
	withNetworks(t, "10.78.0.0/24")
	if got, err := r.target(); err != nil || got != "alex@10.78.0.9" {
		t.Fatalf("%s %v", got, err)
	}
}

// Who has an address: Tailscale for the tailnet, the hub's members for the
// fleet's WireGuard network, nobody outside the fleet's networks.
func TestTheMachineAtAnAddressIsAskedOfItsNetwork(t *testing.T) {
	nets, _ := parseFleetNetworks("100.64.0.0/10, 10.78.0.0/24")
	oldWhois, oldHub := tailnetWhois, hubMemberAt
	t.Cleanup(func() { tailnetWhois, hubMemberAt = oldWhois, oldHub })
	var asked []string
	tailnetWhois = func(a string) (string, error) { asked = append(asked, "tailscale "+a); return "pc1", nil }
	hubMemberAt = func(p netip.Prefix, a string) (string, error) {
		asked = append(asked, "hub "+p.String()+" "+a)
		return "laptop", nil
	}
	if m, err := networkMachine(nets, "100.64.0.7"); err != nil || m != "pc1" {
		t.Fatal(m, err)
	}
	if m, err := networkMachine(nets, "10.78.0.5"); err != nil || m != "laptop" {
		t.Fatal(m, err)
	}
	if _, err := networkMachine(nets, "192.168.1.5"); err == nil {
		t.Fatal("an address outside the fleet's networks named")
	}
	if strings.Join(asked, "|") != "tailscale 100.64.0.7|hub 10.78.0.0/24 10.78.0.5" {
		t.Fatalf("asked %v", asked)
	}
	// The hub's own list: the member that holds the address, on the hub's
	// network only.
	hub := parseHubConf(strings.Split("[Interface]\nAddress = 10.78.0.1/24\nListenPort = 51820\n\n# laptop (admin, lmice server members add, 2026-11-17)\n[Peer]\nPublicKey = k\nAllowedIPs = 10.78.0.5/32\n", "\n"))
	p := netip.MustParsePrefix("10.78.0.0/24")
	if m, err := memberAt(hub, p, "10.78.0.5"); err != nil || m != "laptop" {
		t.Fatal(m, err)
	}
	if _, err := memberAt(hub, p, "10.78.0.6"); err == nil {
		t.Fatal("an address no member holds named")
	}
	if _, err := memberAt(hub, netip.MustParsePrefix("10.79.0.0/24"), "10.79.0.5"); err == nil || !strings.Contains(err.Error(), "not that network's") {
		t.Fatalf("another network's hub: %v", err)
	}
}

// The head (the hub) reaches a member's SSH over the WireGuard network as
// lmice server setup leaves it, with nothing added: the hub routes each
// member's /32 into the tunnel, every member's tunnel takes the hub's
// address (a person's carries the hub and the sites only, a site's the
// network), ufw lets the server's own connections out (default allow
// outgoing) and their answers back in (ufw's before.rules accept
// established ones ahead of the refusals), and lmice-forward and
// lmice-docker sit in FORWARD and DOCKER-USER only, never in the server's
// own path. A member still never reaches another.
func TestTheHeadReachesAMembersSSHOverItsWireGuard(t *testing.T) {
	h := parseHubConf(strings.Split("[Interface]\nAddress = 10.78.0.1/24\nListenPort = 51820\n\n# laptop (admin, lmice server members add, 2026-11-17)\n[Peer]\nPublicKey = k1\nAllowedIPs = 10.78.0.5/32\n\n# box (lmice server members add, 2026-11-17)\n[Peer]\nPublicKey = k2\nAllowedIPs = 10.78.0.6/32\n\n# office (site, lmice server members add, 2026-11-17)\n[Peer]\nPublicKey = k3\nAllowedIPs = 10.78.0.7/32, 192.168.10.0/24\n", "\n"))
	for _, m := range h.members {
		if !strings.HasPrefix(m.Address, "10.78.0.") {
			t.Fatalf("hub routes %s to %q", m.Name, m.Address)
		}
	}
	person := serverMemberPaste(h, "person", "10.78.0.6", "vps.example:51820")
	site := serverMemberPaste(h, "site", "10.78.0.7", "vps.example:51820")
	// A person's tunnel carries the site's network, not the site's own
	// address (its SSH, the admins' alone).
	if !strings.Contains(person, "AllowedIPs = 10.78.0.1/32, 192.168.10.0/24\n") || !strings.Contains(site, "AllowedIPs = 10.78.0.0/24\n") {
		t.Fatalf("a member's tunnel does not take the hub's address:\n%s\n%s", person, site)
	}
	// A person's tunnel carries no other person's address.
	if strings.Contains(person, "10.78.0.5") {
		t.Fatalf("a person reaches another:\n%s", person)
	}
	rules := serverWGRules("lmice0", h, []string{"eth0"})
	if strings.Contains(rules, "OUTPUT") || strings.Contains(rules, "INPUT") {
		t.Fatalf("the hub's own rules touch the server's own path:\n%s", rules)
	}
	if !strings.Contains(serverSetupScript, "ufw default allow outgoing") {
		t.Fatal("the firewall step no longer lets the server's own connections out")
	}
}

// The install line finds the PC's address on the fleet's networks, in the
// list's order, as PowerShell runs it.
func TestTheInstallLineFindsThePCsAddressOnTheFleetsNetworks(t *testing.T) {
	pwsh := pwshForTests(t)
	begin, end := strings.Index(installPs1, "  # networks begin"), strings.Index(installPs1, "  # networks end")
	if begin < 0 || end < begin {
		t.Fatal("install.ps1 has no networks block")
	}
	script := installPs1[begin:end] + `
$ips = @('192.168.1.20', '10.78.0.5', '100.101.2.3')
"a=$(Get-FleetAddress @('100.64.0.0/10') $ips)"
"b=$(Get-FleetAddress @('10.78.0.0/24') $ips)"
"c=$(Get-FleetAddress @('10.78.0.0/24', '100.64.0.0/10') $ips)"
"d=$(Get-FleetAddress @('100.64.0.0/10', '10.78.0.0/24') $ips)"
"e=$(Get-FleetAddress @('10.79.0.0/24') $ips)"
"f=$(Get-FleetAddress @('10.78.0.0/24') @('10.78.1.5', '10.77.0.5'))"
"g=$(Get-NetworksText @('100.64.0.0/10', '10.78.0.0/24'))"
`
	file := filepath.Join(t.TempDir(), "networks.ps1")
	if err := os.WriteFile(file, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := pwshRun(t, func() *exec.Cmd {
		cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", file)
		cmd.Env = append(os.Environ(), "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off")
		return cmd
	})
	want := "a=100.101.2.3\nb=10.78.0.5\nc=10.78.0.5\nd=100.101.2.3\ne=\nf=\ng=the tailnet (100.64.0.0/10) or the fleet's WireGuard network 10.78.0.0/24\n"
	if err != nil || string(out) != want {
		t.Fatalf("%v\n%s", err, out)
	}
	// The site writes the fleet's networks in; none is the tailnet's.
	nets, _ := parseFleetNetworks("100.64.0.0/10, 10.78.0.0/24")
	if ps := renderPowerShell("https://box.example:7346/install", "box", nil, nil, nets); !strings.Contains(ps, "$networks = @('100.64.0.0/10 10.78.0.0/24' -split ' '") {
		t.Fatal("install.ps1 does not carry the fleet's networks")
	}
	if ps := renderPowerShell("https://box.example:7346/install", "", nil, nil, nil, "solo"); !strings.Contains(ps, "$networks = @('' -split ' '") || !strings.Contains(ps, "if (-not $networks) { $networks = @('100.64.0.0/10') }") {
		t.Fatal("the solo line carries a network")
	}
}
