package main

import (
	"net/netip"
	"testing"
)

// The hub of a network is the interface here with an address in it,
// whatever lmice server setup --private named it; lmice0 when none has one.
func TestTheHubIsTheInterfaceWithAnAddressInItsNetwork(t *testing.T) {
	old := localInterfaceAddrs
	t.Cleanup(func() { localInterfaceAddrs = old })
	localInterfaceAddrs = func() []ifaceAddr {
		return []ifaceAddr{
			{name: "eth0", addr: netip.MustParseAddr("192.168.1.10")},
			{name: "corp-wg", addr: netip.MustParseAddr("172.20.0.1")},
			{name: "lmice0", addr: netip.MustParseAddr("10.78.0.1")},
		}
	}
	for network, want := range map[string]string{"172.20.0.0/24": "corp-wg", "10.78.0.0/24": "lmice0", "10.90.0.0/24": "lmice0"} {
		if got := hubInterfaceFor(netip.MustParsePrefix(network)); got != want {
			t.Errorf("%s: %s, want %s", network, got, want)
		}
	}
	// A name lmice server would refuse is never handed to it.
	localInterfaceAddrs = func() []ifaceAddr {
		return []ifaceAddr{{name: "bad;name", addr: netip.MustParseAddr("172.20.0.1")}}
	}
	if got := hubInterfaceFor(netip.MustParsePrefix("172.20.0.0/24")); got != "lmice0" {
		t.Errorf("an odd interface name was taken: %s", got)
	}
}

// lmice ports names a listener on any of the fleet's own WireGuard
// networks wireguard, in whatever range the fleet chose; the tailnet's
// stays tailnet, and every interface stays every interface.
func TestPortsNameEveryNetworkOfTheFleet(t *testing.T) {
	nets, err := parseFleetNetworks("100.64.0.0/10, 172.20.0.0/24, 192.168.50.0/24")
	if err != nil {
		t.Fatal(err)
	}
	var ports []Port
	for _, a := range []string{"172.20.0.1", "192.168.50.1%corp", "192.168.1.5", "100.64.0.9", "0.0.0.0", "10.78.0.1"} {
		ports = append(ports, Port{Address: a, Reach: reach(a, "x")})
	}
	labelFleetNetworks(ports, nets)
	want := []string{"wireguard", "wireguard", "lan", "tailnet", "every interface", "wireguard"}
	for i, p := range ports {
		if p.Reach != want[i] {
			t.Errorf("%s: %s, want %s", p.Address, p.Reach, want[i])
		}
	}
}
