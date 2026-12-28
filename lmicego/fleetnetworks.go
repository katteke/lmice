package main

// The fleet's own networks: where its devices and the PCs that reach it
// have their addresses, so the only addresses an install line, lmice fleet
// reach, lmice fleet asked and Windows' SSH firewall take a machine from.
//
//	[fleet]
//	networks = "100.64.0.0/10, 10.78.0.0/24"
//
// The fleet file's [fleet] networks owns the list (one owner: every lmice of
// the fleet reads that file, the install site renders it into its scripts,
// and a fleet may have no WireGuard hub of its own, or one on a server that
// is not its controller); absent, it is Tailscale's 100.64.0.0/10 alone, so
// a fleet that never set it is as before. Each entry is a private IPv4
// network from /8 to /30 (serverPrivateRanges): 100.64.0.0/10 itself is the
// tailnet (Tailscale's IPv6 range, fd7a:115c:a1e0::/48, comes with it), and
// any other one is a WireGuard network of the fleet's own, such as the one
// lmice server setup --private lmice0 makes (10.78.0.0/24 by default), whose
// hub knows which member holds an address.
//
// Not the hub's file: that is one server's, root's only (0600 under
// /etc/wireguard), and says nothing of a fleet that reaches its devices over
// Tailscale; the fleet file is what the install site, micedale and every
// command here already read.

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"linuxmice/lmicego/internal/platform"
)

var (
	// tailnetPrefix is Tailscale's IPv4 range, tailnetPrefix6 its IPv6 one.
	tailnetPrefix  = netip.MustParsePrefix("100.64.0.0/10")
	tailnetPrefix6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// parseFleetNetworks reads [fleet] networks ("" is the tailnet alone):
// private IPv4 networks from /8 to /30, separated by commas or spaces,
// written as their network address.
func parseFleetNetworks(text string) ([]netip.Prefix, error) {
	words := strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
	if len(words) == 0 {
		return []netip.Prefix{tailnetPrefix}, nil
	}
	var out []netip.Prefix
	for _, w := range words {
		p, err := netip.ParsePrefix(w)
		if err != nil || !p.Addr().Is4() || p.Bits() < 8 || p.Bits() > 30 || p.Masked() != p || !serverInPrivateRange(p) {
			return nil, fmt.Errorf("the fleet file's [fleet] networks: %q is not a private IPv4 network from /8 to /30 written as its network address (in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or 100.64.0.0/10, such as 100.64.0.0/10 for the tailnet or 10.78.0.0/24 for lmice server's WireGuard)", w)
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out, nil
}

// fleetNetworks is the fleet file's list (a variable: a test sets its own).
var fleetNetworks = func() ([]netip.Prefix, error) {
	return parseFleetNetworks(fleetSettings()["networks"])
}

// fleetNetworksHere is the fleet file's list and the network of this
// machine's own WireGuard interface (lmice server's, serverWGIface): a head
// whose fleet file never listed the network its hub made still knows its
// members' logins as the fleet's own, and a PC its tunnel to the head.
func fleetNetworksHere() ([]netip.Prefix, error) {
	nets, err := fleetNetworks()
	if err != nil {
		return nil, err
	}
	for _, p := range ownWireGuardNetworks() {
		if !slices.Contains(nets, p) {
			nets = append(nets, p)
		}
	}
	return nets, nil
}

// ownWireGuardNetworks are the networks of this machine's interface
// serverWGIface, each a private IPv4 network from /8 to /30 as [fleet]
// networks takes them (a member's /32 address names none). A variable: a
// test never reads the machine's own.
var ownWireGuardNetworks = func() []netip.Prefix {
	i, err := net.InterfaceByName(serverWGIface)
	if err != nil {
		return nil
	}
	addrs, err := i.Addrs()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		bits, size := n.Mask.Size()
		if !ok || !ip.Unmap().Is4() {
			continue
		}
		if size == 128 {
			bits -= 96
		}
		p := netip.PrefixFrom(ip.Unmap(), bits).Masked()
		if p.Bits() >= 8 && p.Bits() <= 30 && serverInPrivateRange(p) && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// fleetNetworkOf is the listed network that holds ip, if any.
func fleetNetworkOf(nets []netip.Prefix, ip net.IP) (netip.Prefix, bool) {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	for _, p := range nets {
		if p.Contains(a) || (p == tailnetPrefix && tailnetPrefix6.Contains(a)) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// networksText names the list for a message: "the tailnet (100.64.0.0/10
// or fd7a:115c:a1e0::/48)", "the fleet's WireGuard network 10.78.0.0/24".
func networksText(nets []netip.Prefix) string {
	var parts []string
	for _, p := range nets {
		if p == tailnetPrefix {
			parts = append(parts, "the tailnet ("+tailnetPrefix.String()+" or "+tailnetPrefix6.String()+")")
		} else {
			parts = append(parts, "the fleet's WireGuard network "+p.String())
		}
	}
	return strings.Join(parts, " or ")
}

// networksList is the list as the scripts take it: the networks separated
// by spaces.
func networksList(nets []netip.Prefix) string {
	words := make([]string, len(nets))
	for i, p := range nets {
		words[i] = p.String()
	}
	return strings.Join(words, " ")
}

// networkMachine names the machine that has an address of the fleet's
// networks now: on the tailnet, the machine Tailscale names (tailscale
// whois); on a WireGuard network of the fleet's, the member of this
// machine's own hub for it (lmice server members' list, on the interface
// here with an address in that network) that holds it, as
// WireGuard takes from each member its own address only.
func networkMachine(nets []netip.Prefix, address string) (string, error) {
	ip := net.ParseIP(address)
	p, ok := fleetNetworkOf(nets, ip)
	switch {
	case !ok:
		return "", fmt.Errorf("%s is in none of the fleet's networks (%s)", address, networksText(nets))
	case p == tailnetPrefix:
		return tailnetWhois(address)
	}
	return hubMemberAt(p, address)
}

// hubMemberAt is the member of this machine's WireGuard hub for the
// network p that holds address: the hub is the interface here with an
// address in p (lmice server setup --private IFACE may name it anything;
// lmice0, its default, when no interface here is in p), its member list
// read as lmice server members reads it (a variable: a test never reads a
// hub).
var hubMemberAt = func(p netip.Prefix, address string) (string, error) {
	this, machines, err := loadMachines()
	if err != nil {
		return "", err
	}
	m, err := findMachine(machines, platform.DeviceName(this))
	if err != nil {
		return "", err
	}
	iface := hubInterfaceFor(p)
	f, err := serverMembersRead(m, this, iface, true)
	if err != nil {
		return "", fmt.Errorf("%s is in the fleet's WireGuard network %s, and this machine's hub (%s) could not be read: %w", address, p, iface, err)
	}
	name, err := memberAt(f.hub, p, address)
	if err != nil {
		return "", fmt.Errorf("%w (the hub read: %s)", err, iface)
	}
	return name, nil
}

// hubIfacePattern is an interface name lmice server takes (Linux's own
// limit: 15 characters).
var hubIfacePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

// hubInterfaceFor is the interface of this machine with an address in p,
// the hub of that WireGuard network; lmice0, lmice server's default, when
// none has one (its tunnel down: the read then says so).
func hubInterfaceFor(p netip.Prefix) string {
	for _, a := range localInterfaceAddrs() {
		if p.Contains(a.addr) && hubIfacePattern.MatchString(a.name) {
			return a.name
		}
	}
	return serverWGIface
}

// ifaceAddr is one IPv4 address of one of this machine's interfaces.
type ifaceAddr struct {
	name string
	addr netip.Addr
}

// localInterfaceAddrs are this machine's interfaces' IPv4 addresses (a
// variable: a test never reads the machine's own).
var localInterfaceAddrs = func() []ifaceAddr {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []ifaceAddr
	for _, i := range ifaces {
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap().Is4() {
					out = append(out, ifaceAddr{name: i.Name, addr: ip.Unmap()})
				}
			}
		}
	}
	return out
}

// memberAt is the member of hub that holds address, when the hub's network
// is p.
func memberAt(hub serverHub, p netip.Prefix, address string) (string, error) {
	if _, network, err := hub.hubAddr(); err != nil || network != p {
		return "", fmt.Errorf("%s is in the fleet's WireGuard network %s, and this machine's hub is not that network's", address, p)
	}
	for _, m := range hub.members {
		if m.Address == address {
			return m.Name, nil
		}
	}
	return "", fmt.Errorf("no member of the WireGuard network %s holds %s", p, address)
}
