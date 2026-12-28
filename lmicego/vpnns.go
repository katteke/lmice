// lmice vpn's namespaced VPNs: a named network namespace (ip netns) that
// holds a VPN for some programs only, a P2P client say, read as a row of
// its own beside the device's. vpn-probe.sh reads it through /proc/PID/net
// of a process in it, which needs no root: its routes, its links' received
// bytes, the units joined to it, and the port a NAT-PMP unit among them
// logged. A WireGuard link's handshake needs root in the namespace (sudo
// -n), read only where it is there. Every name (namespace, tunnel, unit)
// is discovered: the tunnel is the link of a default route without a
// gateway (a point-to-point link), and a route with a gateway that does
// not go through it leads out another way: the row is broken (exit 4,
// Attention).
package main

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// vpnNS is one namespace as the probe read it.
type vpnNS struct {
	Units  []string
	Routes []vpnNSRoute
	// Read: its routes were read (a process in it was found).
	Read bool
	RX   map[string]int64
	// Handshake: each WireGuard link's newest handshake, seconds ago
	// (root only); WG: its WireGuard links (root only).
	Handshake map[string]int
	WG        []string
	// NatPMP is the unit whose name says NAT-PMP; Port the port it last
	// logged, PortAge how long ago (s); FailedAge how long ago it last
	// logged a failure (-1: none in its last lines).
	NatPMP             string
	Port               string
	PortAge, FailedAge int
}

// vpnNSRoute is one route of a namespace: its link, the network it
// reaches (prefix), and its gateway ("" for none: on the link itself).
type vpnNSRoute struct {
	Iface, Dest, Gateway string
	Bits                 int
}

func (r vpnNSRoute) String() string {
	s := r.Dest
	if s == "0.0.0.0/0" {
		s = "default"
	}
	if r.Gateway != "" {
		s += " via " + r.Gateway
	}
	return s + " dev " + r.Iface
}

// parseNS takes a namespace's lines of the probe (ns=, ns_*_NS=); false
// for any other key.
func (p *vpnProbe) parseNS(key, value string) bool {
	if key == "ns" {
		if value != "" && p.NS[value] == nil {
			p.NS[value] = &vpnNS{RX: map[string]int64{}, Handshake: map[string]int{}, PortAge: -1, FailedAge: -1}
			p.NSOrder = append(p.NSOrder, value)
		}
		return true
	}
	if !strings.HasPrefix(key, "ns_") {
		return false
	}
	for _, prefix := range []string{"ns_unit_", "ns_route6_", "ns_route_", "ns_rx_", "ns_handshake_", "ns_wg_", "ns_natpmp_", "ns_port_failed_", "ns_port_"} {
		name, ok := strings.CutPrefix(key, prefix)
		if !ok {
			continue
		}
		ns := p.NS[name]
		if ns == nil {
			return true
		}
		f := strings.Fields(value)
		switch prefix {
		case "ns_unit_":
			ns.Units = append(ns.Units, value)
		case "ns_route_":
			ns.Read = true
			if r, ok := parseRoute4(f); ok {
				ns.Routes = append(ns.Routes, r)
			}
		case "ns_route6_":
			ns.Read = true
			if r, ok := parseRoute6(f); ok {
				ns.Routes = append(ns.Routes, r)
			}
		case "ns_rx_":
			if len(f) == 2 {
				if n, err := strconv.ParseInt(f[1], 10, 64); err == nil {
					ns.RX[f[0]] = n
				}
			}
		case "ns_handshake_":
			if len(f) == 2 {
				if n, err := strconv.Atoi(f[1]); err == nil {
					ns.Handshake[f[0]] = n
				}
			}
		case "ns_wg_":
			ns.WG = append(ns.WG, value)
		case "ns_natpmp_":
			ns.NatPMP = value
		case "ns_port_failed_":
			if n, err := strconv.Atoi(value); err == nil {
				ns.FailedAge = n
			}
		case "ns_port_":
			if len(f) == 2 {
				if n, err := strconv.Atoi(f[1]); err == nil {
					ns.Port, ns.PortAge = f[0], n
				}
			}
		}
		return true
	}
	return false
}

// parseRoute4 reads one route of /proc/net/route: IFACE DEST GATEWAY FLAGS
// MASK, the addresses in the kernel's hex (little-endian).
func parseRoute4(f []string) (vpnNSRoute, bool) {
	if len(f) != 5 {
		return vpnNSRoute{}, false
	}
	addr := func(h string) (netip.Addr, bool) {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != 4 {
			return netip.Addr{}, false
		}
		return netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]}), true
	}
	dest, ok1 := addr(f[1])
	gw, ok2 := addr(f[2])
	mask, ok3 := addr(f[4])
	flags, err := strconv.ParseUint(f[3], 16, 32)
	if !ok1 || !ok2 || !ok3 || err != nil {
		return vpnNSRoute{}, false
	}
	bits := 0
	for _, b := range mask.AsSlice() {
		for ; b != 0; b <<= 1 {
			bits++
		}
	}
	r := vpnNSRoute{Iface: f[0], Bits: bits, Dest: netip.PrefixFrom(dest, bits).String()}
	if flags&0x2 != 0 && gw.IsValid() && !gw.IsUnspecified() {
		r.Gateway = gw.String()
	}
	return r, true
}

// parseRoute6 reads one route of /proc/net/ipv6_route as the probe gives
// it: IFACE DEST/LEN NEXTHOP, in hex.
func parseRoute6(f []string) (vpnNSRoute, bool) {
	if len(f) != 3 {
		return vpnNSRoute{}, false
	}
	addr := func(h string) (netip.Addr, bool) {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != 16 {
			return netip.Addr{}, false
		}
		return netip.AddrFrom16([16]byte(b)), true
	}
	d, l, _ := strings.Cut(f[1], "/")
	dest, ok1 := addr(d)
	gw, ok2 := addr(f[2])
	bits, err := strconv.ParseUint(l, 16, 8)
	if !ok1 || !ok2 || err != nil || bits > 128 {
		return vpnNSRoute{}, false
	}
	r := vpnNSRoute{Iface: f[0], Bits: int(bits), Dest: netip.PrefixFrom(dest, int(bits)).String()}
	if !gw.IsUnspecified() {
		r.Gateway = gw.String()
	}
	return r, true
}

// judgeVPNNamespaces are a device's namespaced VPNs, one row each: a
// namespace with a tunnel (a default route without a gateway, or a
// WireGuard link root saw). A namespace with neither is no VPN and gets
// no row; one whose routes could not be read gets a row that says so.
func judgeVPNNamespaces(device string, p vpnProbe) []vpnRow {
	var rows []vpnRow
	for _, name := range p.NSOrder {
		if row, ok := judgeVPNNamespace(device, name, p.NS[name]); ok {
			rows = append(rows, row)
		}
	}
	return rows
}

func judgeVPNNamespace(device, name string, ns *vpnNS) (vpnRow, bool) {
	row := vpnRow{Device: device, OS: "Linux", Namespace: name, Units: ns.Units}
	if !ns.Read {
		row.Status = "n/a"
		row.Detail = "its routes were not read: no running unit is joined to it (NetworkNamespacePath) and lmice-netns.service named no process in it"
		return row, true
	}
	var tunnels, links []string
	for _, r := range ns.Routes {
		if s := r.String(); !slices.Contains(row.Routes, s) {
			row.Routes = append(row.Routes, s)
		}
		if r.Bits <= 1 && r.Gateway == "" && !slices.Contains(tunnels, r.Iface) {
			tunnels = append(tunnels, r.Iface)
		}
	}
	for _, l := range ns.WG {
		if !slices.Contains(tunnels, l) {
			tunnels = append(tunnels, l)
		}
	}
	if len(tunnels) == 0 {
		return vpnRow{}, false
	}
	row.Interface = tunnels[0]
	route := vpnCheck{Name: "route", State: "ok"}
	var leaks []string
	carries := false
	for _, r := range ns.Routes {
		switch {
		case slices.Contains(tunnels, r.Iface):
			carries = carries || r.Bits <= 1
		case r.Gateway != "" || r.Bits <= 1:
			leaks = append(leaks, r.String())
		default:
			if !slices.Contains(links, r.Iface) {
				links = append(links, r.Iface)
			}
		}
	}
	switch {
	case len(leaks) > 0:
		route.State, route.Detail = "broken", "a route leads out other than through "+strings.Join(tunnels, ", ")+": "+strings.Join(leaks, "; ")
	case !carries:
		route.State, route.Detail = "broken", "no default route through "+strings.Join(tunnels, ", ")+": nothing in the namespace reaches the internet"
	default:
		route.Detail = "the only way out is " + strings.Join(tunnels, ", ")
		if len(links) == 1 {
			route.Detail += "; " + links[0] + " reaches only its own network (no gateway)"
		} else if len(links) > 1 {
			route.Detail += "; " + strings.Join(links, ", ") + " reach only their own networks (no gateway)"
		}
	}
	checks := []vpnCheck{route}
	hs := vpnCheck{Name: "handshake"}
	switch age, ok := ns.Handshake[row.Interface]; {
	case ok && age > vpnHandshake:
		hs.State, hs.Detail = "broken", fmt.Sprintf("the last handshake on %s was %d s ago: its server does not answer now", row.Interface, age)
	case ok:
		hs.State, hs.Detail = "ok", fmt.Sprintf("%s's server answered %d s ago", row.Interface, age)
	case len(ns.WG) > 0:
		hs.State, hs.Detail = "broken", "no handshake on "+row.Interface+": its server does not answer, or the config's key is not one it knows"
	default:
		hs.State, hs.Detail = "unknown", "reading it needs root in the namespace (sudo -n)"
		if rx, ok := ns.RX[row.Interface]; ok {
			hs.Detail += fmt.Sprintf("; %s has received %s since it was made", row.Interface, humanBytes(rx))
		}
	}
	checks = append(checks, hs)
	if ns.NatPMP != "" {
		pc := vpnCheck{Name: "port", State: "unknown"}
		switch {
		case ns.Port != "":
			pc.State, pc.Detail = "ok", fmt.Sprintf("%s (%s logged it %s)", ns.Port, ns.NatPMP, ago(0, uint64(ns.PortAge)))
			row.ForwardedPort = ns.Port
			if ns.FailedAge >= 0 && ns.FailedAge < ns.PortAge {
				pc.State = "unknown"
				pc.Detail += fmt.Sprintf("; it logged a failure %s, after that", ago(0, uint64(ns.FailedAge)))
			}
		default:
			pc.Detail = ns.NatPMP + " logged no port in its last lines"
			if ns.FailedAge >= 0 {
				pc.Detail += fmt.Sprintf("; its last failure %s", ago(0, uint64(ns.FailedAge)))
			}
		}
		checks = append(checks, pc)
	}
	row.Checks = checks
	row.Status, row.Detail = "on", "only "+strings.Join(tunnels, ", ")+" leads out"
	if vpnAnyBroken(checks) {
		row.Status, row.Detail = "broken", route.Detail
		if route.State == "ok" {
			row.Detail = hs.Detail
		}
	}
	return row, true
}
