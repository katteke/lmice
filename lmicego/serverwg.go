package main

// lmice server's own WireGuard network, for a server without Tailscale:
//
//	lmice server setup --private lmice0 [--network CIDR] [--port N] [-d D] -y
//	lmice server members [-d D] [-o json]
//	lmice server members add NAME --key PUBKEY [--admin] [--endpoint HOST] [-d D] -y
//	lmice server members add NAME --key PUBKEY --site [--lan CIDR] [--location WORD] [-d D] -y
//	lmice server members add NAME --key PUBKEY [--location WORD] [--only [HOST:]PROTO/PORT,...] [-d D] -y
//	lmice server members add NAME --phone [--admin | --location WORD] [--only [HOST:]PROTO/PORT,...] [--endpoint HOST] [-d D]
//	lmice server members move NAME --location WORD|none [-d D] -y
//	lmice server members remove NAME [-d D] -y
//
// The server is the hub: setup's wireguard step makes its key on it (never
// printed) and writes /etc/wireguard/lmice0.conf, and its firewall step lets
// in WireGuard's port as the only public one, SSH on lmice0 from admin
// members only, and every member to the server's other ports (on a hub with
// sites the admins alone). A member is a
// person (admin: SSH too) or a site, a device at a company's location whose
// services people reach from home, with the site's network behind it
// (--lan). Once a site is there the firewall step turns IP forwarding on
// for lmice0 to lmice0 only, with ufw's route rules: people reach the
// sites' networks, admins each site's own address (its SSH) too; a site
// starts no connection (it only answers); people
// never reach each other; nothing goes to or from the public interface (ufw
// refuses every other route, and nothing is masqueraded). A person's tunnel
// carries only the hub and the sites (split tunnel). A member makes its own
// key (WireGuard for Windows' "Add empty tunnel") or, for a phone, the
// server makes one in memory and shows it once as a QR code.
//
// Locations (ADR 0130): a site and a person may name a location (a plain
// word); once any site does, the hub keeps locations apart: a person
// reaches only its own location's sites, a person without a location none,
// an admin every site, and the route rules name each person's address
// (ufw's and the ICMP chain's alike). A hub whose sites name no location
// works as before: every person reaches every site.
//
// A person may be limited to named ports (--only tcp/PORT,udp/PORT), or to
// a port of one host (HOST:tcp/PORT, the host in a network of a site it
// reaches): its route rules name each port, one rule per site network (or
// host) and port; it reaches nothing else at a site and pings none (no
// ICMP rule); and the hub's route rules name each person's address, as on
// a hub with locations. The ports are kept in the member's line ("only
// tcp/21116 192.168.10.5:udp/21116").
//
// A site's own end is lmice server site there (serversite.go): add --site
// prints its one line in place of a tunnel's lines (no secret in it), with
// the head's fleet key (wg_head_key) for the site's read-only account.
//
// Extends lmice server setup; lmice net (Rust, a fleet's hub reached by SSH,
// no hub creation) is not extended in Go; the hub file is lmice net's
// format (net.rs: a "# NAME (how, DATE)" line above each [Peer], the key in
// IFACE.key loaded by PostUp, a removed member commented out), so a Linux
// controller's lmice net can read the same hub.

import (
	"bufio"
	"cmp"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/probe"
	"linuxmice/lmicego/lmiceroot"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// serverWGIface, serverWGNetwork and serverWGPort are the defaults:
	// lmice net's own network is 10.77.0.0/24, so a server's is 10.78.0.0/24.
	serverWGIface       = "lmice0"
	serverWGNetwork     = "10.78.0.0/24"
	serverWGPort        = 51820
	serverMembersSchema = "linuxmice.server-members.v1"
)

var (
	serverMemberName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,31}$`)
	// serverMemberRule: a member's ufw rule setup may hand ufw delete.
	serverMemberRule   = regexp.MustCompile(`^(route )?(allow|deny) in on [A-Za-z0-9_.-]+ [a-z0-9 ./]+$`)
	serverEndpointHost = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9.-]{0,252}|\[[0-9A-Fa-f:]{2,45}\])$`)
	// serverLocation: a location's word (--location), lower case.
	serverLocation = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	// serverPort: one port a person may be limited to (--only): PROTO/PORT
	// at every host of the site networks, or HOST:PROTO/PORT at one host.
	serverPort = regexp.MustCompile(`^(?:([0-9]{1,3}(?:\.[0-9]{1,3}){3}):)?(tcp|udp)/([1-9][0-9]{0,4})$`)
)

// validWGKey: a WireGuard public key, 32 bytes in base64 (44 characters
// ending in =).
func validWGKey(key string) bool {
	if len(key) != 44 || !strings.HasSuffix(key, "=") {
		return false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(key)
	return err == nil && len(b) == 32
}

// serverNetwork reads --network: a private IPv4 network (serverPrivateRanges)
// of /16 to /30; the hub is its first address.
func serverNetwork(cidr string) (netip.Prefix, netip.Addr, error) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil || !p.Addr().Is4() || p.Bits() < 16 || p.Bits() > 30 || !serverInPrivateRange(p) {
		return netip.Prefix{}, netip.Addr{}, cli.UsageError("--network is a private IPv4 network (in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or 100.64.0.0/10) from /16 to /30, such as " + serverWGNetwork)
	}
	p = p.Masked()
	return p, p.Addr().Next(), nil
}

// ServerMember is one member of a server's WireGuard network.
type ServerMember struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	// Role: admin (a person who reaches SSH too), person, or site (a device
	// at a company's location that people reach, LAN its network behind it).
	Role  string `json:"role"`
	Admin bool   `json:"admin"`
	LAN   string `json:"lan,omitempty"`
	// Location: the location a site is at or a person belongs to (ADR
	// 0130); an admin has none, as it reaches every site.
	Location string `json:"location,omitempty"`
	// Only: the ports a person is limited to at the sites it reaches
	// (tcp/PORT, udp/PORT); absent, every port.
	Only      []string `json:"only,omitempty"`
	PublicKey string   `json:"public_key"`
	// PresharedKey: its [Peer] in the hub's file has a preshared key
	// (WireGuard's post-quantum layer; the key itself is never read);
	// without root, from the members list's Preshared line, and absent when
	// the list was written before it had one (not known, never false).
	PresharedKey *bool `json:"preshared_key,omitempty"`
	// Reaches: what it may open connections to.
	Reaches []string `json:"reaches"`
	// Added is the date its line names.
	Added string `json:"added,omitempty"`
	// LastHandshake (RFC 3339) and SeenSecondsAgo: absent when it never
	// connected since the interface started.
	LastHandshake  string `json:"last_handshake,omitempty"`
	SeenSecondsAgo *int64 `json:"seen_seconds_ago,omitempty"`
	From           string `json:"from,omitempty"`
	ReceivedBytes  int64  `json:"received_bytes"`
	SentBytes      int64  `json:"sent_bytes"`
}

// serverHub is the hub's file as the script read it (without key lines),
// with what wg show says about each member now.
type serverHub struct {
	file, secret, tools, up bool
	unit                    string
	lines                   []string
	sum                     string
	address                 string // the hub's Address, 10.78.0.1/24
	port                    int
	publicKey               string
	members                 []ServerMember
	// removed are the addresses of members whose lines are commented out:
	// never handed out again, so an old log line names one device.
	// removedNames maps a removed member's name to its retired address(es).
	removed      []string
	removedNames map[string][]string
	publicAddr   string
	ipForward    string
	// rules: /etc/wireguard/IFACE.rules as it is (serverWGRules writes it);
	// rulesLive: the -A lines in its two chains now; fwdJump: FORWARD sends
	// ICMP from IFACE to lmice-forward.
	rules     []string
	rulesLive int
	fwdJump   bool
	// outJump: OUTPUT sends what leaves on IFACE to lmice-out. head: the
	// fleet's head's account (/etc/linuxmice/head, setup's head step), when
	// that account is here: the one process owner on the hub, root included,
	// that may open a connection to a site (its own SSH). conntrack: the
	// conntrack tool is here, which ends the open connections a changed rule
	// no longer allows.
	outJump bool
	head    string
	// headKey: the head's fleet key (its public half, "ssh-ed25519 KEY"),
	// which a site's read-only account lets in (lmice server site).
	headKey   string
	conntrack bool
	// list: the members list read without root (/etc/linuxmice/IFACE.members,
	// setup's head step), "" when the hub file itself was read.
	list string
	// endpoints: the Endpoint of each [Peer] that names one. A member's own
	// file names its hub's; a hub's file names none.
	endpoints []string
	// localNets: the server's own IPv4 networks (its addresses' and routes',
	// not IFACE's).
	localNets []serverNet
}

// serverNet is one of the server's own networks and its interface.
type serverNet struct {
	prefix netip.Prefix
	dev    string
}

// serverPrivateRanges are the networks a WireGuard network or a site's may
// be in: RFC 1918's and the shared 100.64.0.0/10. A public range routed
// into the tunnel would take the server's own traffic to it.
var serverPrivateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
}

func serverInPrivateRange(p netip.Prefix) bool {
	return slices.ContainsFunc(serverPrivateRanges, func(r netip.Prefix) bool { return r.Bits() <= p.Bits() && r.Contains(p.Addr()) })
}

// localOverlap is the server's own network that p overlaps, if any.
func (h serverHub) localOverlap(p netip.Prefix) (serverNet, bool) {
	for _, n := range h.localNets {
		if n.prefix.Overlaps(p) {
			return n, true
		}
	}
	return serverNet{}, false
}

// parseHubConf reads the hub's file as lmice net does: each [Peer]'s name is
// the first word of the comment line right above it; a member made admin
// says so first in its brackets: "# NAME (admin, lmice server members add,
// DATE)". A removed member's lines start with "# removed DATE: ".
func parseHubConf(lines []string) serverHub {
	h := serverHub{lines: lines}
	comment, section, removedName := "", "", ""
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(line, "# removed ") {
			removedName = ""
		}
		switch {
		case strings.HasPrefix(line, "# removed "):
			if _, rest, ok := strings.Cut(line, ": "); ok {
				rest = strings.TrimSpace(rest)
				if strings.HasPrefix(rest, "#") {
					if f := strings.Fields(strings.TrimPrefix(rest, "#")); len(f) > 0 {
						removedName = f[0]
					}
				} else if k, v, ok := strings.Cut(rest, "="); ok && strings.EqualFold(strings.TrimSpace(k), "AllowedIPs") {
					first, _, _ := strings.Cut(v, ",")
					addr := strings.TrimSuffix(strings.TrimSpace(first), "/32")
					h.removed = append(h.removed, addr)
					if removedName != "" && addr != "" {
						if h.removedNames == nil {
							h.removedNames = map[string][]string{}
						}
						if !slices.Contains(h.removedNames[removedName], addr) {
							h.removedNames[removedName] = append(h.removedNames[removedName], addr)
						}
						removedName = ""
					}
				}
			}
		case strings.HasPrefix(line, "#"):
			comment = strings.TrimSpace(strings.TrimPrefix(line, "#"))
		case strings.EqualFold(line, "[interface]"):
			section, comment = "interface", ""
		case strings.EqualFold(line, "[peer]"):
			section = "peer"
			m := ServerMember{Name: "unnamed", Role: "person"}
			if f := strings.Fields(comment); len(f) > 0 {
				m.Name = f[0]
			}
			if _, how, ok := strings.Cut(comment, "("); ok {
				how = strings.TrimSuffix(strings.TrimSpace(how), ")")
				parts := strings.Split(how, ",")
				switch strings.TrimSpace(parts[0]) {
				case "admin":
					m.Role, m.Admin = "admin", true
				case "site":
					m.Role = "site"
				}
				for _, part := range parts {
					if w, ok := strings.CutPrefix(strings.TrimSpace(part), "location "); ok && serverLocation.MatchString(w) {
						m.Location = w
					}
					if w, ok := strings.CutPrefix(strings.TrimSpace(part), "only "); ok {
						// Ports that cannot be read limit the person to none,
						// never to every one.
						m.Only, _ = serverPorts(strings.Fields(w))
						if m.Only == nil {
							m.Only = []string{}
						}
					}
				}
				if last := strings.TrimSpace(parts[len(parts)-1]); len(last) == 10 && last[4] == '-' {
					m.Added = last
				}
			}
			h.members = append(h.members, m)
			comment = ""
		default:
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			k, v = strings.TrimSpace(k), strings.TrimSpace(v)
			switch {
			case section == "interface" && strings.EqualFold(k, "Address"):
				h.address = v
			case section == "interface" && strings.EqualFold(k, "ListenPort"):
				h.port, _ = strconv.Atoi(v)
			case section == "peer" && strings.EqualFold(k, "PublicKey"):
				h.members[len(h.members)-1].PublicKey = v
			case section == "peer" && strings.EqualFold(k, "Preshared"):
				// The members list's own line (members_list_awk): whether
				// the peer has a preshared key, never the key; a hub's file
				// has none, and root's read decides there (server.go).
				has := strings.EqualFold(v, "yes")
				h.members[len(h.members)-1].PresharedKey = &has
			case section == "peer" && strings.EqualFold(k, "Endpoint"):
				h.endpoints = append(h.endpoints, v)
			case section == "peer" && strings.EqualFold(k, "AllowedIPs"):
				// The member's /32 first, then a site's network.
				m := &h.members[len(h.members)-1]
				ips := strings.Split(v, ",")
				m.Address = strings.TrimSuffix(strings.TrimSpace(ips[0]), "/32")
				var lans []string
				for _, ip := range ips[1:] {
					lans = append(lans, strings.TrimSpace(ip))
				}
				m.LAN = strings.Join(lans, ", ")
			}
		}
	}
	for i := range h.members {
		h.members[i].Reaches = h.reaches(h.members[i])
	}
	return h
}

// sites are the members at a company's location; siteNets each site's
// address (/32) and network, which people reach through the hub.
func (h serverHub) sites() []ServerMember {
	return slices.DeleteFunc(slices.Clone(h.members), func(m ServerMember) bool { return m.Role != "site" })
}

func (h serverHub) siteNets() []string {
	var out []string
	for _, s := range h.sites() {
		out = append(out, siteNetsOf(s)...)
	}
	return out
}

// siteNetsOf is one site's address (/32) and network.
func siteNetsOf(s ServerMember) []string {
	out := []string{s.Address + "/32"}
	if s.LAN != "" {
		out = append(out, strings.Split(s.LAN, ", ")...)
	}
	return out
}

// located: a site names a location, so the hub keeps locations apart.
func (h serverHub) located() bool {
	return slices.ContainsFunc(h.members, func(m ServerMember) bool { return m.Role == "site" && m.Location != "" })
}

// perPerson: the route rules name each person's address, as the hub keeps
// locations apart or limits a person to named ports.
func (h serverHub) perPerson() bool {
	return h.located() || slices.ContainsFunc(h.members, func(m ServerMember) bool { return m.Role != "site" && m.Only != nil })
}

// serverPorts reads --only's ports: tcp/PORT or udp/PORT (every host of
// the site networks the person reaches) or HOST:tcp/PORT (that IPv4 host
// alone), the port 1 to 65535, 1 to 16 of them, each once, in the order
// given. Whether a host lies in a site network the person reaches is the
// hub's to say (onlyHostsHeld).
func serverPorts(words []string) ([]string, error) {
	out := []string{}
	for _, w := range words {
		m := serverPort.FindStringSubmatch(w)
		if m == nil {
			return nil, cli.UsageError(fmt.Sprintf("--only %q: each port is tcp/PORT or udp/PORT, or HOST:tcp/PORT for one host of a site's network, such as tcp/21116 or 192.168.10.5:tcp/21116", w))
		}
		if a, err := netip.ParseAddr(m[1]); m[1] != "" && (err != nil || !a.Is4() || a.String() != m[1]) {
			return nil, cli.UsageError(fmt.Sprintf("--only %q: the host is an IPv4 address, such as 192.168.10.5", w))
		}
		if n, _ := strconv.Atoi(m[3]); n > 65535 {
			return nil, cli.UsageError(fmt.Sprintf("--only %q: a port is 1 to 65535", w))
		}
		if !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	if len(out) == 0 || len(out) > 16 {
		return nil, cli.UsageError("--only names 1 to 16 ports, comma-separated: tcp/PORT, udp/PORT or HOST:tcp/PORT")
	}
	return out, nil
}

// serverOnlySplit splits one --only entry into its host ("" for every
// host of the site networks) and its port (tcp/PORT, udp/PORT).
func serverOnlySplit(e string) (host, port string) {
	if h, p, ok := strings.Cut(e, ":"); ok {
		return h, p
	}
	return "", e
}

// siteLANs are a site's networks behind it, without its own address.
func siteLANs(s ServerMember) []string {
	if s.LAN == "" {
		return nil
	}
	return strings.Split(s.LAN, ", ")
}

// siteTargets are what a member's route rules to a site name: an admin's
// the site's own address (its SSH) and its networks; a person's the
// networks alone, never the site's own address.
func siteTargets(m, s ServerMember) []string {
	if m.Admin {
		return siteNetsOf(s)
	}
	return siteLANs(s)
}

// onlyHostsHeld: each host a limited person's --only names lies in a
// network of a site it reaches.
func (h serverHub) onlyHostsHeld(m ServerMember) error {
	var nets []string
	var prefixes []netip.Prefix
	for _, s := range h.reachable(m) {
		for _, n := range siteLANs(s) {
			nets = append(nets, s.Name+" "+n)
			if p, err := netip.ParsePrefix(n); err == nil {
				prefixes = append(prefixes, p)
			}
		}
	}
	for _, e := range m.Only {
		host, _ := serverOnlySplit(e)
		a, err := netip.ParseAddr(host)
		if host == "" || (err == nil && slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(a) })) {
			continue
		}
		return cli.UsageError(fmt.Sprintf("--only %s: %s is in no network of a site %s reaches (%s)", e, host, m.Name, cmp.Or(strings.Join(nets, ", "), "none")))
	}
	return nil
}

// onlyCovers: one of a limited person's --only entries gives it dst (an
// address or network) at the site s on proto/port: a port-only entry any
// part of the site's networks, a host entry that host alone.
func onlyCovers(m, s ServerMember, dst netip.Prefix, proto, port string) bool {
	for _, e := range m.Only {
		host, p := serverOnlySplit(e)
		if p != proto+"/"+port {
			continue
		}
		if host != "" {
			if a, err := netip.ParseAddr(host); err == nil && dst.Bits() == 32 && dst.Addr() == a {
				return true
			}
			continue
		}
		for _, n := range siteLANs(s) {
			if q, err := netip.ParsePrefix(n); err == nil && q.Bits() <= dst.Bits() && q.Contains(dst.Addr()) {
				return true
			}
		}
	}
	return false
}

// reachable are the sites a member may open connections to: none for a
// site; every site for an admin, and for everyone on a hub whose sites name
// no location; else those of the person's own location (none without one).
func (h serverHub) reachable(m ServerMember) []ServerMember {
	if m.Role == "site" {
		return nil
	}
	if m.Admin || !h.located() {
		return h.sites()
	}
	return slices.DeleteFunc(h.sites(), func(s ServerMember) bool { return m.Location == "" || s.Location != m.Location })
}

// reaches says what a member may open connections to.
func (h serverHub) reaches(m ServerMember) []string {
	if m.Role == "site" {
		return []string{"nothing: it answers people"}
	}
	out := []string{"the server's services"}
	switch {
	case m.Admin:
		out[0] = "the server's services and SSH"
	case len(h.sites()) > 0:
		// On a hub with sites, people reach the sites alone.
		out[0] = "not the server's own ports"
	}
	for _, s := range h.reachable(m) {
		var t []string
		for _, n := range siteTargets(m, s) {
			t = append(t, ufwNet(n))
		}
		if len(t) > 0 {
			out = append(out, s.Name+" ("+strings.Join(t, ", ")+")")
		}
	}
	if m.Only != nil && len(out) > 1 {
		out = append(out, "at those sites only "+cmp.Or(strings.Join(m.Only, ", "), "no port"))
	}
	if !m.Admin && h.located() && len(out) == 1 {
		if m.Location == "" {
			out = append(out, "no site (it has no location)")
		} else {
			out = append(out, "no site (none at "+m.Location+")")
		}
	}
	return out
}

// allowedFor is a person's AllowedIPs: the hub and the sites it reaches,
// so only the company's traffic goes through the tunnel, and only its own
// location's: a site's own address for an admin, its networks for anyone
// (siteTargets).
func (h serverHub) allowedFor(m ServerMember) string {
	hub, _, _ := h.hubAddr()
	nets := []string{hub.String() + "/32"}
	for _, s := range h.reachable(m) {
		nets = append(nets, siteTargets(m, s)...)
	}
	return strings.Join(nets, ", ")
}

// serverRoute is one route rule that lets a member reach a site's address
// or network through the hub: from a person's address when the hub keeps
// locations apart or limits a person (perPerson), from anyone on the hub's
// interface when it does neither; port (tcp/PORT, udp/PORT) for a person
// limited to named ports.
type serverRoute struct {
	from, to, who, site, port string
}

// rule is the route as ufw show added prints it, with "ufw ".
func (r serverRoute) rule(iface string) string {
	return fmt.Sprintf("ufw route allow in on %s out on %s %s", iface, iface, r.words())
}

// words are what the setup script hands ufw after "route allow in on IFACE
// out on IFACE": "to N" or "from A to N", then "port P proto tcp|udp" for
// a limited person.
func (r serverRoute) words() string {
	w := "to " + ufwNet(r.to)
	if r.from != "" {
		w = "from " + r.from + " " + w
	}
	if proto, port, ok := strings.Cut(r.port, "/"); ok {
		w += " port " + port + " proto " + proto
	}
	return w
}

// routes are the route rules the hub's firewall holds. A site's own address
// (its SSH) is the admins' alone: one rule per admin and site. Its networks:
// one rule each from anyone on a hub without locations or limited people;
// else one per person and site network it reaches (admins first, then the
// others in the file's order), and per port for a limited person, a host
// it names (HOST:tcp/PORT) as that host alone.
func (h serverHub) routes() []serverRoute {
	var out []serverRoute
	if !h.perPerson() {
		for _, s := range h.sites() {
			for _, a := range h.admins() {
				out = append(out, serverRoute{from: a.Address, to: s.Address + "/32", who: a.Name, site: s.Name})
			}
			for _, n := range siteLANs(s) {
				out = append(out, serverRoute{to: n, who: "people", site: s.Name})
			}
		}
		return out
	}
	people := slices.DeleteFunc(slices.Clone(h.members), func(m ServerMember) bool { return m.Role == "site" })
	slices.SortStableFunc(people, func(a, b ServerMember) int {
		switch {
		case a.Admin == b.Admin:
			return 0
		case a.Admin:
			return -1
		}
		return 1
	})
	for _, m := range people {
		for _, s := range h.reachable(m) {
			for _, n := range siteTargets(m, s) {
				if m.Only == nil {
					out = append(out, serverRoute{from: m.Address, to: n, who: m.Name, site: s.Name})
				}
				lan, _ := netip.ParsePrefix(n)
				for _, e := range m.Only {
					host, p := serverOnlySplit(e)
					to := n
					if host != "" {
						a, err := netip.ParseAddr(host)
						if err != nil || !lan.Contains(a) {
							continue
						}
						to = host + "/32"
					}
					out = append(out, serverRoute{from: m.Address, to: to, who: m.Name, site: s.Name, port: p})
				}
			}
		}
	}
	return out
}

// serverLAN reads --lan: a private IPv4 network behind a site
// (serverPrivateRanges: a public one would be routed into the tunnel at the
// next start and could take the server's own way in with it), never the
// WireGuard network's, another site's or one of the server's own (its
// addresses, its routes: the provider's network, Docker's).
func serverLAN(h serverHub, cidr string) (string, error) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil || !p.Addr().Is4() || p.Bits() > 32 {
		return "", cli.UsageError("--lan is the IPv4 network behind the site, such as 192.168.10.0/24")
	}
	p = p.Masked()
	if !serverInPrivateRange(p) {
		return "", cli.UsageError("--lan " + p.String() + " is not a private network: a site's network is in 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16")
	}
	if serverPrivateRanges[3].Contains(p.Addr()) {
		return "", cli.UsageError("--lan " + p.String() + " is in 100.64.0.0/10, Tailscale's range: a person's device that also runs Tailscale sends it there, not to the site")
	}
	_, network, err := h.hubAddr()
	if err != nil {
		return "", err
	}
	if p.Overlaps(network) {
		return "", fmt.Errorf("--lan %s overlaps the WireGuard network %s", p, network)
	}
	if n, ok := h.localOverlap(p); ok {
		return "", fmt.Errorf("--lan %s overlaps the server's own network %s (on %s): the server would lose its way to it", p, n.prefix, cmp.Or(n.dev, "?"))
	}
	for _, s := range h.sites() {
		for _, other := range strings.Split(s.LAN, ", ") {
			if o, err := netip.ParsePrefix(other); err == nil && o.Overlaps(p) {
				return "", fmt.Errorf("--lan %s overlaps %s's network %s", p, s.Name, o)
			}
		}
	}
	return p.String(), nil
}

// withLive adds wg show's dump lines (KEY|ENDPOINT|ALLOWED|HANDSHAKE|RX|TX)
// to the members, at now (seconds).
func (h *serverHub) withLive(live []string, now int64) {
	for _, line := range live {
		p := strings.Split(line, "|")
		if len(p) < 6 {
			continue
		}
		for i := range h.members {
			m := &h.members[i]
			if m.PublicKey != p[0] {
				continue
			}
			m.ReceivedBytes, _ = strconv.ParseInt(p[4], 10, 64)
			m.SentBytes, _ = strconv.ParseInt(p[5], 10, 64)
			if hs, _ := strconv.ParseInt(p[3], 10, 64); hs > 0 && now >= hs {
				ago := now - hs
				m.SeenSecondsAgo = &ago
				m.LastHandshake = time.Unix(hs, 0).UTC().Format(time.RFC3339)
				if host, _, ok := strings.Cut(p[1], ":"); ok && p[1] != "(none)" {
					m.From = host
					if ap, err := netip.ParseAddrPort(p[1]); err == nil {
						m.From = ap.Addr().String()
					}
				}
			}
		}
	}
}

func (h serverHub) admins() []ServerMember {
	var out []ServerMember
	for _, m := range h.members {
		if m.Admin {
			out = append(out, m)
		}
	}
	return out
}

func (h serverHub) member(name string) (ServerMember, bool) {
	for _, m := range h.members {
		if m.Name == name {
			return m, true
		}
	}
	return ServerMember{}, false
}

// retiredAddresses returns the previously retired address(es) of a removed
// member of this name, in file order.
func (h serverHub) retiredAddresses(name string) []string {
	return h.removedNames[name]
}

// serverRetiredAddressNote explains that a re-added member received a new
// address because its old one stays retired in the hub file.
func serverRetiredAddressNote(name, role, address string, retired []string) string {
	if len(retired) == 0 {
		return ""
	}
	prev := strings.Join(retired, ", ")
	if role == "site" {
		return fmt.Sprintf("note: previous address %s for %s is retired (never reused); new address is %s — run the updated site line (--address %s / Address = %s/32) on %s", prev, name, address, address, address, name)
	}
	return fmt.Sprintf("note: previous address %s for %s is retired (never reused); new address is %s — update Address = %s/32 on %s's tunnel", prev, name, address, address, name)
}

// hubNetwork is the WireGuard network as text (10.78.0.0/24).
func hubNetwork(h serverHub) string {
	_, network, err := h.hubAddr()
	if err != nil {
		return h.address
	}
	return network.String()
}

// hubAddr is the hub's own address, without its prefix.
func (h serverHub) hubAddr() (netip.Addr, netip.Prefix, error) {
	p, err := netip.ParsePrefix(h.address)
	if err != nil || !p.Addr().Is4() {
		return netip.Addr{}, netip.Prefix{}, fmt.Errorf("the hub's file names no IPv4 Address (%q)", h.address)
	}
	return p.Addr(), p.Masked(), nil
}

// nextFree is the first address of the network no member, removed member or
// the hub holds.
func (h serverHub) nextFree() (string, error) {
	hub, network, err := h.hubAddr()
	if err != nil {
		return "", err
	}
	taken := map[string]bool{hub.String(): true}
	for _, m := range h.members {
		taken[m.Address] = true
	}
	for _, a := range h.removed {
		taken[a] = true
	}
	for a := network.Addr().Next(); network.Contains(a); a = a.Next() {
		if !network.Contains(a.Next()) {
			break // the broadcast address
		}
		if !taken[a.String()] {
			return a.String(), nil
		}
	}
	return "", fmt.Errorf("no free address left in %s", network)
}

// endpoint is where members reach the hub: --endpoint, else the server's own
// address its default route leaves from, with the hub's port.
func (h serverHub) endpoint(host string) (string, error) {
	if host == "" {
		host = h.publicAddr
	}
	if host == "" {
		return "", errors.New("the server's public address is not known (no default route): give it with --endpoint HOST")
	}
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("%s:%d", host, h.port), nil
}

// serverPrivateEndpoint names an endpoint taken from the server's own
// interface (no --endpoint) that no member outside its network can reach: a
// private or shared (100.64.0.0/10) address, as a provider behind NAT hands
// out (10.0.2.15, say). Empty when
// --endpoint was given or the address is public.
func serverPrivateEndpoint(given, own string) string {
	if given != "" {
		return ""
	}
	a, err := netip.ParseAddr(own)
	if err != nil {
		return ""
	}
	if a.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(a) || a.IsLinkLocalUnicast() {
		return "the endpoint " + own + " is the server's own private address"
	}
	return ""
}

// serverEndpointPlanNote is serverPrivateEndpoint's note for the plan of
// members add, before its "?", so -n says it as -y does (else -n said
// nothing); empty without one.
func serverEndpointPlanNote(private string) string {
	if private == "" {
		return ""
	}
	return " (note: " + private + ", which a member outside its network cannot reach; on a server behind its provider's NAT, give --endpoint HOST, its public name or address)"
}

// serverMemberBlock is a member's lines in the hub's file, lmice net's
// format, KEY its public key (@KEY@ when the server makes the key).
// The role is admin, site or person (no word), then a site's or person's
// location ("location WORD") and a limited person's ports ("only tcp/P
// udp/P"); a site's network follows its address in AllowedIPs.
func serverMemberBlock(name, role, location, key, address, lan, date string, only ...string) string {
	how := "lmice server members add, " + date
	if len(only) > 0 {
		how = "only " + strings.Join(only, " ") + ", " + how
	}
	return fmt.Sprintf("\n# %s\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\n", serverMemberComment(name, role, location, how), key, serverPeerIPs(address, lan))
}

// serverMemberComment is the line above a member's [Peer], without its "# ":
// "NAME (site, location north, lmice server members add, DATE)".
func serverMemberComment(name, role, location, how string) string {
	if location != "" {
		how = "location " + location + ", " + how
	}
	if role == "admin" || role == "site" {
		how = role + ", " + how
	}
	return name + " (" + how + ")"
}

// serverPeerIPs is a member's AllowedIPs on the hub.
func serverPeerIPs(address, lan string) string {
	if lan == "" {
		return address + "/32"
	}
	return address + "/32, " + lan
}

// serverMemberPaste is what a person adds under the PrivateKey line of the
// tunnel their device made (WireGuard for Windows' "Add empty tunnel" shows
// [Interface] and that line alone; both stay as they are, and a second
// [Interface] or a PrivateKey without a key would make the app refuse the
// tunnel): a person's
// tunnel carries the hub and the sites it reaches only; a site's carries
// the whole WireGuard network, so its answers to people go back through it.
func serverMemberPaste(h serverHub, role, address, endpoint string) string {
	return serverPasteFor(h, ServerMember{Role: role, Address: address}, endpoint)
}

// serverPasteFor is serverMemberPaste for a member as it is (its location
// decides which sites its tunnel carries).
func serverPasteFor(h serverHub, m ServerMember, endpoint string) string {
	allowed := h.allowedFor(m)
	if m.Role == "site" {
		_, network, _ := h.hubAddr()
		allowed = network.String()
	}
	return fmt.Sprintf("Address = %s/32\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = 25\n", m.Address, h.publicKey, endpoint, allowed)
}

// ufwNet is how ufw show added prints an address or network (a /32 as the
// bare address).
func ufwNet(cidr string) string { return strings.TrimSuffix(cidr, "/32") }

// memberRules are the firewall's rules for one member's address or network
// (an admin's SSH, a site's routes), as ufw delete takes them.
func (f serverFacts) memberRules(m ServerMember) []string {
	nets := []string{m.Address}
	if m.LAN != "" {
		for _, l := range strings.Split(m.LAN, ", ") {
			nets = append(nets, ufwNet(l))
		}
	}
	var out []string
	for _, line := range f.ufwRules {
		rule, _, _ := strings.Cut(line, " comment ")
		words := strings.Fields(rule)
		if !slices.Contains(words, f.private) {
			continue
		}
		for i := 1; i < len(words); i++ {
			if (words[i-1] == "from" || words[i-1] == "to") && slices.Contains(nets, words[i]) {
				out = append(out, strings.TrimPrefix(rule, "ufw "))
				break
			}
		}
	}
	return out
}

// serverCommentOut is the file with the [Peer] block that holds key (and
// the comment lines right above it) prefixed "# removed DATE: ", as lmice
// net's comment_out.
func serverCommentOut(lines []string, key, date string) string {
	type block struct{ start, peer int }
	var blocks []block
	for i, line := range lines {
		if strings.EqualFold(strings.TrimSpace(line), "[peer]") {
			start := i
			for start > 0 && strings.HasPrefix(strings.TrimSpace(lines[start-1]), "#") {
				start--
			}
			blocks = append(blocks, block{start, i})
		}
	}
	out := slices.Clone(lines)
	for n, b := range blocks {
		end := len(lines)
		if n+1 < len(blocks) {
			end = blocks[n+1].start
		}
		holds := slices.ContainsFunc(lines[b.peer:end], func(line string) bool {
			k, v, ok := strings.Cut(line, "=")
			return ok && strings.EqualFold(strings.TrimSpace(k), "PublicKey") && strings.TrimSpace(v) == key
		})
		if !holds {
			continue
		}
		for i := b.start; i < end; i++ {
			if strings.TrimSpace(out[i]) != "" {
				out[i] = "# removed " + date + ": " + out[i]
			}
		}
	}
	return strings.Join(out, "\n") + "\n"
}

// wgMode: the private network is the server's own WireGuard hub: not
// Tailscale, and its file is here or the interface is not (setup makes
// both). Another interface that is here without a file of ours (a VPN of
// someone's) keeps lmice server's plain private-interface rules.
// An interface that is not here is the hub to make only when it is lmice0
// or --network or --port asked for it (wgWanted): a misspelt --private
// never opens WireGuard's port.
func (f serverFacts) wgMode() bool {
	return f.private != "" && f.private != "tailscale0" && (f.hub.file || (f.privateMissing && (f.private == serverWGIface || f.wgWanted)))
}

// ufwRule is one rule of ufw show added, read for whom it lets in.
type ufwRule struct {
	action, iface, from, port, proto string
	route, out                       bool
}

// parseUFWRule reads a rule as ufw show added prints it: the full form (in
// on IFACE from SRC to DST port P proto X) or the short one (allow 22/tcp,
// allow OpenSSH). A rule that names no port is for every port.
func parseUFWRule(line string) (r ufwRule, ok bool) {
	rule, _, _ := strings.Cut(line, " comment ")
	w := strings.Fields(rule)
	if len(w) < 3 || w[0] != "ufw" {
		return r, false
	}
	w = w[1:]
	r.from = "any"
	if w[0] == "route" {
		r.route, w = true, w[1:]
	}
	r.action, w = w[0], w[1:]
	full := false
	for i := 0; i < len(w); i++ {
		next := func() string {
			if i+1 < len(w) {
				i++
				return w[i]
			}
			return ""
		}
		switch w[i] {
		case "in":
			full = true
			if i+1 < len(w) && w[i+1] == "on" {
				i++
				r.iface = next()
			}
		case "out":
			full, r.out = true, true
			if i+1 < len(w) && w[i+1] == "on" {
				i += 2
			}
		case "from":
			full, r.from = true, next()
		case "to":
			full = true
			next()
		case "port", "app":
			r.port = next()
		case "proto":
			r.proto = next()
		case "log", "log-all":
		default:
			if !full && r.port == "" {
				r.port, r.proto, _ = strings.Cut(w[i], "/")
			}
		}
	}
	return r, true
}

// coversSSH: the rule lets SSH's port in on the private interface (it names
// that interface or none).
func (f serverFacts) coversSSH(r ufwRule) bool {
	if r.route || r.out || (r.action != "allow" && r.action != "limit") || (r.iface != "" && r.iface != f.private) || (r.proto != "" && r.proto != "tcp") {
		return false
	}
	return r.port == "" || slices.Contains(f.sshWords(), r.port) || holdsPort(r.port, f.ports())
}

// memberSource: a packet from this source can come in on the hub's
// interface (WireGuard takes from each member only its own AllowedIPs: the
// WireGuard network and the sites' networks), so a rule for it lets members
// in. An admin's own /32 is adminSource.
func (f serverFacts) memberSource(from string) bool {
	if from == "any" || from == "0.0.0.0/0" {
		return true
	}
	if !strings.Contains(from, "/") {
		from += "/32"
	}
	p, err := netip.ParsePrefix(from)
	if err != nil || !p.Addr().Is4() {
		return false
	}
	nets := slices.Clone(f.hub.siteNets())
	if _, network, err := f.hub.hubAddr(); err == nil {
		nets = append(nets, network.String())
	}
	return slices.ContainsFunc(nets, func(n string) bool {
		q, err := netip.ParsePrefix(n)
		return err == nil && q.Overlaps(p)
	})
}

func (f serverFacts) adminSource(from string) bool {
	from = strings.TrimSuffix(from, "/32")
	return slices.ContainsFunc(f.hub.admins(), func(m ServerMember) bool { return m.Address == from })
}

// wgSSH judges, by place, the rules that let SSH in from more than one
// admin's address on the hub's interface (any, the WireGuard network, a
// site's): before the refusal of SSH to members (or with no refusal yet,
// which setup would add after them) each lets members reach SSH; after it
// one never applies. The rules setup removes (SSH from anywhere) and the
// members' own rule after the refusal are left out.
func (f serverFacts) wgSSH() (wrong, shadowed []string) {
	public := f.publicSSH()
	members := "ufw allow in on " + f.private
	for _, p := range f.ports() {
		deny := f.ufwRuleAt(fmt.Sprintf("ufw deny in on %s to any port %d proto tcp", f.private, p))
		for i, line := range f.ufwRules {
			rule, _, _ := strings.Cut(line, " comment ")
			rule = strings.TrimSpace(rule)
			r, ok := parseUFWRule(rule)
			if !ok || !f.coversSSH(r) || slices.Contains(public, rule) || f.adminSource(r.from) || !f.memberSource(r.from) {
				continue
			}
			text := strings.TrimPrefix(rule, "ufw ")
			switch {
			case deny < 0 || i < deny:
				if !slices.Contains(wrong, text) {
					wrong = append(wrong, text)
				}
			case rule != members && !slices.Contains(shadowed, text):
				shadowed = append(shadowed, text)
			}
		}
	}
	return wrong, shadowed
}

// serverWGRules is /etc/wireguard/IFACE.rules, for iptables-restore -n (its
// PostUp line loads it at every start, the firewall step and lmice server
// members now): three chains of the hub's own, flushed and filled each time.
// lmice-forward takes every ICMP packet forwarded from IFACE (ufw's
// before.rules accepts ping ahead of the route rules, so without it people
// would ping each other and send ICMP out of the public interface): replies
// pass, a site starts none, people reach the sites (each person its own
// location's, when the hub keeps locations apart), nothing else.
// lmice-docker sits first in Docker's DOCKER-USER chain, which Docker's
// published ports pass instead of ufw's rules (Docker's DNAT): replies pass,
// a site and the public interface start nothing; people reach them; and a
// container starts no connection to a site (Docker's own rules forward
// from its bridges to anywhere).
// lmice-out takes what the hub itself sends out on IFACE (ufw allows every
// outgoing connection): with sites, the one new connection the hub starts
// to a site is the fleet's head's account's to the site's own address on
// TCP 22, where the head reads it as lmice-reader; nothing else on the hub,
// root included, starts one to a site or its network, so no service on the
// hub carries one location's people into another's site (ADR 0130's
// addendum), and the hub answers no site's ping. Without sites it is
// empty.
func serverWGRules(iface string, h serverHub, publicIf []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# lmice server setup writes this file (lmice server members rewrites it); %s's PostUp loads it.\n", iface)
	fmt.Fprintf(&b, "# lmice-forward: ICMP forwarded from %s, to the sites only. lmice-docker: Docker's published ports, never from a site or the public interface; no container to a site. lmice-out: the hub's own new connections to a site, the head's to a site's SSH only; no answer to a site's ping.\n", iface)
	b.WriteString("*filter\n:lmice-forward - [0:0]\n:lmice-docker - [0:0]\n:lmice-out - [0:0]\n")
	b.WriteString("-A lmice-forward -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n")
	sites := h.siteNets()
	for _, n := range sites {
		fmt.Fprintf(&b, "-A lmice-forward -s %s -j DROP\n", n)
	}
	for _, r := range h.routes() {
		if r.port != "" {
			continue // a person limited to named ports pings no site
		}
		if r.from == "" {
			fmt.Fprintf(&b, "-A lmice-forward -o %s -d %s -j RETURN\n", iface, r.to)
		} else {
			fmt.Fprintf(&b, "-A lmice-forward -o %s -s %s/32 -d %s -j RETURN\n", iface, r.from, r.to)
		}
	}
	b.WriteString("-A lmice-forward -j DROP\n")
	b.WriteString("-A lmice-docker -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n")
	for _, n := range sites {
		fmt.Fprintf(&b, "-A lmice-docker -i %s -s %s -j DROP\n", iface, n)
	}
	for _, n := range sites {
		fmt.Fprintf(&b, "-A lmice-docker ! -i %s -o %s -d %s -j DROP\n", iface, iface, n)
	}
	var seen []string
	for _, p := range publicIf {
		if p == iface || !serverIface.MatchString(p) || slices.Contains(seen, p) {
			continue
		}
		seen = append(seen, p)
		fmt.Fprintf(&b, "-A lmice-docker -i %s -j DROP\n", p)
	}
	if len(sites) > 0 {
		// ufw's before.rules accepts a ping ahead of its own rules, so a
		// site's ping to the hub was answered; the answer is a reply, so
		// it goes before replies
		// pass.
		for _, n := range sites {
			fmt.Fprintf(&b, "-A lmice-out -d %s -p icmp --icmp-type echo-reply -j DROP\n", n)
		}
		b.WriteString("-A lmice-out -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n")
		if serverAccount.MatchString(h.head) && h.head != "root" {
			for _, s := range h.sites() {
				fmt.Fprintf(&b, "-A lmice-out -d %s/32 -p tcp -m tcp --dport 22 -m owner --uid-owner %s -j RETURN\n", s.Address, h.head)
			}
		}
		for _, n := range sites {
			fmt.Fprintf(&b, "-A lmice-out -d %s -j DROP\n", n)
		}
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

// serverWGPostUp is the hub's PostUp line that loads serverWGRules' file at
// every start of the interface (lmice-forward from it, lmice-out for what
// leaves on it, lmice-docker first in DOCKER-USER, made when Docker has not
// yet: Docker keeps a DOCKER-USER chain it finds, so Docker installed after
// setup starts behind lmice-docker; without that a container reached a site
// until setup ran again).
// wg-quick runs it under set -e and
// takes the interface down when it fails, which would leave the server
// with no way in: the whole line is one group ending in || true, so a rule
// that does not load leaves the tunnel up (ufw's rules still hold) and the
// firewall step says "load it now".
const serverWGPostUp = "PostUp = { test ! -f /etc/wireguard/%i.rules || { iptables-restore -n /etc/wireguard/%i.rules && { iptables -C FORWARD -i %i -p icmp -j lmice-forward 2>/dev/null || iptables -I FORWARD 1 -i %i -p icmp -j lmice-forward; } && { iptables -C OUTPUT -o %i -j lmice-out 2>/dev/null || iptables -I OUTPUT 1 -o %i -j lmice-out; } && { iptables -N DOCKER-USER 2>/dev/null; iptables -C DOCKER-USER -j lmice-docker 2>/dev/null || iptables -I DOCKER-USER 1 -j lmice-docker; }; }; } || true"

// wgRules judges the hub's own iptables rules: written as serverWGRules says,
// loaded, loaded at every start, and in Docker's path when Docker runs.
func (f serverFacts) wgRules() (missing []string) {
	want := serverWGRules(f.private, f.hub, f.publicIf)
	have := ""
	if len(f.hub.rules) > 0 {
		have = strings.Join(f.hub.rules, "\n") + "\n"
	}
	rules := "/etc/wireguard/" + f.private + ".rules"
	switch {
	case have != want:
		missing = append(missing, "write "+rules+" (ICMP forwarded from "+f.private+" to the sites only, since ufw's before.rules accepts ping ahead of its route rules; Docker's published ports never from a site or the public interface, since Docker's rules go around ufw's: a container published on a public port stops answering the internet while these rules hold; no container and no account, root included, starting a connection to a site, but the fleet's head's to a site's own SSH)")
	case !f.hub.fwdJump || !f.hub.outJump || f.hub.rulesLive != strings.Count(want, "\n-A "):
		missing = append(missing, "load "+rules+" now")
	}
	if !slices.ContainsFunc(f.hub.lines, func(l string) bool { return strings.TrimSpace(l) == serverWGPostUp }) {
		missing = append(missing, "load it at every start of "+f.private+" (a PostUp line in /etc/wireguard/"+f.private+".conf)")
	}
	if f.docker == "active" && f.dockerUser != "jump" && f.dockerNFTables() == "" {
		missing = append(missing, "send Docker's published ports through lmice-docker (first in DOCKER-USER)")
	}
	return missing
}

// ufwRuleAt is the place of a rule in ufw's own order (its comment left
// out), -1 when it is not there.
func (f serverFacts) ufwRuleAt(rule string) int {
	return slices.IndexFunc(f.ufwRules, func(line string) bool {
		r, _, _ := strings.Cut(line, " comment ")
		return strings.TrimSpace(r) == rule
	})
}

// wgFirewall is the firewall step's judgement on a WireGuard hub: what it
// lacks, what is in an order or a form setup cannot mend (a rule that lets
// members reach SSH before the refusal, a person's AllowedIPs wider than
// its address; every such finding, joined), and notes for the detail
// (rules after the refusal, which never apply). It reads ufw's own list
// only: rules in before.rules, raw iptables or nftables are not judged.
func (f serverFacts) wgFirewall() (missing []string, wrong string, notes []string) {
	var wrongs []string
	if f.ufw == "missing" {
		missing = append(missing, "install ufw")
	}
	if f.ufwRuleAt(fmt.Sprintf("ufw allow %d/udp", f.hub.port)) < 0 {
		missing = append(missing, fmt.Sprintf("let WireGuard in on udp %d from anywhere", f.hub.port))
	}
	all := f.ufwRuleAt("ufw allow in on " + f.private)
	open, shadowed := f.wgSSH()
	if len(open) > 0 {
		wrongs = append(wrongs, fmt.Sprintf("%s lets members that are not admins reach SSH on %s: it comes before the refusal of SSH to members (or there is no refusal yet, which setup would add after it)", strings.Join(open, ", "), f.private))
	}
	if len(shadowed) > 0 {
		notes = append(notes, "after the refusal of SSH to members, so never applied: "+strings.Join(shadowed, ", "))
	}
	missing = append(missing, f.wgRules()...)
	for _, p := range f.ports() {
		deny := f.ufwRuleAt(fmt.Sprintf("ufw deny in on %s to any port %d proto tcp", f.private, p))
		for _, a := range f.hub.admins() {
			at := f.ufwRuleAt(fmt.Sprintf("ufw allow in on %s from %s to any port %d proto tcp", f.private, a.Address, p))
			switch {
			case at < 0:
				missing = append(missing, fmt.Sprintf("let SSH in on %s from %s (%s, admin)", f.private, a.Address, a.Name))
			case deny >= 0 && at > deny:
				wrongs = append(wrongs, fmt.Sprintf("SSH from %s (%s) comes after the refusal of SSH to members, so it never applies", a.Address, a.Name))
			}
		}
		if deny < 0 {
			missing = append(missing, fmt.Sprintf("refuse SSH (port %d) to the other members on %s", p, f.private))
		}
	}
	// The server's own ports: every member's on a hub without sites, the
	// admins' alone on a hub with sites (people reach the sites they are
	// routed to, not the hub's services); lmice's own rule of the other
	// shape is setup's to remove. On a hub with sites the refusal comes
	// first but for the admins' rules, so a rule added later on the
	// interface (lmice https's port) reaches the admins alone.
	refusal := -1
	if r := f.hub.servicesRefusal(f.private); r != "" {
		if refusal = f.ufwRuleAt("ufw " + r); refusal < 0 {
			missing = append(missing, "refuse the server's own ports on "+f.private+" to members that are not admins ("+r+", first): people and phones reach the sites alone")
		}
	}
	dropServices := f.servicesDrop(f.hub)
	for _, r := range f.hub.servicesRules(f.private) {
		at := f.ufwRuleAt("ufw " + r)
		a, admin := strings.CutPrefix(r, "allow in on "+f.private+" from ")
		switch {
		case at >= 0 && admin && refusal >= 0 && at > refusal:
			wrongs = append(wrongs, fmt.Sprintf("%s comes after the refusal of the server's own ports to members, so it never applies: remove it by hand, then lmice server setup -y puts it above", r))
		case at >= 0:
		case admin:
			name := ""
			if i := slices.IndexFunc(f.hub.admins(), func(m ServerMember) bool { return m.Address == a }); i >= 0 {
				name = f.hub.admins()[i].Name
			}
			missing = append(missing, fmt.Sprintf("let %s (%s, admin) reach the server's own ports on %s", a, name, f.private))
		default:
			missing = append(missing, "let members reach the server's other ports on "+f.private)
		}
	}
	for _, d := range dropServices {
		missing = append(missing, "remove "+d)
	}
	// Above the refusal, a rule on the interface that lets a member in that
	// is not an admin (lmice's members' rule aside, which setup removes).
	for i, line := range f.ufwRules {
		if i >= refusal {
			break
		}
		rule, _, _ := strings.Cut(line, " comment ")
		rule = strings.TrimSpace(rule)
		r, ok := parseUFWRule(rule)
		if !ok || r.route || r.out || (r.action != "allow" && r.action != "limit") || r.iface != f.private || f.adminSource(r.from) || !f.memberSource(r.from) || slices.Contains(dropServices, strings.TrimPrefix(rule, "ufw ")) {
			continue
		}
		wrongs = append(wrongs, fmt.Sprintf("%s lets members that are not admins reach the server's own ports on %s: it comes before the refusal of them; remove it by hand", strings.TrimPrefix(rule, "ufw "), f.private))
	}
	// A person's AllowedIPs on the hub is its own address alone: a wider
	// one (a /24 inside the WireGuard network, a network behind it) takes
	// other members' addresses, and the packets to them, into its tunnel.
	for _, m := range f.hub.members {
		if m.Role == "site" || (m.LAN == "" && !strings.Contains(m.Address, "/")) {
			continue
		}
		addr, _, _ := strings.Cut(m.Address, "/")
		allowed := m.Address
		if addr == m.Address {
			allowed += "/32"
		}
		if m.LAN != "" {
			allowed += ", " + m.LAN
		}
		wrongs = append(wrongs, fmt.Sprintf("%s's AllowedIPs on the hub is %s, not its own address alone, so its tunnel takes other addresses' packets: make it %s/32 in /etc/wireguard/%s.conf by hand, or remove %s and add it again", m.Name, allowed, addr, f.private, m.Name))
	}
	// Sites: forwarding lmice0 to lmice0 only. A site starts no connection
	// (to the server or through it: refused first), people reach it and its
	// network; ufw refuses every other route by default and lmice-forward
	// every other forwarded ICMP, so people never reach each other and
	// nothing goes to the public interface.
	if len(f.hub.sites()) == 0 {
		return missing, strings.Join(wrongs, "; "), notes
	}
	if f.hub.ipForward != "1" {
		missing = append(missing, "turn IP forwarding on (/etc/sysctl.d/90-lmice-wireguard.conf), for "+f.private+" to "+f.private+" only")
	}
	if f.ufwRouted != "deny" {
		missing = append(missing, "refuse routed traffic by default")
	}
	if !f.hub.conntrack {
		missing = append(missing, "install conntrack (a member moved, or a route that no longer holds removed, then ends the open connections the old rules allowed)")
	}
	lastDeny := -1
	for _, s := range f.hub.sites() {
		if f.hub.located() && s.Location == "" {
			wrongs = append(wrongs, fmt.Sprintf("the site %s names no location while others do, so only admins reach it: lmice server members move %s --location WORD -y gives it one", s.Name, s.Name))
		}
	}
	for _, n := range f.hub.siteNets() {
		n = ufwNet(n)
		in := f.ufwRuleAt(fmt.Sprintf("ufw deny in on %s from %s", f.private, n))
		deny := f.ufwRuleAt(fmt.Sprintf("ufw route deny in on %s out on %s from %s", f.private, f.private, n))
		if in < 0 {
			missing = append(missing, "refuse connections from the site "+n+" to the server")
		} else if all >= 0 && in > all {
			wrongs = append(wrongs, fmt.Sprintf("ufw allow in on %s comes before the refusal of the site %s, so the site reaches the server", f.private, n))
		}
		if deny < 0 {
			missing = append(missing, "refuse connections from the site "+n+" through the hub")
		}
		lastDeny = max(lastDeny, deny)
	}
	for _, r := range f.hub.routes() {
		if f.ufwRuleAt(r.rule(f.private)) >= 0 {
			continue
		}
		if r.from == "" {
			missing = append(missing, "let people reach the site "+ufwNet(r.to))
		} else if r.port == "" {
			missing = append(missing, fmt.Sprintf("let %s (%s) reach the site %s %s", r.who, r.from, r.site, ufwNet(r.to)))
		} else {
			missing = append(missing, fmt.Sprintf("let %s (%s) reach the site %s %s on %s", r.who, r.from, r.site, ufwNet(r.to), r.port))
		}
	}
	// The sites' refusals come before every route rule that lets anything
	// through the hub, lmice's or not.
	for i, line := range f.ufwRules {
		r, ok := parseUFWRule(line)
		if !ok || !r.route || (r.action != "allow" && r.action != "limit") || (r.iface != "" && r.iface != f.private) {
			continue
		}
		if i < lastDeny {
			rule, _, _ := strings.Cut(line, " comment ")
			wrongs = append(wrongs, fmt.Sprintf("%s comes before the refusal of a site's own connections, so a site may start one through the hub", strings.TrimPrefix(strings.TrimSpace(rule), "ufw ")))
		}
		break
	}
	drop, leaks := f.wgRouteLeaks()
	for _, d := range drop {
		missing = append(missing, "remove "+d)
	}
	wrongs = append(wrongs, leaks...)
	return missing, strings.Join(wrongs, "; "), notes
}

// serverOwnRoute is a route rule in the form lmice adds (to a site, from
// anyone or one address), which setup may hand ufw route delete.
var serverOwnRoute = regexp.MustCompile(`^ufw route allow in on ([A-Za-z0-9_.-]+) out on ([A-Za-z0-9_.-]+) (from [0-9.]+ )?to [0-9./]+( port [0-9]+ proto (tcp|udp))?$`)

// serverRouteComment is the comment setup gives each route rule it adds. A
// rule with a port is lmice's own only with it: one in that form without
// it was written by hand, and is named, never removed.
const serverRouteComment = "'lmice: a person reaches a site'"

// serverServicesComment is the comment of an admin's rule to the server's
// own ports on a hub with sites; a rule in that form without it was written
// by hand and is never removed.
const serverServicesComment = "'lmice: an admin member reaches the server services'"

// serverRefusalComment is the comment of the refusal of the server's own
// ports to members on a hub with sites.
const serverRefusalComment = "'lmice: on a hub with sites only admins reach the server'"

// servicesRules are the rules that let members reach the server's own
// ports on iface (SSH aside, which its own rules decide), as ufw show added
// prints them without "ufw ": "allow in on IFACE" for every member on a hub
// without sites; on a hub with sites one "allow in on IFACE from A" per
// admin, each above servicesRefusal, so people and phones reach only the
// sites they are routed to.
func (h serverHub) servicesRules(iface string) []string {
	if len(h.sites()) == 0 {
		return []string{"allow in on " + iface}
	}
	var out []string
	for _, a := range h.admins() {
		out = append(out, "allow in on "+iface+" from "+a.Address)
	}
	return out
}

// servicesRefusal is, on a hub with sites, the refusal of every port of
// the server to its WireGuard network, first in ufw's list but for the
// admins' rules: a rule another part of lmice or a person adds later on
// iface (lmice https's port for the GUI, a service's) comes after it, so it
// reaches the admins alone. It is IPv4 alone, as every member's address is
// (WireGuard takes from a member its AllowedIPs only). "" without sites.
func (h serverHub) servicesRefusal(iface string) string {
	if len(h.sites()) == 0 {
		return ""
	}
	return "deny in on " + iface + " from " + hubNetwork(h)
}

// serverServicesRule is an admin's rule to the server's own ports, or the
// refusal, in the form servicesRules and servicesRefusal give them.
var serverServicesRule = regexp.MustCompile(`^ufw (allow|deny) in on ([A-Za-z0-9_.-]+) from [0-9./]+$`)

// servicesDrop are lmice's own rules for the server's own ports that the
// hub h no longer holds, as ufw delete takes them: "allow in on IFACE"
// (both its IPv4 and IPv6 rule) once h has sites; an admin's rule and the
// refusal (each with its comment; a rule of that form without it was
// written by hand) once h has none, or the admin left.
func (f serverFacts) servicesDrop(h serverHub) []string {
	want := h.servicesRules(f.private)
	if r := h.servicesRefusal(f.private); r != "" {
		want = append(want, r)
	}
	var out []string
	for _, line := range f.ufwRules {
		rule, comment, _ := strings.Cut(line, " comment ")
		rule = strings.TrimSpace(rule)
		comment = strings.TrimSpace(comment)
		text := strings.TrimPrefix(rule, "ufw ")
		if slices.Contains(want, text) || slices.Contains(out, text) {
			continue
		}
		m := serverServicesRule.FindStringSubmatch(rule)
		own := m != nil && m[2] == f.private && ((m[1] == "allow" && comment == serverServicesComment) || (m[1] == "deny" && comment == serverRefusalComment))
		if rule == "ufw allow in on "+f.private || own {
			out = append(out, text)
		}
	}
	return out
}

// wgRouteLeaks judges, on a hub with sites, the route rules on its
// interface that are not its own: one in lmice's form to a site that the
// hub does not hold is setup's to remove (drop, as ufw route delete takes
// it: today's "to SITE" rules of a hub without locations, once one names
// a location, are such); one in another form is wrong, to fix by hand,
// when it lets a site's address or network start connections, or, on a
// hub that keeps locations apart, lets a person (or anyone on the hub's
// network) reach a site of another location. Every such rule is named.
func (f serverFacts) wgRouteLeaks() (drop, wrong []string) {
	if len(f.hub.sites()) == 0 {
		return nil, nil
	}
	want := map[string]bool{}
	for _, r := range f.hub.routes() {
		want[r.rule(f.private)] = true
	}
	var siteNets []netip.Prefix
	for _, n := range f.hub.siteNets() {
		if p, err := netip.ParsePrefix(n); err == nil {
			siteNets = append(siteNets, p)
		}
	}
	for _, line := range f.ufwRules {
		rule, comment, _ := strings.Cut(line, " comment ")
		rule = strings.TrimSpace(rule)
		w := strings.Fields(rule)
		if len(w) < 3 || w[0] != "ufw" || w[1] != "route" || (w[2] != "allow" && w[2] != "limit") || want[rule] {
			continue
		}
		from, to, in, out, port, proto := "any", "any", "", "", "", ""
		for i := 3; i+1 < len(w); i++ {
			switch w[i] {
			case "port":
				// A port after "to" is where the rule leads; one before it
				// is the source's, which the person picks itself, so the
				// rule then reaches every port ("*").
				if slices.Contains(w[3:i], "to") && port != "*" {
					port = w[i+1]
				} else {
					port = "*"
				}
			case "proto":
				proto = w[i+1]
			case "from":
				from = w[i+1]
			case "to":
				to = w[i+1]
			case "on":
				if w[i-1] == "in" {
					in = w[i+1]
				} else if w[i-1] == "out" {
					out = w[i+1]
				}
			}
		}
		if (in != "" && in != f.private) || (out != "" && out != f.private) {
			continue
		}
		dst, ok := serverRulePrefix(to)
		if !ok {
			continue
		}
		toSite := slices.ContainsFunc(siteNets, dst.Overlaps)
		text := strings.TrimPrefix(rule, "ufw ")
		if m := serverOwnRoute.FindStringSubmatch(rule); toSite && m != nil && m[1] == f.private && m[2] == f.private && (m[4] == "" || strings.TrimSpace(comment) == serverRouteComment) {
			drop = append(drop, text)
			continue
		}
		src, ok := serverRulePrefix(from)
		if !ok {
			continue
		}
		// From a site's own address or network: a site starts no
		// connection through the hub (to another site, to a person).
		if src.Bits() > 0 {
			if i := slices.IndexFunc(siteNets, src.Overlaps); i >= 0 {
				wrong = append(wrong, fmt.Sprintf("%s lets the site's %s start connections through the hub: remove it by hand", text, ufwNet(siteNets[i].String())))
			}
		}
		// A site's own address (its SSH) is the admins' alone.
		fromAdmin := src.Bits() == 32 && f.adminSource(src.Addr().String())
		fromSite := slices.ContainsFunc(siteNets, func(n netip.Prefix) bool { return n.Bits() <= src.Bits() && n.Contains(src.Addr()) })
		if !fromAdmin && !fromSite {
			for _, s := range f.hub.sites() {
				if a, err := netip.ParseAddr(s.Address); err == nil && dst.Contains(a) {
					wrong = append(wrong, fmt.Sprintf("%s lets members that are not admins reach the site %s's own address %s (its SSH): remove it by hand", text, s.Name, s.Address))
				}
			}
		}
		if !toSite || !f.hub.perPerson() {
			continue
		}
		// A rule from a network (or anyone) lets in whoever comes from it
		// later too; from one address, the member that holds it.
		if src.Bits() < 32 && src.Overlaps(netip.MustParsePrefix(hubNetwork(f.hub))) {
			wrong = append(wrong, fmt.Sprintf("%s lets everyone on %s reach a site, whatever their location or ports: remove it by hand", text, f.private))
			continue
		}
		for _, m := range f.hub.members {
			a, err := netip.ParseAddr(m.Address)
			if err != nil || m.Role == "site" || !src.Contains(a) {
				continue
			}
			for _, s := range f.hub.sites() {
				if slices.ContainsFunc(f.hub.reachable(m), func(r ServerMember) bool { return r.Name == s.Name }) {
					// Its own site: a limited person's rule names one of its
					// ports, at a host it names for that port when it named
					// one, a port ufw reads for both protocols counting as
					// more than it was given.
					if m.Only != nil && !onlyCovers(m, s, dst, proto, port) &&
						slices.ContainsFunc(siteNetsOf(s), func(n string) bool { p, err := netip.ParsePrefix(n); return err == nil && p.Overlaps(dst) }) {
						wrong = append(wrong, fmt.Sprintf("%s lets %s reach %s on more than its ports (%s): remove it by hand", text, m.Name, s.Name, cmp.Or(strings.Join(m.Only, ", "), "none")))
					}
					continue
				}
				if slices.ContainsFunc(siteNetsOf(s), func(n string) bool { p, err := netip.ParsePrefix(n); return err == nil && p.Overlaps(dst) }) {
					wrong = append(wrong, fmt.Sprintf("%s lets %s (%s) reach %s (%s), another location's site: remove it by hand", text, m.Name, cmp.Or(m.Location, "no location"), s.Name, cmp.Or(s.Location, "no location")))
				}
			}
		}
	}
	return drop, wrong
}

// routeChange is what the firewall's route rules to the sites become for
// the hub after a change (after): the rules of lmice's own form that after
// no longer holds (as ufw route delete takes them) and after's routes the
// firewall lacks (as the script's ROUTES takes them), so a member added or
// moved changes them at once, never only at setup's next run.
func (f serverFacts) routeChange(after serverHub) (drop, add []string) {
	g := f
	g.hub = after
	drop, _ = g.wgRouteLeaks()
	for _, r := range after.routes() {
		if f.ufwRuleAt(r.rule(f.private)) < 0 {
			add = append(add, r.words())
		}
	}
	return drop, add
}

// serverForget are conntrack -D's filters, one line each, for the open
// connections the dropped route rules let through ("-s A -d N" or
// "-d N"), so they end with the rules.
func serverForget(drop []string) []string {
	var out []string
	for _, rule := range drop {
		w := strings.Fields(rule)
		from, to := "", ""
		for i := 0; i+1 < len(w); i++ {
			switch w[i] {
			case "from":
				from = w[i+1]
			case "to":
				to = w[i+1]
			}
		}
		if to == "" || to == "any" {
			continue
		}
		line := "-d " + to
		if from != "" && from != "any" {
			line = "-s " + from + " " + line
		}
		if !slices.Contains(out, line) {
			out = append(out, line)
		}
	}
	return out
}

// serverForgetMember are conntrack -D's filters for every connection of a
// member: a person's address, a site's address and network, as source and
// as destination.
func serverForgetMember(m ServerMember) []string {
	nets := []string{m.Address}
	if m.Role == "site" {
		nets = siteNetsOf(m)
	}
	var out []string
	for _, n := range nets {
		out = append(out, "-s "+n, "-d "+n)
	}
	return out
}

// serverRulePrefix reads a ufw rule's from or to: an address, a network or
// any.
func serverRulePrefix(w string) (netip.Prefix, bool) {
	if w == "any" {
		return netip.MustParsePrefix("0.0.0.0/0"), true
	}
	if !strings.Contains(w, "/") {
		w += "/32"
	}
	p, err := netip.ParsePrefix(w)
	return p.Masked(), err == nil && p.Addr().Is4()
}

// wgStep judges the wireguard step: the hub's file, key and interface.
func wgStep(f serverFacts, o serverOpts) ServerStep {
	s := ServerStep{Name: "wireguard"}
	iface := f.private
	network, hub, _ := serverNetwork(cmp.Or(o.network, serverWGNetwork))
	port := o.port
	if port == 0 {
		port = serverWGPort
	}
	clash, overlaps := f.hub.localOverlap(network)
	switch {
	case !f.hub.file && overlaps:
		s.State, s.Detail = "blocked", fmt.Sprintf("the WireGuard network %s overlaps the server's own network %s (on %s)", network, clash.prefix, cmp.Or(clash.dev, "?"))
		s.Fix = "lmice server setup --private " + iface + " --network CIDR with a private network the server does not use yet"
	case !f.hub.file:
		o.port = port
		s.State, s.Detail = "todo", "no WireGuard network of the server's own ("+iface+") yet"
		s.Fix = fmt.Sprintf("install wireguard-tools, make the server's key on it (/etc/wireguard/%s.key, 0600, never printed), write /etc/wireguard/%s.conf with the hub at %s/%d on udp %d, start wg-quick@%s now and at boot; IP forwarding as it is (the firewall step forwards %s to %s only once a site joins)", iface, iface, hub, network.Bits(), o.port, iface, iface, iface)
	case f.hub.address == "" || f.hub.port == 0:
		s.State, s.Detail = "blocked", fmt.Sprintf("/etc/wireguard/%s.conf names no Address or ListenPort", iface)
		s.Fix = "fix it by hand, or move it aside and run setup again"
	case !f.hub.tools || f.privateMissing || (f.hub.unit != "" && f.hub.unit != "enabled"):
		s.State, s.Detail = "todo", fmt.Sprintf("/etc/wireguard/%s.conf is here, %s is %s", iface, iface, map[bool]string{true: "not running", false: "not started at boot"}[f.privateMissing])
		s.Fix = fmt.Sprintf("install wireguard-tools if missing, start wg-quick@%s now and at boot", iface)
	default:
		online := 0
		for _, m := range f.hub.members {
			if m.SeenSecondsAgo != nil && *m.SeenSecondsAgo < 180 {
				online++
			}
		}
		s.State = "ok"
		s.Detail = fmt.Sprintf("the hub %s on udp %d: %d member(s), %d admin(s), %d site(s), %d connected now; people reach the server and the sites, never each other; sites start no connection", f.hub.address, f.hub.port, len(f.hub.members), len(f.hub.admins()), len(f.hub.sites()), online)
		if f.hub.located() {
			s.Detail += "; locations kept apart: " + f.hub.locationSummary()
		}
		if o.wg {
			// --port or --network asked of a hub that runs already: setup
			// never changes them (every member's tunnel names both), so say
			// so instead of passing over it.
			var asked []string
			if o.portAsked && o.port != f.hub.port {
				asked = append(asked, fmt.Sprintf("--port %d (it listens on udp %d)", o.port, f.hub.port))
			}
			if p, err := netip.ParsePrefix(f.hub.address); err == nil && o.networkAsked && p.Masked().String() != o.network {
				asked = append(asked, fmt.Sprintf("--network %s (it is %s)", o.network, p.Masked()))
			}
			if len(asked) > 0 {
				s.State = "warn"
				s.Detail += "; setup does not change a hub that runs: " + strings.Join(asked, ", ") + " left as it is"
				s.Fix = "another port by hand: ListenPort in /etc/wireguard/" + iface + ".conf, the port let in by ufw and at the provider, every member's Endpoint line; another network means every member added again"
			}
		}
		if f.hub.secret {
			s.State, s.Detail = "warn", s.Detail+"; the hub's file holds a private key, so lmice server members remove cannot rewrite it"
			s.Fix = fmt.Sprintf("move the key into /etc/wireguard/%s.key and load it with PostUp = wg set %%i private-key /etc/wireguard/%%i.key", iface)
		}
		if f.hub.ipForward == "1" && f.ufwRouted != "deny" {
			s.State = "warn"
			s.Detail += "; but IP forwarding is on (Docker turns it on) and ufw does not refuse routed traffic, so a member could reach another through the server"
			s.Fix = "sudo ufw default deny routed (the firewall step's ufw does by default)"
		}
	}
	return s
}

// serverMembersArgs reads lmice server members' own options.
type serverMembersArgs struct {
	verb, name, key, endpoint, private, lan, location string
	phone, admin, site, locationGiven                 bool
	// stdin: psk takes the member's own preshared key on standard input.
	stdin bool
	// revert: psk's --revert-after, after which the hub puts the old key
	// back by itself unless the member made a handshake with the new one;
	// confirm: psk's --confirm, which says it did and stops that timer.
	revert  time.Duration
	confirm bool
	// only: --only's ports; nil when not given.
	only []string
}

// role is the member's role as its line says it.
func (a serverMembersArgs) role() string {
	switch {
	case a.admin:
		return "admin"
	case a.site:
		return "site"
	}
	return "person"
}

const serverMembersUsage = "lmice server members [-d D] | members add NAME --key PUBKEY [--admin | --site [--lan CIDR]] [--location WORD] [--only [HOST:]PROTO/PORT,...] [--endpoint HOST] [-d D] -y | members add NAME --phone [--admin | --location WORD] [--only [HOST:]PROTO/PORT,...] [--endpoint HOST] [-d D] | members psk NAME [--stdin [--revert-after 5m]] [-d D] -y | members psk NAME --confirm [-d D] -y | members move NAME --location WORD|none [-d D] -y | members remove NAME [-d D] -y"

func parseServerMembersArgs(args []string) (a serverMembersArgs, err error) {
	a.verb, a.private = "list", serverWGIface
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		a.verb, args = args[0], args[1:]
	}
	switch a.verb {
	case "list":
	case "add", "remove", "move", "psk":
		if len(args) == 0 || strings.HasPrefix(args[0], "-") {
			return a, cli.UsageError("lmice server members " + a.verb + " needs the member's name: " + serverMembersUsage)
		}
		a.name, args = args[0], args[1:]
		if !serverMemberName.MatchString(a.name) {
			return a, cli.UsageError("a member's name is letters, digits and -, at most 32, starting with a letter or digit")
		}
	default:
		return a, cli.UsageError(fmt.Sprintf("unexpected %q: %s", a.verb, serverMembersUsage))
	}
	for i := 0; i < len(args); i++ {
		value := func() (string, error) {
			if i+1 >= len(args) {
				return "", cli.UsageError(args[i] + " needs a value: " + serverMembersUsage)
			}
			i++
			return args[i], nil
		}
		addOnly := func() error {
			if a.verb != "add" {
				return cli.UsageError(args[i] + " is add's: " + serverMembersUsage)
			}
			return nil
		}
		switch args[i] {
		case "--key":
			if err = addOnly(); err != nil {
				return
			}
			if a.key, err = value(); err != nil {
				return
			}
			if !validWGKey(a.key) {
				return a, cli.UsageError("--key is a WireGuard public key: 44 characters of base64 ending in = (the WireGuard app shows it as Public key)")
			}
		case "--phone":
			if err = addOnly(); err != nil {
				return
			}
			a.phone = true
		case "--admin":
			if err = addOnly(); err != nil {
				return
			}
			a.admin = true
		case "--site":
			if err = addOnly(); err != nil {
				return
			}
			a.site = true
		case "--location":
			if a.verb == "remove" || a.verb == "psk" {
				return a, cli.UsageError("--location is add's or move's: " + serverMembersUsage)
			}
			if a.location, err = value(); err != nil {
				return
			}
			a.locationGiven = true
			if a.location == "none" && a.verb == "move" {
				a.location = ""
			} else if !serverLocation.MatchString(a.location) || a.location == "none" {
				return a, cli.UsageError("--location is a plain word for the location, lower case: letters, digits and -, at most 32, starting with a letter (such as north)" + map[bool]string{true: "; move takes none to take it away", false: ""}[a.verb == "move"])
			}
		case "--only":
			if err = addOnly(); err != nil {
				return
			}
			var list string
			if list, err = value(); err != nil {
				return
			}
			if a.only, err = serverPorts(strings.Split(list, ",")); err != nil {
				return
			}
		case "--lan":
			if err = addOnly(); err != nil {
				return
			}
			if a.lan, err = value(); err != nil {
				return
			}
			// Checked against the hub's networks once it is read (serverLAN).
			if p, err := netip.ParsePrefix(a.lan); err != nil || !p.Addr().Is4() {
				return a, cli.UsageError("--lan is the IPv4 network behind the site, such as 192.168.10.0/24")
			}
		case "--endpoint":
			if err = addOnly(); err != nil {
				return
			}
			if a.endpoint, err = value(); err != nil {
				return
			}
			if !serverEndpointHost.MatchString(a.endpoint) {
				return a, cli.UsageError("--endpoint is the server's public name or address, without a port")
			}
		case "--stdin":
			if a.verb != "psk" {
				return a, cli.UsageError("--stdin is psk's: " + serverMembersUsage)
			}
			a.stdin = true
		case "--revert-after":
			if a.verb != "psk" {
				return a, cli.UsageError("--revert-after is psk's: " + serverMembersUsage)
			}
			var v string
			if v, err = value(); err != nil {
				return
			}
			if a.revert, err = time.ParseDuration(v); err != nil || a.revert < time.Minute || a.revert > time.Hour || a.revert%time.Second != 0 {
				return a, cli.UsageError("--revert-after is how long the member has for its handshake with the new key, 1m to 1h, such as 5m")
			}
		case "--confirm":
			if a.verb != "psk" {
				return a, cli.UsageError("--confirm is psk's: " + serverMembersUsage)
			}
			a.confirm = true
		case "--private":
			if a.private, err = value(); err != nil {
				return
			}
			if !serverIface.MatchString(a.private) || a.private == "tailscale0" {
				return a, cli.UsageError("--private is the server's own WireGuard interface (lmice0), not Tailscale's")
			}
		default:
			return a, cli.UsageError(fmt.Sprintf("unexpected %q: %s", args[i], serverMembersUsage))
		}
	}
	switch {
	case a.verb == "add" && (a.key == "") == !a.phone:
		return a, cli.UsageError("lmice server members add takes --key PUBKEY (a device that made its own key) or --phone (the server makes one, shown once as a QR code), one of them")
	case a.site && a.admin:
		return a, cli.UsageError("--site is a device at a company's location, --admin a person's: one of them")
	case a.site && a.phone:
		return a, cli.UsageError("a site is a device that makes its own key: --site --key PUBKEY")
	case a.lan != "" && !a.site:
		return a, cli.UsageError("--lan is a site's network: --site --lan CIDR")
	case a.admin && a.locationGiven:
		return a, cli.UsageError("an admin reaches every location's sites, so it takes no --location")
	case a.only != nil && (a.admin || a.site):
		return a, cli.UsageError("--only limits a person: an admin reaches every port and a site starts no connection")
	case a.verb == "move" && !a.locationGiven:
		return a, cli.UsageError("lmice server members move NAME takes --location WORD (or none): " + serverMembersUsage)
	case a.revert > 0 && !a.stdin:
		return a, cli.UsageError("--revert-after is for a key the member made itself (--stdin), whose tunnel lmice can check: " + serverMembersUsage)
	case a.confirm && (a.stdin || a.revert > 0):
		return a, cli.UsageError("--confirm changes no key: it stops the revert timer of an earlier psk --stdin --revert-after: " + serverMembersUsage)
	}
	return a, nil
}

// ServerMembersReport is lmice server members' answer.
type ServerMembersReport struct {
	Schema    string         `json:"schema_version"`
	Device    string         `json:"device"`
	Private   string         `json:"private"`
	Hub       string         `json:"hub"`
	Port      int            `json:"port"`
	PublicKey string         `json:"public_key"`
	Endpoint  string         `json:"endpoint,omitempty"`
	Members   []ServerMember `json:"members"`
	// Change: added or removed; Address: the added member's assigned address;
	// Paste: the lines a device that made its own key adds (no secret in them).
	Change  string `json:"change,omitempty"`
	Member  string `json:"member,omitempty"`
	Address string `json:"address,omitempty"`
	Paste   string `json:"paste,omitempty"`
	// Next: what is left for a person after the change (a site's firewall
	// rules, people's AllowedIPs).
	Next []string `json:"next,omitempty"`
	// HandshakesUnread: why no member's last connection is known, when the
	// list was read without root (a fleet's head: wg show is root's), so no
	// member reads as never connected.
	HandshakesUnread string `json:"handshakes_unread,omitempty"`
}

// memberOf is the hub a machine's file reaches when that file is a
// member's own, not a hub's: no ListenPort of its own and one [Peer] it
// reaches at an Endpoint; "" for a hub's file.
func (h serverHub) memberOf() string {
	if h.port != 0 || len(h.members) != 1 || len(h.endpoints) != 1 {
		return ""
	}
	return h.endpoints[0]
}

// serverMembersRead reads the hub on one machine. readOnly: a caller that
// only names members (lmice intrusion, lmice ports kex) takes lmice-probe
// .service's snapshot where it is fresh and asks sudo nothing (ADR 0123
// part a); lmice server members itself reads live, as its changes and
// lmice server join check handshakes and the file's sum against it.
func serverMembersRead(m Machine, this, private string, readOnly bool) (serverFacts, error) {
	if m.Refused != "" {
		return serverFacts{}, fmt.Errorf("%s: %s", m.ID, m.Refused)
	}
	if m.Windows {
		return serverFacts{}, fmt.Errorf("%s is a Windows PC: lmice server sets up Linux servers", m.ID)
	}
	script := serverVars("members", private, "", "", nil) + serverSetupScript
	if readOnly {
		script = lmiceroot.SnapshotReadOnly + lmiceroot.CallerScript + script
	}
	raw, err := runProbe(m, this, script, 60*time.Second)
	if err != nil && raw == "" {
		return serverFacts{}, err
	}
	f := parseServerFacts(raw)
	f.private = private
	switch {
	case !f.root && f.hub.list != "":
		// The fleet's head: no root, the list every account reads.
	case !f.root:
		return f, fmt.Errorf("%s: needs root there, and sudo -n did not let %s in without a password (nor is there a members list it may read: lmice server setup --head writes /etc/linuxmice/%s.members)", m.ID, cmp.Or(f.as, "the account"), private)
	case !f.hub.file:
		return f, fmt.Errorf("%s has no WireGuard network of its own (/etc/wireguard/%s.conf): lmice server setup -d %s --private %s -y makes it", m.ID, private, m.ID, private)
	case f.hub.memberOf() != "":
		return f, fmt.Errorf("%s is a member of %s, not its hub: its /etc/wireguard/%s.conf reaches the hub at %s; the members are the hub's, read there: lmice server members -d HUB --private %s", m.ID, private, private, f.hub.memberOf(), private)
	}
	return f, nil
}

// serverMembersRun is lmice server members.
func serverMembersRun(opts cli.Options, args []string, out io.Writer) (err error) {
	a, err := parseServerMembersArgs(args)
	if err != nil {
		return err
	}
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("one server at a time: " + serverMembersUsage)
	}
	if a.phone && cli.AgentShell() != "" {
		return fmt.Errorf("lmice server members add --phone shows the phone's private key once, as a QR code, and this runs in %s, whose conversation would keep it: run it in your own terminal, outside the agent", cli.AgentShell())
	}
	if a.phone && (opts.JSON || !cli.Terminal(os.Stdin) || !cli.Terminal(os.Stdout)) {
		return errors.New("lmice server members add --phone shows the phone's private key once, as a QR code, so it runs only in a terminal you are looking at (not through a pipe, -o json, the GUI or an agent's shell): run it in your own terminal")
	}
	// A program that gives a key (--stdin) or confirms one, with -o json,
	// reads one answer whatever happens: its status says whether anything
	// changed (lmice server join reads it, never the words).
	var status *ServerPSKStatus
	if a.verb == "psk" && (a.stdin || a.confirm) && opts.JSON {
		status = &ServerPSKStatus{Member: a.name, Status: "refused"}
		defer func() {
			if err == nil {
				return
			}
			status.PresharedKey, status.Error = false, err.Error()
			cli.WriteJSON(out, status)
			err = cli.Answered{Err: err}
		}()
	}
	given := ""
	if a.stdin {
		// The member's own key, made where its tunnel is (lmice server join):
		// put in place and never shown, so any shell may pass it on.
		if given, err = serverReadGivenPSK(os.Stdin); err != nil {
			return err
		}
	}
	if a.verb == "psk" && !a.stdin && !a.confirm && cli.AgentShell() != "" {
		return fmt.Errorf("lmice server members psk shows the new preshared key once, and this runs in %s, whose conversation would keep it: run it in your own terminal, outside the agent", cli.AgentShell())
	}
	if a.verb == "psk" && !a.stdin && !a.confirm && (opts.JSON || !cli.Terminal(os.Stdin) || !cli.Terminal(os.Stdout)) {
		return errors.New("lmice server members psk shows the new preshared key once, so it runs only in a terminal you are looking at (not through a pipe, -o json, the GUI or an agent's shell): run it in your own terminal")
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	targets, err := machinesFor(this, machines, opts)
	if err != nil {
		return err
	}
	m := targets[0]
	if status != nil {
		status.Device = m.ID
	}
	f, err := serverMembersRead(m, this, a.private, false)
	if err != nil {
		return err
	}
	if f.hub.list != "" && a.verb != "list" {
		return fmt.Errorf("%s: lmice runs as %s, without root there, and reads the members from %s; adding or removing one is a root step, the owner's: %s, then lmice server members %s ... in that terminal", m.ID, cmp.Or(f.as, "an account"), f.hub.list, ownerSudo(m.ID), a.verb)
	}
	r := ServerMembersReport{Schema: serverMembersSchema, Device: m.ID, Private: a.private, Hub: f.hub.address, Port: f.hub.port, PublicKey: f.hub.publicKey, Members: f.hub.members}
	if r.Members == nil {
		r.Members = []ServerMember{}
	}
	if !f.root && f.hub.list != "" {
		r.HandshakesUnread = "read without root from " + f.hub.list + ", which holds no connection times: " + ownerSudo(m.ID) + ", then lmice server members in that terminal shows them"
	}
	if ep, err := f.hub.endpoint(a.endpoint); err == nil {
		r.Endpoint = ep
	}
	switch a.verb {
	case "add":
		err = serverMemberAdd(opts, m, this, f, a, &r, out)
	case "move":
		err = serverMemberMove(opts, m, this, f, a, &r)
	case "remove":
		err = serverMemberRemove(opts, m, this, f, a, &r)
	case "psk":
		err = serverMemberPSK(opts, m, this, f, a, given, status, out)
	}
	if err != nil {
		return err
	}
	if a.phone || a.verb == "psk" {
		return nil // the QR code or the key was the answer
	}
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	_, err = io.WriteString(out, textServerMembers(r))
	return err
}

// serverMemberPlan checks an add against the hub: a new name and key, a
// free address. It returns the address.
func serverMemberPlan(h serverHub, name, key string) (string, error) {
	if !serverMemberName.MatchString(name) {
		return "", cli.UsageError("a member's name is letters, digits and -, at most 32")
	}
	if key != "" {
		for _, m := range h.members {
			if m.PublicKey == key {
				return "", fmt.Errorf("that key is a member already, as %s", m.Name)
			}
		}
	}
	if _, ok := h.member(name); ok {
		return "", fmt.Errorf("%s is a member already: lmice server members remove %s first, or another name", name, name)
	}
	return h.nextFree()
}

func serverMemberAdd(opts cli.Options, m Machine, this string, f serverFacts, a serverMembersArgs, r *ServerMembersReport, out io.Writer) (err error) {
	address, err := serverMemberPlan(f.hub, a.name, a.key)
	if err != nil {
		return fmt.Errorf("%s: %w", m.ID, err)
	}
	lan := ""
	if a.lan != "" {
		if lan, err = serverLAN(f.hub, a.lan); err != nil {
			return fmt.Errorf("%s: %w", m.ID, err)
		}
	}
	endpoint, err := f.hub.endpoint(a.endpoint)
	if err != nil {
		return fmt.Errorf("%s: %w", m.ID, err)
	}
	if f.hub.publicKey == "" {
		return fmt.Errorf("%s: %s is not running: lmice server setup -d %s --private %s -y starts it", m.ID, a.private, m.ID, a.private)
	}
	role := a.role()
	newMember := ServerMember{Name: a.name, Address: address, Role: role, Admin: a.admin, LAN: lan, Location: a.location, Only: a.only, PublicKey: a.key, Added: backupDate()}
	after := f.hub
	after.members = append(slices.Clone(after.members), newMember)
	if err := after.onlyHostsHeld(newMember); err != nil {
		return fmt.Errorf("%s: %w", m.ID, err)
	}
	reach := "reaches the server's services on " + a.private + " (not SSH) and " + serverSitesText(after.reachable(newMember))
	if len(after.sites()) > 0 {
		reach = "reaches " + serverSitesText(after.reachable(newMember)) + ", not the server's own ports"
	}
	switch role {
	case "admin":
		reach = "reaches the server's services on " + a.private + ", SSH (admin) and " + serverSitesText(after.reachable(newMember))
	case "site":
		reach = "starts no connection; " + serverWhoReaches(after, newMember) + " reach it"
		if lan != "" {
			reach += " and " + lan + " behind it"
		}
	}
	if a.location != "" {
		reach += "; its location: " + a.location
	}
	if a.only != nil {
		reach += "; at the sites only " + strings.Join(a.only, ", ") + ", no ping"
	}
	how := "its key " + a.key
	if a.phone {
		how = "a key made on the server now and shown once as a QR code here, kept nowhere"
	}
	// A preshared key (WireGuard's post-quantum layer) is made on the server
	// for a person or a phone when it can be shown once to the person here:
	// a phone's goes into its QR code, a person's into the lines to paste.
	// Elsewhere (an agent's shell, -o json, a pipe) the member is added
	// without one, and lmice server members psk gives it one from the
	// person's own terminal.
	psk := role != "site" && (a.phone || serverShowsSecret(opts))
	switch {
	case psk:
		how += ", and a preshared key made on the server and shown once here"
	case role != "site":
		how += ", without a preshared key (lmice server members psk " + a.name + " in your own terminal gives it one)"
	}
	private := serverPrivateEndpoint(a.endpoint, f.hub.publicAddr)
	// The route rules follow the hub as it is after the add, at once (when
	// the firewall step was here): a person's to its location's sites, and
	// a site's location on a hub that kept none turns each "to SITE" rule
	// into each person's own; the open connections a dropped rule let
	// through end with it.
	drop, routes := f.routeChange(after)
	change := ""
	if len(drop) > 0 {
		change += " These rules go: " + strings.Join(drop, ", ") + ", and the open connections they let through end (people reconnect)."
	}
	// The server's own ports follow too: the first site leaves them to the
	// admins alone (each admin's rule in before the members' one goes).
	services := f.servicesDrop(after)
	if len(services) > 0 {
		change += " The server's own ports become the admins' alone: " + strings.Join(services, ", ") + " goes."
	}
	var serviceAdmins []string
	serviceNet := ""
	if len(after.sites()) > 0 {
		serviceNet = hubNetwork(after)
		for _, x := range after.admins() {
			serviceAdmins = append(serviceAdmins, x.Address)
		}
	}
	retired := f.hub.retiredAddresses(a.name)
	retiredNote := serverRetiredAddressNote(a.name, role, address, retired)
	retiredPlan := ""
	if len(retired) > 0 {
		retiredPlan = fmt.Sprintf(" (note: previous address %s is retired and not reused; update Address = %s/32 on %s)", strings.Join(retired, ", "), address, a.name)
	}
	question := fmt.Sprintf("Add %s (%s, %s) to %s's WireGuard network %s with %s%s%s? It %s, at once, through %s.%s", a.name, address, role, m.ID, a.private, how, retiredPlan, serverEndpointPlanNote(private), reach, endpoint, change)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("server.members.add", question, err) }()
	key, mode := a.key, "member-add"
	if a.phone {
		key, mode = "@KEY@", "member-phone"
	}
	block := serverMemberBlock(a.name, role, a.location, key, address, lan, backupDate(), a.only...)
	var siteNets []string
	if role == "site" {
		siteNets = append(siteNets, address)
		if lan != "" {
			siteNets = append(siteNets, lan)
		}
	}
	vars := serverVars(mode, a.private, "", backupDate(), nil,
		"LANS="+shellQuote(lan), "SITEFLAG="+map[bool]string{true: "yes", false: "no"}[role == "site"], "SITE_NETS="+shellQuote(strings.Join(siteNets, " ")),
		"WG_RULES="+base64.StdEncoding.EncodeToString([]byte(serverWGRules(a.private, after, f.publicIf))),
		"MEMBER="+shellQuote(a.name), "ADDR="+shellQuote(address), "KEY="+shellQuote(a.key),
		"PEER_IPS="+shellQuote(strings.ReplaceAll(serverPeerIPs(address, lan), " ", "")),
		"BLOCK="+base64.StdEncoding.EncodeToString([]byte(block)), "ADMINFLAG="+map[bool]string{true: "yes", false: "no"}[a.admin],
		"ENDPOINT="+shellQuote(endpoint), "PHONE_ALLOWED="+shellQuote(after.allowedFor(newMember)),
		"ROUTES="+shellQuote(strings.Join(routes, "\n")), "DROP="+shellQuote(strings.Join(append(slices.Clone(drop), services...), "\n")),
		"SERVICES_NET="+shellQuote(serviceNet), "SERVICES="+shellQuote(strings.Join(serviceAdmins, " ")),
		"CT_FORGET="+shellQuote(strings.Join(serverForget(drop), "\n")),
		"PSK="+map[bool]string{true: "yes", false: "no"}[psk])
	output, _, err := scriptOn(m, this, vars+serverSetupScript, "", 5*time.Minute)
	if err != nil && output == "" {
		return err
	}
	var qr, warns []string
	added, pub, problems, made := false, a.key, []string{}, ""
	for _, kv := range probe.LinesWithBareKeys(output) {
		key, value := kv.Key, kv.Value
		switch key {
		case "warn":
			warns = append(warns, value)
		case "qr":
			qr = append(qr, value)
		case "psk":
			made = value
		case "public_key":
			pub = value
		case "added":
			added = true
		case "error":
			problems = append(problems, value)
		}
	}
	if len(problems) > 0 || !added {
		return fmt.Errorf("%s: %s not added: %s", m.ID, a.name, cmp.Or(strings.Join(problems, "; "), "the script said nothing"))
	}
	r.Change, r.Member, r.Address = "added", a.name, address
	if retiredNote != "" {
		r.Next = append(r.Next, retiredNote)
	}
	r.Next = append(r.Next, warns...)
	newMember.PublicKey = pub
	newMember.PresharedKey = &psk
	after.members[len(after.members)-1] = newMember
	newMember.Reaches = after.reaches(newMember)
	r.Members = append(r.Members, newMember)
	for i := range r.Members {
		r.Members[i].Reaches = after.reaches(r.Members[i])
	}
	if role == "site" {
		// Its own connections are refused and its routes go in at once
		// (the script's member_add), when the firewall step was there
		// before it; forwarding is the firewall step's, where ufw's routed
		// default refuses everything else; people's tunnels then carry it.
		r.Next = append(r.Next, fmt.Sprintf("lmice server setup -d %s -y: the firewall step lets people reach %s (forwarding %s to %s only)", m.ID, a.name, a.private, a.private))
		// The site's own side is one line run there (serversite.go): its
		// tunnel from the key it made, forwarding to its network, its
		// firewall and the head's read-only account.
		r.Next = append(r.Next, fmt.Sprintf("on %s, as its admin: the line above (lmice server site ... -y); it writes the site's tunnel from the key it made there, and the head reads it through %s only", a.name, readerAccount))
		if f.hub.headKey == "" {
			r.Next = append(r.Next, fmt.Sprintf("no head's key on %s yet (lmice server setup --head NAME makes it): the line lets no head in; run the site's line again with --head-key KEY once there is one", m.ID))
		}
		r.Next = append(r.Next, serverAllowedNext(after, func(m ServerMember) bool {
			return slices.ContainsFunc(after.reachable(m), func(s ServerMember) bool { return s.Name == a.name })
		})...)
	}
	if private != "" {
		r.Next = append(r.Next, fmt.Sprintf("%s: on a server behind its provider's NAT, put its public name or address in the tunnel's Endpoint line instead (port %d), and give --endpoint HOST when adding the next member", private, f.hub.port))
	}
	if a.phone {
		if len(qr) == 0 {
			return fmt.Errorf("%s: %s was added as %s, but no QR code came back: lmice server members remove %s -d %s -y, then try again", m.ID, a.name, address, a.name, m.ID)
		}
		extra := ""
		if retiredNote != "" {
			extra = "\n" + retiredNote
		}
		_, err = fmt.Fprintf(out, "%s\nScan it in the WireGuard app (Add a tunnel, Create from QR code). %s is %s on %s's network; the key is in the code only, kept nowhere.%s\n", strings.Join(qr, "\n"), a.name, address, m.ID, extra)
		return err
	}
	if role == "site" {
		r.Paste = serverSiteLine(after, newMember, endpoint, a.private)
		return nil
	}
	r.Paste = serverPasteFor(after, newMember, endpoint)
	if psk && validWGKey(made) {
		r.Paste = strings.Replace(r.Paste, "\nEndpoint = ", "\nPresharedKey = "+made+"\nEndpoint = ", 1)
		r.Next = append(r.Next, fmt.Sprintf("%s already has the preshared key shown above: do not run lmice server members psk %s unless rotating it (that replaces the key at once)", a.name, a.name))
	} else {
		r.Next = append(r.Next, fmt.Sprintf("%s has no preshared key yet (WireGuard's post-quantum layer): lmice server members psk %s -d %s -y, in your own terminal, makes one and shows it once", a.name, a.name, m.ID))
	}
	return nil
}

// serverShowsSecret: lmice runs in a terminal a person looks at, where a
// secret shown once is seen by that person alone (not an agent's shell,
// -o json, a pipe or the GUI).
func serverShowsSecret(opts cli.Options) bool {
	return cli.AgentShell() == "" && !opts.JSON && cli.Terminal(os.Stdin) && cli.Terminal(os.Stdout)
}

// serverMemberPSK is lmice server members psk: a new preshared key made on
// the server for a member, in place of any it had, in its [Peer] of the
// hub's file (the old file kept as .bak-DATE) and live, and shown once here
// for the member's own tunnel. Until the member's tunnel has the same line
// it does not connect. status, when a program reads the answer (--stdin or
// --confirm with -o json), is filled in and written here on success, by
// serverMembersRun on a failure.
func serverMemberPSK(opts cli.Options, m Machine, this string, f serverFacts, a serverMembersArgs, given string, status *ServerPSKStatus, out io.Writer) (err error) {
	member, ok := f.hub.member(a.name)
	if !ok {
		return fmt.Errorf("%s: %s is not a member: lmice server members -d %s lists them", m.ID, a.name, m.ID)
	}
	if !validWGKey(member.PublicKey) {
		return fmt.Errorf("%s: %s's key was not read from the hub's file", m.ID, a.name)
	}
	if a.confirm {
		return serverMemberPSKConfirm(opts, m, this, a, member, status, out)
	}
	replaced := member.PresharedKey != nil && *member.PresharedKey
	had := "it has none yet"
	if replaced {
		had = "in place of the one it has, which stops working at once"
	}
	question := fmt.Sprintf("Give %s on %s's WireGuard network %s a new preshared key (WireGuard's post-quantum layer), made on the server and shown once here, %s? Its tunnel connects again once the line is in it.", a.name, m.ID, a.private, had)
	extra := []string{"MEMBER=" + shellQuote(a.name), "KEY=" + shellQuote(member.PublicKey)}
	if given != "" {
		question = fmt.Sprintf("Give %s on %s's WireGuard network %s the preshared key (WireGuard's post-quantum layer) it made itself, read from standard input and shown nowhere, %s?", a.name, m.ID, a.private, had)
		extra = append(extra, "PSK_GIVEN="+shellQuote(given))
	}
	if a.revert > 0 {
		question = strings.TrimSuffix(question, "?") + fmt.Sprintf(", with the way back armed first: unless %s makes a handshake with it within %s (or members psk %s --confirm says it did), a systemd timer puts the key it had back by itself?", a.name, a.revert, a.name)
		extra = append(extra, "REVERT="+strconv.Itoa(int(a.revert/time.Second)))
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("server.members.psk", question, err) }()
	vars := serverVars("member-psk", a.private, "", backupDate(), nil, extra...)
	if status != nil {
		status.Status = "unknown"
	}
	output, _, err := scriptOn(m, this, vars+serverSetupScript, "", 2*time.Minute)
	if err != nil && output == "" {
		return err
	}
	made, set, changed, problems := "", false, false, []string{}
	for _, kv := range probe.LinesWithBareKeys(output) {
		key, value := kv.Key, kv.Value
		switch key {
		case "psk":
			made = value
		case "psk_set":
			set = true
		case "aside":
			// The hub's file is about to be replaced: from here on a
			// failure may have changed it.
			changed = true
		case "revert_stale":
			// A way back an earlier run left whose timer no longer waits
			// (a reboot of the hub ends systemd-run's timers): replaced by
			// the key the member has now, never reverted to.
			if status == nil {
				fmt.Fprintf(os.Stderr, "%s: the old preshared key an earlier --revert-after kept for %s had no timer waiting any more (the hub restarted?): it was dropped, and the way back is to the key %s has now\n", m.ID, a.name, a.name)
			}
		case "error":
			problems = append(problems, value)
		}
	}
	if len(problems) > 0 || !set || (given == "") != validWGKey(made) {
		if status != nil && !changed {
			status.Status = "refused"
		}
		return fmt.Errorf("%s: %s has no new preshared key: %s", m.ID, a.name, cmp.Or(strings.Join(problems, "; "), "the script said nothing"))
	}
	if given != "" {
		if status != nil {
			status.Status, status.PresharedKey, status.RevertAfter = "set", true, int(a.revert/time.Second)
			return cli.WriteJSON(out, status)
		}
		_, err = fmt.Fprintf(out, "%s: %s's own preshared key is in its [Peer] of /etc/wireguard/%s.conf and live (not shown).\n", m.ID, a.name, a.private)
		if err == nil && a.revert > 0 {
			_, err = fmt.Fprintf(out, "Unless %s makes a handshake with it within %s, or lmice server members psk %s --confirm -y says it did, the key it had comes back by itself.\n", a.name, a.revert, a.name)
		}
		return err
	}
	where := "In the WireGuard app on " + a.name + ": Edit its tunnel, put this line under PublicKey in its [Peer] section (in place of a PresharedKey line it has), and save"
	if member.Role == "site" {
		where = "On " + a.name + ", as its admin: put this line under PublicKey in the [Peer] section of /etc/wireguard/" + a.private + ".conf (in place of a PresharedKey line it has), then sudo wg set " + a.private + " peer " + f.hub.publicKey + " preshared-key FILE with the key in a root-only FILE, or wg-quick down and up " + a.private
	}
	_, err = fmt.Fprintf(out, "%s", serverMemberPSKOutput(m.ID, a.name, a.private, made, where, replaced))
	return err
}

// serverMemberPSKOutput is members psk's terminal output after setting a new
// preshared key, naming clearly when an existing key was replaced.
func serverMemberPSKOutput(device, name, private, made, where string, replaced bool) string {
	headline := fmt.Sprintf("%s: %s has a new preshared key, kept in the hub's file /etc/wireguard/%s.conf and shown here once:", device, name, private)
	if replaced {
		headline = fmt.Sprintf("%s: replaced %s's existing preshared key (the earlier one stopped working at once); the new key is kept in /etc/wireguard/%s.conf and shown here once:", device, name, private)
	}
	return fmt.Sprintf("%s\n\nPresharedKey = %s\n\n%s. Until then its tunnel does not connect.\n", headline, made, where)
}

// ServerPSKStatus is members psk --stdin's and --confirm's answer to a
// program (-o json). Status: set (the key is in place and live),
// confirmed (the revert timer stopped), kept (the timer ran first and saw
// the handshake), reverted (the timer ran first and put the key it had
// back: the new one no longer works), none (no revert was waiting),
// refused (nothing was changed), unknown (the change began and stopped
// partway: lmice server members there says where it is).
type ServerPSKStatus struct {
	Device       string `json:"device"`
	Member       string `json:"member"`
	PresharedKey bool   `json:"preshared_key"`
	Status       string `json:"status"`
	// RevertAfter: seconds after which the old key comes back unless the
	// member made a handshake with the new one (--revert-after).
	RevertAfter int    `json:"revert_after,omitempty"`
	Error       string `json:"error,omitempty"`
}

// serverMemberPSKConfirm is members psk NAME --confirm: the member made a
// handshake with the key an earlier psk --stdin --revert-after gave it, so
// its revert timer stops. The hub checks that handshake itself.
func serverMemberPSKConfirm(opts cli.Options, m Machine, this string, a serverMembersArgs, member ServerMember, status *ServerPSKStatus, out io.Writer) (err error) {
	question := fmt.Sprintf("Keep %s's new preshared key on %s's WireGuard network %s: stop the timer that would put the key it had back, once the hub has seen %s's handshake with the new one?", a.name, m.ID, a.private, a.name)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("server.members.psk.confirm", question, err) }()
	vars := serverVars("member-psk-confirm", a.private, "", backupDate(), nil, "MEMBER="+shellQuote(a.name), "KEY="+shellQuote(member.PublicKey))
	output, _, err := scriptOn(m, this, vars+serverSetupScript, "", time.Minute)
	if err != nil && output == "" {
		return err
	}
	said, problems := "", []string{}
	for _, kv := range probe.LinesWithBareKeys(output) {
		key, value := kv.Key, kv.Value
		switch key {
		case "confirmed":
			said = "confirmed"
		case "confirm":
			said = value
		case "error":
			problems = append(problems, value)
		}
	}
	if len(problems) > 0 || said == "" {
		return fmt.Errorf("%s: %s's revert timer was not stopped: %s", m.ID, a.name, cmp.Or(strings.Join(problems, "; "), "the script said nothing"))
	}
	// The timer and the confirmation take one lock on the hub: one of them
	// decided, and the answer says which.
	if said == "reverted" {
		if status != nil {
			status.Status = "reverted"
		}
		return fmt.Errorf("%s: %s's revert timer ran first and saw no handshake with the new preshared key: the key it had before is back, and the new one no longer works there; lmice server members psk %s again", m.ID, a.name, a.name)
	}
	if status != nil {
		status.Status, status.PresharedKey = said, said == "confirmed" || said == "kept"
		return cli.WriteJSON(out, status)
	}
	switch said {
	case "none":
		_, err = fmt.Fprintf(out, "%s: no revert was waiting for %s (it was confirmed before).\n", m.ID, a.name)
		return err
	case "kept":
		_, err = fmt.Fprintf(out, "%s: %s's revert timer ran first, saw its handshake with the new preshared key and kept it.\n", m.ID, a.name)
		return err
	}
	_, err = fmt.Fprintf(out, "%s: %s made its handshake with its new preshared key; its revert timer is stopped.\n", m.ID, a.name)
	return err
}

// serverSitesText names sites for a plan: "the sites a, b", or "no site".
func serverSitesText(sites []ServerMember) string {
	if len(sites) == 0 {
		return "no site"
	}
	var names []string
	for _, s := range sites {
		names = append(names, s.Name)
	}
	return "the sites " + strings.Join(names, ", ")
}

// serverWhoReaches names who reaches a site: "admins and the people of
// north", "people" on a hub without locations.
func serverWhoReaches(h serverHub, site ServerMember) string {
	switch {
	case !h.located():
		return "people"
	case site.Location == "":
		return "admins only (it has no location)"
	}
	return "admins and the people of " + site.Location
}

// serverAllowedNext is what each person whose tunnel now carries other
// networks puts in its AllowedIPs (those for whom affected says yes).
func serverAllowedNext(h serverHub, affected func(ServerMember) bool) []string {
	var out []string
	for _, m := range h.members {
		if m.Role != "site" && affected(m) {
			out = append(out, fmt.Sprintf("%s's tunnel: AllowedIPs = %s", m.Name, h.allowedFor(m)))
		}
	}
	return out
}

// locationSummary is who is where: "north: office-n; alice, bob. south:
// office-s; carol. Admins reach every site: laptop".
func (h serverHub) locationSummary() string {
	var locs []string
	for _, m := range h.members {
		if m.Location != "" && !slices.Contains(locs, m.Location) {
			locs = append(locs, m.Location)
		}
	}
	var parts []string
	for _, l := range locs {
		var sites, people []string
		for _, m := range h.members {
			switch {
			case m.Location != l:
			case m.Role == "site":
				sites = append(sites, m.Name)
			default:
				people = append(people, m.Name)
			}
		}
		parts = append(parts, fmt.Sprintf("%s: sites %s; people %s", l, cmp.Or(strings.Join(sites, ", "), "none"), cmp.Or(strings.Join(people, ", "), "none")))
	}
	var admins []string
	for _, a := range h.admins() {
		admins = append(admins, a.Name)
	}
	if len(admins) > 0 {
		parts = append(parts, "admins reach every site: "+strings.Join(admins, ", "))
	}
	return strings.Join(parts, ". ")
}

// serverRelocate is the hub's file with the comment line above the [Peer]
// that holds key naming location (none for ""), its other words kept.
func serverRelocate(lines []string, key, location string) (string, bool) {
	out := slices.Clone(lines)
	for i, line := range lines {
		k, v, ok := strings.Cut(line, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "PublicKey") || strings.TrimSpace(v) != key || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		peer := i - 1
		for peer >= 0 && !strings.EqualFold(strings.TrimSpace(lines[peer]), "[peer]") {
			peer--
		}
		c := peer - 1
		if c < 0 || !strings.HasPrefix(strings.TrimSpace(lines[c]), "#") {
			return "", false
		}
		text := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lines[c]), "#"))
		name, how, _ := strings.Cut(text, " (")
		how = strings.TrimSuffix(how, ")")
		role := ""
		var keep []string
		for n, part := range strings.Split(how, ",") {
			part = strings.TrimSpace(part)
			switch {
			case n == 0 && (part == "admin" || part == "site"):
				role = part
			case strings.HasPrefix(part, "location "):
			case part != "":
				keep = append(keep, part)
			}
		}
		out[c] = "# " + serverMemberComment(name, role, location, strings.Join(keep, ", "))
		return strings.Join(out, "\n") + "\n", true
	}
	return "", false
}

// serverMemberMove gives a site or a person another location (or none):
// the comment above its [Peer] says it, the route rules that no longer hold
// leave, the new ones go in, the ICMP chain follows. Its address and key
// stay; a person's tunnel then carries other sites (the next lines say).
func serverMemberMove(opts cli.Options, m Machine, this string, f serverFacts, a serverMembersArgs, r *ServerMembersReport) (err error) {
	member, ok := f.hub.member(a.name)
	if !ok {
		return fmt.Errorf("%s: %s is not a member: lmice server members -d %s lists them", m.ID, a.name, m.ID)
	}
	if member.Admin {
		return fmt.Errorf("%s: %s is an admin, which reaches every location's sites and has no location", m.ID, a.name)
	}
	if member.Location == a.location {
		return fmt.Errorf("%s: %s is at %s already", m.ID, a.name, cmp.Or(a.location, "no location"))
	}
	if f.hub.secret {
		return fmt.Errorf("%s: the hub's file holds a private key, so lmice does not rewrite it; edit it by hand", m.ID)
	}
	rewritten, ok := serverRelocate(f.hub.lines, member.PublicKey, a.location)
	if !ok {
		return fmt.Errorf("%s: %s's line above its [Peer] was not found in the hub's file", m.ID, a.name)
	}
	moved := member
	moved.Location = a.location
	after := f.hub
	after.members = slices.Clone(after.members)
	for i := range after.members {
		if after.members[i].Name == a.name {
			after.members[i] = moved
		}
	}
	if err := after.onlyHostsHeld(moved); err != nil {
		return fmt.Errorf("%s: %w; to give %s other hosts, remove it and add it again", m.ID, err, a.name)
	}
	want := map[string]bool{}
	for _, rt := range after.routes() {
		want[strings.TrimPrefix(rt.rule(a.private), "ufw ")] = true
	}
	for _, rule := range f.memberRules(member) {
		if strings.HasPrefix(rule, "route allow ") && !want[rule] && !serverMemberRule.MatchString(rule) {
			return fmt.Errorf("%s: a firewall rule for %s in a form lmice does not hand ufw: %s; remove it by hand, then again", m.ID, a.name, rule)
		}
	}
	// Every route rule follows the hub as it is after the move (another
	// site's "to SITE" too, when this move makes the hub keep locations
	// apart); the moved member's open connections, and those the dropped
	// rules let through, end with them.
	drop, routes := f.routeChange(after)
	forget := append(serverForgetMember(member), serverForget(drop)...)
	what := fmt.Sprintf("%s now reaches %s", a.name, serverSitesText(after.reachable(moved)))
	if moved.Role == "site" {
		what = fmt.Sprintf("%s reach it now", serverWhoReaches(after, moved))
	}
	change := ""
	if len(drop) > 0 {
		change += "; these rules go: " + strings.Join(drop, ", ")
	}
	if len(routes) > 0 {
		change += "; these come in: route allow in on " + a.private + " out on " + a.private + " " + strings.Join(routes, ", ")
	}
	question := fmt.Sprintf("Move %s (%s, %s) from %s to %s on %s's WireGuard network %s? %s (the hub's file kept as .bak-%s)%s.", a.name, member.Address, member.Role, cmp.Or(member.Location, "no location"), cmp.Or(a.location, "no location"), m.ID, a.private, what, backupDate(), change)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("server.members.move", question, err) }()
	vars := serverVars("member-move", a.private, "", backupDate(), nil,
		"WG_RULES="+base64.StdEncoding.EncodeToString([]byte(serverWGRules(a.private, after, f.publicIf))),
		"MEMBER="+shellQuote(a.name), "ADDR="+shellQuote(member.Address), "KEY="+shellQuote(member.PublicKey),
		"CONF="+base64.StdEncoding.EncodeToString([]byte(rewritten)), "SUM="+shellQuote(f.hub.sum),
		"DROP="+shellQuote(strings.Join(drop, "\n")), "ROUTES="+shellQuote(strings.Join(routes, "\n")),
		"CT_FORGET="+shellQuote(strings.Join(forget, "\n")))
	output, _, err := scriptOn(m, this, vars+serverSetupScript, "", 2*time.Minute)
	if err != nil && output == "" {
		return err
	}
	done, problems, warns := false, []string{}, []string{}
	for _, kv := range probe.LinesWithBareKeys(output) {
		key, value := kv.Key, kv.Value
		switch key {
		case "warn":
			warns = append(warns, value)
		case "moved":
			done = true
		case "error":
			problems = append(problems, value)
		}
	}
	if len(problems) > 0 || !done {
		return fmt.Errorf("%s: %s: %s", m.ID, a.name, cmp.Or(strings.Join(problems, "; "), "the script said nothing"))
	}
	r.Change, r.Member = "moved", a.name
	r.Members = slices.Clone(after.members)
	for i := range r.Members {
		r.Members[i].Reaches = after.reaches(r.Members[i])
	}
	if moved.Role == "site" {
		r.Next = serverAllowedNext(after, func(p ServerMember) bool {
			return p.Location != "" && (p.Location == member.Location || p.Location == a.location)
		})
	} else {
		r.Next = serverAllowedNext(after, func(p ServerMember) bool { return p.Name == a.name })
	}
	r.Next = append(r.Next, warns...)
	return nil
}

func serverMemberRemove(opts cli.Options, m Machine, this string, f serverFacts, a serverMembersArgs, r *ServerMembersReport) (err error) {
	member, ok := f.hub.member(a.name)
	if !ok {
		return fmt.Errorf("%s: %s is not a member (a removed one stays commented out in the hub's file): lmice server members -d %s lists them", m.ID, a.name, m.ID)
	}
	if f.hub.secret {
		return fmt.Errorf("%s: the hub's file holds a private key, so lmice does not rewrite it; edit it by hand", m.ID)
	}
	if err := serverRemoveGuard(f, member); err != nil {
		return fmt.Errorf("%s: %w", m.ID, err)
	}
	rewritten := serverCommentOut(f.hub.lines, member.PublicKey, backupDate())
	if rewritten == strings.Join(f.hub.lines, "\n")+"\n" {
		return fmt.Errorf("%s: %s was not found in the hub's file", m.ID, a.name)
	}
	rules := f.memberRules(member)
	for _, rule := range rules {
		if !serverMemberRule.MatchString(rule) {
			return fmt.Errorf("%s: a firewall rule for %s in a form lmice does not hand ufw: %s; remove it by hand (sudo ufw status numbered, sudo ufw delete N), then again", m.ID, a.name, rule)
		}
	}
	drop := ""
	if len(rules) > 0 {
		drop = "; its firewall rules go: " + strings.Join(rules, ", ")
	}
	after := f.hub
	after.members = slices.DeleteFunc(slices.Clone(after.members), func(x ServerMember) bool { return x.Name == a.name })
	// The last site gone: every member reaches the server's own ports again,
	// as on a hub that never had a site, and the admins' own rules go.
	servicesAll := len(f.hub.sites()) > 0 && len(after.sites()) == 0
	if servicesAll {
		drop += "; every member reaches the server's own ports again (allow in on " + a.private + ")"
		for _, d := range f.servicesDrop(after) {
			if !slices.Contains(rules, d) {
				rules = append(rules, d)
				drop += ", " + d + " goes"
			}
		}
	}
	question := fmt.Sprintf("Remove %s (%s, %s) from %s's WireGuard network %s? Its key stops working now; its lines stay in the hub's file, commented out (the old file kept as .bak-%s)%s.", a.name, member.Address, member.Role, m.ID, a.private, backupDate(), drop)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("server.members.remove", question, err) }()
	vars := serverVars("member-remove", a.private, "", backupDate(), nil,
		"LANS="+shellQuote(strings.ReplaceAll(member.LAN, ",", "")),
		"WG_RULES="+base64.StdEncoding.EncodeToString([]byte(serverWGRules(a.private, after, f.publicIf))),
		"MEMBER="+shellQuote(a.name), "ADDR="+shellQuote(member.Address), "KEY="+shellQuote(member.PublicKey),
		"CONF="+base64.StdEncoding.EncodeToString([]byte(rewritten)), "SUM="+shellQuote(f.hub.sum),
		"SERVICES_ALL="+map[bool]string{true: "yes", false: "no"}[servicesAll],
		"DROP="+shellQuote(strings.Join(rules, "\n")))
	output, _, err := scriptOn(m, this, vars+serverSetupScript, "", 2*time.Minute)
	if err != nil && output == "" {
		return err
	}
	removed, problems := false, []string{}
	for _, kv := range probe.LinesWithBareKeys(output) {
		key, value := kv.Key, kv.Value
		switch key {
		case "removed_member":
			removed = true
		case "error":
			problems = append(problems, value)
		}
	}
	if len(problems) > 0 || !removed {
		return fmt.Errorf("%s: %s: %s", m.ID, a.name, cmp.Or(strings.Join(problems, "; "), "the script said nothing"))
	}
	r.Change, r.Member = "removed", a.name
	r.Members = slices.DeleteFunc(r.Members, func(x ServerMember) bool { return x.Name == a.name })
	return nil
}

// serverRemoveGuard keeps a way in over the network: the last admin goes
// only while the firewall lets SSH in some other way, and never the member
// lmice itself comes in from.
func serverRemoveGuard(f serverFacts, member ServerMember) error {
	if f.sshFrom != "" && f.sshFrom == member.Address {
		return fmt.Errorf("lmice reaches the server through %s (%s) now: remove it from another admin member, or at the server's console", member.Name, member.Address)
	}
	if !member.Admin || len(f.hub.admins()) > 1 {
		return nil
	}
	for _, p := range f.ports() {
		if f.ufwRuleAt(fmt.Sprintf("ufw deny in on %s to any port %d proto tcp", f.private, p)) >= 0 {
			return fmt.Errorf("%s is the last admin member, and the firewall lets only admins reach SSH: add another admin first (lmice server members add NAME --key KEY --admin)", member.Name)
		}
	}
	return nil
}

// textServerMembers is the members for a person.
func textServerMembers(r ServerMembersReport) string {
	var b strings.Builder
	switch r.Change {
	case "added":
		fmt.Fprintf(&b, "%s: %s added.\n", r.Device, r.Member)
		if strings.HasPrefix(r.Paste, "lmice server site ") {
			fmt.Fprintf(&b, "On %s, in a terminal as its admin (lmice installed there; nothing in this line is secret):\n\n%s\n\n", r.Member, r.Paste)
		} else if r.Paste != "" {
			fmt.Fprintf(&b, "In the WireGuard app on %s: Add empty tunnel (it made the key you gave), then put these lines under its PrivateKey line and save:\n\n%s\n", r.Member, r.Paste)
		}
	case "removed":
		fmt.Fprintf(&b, "%s: %s removed; its key stopped working, its lines are kept commented out in /etc/wireguard/%s.conf\n", r.Device, r.Member, r.Private)
	case "moved":
		fmt.Fprintf(&b, "%s: %s moved; its route rules follow its location\n", r.Device, r.Member)
	}
	fmt.Fprintf(&b, "%s: WireGuard %s, the hub %s on udp %d", r.Device, r.Private, r.Hub, r.Port)
	if r.Endpoint != "" {
		fmt.Fprintf(&b, " (members reach it at %s)", r.Endpoint)
	}
	fmt.Fprintf(&b, ", %d member(s)\n", len(r.Members))
	for _, m := range r.Members {
		seen := "never connected"
		if r.HandshakesUnread != "" {
			seen = "last connection not read here"
		}
		if m.SeenSecondsAgo != nil {
			seen = fmt.Sprintf("seen %s ago from %s, %s in, %s out", (time.Duration(*m.SeenSecondsAgo) * time.Second).String(), cmp.Or(m.From, "?"), humanBytes(m.ReceivedBytes), humanBytes(m.SentBytes))
		}
		address := m.Address
		if m.LAN != "" {
			address += " + " + m.LAN
		}
		role := m.Role
		if m.Location != "" {
			role += " at " + m.Location
		}
		if m.PresharedKey != nil && !*m.PresharedKey {
			seen += "; no preshared key"
		}
		fmt.Fprintf(&b, "  %-16s %-15s %-6s %s\n  %-16s reaches: %s\n", m.Name, address, role, seen, "", strings.Join(m.Reaches, "; "))
	}
	for _, n := range r.Next {
		fmt.Fprintf(&b, "next: %s\n", n)
	}
	if r.HandshakesUnread != "" && len(r.Members) > 0 {
		fmt.Fprintf(&b, "connections: %s\n", r.HandshakesUnread)
	}
	if len(r.Members) == 0 {
		fmt.Fprintf(&b, "  none yet: lmice server members add NAME --key PUBKEY --admin -d %s -y (a device's own key), or add NAME --phone -d %s\n", r.Device, r.Device)
	}
	return b.String()
}

// serverReadGivenPSK reads a member's own preshared key from standard input
// (one line, from a program: lmice server join), never from a terminal,
// where it would be typed in view.
func serverReadGivenPSK(in *os.File) (string, error) {
	if cli.Terminal(in) {
		return "", cli.UsageError("--stdin takes the member's own preshared key from a program on standard input (lmice server join), not typed in")
	}
	line, err := bufio.NewReader(io.LimitReader(in, 256)).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	if key := strings.TrimSpace(line); validWGKey(key) {
		return key, nil
	}
	return "", errors.New("--stdin: standard input holds no preshared key (44 characters of base64 ending in =, as wg genpsk makes): nothing was changed")
}
