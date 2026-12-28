// lmice ports' judgment of ufw's rules bound to one link (`22/tcp on eth0
// ALLOW 192.168.1.0/24`) against the link the machine uses now: the one
// of the main table's IPv4 default route, which on a machine behind a
// router is its LAN link. A machine that moved from its cable to a Wi-Fi
// adapter keeps the rules of the cable, and the LAN is refused on the
// adapter: each such rule says whether its link is the one in use, and a
// port whose LAN rules name only links that are down or gone while the
// link in use has none is a warning (linkFindings).
package main

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// LinkRule is one ufw rule that names a link (`on IFACE`). State is the
// link's: up, down, or missing (no such link now). DefaultRoute: the link
// carries the main table's IPv4 default route. LAN: the rule lets in a
// private or link-local range (a LAN), not Anywhere or a public address.
type LinkRule struct {
	Rule         string `json:"rule"`
	Port         string `json:"port"`
	Interface    string `json:"interface"`
	State        string `json:"state"`
	DefaultRoute bool   `json:"default_route"`
	LAN          bool   `json:"lan"`
}

// PortsFinding is a warning of lmice ports, worded for Attention.
type PortsFinding struct {
	Code     string   `json:"code"`
	Ports    []string `json:"ports"`
	Severity string   `json:"severity"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
	Fix      string   `json:"fix"`
}

// ufwRuleParts are a ufw status rule's parts: the port it names (`22/tcp`,
// `Anywhere`), whether it is IPv6's, its link (`on IFACE`, "" for none),
// its action (ALLOW, LIMIT, DENY, REJECT), its direction (IN, OUT, FWD;
// IN when none) and its source.
type ufwRuleParts struct {
	Port, Iface, Action, Direction, From string
	V6                                   bool
}

func parseUfwRule(rule string) (ufwRuleParts, bool) {
	words := strings.Fields(rule)
	if len(words) < 3 {
		return ufwRuleParts{}, false
	}
	r := ufwRuleParts{Port: words[0], Direction: "IN"}
	for i := 1; i < len(words); i++ {
		switch words[i] {
		case "(v6)":
			r.V6 = true
		case "on":
			if i+1 < len(words) && r.Action == "" {
				r.Iface = words[i+1]
				i++
			}
		case "ALLOW", "LIMIT", "DENY", "REJECT":
			if r.Action != "" {
				continue
			}
			r.Action = words[i]
			from := words[i+1:]
			if len(from) > 0 && (from[0] == "IN" || from[0] == "OUT" || from[0] == "FWD") {
				r.Direction, from = from[0], from[1:]
			}
			if len(from) > 0 {
				r.From = from[0]
			}
			return r, r.From != ""
		}
	}
	return ufwRuleParts{}, false
}

// lanSource: a rule's source is a private or link-local range (10/8,
// 172.16/12, 192.168/16, fc00::/7, fe80::/10), what a LAN uses; not the
// tailnet's 100.64/10, Anywhere or a public address.
func lanSource(from string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(from)
	if err != nil {
		a, err := netip.ParseAddr(from)
		if err != nil {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	a := p.Addr()
	return p, a.IsPrivate() || a.IsLinkLocalUnicast()
}

// parseLinks reads the probe's link= lines (`NAME STATE <FLAGS>`): a link
// is up when its state is UP, or UNKNOWN (a tunnel, loopback) with
// LOWER_UP among its flags.
func parseLinks(values []string) map[string]string {
	links := map[string]string{}
	for _, v := range values {
		f := strings.Fields(v)
		if len(f) < 2 {
			continue
		}
		state := "down"
		flags := ""
		if len(f) > 2 {
			flags = f[2]
		}
		if f[1] == "UP" || f[1] == "UNKNOWN" && strings.Contains(flags, "LOWER_UP") {
			state = "up"
		}
		links[f[0]] = state
	}
	return links
}

// judgeLinkRules fills r.LinkRules and r.Findings from ufw's rules, the
// links and the default route's link. Nothing is judged without ufw's
// rules or without links (a Windows PC, a Mac, ufw unread).
func judgeLinkRules(r *PortsReport, rules, linkLines []string, defaultRoute string) {
	r.DefaultRoute = defaultRoute
	links := parseLinks(linkLines)
	if len(links) == 0 {
		return
	}
	parsed := make([]ufwRuleParts, len(rules))
	ok := make([]bool, len(rules))
	for i, rule := range rules {
		parsed[i], ok[i] = parseUfwRule(rule)
	}
	// The LAN rules of each port (and IP version), in the rules' order.
	type group struct {
		port   string
		v6     bool
		rules  []int
		froms  []netip.Prefix
		ifaces []string
	}
	var groups []*group
	for i, p := range parsed {
		if !ok[i] || p.Iface == "" {
			continue
		}
		state, known := links[p.Iface]
		if !known {
			state = "missing"
		}
		from, lan := lanSource(p.From)
		lr := LinkRule{Rule: strings.Join(strings.Fields(rules[i]), " "), Port: p.Port, Interface: p.Iface, State: state,
			DefaultRoute: p.Iface == defaultRoute, LAN: lan}
		r.LinkRules = append(r.LinkRules, lr)
		if !lan || p.Direction != "IN" || (p.Action != "ALLOW" && p.Action != "LIMIT") {
			continue
		}
		at := slices.IndexFunc(groups, func(g *group) bool { return g.port == p.Port && g.v6 == p.V6 })
		if at < 0 {
			groups = append(groups, &group{port: p.Port, v6: p.V6})
			at = len(groups) - 1
		}
		g := groups[at]
		g.rules = append(g.rules, i)
		g.froms = append(g.froms, from)
		if !slices.Contains(g.ifaces, p.Iface) {
			g.ifaces = append(g.ifaces, p.Iface)
		}
	}
	if defaultRoute == "" || links[defaultRoute] != "up" {
		return
	}
	var ports, details, fixes, named []string
	for _, g := range groups {
		// A link the rules name that is up: the rule may be meant for it
		// (a second LAN, a bridge); only links all down or gone warn.
		if slices.ContainsFunc(g.ifaces, func(i string) bool { return i == defaultRoute || links[i] == "up" }) {
			continue
		}
		// Only a port something listens on where ufw decides: Docker's
		// published ports pass DOCKER-USER instead, a closed port loses
		// nothing.
		if !ufwDecidesFor(r.Ports, g.port, g.v6) {
			continue
		}
		// Another rule for the port lets the same LAN in on the link in
		// use, or on every link.
		covered := false
		for i, p := range parsed {
			if !ok[i] || p.V6 != g.v6 || p.Direction != "IN" || (p.Action != "ALLOW" && p.Action != "LIMIT") {
				continue
			}
			if p.Port != g.port && p.Port != "Anywhere" {
				continue
			}
			if p.Iface != "" && p.Iface != defaultRoute {
				continue
			}
			if p.From == "Anywhere" {
				covered = true
				break
			}
			if from, ok := lanSource(p.From); ok && slices.ContainsFunc(g.froms, func(f netip.Prefix) bool { return f.Overlaps(from) }) {
				covered = true
				break
			}
		}
		if covered {
			continue
		}
		states := make([]string, len(g.ifaces))
		for i, name := range g.ifaces {
			state, known := links[name]
			if !known {
				state = "missing"
			}
			states[i] = name + " (" + state + ")"
			if !slices.Contains(named, name) {
				named = append(named, name)
			}
		}
		port := g.port
		if g.v6 {
			port += " (v6)"
		}
		var froms []string
		for _, f := range g.froms {
			if s := f.String(); !slices.Contains(froms, s) {
				froms = append(froms, s)
			}
		}
		sort.Strings(froms)
		spec, proto, _ := strings.Cut(g.port, "/")
		for _, from := range froms {
			fix := "sudo ufw allow in on " + defaultRoute + " from " + from
			if spec != "Anywhere" {
				fix += " to any port " + spec
			}
			if proto != "" {
				fix += " proto " + proto
			}
			fixes = append(fixes, fix)
		}
		ports = append(ports, port)
		details = append(details, fmt.Sprintf("%s from %s on %s", port, strings.Join(froms, ", "), strings.Join(states, ", ")))
	}
	if len(ports) == 0 {
		return
	}
	r.Findings = append(r.Findings, PortsFinding{
		Code:     "lan-link",
		Ports:    ports,
		Severity: "warn",
		Title:    fmt.Sprintf("%s: the LAN is refused on %s, the link in use: %s let in on %s only", r.Device, defaultRoute, strings.Join(ports, ", "), strings.Join(named, ", ")),
		Detail:   "ufw lets the LAN in for " + strings.Join(details, "; ") + ", and has no such rule on " + defaultRoute + ", which carries the default route",
		Fix:      strings.Join(fixes, "; ") + " (or plug the machine back into one of those links)",
	})
}

// ufwDecidesFor: something listens on a port the ufw rule's port names
// (`22/tcp`, `60000:61000/udp`, `Anywhere`), reached where ufw decides
// (every interface or a public address, not a port Docker publishes), of
// the rule's IP version.
func ufwDecidesFor(ports []Port, spec string, v6 bool) bool {
	number, proto, _ := strings.Cut(spec, "/")
	for _, p := range ports {
		if !reachedFromOutside(p.Reach) || p.Reach == dockerReach {
			continue
		}
		if proto != "" && proto != p.Proto {
			continue
		}
		if family := portFamily(p.Address); family == "ipv6" && !v6 || family == "ipv4" && v6 {
			continue
		}
		if number == "Anywhere" || len(rulesFor([]string{number}, p.Port)) > 0 {
			return true
		}
	}
	return false
}

// linkRulesLine is lmice ports' text line for the link in use and the
// rules bound to a link: `default route on eth0; ufw rules on a link:
// eth0 (up, in use) 2, wlan0 (down) 1`.
func linkRulesLine(r PortsReport) string {
	if r.DefaultRoute == "" && len(r.LinkRules) == 0 {
		return ""
	}
	line := "default route on " + cmp.Or(r.DefaultRoute, "nothing")
	if len(r.LinkRules) == 0 {
		return line
	}
	var order []string
	count := map[string]int{}
	state := map[string]string{}
	for _, lr := range r.LinkRules {
		if count[lr.Interface] == 0 {
			order = append(order, lr.Interface)
		}
		count[lr.Interface]++
		state[lr.Interface] = lr.State
		if lr.DefaultRoute {
			state[lr.Interface] += ", in use"
		}
	}
	parts := make([]string, len(order))
	for i, name := range order {
		parts[i] = fmt.Sprintf("%s (%s) %d", name, state[name], count[name])
	}
	return line + "; ufw rules on a link: " + strings.Join(parts, ", ")
}

// judgeDockerLinks warns when Docker's own rules (DOCKER-USER and the
// chains it jumps to, which decide for published ports where ufw does not)
// let the LAN in on links that are all down or gone while the default route
// is on another: the LAN is then refused by those ports (a media server's
// firewall script that names the old Wi-Fi adapter, after a move to a
// cable). Lines like `-A CHAIN -s 192.168.1.0/24 -i wlan1 -p tcp -m
// multiport --dports 8096,4533 -j RETURN`.
func judgeDockerLinks(r *PortsReport, docker, linkLines []string, defaultRoute string) {
	links := parseLinks(linkLines)
	if len(links) == 0 || defaultRoute == "" || links[defaultRoute] != "up" {
		return
	}
	type lanRule struct{ iface, ports string }
	var rules []lanRule
	coveredHere := false
	for _, line := range docker {
		f := strings.Fields(line)
		value := func(flag string) string {
			if i := slices.Index(f, flag); i >= 0 && i+1 < len(f) {
				return f[i+1]
			}
			return ""
		}
		target := value("-j")
		if target != "RETURN" && target != "ACCEPT" {
			continue
		}
		if _, lan := lanSource(value("-s")); !lan {
			continue
		}
		iface := value("-i")
		if iface == "" || iface == defaultRoute {
			coveredHere = true
			continue
		}
		ports := cmp.Or(value("--dports"), value("--dport"))
		if p := value("-p"); p != "" && ports != "" {
			ports += "/" + p
		}
		rules = append(rules, lanRule{iface, ports})
	}
	if coveredHere || len(rules) == 0 {
		return
	}
	var named, ports []string
	for _, l := range rules {
		if links[l.iface] == "up" {
			return // meant for another LAN link that is up
		}
		if !slices.Contains(named, l.iface) {
			named = append(named, l.iface)
		}
		if l.ports != "" && !slices.Contains(ports, l.ports) {
			ports = append(ports, l.ports)
		}
	}
	r.Findings = append(r.Findings, PortsFinding{
		Code:     "lan-link-docker",
		Ports:    ports,
		Severity: "warn",
		Title:    fmt.Sprintf("%s: Docker's rules let the LAN in on %s only, not on %s, the link in use: %s refused from the LAN", r.Device, strings.Join(named, ", "), defaultRoute, strings.Join(ports, ", ")),
		Detail:   "a DOCKER-USER rule decides for Docker's published ports (ufw does not), and every rule that lets the LAN in names a link that is down or gone",
		Fix:      "make the program that writes those rules name " + defaultRoute + " (or no link), then run it again; lmice ports -d " + r.Device + " shows the rules",
	})
}
