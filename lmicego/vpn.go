// lmice vpn: a device on a full-tunnel VPN that stays in the fleet (ADR
// 0135). The internet goes through the VPN; the tailnet, the LAN, the
// fleet's other WireGuard links (lmice net's) and every connection that
// comes in on another interface (a port the router forwards) keep their
// way, and their replies leave the way they came.
//
//	lmice vpn [-d D]... [--fleet] [--exit] [-o json]   read-only; exit 4 when a part is broken
//	lmice vpn on -d D [--config PATH] [--name IFACE] [--kill-switch] [--why TEXT] [-n|-y]
//	lmice vpn off -d D [--name IFACE] [-n|-y]
//
// On Linux lmice sets it up with the system's own parts: the provider's
// WireGuard config under wg-quick (wg-quick@IFACE, Table = off) and one hook
// (vpn-beside.sh) that adds lmice's routing rules after Tailscale's, marks
// incoming connections in nftables and gives the VPN's DNS server to
// systemd-resolved. vpn-config.sh reads and writes the config on the
// device, so its key never leaves it. On a Windows PC the provider's own
// app holds the VPN and its settings, which only its window changes: lmice
// reads the PC's routes and says the steps, from the VPN's component file
// ([[vpn_step]] tables; the provider's words are data, ADR 0114).
//
// A named network namespace with a tunnel of its own (a VPN for some
// programs only) is read as a row of its own (vpnns.go).
//
// --fleet reads the devices with a recorded vpn tweak, the ones Attention
// watches. The routing itself is tested with real packets in network
// namespaces by tools/vpn-netns-test.sh.
package main

import (
	"cmp"
	_ "embed"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/probe"
	"linuxmice/lmicego/internal/toml"
	"linuxmice/lmicego/lmiceroot"
)

//go:embed vpn-beside.sh
var vpnHookScript string

//go:embed vpn-config.sh
var vpnConfigScript string

//go:embed vpn-probe.sh
var vpnProbeScript string

const (
	vpnSchema = "lmice.vpn.v1"
	// vpnHook is where the hook is installed; the probe finds lmice's own
	// configs by this name in them.
	vpnHook      = "/etc/wireguard/lmice-vpn-beside.sh"
	vpnGuardUnit = "lmice-vpn-guard.service"
	vpnDropIn    = "lmice-vpn.conf"
	vpnTweak     = "vpn-beside"
	vpnDefaultIF = "vpn0"
	vpnHandshake = 180 // seconds: WireGuard renews a session every two minutes
)

// The names lmice puts in a script: checked before they reach a shell.
var (
	vpnIfacePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,14}$`)
	vpnPathPattern  = regexp.MustCompile(`^(/|~/)[A-Za-z0-9._/ +-]{1,250}$`)
	vpnAddrPattern  = regexp.MustCompile(`^[0-9A-Fa-f.:]{2,45}$`)
)

// vpnCheck is one part of the combination, judged.
type vpnCheck struct {
	Name   string `json:"name"`  // route, handshake, server, inbound, lan, tailnet, dns, exit, rules, link:NAME
	State  string `json:"state"` // ok, broken, unknown
	Detail string `json:"detail"`
}

// vpnFinding is an Attention item, worded here (debloat's shape).
type vpnFinding struct {
	Subject  string `json:"subject"`
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix"`
	// Action is the button that gives the internet back at once: lmice
	// vpn off on a VPN lmice set up (its files kept; vpn on brings it
	// back).
	Action *AttentionAction `json:"action,omitempty"`
}

type vpnRow struct {
	Device string `json:"device"`
	// Namespace: the row is a namespaced VPN of the device's (vpnns.go),
	// with the units joined to it, its routes and the port its NAT-PMP
	// unit last logged.
	Namespace     string   `json:"namespace,omitempty"`
	Units         []string `json:"units,omitempty"`
	Routes        []string `json:"routes,omitempty"`
	ForwardedPort string   `json:"forwarded_port,omitempty"`
	// Status: on, off, other (a VPN lmice did not set up), held (down, the
	// kill switch holding the internet off), broken, offline, error, n/a.
	Status     string `json:"status"`
	Detail     string `json:"detail,omitempty"`
	OS         string `json:"os,omitempty"`
	Interface  string `json:"interface,omitempty"`
	KillSwitch bool   `json:"kill_switch,omitempty"`
	// KillSwitchState is on or off (Linux): on when the config holds the
	// internet off while the VPN is down, or lmice-vpn-guard.service is
	// enabled; KillSwitchGuard is that unit's systemctl is-enabled (it
	// holds the internet off at boot until the VPN is up).
	KillSwitchState string `json:"kill_switch_state,omitempty"`
	KillSwitchGuard string `json:"kill_switch_guard,omitempty"`
	// Server is the VPN's server in use: its peer's endpoint and the saved
	// config (lmice vpn use NAME) that holds that peer; Saved are the
	// saved configs' names.
	Server *vpnServer `json:"server,omitempty"`
	Saved  []string   `json:"saved,omitempty"`
	Exit   string     `json:"exit,omitempty"`
	Checks []vpnCheck `json:"checks,omitempty"`
	// Steps are what a person does on the device (the component's words).
	Steps []string `json:"steps,omitempty"`
}

// vpnServer is the server a VPN link uses: its peer's endpoint, and the
// saved config whose [Peer] it is, matched by the peer's public key (a
// live read) or by its endpoint (lmice-probe.service's snapshot keeps no
// key); Name is empty when no saved config holds it.
type vpnServer struct {
	Name      string `json:"name,omitempty"`
	Endpoint  string `json:"endpoint"`
	MatchedBy string `json:"matched_by,omitempty"`
}

// broken says whether the row needs a person: exit 4 and Attention.
func (r vpnRow) broken() bool {
	return r.Status == "broken" || r.Status == "held"
}

// vpnProbe is what a Linux machine said (vpn-probe.sh).
type vpnProbe struct {
	OS, Phys, Gateway                    string
	Root                                 bool
	Tools                                []string
	RouteLAN, RouteInternet, RouteMarked string
	Rules                                []string // IPv4 rule priorities
	Rules6                               []string
	Confs                                []string // lmice's own configs, by interface
	Kill                                 []string
	Active, Enabled, DNS                 map[string]string
	Guard, MarkTable                     bool
	WG                                   []string // every WireGuard link
	Handshake                            map[string]int
	// Answered: the link received something after the snapshot whose
	// handshake this is (vpn-probe.sh's answered_), so its server answers.
	Answered map[string]bool
	// Remade: the link was made again after the snapshot (its receive
	// counter is below the snapshot's), so the snapshot's handshake is the
	// old link's (vpn-probe.sh's remade_).
	Remade                                 map[string]bool
	Endpoint, RouteEndpoint, Net, RouteNet map[string]string
	Tailscale, ExitNode                    bool
	TailnetPeer, RouteTailnet, DNSTailnet  string
	Exit, ExitPhys                         string
	// Saved are the saved configs' names (lmice vpn use NAME); PeerAt is
	// each link's peer endpoint (HOST:PORT); Server the saved config that
	// holds that peer, with how it was matched ("NAME key" or "NAME
	// endpoint"); GuardState is systemctl is-enabled of the kill switch's
	// unit at boot.
	Saved          []string
	PeerAt, Server map[string]string
	GuardState     string
	// NS are the named network namespaces (vpnns.go), by name.
	NS      map[string]*vpnNS
	NSOrder []string
}

func parseVPNProbe(out string) vpnProbe {
	p := vpnProbe{Active: map[string]string{}, Enabled: map[string]string{}, DNS: map[string]string{}, Handshake: map[string]int{}, Answered: map[string]bool{}, Remade: map[string]bool{},
		Endpoint: map[string]string{}, RouteEndpoint: map[string]string{}, Net: map[string]string{}, RouteNet: map[string]string{},
		PeerAt: map[string]string{}, Server: map[string]string{}, NS: map[string]*vpnNS{}}
	for _, kv := range probe.TrimmedLines(out) {
		key, value := kv.Key, kv.Value
		value = strings.TrimSpace(value)
		perLink := func(prefix string, into map[string]string) bool {
			if name, ok := strings.CutPrefix(key, prefix); ok && name != "" {
				into[name] = value
				return true
			}
			return false
		}
		switch key {
		case "os":
			p.OS = value
		case "root":
			p.Root = value == "1"
		case "tool":
			p.Tools = append(p.Tools, value)
		case "phys":
			p.Phys = value
		case "gateway":
			p.Gateway = value
		case "route_lan":
			p.RouteLAN = value
		case "route_internet":
			p.RouteInternet = value
		case "route_marked":
			p.RouteMarked = value
		case "rule":
			p.Rules = append(p.Rules, value)
		case "rule6":
			p.Rules6 = append(p.Rules6, value)
		case "conf":
			p.Confs = append(p.Confs, value)
		case "kill_switch":
			p.Kill = append(p.Kill, value)
		case "guard":
			p.Guard = value == "1"
		case "guard_state":
			p.GuardState = value
		case "saved":
			p.Saved = append(p.Saved, value)
		case "mark_table":
			p.MarkTable = value == "1"
		case "wg":
			p.WG = append(p.WG, value)
		case "tailscale":
			p.Tailscale = value == "1"
		case "exit_node":
			p.ExitNode = value == "1"
		case "tailnet_peer":
			p.TailnetPeer = value
		case "route_tailnet":
			p.RouteTailnet = value
		case "dns_tailscale0":
			p.DNSTailnet = value
		case "exit":
			p.Exit = value
		case "exit_phys":
			p.ExitPhys = value
		default:
			if p.parseNS(key, value) {
				continue
			}
			if name, ok := strings.CutPrefix(key, "answered_"); ok && name != "" {
				p.Answered[name] = value == "1"
				continue
			}
			if name, ok := strings.CutPrefix(key, "remade_"); ok && name != "" {
				p.Remade[name] = value == "1"
				continue
			}
			if name, ok := strings.CutPrefix(key, "handshake_"); ok {
				if n, err := strconv.Atoi(value); err == nil {
					p.Handshake[name] = n
				}
				continue
			}
			_ = perLink("endpoint_", p.PeerAt) || perLink("server_", p.Server) || perLink("active_", p.Active) || perLink("enabled_", p.Enabled) || perLink("dns_", p.DNS) ||
				perLink("route_ep_", p.RouteEndpoint) || perLink("ep_", p.Endpoint) ||
				perLink("route_net_", p.RouteNet) || perLink("net_", p.Net)
		}
	}
	return p
}

func (p vpnProbe) has(tool string) bool { return slices.Contains(p.Tools, tool) }

// lmiceRules says whether lmice's rules are there (IPv4; the hook adds both
// families at once).
func (p vpnProbe) lmiceRules() bool {
	for _, pref := range []string{"5280", "5281", "5290"} {
		if !slices.Contains(p.Rules, pref) {
			return false
		}
	}
	return true
}

// judgeVPN turns a Linux machine's read into its row.
func judgeVPN(device string, p vpnProbe) vpnRow {
	row := vpnRow{Device: device, OS: "Linux", Saved: p.Saved}
	if len(p.Confs) > 0 {
		row.Interface = p.Confs[0]
		row.KillSwitch = slices.Contains(p.Kill, row.Interface)
	}
	row.KillSwitchState, row.KillSwitchGuard = "off", cmp.Or(p.GuardState, "not installed")
	if row.KillSwitch || p.Guard {
		row.KillSwitchState = "on"
	}
	iface := row.Interface
	if iface == "" {
		switch {
		case p.RouteInternet == "tailscale0":
			row.Status, row.Detail = "off", "the internet goes through a Tailscale exit node"
		case p.RouteInternet != "" && p.RouteInternet != "none" && p.RouteInternet != p.Phys:
			// A VPN lmice did not set up: its parts are its own, the rest
			// of the fleet's is still read.
			row.Status = "other"
			row.Detail = "the internet goes through " + p.RouteInternet + ", a VPN lmice did not set up"
			row.Checks = vpnCommonChecks(p, p.RouteInternet)
			if vpnAnyBroken(row.Checks) {
				row.Status = "broken"
			}
		default:
			row.Status, row.Detail = "off", "the internet goes the direct way ("+cmp.Or(p.Phys, "no default route")+")"
		}
		return row
	}
	active := p.Active[iface] == "active"
	link := slices.Contains(p.WG, iface)
	if !active || !link {
		switch {
		case row.KillSwitch && p.lmiceRules():
			row.Status = "held"
			row.Detail = fmt.Sprintf("%s is down and the kill switch holds the internet off; the tailnet, the LAN and incoming connections still work", iface)
		case p.Enabled[iface] == "enabled":
			row.Status = "broken"
			row.Detail = fmt.Sprintf("wg-quick@%s starts at boot but does not run now", iface)
		default:
			row.Status = "off"
			row.Detail = fmt.Sprintf("off (lmice vpn off): /etc/wireguard/%s.conf is kept; lmice vpn on -d %s starts it again", iface, device)
		}
		return row
	}
	var checks []vpnCheck
	route := vpnCheck{Name: "route", State: "ok", Detail: "the internet goes through " + iface}
	if p.RouteInternet != iface {
		route.State, route.Detail = "broken", fmt.Sprintf("the internet goes through %s, not %s", cmp.Or(p.RouteInternet, "nothing"), iface)
	}
	checks = append(checks, route)
	rules := vpnCheck{Name: "rules", State: "ok", Detail: "lmice's rules 5280-5290 after Tailscale's, and the mark for incoming connections"}
	if !p.lmiceRules() || (p.Root && !p.MarkTable) {
		rules.State, rules.Detail = "broken", "lmice's routing rules or its nftables table inet lmice_vpn are missing: systemctl restart wg-quick@"+iface+" puts them back"
	}
	checks = append(checks, rules)
	hs := vpnCheck{Name: "handshake"}
	switch age, ok := p.Handshake[iface]; {
	case !p.Root:
		hs.State, hs.Detail = "unknown", "reading the handshake needs root (sudo -n)"
	case p.Remade[iface] && p.Answered[iface]:
		hs.State, hs.Detail = "ok", "the VPN's server answered: the link was made again after lmice's last root read (lmice vpn use or on) and has received data since"
	case p.Remade[iface]:
		hs.State, hs.Detail = "unknown", "the link was made again after lmice's last root read (lmice vpn use or on) and has received nothing yet; the next read (within 15 minutes) or lmice vpn on -d "+device+" reads its handshake"
	case !ok:
		hs.State, hs.Detail = "broken", "no handshake with the VPN's server: it does not answer, or the config's key is not one it knows"
	case age > vpnHandshake && p.Answered[iface]:
		hs.State, hs.Detail = "ok", fmt.Sprintf("the VPN's server answered: the link received data since lmice's last root read, whose handshake was %d s ago", age)
	case age > vpnHandshake:
		hs.State, hs.Detail = "broken", fmt.Sprintf("the last handshake with the VPN's server was %d s ago: it does not answer now", age)
	default:
		hs.State, hs.Detail = "ok", fmt.Sprintf("the VPN's server answered %d s ago", age)
	}
	checks = append(checks, hs)
	if c, server := vpnServerCheck(p, iface); c.Name != "" {
		checks, row.Server = append(checks, c), server
	}
	checks = append(checks, vpnCommonChecks(p, iface)...)
	dns := vpnCheck{Name: "dns", State: "ok", Detail: "names go to the VPN's DNS server (" + iface + ": ~.)"}
	switch {
	case !strings.Contains(p.DNS[iface], "~."):
		dns.State, dns.Detail = "unknown", "the VPN's config gave no DNS server, or systemd-resolved does not run: names resolve as before the VPN"
	case strings.Contains(p.DNSTailnet, "~.") && slices.Contains(p.Rules, "5205"):
		dns.Detail += "; tailscale0 takes every name too (the tailnet's DNS overrides local DNS): Tailscale asks the tailnet's DNS servers through the VPN as well (rule 5205)"
	case strings.Contains(p.DNSTailnet, "~."):
		// Tailscale's own packets keep the physical way, its DNS questions
		// to the tailnet's servers too: they would see the physical address.
		dns.State = "broken"
		dns.Detail += "; tailscale0 takes every name too (the tailnet's DNS overrides local DNS), and Tailscale asks the tailnet's DNS servers on the physical way, so they see this device's own address; lmice vpn on -d " + device + " -y sends them through the VPN (rule 5205)"
	}
	checks = append(checks, dns)
	if p.Exit != "" || p.ExitPhys != "" {
		exit := vpnCheck{Name: "exit", State: "ok", Detail: fmt.Sprintf("the internet sees %s; without the VPN it saw %s", p.Exit, p.ExitPhys)}
		switch {
		case p.Exit == "" || p.ExitPhys == "":
			exit.State, exit.Detail = "unknown", "the address service did not answer both ways"
		case p.Exit == p.ExitPhys:
			exit.State, exit.Detail = "broken", "the internet sees "+p.Exit+", the same address as without the VPN"
		}
		row.Exit = p.Exit
		checks = append(checks, exit)
	}
	row.Checks = checks
	row.Status, row.Detail = "on", "the internet goes through "+iface
	if row.KillSwitch {
		row.Detail += ", with the kill switch"
	}
	if vpnAnyBroken(checks) {
		row.Status = "broken"
	}
	return row
}

// vpnServerCheck names the server iface uses: the saved config that holds
// its peer, or the endpoint alone. It is never broken: a server no saved
// config names is unknown. No check without an endpoint or saved configs.
func vpnServerCheck(p vpnProbe, iface string) (vpnCheck, *vpnServer) {
	ep := p.PeerAt[iface]
	if ep == "" && len(p.Saved) == 0 {
		return vpnCheck{}, nil
	}
	c := vpnCheck{Name: "server", State: "unknown"}
	name, how, _ := strings.Cut(p.Server[iface], " ")
	switch {
	case ep == "":
		c.Detail = "the peer's endpoint was not read (it needs root, or lmice-probe.service's snapshot)"
		return c, nil
	case name != "":
		c.State, c.Detail = "ok", name+" ("+ep+")"
		return c, &vpnServer{Name: name, Endpoint: ep, MatchedBy: how}
	}
	c.Detail = ep + ": the peer of no saved config (" + vpnSavedDir + "NAME.conf)"
	return c, &vpnServer{Endpoint: ep}
}

// vpnCommonChecks are the parts of the fleet that must keep their way,
// whichever VPN holds the internet: the LAN, incoming connections, the
// tailnet and every other WireGuard link.
func vpnCommonChecks(p vpnProbe, iface string) []vpnCheck {
	var checks []vpnCheck
	lan := vpnCheck{Name: "lan", State: "ok", Detail: fmt.Sprintf("the LAN's router %s is reached on %s", p.Gateway, p.Phys)}
	switch {
	case p.Gateway == "":
		lan.State, lan.Detail = "unknown", "no default gateway in the main table"
	case p.RouteLAN != p.Phys:
		lan.State, lan.Detail = "broken", fmt.Sprintf("the LAN's router %s is reached through %s, not %s", p.Gateway, cmp.Or(p.RouteLAN, "nothing"), p.Phys)
	}
	checks = append(checks, lan)
	if iface != "" {
		in := vpnCheck{Name: "inbound", State: "ok", Detail: "a connection that came in on " + p.Phys + " (a forwarded port) is answered on " + p.Phys}
		if p.RouteMarked != p.Phys {
			in.State, in.Detail = "broken", fmt.Sprintf("replies to a connection that came in on %s would leave through %s: a forwarded port does not answer", p.Phys, cmp.Or(p.RouteMarked, "nothing"))
		}
		checks = append(checks, in)
	}
	if p.Tailscale {
		ts := vpnCheck{Name: "tailnet", State: "ok", Detail: "tailnet peers are reached on tailscale0"}
		switch {
		case p.ExitNode:
			ts.State, ts.Detail = "broken", "a Tailscale exit node and the VPN both take the internet: turn one off (tailscale set --exit-node=)"
		case p.TailnetPeer == "":
			ts.State, ts.Detail = "unknown", "no tailnet peer in Tailscale's table 52 to check"
		case p.RouteTailnet != "tailscale0":
			ts.State, ts.Detail = "broken", fmt.Sprintf("the tailnet peer %s is reached through %s, not tailscale0", p.TailnetPeer, cmp.Or(p.RouteTailnet, "nothing"))
		}
		checks = append(checks, ts)
	}
	for _, l := range p.WG {
		if l == iface {
			continue
		}
		c := vpnCheck{Name: "link:" + l, State: "ok", Detail: l + "'s network and its peer keep their way"}
		switch {
		case p.Net[l] != "" && p.RouteNet[l] != l:
			c.State, c.Detail = "broken", fmt.Sprintf("%s's network %s is reached through %s, not %s", l, p.Net[l], cmp.Or(p.RouteNet[l], "nothing"), l)
		case iface != "" && p.Endpoint[l] != "" && p.RouteEndpoint[l] != p.Phys:
			c.State, c.Detail = "broken", fmt.Sprintf("%s's peer %s is reached through %s, not %s: start %s before the VPN (systemctl restart wg-quick@%s)", l, p.Endpoint[l], cmp.Or(p.RouteEndpoint[l], "nothing"), p.Phys, l, iface)
		}
		checks = append(checks, c)
	}
	return checks
}

func vpnAnyBroken(checks []vpnCheck) bool {
	for _, c := range checks {
		if c.State == "broken" {
			return true
		}
	}
	return false
}

// vpnFindings are a row's Attention items.
func vpnFindings(row vpnRow) []vpnFinding {
	if !row.broken() {
		return nil
	}
	f := vpnFinding{Subject: row.Device, Severity: "warn", Fix: "lmice vpn -d " + row.Device}
	if row.Namespace != "" {
		var parts []string
		for _, c := range row.Checks {
			if c.State == "broken" {
				parts = append(parts, c.Detail)
			}
		}
		f.Subject, f.Code = row.Device+"/"+row.Namespace, "namespace"
		f.Title = fmt.Sprintf("%s: the VPN of namespace %s does not hold its way out", row.Device, row.Namespace)
		f.Detail = strings.Join(parts, "; ")
		f.Fix += " shows its routes; the namespace's own setup (" + cmp.Or(strings.Join(row.Units, ", "), "its units") + ") sets them"
		return []vpnFinding{f}
	}
	switch row.Status {
	case "held":
		f.Code, f.Title, f.Detail = "held", row.Device+": the VPN is down and the kill switch holds the internet off", row.Detail
		f.Fix = fmt.Sprintf("lmice services logs wg-quick@%s --device %s says why; lmice vpn off -d %s -y gives the internet back without the VPN", row.Interface, row.Device, row.Device)
	default:
		var parts []string
		for _, c := range row.Checks {
			if c.State == "broken" {
				parts = append(parts, c.Detail)
			}
		}
		if len(parts) == 0 {
			parts = append(parts, row.Detail)
		}
		f.Code, f.Title, f.Detail = "broken", row.Device+": the VPN and the fleet's ways do not work together", strings.Join(parts, "; ")
		if len(row.Steps) > 0 {
			f.Fix += " shows the steps"
		}
	}
	if row.Interface != "" {
		f.Action = &AttentionAction{Kind: "vpn-off", Device: row.Device, Label: "Turn the VPN off: plain internet back",
			Command: "lmice vpn off -d " + row.Device + " -y", Note: "Stops the VPN on " + row.Device + " and keeps its files: the internet goes the direct way again, without the VPN. lmice vpn on -d " + row.Device + " brings it back."}
	}
	return []vpnFinding{f}
}

// vpnRun runs a script on a machine (a variable: tests answer for it).
var vpnRun = func(m Machine, this, sh, ps string, timeout time.Duration) (string, error) {
	out, r, err := scriptOn(m, this, sh, ps, timeout)
	if err == nil && r.Code != 0 && r.Code != 4 {
		err = fmt.Errorf("%s: exit %d: %s", m.ID, r.Code, strings.TrimSpace(lastLine(out)))
	}
	return out, err
}

// readVPN reads one device: a report from lmice-probe.service's snapshot
// where it is fresh (no sudo), live through sudo -n when live (on and off,
// before and after their change).
func readVPN(m Machine, this string, exit, live bool) (vpnRow, vpnProbe) {
	row := vpnRow{Device: m.ID}
	sh := lmiceroot.CallerScript + vpnProbeScript
	if !live {
		sh = lmiceroot.SnapshotReadOnly + sh
	}
	if exit {
		sh = "LMICE_VPN_EXIT=1\n" + sh
	}
	ps := vpnWindowsScript
	if exit {
		ps = "$lmiceVpnExit = $true\n" + ps
	}
	out, err := vpnRun(m, this, sh, ps, 60*time.Second)
	if err != nil {
		row.Status, row.Detail = "error", err.Error()
		if m.ID != this && m.leftAlone() != "" {
			row.Status, row.Detail = "offline", m.leftAlone()
		}
		return row, vpnProbe{}
	}
	if m.Windows {
		row = judgeVPNWindows(m.ID, parseVPNWindows(out))
		row.Steps = vpnSteps("windows", m.ID)
		return row, vpnProbe{}
	}
	p := parseVPNProbe(out)
	if p.OS != "Linux" {
		row.Status, row.Detail, row.OS = "n/a", cmp.Or(p.OS, "this system")+": not built for it yet (Linux and Windows)", p.OS
		return row, p
	}
	row = judgeVPN(m.ID, p)
	if row.Status == "off" || row.Status == "other" || row.broken() {
		row.Steps = vpnSteps("linux", m.ID)
	}
	return row, p
}

// cmdVpn is `lmice vpn` in the command table (main.go): its help and how it runs.
var cmdVpn = Command{
	Name:    "vpn",
	About:   "A device on a full-tunnel VPN that stays in the fleet (ADR 0135): the internet through the VPN, while the tailnet (and a remote desktop over it), the LAN, the fleet's other WireGuard links and every port the router forwards keep their way, replies leaving the way they came; reads whether it is on, each of those ways, the VPN's handshake, its DNS and with --exit the address the internet sees, exit 4 when the combination is broken (Attention warns); on Linux `on` sets the provider's WireGuard config up under wg-quick with lmice's rules after Tailscale's, an optional kill switch that never cuts the tailnet or the LAN, switched on its own with `kill-switch on|off` (a later `on` keeps it as it is), stopped again by itself when the LAN or the tailnet is lost, recorded as a tweak; `off` stops it and keeps its files; on a Windows PC the provider's app holds the VPN and lmice reads its effect and says the steps in the app (from the VPN's component file)",
	Details: "On Linux, lmice vpn on -d D --config PATH takes the provider's WireGuard config from PATH on the device (it never leaves the device; no key is printed) and writes /etc/wireguard/IFACE.conf (vpn0 unless --name) with Table = off and lmice's hook, " + vpnHook + ". The hook adds rules after Tailscale's 5210-5270: 5280 sends marked packets (the VPN's own, and replies to connections that came in on another interface, marked by nftables table inet lmice_vpn) through the main table; 5281 keeps every route of the main table but its default (the LAN, Docker's bridges, other WireGuard links); 5282 keeps each other WireGuard link's peer on the physical way; 5290 sends the rest through the VPN. The VPN's DNS server takes every name in systemd-resolved; Tailscale's MagicDNS keeps its names. With --kill-switch the internet stays unreachable while the VPN is down and at boot until it is up; the tailnet, the LAN and incoming connections are not cut. A program on the device that answers UDP from the internet waits for the VPN while the kill switch holds it off.\n\nThe read (lmice vpn -d D) names the server in use: the server check gives the saved config (~/.config/linuxmice/vpn/NAME.conf) whose [Peer] the link has, matched by the peer's public key when read live and by its endpoint from lmice-probe.service's snapshot, which keeps no key, with that endpoint (server in the JSON; saved lists the saved configs' names); no key of a config is printed. The kill switch line says on or off and how lmice-vpn-guard.service stands (kill_switch_state, kill_switch_guard).\n\nEach named network namespace (ip netns) that holds a tunnel of its own, a VPN for some programs only, is a row of its own (namespace in the JSON), read without root through /proc of a process of a unit joined to it (NetworkNamespacePath): its routes, its tunnel (the link of a default route without a gateway), its handshake (only where root or sudo -n may enter it; else what the tunnel received), and the port a unit in it whose name says NAT-PMP last logged (forwarded_port). A route with a gateway, or a default route, on another link is broken: exit 4 and Attention. Namespace, tunnel and units are found, never named in settings.\n\nThe Windows read is lmice's own measurement: which adapter takes the internet, the tailnet's route and tailscale ping, MagicDNS, the LAN's router. The provider's app settings are its window's.",
	Example: "lmice vpn --fleet; lmice vpn -d D --exit; lmice vpn on -d D --config ~/wg.conf -n; lmice vpn on -d D --config ~/wg.conf --kill-switch -y; lmice vpn -d D --site example.org; lmice vpn use iceland -d D --site example.org --exit -y; lmice vpn kill-switch off -d D -y; lmice vpn off -d D -y; lmice vpn on -d PC",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Options: -d D (that device), --fleet (every device with lmice's VPN recorded), --exit (ask an address service which address the internet sees, both ways), --site HOST (Linux, HTTPS GET / through the active VPN, no redirects, exit 4 unless 2xx, also after use NAME, leaves the chosen VPN active), -o json; use NAME -d D (on with the config saved on the device as ~/.config/linuxmice/vpn/NAME.conf, one per server to switch to) [--kill-switch|--no-kill-switch] [--why TEXT] -n|-y; on -d D [--config PATH] [--name IFACE] [--kill-switch|--no-kill-switch] [--why TEXT] -n|-y; kill-switch on|off -d D -n|-y; off -d D [--name IFACE] [--why TEXT] -n|-y\n",
	run:     runVPN,
}

func runVPN(opts cli.Options, out io.Writer) error {
	words, why, err := macPowerArgs(opts.Rest)
	if err != nil {
		return err
	}
	var exit, kill, killSet bool
	var site string
	// lmice's global options are read first, and they take --config as
	// the fleet file's path; for vpn it is the provider's WireGuard config.
	config, name := opts.Config, ""
	opts.Config = ""
	var rest []string
	for i := 0; i < len(words); i++ {
		switch w := words[i]; w {
		case "--site":
			if site != "" || i+1 >= len(words) {
				return cli.UsageError("--site needs one hostname")
			}
			i++
			site = words[i]
			if err := validateVPNSite(site); err != nil {
				return cli.UsageError(err.Error())
			}
		case "--exit":
			exit = true
		case "--kill-switch":
			kill, killSet = true, true
		case "--no-kill-switch":
			kill, killSet = false, true
		case "--config", "--name":
			if i+1 >= len(words) {
				return cli.UsageError(w + " needs a value")
			}
			if w == "--config" {
				config = words[i+1]
			} else {
				name = words[i+1]
			}
			i++
		default:
			rest = append(rest, w)
		}
	}
	if name != "" && !vpnIfacePattern.MatchString(name) {
		return cli.UsageError(fmt.Sprintf("--name %q is not an interface name (a letter, then letters, digits, _ or -, at most 15)", name))
	}
	if config != "" && (!vpnPathPattern.MatchString(config) || strings.Contains(config, "..")) {
		return cli.UsageError(fmt.Sprintf("--config %q is not a plain path on the device (absolute, or under ~/)", config))
	}
	if site != "" && len(rest) > 0 && rest[0] != "use" {
		return cli.UsageError("--site goes with lmice vpn or lmice vpn use NAME")
	}
	switch {
	case len(rest) == 0:
		if killSet || config != "" || name != "" {
			return cli.UsageError("--kill-switch, --no-kill-switch, --config and --name go with lmice vpn on")
		}
		return showVPN(opts, exit, site, out)
	case len(rest) == 1 && rest[0] == "on":
		return vpnOn(opts, config, name, kill, killSet, why, exit, site, out)
	case len(rest) == 2 && rest[0] == "use":
		// A config saved on the device under a name of the person's own
		// (a country, a city): lmice vpn on with it, every check the same.
		if config != "" {
			return cli.UsageError("lmice vpn use NAME takes no --config: NAME is " + vpnSavedDir + "NAME.conf on the device")
		}
		if !vpnSavedName.MatchString(rest[1]) {
			return cli.UsageError(fmt.Sprintf("lmice vpn use %q: a saved config's name is lowercase letters, digits and -, as in %sNAME.conf", rest[1], vpnSavedDir))
		}
		return vpnOn(opts, vpnSavedDir+rest[1]+".conf", name, kill, killSet, why, exit, site, out)
	case len(rest) == 2 && rest[0] == "kill-switch" && (rest[1] == "on" || rest[1] == "off"):
		// The kill switch alone, on a VPN lmice set up already; the rest of
		// it as it is.
		if killSet || config != "" {
			return cli.UsageError("lmice vpn kill-switch on|off -d D takes no --config or --kill-switch")
		}
		return vpnOn(opts, "", name, rest[1] == "on", true, why, exit, site, out)
	case len(rest) == 1 && rest[0] == "off":
		return vpnOff(opts, name, why, out)
	}
	return cli.UsageError(vpnUsage)
}

// vpnSavedDir holds a device's saved provider configs, one per server it
// may switch to, each NAME.conf (lmice vpn use NAME).
const vpnSavedDir = "~/.config/linuxmice/vpn/"

var vpnSavedName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

const vpnUsage = "usage: lmice vpn [-d D]... [--fleet] [--exit] [--site HOST] | lmice vpn use NAME -d D [--exit] [--site HOST] [-n|-y] | lmice vpn on -d D [--config PATH] [--name IFACE] [--kill-switch|--no-kill-switch] [--why TEXT] [-n|-y] | lmice vpn kill-switch on|off -d D [-n|-y] | lmice vpn off -d D [--name IFACE] [-n|-y]"

// vpnFleet are the devices with a recorded vpn tweak: the ones --fleet
// reads (and Attention watches).
func vpnFleet(machines []Machine) []Machine {
	fleetFile, err := fleetFilePath()
	if err != nil {
		return nil
	}
	var out []Machine
	for _, m := range machines {
		tweaks, err := loadTweaks(fleetFile, m.ID)
		if err != nil {
			continue
		}
		if slices.ContainsFunc(tweaks, func(t Tweak) bool { return t.Name == vpnTweak }) {
			out = append(out, m)
		}
	}
	return out
}

// A site can refuse a healthy VPN. Keep that result out of VPN repair actions.
func addVPNSite(row *vpnRow, m Machine, this, site string) bool {
	if site == "" {
		return true
	}
	c := vpnCheck{"site", "unknown", site + " requires an active lmice VPN on Linux"}
	if row.OS == "Linux" && row.Status == "on" && vpnIfacePattern.MatchString(row.Interface) {
		c = checkVPNSite(m, this, row.Interface, site)
	}
	row.Checks = append(row.Checks, c)
	return c.State == "ok"
}

func showVPN(opts cli.Options, exit bool, site string, out io.Writer) error {
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	var targets []Machine
	if opts.Fleet && len(opts.Devices) == 0 {
		targets = vpnFleet(machines)
	} else if targets, err = machinesFor(this, machines, opts); err != nil {
		return err
	}
	read := make([][]vpnRow, len(targets))
	siteOK := make([]bool, len(targets))
	var wg sync.WaitGroup
	for i, m := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			row, p := readVPN(m, this, exit, false)
			siteOK[i] = addVPNSite(&row, m, this, site)
			// Each namespaced VPN is a row of its own after the device's.
			read[i] = append([]vpnRow{row}, judgeVPNNamespaces(m.ID, p)...)
		}()
	}
	wg.Wait()
	var rows []vpnRow
	for _, r := range read {
		rows = append(rows, r...)
	}
	var findings []vpnFinding
	for _, row := range rows {
		findings = append(findings, vpnFindings(row)...)
	}
	if opts.JSON {
		if findings == nil {
			findings = []vpnFinding{}
		}
		if err := cli.WriteJSON(out, map[string]any{"schema_version": vpnSchema, "devices": rows, "attention": findings}); err != nil {
			return err
		}
	} else {
		if len(rows) == 0 {
			fmt.Fprintln(out, "no device has a VPN lmice set up (lmice vpn -d D reads one)")
		}
		for _, row := range rows {
			fmt.Fprint(out, textVPN(row))
		}
	}
	if len(findings) > 0 || slices.Contains(siteOK, false) || (site != "" && len(targets) == 0) {
		return cli.ErrFound
	}
	return nil
}

func textVPN(row vpnRow) string {
	var b strings.Builder
	if row.Namespace != "" {
		fmt.Fprintf(&b, "%s, namespace %s: %s", row.Device, row.Namespace, row.Status)
	} else {
		fmt.Fprintf(&b, "%s: %s", row.Device, row.Status)
	}
	if row.Detail != "" {
		fmt.Fprintf(&b, ": %s", row.Detail)
	}
	b.WriteString("\n")
	for _, c := range row.Checks {
		fmt.Fprintf(&b, "  %-10s %-7s %s\n", c.Name, c.State, c.Detail)
	}
	if len(row.Routes) > 0 {
		fmt.Fprintf(&b, "  routes: %s\n", strings.Join(row.Routes, "; "))
	}
	if len(row.Saved) > 0 {
		fmt.Fprintf(&b, "  saved: %s\n", strings.Join(row.Saved, ", "))
	}
	if row.KillSwitchState != "" && row.Status != "error" && row.Status != "offline" && row.Status != "n/a" {
		fmt.Fprintf(&b, "  kill switch: %s (%s %s)\n", row.KillSwitchState, vpnGuardUnit, row.KillSwitchGuard)
	}
	if len(row.Steps) > 0 {
		b.WriteString("  steps:\n")
		for i, s := range row.Steps {
			fmt.Fprintf(&b, "    %d. %s\n", i+1, s)
		}
	}
	return b.String()
}

// vpnStep is one [[vpn_step]] of a component file: what a person does on a
// platform, in the provider's words.
type vpnStep struct {
	Component, Platform, Text string
}

// loadVPNSteps reads every component file's [[vpn_step]] tables.
func loadVPNSteps(dir string) ([]vpnStep, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.toml"))
	if err != nil {
		return nil, err
	}
	var steps []vpnStep
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		component := strings.TrimSuffix(filepath.Base(path), ".toml")
		for _, section := range tomlArrayTables(string(raw), "vpn_step") {
			s := vpnStep{Component: component}
			p := toml.NewScanner(section)
			for p.SkipBlank(); !p.Done(); p.SkipBlank() {
				key, value, err := p.KeyValue()
				if err != nil {
					return nil, fmt.Errorf("%s: [[vpn_step]]: %w", filepath.Base(path), err)
				}
				text, _ := value.(string)
				switch key {
				case "platform":
					s.Platform = text
				case "text":
					s.Text = text
				default:
					return nil, fmt.Errorf("%s: [[vpn_step]]: %s is not a key of a step (platform, text)", filepath.Base(path), key)
				}
			}
			if (s.Platform != "linux" && s.Platform != "windows") || s.Text == "" {
				return nil, fmt.Errorf("%s: [[vpn_step]]: needs platform (linux or windows) and text", filepath.Base(path))
			}
			steps = append(steps, s)
		}
	}
	return steps, nil
}

// vpnSteps are the steps for a platform, {device} filled in, each with its
// component's name where there are several.
func vpnSteps(platform, device string) []string {
	steps, err := loadVPNSteps(ssoComponentsDir())
	if err != nil {
		return []string{"the VPN components' steps cannot be read: " + err.Error()}
	}
	components := map[string]bool{}
	for _, s := range steps {
		if s.Platform == platform {
			components[s.Component] = true
		}
	}
	var out []string
	for _, s := range steps {
		if s.Platform != platform {
			continue
		}
		text := strings.ReplaceAll(s.Text, "{device}", device)
		if len(components) > 1 {
			text = s.Component + ": " + text
		}
		out = append(out, text)
	}
	return out
}

// vpnOn sets the VPN up on a Linux device; on a Windows PC it reads the PC
// and says the steps, and records them as a tweak once the PC shows them
// done.
// vpnOn sets the VPN up or changes it. killSet says the kill switch was
// named (--kill-switch, --no-kill-switch, kill-switch on|off); otherwise a
// VPN that is there keeps the kill switch it has.
func vpnOn(opts cli.Options, config, name string, kill, killSet bool, why string, exit bool, site string, out io.Writer) (err error) {
	if len(opts.Devices) != 1 || opts.Fleet {
		return cli.UsageError("lmice vpn on changes one device: -d D")
	}
	this, m, err := oneMachine(opts)
	if err != nil {
		return err
	}
	if m.Windows {
		if site != "" {
			return cli.UsageError("--site requires a Linux VPN")
		}
		return vpnOnWindows(opts, m, this, config != "" || name != "" || killSet, why, out)
	}
	row, p := readVPN(m, this, false, true)
	if row.Status == "error" || row.Status == "offline" || row.Status == "n/a" {
		return fmt.Errorf("%s: %s", m.ID, row.Detail)
	}
	iface := cmp.Or(name, cmp.Or(row.Interface, vpnDefaultIF))
	switch {
	case !p.Root:
		return fmt.Errorf("%s: lmice's account there needs root without a password (sudo -n) for this", m.ID)
	case !p.has("wg-quick") || !p.has("nft"):
		return fmt.Errorf("%s: needs wireguard-tools and nftables: sudo apt install wireguard-tools nftables", m.ID)
	case row.Status == "other":
		return fmt.Errorf("%s: %s; take that one down first (lmice vpn is one VPN beside the tailnet)", m.ID, row.Detail)
	case row.Interface != "" && iface != row.Interface:
		return fmt.Errorf("%s: lmice's VPN there is %s already (--name %s, or lmice vpn off -d %s first)", m.ID, row.Interface, row.Interface, m.ID)
	case p.Phys == "":
		return fmt.Errorf("%s: no default route in the main table: the VPN needs the physical way to reach its server", m.ID)
	case p.ExitNode:
		return fmt.Errorf("%s: a Tailscale exit node takes the internet; turn it off first (tailscale set --exit-node=)", m.ID)
	}
	if !killSet {
		kill = row.KillSwitch
	}
	if config == "" && row.Interface == "" {
		return cli.UsageError(fmt.Sprintf("%s has no VPN of lmice's yet: give the provider's WireGuard config with --config PATH (a file on %s)%s", m.ID, m.ID, vpnStepsLine("linux", m.ID)))
	}
	var facts vpnFacts
	if config != "" {
		said, err := vpnRun(m, this, vpnRootScript(vpnFactsScript(config)), "", 60*time.Second)
		if err != nil {
			return err
		}
		if facts, err = parseVPNFacts(said); err != nil {
			return fmt.Errorf("%s: %s: %v", m.ID, config, err)
		}
	}
	var plan []string
	if config != "" {
		plan = append(plan, fmt.Sprintf("write /etc/wireguard/%s.conf (0600) from %s: its own lines (address %s, server %s), its DNS %s given to systemd-resolved for every name, and lmice's lines Table = off, FwMark and the hook (a file there kept as .bak-DATE)", iface, config, facts.Address, facts.Endpoint, cmp.Or(facts.DNS, "none")))
	}
	plan = append(plan,
		"install the hook "+vpnHook+": rules 5280-5290 after Tailscale's (the LAN, the tailnet, the fleet's other WireGuard links and incoming connections keep their way), the internet through "+iface,
		fmt.Sprintf("start wg-quick@%s after the other WireGuard links, now and at boot; if then the LAN's router or the tailnet is not reached the old way, or the VPN's server does not answer within 20 s, stop it again", iface))
	switch {
	case kill:
		plan = append(plan, "the kill switch: while "+iface+" is down, and at boot until it is up ("+vpnGuardUnit+"), the internet is unreachable; the tailnet, the LAN and incoming connections are not")
	case row.KillSwitch:
		plan = append(plan, "the kill switch off: while "+iface+" is down, the internet goes the direct way")
	}
	if config == "" && row.Status == "on" {
		plan = append(plan, iface+" restarts for it: the internet pauses a few seconds; the tailnet, the LAN and incoming connections do not")
	}
	if row.Status == "on" && config == "" && kill == row.KillSwitch {
		fmt.Fprint(out, textVPN(row))
		return nil
	}
	if site != "" {
		plan = append(plan, "check https://"+site+"/ through "+iface+" after switching (keep the new server even if the site fails)")
	}
	question := fmt.Sprintf("On %s: %s?", m.ID, strings.Join(plan, "; "))
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("vpn.on", question, err) }()
	script := vpnApplyScript(iface, config, kill, p, backupDate())
	said, runErr := vpnRun(m, this, vpnRootScript(script), "", 120*time.Second)
	after, _ := readVPN(m, this, exit, true)
	siteOK := true
	if runErr == nil && strings.Contains(said, "done=1") {
		siteOK = addVPNSite(&after, m, this, site)
	} else if site != "" {
		siteOK = false
	}
	var saved string
	if strings.Contains(said, "done=1") {
		t := Tweak{Name: vpnTweak, Why: why, Since: backupDate(),
			What:  fmt.Sprintf("the internet through the VPN %s (wg-quick@%s, lmice vpn on), the tailnet, the LAN, the fleet's other WireGuard links and incoming connections beside it (ADR 0135)%s", iface, iface, map[bool]string{true: ", with the kill switch", false: ""}[kill]),
			Paths: []string{"/etc/wireguard/" + iface + ".conf", vpnHook, "/etc/systemd/system/wg-quick@" + iface + ".service.d/" + vpnDropIn},
			Units: []string{"wg-quick@" + iface + ".service"},
			Undo:  "lmice vpn off -d " + m.ID + " -y (stops it and takes lmice's rules away; the files stay)"}
		if kill {
			t.Paths = append(t.Paths, "/etc/systemd/system/"+vpnGuardUnit)
			t.Units = append(t.Units, vpnGuardUnit)
		}
		saved = saveTweak(m.ID, t, "lmice vpn on", false)
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, map[string]any{"schema_version": vpnSchema, "device": after, "tweak": saved}); err != nil {
			return err
		}
	} else {
		fmt.Fprint(out, textVPN(after))
		if saved != "" {
			fmt.Fprintln(out, "  tweak "+vpnTweak+" "+saved)
		}
	}
	if strings.Contains(said, "rolled_back=1") {
		return fmt.Errorf("%s: the VPN was stopped again: %s", m.ID, strings.TrimSpace(vpnSaid(said, "why")))
	}
	if runErr != nil {
		return fmt.Errorf("%s: %v", m.ID, runErr)
	}
	if after.broken() || !siteOK {
		return cli.ErrFound
	}
	return nil
}

// vpnStepsLine is the steps as one line's tail, for an error.
func vpnStepsLine(platform, device string) string {
	steps := vpnSteps(platform, device)
	if len(steps) == 0 {
		return ""
	}
	return ". " + strings.Join(steps, " ")
}

// vpnSaid is the value of a KEY=VALUE line a script printed.
func vpnSaid(out, key string) string {
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), key+"="); ok {
			return v
		}
	}
	return ""
}

func vpnOff(opts cli.Options, name, why string, out io.Writer) (err error) {
	if len(opts.Devices) != 1 || opts.Fleet {
		return cli.UsageError("lmice vpn off changes one device: -d D")
	}
	this, m, err := oneMachine(opts)
	if err != nil {
		return err
	}
	if m.Windows {
		fmt.Fprintf(out, "%s: lmice changes nothing of the VPN app on a Windows PC: disconnect in the app, or quit it; lmice vpn -d %s reads the PC after\n", m.ID, m.ID)
		return nil
	}
	row, p := readVPN(m, this, false, true)
	if row.Status == "error" || row.Status == "offline" || row.Status == "n/a" {
		return fmt.Errorf("%s: %s", m.ID, row.Detail)
	}
	iface := cmp.Or(name, row.Interface)
	if iface == "" || row.Status == "off" && !p.lmiceRules() && !p.Guard {
		fmt.Fprint(out, textVPN(row))
		return nil
	}
	if !p.Root {
		return fmt.Errorf("%s: lmice's account there needs root without a password (sudo -n) for this", m.ID)
	}
	question := fmt.Sprintf("On %s: stop wg-quick@%s and keep it from starting at boot, take lmice's rules, its nftables table and the kill switch away (the internet goes the direct way again); /etc/wireguard/%s.conf and the hook stay?", m.ID, iface, iface)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("vpn.off", question, err) }()
	said, runErr := vpnRun(m, this, vpnRootScript(vpnOffScript(iface)), "", 90*time.Second)
	after, _ := readVPN(m, this, false, true)
	retired := ""
	if strings.Contains(said, "done=1") {
		note := "lmice vpn off on " + backupDate()
		if why != "" {
			note += ": " + why
		}
		retired = retireTweak(m.ID, vpnTweak, note, "lmice vpn off")
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, map[string]any{"schema_version": vpnSchema, "device": after, "tweak": retired}); err != nil {
			return err
		}
	} else {
		fmt.Fprint(out, textVPN(after))
		if retired != "" {
			fmt.Fprintln(out, "  tweak "+vpnTweak+" retired: "+retired)
		}
	}
	if runErr != nil {
		return fmt.Errorf("%s: %v %s", m.ID, runErr, strings.TrimSpace(said))
	}
	return nil
}

// vpnFacts is what the provider's config holds, never its keys.
type vpnFacts struct {
	Address, DNS, AllowedIPs, Endpoint, Hooks string
	Peers                                     int
}

func parseVPNFacts(out string) (vpnFacts, error) {
	f := vpnFacts{Address: vpnSaid(out, "address"), DNS: vpnSaid(out, "dns"), AllowedIPs: vpnSaid(out, "allowed_ips"),
		Endpoint: vpnSaid(out, "endpoint"), Hooks: vpnSaid(out, "hooks")}
	f.Peers, _ = strconv.Atoi(vpnSaid(out, "peers"))
	if v := vpnSaid(out, "missing"); v != "" {
		return f, fmt.Errorf("no such file, or not readable by root (saved configs for lmice vpn use NAME are %sNAME.conf)", vpnSavedDir)
	}
	switch {
	case vpnSaid(out, "private_key") != "1":
		return f, fmt.Errorf("not a WireGuard config with its own key ([Interface] PrivateKey)")
	case f.Peers != 1:
		return f, fmt.Errorf("%d [Peer] sections: lmice vpn takes a config with one server", f.Peers)
	case f.Hooks != "":
		return f, fmt.Errorf("it runs commands of its own (%s): lmice vpn takes a provider's plain config", f.Hooks)
	case !slices.Contains(strings.Split(f.AllowedIPs, ","), "0.0.0.0/0"):
		return f, fmt.Errorf("AllowedIPs %q is not the whole internet (0.0.0.0/0): lmice vpn is for a full-tunnel VPN", f.AllowedIPs)
	case f.Address == "":
		return f, fmt.Errorf("no Address in [Interface]")
	}
	for _, a := range strings.Split(f.DNS, ",") {
		if a != "" && !vpnAddrPattern.MatchString(a) {
			return f, fmt.Errorf("DNS %q is not a list of addresses", f.DNS)
		}
	}
	return f, nil
}

// vpnRootScript runs a script as root: sudo -n where the account is not
// root. The script reaches root's shell as one quoted word.
func vpnRootScript(script string) string {
	return `s=; [ "$(id -u)" = 0 ] || s="sudo -n"
$s sh -c ` + shellQuote(script) + ` lmice-vpn "$HOME"
`
}

// vpnSource is a script's line that sets src to the config's path, with ~/
// the account's home ($1: the root script's first word).
func vpnSource(config string) string {
	if rest, ok := strings.CutPrefix(config, "~/"); ok {
		return `src="$1"/` + shellQuote(rest) + "\n"
	}
	return "src=" + shellQuote(config) + "\n"
}

// vpnFactsScript reads the provider's config as root and prints its facts.
func vpnFactsScript(config string) string {
	return "set -u\n" + vpnSource(config) + `[ -f "$src" ] && [ -r "$src" ] || { echo missing=1; exit 0; }
sh -c ` + shellQuote(vpnConfigScript) + ` vpn-config facts <"$src"
`
}

// vpnApplyScript is the root script of lmice vpn on: the hook and config
// written (what they replace kept as .bak-DATE), wg-quick@IFACE started
// after the other WireGuard links, and stopped again when the LAN's router
// or the tailnet is no longer reached the old way or the VPN's server does
// not answer.
func vpnApplyScript(iface, config string, kill bool, p vpnProbe, date string) string {
	var b strings.Builder
	b.WriteString("set -u\numask 077\nPATH=\"$PATH:/usr/sbin:/sbin\"; export PATH\n")
	b.WriteString("iface=" + iface + "\nconf=/etc/wireguard/$iface.conf\nhook=" + vpnHook + "\n")
	b.WriteString(`keep() { [ -e "$1" ] || return 0; b="$1.bak-` + date + `"; n=1; while [ -e "$b" ]; do n=$((n+1)); b="$1.bak-` + date + `-$n"; done; cp -p "$1" "$b"; }` + "\n")
	b.WriteString(`put() { if ! cmp -s "$1" "$2"; then keep "$2"; install -m "$3" "$1" "$2"; fi; }` + "\n")
	b.WriteString("d=$(mktemp -d) || exit 1\ntrap 'rm -rf \"$d\"' EXIT\nmkdir -p /etc/wireguard\n")
	b.WriteString("cat >\"$d/hook\" <<'LMICE_VPN_HOOK'\n" + vpnHookScript + "LMICE_VPN_HOOK\n")
	b.WriteString("cat >\"$d/config.sh\" <<'LMICE_VPN_CONFIG'\n" + vpnConfigScript + "LMICE_VPN_CONFIG\n")
	b.WriteString("put \"$d/hook\" \"$hook\" 755\n")
	ks := ""
	if kill {
		ks = " --kill-switch"
	}
	if config != "" {
		b.WriteString(vpnSource(config))
		b.WriteString(`sh "$d/config.sh" write "$hook"` + ks + ` <"$src" >"$d/conf" || { echo "why=the config could not be read"; exit 1; }` + "\n")
	} else {
		// Again from lmice's own config: its lines are written anew.
		b.WriteString(`sh "$d/config.sh" write "$hook"` + ks + ` <"$conf" >"$d/conf" || { echo "why=the config could not be read"; exit 1; }` + "\n")
	}
	b.WriteString("put \"$d/conf\" \"$conf\" 600\n")
	// The order at boot: after the other WireGuard links, so their peers'
	// rules are added, and after Tailscale.
	b.WriteString(`after=tailscaled.service
for c in /etc/wireguard/*.conf; do n=$(basename "$c" .conf); [ "$n" = "$iface" ] || after="$after wg-quick@$n.service"; done
mkdir -p "/etc/systemd/system/wg-quick@$iface.service.d"
printf '%s\n' '[Unit]' '# lmice vpn: after the other WireGuard links, so their peers keep the physical way' "After=$after" >"$d/dropin"
put "$d/dropin" "/etc/systemd/system/wg-quick@$iface.service.d/` + vpnDropIn + `" 644
`)
	if kill {
		b.WriteString(`printf '%s\n' '[Unit]' "Description=lmice vpn: the kill switch holds the internet off until $iface is up" 'DefaultDependencies=no' 'Before=network-pre.target' 'Wants=network-pre.target' '' '[Service]' 'Type=oneshot' 'RemainAfterExit=yes' "ExecStart=$hook guard $iface" '' '[Install]' 'WantedBy=sysinit.target' >"$d/guard"
put "$d/guard" /etc/systemd/system/` + vpnGuardUnit + ` 644
systemctl daemon-reload
systemctl enable ` + vpnGuardUnit + ` >/dev/null 2>&1
`)
	} else {
		b.WriteString("systemctl daemon-reload\nsystemctl disable " + vpnGuardUnit + " >/dev/null 2>&1\n")
	}
	b.WriteString("systemctl enable \"wg-quick@$iface\" >/dev/null 2>&1\n")
	b.WriteString("systemctl restart \"wg-quick@$iface\" || { echo \"why=wg-quick@$iface did not start (lmice services logs wg-quick@$iface)\"; \"$hook\" clear \"$iface\" >/dev/null; systemctl disable \"wg-quick@$iface\" >/dev/null 2>&1; echo rolled_back=1; exit 1; }\n")
	// The safety: the old ways still work, and the VPN's server answers.
	b.WriteString(`dev_of() { ip route get "$@" 2>&1 | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i+1); exit}}'; }
why=
# A packet into the tunnel starts the handshake (a provider's config
# often keeps no keepalive); 192.0.2.1 is a documentation address.
ping -c 3 -i 1 -W 1 -q 192.0.2.1 >/dev/null 2>&1 &
n=0
while :; do
	hs=$(wg show "$iface" latest-handshakes 2>/dev/null | awk '$2 > 0 {print $2; exit}')
	[ -n "$hs" ] && break
	n=$((n+1)); [ "$n" -ge 20 ] && { why="the VPN's server did not answer within 20 s"; break; }
	sleep 1
done
`)
	if vpnAddrPattern.MatchString(p.Gateway) && vpnIfacePattern.MatchString(p.Phys) {
		b.WriteString(`[ -n "$why" ] || [ "$(dev_of ` + p.Gateway + `)" = ` + p.Phys + ` ] || why="the LAN's router ` + p.Gateway + ` was no longer reached on ` + p.Phys + `"` + "\n")
	}
	if vpnAddrPattern.MatchString(p.TailnetPeer) {
		b.WriteString(`[ -n "$why" ] || [ "$(dev_of ` + p.TailnetPeer + `)" = tailscale0 ] || why="the tailnet peer ` + p.TailnetPeer + ` was no longer reached on tailscale0"` + "\n")
	}
	b.WriteString(`if [ -n "$why" ]; then
	systemctl stop "wg-quick@$iface"
	"$hook" clear "$iface" >/dev/null
	systemctl disable "wg-quick@$iface" >/dev/null 2>&1
	systemctl disable ` + vpnGuardUnit + ` >/dev/null 2>&1
	echo "why=$why"
	echo rolled_back=1
	exit 1
fi
# The probe service's snapshot holds the old link's handshake: take it again.
systemctl start --no-block lmice-probe.service >/dev/null 2>&1 || true
echo done=1
`)
	return b.String()
}

// vpnOffScript is the root script of lmice vpn off: the files stay.
func vpnOffScript(iface string) string {
	return "set -u\nPATH=\"$PATH:/usr/sbin:/sbin\"; export PATH\niface=" + iface + `
systemctl stop "wg-quick@$iface" 2>/dev/null
[ -x ` + vpnHook + ` ] && ` + vpnHook + ` clear "$iface" >/dev/null
systemctl disable "wg-quick@$iface" >/dev/null 2>&1
systemctl disable ` + vpnGuardUnit + ` >/dev/null 2>&1
echo done=1
`
}
