// lmice ports on a Windows PC: for each listener on an address other than
// loopback, whether Windows Firewall lets it in, on which profiles and by
// which rules, which profile each connected network has now, and what the
// process is (its program, command line, start and the processes above
// it, a coding agent's shell among them). Windows Firewall lets programs
// and ports in per profile (Domain, Private, Public), and each network a
// PC is connected to has one profile: a listener let in on Public is
// reachable from a cafe's Wi-Fi when the PC is on one.
//
// The facts come from ports.ps1 (listeners with their process id, the
// profiles, the networks, the processes) and firewall-rules.ps1 (the rules
// as the registry keeps them); judging is here, so a test reads it without
// Windows. Attention raises what is let in (attentionexposed.go), harden
// names an interpreter let in on Public networks (hardenwindows.go).
package main

import (
	_ "embed"
	"fmt"
	"linuxmice/lmicego/internal/probe"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

//go:embed firewall-rules.ps1
var firewallRulesScript string

// windowsProfiles are Windows Firewall's profiles in its own order.
var windowsProfiles = []string{"Domain", "Private", "Public"}

// PortOwner is the process behind a listener on a Windows PC.
type PortOwner struct {
	PID  uint32 `json:"pid"`
	Name string `json:"name"`
	Path string `json:"path,omitempty"`
	// CommandLine is shortened, with anything that looks like a secret
	// replaced by *** (safeCommandLine).
	CommandLine string `json:"command_line,omitempty"`
	// Started is in seconds since 1970 (UTC), 0 when unknown.
	Started int64 `json:"started,omitempty"`
	// Chain is the processes above it, its parent first: "bash.exe 1234".
	Chain []string `json:"chain,omitempty"`
	// Agent names the coding agent whose shell started it ("Claude
	// Code"), "" for none (agentShellOf).
	Agent string `json:"agent,omitempty"`
}

// WindowsNetwork is a network the PC is connected to now and its profile.
type WindowsNetwork struct {
	Interface string `json:"interface"`
	Profile   string `json:"profile"`
	// Addresses are its interface's addresses (IPv6 link-local ones with
	// their %ZONE), as Windows names them.
	Addresses []string `json:"addresses,omitempty"`
}

// fleetOwn: every address of the network's interface, but its link-local
// ones, is in one of the fleet's own networks (the tailnet, the fleet's
// WireGuard): what comes in there comes from the fleet's own machines,
// which hold its keys, never from the network the PC sits on.
func (n WindowsNetwork) fleetOwn(nets []netip.Prefix) bool {
	own := false
	for _, s := range n.Addresses {
		host, _, _ := strings.Cut(s, "%")
		a, err := netip.ParseAddr(host)
		if err != nil {
			return false
		}
		if a.IsLinkLocalUnicast() {
			continue
		}
		if _, ok := fleetNetworkOf(nets, a.AsSlice()); !ok {
			return false
		}
		own = true
	}
	return own
}

// fwRule is one inbound firewall rule as the registry keeps it.
type fwRule struct {
	Store, ID, Name, Group string
	Allow                  bool
	Protocol               string // "6", "17", "" for any
	Ports                  []string
	App, Service           string
	Profiles               []string
	Remote, Local          []string // the addresses it is limited to (from, to)
	Package                bool     // limited to an app package (Store apps)
	UserOnly               bool     // limited to the processes of some accounts
	// Interfaces are the interfaces it is limited to, by GUID in lower
	// case ("{...}"), and InterfaceTypes the kinds (Lan, Wireless,
	// RemoteAccess).
	Interfaces, InterfaceTypes []string
}

// wholeNetwork: a rule that names no program, port or service lets every
// program in, as a VPN's own rule for its address does (Tailscale-In).
func (r fwRule) wholeNetwork() bool {
	return r.App == "" && len(r.Ports) == 0 && (r.Service == "" || r.Service == "*")
}

// windowsOwn: a rule Windows itself brings, its name a resource string of
// a system file (@FirewallAPI.dll,-28502), or one Windows' Host Network
// Service makes for WSL's and containers' networks.
func (r fwRule) windowsOwn() bool {
	return strings.HasPrefix(r.Name, "@") || strings.HasPrefix(r.Group, "@") || strings.HasPrefix(r.Name, "HNS Container Networking - ")
}

// label is how a rule is named to a person: its display name, or its ID
// for Windows' own (whose name is a resource string).
func (r fwRule) label() string {
	if r.Name == "" || strings.HasPrefix(r.Name, "@") {
		return r.ID
	}
	return r.Name
}

// parseFwRule reads fwrule=STORE|ID|v2.33|Action=Allow|... (the line's
// value): Windows' rule string, one Field=Value between bars, a field
// repeated for each value (Profile=Private|Profile=Public); no Profile is
// every profile. false for a line that is not one.
func parseFwRule(value string) (fwRule, bool) {
	store, rest, ok := strings.Cut(value, "|")
	at := strings.Index(rest, "|v2.")
	if !ok || at < 1 {
		return fwRule{}, false
	}
	r := fwRule{Store: store, ID: rest[:at]}
	action := ""
	for _, field := range strings.Split(rest[at+1:], "|") {
		key, v, _ := strings.Cut(field, "=")
		switch {
		// LPort2_10, LPort2_20: newer spellings; TTK2_27=UPnP and the
		// like limit a rule to a kind of traffic, as a keyword port does.
		case strings.HasPrefix(key, "LPort") || strings.HasPrefix(key, "TTK"):
			r.Ports = append(r.Ports, strings.Split(v, ",")...)
			continue
		}
		switch key {
		case "Action":
			action = v
		case "Protocol":
			r.Protocol = v
		case "App":
			r.App = v
		case "Svc":
			r.Service = v
		case "Profile":
			r.Profiles = append(r.Profiles, v)
		case "RA4", "RA6", "RA42", "RA62":
			r.Remote = append(r.Remote, v)
		case "LA4", "LA6", "LA42", "LA62":
			r.Local = append(r.Local, v)
		case "Name":
			r.Name = v
		case "EmbedCtxt":
			r.Group = v
		case "PFN", "AppPkgId":
			r.Package = true
		case "LUAuth", "LUOwn":
			r.UserOnly = true
		case "IF":
			r.Interfaces = append(r.Interfaces, strings.ToLower(v))
		case "IFType":
			r.InterfaceTypes = append(r.InterfaceTypes, v)
		}
	}
	if action != "Allow" && action != "Block" {
		return fwRule{}, false
	}
	r.Allow = action == "Allow"
	if len(r.Profiles) == 0 {
		r.Profiles = windowsProfiles
	}
	return r, true
}

// lproc is a process as ports.ps1 read it.
type lproc struct {
	PID, Parent      uint32
	Started          int64
	Path, Name, Line string
}

// windowsFacts are ports.ps1's facts besides the listeners.
type windowsFacts struct {
	rules    []fwRule
	profiles map[string][3]int // ENABLED, DEFAULTINBOUND, LOCALRULES
	networks []WindowsNetwork
	procs    map[uint32]lproc
	services map[uint32][]string
	env      map[string]string
	// ifaces are the PC's network interfaces, each name (its alias) with
	// its GUID in lower case ("{...}").
	ifaces map[string]string
}

func parseWindowsFacts(lines []string) windowsFacts {
	f := windowsFacts{profiles: map[string][3]int{}, procs: map[uint32]lproc{}, services: map[uint32][]string{}, env: map[string]string{}, ifaces: map[string]string{}}
	for _, kv := range probe.BareKeyLines(lines) {
		key, value := kv.Key, kv.Value
		switch key {
		case "fwrule":
			if r, ok := parseFwRule(value); ok {
				f.rules = append(f.rules, r)
			}
		case "fwprofile":
			p := strings.Split(value, "|")
			if len(p) != 4 || !slices.Contains(windowsProfiles, p[0]) {
				continue
			}
			var n [3]int
			for i := range n {
				n[i], _ = strconv.Atoi(p[i+1])
			}
			f.profiles[p[0]] = n
		case "netprofile":
			// ALIAS|CATEGORY, and |ADDRESS,ADDRESS from a reader that
			// names its interface's addresses.
			p := strings.Split(value, "|")
			if len(p) < 2 || len(p) > 3 {
				continue
			}
			name := map[string]string{"0": "Public", "1": "Private", "2": "Domain"}[p[1]]
			if name == "" {
				continue
			}
			n := WindowsNetwork{Interface: p[0], Profile: name}
			if len(p) == 3 {
				for _, a := range strings.Split(p[2], ",") {
					if a = strings.TrimSpace(a); a != "" {
						n.Addresses = append(n.Addresses, a)
					}
				}
			}
			f.networks = append(f.networks, n)
		case "lproc":
			p := strings.SplitN(value, "|", 6)
			if len(p) != 6 {
				continue
			}
			pid, err1 := strconv.ParseUint(p[0], 10, 32)
			parent, err2 := strconv.ParseUint(p[1], 10, 32)
			started, err3 := strconv.ParseInt(p[2], 10, 64)
			if err1 != nil || err2 != nil || err3 != nil {
				continue
			}
			f.procs[uint32(pid)] = lproc{PID: uint32(pid), Parent: uint32(parent), Started: started, Path: p[3], Name: p[4], Line: p[5]}
		case "lsvc":
			pid, name, ok := strings.Cut(value, "|")
			if n, err := strconv.ParseUint(pid, 10, 32); ok && err == nil && name != "" {
				f.services[uint32(n)] = append(f.services[uint32(n)], name)
			}
		case "fwenv":
			name, v, ok := strings.Cut(value, "|")
			if ok && v != "" {
				f.env[strings.ToLower(name)] = v
			}
		case "fwif":
			alias, guid, ok := strings.Cut(value, "|")
			if ok && alias != "" && strings.HasPrefix(guid, "{") {
				f.ifaces[alias] = strings.ToLower(guid)
			}
		}
	}
	return f
}

var windowsVariable = regexp.MustCompile(`%[^%]+%`)

// expandWindowsPath fills in %NAME% from env (lower-case names) and
// leaves a name it does not know as it is.
func expandWindowsPath(path string, env map[string]string) string {
	return windowsVariable.ReplaceAllStringFunc(path, func(v string) string {
		if value, ok := env[strings.ToLower(strings.Trim(v, "%"))]; ok {
			return value
		}
		return v
	})
}

// covers: the rule applies to listener p of process owner (nil when the
// process was not read), hosting services: its protocol, one of its local
// ports (a number or a range; a keyword such as RPC covers none here), its
// program (System is the kernel's, process 4) and its service. A rule
// limited to an app package is left to the package.
func (r fwRule) covers(p Port, owner *lproc, services []string, env map[string]string) bool {
	if r.Package {
		return false
	}
	proto := map[string]string{"tcp": "6", "udp": "17"}[p.Proto]
	if r.Protocol != "" && r.Protocol != proto {
		return false
	}
	if len(r.Ports) > 0 {
		in := false
		for _, spec := range r.Ports {
			low, high, isRange := strings.Cut(spec, "-")
			if !isRange {
				high = low
			}
			l, lok := parseUint(low)
			h, hok := parseUint(high)
			in = in || lok && hok && l <= uint64(p.Port) && uint64(p.Port) <= h
		}
		if !in {
			return false
		}
	}
	if len(r.Local) > 0 {
		host := strings.Trim(strings.SplitN(p.Address, "%", 2)[0], "[]")
		if host != "0.0.0.0" && host != "::" && !slices.Contains(r.Local, host) {
			return false
		}
	}
	app := filepath.Clean(expandWindowsPath(r.App, env))
	switch {
	case r.App == "":
	case strings.EqualFold(r.App, "System"):
		if p.PID != 4 {
			return false
		}
	case owner == nil:
		return false
	// Another account's process (a service's) shows no path to a
	// standard account: its program's file name decides.
	case owner.Path == "":
		if !strings.EqualFold(app[strings.LastIndexAny(app, `\/`)+1:], owner.Name) {
			return false
		}
	case !strings.EqualFold(app, filepath.Clean(owner.Path)):
		return false
	}
	if r.Service != "" && r.Service != "*" {
		hosted := false
		for _, s := range services {
			hosted = hosted || strings.EqualFold(s, r.Service)
		}
		return hosted
	}
	return true
}

// windowsExpectedListeners are the listeners on a Windows PC that are let
// in by design, which Attention leaves alone: the one list, owned here. A
// process name is ProcessName's (no .exe), "" for any process; port 0 is
// any. ownRules: only while every rule that lets it in is Windows' own
// (a rule someone added for it is still raised). rule: only while it is
// let in by that rule alone.
var windowsExpectedListeners = []struct {
	process, proto string
	port           uint16
	ownRules       bool
	rule           string
	why            string
}{
	{"system", "", 0, true, "", "Windows' file sharing and discovery (SMB, NetBIOS, WS-Discovery), let in by Windows' own rules"},
	{"svchost", "", 0, true, "", "a Windows service (RPC, discovery, Remote Desktop, Delivery Optimization), let in by Windows' own rules"},
	{"lsass", "", 0, true, "", "Windows' sign-in service, let in by Windows' own rules"},
	{"spoolsv", "", 0, true, "", "Windows' print spooler, let in by Windows' own rules"},
	{"dashost", "", 0, true, "", "Windows' device discovery (Device Association Framework), let in by Windows' own rules"},
	{"sshd", "tcp", 22, false, "OpenSSH-Server-In-TCP", "the SSH server lmice sets up (lmice server join, Windows' OpenSSH Server), by its own rule"},
	{"wireguard", "udp", 0, false, "", "WireGuard's tunnel, which answers only its own keys"},
	{"tailscaled", "", 0, false, "", "Tailscale's tunnel, which answers only its own keys, and its service on the tailnet address"},
	{"", "udp", 5353, false, "", "mDNS, the local network's name discovery"},
}

// windowsExpected is why a listener let in by rules is expected, "" when
// it is not.
func windowsExpected(p Port, rules []fwRule) string {
	name := strings.ToLower(strings.TrimSuffix(p.Process, ".exe"))
	for _, e := range windowsExpectedListeners {
		if e.process != "" && e.process != name || e.proto != "" && e.proto != p.Proto || e.port != 0 && e.port != p.Port {
			continue
		}
		// A rule that lets every program in on a network (a VPN's for
		// its address) says nothing of this listener.
		fits := true
		for _, r := range rules {
			fits = fits && (r.wholeNetwork() || (!e.ownRules || r.windowsOwn()) && (e.rule == "" || r.ID == e.rule))
		}
		if fits {
			return e.why
		}
	}
	return ""
}

// judgeWindowsListeners fills in, for each listener on an address other
// than loopback, the profiles Windows Firewall lets it in on and why (the
// firewall off for a profile, every incoming connection allowed, or the
// rules that allow it with no block rule over them; a policy that ignores
// this PC's own rules leaves those out), whether it is expected, and its
// process. It leans to open, as openToAnyone does: what it does not read
// (a rule limited to an interface type, an edge rule, a router in front)
// never closes a listener.
func judgeWindowsListeners(r *PortsReport, lines []string) {
	f := parseWindowsFacts(lines)
	r.Networks = f.networks
	r.TunnelBlocks = windowsTunnelBlocks(f)
	for i := range r.Ports {
		p := &r.Ports[i]
		if p.Reach == "this device" || p.PID == 0 {
			continue
		}
		var owner *lproc
		if o, ok := f.procs[p.PID]; ok {
			owner = &o
		}
		var allowing []fwRule
		seen := map[string]bool{}
		whole := false
		for _, profile := range windowsProfiles {
			state, read := f.profiles[profile]
			switch {
			case read && state[0] == 0:
				p.LetIn = append(p.LetIn, profile)
				p.LetInBy = append(p.LetInBy, "the firewall is off for "+profile)
				whole = true
				continue
			case read && state[1] == 2:
				p.LetIn = append(p.LetIn, profile)
				p.LetInBy = append(p.LetInBy, profile+" lets every incoming connection in")
				whole = true
				continue
			}
			var allow []fwRule
			blocked := false
			for _, rule := range f.rules {
				if !slices.Contains(rule.Profiles, profile) || rule.Store == "local" && read && state[2] == 0 || !rule.covers(*p, owner, f.services[p.PID], f.env) {
					continue
				}
				// A block rule closes the listener only when it is whole:
				// one for some accounts' processes, some addresses or some
				// interfaces (lmice's for its tunnel) leaves the rest in.
				if !rule.Allow {
					blocked = blocked || !rule.UserOnly && len(rule.Remote) == 0 && len(rule.Local) == 0 && len(rule.Interfaces) == 0 && len(rule.InterfaceTypes) == 0
					continue
				}
				allow = append(allow, rule)
			}
			if blocked || len(allow) == 0 {
				continue
			}
			p.LetIn = append(p.LetIn, profile)
			for _, rule := range allow {
				if !seen[rule.ID] {
					seen[rule.ID] = true
					allowing = append(allowing, rule)
				}
			}
		}
		for _, rule := range allowing {
			text := fmt.Sprintf("%s (%s)", rule.label(), strings.Join(rule.Profiles, ", "))
			if len(rule.Remote) > 0 {
				text += " from " + strings.Join(rule.Remote, ", ")
			}
			if len(rule.Local) > 0 {
				text += " to " + strings.Join(rule.Local, ", ")
			}
			p.LetInBy = append(p.LetInBy, text)
		}
		if len(p.LetIn) == 0 {
			continue
		}
		p.LetInLimits = letInLimits(allowing, whole)
		p.Expected = windowsExpected(*p, allowing)
		if owner != nil {
			p.Owner = listenerOwner(*owner, f.procs)
		}
	}
}

// PortLimit is the addresses one rule that lets a listener in is limited
// to: From the remote ones, To the local ones.
type PortLimit struct {
	From []string `json:"from,omitempty"`
	To   []string `json:"to,omitempty"`
}

// letInLimits are the limits of the rules that let a listener in, nil
// when one of them is limited to no address or the firewall's state lets
// it in on a profile (whole): then anyone on a network of that profile
// reaches it.
func letInLimits(allowing []fwRule, whole bool) []PortLimit {
	if whole {
		return nil
	}
	var limits []PortLimit
	for _, rule := range allowing {
		if len(rule.Remote) == 0 && len(rule.Local) == 0 {
			return nil
		}
		limits = append(limits, PortLimit{From: rule.Remote, To: rule.Local})
	}
	return limits
}

// fleetOnly: every rule that lets the listener in is limited to the
// fleet's own networks, the machines that send from them (From) or the
// PC's own addresses on them (To): a VPN's rule for its address
// (Tailscale-In), the SSH server's for the fleet's WireGuard.
func fleetOnly(limits []PortLimit, nets []netip.Prefix) bool {
	for _, l := range limits {
		if !allInFleetNetworks(l.From, nets) && !allInFleetNetworks(l.To, nets) {
			return false
		}
	}
	return len(limits) > 0
}

// allInFleetNetworks: each of a rule's addresses (an address, a range
// A-B, a network A/BITS or A/MASK; a keyword such as LocalSubnet is none)
// lies in one of the fleet's networks.
func allInFleetNetworks(specs []string, nets []netip.Prefix) bool {
	within := func(a netip.Addr, bits int) bool {
		p, ok := fleetNetworkOf(nets, a.AsSlice())
		if !ok {
			return false
		}
		if a.Is6() && p == tailnetPrefix {
			return bits >= tailnetPrefix6.Bits()
		}
		return bits >= p.Bits()
	}
	for _, spec := range specs {
		lo, hi, isRange := strings.Cut(spec, "-")
		addr, mask, isNet := strings.Cut(lo, "/")
		a, err := netip.ParseAddr(addr)
		if err != nil {
			return false
		}
		a = a.Unmap()
		switch {
		case isRange:
			b, err := netip.ParseAddr(hi)
			if err != nil || !within(a, a.BitLen()) || !within(b.Unmap(), b.BitLen()) {
				return false
			}
			pa, _ := fleetNetworkOf(nets, a.AsSlice())
			pb, _ := fleetNetworkOf(nets, b.Unmap().AsSlice())
			if pa != pb {
				return false
			}
		case isNet:
			bits, err := strconv.Atoi(mask)
			if m, merr := netip.ParseAddr(mask); merr == nil && m.Is4() {
				bits, err = maskBits(m)
			}
			if err != nil || !within(a, bits) {
				return false
			}
		default:
			if !within(a, a.BitLen()) {
				return false
			}
		}
	}
	return len(specs) > 0
}

// maskBits is the length of a dotted mask (255.255.255.0: 24).
func maskBits(m netip.Addr) (int, error) {
	b := m.As4()
	n := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	bits := 0
	for n&0x80000000 != 0 {
		bits++
		n <<= 1
	}
	if n != 0 {
		return 0, fmt.Errorf("not a mask: %s", m)
	}
	return bits, nil
}

// TunnelBlock is whether Windows Firewall blocks every inbound connection
// on a tunnel of lmice's (lmice0), by lmice's own rule for it
// (serverjoinfirewall.go).
type TunnelBlock struct {
	Interface string `json:"interface"`
	Rule      string `json:"rule"`
	// Present: the PC has the interface now (WireGuard makes it while the
	// tunnel runs).
	Present bool   `json:"present"`
	Blocked bool   `json:"blocked"`
	Why     string `json:"why"`
}

// windowsTunnelBlocks judges lmice's block rule for each tunnel of
// lmice's: the interface named lmice0 and every interface a rule of
// lmice's names. Blocked only while the rule is whole (every protocol,
// port, program, address and account; every profile) and names the
// interface's GUID as it is now, the firewall is on for every profile,
// and no profile ignores this PC's own rules (a policy's
// AllowLocalPolicyMerge off).
func windowsTunnelBlocks(f windowsFacts) []TunnelBlock {
	names := map[string]string{}
	if _, ok := f.ifaces[serverWGIface]; ok {
		names[serverWGIface] = ""
	}
	for _, rule := range f.rules {
		if iface, ok := strings.CutPrefix(rule.ID, serverJoinBlockRulePrefix); ok && rule.Store == "local" && !rule.Allow && serverIface.MatchString(iface) {
			names[iface] = ""
		}
	}
	var out []TunnelBlock
	for _, iface := range sortedKeys(names) {
		b := TunnelBlock{Interface: iface, Rule: serverJoinBlockRule(iface)}
		guid, present := f.ifaces[iface]
		b.Present = present
		var rule *fwRule
		for i := range f.rules {
			if f.rules[i].ID == b.Rule && f.rules[i].Store == "local" && !f.rules[i].Allow {
				rule = &f.rules[i]
			}
		}
		// A profile with the firewall off lets every connection in, a rule of
		// lmice's or not; one whose policy leaves out this PC's own rules
		// ignores the rule. Which profile the tunnel gets is Windows' (an
		// unidentified network's is Public), so any such profile counts.
		// A profile whose state was not read could be either, so the tunnel is
		// not called blocked: a block is claimed only when it was seen.
		var off, ignored, unread []string
		for _, profile := range windowsProfiles {
			state, read := f.profiles[profile]
			switch {
			case !read:
				unread = append(unread, profile)
			case read && state[0] == 0:
				off = append(off, profile)
			case read && state[2] == 0:
				ignored = append(ignored, profile)
			}
		}
		switch {
		case rule == nil:
			b.Why = fmt.Sprintf("Windows Firewall has no rule %s on: connections from the tunnel's network to this PC are let in as the firewall's rules for %s's profile say", b.Rule, iface)
		case rule.Protocol != "" || len(rule.Ports) > 0 || rule.App != "" || rule.Service != "" && rule.Service != "*" || len(rule.Remote) > 0 || len(rule.Local) > 0 || rule.UserOnly || rule.Package || len(rule.InterfaceTypes) > 0 || len(rule.Profiles) != len(windowsProfiles):
			b.Why = fmt.Sprintf("Windows Firewall's rule %s blocks only some connections (a protocol, port, program, address, account or profile of its own): it is not lmice's as lmice server join sets it", b.Rule)
		case !present:
			b.Why = fmt.Sprintf("no interface %s on this PC now (its tunnel is off or gone); the rule %s waits for it", iface, b.Rule)
		case len(rule.Interfaces) > 0 && !slices.Contains(rule.Interfaces, guid):
			b.Why = fmt.Sprintf("Windows Firewall's rule %s names another interface than %s has now (%s; the tunnel was made again since): it blocks nothing on it", b.Rule, iface, guid)
		case len(off) > 0:
			b.Why = fmt.Sprintf("Windows Firewall is off for %s: on such a network every connection comes in, %s or not", strings.Join(off, ", "), b.Rule)
		case len(ignored) > 0:
			b.Why = fmt.Sprintf("a policy makes Windows Firewall ignore this PC's own rules on %s, %s among them", strings.Join(ignored, ", "), b.Rule)
		case len(unread) > 0:
			b.Why = fmt.Sprintf("whether Windows Firewall is on for %s, and takes this PC's own rules there, could not be read: %s is not known to block", strings.Join(unread, ", "), b.Rule)
		default:
			b.Blocked = true
			b.Why = fmt.Sprintf("every inbound connection blocked by Windows Firewall's rule %s (lmice server join's)", b.Rule)
		}
		out = append(out, b)
	}
	return out
}

// listenerOwner is a listener's process with the chain above it.
func listenerOwner(o lproc, procs map[uint32]lproc) *PortOwner {
	owner := &PortOwner{PID: o.PID, Name: o.Name, Path: o.Path, CommandLine: safeCommandLine(o.Line), Started: o.Started}
	table := procTable{}
	for pid, p := range procs {
		table[pid] = procFact{PID: p.PID, Parent: p.Parent, Started: p.Started, Name: p.Name, Path: p.Path, Line: p.Line}
	}
	for _, up := range table.chain(o.PID)[1:] {
		owner.Chain = append(owner.Chain, fmt.Sprintf("%s %d", up.Name, up.PID))
	}
	owner.Agent, _, _ = table.agentShellOf(o.PID)
	return owner
}

// letInNow are the networks connected now whose profile the listener is
// let in on: open, those the PC sits on (a cafe's Wi-Fi, the office's
// LAN); own, the fleet's own (fleetOwn), which only the fleet's machines
// reach.
func letInNow(p Port, networks []WindowsNetwork, nets []netip.Prefix) (open, own []WindowsNetwork) {
	for _, n := range networks {
		switch {
		case !slices.Contains(p.LetIn, n.Profile):
		case n.fleetOwn(nets):
			own = append(own, n)
		default:
			open = append(open, n)
		}
	}
	return open, own
}

// windowsListenerLines are the text's lines for the listeners let in.
func windowsListenerLines(r PortsReport) []string {
	var lines []string
	if len(r.Networks) > 0 {
		var nets []string
		for _, n := range r.Networks {
			nets = append(nets, n.Interface+" "+n.Profile)
		}
		lines = append(lines, "  connected now: "+strings.Join(nets, ", "))
	}
	for _, b := range r.TunnelBlocks {
		mark := "!"
		if b.Blocked || !b.Present {
			mark = "-"
		}
		lines = append(lines, fmt.Sprintf("  %s %s, lmice's tunnel: %s", mark, b.Interface, b.Why))
	}
	for _, p := range r.Ports {
		if len(p.LetIn) == 0 {
			continue
		}
		mark, what := "!", "let in on "+strings.Join(p.LetIn, ", ")
		if p.Expected != "" {
			mark, what = "-", what+" (expected: "+p.Expected+")"
		}
		lines = append(lines, fmt.Sprintf("  %s %s: %s", mark, openPortName(p), what))
		if p.Owner != nil && p.Expected == "" {
			lines = append(lines, "      "+ownerText(*p.Owner, time.Now()))
		}
	}
	return lines
}

// ownerText is a listener's process in one line: PID, start, command
// line and, for one a coding agent's shell started, that and the chain.
func ownerText(o PortOwner, now time.Time) string {
	parts := []string{fmt.Sprintf("process %d", o.PID)}
	if o.Started > 0 {
		started := time.Unix(o.Started, 0)
		parts = append(parts, fmt.Sprintf("started %s (%s ago)", started.Local().Format("2006-01-02 15:04"), roundAge(now.Sub(started))))
	}
	if o.Agent != "" {
		parts = append(parts, "started by a coding agent's shell ("+o.Agent+")")
	}
	if len(o.Chain) > 0 {
		parts = append(parts, "under "+strings.Join(o.Chain, " < "))
	}
	if o.CommandLine != "" {
		parts = append(parts, "command line: "+o.CommandLine)
	}
	return strings.Join(parts, "; ")
}

// roundAge is a duration as a person reads it: minutes under an hour,
// hours under two days, else days.
func roundAge(d time.Duration) string {
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h", int(d.Hours()))
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

// interpreters are general-purpose interpreters and runtimes, which run
// whatever script they are given, so a firewall rule for one lets in any
// server any script starts (a rule Windows made when it asked once). Each
// with how to keep a server it runs on this PC alone: the one list, which
// harden and Attention both ask.
var interpreters = map[string]string{
	"python":  "python -m http.server PORT --bind 127.0.0.1 (another server: its host option, 127.0.0.1)",
	"pythonw": "its server's host option, 127.0.0.1",
	"node":    "listen on 127.0.0.1 (server.listen(PORT, '127.0.0.1'), or the tool's --host 127.0.0.1)",
	"bun":     "Bun.serve({ hostname: '127.0.0.1' }), or the tool's --host 127.0.0.1",
	"deno":    "deno serve --host 127.0.0.1, or Deno.serve({ hostname: '127.0.0.1' })",
	"ruby":    "ruby -run -e httpd . -p PORT --bind-address 127.0.0.1, or rails server -b 127.0.0.1",
	"php":     "php -S 127.0.0.1:PORT",
	"php-cgi": "its server's address, 127.0.0.1",
	"perl":    "its server's address, 127.0.0.1",
	"java":    "its server's bind address 127.0.0.1 (server.address=127.0.0.1 for Spring Boot)",
	"javaw":   "its server's bind address 127.0.0.1",
	"dotnet":  "dotnet run --urls http://127.0.0.1:PORT",
}

// interpreterOf is the interpreter a program name or path is ("python"),
// "" for any other program.
func interpreterOf(program string) string {
	name := strings.ToLower(program)
	if i := strings.LastIndexAny(name, `\/`); i >= 0 {
		name = name[i+1:]
	}
	name = strings.TrimSuffix(name, ".exe")
	if _, ok := interpreters[name]; ok {
		return name
	}
	// python3.12.exe, python3: still Python.
	if trimmed := strings.TrimRight(name, "0123456789."); trimmed != name && interpreters[trimmed] != "" {
		return trimmed
	}
	return ""
}

var (
	secretFlag  = regexp.MustCompile(`(?i)(pass|pwd|secret|token|key|auth|cred|cookie|session|bearer|signature|sig)`)
	secretShape = regexp.MustCompile(`^(gh[opsur]_|github_pat_|glpat-|sk-|xox[abpr]-|AKIA|eyJ)`)
	urlUser     = regexp.MustCompile(`://[^/@\s]+@`)
	longOpaque  = regexp.MustCompile(`^[A-Za-z0-9+/=_-]{32,}$`)
)

// safeCommandLine is a command line as lmice shows it: spaces evened out,
// the value of every option or VAR=VALUE whose name speaks of a secret
// (--token X, --password=X, API_KEY=X), a URL's user and password, a
// token's known shape (ghp_, sk-, eyJ...) and any long opaque word
// replaced by ***, and cut at 200 characters.
func safeCommandLine(line string) string {
	words := strings.Fields(line)
	hideNext := false
	for i, w := range words {
		bare := strings.Trim(w, `"'`)
		if hideNext && !strings.HasPrefix(bare, "-") {
			words[i] = "***"
			hideNext = false
			continue
		}
		hideNext = false
		if name, _, ok := strings.Cut(bare, "="); ok && secretFlag.MatchString(name) {
			words[i] = name + "=***"
			continue
		}
		if name, _, ok := strings.Cut(bare, ":"); ok && strings.HasPrefix(name, "/") && secretFlag.MatchString(name) {
			words[i] = name + ":***"
			continue
		}
		if strings.HasPrefix(bare, "-") && secretFlag.MatchString(bare) {
			hideNext = true
			continue
		}
		if secretShape.MatchString(bare) || longOpaque.MatchString(bare) && strings.ContainsAny(bare, "0123456789") && !strings.ContainsAny(bare, `\/`) {
			words[i] = "***"
			continue
		}
		words[i] = urlUser.ReplaceAllString(w, "://***@")
	}
	out := strings.Join(words, " ")
	if len(out) > 200 {
		out = out[:197] + "..."
	}
	return out
}

// procFact is a process as a chain is judged from: ports.ps1's lproc
// lines on any PC, the process list here (agentprocs.go).
type procFact struct {
	PID, Parent uint32
	Started     int64 // seconds since 1970
	CPU         int64 // CPU time used, every core together, in 100 ns
	Name, Path  string
	Line        string // its command line, raw
	// AgentEnv names the agent whose variables it carries (CLAUDECODE,
	// CODEX_THREAD_ID, ...), "" when none or not read; AgentPID is the
	// agent's process when a variable names it (CLAUDE_PID).
	AgentEnv string
	AgentPID uint32
	// Own: a process of this account (agentProcesses keeps those alone).
	Own bool
}

type procTable map[uint32]procFact

// chain is pid and the processes above it, pid first, while each parent
// still runs and started before its child (a younger one took the id).
func (t procTable) chain(pid uint32) []procFact {
	var out []procFact
	p, ok := t[pid]
	for ok && len(out) < 16 {
		out = append(out, p)
		up, there := t[p.Parent]
		if !there || up.PID == p.PID || up.Started > p.Started && p.Started > 0 {
			break
		}
		p, ok = up, true
	}
	return out
}

// codingAgent names the coding agent a process is ("Claude Code"), "" for
// any other: claude.exe (the CLI and the desktop app), codex, opencode, or
// Node or Bun running one of them.
func codingAgent(name, path, line string) string {
	n := strings.TrimSuffix(strings.ToLower(name), ".exe")
	switch n {
	case "claude":
		return "Claude Code"
	case "codex":
		return "Codex"
	case "opencode":
		return "OpenCode"
	case "node", "bun":
		hay := strings.ToLower(path + " " + line)
		switch {
		case strings.Contains(hay, "claude"):
			return "Claude Code"
		case strings.Contains(hay, "codex"):
			return "Codex"
		case strings.Contains(hay, "opencode"):
			return "OpenCode"
		}
	}
	return ""
}

// appHelper: a coding agent's desktop app's helper process (claude.exe
// --type=utility and the like), which hosts its Terminal panel.
func appHelper(name, line string) bool {
	return strings.EqualFold(strings.TrimSuffix(strings.ToLower(name), ".exe"), "claude") && strings.Contains(line, " --type=")
}

// agentShells are the shells an agent runs commands in.
var agentShells = []string{"bash", "sh", "zsh", "dash", "cmd", "powershell", "pwsh"}

func isShell(name string) bool {
	return slices.Contains(agentShells, strings.TrimSuffix(strings.ToLower(name), ".exe"))
}

// agentShellOf says whether a coding agent's shell started pid (the
// process itself being that shell or below one): the agent, whether it
// still runs, and its process. Read from the chain (a shell with an agent
// above it); where the chain breaks before an agent, from the agent's
// variables the process carries (procFact.AgentEnv), the agent running
// when the process they name still does. A process the agent started
// itself, with no shell between (its MCP servers), is not one; nor is an
// agent.
func (t procTable) agentShellOf(pid uint32) (agent string, running bool, agentPID uint32) {
	chain := t.chain(pid)
	if len(chain) == 0 || codingAgent(chain[0].Name, chain[0].Path, chain[0].Line) != "" {
		return "", false, 0
	}
	shell := false
	for _, p := range chain {
		// A shell under the desktop app's own helper process (an Electron
		// --type= process) is its Terminal panel's, the person's own; an
		// agent's shell has the agent's own process nearer (2026-12-08:
		// three panel shells raised as an agent's leftovers).
		if appHelper(p.Name, p.Line) {
			return "", false, 0
		}
		if a := codingAgent(p.Name, p.Path, p.Line); a != "" {
			if shell {
				return a, true, p.PID
			}
			return "", false, 0
		}
		shell = shell || isShell(p.Name)
	}
	// The variables are inherited: the nearest process that was read
	// with them (itself, or a shell above it) tells.
	self := procFact{}
	for _, p := range chain {
		if p.AgentEnv != "" {
			self = p
			break
		}
	}
	if self.AgentEnv == "" {
		return "", false, 0
	}
	if a, ok := t[self.AgentPID]; ok && self.AgentPID != 0 && (a.Started <= self.Started || self.Started == 0) && codingAgent(a.Name, a.Path, a.Line) != "" {
		return self.AgentEnv, true, a.PID
	}
	return self.AgentEnv, false, self.AgentPID
}
