// lmice ports: every listener on a device and who can reach it (ADR 0071,
// ADR 0101): this device only, the tailnet, LinuxMice's WireGuard, Docker's
// networks, the LAN, or every interface, where the firewall decides. Beside
// a listener on every interface stand ufw's rules for its port; Docker's
// published ports skip ufw, so its DOCKER-USER chain and the chains it jumps
// to are shown, with nftables tables of their own (they filter before ufw),
// the public IPv6 addresses, and a warning when Docker publishes on IPv6
// where the IPv4 chain's rules do not apply. Over IPv6 Docker forwards
// only the ports in ip6tables' nat table; its proxy for any other port is
// behind ufw. Each listener is judged open to anyone or not
// (openToAnyone), and lmice services --fleet raises the open ones a
// device or server does not declare public.
//
// Moved from Rust (ADR 0104) with the same text and the same JSON
// (linuxmice.ports.v1). What listens is read by a probe on the machine:
//
//   - this device: the probe in Go, in this process;
//   - another Linux device or a server: one SSH call that runs `lmice-go
//     probe ports` there, and the shell probe (ports-probe.sh, the one lmice
//     sent before) where lmice-go is missing, older than the probe, or has no
//     Go probe for that system yet (macOS and WSL);
//   - a plain Windows PC: ports.ps1 in PowerShell over its own SSH.
//
// Both probes ask through sudo -n where it lets this user in without a
// password, as the shell probe always did: other users' processes,
// Docker's DOCKER-USER chain, nftables and ufw's state need root.
//
//	lmice ports [-d D] [-o json]
package main

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/lmiceroot"
)

//go:embed ports-probe.sh
var portsProbeText string

// portsShellProbe is ports-probe.sh after caller.sh, which says how the
// probe reaches root there (ADR 0108); it only reads, so a fresh snapshot
// of the probe service answers it without sudo (ADR 0123 part a).
var portsShellProbe = lmiceroot.SnapshotReadOnly + lmiceroot.CallerScript + portsProbeText

//go:embed ports.ps1
var portsWindowsScript string

// portsWindowsProbe is ports.ps1 and the firewall's rules
// (firewall-rules.ps1), which judgeWindowsListeners reads together.
var portsWindowsProbe = portsWindowsScript + firewallRulesScript

const (
	portsSchema = "linuxmice.ports.v1"
	// portsTimeout bounds one machine's answer, as lmice's did.
	portsTimeout = 60 * time.Second
	// portsProbeLimit stops the Go probe's own calls first, so one that
	// hangs still leaves an answer within portsTimeout.
	portsProbeLimit = 45 * time.Second
	// dockerReach is the reach of a port Docker publishes on every
	// interface.
	dockerReach = "every interface (Docker: ufw does not apply; DOCKER-USER or raw rules decide)"
	// dockerProxyReach is the reach of Docker's proxy on IPv6 for a port
	// Docker does not forward over IPv6: visitors over IPv6 reach the proxy
	// through the input chain, where ufw decides.
	dockerProxyReach = "every interface (Docker's proxy, no IPv6 NAT for the port: ufw decides)"
	// publicReach is the reach of a listener on one public address of the
	// machine (a DHCP client on its own address): that address only, which
	// the internet reaches as it reaches every interface, the firewall
	// deciding.
	publicReach = "its public address only"
)

// reachedFromOutside: a listener others reach where the firewall lets
// them, on every interface or on a public address of the machine.
func reachedFromOutside(reach string) bool {
	return strings.HasPrefix(reach, "every interface") || reach == publicReach
}

const portsOptions = `Who can reach a listener, by the address it listens on: this device only
(loopback), the tailnet (100.64.0.0/10, fd7a:), lmice's WireGuard
(lmice net's 10.77.x, lmice server's 10.78.x, and every network the fleet
file's [fleet] networks names), Docker's networks (172.16-31.x), the LAN (192.168.x, other 10.x),
or every interface, where the firewall decides: ufw's rules for the port
stand beside it, and for a port Docker publishes its DOCKER-USER chain
decides instead. Over IPv6 Docker forwards only the ports in ip6tables'
nat table; its proxy on [::] for any other port is behind ufw.

A listener on every interface of a Linux machine is open to anyone (a
"!" line, open_to_anyone in the JSON) when ufw is inactive or missing,
lets every incoming connection in, or allows the port from Anywhere
without naming an interface; a port Docker forwards over IPv4 when no
DOCKER-USER rule drops or rejects it, over IPv6 when its IPv6
DOCKER-USER chain is empty. An IPv6-only listener needs a public IPv6
address. ufw's rule order, nftables tables of their own and a firewall
in front of the machine are not read, so they never close a port here;
macOS listeners are not judged. lmice services --fleet, and
so Attention, raises the open ports a device or server does not list in
its public_ports.

The link in use is the one of the main table's IPv4 default route (the
LAN's, behind a router). Each ufw rule bound to a link (on IFACE) is
listed with its link's state (up, down, missing) and whether that link
is the one in use (link_rules in the JSON). A port whose rules from a
LAN range (10.x, 172.16-31.x, 192.168.x, fc00::/7, fe80::/10) name only
links that are down or gone, while no rule lets the same LAN in on the
link in use or on every link, is a warning (findings, code lan-link):
the LAN is refused there, as after a move from a cable to a Wi-Fi
adapter. lmice services --fleet, and so Attention, raises it.

Other users' processes, the DOCKER-USER rules, ip6tables' nat table,
nftables tables of their own and ufw's state are read through sudo -n
where it lets this user in without a password. On a Windows PC: its listeners below port
49152 and Windows Firewall's profiles; for each listener on an address
other than loopback, the profiles the firewall lets it in on and what lets
it in (its rules, read without elevation, or a profile off), the profile
of each network connected now, and its process (id, start, command line
with secrets hidden, what started it, a coding agent's shell among them).
Listeners let in by design (Windows' own services by Windows' own rules,
the SSH server lmice sets up, WireGuard, Tailscale, mDNS) say so; lmice
attention raises the others. On a Mac: macOS's application
firewall (on or off, stealth mode, block all, signed apps let in), which
lets apps in, not ports.

outside: from this machine, a TCP connection over IPv4 to each public
IPv4 address of the machine on each port that listens on every interface
and that its public_ports do not list; one that answers is a finding
(exit 4), and lmice services --fleet, so Attention, tries the same on
each run. IPv6 is tried from nowhere (no vantage point outside with IPv6
here) and UDP not at all; the answer says so.

kex: which key exchange each of the fleet's own encrypted links uses,
read from this machine without logging in anywhere. TLS: every https
address lmice knows of (the services' addresses lmice find lists, the GUI
and Forgejo addresses, Tailscale Serve's), dialled offering only
X25519MLKEM768, then only X25519, then only P-256, then the defaults; the
certificate is not checked (lmice https does that). SSH: each device's
and server's SSH server at the address its SSH command reaches, its
version line and the key exchange methods of its first packet, before any
login; post-quantum when it offers mlkem768x25519-sha256 or
sntrup761x25519-sha512; this machine with no SSH server by design
(lmice.exe where Windows' sshd is not installed or not running, or nothing
on its port 22) and a machine lmice reaches without SSH have no SSH link
(none). Tailscale: each device's version from lmice tailnet, post-quantum
from 1.106.3. WireGuard: each member of a lmice server hub (lmice server
members on this machine when it is a hub, on each server, and on each
fleet's head over its reach line), pq when its peer has a preshared key,
classical when not (fix: lmice server members psk NAME on the hub; for a
Windows member lmice server join --psk USER@HUB -y on that PC),
unknown when the hub's members list does not say. git: each checkout's
remotes, an https host dialled once offering only X25519MLKEM768 (a
classical one, such as github.com's HTTPS, has the SSH way: lmice
checkouts origin), an ssh remote read like SSH through ssh -G, http://
and git:// plain. age: vault.toml's backup recipient, each vault's key and
entries (their headers only) and whether lmice setup save's copy holds the
vault off this machine (a classical vault copied off it is critical: a
quantum computer could open it from the copied V.pub without the
passphrase; fix: lmice vault rekey V --pq), and the newest pulled
copy of a head's backup. signature: SSH host keys (from the KEXINIT), the
fleet and reach keys, lmice's release key and each hub's WireGuard
identities, classical-signature: no post-quantum replacement exists in
OpenSSH or WireGuard yet, and harvest-now-decrypt-later does not apply to
signatures, so they are info and never in the exit. Out of lmice's
hands: browsers, and providers' TLS (Microsoft 365 refuses
X25519MLKEM768). Each link is pq, classical, plain (no TLS at an https address), unreachable, unknown, none
or classical-signature, 4 seconds per connection, all at once; a link that
needs you carries a severity (critical or warn) and a fix; exit 4 when one
is classical or plain. -d D keeps that device's links. kex daily: the
answer kept from the last run while it is under 24 hours old, else a new
one, kept (Attention's pq source reads it).

wall: the provider's firewall in front of a server ([server.wall] in
attention.toml: rules and set, its API's https addresses; secret =
"vault:VAULT/NAME", used unseen through lmice vault http; lists, the
folder on the server where the web front's own firewall keeps its last
good lists: ips-v4, ips-v6 and ports) against those ports and ranges and
the server's public_ports: ranges to add
or take away, other rules that let anyone in, public ports kept out; exit
4 when it differs, and Attention says so. wall apply -d D sets the web
front's rules to the server's lists, keeps every other rule as it is, and
reads the wall back.

Options:
  -d, --device D       a fleet device or server instead of this one (one;
                       kex: that device's links, repeatable)
  --fleet              wall: every server with a wall (the default)
  -y                   wall apply: set the rules without asking
  -n                   wall apply: say what it would set, and set nothing
  -o json              JSON: linuxmice.ports.v1, linuxmice.ports.kex.v1,
                       linuxmice.ports.wall.v1
      --config FILE    another fleet inventory file than this device's own
`

// Port is one listener. The field order is the JSON's.
type Port struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    uint16 `json:"port"`
	Process string `json:"process"`
	// Reach: "this device", "tailnet", "wireguard", "docker", "lan" or
	// "every interface" (dockerReach for Docker's published ports,
	// dockerProxyReach for its proxy on IPv6 where ufw decides).
	Reach string `json:"reach"`
	// Rules are the firewall rules that mention the port, for listeners
	// on every interface.
	Rules []string `json:"rules"`
	// OpenToAnyone: anyone on the internet reaches it, as far as the
	// firewall read on the machine says (openToAnyone); OpenWhy is the
	// rule or state that leaves it open.
	OpenToAnyone bool   `json:"open_to_anyone"`
	OpenWhy      string `json:"open_why,omitempty"`
	// On a Windows PC (portswindows.go): the process listening; the
	// profiles Windows Firewall lets it in on and what lets it in (the
	// rules, or the firewall off); why it is let in by design, "" when
	// it is not; and the process with what started it. LetInLimits: the
	// addresses each of those rules is limited to, when every one is
	// (letInLimits).
	PID         uint32      `json:"pid,omitempty"`
	LetIn       []string    `json:"let_in,omitempty"`
	LetInBy     []string    `json:"let_in_by,omitempty"`
	LetInLimits []PortLimit `json:"let_in_limits,omitempty"`
	Expected    string      `json:"expected,omitempty"`
	Owner       *PortOwner  `json:"owner,omitempty"`
}

type PortsReport struct {
	Schema   string `json:"schema_version"`
	Device   string `json:"device"`
	Firewall string `json:"firewall"`
	// DockerUser are Docker's DOCKER-USER rules (iptables -S) and those of
	// the chains it jumps to: they decide for published container ports
	// instead of ufw.
	DockerUser []string `json:"docker_user"`
	// DockerUserIPv6 is how many rules the IPv6 DOCKER-USER chain and the
	// chains it jumps to have (Docker only).
	DockerUserIPv6 uint64 `json:"docker_user_ipv6"`
	// DockerNATIPv6 are the ports Docker forwards over IPv6 (PORT/PROTO,
	// DNAT rules in ip6tables' nat table): they pass the IPv6 DOCKER-USER
	// chain. Its proxy on [::] for any other port is behind ufw. null
	// when the nat table was not read (no Docker, no root, or an
	// lmice-root without the read).
	DockerNATIPv6 []string `json:"docker_nat_ipv6"`
	// IPv6 are the global IPv6 addresses (`eth0 2a01:.../64`).
	IPv6 []string `json:"ipv6"`
	// IPv4 are the global IPv4 addresses the same way (`eth0
	// 192.0.2.10/32`), the tailnet's among them; lmice ports outside
	// tries the public ones.
	IPv4 []string `json:"ipv4"`
	// NftTables are the nftables tables besides iptables' and ufw's
	// (`inet name`): rules of their own that run before ufw.
	NftTables []string `json:"nft_tables"`
	// DefaultRoute is the link of the main table's IPv4 default route,
	// the link in use (the LAN's on a machine behind a router); LinkRules
	// are ufw's rules bound to a link, each judged against it, and
	// Findings the warnings (portslinks.go): a port whose LAN rules name
	// only links that are down or gone while the link in use has none.
	DefaultRoute string         `json:"default_route,omitempty"`
	LinkRules    []LinkRule     `json:"link_rules,omitempty"`
	Findings     []PortsFinding `json:"findings,omitempty"`
	Ports        []Port         `json:"ports"`
	Detail       string         `json:"detail"`
	// Networks are a Windows PC's networks connected now, each with its
	// firewall profile.
	Networks []WindowsNetwork `json:"networks,omitempty"`
	// TunnelBlocks: whether Windows Firewall blocks every inbound
	// connection on each tunnel of lmice's (portswindows.go).
	TunnelBlocks []TunnelBlock `json:"tunnel_blocks,omitempty"`
}

// cmdPorts is `lmice ports` in the command table (main.go): its help and how it runs.
var cmdPorts = Command{
	Name:       "ports",
	About:      "Every listener on a device and who can reach it: this device only, the tailnet, lmice's WireGuard, Docker's networks, the LAN, or every interface, where the firewall decides (ufw's rules for the port, Docker's DOCKER-USER chain for the ports it publishes, nftables tables of their own, public IPv6), and on Linux whether anyone on the internet reaches it, on a fleet device, a server or a Windows PC; `outside` tries a server's ports meant to be closed from here over its public IPv4 address; `kex` says which key exchange each of the fleet's own encrypted links uses, read from here without logging in (the https addresses lmice knows of, each device's and server's SSH server, each device's Tailscale, each WireGuard hub member's preshared key, the checkouts' git remotes, the vaults at rest and whether they are copied off the machine, and the signature keys as info): pq, classical, plain, unreachable, unknown, none or classical-signature, exit 4 when one is classical or plain; `kex daily` keeps the answer a day (Attention's pq source); `wall` compares the provider's firewall in front of a server with the ranges the web front's own firewall keeps on the server, and `wall apply` sets its web front rules to them",
	Example:    "lmice ports --device D; lmice ports; lmice ports --device D -o json; lmice ports outside -d server1; lmice ports kex; lmice ports kex -d server1 -o json; lmice ports kex daily; lmice ports wall --fleet; lmice ports wall apply -d server1 -n; lmice ports wall apply -d server1 -y",
	Changes:    true,
	Data:       dataMachine,
	words:      true,
	options:    portsOptions,
	run:        runPorts,
	Systems:    []string{"windows", "mac"},
	Controller: true,
}

func runPorts(opts cli.Options, out io.Writer) error {
	switch {
	case len(opts.Rest) > 0 && opts.Rest[0] == "wall":
		return runPortsWall(opts, out)
	case len(opts.Rest) == 1 && opts.Rest[0] == "outside":
		return runPortsOutside(opts, out)
	case len(opts.Rest) == 1 && opts.Rest[0] == "kex":
		return runPortsKex(opts, false, out)
	case len(opts.Rest) == 2 && opts.Rest[0] == "kex" && opts.Rest[1] == "daily":
		return runPortsKex(opts, true, out)
	case len(opts.Rest) > 0:
		return cli.UsageError(fmt.Sprintf("lmice ports takes outside, kex, wall or wall apply, not %q", strings.Join(opts.Rest, " ")))
	}
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("lmice ports reads one device at a time: -d D")
	}
	this, m, err := oneMachine(opts)
	if err != nil {
		return err
	}
	output, err := portsAnswer(m, this)
	if err != nil {
		return err
	}
	r := parsePorts(m.ID, output)
	// The fleet's own WireGuard networks ([fleet] networks) are named as
	// such whatever their range; an unreadable list leaves the defaults.
	if nets, err := fleetNetworks(); err == nil {
		labelFleetNetworks(r.Ports, nets)
	}
	// Here lmice.exe also reads the agent variables its own processes
	// carry, for a listener whose shell ended and left it.
	if m.ID == this && platform.NativeWindows {
		markAgentListeners(r.Ports)
	}
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	_, err = fmt.Fprintln(out, textPorts(r))
	return err
}

// portsAnswer is what the machine's probe printed: the Go probe here, the
// remote script elsewhere, PowerShell on a Windows PC.
func portsAnswer(m Machine, this string) (string, error) {
	if m.ID == this && !m.Windows {
		facts, err := portsFacts(portsProbeLimit)
		if err == nil {
			return strings.Join(facts, "\n") + "\n", nil
		}
		if !errors.As(err, new(noGoProbe)) {
			return "", fmt.Errorf("%s: %v", m.ID, err)
		}
		return wholeAnswer(m, this, portsShellProbe, portsWindowsProbe, portsTimeout)
	}
	return wholeAnswer(m, this, portsRemoteScript(), portsWindowsProbe, portsTimeout)
}

// portsRemoteScript runs the machine's own lmice-go probe and falls back to
// the shell probe where there is no lmice-go, or one older than the probe
// (a roll reaches devices one by one), or no Go probe for its system. Both
// print the same facts.
func portsRemoteScript() string {
	return goProbeScript("ports", portsShellProbe)
}

// reach says who can reach a listener on address: from the host part,
// without brackets and without the interface after % (inside the brackets
// as Windows writes it, [fe80::1%19], or after them). An IPv6 link-local
// address is reached from the same link only, the LAN (Windows' SSDP and
// the like listen there; they read as every interface before).
func reach(address, process string) string {
	host, _, _ := strings.Cut(strings.TrimLeft(address, "["), "%")
	host = strings.TrimRight(host, "]")
	switch {
	case strings.HasPrefix(host, "127.") || host == "::1" || host == "localhost":
		return "this device"
	case host == "0.0.0.0" || host == "::" || host == "*" || host == "":
		if strings.HasPrefix(process, "docker-proxy") {
			return dockerReach
		}
		return "every interface"
	case strings.HasPrefix(host, "fd7a:"):
		return "tailnet"
	}
	ip, err := netip.ParseAddr(host)
	if err == nil && ip.Is6() && ip.IsLinkLocalUnicast() {
		return "lan"
	}
	if err == nil && ip.Is6() && netip.MustParsePrefix("2000::/3").Contains(ip) {
		return publicReach
	}
	if err != nil || !ip.Is4() {
		return "every interface"
	}
	a, b := ip.As4()[0], ip.As4()[1]
	switch {
	case a == 100 && b >= 64 && b <= 127:
		return "tailnet"
	case a == 10 && (b == 77 || b == 78):
		return "wireguard"
	case a == 172 && b >= 16 && b <= 31:
		return "docker"
	case a == 192 && b == 168 || a == 10:
		return "lan"
	case ip.IsGlobalUnicast() && !ip.IsPrivate():
		return publicReach
	}
	return "every interface"
}

// labelFleetNetworks names a listener on an address of one of the fleet's
// own WireGuard networks ([fleet] networks, fleetnetworks.go) "wireguard",
// whatever range the company chose for it (172.20.0.0/24 reads as Docker's,
// 192.168.50.0/24 as the LAN otherwise); the tailnet's stays "tailnet".
func labelFleetNetworks(ports []Port, nets []netip.Prefix) {
	for i, p := range ports {
		host, _, _ := strings.Cut(strings.TrimLeft(p.Address, "["), "%")
		ip, err := netip.ParseAddr(strings.TrimRight(host, "]"))
		if err != nil || !ip.Is4() || ip.IsUnspecified() {
			continue
		}
		if n, ok := fleetNetworkOf(nets, ip.AsSlice()); ok && n != tailnetPrefix {
			ports[i].Reach = "wireguard"
		}
	}
}

// parsePorts reads the facts a probe printed: port=PROTO|ADDRESS:PORT|PROCESS
// one a line (a listener seen twice once), rule= for ufw's rules,
// docker_user=, docker_user6=, docker_nat6=, nft_table=, ipv6=, ufw=, incoming=,
// windows_firewall= and missing=ss when nothing could read the listeners.
func parsePorts(device, output string) PortsReport {
	lines := rustLines(output)
	prefixed := func(key string) []string {
		values := []string{}
		for _, line := range lines {
			if value, ok := strings.CutPrefix(line, key+"="); ok {
				values = append(values, strings.TrimSpace(value))
			}
		}
		return values
	}
	field := func(key string) string {
		if values := prefixed(key); len(values) > 0 {
			return values[0]
		}
		return ""
	}
	rules := prefixed("rule")
	// docker_nat6= is there (empty or not) only when the nat table was read.
	var nat6 []string
	if read := prefixed("docker_nat6"); len(read) > 0 {
		nat6 = []string{}
		for _, port := range strings.Split(read[0], ",") {
			if port != "" {
				nat6 = append(nat6, port)
			}
		}
	}
	ports := []Port{}
	for _, line := range lines {
		value, ok := strings.CutPrefix(line, "port=")
		if !ok {
			continue
		}
		// A Windows PC adds the process id: PROTO|ADDRESS:PORT|PROCESS|PID.
		parts := strings.SplitN(value, "|", 4)
		if len(parts) < 3 {
			continue
		}
		proto, local, process := parts[0], parts[1], parts[2]
		var pid uint64
		if len(parts) == 4 {
			var isPID bool
			if pid, isPID = parseUint(parts[3]); !isPID || pid > 1<<32-1 {
				process, pid = process+"|"+parts[3], 0
			}
		}
		colon := strings.LastIndexByte(local, ':')
		if colon < 0 {
			continue
		}
		address := local[:colon]
		port, ok := parseUint(local[colon+1:])
		if !ok || port > 65535 {
			continue
		}
		seen := false
		for _, p := range ports {
			if p.Port == uint16(port) && p.Address == address && p.Proto == proto {
				seen = true
				break
			}
		}
		if seen {
			continue
		}
		p := Port{Proto: proto, Address: address, Port: uint16(port), Process: process, Reach: reach(address, process), Rules: []string{}, PID: uint32(pid)}
		// Docker's proxy on [::] for a port Docker does not forward over
		// IPv6 is reached through the input chain: ufw decides there.
		if p.Reach == dockerReach && nat6 != nil && portFamily(address) == "ipv6" && !slices.Contains(nat6, fmt.Sprintf("%d/%s", p.Port, p.Proto)) {
			p.Reach = dockerProxyReach
		}
		if reachedFromOutside(p.Reach) {
			p.Rules = rulesFor(rules, p.Port)
		}
		ports = append(ports, p)
	}
	sort.SliceStable(ports, func(i, j int) bool {
		if ports[i].Port != ports[j].Port {
			return ports[i].Port < ports[j].Port
		}
		return ports[i].Proto < ports[j].Proto
	})
	firewall := "no ufw"
	switch state := field("ufw"); {
	case field("windows_firewall") != "":
		firewall = "Windows Firewall: " + field("windows_firewall")
	case field("macos_firewall") != "":
		firewall = macFirewall(field("macos_firewall"))
	case state == "":
	case strings.HasPrefix(state, "present"):
		firewall = "ufw " + state
	default:
		firewall = "ufw " + state + ", incoming " + field("incoming")
	}
	open := 0
	for _, p := range ports {
		if strings.HasPrefix(p.Reach, "every interface") {
			open++
		}
	}
	// Without ss or lsof nothing can be read; "0 listening" would be a lie.
	listening := fmt.Sprintf("%d listening, %d on every interface", len(ports), open)
	if field("missing") == "ss" {
		listening = "what listens cannot be read: neither ss (iproute2) nor lsof is installed"
	}
	v6, _ := parseUint(field("docker_user6"))
	r := PortsReport{
		Schema:         portsSchema,
		Device:         device,
		Firewall:       firewall,
		DockerUser:     prefixed("docker_user"),
		DockerUserIPv6: v6,
		DockerNATIPv6:  nat6,
		IPv6:           prefixed("ipv6"),
		IPv4:           prefixed("ipv4"),
		NftTables:      prefixed("nft_table"),
		Ports:          ports,
		Detail:         listening + "; firewall: " + firewall,
	}
	// Windows Firewall lets programs and ports in per profile: judged on
	// its own (portswindows.go). macOS's lets apps in: not judged.
	if field("windows_firewall") != "" {
		judgeWindowsListeners(&r, lines)
	}
	if field("windows_firewall") == "" && field("macos_firewall") == "" {
		ufw := ufwState{State: field("ufw"), Incoming: field("incoming"), Rules: rules}
		for i := range r.Ports {
			r.Ports[i].OpenToAnyone, r.Ports[i].OpenWhy = openToAnyone(r, ufw, r.Ports[i])
		}
		judgeLinkRules(&r, rules, prefixed("link"), field("default_route"))
		judgeDockerLinks(&r, r.DockerUser, prefixed("link"), field("default_route"))
	}
	return r
}

// ufwState is ufw as the probe read it: its status (active, inactive,
// "present, its state needs sudo to read", or empty without ufw), its
// default for incoming connections and its rules (ufw status).
type ufwState struct {
	State, Incoming string
	Rules           []string
}

// openToAnyone judges whether anyone on the internet reaches a listener
// on a Linux machine, and says what leaves it open. It leans to open:
// what it does not read (the order of ufw's rules, a DENY before an
// ALLOW, nftables tables of their own, a router or a provider's firewall
// in front) never closes a port. It is open when it listens on every
// interface (an IPv6-only listener also needs a public IPv6 address,
// neither the tailnet's nor a unique local one) and:
//
//   - a port Docker forwards (dockerReach): over IPv4, no DROP or REJECT
//     in DOCKER-USER or the chains it jumps to covers the port (a rule
//     that names no port covers every one; one limited to a source does
//     not count); over IPv6, its DOCKER-USER chains hold nothing but the
//     RETURN Docker puts there (the IPv6 rules are counted, not read);
//   - any other listener, Docker's proxy on IPv6 among them: ufw is
//     inactive or not installed, lets every incoming connection in by
//     default, or has a rule for the port and protocol (or for every
//     port) of the listener's IP version that allows or limits from
//     Anywhere and names no interface (`on tailscale0` lets in that
//     interface only). ufw whose state needs sudo to read is not judged.
func openToAnyone(r PortsReport, ufw ufwState, p Port) (bool, string) {
	if !reachedFromOutside(p.Reach) {
		return false, ""
	}
	family := portFamily(p.Address)
	if family == "ipv6" && !publicIPv6(r.IPv6) {
		return false, ""
	}
	if p.Reach == dockerReach {
		if family == "ipv6" {
			if r.DockerUserIPv6 <= 1 {
				return true, "Docker forwards it over IPv6 and the IPv6 DOCKER-USER chain filters nothing"
			}
			return false, ""
		}
		for _, rule := range r.DockerUser {
			if dockerRuleCloses(rule, p) {
				return false, ""
			}
		}
		return true, "Docker forwards it and no DOCKER-USER rule drops it"
	}
	switch {
	case ufw.State == "":
		return true, "no ufw: nothing filters it"
	case strings.HasPrefix(ufw.State, "present"):
		return false, ""
	case ufw.State != "active":
		return true, "ufw is " + ufw.State
	case ufw.Incoming == "allow":
		return true, "ufw lets every incoming connection in by default"
	}
	for _, rule := range ufw.Rules {
		if ufwRuleOpens(rule, p, family) {
			return true, "ufw: " + strings.Join(strings.Fields(rule), " ")
		}
	}
	return false, ""
}

// openPortName is a listener as an open one is named: `443/tcp on [::]
// (docker-proxy)`.
func openPortName(p Port) string {
	name := fmt.Sprintf("%d/%s on %s", p.Port, p.Proto, p.Address)
	if p.Process != "" {
		name += " (" + p.Process + ")"
	}
	return name
}

// portFamily is the IP version a listener's address takes: "ipv4" for
// 0.0.0.0 or an IPv4 address, "ipv6" for [::] or an IPv6 one, "" for
// both (*, a socket for either, or nothing).
func portFamily(address string) string {
	host, _, _ := strings.Cut(strings.TrimLeft(address, "["), "%")
	host = strings.TrimRight(host, "]")
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4() {
			return "ipv4"
		}
		return "ipv6"
	}
	return ""
}

// publicIPv6: one of the probe's IPv6 addresses (`eth0 2001:db8::1/64`)
// is a global one that is not a unique local address (fc00::/7, the
// tailnet's fd7a: among them).
func publicIPv6(addresses []string) bool {
	for _, a := range addresses {
		fields := strings.Fields(a)
		if len(fields) < 2 {
			continue
		}
		host, _, _ := strings.Cut(fields[1], "/")
		if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() && ip.IsGlobalUnicast() && !ip.IsPrivate() {
			return true
		}
	}
	return false
}

// ufwRuleOpens: a rule of ufw status (`443/tcp (v6) ALLOW Anywhere (v6)`)
// lets anyone reach p: it names p's port (or Anywhere, every port) and
// its protocol or none, is for p's IP version (family "" takes both),
// names no interface, and allows or limits incoming connections from
// Anywhere.
func ufwRuleOpens(rule string, p Port, family string) bool {
	words := strings.Fields(rule)
	if len(words) < 3 {
		return false
	}
	if words[0] != "Anywhere" {
		spec, proto, _ := strings.Cut(words[0], "/")
		if proto != "" && proto != p.Proto || len(rulesFor([]string{spec}, p.Port)) == 0 {
			return false
		}
	}
	v6 := slices.Contains(words, "(v6)")
	if family == "ipv4" && v6 || family == "ipv6" && !v6 {
		return false
	}
	for i, word := range words {
		switch word {
		case "on":
			return false
		case "ALLOW", "LIMIT", "DENY", "REJECT":
			from := words[i+1:]
			if len(from) > 0 && (from[0] == "IN" || from[0] == "OUT" || from[0] == "FWD") {
				if from[0] != "IN" {
					return false
				}
				from = from[1:]
			}
			return (word == "ALLOW" || word == "LIMIT") && len(from) > 0 && from[0] == "Anywhere"
		}
	}
	return false
}

// dockerRuleCloses: an iptables -S rule of DOCKER-USER or a chain it
// jumps to drops or rejects p: it ends in DROP or REJECT, names no
// source of its own (one dropped address leaves the rest in; `! -s`, all
// but some, counts) and covers p's protocol and port (--dport,
// --dports, --ctorigdstport, or none: every port; `!` inverts it).
func dockerRuleCloses(rule string, p Port) bool {
	words := strings.Fields(rule)
	target := ""
	for i, word := range words {
		if word == "-j" && i+1 < len(words) {
			target = words[i+1]
		}
	}
	if target != "DROP" && target != "REJECT" {
		return false
	}
	covers := true
	for i := 0; i+1 < len(words); i++ {
		negated := i > 0 && words[i-1] == "!"
		switch words[i] {
		case "-s", "--source":
			if !negated {
				return false
			}
		case "-p", "--protocol":
			if words[i+1] != p.Proto && !negated || words[i+1] == p.Proto && negated {
				return false
			}
		case "--dport", "--dports", "--destination-ports", "--ctorigdstport":
			in := false
			for _, spec := range strings.Split(words[i+1], ",") {
				in = in || len(rulesFor([]string{spec}, p.Port)) > 0
			}
			covers = covers && in != negated
		}
	}
	return covers
}

// macFirewall reads macOS's application firewall from
// STATE|STEALTH|BLOCKALL|BUILTIN|DOWNLOADED (socketfilterfw's words): it
// lets apps in or not, never ports, so a listener on every interface is
// reachable when its app is let in.
func macFirewall(value string) string {
	f := strings.Split(value, "|")
	for len(f) < 5 {
		f = append(f, "")
	}
	switch f[0] {
	case "0":
		return "macOS firewall off: every app that listens can be reached"
	case "":
		return "macOS firewall: its state could not be read"
	}
	text := "macOS firewall on"
	if f[0] == "2" || f[2] == "enabled" {
		text += ", blocking all incoming but essential services"
	} else {
		var signed []string
		if f[3] == "ENABLED" {
			signed = append(signed, "built-in")
		}
		if f[4] == "ENABLED" {
			signed = append(signed, "downloaded")
		}
		if len(signed) > 0 {
			text += ", signed apps (" + strings.Join(signed, " and ") + ") let in by themselves"
		}
	}
	if f[1] == "on" {
		text += ", stealth mode on"
	} else if f[1] != "" {
		text += ", stealth mode " + f[1]
	}
	return text
}

// rulesFor are the ufw rules whose first word names the port (22/tcp, 22)
// or a range that holds it (60000:61000/udp), their spaces evened out.
func rulesFor(rules []string, port uint16) []string {
	matching := []string{}
	for _, rule := range rules {
		words := strings.Fields(rule)
		if len(words) == 0 {
			continue
		}
		spec, _, _ := strings.Cut(words[0], "/")
		inRange := false
		if low, high, ok := strings.Cut(spec, ":"); ok {
			l, lok := parseUint(low)
			h, hok := parseUint(high)
			inRange = lok && l <= 65535 && uint16(l) <= port && hok && h <= 65535 && port <= uint16(h)
		}
		if spec == strconv.Itoa(int(port)) || inRange {
			matching = append(matching, strings.Join(words, " "))
		}
	}
	return matching
}

// ipv6Gap is the warning for Docker publishing a port on a public IPv6
// address that the IPv4 DOCKER-USER rules filter (a Cloudflare-only
// origin, say) while visitors over IPv6 skip them: a port Docker does not
// forward over IPv6 reaches its proxy through ufw's input rules, and one
// it forwards passes the IPv6 DOCKER-USER chain, which may filter nothing.
// Empty when there is no gap.
func ipv6Gap(r PortsReport) string {
	v4 := len(r.DockerUser)
	if v4 <= 1 || !publicIPv6(r.IPv6) {
		return ""
	}
	var proxied, unfiltered []string
	for _, p := range r.Ports {
		if !strings.HasPrefix(p.Process, "docker-proxy") || portFamily(p.Address) != "ipv6" {
			continue
		}
		port := fmt.Sprintf("%d/%s", p.Port, p.Proto)
		switch {
		case p.Reach == dockerProxyReach:
			proxied = append(proxied, port)
		case p.Reach == dockerReach && r.DockerUserIPv6 <= 1:
			unfiltered = append(unfiltered, port)
		}
	}
	var parts []string
	if len(proxied) > 0 {
		parts = append(parts, strings.Join(proxied, ", ")+" reach its proxy through ufw (no IPv6 NAT)")
	}
	if len(unfiltered) > 0 {
		parts = append(parts, strings.Join(unfiltered, ", ")+" pass the IPv6 DOCKER-USER chain, which filters nothing")
	}
	if len(parts) == 0 {
		return ""
	}
	return fmt.Sprintf("Docker publishes ports on IPv6 too (%s), where the IPv4 DOCKER-USER rules (%d) do not apply: %s", strings.Join(r.IPv6, ", "), v4, strings.Join(parts, "; "))
}

func textPorts(r PortsReport) string {
	lines := []string{r.Device + ": " + r.Detail}
	for _, p := range r.Ports {
		rules := ""
		if len(p.Rules) > 0 {
			rules = "  [" + strings.Join(p.Rules, "; ") + "]"
		}
		lines = append(lines, fmt.Sprintf("  %-4s %5d  %-22s %-16s %s%s", p.Proto, p.Port, p.Address, p.Process, p.Reach, rules))
	}
	if len(r.IPv6) > 0 {
		lines = append(lines, "  public IPv6: "+strings.Join(r.IPv6, ", "))
	}
	if len(r.NftTables) > 0 {
		lines = append(lines, "  nftables tables of their own (they filter before ufw; read them with sudo nft list table ...): "+strings.Join(r.NftTables, ", "))
	}
	if line := linkRulesLine(r); line != "" {
		lines = append(lines, "  "+line)
	}
	for _, p := range r.Ports {
		if p.OpenToAnyone {
			lines = append(lines, "  ! open to anyone: "+openPortName(p)+": "+p.OpenWhy)
		}
	}
	for _, f := range r.Findings {
		lines = append(lines, "  ! "+f.Title+": "+f.Detail+". Fix: "+f.Fix)
	}
	lines = append(lines, windowsListenerLines(r)...)
	if warning := ipv6Gap(r); warning != "" {
		lines = append(lines, "  ! "+warning)
	}
	if rules := r.DockerUser; len(rules) > 0 {
		lines = append(lines, "  Docker's DOCKER-USER rules (they decide for published container ports):")
		shown := rules
		if len(rules) > 10 {
			shown = rules[:4]
		}
		for _, rule := range shown {
			lines = append(lines, "    "+rule)
		}
		if len(rules) > 10 {
			lines = append(lines, fmt.Sprintf("    ... %d more (--format json lists them)", len(rules)-7))
			for _, rule := range rules[len(rules)-3:] {
				lines = append(lines, "    "+rule)
			}
		}
	}
	return strings.Join(lines, "\n")
}
