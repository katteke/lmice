package main

// lmice server site: a company location's own Linux device (a site, ADR
// 0130) set up by one line, run there as its admin:
//
//	lmice server site [-y]
//	lmice server site --key SITEKEY --hub HUBKEY --endpoint HOST:PORT --hub-address A/P --address A [--lan CIDR] [--head-key 'ssh-ed25519 KEY'] [--routed] [--private IFACE] -y
//
// The first makes the site's WireGuard key on it (never printed, 0600) and
// says the hub's line with its public key; the hub's `lmice server members
// add NAME --key KEY --site --lan CIDR ...` then prints the second, which
// holds nothing secret. It writes the site's tunnel from its own key
// (wg-quick@IFACE at boot), turns IPv4 forwarding on, puts the site's
// firewall in IFACE.rules (loaded before the tunnel comes up; when it does
// not load, the tunnel does not come up): from the tunnel new connections
// reach the network behind the site and the site's SSH, the hub's address
// SSH alone (as lmice-reader) and never the network; nothing new from the
// site or its network into the tunnel. By default the site masquerades the
// tunnel's traffic onto its network, so the office router needs no change
// (the office's devices see the site's address, not the person's);
// --routed keeps the addresses, for an office router that routes the
// WireGuard network back through the site. The fleet's head reads the site
// through lmice-reader alone (sitereader.go): its key in root's file, a
// forced command answering the named reads, the hub's address held to that
// account by sshd; root's reads come from the probe service (ADR 0123 part
// a) for lmice-reader's group. The site's data boundary (ADR 0120) holds on
// it: its admin's lmice carries the data mark, and every read withholds its
// work. Each step is recorded as a tweak; run twice, nothing changes the
// second time.
//
// Extends lmice server setup's WireGuard (serverwg.go: the hub, its members
// and their lines, lmice net's file format with the key in IFACE.key loaded
// by PostUp) to the site's own end, which was lines a person wrote by hand;
// fleet join's site path (data = "local") and the probe service are used as
// they are. Searched for a site-side command: none (lmice net, Rust, joins a
// fleet device to the fleet's own hub, with keys and a mesh a site may not
// have).

import (
	"cmp"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/probe"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/config"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/lmiceroot"
)

//go:embed server-site.sh
var serverSiteScript string

const serverSiteSchema = "linuxmice.server-site.v1"

// serverSSHKey is an Ed25519 public key without its comment.
var serverSSHKey = regexp.MustCompile(`^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}$`)

const serverSiteUsage = "lmice server site [-y] | lmice server site --key SITEKEY --hub HUBKEY --endpoint HOST:PORT --hub-address A/P --address A [--lan CIDR] [--head-key 'ssh-ed25519 KEY'] [--routed] [--private IFACE] -y"

type serverSiteArgs struct {
	key, hub, endpoint, headKey, private string
	hubAddr                              netip.Prefix
	address                              netip.Addr
	lan                                  netip.Prefix
	routed                               bool
}

// line: the hub's line was given (its second form).
func (a serverSiteArgs) line() bool { return a.hub != "" }

func parseServerSiteArgs(args []string) (a serverSiteArgs, err error) {
	a.private = serverWGIface
	given := map[string]bool{}
	for i := 0; i < len(args); i++ {
		flag := args[i]
		value := func() (string, error) {
			if i+1 >= len(args) {
				return "", cli.UsageError(flag + " needs a value: " + serverSiteUsage)
			}
			i++
			return args[i], nil
		}
		if flag != "--routed" {
			v, err := value()
			if err != nil {
				return a, err
			}
			given[flag] = true
			switch flag {
			case "--key", "--hub":
				if !validWGKey(v) {
					return a, cli.UsageError(flag + " is a WireGuard public key: 44 characters of base64 ending in =")
				}
				if flag == "--key" {
					a.key = v
				} else {
					a.hub = v
				}
			case "--endpoint":
				i := strings.LastIndex(v, ":")
				host, port := v[:max(i, 0)], v[i+1:]
				n, perr := strconv.Atoi(port)
				if i <= 0 || perr != nil || n < 1 || n > 65535 || !serverEndpointHost.MatchString(host) {
					return a, cli.UsageError("--endpoint is the hub's public name or address and its port, HOST:PORT")
				}
				a.endpoint = v
			case "--hub-address":
				p, perr := netip.ParsePrefix(v)
				if perr != nil || !p.Addr().Is4() || p.Bits() < 16 || p.Bits() > 30 || !serverInPrivateRange(p) {
					return a, cli.UsageError("--hub-address is the hub's address in its WireGuard network, such as 10.78.0.1/24")
				}
				a.hubAddr = p
			case "--address":
				ad, perr := netip.ParseAddr(v)
				if perr != nil || !ad.Is4() {
					return a, cli.UsageError("--address is this site's address in the WireGuard network, such as 10.78.0.3")
				}
				a.address = ad
			case "--lan":
				p, perr := netip.ParsePrefix(v)
				if perr != nil || !p.Addr().Is4() || p.Bits() < 8 || !serverInPrivateRange(p) || p != p.Masked() {
					return a, cli.UsageError("--lan is the IPv4 network behind the site, such as 192.168.10.0/24")
				}
				a.lan = p
			case "--head-key":
				if !serverSSHKey.MatchString(v) {
					return a, cli.UsageError("--head-key is the head's fleet key, 'ssh-ed25519 KEY' (its comment left out)")
				}
				a.headKey = v
			case "--private":
				if !serverIface.MatchString(v) || v == "tailscale0" {
					return a, cli.UsageError("--private is this site's WireGuard interface (lmice0)")
				}
				a.private = v
			default:
				return a, cli.UsageError(fmt.Sprintf("unexpected %q: %s", flag, serverSiteUsage))
			}
			continue
		}
		a.routed = true
	}
	if !a.line() {
		for _, f := range []string{"--key", "--endpoint", "--hub-address", "--address", "--lan", "--head-key"} {
			if given[f] {
				return a, cli.UsageError(f + " is the hub's line's, which starts with --hub: " + serverSiteUsage)
			}
		}
		if a.routed {
			return a, cli.UsageError("--routed is the hub's line's: " + serverSiteUsage)
		}
		return a, nil
	}
	for _, f := range []string{"--key", "--endpoint", "--hub-address", "--address"} {
		if !given[f] {
			return a, cli.UsageError("the hub's line takes " + f + " too: " + serverSiteUsage)
		}
	}
	network := a.hubAddr.Masked()
	switch {
	case !network.Contains(a.address) || a.address == a.hubAddr.Addr() || a.address == network.Addr():
		return a, cli.UsageError("--address is an address of the WireGuard network " + network.String() + " other than the hub's")
	case a.lan.IsValid() && a.lan.Overlaps(network):
		return a, cli.UsageError("--lan overlaps the WireGuard network " + network.String())
	case a.routed && !a.lan.IsValid():
		return a, cli.UsageError("--routed is for a site with a network behind it (--lan)")
	}
	return a, nil
}

// serverSiteLine is the hub's line for a site (members add --site): what
// the site's admin runs there; nothing in it is secret.
func serverSiteLine(h serverHub, m ServerMember, endpoint, private string) string {
	words := []string{"lmice server site", "--key", m.PublicKey, "--hub", h.publicKey, "--endpoint", endpoint, "--hub-address", h.address, "--address", m.Address}
	if m.LAN != "" {
		words = append(words, "--lan", m.LAN)
	}
	if h.headKey != "" {
		words = append(words, "--head-key", shellQuote(h.headKey))
	}
	if private != serverWGIface {
		words = append(words, "--private", private)
	}
	return strings.Join(append(words, "-y"), " ")
}

// serverSiteFiles are the site's files as the hub's line makes them: its
// tunnel, its firewall, forwarding (empty without a network behind it),
// sshd's drop-in and the head's key line (empty without a head's key).
// None names a date, so a second run finds them the same.
func serverSiteFiles(a serverSiteArgs, sshPorts []int) (conf, rules, sysctl, dropin, keyline string) {
	network := a.hubAddr.Masked()
	hub := a.hubAddr.Addr().String()
	preUp := "PreUp = iptables-restore -n /etc/wireguard/%i.rules" +
		" && { iptables -C INPUT -i %i -j lmice-site-in 2>/dev/null || iptables -I INPUT 1 -i %i -j lmice-site-in; }" +
		" && { iptables -C FORWARD -i %i -j lmice-site-fwd 2>/dev/null || iptables -I FORWARD 1 -i %i -j lmice-site-fwd; }" +
		" && { iptables -C FORWARD -o %i -j lmice-site-fwd 2>/dev/null || iptables -I FORWARD 1 -o %i -j lmice-site-fwd; }" +
		" && { iptables -C OUTPUT -o %i -j lmice-site-out 2>/dev/null || iptables -I OUTPUT 1 -o %i -j lmice-site-out; }" +
		" && { iptables -t nat -C POSTROUTING -j lmice-site-nat 2>/dev/null || iptables -t nat -I POSTROUTING 1 -j lmice-site-nat; }"
	conf = fmt.Sprintf("# lmice server site: this site's tunnel to its company's hub, from its own\n# key (/etc/wireguard/%s.key, made here, never leaves it). Its firewall is\n# %s.rules, loaded before the tunnel comes up (when it does not load, the\n# tunnel does not come up): the site answers, it starts nothing into the tunnel.\n[Interface]\nAddress = %s/32\n%s\nPostUp = wg set %%i private-key /etc/wireguard/%%i.key\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = 25\n",
		a.private, a.private, a.address, preUp, a.hub, a.endpoint, network)
	var b strings.Builder
	fmt.Fprintf(&b, "# lmice server site writes this file; %s's PreUp loads it. lmice-site-in: what comes in on the tunnel to this device (SSH, the hub's address to SSH alone, a ping); lmice-site-fwd: the tunnel to the network behind it only, never from the hub's address, and nothing new back into the tunnel; lmice-site-out: this device starts nothing into the tunnel; lmice-site-nat: the tunnel's traffic masqueraded onto the network (none with --routed).\n", a.private)
	b.WriteString("*filter\n:lmice-site-in - [0:0]\n:lmice-site-fwd - [0:0]\n:lmice-site-out - [0:0]\n")
	b.WriteString("-A lmice-site-in -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n")
	for _, p := range sshPorts {
		fmt.Fprintf(&b, "-A lmice-site-in -s %s/32 -p tcp -m tcp --dport %d -j ACCEPT\n", hub, p)
	}
	fmt.Fprintf(&b, "-A lmice-site-in -s %s/32 -j DROP\n", hub)
	for _, p := range sshPorts {
		fmt.Fprintf(&b, "-A lmice-site-in -p tcp -m tcp --dport %d -j ACCEPT\n", p)
	}
	b.WriteString("-A lmice-site-in -p icmp -m icmp --icmp-type 8 -j ACCEPT\n-A lmice-site-in -j DROP\n")
	b.WriteString("-A lmice-site-fwd -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n")
	fmt.Fprintf(&b, "-A lmice-site-fwd -i %s -s %s/32 -j DROP\n", a.private, hub)
	if a.lan.IsValid() {
		fmt.Fprintf(&b, "-A lmice-site-fwd -i %s -d %s -j ACCEPT\n", a.private, a.lan)
	}
	b.WriteString("-A lmice-site-fwd -j DROP\n")
	b.WriteString("-A lmice-site-out -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A lmice-site-out -j DROP\nCOMMIT\n")
	b.WriteString("*nat\n:lmice-site-nat - [0:0]\n")
	if a.lan.IsValid() && !a.routed {
		fmt.Fprintf(&b, "-A lmice-site-nat -s %s -d %s -j MASQUERADE\n", network, a.lan)
	}
	b.WriteString("COMMIT\n")
	rules = b.String()
	if a.lan.IsValid() {
		sysctl = "# lmice server site: this site forwards the tunnel to the network behind it\n# (its firewall, /etc/wireguard/" + a.private + ".rules, says what passes).\nnet.ipv4.ip_forward = 1\n"
	}
	dropin = fmt.Sprintf("# lmice server site: the fleet's head reads this site as %s alone, its key in\n# root's file (%s/%%u), through a forced command that answers named reads only;\n# from the hub's address (%s) no other account logs in.\nMatch User %s\n\tAuthorizedKeysFile /etc/ssh/authorized_keys/%%u\n\tAuthenticationMethods publickey\n\tPermitTTY no\n\tDisableForwarding yes\nMatch Address %s\n\tAllowUsers %s\n",
		readerAccount, "/etc/ssh/authorized_keys", hub, readerAccount, hub, readerAccount)
	if a.headKey != "" {
		keyline = fmt.Sprintf("restrict,from=\"%s\",command=\"%s site-read\" %s lmice-head\n", hub, readerGate, a.headKey)
	}
	return
}

// ServerSiteReport is lmice server site's answer.
type ServerSiteReport struct {
	Schema    string `json:"schema_version"`
	Device    string `json:"device"`
	Private   string `json:"private"`
	PublicKey string `json:"public_key,omitempty"`
	// LAN: the network behind it (given, or for the hub's line the one its
	// default route leaves on); Masquerade: the tunnel's traffic leaves on
	// it as this device's address.
	LAN        string `json:"lan,omitempty"`
	Masquerade bool   `json:"masquerade"`
	// Change: key (made now), applied, or "" for a read.
	Change string   `json:"change,omitempty"`
	Done   []string `json:"done,omitempty"`
	Failed []string `json:"failed,omitempty"`
	Next   []string `json:"next,omitempty"`
}

// serverSiteFacts is what the site's script read.
type serverSiteFacts struct {
	root, key, conf, up, reader, probe, systemd bool
	as, pub, hostname, lanGuess                 string
	nets                                        []netip.Prefix
	sshPorts                                    []int
}

func parseServerSiteFacts(raw string) serverSiteFacts {
	var f serverSiteFacts
	for _, kv := range probe.LinesWithBareKeys(raw) {
		key, value := kv.Key, kv.Value
		switch key {
		case "as":
			f.as = value
		case "root":
			f.root = value == "yes"
		case "key":
			f.key = value == "yes"
		case "pub":
			if validWGKey(value) {
				f.pub = value
			}
		case "conf":
			f.conf = value == "yes"
		case "up":
			f.up = value == "yes"
		case "reader":
			f.reader = value == "yes"
		case "probe":
			f.probe = value == "on"
		case "systemd":
			f.systemd = value == "yes"
		case "hostname":
			f.hostname = value
		case "lan_guess":
			if p, err := netip.ParsePrefix(value); err == nil && p.Addr().Is4() {
				f.lanGuess = p.Masked().String()
			}
		case "net4":
			addr, _, _ := strings.Cut(value, "|")
			if p, err := netip.ParsePrefix(addr); err == nil {
				f.nets = append(f.nets, p)
			}
		case "ssh_port":
			if n, err := strconv.Atoi(value); err == nil && n > 0 && n < 65536 && !slices.Contains(f.sshPorts, n) {
				f.sshPorts = append(f.sshPorts, n)
			}
		}
	}
	return f
}

// serverSiteRun runs the site's script here; a test replaces it.
var serverSiteRun = func(script string) (string, error) {
	r := runOn(Machine{ID: "here"}, "here", []string{"sh", "-s"}, shellBlock(script), 5*time.Minute)
	if !r.Started {
		return "", r.Err
	}
	return r.Stdout + r.Stderr, nil
}

// serverSiteVars are the lines set above server-site.sh.
func serverSiteVars(mode, private string, extra ...string) string {
	lines := []string{"MODE=" + shellQuote(mode), "PRIVATE=" + shellQuote(private), "DATE=" + shellQuote(backupDate())}
	return strings.Join(append(lines, extra...), "\n") + "\n"
}

// runServerSite is lmice server site.
func runServerSite(opts cli.Options, args []string, out io.Writer) (err error) {
	a, err := parseServerSiteArgs(args)
	if err != nil {
		return err
	}
	if opts.Fleet || !onlyThis(opts.Devices) {
		return cli.UsageError("lmice server site runs on the site itself (its key is made there and never leaves it): " + serverSiteUsage)
	}
	this := platform.DeviceName("")
	raw, err := serverSiteRun(serverSiteVars("read", a.private) + serverSiteScript)
	if err != nil && raw == "" {
		return err
	}
	f := parseServerSiteFacts(raw)
	if !f.root {
		return fmt.Errorf("lmice server site needs root here, and sudo -n did not let %s in without a password: sudo -v in this terminal first, then the line again", cmp.Or(f.as, "this account"))
	}
	r := ServerSiteReport{Schema: serverSiteSchema, Device: this, Private: a.private, PublicKey: f.pub}
	if !a.line() {
		err = serverSiteKey(opts, a, f, &r)
	} else {
		err = serverSiteApply(opts, a, f, &r)
	}
	if err != nil && r.Change == "" {
		return err
	}
	if opts.JSON {
		if werr := cli.WriteJSON(out, r); werr != nil {
			return werr
		}
	} else {
		io.WriteString(out, textServerSite(r))
	}
	return err
}

// serverSiteKey is the first form: the site's key, made here when it has
// none, and the hub's line for it.
func serverSiteKey(opts cli.Options, a serverSiteArgs, f serverSiteFacts, r *ServerSiteReport) error {
	r.LAN = f.lanGuess
	if !f.key {
		question := fmt.Sprintf("Make this site's WireGuard key in /etc/wireguard/%s.key (root's, 0600, made here and never printed; wireguard-tools and iptables installed when missing)? The hub then lets it in with its public key.", a.private)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		var err error
		defer func() { changes.RecordApproved("server.site.key", question, err) }()
		raw, rerr := serverSiteRun(serverSiteVars("key", a.private) + serverSiteScript)
		if rerr != nil && raw == "" {
			err = rerr
			return err
		}
		for _, kv := range probe.LinesWithBareKeys(raw) {
			key, value := kv.Key, kv.Value
			switch key {
			case "error":
				err = errors.New(value)
				return err
			case "pub":
				if validWGKey(value) {
					r.PublicKey = value
				}
			}
		}
		if r.PublicKey == "" {
			err = errors.New("no public key came back from the key step")
			return err
		}
		r.Change = "key"
	}
	if r.PublicKey == "" {
		return fmt.Errorf("/etc/wireguard/%s.key is here but wg is not, so its public key cannot be read: sudo apt install wireguard-tools", a.private)
	}
	name := f.hostname
	if !serverMemberName.MatchString(name) {
		name = "NAME"
	}
	lan := cmp.Or(r.LAN, "CIDR")
	r.Next = append(r.Next, fmt.Sprintf("on the hub, as its owner: lmice server members add %s --key %s --site --lan %s --location WORD --endpoint HOST -y (WORD this site's location; HOST the hub's public name; --lan the office network behind this site, read here from its default route)", name, r.PublicKey, lan))
	r.Next = append(r.Next, "then the line it prints, here, as this account")
	return nil
}

// serverSiteApply is the hub's line: the site's tunnel, forwarding, the
// head's read-only account and the probe service, each a tweak.
func serverSiteApply(opts cli.Options, a serverSiteArgs, f serverSiteFacts, r *ServerSiteReport) (err error) {
	if !f.key {
		return fmt.Errorf("this site has no WireGuard key yet (/etc/wireguard/%s.key): lmice server site -y makes it, then the hub lets it in with its public key", a.private)
	}
	if f.pub != "" && f.pub != a.key {
		return fmt.Errorf("the hub's line is for the site whose key is %s, and this site's is %s: run the line the hub printed for this site", a.key, f.pub)
	}
	if a.lan.IsValid() && !slices.ContainsFunc(f.nets, func(p netip.Prefix) bool { return a.lan.Contains(p.Addr()) }) {
		return fmt.Errorf("this machine has no address in %s, the network the hub's line names behind it: give the hub the network this machine is on (lmice server site shows it)", a.lan)
	}
	r.LAN, r.Masquerade = "", false
	if a.lan.IsValid() {
		r.LAN, r.Masquerade = a.lan.String(), !a.routed
	}
	ports := f.sshPorts
	if len(ports) == 0 {
		ports = []int{22}
	}
	conf, rules, sysctl, dropin, keyline := serverSiteFiles(a, ports)
	exe, xerr := os.Executable()
	if xerr == nil {
		exe, xerr = filepath.EvalSymlinks(exe)
	}
	if xerr != nil {
		return fmt.Errorf("cannot tell where this lmice-go is, to copy it as the head's forced command: %v", xerr)
	}
	probeSrc := filepath.Join(filepath.Dir(exe), "..", "libexec", "lmice-root")
	if st, err := os.Stat(probeSrc); err != nil || !st.Mode().IsRegular() {
		probeSrc = ""
	} else {
		probeSrc, _ = filepath.Abs(probeSrc)
	}
	hub := a.hubAddr.Addr().String()
	through := "the hub's address may reach this site's SSH alone, as lmice-reader"
	if a.headKey == "" {
		through = "no head's key given, so no head reads this site yet"
	}
	nat, behind := "", "this device"
	if a.lan.IsValid() {
		behind = a.lan.String()
	}
	switch {
	case !a.lan.IsValid():
		nat = "no network behind it"
	case a.routed:
		nat = fmt.Sprintf("people reach %s with their own addresses (--routed: the office router routes %s back through this site)", a.lan, a.hubAddr.Masked())
	default:
		nat = fmt.Sprintf("people reach %s, masqueraded as this device's address there (the office router needs no change)", a.lan)
	}
	question := fmt.Sprintf("Set this site up as %s on the hub's WireGuard network %s (hub %s at %s): its tunnel from its own key (wg-quick@%s at boot, its firewall in /etc/wireguard/%s.rules: from the tunnel only %s and SSH, nothing new from here into the tunnel), %s; the account %s (no password, no sudo, its own group alone) whose key line in /etc/ssh/authorized_keys/%s runs only lmice's named reads, %s; root's reads for it by lmice-probe.service; this account's data mark? Every replaced file is kept as .bak-DATE.",
		a.address, a.hubAddr.Masked(), hub, a.endpoint, a.private, a.private, behind, nat, readerAccount, readerAccount, through)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("server.site.apply", question, err) }()
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	vars := serverSiteVars("apply", a.private,
		"CONF="+b64(conf), "RULES="+b64(rules), "SYSCTL="+b64(sysctl), "DROPIN="+b64(dropin), "SITEMARK="+b64(siteMarkText(a)), "KEYLINE="+b64(keyline),
		"HUBADDR="+shellQuote(hub), "PUB="+shellQuote(a.key), "GATE_SRC="+shellQuote(exe), "PROBE_SRC="+shellQuote(probeSrc),
		"PROBE_INSTALL="+b64(lmiceroot.ProbeInstallScript))
	raw, rerr := serverSiteRun(vars + serverSiteScript)
	if rerr != nil && raw == "" {
		return rerr
	}
	r.Change = "applied"
	for _, kv := range probe.LinesWithBareKeys(raw) {
		key, value := kv.Key, kv.Value
		switch key {
		case "warn":
			r.Next = append(r.Next, value)
		case "error":
			r.Failed = append(r.Failed, value)
		case "failed":
			step, why, _ := strings.Cut(value, "|")
			r.Failed = append(r.Failed, step+": "+why)
		case "done":
			t := serverSiteTweak(value, a)
			t.Since = backupDate()
			r.Done = append(r.Done, value+" (tweak "+t.Name+" "+serverSave(r.Device, t, "lmice server site", true)+")")
		}
	}
	if mark, merr := serverSiteMark(); merr != nil {
		r.Failed = append(r.Failed, "data mark: "+merr.Error())
	} else if mark != "" {
		r.Done = append(r.Done, mark)
	}
	if len(r.Failed) > 0 {
		err = fmt.Errorf("not done: %s; every step is safe to run again: the line again once it is fixed", strings.Join(r.Failed, "; "))
		return err
	}
	if a.headKey != "" {
		r.Next = append(r.Next, fmt.Sprintf("on the head, as its account: in its fleet file (~/.config/linuxmice/fleet/NAME.toml, not fleet.toml; lmice fleet file shows it) a [[device]] for this site with data = \"local\", then lmice fleet join NAME --target %s@%s -y; it reads health, services, deps, describe, tweaks and hardware, nothing else", readerAccount, a.address))
	}
	return nil
}

// serverSiteMark writes this account's data mark (ADR 0120, the text fleet
// apply writes) when it has none: its own lmice then refuses to move the
// site's data, as the head's does. It says what it did, "" when it was there.
func serverSiteMark() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	s := standalone{home: home}
	if s.marked() {
		return "", nil
	}
	path := s.markPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(path+".new", []byte(markText), 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(path+".new", path); err != nil {
		return "", err
	}
	if err := config.PartWritten(home, "data", []byte(markText)); err != nil {
		return "", err
	}
	return "data mark (" + path + ", data = \"local\"" + settingsAlso(home, "data") + ")", nil
}

// serverSiteTweak is the record of one finished step of the hub's line.
func serverSiteTweak(step string, a serverSiteArgs) Tweak {
	why := "a company site: the people of its location and the admins reach it through the company's hub, and the fleet's head reads it through an account that can only read"
	switch step {
	case "tunnel":
		what := fmt.Sprintf("this site's WireGuard tunnel to its company's hub %s, by lmice server site: its key made here, wg-quick@%s at boot, its firewall in /etc/wireguard/%s.rules loaded before the tunnel comes up (from the tunnel only SSH and the network behind it, the hub's address SSH alone; nothing new from here into the tunnel)", a.endpoint, a.private, a.private)
		if a.lan.IsValid() && !a.routed {
			what += ", the tunnel's traffic masqueraded onto " + a.lan.String()
		}
		return Tweak{Name: "site-tunnel", What: what, Why: why, Undo: "systemctl disable --now wg-quick@" + a.private + ", then move /etc/wireguard/" + a.private + ".conf aside",
			Paths: []string{"/etc/wireguard/" + a.private + ".conf", "/etc/wireguard/" + a.private + ".key", "/etc/wireguard/" + a.private + ".rules", "/etc/linuxmice/site"}, Units: []string{"wg-quick@" + a.private}}
	case "forwarding":
		return Tweak{Name: "site-forwarding", What: "IPv4 forwarding on, by lmice server site, so the tunnel reaches " + a.lan.String() + " (the firewall in /etc/wireguard/" + a.private + ".rules says what passes)", Why: why, Paths: []string{"/etc/sysctl.d/90-lmice-site.conf"}}
	case "reader":
		return Tweak{Name: "site-reader", What: "the account " + readerAccount + " (no password, no sudo, its own group alone), by lmice server site: the fleet's head logs in as it from the hub's address only, its key in root's file, to a forced command (" + readerGate + " site-read) that answers lmice's named reads and refuses the rest; sshd holds the hub's address to that account", Why: why,
			Paths: []string{"/etc/ssh/sshd_config.d/10-lmice-site.conf", "/etc/ssh/authorized_keys/" + readerAccount, readerGate, "/var/lib/" + readerAccount}}
	case "probe":
		return Tweak{Name: "site-probe", What: "lmice-probe.service, by lmice server site: root's reads every 15 minutes in systemd's sandbox, and lmice-disk-wear.service, each disk's SMART every 6 hours, readable by the group " + readerAccount, Why: why,
			Paths: []string{"/usr/libexec/linuxmice/lmice-probe", "/etc/systemd/system/lmice-probe.service", "/etc/systemd/system/lmice-probe.timer", "/etc/systemd/system/lmice-disk-wear.service", "/etc/systemd/system/lmice-disk-wear.timer", "/etc/systemd/system/lmice-netns.service", "/etc/systemd/system/lmice-netns.timer"}, Units: []string{"lmice-probe.timer", "lmice-disk-wear.timer", "lmice-netns.timer"}}
	}
	return Tweak{Name: "site-" + step, What: step + ", by lmice server site", Why: why}
}

func textServerSite(r ServerSiteReport) string {
	var b strings.Builder
	switch r.Change {
	case "key":
		fmt.Fprintf(&b, "%s: its WireGuard key made in /etc/wireguard/%s.key (never leaves it)\n", r.Device, r.Private)
	case "applied":
		fmt.Fprintf(&b, "%s: set up as a site\n", r.Device)
	}
	if r.PublicKey != "" {
		fmt.Fprintf(&b, "%s: public key %s\n", r.Device, r.PublicKey)
	}
	if r.LAN != "" {
		how := ""
		if r.Change == "applied" {
			how = map[bool]string{true: " (masqueraded: the office router needs no change)", false: " (--routed: the office router routes the WireGuard network back through this site)"}[r.Masquerade]
		}
		fmt.Fprintf(&b, "%s: the network behind it %s%s\n", r.Device, r.LAN, how)
	}
	for _, d := range r.Done {
		fmt.Fprintf(&b, "done: %s\n", d)
	}
	for _, f := range r.Failed {
		fmt.Fprintf(&b, "failed: %s\n", f)
	}
	for _, n := range r.Next {
		fmt.Fprintf(&b, "next: %s\n", n)
	}
	return b.String()
}

// siteMarkPath is a site's own mark, which its line writes (server-site.sh,
// root's, readable by every account, lmice-reader's too): the tunnel's
// interface and whether the site masquerades. A site set up before the
// mark is known by its sshd drop-in, siteDropinPath. Variables: tests
// point them elsewhere.
var (
	siteMarkPath   = "/etc/linuxmice/site"
	siteDropinPath = "/etc/ssh/sshd_config.d/10-lmice-site.conf"
)

// siteMark is what a site's mark says: Private, its tunnel's interface;
// Masquerade "yes" or "no", "" when it is not known (a site without a mark).
type siteMark struct{ Private, Masquerade string }

// siteMarkText is the mark the hub's line writes on the site.
func siteMarkText(a serverSiteArgs) string {
	masq := "no"
	if a.lan.IsValid() && !a.routed {
		masq = "yes"
	}
	return "# lmice server site: this device is a company site (ADR 0130). Its health\n# read checks the site's firewall by this file, and lmice lan refuses here.\nprivate = " + a.private + "\nmasquerade = " + masq + "\n"
}

// siteHere is this device's site mark, and whether it is a site at all.
func siteHere() (siteMark, bool) {
	raw, err := os.ReadFile(siteMarkPath)
	if err != nil {
		if _, derr := os.Stat(siteDropinPath); derr == nil {
			return siteMark{Private: serverWGIface}, true
		}
		return siteMark{}, false
	}
	m := siteMark{Private: serverWGIface}
	for _, line := range strings.Split(string(raw), "\n") {
		key, value, ok := strings.Cut(stripComment(line), "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch {
		case !ok:
		case key == "private" && serverIface.MatchString(value):
			m.Private = value
		case key == "masquerade" && (value == "yes" || value == "no"):
			m.Masquerade = value
		}
	}
	return m, true
}

// siteLanRefusal refuses lmice lan on a company site: its ping sweep would
// reach every host of the office network behind it, which the site only
// forwards to (ADR 0130).
func siteLanRefusal(args []string) error {
	if commandWord(args) != "lan" {
		return nil
	}
	if _, ok := siteHere(); !ok {
		return nil
	}
	return cli.UsageError("lmice lan is refused on a company site (" + siteMarkPath + "): its sweep would ping every host of the office network behind it, which the site only forwards to")
}

// siteFirewallMissing is what of a site's firewall (serverSiteFiles' rules)
// is not loaded, from iptables -S (filter) and iptables -t nat -S (nat, ""
// when it was not read): its chains, their rules, the jumps to them on the
// tunnel's interface, and the masquerade when the mark says there is one.
func siteFirewallMissing(m siteMark, filter, nat string) []string {
	has := func(text string) func(string) bool {
		lines := map[string]bool{}
		for _, line := range strings.Split(text, "\n") {
			lines[strings.TrimSpace(line)] = true
		}
		return func(line string) bool { return lines[line] }
	}
	rules := func(text, chain string) []string {
		var out []string
		for _, line := range strings.Split(text, "\n") {
			if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "-A "+chain+" "); ok {
				out = append(out, rest)
			}
		}
		return out
	}
	var missing []string
	f := has(filter)
	for _, c := range []string{"lmice-site-in", "lmice-site-fwd", "lmice-site-out"} {
		switch {
		case !f("-N " + c):
			missing = append(missing, "the chain "+c)
		case len(rules(filter, c)) == 0:
			missing = append(missing, "the rules of "+c+" (it is empty)")
		}
	}
	for _, j := range []string{"INPUT -i %s -j lmice-site-in", "FORWARD -i %s -j lmice-site-fwd", "FORWARD -o %s -j lmice-site-fwd", "OUTPUT -o %s -j lmice-site-out"} {
		if j = fmt.Sprintf(j, m.Private); !f("-A " + j) {
			missing = append(missing, "the jump "+j)
		}
	}
	if nat == "" {
		return missing
	}
	n := has(nat)
	switch {
	case !n("-N lmice-site-nat"):
		missing = append(missing, "the chain lmice-site-nat")
	case m.Masquerade == "yes" && !slices.ContainsFunc(rules(nat, "lmice-site-nat"), func(r string) bool { return strings.HasSuffix(r, "-j MASQUERADE") }):
		missing = append(missing, "the masquerade in lmice-site-nat")
	}
	if !n("-A POSTROUTING -j lmice-site-nat") {
		missing = append(missing, "the jump POSTROUTING -j lmice-site-nat")
	}
	return missing
}
