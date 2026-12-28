package main

// lmice net on Linux: LinuxMice's own network, plain WireGuard without
// Tailscale (ADR 0073). Until 2026-12-11 it was the Rust part's net.rs;
// its text and JSON are the same (goldens in testdata/net).
//
// One hub (a server everyone can reach, here the VPS) and members around
// it; the hub forwards between members, so every member reaches every
// other. Adding a device needs no account, browser or approval click: the
// device makes its own key (the private key never leaves it), the hub
// learns only the public key and an address. The hub is described in
// lmice.toml's [net] (the fleet folder's net.toml before lmice config
// move); the members are the hub's own WireGuard file, so there is one list
// and it is the one in force.
//
// What it is not: no NAT traversal (traffic between members goes through
// the hub), no DNS names, no access rules beyond "members reach members".
// Fine for managing devices; Headscale is the step up if Tailscale ever has
// to go for everything.
//
// No key is ever printed, logged or put in an argument: the hub's file is
// read masked (netMask), a preshared key travels inside a script on SSH's
// standard input, and a phone's keys are shown once as a QR code.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/config"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/qr"
	"linuxmice/lmicego/internal/toml"
)

const netSchema = "linuxmice.net.v1"

// netTimeout is how long one step on the hub or a member may take.
const netTimeout = 120 * time.Second

// netWGDir is where WireGuard's files are, on the hub and on a Linux member.
const netWGDir = "/etc/wireguard"

// netMask is the shell function `mask FILE`: the file as root reads it,
// with the value of every PrivateKey and PresharedKey line replaced by
// `(hidden SUM)`, SUM the first 16 hex digits of the SHA-256 of the value
// and a newline (a member's IFACE.psk sums the same, so both ends compare
// without either key leaving its machine). Everything lmice reads from a
// hub's file goes through it.
const netMask = `mask() {
  sudo -n cat "$1" | while IFS= read -r line || [ -n "$line" ]; do
    case "$(printf '%s' "$line" | tr 'A-Z' 'a-z' | tr -d ' \t')" in
      privatekey=*|presharedkey=*) printf '%s= (hidden %s)\n' "${line%%=*}" "$(printf '%s\n' "${line#*=}" | tr -d ' \t' | sha256sum | cut -c1-16)" ;;
      *) printf '%s\n' "$line" ;;
    esac
  done
}
`

// netHub is [net.hub]: where the hub is. Nothing in it is secret.
type netHub struct {
	// SSH names a server of attention.toml or an SSH alias with
	// passwordless sudo on the hub.
	SSH string `toml:"ssh"`
	// Endpoint is HOST:PORT members connect to.
	Endpoint  string `toml:"endpoint"`
	PublicKey string `toml:"public_key"`
	// Address is the hub's own address with the network's prefix,
	// 10.77.0.1/24.
	Address   string `toml:"address"`
	Interface string `toml:"interface"`
	// Operators are the members allowed to open SSH to other members;
	// everything else between members is denied (lmice net policy).
	Operators []string `toml:"operators"`
}

// netHubFile is the hub's settings, where they are read from (lmice.toml
// or the fleet folder's net.toml) and the text, or false when neither has
// them, as the Rust part's fleet_table read it.
var netHubFile = func() (string, []byte, bool, error) {
	home, dir := fleetfile.Home(), fleetfile.Dir()
	if fleetfile.HomeFolder(home, dir) && config.HasPart(home, "net") {
		raw, _, err := config.ReadPart(home, "net", config.FolderPart(dir, "net"))
		return config.Path(home), raw, true, err
	}
	path := filepath.Join(dir, "net.toml")
	raw, err := os.ReadFile(path)
	if err != nil {
		return path, nil, false, nil
	}
	return path, raw, true, nil
}

// readNetHub is the hub as [net] names it, checked.
func readNetHub() (netHub, error) {
	path, raw, ok, err := netHubFile()
	if !ok {
		return netHub{}, netFail("no lmice network here: neither lmice.toml's [net] nor %s is there (it names the hub)", filepath.Join(fleetfile.Dir(), "net.toml"))
	}
	if err != nil {
		return netHub{}, netFail("%v", err)
	}
	doc, err := toml.Parse(string(raw))
	if err != nil {
		return netHub{}, netFail("parse %s: %v", path, err)
	}
	var file struct {
		Hub netHub `toml:"hub"`
	}
	file.Hub.Interface = "lmice0"
	unknown, err := toml.Decode(doc, &file)
	hub := file.Hub
	if err != nil {
		return netHub{}, netFail("parse %s: %v", path, err)
	}
	if len(unknown) > 0 {
		return netHub{}, netFail("parse %s: unknown field `%s`", path, strings.Join(unknown, "`, `"))
	}
	hubTable, _ := doc["hub"].(map[string]any)
	if hubTable == nil {
		return netHub{}, netFail("parse %s: missing field `hub`", path)
	}
	for _, key := range []string{"ssh", "endpoint", "public_key", "address"} {
		if _, ok := hubTable[key]; !ok {
			return netHub{}, netFail("parse %s: missing field `%s`", path, key)
		}
	}
	if _, _, prefix := netNetwork(hub.Address); !netValidKey(hub.PublicKey) || prefix == 0 || !netPlain(hub.Interface) {
		return netHub{}, netFail("%s: hub settings are not valid", path)
	}
	if hub.SSH == "" || strings.Trim(hub.SSH, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.@") != "" {
		return netHub{}, netFail("%s: hub ssh must be a plain SSH alias", path)
	}
	return hub, nil
}

// netFail is an error said as it is, as the Rust part said its own.
func netFail(format string, args ...any) error {
	return bareError{fmt.Errorf(format, args...)}
}

// netPlain is a member's or an interface's name: letters, digits, dashes.
func netPlain(name string) bool {
	return name != "" && len(name) <= 32 && strings.Trim(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") == ""
}

// netIPv4 is an IPv4 address in dotted form, as Rust's Ipv4Addr reads one.
func netIPv4(text string) (uint32, bool) {
	parts := strings.Split(text, ".")
	if len(parts) != 4 {
		return 0, false
	}
	var v uint32
	for _, p := range parts {
		if p == "" || len(p) > 3 || strings.Trim(p, "0123456789") != "" || len(p) > 1 && p[0] == '0' {
			return 0, false
		}
		n, _ := strconv.Atoi(p)
		if n > 255 {
			return 0, false
		}
		v = v<<8 | uint32(n)
	}
	return v, true
}

func netIPText(v uint32) string {
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).String()
}

// netNetwork is the hub's address, the network's first address and its
// prefix length (16 to 30).
func netNetwork(cidr string) (address, base uint32, prefix int) {
	text, bits, ok := strings.Cut(cidr, "/")
	if !ok {
		return 0, 0, 0
	}
	a, ok := netIPv4(text)
	n, err := strconv.ParseUint(bits, 10, 8)
	if !ok || err != nil || n < 16 || n > 30 {
		return 0, 0, 0
	}
	mask := ^uint32(0) << (32 - n)
	return a, a & mask, int(n)
}

func (h netHub) inNetwork(address uint32) bool {
	hubAddress, base, prefix := netNetwork(h.Address)
	if prefix == 0 {
		return false
	}
	mask := ^uint32(0) << (32 - prefix)
	host := address &^ mask
	return address&mask == base && address != hubAddress && host != 0 && host != ^mask
}

// NetMember is one member of the network, as the hub's file and wg say.
type NetMember struct {
	Name      string `json:"name"`
	Address   string `json:"address"`
	PublicKey string `json:"public_key"`
	// SeenSecondsAgo since the last handshake; nil when it never connected.
	SeenSecondsAgo *uint64 `json:"seen_seconds_ago"`
	// From is where it connects from (its public address), when connected.
	From string `json:"from"`
	// ReceivedBytes and SentBytes are what the hub received from it and
	// sent to it since the hub's interface came up.
	ReceivedBytes uint64 `json:"received_bytes"`
	SentBytes     uint64 `json:"sent_bytes"`
	// PresharedKey: the hub's file gives it a WireGuard preshared key (the
	// key itself is never read out of the hub).
	PresharedKey bool `json:"preshared_key"`
	// pskSum is the key's sum (netMask's), to compare with the member's own.
	pskSum string
}

// NetReport is lmice net's answer.
type NetReport struct {
	SchemaVersion string      `json:"schema_version"`
	Hub           string      `json:"hub"`
	HubAddress    string      `json:"hub_address"`
	Endpoint      string      `json:"endpoint"`
	Members       []NetMember `json:"members"`
	// CouldJoin are the Linux fleet devices that are not members (lmice net
	// join -d D).
	CouldJoin []string `json:"could_join"`
	// ThisDevice is this device's name, ThisIsMember whether it is one.
	ThisDevice   string `json:"this_device"`
	ThisIsMember bool   `json:"this_is_member"`
	Detail       string `json:"detail"`
}

// netHubAlias is the SSH alias the hub is reached with: [net.hub]'s ssh
// names a server of attention.toml or a plain SSH alias. A server's name
// goes to that server's own alias, so lmice net reaches the hub the way
// lmice fleet exec does.
func netHubAlias(name string, servers []listServer) string {
	for _, s := range servers {
		if s.Name == name {
			return s.SSH
		}
	}
	return name
}

// netHubRunVar runs a script on the hub as SSH's standard input (a
// variable for tests): its output, stdout then stderr.
var netHubRunVar = netHubRunSSH

func netHubRunSSH(hub netHub, script string) (string, error) {
	servers, _ := readServers()
	alias := netHubAlias(hub.SSH, servers)
	ctx, cancel := context.WithTimeout(context.Background(), netTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", alias, "sh", "-s")
	cmd.Stdin = strings.NewReader(script)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	text := stdout.String() + stderr.String()
	if ctx.Err() != nil {
		return "", netFail("the hub (%s) did not answer in time", hub.SSH)
	}
	if err != nil && !errors.As(err, new(*exec.ExitError)) {
		return "", netFail("%v", err)
	}
	for _, line := range strings.Split(text, "\n") {
		if e, ok := strings.CutPrefix(line, "error="); ok {
			return "", netFail("hub %s: %s", hub.SSH, e)
		}
	}
	if err != nil {
		return "", netFail("hub %s: %s", hub.SSH, strings.TrimSpace(text))
	}
	return text, nil
}

func (h netHub) run(script string) (string, error) { return netHubRunVar(h, script) }

// netStatusScript prints the hub's configuration with key material masked,
// then the live peers (public key, endpoint, allowed IPs, last handshake,
// traffic): never the interface line or preshared keys of wg show dump.
func netStatusScript(hub netHub) string {
	i := hub.Interface
	return `set -eu
sudo -n true 2>/dev/null || { echo "error=needs passwordless sudo on the hub (logged in as $(id -un); net.toml's ssh names a server or SSH alias whose account has it)"; exit 3; }
c=` + netWGDir + `/` + i + `.conf
sudo -n test -f "$c" || { echo "error=$c is missing"; exit 4; }
` + netMask + `mask "$c" | sed 's/^/conf=/'
sudo -n wg show ` + i + ` dump | tail -n +2 | awk -F '\t' '{print "live=" $1 "|" $3 "|" $4 "|" $5 "|" $6 "|" $7}'
echo "now=$(date +%s)"
`
}

// netLines are text's lines as Rust's lines() gives them: split at each
// newline, a carriage return before one dropped, no last empty line.
func netLines(text string) []string {
	if text == "" {
		return nil
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSuffix(l, "\r")
	}
	return lines
}

// netHasLine says whether text has the line wanted.
func netHasLine(text, wanted string) bool { return slices.Contains(netLines(text), wanted) }

// netLineValue is the value of text's first NAME=... line.
func netLineValue(text, prefix string) (string, bool) {
	for _, line := range netLines(text) {
		if v, ok := strings.CutPrefix(line, prefix); ok {
			return v, true
		}
	}
	return "", false
}

// netParseStatus is the members of the hub's configuration (names from the
// comment above each [Peer]), with what wg says about them now.
func netParseStatus(hub netHub, text string) NetReport {
	var members []NetMember
	comment := ""
	var now uint64
	var live [][]string
	for _, line := range netLines(text) {
		if conf, ok := strings.CutPrefix(line, "conf="); ok {
			conf = strings.TrimSpace(conf)
			if rest, ok := strings.CutPrefix(conf, "#"); ok {
				comment = strings.TrimSpace(rest)
			} else if strings.EqualFold(conf, "[peer]") {
				name := "unnamed"
				if fields := strings.Fields(comment); len(fields) > 0 {
					name = fields[0]
				}
				members = append(members, NetMember{Name: name})
				comment = ""
			} else if key, value, ok := strings.Cut(conf, "="); ok && len(members) > 0 {
				key, value = strings.TrimSpace(key), strings.TrimSpace(value)
				m := &members[len(members)-1]
				switch {
				case strings.EqualFold(key, "PublicKey"):
					m.PublicKey = value
				case strings.EqualFold(key, "AllowedIPs"):
					// As trim_end_matches: every trailing "/32" goes.
					m.Address = netTrimSuffixes(value, "/32")
				case strings.EqualFold(key, "PresharedKey"):
					m.PresharedKey = true
					m.pskSum = netHiddenSum(value)
				}
			}
		} else if value, ok := strings.CutPrefix(line, "live="); ok {
			live = append(live, strings.Split(value, "|"))
		} else if value, ok := strings.CutPrefix(line, "now="); ok {
			now, _ = strconv.ParseUint(strings.TrimSpace(value), 10, 64)
		}
	}
	for i := range members {
		m := &members[i]
		for _, peer := range live {
			if peer[0] != m.PublicKey {
				continue
			}
			if len(peer) >= 4 {
				if len(peer) >= 6 {
					m.ReceivedBytes, _ = strconv.ParseUint(peer[4], 10, 64)
					m.SentBytes, _ = strconv.ParseUint(peer[5], 10, 64)
				}
				handshake, _ := strconv.ParseUint(peer[3], 10, 64)
				if handshake > 0 && now >= handshake {
					age := now - handshake
					m.SeenSecondsAgo = &age
					if at := strings.LastIndex(peer[1], ":"); at >= 0 {
						m.From = peer[1][:at]
					}
				}
			}
			break
		}
	}
	online := 0
	for _, m := range members {
		if m.SeenSecondsAgo != nil && *m.SeenSecondsAgo < 180 {
			online++
		}
	}
	if members == nil {
		members = []NetMember{}
	}
	return NetReport{
		SchemaVersion: netSchema,
		Hub:           hub.SSH,
		HubAddress:    hub.Address,
		Endpoint:      hub.Endpoint,
		Detail:        fmt.Sprintf("%d members, %d connected now", len(members), online),
		Members:       members,
		CouldJoin:     []string{},
	}
}

// netTrimSuffixes drops every trailing suffix, as Rust's trim_end_matches.
func netTrimSuffixes(s, suffix string) string {
	for strings.HasSuffix(s, suffix) {
		s = strings.TrimSuffix(s, suffix)
	}
	return s
}

// netHiddenSum is the sum in netMask's `(hidden SUM)`; "" for anything else.
func netHiddenSum(value string) string {
	rest, ok := strings.CutPrefix(value, "(hidden ")
	if !ok {
		return ""
	}
	sum, ok := strings.CutSuffix(rest, ")")
	if !ok || len(sum) != 16 || strings.Trim(sum, "0123456789abcdefABCDEF") != "" {
		return ""
	}
	return sum
}

// netDevice is a fleet device as lmice net sees it.
type netDevice struct {
	name    string
	windows bool
}

// withFleet fills in which Linux fleet devices are not members, and
// whether this device is one.
func (r NetReport) withFleet(this string, devices []netDevice) NetReport {
	r.ThisDevice = this
	r.CouldJoin = []string{}
	for _, m := range r.Members {
		if m.Name == this {
			r.ThisIsMember = true
		}
	}
	for _, d := range devices {
		member := slices.ContainsFunc(r.Members, func(m NetMember) bool { return m.Name == d.name })
		if !d.windows && !member {
			r.CouldJoin = append(r.CouldJoin, d.name)
		}
	}
	return r
}

// netFleetDevices is the fleet's devices (servers are not members of
// lmice's network by this list), none when the fleet cannot be read.
var netFleetDevices = func(fleet *toolsFleet) []netDevice {
	if err := fleet.load(); err != nil {
		return nil
	}
	var out []netDevice
	for _, m := range fleet.machines {
		if m.Kind != "server" {
			out = append(out, netDevice{m.ID, m.Windows})
		}
	}
	return out
}

// netStatus is lmice net: the hub's members with their state, and the Linux
// fleet devices that are not members.
func netStatus(fleet *toolsFleet) (NetReport, error) {
	hub, err := readNetHub()
	if err != nil {
		return NetReport{}, err
	}
	text, err := hub.run(netStatusScript(hub))
	if err != nil {
		return NetReport{}, err
	}
	return netParseStatus(hub, text).withFleet(fleet.this, netFleetDevices(fleet)), nil
}

// netNextFree is the network's first address no member and not the hub has.
func netNextFree(hub netHub, members []NetMember) (string, bool) {
	hubAddress, base, prefix := netNetwork(hub.Address)
	if prefix == 0 {
		return "", false
	}
	size := uint32(1) << (32 - prefix)
	for host := uint32(1); host < size-1; host++ {
		a := base + host
		if a != hubAddress && !slices.ContainsFunc(members, func(m NetMember) bool { return m.Address == netIPText(a) }) {
			return netIPText(a), true
		}
	}
	return "", false
}

// netToday is today's date, YYYY-MM-DD, in UTC as the Rust part said it.
var netToday = func() string { return time.Now().UTC().Format("2006-01-02") }

// NetAdded is lmice net add's answer.
type NetAdded struct {
	SchemaVersion string `json:"schema_version"`
	Name          string `json:"name"`
	Address       string `json:"address"`
	PublicKey     string `json:"public_key"`
	// Change: added, or already when the key was a member.
	Change string `json:"change"`
}

// netReserve is the address for name: its own when it is already a member,
// else the next free one. Changes nothing.
func netReserve(fleet *toolsFleet, name string) (netHub, string, error) {
	report, err := netStatus(fleet)
	if err != nil {
		return netHub{}, "", err
	}
	hub, err := readNetHub()
	if err != nil {
		return netHub{}, "", err
	}
	for _, m := range report.Members {
		if m.Name == name {
			return hub, m.Address, nil
		}
	}
	address, ok := netNextFree(hub, report.Members)
	if !ok {
		return netHub{}, "", netFail("the lmice network has no free address left")
	}
	return hub, address, nil
}

// netAdd is lmice net add NAME --key KEY [--address A]: a public key made a
// member, with psk, a preshared key made here, in its block on the hub (a
// phone's; "" for none: a key made elsewhere gets none this way, as lmice
// has no way to that device's side, and lmice net join gives a fleet device
// one).
func netAdd(opts cli.Options, name, key, address, psk string) (NetAdded, error) {
	if !netPlain(name) {
		return NetAdded{}, netFail("the name may hold only letters, digits and dashes")
	}
	if !netValidKey(key) {
		return NetAdded{}, netFail("that is not a WireGuard public key (44 characters of base64)")
	}
	hub, err := readNetHub()
	if err != nil {
		return NetAdded{}, err
	}
	text, err := hub.run(netStatusScript(hub))
	if err != nil {
		return NetAdded{}, err
	}
	report := netParseStatus(hub, text)
	for _, m := range report.Members {
		if m.PublicKey == key {
			return NetAdded{netSchema, m.Name, m.Address, key, "already"}, nil
		}
	}
	if slices.ContainsFunc(report.Members, func(m NetMember) bool { return m.Name == name }) {
		return NetAdded{}, netFail("%s is already a member with another key; remove it first (lmice net remove %s)", name, name)
	}
	if address != "" {
		a, ok := netIPv4(address)
		if !ok {
			return NetAdded{}, netFail("not an IPv4 address: invalid IPv4 address syntax")
		}
		if !hub.inNetwork(a) {
			return NetAdded{}, netFail("%s is not a member address in %s", netIPText(a), hub.Address)
		}
		if slices.ContainsFunc(report.Members, func(m NetMember) bool { return m.Address == address }) {
			return NetAdded{}, netFail("%s is taken", netIPText(a))
		}
		address = netIPText(a)
	} else {
		next, ok := netNextFree(hub, report.Members)
		if !ok {
			return NetAdded{}, netFail("no free address left")
		}
		address = next
	}
	question := fmt.Sprintf("Add %s (%s) to lmice's network on the hub %s? It can then reach every member.", name, address, hub.SSH)
	if err := netApprove(opts, "net.add", question); err != nil {
		return NetAdded{}, err
	}
	if _, err := hub.run(netAddScript(netWGDir, hub.Interface, name, key, address, psk, netToday())); err != nil {
		return NetAdded{}, err
	}
	return NetAdded{netSchema, name, address, key, "added"}, nil
}

// netApproved is every question approved in this run, in order, for the
// change log: a join asks one per step that changes the member or the hub
// (its key, the hub's block, the preshared key, its file and restart), and
// each is recorded.
var netApproved []struct{ action, question string }

// netApprove asks question (cli.Approve) and keeps it, once approved, for
// the change log, which netLinux writes when the command ends.
func netApprove(opts cli.Options, action, question string) error {
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	netApproved = append(netApproved, struct{ action, question string }{action, question})
	return nil
}

// netAddScript is the hub's lines that append a member's block to its file
// and let the key in now. A preshared key stays inside the script, which
// goes on standard input, and in root's files: never an argument, never
// printed.
func netAddScript(dir, iface, name, key, address, psk, date string) string {
	pskLine, argument, live := "", "", fmt.Sprintf("sudo -n wg set %s peer '%s' allowed-ips %s/32\n", iface, key, address)
	if psk != "" {
		pskLine, argument = `PresharedKey = %s\n`, ` "$p"`
		live = fmt.Sprintf("f=$(sudo -n mktemp \"%s/.%s.XXXXXX\")\ntrap 'sudo -n rm -f \"$f\"' EXIT\nprintf '%%s\\n' \"$p\" | sudo -n tee \"$f\" >/dev/null\nsudo -n wg set %s peer '%s' allowed-ips %s/32 preshared-key \"$f\"\n", dir, iface, iface, key, address)
	}
	return "set -eu\nc=" + dir + "/" + iface + ".conf\np='" + psk + "'\nsudo -n cp -p \"$c\" \"$c.bak-$(date +%Y%m%d-%H%M%S)\"\nprintf '\\n# " + name + " (lmice net add, " + date + ")\\n[Peer]\\nPublicKey = " + key + "\\n" + pskLine + "AllowedIPs = " + address + "/32\\n'" + argument + " | sudo -n tee -a \"$c\" >/dev/null\n" + live + "echo added=1\n"
}

// netRemove is lmice net remove NAME: the member's lines are kept,
// commented out, and its key stops working at once.
func netRemove(opts cli.Options, fleet *toolsFleet, name string) (string, error) {
	hub, err := readNetHub()
	if err != nil {
		return "", err
	}
	report, err := netStatus(fleet)
	if err != nil {
		return "", err
	}
	i := slices.IndexFunc(report.Members, func(m NetMember) bool { return m.Name == name })
	if i < 0 {
		return "", netFail("%s is not a member", name)
	}
	member := report.Members[i]
	question := fmt.Sprintf("Remove %s (%s) from lmice's network? Its key stops working now; its lines stay in the hub's file, commented out.", name, member.Address)
	if err := netApprove(opts, "net.remove", question); err != nil {
		return "", err
	}
	return netRemoveByRewrite(hub, member)
}

// netRemoveByRewrite comments the member's block out in the hub's file
// (the lines chosen here from the masked file, changed on the hub, where
// the keys stay), then drops the key from the running interface.
func netRemoveByRewrite(hub netHub, member NetMember) (string, error) {
	file, err := netReadHubFile(hub)
	if err != nil {
		return "", err
	}
	edits, ok := netRemovalEdits(file.lines, member.PublicKey)
	if !ok {
		return "", netFail("%s was not found in the hub's file", member.Name)
	}
	live := fmt.Sprintf("sudo -n wg set %s peer '%s' remove\n", hub.Interface, member.PublicKey)
	if _, err := hub.run(netEditScript(netWGDir, hub.Interface, file, edits, "", live, netToday())); err != nil {
		return "", err
	}
	return member.Name + " removed from lmice's network; its lines are kept, commented out, in the hub's file", nil
}

// netHubFileRead is the hub's file as netMask shows it (no key in it), and
// the SHA-256 of that text, which an edit checks first so it never writes
// over a change made in between.
type netHubFileRead struct {
	lines []string
	sum   string
}

func netReadScript(dir, iface string) string {
	return `set -eu
sudo -n true 2>/dev/null || { echo "error=needs passwordless sudo on the hub"; exit 3; }
c=` + dir + `/` + iface + `.conf
sudo -n test -f "$c" || { echo "error=$c is missing"; exit 4; }
` + netMask + `mask "$c" | sed 's/^/conf=/'
echo "sum=$(mask "$c" | sha256sum | cut -c1-64)"
`
}

func netParseHubFile(text string) (netHubFileRead, error) {
	var file netHubFileRead
	for _, line := range netLines(text) {
		if conf, ok := strings.CutPrefix(line, "conf="); ok {
			file.lines = append(file.lines, conf)
		}
	}
	sum, _ := netLineValue(text, "sum=")
	file.sum = strings.TrimSpace(sum)
	if len(file.sum) != 64 || strings.Trim(file.sum, "0123456789abcdefABCDEF") != "" {
		return netHubFileRead{}, netFail("the hub's file could not be read")
	}
	return file, nil
}

func netReadHubFile(hub netHub) (netHubFileRead, error) {
	text, err := hub.run(netReadScript(netWGDir, hub.Interface))
	if err != nil {
		return netHubFileRead{}, err
	}
	return netParseHubFile(text)
}

// netEdits are changes to the hub's file by line number (from 1): lines
// commented out, lines dropped, and the line a new PresharedKey goes after
// (0: none).
type netEdits struct {
	comment, drop []int
	pskAfter      int
}

// netSetting is a `Name = value` line as (lower-case name, value).
func netSetting(line string) (string, string, bool) {
	name, value, ok := strings.Cut(line, "=")
	if !ok {
		return "", "", false
	}
	return strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(value), true
}

// netPeerBlock is the [Peer] block that holds key: its first line (the
// comment lines right above [Peer] belong to it), its [Peer] line and the
// line after it, counted from 0.
func netPeerBlock(lines []string, key string) (start, peer, end int, found bool) {
	type block struct{ start, peer int }
	var starts []block
	for i, line := range lines {
		if strings.EqualFold(strings.TrimSpace(line), "[peer]") {
			s := i
			for s > 0 && strings.HasPrefix(strings.TrimLeft(lines[s-1], " \t\n\r\f\v"), "#") {
				s--
			}
			starts = append(starts, block{s, i})
		}
	}
	for n, b := range starts {
		e := len(lines)
		if n+1 < len(starts) {
			e = starts[n+1].start
		}
		for _, line := range lines[b.peer:e] {
			if name, value, ok := netSetting(line); ok && name == "publickey" && value == key {
				return b.start, b.peer, e, true
			}
		}
	}
	return 0, 0, 0, false
}

// netRemovalEdits comments out the block that holds key.
func netRemovalEdits(lines []string, key string) (netEdits, bool) {
	start, _, end, ok := netPeerBlock(lines, key)
	if !ok {
		return netEdits{}, false
	}
	var e netEdits
	for i := start; i < end; i++ {
		if strings.TrimSpace(lines[i]) != "" {
			e.comment = append(e.comment, i+1)
		}
	}
	return e, true
}

// netPskEdits drops the block's PresharedKey lines and, with add, puts a
// new one right after its PublicKey.
func netPskEdits(lines []string, key string, add bool) (netEdits, bool) {
	_, peer, end, ok := netPeerBlock(lines, key)
	if !ok {
		return netEdits{}, false
	}
	var e netEdits
	for i := peer; i < end; i++ {
		name, value, ok := netSetting(lines[i])
		switch {
		case ok && name == "presharedkey":
			e.drop = append(e.drop, i+1)
		case ok && name == "publickey" && value == key && add:
			e.pskAfter = i + 1
		}
	}
	return e, true
}

// netEditAwk is netEditScript's awk program: line numbers in C are
// commented out (a key's value dropped), in D left out, and after A goes
// the preshared key from the environment (P), never from an argument.
const netEditAwk = `{ k = "," NR ","
  if (index(D, k)) next
  if (index(C, k)) { l = tolower($0); gsub(/[ \t]/, "", l); if (l ~ /^(privatekey|presharedkey)=/) sub(/=.*/, "= (dropped)"); print R $0 } else print
  if (index(A, k)) print "PresharedKey = " ENVIRON["P"] }`

func netNumbers(numbers []int) string {
	words := make([]string, len(numbers))
	for i, n := range numbers {
		words[i] = strconv.Itoa(n)
	}
	return strings.Join(words, ",")
}

// netEditScript is the hub's lines that make edits to its file, as root
// and on the hub: refused when the interface is down or the file changed
// since it was read (its masked sum), checked by its line count before it
// replaces the file, the old one kept as .bak-DATE; then live changes the
// running interface. The temporary copy (it holds the keys) is removed on
// exit.
func netEditScript(dir, iface string, file netHubFileRead, edits netEdits, psk, live, date string) string {
	lines := len(file.lines) - len(edits.drop)
	after := ""
	if edits.pskAfter > 0 {
		lines++
		after = strconv.Itoa(edits.pskAfter)
	}
	return `set -eu
c=` + dir + `/` + iface + `.conf
sudo -n wg show ` + iface + ` public-key >/dev/null 2>&1 || { echo "error=` + iface + ` is not running on the hub; nothing was changed"; exit 4; }
` + netMask + `[ "$(mask "$c" | sha256sum | cut -c1-64)" = '` + file.sum + `' ] || { echo "error=the hub's file changed while lmice read it; nothing was changed, run it again"; exit 5; }
p='` + psk + `'
f=
t=$(sudo -n mktemp "` + dir + `/.` + iface + `.XXXXXX")
trap 'sudo -n rm -f "$t" ${f:+"$f"}' EXIT
sudo -n cat "$c" | P="$p" awk -v C=',` + netNumbers(edits.comment) + `,' -v D=',` + netNumbers(edits.drop) + `,' -v A=',` + after + `,' -v R='# removed ` + date + `: ' '` + netEditAwk + `' | sudo -n tee "$t" >/dev/null
[ "$(sudo -n cat "$t" | wc -l)" -eq ` + strconv.Itoa(lines) + ` ] || { echo "error=the hub's new file came out wrong, so the file was left as it was"; exit 5; }
sudo -n cp -p "$c" "$c.bak-$(date +%Y%m%d-%H%M%S)"
sudo -n cp "$t" "$c"
` + live + `echo edited=1
`
}

// netPskLive is the hub's lines that give the running interface the
// member's new preshared key ($p), through a root-only file removed on exit.
func netPskLive(dir, iface, key string) string {
	return fmt.Sprintf("f=$(sudo -n mktemp \"%s/.%s.XXXXXX\")\nprintf '%%s\\n' \"$p\" | sudo -n tee \"$f\" >/dev/null\nsudo -n wg set %s peer '%s' preshared-key \"$f\"\n", dir, iface, iface, key)
}

// netHubSetPsk gives the member's block on the hub psk in place of any it
// had.
func netHubSetPsk(hub netHub, key, psk string) error {
	file, err := netReadHubFile(hub)
	if err != nil {
		return err
	}
	edits, ok := netPskEdits(file.lines, key, true)
	if !ok || edits.pskAfter == 0 {
		return netFail("the member's block was not found in the hub's file")
	}
	_, err = hub.run(netEditScript(netWGDir, hub.Interface, file, edits, psk, netPskLive(netWGDir, hub.Interface, key), netToday()))
	return err
}

// netHubClearPsk takes the member's preshared key out of its block on the
// hub (taken back when the member did not take its own).
func netHubClearPsk(hub netHub, key string) error {
	file, err := netReadHubFile(hub)
	if err != nil {
		return err
	}
	edits, ok := netPskEdits(file.lines, key, false)
	if !ok {
		return netFail("the member's block was not found in the hub's file")
	}
	live := fmt.Sprintf("sudo -n wg set %s peer '%s' preshared-key /dev/null\n", hub.Interface, key)
	_, err = hub.run(netEditScript(netWGDir, hub.Interface, file, edits, "", live, netToday()))
	return err
}

// netNewPsk is a WireGuard preshared key: 32 bytes from the system's random
// source in base64, as wg genpsk makes it (a variable: a test makes its own).
var netNewPsk = func() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", netFail("read the system's random source for a preshared key: %v", err)
	}
	psk := base64.StdEncoding.EncodeToString(b[:])
	clear(b[:])
	return psk, nil
}

// netMemberConf is a Linux member's own configuration: its key stays in a
// separate root-only file that PostUp loads, and so does its preshared key
// (IFACE.psk, loaded when it is there), so this file holds no secret.
func netMemberConf(hub netHub, address string) string {
	_, base, prefix := netNetwork(hub.Address)
	if prefix == 0 {
		prefix = 24
	}
	i, key := hub.Interface, hub.PublicKey
	return "# LinuxMice's own network (lmice net, ADR 0073). The private key is in\n# /etc/wireguard/" + i + ".key and never leaves this device; the preshared key\n# shared with the hub, when there is one, is in /etc/wireguard/" + i + ".psk.\n[Interface]\nAddress = " + address + "/" + strconv.Itoa(prefix) + "\nPostUp = wg set %i private-key /etc/wireguard/%i.key\nPostUp = test ! -f /etc/wireguard/%i.psk || wg set %i peer " + key + " preshared-key /etc/wireguard/%i.psk\n\n# hub\n[Peer]\nPublicKey = " + key + "\nEndpoint = " + hub.Endpoint + "\nAllowedIPs = " + netIPText(base) + "/" + strconv.Itoa(prefix) + "\nPersistentKeepalive = 25\n"
}

// netPolicy is lmice net policy: on the hub, operators may open SSH to
// members and all other traffic between members is denied. Only rules for
// this network's interface are touched (the hub's default policy stays);
// the firewall files are backed up first; running it again changes nothing.
func netPolicy(opts cli.Options, fleet *toolsFleet) (string, error) {
	hub, err := readNetHub()
	if err != nil {
		return "", err
	}
	report, err := netStatus(fleet)
	if err != nil {
		return "", err
	}
	type operator struct{ name, address string }
	var operators []operator
	var names []string
	for _, name := range hub.Operators {
		i := slices.IndexFunc(report.Members, func(m NetMember) bool { return m.Name == name })
		if i < 0 {
			return "", netFail("operator %s is not a member of the network", name)
		}
		a, ok := netIPv4(report.Members[i].Address)
		if !ok {
			return "", netFail("member address: invalid IPv4 address syntax")
		}
		operators = append(operators, operator{name, netIPText(a)})
		names = append(names, name)
	}
	if len(operators) == 0 {
		return "", netFail(`net.toml lists no operators (operators = ["name", ...]); without one nobody could reach the members`)
	}
	_, base, prefix := netNetwork(hub.Address)
	question := fmt.Sprintf("On the hub %s: let only %s open SSH to members, and deny all other traffic between members?", hub.SSH, strings.Join(names, ", "))
	if err := netApprove(opts, "net.policy", question); err != nil {
		return "", err
	}
	i := hub.Interface
	network := netIPText(base) + "/" + strconv.Itoa(prefix)
	script := "set -eu\nsudo -n true 2>/dev/null || { echo \"error=needs passwordless sudo on the hub\"; exit 3; }\nstamp=$(date +%Y%m%d-%H%M%S)\nfor f in /etc/ufw/user.rules /etc/ufw/user6.rules; do sudo -n cp -p \"$f\" \"$f.bak-$stamp\"; done\n"
	for _, o := range operators {
		script += fmt.Sprintf("sudo -n ufw route insert 1 allow in on %s out on %s proto tcp from %s to %s port 22 comment 'lmice net: %s may SSH to members' >/dev/null\n", i, i, o.address, network, o.name)
	}
	script += fmt.Sprintf("sudo -n ufw route deny in on %s out on %s comment 'lmice net: nothing else between members' >/dev/null\nsudo -n ufw route delete allow in on %s out on %s >/dev/null 2>&1 || true\nsudo -n ufw status | grep -c 'lmice net' | sed 's/^/rules=/'\n", i, i, i, i)
	output, err := hub.run(script)
	if err != nil {
		return "", err
	}
	rules, ok := netLineValue(output, "rules=")
	if !ok {
		rules = "?"
	}
	return fmt.Sprintf("hub %s: %s may open SSH to members; everything else between members is denied (%s lmice net rules)", hub.SSH, strings.Join(names, ", "), rules), nil
}

// netSSHPlan resolves only the configured operators, excluding the target.
func netSSHPlan(hub netHub, members []NetMember, target string) ([]string, error) {
	var targetMember *NetMember
	for i := range members {
		if members[i].Name == target {
			if targetMember != nil {
				return nil, netFail("member %s is ambiguous", target)
			}
			targetMember = &members[i]
		}
	}
	if targetMember == nil {
		return nil, netFail("%s is not a network member", target)
	}
	targetIP, ok := netIPv4(targetMember.Address)
	if !ok || !hub.inNetwork(targetIP) {
		return nil, netFail("%s has an invalid network address", target)
	}
	if len(hub.Operators) == 0 {
		return nil, netFail("no network operators are configured")
	}
	var addresses []string
	for _, name := range hub.Operators {
		var found *NetMember
		for i := range members {
			if members[i].Name == name {
				if found != nil {
					return nil, netFail("operator %s is ambiguous", name)
				}
				found = &members[i]
			}
		}
		if found == nil {
			return nil, netFail("operator %s is not a network member", name)
		}
		ip, ok := netIPv4(found.Address)
		if !ok || !hub.inNetwork(ip) {
			return nil, netFail("operator %s has an invalid network address", name)
		}
		if ip != targetIP && !slices.Contains(addresses, netIPText(ip)) {
			addresses = append(addresses, netIPText(ip))
		}
	}
	if len(addresses) == 0 {
		return nil, netFail("no other operator can reach %s", target)
	}
	return addresses, nil
}

// netSSHAllow adds UFW input rules on one Linux member, for the operators
// that the hub policy already permits to open SSH between members.
func netSSHAllow(opts cli.Options, fleet *toolsFleet, device string) (string, error) {
	if err := fleet.load(); err != nil {
		return "", err
	}
	known := false
	for _, m := range fleet.machines {
		if m.ID == device && m.Kind != "server" && !m.Windows {
			known = true
		}
	}
	if !known {
		return "", netFail("%s is not a Linux fleet device", device)
	}
	hub, err := readNetHub()
	if err != nil {
		return "", err
	}
	report, err := netStatus(fleet)
	if err != nil {
		return "", err
	}
	addresses, err := netSSHPlan(hub, report.Members, device)
	if err != nil {
		return "", err
	}
	target := ""
	for _, member := range report.Members {
		if member.Name == device {
			target = member.Address
		}
	}
	question := fmt.Sprintf("On %s allow SSH over %s to %s from %s only?", device, hub.Interface, target, strings.Join(addresses, ", "))
	if err := netApprove(opts, "net.ssh-allow", question); err != nil {
		return "", err
	}
	// The interface is a validated netPlain name. Both addresses were
	// parsed as individual IPv4 addresses from the hub membership.
	script := fmt.Sprintf(`set -eu
[ "$(uname -s)" = Linux ] || { echo 'error=Linux required'; exit 1; }
command -v ufw >/dev/null || { echo 'error=ufw is not installed'; exit 1; }
sudo -n env LC_ALL=C ufw status | grep -q '^Status: active' || { echo 'error=ufw is not active'; exit 1; }
ip -o -4 addr show dev %s | awk '{print $4}' | cut -d/ -f1 | grep -Fxq %s || { echo 'error=member address is not on the interface'; exit 1; }
sudo -n cp -p /etc/ufw/user.rules /etc/ufw/user.rules.bak-$(date +%%Y%%m%%d-%%H%%M%%S)
`, hub.Interface, target)
	for _, address := range addresses {
		script += "sudo -n ufw allow in on " + hub.Interface + " from " + address + " to " + target + " port 22 proto tcp\n"
	}
	ok, output, unreached := fleet.run(device, script, netTimeout)
	if unreached != nil {
		return "", netFail("%s: %s", device, unreached.detail)
	}
	if !ok {
		return "", netFail("%s: firewall rule failed: %s", device, strings.TrimSpace(output))
	}
	return fmt.Sprintf("%s: SSH allow rules added on %s from %s; earlier firewall rules may take precedence", device, hub.Interface, strings.Join(addresses, ", ")), nil
}

func netAge(seconds uint64) string {
	switch {
	case seconds <= 119:
		return fmt.Sprintf("%d s ago", seconds)
	case seconds <= 7199:
		return fmt.Sprintf("%d min ago", seconds/60)
	case seconds <= 172_799:
		return fmt.Sprintf("%d h ago", seconds/3600)
	}
	return fmt.Sprintf("%d days ago", seconds/86_400)
}

func netBytes(count uint64) string {
	switch {
	case count <= 9_999:
		return fmt.Sprintf("%d B", count)
	case count <= 9_999_999:
		return fmt.Sprintf("%d KB", count/1000)
	case count <= 9_999_999_999:
		return fmt.Sprintf("%d MB", count/1_000_000)
	}
	return fmt.Sprintf("%d GB", count/1_000_000_000)
}

func netText(r NetReport) string {
	lines := []string{fmt.Sprintf("lmice's own network (WireGuard, the way in when Tailscale is down): hub %s at %s, %s; %s", r.Hub, r.Endpoint, r.HubAddress, r.Detail)}
	withoutPsk := false
	for _, m := range r.Members {
		seen := "no handshake since the hub started"
		if m.SeenSecondsAgo != nil {
			seen = "last handshake " + netAge(*m.SeenSecondsAgo)
		}
		traffic := ""
		if m.ReceivedBytes+m.SentBytes > 0 {
			traffic = fmt.Sprintf(", %s in, %s out", netBytes(m.ReceivedBytes), netBytes(m.SentBytes))
		}
		this := ""
		if m.Name == r.ThisDevice {
			this = " (this device)"
		}
		psk := ""
		if !m.PresharedKey {
			psk, withoutPsk = ", no preshared key", true
		}
		lines = append(lines, fmt.Sprintf("  %-16s %-12s %s%s%s%s", m.Name, m.Address, seen, traffic, psk, this))
	}
	if withoutPsk {
		lines = append(lines, "  a member without a preshared key gets one with lmice net join -d DEVICE -y (a fleet device; a Mac whose sudo asks a password: --sudo VAULT/NAME); a phone: lmice net remove NAME, then lmice net add NAME --phone")
	}
	if len(r.CouldJoin) > 0 {
		lines = append(lines, fmt.Sprintf("  not members: %s (lmice net join -d DEVICE -y)", strings.Join(r.CouldJoin, ", ")))
	}
	lines = append(lines, "  a phone joins with lmice net add NAME --phone -y, in a terminal: a QR code for the WireGuard app")
	return strings.Join(lines, "\n")
}

// netPhoneConf is a phone's member file: its own private key and the
// preshared key it shares with the hub (shown once as a QR code, never
// written to disk), the hub as its one peer, and only the network's own
// addresses through the tunnel, so the phone's internet is untouched.
func netPhoneConf(hub netHub, privateKey, psk, address string) string {
	_, base, prefix := netNetwork(hub.Address)
	if prefix == 0 {
		prefix = 24
	}
	return "[Interface]\nPrivateKey = " + privateKey + "\nAddress = " + address + "/32\n\n[Peer]\nPublicKey = " + hub.PublicKey + "\nPresharedKey = " + psk + "\nEndpoint = " + hub.Endpoint + "\nAllowedIPs = " + netIPText(base) + "/" + strconv.Itoa(prefix) + "\nPersistentKeepalive = 25\n"
}

// netKeyPair is a WireGuard key pair made in memory, as wg genkey and wg
// pubkey make one (a variable: a test makes none).
var netKeyPair = func() (string, string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", netFail("no key could be made: %v", err)
	}
	// Clamped, as wg genkey writes it.
	b[0] &= 248
	b[31] = b[31]&127 | 64
	private, err := ecdh.X25519().NewPrivateKey(b[:])
	clear(b[:])
	if err != nil {
		return "", "", netFail("no key could be made: %v", err)
	}
	return base64.StdEncoding.EncodeToString(private.Bytes()), base64.StdEncoding.EncodeToString(private.PublicKey().Bytes()), nil
}

// NetPhoneAdded is lmice net add --phone's answer; its QR code holds the
// private key, so it is never part of JSON output and never stored.
type NetPhoneAdded struct {
	SchemaVersion string `json:"schema_version"`
	Name          string `json:"name"`
	Address       string `json:"address"`
	PublicKey     string `json:"public_key"`
	// Network is the network the tunnel carries (10.77.0.0/24).
	Network string `json:"network"`
	qr      string
}

// netRegister adds a key to the hub (netAdd; a variable for tests).
type netRegister func(name, key, psk string) (NetAdded, error)

// netAddPhone is lmice net add NAME --phone: a member for a phone with the
// official WireGuard app. The key pair and a preshared key are made here
// in memory; the hub gets the public key and the preshared key (asked
// first); the phone's file, both keys in it, is shown once as a QR code on
// this terminal and kept nowhere. Refused without a terminal, so the key
// never lands in a log, a pipe or an agent's transcript.
func netAddPhone(name string, hub netHub, register netRegister) (NetPhoneAdded, error) {
	if !netPlain(name) {
		return NetPhoneAdded{}, netFail("the name may hold only letters, digits and dashes")
	}
	private, public, err := netKeyPair()
	if err != nil {
		return NetPhoneAdded{}, err
	}
	psk, err := netNewPsk()
	if err != nil {
		return NetPhoneAdded{}, err
	}
	added, err := register(name, public, psk)
	if err != nil {
		return NetPhoneAdded{}, err
	}
	if added.Change == "already" {
		return NetPhoneAdded{}, netFail("%s is already a member", name)
	}
	conf := netPhoneConf(hub, private, psk, added.Address)
	var rows []string
	if strings.HasPrefix(conf, "[Interface]\n") {
		rows = qr.Rows(conf, qr.Medium)
	}
	if len(rows) == 0 {
		return NetPhoneAdded{}, netFail("%s was added as %s but its QR code could not be made; remove it (lmice net remove %s) and try again", name, added.Address, name)
	}
	_, base, prefix := netNetwork(hub.Address)
	if prefix == 0 {
		prefix = 24
	}
	return NetPhoneAdded{netSchema, added.Name, added.Address, public, netIPText(base) + "/" + strconv.Itoa(prefix), qr.Text(rows, true)}, nil
}

// netEmit writes value as JSON, or its text.
func netEmit(opts cli.Options, out io.Writer, value any, text string) error {
	return toolsEmit(opts, out, value, text)
}

// netTerminal says whether this run's output is a terminal (a variable
// for tests).
var netTerminal = func() bool { return cli.Terminal(os.Stdout) }

// netUsage is lmice net's command line.
const netUsage = "(usage: lmice net | lmice net join [-d DEVICE] [--as NAME] [--sudo VAULT/NAME] | lmice net add NAME --key KEY [--address A] | lmice net add NAME --phone | lmice net remove NAME | lmice net policy | lmice net ssh-allow NAME | lmice net conf NAME)"

// netFlags reads a subcommand's words: its one argument (when it takes
// one) and the values of the flags it takes.
func netFlags(verb string, words []string, takes []string, switches []string, argument bool) (string, map[string]string, error) {
	values := map[string]string{}
	name := ""
	for i := 0; i < len(words); i++ {
		w := words[i]
		flag, value, hasValue := strings.Cut(w, "=")
		switch {
		case slices.Contains(switches, w):
			values[w] = "true"
		case slices.Contains(takes, flag) && hasValue:
			values[flag] = value
		case slices.Contains(takes, w):
			if i+1 >= len(words) {
				return "", nil, cli.UsageError(fmt.Sprintf("lmice net %s: %s needs a value %s", verb, w, netUsage))
			}
			i++
			values[w] = words[i]
		case argument && name == "" && !strings.HasPrefix(w, "-"):
			name = w
		default:
			return "", nil, cli.UsageError(fmt.Sprintf("lmice net %s: unexpected %q %s", verb, w, netUsage))
		}
	}
	if argument && name == "" {
		return "", nil, cli.UsageError(fmt.Sprintf("lmice net %s needs a NAME %s", verb, netUsage))
	}
	return name, values, nil
}

// netNewFleet is the fleet lmice net reads (a variable for tests).
var netNewFleet = newToolsFleet

// netLinux is lmice net on Linux (the Mac's member side is netmember.go).
func netLinux(opts cli.Options, out io.Writer) (err error) {
	netApproved = nil
	defer func() {
		for _, a := range netApproved {
			changes.RecordApproved(a.action, a.question, err)
		}
	}()
	fleet := netNewFleet(opts.Config)
	if len(opts.Rest) == 0 {
		if len(opts.Devices) > 0 || opts.Fleet {
			return cli.UsageError("lmice net reads the hub; -d is for join " + netUsage)
		}
		report, err := netStatus(fleet)
		if err != nil {
			return err
		}
		return netEmit(opts, out, report, netText(report))
	}
	verb, words := opts.Rest[0], opts.Rest[1:]
	if verb != "join" && len(opts.Devices) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice net %s: -d is for join %s", verb, netUsage))
	}
	switch verb {
	case "join":
		_, flags, err := netFlags(verb, words, []string{"--as", "--sudo"}, nil, false)
		if err != nil {
			return err
		}
		if len(opts.Devices) > 1 {
			return cli.UsageError("lmice net join takes one device " + netUsage)
		}
		device := fleet.this
		if len(opts.Devices) == 1 {
			device = opts.Devices[0]
		}
		said, err := netJoin(opts, fleet, device, flags["--as"], flags["--sudo"])
		if err != nil {
			return err
		}
		return toolsSay(opts, out, said)
	case "add":
		name, flags, err := netFlags(verb, words, []string{"--key", "--address"}, []string{"--phone"}, true)
		if err != nil {
			return err
		}
		if flags["--phone"] != "" {
			if flags["--key"] != "" || flags["--address"] != "" {
				return cli.UsageError("lmice net add --phone makes the phone's key and takes the next free address: no --key or --address " + netUsage)
			}
			if !netTerminal() || opts.JSON {
				return netFail("lmice net add --phone shows the phone's private key once, as a QR code, so it runs only in a terminal you are looking at (not through a pipe, -o json or an agent's shell): run it in your own terminal")
			}
			hub, err := readNetHub()
			if err != nil {
				return err
			}
			added, err := netAddPhone(name, hub, func(name, key, psk string) (NetAdded, error) {
				return netAdd(opts, name, key, "", psk)
			})
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(out, "%s is on lmice's network as %s. In the WireGuard app: +, Create from QR code, scan this (shown once, kept nowhere):\n\n%s\nOnly lmice's network (%s) goes through it; the phone's own internet is untouched. Turn it on when Tailscale is down; `lmice net` lists each member's address.\n", added.Name, added.Address, added.qr, added.Network)
			return err
		}
		if flags["--key"] == "" {
			return cli.UsageError("lmice net add needs --key KEY (or --phone) " + netUsage)
		}
		added, err := netAdd(opts, name, flags["--key"], flags["--address"], "")
		if err != nil {
			return err
		}
		state := "is now"
		if added.Change == "already" {
			state = "was already"
		}
		return netEmit(opts, out, added, fmt.Sprintf("%s %s on lmice's network as %s", added.Name, state, added.Address))
	case "remove":
		name, _, err := netFlags(verb, words, nil, nil, true)
		if err != nil {
			return err
		}
		said, err := netRemove(opts, fleet, name)
		if err != nil {
			return err
		}
		return toolsSay(opts, out, said)
	case "policy":
		if _, _, err := netFlags(verb, words, nil, nil, false); err != nil {
			return err
		}
		said, err := netPolicy(opts, fleet)
		if err != nil {
			return err
		}
		return toolsSay(opts, out, said)
	case "ssh-allow":
		name, _, err := netFlags(verb, words, nil, nil, true)
		if err != nil {
			return err
		}
		said, err := netSSHAllow(opts, fleet, name)
		if err != nil {
			return err
		}
		return toolsSay(opts, out, said)
	case "conf":
		name, _, err := netFlags(verb, words, nil, nil, true)
		if err != nil {
			return err
		}
		if !netPlain(name) {
			return netFail("the name may hold only letters, digits and dashes")
		}
		hub, address, err := netReserve(fleet, name)
		if err != nil {
			return err
		}
		conf := NetConf{netSchema, name, address, hub.Interface, netMemberConf(hub, address)}
		return netEmit(opts, out, conf, strings.TrimSuffix(conf.Conf, "\n"))
	}
	return cli.UsageError(fmt.Sprintf("lmice net: unexpected %q %s", verb, netUsage))
}

// NetConf is lmice net conf NAME: the member file a device of that name
// gets (no secret in it) and the address in it, its own when it is a
// member, else the next free one. It changes nothing; lmice windows kit
// writes it into a Windows laptop's kit.
type NetConf struct {
	SchemaVersion string `json:"schema_version"`
	Name          string `json:"name"`
	Address       string `json:"address"`
	Interface     string `json:"interface"`
	Conf          string `json:"conf"`
}
