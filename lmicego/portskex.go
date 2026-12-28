// lmice ports kex: which key exchange each of the fleet's own encrypted
// links uses, read from here and read-only, so whether everything is
// post-quantum is one command and not a check by hand.
//
// The links are the ones lmice already knows, never a list of its own:
//
//   - TLS: every https address of a service the devices' integrations
//     report (lmice find's rows, an lmice https site's address where one
//     serves the port), each fleet's GUI address (the fleet file's gui,
//     vault.toml's gui), the fleet file's forgejo_url and every Tailscale
//     Serve address lmice tailnet reads. Each is dialled offering only
//     X25519MLKEM768, then (when that fails) only X25519, then only P-256,
//     then Go's defaults: the first that completes names the group. Go's
//     ConnectionState.CurveID would name it in one handshake, but it needs
//     a newer Go than go.mod's.
//   - SSH: every device's and server's SSH server, at the address its SSH
//     command reaches (ssh -G reads it, nothing is connected), read without
//     logging in: the server's version line and the key exchange methods of
//     its first packet (SSH_MSG_KEXINIT, sent in the clear before any
//     encryption), after this probe's own version line. A server reached
//     through a ProxyJump or ProxyCommand is not dialled. This machine
//     without an SSH command of its own is dialled at 127.0.0.1:22 unless
//     it runs no SSH server by design (lmice.exe where Windows' sshd is not
//     installed or not running); a machine lmice reaches without SSH has no
//     SSH link (none).
//   - Tailscale: each fleet device's Tailscale version, as lmice tailnet
//     reads it; post-quantum from tailscalePQVersion on.
//   - WireGuard: each member of a lmice server hub (portskexpq.go).
//   - git: each checkout's remote (portskexpq.go).
//   - age: the backup key's recipient (vault.toml's backup_recipient), each
//     vault's own public key and entries, whether the vault is copied off
//     this machine, and the head's pulled backups (portskexpq.go).
//   - signature: SSH host and user keys, lmice's release key and WireGuard
//     identities; info only (portskexpq.go).
//
// Each link is pq, classical, plain (an https address that answers
// without TLS), unreachable, unknown (lmice could not tell), none (no link:
// no SSH server by design) or classical-signature; exit 4 when one is
// classical or plain. A link that needs the owner carries a severity
// (critical or warn) and a fix; Attention's pq source raises those.
//
//	lmice ports kex [daily] [-d D] [-o json]
package main

import (
	"bufio"
	"cmp"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/vault"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const kexSchema = "linuxmice.ports.kex.v1"

// kexTimeout is what one connection may take, its handshake or its first
// packet included; all links are tried at once, so it is about what the
// whole run waits for a link that does not answer.
const kexTimeout = 4 * time.Second

// tailscalePQVersion is the first Tailscale release whose links between
// nodes use a post-quantum key exchange, as the fleet's own check of
// 2026-12-03 took it (docs/reference/post-quantum.md).
const tailscalePQVersion = "1.106.3"

// The SSH key exchange methods that are post-quantum hybrids (OpenSSH's
// names; sntrup761 under both of its names).
var sshPQKex = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}

// The verdicts.
const (
	kexPQ          = "pq"
	kexClassical   = "classical"
	kexPlain       = "plain"
	kexUnreachable = "unreachable"
	// kexUnknown: the link is there and lmice could not tell (a hub's
	// members list that does not say whether a peer has a preshared key).
	kexUnknown = "unknown"
	// kexNone: no link to judge (a machine that runs no SSH server by
	// design); it never counts toward the exit.
	kexNone = "none"
	// kexSignature: a signature key (SSH host or user key, a release key, a
	// WireGuard identity); classical as every one is today, info only.
	kexSignature = "classical-signature"
)

// kexVerdicts are the verdicts in the order the counts name them.
var kexVerdicts = []string{kexPQ, kexClassical, kexPlain, kexUnreachable, kexUnknown, kexNone, kexSignature}

// KexReport is lmice ports kex's answer.
type KexReport struct {
	Schema string `json:"schema_version"`
	// From is the machine the links were read from.
	From  string    `json:"from"`
	Links []KexLink `json:"links"`
	// Counts are the links per verdict, every verdict named.
	Counts map[string]int `json:"counts"`
	// Notes say what could not be read, so a link left out is not taken
	// for one that is fine.
	Notes  []string `json:"notes"`
	Detail string   `json:"detail"`
}

// KexLink is one encrypted link and the key exchange it uses.
type KexLink struct {
	// Kind: tls, ssh, tailscale, wireguard, git, age or signature.
	Kind string `json:"kind"`
	// Device is the device or server it belongs to ("" when lmice cannot
	// tell, such as a vault's key).
	Device string `json:"device"`
	// Target: HOST:PORT for tls and ssh, the tailnet node's name, or where
	// an age recipient is kept.
	Target string `json:"target"`
	// Source says how lmice knows of it (lmice find, the fleet file's gui).
	Source  string `json:"source"`
	Verdict string `json:"verdict"`
	// Group is the key exchange: the TLS group, the first post-quantum SSH
	// method the server offers (else its first), the age recipient's type.
	Group string `json:"group,omitempty"`
	// Version: TLS's (TLS 1.3), the SSH server's version line, Tailscale's.
	Version string `json:"version,omitempty"`
	// Offered are an SSH server's key exchange methods, in its order;
	// HostKeys its host key algorithms (the KEXINIT's second list).
	Offered  []string `json:"offered,omitempty"`
	HostKeys []string `json:"host_keys,omitempty"`
	Detail   string   `json:"detail"`
	// Severity: critical or warn for a link that needs the owner (Attention
	// raises it), info for a classical signature, "" for the rest.
	Severity string `json:"severity,omitempty"`
	// Fix is the step that makes it post-quantum, where there is one.
	Fix string `json:"fix,omitempty"`
}

// kexTLSDial completes one TLS handshake with address offering only the
// groups given (none: Go's defaults) and says the TLS version. A variable
// the tests replace with their own server's address; they reach no
// network.
var kexTLSDial = func(address, serverName string, groups []tls.CurveID) (uint16, error) {
	d := &net.Dialer{Timeout: kexTimeout}
	raw, err := d.Dial("tcp", address)
	if err != nil {
		return 0, err
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(kexTimeout))
	// InsecureSkipVerify only because this probe measures the key exchange
	// and never the server's identity: nothing is sent over the connection
	// and it is closed after the handshake. lmice https checks the
	// certificates.
	c := tls.Client(raw, &tls.Config{ServerName: serverName, InsecureSkipVerify: true, CurvePreferences: groups, MinVersion: tls.VersionTLS12})
	if err := c.Handshake(); err != nil {
		return 0, err
	}
	return c.ConnectionState().Version, nil
}

// kexTLSSteps are the groups offered in turn: the first handshake that
// completes names the group the server takes.
var kexTLSSteps = []struct {
	name   string
	groups []tls.CurveID
}{
	{"X25519MLKEM768", []tls.CurveID{tls.X25519MLKEM768}},
	{"X25519", []tls.CurveID{tls.X25519}},
	{"P-256", []tls.CurveID{tls.CurveP256}},
	{"another classical group", nil},
}

// probeTLS reads one https address's key exchange.
func probeTLS(l KexLink, serverName string) KexLink {
	var last error
	for i, step := range kexTLSSteps {
		version, err := kexTLSDial(l.Target, serverName, step.groups)
		if err == nil {
			l.Group, l.Version = step.name, tls.VersionName(version)
			if i == 0 {
				l.Verdict, l.Detail = kexPQ, fmt.Sprintf("%s takes %s (%s)", l.Target, step.name, l.Version)
			} else {
				l.Verdict, l.Detail = kexClassical, fmt.Sprintf("%s does not take X25519MLKEM768; it takes %s (%s)", l.Target, step.name, l.Version)
			}
			return l
		}
		var header tls.RecordHeaderError
		if errors.As(err, &header) {
			l.Verdict, l.Detail = kexPlain, l.Target+" answers without TLS"
			return l
		}
		// A refused connection or one that never answers is the address's,
		// whatever is offered; a refused handshake says only that this
		// step's groups were not taken.
		var netErr net.Error
		var opErr *net.OpError
		if errors.As(err, &opErr) && opErr.Op == "dial" || errors.As(err, &netErr) && netErr.Timeout() {
			l.Verdict, l.Detail = kexUnreachable, fmt.Sprintf("%s: %s", l.Target, firstLine(err.Error()))
			return l
		}
		last = err
	}
	l.Verdict, l.Detail = kexUnreachable, fmt.Sprintf("%s: no TLS handshake completed: %s", l.Target, firstLine(last.Error()))
	return l
}

// kexSSHDial is a TCP connection to an SSH server; a variable the tests
// replace with their own fake server.
var kexSSHDial = func(address string) (net.Conn, error) {
	return net.DialTimeout("tcp", address, kexTimeout)
}

// kexSSHLimit bounds the first packet read (RFC 4253 asks an
// implementation to take 35000 bytes).
const kexSSHLimit = 35000

// readKexinit reads an SSH server's version line and the key exchange
// methods and host key algorithms of its KEXINIT. The probe's own version
// line is sent first: OpenSSH sends its KEXINIT only once it has the
// client's.
func readKexinit(c net.Conn) (version string, kex, hostKeys []string, err error) {
	c.SetDeadline(time.Now().Add(kexTimeout))
	if _, err := io.WriteString(c, "SSH-2.0-lmice_kex_probe\r\n"); err != nil {
		return "", nil, nil, err
	}
	r := bufio.NewReaderSize(c, 4096)
	// Lines before the version line are allowed (RFC 4253 4.2).
	for i := 0; ; i++ {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", nil, nil, fmt.Errorf("no SSH version line: %v", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "SSH-") {
			version = line
			break
		}
		if i > 20 || len(line) > 255 {
			return "", nil, nil, errors.New("no SSH version line")
		}
	}
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return version, nil, nil, fmt.Errorf("no first packet: %v", err)
	}
	length := binary.BigEndian.Uint32(head[:4])
	padding := uint32(head[4])
	if length < 1+padding || length > kexSSHLimit {
		return version, nil, nil, fmt.Errorf("a first packet of %d bytes is no KEXINIT", length)
	}
	body := make([]byte, length-1)
	if _, err := io.ReadFull(r, body); err != nil {
		return version, nil, nil, fmt.Errorf("the first packet was cut short: %v", err)
	}
	payload := body[:len(body)-int(padding)]
	// byte SSH_MSG_KEXINIT (20), byte[16] cookie, name-list kex_algorithms,
	// name-list server_host_key_algorithms.
	if len(payload) < 21 || payload[0] != 20 {
		return version, nil, nil, errors.New("the first packet is no KEXINIT")
	}
	n := binary.BigEndian.Uint32(payload[17:21])
	if uint32(len(payload)-21) < n {
		return version, nil, nil, errors.New("the KEXINIT's list of methods is cut short")
	}
	kex = strings.Split(string(payload[21:21+n]), ",")
	rest := payload[21+n:]
	if len(rest) >= 4 {
		if m := binary.BigEndian.Uint32(rest[:4]); m > 0 && uint32(len(rest)-4) >= m {
			hostKeys = strings.Split(string(rest[4:4+m]), ",")
		}
	}
	return version, kex, hostKeys, nil
}

// sshKexVerdict judges the methods a server offers.
func sshKexVerdict(l KexLink, version string, kex []string) KexLink {
	l.Version, l.Offered = version, kex
	for _, m := range kex {
		if slices.Contains(sshPQKex, m) {
			l.Verdict, l.Group = kexPQ, m
			l.Detail = fmt.Sprintf("%s offers %s (%s)", l.Target, m, version)
			return l
		}
	}
	l.Verdict = kexClassical
	if len(kex) > 0 {
		l.Group = kex[0]
	}
	l.Detail = fmt.Sprintf("%s offers no post-quantum key exchange, first %s (%s)", l.Target, l.Group, version)
	return l
}

// probeSSH reads one SSH server's key exchange methods.
func probeSSH(l KexLink) KexLink {
	c, err := kexSSHDial(l.Target)
	if err != nil {
		l.Verdict, l.Detail = kexUnreachable, fmt.Sprintf("%s: %s", l.Target, firstLine(err.Error()))
		return l
	}
	defer c.Close()
	version, kex, hostKeys, err := readKexinit(c)
	if err != nil {
		l.Verdict, l.Version, l.Detail = kexUnreachable, version, fmt.Sprintf("%s: %s", l.Target, firstLine(err.Error()))
		return l
	}
	l.HostKeys = hostKeys
	return sshKexVerdict(l, version, kex)
}

// kexSSHConfig is what ssh -G prints for an SSH command's arguments: the
// options it would use, read from its settings with nothing connected. A
// variable the tests replace.
var kexSSHConfig = func(args []string) (string, error) {
	cmd := exec.Command("ssh", append([]string{"-G"}, args...)...)
	cmd.Stderr = io.Discard
	raw, err := cmd.Output()
	return string(raw), err
}

// sshAddress is the HOST:PORT an SSH command reaches, from ssh -G's
// answer; why not when it goes through a jump or a command.
func sshAddress(config string) (string, string) {
	values := map[string]string{}
	for _, line := range strings.Split(config, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok {
			values[strings.ToLower(k)] = strings.TrimSpace(v)
		}
	}
	if j := values["proxyjump"]; j != "" && j != "none" {
		return "", "it is reached through " + j + " (ProxyJump), which this probe does not dial through"
	}
	if c := values["proxycommand"]; c != "" && c != "none" {
		return "", "it is reached through a ProxyCommand, which this probe does not run"
	}
	host, port := values["hostname"], values["port"]
	if host == "" {
		return "", "ssh -G names no host name"
	}
	if port == "" {
		port = "22"
	}
	return net.JoinHostPort(host, port), ""
}

// kexOwnSource is the source of this machine's own SSH server, dialled on
// the loopback address: a refused connection there is no SSH server, so no
// link (none), not an unreachable one.
const kexOwnSource = "this machine's own SSH server"

// kexOwnSSHServer says whether this machine runs an SSH server lmice should
// dial, and why not when it does not. On lmice.exe: Windows' OpenSSH Server
// (the sshd service) installed and running; elsewhere the loopback dial
// tells. A variable the tests replace.
var kexOwnSSHServer = func() (bool, string) {
	if !platform.NativeWindows {
		return true, ""
	}
	cmd := exec.Command("sc.exe", "query", "sshd")
	hideWindow(cmd)
	out, err := cmd.Output()
	switch {
	case err != nil:
		return false, "no SSH server runs here by design (Windows' OpenSSH Server, the sshd service, is not installed), so there is no SSH link to it"
	case !strings.Contains(string(out), "RUNNING"):
		return false, "Windows' OpenSSH Server (the sshd service) is installed but not running, so there is no SSH link to it now"
	}
	return true, ""
}

// sshLinks are the SSH servers of the machines: each at the address its
// SSH command reaches; an offline one is unreachable at once.
func sshLinks(this string, machines []Machine) []KexLink {
	var out []KexLink
	for _, m := range machines {
		l := KexLink{Kind: "ssh", Device: m.ID, Source: "lmice fleet list"}
		switch {
		case m.Refused != "":
			continue
		case len(m.SSH) < 2 || strings.TrimSuffix(filepath.Base(m.SSH[0]), ".exe") != "ssh":
			if m.ID == this && len(m.SSH) == 0 {
				// This machine without an SSH command: its own server,
				// unless it runs none by design.
				if there, why := kexOwnSSHServer(); !there {
					l.Target, l.Verdict, l.Detail = m.ID, kexNone, m.ID+": "+why
					break
				}
				l.Target, l.Source = "127.0.0.1:22", kexOwnSource
				break
			}
			l.Target, l.Verdict, l.Detail = m.ID, kexNone, m.ID+": lmice reaches it without an SSH command of its own, so there is no SSH link to read"
		case m.Offline != "":
			l.Target, l.Verdict, l.Detail = m.ID, kexUnreachable, m.Offline
		default:
			config, err := kexSSHConfig(m.SSH[1:])
			address, why := sshAddress(config)
			switch {
			case err != nil:
				l.Target, l.Verdict, l.Detail = m.ID, kexUnreachable, "ssh -G did not read its settings: "+firstLine(err.Error())
			case address == "":
				l.Target, l.Verdict, l.Detail = m.ID, kexUnreachable, why
			default:
				l.Target = address
			}
		}
		out = append(out, l)
	}
	return out
}

// tlsTarget is HOST:PORT and the server name of an https address; false
// for anything else.
func tlsTarget(address string) (string, string, bool) {
	u, err := url.Parse(strings.TrimSpace(address))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return "", "", false
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(u.Hostname(), port), u.Hostname(), true
}

// kexTailnet is lmice tailnet's answer; a variable the tests replace.
var kexTailnet = func() ([]byte, error) { return lmiceJSON("tailnet") }

// tailnetNode is what this check reads of one of lmice tailnet's nodes.
type tailnetNode struct {
	Name    string   `json:"name"`
	Device  string   `json:"device"`
	Status  string   `json:"status"`
	Detail  string   `json:"detail"`
	Version string   `json:"version"`
	Serve   []string `json:"serve"`
}

// versionAtLeast: version (1.106.3, 1.106.3-t0123abc) is want or newer.
func versionAtLeast(version, want string) bool {
	parse := func(v string) []int {
		var out []int
		for _, part := range strings.Split(v, ".") {
			digits := part
			if i := strings.IndexFunc(part, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
				digits = part[:i]
			}
			n, err := strconv.Atoi(digits)
			if err != nil {
				break
			}
			out = append(out, n)
			if digits != part {
				break
			}
		}
		return out
	}
	have, need := parse(version), parse(want)
	if len(have) == 0 {
		return false
	}
	for i := range need {
		h := 0
		if i < len(have) {
			h = have[i]
		}
		if h != need[i] {
			return h > need[i]
		}
	}
	return true
}

// tailnetLinks are the fleet devices' Tailscale versions and the https
// addresses Tailscale Serve answers at (`https://HOST:PORT -> TARGET`).
func tailnetLinks(raw []byte) ([]KexLink, []KexLink, error) {
	var report struct {
		Nodes []tailnetNode `json:"nodes"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, nil, fmt.Errorf("lmice tailnet's answer was not read: %v", err)
	}
	var nodes, serve []KexLink
	for _, n := range report.Nodes {
		if n.Device == "" {
			continue // not the fleet's: lmice tailnet lists it, nothing here
		}
		l := KexLink{Kind: "tailscale", Device: n.Device, Target: n.Name, Source: "lmice tailnet", Version: n.Version}
		switch {
		case n.Version == "":
			l.Verdict, l.Detail = kexUnreachable, cmp.Or(n.Detail, "lmice tailnet read no version ("+n.Status+")")
		case versionAtLeast(n.Version, tailscalePQVersion):
			l.Verdict, l.Detail = kexPQ, fmt.Sprintf("Tailscale %s (post-quantum from %s)", n.Version, tailscalePQVersion)
		default:
			l.Verdict, l.Detail = kexClassical, fmt.Sprintf("Tailscale %s is older than %s, the first with a post-quantum key exchange", n.Version, tailscalePQVersion)
		}
		nodes = append(nodes, l)
		for _, s := range n.Serve {
			address, _, _ := strings.Cut(s, " ")
			serve = append(serve, KexLink{Kind: "tls", Device: n.Device, Target: address, Source: "tailscale serve"})
		}
	}
	return nodes, serve, nil
}

// kexVaultRecipients are vault.toml's backup recipient and each vault's
// public key, by where each is kept; a variable the tests replace.
var kexVaultRecipients = func() (map[string]string, error) {
	c, err := vault.ReadConfig()
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	if c.BackupRecipient != "" {
		out["vault.toml backup_recipient"] = c.BackupRecipient
	}
	for _, v := range c.Vaults {
		raw, err := os.ReadFile(filepath.Join(vault.KeyDir(), v+".pub"))
		if err == nil {
			out["vault "+v] = strings.TrimSpace(string(raw))
		}
	}
	return out, nil
}

// ageLink judges one age recipient: age1pq1... post-quantum, age1...
// X25519.
func ageLink(where, recipient string) KexLink {
	l := KexLink{Kind: "age", Target: where, Source: "lmice vault"}
	switch {
	case strings.HasPrefix(recipient, "age1pq1"):
		l.Verdict, l.Group, l.Detail = kexPQ, "ML-KEM-768 + X25519", where+" is a post-quantum age recipient (age1pq1...)"
	case strings.HasPrefix(recipient, "age1"):
		l.Verdict, l.Group, l.Detail = kexClassical, "X25519", where+" is an X25519 age recipient (age1...); age1pq1... is the post-quantum kind"
	default:
		l.Verdict, l.Detail = kexClassical, where+" is no age recipient lmice knows the kind of"
	}
	return l
}

// kexGUIAddresses are the GUI addresses lmice knows: each fleet's gui and
// vault.toml's.
var kexGUIAddresses = func() []string {
	var out []string
	if fleets, err := machineFleets(); err == nil {
		for _, f := range fleets {
			out = append(out, f.GUI)
		}
	}
	if c, err := vault.ReadConfig(); err == nil {
		out = append(out, c.GUI)
	}
	if l, err := loadFleetFile(); err == nil {
		out = append(out, l.File.Fleet.ForgejoURL)
	}
	return out
}

// hostDevice is the machine an https address names by its host's first
// label (DEVICE.DOMAIN, as lmice https and Tailscale name a device), ""
// when none does.
func hostDevice(address string, machines []Machine) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	label, _, _ := strings.Cut(strings.ToLower(u.Hostname()), ".")
	for _, m := range machines {
		if strings.ToLower(m.ID) == label {
			return m.ID
		}
	}
	return ""
}

// kexHTTPS are the https addresses of the services the devices'
// integrations report (lmice find's rows); a variable the tests replace.
var kexHTTPS = func(this string, machines []Machine) ([]KexLink, []string) {
	decls, err := fleetDeclarations()
	if err != nil {
		return nil, []string{"the fleet file was not read, so no service's address is tried: " + firstLine(err.Error())}
	}
	r := findIndex(machines, decls, readDeclarations(this, machines, decls))
	var out []KexLink
	for _, item := range r.Results {
		if item.Kind == "service" && strings.HasPrefix(item.URL, "https://") {
			out = append(out, KexLink{Kind: "tls", Device: item.Device, Target: item.URL, Source: "lmice find (" + item.ID + ")"})
		}
	}
	return out, r.Notes
}

// kexCollect is every link lmice knows, not yet probed (a link already
// judged, an offline device's, keeps its verdict).
func kexCollect(this string, asked, all []Machine) ([]KexLink, []string) {
	var links []KexLink
	var notes []string
	https, n := kexHTTPS(this, asked)
	links, notes = append(links, https...), append(notes, n...)
	for _, address := range kexGUIAddresses() {
		if strings.HasPrefix(address, "https://") {
			links = append(links, KexLink{Kind: "tls", Device: hostDevice(address, all), Target: address, Source: "the GUI or Forgejo address"})
		}
	}
	if raw, err := kexTailnet(); err != nil {
		notes = append(notes, "Tailscale was not read (lmice tailnet): "+firstLine(err.Error()))
	} else if nodes, serve, err := tailnetLinks(raw); err != nil {
		notes = append(notes, err.Error())
	} else {
		links = append(append(links, nodes...), serve...)
	}
	links = append(links, sshLinks(this, asked)...)
	hubs, n := kexWireGuard(this, asked)
	notes = append(notes, n...)
	links = append(links, wireguardLinks(this, all, hubs)...)
	remotes, n := kexGitRemotes(this)
	notes = append(notes, n...)
	links = append(links, gitLinks(remotes)...)
	age, n := ageLinks()
	links, notes = append(links, age...), append(notes, n...)
	links = append(links, userKeyLinks(this)...)
	return links, notes
}

// kexProbe probes every TLS, git and SSH link not yet judged, all at once,
// and turns each https address into HOST:PORT; the same HOST:PORT twice is
// tried once. Each SSH server that answered gives its host key's signature
// link.
func kexProbe(links []KexLink) []KexLink {
	var out []KexLink
	seen := map[string]bool{}
	for _, l := range links {
		if l.Kind == "tls" {
			address, _, ok := tlsTarget(l.Target)
			if !ok {
				continue
			}
			l.Target = address
		}
		if (l.Kind == "tls" || l.Kind == "git" || l.Kind == "ssh") && l.Verdict == "" {
			key := l.Kind + " " + l.Target
			if seen[key] {
				continue
			}
			seen[key] = true
		}
		out = append(out, l)
	}
	var wg sync.WaitGroup
	for i := range out {
		if out[i].Verdict != "" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch out[i].Kind {
			case "tls", "git":
				host, _, _ := net.SplitHostPort(out[i].Target)
				out[i] = probeTLS(out[i], host)
			case "ssh":
				out[i] = probeSSH(out[i])
				if out[i].Source == kexOwnSource && out[i].Verdict == kexUnreachable && strings.Contains(out[i].Detail, "refused") {
					// Nothing listens on this machine's own port 22: no
					// SSH server here, so no link.
					out[i].Verdict = kexNone
					out[i].Detail = out[i].Target + " refuses the connection: no SSH server runs on this machine, so there is no SSH link to it"
				}
			}
		}()
	}
	wg.Wait()
	return append(out, hostKeyLinks(out)...)
}

// kexJudge gives each link that needs the owner its severity and a fix
// where its source gave none: a classical or plain link is warn (a vault
// copied off this machine is critical, set where it is read), a classical
// signature info.
func kexJudge(links []KexLink) {
	for i := range links {
		l := &links[i]
		switch l.Verdict {
		case kexSignature:
			l.Severity = "info"
			continue
		case kexClassical, kexPlain:
		default:
			l.Severity, l.Fix = "", ""
			continue
		}
		if l.Severity == "" {
			l.Severity = "warn"
		}
		if l.Fix != "" {
			continue
		}
		switch {
		case l.Verdict == kexPlain:
			l.Fix = "serve it over TLS (lmice https makes the site)"
		case l.Kind == "tls":
			l.Fix = "update the server or its proxy to a TLS library that offers X25519MLKEM768 (Go 1.24 and later does by default; docs/reference/post-quantum.md)"
		case l.Kind == "ssh":
			l.Fix = "update OpenSSH on " + cmp.Or(l.Device, l.Target) + " (9.0 offers sntrup761x25519-sha512, 10.0 mlkem768x25519-sha256 first; on Windows, Win32-OpenSSH 10.0 Preview or later)"
		case l.Kind == "tailscale":
			l.Fix = "update Tailscale on " + l.Device + " to " + tailscalePQVersion + " or later (both ends of a link need it)"
		}
	}
}

// kexSummary fills the counts and the summary line.
func kexSummary(r *KexReport) {
	r.Counts = map[string]int{}
	for _, v := range kexVerdicts {
		r.Counts[v] = 0
	}
	for _, l := range r.Links {
		r.Counts[l.Verdict]++
	}
	links := len(r.Links) - r.Counts[kexSignature]
	r.Detail = fmt.Sprintf("%d links from %s: %d post-quantum, %d classical, %d plain, %d unreachable",
		links, r.From, r.Counts[kexPQ], r.Counts[kexClassical], r.Counts[kexPlain], r.Counts[kexUnreachable])
	if n := r.Counts[kexUnknown]; n > 0 {
		r.Detail += fmt.Sprintf(", %d unknown", n)
	}
	if n := r.Counts[kexNone]; n > 0 {
		r.Detail += fmt.Sprintf(", %d with no link", n)
	}
	if r.Counts[kexClassical]+r.Counts[kexPlain] == 0 && r.Counts[kexPQ] > 0 {
		r.Detail += "; every link that answered is post-quantum"
	}
	critical := 0
	for _, l := range r.Links {
		if l.Severity == "critical" {
			critical++
		}
	}
	if critical > 0 {
		r.Detail += fmt.Sprintf("; %d critical", critical)
	}
	if n := r.Counts[kexSignature]; n > 0 {
		r.Detail += fmt.Sprintf("; %d signature key(s), classical as every one is today (info)", n)
	}
}

// kexOrder sorts the links by kind, then device, then target.
func kexOrder(links []KexLink) {
	rank := map[string]int{"tls": 0, "ssh": 1, "tailscale": 2, "wireguard": 3, "git": 4, "age": 5, "signature": 6}
	sort.SliceStable(links, func(i, j int) bool {
		a, b := links[i], links[j]
		if rank[a.Kind] != rank[b.Kind] {
			return rank[a.Kind] < rank[b.Kind]
		}
		if a.Device != b.Device {
			return a.Device < b.Device
		}
		return a.Target < b.Target
	})
}

// textKex is the answer for a person: one line per link (its fix under a
// link that needs one), then the notes and the summary.
func textKex(r KexReport) string {
	var b strings.Builder
	for _, l := range r.Links {
		device := l.Device
		if device == "" {
			device = "-"
		}
		verdict := l.Verdict
		if l.Severity == "critical" {
			verdict += "!"
		}
		fmt.Fprintf(&b, "%-11s %-9s %-12s %s\n", verdict, l.Kind, device, l.Detail)
		if l.Fix != "" && (l.Severity == "critical" || l.Severity == "warn") {
			fmt.Fprintf(&b, "%-34s fix: %s\n", "", l.Fix)
		}
	}
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "note: %s\n", n)
	}
	b.WriteString(r.Detail + "\n")
	return b.String()
}

// kexReport reads every link and judges it.
func kexReport(opts cli.Options) (KexReport, error) {
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return KexReport{}, err
	}
	// -d D: only those machines are asked for their services and dialled
	// over SSH; the links of every other source are kept by their device.
	asked := machines
	if len(opts.Devices) > 0 {
		asked = nil
		for _, d := range opts.Devices {
			m, err := findMachine(machines, d)
			if err != nil {
				return KexReport{}, cli.UsageError(err.Error())
			}
			asked = append(asked, m)
		}
	}
	links, notes := kexCollect(this, asked, machines)
	if len(opts.Devices) > 0 {
		kept := links[:0]
		for _, l := range links {
			if slices.Contains(opts.Devices, l.Device) {
				kept = append(kept, l)
			}
		}
		links = kept
	}
	r := KexReport{Schema: kexSchema, From: this, Links: kexProbe(links), Notes: notes}
	if r.Links == nil {
		r.Links = []KexLink{}
	}
	if r.Notes == nil {
		r.Notes = []string{}
	}
	kexJudge(r.Links)
	kexOrder(r.Links)
	kexSummary(&r)
	return r, nil
}

// kexExit is exit 4 when a link is classical or plain; unknown, none and
// classical signatures never count.
func kexExit(r KexReport) error {
	if r.Counts[kexClassical]+r.Counts[kexPlain] > 0 {
		return cli.ErrFound
	}
	return nil
}

// runPortsKex is lmice ports kex [daily] [-d D]: exit 4 when a link is
// classical or plain.
func runPortsKex(opts cli.Options, daily bool, out io.Writer) error {
	var r KexReport
	var err error
	if daily {
		if len(opts.Devices) > 0 || opts.Config != "" {
			return cli.UsageError("lmice ports kex daily keeps one answer for this machine's whole view: without -d or --config")
		}
		r, err = kexDaily(opts, time.Now())
	} else {
		r, err = kexReport(opts)
	}
	if err != nil {
		return err
	}
	if opts.JSON {
		err = cli.WriteJSON(out, r)
	} else {
		_, err = io.WriteString(out, textKex(r))
	}
	if err != nil {
		return err
	}
	return kexExit(r)
}
