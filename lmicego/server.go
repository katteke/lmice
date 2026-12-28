package main

// lmice server: a Linux server set up safely, read first, changed on a yes.
//
//	lmice server [-d D]... [--fleet] [--private IFACE] [-o json]
//	lmice server setup [-d D] [--admin NAME] [--root-login no|forced-commands-only] [--step NAME]... [--private IFACE] [--network CIDR] [--port N] [--why TEXT] [-y|-n]
//	lmice server members [add NAME --key KEY|--phone [--admin] | remove NAME] [-d D] (serverwg.go)
//	lmice server site [--key KEY --hub KEY ...] [-y] (a company site's own end, serversite.go)
//
// The private network is Tailscale's (tailscale0) or, for a server without
// Tailscale, the server's own WireGuard network (--private lmice0: the
// wireguard step makes the server its hub, serverwg.go). Without --private
// the server says which: tailscale0 when it is there, else lmice0 when its
// file is.
//
// One read per server says, step by step, what is safe already and what
// setup would do: an account other than root that logs in with a key and
// has sudo (admin), SSH with keys only (keys-only, lmice ssh keys-only's
// drop-in) and without root (root-login), a firewall that lets SSH in over
// the private network only (firewall: ufw, incoming denied, the provider's
// console the way back in), security updates on their own (updates:
// unattended-upgrades) and Docker's safe defaults (docker: live-restore,
// capped logs). It also warns about what it does not change: a container
// published on every address (Docker's rules pass ufw) and a waiting
// restart. Every change keeps the file it replaces as .bak-DATE, is checked
// and is recorded as a tweak. --root-login forced-commands-only lets root
// log in only to run its keys' forced commands (a backup pulled as root
// through a command= key), in place of no; without it both count as safe.
// --step NAME runs that step alone (again for more), the others left as
// they are. Linux with apt (Debian, Ubuntu); a server from
// the server list or a device, or this machine without -d.
//
// It extends lmice ssh keys-only (ssh.go, the same drop-in and checks) and
// reads the machines lmice servers reads; lmice org, harden and servers are
// Rust (ADR 0102) and not in lmice's Go part, which a Windows PC runs alone.

import (
	"bytes"
	"cmp"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/probe"
	"linuxmice/lmicego/lmiceroot"
)

//go:embed server-setup.sh
var serverSetupScript string

const serverSchema = "linuxmice.server.v1"

// serverPrivate is the private network's interface unless --private names
// another: lmice's devices meet on Tailscale's.
const serverPrivate = "tailscale0"

// The settings setup gives Docker: containers live through a restart of
// Docker itself, and the json-file logs are capped.
const (
	serverLogSize  = "10m"
	serverLogFiles = "3"
)

var (
	serverIface = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)
	// serverRule: a ufw rule setup may hand ufw delete, word by word.
	serverRule    = regexp.MustCompile(`^ufw (allow|limit) [A-Za-z0-9 ./:_-]+$`)
	serverAccount = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// ServerStep is one step of a server's setup: ok (nothing to do), todo
// (setup does it: Fix says how), blocked (setup cannot yet: Fix says what
// first) or warn (setup leaves it: Fix says what a person does).
type ServerStep struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

// ServerReport is one machine's answer.
type ServerReport struct {
	Schema string `json:"schema_version"`
	Device string `json:"device"`
	// Status: ok, unsupported (not Linux with apt, or no root), unreachable,
	// refused, error.
	Status  string `json:"status"`
	Detail  string `json:"detail,omitempty"`
	OS      string `json:"os,omitempty"`
	As      string `json:"as,omitempty"`
	Private string `json:"private"`
	// Members: how many the server's own WireGuard network has (lmice
	// server members lists them).
	Members int `json:"members,omitempty"`
	// Head: --head, the fleet's head's account this read judged.
	Head  string       `json:"head,omitempty"`
	Steps []ServerStep `json:"steps"`
	// Done: what setup did (the steps it ran, the tweaks it recorded).
	Done []string `json:"done,omitempty"`
	// Next: the step that comes next by hand, after setup made the admin
	// account: logging lmice in as it.
	Next string `json:"next,omitempty"`
	// headArgs: the head step's other options as given (--head-key,
	// --restart, --backup-to), so the next-step line repeats them.
	headArgs string
}

// serverFacts is what server-setup.sh's check says.
type serverFacts struct {
	as, os          string
	uid0, root, apt bool
	// local: lmice runs on the server itself (no SSH login).
	local bool
	// reach: the last word of the SSH command lmice reaches it with (a
	// server's alias, a device's USER@HOST); server: it is a server of
	// the server list, reached through that alias.
	reach              string
	server             bool
	via                string
	private            string
	privateAddrs       []string
	admins             map[string]int
	ufw, ufwDefault    string
	ufwRules           []string
	upgrades           string
	upgradesSecurity   bool
	reboot             string
	docker, dockerLive string
	dockerJSON         []byte
	dockerJSONSet      bool
	dockerJSONErr      string
	// dockerPorts: each container's NAME|PORTS that publishes a port (any
	// address; dockerPublished picks the ones beyond loopback); dockerUser:
	// Docker's DOCKER-USER chain, "jump" when it sends to lmice-docker,
	// "chain" when it does not, "none" when there is none.
	dockerPorts []string
	dockerUser  string
	// dockerFirewall: the firewall backend docker info names (Docker 28.2
	// and later; empty before); dockerFlag: "nftables" when the running
	// dockerd was started with --firewall-backend nftables.
	dockerFirewall, dockerFlag string
	// ufwIPv6: /etc/default/ufw's IPV6 (no: ufw filters IPv4 only).
	ufwIPv6 string
	// Each container's NAME|LOG DRIVER|MAX-SIZE, when they were read.
	dockerLogsRead bool
	// What lmice harden reads (ADR 0101): hardenOptions on, off or no-nft
	// (empty: not read); hardenFragments on or off, the IPv6 fragments
	// table; hardenBoot what systemctl says of lmice-harden.service; mptcp
	// 0, 1 or absent; sctp blocked, loadable, loaded, builtin or absent.
	hardenOptions, hardenFragments, hardenBoot, mptcp, sctp string
	dockerLogs                                              []string
	privateMissing                                          bool
	privateAccept                                           bool
	tailscalePort                                           bool
	publicIf                                                []string
	// sshPorts: the ports sshd listens on (lmice ssh's read; 22, sshd's
	// own default, when none was read).
	sshPorts []int
	// account: the --admin account when it exists already, "UID|SHELL".
	account string
	// The server's own node in Tailscale: its tags and when its key expires
	// (RFC 3339; empty when it does not).
	tailscaleRead   bool
	tailscaleTags   []string
	tailscaleExpiry string
	// sshFrom: the address lmice's SSH connection came from; ufwRouted:
	// ufw's default for routed traffic.
	sshFrom   string
	ufwRouted string
	// wgWanted: --network or --port asked for the server's own WireGuard
	// network on an interface that is not here yet (serverOpts.wg).
	wgWanted bool
	// hub: the server's own WireGuard network, when private is not
	// Tailscale (serverwg.go).
	hub serverHub
	// head: the head step's facts, with --head (serverhead.go).
	head headFacts
}

func parseServerFacts(raw string) serverFacts {
	f := serverFacts{admins: map[string]int{}}
	var conf, live []string
	var now int64
	for _, kv := range probe.Lines(raw) {
		key, value := kv.Key, kv.Value
		switch key {
		case "as":
			f.as = value
		case "uid":
			f.uid0 = value == "0"
		case "root":
			f.root = value == "yes" || value == "snapshot"
		case "os":
			parts := strings.SplitN(value, "|", 3)
			f.os = parts[len(parts)-1]
			if f.os == "" {
				f.os = parts[0]
			}
		case "apt":
			f.apt = value == "yes"
		case "ssh_via":
			f.via = value
		case "private":
			name, addrs, _ := strings.Cut(value, "|")
			f.private = name
			if addrs == "missing" {
				f.privateMissing = true
			} else {
				f.privateAddrs = strings.Fields(addrs)
			}
		case "private_accept":
			f.privateAccept = value == "yes"
		case "tailscale_port":
			f.tailscalePort = value == "open"
		case "public_if":
			f.publicIf = strings.Fields(value)
		case "admin":
			name, keys, _ := strings.Cut(value, "|")
			n := 0
			fmt.Sscan(keys, &n)
			f.admins[name] = n
		case "ufw":
			f.ufw = value
		case "ufw_default":
			f.ufwDefault = value
		case "ufw_rule":
			f.ufwRules = append(f.ufwRules, value)
		case "upgrades":
			f.upgrades = value
		case "harden_options":
			f.hardenOptions = value
		case "harden_fragments":
			f.hardenFragments = value
		case "harden_boot":
			f.hardenBoot = value
		case "mptcp":
			f.mptcp = value
		case "sctp":
			f.sctp = value
		case "upgrades_security":
			f.upgradesSecurity = value == "yes"
		case "reboot":
			f.reboot = value
		case "docker":
			f.docker = value
		case "docker_live":
			f.dockerLive = value
		case "docker_ports":
			f.dockerPorts = append(f.dockerPorts, value)
		case "docker_user":
			f.dockerUser = value
		case "docker_fw":
			f.dockerFirewall = value
		case "docker_flag":
			f.dockerFlag = value
		case "ufw_ipv6":
			f.ufwIPv6 = value
		case "docker_logs_read":
			f.dockerLogsRead = value == "yes"
		case "docker_log":
			f.dockerLogs = append(f.dockerLogs, value)
		case "account":
			f.account = value
		case "tailscale_json":
			var st struct {
				Self struct {
					Tags      []string
					KeyExpiry *string
				}
			}
			if b, err := base64.StdEncoding.DecodeString(value); err == nil && json.Unmarshal(b, &st) == nil {
				f.tailscaleRead, f.tailscaleTags = true, st.Self.Tags
				if st.Self.KeyExpiry != nil {
					f.tailscaleExpiry = *st.Self.KeyExpiry
				}
			}
		case "docker_json":
			f.dockerJSONSet = true
			b, err := base64.StdEncoding.DecodeString(value)
			if err != nil {
				f.dockerJSONErr = "its read could not be decoded"
			}
			f.dockerJSON = b
		case "ssh_from":
			f.sshFrom = value
		case "ufw_routed":
			f.ufwRouted = value
		case "wg_conf":
			conf = append(conf, value)
		case "wg_live":
			live = append(live, value)
		case "now":
			now, _ = strconv.ParseInt(value, 10, 64)
		}
	}
	hub := parseHubConf(conf)
	var psks []string
	for _, kv := range probe.LinesWithBareKeys(raw) {
		key, value := kv.Key, kv.Value
		switch key {
		case "wg_file":
			hub.file = true
		case "wg_list":
			// The members list, read without root (setup's head step).
			hub.file, hub.list = true, value
		case "wg_secret":
			hub.secret = true
		case "wg_psk":
			psks = append(psks, value)
		case "wg_tools":
			hub.tools = true
		case "wg_up":
			hub.up = true
		case "wg_unit":
			hub.unit = value
		case "wg_sum":
			hub.sum = value
		case "wg_pub":
			if validWGKey(value) {
				hub.publicKey = value
			}
		case "public_addr":
			hub.publicAddr = value
		case "ip_forward":
			hub.ipForward = value
		case "wg_rules":
			hub.rules = append(hub.rules, value)
		case "wg_rules_live":
			hub.rulesLive, _ = strconv.Atoi(value)
		case "wg_fwd_jump":
			hub.fwdJump = value == "yes"
		case "wg_out_jump":
			hub.outJump = value == "yes"
		case "wg_head":
			if serverAccount.MatchString(value) && value != "root" {
				hub.head = value
			}
		case "wg_head_key":
			if serverSSHKey.MatchString(value) {
				hub.headKey = value
			}
		case "conntrack":
			hub.conntrack = value == "yes"
		case "net4":
			cidr, dev, _ := strings.Cut(value, "|")
			if !strings.Contains(cidr, "/") {
				cidr += "/32"
			}
			if p, err := netip.ParsePrefix(cidr); err == nil && p.Addr().Is4() {
				hub.localNets = append(hub.localNets, serverNet{p.Masked(), dev})
			}
		}
	}
	hub.withLive(live, now)
	if hub.list == "" {
		// Read with root, from the hub's file; the members list read
		// without root holds no keys, only its own Preshared line per peer
		// (parseHubConf), absent in a list written before it.
		for i := range hub.members {
			has := slices.Contains(psks, hub.members[i].PublicKey)
			hub.members[i].PresharedKey = &has
		}
	}
	f.hub = hub
	return f
}

// ports: sshd's ports, 22 when none was read.
func (f serverFacts) ports() []int {
	if len(f.sshPorts) == 0 {
		return []int{22}
	}
	return f.sshPorts
}

// sshWords are the ways a ufw rule names SSH's port alone: each port, with
// /tcp, and ufw's names for 22.
func (f serverFacts) sshWords() []string {
	var words []string
	for _, p := range f.ports() {
		words = append(words, strconv.Itoa(p), strconv.Itoa(p)+"/tcp")
		if p == 22 {
			words = append(words, "ssh", "ssh/tcp", "OpenSSH")
		}
	}
	return words
}

// publicSSH are the firewall rules that let SSH in from anywhere: an allow
// or limit for SSH's port (sshd's own, ssh or OpenSSH for 22) from any address, on no interface or
// on one a default route leaves by. A rule for one network (from
// 192.168.1.0/24, an office's address) or another interface (a second
// tunnel) is someone's choice and stays.
func (f serverFacts) publicSSH() []string {
	var out []string
	for _, line := range f.ufwRules {
		rule, _, _ := strings.Cut(line, " comment ")
		words := strings.Fields(rule)
		if len(words) < 3 || words[0] != "ufw" || (words[1] != "allow" && words[1] != "limit") {
			continue
		}
		ssh, open := false, true
		named := f.sshWords()
		for i, w := range words {
			switch {
			case slices.Contains(named, w):
				ssh = true
			case w == "on" && i+1 < len(words) && words[i-1] == "in":
				open = open && words[i+1] != f.private && slices.Contains(f.publicIf, words[i+1])
			case w == "from" && i+1 < len(words):
				open = open && slices.Contains([]string{"any", "0.0.0.0/0", "::/0"}, words[i+1])
			}
		}
		if ssh && open {
			out = append(out, rule)
		}
	}
	return out
}

// keptSSH are the other rules that let SSH in: for one network or another
// interface, someone's choice, named so a person sees them.
func (f serverFacts) keptSSH() []string {
	public := f.publicSSH()
	var out []string
	for _, line := range f.ufwRules {
		rule, _, _ := strings.Cut(line, " comment ")
		padded := " " + rule + " "
		if slices.Contains(public, rule) || strings.Contains(padded, " in on "+f.private+" ") || (!strings.HasPrefix(rule, "ufw allow ") && !strings.HasPrefix(rule, "ufw limit ")) {
			continue
		}
		for _, w := range f.sshWords() {
			if strings.Contains(padded, " "+w+" ") {
				out = append(out, strings.TrimPrefix(rule, "ufw "))
				break
			}
		}
	}
	return out
}

// privateSSH: SSH comes in on the private network's interface, by a ufw
// rule or a rule that accepts everything on it (Tailscale's own chain).
func (f serverFacts) privateSSH() bool {
	if f.privateAccept {
		return true
	}
	for _, line := range f.ufwRules {
		padded := " " + line + " "
		if !strings.HasPrefix(line, "ufw allow ") || !strings.Contains(padded, " in on "+f.private+" ") {
			continue
		}
		for _, p := range f.ports() {
			if strings.Contains(padded, fmt.Sprintf(" port %d ", p)) || strings.Contains(padded, fmt.Sprintf(" %d/tcp ", p)) {
				return true
			}
		}
	}
	return false
}

// broadOpen are the rules that let anyone in from anywhere on more than
// SSH's port alone: every port (a rule that names none), or a list or range
// that holds SSH's. Setup leaves them, since they may serve something else;
// a person looks.
func (f serverFacts) broadOpen() []string {
	var out []string
	for _, line := range f.ufwRules {
		rule, _, _ := strings.Cut(line, " comment ")
		words := strings.Fields(rule)
		if len(words) < 3 || words[0] != "ufw" || (words[1] != "allow" && words[1] != "limit") {
			continue
		}
		open, spec, full := true, "", false
		for i, w := range words[2:] {
			i += 2
			switch w {
			case "in", "on", "from", "to", "proto", "port":
				full = true
			case "out", "route":
				open = false
			}
			switch {
			case w == "on" && words[i-1] == "in" && i+1 < len(words):
				open = open && words[i+1] != f.private && slices.Contains(f.publicIf, words[i+1])
			case w == "from" && i+1 < len(words):
				open = open && slices.Contains([]string{"any", "0.0.0.0/0", "::/0"}, words[i+1])
			case w == "port" && i+1 < len(words):
				spec = words[i+1]
			}
		}
		if !full {
			spec = words[2]
		}
		if open && (spec == "" || (strings.ContainsAny(spec, ",:") && holdsPort(spec, f.ports()))) {
			out = append(out, strings.TrimPrefix(rule, "ufw "))
		}
	}
	return out
}

// holdsPort: a ufw port list or range (22,443/tcp, 1000:3000) holds one of
// ports.
func holdsPort(spec string, ports []int) bool {
	spec, _, _ = strings.Cut(spec, "/")
	for _, part := range strings.Split(spec, ",") {
		lo, hi, isRange := strings.Cut(part, ":")
		a, err := strconv.Atoi(lo)
		if err != nil {
			continue
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil {
				continue
			}
		}
		for _, p := range ports {
			if p >= a && p <= b {
				return true
			}
		}
	}
	return false
}

// keyedAdmins are the accounts other than root with sudo and a key, sorted.
func (f serverFacts) keyedAdmins() []string {
	var names []string
	for name, keys := range f.admins {
		if keys > 0 {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// containersCapLogs says every container's log is capped by itself: a
// json-file log with a max-size, or a driver that keeps no growing file of
// Docker's (local rotates by default; journald, syslog and none hand the
// lines on). False when they were not read or there are none.
func (f serverFacts) containersCapLogs() bool {
	if !f.dockerLogsRead || len(f.dockerLogs) == 0 {
		return false
	}
	for _, line := range f.dockerLogs {
		parts := strings.SplitN(line, "|", 3)
		if len(parts) != 3 {
			return false
		}
		switch parts[1] {
		case "local", "journald", "syslog", "none":
		case "json-file":
			if parts[2] == "" || parts[2] == "<no value>" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// dockerNFTables says where Docker's nftables firewall backend is set, ""
// when it is not: that backend has no DOCKER-USER chain, so the hub's
// lmice-docker rules are not in its path.
func (f serverFacts) dockerNFTables() string {
	switch {
	case f.dockerFirewall == "nftables":
		return "docker info names the nftables firewall backend"
	case f.dockerFlag == "nftables":
		return "dockerd runs with --firewall-backend nftables"
	}
	var conf struct {
		Backend string `json:"firewall-backend"`
	}
	if json.Unmarshal(f.dockerJSON, &conf) == nil && conf.Backend == "nftables" {
		return `/etc/docker/daemon.json sets "firewall-backend": "nftables"`
	}
	return ""
}

// mergedDockerJSON is daemon.json with setup's settings added to what is
// there: live-restore on, and for the json-file or local log driver a size
// and file cap unless one is set. Added names what was missing.
func mergedDockerJSON(old []byte) (merged []byte, added []string, err error) {
	conf := map[string]any{}
	if len(bytes.TrimSpace(old)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(old))
		dec.UseNumber()
		if err := dec.Decode(&conf); err != nil {
			return nil, nil, fmt.Errorf("/etc/docker/daemon.json is not valid JSON (%v): fix it by hand first", err)
		}
	}
	if v, _ := conf["live-restore"].(bool); !v {
		conf["live-restore"] = true
		added = append(added, "live-restore")
	}
	driver, _ := conf["log-driver"].(string)
	if driver == "" || driver == "json-file" || driver == "local" {
		opts, _ := conf["log-opts"].(map[string]any)
		if opts == nil {
			opts = map[string]any{}
		}
		for key, value := range map[string]string{"max-size": serverLogSize, "max-file": serverLogFiles} {
			if _, ok := opts[key]; !ok {
				opts[key] = value
				added = append(added, "log "+key)
			}
		}
		conf["log-opts"] = opts
	}
	slices.Sort(added)
	merged, err = json.MarshalIndent(conf, "", "  ")
	return append(merged, '\n'), added, err
}

// serverReasons are why setup makes each change: the tweak's reason unless
// --why gives the person's own.
var serverReasons = map[string]string{
	"admin":       "root login can go off only once another account logs in with a key and has sudo",
	"keys-only":   "a password can be guessed or reused, a key cannot",
	"root-login":  "root is the account every scanner tries; an account with sudo logs in instead",
	"firewall":    "nothing on the server answers the internet: SSH only over the private network; without it the way back in is the provider's rescue system, since setup leaves no account with a password for a console",
	"updates":     "security fixes land without waiting for a person",
	"docker":      "containers live through a restart of Docker itself, and their logs cannot fill the disk",
	"harden":      "kernel code nothing here uses cannot be reached: TCP with IPv4 options (CVE-2026-98432), IPv6 fragments before connection tracking (CVE-2026-139281), multipath TCP, SCTP (nginx2root's way to root)",
	"wireguard":   "a private network of the server's own, without an outside service: SSH and the services answer only over it",
	"head-watch":  "a change to who may log in or become root that lmice did not make is raised at once, so the owner is never locked out unseen",
	"head-backup": "the head's backup is readable only by the owner, who pulls it; the VPS never holds a key to it",
	// The head step's other parts (serverhead.go).
	"head-account": "the head runs 24/7 and is what an attacker reaches first; in an account of its own without sudo or docker, a head taken over cannot lock the owner out",
	"head-keys":    "who may log in is root's to decide: an account that writes its own authorized_keys could let anyone in as itself",
	"head-probe":   "the head reads what only root may read through a sandboxed root service with a fixed list of reads, never through sudo",
	"head-polkit":  "the head restarts the units it names without root, and nothing else",
	"head-members": "the head and micedale know which member holds a WireGuard address without reading the hub's file, which holds its key",
	"head-lmice":   "the head runs Attention, the timers and the GUI by itself, with nobody logged in",
	"head-sudo":    "whatever runs as the owner's account without their password is not root: lmice on the head never holds root",
}

// serverJudge turns a server's facts and SSH read into its steps; ssh is
// keysOnlyReady's answer (host, plan, done, err) and root the no-root-login
// drop-in's plan (or why not); admin is --admin.
type serverSSH struct {
	host     SSHServer
	keysPlan keysOnlyPlan
	keysDone bool
	keysErr  error
	rootPlan keysOnlyPlan
	rootErr  error
	readErr  error
	// akfPlan: the head step's AuthorizedKeysFile drop-in (serverhead.go).
	akfPlan keysOnlyPlan
	akfErr  error
}

// handOver is the step that logs lmice in as admin in place of root, by
// where lmice's way in is written: a server's alias is the owner's
// ~/.ssh/config (lmice never writes it), a USER@HOST the server list's or
// the fleet file's own line. admin already has root's keys.
func (f serverFacts) handOver(device, admin, setup string) string {
	where := fmt.Sprintf("in ~/.ssh/config, under Host %s (the alias lmice reaches %s through), set User %s", f.reach, device, admin)
	if _, host, ok := strings.Cut(f.reach, "@"); ok {
		file := "the fleet file's ssh for " + device
		if f.server {
			file = "the server list's ssh for " + device + " (attention.toml's [[server]])"
		}
		where = fmt.Sprintf("in %s, make %s %s@%s", file, f.reach, admin, host)
	}
	if f.reach == "" {
		where = "point lmice's SSH login for " + device + " at " + admin
	}
	return fmt.Sprintf("log lmice in as %s, which has root's keys: %s; once lmice fleet exec %s -- id -un answers %s, %s -y turns root login off", admin, where, device, admin, setup)
}

func serverJudge(device string, f serverFacts, ssh serverSSH, o serverOpts) []ServerStep {
	j := &serverJudging{device: device, f: f, ssh: ssh, o: o, admins: f.keyedAdmins(), wg: f.wgMode()}
	j.setup = "lmice server setup -d " + device
	if j.wg && !f.hub.file {
		j.setup += " --private " + f.private
	}
	if o.rootLogin != "" {
		j.setup += " --root-login " + o.rootLogin
	}
	// Each part adds the steps it is named after, in the order they are shown.
	for _, judge := range []func(){
		j.admin,
		j.login, // keys-only and root-login
		j.wireguard,
		j.firewall,
		j.privateNetwork,
		j.updates,
		j.harden,
		j.docker,
		j.dockerPorts,
		j.restart,
		j.head,
	} {
		judge()
	}
	return j.steps
}

// serverJudging is one serverJudge run: what its parts read, and the steps
// so far. setup is the lmice server setup line a fix names, admins the
// accounts other than root with sudo and a key, wg whether the private
// network is the server's own WireGuard network rather than Tailscale's.
type serverJudging struct {
	device string
	f      serverFacts
	ssh    serverSSH
	o      serverOpts
	setup  string
	admins []string
	wg     bool
	steps  []ServerStep
}

func (j *serverJudging) add(name, state, detail, fix string) {
	j.steps = append(j.steps, ServerStep{Name: name, State: state, Detail: detail, Fix: fix})
}

// admin: an account other than root with sudo and a key, and lmice logged
// in as it.
func (j *serverJudging) admin() {
	f, device, admin, admins, setup, add := j.f, j.device, j.o.admin, j.admins, j.setup, j.add
	switch {
	case !f.uid0:
		add("admin", "ok", fmt.Sprintf("lmice logs in as %s, who has sudo", f.as), "")
	case len(admins) > 0 && f.local:
		add("admin", "ok", fmt.Sprintf("%s has sudo and a key (lmice runs as root here, on the server itself)", strings.Join(admins, ", ")), "")
	case len(admins) > 0:
		add("admin", "warn", fmt.Sprintf("%s has sudo and a key, but lmice logs in as root", strings.Join(admins, ", ")), f.handOver(device, admins[0], setup))
	case admin != "" && f.account != "":
		uid, shell, _ := strings.Cut(f.account, "|")
		if n, err := strconv.Atoi(uid); err != nil || n < 1000 || strings.HasSuffix(shell, "/nologin") || strings.HasSuffix(shell, "/false") {
			add("admin", "blocked", fmt.Sprintf("%s is a system account (uid %s, shell %s), not a person's: sudo and root's keys there would make whatever runs as it root", admin, uid, shell), setup+" --admin NAME -y with a new name, or a person's own account")
		} else {
			add("admin", "todo", "no account other than root has sudo and a key; lmice logs in as root", fmt.Sprintf("give the existing account %s (uid %s) sudo without a password (/etc/sudoers.d/90-lmice-%s, checked with visudo), the journal (group systemd-journal) and, when it has no keys, root's keys; then lmice is logged in as %s, the step the run prints", admin, uid, admin, admin))
		}
	case admin != "":
		add("admin", "todo", "no account other than root has sudo and a key; lmice logs in as root", fmt.Sprintf("add the account %s: sudo without a password (/etc/sudoers.d/90-lmice-%s, checked with visudo), the journal (group systemd-journal), root's keys, no password; then lmice is logged in as %s, the step the run prints", admin, admin, admin))
	case f.local:
		// A new server as its provider hands it over: root alone.
		add("admin", "blocked", "a new server: no account other than root has sudo and a key yet, and lmice runs as root here", "make your own account and install lmice as it: the install line run as root with --admin NAME (curl -fsSL SITE/install.sh | sh -s -- --admin NAME, SITE your install site, see lmice tools installer), which makes it as this step would; then log in as NAME and run lmice server there")
	default:
		add("admin", "blocked", "no account other than root has sudo and a key; lmice logs in as root", setup+" --admin NAME -y adds one with root's keys")
	}
}

// login: keys-only and root-login, from lmice ssh's read.
func (j *serverJudging) login() {
	f, ssh, o, device, add := j.f, j.ssh, j.o, j.device, j.add
	if ssh.readErr != nil {
		add("keys-only", "blocked", ssh.readErr.Error(), "lmice ssh -d "+device)
		add("root-login", "blocked", ssh.readErr.Error(), "lmice ssh -d "+device)
		return
	}
	switch {
	case ssh.keysErr != nil:
		add("keys-only", "blocked", strings.TrimPrefix(ssh.keysErr.Error(), device+": "), "lmice ssh -d "+device+" lists who logs in by password")
	case ssh.keysDone:
		add("keys-only", "ok", "sshd takes keys only: "+settingText("PasswordAuthentication", ssh.host.Password), "")
	default:
		add("keys-only", "todo", "sshd takes passwords ("+settingText("PasswordAuthentication", ssh.host.Password)+", "+settingText("KbdInteractiveAuthentication", ssh.host.Keyboard)+")", dropInSteps(ssh.keysPlan, nil, "DATE")+", checked with sshd -t and sshd -T, "+dropInReload(ssh.keysPlan))
	}
	root := settingText("PermitRootLogin", ssh.host.RootLogin)
	rootOK := o.rootLoginOK(ssh.host.RootLogin.Value)
	can := "root can log in (" + root + ")"
	if ssh.host.RootLogin.Value == "no" {
		// --root-login forced-commands-only on a server that has no.
		can = "root cannot log in (" + root + "), and --root-login forced-commands-only lets it run its keys' forced commands"
	}
	switch {
	case rootOK && ssh.host.RootLogin.Value == "no":
		add("root-login", "ok", "root cannot log in: "+root, "")
	case rootOK:
		add("root-login", "ok", "root runs only its keys' forced commands: "+root, "")
	case f.uid0 && f.local && len(j.admins) == 0:
		add("root-login", "blocked", can+", and no other account has sudo and a key yet", "an account with sudo first (admin)")
	case f.uid0 && !f.local:
		add("root-login", "blocked", can+", and lmice itself logs in as root", "an account with sudo first (admin), and lmice logged in as it")
	case ssh.rootErr != nil:
		add("root-login", "blocked", strings.TrimPrefix(ssh.rootErr.Error(), device+": "), "")
	default:
		add("root-login", "todo", can, dropInSteps(ssh.rootPlan, nil, "DATE")+", checked with sshd -t and sshd -T, "+dropInReload(ssh.rootPlan))
	}
}

// wireguard: the server's own network, when it is not Tailscale's.
func (j *serverJudging) wireguard() {
	if j.wg {
		j.steps = append(j.steps, wgStep(j.f, j.o))
	}
}

// firewall: ufw on, incoming denied, SSH over the private network only.
func (j *serverJudging) firewall() {
	f, device, setup, wg, add := j.f, j.device, j.setup, j.wg, j.add
	public := f.publicSSH()
	missing, wrong, notes := j.firewallMissing(public)
	broad := f.broadOpen()
	broadText := ""
	if len(broad) > 0 {
		broadText = "; open to anyone from anywhere on more than SSH, by the server's own rules: " + strings.Join(broad, ", ") + " (setup leaves them)"
	}
	viaPrivate := f.via == "" || slices.Contains(f.privateAddrs, f.via)
	var adminAddrs []string
	for _, a := range f.hub.admins() {
		adminAddrs = append(adminAddrs, a.Address)
	}
	if wg && f.via != "" && !slices.Contains(adminAddrs, f.sshFrom) {
		// The firewall lets SSH in on the hub from admin members only: lmice
		// must come in from one, else it closes itself out.
		viaPrivate = false
	}
	unsafe := slices.IndexFunc(public, func(r string) bool { return !serverRule.MatchString(r) })
	switch {
	case wg && f.privateMissing:
		add("firewall", "blocked", "no "+f.private+" here yet, so SSH could not be reached over the server's own network", "the wireguard step makes it first (this setup's step above), then an admin member connects")
	case f.privateMissing:
		add("firewall", "blocked", "no "+f.private+" here, so SSH could not be reached over the private network", "join the private network first (for Tailscale: tailscale up on the server, over SSH or the provider's console), or name its interface with --private IFACE")
	case wg && len(adminAddrs) == 0:
		hub, _, _ := f.hub.hubAddr()
		add("firewall", "blocked", "no admin member of "+f.private+" yet, so SSH would have no way in over it", fmt.Sprintf("on your own device the WireGuard app's Add empty tunnel makes a key; then lmice server members add NAME --key PUBKEY --admin -d %s -y prints the lines to paste; connect, reach the server at %s over SSH (the server's ssh login in lmice's server list, or ssh there and run lmice server setup on it), then %s -y", device, cmp.Or(hub.String(), "the hub's address"), setup))
	case f.ufwIPv6 == "no":
		// ufw would filter IPv4 only: SSH and every service stay open on the
		// server's public IPv6 address.
		add("firewall", "blocked", "ufw filters IPv4 only (IPV6=no in /etc/default/ufw), so SSH and every service would stay open on the server's public IPv6 address", "set IPV6=yes in /etc/default/ufw (sudo ufw reload if ufw is on), then "+setup+" -y")
	case wg && wrong != "":
		add("firewall", "blocked", wrong, "fix it by hand: sudo ufw status numbered, sudo ufw delete N for that rule, then "+setup+" -y adds them in an order that holds")
	case len(missing) == 0:
		j.firewallDone(adminAddrs, notes, broad, broadText)
	case unsafe >= 0:
		add("firewall", "blocked", "a rule lets SSH in from anywhere in a form setup does not hand ufw: "+public[unsafe], "remove it by hand: sudo ufw status numbered, then sudo ufw delete N")
	case !viaPrivate && wg:
		fix := "connect an admin member's tunnel and reach the server at its address on " + f.private + " (the server's ssh login in lmice's server list, or ssh there and run lmice server setup -y on it)"
		if !slices.ContainsFunc(f.hub.admins(), func(m ServerMember) bool { return m.LastHandshake != "" }) {
			// No admin's tunnel ever reached the hub: the usual causes, in
			// the order a first setup meets them (a provider's firewall
			// dropping the port among them).
			fix = fmt.Sprintf("no admin member has connected yet (lmice server members: never connected): the tunnel's Endpoint must be this server's public address with port %d, and the provider's own firewall (its web console) must let udp %d in, as must the network the device is on; then ", f.hub.port, f.hub.port) + fix
		}
		add("firewall", "blocked", fmt.Sprintf("lmice reaches SSH from %s over %s, not from an admin member (%s) over %s (%s), so the firewall would close lmice out", cmp.Or(f.sshFrom, "?"), f.via, strings.Join(adminAddrs, ", "), f.private, strings.Join(f.privateAddrs, ", ")), fix)
	case !viaPrivate:
		add("firewall", "blocked", fmt.Sprintf("lmice reaches SSH over %s, not over %s (%s), so the firewall would close lmice out", f.via, f.private, strings.Join(f.privateAddrs, ", ")), "reach the server over its private address first (the server's ssh login in lmice's server list)")
	default:
		detail := "ufw " + cmp.Or(f.ufw, "not read")
		if f.ufwDefault != "" {
			detail += ", incoming " + f.ufwDefault
		}
		if len(public) > 0 {
			detail += ", SSH open beyond the private network"
		}
		add("firewall", "todo", detail+broadText, strings.Join(missing, ", ")+"; other rules stay")
	}
}

// firewallMissing is what the firewall step lacks, given the rules that let
// SSH in from anywhere (public); on the server's own network also a rule in
// the way (wrong) and notes for the step's detail.
func (j *serverJudging) firewallMissing(public []string) (missing []string, wrong string, notes []string) {
	f := j.f
	switch {
	case j.wg:
		missing, wrong, notes = f.wgFirewall()
	case f.ufw == "missing":
		missing = append(missing, "install ufw")
	}
	if !j.wg && !f.privateSSH() {
		missing = append(missing, "let SSH in on "+f.private)
	}
	if len(public) > 0 {
		missing = append(missing, "remove "+strings.Join(public, ", "))
	}
	if f.ufwDefault != "deny" {
		missing = append(missing, "deny incoming by default")
	}
	if f.ufw != "active" {
		missing = append(missing, "turn ufw on")
	}
	return missing, wrong, notes
}

// firewallDone is the firewall step when nothing is missing: ok, or a
// warning for ports open to anyone and a single admin member.
func (j *serverJudging) firewallDone(adminAddrs, notes, broad []string, broadText string) {
	f, wg := j.f, j.wg
	detail := fmt.Sprintf("ufw on, incoming denied, SSH on %s", f.private)
	kept := f.keptSSH()
	if wg {
		detail = fmt.Sprintf("ufw on, incoming denied, WireGuard's udp %d open; on %s SSH from admin members only (%s), the other ports for every member; forwarded ICMP and Docker's published ports by the hub's own rules (lmice-forward, lmice-docker)", f.hub.port, f.private, strings.Join(adminAddrs, ", "))
		if f.docker == "active" && f.dockerNFTables() != "" {
			detail = strings.Replace(detail, "forwarded ICMP and Docker's published ports by the hub's own rules (lmice-forward, lmice-docker)", "forwarded ICMP by the hub's own rules (lmice-forward); Docker's published ports not (see the docker step)", 1)
		}
		// The rules for SSH on the hub's interface are wgSSH's: wrong
		// (blocked above) or shadowed (a note).
		kept = slices.DeleteFunc(kept, func(rule string) bool {
			r, ok := parseUFWRule("ufw " + rule)
			return ok && f.coversSSH(r) && f.memberSource(r.from)
		})
	}
	if len(kept) > 0 {
		detail += " and by these rules of the server's own: " + strings.Join(kept, ", ")
	}
	for _, n := range notes {
		detail += "; " + n
	}
	var warns, fixes []string
	if len(broad) > 0 {
		warns = append(warns, broadText[2:])
		fixes = append(fixes, "check what each serves, then sudo ufw delete allow ... for the ones nobody needs; setup never removes them")
	}
	if wg && len(adminAddrs) == 1 {
		// After this step the only ways in are an admin member's tunnel and
		// the provider's rescue system.
		warns = append(warns, fmt.Sprintf("one admin member only (%s): if its device is lost, the only way in is the provider's rescue system", f.hub.admins()[0].Name))
		fixes = append(fixes, fmt.Sprintf("lmice server members add NAME --key PUBKEY --admin -d %s -y adds a second (another device of yours)", j.device))
	}
	if len(warns) > 0 {
		j.add("firewall", "warn", detail+"; "+strings.Join(warns, "; "), strings.Join(fixes, "; "))
	} else {
		j.add("firewall", "ok", detail, "")
	}
}

// privateNetwork: on Tailscale the tailnet's policy decides who reaches the
// server (Tailscale's own rule accepts on tailscale0 what it allows, before
// ufw), so the server should be tagged, which also ends its key expiry
// (tagged devices' keys do not expire).
func (j *serverJudging) privateNetwork() {
	f := j.f
	if f.private != "tailscale0" || !f.tailscaleRead {
		return
	}
	var gaps []string
	if len(f.tailscaleTags) == 0 {
		gaps = append(gaps, "the server is a person's device in the tailnet, not tagged, so the tailnet's policy cannot give it rules of its own")
	}
	if e := f.tailscaleExpiry; e != "" {
		gaps = append(gaps, "its Tailscale key expires on "+e[:min(10, len(e))]+", and then nothing reaches it over Tailscale")
	}
	if !f.privateAccept && f.ufw == "active" {
		gaps = append(gaps, "Tailscale's own accept rule is not there (nftables, or netfilter off), so ufw alone decides what reaches it on tailscale0: an HTTPS front by tailscale serve needs sudo ufw allow in on tailscale0 to any port 443 proto tcp")
	}
	policy := "who reaches it is the tailnet policy's choice"
	if len(gaps) == 0 {
		j.add("private-network", "ok", fmt.Sprintf("tagged %s, its key does not expire; %s", strings.Join(f.tailscaleTags, ", "), policy), "")
	} else {
		j.add("private-network", "warn", strings.Join(gaps, "; ")+"; "+policy, "in the tailnet's policy: a tag for the server owned by its admins (tagOwners), grants to it only (admins to tcp:22; the people who use it to tcp:443 and RustDesk's tcp:21115-21117 and udp:21116), and not the default that lets every device reach every port; then on the server sudo tailscale up --advertise-tags=tag:NAME (a device tagged and signed in again has no key expiry); Tailscale SSH stays off")
	}
}

// updates: unattended-upgrades on, with the security fixes.
func (j *serverJudging) updates() {
	f, add := j.f, j.add
	switch {
	case f.upgrades == "on" && f.upgradesSecurity:
		add("updates", "ok", "unattended-upgrades on, with the security fixes", "")
	case f.upgrades == "on":
		add("updates", "warn", "unattended-upgrades on, but its origins name no security archive", "put the security origin back in /etc/apt/apt.conf.d/50unattended-upgrades")
	case f.upgrades == "missing":
		add("updates", "todo", "unattended-upgrades is not installed", "install unattended-upgrades and switch it on in /etc/apt/apt.conf.d/20auto-upgrades")
	default:
		add("updates", "todo", "unattended-upgrades is installed and off", "switch it on in /etc/apt/apt.conf.d/20auto-upgrades")
	}
}

// harden: what lmice harden apply does (ADR 0101).
func (j *serverJudging) harden() {
	f := j.f
	if f.hardenOptions == "" {
		j.add("harden", "warn", "not read: it needs root", "")
		return
	}
	var gaps []string
	switch {
	case f.hardenOptions == "no-nft":
		gaps = append(gaps, "nftables is not installed")
	case f.hardenOptions != "on":
		gaps = append(gaps, "TCP packets with IPv4 options are not dropped")
	case f.hardenFragments != "on":
		gaps = append(gaps, "incoming IPv6 fragments are not dropped before connection tracking (CVE-2026-139281)")
	case f.hardenBoot != "enabled":
		gaps = append(gaps, "the nft rules are not loaded again at boot")
	}
	if f.mptcp == "1" {
		gaps = append(gaps, "multipath TCP is on")
	}
	switch f.sctp {
	case "loadable":
		gaps = append(gaps, "SCTP can load (any program, one in a container too)")
	case "loaded":
		gaps = append(gaps, "SCTP is loaded")
	}
	if len(gaps) == 0 {
		const dropped = "TCP with IPv4 options and incoming IPv6 fragments dropped, also at boot; multipath TCP off; "
		detail := dropped + "SCTP blocked"
		switch f.sctp {
		case "builtin":
			detail = dropped + "SCTP is built into this kernel, which modprobe cannot block"
		case "absent":
			detail = dropped + "no SCTP in this kernel"
		}
		j.add("harden", "ok", detail, "")
	} else {
		j.add("harden", "todo", strings.Join(gaps, "; "), "what lmice harden apply does: drop incoming TCP packets with IPv4 options and incoming IPv6 fragments other than loopback's, before connection tracking (nft tables ip lmice_harden and ip6 lmice_harden6 in /etc/linuxmice/harden.nft, loaded at boot by lmice-harden.service), multipath TCP off (/etc/sysctl.d/90-lmice-harden.conf) and SCTP kept from loading (/etc/modprobe.d/lmice-harden.conf); installs nftables when missing")
	}
}

// docker: live-restore on and logs capped; on the server's own network,
// Docker's nftables backend noted as not handled.
func (j *serverJudging) docker() {
	f, add := j.f, j.add
	switch {
	case f.docker == "" || f.docker == "missing":
		add("docker", "ok", "no Docker here", "")
	case f.docker == "inactive":
		add("docker", "warn", "Docker is installed and not running", "")
	case f.dockerJSONErr != "":
		add("docker", "blocked", "/etc/docker/daemon.json: "+f.dockerJSONErr, "")
	default:
		_, added, err := mergedDockerJSON(f.dockerJSON)
		switch {
		case err != nil:
			add("docker", "blocked", err.Error(), "")
		case len(added) == 0 && f.dockerLive == "true":
			add("docker", "ok", "live-restore on, logs capped", "")
		case f.dockerLive == "true" && !slices.Contains(added, "live-restore") && f.containersCapLogs():
			// A project's compose file caps each container's logs; its own
			// tooling may own daemon.json, so setup leaves that alone.
			add("docker", "ok", fmt.Sprintf("live-restore on; daemon.json caps no logs, but each of the %d container(s) caps its own (a new one without a cap of its own would grow)", len(f.dockerLogs)), "")
		default:
			detail := "Docker runs with live-restore " + cmp.Or(f.dockerLive, "not known")
			if len(added) > 0 {
				detail += "; /etc/docker/daemon.json lacks " + strings.Join(added, ", ")
			}
			add("docker", "todo", detail, fmt.Sprintf("add what it lacks to /etc/docker/daemon.json (live-restore, logs capped at %s x %s), keeping its other settings; restart Docker when no container runs, else reload it (live-restore at once, a new log cap at its next restart)", serverLogSize, serverLogFiles))
		}
	}

	// Docker's nftables backend goes around the hub's lmice-docker rules:
	// the docker step is not handled, whatever live-restore says.
	if why := f.dockerNFTables(); j.wg && f.docker == "active" && why != "" {
		note := why + ", which has no DOCKER-USER chain: the hub's lmice-docker rules are not in its path, so a published port is reached from the sites and the public interface too; lmice server does not handle this backend yet"
		steps := j.steps
		for i := range steps {
			switch {
			case steps[i].Name != "docker":
			case steps[i].State == "ok":
				steps[i].State, steps[i].Detail = "warn", steps[i].Detail+"; not handled: "+note
				steps[i].Fix = "publish each container on 127.0.0.1 (behind the HTTPS front) or on the hub's private address, or run Docker with its iptables backend"
			default:
				steps[i].Detail += "; and not handled: " + note
			}
		}
	}
}

// dockerPorts: a warning for each container published beyond loopback.
func (j *serverJudging) dockerPorts() {
	f := j.f
	for _, p := range f.dockerPorts {
		name, ports, _ := strings.Cut(p, "|")
		published := dockerPublished(ports)
		if len(published) == 0 {
			continue
		}
		detail := fmt.Sprintf("container %s is published beyond loopback (%s): Docker's own rules (its DNAT) pass ufw, so whoever reaches the server on that address reaches it whatever ufw says", name, strings.Join(published, ", "))
		fix := "if it is not meant for everyone: publish it on 127.0.0.1 behind an HTTPS front, or on the private address"
		if j.wg {
			hold := map[bool]string{true: "they do", false: "not yet, the firewall step adds them"}[f.dockerUser == "jump"]
			if why := f.dockerNFTables(); why != "" {
				hold = "they do not: " + why + ", which has no DOCKER-USER chain"
			}
			detail += fmt.Sprintf("; on %s every person reaches it (sites and the public interface only while the hub's lmice-docker rules hold: %s); a port published on the public interface stops answering the internet while they hold", f.private, hold)
			fix = "if people should not reach it directly: publish it on 127.0.0.1 and reach it through the HTTPS front"
		}
		j.add("docker-ports", "warn", detail, fix)
	}
}

// restart: a warning while a restart waits.
func (j *serverJudging) restart() {
	if j.f.reboot != "" {
		j.add("restart", "warn", "a restart has waited since "+j.f.reboot+" (updates to the kernel or a library)", "restart it in a quiet moment")
	}
}

// head: the head step's parts, with --head (serverhead.go).
func (j *serverJudging) head() {
	if j.o.head != "" {
		j.steps = append(j.steps, judgeHead(j.device, j.f, j.ssh, j.o)...)
		holdHeadSudo(j.steps)
	}
}

// dockerPublished are the bindings of docker ps's Ports (0.0.0.0:8080->80/tcp,
// [::]:8080->80/tcp, 10.78.0.1:8080->80/tcp, 127.0.0.1:5432->5432/tcp) on an
// address beyond loopback.
func dockerPublished(ports string) []string {
	var out []string
	for _, p := range strings.Split(ports, ",") {
		p = strings.TrimSpace(p)
		host, _, ok := strings.Cut(p, "->")
		i := strings.LastIndex(host, ":")
		if !ok || i < 0 {
			continue
		}
		if a, err := netip.ParseAddr(strings.Trim(host[:i], "[]")); err == nil && a.IsLoopback() {
			continue
		}
		out = append(out, p)
	}
	return out
}

// serverRead reads a machine for lmice server: the script's check and lmice
// ssh's read, at once.
func serverRead(m Machine, this string, o serverOpts) (ServerReport, serverFacts, serverSSH) {
	private, admin := o.private, o.admin
	r := ServerReport{Schema: serverSchema, Device: m.ID, Private: cmp.Or(private, serverPrivate), Head: o.head, Steps: []ServerStep{}, headArgs: o.headArgs()}
	switch {
	case m.Refused != "":
		r.Status, r.Detail = "refused", m.Refused
		return r, serverFacts{}, serverSSH{}
	case m.Windows:
		r.Status, r.Detail = "unsupported", "a Windows PC: lmice server sets up Linux servers"
		return r, serverFacts{}, serverSSH{}
	}
	var (
		raw  string
		rerr error
		d    IntrusionDevice
		wg   sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		script := serverVars("check", private, admin, "", nil) + serverSetupScript
		if o.head != "" {
			script = serverVars("check", private, admin, "", nil, headVars(o, admin)...) + serverHeadScript + serverSetupScript
		}
		raw, rerr = runProbe(m, this, script, 60*time.Second)
	}()
	go func() {
		defer wg.Done()
		d = probeWithSSH(m, this, fmt.Sprintf("SSH_ONLY=1\nDAYS=%d\n", sshKeysOnlyDays), false)
	}()
	wg.Wait()
	if rerr != nil && raw == "" {
		r.Status, r.Detail = "unreachable", rerr.Error()
		return r, serverFacts{}, serverSSH{}
	}
	f := parseServerFacts(raw)
	f.local = m.ID == this
	if len(m.SSH) > 0 {
		f.reach = m.SSH[len(m.SSH)-1]
	}
	f.server = m.Kind == "server"
	f.wgWanted = o.wg
	if o.head != "" {
		f.head = parseHeadFacts(raw)
		// The head named here is the one the hub lets reach its sites
		// (lmice-out), once its account is here; head-account records it.
		if !f.head.missing && f.head.err == "" {
			f.hub.head = o.head
		}
	}
	r.OS, r.As = f.os, f.as
	switch {
	case !f.root:
		r.Status, r.Detail = "unsupported", fmt.Sprintf("needs root there, and sudo -n did not let %s in without a password (after setup's head step the owner's sudo asks for its password: in your own terminal on the server, sudo -v once (your password), then lmice server there; never sudo lmice)", cmp.Or(f.as, "the account"))
		return r, f, serverSSH{}
	case !f.apt:
		r.Status, r.Detail = "unsupported", fmt.Sprintf("lmice server knows Linux with apt (Debian, Ubuntu); this is %s", cmp.Or(f.os, "not known"))
		return r, f, serverSSH{}
	}
	var s serverSSH
	if d.Status != "ok" {
		s.readErr = fmt.Errorf("lmice ssh's read: %s: %s", d.Status, d.Detail)
	} else {
		tweaks := tweaksReader()(m.ID)
		s.host, s.keysPlan, s.keysDone, s.keysErr = keysOnlyReady(m, d, tweaks)
		for _, srv := range d.ssh.servers {
			if srv.Where == "host" {
				s.host = srv
			}
		}
		if !o.rootLoginOK(s.host.RootLogin.Value) {
			s.rootPlan, s.rootErr = planDropIn(withTweaks([]SSHServer{s.host}, tweaks)[0], o.rootDropIn())
		}
		if o.head != "" && f.head.akf != headKeyFile {
			s.akfPlan, s.akfErr = planDropIn(withTweaks([]SSHServer{s.host}, tweaks)[0], authorizedKeysDropIn)
		}
	}
	f.sshPorts = s.host.Ports
	r.Status = "ok"
	if f.private != "" {
		r.Private = f.private
	}
	if f.wgMode() {
		r.Members = len(f.hub.members)
	}
	r.Steps = serverJudge(m.ID, f, s, o)
	return r, f, s
}

// serverVars are the script's settings above it, each checked before.
func serverVars(mode, private, admin, date string, steps []string, extra ...string) string {
	v := fmt.Sprintf("MODE=%s\nPRIVATE=%s\nADMIN=%s\nDATE=%s\nSTEPS=%s\nWG_POSTUP=%s\n", mode, shellQuote(private), shellQuote(admin), shellQuote(date), shellQuote(strings.Join(steps, " ")), shellQuote(serverWGPostUp))
	for _, e := range extra {
		v += e + "\n"
	}
	return v
}

// serverOpts are lmice server's own options: the private network's
// interface ("" lets the server say: tailscale0 when it is there, else
// lmice0 when its file is), setup's --admin and --why, and the wireguard
// step's --network and --port.
type serverOpts struct {
	private, admin, why, network string
	port                         int
	// head, headKey and restart: the head step's --head NAME, --head-key
	// KEY and --restart UNIT (serverhead.go).
	head, headKey string
	restart       []string
	// backupTo: --backup-to, the owner's age recipient for the head's
	// backup (serverbackup.go).
	backupTo string
	// wg: --network or --port was given; portAsked and networkAsked say
	// which (the defaults fill the other).
	wg, portAsked, networkAsked bool
	// rootLogin: --root-login, the PermitRootLogin the root-login step
	// wants ("" takes no and forced-commands-only alike, and writes no).
	rootLogin string
	// steps: setup's --step NAME, the only steps it runs (none: all).
	steps []string
}

// serverRootLogins are the values --root-login takes.
var serverRootLogins = []string{"no", "forced-commands-only"}

// rootLoginOK says whether sshd's PermitRootLogin is what the root-login
// step wants.
func (o serverOpts) rootLoginOK(v string) bool {
	if o.rootLogin == "" {
		return v == "no" || v == "forced-commands-only"
	}
	return v == o.rootLogin
}

// rootDropIn is the drop-in the root-login step writes.
func (o serverOpts) rootDropIn() sshDropIn {
	if o.rootLogin == "forced-commands-only" {
		return rootForcedCommandsDropIn
	}
	return noRootLoginDropIn
}

// headArgs are the head step's options beyond --head, as a shell takes them
// (a key has spaces; serverArgs refused one with a quote).
func (o serverOpts) headArgs() string {
	var b strings.Builder
	if o.headKey != "" {
		b.WriteString(" --head-key '" + o.headKey + "'")
	}
	for _, u := range o.restart {
		b.WriteString(" --restart " + u)
	}
	if o.backupTo != "" {
		b.WriteString(" --backup-to " + o.backupTo)
	}
	return b.String()
}

// serverArgs reads lmice server's own options.
func serverArgs(args []string, setup bool) (o serverOpts, err error) {
	o.network, o.port = serverWGNetwork, serverWGPort
	wgAsked := false
	usage := "lmice server [-d D]... [--fleet] [--private IFACE] [--root-login no|forced-commands-only] [--head NAME [--head-key KEY] [--restart UNIT]... [--backup-to AGE1...]] [-o json]"
	if setup {
		usage = "lmice server setup [-d D] [--admin NAME] [--root-login no|forced-commands-only] [--step NAME]... [--private IFACE] [--network CIDR] [--port N] [--head NAME [--head-key KEY] [--restart UNIT]... [--backup-to AGE1...]] [--why TEXT] -y"
	}
	for i := 0; i < len(args); i++ {
		value := func() (string, error) {
			if i+1 >= len(args) {
				return "", cli.UsageError(args[i] + " needs a value: " + usage)
			}
			i++
			return args[i], nil
		}
		setupOnly := func() error {
			if !setup {
				return cli.UsageError(args[i] + " is setup's: " + usage)
			}
			return nil
		}
		var v string
		switch args[i] {
		case "--private":
			if o.private, err = value(); err != nil {
				return o, err
			}
			if !serverIface.MatchString(o.private) {
				return o, cli.UsageError("--private is a network interface's name, such as tailscale0 or lmice0 (the server's own WireGuard network)")
			}
		case "--admin":
			// The read takes it with --head (whose sudo head-sudo judges).
			if err = setupOnly(); err != nil && !slices.Contains(args, "--head") {
				return o, err
			}
			if o.admin, err = value(); err != nil {
				return o, err
			}
			if !serverAccount.MatchString(o.admin) || o.admin == "root" {
				return o, cli.UsageError("--admin is a new account's name: lower case letters, digits, - and _, not root")
			}
		case "--root-login":
			if o.rootLogin, err = value(); err != nil {
				return o, err
			}
			if !slices.Contains(serverRootLogins, o.rootLogin) {
				return o, cli.UsageError("--root-login is no or forced-commands-only (root runs only the command= of its keys, such as a backup pulled as root)")
			}
		case "--step":
			if err = setupOnly(); err != nil {
				return o, err
			}
			if v, err = value(); err != nil {
				return o, err
			}
			if !slices.Contains(serverOrder, v) {
				return o, cli.UsageError(fmt.Sprintf("--step is one of setup's steps: %s", strings.Join(serverOrder, ", ")))
			}
			if !slices.Contains(o.steps, v) {
				o.steps = append(o.steps, v)
			}
		case "--network":
			if err = setupOnly(); err != nil {
				return o, err
			}
			if v, err = value(); err != nil {
				return o, err
			}
			p, _, err := serverNetwork(v)
			if err != nil {
				return o, err
			}
			o.network, wgAsked, o.networkAsked = p.String(), true, true
		case "--port":
			if err = setupOnly(); err != nil {
				return o, err
			}
			if v, err = value(); err != nil {
				return o, err
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 65535 {
				return o, cli.UsageError("--port is WireGuard's UDP port, 1 to 65535 (" + strconv.Itoa(serverWGPort) + ")")
			}
			o.port, wgAsked, o.portAsked = n, true, true
		case "--head":
			if o.head, err = value(); err != nil {
				return o, err
			}
			if !serverAccount.MatchString(o.head) || o.head == "root" {
				return o, cli.UsageError("--head is the head's own account: lower case letters, digits, - and _, not root (such as lmice)")
			}
		case "--head-key":
			if o.headKey, err = value(); err != nil {
				return o, err
			}
			o.headKey = strings.TrimSpace(o.headKey)
			if _, ok := keyFingerprint(o.headKey); !ok || strings.ContainsAny(o.headKey, "\x00\r\n'") || len(o.headKey) > 8192 {
				return o, cli.UsageError("--head-key is one public key line, such as ssh-ed25519 AAAA... NAME (the head's reach key, never a private key)")
			}
		case "--backup-to":
			if o.backupTo, err = value(); err != nil {
				return o, err
			}
			if o.backupTo = strings.TrimSpace(o.backupTo); !ageRecipient(o.backupTo) {
				return o, cli.UsageError("--backup-to is the owner's age recipient, age1 and 58 more letters and digits, or age1pq1 and 1952 more for a post-quantum key (age-keygen -y on the owner's key prints it; never the key itself)")
			}
		case "--restart":
			if v, err = value(); err != nil {
				return o, err
			}
			if !serverUnit.MatchString(v) {
				return o, cli.UsageError("--restart is a unit's full name, such as myapp.service")
			}
			if !slices.Contains(o.restart, v) {
				o.restart = append(o.restart, v)
			}
		case "--why":
			if err = setupOnly(); err != nil {
				return o, err
			}
			if o.why, err = value(); err != nil {
				return o, err
			}
			o.why = strings.TrimSpace(o.why)
			if strings.ContainsAny(o.why, "\x00\r\n") || len(o.why) > 1000 {
				return o, cli.UsageError("--why is one line of at most 1000 characters")
			}
		default:
			return o, cli.UsageError(fmt.Sprintf("unexpected %q: %s", args[i], usage))
		}
	}
	if (o.headKey != "" || len(o.restart) > 0 || o.backupTo != "") && o.head == "" {
		return o, cli.UsageError("--head-key, --restart and --backup-to are the head step's: --head NAME first")
	}
	if o.head != "" && o.head == o.admin {
		return o, cli.UsageError("--head and --admin are two accounts: the head's has no sudo, the owner's has")
	}
	if wgAsked {
		o.wg = true
		switch o.private {
		case "":
			o.private = serverWGIface
		case "tailscale0":
			return o, cli.UsageError("--network and --port are the server's own WireGuard network's (--private lmice0), not Tailscale's")
		}
	}
	return o, nil
}

// cmdServer is `lmice server` in the command table (main.go): its help and how it runs.
var cmdServer = Command{
	Name:    "server",
	About:   "A Linux server (Debian, Ubuntu) set up safely, read-only first, one step at a time.",
	Details: "The steps: an account other than root that logs in with a key and has sudo (admin), SSH with keys only (keys-only, lmice ssh keys-only's drop-in and checks) and without root (root-login), ufw with incoming denied and SSH only over the private network (firewall; refused while lmice itself comes in another way, so it never closes lmice out), unattended-upgrades on (updates) and Docker's live-restore and capped logs (docker); warns, without changing them, about a container published on every address and a waiting restart; exit 4 when a step is not ok; `setup` does the steps marked to do on a yes, keeps every replaced file as .bak-DATE, checks each and records it as a tweak, then reads the server again; `--step NAME` (again for more) runs only that step. After `--admin NAME` made the account, setup prints the next step: lmice logged in as NAME (a server's alias in ~/.ssh/config, which lmice leaves to you), then setup again turns root login off. `--root-login forced-commands-only` lets root log in only to run its keys' forced commands (a backup pulled as root with a command= key) in place of no; without it either counts as safe.\n\nWithout Tailscale (--private lmice0) the server is the hub of its own WireGuard network (wireguard: its key made on it and never printed, wg-quick@lmice0, lmice net's file format), and the firewall opens WireGuard's UDP port alone, SSH on lmice0 only from admin members and the other ports to every member (on a hub with sites, to admin members alone, a refusal of the WireGuard network first in ufw's list keeping a port opened later, such as lmice https's, theirs too: people and phones reach only the sites they are routed to; and from the hub itself only the fleet's head starts a connection to a site, to its own SSH); `members` lists who is in it (address, admin, last handshake, traffic), `members add NAME --key PUBKEY [--admin]` lets in a device that made its own key and prints the lines to paste, `members add NAME --key PUBKEY --site [--lan CIDR]` lets in a device at a company location (people reach the network behind it through the hub, admins the device itself too, and it starts no connection; the firewall step then forwards lmice0 to lmice0 only), `members add NAME --phone` makes a phone's key on the server and shows it once as a QR code (a terminal only), `members remove NAME` stops its key now and comments its lines out. A preshared key (WireGuard's post-quantum layer) is made on the server for a person or phone when add runs in a terminal a person looks at, and is in the lines to paste or the QR code; from an agent's shell, -o json or a pipe add makes none, and `members psk NAME` (a terminal only) makes a new one for a member, in place of any it had, in the hub's file and live, and shows it once; `members psk NAME --stdin` puts the member's own key, read from a program on standard input, in place and shows it nowhere; with `--revert-after 5m` it first arms its way back, a systemd timer that puts the key the member had back unless the member makes a handshake with the new one in that time, and `members psk NAME --confirm`, after that handshake, stops the timer (lmice server join --psk does both). The list says which member has none.\n\n`join USER@HOST`, on a Windows PC with WireGuard for Windows (lmice.exe): the PC joins the server's network as an admin member in one step that Windows' prompt (UAC) lets run as administrator: wg.exe makes its key there, straight into WireGuard's own store (DPAPI, Local System only), the server adds it (members add --admin, over SSH as USER, --identity FILE its key), a preshared key made there goes to the server on SSH's standard input (members psk --stdin), and the tunnel starts as the service WireGuardTunnel$lmice0; no key is shown anywhere, and the server's answer is data: the tunnel's lines are built from its checked fields. It then checks the handshake and SSH to the server over the tunnel, and records the tunnel as a tweak. `--name NAME` (this PC's own name by default) is the member's name; it must be free on the server.\n\nLocations: `--location WORD` on add (a site, a person, a phone; an admin takes none) keeps a company's locations apart: once a site names a location, a person reaches only its own location's sites, one without a location none, an admin every site, and the firewall step removes a route rule of lmice's own form that no longer holds and reports one in another form that lets a person or anyone on the hub reach another location's site; `members move NAME --location WORD|none` moves a site or a person, its route rules following. Ports: `--only tcp/PORT,udp/PORT` on add limits a person (a phone too) to those ports at the sites it reaches, with no ping, and `HOST:tcp/PORT` to that port of one host (in a network of a site it reaches): its route rules name each port (and host), a hub with one names each person's address, and the firewall step reports a rule by hand that gives it more.\n\nThe fleet's head: `setup --head NAME` makes the server the fleet's head with fewer rights than its owner; `--backup-to AGE1...` names the owner's age recipient in root's /etc/linuxmice/backup-recipient, and the head-watch step records who may log in or become root (sudoers, root's key files, sshd, ufw's SSH rule) so that lmice intrusion and Attention raise a critical item when it changes not through lmice.\n\n`backup`, on the head as its own account: its nightly copy (the fleet folder, the CA, the GUI's settings, the standalone key, lmice's change log, and /etc/wireguard, /etc/linuxmice, /etc/lmice/tls and the owner's fleet authority encrypted as root by the probe service), encrypted to the owner's recipient, never in the clear on disk; `backup make` writes one now (3 kept), `backup schedule on` every night; `backup pull`, on the owner's machine (lmice.exe or Linux), takes the newest copy over its reach key, checks size, SHA-256 and that it is an age file, and keeps 7 and one a month for a year in ~/Backups/lmice-head-FLEET (the head can delete nothing there); `backup pull schedule on` makes it a Task Scheduler task on Windows (daily and at logon) or a user timer on Linux.\n\n`site`, on a company location's own Linux device as its admin: `site -y` makes its WireGuard key there (never printed) and says the hub's members add line with its public key; that add prints the site's one line (`site --key ... --hub ... -y`, nothing secret in it), which writes its tunnel from its own key (wg-quick at boot), IPv4 forwarding, its firewall (from the tunnel only SSH and the network behind it, the hub's address SSH alone and never the network; nothing new from the site or its network into the tunnel) and the account lmice-reader through which the fleet's head reads it (no password, no sudo, its key in root's file, a forced command answering health, services, deps, describe, tweaks, hardware and version only, logged; root's reads by the probe service), each a tweak, and /etc/linuxmice/site, the mark that says the device is a site. On a site, health checks its firewall (its chains, their jumps on the tunnel and the masquerade) and is critical when a reload took it away, with what loads it again; `lmice lan` is refused there, as its sweep would ping every host of the office network.\n\nBy default the site masquerades the tunnel's traffic onto its network, so the office router needs no change but the office's devices see the site's address, not the person's; --routed keeps the person's address (the office router then routes the WireGuard network back through the site)",
	Example: "lmice server -d D; lmice server --fleet -o json; lmice server setup -d D -n; lmice server setup -d D --admin NAME -y; lmice server setup -d D --root-login forced-commands-only --step root-login -y; lmice server setup --private lmice0 -y; lmice server setup --head lmice --backup-to AGE1... -y; lmice server members -d D; lmice server members add NAME --key PUBKEY --admin -d D -y; lmice server members add NAME --phone -d D; lmice server members add NAME --key PUBKEY --site --lan CIDR --location north -d D -y; lmice server members add NAME --key PUBKEY --location north --only tcp/21118 -d D -y; lmice server members psk NAME -d D -y; lmice server members psk NAME --stdin --revert-after 5m -d D -y; lmice server members psk NAME --confirm -d D -y; lmice server join admin@192.0.2.10 --identity ~/.ssh/server_ed25519 -n; lmice server join --psk admin@10.78.0.1 -n; lmice server members move NAME --location south -d D -y; lmice server members remove NAME -d D -y; lmice server backup; lmice server backup make -y; lmice server backup schedule on -y; lmice server backup pull -y; lmice server backup pull schedule on -y; lmice server site -y; lmice server site --key SITEKEY --hub HUBKEY --endpoint HOST:51820 --hub-address 10.78.0.1/24 --address 10.78.0.3 --lan 192.168.10.0/24 --head-key 'ssh-ed25519 KEY' -y",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Options: -d/--device D (repeatable; none: this machine), --fleet (every server in the server list), --private IFACE (the private network's interface; without it tailscale0 when the server has it, else lmice0 when its file is there), -o json; --root-login no|forced-commands-only (the root-login step's PermitRootLogin; without it no and forced-commands-only both count as safe, and setup writes no); setup: -d D (one), --admin NAME (a new account with sudo and root's keys, when only root logs in), --step NAME (repeatable: only that step, one of admin, keys-only, root-login, updates, harden, docker, wireguard, firewall and the head's), --private lmice0 (the server's own WireGuard network), --network CIDR (a private IPv4 network, /16 to /30, none the server has; 10.78.0.0/24, the hub its first address), --port N (its UDP port; 51820), --why TEXT (the tweaks' reason; else each step's own), -y, -n; members: -d D (one), --private IFACE (lmice0); add: --key PUBKEY or --phone, --admin (SSH too) or --site (a device at a company location) with --lan CIDR (the network behind it: in 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16, never overlapping the WireGuard network, another site or one of the server's own networks), --endpoint HOST (the server's public name or address; else the address its default route leaves from), --location WORD (a site's, a person's or a phone's; lower case letters, digits and -, at most 32, starting with a letter), --only [HOST:]tcp/PORT,... (a person's or a phone's, 1 to 16: tcp/PORT or udp/PORT, HOST an IPv4 address in a network of a site it reaches), -y, -n; move: NAME --location WORD|none, -y, -n; remove: -y, -n (it refuses the member lmice comes in from, and the last admin while only admins reach SSH); setup --head: --head NAME, --head-key KEY, --restart UNIT (repeatable), --backup-to AGE1... (the owner's age recipient); backup: -o json (exit 4 with something to do); make, schedule on|off: -y, -n; pull: --in FLEET, -y, -n, -o json; pull schedule on|off: -y, -n; site (this machine only): -y, -n, -o json; the hub's line: --key SITEKEY (this site's public key), --hub HUBKEY, --endpoint HOST:PORT, --hub-address A/P, --address A, --lan CIDR, --head-key 'ssh-ed25519 KEY' (the head's fleet key; without it no head reads the site), --routed (no masquerade: the office router routes the WireGuard network back through the site), --private IFACE (lmice0)\n",
	run:     runServer,
}

func runServer(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 0 && opts.Rest[0] == "setup" {
		return serverSetup(opts, opts.Rest[1:], out)
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "members" {
		return serverMembersRun(opts, opts.Rest[1:], out)
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "site" {
		return runServerSite(opts, opts.Rest[1:], out)
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "join" {
		return serverJoin(opts, opts.Rest[1:], out)
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "backup" {
		// The head's copies are in its own account's home: it runs there
		// (or the owner's pull, which reaches the head itself).
		if opts.Fleet || !onlyThis(opts.Devices) {
			return cli.UsageError("lmice server backup runs on the head itself, as its own account; the owner's machine takes the copies with lmice server backup pull -y")
		}
		return runServerBackup(opts, opts.Rest[1:], out)
	}
	o, err := serverArgs(opts.Rest, false)
	if err != nil {
		return err
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	var targets []Machine
	if opts.Fleet && len(opts.Devices) == 0 {
		for _, m := range machines {
			if m.Kind == "server" {
				targets = append(targets, m)
			}
		}
		if len(targets) == 0 {
			return errors.New("the server list names no server: lmice server -d D reads a device")
		}
	} else if targets, err = machinesFor(this, machines, opts); err != nil {
		return err
	}
	reports := eachMachine(targets, func(m Machine) ServerReport {
		r, _, _ := serverRead(m, this, o)
		return r
	})
	found := false
	for _, r := range reports {
		for _, s := range r.Steps {
			found = found || s.State != "ok"
		}
	}
	if opts.JSON {
		err = cli.WriteJSON(out, map[string]any{"schema_version": serverSchema, "servers": reports})
	} else {
		for _, r := range reports {
			if _, err = io.WriteString(out, textServer(r)); err != nil {
				break
			}
		}
	}
	if err == nil && found {
		return cli.ErrFound
	}
	return err
}

// serverOrder is the order setup runs its steps: the SSH drop-ins first,
// the firewall last, so a step that fails leaves the way in as it was.
// The head step's parts come last, head-sudo the very last (serverhead.go).
var serverOrder = append([]string{"admin", "keys-only", "root-login", "updates", "harden", "docker", "wireguard", "firewall"}, headSteps...)

func serverSetup(opts cli.Options, args []string, out io.Writer) (err error) {
	o, err := serverArgs(args, true)
	why := o.why
	if err != nil {
		return err
	}
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("one server at a time: lmice server setup -d D -y")
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	targets, err := machinesFor(this, machines, opts)
	if err != nil {
		return err
	}
	target := targets[0]
	r, f, ssh := serverRead(target, this, o)
	if r.Status != "ok" {
		return fmt.Errorf("%s: %s: %s", target.ID, r.Status, r.Detail)
	}
	// A run without --head on a server that names its head (setup's head
	// step), by an account with no fleet folder of its own: as with --head,
	// so each step's tweak goes to the head's record, not nowhere (the
	// runbook prints `lmice server setup -y` for a company with
	// locations).
	if head := serverImpliedHead(o, f, serverRecordsHere); head != "" {
		o.head = head
		if r, f, ssh = serverRead(target, this, o); r.Status != "ok" {
			return fmt.Errorf("%s: %s: %s", target.ID, r.Status, r.Detail)
		}
	}
	// The interface the server named (tailscale0, or lmice0 when its file
	// is there) is the one every step works on.
	private, admin := f.private, o.admin
	todo, plan := serverPlan(r.Steps, o.steps)
	if len(plan) == 0 {
		if opts.JSON {
			return cli.WriteJSON(out, r)
		}
		_, err = io.WriteString(out, textServer(r))
		return err
	}
	date := backupDate()
	record := "each step recorded as a tweak"
	if o.head == "" && !serverRecordsHere() {
		record = "each step's tweak recorded nowhere, as this account has no fleet folder (on a company head: with --head NAME, they are noted in the head's; elsewhere lmice fleet standalone -y makes one first)"
	}
	question := fmt.Sprintf("Set up %s (%s, as %s): %s; each replaced file kept as .bak-%s and %s?", target.ID, cmp.Or(r.OS, "Linux"), r.As, strings.ReplaceAll(strings.Join(plan, "; "), "DATE", date), date, record)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("server.setup", question, err) }()
	reason := func(step string) string {
		if why != "" {
			return why
		}
		return "lmice server setup: " + serverReasons[step]
	}
	var done, failed []string
	// With --head, every tweak this run records is noted in the head's own
	// fleet folder too (headNote), before head-sudo takes lmice's root.
	var recorded []Tweak
	noteForHead := func(t Tweak) {
		if o.head != "" {
			recorded = append(recorded, t)
		}
	}
	// An account without a fleet folder records nothing itself: with --head
	// each step says where its tweak goes instead (the head's own record,
	// one line below), not "not recorded" each time.
	headRecord := func(said string) string { return serverHeadRecord(o.head, said, serverRecordsHere) }
	if o.head != "" {
		save := serverSave
		serverSave = func(device string, t Tweak, by string, merge bool) string {
			recorded = append(recorded, t)
			return headRecord(save(device, t, by, merge))
		}
		defer func() { serverSave = save }()
	}
	if _, ok := todo["keys-only"]; ok {
		what, recorded, err := applyDropIn(target, this, ssh.keysPlan, date, "ssh-keys-only", "sshd takes keys only: PasswordAuthentication no and KbdInteractiveAuthentication no in "+ssh.keysPlan.dropIn+" (lmice server setup)", reason("keys-only"))
		if err != nil {
			failed = append(failed, "keys-only: "+err.Error())
		} else {
			done = append(done, "keys-only ("+what.text+"; tweak ssh-keys-only "+headRecord(recorded)+")")
			noteForHead(what.tweak)
		}
	}
	if _, ok := todo["root-login"]; ok {
		tweak, said := rootLoginTweak(ssh.rootPlan)
		what, recorded, err := applyDropIn(target, this, ssh.rootPlan, date, tweak, said, reason("root-login"))
		if err != nil {
			failed = append(failed, "root-login: "+err.Error())
		} else {
			done = append(done, "root-login ("+what.text+"; tweak "+tweak+" "+headRecord(recorded)+")")
			noteForHead(what.tweak)
		}
	}
	var steps []string
	for _, name := range []string{"admin", "updates", "harden", "docker", "wireguard", "firewall"} {
		if _, ok := todo[name]; ok {
			steps = append(steps, name)
		}
	}
	if len(steps) > 0 {
		var extra []string
		if slices.Contains(steps, "wireguard") {
			network, hub, err := serverNetwork(o.network)
			if err != nil {
				return err
			}
			extra = append(extra, "HUB="+shellQuote(fmt.Sprintf("%s/%d", hub, network.Bits())), "WG_PORT="+strconv.Itoa(o.port))
		}
		if slices.Contains(steps, "firewall") {
			var remove []string
			for _, r := range f.publicSSH() {
				remove = append(remove, strings.TrimPrefix(r, "ufw "))
			}
			var ports []string
			for _, p := range f.ports() {
				ports = append(ports, strconv.Itoa(p))
			}
			extra = append(extra, "REMOVE="+shellQuote(strings.Join(remove, "\n")), "SSH_PORTS="+shellQuote(strings.Join(ports, " ")))
			if f.wgMode() {
				var admins []string
				for _, a := range f.hub.admins() {
					admins = append(admins, a.Address)
				}
				var sites []string
				for _, n := range f.hub.siteNets() {
					sites = append(sites, ufwNet(n))
				}
				// The routes to the sites (per person when the hub keeps
				// locations apart, ADR 0130) and the ones setup removes.
				var routes []string
				for _, r := range f.hub.routes() {
					routes = append(routes, r.words())
				}
				drop, _ := f.wgRouteLeaks()
				extra = append(extra, "WG=1", "WG_PORT="+strconv.Itoa(f.hub.port), "WG_ADMINS="+shellQuote(strings.Join(admins, " ")), "WG_SITES="+shellQuote(strings.Join(sites, " ")),
					"WG_ROUTES="+shellQuote(strings.Join(routes, "\n")), "WG_DROP="+shellQuote(strings.Join(drop, "\n")),
					"WG_FORGET="+shellQuote(strings.Join(serverForget(drop), "\n")),
					"WG_NET="+shellQuote(hubNetwork(f.hub)), "WG_SERVICES_DROP="+shellQuote(strings.Join(f.servicesDrop(f.hub), "\n")),
					"WG_RULES="+base64.StdEncoding.EncodeToString([]byte(serverWGRules(private, f.hub, f.publicIf))))
			}
		}
		if slices.Contains(steps, "harden") {
			extra = append(extra, serverHardenVars()...)
		}
		if slices.Contains(steps, "docker") {
			merged, _, err := mergedDockerJSON(f.dockerJSON)
			if err != nil {
				return err
			}
			extra = append(extra, "DOCKER_JSON="+base64.StdEncoding.EncodeToString(merged))
		}
		output, _, err := scriptOn(target, this, serverVars("apply", private, admin, date, steps, extra...)+serverSetupScript, "", 10*time.Minute)
		if err != nil && output == "" {
			failed = append(failed, err.Error())
		}
		d, fl := serverApplied(target.ID, output, private, reason)
		done, failed = append(done, d...), append(failed, fl...)
	}
	if o.head != "" {
		d, fl := headApply(target, this, f, ssh, o, todo, date, len(failed) > 0, reason, &recorded)
		done, failed = append(done, d...), append(failed, fl...)
	}
	// What it is now, read again.
	after, _, _ := serverRead(target, this, serverOpts{private: private, network: o.network, port: o.port, wg: o.wg, portAsked: o.portAsked, networkAsked: o.networkAsked, head: o.head, headKey: o.headKey, restart: o.restart, backupTo: o.backupTo, admin: o.admin, rootLogin: o.rootLogin})
	after.Done = done
	if _, made := todo["admin"]; made {
		for _, s := range after.Steps {
			if s.Name == "admin" && s.State == "warn" {
				after.Next = s.Fix
			}
		}
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, after); err != nil {
			return err
		}
	} else {
		var b strings.Builder
		for _, d := range done {
			fmt.Fprintf(&b, "%s: done: %s\n", target.ID, d)
		}
		b.WriteString(textServer(after))
		if after.Next != "" {
			fmt.Fprintf(&b, "next: %s\n", after.Next)
		}
		if _, err := io.WriteString(out, b.String()); err != nil {
			return err
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("%s: not done: %s", target.ID, strings.Join(failed, "; "))
	}
	return nil
}

// serverPlan is what setup does of steps, in serverOrder: each step to do
// (only those named by --step, when any) and the plan's lines.
func serverPlan(steps []ServerStep, only []string) (todo map[string]ServerStep, plan []string) {
	todo = map[string]ServerStep{}
	wanted := func(name string) bool { return len(only) == 0 || slices.Contains(only, name) }
	for _, name := range serverOrder {
		if !wanted(name) {
			continue
		}
		for _, s := range steps {
			if s.Name == name && s.State == "todo" {
				todo[name] = s
				plan = append(plan, name+": "+s.Fix)
			}
		}
	}
	for _, s := range steps {
		// --port or --network of a hub that runs: the plan says it is left
		// as it is, so -n and the question do not pass over it.
		if _, left, ok := strings.Cut(s.Detail, "; setup does not change a hub that runs: "); ok && s.Name == "wireguard" && len(plan) > 0 && wanted("wireguard") {
			plan = append(plan, "wireguard: not changed, "+left+" ("+s.Fix+")")
		}
	}
	return todo, plan
}

// rootLoginTweak is the root-login step's tweak and what it says, by the
// drop-in it writes.
func rootLoginTweak(p keysOnlyPlan) (name, what string) {
	if p.of.file == rootForcedCommandsDropIn.file {
		return "ssh-root-forced-commands", "root logs in over SSH only to run its keys' forced commands: PermitRootLogin forced-commands-only in " + p.dropIn + " (lmice server setup --root-login forced-commands-only)"
	}
	return "ssh-no-root-login", "root cannot log in over SSH: PermitRootLogin no in " + p.dropIn + " (lmice server setup)"
}

// serverImpliedHead is the head a setup run without --head takes: the one
// the server records (/etc/linuxmice/head, read as wg_head), when the
// account running it keeps no fleet folder of its own; else none.
func serverImpliedHead(o serverOpts, f serverFacts, here func() bool) string {
	if o.head != "" || f.hub.head == "" || here() {
		return ""
	}
	return f.hub.head
}

// serverHeadRecord is what a step says of its tweak with --head: where the
// account running setup has no fleet folder, the head's own record holds it.
func serverHeadRecord(head, said string, here func() bool) string {
	if head != "" && strings.HasPrefix(said, "not recorded") && !here() {
		return "noted in " + head + "'s fleet folder (the head's own record, below)"
	}
	return said
}

// serverSave records a step's tweak; a test replaces it.
var serverSave = saveTweak

// serverRecordsHere: this account has a fleet folder that setup's tweaks
// go to.
var serverRecordsHere = func() bool {
	_, err := fleetFilePath()
	return err == nil
}

// serverApplied reads the script's apply and records a tweak for each step
// it finished.
func serverApplied(device, output, private string, reason func(string) string) (done, failed []string) {
	date := backupDate()
	var wrote, removed, rules []string
	for _, kv := range probe.Lines(output) {
		key, value := kv.Key, kv.Value
		switch key {
		case "failed":
			step, why, _ := strings.Cut(value, "|")
			failed = append(failed, step+": "+why)
		case "wrote", "aside", "added", "installed":
			wrote = append(wrote, key+"="+value)
		case "removed":
			removed = append(removed, value)
		case "rule", "wg":
			rules = append(rules, value)
		case "done":
			t := serverTweak(value, private, wrote, removed, rules)
			t.Why, t.Since = reason(value), date
			done = append(done, value+" (tweak "+t.Name+" "+serverSave(device, t, "lmice server setup", true)+")")
			wrote, removed, rules = nil, nil, nil
		case "error":
			failed = append(failed, value)
		}
	}
	return done, failed
}

// serverHardenVars are the harden step's files, lmice harden's own
// (lmiceroot's), for server-setup.sh in base64; the unit names nft as @NFT@,
// which the step replaces with nft's path on the server.
func serverHardenVars() []string {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	return []string{
		"HARDEN_NFT=" + b64(lmiceroot.HardenRules),
		"HARDEN_UNIT=" + b64(lmiceroot.HardenUnitText("@NFT@")),
		"HARDEN_SYSCTL=" + b64(lmiceroot.HardenSysctlText),
		"HARDEN_MODPROBE=" + b64(lmiceroot.HardenModprobeText),
	}
}

// serverTweak is the record of one finished step.
func serverTweak(step, private string, wrote, removed, rules []string) Tweak {
	var paths, files []string
	for _, w := range wrote {
		key, value, _ := strings.Cut(w, "=")
		switch key {
		case "wrote":
			paths = append(paths, value)
			files = append(files, value)
		case "aside":
			_, to, _ := strings.Cut(value, "|")
			files = append(files, "old copy "+to)
		}
	}
	switch step {
	case "admin":
		return Tweak{Name: "server-admin", What: "an account other than root with sudo without a password, the journal (group systemd-journal) and root's SSH keys, added by lmice server setup so root login can go off: " + strings.Join(files, ", "), Paths: paths}
	case "harden":
		return Tweak{Name: "network-hardening", What: "what lmice harden apply does, by lmice server setup: TCP packets with IPv4 options and incoming IPv6 fragments other than loopback's dropped before connection tracking (nft tables ip lmice_harden and ip6 lmice_harden6, CVE-2026-98432 and CVE-2026-139281, loaded at boot by lmice-harden.service), multipath TCP off, SCTP kept from loading: " + strings.Join(files, ", "), Paths: []string{"/etc/linuxmice/harden.nft", "/etc/systemd/system/lmice-harden.service", "/etc/sysctl.d/90-lmice-harden.conf", "/etc/modprobe.d/lmice-harden.conf"}}
	case "updates":
		return Tweak{Name: "security-updates", What: "unattended-upgrades on (lmice server setup): " + strings.Join(files, ", "), Paths: []string{"/etc/apt/apt.conf.d/20auto-upgrades"}}
	case "docker":
		return Tweak{Name: "docker-daemon", What: fmt.Sprintf("Docker: live-restore on, json-file logs capped at %s x %s (lmice server setup): %s", serverLogSize, serverLogFiles, strings.Join(files, ", ")), Paths: []string{"/etc/docker/daemon.json"}}
	case "wireguard":
		return Tweak{Name: "wireguard-hub", What: fmt.Sprintf("the server is the hub of its own WireGuard network (lmice server setup): %s; its key made here and never printed, loaded by PostUp; wg-quick@%s at boot; members reach the server only (lmice server members): %s", strings.Join(rules, ", "), private, strings.Join(files, ", ")), Paths: []string{"/etc/wireguard/" + private + ".conf", "/etc/wireguard/" + private + ".key"}}
	case "head-account", "head-probe", "head-polkit", "head-members", "head-backup", "head-lmice", "head-watch", "head-sudo":
		t, _ := headTweak(step, files, paths)
		return t
	case "firewall":
		what := fmt.Sprintf("ufw on, incoming denied by default, SSH only on %s (lmice server setup)", private)
		if private != "tailscale0" && slices.ContainsFunc(rules, func(r string) bool { return strings.HasSuffix(r, "/udp") }) {
			what = fmt.Sprintf("ufw on, incoming denied by default, WireGuard's port the only public one; on %s SSH from admin members only, every member to the other ports (lmice server setup)", private)
		}
		if len(rules) > 0 {
			what += "; added: " + strings.Join(rules, ", ")
		}
		if len(removed) > 0 {
			what += "; removed: " + strings.Join(removed, ", ")
		}
		if len(files) > 0 {
			what += "; " + strings.Join(files, ", ")
		}
		paths := []string{"/etc/ufw/user.rules", "/etc/ufw/user6.rules", "/etc/ufw/ufw.conf"}
		if slices.ContainsFunc(wrote, func(w string) bool { return strings.HasSuffix(w, "/etc/sysctl.d/90-lmice-wireguard.conf") }) {
			what += "; IP forwarding on for the sites, " + private + " to " + private + " only (ufw refuses every other route)"
			paths = append(paths, "/etc/sysctl.d/90-lmice-wireguard.conf", "/etc/default/ufw")
		}
		if slices.Contains(rules, "iptables lmice-forward and lmice-docker") {
			what += "; the hub's own iptables rules in /etc/wireguard/" + private + ".rules, loaded by its PostUp: forwarded ICMP to the sites only, Docker's published ports never from a site or the public interface"
			paths = append(paths, "/etc/wireguard/"+private+".rules", "/etc/wireguard/"+private+".conf")
		}
		return Tweak{Name: "firewall", What: what, Paths: paths}
	}
	return Tweak{Name: "server-" + step, What: step + " (lmice server setup)", Paths: paths}
}

// textServer is one machine's answer for a person.
func textServer(r ServerReport) string {
	var b strings.Builder
	if r.Status != "ok" {
		fmt.Fprintf(&b, "%s: %s: %s\n", r.Device, r.Status, r.Detail)
		return b.String()
	}
	members := ""
	if r.Members > 0 {
		members = fmt.Sprintf(", %d member(s): lmice server members -d %s", r.Members, r.Device)
	}
	fmt.Fprintf(&b, "%s (%s, lmice logs in as %s; private network %s%s):\n", r.Device, cmp.Or(r.OS, "Linux"), r.As, r.Private, members)
	words := map[string]string{"ok": "ok", "todo": "to do", "blocked": "blocked", "warn": "warn"}
	count := map[string]int{}
	for _, s := range r.Steps {
		count[s.State]++
		fmt.Fprintf(&b, "  %-8s %-12s %s\n", words[s.State], s.Name, s.Detail)
		if s.Fix != "" {
			fmt.Fprintf(&b, "  %-8s %-12s %s\n", "", "", strings.ReplaceAll(s.Fix, "DATE", backupDate()))
		}
	}
	privateWord := ""
	if r.Private != serverPrivate {
		privateWord = " --private " + r.Private
	}
	if r.Head != "" {
		// The head's key and backup recipient too: without them the
		// plan it names leaves out the head's reach key and its backup.
		privateWord += " --head " + r.Head + r.headArgs
	}
	switch {
	case count["todo"] > 0:
		fmt.Fprintf(&b, "%d to do: lmice server setup -d %s%s -n shows the plan, -y does it\n", count["todo"], r.Device, privateWord)
	case count["blocked"] > 0:
		fmt.Fprintf(&b, "%d blocked: each says what comes first\n", count["blocked"])
	default:
		fmt.Fprintf(&b, "nothing to set up\n")
	}
	return b.String()
}
