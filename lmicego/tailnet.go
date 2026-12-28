package main

// `lmice tailnet`: the Tailscale network as the devices see it, read-only
// (ADR 0092).
//
// Who is on it (every node, managed by LinuxMice or not: hostname, OS,
// address, tags, online) and, for each fleet device and server, how Tailscale
// is set there: version, Tailscale SSH, Serve and Funnel, exit node,
// advertised routes, Tailnet Lock, and where its DNS queries go. Nothing here
// changes anything; the fixes are named.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
)

const (
	tailnetSchema            = "linuxmice.tailnet.v1"
	tailnetTimeout           = 40 * time.Second
	tailnetLockSignersMax    = 3
	tailnetKeyExpiryWarnDays = 14
)

var cmdTailnet = Command{
	Name:    "tailnet",
	About:   "The Tailscale network: who is on it, and how each device has Tailscale set (SSH, Serve, Funnel, version, lock)",
	Details: "Read-only. The roster comes from this device's `tailscale status` (every node, managed by lmice or not: name, OS, address, tags, online, and when its node key expires: `key expiry off` or the day, a warn finding within 14 days or once expired; JSON key_expiry, key_expired). Every fleet device is then asked at once how its own Tailscale is set: version, Tailscale SSH, Serve sites and Funnel, exit node, advertised routes, Tailnet Lock, and where its DNS goes (Tailscale's DNS on or off, the resolvers the tailnet hands it, MagicDNS, split-DNS routes, and the system's own resolvers; on Linux, per systemd-resolved link: which links take every name, each with its resolvers, and which only their own domains), shown as a `dns:` line under each device. Findings name what is out of line with the posture the fleet keeps (Tailscale SSH off, no Funnel, one version everywhere) and the command that fixes it; Attention carries them. The access policy itself lives in the Tailscale admin console.",
	Example: "lmice tailnet; lmice tailnet --format json",
	Changes: false,
	Data:    dataMachine,
	options: "Options: --config FILE, -o json\n",
	run:     runTailnet,
}

const tailnetProbeUnix = `ts=$(command -v tailscale 2>/dev/null || { [ -x /Applications/Tailscale.app/Contents/MacOS/Tailscale ] && echo /Applications/Tailscale.app/Contents/MacOS/Tailscale; })
[ -n "$ts" ] || { echo "tailscale=absent"; exit 0; }
echo "version=$("$ts" version 2>/dev/null | head -n1)"
echo "lock=$("$ts" lock status 2>/dev/null | head -n1)"
echo "lockjson<<END"; "$ts" lock status --json 2>/dev/null; echo; echo "END"
echo "prefs<<END"; "$ts" debug prefs 2>/dev/null; echo; echo "END"
echo "serve<<END"; "$ts" serve status --json 2>/dev/null; echo; echo "END"
if command -v ss >/dev/null 2>&1; then echo "listen<<END"; ss -Hltn 2>/dev/null | awk '{print $4}'; echo; echo "END"
elif command -v lsof >/dev/null 2>&1; then echo "listen<<END"; lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print $9}'; echo; echo "END"
fi
echo "self<<END"; "$ts" status --json --peers=false 2>/dev/null; echo; echo "END"
echo "dns<<END"; "$ts" dns status --json 2>/dev/null; echo; echo "END"
echo "sysdns<<END"
if command -v resolvectl >/dev/null 2>&1 && resolvectl dns 2>/dev/null; then
echo "END"; echo "rdomain<<END"; resolvectl domain 2>/dev/null
echo "END"; echo "rdefault<<END"; resolvectl default-route 2>/dev/null
elif [ -x /usr/sbin/scutil ]; then /usr/sbin/scutil --dns 2>/dev/null | awk '/^resolver #/{n++} /scoped queries/{exit} n==1 && /nameserver\[/{print $3}'
else grep '^nameserver' /etc/resolv.conf 2>/dev/null; fi
echo "END"
`

const tailnetProbeWindows = `$ErrorActionPreference = 'SilentlyContinue'
$ts = (Get-Command tailscale -ErrorAction SilentlyContinue | Select-Object -First 1).Source
if (-not $ts) { $ts = 'C:\Program Files\Tailscale\tailscale.exe' }
if (-not (Test-Path $ts)) { 'tailscale=absent'; exit 0 }
"version=$((& $ts version | Select-Object -First 1))"
"lock=$((& $ts lock status | Select-Object -First 1))"
'lockjson<<END'; & $ts lock status --json; 'END'
'prefs<<END'; & $ts debug prefs; 'END'
'serve<<END'; & $ts serve status --json; 'END'
if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) { 'listen<<END'; Get-NetTCPConnection -State Listen | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort)" }; 'END' }
'self<<END'; & $ts status --json --peers=false; 'END'
'dns<<END'; & $ts dns status --json; 'END'
'sysdns<<END'
$live = @(Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object ifIndex)
Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $live -contains $_.InterfaceIndex } | ForEach-Object { $_.ServerAddresses }
'END'
`

type tailnetListener struct {
	addr string
	port uint16
}

// TailnetServeSite is one Tailscale Serve site on a node.
type TailnetServeSite struct {
	Kind      string  `json:"kind"`
	Port      uint16  `json:"port"`
	Path      string  `json:"path"`
	Target    string  `json:"target"`
	LocalPort *uint16 `json:"local_port"`
	Listening *bool   `json:"listening"`
	Off       string  `json:"off"`
}

// TailnetDNSLink is one systemd-resolved link with resolvers or domains.
type TailnetDNSLink struct {
	Link         string   `json:"link"`
	Servers      []string `json:"servers"`
	Domains      []string `json:"domains"`
	DefaultRoute *bool    `json:"default_route"`
}

// TailnetNode is one node in `lmice tailnet -o json`.
type TailnetNode struct {
	Name             string              `json:"name"`
	Device           string              `json:"device"`
	OS               string              `json:"os"`
	Address          string              `json:"address"`
	Tags             []string            `json:"tags"`
	Online           bool                `json:"online"`
	LastSeen         string              `json:"last_seen"`
	KeyExpiry        *string             `json:"key_expiry"`
	KeyExpired       *bool               `json:"key_expired"`
	Status           string              `json:"status"`
	Detail           string              `json:"detail"`
	Version          string              `json:"version"`
	SSH              *bool               `json:"ssh"`
	Funnel           *bool               `json:"funnel"`
	Serve            []string            `json:"serve"`
	ExitNode         *bool               `json:"exit_node"`
	ExitNodeLAN      *bool               `json:"exit_node_lan"`
	AdvertisedRoutes []string            `json:"advertised_routes"`
	ShieldsUp        *bool               `json:"shields_up"`
	Lock             *bool               `json:"lock"`
	LockSigners      *int                `json:"lock_signers"`
	LockSigner       *bool               `json:"lock_signer"`
	DNSTailscale     *bool               `json:"dns_tailscale"`
	DNSResolvers     []string            `json:"dns_resolvers"`
	MagicDNS         *bool               `json:"magic_dns"`
	DNSSplitRoutes   map[string][]string `json:"dns_split_routes"`
	SystemDNS        []string            `json:"system_dns"`
	DNSLinks         []TailnetDNSLink    `json:"dns_links"`
	DNS              *string             `json:"dns"`
	ServeSites       []TailnetServeSite  `json:"serve_sites"`

	hasListeners bool
	listeners    []tailnetListener
}

func newTailnetNode() TailnetNode {
	return TailnetNode{
		Tags:             []string{},
		Serve:            []string{},
		AdvertisedRoutes: []string{},
		DNSResolvers:     []string{},
		DNSSplitRoutes:   map[string][]string{},
		SystemDNS:        []string{},
		DNSLinks:         []TailnetDNSLink{},
		ServeSites:       []TailnetServeSite{},
	}
}

// TailnetFinding is one posture finding in `lmice tailnet`.
type TailnetFinding struct {
	Node     string `json:"node"`
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Text     string `json:"text"`
	Fix      string `json:"fix"`
}

// TailnetReport is `lmice tailnet -o json`.
type TailnetReport struct {
	SchemaVersion string           `json:"schema_version"`
	Tailnet       string           `json:"tailnet"`
	NewestVersion string           `json:"newest_version"`
	Nodes         []TailnetNode    `json:"nodes"`
	Findings      []TailnetFinding `json:"findings"`
	Detail        string           `json:"detail"`
}

// Replaced by tests so they never contact Tailscale or SSH.
var (
	tailnetRosterFunc = tailnetRoster
	tailnetProbeFunc  = tailnetProbeDevice
	tailnetTodayFunc  = func() int64 { return time.Now().Unix() / 86400 }
)

func boolPtr(v bool) *bool       { return &v }
func stringPtr(v string) *string { return &v }
func intPtr(v int) *int          { return &v }
func u16Ptr(v uint16) *uint16    { return &v }

// tailnetSections parses `key=value` lines and `key<<END ... END` blocks.
func tailnetSections(text string) (map[string]string, map[string]string) {
	singles := map[string]string{}
	blocks := map[string]string{}
	var openName string
	var openBody strings.Builder
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		if openName != "" {
			trimmedRight := strings.TrimRight(line, " \t")
			if rest, ok := strings.CutSuffix(trimmedRight, "END"); ok {
				restTrim := strings.TrimSpace(rest)
				if restTrim == "" || strings.HasSuffix(rest, "}") || strings.HasSuffix(rest, "]") {
					if restTrim != "" {
						openBody.WriteString(rest)
						openBody.WriteByte('\n')
					}
					blocks[openName] = openBody.String()
					openName = ""
					openBody.Reset()
					continue
				}
			}
			openBody.WriteString(line)
			openBody.WriteByte('\n')
			continue
		}
		if name, ok := strings.CutSuffix(line, "<<END"); ok {
			openName = name
			openBody.Reset()
		} else if k, v, ok := strings.Cut(line, "="); ok {
			singles[k] = strings.TrimSpace(v)
		}
	}
	return singles, blocks
}

func jsonStrings(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return []string{}
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func tailnetKeyExpiry(entry map[string]any) (*string, *bool) {
	day := "off"
	if when, ok := entry["KeyExpiry"].(string); ok && len(when) >= 10 {
		day = when[:10]
	}
	expired, _ := entry["Expired"].(bool)
	return stringPtr(day), boolPtr(expired)
}

func jsonAddrs(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return []string{}
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if m, ok := item.(map[string]any); ok {
			if addr, ok := m["Addr"].(string); ok {
				out = append(out, addr)
			}
		}
	}
	return out
}

func tailnetResolverAddresses(text string) []string {
	found := []string{}
	for _, token := range strings.Fields(text) {
		token = strings.Trim(token, ",;")
		if idx := strings.IndexAny(token, "#%"); idx >= 0 {
			token = token[:idx]
		}
		if _, err := netip.ParseAddr(token); err == nil && !slices.Contains(found, token) {
			found = append(found, token)
		}
	}
	return found
}

type resolvedLine struct {
	name, rest string
}

func tailnetResolvedLines(text string) []resolvedLine {
	var out []resolvedLine
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(line, "Global:"); ok {
			out = append(out, resolvedLine{name: "global", rest: strings.TrimSpace(rest)})
			continue
		}
		rest, ok := strings.CutPrefix(line, "Link ")
		if !ok {
			continue
		}
		_, rest, ok = strings.Cut(rest, " (")
		if !ok {
			continue
		}
		name, rest, ok := strings.Cut(rest, "):")
		if !ok {
			continue
		}
		out = append(out, resolvedLine{name: name, rest: strings.TrimSpace(rest)})
	}
	return out
}

func tailnetResolvedLinks(dns string, domain, def *string) []TailnetDNSLink {
	links := []TailnetDNSLink{}
	for _, l := range tailnetResolvedLines(dns) {
		var dr *bool
		if l.name == "global" {
			dr = boolPtr(true)
		}
		links = append(links, TailnetDNSLink{
			Link:         l.name,
			Servers:      tailnetResolverAddresses(l.rest),
			Domains:      []string{},
			DefaultRoute: dr,
		})
	}
	if domain != nil {
		for _, l := range tailnetResolvedLines(*domain) {
			for i := range links {
				if links[i].Link == l.name {
					f := strings.Fields(l.rest)
					if f == nil {
						f = []string{}
					}
					links[i].Domains = f
					break
				}
			}
		}
	}
	if def != nil {
		for _, l := range tailnetResolvedLines(*def) {
			for i := range links {
				if links[i].Link == l.name {
					switch l.rest {
					case "yes":
						links[i].DefaultRoute = boolPtr(true)
					case "no":
						links[i].DefaultRoute = boolPtr(false)
					default:
						links[i].DefaultRoute = nil
					}
					break
				}
			}
		}
	}
	kept := make([]TailnetDNSLink, 0, len(links))
	for _, l := range links {
		if len(l.Servers) > 0 || len(l.Domains) > 0 {
			kept = append(kept, l)
		}
	}
	return kept
}

func tailnetParseListeners(text string) []tailnetListener {
	out := []tailnetListener{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		idx := strings.LastIndexByte(line, ':')
		if idx < 0 {
			continue
		}
		addr := strings.TrimSuffix(strings.TrimPrefix(line[:idx], "["), "]")
		port, err := strconv.ParseUint(line[idx+1:], 10, 16)
		if err != nil {
			continue
		}
		out = append(out, tailnetListener{addr: addr, port: uint16(port)})
	}
	return out
}

func tailnetLocalTarget(target string) (string, uint16, bool) {
	rest := target
	if _, after, ok := strings.Cut(target, "://"); ok {
		rest = after
	}
	hostPort, _, _ := strings.Cut(rest, "/")
	idx := strings.LastIndexByte(hostPort, ':')
	if idx < 0 {
		return "", 0, false
	}
	host := hostPort[:idx]
	if host != "127.0.0.1" && host != "localhost" {
		return "", 0, false
	}
	port, err := strconv.ParseUint(hostPort[idx+1:], 10, 16)
	if err != nil {
		return "", 0, false
	}
	return host, uint16(port), true
}

func tailnetListens(listeners []tailnetListener, host string, port uint16) bool {
	for _, l := range listeners {
		if l.port != port {
			continue
		}
		switch l.addr {
		case "*", "0.0.0.0", "::", "127.0.0.1", "::ffff:127.0.0.1":
			return true
		case "::1":
			if host == "localhost" {
				return true
			}
		}
	}
	return false
}

func tailnetServeSite(hasListeners bool, listeners []tailnetListener, kind string, port uint16, path, target, off string) TailnetServeSite {
	site := TailnetServeSite{
		Kind:   kind,
		Port:   port,
		Path:   path,
		Target: target,
		Off:    off,
	}
	if host, lp, ok := tailnetLocalTarget(target); ok {
		site.LocalPort = u16Ptr(lp)
		if hasListeners {
			site.Listening = boolPtr(tailnetListens(listeners, host, lp))
		}
	}
	return site
}

func parseJSONObject(text string) map[string]any {
	var m map[string]any
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		return nil
	}
	return m
}

func tailnetFold(node *TailnetNode, text string) {
	if node.Tags == nil {
		node.Tags = []string{}
	}
	if node.Serve == nil {
		node.Serve = []string{}
	}
	if node.AdvertisedRoutes == nil {
		node.AdvertisedRoutes = []string{}
	}
	if node.DNSResolvers == nil {
		node.DNSResolvers = []string{}
	}
	if node.DNSSplitRoutes == nil {
		node.DNSSplitRoutes = map[string][]string{}
	}
	if node.SystemDNS == nil {
		node.SystemDNS = []string{}
	}
	if node.DNSLinks == nil {
		node.DNSLinks = []TailnetDNSLink{}
	}
	if node.ServeSites == nil {
		node.ServeSites = []TailnetServeSite{}
	}

	singles, blocks := tailnetSections(text)
	if singles["tailscale"] == "absent" {
		node.Status = "no-tailscale"
		node.Detail = "Tailscale is not installed"
		return
	}
	node.Status = "ok"
	node.Version = singles["version"]
	if line, ok := singles["lock"]; ok {
		lower := strings.ToLower(line)
		switch {
		case strings.Contains(lower, "not enabled"):
			node.Lock = boolPtr(false)
		case strings.Contains(lower, "is enabled"):
			node.Lock = boolPtr(true)
		}
	}
	if raw, ok := blocks["lockjson"]; ok {
		if lock := parseJSONObject(raw); lock != nil {
			if enabled, _ := lock["Enabled"].(bool); enabled {
				trusted := []string{}
				if keys, ok := lock["TrustedKeys"].([]any); ok {
					for _, item := range keys {
						if m, ok := item.(map[string]any); ok {
							if pub, ok := m["Public"].(string); ok {
								trusted = append(trusted, pub)
							}
						}
					}
				}
				node.LockSigners = intPtr(len(trusted))
				if own, ok := lock["PublicKey"].(string); ok {
					node.LockSigner = boolPtr(slices.Contains(trusted, own))
				}
			}
		}
	}
	if raw, ok := blocks["prefs"]; ok {
		if prefs := parseJSONObject(raw); prefs != nil {
			if v, ok := prefs["RunSSH"].(bool); ok {
				node.SSH = boolPtr(v)
			}
			if v, ok := prefs["ShieldsUp"].(bool); ok {
				node.ShieldsUp = boolPtr(v)
			}
			if id, ok := prefs["ExitNodeID"].(string); ok {
				node.ExitNode = boolPtr(id != "")
			}
			if v, ok := prefs["ExitNodeAllowLANAccess"].(bool); ok {
				node.ExitNodeLAN = boolPtr(v)
			}
			node.AdvertisedRoutes = jsonStrings(prefs["AdvertiseRoutes"])
			if v, ok := prefs["CorpDNS"].(bool); ok {
				node.DNSTailscale = boolPtr(v)
			}
		}
	}
	if raw, ok := blocks["dns"]; ok {
		if dns := parseJSONObject(raw); dns != nil {
			if on, ok := dns["TailscaleDNS"].(bool); ok {
				node.DNSTailscale = boolPtr(on)
			}
			if ct, ok := dns["CurrentTailnet"].(map[string]any); ok {
				if v, ok := ct["MagicDNSEnabled"].(bool); ok {
					node.MagicDNS = boolPtr(v)
				}
			}
			node.DNSResolvers = jsonAddrs(dns["Resolvers"])
			if routes, ok := dns["SplitDNSRoutes"].(map[string]any); ok {
				split := make(map[string][]string, len(routes))
				for domain, to := range routes {
					split[domain] = jsonAddrs(to)
				}
				node.DNSSplitRoutes = split
			}
		}
	}
	if raw, ok := blocks["sysdns"]; ok {
		node.SystemDNS = tailnetResolverAddresses(raw)
		var domPtr, defPtr *string
		if d, ok := blocks["rdomain"]; ok {
			domPtr = &d
		}
		if d, ok := blocks["rdefault"]; ok {
			defPtr = &d
		}
		node.DNSLinks = tailnetResolvedLinks(raw, domPtr, defPtr)
	}
	if raw, ok := blocks["listen"]; ok {
		node.hasListeners = true
		node.listeners = tailnetParseListeners(raw)
	}
	if raw, ok := blocks["serve"]; ok {
		if serve := parseJSONObject(raw); serve != nil {
			funnel := false
			if hosts, ok := serve["AllowFunnel"].(map[string]any); ok {
				for _, on := range hosts {
					if b, ok := on.(bool); ok && b {
						funnel = true
						break
					}
				}
			}
			node.Funnel = boolPtr(funnel)
			if web, ok := serve["Web"].(map[string]any); ok {
				for host, siteVal := range web {
					var port uint16
					if idx := strings.LastIndexByte(host, ':'); idx >= 0 {
						if p, err := strconv.ParseUint(host[idx+1:], 10, 16); err == nil {
							port = uint16(p)
						}
					}
					siteMap, _ := siteVal.(map[string]any)
					handlers, _ := siteMap["Handlers"].(map[string]any)
					for path, hVal := range handlers {
						hMap, _ := hVal.(map[string]any)
						target := "?"
						for _, key := range []string{"Proxy", "Path", "Text"} {
							if s, ok := hMap[key].(string); ok {
								target = s
								break
							}
						}
						node.Serve = append(node.Serve, fmt.Sprintf("https://%s%s -> %s", host, path, target))
						setPath := ""
						if path != "/" {
							setPath = " --set-path=" + path
						}
						node.ServeSites = append(node.ServeSites, tailnetServeSite(
							node.hasListeners, node.listeners, "https", port, path, target,
							fmt.Sprintf("tailscale serve --https=%d%s off", port, setPath),
						))
					}
				}
			}
			if tcp, ok := serve["TCP"].(map[string]any); ok {
				for portStr, ruleVal := range tcp {
					rule, _ := ruleVal.(map[string]any)
					target, ok := rule["TCPForward"].(string)
					if !ok {
						continue
					}
					node.Serve = append(node.Serve, fmt.Sprintf("tcp :%s -> %s", portStr, target))
					flag := "tcp"
					if https, _ := rule["HTTPS"].(bool); https {
						flag = "tls-terminated-tcp"
					}
					p, _ := strconv.ParseUint(portStr, 10, 16)
					node.ServeSites = append(node.ServeSites, tailnetServeSite(
						node.hasListeners, node.listeners, "tcp", uint16(p), "/", target,
						fmt.Sprintf("tailscale serve --%s=%s off", flag, portStr),
					))
				}
			}
			sort.Strings(node.Serve)
			sort.Slice(node.ServeSites, func(i, j int) bool {
				a, b := node.ServeSites[i], node.ServeSites[j]
				if a.Port != b.Port {
					return a.Port < b.Port
				}
				if a.Kind != b.Kind {
					return a.Kind < b.Kind
				}
				return a.Path < b.Path
			})
		}
	}
	if raw, ok := blocks["self"]; ok {
		if status := parseJSONObject(raw); status != nil {
			if me, ok := status["Self"].(map[string]any); ok {
				if node.Name == "" {
					node.Name, _ = me["HostName"].(string)
				}
				if node.Address == "" {
					if ips := jsonStrings(me["TailscaleIPs"]); len(ips) > 0 {
						node.Address = ips[0]
					}
				}
				if node.OS == "" {
					node.OS, _ = me["OS"].(string)
				}
				if len(node.Tags) == 0 {
					node.Tags = jsonStrings(me["Tags"])
				}
				node.KeyExpiry, node.KeyExpired = tailnetKeyExpiry(me)
			}
		}
	}
	ver := node.Version
	if ver == "" {
		ver = "?"
	}
	sshState := "?"
	if node.SSH != nil {
		if *node.SSH {
			sshState = "on"
		} else {
			sshState = "off"
		}
	}
	serveText := "no Serve"
	if len(node.Serve) > 0 {
		if node.Funnel != nil && *node.Funnel {
			serveText = fmt.Sprintf("%d Serve site(s), FUNNEL ON", len(node.Serve))
		} else {
			serveText = fmt.Sprintf("%d Serve site(s), tailnet only", len(node.Serve))
		}
	}
	node.Detail = fmt.Sprintf("Tailscale %s; SSH %s; %s", ver, sshState, serveText)
}

func tailnetRoster() (map[string]TailnetNode, string) {
	ts := ""
	for _, program := range []string{"tailscale", "/Applications/Tailscale.app/Contents/MacOS/Tailscale"} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := exec.CommandContext(ctx, program, "version").Run()
		cancel()
		if err == nil {
			ts = program
			break
		}
	}
	if ts == "" {
		return map[string]TailnetNode{}, ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, ts, "status", "--json").Output()
	if err != nil {
		return map[string]TailnetNode{}, ""
	}
	return tailnetParseRoster(out)
}

func tailnetParseRoster(raw []byte) (map[string]TailnetNode, string) {
	status := parseJSONObject(string(raw))
	if status == nil {
		return map[string]TailnetNode{}, ""
	}
	tailnet := ""
	if ct, ok := status["CurrentTailnet"].(map[string]any); ok {
		tailnet, _ = ct["MagicDNSSuffix"].(string)
	}
	nodes := map[string]TailnetNode{}
	add := func(entry map[string]any) {
		id, _ := entry["ID"].(string)
		if id == "" {
			return
		}
		n := newTailnetNode()
		n.Name, _ = entry["HostName"].(string)
		n.OS, _ = entry["OS"].(string)
		if ips := jsonStrings(entry["TailscaleIPs"]); len(ips) > 0 {
			n.Address = ips[0]
		}
		n.Tags = jsonStrings(entry["Tags"])
		n.Online, _ = entry["Online"].(bool)
		if ls, ok := entry["LastSeen"].(string); ok {
			if len(ls) >= 10 {
				n.LastSeen = ls[:10]
			} else {
				n.LastSeen = ls
			}
		}
		n.Status = "unmanaged"
		n.Detail = "on the tailnet, not a fleet device"
		n.KeyExpiry, n.KeyExpired = tailnetKeyExpiry(entry)
		nodes[id] = n
	}
	if self, ok := status["Self"].(map[string]any); ok {
		add(self)
	}
	if peers, ok := status["Peer"].(map[string]any); ok {
		for _, v := range peers {
			if entry, ok := v.(map[string]any); ok {
				add(entry)
			}
		}
	}
	return nodes, tailnet
}

func tailnetProbeDevice(m Machine, thisDevice string) (string, error) {
	if m.Windows {
		argv, stdin := windowsCommandOn(m, thisDevice, tailnetProbeWindows)
		r := runOn(m, thisDevice, argv, stdin, tailnetTimeout)
		if r.Err != nil && !r.Started {
			return "", r.Err
		}
		if strings.HasPrefix(strings.TrimSpace(r.Stdout), "locked:") {
			return "", fmt.Errorf("%s is locked (lmice access off); unlock it: lmice windows ssh on --device %s", m.ID, m.ID)
		}
		if r.Code == 255 {
			return "", fmt.Errorf("%s: %s", m.ID, strings.TrimSpace(r.Stderr))
		}
		if r.TimedOut {
			return "", fmt.Errorf("%s: timed out", m.ID)
		}
		return r.Stdout + r.Stderr, nil
	}
	r := runOn(m, thisDevice, []string{"sh", "-s"}, tailnetProbeUnix, tailnetTimeout)
	if !r.Started && r.Err != nil {
		return "", r.Err
	}
	if r.TimedOut {
		return "", fmt.Errorf("%s: timed out", m.ID)
	}
	if r.Code == 255 || strings.TrimSpace(r.Stdout) == "" {
		msg := firstLine(strings.TrimSpace(r.Stderr))
		if msg == "" && r.Err != nil {
			msg = r.Err.Error()
		}
		if msg == "" {
			msg = "no answer"
		}
		return "", fmt.Errorf("%s", msg)
	}
	return r.Stdout, nil
}

func tailnetVersionKey(version string) []uint64 {
	if idx := strings.IndexAny(version, "- "); idx >= 0 {
		version = version[:idx]
	}
	if version == "" {
		return nil
	}
	parts := strings.Split(version, ".")
	out := make([]uint64, len(parts))
	for i, p := range parts {
		out[i], _ = strconv.ParseUint(p, 10, 64)
	}
	return out
}

func tailnetVersionLess(a, b string) bool {
	ka, kb := tailnetVersionKey(a), tailnetVersionKey(b)
	for i := 0; i < len(ka) && i < len(kb); i++ {
		if ka[i] != kb[i] {
			return ka[i] < kb[i]
		}
	}
	return len(ka) < len(kb)
}

func tailnetServeLabel(site TailnetServeSite) string {
	if site.Kind == "tcp" {
		return fmt.Sprintf("tcp :%d", site.Port)
	}
	if site.Path == "/" {
		return fmt.Sprintf(":%d", site.Port)
	}
	return fmt.Sprintf(":%d%s", site.Port, site.Path)
}

func tailnetFindings(nodes []TailnetNode, newest string) []TailnetFinding {
	found := []TailnetFinding{}
	maxSigners := 0
	for _, node := range nodes {
		if node.LockSigners != nil && *node.LockSigners > maxSigners {
			maxSigners = *node.LockSigners
		}
	}
	if maxSigners > tailnetLockSignersMax {
		signers := []string{}
		for _, node := range nodes {
			if node.LockSigner != nil && *node.LockSigner {
				who := node.Device
				if who == "" {
					who = node.Name
				}
				signers = append(signers, who)
			}
		}
		read := "none of the fleet's devices lmice read holds one"
		if len(signers) > 0 {
			read = "of the devices lmice read, these hold one: " + strings.Join(signers, ", ")
		}
		found = append(found, TailnetFinding{
			Node:     "tailnet",
			Code:     "lock-signers",
			Severity: "warn",
			Text:     fmt.Sprintf("Tailnet Lock trusts %d signing keys, and each can admit any device to the tailnet; %s", maxSigners, read),
			Fix:      fmt.Sprintf("keep %d or fewer on devices you control: on one of them, tailscale lock status lists the keys, tailscale lock remove KEY... drops the rest (what they signed is signed again by that device)", tailnetLockSignersMax),
		})
	}
	for _, node := range nodes {
		if node.Status != "ok" {
			continue
		}
		who := node.Device
		if who == "" {
			who = node.Name
		}
		if node.SSH != nil && *node.SSH {
			found = append(found, TailnetFinding{
				Node:     who,
				Code:     "ssh",
				Severity: "warn",
				Text:     "Tailscale SSH is on; the fleet reaches devices over OpenSSH, and Tailscale SSH's forwarding is what the Tailworm findings escalated",
				Fix:      "tailscale set --ssh=false on " + who,
			})
		}
		if node.Funnel != nil && *node.Funnel {
			found = append(found, TailnetFinding{
				Node:     who,
				Code:     "funnel",
				Severity: "warn",
				Text:     "Funnel publishes it to the internet: " + strings.Join(node.Serve, ", "),
				Fix:      "tailscale funnel status, then tailscale funnel --https=PORT off, on " + who,
			})
		}
		for _, site := range node.ServeSites {
			if site.Listening != nil && !*site.Listening {
				target := site.Target
				if _, rest, ok := strings.Cut(target, "://"); ok {
					target = rest
				}
				found = append(found, TailnetFinding{
					Node:     who,
					Code:     "serve-dead",
					Severity: "warn",
					Text:     fmt.Sprintf("Serve %s -> %s points at a port nothing listens on", tailnetServeLabel(site), target),
					Fix:      fmt.Sprintf("%s on %s", site.Off, who),
				})
			}
		}
		if node.Version != "" && newest != "" && tailnetVersionLess(node.Version, newest) {
			found = append(found, TailnetFinding{
				Node:     who,
				Code:     "version",
				Severity: "info",
				Text:     fmt.Sprintf("Tailscale %s while the fleet's newest is %s", node.Version, newest),
				Fix:      fmt.Sprintf("tailscale update on %s (apt on Debian/Ubuntu; on Windows in an administrator PowerShell; the macOS app updates itself; on Arch the system update: sudo pacman -Syu, or omarchy update -y on Omarchy)", who),
			})
		}
		if node.ExitNode != nil && *node.ExitNode {
			serves := len(node.Serve) > 0 || len(node.AdvertisedRoutes) > 0
			lan := "; without --exit-node-allow-lan-access it also loses its local network"
			if node.ExitNodeLAN != nil && *node.ExitNodeLAN {
				lan = ""
			}
			sev := "info"
			text := "routes through an exit node (a VPN)" + lan
			if serves {
				sev = "warn"
				text = "serves, yet routes through an exit node: its updates, pushes and backups leave through it and stop when it goes away" + lan
			}
			found = append(found, TailnetFinding{
				Node:     who,
				Code:     "exit-node",
				Severity: sev,
				Text:     text,
				Fix:      "tailscale set --exit-node= on " + who,
			})
		}
		if len(node.AdvertisedRoutes) > 0 {
			found = append(found, TailnetFinding{
				Node:     who,
				Code:     "routes",
				Severity: "info",
				Text:     "advertises routes into the tailnet: " + strings.Join(node.AdvertisedRoutes, ", "),
				Fix:      "",
			})
		}
	}
	return found
}

// tailnetEpochDay returns days since 1970-01-01 of YYYY-MM-DD (Howard Hinnant's
// days-from-civil).
func tailnetEpochDay(date string) (int64, bool) {
	if len(date) < 10 {
		return 0, false
	}
	parts := strings.Split(date[:10], "-")
	if len(parts) != 3 {
		return 0, false
	}
	year, err1 := strconv.ParseInt(parts[0], 10, 64)
	month, err2 := strconv.ParseInt(parts[1], 10, 64)
	day, err3 := strconv.ParseInt(parts[2], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || month < 1 || month > 12 || day < 1 || day > 31 {
		return 0, false
	}
	if month <= 2 {
		year--
	}
	var era int64
	if year >= 0 {
		era = year / 400
	} else {
		era = (year - 399) / 400
	}
	yoe := year - era*400
	var mp int64
	if month > 2 {
		mp = month - 3
	} else {
		mp = month + 9
	}
	doy := (153*mp+2)/5 + day - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	return era*146097 + doe - 719468, true
}

func tailnetKeyFindings(nodes []TailnetNode, today int64) []TailnetFinding {
	found := []TailnetFinding{}
	for _, node := range nodes {
		who := node.Device
		if who == "" {
			who = node.Name
		}
		day := "off"
		if node.KeyExpiry != nil {
			day = *node.KeyExpiry
		}
		at, hasDay := tailnetEpochDay(day)
		var text string
		switch {
		case node.KeyExpired != nil && *node.KeyExpired:
			text = fmt.Sprintf("its node key expired (%s): it is off the tailnet", day)
		case hasDay && at-today < 0:
			text = fmt.Sprintf("its node key expired (%s): it is off the tailnet", day)
		case hasDay && at-today <= tailnetKeyExpiryWarnDays:
			text = fmt.Sprintf("its node key expires %s, in %d day(s); then it leaves the tailnet", day, at-today)
		default:
			continue
		}
		found = append(found, TailnetFinding{
			Node:     who,
			Code:     "key-expiry",
			Severity: "warn",
			Text:     text,
			Fix:      fmt.Sprintf("tailscale up --force-reauth on %s (signs it in again), or turn its key expiry off in the admin console's Machines page", who),
		})
	}
	return found
}

func tailnetRosterKey(roster map[string]TailnetNode, name, host string) (string, bool) {
	host = strings.TrimSuffix(host, ".")
	hasAlpha := false
	for i := 0; i < len(host); i++ {
		if host[i] >= 'a' && host[i] <= 'z' || host[i] >= 'A' && host[i] <= 'Z' {
			hasAlpha = true
			break
		}
	}
	short := ""
	if hasAlpha {
		short, _, _ = strings.Cut(host, ".")
	}
	// Iterate in sorted key order so matching is deterministic.
	keys := make([]string, 0, len(roster))
	for id := range roster {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	for _, id := range keys {
		node := roster[id]
		if strings.EqualFold(node.Name, name) ||
			(host != "" && node.Address == host) ||
			(short != "" && strings.EqualFold(node.Name, short)) {
			return id, true
		}
	}
	return "", false
}

func collectTailnetStatus(config string) (TailnetReport, error) {
	roster, tailnet := tailnetRosterFunc()
	inv, err := readFleetInventory(config)
	if err != nil {
		return TailnetReport{}, fmt.Errorf("read the fleet: %w", err)
	}
	this := inv.ThisDevice
	targets := map[string]string{}
	deviceMachines := map[string]Machine{}
	for _, d := range inv.Devices {
		host := d.Target
		if idx := strings.LastIndexByte(host, '@'); idx >= 0 {
			host = host[idx+1:]
		}
		host, _, _ = strings.Cut(host, ":")
		targets[d.ID] = host
	}
	for _, lm := range inv.Machines {
		if lm.Kind == "device" {
			deviceMachines[lm.ID] = lm.machine()
		}
	}
	devices := make([]string, 0, len(targets))
	for id := range targets {
		devices = append(devices, id)
	}
	sort.Strings(devices)

	servers, _ := fleetfile.Servers(fleetHome())
	for _, s := range servers {
		targets[s.Name] = serverHostFunc(s)
	}

	type probeAnswer struct {
		device string
		text   string
		err    error
	}
	answers := make([]probeAnswer, len(devices)+len(servers))
	var wg sync.WaitGroup
	for i, dev := range devices {
		wg.Add(1)
		go func(i int, dev string) {
			defer wg.Done()
			m, ok := deviceMachines[dev]
			if !ok {
				m = Machine{ID: dev, Kind: "device"}
			}
			text, err := tailnetProbeFunc(m, this)
			answers[i] = probeAnswer{device: dev, text: text, err: err}
		}(i, dev)
	}
	for i, s := range servers {
		wg.Add(1)
		go func(i int, s fleetfile.Server) {
			defer wg.Done()
			text, err := serverSSHFunc(s, tailnetProbeUnix, tailnetTimeout)
			answers[len(devices)+i] = probeAnswer{device: s.Name, text: text, err: err}
		}(i, s)
	}
	wg.Wait()

	takeByName := func(dev string) (TailnetNode, bool) {
		key, ok := tailnetRosterKey(roster, dev, targets[dev])
		if !ok {
			return newTailnetNode(), false
		}
		n := roster[key]
		delete(roster, key)
		return n, true
	}

	nodes := make([]TailnetNode, 0, len(answers)+len(roster))
	for _, ans := range answers {
		if ans.err == nil {
			_, blocks := tailnetSections(ans.text)
			var node TailnetNode
			var matched bool
			if raw, ok := blocks["self"]; ok {
				if st := parseJSONObject(raw); st != nil {
					if me, ok := st["Self"].(map[string]any); ok {
						if id, ok := me["ID"].(string); ok && id != "" {
							if n, exists := roster[id]; exists {
								node = n
								delete(roster, id)
								matched = true
							}
						}
					}
				}
			}
			if !matched {
				node, _ = takeByName(ans.device)
			}
			node.Device = ans.device
			if node.Name == "" {
				node.Name = node.Device
			}
			tailnetFold(&node, ans.text)
			node.DNS = tailnetDNSLine(&node)
			nodes = append(nodes, node)
		} else {
			node, _ := takeByName(ans.device)
			if node.Name == "" {
				node.Name = ans.device
			}
			node.Device = ans.device
			node.Status = "offline"
			node.Detail = ans.err.Error()
			nodes = append(nodes, node)
		}
	}
	for _, n := range roster {
		nodes = append(nodes, n)
	}

	sort.Slice(nodes, func(i, j int) bool {
		aEmpty := nodes[i].Device == ""
		bEmpty := nodes[j].Device == ""
		if aEmpty != bEmpty {
			return !aEmpty
		}
		return strings.ToLower(nodes[i].Name) < strings.ToLower(nodes[j].Name)
	})

	newest := ""
	for _, node := range nodes {
		if node.Version != "" && (newest == "" || tailnetVersionLess(newest, node.Version)) {
			newest = node.Version
		}
	}
	found := tailnetFindings(nodes, newest)
	found = append(found, tailnetKeyFindings(nodes, tailnetTodayFunc())...)

	managed := 0
	linkedServers := 0
	online := 0
	var lock *bool
	serverNames := map[string]bool{}
	for _, s := range servers {
		serverNames[s.Name] = true
	}
	for _, n := range nodes {
		if n.Device != "" {
			managed++
			if serverNames[n.Device] {
				linkedServers++
			}
		}
		if n.Online {
			online++
		}
		if lock == nil && n.Lock != nil {
			lock = n.Lock
		}
	}
	serverPart := ""
	if linkedServers > 0 {
		serverPart = fmt.Sprintf(" and %d server(s)", linkedServers)
	}
	newestLabel := newest
	if newestLabel == "" {
		newestLabel = "?"
	}
	lockLabel := "unknown"
	if lock != nil {
		if *lock {
			lockLabel = "on"
		} else {
			lockLabel = "off"
		}
	}
	warnCount := 0
	for _, f := range found {
		if f.Severity == "warn" {
			warnCount++
		}
	}
	posture := "Tailscale SSH off and no Funnel everywhere asked"
	if warnCount > 0 {
		posture = fmt.Sprintf("%d finding(s) to look at", warnCount)
	}
	detail := fmt.Sprintf("%d node(s), %d online, %d in the fleet%s; Tailscale %s newest; Tailnet Lock %s; %s",
		len(nodes), online, managed-linkedServers, serverPart, newestLabel, lockLabel, posture)

	return TailnetReport{
		SchemaVersion: tailnetSchema,
		Tailnet:       tailnet,
		NewestVersion: newest,
		Nodes:         nodes,
		Findings:      found,
		Detail:        detail,
	}, nil
}

func tailnetServeLine(node *TailnetNode) *string {
	if len(node.ServeSites) == 0 {
		return nil
	}
	sites := make([]string, 0, len(node.ServeSites))
	for _, site := range node.ServeSites {
		target := site.Target
		if _, rest, ok := strings.Cut(target, "://"); ok {
			target = rest
		}
		dead := ""
		if site.Listening != nil && !*site.Listening {
			dead = " (nothing listens)"
		}
		sites = append(sites, fmt.Sprintf("%s -> %s%s", tailnetServeLabel(site), target, dead))
	}
	return stringPtr("serve: " + strings.Join(sites, ", "))
}

func tailnetDNSLine(node *TailnetNode) *string {
	if len(node.DNSLinks) > 0 {
		return stringPtr(tailnetDNSLinksLine(node))
	}
	system := "?"
	if len(node.SystemDNS) > 0 {
		system = strings.Join(node.SystemDNS, ", ")
	}
	switch {
	case node.DNSTailscale != nil && *node.DNSTailscale:
		resolvers := "no global resolvers (other names go to the device's own)"
		if len(node.DNSResolvers) > 0 {
			resolvers = strings.Join(node.DNSResolvers, ", ")
		}
		parts := []string{fmt.Sprintf("dns: tailscale (%s) -> %s", system, resolvers)}
		if node.MagicDNS != nil {
			if *node.MagicDNS {
				parts = append(parts, "MagicDNS on")
			} else {
				parts = append(parts, "MagicDNS off")
			}
		}
		if len(node.DNSSplitRoutes) > 0 {
			domains := make([]string, 0, len(node.DNSSplitRoutes))
			for d := range node.DNSSplitRoutes {
				domains = append(domains, strings.TrimSuffix(d, "."))
			}
			sort.Strings(domains)
			parts = append(parts, "split "+strings.Join(domains, ", "))
		}
		return stringPtr(strings.Join(parts, "; "))
	case node.DNSTailscale != nil && !*node.DNSTailscale:
		return stringPtr(fmt.Sprintf("dns: system %s (Tailscale DNS off)", system))
	case len(node.SystemDNS) > 0:
		return stringPtr(fmt.Sprintf("dns: system %s (Tailscale DNS unknown)", system))
	default:
		return nil
	}
}

func tailnetIsLink(l TailnetDNSLink) bool {
	return l.Link == "tailscale0" || slices.Contains(l.Servers, "100.100.100.100")
}

func tailnetDNSParts(node *TailnetNode) []string {
	if node.DNSTailscale == nil {
		return []string{"Tailscale DNS unknown"}
	}
	if !*node.DNSTailscale {
		return []string{"Tailscale DNS off"}
	}
	var parts []string
	if node.MagicDNS != nil {
		if *node.MagicDNS {
			parts = append(parts, "MagicDNS on")
		} else {
			parts = append(parts, "MagicDNS off")
		}
	}
	if len(node.DNSSplitRoutes) > 0 {
		domains := make([]string, 0, len(node.DNSSplitRoutes))
		for d := range node.DNSSplitRoutes {
			domains = append(domains, strings.TrimSuffix(d, "."))
		}
		sort.Strings(domains)
		parts = append(parts, "split "+strings.Join(domains, ", "))
	}
	return parts
}

func tailnetDNSLinksLine(node *TailnetNode) string {
	linkText := func(l TailnetDNSLink) string {
		servers := strings.Join(l.Servers, ", ")
		if tailnetIsLink(l) && node.DNSTailscale != nil && *node.DNSTailscale {
			if len(node.DNSResolvers) == 0 {
				servers += " -> no global resolvers"
			} else {
				servers += " -> " + strings.Join(node.DNSResolvers, ", ")
			}
		}
		return fmt.Sprintf("%s (%s)", l.Link, servers)
	}
	served := []TailnetDNSLink{}
	known := false
	for _, l := range node.DNSLinks {
		if len(l.Servers) > 0 {
			served = append(served, l)
		}
		if l.DefaultRoute != nil || len(l.Domains) > 0 {
			known = true
		}
	}
	var parts []string
	if !known {
		names := make([]string, 0, len(served))
		for _, l := range served {
			names = append(names, linkText(l))
		}
		parts = append(parts, "dns: "+strings.Join(names, ", "))
	} else {
		every := []TailnetDNSLink{}
		for _, l := range served {
			if slices.Contains(l.Domains, "~.") {
				every = append(every, l)
			}
		}
		head := "every name"
		if len(every) == 0 {
			for _, l := range served {
				if l.DefaultRoute != nil && *l.DefaultRoute {
					every = append(every, l)
				}
			}
			head = "every name outside the links' own domains"
		}
		names := make([]string, 0, len(every))
		for _, l := range every {
			names = append(names, linkText(l))
		}
		switch len(names) {
		case 0:
			parts = append(parts, "dns: no link takes every name")
		case 1:
			parts = append(parts, fmt.Sprintf("dns: %s to %s", head, names[0]))
		default:
			last := names[len(names)-1]
			parts = append(parts, fmt.Sprintf("dns: %s to %s and %s, each asked and the first answer counts",
				head, strings.Join(names[:len(names)-1], ", "), last))
		}
		for _, l := range served {
			own := []string{}
			for _, d := range l.Domains {
				if d != "~." {
					own = append(own, strings.TrimPrefix(d, "~"))
				}
			}
			if len(own) == 0 {
				continue
			}
			inEvery := slices.ContainsFunc(every, func(e TailnetDNSLink) bool { return e.Link == l.Link })
			if inEvery {
				parts = append(parts, fmt.Sprintf("%s to %s only", strings.Join(own, ", "), l.Link))
			} else {
				parts = append(parts, fmt.Sprintf("%s to %s", strings.Join(own, ", "), linkText(l)))
			}
		}
	}
	parts = append(parts, tailnetDNSParts(node)...)
	return strings.Join(parts, "; ")
}

func tailnetKeyNote(node *TailnetNode) *string {
	if node.KeyExpiry == nil {
		return nil
	}
	day := *node.KeyExpiry
	if node.KeyExpired != nil && *node.KeyExpired {
		return stringPtr("KEY EXPIRED " + day)
	}
	if day == "off" {
		return stringPtr("key expiry off")
	}
	return stringPtr("key expires " + day)
}

func textTailnet(r TailnetReport) string {
	tn := r.Tailnet
	if tn == "" {
		tn = "?"
	}
	lines := []string{fmt.Sprintf("Tailnet %s: %s", tn, r.Detail)}
	nameWidth := 16
	deviceWidth := 13
	for _, n := range r.Nodes {
		if len(n.Name) > nameWidth {
			nameWidth = len(n.Name)
		}
		if len(n.Device) > deviceWidth {
			deviceWidth = len(n.Device)
		}
	}
	lines = append(lines, fmt.Sprintf("  %-*s %-*s %-8s %-16s %-8s %-9s %-4s %s",
		nameWidth, "node", deviceWidth, "device", "os", "address", "online", "version", "ssh", "serve / notes"))
	for i := range r.Nodes {
		node := &r.Nodes[i]
		var notes string
		switch node.Status {
		case "ok":
			var parts []string
			if len(node.Serve) > 0 {
				funnel := ""
				if node.Funnel != nil && *node.Funnel {
					funnel = " FUNNEL"
				}
				parts = append(parts, fmt.Sprintf("%d serve%s", len(node.Serve), funnel))
			}
			if len(node.Tags) > 0 {
				parts = append(parts, strings.Join(node.Tags, ","))
			}
			if node.ExitNode != nil && *node.ExitNode {
				parts = append(parts, "via exit node")
			}
			if len(node.AdvertisedRoutes) > 0 {
				parts = append(parts, "routes "+strings.Join(node.AdvertisedRoutes, ","))
			}
			if kn := tailnetKeyNote(node); kn != nil {
				parts = append(parts, *kn)
			}
			notes = strings.Join(parts, "; ")
		case "unmanaged":
			if len(node.Tags) > 0 {
				notes = "not in the fleet; " + strings.Join(node.Tags, ",")
			} else if !node.Online && node.LastSeen != "" {
				notes = "not in the fleet; last seen " + node.LastSeen
			} else {
				notes = "not in the fleet"
			}
		default:
			notes = fmt.Sprintf("%s: %s", node.Status, node.Detail)
		}
		if node.Status != "ok" {
			if kn := tailnetKeyNote(node); kn != nil {
				notes = notes + "; " + *kn
			}
		}
		dev := node.Device
		if dev == "" {
			dev = "-"
		}
		online := "-"
		if node.Online {
			online = "online"
		}
		ver := node.Version
		if ver == "" {
			ver = "-"
		}
		sshCol := "-"
		if node.Status == "ok" {
			switch {
			case node.SSH == nil:
				sshCol = "?"
			case *node.SSH:
				sshCol = "on"
			default:
				sshCol = "off"
			}
		}
		lines = append(lines, fmt.Sprintf("  %-*s %-*s %-8s %-16s %-8s %-9s %-4s %s",
			nameWidth, node.Name, deviceWidth, dev, node.OS, node.Address, online, ver, sshCol, notes))
		if node.Status == "ok" {
			if dns := tailnetDNSLine(node); dns != nil {
				lines = append(lines, "    "+*dns)
			}
			if serve := tailnetServeLine(node); serve != nil {
				lines = append(lines, "    "+*serve)
			}
		}
	}
	if len(r.Findings) == 0 {
		lines = append(lines, "  nothing out of line on the devices that answered")
	} else {
		lines = append(lines, "Findings:")
		for _, f := range r.Findings {
			fix := ""
			if f.Fix != "" {
				fix = " -> " + f.Fix
			}
			lines = append(lines, fmt.Sprintf("  %-5s %s: %s%s", f.Severity, f.Node, f.Text, fix))
		}
	}
	return strings.Join(lines, "\n")
}

func runTailnet(opts cli.Options, out io.Writer) error {
	if opts.Fleet || len(opts.Devices) > 0 {
		return cli.UsageError("lmice tailnet reads the whole tailnet and takes no -d/--device or --fleet")
	}
	report, err := collectTailnetStatus(opts.Config)
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err = fmt.Fprintln(out, textTailnet(report))
	return err
}
