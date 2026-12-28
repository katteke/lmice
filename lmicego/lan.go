// lmice lan: who is on the local network and whether the router agrees,
// read-only (ADR 0095).
//
// A LAN has two views. The device's own: after a sweep its neighbour table
// says which hardware address (MAC) answers for each IP address. The router's:
// its DHCP table says which MAC it gave each address to, which addresses are
// reserved for one device, and how large the pool is. Every outage of the kind
// "two devices on one address" is a disagreement between those two views.
//
// The device's view needs only `ip` (and `nmcli` for the lease details, if
// present). The router's view comes from a reader: any command named in
// `~/.config/linuxmice/lan.toml` that prints JSON in the shape of
// `linuxmice.lan-reader.v1`. The product knows no router brand.
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/toml"
)

const (
	lanSchema          = "linuxmice.lan.v1"
	lanReaderSchema    = "linuxmice.lan-reader.v1"
	lanSettingsFile    = ".config/linuxmice/lan.toml"
	lanTimeout         = 60 * time.Second
	lanPoolWarnPercent = 80
)

// A company site (lmice server site, its mark or its sshd drop-in) is never
// swept: its office network is the hosts it only forwards to.
const lanProbeScript = `command -v ip >/dev/null 2>&1 || { echo "@@error no ip command (not Linux?)"; exit 0; }
if [ -e /etc/linuxmice/site ] || [ -e /etc/ssh/sshd_config.d/10-lmice-site.conf ]; then echo "@@error refused on a company site (lmice server site): its sweep would ping every host of the office network behind it"; exit 0; fi
echo "@@host $(hostname 2>/dev/null)"
echo @@route; ip -j -4 route show default 2>/dev/null
IF=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')
[ -n "$IF" ] || { echo "@@error no default route: not on a network"; exit 0; }
echo "@@iface $IF"
echo @@addr; ip -j addr show dev "$IF" 2>/dev/null
echo @@dhcp; command -v nmcli >/dev/null 2>&1 && nmcli -t -f DHCP4.OPTION dev show "$IF" 2>/dev/null
echo @@sweep
NET=$(ip -4 -o addr show dev "$IF" 2>/dev/null | awk '{print $4}' | head -n1)
case "$NET" in
  */24) B=${NET%.*}
    if command -v bash >/dev/null 2>&1; then
      bash -c 'i=1; while [ $i -le 254 ]; do echo 2>/dev/null >"/dev/udp/$1.$i/9"; i=$((i+1)); done' sh "${B%/*}"; sleep 1
    else
      i=1; while [ $i -le 254 ]; do ping -c1 -W1 "${B%/*}.$i" >/dev/null 2>&1 & i=$((i+1)); done; wait
    fi
    echo "swept $NET";;
  *) echo "not swept: $NET is not a /24";;
esac
echo @@neigh; ip -j -4 neigh show dev "$IF" 2>/dev/null
echo @@names
for a in $(ip -4 neigh show dev "$IF" 2>/dev/null | awk '$0 !~ /FAILED|INCOMPLETE/ {print $1}'); do
  n=$(getent hosts "$a" 2>/dev/null | awk '{print $2}'); [ -n "$n" ] && echo "$a $n"
done
exit 0
`

type lanSettings struct {
	Router lanRouterSettings `toml:"router"`
}

type lanRouterSettings struct {
	Reader string `toml:"reader"`
}

type lanRouterView struct {
	SchemaVersion string           `json:"schema_version"`
	Router        string           `json:"router"`
	Model         string           `json:"model"`
	Pool          *lanPool         `json:"pool"`
	Reservations  []lanReservation `json:"reservations"`
	Hosts         []lanRouterHost  `json:"hosts"`
}

type lanPool struct {
	Start        string `json:"start"`
	End          string `json:"end"`
	LeaseSeconds uint64 `json:"lease_seconds"`
}

type lanReservation struct {
	MAC     string `json:"mac"`
	IP      string `json:"ip"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

func (r *lanReservation) UnmarshalJSON(data []byte) error {
	type alias lanReservation
	aux := alias{Enabled: true}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	*r = lanReservation(aux)
	return nil
}

type lanRouterHost struct {
	MAC    string `json:"mac"`
	IP     string `json:"ip"`
	Name   string `json:"name"`
	Source string `json:"source"`
	Link   string `json:"link"`
}

type lanLease struct {
	Server   string `json:"server"`
	Address  string `json:"address"`
	Seconds  uint64 `json:"seconds"`
	Expires  uint64 `json:"expires"`
	Hostname string `json:"hostname"`
	Domain   string `json:"domain"`
}

type lanSeen struct {
	IP         string   `json:"ip"`
	MAC        string   `json:"mac"`
	Name       string   `json:"name"`
	SeenBy     []string `json:"seen_by"`
	Source     string   `json:"source"`
	Link       string   `json:"link"`
	Reserved   bool     `json:"reserved"`
	InPool     *bool    `json:"in_pool"`
	ThisDevice bool     `json:"this_device"`
}

type lanFinding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Text     string `json:"text"`
	Why      string `json:"why"`
	Fix      string `json:"fix"`
}

type lanReport struct {
	SchemaVersion string         `json:"schema_version"`
	Device        string         `json:"device"`
	Hostname      string         `json:"hostname"`
	Interface     string         `json:"interface"`
	Address       string         `json:"address"`
	MAC           string         `json:"mac"`
	Gateway       string         `json:"gateway"`
	DNS           []string       `json:"dns"`
	Lease         *lanLease      `json:"lease"`
	Sweep         string         `json:"sweep"`
	RouterStatus  string         `json:"router_status"`
	RouterDetail  string         `json:"router_detail"`
	Router        *lanRouterView `json:"router"`
	Devices       []lanSeen      `json:"devices"`
	Findings      []lanFinding   `json:"findings"`
}

type lanDeviceView struct {
	hostname   string
	iface      string
	address    string
	mac        string
	gateway    string
	dns        []string
	lease      *lanLease
	sweep      string
	neighbours map[string]string
	names      map[string]string
	errText    string
}

func loadLanSettings() (lanSettings, error) {
	home, _ := os.UserHomeDir()
	path := filepath.Join(home, filepath.FromSlash(lanSettingsFile))
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return lanSettings{}, nil
	}
	if err != nil {
		return lanSettings{}, fmt.Errorf("read %s: %w", path, err)
	}
	table, err := toml.Parse(string(data))
	if err != nil {
		return lanSettings{}, fmt.Errorf("parse %s: %w", path, err)
	}
	var s lanSettings
	unknown, err := toml.Decode(table, &s)
	if err != nil {
		return lanSettings{}, fmt.Errorf("parse %s: %w", path, err)
	}
	if len(unknown) > 0 {
		return lanSettings{}, fmt.Errorf("parse %s: unknown field %s", path, unknown[0])
	}
	return s, nil
}

func lanSections(text string) map[string]string {
	out := map[string]string{}
	current := ""
	text = strings.TrimSuffix(text, "\n")
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if rest, ok := strings.CutPrefix(line, "@@"); ok {
			name, value, _ := strings.Cut(rest, " ")
			current = name
			out[current] = strings.TrimSpace(value)
			continue
		}
		if current != "" {
			if out[current] != "" {
				out[current] += "\n"
			}
			out[current] += line
		}
	}
	return out
}

func parseLanProbe(text string) lanDeviceView {
	parts := lanSections(text)
	view := lanDeviceView{
		hostname:   parts["host"],
		iface:      parts["iface"],
		errText:    parts["error"],
		dns:        []string{},
		neighbours: map[string]string{},
		names:      map[string]string{},
	}
	if sweep := parts["sweep"]; sweep != "" {
		lines := strings.Split(sweep, "\n")
		view.sweep = lines[len(lines)-1]
	}
	decodeSlice := func(name string) []map[string]any {
		raw := strings.TrimSpace(parts[name])
		if raw == "" {
			return nil
		}
		var list []map[string]any
		_ = json.Unmarshal([]byte(raw), &list)
		return list
	}
	if routes := decodeSlice("route"); len(routes) > 0 {
		if gw, ok := routes[0]["gateway"].(string); ok {
			view.gateway = gw
		}
	}
	if links := decodeSlice("addr"); len(links) > 0 {
		if mac, ok := links[0]["address"].(string); ok {
			view.mac = mac
		}
		if infos, ok := links[0]["addr_info"].([]any); ok {
			for _, item := range infos {
				info, ok := item.(map[string]any)
				if !ok || info["family"] != "inet" {
					continue
				}
				local, _ := info["local"].(string)
				prefix, _ := info["prefixlen"].(float64)
				view.address = fmt.Sprintf("%s/%d", local, uint64(prefix))
				break
			}
		}
	}
	var lease lanLease
	for _, line := range strings.Split(parts["dhcp"], "\n") {
		_, option, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key, value, ok := strings.Cut(option, " = ")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "dhcp_server_identifier":
			lease.Server = value
		case "ip_address":
			lease.Address = value
		case "dhcp_lease_time":
			lease.Seconds, _ = strconv.ParseUint(value, 10, 64)
		case "expiry":
			lease.Expires, _ = strconv.ParseUint(value, 10, 64)
		case "host_name":
			lease.Hostname = value
		case "domain_name":
			lease.Domain = value
		case "domain_name_servers":
			view.dns = strings.Fields(value)
		}
	}
	if lease.Server != "" {
		view.lease = &lease
	}
	for _, entry := range decodeSlice("neigh") {
		ipStr, ok1 := entry["dst"].(string)
		macStr, ok2 := entry["lladdr"].(string)
		if !ok1 || !ok2 {
			continue
		}
		failed := false
		if states, ok := entry["state"].([]any); ok {
			for _, st := range states {
				if s, ok := st.(string); ok && (s == "FAILED" || s == "INCOMPLETE") {
					failed = true
					break
				}
			}
		}
		if !failed {
			view.neighbours[ipStr] = strings.ToLower(macStr)
		}
	}
	for _, line := range strings.Split(parts["names"], "\n") {
		ipStr, name, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok {
			view.names[ipStr] = strings.TrimSpace(name)
		}
	}
	return view
}

func readLanRouter(reader string) (*lanRouterView, error) {
	ctx, cancel := context.WithTimeout(context.Background(), lanTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c", reader)
	out, err := cmd.Output()
	if err != nil {
		msg := "no output"
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			if first, _, _ := strings.Cut(string(ee.Stderr), "\n"); strings.TrimSpace(first) != "" {
				msg = strings.TrimSpace(first)
			}
		} else {
			msg = err.Error()
		}
		return nil, fmt.Errorf("the router reader `%s` failed: %s", reader, msg)
	}
	var view lanRouterView
	if err := json.Unmarshal(out, &view); err != nil {
		return nil, fmt.Errorf("the router reader did not print %s JSON: %w", lanReaderSchema, err)
	}
	if view.SchemaVersion != "" && view.SchemaVersion != lanReaderSchema && !strings.HasSuffix(view.SchemaVersion, ".lan-reader.v1") {
		return nil, fmt.Errorf("the router reader prints %s, this lmice reads %s", view.SchemaVersion, lanReaderSchema)
	}
	if view.Reservations == nil {
		view.Reservations = []lanReservation{}
	}
	if view.Hosts == nil {
		view.Hosts = []lanRouterHost{}
	}
	for i := range view.Hosts {
		view.Hosts[i].MAC = strings.ToLower(view.Hosts[i].MAC)
	}
	for i := range view.Reservations {
		view.Reservations[i].MAC = strings.ToLower(view.Reservations[i].MAC)
	}
	return &view, nil
}

func lanParseIPv4(text string) (uint32, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(text))
	if err != nil || !addr.Is4() {
		return 0, false
	}
	b := addr.As4()
	return binary.BigEndian.Uint32(b[:]), true
}

func lanInRange(address string, pool *lanPool) *bool {
	a, ok1 := lanParseIPv4(address)
	start, ok2 := lanParseIPv4(pool.Start)
	end, ok3 := lanParseIPv4(pool.End)
	if !ok1 || !ok2 || !ok3 {
		return nil
	}
	inside := start <= a && a <= end
	return &inside
}

func lanInSubnet(address, cidr string) bool {
	base, prefixStr, ok := strings.Cut(cidr, "/")
	if !ok {
		return false
	}
	a, ok1 := lanParseIPv4(address)
	b, ok2 := lanParseIPv4(base)
	prefix, err := strconv.ParseUint(prefixStr, 10, 32)
	if !ok1 || !ok2 || err != nil {
		return false
	}
	var mask uint32
	if prefix > 0 {
		if prefix > 32 {
			prefix = 32
		}
		mask = ^uint32(0) << (32 - prefix)
	}
	return (a & mask) == (b & mask)
}

func lanHours(seconds uint64) string {
	switch {
	case seconds == 0:
		return "unknown"
	case seconds%86400 == 0:
		if seconds == 86400 {
			return "1 day"
		}
		return fmt.Sprintf("%d days", seconds/86400)
	case seconds%3600 == 0:
		return fmt.Sprintf("%d h", seconds/3600)
	default:
		return fmt.Sprintf("%d min", seconds/60)
	}
}

func lanClock(unix uint64) string {
	if unix == 0 {
		return "unknown"
	}
	return time.Unix(int64(unix), 0).Local().Format("2006-01-02 15:04")
}

func lanJudge(device lanDeviceView, router *lanRouterView) ([]lanSeen, []lanFinding) {
	findings := []lanFinding{}
	seen := map[string]*lanSeen{}
	own, _, _ := strings.Cut(device.address, "/")
	var pool *lanPool
	reservations := map[string]lanReservation{}
	if router != nil {
		pool = router.Pool
		for _, r := range router.Reservations {
			if r.Enabled {
				reservations[r.MAC] = r
			}
		}
	}
	for ip, mac := range device.neighbours {
		seen[ip] = &lanSeen{
			IP:     ip,
			MAC:    mac,
			Name:   device.names[ip],
			SeenBy: []string{"device"},
		}
	}
	if own != "" {
		seen[own] = &lanSeen{
			IP:         own,
			MAC:        strings.ToLower(device.mac),
			Name:       device.hostname,
			SeenBy:     []string{"device"},
			ThisDevice: true,
		}
	}
	sortedKeys := func() []string {
		keys := make([]string, 0, len(seen))
		for k := range seen {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return keys
	}
	if router != nil {
		for _, host := range router.Hosts {
			ip := host.IP
			if ip == "" {
				for _, k := range sortedKeys() {
					if seen[k].MAC == host.MAC {
						ip = seen[k].IP
						break
					}
				}
			}
			if ip == "" {
				continue
			}
			if entry, ok := seen[ip]; ok {
				if entry.MAC != "" && host.MAC != "" && entry.MAC != host.MAC {
					named := ""
					if host.Name != "" {
						named = " (" + host.Name + ")"
					}
					findings = append(findings, lanFinding{
						Code:     "ip-conflict",
						Severity: "warn",
						Text:     fmt.Sprintf("%s answers from %s but the router gave it to %s%s", ip, entry.MAC, host.MAC, named),
						Why:      "Two devices hold one address. Whichever answered last gets the traffic and the other drops off and on. The router hands out an address it still has in use when it lost its lease table (a restart or a factory reset) or when a device set the address by hand inside the pool.",
						Fix:      "Give one of the two a reservation on another address, or let the router start its leases afresh (shorter lease time, then back).",
					})
				}
				if !slices.Contains(entry.SeenBy, "router") {
					entry.SeenBy = append(entry.SeenBy, "router")
				}
				if entry.Name == "" {
					entry.Name = host.Name
				}
				entry.Source = host.Source
				entry.Link = host.Link
			} else {
				seen[ip] = &lanSeen{
					IP:     ip,
					MAC:    host.MAC,
					Name:   host.Name,
					SeenBy: []string{"router"},
					Source: host.Source,
					Link:   host.Link,
				}
			}
		}
		conflicted := map[string]bool{}
		for _, f := range findings {
			if f.Code == "ip-conflict" {
				if first := strings.Fields(f.Text); len(first) > 0 {
					conflicted[first[0]] = true
				}
			}
		}
		byIP := map[string][]lanRouterHost{}
		for _, host := range router.Hosts {
			if host.IP != "" {
				byIP[host.IP] = append(byIP[host.IP], host)
			}
		}
		ips := make([]string, 0, len(byIP))
		for k := range byIP {
			ips = append(ips, k)
		}
		sort.Strings(ips)
		for _, ip := range ips {
			hosts := byIP[ip]
			if len(hosts) <= 1 || conflicted[ip] {
				continue
			}
			diff := false
			for i := 1; i < len(hosts); i++ {
				if hosts[i].MAC != hosts[i-1].MAC {
					diff = true
					break
				}
			}
			if diff {
				macs := make([]string, len(hosts))
				for i, h := range hosts {
					macs[i] = h.MAC
				}
				findings = append(findings, lanFinding{
					Code:     "ip-conflict",
					Severity: "warn",
					Text:     fmt.Sprintf("the router lists %s for %d devices: %s", ip, len(hosts), strings.Join(macs, ", ")),
					Why:      "The router's own table has one address for two devices: it handed the address out twice, or one device set it by hand. Both will keep losing their connection.",
					Fix:      "Move one of them to a reservation on a free address.",
				})
			}
		}
	}
	keys := sortedKeys()
	for _, k := range keys {
		entry := seen[k]
		if r, ok := reservations[entry.MAC]; ok && r.IP == entry.IP {
			entry.Reserved = true
		}
		if pool != nil {
			entry.InPool = lanInRange(entry.IP, pool)
		}
	}
	if router != nil {
		for _, reservation := range router.Reservations {
			if !reservation.Enabled {
				continue
			}
			var holder *lanSeen
			for _, k := range keys {
				if seen[k].MAC == reservation.MAC {
					holder = seen[k]
					break
				}
			}
			name := reservation.Name
			if name == "" && holder != nil {
				name = holder.Name
			}
			label := reservation.MAC
			if name != "" {
				label = fmt.Sprintf("%s (%s)", name, reservation.MAC)
			}
			switch {
			case holder != nil && holder.IP != reservation.IP:
				findings = append(findings, lanFinding{
					Code:     "reservation-ignored",
					Severity: "warn",
					Text:     fmt.Sprintf("%s is reserved on %s but sits on %s", label, reservation.IP, holder.IP),
					Why:      "A reservation is a promise by the router: this hardware address always gets this IP. When the device holds another address, the promise was not kept: the reservation was added after the device got its lease (it renews into it later), or the router lost its reservations in a reset and the device took a pool address. Anything pointed at the reserved address (a printer, a till) now finds nothing.",
					Fix:      "Reconnect the device (or wait for its lease to run out) and check the reservation still exists on the router.",
				})
			case holder != nil:
				findings = append(findings, lanFinding{
					Code:     "reservation-kept",
					Severity: "ok",
					Text:     fmt.Sprintf("%s is on its reserved address %s", label, reservation.IP),
					Why:      "The router kept its promise: the device asked, the router answered with the reserved address.",
				})
			default:
				findings = append(findings, lanFinding{
					Code:     "reservation-unused",
					Severity: "info",
					Text:     fmt.Sprintf("%s is reserved on %s but not on the network now", label, reservation.IP),
					Why:      "The reservation waits for the device; nothing wrong. If the device is gone for good, the reservation is clutter.",
				})
			}
			if pool != nil {
				if in := lanInRange(reservation.IP, pool); in != nil && *in {
					findings = append(findings, lanFinding{
						Code:     "reservation-in-pool",
						Severity: "info",
						Text:     fmt.Sprintf("the reservation %s for %s lies inside the pool %s-%s", reservation.IP, label, pool.Start, pool.End),
						Why:      "Most routers honour a reservation inside their pool, as long as they remember it. After a factory reset the reservations are gone and the pool is whole again: the first device to ask may get this address before the reserved device does. That is the failure that takes a till or a printer down days after the reset, when its lease runs out.",
						Fix:      "Keep this output as the record of your reservations. If the router allows it, keep the pool to one part of the range and reservations in the rest.",
					})
				}
			}
		}
	}
	var usedInPool uint64
	for _, k := range keys {
		entry := seen[k]
		if entry.InPool != nil && *entry.InPool {
			usedInPool++
		}
		if entry.IP == device.gateway {
			continue
		}
		named := ""
		if entry.Name != "" {
			named = " (" + entry.Name + ")"
		}
		if router != nil && entry.InPool != nil && !*entry.InPool && !entry.Reserved && lanInSubnet(entry.IP, device.address) {
			findings = append(findings, lanFinding{
				Code:     "outside-pool",
				Severity: "info",
				Text:     fmt.Sprintf("%s%s has an address outside the pool and no reservation", entry.IP, named),
				Why:      "An address the router does not hand out: set by hand on the device itself. Safe as long as the pool never grows over it and nobody types the same address into a second device. The router cannot see or prevent a clash here.",
			})
		}
		if router != nil && len(entry.SeenBy) == 1 && entry.SeenBy[0] == "device" && !entry.ThisDevice && lanInSubnet(entry.IP, device.address) {
			findings = append(findings, lanFinding{
				Code:     "unknown-to-router",
				Severity: "info",
				Text:     fmt.Sprintf("%s%s answers on the network but the router does not list it", entry.IP, named),
				Why:      "The device is there, but the router did not give it this address or has forgotten doing so (a restart empties some routers' tables). A device the router does not know can be handed out again to someone else.",
			})
		}
	}
	if pool != nil {
		start, ok1 := lanParseIPv4(pool.Start)
		end, ok2 := lanParseIPv4(pool.End)
		if ok1 && ok2 {
			var size uint64 = 1
			if end >= start {
				size = uint64(end-start) + 1
			}
			percent := (usedInPool * 100) / size
			severity := "info"
			fix := ""
			if percent >= lanPoolWarnPercent {
				severity = "warn"
				fix = "Widen the pool or shorten the lease so addresses come back sooner."
			}
			findings = append(findings, lanFinding{
				Code:     "pool-usage",
				Severity: severity,
				Text:     fmt.Sprintf("pool %s-%s: %d of %d addresses in use (%d%%), lease %s", pool.Start, pool.End, usedInPool, size, percent, lanHours(pool.LeaseSeconds)),
				Why:      "The pool is the router's stock of addresses to lend out, and the lease is how long each loan lasts. A device keeps its address until the lease ends, then asks again; a busy day with many new devices runs the stock down, and a router that lost its table starts lending out addresses that are still held.",
				Fix:      fix,
			})
		}
	}
	byName := map[string][]*lanSeen{}
	for _, k := range keys {
		entry := seen[k]
		if entry.Name != "" {
			byName[entry.Name] = append(byName[entry.Name], entry)
		}
	}
	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		entries := byName[name]
		if len(entries) <= 1 {
			continue
		}
		diff := false
		for i := 1; i < len(entries); i++ {
			if entries[i].MAC != entries[i-1].MAC {
				diff = true
				break
			}
		}
		if diff {
			parts := make([]string, len(entries))
			for i, e := range entries {
				via := e.Link
				if via == "" {
					via = e.MAC
				}
				parts[i] = fmt.Sprintf("%s (%s)", e.IP, via)
			}
			findings = append(findings, lanFinding{
				Code:     "two-interfaces",
				Severity: "info",
				Text:     fmt.Sprintf("%s is on the network twice: %s", name, strings.Join(parts, " and ")),
				Why:      "One machine with two network cards (cable and Wi-Fi) is two devices to the router: two hardware addresses, two leases, two IP addresses. Normal, but a reservation covers one card only.",
			})
		}
	}
	if device.lease != nil {
		findings = append(findings, lanFinding{
			Code:     "own-lease",
			Severity: "info",
			Text:     fmt.Sprintf("this device holds %s from %s for %s, until %s", device.lease.Address, device.lease.Server, lanHours(device.lease.Seconds), lanClock(device.lease.Expires)),
			Why:      "This is the loan the router made to this device. Half-way through, the device asks to renew; if the router still knows the lease it says yes. After a router reset it may answer with a different address, and everything that pointed at the old one breaks at that moment, not at the reset.",
		})
	}
	if router == nil {
		findings = append(findings, lanFinding{
			Code:     "no-router-reader",
			Severity: "info",
			Text:     "only the device's own view: the router's pool, leases and reservations are not read",
			Why:      "Conflicts show up only when both views are compared. A reader is any command that prints the router's table as JSON (linuxmice.lan-reader.v1: router, pool {start, end, lease_seconds}, reservations [{mac, ip, name}], hosts [{mac, ip, name, source, link}]).",
			Fix:      `Set [router] reader = "COMMAND" in ~/.config/linuxmice/lan.toml.`,
		})
	}
	severityRank := func(s string) int {
		switch s {
		case "warn":
			return 0
		case "ok":
			return 1
		default:
			return 2
		}
	}
	sort.SliceStable(findings, func(i, j int) bool {
		return severityRank(findings[i].Severity) < severityRank(findings[j].Severity)
	})
	devices := make([]lanSeen, 0, len(keys))
	for _, k := range keys {
		devices = append(devices, *seen[k])
	}
	return devices, findings
}

func textLan(report lanReport) string {
	var out strings.Builder
	host := report.Hostname
	if host == "" {
		host = "?"
	}
	gw := report.Gateway
	if gw == "" {
		gw = "?"
	}
	dns := "?"
	if len(report.DNS) > 0 {
		dns = strings.Join(report.DNS, ", ")
	}
	fmt.Fprintf(&out, "%s (%s): %s on %s, router %s, DNS %s\n", report.Device, host, report.Address, report.Interface, gw, dns)
	switch {
	case report.RouterStatus == "ok" && report.Router != nil:
		model := ""
		if report.Router.Model != "" {
			model = " (" + report.Router.Model + ")"
		}
		poolText := ""
		if report.Router.Pool != nil {
			poolText = fmt.Sprintf(", pool %s-%s, lease %s", report.Router.Pool.Start, report.Router.Pool.End, lanHours(report.Router.Pool.LeaseSeconds))
		}
		fmt.Fprintf(&out, "router's view%s: %d hosts, %d reservations%s\n", model, len(report.Router.Hosts), len(report.Router.Reservations), poolText)
	case report.RouterStatus == "none":
		out.WriteString("router's view: not read (no reader in ~/.config/linuxmice/lan.toml)\n")
	default:
		fmt.Fprintf(&out, "router's view: failed: %s\n", report.RouterDetail)
	}
	sweep := report.Sweep
	if sweep == "" {
		sweep = "-"
	}
	fmt.Fprintf(&out, "sweep: %s\n\n", sweep)
	width := 4
	for _, d := range report.Devices {
		if n := len([]rune(d.Name)); n > width {
			width = n
		}
	}
	if width > 24 {
		width = 24
	}
	fmt.Fprintf(&out, "  %-15s  %-17s  %-*s  %-13s  %-7s  %-5s  %s\n", "address", "hardware", width, "name", "seen by", "source", "pool", "link")
	for _, d := range report.Devices {
		name := d.Name
		if runes := []rune(name); len(runes) > width {
			name = string(runes[:width-1]) + "…"
		}
		if name == "" {
			name = "-"
		}
		mac := d.MAC
		if mac == "" {
			mac = "-"
		}
		src := d.Source
		if src == "" {
			src = "-"
		}
		pool := "-"
		switch {
		case d.Reserved:
			pool = "fixed"
		case d.InPool != nil && *d.InPool:
			pool = "yes"
		case d.InPool != nil:
			pool = "no"
		}
		link := d.Link
		if link == "" {
			link = "-"
		}
		thisMark := ""
		if d.ThisDevice {
			thisMark = "  (this device)"
		}
		fmt.Fprintf(&out, "  %-15s  %-17s  %-*s  %-13s  %-7s  %-5s  %s%s\n", d.IP, mac, width, name, strings.Join(d.SeenBy, "+"), src, pool, link, thisMark)
	}
	out.WriteString("\nfindings:\n")
	for _, f := range report.Findings {
		fmt.Fprintf(&out, "  %-4s %s\n       %s\n", f.Severity, f.Text, f.Why)
		if f.Fix != "" {
			fmt.Fprintf(&out, "       fix: %s\n", f.Fix)
		}
	}
	return out.String()
}

var cmdLan = Command{
	Name:    "lan",
	About:   "Who is on the local network and whether the router agrees (IP conflicts, reservations, pool); read-only",
	Example: "lmice lan; lmice lan -d laptop; lmice lan -o json",
	Data:    dataShows,
	options: "Options: -d DEVICE, --config FILE, -o json\n",
	run:     runLan,
}

func runLan(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 0 {
		return cli.UsageError("usage: lmice lan [-d DEVICE] [--config FILE] [-o json]")
	}
	this, m, err := oneMachine(opts)
	if err != nil {
		return err
	}
	if why := boundary(dataShows, "lan", m, this, overSSH()); why != "" {
		return errors.New(why)
	}
	if m.Windows {
		return fmt.Errorf("%s: a Windows device: not supported yet (lmice windows shows its network)", m.ID)
	}
	settings, err := loadLanSettings()
	if err != nil {
		return err
	}
	routerStatus, routerDetail := "none", ""
	var router *lanRouterView
	if reader := strings.TrimSpace(settings.Router.Reader); reader != "" {
		view, err := readLanRouter(reader)
		if err != nil {
			routerStatus = "error"
			routerDetail = err.Error()
		} else {
			routerStatus = "ok"
			routerDetail = settings.Router.Reader
			router = view
		}
	}
	stdout, stderr, r, err := commandOn(m, this, []string{"sh", "-s"}, lanProbeScript, lanTimeout)
	if err != nil {
		return err
	}
	if r.Code != 0 && strings.TrimSpace(stdout) == "" {
		msg := strings.TrimSpace(stderr)
		if first, _, _ := strings.Cut(msg, "\n"); first != "" {
			msg = first
		}
		if msg == "" {
			msg = "no answer"
		}
		return fmt.Errorf("%s: %s", m.ID, msg)
	}
	view := parseLanProbe(stdout)
	if view.errText != "" {
		return fmt.Errorf("%s: %s", m.ID, view.errText)
	}
	devices, findings := lanJudge(view, router)
	if routerStatus == "error" {
		findings = append([]lanFinding{{
			Code:     "router-reader-failed",
			Severity: "warn",
			Text:     routerDetail,
			Why:      "Without the router's view, conflicts and reservations cannot be judged.",
			Fix:      "Run the reader command by hand and read its error.",
		}}, findings...)
	}
	report := lanReport{
		SchemaVersion: lanSchema,
		Device:        m.ID,
		Hostname:      view.hostname,
		Interface:     view.iface,
		Address:       view.address,
		MAC:           view.mac,
		Gateway:       view.gateway,
		DNS:           view.dns,
		Lease:         view.lease,
		Sweep:         view.sweep,
		RouterStatus:  routerStatus,
		RouterDetail:  routerDetail,
		Router:        router,
		Devices:       devices,
		Findings:      findings,
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	fmt.Fprint(out, textLan(report))
	return nil
}
