// lmice ports wall: the provider's firewall in front of a server (a cloud
// firewall reached over its API), kept in step with the web front. The web
// front's own firewall (ADR 0134) keeps ufw's rules for its ports to a
// CDN's published ranges and keeps the last good lists in a folder on the
// server (ips-v4, ips-v6 and ports); the wall must let in the same ranges
// on the same ports and nothing more.
//
// The wall is a server's [server.wall] in attention.toml (lmice.toml's
// [[attention.server]]): the https address that answers its rules, the one
// that sets them, the API token named as vault:VAULT/NAME, used unseen
// through lmice vault http, and that folder. The rules are JSON as Hetzner Cloud's firewall
// API takes them ({"direction", "protocol", "port", "source_ips",
// "destination_ips", "description"}); lmice's code names no provider,
// firewall or token.
//
// The read compares, rule for rule: the web front's ports (a ranges added
// or taken away), the other rules that let anyone in (a port public_ports
// does not list) and the public ports the wall keeps out. apply sets the web
// front's rules to the server's lists and keeps every other rule as it is;
// what else differs is named for a person. Attention raises a wall that
// differs (wall:SERVER:differs).
//
//	lmice ports wall [-d D | --fleet] [-o json]
//	lmice ports wall apply -d D [-n | -y]
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/vault"
)

const wallSchema = "linuxmice.ports.wall.v1"

// wallStamp is touched by an apply, so Attention reads the wall again at
// its next run instead of keeping its last answer.
const wallStamp = ".local/state/linuxmice/wall-applied"

// wallHTTP makes one request to the provider's API with the wall's token,
// through lmice vault http, and gives the answer's body with its status
// line ("[http 200]"); a variable the tests replace (they reach no API).
var wallHTTP = func(secret, method, url, data string) (string, error) {
	var b strings.Builder
	err := vault.HTTP(cli.Options{Yes: true}, secret, url, method, data, "bearer", &b)
	return b.String(), err
}

// WallPort is one of the web front's ports on the wall: the ranges the
// wall lacks and those it has that the server's lists do not.
type WallPort struct {
	Port    string   `json:"port"`
	Added   []string `json:"added"`
	Removed []string `json:"removed"`
	// Missing: the wall has no rule for the port at all.
	Missing bool `json:"missing"`
}

// WallReport is one server's wall against what lmice wants.
type WallReport struct {
	Device string `json:"device"`
	// Status: same, differs or error.
	Status string `json:"status"`
	// FrontPorts and Ranges are the web front's ports and the ranges the
	// server's lists hold (IPv4 then IPv6).
	FrontPorts []string `json:"front_ports"`
	Ranges     []string `json:"ranges"`
	// Ports are the web front's ports where the wall differs.
	Ports []WallPort `json:"ports"`
	// Open are the wall's other rules that let anyone in on a port
	// public_ports does not list; Closed the public ports it keeps out.
	// apply changes neither.
	Open   []string `json:"open"`
	Closed []string `json:"closed"`
	Detail string   `json:"detail"`
	// rules are the wall's rules as read, for apply.
	rules []map[string]any
}

// WallFleet is lmice ports wall -o json.
type WallFleet struct {
	Schema string       `json:"schema_version"`
	Walls  []WallReport `json:"walls"`
}

// wallRange is a range as written canonically (a single address as /32
// or /128); "" when it is none.
func wallRange(s string) string {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().String()
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()).String()
	}
	return ""
}

// wallFront reads the web front's ports and ranges on the server: the
// last good lists in the folder lists (an absolute plain path, checked
// where the settings are read).
var wallFront = func(m Machine, this, lists string) (ports, ranges []string, err error) {
	script := `d='` + lists + `'
[ -r "$d/ips-v4" ] || { echo "none"; exit 0; }
echo "ports=$(cat "$d/ports" 2>/dev/null)"
cat "$d/ips-v4" "$d/ips-v6" 2>/dev/null | sed 's/^/range=/'
`
	r := runOn(m, this, []string{"sh", "-s"}, script, 30*time.Second)
	if r.Err != nil {
		return nil, nil, fmt.Errorf("%s: the web front's lists not read: %v %s", m.ID, r.Err, strings.TrimSpace(r.Stderr))
	}
	return parseWallFront(r.Stdout)
}

// parseWallFront reads wallFront's answer: ports=80,443 (80,443 when
// empty, the web front's default) and range= lines.
func parseWallFront(out string) (ports, ranges []string, err error) {
	if strings.TrimSpace(out) == "none" {
		return nil, nil, errors.New("no web front's lists there (no ips-v4 in the wall's lists folder; the web front's firewall install sets them up)")
	}
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(line, "ports="); ok {
			for _, p := range strings.Split(strings.TrimSpace(v), ",") {
				if _, ok := parseUint(p); ok && p != "" {
					ports = append(ports, p)
				}
			}
		}
		if v, ok := strings.CutPrefix(line, "range="); ok {
			if r := wallRange(v); r != "" && !slices.Contains(ranges, r) {
				ranges = append(ranges, r)
			} else if r == "" && strings.TrimSpace(v) != "" {
				return nil, nil, fmt.Errorf("the web front's lists hold %q, not a range", v)
			}
		}
	}
	if len(ports) == 0 {
		ports = []string{"80", "443"}
	}
	if len(ranges) == 0 {
		return nil, nil, errors.New("the web front's lists are empty")
	}
	return ports, ranges, nil
}

// wallStatus is the status in an answer of lmice vault http ("[http
// 200]" on its last line) and the body before it.
var wallStatusLine = regexp.MustCompile(`\n?\[http (\d{3})\]\s*$`)

func wallAnswer(out string) (int, string) {
	m := wallStatusLine.FindStringSubmatchIndex(out)
	if m == nil {
		return 0, out
	}
	code, _ := parseUint(out[m[2]:m[3]])
	return int(code), out[:m[0]]
}

// wallReadRules asks the provider for the wall's rules.
func wallReadRules(w fleetfile.Wall) ([]map[string]any, error) {
	out, err := wallHTTP(strings.TrimPrefix(w.Secret, "vault:"), "GET", w.Rules, "")
	if err != nil {
		return nil, fmt.Errorf("the wall's rules not read: %v", err)
	}
	code, body := wallAnswer(out)
	if code != 200 {
		return nil, fmt.Errorf("the wall's rules not read: the API answered %d: %s", code, wallClip(body))
	}
	var answer struct {
		Firewall struct {
			Rules []map[string]any `json:"rules"`
		} `json:"firewall"`
	}
	if err := json.Unmarshal([]byte(body), &answer); err != nil {
		return nil, fmt.Errorf("the wall's rules not read: %v", err)
	}
	if answer.Firewall.Rules == nil {
		return nil, errors.New("the wall's answer has no firewall.rules")
	}
	return answer.Firewall.Rules, nil
}

func wallClip(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

// wallText is a field of a rule as text ("" for null or missing).
func wallText(rule map[string]any, key string) string {
	if s, ok := rule[key].(string); ok {
		return s
	}
	return ""
}

// wallSources are a rule's source_ips, canonical.
func wallSources(rule map[string]any) []string {
	list, _ := rule["source_ips"].([]any)
	var out []string
	for _, v := range list {
		s, _ := v.(string)
		if r := wallRange(s); r != "" {
			out = append(out, r)
		} else {
			out = append(out, s)
		}
	}
	return out
}

// wallFrontRule: the rule lets TCP in on one of the web front's ports.
func wallFrontRule(rule map[string]any, ports []string) bool {
	return wallText(rule, "direction") == "in" && wallText(rule, "protocol") == "tcp" && slices.Contains(ports, wallText(rule, "port"))
}

// compareWall judges the wall's rules against the web front's ports and
// ranges and the server's public_ports.
func compareWall(device string, rules []map[string]any, ports, ranges, public []string) WallReport {
	r := WallReport{Device: device, FrontPorts: ports, Ranges: ranges, Ports: []WallPort{}, Open: []string{}, Closed: []string{}, rules: rules}
	for _, port := range ports {
		wp := WallPort{Port: port, Added: []string{}, Removed: []string{}, Missing: true}
		var have []string
		for _, rule := range rules {
			if wallFrontRule(rule, []string{port}) {
				wp.Missing = false
				have = append(have, wallSources(rule)...)
			}
		}
		for _, want := range ranges {
			if !slices.Contains(have, want) {
				wp.Added = append(wp.Added, want)
			}
		}
		for _, h := range have {
			if !slices.Contains(ranges, h) && !slices.Contains(wp.Removed, h) {
				wp.Removed = append(wp.Removed, h)
			}
		}
		if wp.Missing || len(wp.Added) > 0 || len(wp.Removed) > 0 {
			r.Ports = append(r.Ports, wp)
		}
	}
	anyone := func(rule map[string]any) bool {
		s := wallSources(rule)
		return slices.Contains(s, "0.0.0.0/0") || slices.Contains(s, "::/0")
	}
	for _, rule := range rules {
		proto, port := wallText(rule, "protocol"), wallText(rule, "port")
		if wallText(rule, "direction") != "in" || wallFrontRule(rule, ports) || port == "" || !anyone(rule) {
			continue
		}
		n, ok := parseUint(port)
		if !ok || n > 65535 || !declaredPublic(public, uint16(n), proto) {
			r.Open = append(r.Open, port+"/"+proto)
		}
	}
	for _, p := range public {
		port, proto, _ := strings.Cut(p, "/")
		let := false
		for _, rule := range rules {
			if wallText(rule, "direction") == "in" && wallText(rule, "port") == port && (proto == "" || wallText(rule, "protocol") == proto) && anyone(rule) {
				let = true
			}
		}
		if !let {
			r.Closed = append(r.Closed, p)
		}
	}
	var parts []string
	for _, wp := range r.Ports {
		switch {
		case wp.Missing:
			parts = append(parts, fmt.Sprintf("no rule for %s/tcp", wp.Port))
		default:
			parts = append(parts, fmt.Sprintf("%s/tcp: %d range(s) to add, %d to take away", wp.Port, len(wp.Added), len(wp.Removed)))
		}
	}
	if len(r.Open) > 0 {
		parts = append(parts, "open to anyone, not in public_ports: "+strings.Join(r.Open, ", "))
	}
	if len(r.Closed) > 0 {
		parts = append(parts, "kept out though public_ports lists them: "+strings.Join(r.Closed, ", "))
	}
	r.Status = "same"
	r.Detail = fmt.Sprintf("the wall lets in %s/tcp from the web front's %d ranges and nothing public_ports does not list", strings.Join(ports, ","), len(ranges))
	if len(parts) > 0 {
		r.Status = "differs"
		r.Detail = strings.Join(parts, "; ")
	}
	return r
}

// readWall is one server's wall, read and compared.
func readWall(m Machine, this string, s fleetfile.Server) WallReport {
	failed := func(err error) WallReport {
		return WallReport{Device: m.ID, Status: "error", FrontPorts: []string{}, Ranges: []string{}, Ports: []WallPort{}, Open: []string{}, Closed: []string{}, Detail: err.Error()}
	}
	ports, ranges, err := wallFront(m, this, s.Wall.Lists)
	if err != nil {
		return failed(err)
	}
	rules, err := wallReadRules(s.Wall)
	if err != nil {
		return failed(err)
	}
	return compareWall(m.ID, rules, ports, ranges, s.PublicPorts)
}

// wallServers are the servers with a wall, with their machines: the one
// -d names, or every one with --fleet or neither.
func wallServers(opts cli.Options) (string, []Machine, []fleetfile.Server, error) {
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return "", nil, nil, err
	}
	servers, err := declaredServers()
	if err != nil {
		return "", nil, nil, err
	}
	var ms []Machine
	var ss []fleetfile.Server
	for _, s := range servers {
		if s.Wall == (fleetfile.Wall{}) || len(opts.Devices) > 0 && !slices.Contains(opts.Devices, s.Name) {
			continue
		}
		m, err := findMachine(machines, s.Name)
		if err != nil {
			return "", nil, nil, err
		}
		ms, ss = append(ms, m), append(ss, s)
	}
	for _, name := range opts.Devices {
		if !slices.ContainsFunc(ss, func(s fleetfile.Server) bool { return s.Name == name }) {
			return "", nil, nil, cli.UsageError(name + " has no wall: a server's [server.wall] in attention.toml names it (rules, set, secret = \"vault:VAULT/NAME\")")
		}
	}
	return this, ms, ss, nil
}

func runPortsWall(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 1 && opts.Rest[1] == "apply" {
		return applyWall(opts, out)
	}
	if len(opts.Rest) > 1 {
		return cli.UsageError("lmice ports wall takes apply or nothing: lmice ports wall -d D; lmice ports wall apply -d D -n")
	}
	this, ms, ss, err := wallServers(opts)
	if err != nil {
		return err
	}
	r := WallFleet{Schema: wallSchema, Walls: []WallReport{}}
	for i, m := range ms {
		r.Walls = append(r.Walls, readWall(m, this, ss[i]))
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, r); err != nil {
			return err
		}
	} else if _, err := io.WriteString(out, textWall(r)); err != nil {
		return err
	}
	for _, w := range r.Walls {
		if w.Status != "same" {
			return cli.ErrFound
		}
	}
	return nil
}

func textWall(r WallFleet) string {
	if len(r.Walls) == 0 {
		return "No server has a wall: a server's [server.wall] in attention.toml names one.\n"
	}
	var b strings.Builder
	for _, w := range r.Walls {
		fmt.Fprintf(&b, "%s: %s, %s\n", w.Device, w.Status, w.Detail)
		for _, p := range w.Ports {
			if len(p.Added) > 0 {
				fmt.Fprintf(&b, "  %s/tcp + %s\n", p.Port, strings.Join(p.Added, " "))
			}
			if len(p.Removed) > 0 {
				fmt.Fprintf(&b, "  %s/tcp - %s\n", p.Port, strings.Join(p.Removed, " "))
			}
		}
	}
	return b.String()
}

// wallRulesFor are the rules apply sets: each web front rule with the
// server's ranges as its sources, a missing one added, every other rule as
// it was; null fields and an incoming rule's empty destinations left out.
func wallRulesFor(w WallReport) []map[string]any {
	var rules []map[string]any
	for _, rule := range w.rules {
		next := map[string]any{}
		for k, v := range rule {
			if v == nil {
				continue
			}
			if list, ok := v.([]any); ok && len(list) == 0 && k == "destination_ips" {
				continue
			}
			next[k] = v
		}
		if wallFrontRule(rule, w.FrontPorts) {
			next["source_ips"] = w.Ranges
		}
		rules = append(rules, next)
	}
	for _, p := range w.Ports {
		if p.Missing {
			rules = append(rules, map[string]any{"direction": "in", "protocol": "tcp", "port": p.Port, "source_ips": w.Ranges, "description": "web front (lmice ports wall)"})
		}
	}
	return rules
}

// applyWall is lmice ports wall apply -d D: the web front's rules set to
// the server's lists, read back.
func applyWall(opts cli.Options, out io.Writer) error {
	if len(opts.Devices) != 1 {
		return cli.UsageError("lmice ports wall apply sets one server's wall: -d D")
	}
	this, ms, ss, err := wallServers(opts)
	if err != nil {
		return err
	}
	m, s := ms[0], ss[0]
	w := readWall(m, this, s)
	if w.Status == "error" {
		return errors.New(m.ID + ": " + w.Detail)
	}
	if len(w.Ports) == 0 {
		line := fmt.Sprintf("%s: the wall's web front rules match the server's lists; nothing to set", m.ID)
		if w.Status != "same" {
			line += " (left for a person: " + w.Detail + ")"
		}
		return writeWallResult(opts, out, w, line)
	}
	var plan []string
	for _, p := range w.Ports {
		plan = append(plan, fmt.Sprintf("%s/tcp: add %d, take away %d", p.Port, len(p.Added), len(p.Removed)))
	}
	question := fmt.Sprintf("Set the web front's rules of %s's wall (%s) to the server's %d ranges (%s), every other rule kept as it is?", m.ID, s.Wall.Set, len(w.Ranges), strings.Join(plan, "; "))
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{"rules": wallRulesFor(w)})
	if err != nil {
		return err
	}
	answer, err := wallHTTP(strings.TrimPrefix(s.Wall.Secret, "vault:"), "POST", s.Wall.Set, string(body))
	if err != nil {
		return fmt.Errorf("%s: the wall's rules not set: %v", m.ID, err)
	}
	if code, text := wallAnswer(answer); code < 200 || code > 299 {
		return fmt.Errorf("%s: the wall's rules not set: the API answered %d: %s", m.ID, code, wallClip(text))
	}
	home, _ := os.UserHomeDir()
	stamp := filepath.Join(home, wallStamp)
	if os.MkdirAll(filepath.Dir(stamp), 0o755) == nil {
		_ = os.WriteFile(stamp, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o644)
	}
	changes.Record("ports.wall", changes.Command(os.Args[1:]), fmt.Sprintf("%s: the wall's web front rules set to %d ranges (%s)", m.ID, len(w.Ranges), strings.Join(plan, "; ")), m.ID, nil)
	after := readWall(m, this, s)
	line := fmt.Sprintf("%s: set; read back: %s, %s", m.ID, after.Status, after.Detail)
	if err := writeWallResult(opts, out, after, line); err != nil {
		return err
	}
	if len(after.Ports) > 0 || after.Status == "error" {
		return fmt.Errorf("%s: the wall read back still differs: %s", m.ID, after.Detail)
	}
	return nil
}

func writeWallResult(opts cli.Options, out io.Writer, w WallReport, line string) error {
	if opts.JSON {
		return cli.WriteJSON(out, WallFleet{Schema: wallSchema, Walls: []WallReport{w}})
	}
	_, err := fmt.Fprintln(out, line)
	return err
}
