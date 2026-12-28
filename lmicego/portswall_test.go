package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/attention"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
)

// wallJSON is a provider's answer with these rules.
func wallJSON(t *testing.T, rules ...map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"firewall": map[string]any{"id": 1, "rules": rules}})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw) + "\n[http 200]\n"
}

func wallRule(port, proto, description string, sources ...string) map[string]any {
	list := []any{}
	for _, s := range sources {
		list = append(list, s)
	}
	rule := map[string]any{"direction": "in", "protocol": proto, "port": port, "source_ips": list, "destination_ips": []any{}, "description": description}
	if port == "" {
		rule["port"] = nil
	}
	return rule
}

// The web front's lists as caddyctl keeps them: the ports, and the ranges
// in canonical form; none at all, or a line that is no range, is an error.
func TestTheWebFrontsListsAreRead(t *testing.T) {
	ports, ranges, err := parseWallFront("ports=80,443\nrange=173.245.48.0/20\nrange=198.51.100.7\nrange=2400:cb00:0::/32\nrange=173.245.48.0/20\n")
	if err != nil || strings.Join(ports, ",") != "80,443" || strings.Join(ranges, ",") != "173.245.48.0/20,198.51.100.7/32,2400:cb00::/32" {
		t.Fatalf("%v %v %v", ports, ranges, err)
	}
	if ports, _, _ := parseWallFront("ports=\nrange=173.245.48.0/20\n"); strings.Join(ports, ",") != "80,443" {
		t.Errorf("no ports file is caddyctl's 80,443: %v", ports)
	}
	for _, out := range []string{"none\n", "ports=80\n", "ports=80\nrange=; rm -rf /\n"} {
		if _, _, err := parseWallFront(out); err == nil {
			t.Errorf("%q read", out)
		}
	}
	if code, body := wallAnswer("{}\n[http 201]\n"); code != 201 || body != "{}" {
		t.Errorf("%d %q", code, body)
	}
}

// The wall against the web front: ranges to add and take away on its
// ports, a port it has no rule for, another rule that lets anyone in on a
// port public_ports does not list, and a public port it keeps out.
func TestTheWallIsComparedWithTheWebFront(t *testing.T) {
	ranges := []string{"173.245.48.0/20", "103.21.244.0/22", "2400:cb00::/32"}
	same := []map[string]any{
		wallRule("80", "tcp", "web (http)", "173.245.48.0/20", "103.21.244.0/22", "2400:cb00::/32"),
		wallRule("443", "tcp", "web (https)", "2400:cb00:0000::/32", "173.245.48.0/20", "103.21.244.0/22"),
		wallRule("41641", "udp", "Tailscale", "0.0.0.0/0", "::/0"),
		wallRule("", "icmp", "ping", "0.0.0.0/0", "::/0"),
	}
	r := compareWall("web", same, []string{"80", "443"}, ranges, []string{"41641/udp"})
	if r.Status != "same" || len(r.Ports)+len(r.Open)+len(r.Closed) != 0 {
		t.Fatalf("%+v", r)
	}
	differs := []map[string]any{
		wallRule("80", "tcp", "web (http)", "173.245.48.0/20", "192.0.2.0/24"),
		wallRule("22", "tcp", "ssh", "0.0.0.0/0"),
		wallRule("", "icmp", "ping", "0.0.0.0/0", "::/0"),
	}
	r = compareWall("web", differs, []string{"80", "443"}, ranges, []string{"41641/udp", "51820"})
	if r.Status != "differs" || len(r.Ports) != 2 ||
		strings.Join(r.Ports[0].Added, ",") != "103.21.244.0/22,2400:cb00::/32" || strings.Join(r.Ports[0].Removed, ",") != "192.0.2.0/24" ||
		!r.Ports[1].Missing || strings.Join(r.Open, ",") != "22/tcp" || strings.Join(r.Closed, ",") != "41641/udp,51820" ||
		r.Detail != "80/tcp: 2 range(s) to add, 1 to take away; no rule for 443/tcp; open to anyone, not in public_ports: 22/tcp; kept out though public_ports lists them: 41641/udp, 51820" {
		t.Fatalf("%+v", r)
	}
	// apply's rules: the web front's with the server's ranges, a missing
	// one added, every other rule as it was, nulls left out.
	rules := wallRulesFor(r)
	raw, _ := json.Marshal(rules)
	if len(rules) != 4 || !strings.Contains(string(raw), `{"description":"web (http)","direction":"in","port":"80","protocol":"tcp","source_ips":["173.245.48.0/20","103.21.244.0/22","2400:cb00::/32"]}`) ||
		!strings.Contains(string(raw), `{"description":"ssh","direction":"in","port":"22","protocol":"tcp","source_ips":["0.0.0.0/0"]}`) ||
		!strings.Contains(string(raw), `{"description":"ping","direction":"in","protocol":"icmp","source_ips":["0.0.0.0/0","::/0"]}`) ||
		!strings.Contains(string(raw), `{"description":"web front (lmice ports wall)","direction":"in","port":"443","protocol":"tcp","source_ips":["173.245.48.0/20","103.21.244.0/22","2400:cb00::/32"]}`) {
		t.Fatalf("%s", raw)
	}
	items, sources := attentionWallItems(WallFleet{Walls: []WallReport{r, {Device: "other", Status: "same"}}})
	if len(items) != 1 || items[0].ID != "wall:web:differs" || items[0].Severity != "warn" || !strings.Contains(items[0].Fix, "lmice ports wall apply -d web -n") ||
		!strings.Contains(items[0].Fix, "a person's to change") || len(sources) != 1 || sources[0].Status != "ok" || attention.Rank(items[0]) != 0 {
		t.Errorf("%+v %+v", items, sources)
	}
	if _, sources := attentionWallItems(WallFleet{Walls: []WallReport{{Device: "web", Status: "error", Detail: "the API answered 401"}}}); len(sources) != 1 || sources[0].Status != "error" {
		t.Errorf("an unread wall fails the source: %+v", sources)
	}
}

// wallTest is a fleet with one server whose wall is web's, the web
// front's lists and the provider's API replaced.
func wallTest(t *testing.T, rules []map[string]any) *[]string {
	t.Helper()
	setTestHome(t, t.TempDir())
	useFleetList(t, `{"this_device": "controller", "machines": [{"id": "controller", "kind": "device"}, {"id": "web", "kind": "server"}, {"id": "plain", "kind": "server"}]}`)
	savedServers, savedFront, savedHTTP := declaredServers, wallFront, wallHTTP
	t.Cleanup(func() { declaredServers, wallFront, wallHTTP = savedServers, savedFront, savedHTTP })
	wall := fleetfile.Wall{Rules: "https://api.example/v1/firewalls/7", Set: "https://api.example/v1/firewalls/7/actions/set_rules", Secret: "vault:biz/cloud-api", Lists: "/var/lib/front"}
	declaredServers = func() ([]fleetfile.Server, error) {
		return []fleetfile.Server{{Name: "web", SSH: "web", PublicPorts: []string{"41641/udp"}, Wall: wall}, {Name: "plain", SSH: "plain"}}, nil
	}
	wallFront = func(m Machine, this, lists string) ([]string, []string, error) {
		if lists != "/var/lib/front" {
			return nil, nil, errors.New("wrong lists folder")
		}
		return []string{"80", "443"}, []string{"173.245.48.0/20", "2400:cb00::/32"}, nil
	}
	var calls []string
	wallHTTP = func(secret, method, url, data string) (string, error) {
		calls = append(calls, secret+" "+method+" "+url+" "+data)
		switch {
		case secret != "biz/cloud-api":
			return "", errors.New("wrong secret")
		case method == "GET" && url == wall.Rules:
			return wallJSON(t, rules...), nil
		case method == "POST" && url == wall.Set:
			var body struct {
				Rules []map[string]any `json:"rules"`
			}
			if err := json.Unmarshal([]byte(data), &body); err != nil {
				return "", err
			}
			rules = body.Rules
			return `{"actions": []}` + "\n[http 201]\n", nil
		}
		return "", errors.New("unexpected request")
	}
	return &calls
}

// The read says how the wall stands (exit 4 when it differs); apply plans
// first, sets the web front's rules only, and reads the wall back; a wall
// that matches is not set; a server without a wall is refused.
func TestTheWallIsReadAndSet(t *testing.T) {
	calls := wallTest(t, []map[string]any{
		wallRule("80", "tcp", "web (http)", "173.245.48.0/20"),
		wallRule("443", "tcp", "web (https)", "173.245.48.0/20", "2400:cb00::/32", "192.0.2.0/24"),
		wallRule("41641", "udp", "Tailscale", "0.0.0.0/0", "::/0"),
	})
	out := new(strings.Builder)
	if err := runPorts(cli.Options{Rest: []string{"wall"}, Fleet: true}, out); !errors.Is(err, cli.ErrFound) ||
		out.String() != "web: differs, 80/tcp: 1 range(s) to add, 0 to take away; 443/tcp: 0 range(s) to add, 1 to take away\n  80/tcp + 2400:cb00::/32\n  443/tcp - 192.0.2.0/24\n" {
		t.Fatalf("%v %q", err, out.String())
	}
	if err := runPorts(cli.Options{Rest: []string{"wall", "apply"}, Devices: []string{"web"}, DryRun: true}, out); !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("%v", err)
	}
	for _, c := range *calls {
		if strings.Contains(c, " POST ") {
			t.Fatal("a plan set the wall")
		}
	}
	out.Reset()
	if err := runPorts(cli.Options{Rest: []string{"wall", "apply"}, Devices: []string{"web"}, Yes: true}, out); err != nil ||
		!strings.HasPrefix(out.String(), "web: set; read back: same,") {
		t.Fatalf("%v %q %q", err, out.String(), *calls)
	}
	post := (*calls)[len(*calls)-2]
	if !strings.Contains(post, `"description":"Tailscale","direction":"in","port":"41641","protocol":"udp","source_ips":["0.0.0.0/0","::/0"]`) {
		t.Errorf("the other rule was not kept: %s", post)
	}
	before := len(*calls)
	out.Reset()
	if err := runPorts(cli.Options{Rest: []string{"wall", "apply"}, Devices: []string{"web"}, Yes: true}, out); err != nil || !strings.Contains(out.String(), "nothing to set") || len(*calls) != before+1 {
		t.Fatalf("%v %q", err, out.String())
	}
	if err := runPorts(cli.Options{Rest: []string{"wall"}, Devices: []string{"plain"}}, out); err == nil || !strings.Contains(err.Error(), "plain has no wall") {
		t.Errorf("%v", err)
	}
	if err := runPorts(cli.Options{Rest: []string{"wall", "apply"}, Fleet: true, Yes: true}, out); err == nil {
		t.Error("apply took the whole fleet")
	}
	if err := runPorts(cli.Options{Rest: []string{"walls"}}, out); err == nil {
		t.Error("an unknown word was taken")
	}
}

// A wall's settings are checked where they are read: https addresses and
// a secret named vault:VAULT/NAME.
func TestAWallsSettingsAreChecked(t *testing.T) {
	for _, u := range []string{"https://api.example/v1/firewalls/7", "https://api.example/v1/firewalls/7/actions/set_rules"} {
		if !fleetfile.WallURL(u) {
			t.Errorf("%s refused", u)
		}
	}
	for _, u := range []string{"http://api.example/v1", "https://", "https://api.example/v1?x=1", "https://api.example/../x", "https://api.example/a b"} {
		if fleetfile.WallURL(u) {
			t.Errorf("%s taken", u)
		}
	}
}
