package main

import (
	"strings"
	"sync"
	"testing"

	"linuxmice/lmicego/internal/attention"
)

// The ports tried from outside are the TCP listeners on every interface
// that public_ports does not list, over each public IPv4 address (not the
// tailnet's); one that answers is a critical finding, and what cannot be
// tried (IPv6, UDP) is said, not left out.
func TestOutsideTriesTheClosedPortsOverThePublicIPv4Address(t *testing.T) {
	r := parsePorts("web", openFacts(
		"ipv4=eth0 192.0.2.10/32", "ipv4=tailscale0 100.64.0.1/32",
		"port=tcp|0.0.0.0:22|sshd",
		"port=tcp|0.0.0.0:80|docker-proxy", "port=tcp|[::]:80|docker-proxy",
		"port=tcp|0.0.0.0:443|docker-proxy",
		"port=tcp|[::]:8443|app",
		"port=tcp|127.0.0.1:5432|postgres",
		"port=tcp|100.64.0.1:41506|tailscaled",
		"port=tcp|*:9000|both",
		"port=udp|0.0.0.0:41641|tailscaled", "port=udp|0.0.0.0:51820|",
		"port=tcp|0.0.0.0:8080|public",
	))
	var mu sync.Mutex
	var dialed []string
	saved := outsideDial
	defer func() { outsideDial = saved }()
	outsideDial = func(address string) bool {
		mu.Lock()
		dialed = append(dialed, address)
		mu.Unlock()
		return address == "192.0.2.10:443"
	}
	o := outsideProbe("controller", r, []string{"41641/udp", "8080"})
	want := "192.0.2.10:22,192.0.2.10:80,192.0.2.10:443,192.0.2.10:9000"
	if o == nil || strings.Join(o.Tried, ",") != want || len(dialed) != 4 || strings.Join(o.Answered, ",") != "192.0.2.10:443" || strings.Join(o.Addresses, ",") != "192.0.2.10" {
		t.Fatalf("%+v %v", o, dialed)
	}
	if len(o.NotProbed) != 2 || !strings.HasPrefix(o.NotProbed[0], "IPv6: no vantage point outside") || !strings.HasPrefix(o.NotProbed[1], "UDP:") ||
		o.Detail != "from controller over IPv4: 192.0.2.10:443 answered (4 tried); not tried: "+strings.Join(o.NotProbed, "; ") {
		t.Errorf("%q %q", o.NotProbed, o.Detail)
	}
	f, ok := outsideFinding(Machine{ID: "web", Kind: "server"}, o)
	if !ok || f.Rule != "answers-outside" || f.Severity != "critical" || f.Title != "web: 192.0.2.10:443 answers from the internet" || !strings.Contains(f.Fix, "lmice ports outside -d web") {
		t.Errorf("%+v", f)
	}
	if attention.Rank(attentionItem("services", f.Key, f.Rule, f.Severity, f.Title, f.Detail, f.Fix)) != 0 {
		t.Error("a port that answers from outside is not ranked with security")
	}
	// Nothing answers: no finding, and the services line says what was tried.
	outsideDial = func(string) bool { return false }
	o = outsideProbe("controller", r, []string{"41641/udp", "51820/udp", "8080"})
	if _, ok := outsideFinding(Machine{ID: "web"}, o); ok || o.Detail != "from controller over IPv4: 4 tried (192.0.2.10:22, 192.0.2.10:80, 192.0.2.10:443, 192.0.2.10:9000), none answered; not tried: "+o.NotProbed[0] {
		t.Errorf("%+v", o)
	}
	s := fleetServices([]machineServices{{m: Machine{ID: "web", Kind: "server"}, ports: r.Ports, outside: o, decl: declared{PublicPorts: []string{"22", "80/tcp", "443/tcp", "9000", "8443", "41641/udp", "51820/udp", "8080"}}}})
	if len(s.Findings) != 0 || !strings.Contains(s.Devices[0].Detail, "; outside: from controller over IPv4: 4 tried") {
		t.Errorf("%+v %+v", s.Findings, s.Devices)
	}
	// Not tried: a machine without a public IPv4 address (behind a
	// router, or only the tailnet's), and the machine lmice runs on.
	for _, facts := range []string{"ipv4=eth0 192.168.1.5/24\nipv4=tailscale0 100.100.1.1/32\nport=tcp|0.0.0.0:22|sshd\n", "port=tcp|0.0.0.0:22|sshd\n"} {
		if o := outsideProbe("controller", parsePorts("home", facts), nil); o != nil {
			t.Errorf("%q: %+v", facts, o)
		}
	}
	if o := outsideProbe("web", r, nil); o != nil {
		t.Errorf("itself: %+v", o)
	}
}

// The server as it stood on 2026-12-01: Docker publishes 80 and 443, its
// IPv4 DOCKER-USER chain lets only the CDN's ranges in, but over IPv6
// Docker forwards nothing (no IPv6 NAT), so its proxy on [::] is reached
// through ufw, which allowed 80 and 443 from Anywhere. The IPv4 probe
// from outside cannot see it; the reading of the rules does, and with
// ufw allowing the CDN's ranges only, as now, it is quiet.
func TestTheIPv6HoleOfTheWebFrontIsAFinding(t *testing.T) {
	common := []string{
		"ipv4=eth0 192.0.2.10/32", "ipv6=eth0 2001:db8::1/64",
		"port=tcp|0.0.0.0:80|docker-proxy", "port=tcp|[::]:80|docker-proxy",
		"port=tcp|0.0.0.0:443|docker-proxy", "port=tcp|[::]:443|docker-proxy",
		"port=udp|0.0.0.0:41641|tailscaled", "port=udp|[::]:41641|tailscaled",
		"docker_user=-A DOCKER-USER -j CF",
		"docker_user=-A CF -s 173.245.48.0/20 -i eth0 -p tcp -m multiport --dports 80,443 -j RETURN",
		"docker_user=-A CF -i eth0 -p tcp -m multiport --dports 80,443 -j DROP",
		"docker_user6=11", "docker_nat6=",
		"rule=41641/udp ALLOW Anywhere", "rule=41641/udp (v6) ALLOW Anywhere (v6)",
	}
	then := append(append([]string{}, common...),
		"rule=80/tcp ALLOW Anywhere", "rule=443/tcp ALLOW Anywhere",
		"rule=80/tcp (v6) ALLOW Anywhere (v6)", "rule=443/tcp (v6) ALLOW Anywhere (v6)")
	now := append(append([]string{}, common...),
		"rule=80,443/tcp ALLOW 173.245.48.0/20 # lmice-web-front",
		"rule=80,443/tcp (v6) ALLOW 2400:cb00::/32 # lmice-web-front")
	public := []string{"41641/udp"}
	saved := outsideDial
	defer func() { outsideDial = saved }()
	outsideDial = func(string) bool { return false }
	judge := func(facts []string) FleetServices {
		r := parsePorts("vps", openFacts(facts...))
		return fleetServices([]machineServices{{m: Machine{ID: "vps", Kind: "server"}, ports: r.Ports, outside: outsideProbe("controller", r, public), decl: declared{PublicPorts: public}}})
	}
	before := judge(then)
	if len(before.Findings) != 1 || before.Findings[0].Rule != "open-to-anyone" || before.Findings[0].Title != "vps: 80/tcp, 443/tcp open to anyone on the internet" ||
		!strings.Contains(before.Findings[0].Detail, "80/tcp on [::] (docker-proxy): ufw: 80/tcp (v6) ALLOW Anywhere (v6)") || strings.Contains(before.Findings[0].Detail, "on 0.0.0.0") {
		t.Fatalf("the hole of 2026-12-01 is not found: %+v", before.Findings)
	}
	if after := judge(now); len(after.Findings) != 0 {
		t.Errorf("the closed front still warns: %+v", after.Findings)
	}
}
