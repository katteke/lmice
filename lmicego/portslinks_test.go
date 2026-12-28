package main

import (
	"strings"
	"testing"
)

// portsLinkFacts is a machine whose LAN rules for SSH name its cable and
// its built-in Wi-Fi, both down, while a USB Wi-Fi adapter carries the
// default route; RDP's LAN rule names no link.
const portsLinkFacts = `port=tcp|0.0.0.0:22|sshd
port=tcp|0.0.0.0:3389|xrdp
link=lo UNKNOWN <LOOPBACK,UP,LOWER_UP>
link=eth0 DOWN <NO-CARRIER,BROADCAST,MULTICAST,UP>
link=wlan0 DOWN <NO-CARRIER,BROADCAST,MULTICAST,UP>
link=wlx001122334455 UP <BROADCAST,MULTICAST,UP,LOWER_UP>
link=tailscale0 UNKNOWN <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP>
default_route=wlx001122334455
ufw=active
incoming=deny
rule=22/tcp on eth0              ALLOW       192.168.1.0/24             # lan-ssh
rule=22/tcp on wlan0             ALLOW       192.168.1.0/24
rule=22/tcp on tailscale0        ALLOW       Anywhere
rule=3389/tcp                    ALLOW       192.168.1.0/24
rule=22/tcp (v6) on tailscale0   ALLOW       Anywhere (v6)
`

func TestPortsLANRulesOnLinksThatAreDownWarn(t *testing.T) {
	r := parsePorts("box1", portsLinkFacts)
	if r.DefaultRoute != "wlx001122334455" || len(r.LinkRules) != 4 {
		t.Fatalf("%+v", r)
	}
	first := r.LinkRules[0]
	if first.Interface != "eth0" || first.State != "down" || first.DefaultRoute || !first.LAN || first.Port != "22/tcp" {
		t.Fatalf("%+v", first)
	}
	if ts := r.LinkRules[2]; ts.Interface != "tailscale0" || ts.State != "up" || ts.LAN {
		t.Fatalf("%+v", ts)
	}
	if len(r.Findings) != 1 {
		t.Fatalf("%+v", r.Findings)
	}
	f := r.Findings[0]
	if f.Code != "lan-link" || strings.Join(f.Ports, ",") != "22/tcp" || f.Severity != "warn" ||
		!strings.Contains(f.Detail, "22/tcp from 192.168.1.0/24 on eth0 (down), wlan0 (down)") ||
		f.Fix != "sudo ufw allow in on wlx001122334455 from 192.168.1.0/24 to any port 22 proto tcp (or plug the machine back into one of those links)" {
		t.Fatalf("%+v", f)
	}
	text := textPorts(r)
	for _, want := range []string{"default route on wlx001122334455; ufw rules on a link: eth0 (down) 1, wlan0 (down) 1, tailscale0 (up) 2",
		"! box1: the LAN is refused on wlx001122334455, the link in use: 22/tcp let in on eth0, wlan0 only"} {
		if !strings.Contains(text, want) {
			t.Fatalf("no %q in:\n%s", want, text)
		}
	}
}

func TestPortsLANRulesCoveredOrOnTheLinkInUseDoNotWarn(t *testing.T) {
	for name, change := range map[string][2]string{
		"a rule on the link in use": {"rule=22/tcp on wlan0             ALLOW       192.168.1.0/24", "rule=22/tcp on wlx001122334455 ALLOW 192.168.1.0/24"},
		"a rule on every link":      {"rule=22/tcp on wlan0             ALLOW       192.168.1.0/24", "rule=22/tcp ALLOW IN 192.168.0.0/16"},
		"a named link is up":        {"link=wlan0 DOWN <NO-CARRIER,BROADCAST,MULTICAST,UP>", "link=wlan0 UP <BROADCAST,MULTICAST,UP,LOWER_UP>"},
		"no default route":          {"default_route=wlx001122334455", ""},
		"nothing listens":           {"port=tcp|0.0.0.0:22|sshd", ""},
		"Docker publishes it":       {"port=tcp|0.0.0.0:22|sshd", "port=tcp|0.0.0.0:22|docker-proxy"},
	} {
		r := parsePorts("box1", strings.Replace(portsLinkFacts, change[0], change[1], 1))
		if len(r.Findings) != 0 {
			t.Fatalf("%s: %+v", name, r.Findings)
		}
	}
	// A link that is gone is missing, and warns like a link that is down.
	r := parsePorts("box1", strings.Replace(strings.Replace(portsLinkFacts, "link=eth0 DOWN <NO-CARRIER,BROADCAST,MULTICAST,UP>\n", "", 1), "link=wlan0 DOWN <NO-CARRIER,BROADCAST,MULTICAST,UP>\n", "", 1))
	if len(r.Findings) != 1 || r.LinkRules[0].State != "missing" {
		t.Fatalf("%+v", r)
	}
	// Without ufw's rules or without links nothing is judged.
	if r := parsePorts("box1", "port=tcp|0.0.0.0:22|sshd\nufw=active\nincoming=deny\nrule=22/tcp on eth0 ALLOW 192.168.1.0/24\n"); len(r.LinkRules) != 0 || len(r.Findings) != 0 {
		t.Fatalf("%+v", r)
	}
}

// Docker's LAN rules on the old Wi-Fi adapter while the cable carries the
// default route: a warning naming both; on the link in use, none.
func TestDockerRulesOnALinkThatIsDownWarn(t *testing.T) {
	docker := []string{
		"-A DOCKER-USER -j MEDIA",
		"-A MEDIA -i tailscale0 -p tcp -m multiport --dports 8096,4533 -j RETURN",
		"-A MEDIA -s 192.168.1.0/24 -i wlan1 -p tcp -m multiport --dports 8096,4533 -j RETURN",
		"-A MEDIA -s 192.168.1.0/24 -i wlan1 -p udp -m udp --dport 7359 -j RETURN",
		"-A MEDIA -p tcp -m multiport --dports 8096,4533 -j DROP",
	}
	cable := []string{"eth0 UP <BROADCAST,MULTICAST,UP,LOWER_UP>", "tailscale0 UNKNOWN <POINTOPOINT,UP,LOWER_UP>"}
	r := PortsReport{Device: "box1"}
	judgeDockerLinks(&r, docker, cable, "eth0")
	if len(r.Findings) != 1 || r.Findings[0].Code != "lan-link-docker" || !strings.Contains(r.Findings[0].Title, "on wlan1 only, not on eth0") || strings.Join(r.Findings[0].Ports, " ") != "8096,4533/tcp 7359/udp" {
		t.Fatalf("%+v", r.Findings)
	}
	wifi := []string{"wlan1 UP <BROADCAST,MULTICAST,UP,LOWER_UP>", "eth0 DOWN <NO-CARRIER>"}
	r = PortsReport{Device: "box1"}
	judgeDockerLinks(&r, docker, wifi, "wlan1")
	if len(r.Findings) != 0 {
		t.Fatalf("on the link in use: %+v", r.Findings)
	}
	r = PortsReport{Device: "box1"}
	judgeDockerLinks(&r, append(docker, "-A MEDIA -s 192.168.1.0/24 -p tcp --dport 8096 -j RETURN"), cable, "eth0")
	if len(r.Findings) != 0 {
		t.Fatalf("a rule for every link: %+v", r.Findings)
	}
}
