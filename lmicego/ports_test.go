package main

import (
	"encoding/json"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The tests ported from the Rust ports (once crates/lmice/src/features/
// ops.rs), then each reach, the facts as lmice read them, the
// JSON and text as they were, the shell and Go probes side by side
// (ports_probe_linux_test.go), the reach of a machine (its own lmice-go or
// the shell probe, a server, a Windows PC answering, locked or offline, an
// answer cut short) and the command line. Every ss, iptables, ip6tables,
// nft, ip, ufw, lsof, docker and sudo here is a stub on PATH, except in the
// one test that reads this machine with both probes.

// portStubs puts stub ss, lsof, iptables, ip6tables, nft, ip, ufw, docker,
// sudo and lmice first on PATH and returns the file each stub notes its
// call in. sudo -n lets in unless NO_SUDO is set; the stubs that need root
// answer only through it (AS_ROOT), ss names other users' processes only
// then. UFW_INACTIVE switches ufw off.
func portStubs(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stubs are sh scripts")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "calls.log")
	stubs := map[string]string{
		// The machine's installed lmice-go is never run by a test (it found
		// the real one on PATH and, once the machine's probe service ran,
		// read its real snapshot): this one answers nothing, so
		// the shell probe runs; a test that wants lmice-go puts one in
		// $HOME/.local/bin, which is looked at first.
		"lmice-go": `exit 1`,
		"sudo": `echo "sudo $*" >> "$STUB_LOG"
[ "$1" = -n ] && shift
[ -n "$NO_SUDO" ] && { echo "sudo: a password is required" >&2; exit 1; }
[ "$1" = true ] && exit 0
AS_ROOT=1 exec "$@"`,
		"ss": `echo "ss $*" >> "$STUB_LOG"
p() { [ -n "$AS_ROOT" ] && printf '%s' "$1"; }
printf 'udp   UNCONN 0      0          127.0.0.54:53        0.0.0.0:*    %s\n' "$(p 'users:(("systemd-resolve",pid=812,fd=16))')"
printf 'tcp   LISTEN 0      4096       127.0.0.53%%lo:53     0.0.0.0:*    %s\n' "$(p 'users:(("systemd-resolve",pid=812,fd=15))')"
printf 'tcp   LISTEN 0      128        0.0.0.0:22           0.0.0.0:*    %s\n' "$(p 'users:(("sshd",pid=1,fd=3),("systemd",pid=1,fd=50))')"
printf 'tcp   LISTEN 0      4096       [fd7a:115c:a1e0::1]%%tailscale0:443 [::]:*  %s\n' "$(p 'users:(("tailscaled",pid=9,fd=20))')"
printf 'tcp   LISTEN 0      4096       0.0.0.0:443          0.0.0.0:*    %s\n' "$(p 'users:(("docker-proxy",pid=7,fd=4))')"
printf 'tcp   LISTEN 0      4096       [::]:443             [::]:*       %s\n' "$(p 'users:(("docker-proxy",pid=8,fd=4))')"
printf 'tcp   LISTEN 0      511        *:80                 *:*\n'
printf 'udp   UNCONN 0      0          0.0.0.0:41641        0.0.0.0:*    users:(("Web Content",pid=5,fd=3))\n'`,
		"lsof": `echo "lsof $*" >> "$STUB_LOG"
printf '%s\n' 'COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME' 'sshd      1   root    3u  IPv4  1234      0t0  TCP *:22 (LISTEN)' 'nginx     2   www     6u  IPv6  1235      0t0  TCP [::1]:8080 (LISTEN)'`,
		"iptables": `echo "iptables $*" >> "$STUB_LOG"
[ -n "$AS_ROOT" ] || { echo "iptables: Permission denied (you must be root)" >&2; exit 4; }
case "$2" in
  DOCKER-USER) printf '%s\n' '-N DOCKER-USER' '-A DOCKER-USER -j CF' '-A DOCKER-USER -i eth0 -j B-2' '-A DOCKER-USER -j CF' '-A DOCKER-USER -j REJECT --reject-with icmp-port-unreachable' '-A DOCKER-USER -j RETURN' ;;
  B-2) printf '%s\n' '-N B-2' '-A B-2 -s 10.0.0.0/8 -j RETURN' ;;
  CF) printf '%s\n' '-N CF' '-A CF -s 173.245.48.0/20 -p tcp -m multiport --dports 80,443 -j RETURN' '-A CF -p tcp -m multiport --dports 80,443 -j DROP' ;;
  *) echo "iptables: No chain/target/match by that name." >&2; exit 1 ;;
esac`,
		"ip6tables": `echo "ip6tables $*" >> "$STUB_LOG"
[ -n "$AS_ROOT" ] || exit 4
[ "$2" = DOCKER-USER ] && printf '%s\n' '-N DOCKER-USER' '-A DOCKER-USER -j RETURN'
if [ "$1 $2 $3" = "-t nat -S" ]; then
  printf '%s\n' '-P PREROUTING ACCEPT' '-N DOCKER'
  [ -n "$NO_NAT6" ] || printf '%s\n' '-A DOCKER -d ::1/128 ! -i docker0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination [fd00::2]:80' '-A DOCKER ! -i docker0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination [fd00::2]:80' '-A DOCKER ! -i docker0 -p udp -m udp --dport 5353 -j DNAT --to-destination [fd00::3]:53' '-A POSTROUTING -s fd00::/64 ! -o docker0 -j MASQUERADE'
fi`,
		"nft": `echo "nft $*" >> "$STUB_LOG"
[ -n "$AS_ROOT" ] || exit 1
printf '%s\n' 'table ip filter' 'table ip6 filter' 'table inet lmice_harden' 'table ip nat' 'table inet ufw' 'table bridge myfilter'`,
		"ip": `echo "ip $*" >> "$STUB_LOG"
case "$*" in
"-o link show")
printf '%s\n' '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00' '2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode DEFAULT group default qlen 1000\    link/ether 02:00:00:00:00:01 brd ff:ff:ff:ff:ff:ff' '3: veth1@if2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default\    link/ether 02:00:00:00:00:02 brd ff:ff:ff:ff:ff:ff'
exit 0 ;;
"-4 route show default table main")
echo 'default via 192.0.2.1 dev eth0 proto dhcp src 192.0.2.10 metric 100'
exit 0 ;;
esac
if [ "$2" = -4 ]; then
printf '%s\n' '2: eth0    inet 192.0.2.10/32 metric 100 scope global dynamic eth0\       valid_lft 86000sec preferred_lft 86000sec' '3: tailscale0    inet 100.64.0.1/32 scope global tailscale0\       valid_lft forever preferred_lft forever'
exit 0
fi
printf '%s\n' '2: eth0    inet6 2001:db8::1/64 scope global \       valid_lft forever preferred_lft forever' '3: tailscale0    inet6 fd7a:115c::1/128 scope global \       valid_lft forever preferred_lft forever'`,
		"ufw": `echo "ufw $*" >> "$STUB_LOG"
[ -n "$AS_ROOT" ] || { echo "ERROR: You need to be root to run this script" >&2; exit 1; }
[ -n "$UFW_INACTIVE" ] && { echo "Status: inactive"; exit 0; }
if [ "$2" = verbose ]; then
  printf '%s\n' 'Status: active' 'Logging: on (low)' 'Default: deny (incoming), allow (outgoing), deny (routed)' 'New profiles: skip' '' 'To                         Action      From' '--                         ------      ----' '22/tcp on eth0             ALLOW IN    192.168.1.0/24             # lan-ssh' ''
else
  printf '%s\n' 'Status: active' '' 'To                         Action      From' '--                         ------      ----' '22/tcp on eth0            ALLOW       192.168.1.0/24             # lan-ssh' '41641/udp                  ALLOW       Anywhere' '60000:61000/udp            ALLOW       Anywhere' '' '22/tcp (v6) on eth0       ALLOW       Anywhere (v6)' ''
fi`,
		"docker": `echo "docker $*" >> "$STUB_LOG"`,
		"lmice": `cat <<'EOF'
{"this_device": "here", "machines": [{"id": "here", "kind": "device", "windows": false, "ssh": ["false"]}, {"id": "pc", "kind": "device", "windows": true, "ssh": ["false"], "offline": "DESKTOP-1 is offline (Tailscale; last seen 2026-10-30)"}, {"id": "vps", "kind": "server", "windows": false, "ssh": ["env"]}]}
EOF`,
	}
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	useFleetList(t, `{"this_device": "here", "machines": [{"id": "here", "kind": "device", "windows": false, "ssh": ["false"]}, {"id": "pc", "kind": "device", "windows": true, "ssh": ["false"], "offline": "DESKTOP-1 is offline (Tailscale; last seen 2026-10-30)"}, {"id": "vps", "kind": "server", "windows": false, "ssh": ["env"]}]}`)
	t.Setenv("STUB_LOG", log)
	for _, name := range []string{"NO_SUDO", "AS_ROOT", "UFW_INACTIVE", "NO_NAT6"} {
		t.Setenv(name, "")
	}
	return log
}

// webPorts is the VPS of the Rust test: Docker publishing 443 on [::],
// v4Rules IPv4 DOCKER-USER rules and v6Rules IPv6 ones.
func webPorts(v4Rules int, v6Rules uint64, ipv6 ...string) PortsReport {
	r := PortsReport{Schema: portsSchema, Device: "vps", DockerUser: []string{}, DockerUserIPv6: v6Rules, IPv6: ipv6, NftTables: []string{}, Ports: []Port{{Proto: "tcp", Address: "[::]", Port: 443, Process: "docker-proxy", Reach: dockerReach, Rules: []string{}}}}
	for n := range v4Rules {
		r.DockerUser = append(r.DockerUser, fmt.Sprintf("-A X %d", n))
	}
	return r
}

// Ported (an_ipv6_origin_without_the_ipv4_rules_is_named).
func TestAnIPv6OriginWithoutTheIPv4RulesIsNamed(t *testing.T) {
	public := "eth0 2a01:4f8::1/64"
	if ipv6Gap(webPorts(19, 0, public)) == "" {
		t.Error("no IPv6 rules at all")
	}
	if ipv6Gap(webPorts(19, 1, public)) == "" {
		t.Error("a jump alone filters nothing")
	}
	if ipv6Gap(webPorts(19, 11, public)) != "" {
		t.Error("an IPv6 chain of its own counts")
	}
	if ipv6Gap(webPorts(19, 0, "tailscale0 fd7a:115c::1/128")) != "" {
		t.Error("the tailnet is not public")
	}
	if ipv6Gap(webPorts(0, 0, public)) != "" {
		t.Error("no IPv4 rules, nothing skipped")
	}
	if ipv6Gap(webPorts(1, 0, public)) != "" {
		t.Error("one IPv4 rule (a jump) filters nothing either")
	}
	v4only := webPorts(19, 0, public)
	v4only.Ports[0].Address = "0.0.0.0"
	if ipv6Gap(v4only) != "" {
		t.Error("Docker publishing on IPv4 only leaves no gap")
	}
	want := "Docker publishes ports on IPv6 too (eth0 2a01:4f8::1/64, tailscale0 fd7a:115c::1/128), where the IPv4 DOCKER-USER rules (19) do not apply: 443/tcp pass the IPv6 DOCKER-USER chain, which filters nothing"
	if got := ipv6Gap(webPorts(19, 0, public, "tailscale0 fd7a:115c::1/128")); got != want {
		t.Fatal(got)
	}
	// Docker does not forward the port over IPv6: an IPv6 chain of its
	// own is not on the way, ufw is.
	proxied := webPorts(19, 11, public)
	proxied.Ports[0].Reach = dockerProxyReach
	want = "Docker publishes ports on IPv6 too (eth0 2a01:4f8::1/64), where the IPv4 DOCKER-USER rules (19) do not apply: 443/tcp reach its proxy through ufw (no IPv6 NAT)"
	if got := ipv6Gap(proxied); got != want {
		t.Fatal(got)
	}
}

// Docker's proxy on [::] for a port Docker does not forward over IPv6 is
// behind ufw; a port it forwards, or one read without the nat table, keeps
// Docker's reach; the IPv4 proxy always does.
func TestDockersIPv6ProxyIsBehindUfwWithoutIPv6NAT(t *testing.T) {
	for _, c := range []struct {
		facts, address, want string
	}{
		{"docker_nat6=\n", "[::]", dockerProxyReach},
		{"docker_nat6=8080/tcp\n", "[::]", dockerProxyReach},
		{"docker_nat6=443/udp\n", "[::]", dockerProxyReach},
		{"docker_nat6=8080/tcp,443/tcp\n", "[::]", dockerReach},
		{"", "[::]", dockerReach},
		{"docker_nat6=\n", "0.0.0.0", dockerReach},
		{"docker_nat6=\n", "*", dockerReach},
	} {
		r := parsePorts("vps", "port=tcp|"+c.address+":443|docker-proxy\n"+c.facts)
		if got := r.Ports[0].Reach; got != c.want {
			t.Errorf("%q on %s: %q, want %q", c.facts, c.address, got, c.want)
		}
	}
	if r := parsePorts("vps", ""); r.DockerNATIPv6 != nil {
		t.Errorf("no nat table read is null: %v", r.DockerNATIPv6)
	}
	if r := parsePorts("vps", "docker_nat6=\n"); r.DockerNATIPv6 == nil || len(r.DockerNATIPv6) != 0 {
		t.Errorf("a nat table without Docker's ports is empty: %v", r.DockerNATIPv6)
	}
}

// openFacts is a Linux server with a public IPv6 address and ufw active,
// denying incoming by default, plus more facts.
func openFacts(more ...string) string {
	return strings.Join(append([]string{"ipv6=eth0 2001:db8::1/64", "ufw=active", "incoming=deny"}, more...), "\n") + "\n"
}

// Whether anyone on the internet reaches a listener: the one listener in
// the facts, judged.
func TestAListenerOpenToAnyoneIsJudgedFromTheFirewall(t *testing.T) {
	for _, c := range []struct {
		name, facts string
		open        bool
	}{
		// The case that hid: Docker publishes 443 on [::] without IPv6
		// NAT, so its proxy is reached through ufw, which lets anyone in.
		{"docker's IPv6 proxy, ufw allows anyone", openFacts("port=tcp|[::]:443|docker-proxy", "docker_user=-A DOCKER-USER -p tcp --dport 443 -j DROP", "docker_user6=5", "docker_nat6=", "rule=443/tcp ALLOW Anywhere", "rule=443/tcp (v6) ALLOW Anywhere (v6)"), true},
		{"docker's IPv6 proxy, ufw allows a CDN's ranges only", openFacts("port=tcp|[::]:443|docker-proxy", "docker_user6=5", "docker_nat6=", "rule=443/tcp (v6) ALLOW 2400:cb00::/32", "rule=443/tcp (v6) ALLOW 2606:4700::/32"), false},
		{"docker's IPv6 proxy, the IPv4 rule only", openFacts("port=tcp|[::]:443|docker-proxy", "docker_nat6=", "rule=443/tcp ALLOW Anywhere"), false},
		{"docker's IPv6 proxy, no public IPv6", "port=tcp|[::]:443|docker-proxy\nufw=active\nincoming=deny\ndocker_nat6=\nrule=443/tcp (v6) ALLOW Anywhere (v6)\nipv6=tailscale0 fd7a:115c::1/128\n", false},
		{"docker forwards over IPv4, DOCKER-USER drops it", openFacts("port=tcp|0.0.0.0:443|docker-proxy", "docker_user=-A DOCKER-USER -j CF", "docker_user=-A CF -s 173.245.48.0/20 -p tcp -m multiport --dports 80,443 -j RETURN", "docker_user=-A CF -p tcp -m multiport --dports 80,443 -j DROP"), false},
		{"docker forwards over IPv4, DOCKER-USER rejects all", openFacts("port=tcp|0.0.0.0:443|docker-proxy", "docker_user=-A DOCKER-USER -i eth0 -j REJECT --reject-with icmp-port-unreachable"), false},
		{"docker forwards over IPv4, all but a CDN dropped", openFacts("port=tcp|0.0.0.0:443|docker-proxy", "docker_user=-A DOCKER-USER ! -s 173.245.48.0/20 -j DROP"), false},
		{"docker forwards over IPv4, no DOCKER-USER rules", openFacts("port=tcp|0.0.0.0:443|docker-proxy", "docker_user=-A DOCKER-USER -j RETURN", "rule=443/tcp DENY Anywhere"), true},
		{"docker forwards over IPv4, a drop for another port", openFacts("port=tcp|0.0.0.0:443|docker-proxy", "docker_user=-A DOCKER-USER -p tcp --dport 8080 -j DROP"), true},
		{"docker forwards over IPv4, a drop for another protocol", openFacts("port=tcp|0.0.0.0:443|docker-proxy", "docker_user=-A DOCKER-USER -p udp -j DROP"), true},
		{"docker forwards over IPv4, one address dropped", openFacts("port=tcp|0.0.0.0:443|docker-proxy", "docker_user=-A DOCKER-USER -s 198.51.100.7 -j DROP"), true},
		{"docker forwards over IPv4, all but 443 dropped", openFacts("port=tcp|0.0.0.0:443|docker-proxy", "docker_user=-A DOCKER-USER -p tcp ! --dport 443 -j DROP"), true},
		{"docker forwards over IPv6, its chain filters nothing", openFacts("port=tcp|[::]:443|docker-proxy", "docker_user6=1", "docker_nat6=443/tcp"), true},
		{"docker forwards over IPv6, its chain has rules", openFacts("port=tcp|[::]:443|docker-proxy", "docker_user6=4", "docker_nat6=443/tcp", "rule=443/tcp (v6) ALLOW Anywhere (v6)"), false},
		{"ssh on the tailnet's interface only", openFacts("port=tcp|0.0.0.0:22|sshd", "rule=22/tcp on tailscale0 ALLOW Anywhere", "rule=22/tcp (v6) on tailscale0 ALLOW Anywhere (v6)"), false},
		{"every port on lmice's interface", openFacts("port=tcp|0.0.0.0:22|sshd", "rule=Anywhere on lmice0 ALLOW Anywhere"), false},
		{"ssh from the LAN only", openFacts("port=tcp|0.0.0.0:22|sshd", "rule=22/tcp ALLOW 192.168.1.0/24"), false},
		{"ssh limited from anyone", openFacts("port=tcp|0.0.0.0:22|sshd", "rule=22/tcp LIMIT IN Anywhere"), true},
		{"ssh allowed for the other protocol", openFacts("port=tcp|0.0.0.0:22|sshd", "rule=22/udp ALLOW Anywhere"), false},
		{"ssh allowed outgoing only", openFacts("port=tcp|0.0.0.0:22|sshd", "rule=22/tcp ALLOW OUT Anywhere"), false},
		{"a range that holds the port", openFacts("port=udp|0.0.0.0:60001|mosh-server", "rule=60000:61000/udp ALLOW Anywhere"), true},
		{"every port allowed", openFacts("port=tcp|0.0.0.0:8000|app", "rule=Anywhere ALLOW Anywhere"), true},
		{"a socket for both versions, the IPv6 rule", openFacts("port=tcp|*:80|", "rule=80/tcp (v6) ALLOW Anywhere (v6)"), true},
		{"no rule for it", openFacts("port=tcp|0.0.0.0:8000|app"), false},
		{"incoming allowed by default", "port=tcp|0.0.0.0:8000|app\nufw=active\nincoming=allow\n", true},
		{"ufw inactive", "port=tcp|0.0.0.0:8000|app\nufw=inactive\nincoming=\n", true},
		{"no ufw", "port=tcp|0.0.0.0:8000|app\n", true},
		{"ufw's state unread", "port=tcp|0.0.0.0:8000|app\nufw=present, its state needs sudo to read\n", false},
		{"on this device only", "port=tcp|127.0.0.1:8000|app\n", false},
		{"on the tailnet", "port=tcp|100.64.0.5:8000|app\n", false},
		{"a Windows PC", "port=tcp|0.0.0.0:445|System\nwindows_firewall=Domain on, Private on, Public on\n", false},
		{"a Mac", "port=tcp|*:5000|ControlCenter\nmacos_firewall=0||||\n", false},
	} {
		r := parsePorts("vps", c.facts)
		if len(r.Ports) != 1 {
			t.Fatalf("%s: %+v", c.name, r.Ports)
		}
		if p := r.Ports[0]; p.OpenToAnyone != c.open || p.OpenToAnyone != (p.OpenWhy != "") {
			t.Errorf("%s: open %v (%q), want %v", c.name, p.OpenToAnyone, p.OpenWhy, c.open)
		}
	}
	r := parsePorts("vps", openFacts("port=tcp|[::]:443|docker-proxy", "docker_user6=5", "docker_nat6=", "rule=443/tcp (v6) ALLOW Anywhere (v6)"))
	if got := textPorts(r); !strings.Contains(got, "\n  ! open to anyone: 443/tcp on [::] (docker-proxy): ufw: 443/tcp (v6) ALLOW Anywhere (v6)") {
		t.Fatal(got)
	}
}

// Ported (listeners_are_sorted_by_who_can_reach_them), then each reach's
// edges: this device only, the tailnet, LinuxMice's WireGuard, Docker's
// networks, the LAN, and every interface with the firewall deciding.
func TestListenersAreSortedByWhoCanReachThem(t *testing.T) {
	for _, c := range []struct{ address, process, want string }{
		{"127.0.0.1", "nginx", "this device"},
		{"[::1]", "x", "this device"},
		{"100.64.0.10", "forgejo", "tailnet"},
		{"10.77.0.2", "x", "wireguard"},
		{"192.168.1.60", "rustdesk", "lan"},
		{"0.0.0.0", "dash", "every interface"},
		{"0.0.0.0", "docker-proxy", "every interface (Docker: ufw does not apply; DOCKER-USER or raw rules decide)"},
		{"[::]", "sshd", "every interface"},
		// The edges.
		{"127.0.0.53%lo", "systemd-resolve", "this device"},
		{"localhost", "x", "this device"},
		{"127.0.0.1", "docker-proxy", "this device"},
		{"[fd7a:115c:a1e0::1]%tailscale0", "tailscaled", "tailnet"},
		{"100.101.2.3%tailscale0", "tailscaled", "tailnet"},
		{"100.127.255.255", "x", "tailnet"},
		{"100.63.0.1", "x", publicReach},
		{"100.128.0.1", "x", publicReach},
		{"10.77.255.1", "x", "wireguard"},
		{"172.17.0.1", "x", "docker"},
		{"172.31.0.1", "x", "docker"},
		{"172.15.0.1", "x", publicReach},
		{"172.32.0.1", "x", publicReach},
		{"10.0.0.5", "x", "lan"},
		{"192.168.0.10%eth0", "x", "lan"},
		{"[::]:", "docker-proxy-v6", "every interface"},
		{"*", "docker-proxy", "every interface (Docker: ufw does not apply; DOCKER-USER or raw rules decide)"},
		{"", "x", "every interface"},
		{"[::]%eth0", "x", "every interface"},
		{"203.0.113.5", "x", publicReach},
		// A DHCP client on the server's own public address: that address only.
		{"198.51.100.6%eth0", "systemd-network", publicReach},
		{"[2001:db8::5]", "x", publicReach},
		{"[fe80::1]%eth0", "x", "lan"},
		{"[fe80::c752:1b2e:a68:255a%19]", "svchost", "lan"},
		{"[fec0::1]", "x", "every interface"},
		{"[::ffff:10.0.0.1]", "x", "every interface"},
		{"010.0.0.1", "x", "every interface"},
		{"10.0.0", "x", "every interface"},
	} {
		if got := reach(c.address, c.process); got != c.want {
			t.Errorf("%s (%s): %q, want %q", c.address, c.process, got, c.want)
		}
	}
}

// The facts are read as lmice read them: a listener seen twice once, the
// lines it cannot read skipped, sorted by port then protocol (in the order
// seen otherwise), the ufw rules for the port beside a listener on every
// interface only.
func TestThePortsFactsAreReadAsBefore(t *testing.T) {
	facts := strings.Join([]string{
		"port=tcp|0.0.0.0:22|sshd",
		"port=udp|0.0.0.0:60001|mosh-server",
		"port=tcp|[::]:22|sshd",
		"port=tcp|0.0.0.0:22|other",
		"port=udp|0.0.0.0:22|odd",
		"port=tcp|127.0.0.1:631|cupsd|with|bars",
		"port=tcp|nocolon|x",
		"port=tcp|1.2.3.4:http|x",
		"port=tcp|1.2.3.4:70000|x",
		"port=tcp|only-two",
		"port=tcp|100.64.0.1:+2222|forgejo",
		"rule=22/tcp on eth0    ALLOW   192.168.1.0/24    # lan-ssh",
		"rule=2222/tcp                  ALLOW       Anywhere",
		"rule=60000:61000/udp            ALLOW       Anywhere",
		"rule=22                         ALLOW       Anywhere",
		"rule=Anywhere on lmice0         ALLOW       Anywhere",
		"rule=   ",
		"ufw=active",
		"incoming=deny",
		"docker_user=  -A DOCKER-USER -j RETURN  ",
		"docker_user6=3",
		"nft_table=inet lmice_harden",
		"ipv6=eth0 2001:db8::1/64\r",
		"other=ignored",
	}, "\n")
	r := parsePorts("box", facts)
	var got []string
	for _, p := range r.Ports {
		got = append(got, fmt.Sprintf("%s %d %s %s [%s]", p.Proto, p.Port, p.Address, p.Process, strings.Join(p.Rules, "; ")))
	}
	want := []string{
		"tcp 22 0.0.0.0 sshd [22/tcp on eth0 ALLOW 192.168.1.0/24 # lan-ssh; 22 ALLOW Anywhere]",
		"tcp 22 [::] sshd [22/tcp on eth0 ALLOW 192.168.1.0/24 # lan-ssh; 22 ALLOW Anywhere]",
		"udp 22 0.0.0.0 odd [22/tcp on eth0 ALLOW 192.168.1.0/24 # lan-ssh; 22 ALLOW Anywhere]",
		"tcp 631 127.0.0.1 cupsd|with|bars []",
		"tcp 2222 100.64.0.1 forgejo []",
		"udp 60001 0.0.0.0 mosh-server [60000:61000/udp ALLOW Anywhere]",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("%s", strings.Join(got, "\n"))
	}
	if r.Firewall != "ufw active, incoming deny" || r.Detail != "6 listening, 4 on every interface; firewall: ufw active, incoming deny" {
		t.Fatalf("%q %q", r.Firewall, r.Detail)
	}
	if strings.Join(r.DockerUser, "|") != "-A DOCKER-USER -j RETURN" || r.DockerUserIPv6 != 3 || strings.Join(r.NftTables, "|") != "inet lmice_harden" || strings.Join(r.IPv6, "|") != "eth0 2001:db8::1/64" {
		t.Fatalf("%+v", r)
	}
	// Nothing that can read the listeners: not "0 listening".
	if r := parsePorts("box", "missing=ss\n"); r.Detail != "what listens cannot be read: neither ss (iproute2) nor lsof is installed; firewall: no ufw" || len(r.Ports) != 0 {
		t.Fatalf("%+v", r)
	}
	if r := parsePorts("box", "docker_user6=many\n"); r.DockerUserIPv6 != 0 || r.Detail != "0 listening, 0 on every interface; firewall: no ufw" {
		t.Fatalf("%+v", r)
	}
}

// The firewall is named as lmice named it: Windows Firewall first, then
// ufw's state, with its default for incoming when it could be read.
func TestTheFirewallIsNamedAsBefore(t *testing.T) {
	for facts, want := range map[string]string{
		"": "no ufw",
		"ufw=present, its state needs sudo to read": "ufw present, its state needs sudo to read",
		"ufw=active\nincoming=deny":                 "ufw active, incoming deny",
		"ufw=inactive\nincoming=":                   "ufw inactive, incoming ",
		"incoming=deny":                             "no ufw",
		"ufw=active\nincoming=deny\nwindows_firewall=Domain on, Private on, Public OFF; incoming blocked unless a rule allows it": "Windows Firewall: Domain on, Private on, Public OFF; incoming blocked unless a rule allows it",
		"ufw=  active  \nufw=second\nincoming= allow ": "ufw active, incoming allow",
	} {
		if got := parsePorts("box", facts).Firewall; got != want {
			t.Errorf("%q: %q, want %q", facts, got, want)
		}
	}
}

// The JSON is lmice's: the same keys in the same order, empty lists as [],
// the IPv6 rule count a number.
func TestThePortsJSONIsWrittenAsBefore(t *testing.T) {
	r := parsePorts("vps", "port=tcp|0.0.0.0:22|sshd\nport=tcp|127.0.0.1:5432|postgres\nrule=22/tcp ALLOW Anywhere\nufw=active\nincoming=deny\ndocker_user=-A DOCKER-USER -j RETURN\n")
	var out strings.Builder
	if err := cli.WriteJSON(&out, r); err != nil {
		t.Fatal(err)
	}
	want := `{
  "schema_version": "linuxmice.ports.v1",
  "device": "vps",
  "firewall": "ufw active, incoming deny",
  "docker_user": [
    "-A DOCKER-USER -j RETURN"
  ],
  "docker_user_ipv6": 0,
  "docker_nat_ipv6": null,
  "ipv6": [],
  "ipv4": [],
  "nft_tables": [],
  "ports": [
    {
      "proto": "tcp",
      "address": "0.0.0.0",
      "port": 22,
      "process": "sshd",
      "reach": "every interface",
      "rules": [
        "22/tcp ALLOW Anywhere"
      ],
      "open_to_anyone": true,
      "open_why": "ufw: 22/tcp ALLOW Anywhere"
    },
    {
      "proto": "tcp",
      "address": "127.0.0.1",
      "port": 5432,
      "process": "postgres",
      "reach": "this device",
      "rules": [],
      "open_to_anyone": false
    }
  ],
  "detail": "2 listening, 1 on every interface; firewall: ufw active, incoming deny"
}
`
	if out.String() != want {
		t.Fatalf("%s", out.String())
	}
	// Nothing at all is still every key, with empty lists.
	out.Reset()
	cli.WriteJSON(&out, parsePorts("pc", ""))
	if want := `{
  "schema_version": "linuxmice.ports.v1",
  "device": "pc",
  "firewall": "no ufw",
  "docker_user": [],
  "docker_user_ipv6": 0,
  "docker_nat_ipv6": null,
  "ipv6": [],
  "ipv4": [],
  "nft_tables": [],
  "ports": [],
  "detail": "0 listening, 0 on every interface; firewall: no ufw"
}
`; out.String() != want {
		t.Fatalf("%s", out.String())
	}
}

// The text is lmice's: a line per listener in columns, the public IPv6
// addresses, nftables' own tables, the IPv6 warning, and the DOCKER-USER
// rules (the first four and last three when there are more than ten).
func TestThePortsTextIsWrittenAsBefore(t *testing.T) {
	r := parsePorts("vps", strings.Join([]string{
		"port=tcp|0.0.0.0:22|sshd",
		"port=tcp|[::]:443|docker-proxy",
		"port=tcp|[fd7a:115c:a1e0::1]%tailscale0:41506|tailscaled",
		"port=udp|0.0.0.0:51820|",
		"rule=22/tcp on tailscale0 ALLOW Anywhere # SSH via Tailscale",
		"rule=443/tcp ALLOW Anywhere # HTTPS",
		"rule=443/tcp (v6) ALLOW Anywhere (v6) # HTTPS",
		"ufw=active", "incoming=deny",
		"docker_user=-A DOCKER-USER -j CF", "docker_user=-A CF -j RETURN",
		"docker_user6=1", "docker_nat6=",
		"nft_table=ip lmice_harden", "nft_table=inet own",
		"ipv6=eth0 2001:db8::1/64", "ipv6=tailscale0 fd7a:115c::1/128",
	}, "\n"))
	want := `vps: 4 listening, 3 on every interface; firewall: ufw active, incoming deny
  tcp     22  0.0.0.0                sshd             every interface  [22/tcp on tailscale0 ALLOW Anywhere # SSH via Tailscale]
  tcp    443  [::]                   docker-proxy     every interface (Docker's proxy, no IPv6 NAT for the port: ufw decides)  [443/tcp ALLOW Anywhere # HTTPS; 443/tcp (v6) ALLOW Anywhere (v6) # HTTPS]
  tcp  41506  [fd7a:115c:a1e0::1]%tailscale0 tailscaled       tailnet
  udp  51820  0.0.0.0                                 every interface
  public IPv6: eth0 2001:db8::1/64, tailscale0 fd7a:115c::1/128
  nftables tables of their own (they filter before ufw; read them with sudo nft list table ...): ip lmice_harden, inet own
  ! open to anyone: 443/tcp on [::] (docker-proxy): ufw: 443/tcp (v6) ALLOW Anywhere (v6) # HTTPS
  ! Docker publishes ports on IPv6 too (eth0 2001:db8::1/64, tailscale0 fd7a:115c::1/128), where the IPv4 DOCKER-USER rules (2) do not apply: 443/tcp reach its proxy through ufw (no IPv6 NAT)
  Docker's DOCKER-USER rules (they decide for published container ports):
    -A DOCKER-USER -j CF
    -A CF -j RETURN`
	if got := textPorts(r); got != want {
		t.Fatalf("%s", got)
	}
	for n, wantRules := range map[int]string{
		10: "    -A X 0\n    -A X 1\n    -A X 2\n    -A X 3\n    -A X 4\n    -A X 5\n    -A X 6\n    -A X 7\n    -A X 8\n    -A X 9",
		14: "    -A X 0\n    -A X 1\n    -A X 2\n    -A X 3\n    ... 7 more (--format json lists them)\n    -A X 11\n    -A X 12\n    -A X 13",
	} {
		long := webPorts(n, 11)
		long.Detail = "d"
		got := textPorts(long)
		if !strings.HasSuffix(got, "  Docker's DOCKER-USER rules (they decide for published container ports):\n"+wantRules) {
			t.Errorf("%d rules:\n%s", n, got)
		}
	}
	if got := textPorts(parsePorts("pc", "")); got != "pc: 0 listening, 0 on every interface; firewall: no ufw" {
		t.Fatalf("%q", got)
	}
}

// A fleet device is asked over SSH; here `env HOME=DIR` stands in for SSH,
// so the remote script runs with a home that has no lmice-go, one older
// than the probe, and one that has it.
func TestPortsAsksTheDevicesLmiceGoWhereItCanAndTheShellProbeElsewhere(t *testing.T) {
	portStubs(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, ".local/bin")
	mkdir(t, bin)
	box := Machine{ID: "box", Kind: "device", SSH: []string{"env", "HOME=" + dir}}
	processes := func() string {
		t.Helper()
		output, err := portsAnswer(box, "here")
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, p := range parsePorts("box", output).Ports {
			names = append(names, p.Process)
		}
		return strings.Join(names, " ")
	}
	shell := "sshd systemd-resolve systemd-resolve  tailscaled docker-proxy docker-proxy Web"
	if got := processes(); got != shell {
		t.Fatalf("the shell probe did not answer: %q", got)
	}
	fake := filepath.Join(bin, "lmice-go")
	writeText(t, fake, "#!/bin/sh\necho '{\"error\": {\"code\": \"usage\", \"exit\": 2, \"message\": \"usage: lmice-go probe health|space|services\"}}'\nexit 2\n")
	os.Chmod(fake, 0o700)
	if got := processes(); got != shell {
		t.Fatalf("an older lmice-go: %q", got)
	}
	writeText(t, fake, "#!/bin/sh\n[ \"$*\" = 'probe ports' ] || exit 9\necho 'port=tcp|0.0.0.0:1|fake'\n")
	if got := processes(); got != "fake" {
		t.Fatalf("the Go probe's answer: %q", got)
	}
}

// A server is reached over its alias, a Windows PC in PowerShell; what
// fails says how, an offline one is not tried, a locked PC says how to
// unlock it, and an answer cut short is an error, not a short list.
func TestPortsOnAServerOrAWindowsPCOrOneThatIsGone(t *testing.T) {
	portStubs(t)
	setTestHome(t, t.TempDir())
	start := time.Now()
	for _, m := range []Machine{
		{ID: "laptop", Kind: "device", SSH: []string{"sleep", "30"}, Offline: "laptop is offline (Tailscale; last seen 2026-10-06)"},
		{ID: "pc", Kind: "device", Windows: true, SSH: []string{"sleep", "30"}, Offline: "DESKTOP-1 is offline (Tailscale; last seen 2026-10-30)"},
	} {
		if _, err := portsAnswer(m, "here"); err == nil || err.Error() != m.ID+": "+m.Offline {
			t.Errorf("%s: %v", m.ID, err)
		}
	}
	if time.Since(start) > time.Second {
		t.Fatal("an offline machine was tried")
	}
	// The server's sh runs the remote script with the stubs: there is no
	// lmice-go in its home, so the shell probe answers, through sudo.
	output, err := portsAnswer(Machine{ID: "vps", Kind: "server", SSH: []string{"env"}}, "here")
	vps := parsePorts("vps", output)
	if err != nil || len(vps.Ports) != 8 || vps.Firewall != "ufw active, incoming deny" || len(vps.DockerUser) != 8 || vps.DockerUserIPv6 != 1 || strings.Join(vps.DockerNATIPv6, ",") != "8080/tcp,5353/udp" || !strings.Contains(textPorts(vps), "  ! Docker publishes ports on IPv6 too (eth0 2001:db8::1/64, tailscale0 fd7a:115c::1/128), where the IPv4 DOCKER-USER rules (8) do not apply: 443/tcp reach its proxy through ufw (no IPv6 NAT)") {
		t.Fatalf("%v\n%s", err, textPorts(vps))
	}
	stub := func(body string) []string {
		path := filepath.Join(t.TempDir(), "ssh")
		writeText(t, path, "#!/bin/sh\n"+body+"\n")
		os.Chmod(path, 0o700)
		return []string{path}
	}
	gone := Machine{ID: "vps", Kind: "server", SSH: stub("echo 'ssh: Could not resolve hostname vps-admin' >&2; exit 255")}
	if _, err := portsAnswer(gone, "here"); err == nil || err.Error() != "vps: ssh: Could not resolve hostname vps-admin" {
		t.Fatal(err)
	}
	dropped := Machine{ID: "sparebox", Kind: "device", SSH: stub("exit 255")}
	if _, err := portsAnswer(dropped, "here"); err == nil || err.Error() != "sparebox: "+sshDropped {
		t.Fatal(err)
	}
	// The PC gets the PowerShell, encoded; its answer has \r\n line ends.
	pc := Machine{ID: "pc", Kind: "device", Windows: true, SSH: stub(`[ "$1 $2" = "powershell -NoProfile" ] || exit 9
printf 'port=tcp|0.0.0.0:135|svchost\r\nport=tcp|[::]:445|System\r\nport=tcp|127.0.0.1:5939|TeamViewer_Service\r\nport=udp|0.0.0.0:5353|\r\n'
printf 'windows_firewall=Domain on, Private on, Public OFF; incoming blocked unless a rule allows it\r\n'
printf '** WARNING: connection is not using a post-quantum key exchange algorithm.\r\n** This session may be vulnerable.\r\n' >&2`)}
	output, err = portsAnswer(pc, "here")
	win := parsePorts("pc", output)
	if err != nil || len(win.Ports) != 4 || fmt.Sprint(win.Ports[0]) != fmt.Sprint(Port{Proto: "tcp", Address: "0.0.0.0", Port: 135, Process: "svchost", Reach: "every interface", Rules: []string{}}) || win.Detail != "4 listening, 3 on every interface; firewall: Windows Firewall: Domain on, Private on, Public OFF; incoming blocked unless a rule allows it" || strings.Contains(output, "post-quantum") {
		t.Fatalf("%q %+v %v", output, win, err)
	}
	locked := Machine{ID: "pc", Kind: "device", Windows: true, SSH: stub(`printf '\r\nlocked: LinuxMice access is off\r\n'`)}
	if _, err := portsAnswer(locked, "here"); err == nil || err.Error() != "pc is locked (lmice access off); unlock it: lmice windows ssh on --device pc" {
		t.Fatal(err)
	}
	refused := Machine{ID: "pc", Kind: "device", Windows: true, SSH: stub(`printf 'ssh: connect to host pc port 22: Connection refused\r\n' >&2; exit 255`)}
	if _, err := portsAnswer(refused, "here"); err == nil || err.Error() != "pc: ssh: connect to host pc port 22: Connection refused" {
		t.Fatal(err)
	}
	long := Machine{ID: "sparebox", Kind: "device", SSH: stub(`yes 'port=tcp|0.0.0.0:22|sshd' | head -c 3000000`)}
	if _, err := portsAnswer(long, "here"); err == nil || err.Error() != "sparebox: lmice truncated remote command output at its safety limit." {
		t.Fatal(err)
	}
}

// The probes only read, and the remote script is sh.
func TestThePortsProbesOnlyRead(t *testing.T) {
	for name, script := range map[string]string{"shell": portsShellProbe, "remote": portsRemoteScript(), "powershell": portsWindowsProbe} {
		for _, word := range []string{" -A ", " -I ", " -D ", " -F ", "nft add", "nft delete", "nft flush", "ufw allow ", "ufw deny ", "ufw enable", "ufw disable", "ufw delete", "rm ", "kill", "tee ", "> /", "mv ", "Remove-", "Set-", "New-NetFirewall", "Stop-", "Restart-"} {
			if strings.Contains(script, word) {
				t.Errorf("the %s probe contains %q", name, word)
			}
		}
	}
	cmd := exec.Command("sh", "-n")
	cmd.Stdin = strings.NewReader(shellBlock(portsRemoteScript()))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v %s", err, out)
	}
}

// lmice ports reads one device, named with -d or this one, and takes no
// other words, as lmice's clap took them: anything else is a usage error
// (exit 2), an unknown name an error with the names there are (exit 1).
func TestPortsReadsOneDeviceAsBefore(t *testing.T) {
	portStubs(t)
	setTestHome(t, t.TempDir())
	for _, args := range [][]string{{"ports", "--fleet"}, {"ports", "-d", "here", "-d", "vps"}, {"ports", "extra"}, {"ports", "--lines", "5"}, {"ports", "-d"}} {
		if err := run(args, new(strings.Builder)); cli.ExitCode(err) != 2 {
			t.Errorf("%v: %v", args, err)
		}
	}
	err := run([]string{"ports", "-d", "nosuch"}, new(strings.Builder))
	if err == nil || cli.ExitCode(err) != 1 || err.Error() != `no machine called "nosuch"; lmice knows: here, pc, vps` {
		t.Fatal(err)
	}
	if err := run([]string{"ports", "-d", "pc"}, new(strings.Builder)); err == nil || err.Error() != "pc: DESKTOP-1 is offline (Tailscale; last seen 2026-10-30)" {
		t.Fatal(err)
	}
	var help strings.Builder
	if err := run([]string{"ports", "--help"}, &help); err != nil || !strings.Contains(help.String(), "  -d, --device D ") || !strings.Contains(help.String(), "Examples:\n  lmice ports --device D\n") {
		t.Fatalf("%v %s", err, help.String())
	}
	// This device and the server, as text and as JSON.
	for _, args := range [][]string{{"ports"}, {"ports", "-d", "vps"}} {
		var text, raw strings.Builder
		if err := run(args, &text); err != nil {
			t.Fatal(err)
		}
		if err := run(append(args, "-o", "json"), &raw); err != nil {
			t.Fatal(err)
		}
		var r PortsReport
		if err := json.Unmarshal([]byte(raw.String()), &r); err != nil || r.Schema != portsSchema || len(r.Ports) != 8 {
			t.Fatalf("%v %s", err, raw.String())
		}
		if text.String() != textPorts(r)+"\n" || !strings.HasPrefix(text.String(), r.Device+": 8 listening, 5 on every interface; firewall: ufw active, incoming deny\n") {
			t.Fatalf("%s", text.String())
		}
	}
}
