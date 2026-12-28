//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/lmiceroot"
)

// portsToolPath is a PATH with the stubs and only the tools the shell
// probe needs to run (sh, awk, grep, sed, sort), so a test can take ss,
// lsof, docker or sudo away; the shell probe gets it without /usr/sbin and
// /sbin, which hold this machine's real ones.
func portsToolPath(t *testing.T, stubs string) string {
	t.Helper()
	tools := t.TempDir()
	for _, name := range []string{"sh", "awk", "grep", "sed", "sort"} {
		real, err := exec.LookPath(name)
		if err != nil {
			t.Skip(err)
		}
		if err := os.Symlink(real, filepath.Join(tools, name)); err != nil {
			t.Fatal(err)
		}
	}
	return stubs + string(os.PathListSeparator) + tools
}

// The Go probe prints what the shell probe prints, line for line: with
// sudo and without it, with iptables' readers one after another (legacy)
// and at once (nft), with lsof instead of ss, with neither, without
// Docker, and with ufw switched off. One after another it makes the same
// calls, each chain once instead of twice.
func TestTheGoPortsProbePrintsWhatTheShellProbePrints(t *testing.T) {
	log := portStubs(t)
	stubs := filepath.Dir(log)
	path := portsToolPath(t, stubs)
	t.Setenv("PATH", path)
	shell := strings.Replace(portsShellProbe, `export PATH="$PATH:/usr/sbin:/sbin"`, `export PATH="$PATH"`, 1)
	if shell == portsShellProbe {
		t.Fatal("the shell probe no longer sets its PATH as this test expects")
	}
	callSet := func() []string {
		lines := strings.Split(strings.TrimSpace(calls(t, log)), "\n")
		sort.Strings(lines)
		var set []string
		for _, line := range lines {
			if !slices.Contains(set, line) {
				set = append(set, line)
			}
		}
		os.Truncate(log, 0)
		return set
	}
	compare := func(what string) {
		t.Helper()
		os.Truncate(log, 0)
		r := runOn(Machine{ID: "here"}, "here", []string{"sh", "-s"}, shellBlock(shell), portsTimeout)
		want := r.Stdout
		shellCalls := callSet()
		for _, apart := range []bool{true, false} {
			s := newPortsScan(t.Context(), path)
			if !s.apart {
				t.Fatal("a stub iptables was taken for iptables-nft")
			}
			s.apart = apart
			got := strings.Join(s.facts(), "\n")
			if got != "" {
				got += "\n"
			}
			if got != want {
				t.Fatalf("%s (apart %v):\ngo:\n%s\nshell:\n%s%s", what, apart, got, want, r.Stderr)
			}
			goCalls := callSet()
			if apart && strings.Join(goCalls, "\n") != strings.Join(shellCalls, "\n") {
				t.Fatalf("%s: the calls differ:\ngo:\n%s\nshell:\n%s", what, strings.Join(goCalls, "\n"), strings.Join(shellCalls, "\n"))
			}
		}
	}
	compare("everything, through sudo")
	want := "port=udp|127.0.0.54:53|systemd-resolve\nport=tcp|127.0.0.53%lo:53|systemd-resolve\nport=tcp|0.0.0.0:22|sshd\nport=tcp|[fd7a:115c:a1e0::1]%tailscale0:443|tailscaled\nport=tcp|0.0.0.0:443|docker-proxy\nport=tcp|[::]:443|docker-proxy\nport=tcp|*:80|\nport=udp|0.0.0.0:41641|Web\n" +
		"docker_user=-A DOCKER-USER -j CF\ndocker_user=-A DOCKER-USER -i eth0 -j B-2\ndocker_user=-A DOCKER-USER -j CF\ndocker_user=-A DOCKER-USER -j REJECT --reject-with icmp-port-unreachable\ndocker_user=-A DOCKER-USER -j RETURN\ndocker_user=-A B-2 -s 10.0.0.0/8 -j RETURN\ndocker_user=-A CF -s 173.245.48.0/20 -p tcp -m multiport --dports 80,443 -j RETURN\ndocker_user=-A CF -p tcp -m multiport --dports 80,443 -j DROP\ndocker_user6=1\ndocker_nat6=8080/tcp,5353/udp\n" +
		"nft_table=inet lmice_harden\nnft_table=bridge myfilter\n" +
		"ipv6=eth0 2001:db8::1/64\nipv6=tailscale0 fd7a:115c::1/128\nipv4=eth0 192.0.2.10/32\nipv4=tailscale0 100.64.0.1/32\n" +
		"link=lo UNKNOWN <LOOPBACK,UP,LOWER_UP>\nlink=eth0 UP <BROADCAST,MULTICAST,UP,LOWER_UP>\nlink=veth1 UP <BROADCAST,MULTICAST,UP,LOWER_UP>\ndefault_route=eth0\n" +
		"ufw=active\nincoming=deny\nrule=22/tcp on eth0            ALLOW       192.168.1.0/24             # lan-ssh\nrule=41641/udp                  ALLOW       Anywhere\nrule=60000:61000/udp            ALLOW       Anywhere\nrule=22/tcp (v6) on eth0       ALLOW       Anywhere (v6)\n"
	if got := strings.Join(newPortsScan(t.Context(), path).facts(), "\n") + "\n"; got != want {
		t.Fatalf("%s", got)
	}
	t.Setenv("NO_SUDO", "1")
	compare("without sudo")
	t.Setenv("NO_SUDO", "")
	t.Setenv("UFW_INACTIVE", "1")
	compare("ufw switched off")
	t.Setenv("UFW_INACTIVE", "")
	t.Setenv("NO_NAT6", "1")
	compare("no IPv6 NAT")
	if facts := strings.Join(newPortsScan(t.Context(), path).facts(), "\n"); !strings.Contains(facts, "\ndocker_nat6=\n") {
		t.Fatalf("no IPv6 NAT is an empty docker_nat6:\n%s", facts)
	}
	t.Setenv("NO_NAT6", "")
	os.Remove(filepath.Join(stubs, "docker"))
	compare("without Docker")
	os.Remove(filepath.Join(stubs, "ss"))
	compare("lsof instead of ss")
	os.Remove(filepath.Join(stubs, "lsof"))
	compare("neither ss nor lsof")
	os.Remove(filepath.Join(stubs, "sudo"))
	compare("no sudo at all")
	if facts := newPortsScan(t.Context(), path).facts(); facts[0] != "missing=ss" || facts[len(facts)-1] != "ufw=present, its state needs sudo to read" {
		t.Fatalf("%q", facts)
	}
}

// iptables-nft takes no lock, so its readers go at once; anything else
// (legacy iptables, or none) is read one call after another.
func TestOnlyIptablesNftIsReadAtOnce(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"xtables-nft-multi", "xtables-legacy-multi"} {
		writeText(t, filepath.Join(dir, name), "")
	}
	link := func(name, to string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.Symlink(to, path); err != nil {
			t.Fatal(err)
		}
		return path
	}
	alternative := link("alternatives-iptables", filepath.Join(dir, "xtables-nft-multi"))
	if !isNftBinary(link("iptables", alternative)) || !isNftBinary(link("iptables-nft", filepath.Join(dir, "xtables-nft-multi"))) {
		t.Fatal("iptables-nft was not seen")
	}
	if isNftBinary(link("iptables-legacy", filepath.Join(dir, "xtables-legacy-multi"))) || isNftBinary("") || isNftBinary(filepath.Join(dir, "missing")) {
		t.Fatal("legacy or no iptables was taken for iptables-nft")
	}
}

// The Go probe reads a probe service's snapshot as the shell probe does,
// both without asking sudo anything (ADR 0123 part a). It used to read this
// machine's real firewall through real sudo on every test run, ten root
// commands each time on a server; now the snapshot is a
// made-up one in a temporary folder and sudo a stand-in that fails loudly.
func TestTheGoPortsProbeReadsThisMachineAsTheShellProbe(t *testing.T) {
	for _, tool := range []string{"ss", "awk"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(err)
		}
	}
	snap := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(snap, name), []byte(text), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	write("listeners", `tcp   LISTEN 0      4096       0.0.0.0:22           0.0.0.0:*    users:(("sshd",pid=1,fd=3))
tcp   LISTEN 0      4096       0.0.0.0:443          0.0.0.0:*    users:(("docker-proxy",pid=7,fd=4))
tcp   LISTEN 0      4096       127.0.0.1:7345       0.0.0.0:*    users:(("micedale",pid=9,fd=5))
`)
	write("firewall-ufw", "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), deny (routed)\nNew profiles: skip\n\nTo                         Action      From\n--                         ------      ----\n22/tcp on tailscale0       ALLOW IN    Anywhere\n")
	write("firewall-ufw-rules", "Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp on tailscale0       ALLOW       Anywhere\n")
	write("firewall-nft-tables", "table ip filter\ntable inet lmice_harden\n")
	write("firewall-iptables", "-P INPUT DROP\n-N DOCKER-USER\n-N CF\n-A DOCKER-USER -j CF\n-A DOCKER-USER -j RETURN\n-A CF -p tcp -m multiport --dports 80,443 -j RETURN\n")
	write("firewall-ip6tables", "-P INPUT DROP\n-N DOCKER-USER\n-A DOCKER-USER -j RETURN\n")
	write("firewall-ip6tables-nat", "-P PREROUTING ACCEPT\n-N DOCKER\n")
	write("taken", fmt.Sprint(time.Now().Unix()))
	oldDir, oldShell := lmiceroot.SnapshotDir, portsShellProbe
	t.Cleanup(func() { lmiceroot.SnapshotDir, portsShellProbe = oldDir, oldShell })
	lmiceroot.SnapshotDir = snap
	shellProbe := strings.ReplaceAll(portsShellProbe, oldDir, snap)
	stubs := t.TempDir()
	calls := filepath.Join(stubs, "sudo.log")
	if err := os.WriteFile(filepath.Join(stubs, "sudo"), []byte("#!/bin/sh\necho \"sudo $*\" >> "+shellQuote(calls)+"\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", stubs+string(os.PathListSeparator)+os.Getenv("PATH"))

	facts, err := portsFacts(portsProbeLimit)
	if err != nil {
		t.Skip(err)
	}
	shell := runOn(Machine{ID: "here"}, "here", []string{"sh", "-s"}, shellBlock(shellProbe), portsTimeout).Stdout
	if asked, _ := os.ReadFile(calls); len(asked) > 0 {
		t.Fatalf("sudo was asked although the snapshot is fresh:\n%s", asked)
	}
	g, s := parsePorts("here", strings.Join(facts, "\n")), parsePorts("here", shell)
	if g.Firewall != s.Firewall || strings.Join(g.DockerUser, "\n") != strings.Join(s.DockerUser, "\n") || g.DockerUserIPv6 != s.DockerUserIPv6 || strings.Join(g.NftTables, " ") != strings.Join(s.NftTables, " ") || strings.Join(g.IPv6, " ") != strings.Join(s.IPv6, " ") {
		t.Fatalf("go    %+v\nshell %+v", g, s)
	}
	if len(g.Ports) != 3 || len(g.DockerUser) != 3 || g.DockerUserIPv6 != 1 || strings.Join(g.NftTables, " ") != "inet lmice_harden" {
		t.Fatalf("the snapshot was not what was read: %+v", g)
	}
	key := func(p Port) string { return fmt.Sprint(p.Proto, " ", p.Port, " ", p.Address, " ", p.Process) }
	var both, only []string
	for _, p := range g.Ports {
		found := false
		for _, q := range s.Ports {
			found = found || key(p) == key(q) && p.Reach == q.Reach && strings.Join(p.Rules, ";") == strings.Join(q.Rules, ";")
		}
		if found {
			both = append(both, key(p))
		} else {
			only = append(only, key(p))
		}
	}
	if len(only) > len(both)/5 {
		t.Fatalf("only the Go probe saw %q", only)
	}
}
