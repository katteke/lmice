package main

import (
	"bytes"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const testHeadKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGk3bHlzbW9yZXRleHRoZXJldG9maWxsdXB0aGlyMnR3"

// testSplit splits a line as sh does for plain words and '...' quotes.
func testSplit(line string) []string {
	var words []string
	var cur strings.Builder
	in, any := false, false
	for _, r := range line {
		switch {
		case r == '\'':
			in, any = !in, true
		case r == ' ' && !in:
			if any {
				words = append(words, cur.String())
			}
			cur.Reset()
			any = false
		default:
			cur.WriteRune(r)
			any = true
		}
	}
	if any {
		words = append(words, cur.String())
	}
	return words
}

// The hub's line for a site is what lmice server site takes: run through
// sh's splitting, it parses back to the same tunnel.
func TestServerSiteLineRoundTrip(t *testing.T) {
	if !serverSSHKey.MatchString(testHeadKey) {
		t.Fatal("test key")
	}
	h := serverHub{publicKey: testHubKey, address: "10.78.0.1/24", headKey: testHeadKey}
	m := ServerMember{Name: "north", Address: "10.78.0.3", Role: "site", LAN: "192.168.10.0/24", PublicKey: testLaptopKey}
	line := serverSiteLine(h, m, "vpn.example.org:51820", "lmice0")
	words := testSplit(line)
	if strings.Join(words[:3], " ") != "lmice server site" || words[len(words)-1] != "-y" {
		t.Fatalf("%q", line)
	}
	a, err := parseServerSiteArgs(words[3 : len(words)-1])
	if err != nil {
		t.Fatalf("%s: %v", line, err)
	}
	if a.key != testLaptopKey || a.hub != testHubKey || a.endpoint != "vpn.example.org:51820" || a.hubAddr.String() != "10.78.0.1/24" || a.address.String() != "10.78.0.3" || a.lan.String() != "192.168.10.0/24" || a.headKey != testHeadKey || a.routed {
		t.Errorf("%+v", a)
	}
	// Nothing secret: no private key word, and without a head no --head-key.
	h.headKey = ""
	if l := serverSiteLine(h, m, "203.0.113.7:51820", "lmice0"); strings.Contains(l, "--head-key") || strings.Contains(strings.ToLower(l), "private") {
		t.Errorf("%s", l)
	}
}

func TestServerSiteArgsRefusals(t *testing.T) {
	base := []string{"--key", testLaptopKey, "--hub", testHubKey, "--endpoint", "203.0.113.7:51820", "--hub-address", "10.78.0.1/24", "--address", "10.78.0.3"}
	with := func(extra ...string) []string { return append(append([]string{}, base...), extra...) }
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--key", testLaptopKey}, "the hub's line's"},
		{[]string{"--routed"}, "the hub's line's"},
		{base[:8], "takes --address"},
		{with("--lan", "192.168.10.0/24", "--routed", "--head-key", "ssh-rsa AAAA"), "head's fleet key"},
		{with("--lan", "10.78.0.0/25"), "overlaps"},
		{with("--lan", "192.168.10.5/24"), "IPv4 network behind"},
		{with("--routed"), "--routed is for a site"},
		{[]string{"--key", testLaptopKey, "--hub", testHubKey, "--endpoint", "203.0.113.7:51820", "--hub-address", "10.78.0.1/24", "--address", "10.78.0.1"}, "other than the hub's"},
		{[]string{"--key", testLaptopKey, "--hub", testHubKey, "--endpoint", "203.0.113.7", "--hub-address", "10.78.0.1/24", "--address", "10.78.0.3"}, "HOST:PORT"},
		{[]string{"--key", testLaptopKey, "--hub", testHubKey, "--endpoint", "a;b:51820", "--hub-address", "10.78.0.1/24", "--address", "10.78.0.3"}, "HOST:PORT"},
		{[]string{"--hub", "nope"}, "WireGuard public key"},
		{[]string{"--private", "tailscale0"}, "WireGuard interface"},
		{[]string{"--bogus", "x"}, "unexpected"},
	} {
		if _, err := parseServerSiteArgs(c.args); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v, want %q", c.args, err, c.want)
		}
	}
	if a, err := parseServerSiteArgs(nil); err != nil || a.line() || a.private != "lmice0" {
		t.Errorf("%+v %v", a, err)
	}
}

// The site's firewall: the hub's address reaches SSH alone and never the
// network; people reach SSH and the network; nothing new goes into the
// tunnel; the tunnel's traffic is masqueraded unless --routed.
func TestServerSiteFiles(t *testing.T) {
	args := []string{"--key", testLaptopKey, "--hub", testHubKey, "--endpoint", "203.0.113.7:51820", "--hub-address", "10.78.0.1/24", "--address", "10.78.0.3", "--lan", "192.168.10.0/24", "--head-key", testHeadKey}
	a, err := parseServerSiteArgs(args)
	if err != nil {
		t.Fatal(err)
	}
	conf, rules, sysctl, dropin, keyline := serverSiteFiles(a, []int{22})
	order := []string{
		"-A lmice-site-in -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-A lmice-site-in -s 10.78.0.1/32 -p tcp -m tcp --dport 22 -j ACCEPT",
		"-A lmice-site-in -s 10.78.0.1/32 -j DROP",
		"-A lmice-site-in -p tcp -m tcp --dport 22 -j ACCEPT",
		"-A lmice-site-in -j DROP",
		"-A lmice-site-fwd -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-A lmice-site-fwd -i lmice0 -s 10.78.0.1/32 -j DROP",
		"-A lmice-site-fwd -i lmice0 -d 192.168.10.0/24 -j ACCEPT",
		"-A lmice-site-fwd -j DROP",
		"-A lmice-site-out -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-A lmice-site-out -j DROP",
		"-A lmice-site-nat -s 10.78.0.0/24 -d 192.168.10.0/24 -j MASQUERADE",
	}
	at := -1
	for _, want := range order {
		i := strings.Index(rules, want+"\n")
		if i <= at {
			t.Fatalf("%q not after the line before it:\n%s", want, rules)
		}
		at = i
	}
	for _, want := range []string{"Address = 10.78.0.3/32", "PublicKey = " + testHubKey, "Endpoint = 203.0.113.7:51820", "AllowedIPs = 10.78.0.0/24", "PreUp = iptables-restore -n /etc/wireguard/%i.rules && { iptables -C INPUT -i %i -j lmice-site-in 2>/dev/null || iptables -I INPUT 1 -i %i -j lmice-site-in; } && { iptables -C FORWARD -i %i -j lmice-site-fwd 2>/dev/null || iptables -I FORWARD 1 -i %i -j lmice-site-fwd; } && { iptables -C FORWARD -o %i -j lmice-site-fwd 2>/dev/null || iptables -I FORWARD 1 -o %i -j lmice-site-fwd; } && { iptables -C OUTPUT -o %i -j lmice-site-out 2>/dev/null || iptables -I OUTPUT 1 -o %i -j lmice-site-out; } && { iptables -t nat -C POSTROUTING -j lmice-site-nat 2>/dev/null || iptables -t nat -I POSTROUTING 1 -j lmice-site-nat; }", "PostUp = wg set %i private-key /etc/wireguard/%i.key"} {
		if !strings.Contains(conf, want+"\n") {
			t.Errorf("conf lacks %q:\n%s", want, conf)
		}
	}
	// The firewall fails closed: no "|| true" lets the tunnel up without it.
	if strings.Contains(conf, "|| true") || strings.Contains(conf, "PrivateKey") {
		t.Errorf("%s", conf)
	}
	if !strings.Contains(sysctl, "net.ipv4.ip_forward = 1") {
		t.Errorf("%s", sysctl)
	}
	if keyline != `restrict,from="10.78.0.1",command="/usr/libexec/linuxmice/lmice-go site-read" `+testHeadKey+" lmice-head\n" {
		t.Errorf("%q", keyline)
	}
	for _, want := range []string{"Match User lmice-reader\n\tAuthorizedKeysFile /etc/ssh/authorized_keys/%u\n", "Match Address 10.78.0.1\n\tAllowUsers lmice-reader\n", "\tDisableForwarding yes\n"} {
		if !strings.Contains(dropin, want) {
			t.Errorf("drop-in lacks %q:\n%s", want, dropin)
		}
	}
	// --routed: no masquerade; no network: no forwarding and no route on.
	a.routed = true
	if _, rules, _, _, _ := serverSiteFiles(a, []int{22}); strings.Contains(rules, "MASQUERADE") {
		t.Errorf("%s", rules)
	}
	a = serverSiteArgs{key: a.key, hub: a.hub, endpoint: a.endpoint, hubAddr: a.hubAddr, address: a.address, private: "lmice0"}
	if _, rules, sysctl, _, keyline := serverSiteFiles(a, []int{2222}); strings.Contains(rules, "MASQUERADE") || strings.Contains(rules, "-d 192.168") || sysctl != "" || keyline != "" || !strings.Contains(rules, "--dport 2222 -j ACCEPT") {
		t.Errorf("%s|%s|%s", rules, sysctl, keyline)
	}
}

// The script, every root command replaced: the key form makes a key once
// and prints only its public half; a read changes nothing.
func TestServerSiteScriptKey(t *testing.T) {
	needsPOSIXShell(t)
	if os.Getuid() == 0 {
		t.Skip("as root the script runs its commands without sudo")
	}
	dir := t.TempDir()
	bin, log := filepath.Join(dir, "bin"), filepath.Join(dir, "log")
	os.Mkdir(bin, 0o755)
	write := func(name, body string) { os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body), 0o755) }
	write("sudo", `[ "$1" = -n ] && shift
echo "$*" >> "`+log+`"
case "$1" in
true) exit 0 ;;
test) [ -f "`+dir+`/made" ] && exit 0; exit 1 ;;
sh) touch "`+dir+`/made"; exit 0 ;;
esac
exit 0
`)
	write("wg", "echo PUBLIC-HALF\n")
	write("iptables", "exit 0\n")
	write("ip", "exit 0\n")
	run := func(mode string) string {
		cmd := exec.Command("sh", "-c", serverSiteVars(mode, "lmice0")+serverSiteScript)
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	if out := run("read"); !strings.Contains(out, "root=yes") || strings.Contains(out, "key=yes") {
		t.Fatalf("%s", out)
	}
	out := run("key")
	if !strings.Contains(out, "wrote=/etc/wireguard/lmice0.key") || !strings.Contains(out, "pub=") {
		t.Fatalf("%s", out)
	}
	if out := run("key"); !strings.Contains(out, "already=/etc/wireguard/lmice0.key") || strings.Contains(out, "wrote=") {
		t.Fatalf("second run: %s", out)
	}
	if b, _ := os.ReadFile(log); bytes.Count(b, []byte("umask 077; wg genkey")) != 1 {
		t.Errorf("%s", b)
	}
}

// siteSample is what iptables -S and iptables -t nat -S print on a site
// whose line loaded its rules (serverSiteFiles' text, as iptables-restore
// and the PreUp's jumps leave it).
func siteSample(t *testing.T, extra ...string) (siteMark, string, string) {
	t.Helper()
	a, err := parseServerSiteArgs(append([]string{"--key", testLaptopKey, "--hub", testHubKey, "--endpoint", "203.0.113.7:51820", "--hub-address", "10.78.0.1/24", "--address", "10.78.0.3", "--lan", "192.168.10.0/24"}, extra...))
	if err != nil {
		t.Fatal(err)
	}
	_, rules, _, _, _ := serverSiteFiles(a, []int{22})
	filter := "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-N lmice-site-fwd\n-N lmice-site-in\n-N lmice-site-out\n-A INPUT -i lmice0 -j lmice-site-in\n-A FORWARD -o lmice0 -j lmice-site-fwd\n-A FORWARD -i lmice0 -j lmice-site-fwd\n-A OUTPUT -o lmice0 -j lmice-site-out\n"
	nat := "-P PREROUTING ACCEPT\n-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n-P POSTROUTING ACCEPT\n-N lmice-site-nat\n-A POSTROUTING -j lmice-site-nat\n"
	for _, line := range strings.Split(rules, "\n") {
		switch {
		case strings.HasPrefix(line, "-A lmice-site-nat "):
			nat += line + "\n"
		case strings.HasPrefix(line, "-A "):
			filter += line + "\n"
		}
	}
	mark := siteMark{Private: a.private, Masquerade: "no"}
	if strings.Contains(siteMarkText(a), "masquerade = yes") {
		mark.Masquerade = "yes"
	}
	return mark, filter, nat
}

// A site's firewall as its line loads it is whole; what a reload takes
// away is named: the jumps (a ufw reload), the rules (iptables -F), the
// chains (-X too), the masquerade.
func TestSiteFirewallMissingNamesWhatAReloadTookAway(t *testing.T) {
	mark, filter, nat := siteSample(t)
	if mark.Masquerade != "yes" {
		t.Fatalf("%+v", mark)
	}
	if got := siteFirewallMissing(mark, filter, nat); len(got) != 0 {
		t.Fatalf("a whole firewall: %q", got)
	}
	dropJumps := regexp.MustCompile(`(?m)^-A (INPUT|FORWARD|OUTPUT) .*\n`)
	if got := strings.Join(siteFirewallMissing(mark, dropJumps.ReplaceAllString(filter, ""), nat), "; "); got != "the jump INPUT -i lmice0 -j lmice-site-in; the jump FORWARD -i lmice0 -j lmice-site-fwd; the jump FORWARD -o lmice0 -j lmice-site-fwd; the jump OUTPUT -o lmice0 -j lmice-site-out" {
		t.Errorf("jumps gone: %s", got)
	}
	flushed := "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-N lmice-site-fwd\n-N lmice-site-in\n-N lmice-site-out\n"
	if got := siteFirewallMissing(mark, flushed, "-P POSTROUTING ACCEPT\n-N lmice-site-nat\n"); len(got) != 9 || got[0] != "the rules of lmice-site-in (it is empty)" || got[7] != "the masquerade in lmice-site-nat" || got[8] != "the jump POSTROUTING -j lmice-site-nat" {
		t.Errorf("flushed: %q", got)
	}
	if got := siteFirewallMissing(mark, "-P INPUT ACCEPT\n", "-P POSTROUTING ACCEPT\n"); len(got) != 9 || got[0] != "the chain lmice-site-in" || got[7] != "the chain lmice-site-nat" {
		t.Errorf("deleted: %q", got)
	}
	// Another interface's jumps are not this site's.
	if got := siteFirewallMissing(siteMark{Private: "wg1", Masquerade: "yes"}, filter, nat); len(got) != 4 {
		t.Errorf("wg1: %q", got)
	}
	// The nat table not read: its part is not judged.
	if got := siteFirewallMissing(mark, filter, ""); len(got) != 0 {
		t.Errorf("nat unread: %q", got)
	}
	// --routed: an empty nat chain is the line's own.
	mark, filter, nat = siteSample(t, "--routed")
	if got := siteFirewallMissing(mark, filter, nat); mark.Masquerade != "no" || strings.Contains(nat, "MASQUERADE") || len(got) != 0 {
		t.Errorf("--routed: %+v %q", mark, got)
	}
	// No mark (a site set up before it): the masquerade is not asked.
	_, filter, _ = siteSample(t)
	if got := siteFirewallMissing(siteMark{Private: "lmice0"}, filter, "-N lmice-site-nat\n-A POSTROUTING -j lmice-site-nat\n"); len(got) != 0 {
		t.Errorf("no mark: %q", got)
	}
}

// A device is a site by its mark, or by its sshd drop-in when it was set up
// before the mark; the mark's values are checked.
func TestSiteHereReadsTheMark(t *testing.T) {
	dir := t.TempDir()
	oldMark, oldDropin := siteMarkPath, siteDropinPath
	t.Cleanup(func() { siteMarkPath, siteDropinPath = oldMark, oldDropin })
	siteMarkPath, siteDropinPath = filepath.Join(dir, "site"), filepath.Join(dir, "10-lmice-site.conf")
	if _, ok := siteHere(); ok {
		t.Fatal("no mark, no drop-in: a site")
	}
	if err := os.WriteFile(siteDropinPath, []byte("Match User lmice-reader\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if m, ok := siteHere(); !ok || m != (siteMark{Private: "lmice0"}) {
		t.Fatalf("drop-in alone: %+v %v", m, ok)
	}
	a, err := parseServerSiteArgs([]string{"--key", testLaptopKey, "--hub", testHubKey, "--endpoint", "203.0.113.7:51820", "--hub-address", "10.78.0.1/24", "--address", "10.78.0.3", "--lan", "192.168.10.0/24", "--routed", "--private", "wg1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(siteMarkPath, []byte(siteMarkText(a)), 0o644); err != nil {
		t.Fatal(err)
	}
	if m, ok := siteHere(); !ok || m != (siteMark{Private: "wg1", Masquerade: "no"}) {
		t.Fatalf("the mark: %+v %v", m, ok)
	}
	if err := os.WriteFile(siteMarkPath, []byte("private = x;id\nmasquerade = maybe\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if m, ok := siteHere(); !ok || m != (siteMark{Private: "lmice0"}) {
		t.Fatalf("refused values: %+v %v", m, ok)
	}
}

// lmice lan is refused on a site with exit 2; its help and other commands
// are not, and nothing is refused elsewhere.
func TestLanIsRefusedOnASite(t *testing.T) {
	dir := t.TempDir()
	oldMark, oldDropin := siteMarkPath, siteDropinPath
	t.Cleanup(func() { siteMarkPath, siteDropinPath = oldMark, oldDropin })
	siteMarkPath, siteDropinPath = filepath.Join(dir, "site"), filepath.Join(dir, "none")
	if err := siteLanRefusal([]string{"lan"}); err != nil {
		t.Fatalf("not a site: %v", err)
	}
	if err := os.WriteFile(siteMarkPath, []byte("private = lmice0\nmasquerade = yes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"lan"}, {"lan", "-o", "json"}, {"-o", "json", "lan"}} {
		err := siteLanRefusal(args)
		if err == nil || cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "refused on a company site") {
			t.Errorf("%q: %v", args, err)
		}
	}
	for _, args := range [][]string{{"lan", "--help"}, {"health"}, {"tweaks", "lan"}} {
		if err := siteLanRefusal(args); err != nil {
			t.Errorf("%q: %v", args, err)
		}
	}
}
