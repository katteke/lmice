package main

import (
	"encoding/base64"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The review of 2026-12-03 (ADR 0130's addendum): --only names a host, the
// hub starts nothing to a site but the head's SSH, a site's own address is
// the admins', and on a hub with sites the server's own ports are the
// admins'.

// dave: at north, RustDesk on one office host and udp/21116 on every one,
// on the located hub of serverwg_locations_test.go.
func testHostLimitedLines() []string {
	b := serverMemberBlock("dave", "person", "north", "RGF2ZURhdmVEYXZlRGF2ZURhdmVEYXZlRGF2ZURhdmU=", "10.78.0.10", "", "2026-12-03", "192.168.10.5:tcp/21118", "udp/21116")
	return append(testLocatedLines(), strings.Split(strings.TrimSuffix(b, "\n"), "\n")...)
}

func testHostLimitedFacts(extra ...string) serverFacts {
	var lines []string
	for _, l := range testHostLimitedLines() {
		lines = append(lines, "wg_conf="+l)
	}
	lines = append(lines, "ufw=active", "ip_forward=1", "ufw_routed=deny")
	lines = append(lines, testServicesRules...)
	for _, n := range []string{"10.78.0.5", "192.168.10.0/24", "10.78.0.6", "192.168.20.0/24"} {
		lines = append(lines, "ufw_rule=ufw deny in on lmice0 from "+n, "ufw_rule=ufw route deny in on lmice0 out on lmice0 from "+n)
	}
	lines = append(lines,
		"ufw_rule=ufw allow in on lmice0 from 10.78.0.2 to any port 22 proto tcp",
		"ufw_rule=ufw allow 51820/udp",
		"ufw_rule=ufw deny in on lmice0 to any port 22 proto tcp",
	)
	h := parseHubConf(append(slices.Clone(testHubConf), testHostLimitedLines()...))
	for _, r := range h.routes() {
		lines = append(lines, "ufw_rule="+r.rule("lmice0")+" comment "+serverRouteComment)
	}
	return testHubDone(append(lines, extra...)...)
}

func TestServerOnlyHost(t *testing.T) {
	a, err := parseServerMembersArgs([]string{"add", "dave", "--key", testLaptopKey, "--location", "north", "--only", "192.168.10.5:tcp/21118,udp/21116,192.168.10.5:tcp/21118"})
	if err != nil || !slices.Equal(a.only, []string{"192.168.10.5:tcp/21118", "udp/21116"}) {
		t.Fatalf("%+v %v", a, err)
	}
	for _, c := range []struct{ only, want string }{
		{"192.168.10.256:tcp/21118", "an IPv4 address"},
		{"192.168.010.5:tcp/21118", "an IPv4 address"},
		{"office:tcp/21118", "HOST:tcp/PORT"},
		{"fd00::5:tcp/21118", "HOST:tcp/PORT"},
		{"192.168.10.5:icmp/1", "HOST:tcp/PORT"},
		{"192.168.10.5:tcp/0", "HOST:tcp/PORT"},
		{"192.168.10.5:tcp/70000", "1 to 65535"},
		{"192.168.10.5/24:tcp/22", "HOST:tcp/PORT"},
		{"192.168.10.5:tcp/22;id", "HOST:tcp/PORT"},
		{"192.168.10.5", "HOST:tcp/PORT"},
	} {
		if _, err := parseServerMembersArgs([]string{"add", "x", "--key", testLaptopKey, "--only", c.only}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("--only %s: %v, want %q", c.only, err, c.want)
		}
	}

	// The line keeps the host; a line of port-only entries reads the same as
	// before.
	if !slices.Contains(testHostLimitedLines(), "# dave (location north, only 192.168.10.5:tcp/21118 udp/21116, lmice server members add, 2026-12-03)") {
		t.Errorf("dave's line: %q", testHostLimitedLines())
	}
	h := parseHubConf(append(slices.Clone(testHubConf), testHostLimitedLines()...))
	dave, _ := h.member("dave")
	if !slices.Equal(dave.Only, []string{"192.168.10.5:tcp/21118", "udp/21116"}) {
		t.Fatalf("dave: %+v", dave)
	}
	if carol, _ := testLimitedHub().member("carol"); !slices.Equal(carol.Only, []string{"tcp/21116", "udp/21116"}) {
		t.Errorf("an older line: %+v", carol)
	}
	var routes []string
	for _, r := range h.routes() {
		if r.who == "dave" {
			routes = append(routes, r.words())
		}
	}
	if want := []string{"from 10.78.0.10 to 192.168.10.5 port 21118 proto tcp", "from 10.78.0.10 to 192.168.10.0/24 port 21116 proto udp"}; !slices.Equal(routes, want) {
		t.Errorf("dave's routes %q, want %q", routes, want)
	}
	for _, r := range h.routes() {
		if r.who == "dave" && (!serverOwnRoute.MatchString(r.rule("lmice0")) || !serverMemberRule.MatchString(strings.TrimPrefix(r.rule("lmice0"), "ufw "))) {
			t.Errorf("not in lmice's own form: %s", r.rule("lmice0"))
		}
	}

	// The host lies in a network of a site the person reaches, or the add
	// (and a move) is refused.
	if err := h.onlyHostsHeld(dave); err != nil {
		t.Errorf("dave: %v", err)
	}
	for _, c := range []struct {
		m    ServerMember
		want string
	}{
		{ServerMember{Name: "x", Role: "person", Location: "north", Only: []string{"192.168.20.5:tcp/21118"}}, "192.168.20.5 is in no network of a site x reaches (site-n 192.168.10.0/24)"},
		{ServerMember{Name: "x", Role: "person", Location: "south", Only: []string{"tcp/22", "192.168.10.5:tcp/21118"}}, "(site-s 192.168.20.0/24)"},
		{ServerMember{Name: "x", Role: "person", Only: []string{"192.168.10.5:tcp/21118"}}, "reaches (none)"},
		{ServerMember{Name: "x", Role: "person", Location: "north", Only: []string{"10.78.0.5:tcp/22"}}, "10.78.0.5 is in no network"},
	} {
		err := h.onlyHostsHeld(c.m)
		var u cli.UsageError
		if err == nil || !strings.Contains(err.Error(), c.want) || !asUsage(err, &u) {
			t.Errorf("%+v: %v, want %q", c.m.Only, err, c.want)
		}
	}
}

func asUsage(err error, u *cli.UsageError) bool {
	v, ok := err.(cli.UsageError)
	if ok {
		*u = v
	}
	return ok
}

// The firewall check still names a rule by hand that gives a limited
// person more: here more than its host.
func TestServerOnlyHostFirewall(t *testing.T) {
	judge := func(f serverFacts) ServerStep {
		return stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "firewall")
	}
	if s := judge(testHostLimitedFacts()); s.State == "blocked" || s.State == "todo" {
		t.Fatalf("as setup leaves it: %+v", s)
	}
	for extra, want := range map[string]string{
		"ufw route allow from 10.78.0.10 to 192.168.10.0/24 port 21118 proto tcp": "lets dave reach site-n on more than its ports",
		"ufw route allow from 10.78.0.10 to 192.168.10.6 port 21118 proto tcp":    "lets dave reach site-n on more than its ports",
		"ufw route allow from 10.78.0.10 to 192.168.10.5 port 22 proto tcp":       "lets dave reach site-n on more than its ports",
	} {
		if s := judge(testHostLimitedFacts("ufw_rule=" + extra)); s.State != "blocked" || !strings.Contains(s.Detail, want) {
			t.Errorf("%s: %+v, want %q", extra, s, want)
		}
	}
	// Its own host and port, or its port-only entry, by hand: not more.
	for _, extra := range []string{
		"ufw route allow from 10.78.0.10 to 192.168.10.5 port 21118 proto tcp",
		"ufw route allow from 10.78.0.10 to 192.168.10.7 port 21116 proto udp",
	} {
		if s := judge(testHostLimitedFacts("ufw_rule=" + extra)); s.State == "blocked" {
			t.Errorf("%s: %+v", extra, s)
		}
	}
	// lmice's own rule to the whole network on the host's port: setup's to
	// remove.
	own := "route allow in on lmice0 out on lmice0 from 10.78.0.10 to 192.168.10.0/24 port 21118 proto tcp"
	if s := judge(testHostLimitedFacts("ufw_rule=ufw " + own + " comment " + serverRouteComment)); s.State != "todo" || !strings.Contains(s.Fix, "remove "+own) {
		t.Errorf("own rule wider than the host: %+v", s)
	}
}

// From the hub, root starts nothing to a site; the head reaches each site's
// own SSH alone.
func TestServerHubStartsOnlyTheHeadsSSH(t *testing.T) {
	h := testLocatedHub()
	h.head = "headops"
	got := serverWGRules("lmice0", h, []string{"eth0"})
	want := "-A lmice-out -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n" +
		"-A lmice-out -d 10.78.0.5/32 -p tcp -m tcp --dport 22 -m owner --uid-owner headops -j RETURN\n" +
		"-A lmice-out -d 10.78.0.6/32 -p tcp -m tcp --dport 22 -m owner --uid-owner headops -j RETURN\n" +
		"-A lmice-out -d 10.78.0.5/32 -j DROP\n-A lmice-out -d 192.168.10.0/24 -j DROP\n-A lmice-out -d 10.78.0.6/32 -j DROP\n-A lmice-out -d 192.168.20.0/24 -j DROP\nCOMMIT\n"
	if !strings.HasSuffix(got, want) || strings.Contains(got, "--uid-owner 0") {
		t.Errorf("lmice-out:\n%s", got)
	}
	// The head named root is not a head: nothing then.
	h.head = "root"
	if got := serverWGRules("lmice0", h, []string{"eth0"}); strings.Contains(got, "--uid-owner") {
		t.Errorf("root as the head:\n%s", got)
	}
	// The check wants the file rewritten when it holds the older shape.
	f := testLocatedFacts(testLocatedRules()...)
	f.hub.head = "headops"
	old := strings.Replace(serverWGRules("lmice0", f.hub, f.publicIf), "-A lmice-out -d 10.78.0.5/32 -p tcp -m tcp --dport 22 -m owner --uid-owner headops -j RETURN\n-A lmice-out -d 10.78.0.6/32 -p tcp -m tcp --dport 22 -m owner --uid-owner headops -j RETURN\n", "-A lmice-out -m owner --uid-owner 0 -j RETURN\n-A lmice-out -m owner --uid-owner headops -j RETURN\n", 1)
	f.hub.rules = strings.Split(strings.TrimSuffix(old, "\n"), "\n")
	if missing := f.wgRules(); len(missing) == 0 || !strings.HasPrefix(missing[0], "write /etc/wireguard/lmice0.rules") {
		t.Errorf("the older lmice-out: %q", missing)
	}
}

// A site's own address (its SSH) is the admins': a person's rules name the
// site's network alone; lmice's older rule to the address is setup's to
// remove; one by hand is named.
func TestServerSiteAddressAdminsOnly(t *testing.T) {
	judge := func(f serverFacts) ServerStep {
		return stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "firewall")
	}
	for _, r := range testLocatedHub().routes() {
		if r.from != "10.78.0.2" && (r.to == "10.78.0.5/32" || r.to == "10.78.0.6/32") {
			t.Errorf("a person's route to a site's own address: %+v", r)
		}
	}
	old := "route allow in on lmice0 out on lmice0 from 10.78.0.7 to 10.78.0.5"
	f := testLocatedFacts(append(testLocatedRules(), "ufw_rule=ufw "+old+" comment "+serverRouteComment)...)
	if s := judge(f); s.State != "todo" || !strings.Contains(s.Fix, "remove "+old) {
		t.Errorf("the older route to the site's address: %+v", s)
	}
	if drop, _ := f.wgRouteLeaks(); !slices.Equal(drop, []string{old}) || !slices.Equal(serverForget(drop), []string{"-s 10.78.0.7 -d 10.78.0.5"}) {
		t.Errorf("drop %q", drop)
	}
	for extra, want := range map[string]string{
		"ufw route allow from 10.78.0.7 to 10.78.0.5 port 22 proto tcp":                               "lets members that are not admins reach the site site-n's own address 10.78.0.5",
		"ufw route allow in on lmice0 out on lmice0 from 10.78.0.0/24 to 10.78.0.5 port 22 proto tcp": "lets members that are not admins reach the site site-n's own address",
	} {
		if s := judge(testLocatedFacts(append(testLocatedRules(), "ufw_rule="+extra)...)); s.State != "blocked" || !strings.Contains(s.Detail, want) {
			t.Errorf("%s: %+v, want %q", extra, s, want)
		}
	}
	// The admin's own, by hand: not named.
	if s := judge(testLocatedFacts(append(testLocatedRules(), "ufw_rule=ufw route allow from 10.78.0.2 to 10.78.0.5 port 22 proto tcp")...)); s.State == "blocked" {
		t.Errorf("the admin's own: %+v", s)
	}
	// A hub without locations: the older "to SITE" goes, the admin's comes.
	block := serverMemberBlock("office", "site", "", "U2l0ZU5vcnRoU2l0ZU5vcnRoU2l0ZU5vcnRoU2l0ZU4=", "10.78.0.5", "192.168.10.0/24", "2026-11-16")
	var conf []string
	for _, l := range strings.Split(strings.TrimSuffix(block, "\n"), "\n") {
		conf = append(conf, "wg_conf="+l)
	}
	g := testHubDone(append(conf, "ufw_rule=ufw route allow in on lmice0 out on lmice0 to 10.78.0.5", "ufw_rule=ufw route allow in on lmice0 out on lmice0 to 192.168.10.0/24")...)
	drop, add := g.routeChange(g.hub)
	if !slices.Equal(drop, []string{"route allow in on lmice0 out on lmice0 to 10.78.0.5"}) || !slices.Equal(add, []string{"from 10.78.0.2 to 10.78.0.5"}) {
		t.Errorf("without locations: drop %q add %q", drop, add)
	}
}

// On a hub with sites only admins reach the server's own ports, whatever
// rule comes later on lmice0 (lmice https's port for the GUI); a hub
// without sites lets every member reach them, as before.
func TestServerHubPortsAdminsOnly(t *testing.T) {
	judge := func(f serverFacts) ServerStep {
		return stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "firewall")
	}
	if g := parseHubConf(testHubConf); !slices.Equal(g.servicesRules("lmice0"), []string{"allow in on lmice0"}) || g.servicesRefusal("lmice0") != "" {
		t.Errorf("without sites: %q %q", g.servicesRules("lmice0"), g.servicesRefusal("lmice0"))
	}
	h := testLocatedHub()
	if !slices.Equal(h.servicesRules("lmice0"), []string{"allow in on lmice0 from 10.78.0.2"}) || h.servicesRefusal("lmice0") != "deny in on lmice0 from 10.78.0.0/24" {
		t.Errorf("with sites: %q %q", h.servicesRules("lmice0"), h.servicesRefusal("lmice0"))
	}
	// As setup leaves it: nothing to do, a second run the same; lmice
	// https's rule for the GUI, added after setup, comes after the refusal
	// and reaches the admin alone.
	https := "ufw_rule=ufw allow in on lmice0 to any port 7346 proto tcp comment 'lmice-https'"
	f := testLocatedFacts(append(testLocatedRules(), https)...)
	if s := judge(f); s.State == "todo" || s.State == "blocked" {
		t.Errorf("as setup leaves it: %+v", s)
	}
	if d := f.servicesDrop(f.hub); len(d) != 0 {
		t.Errorf("drop on a second run: %q", d)
	}
	// Above the refusal it lets everyone in: named, to fix by hand.
	f = testLocatedFacts(append([]string{https}, testLocatedRules()...)...)
	if s := judge(f); s.State != "blocked" || !strings.Contains(s.Detail, "allow in on lmice0 to any port 7346 proto tcp lets members that are not admins reach the server's own ports on lmice0") {
		t.Errorf("lmice https's rule first: %+v", s)
	}
	// The admin's rule below the refusal never applies.
	var below []string
	for _, r := range testLocatedRules() {
		if r != testServicesRules[0] {
			below = append(below, r)
		}
	}
	f = testLocatedFacts(append(below, testServicesRules[0])...)
	if s := judge(f); s.State != "blocked" || !strings.Contains(s.Detail, "allow in on lmice0 from 10.78.0.2 comes after the refusal") {
		t.Errorf("the admin's rule below the refusal: %+v", s)
	}
	// The older members' rule (before this review): the admin's and the
	// refusal in, the members' out (ufw delete takes its IPv4 and IPv6 rule
	// at once).
	var older []string
	for _, r := range testLocatedRules() {
		if !slices.Contains(testServicesRules, r) {
			older = append(older, r)
		}
	}
	older = append(older, "ufw_rule=ufw allow in on lmice0 comment 'lmice: members reach the server services'")
	f = testLocatedFacts(older...)
	s := judge(f)
	for _, want := range []string{"refuse the server's own ports on lmice0 to members that are not admins (deny in on lmice0 from 10.78.0.0/24, first)", "let 10.78.0.2 (laptop, admin) reach the server's own ports on lmice0", "remove allow in on lmice0"} {
		if s.State != "todo" || !strings.Contains(s.Fix, want) {
			t.Errorf("the older shape lacks %q: %+v", want, s)
		}
	}
	if d := f.servicesDrop(f.hub); !slices.Equal(d, []string{"allow in on lmice0"}) {
		t.Errorf("drop %q", d)
	}
	// A person reads that it reaches no server port.
	if alice, _ := h.member("alice"); !strings.HasPrefix(strings.Join(alice.Reaches, "; "), "not the server's own ports") {
		t.Errorf("alice: %q", alice.Reaches)
	}
	// Without sites: lmice's own admin rule and refusal go, a rule of that
	// form by hand stays.
	g := testHubDone("ufw_rule=ufw allow in on lmice0 from 10.78.0.2 comment "+serverServicesComment, "ufw_rule=ufw deny in on lmice0 from 10.78.0.0/24 comment "+serverRefusalComment, "ufw_rule=ufw allow in on lmice0 from 10.78.0.4", "ufw_rule=ufw deny in on lmice0 from 10.78.0.9")
	if d := g.servicesDrop(g.hub); !slices.Equal(d, []string{"allow in on lmice0 from 10.78.0.2", "deny in on lmice0 from 10.78.0.0/24"}) {
		t.Errorf("without sites: drop %q", d)
	}
	for _, d := range g.servicesDrop(g.hub) {
		if !serverMemberRule.MatchString(d) {
			t.Errorf("not handed to ufw: %s", d)
		}
	}
	if laptop, _ := g.hub.member("laptop"); !strings.HasPrefix(strings.Join(laptop.Reaches, "; "), "the server's services and SSH") {
		t.Errorf("laptop: %q", laptop.Reaches)
	}
	if phone, _ := g.hub.member("phone"); strings.Join(phone.Reaches, "; ") != "the server's services" {
		t.Errorf("phone without sites: %q", phone.Reaches)
	}
}

// The script on a hub that gets its first site: the refusal first in
// ufw's list, the admin's rule moved above it, the members' rule out; a
// second run changes nothing; member-remove of the last site puts the
// members' rule back before the admin's and the refusal leave.
func TestServerServicesScript(t *testing.T) {
	needsPOSIXShell(t)
	if os.Getuid() == 0 {
		t.Skip("as root the script runs its commands without sudo")
	}
	run := func(t *testing.T, ufw string, vars string) (calls []string) {
		dir := t.TempDir()
		bin, log, added := filepath.Join(dir, "bin"), filepath.Join(dir, "log"), filepath.Join(dir, "added")
		os.Mkdir(bin, 0o755)
		os.WriteFile(added, []byte(ufw), 0o644)
		sudo := `#!/bin/sh
[ "$1" = -n ] && shift
echo "$*" >> "` + log + `"
case "$1 $2" in
"true "*) exit 0 ;;
"test -f"|"test -e") case "$3" in /etc/wireguard/lmice0.conf) exit 0 ;; esac; exit 1 ;;
"wg show") echo ` + testHubKey + ` ;;
"awk "*) exit 1 ;;
"tee "*) cat >/dev/null ;;
"sha256sum "*) echo "abc  x" ;;
"ufw show") cat "` + added + `" ;;
esac
exit 0
`
		os.WriteFile(filepath.Join(bin, "sudo"), []byte(sudo), 0o755)
		cmd := exec.Command("sh", "-c", vars+serverSetupScript)
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
		cmd.CombinedOutput()
		b, _ := os.ReadFile(log)
		return strings.Split(string(b), "\n")
	}
	at := func(calls []string, prefix string) int {
		return slices.IndexFunc(calls, func(l string) bool { return strings.HasPrefix(l, prefix) })
	}
	add := serverVars("member-add", "lmice0", "", "2026-12-03", nil,
		"SITEFLAG=yes", "SITE_NETS='10.78.0.5 192.168.10.0/24'", "LANS=", "MEMBER=office", "ADDR=10.78.0.5", "KEY="+testLaptopKey, "PEER_IPS=10.78.0.5/32,192.168.10.0/24",
		"BLOCK="+base64.StdEncoding.EncodeToString([]byte("[Peer]\nPublicKey = @KEY@\n")), "ADMINFLAG=no",
		"SERVICES_NET=10.78.0.0/24", "SERVICES=10.78.0.2", "DROP='allow in on lmice0'")
	calls := run(t, "ufw allow in on lmice0 from 10.78.0.2 comment 'lmice: an admin member reaches the server services'\nufw deny in on lmice0 to any port 22 proto tcp\nufw allow in on lmice0 comment 'lmice: members reach the server services'\n", add)
	refuse := at(calls, "ufw insert 1 deny in on lmice0 from 10.78.0.0/24 comment lmice: on a hub with sites only admins reach the server")
	moved := at(calls, "ufw --force delete allow in on lmice0 from 10.78.0.2")
	admin := at(calls, "ufw insert 1 allow in on lmice0 from 10.78.0.2 comment lmice: an admin member reaches the server services")
	out := slices.Index(calls, "ufw --force delete allow in on lmice0")
	if refuse < 0 || moved < refuse || admin < moved || out < admin {
		t.Errorf("add: refusal %d, admin's out %d and in %d, members' out %d:\n%s", refuse, moved, admin, out, strings.Join(calls, "\n"))
	}
	// Run again with all in place: no ufw change.
	calls = run(t, "ufw allow in on lmice0 from 10.78.0.2 comment 'lmice: an admin member reaches the server services'\nufw deny in on lmice0 from 10.78.0.0/24 comment 'lmice: on a hub with sites only admins reach the server'\nufw deny in on lmice0 from 10.78.0.5\nufw route deny in on lmice0 out on lmice0 from 10.78.0.5\nufw deny in on lmice0 from 192.168.10.0/24\nufw route deny in on lmice0 out on lmice0 from 192.168.10.0/24\nufw deny in on lmice0 to any port 22 proto tcp\n", strings.Replace(add, "DROP='allow in on lmice0'", "DROP=''", 1))
	if at(calls, "ufw allow") >= 0 || at(calls, "ufw insert") >= 0 || at(calls, "ufw --force delete") >= 0 || at(calls, "ufw route") >= 0 {
		t.Errorf("add again changed ufw:\n%s", strings.Join(calls, "\n"))
	}
	remove := serverVars("member-remove", "lmice0", "", "2026-12-03", nil,
		"MEMBER=office", "ADDR=10.78.0.5", "KEY="+testLaptopKey, "LANS=192.168.10.0/24",
		"CONF="+base64.StdEncoding.EncodeToString([]byte("[Interface]\n")), "SUM=abc",
		"SERVICES_ALL=yes", "DROP='allow in on lmice0 from 10.78.0.2\ndeny in on lmice0 from 10.78.0.0/24'")
	calls = run(t, "ufw allow in on lmice0 from 10.78.0.2 comment 'lmice: an admin member reaches the server services'\nufw deny in on lmice0 from 10.78.0.0/24 comment 'lmice: on a hub with sites only admins reach the server'\nufw deny in on lmice0 to any port 22 proto tcp\n", remove)
	in, gone, refusal := at(calls, "ufw allow in on lmice0 comment lmice: members reach the server services"), at(calls, "ufw --force delete allow in on lmice0 from 10.78.0.2"), at(calls, "ufw --force delete deny in on lmice0 from 10.78.0.0/24")
	if in < 0 || gone < in || refusal < in {
		t.Errorf("remove: members' rule at %d, admin's out at %d, refusal out at %d:\n%s", in, gone, refusal, strings.Join(calls, "\n"))
	}
}
