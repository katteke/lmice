package main

import (
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A hub that keeps two locations apart (ADR 0130): testHubConf's admin
// laptop (10.78.0.2) and phone without a location (10.78.0.4), a site at
// north (10.78.0.5 + 192.168.10.0/24) and one at south (10.78.0.6 +
// 192.168.20.0/24), alice at north (10.78.0.7), bob at south (10.78.0.8).
func testLocatedLines() []string {
	var lines []string
	for _, b := range []string{
		serverMemberBlock("site-n", "site", "north", "U2l0ZU5vcnRoU2l0ZU5vcnRoU2l0ZU5vcnRoU2l0ZU4=", "10.78.0.5", "192.168.10.0/24", "2026-11-19"),
		serverMemberBlock("site-s", "site", "south", "U2l0ZVNvdXRoU2l0ZVNvdXRoU2l0ZVNvdXRoU2l0ZVM=", "10.78.0.6", "192.168.20.0/24", "2026-11-19"),
		serverMemberBlock("alice", "person", "north", "QWxpY2VBbGljZUFsaWNlQWxpY2VBbGljZUFsaWNlQUE=", "10.78.0.7", "", "2026-11-19"),
		serverMemberBlock("bob", "person", "south", "Qm9iQm9iQm9iQm9iQm9iQm9iQm9iQm9iQm9iQm9iQkI=", "10.78.0.8", "", "2026-11-19"),
	} {
		lines = append(lines, strings.Split(strings.TrimSuffix(b, "\n"), "\n")...)
	}
	return lines
}

func testLocatedHub() serverHub {
	h := parseHubConf(append(slices.Clone(testHubConf), testLocatedLines()...))
	h.publicKey = testHubKey
	return h
}

// The located hub's firewall as setup leaves it: the admin's rule to the
// server's own ports and the refusal of them to the others first, the
// sites' refusals, then the SSH rules, then each person's routes.
func testLocatedRules() []string {
	rules := []string{"ufw=active", "ip_forward=1", "ufw_routed=deny"}
	rules = append(rules, testServicesRules...)
	for _, n := range []string{"10.78.0.5", "192.168.10.0/24", "10.78.0.6", "192.168.20.0/24"} {
		rules = append(rules, "ufw_rule=ufw deny in on lmice0 from "+n, "ufw_rule=ufw route deny in on lmice0 out on lmice0 from "+n)
	}
	rules = append(rules,
		"ufw_rule=ufw allow in on lmice0 from 10.78.0.2 to any port 22 proto tcp",
		"ufw_rule=ufw allow 51820/udp",
		"ufw_rule=ufw deny in on lmice0 to any port 22 proto tcp",
	)
	for _, r := range testLocatedHub().routes() {
		rules = append(rules, "ufw_rule="+r.rule("lmice0")+" comment 'lmice: a person reaches a site'")
	}
	return rules
}

// testServicesRules: on a hub with sites, the admin laptop's rule to the
// server's own ports above the refusal of them to the WireGuard network.
var testServicesRules = []string{
	"ufw_rule=ufw allow in on lmice0 from 10.78.0.2 comment " + serverServicesComment,
	"ufw_rule=ufw deny in on lmice0 from 10.78.0.0/24 comment " + serverRefusalComment,
}

func testLocatedFacts(rules ...string) serverFacts {
	var conf []string
	for _, l := range testLocatedLines() {
		conf = append(conf, "wg_conf="+l)
	}
	return testHubDone(append(conf, rules...)...)
}

func TestServerLocationsReach(t *testing.T) {
	h := testLocatedHub()
	if !h.located() {
		t.Fatal("not located")
	}
	get := func(name string) ServerMember {
		m, ok := h.member(name)
		if !ok {
			t.Fatalf("no %s", name)
		}
		return m
	}
	if s := get("site-n"); s.Role != "site" || s.Location != "north" || s.LAN != "192.168.10.0/24" {
		t.Errorf("site-n: %+v", s)
	}
	if a := get("alice"); a.Role != "person" || a.Location != "north" || a.Admin {
		t.Errorf("alice: %+v", a)
	}
	// What each one's tunnel carries: its own location's sites only.
	for name, want := range map[string]string{
		"alice":  "10.78.0.1/32, 192.168.10.0/24",
		"bob":    "10.78.0.1/32, 192.168.20.0/24",
		"phone":  "10.78.0.1/32",
		"laptop": "10.78.0.1/32, 10.78.0.5/32, 192.168.10.0/24, 10.78.0.6/32, 192.168.20.0/24",
	} {
		if got := h.allowedFor(get(name)); got != want {
			t.Errorf("%s AllowedIPs %s, want %s", name, got, want)
		}
	}
	if p := serverPasteFor(h, get("alice"), "203.0.113.7:51820"); !strings.Contains(p, "AllowedIPs = 10.78.0.1/32, 192.168.10.0/24\n") {
		t.Errorf("alice's paste:\n%s", p)
	}
	if r := strings.Join(get("alice").Reaches, "; "); r != "not the server's own ports; site-n (192.168.10.0/24)" {
		t.Errorf("alice reaches %s", r)
	}
	if r := strings.Join(get("phone").Reaches, "; "); !strings.Contains(r, "no site (it has no location)") {
		t.Errorf("phone reaches %s", r)
	}
	if r := strings.Join(get("laptop").Reaches, "; "); r != "the server's services and SSH; site-n (10.78.0.5, 192.168.10.0/24); site-s (10.78.0.6, 192.168.20.0/24)" {
		t.Errorf("laptop reaches %s", r)
	}
	// The routes: the admin's first (each site's own address too), then
	// each person's own location's networks, never a site's own address.
	var routes []string
	for _, r := range h.routes() {
		routes = append(routes, r.words())
	}
	want := []string{
		"from 10.78.0.2 to 10.78.0.5", "from 10.78.0.2 to 192.168.10.0/24", "from 10.78.0.2 to 10.78.0.6", "from 10.78.0.2 to 192.168.20.0/24",
		"from 10.78.0.7 to 192.168.10.0/24",
		"from 10.78.0.8 to 192.168.20.0/24",
	}
	if !slices.Equal(routes, want) {
		t.Errorf("routes:\n%q\nwant\n%q", routes, want)
	}
	// ICMP the same: per person, never across.
	icmp := serverWGRules("lmice0", h, []string{"eth0"})
	if !strings.Contains(icmp, "-A lmice-forward -o lmice0 -s 10.78.0.7/32 -d 192.168.10.0/24 -j RETURN\n") || strings.Contains(icmp, "-s 10.78.0.7/32 -d 192.168.20.0/24") || strings.Contains(icmp, "-A lmice-forward -o lmice0 -d ") {
		t.Errorf("ICMP:\n%s", icmp)
	}
	if strings.Index(icmp, "-s 192.168.20.0/24 -j DROP") > strings.Index(icmp, "-j RETURN\n-A lmice-forward -o") {
		t.Errorf("a site's refusal after a route:\n%s", icmp)
	}
	// The members list (the hub file's comments) keeps the location.
	if !slices.Contains(testLocatedLines(), "# alice (location north, lmice server members add, 2026-11-19)") || !slices.Contains(testLocatedLines(), "# site-n (site, location north, lmice server members add, 2026-11-19)") {
		t.Errorf("lines: %q", testLocatedLines())
	}
	if s := h.locationSummary(); s != "north: sites site-n; people alice. south: sites site-s; people bob. admins reach every site: laptop" {
		t.Errorf("summary: %s", s)
	}
}

// A hub whose sites name no location: every person reaches every site, by
// routes from anyone on lmice0, as before ADR 0130.
func TestServerNoLocationsUnchanged(t *testing.T) {
	block := serverMemberBlock("office", "site", "", "U2l0ZU5vcnRoU2l0ZU5vcnRoU2l0ZU5vcnRoU2l0ZU4=", "10.78.0.5", "192.168.10.0/24", "2026-11-16")
	if !strings.Contains(block, "# office (site, lmice server members add, 2026-11-16)\n") {
		t.Errorf("block: %q", block)
	}
	h := parseHubConf(append(slices.Clone(testHubConf), strings.Split(strings.TrimSuffix(block, "\n"), "\n")...))
	if h.located() {
		t.Fatal("located")
	}
	var rules []string
	for _, r := range h.routes() {
		rules = append(rules, r.rule("lmice0"))
	}
	// The site's own address (its SSH) from the admin alone; its network
	// from anyone.
	if strings.Join(rules, "|") != "ufw route allow in on lmice0 out on lmice0 from 10.78.0.2 to 10.78.0.5|ufw route allow in on lmice0 out on lmice0 to 192.168.10.0/24" {
		t.Errorf("routes: %q", rules)
	}
	phone, _ := h.member("phone")
	if h.allowedFor(phone) != "10.78.0.1/32, 192.168.10.0/24" {
		t.Errorf("phone: %s", h.allowedFor(phone))
	}
	// A person's location on a hub whose sites name none changes nothing.
	alice := serverMemberBlock("alice", "person", "north", testLaptopKey, "10.78.0.7", "", "2026-11-19")
	h = parseHubConf(append(append(slices.Clone(testHubConf), strings.Split(strings.TrimSuffix(block, "\n"), "\n")...), strings.Split(strings.TrimSuffix(alice, "\n"), "\n")...))
	if a, _ := h.member("alice"); h.located() || h.allowedFor(a) != "10.78.0.1/32, 192.168.10.0/24" {
		t.Errorf("alice on a hub without located sites: %s", h.allowedFor(a))
	}
}

func TestServerLocationsFirewall(t *testing.T) {
	judge := func(f serverFacts) ServerStep {
		return stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "firewall")
	}
	done := testLocatedRules()
	if s := judge(testLocatedFacts(done...)); s.State == "blocked" || s.State == "todo" {
		t.Fatalf("as setup leaves it: %+v", s)
	}
	if s := stepOf(t, serverJudge("vps", testLocatedFacts(done...), serverSSH{}, serverOpts{}), "wireguard"); !strings.Contains(s.Detail, "locations kept apart: north: sites site-n; people alice") {
		t.Errorf("wireguard: %+v", s)
	}
	// Without the routes: each person's, named.
	var bare []string
	for _, r := range done {
		if !strings.Contains(r, "route allow") {
			bare = append(bare, r)
		}
	}
	s := judge(testLocatedFacts(bare...))
	for _, want := range []string{"let alice (10.78.0.7) reach the site site-n 192.168.10.0/24", "let bob (10.78.0.8) reach the site site-s 192.168.20.0/24", "let laptop (10.78.0.2) reach the site site-s 10.78.0.6", "let laptop (10.78.0.2) reach the site site-s 192.168.20.0/24"} {
		if s.State != "todo" || !strings.Contains(s.Fix, want) {
			t.Errorf("lacks %q: %+v", want, s)
		}
	}
	if strings.Contains(s.Fix, "alice (10.78.0.7) reach the site site-s") || strings.Contains(s.Fix, "phone") || strings.Contains(s.Fix, "bob (10.78.0.8) reach the site site-s 10.78.0.6") {
		t.Errorf("a route across locations wanted: %s", s.Fix)
	}
	// Routes in lmice's own form that are not the location's (the old
	// routes from anyone, a person's to another location): setup removes
	// them, and its apply hands them over.
	for _, extra := range []string{
		"ufw route allow in on lmice0 out on lmice0 to 192.168.20.0/24",
		"ufw route allow in on lmice0 out on lmice0 from 10.78.0.7 to 192.168.20.0/24",
	} {
		f := testLocatedFacts(append(slices.Clone(done), "ufw_rule="+extra)...)
		if s := judge(f); s.State != "todo" || !strings.Contains(s.Fix, "remove "+strings.TrimPrefix(extra, "ufw ")) {
			t.Errorf("%s: %+v", extra, s)
		}
		if drop, _ := f.wgRouteLeaks(); !slices.Equal(drop, []string{strings.TrimPrefix(extra, "ufw ")}) || !serverMemberRule.MatchString(drop[0]) {
			t.Errorf("drop: %q", drop)
		}
	}
	// In another form: wrong, by hand.
	for extra, want := range map[string]string{
		"ufw route allow in on lmice0 out on lmice0 from 10.78.0.7 to 192.168.20.0/24 port 443 proto tcp":   "lets alice (north) reach site-s (south)",
		"ufw route allow in on lmice0 out on lmice0 from 10.78.0.4 to 10.78.0.5 port 80 proto tcp":          "lets phone (no location) reach site-n (north)",
		"ufw route allow in on lmice0 out on lmice0 from 10.78.0.0/24 to 192.168.10.0/24 port 80 proto tcp": "lets everyone on lmice0 reach a site",
		"ufw route allow from 10.78.0.8 to 192.168.10.0/24":                                                 "lets bob (south) reach site-n (north)",
	} {
		if s := judge(testLocatedFacts(append(slices.Clone(done), "ufw_rule="+extra)...)); s.State != "blocked" || !strings.Contains(s.Detail, want) {
			t.Errorf("%s: %+v, want %q", extra, s, want)
		}
	}
	// Another interface, or an admin's own route with a port: not a leak.
	for _, extra := range []string{
		"ufw route allow in on eth1 out on eth1 to 192.168.20.0/24",
		"ufw route allow in on lmice0 out on lmice0 from 10.78.0.2 to 192.168.20.0/24 port 443 proto tcp",
	} {
		if s := judge(testLocatedFacts(append(slices.Clone(done), "ufw_rule="+extra)...)); s.State == "blocked" || s.State == "todo" {
			t.Errorf("%s: %+v", extra, s)
		}
	}
	// A route before the sites' refusals: blocked, as before.
	bad := slices.Clone(done)
	at := slices.IndexFunc(bad, func(r string) bool { return strings.Contains(r, "route allow") })
	bad = append([]string{bad[at]}, slices.Delete(bad, at, at+1)...)
	if s := judge(testLocatedFacts(bad...)); s.State != "blocked" || !strings.Contains(s.Detail, "before the refusal") {
		t.Errorf("order: %+v", s)
	}
	// A site with no location while others name one: wrong.
	lone := serverMemberBlock("lone", "site", "", "TG9uZUxvbmVMb25lTG9uZUxvbmVMb25lTG9uZUxvbmU=", "10.78.0.9", "", "2026-11-19")
	f := testLocatedFacts(append(slices.Clone(done), "wg_conf="+strings.Join(strings.Split(strings.TrimSpace(lone), "\n"), "\nwg_conf="))...)
	if s := judge(f); s.State != "blocked" || !strings.Contains(s.Detail, "the site lone names no location") || !strings.Contains(s.Fix, "sudo ufw") {
		t.Errorf("lone: %+v", s)
	}
}

// Removing a member takes its routes (a person's from its address, a
// site's to its networks); none is left behind.
func TestServerLocationsRemoveLeavesNoRoute(t *testing.T) {
	f := testLocatedFacts(testLocatedRules()...)
	alice, _ := f.hub.member("alice")
	got := f.memberRules(alice)
	if !slices.Equal(got, []string{"route allow in on lmice0 out on lmice0 from 10.78.0.7 to 192.168.10.0/24"}) {
		t.Errorf("alice's rules: %q", got)
	}
	site, _ := f.hub.member("site-s")
	rules := f.memberRules(site)
	for _, want := range []string{"deny in on lmice0 from 10.78.0.6", "route deny in on lmice0 out on lmice0 from 192.168.20.0/24", "route allow in on lmice0 out on lmice0 from 10.78.0.8 to 192.168.20.0/24", "route allow in on lmice0 out on lmice0 from 10.78.0.2 to 10.78.0.6"} {
		if !slices.Contains(rules, want) {
			t.Errorf("site-s's rules lack %q: %q", want, rules)
		}
	}
	for _, r := range append(got, rules...) {
		if !serverMemberRule.MatchString(r) {
			t.Errorf("not handed to ufw: %s", r)
		}
	}
	// After both go, the firewall's own judgement has nothing to remove.
	var left []string
	for _, l := range testLocatedRules() {
		if !slices.Contains(append(got, rules...), strings.TrimPrefix(strings.TrimSuffix(l, " comment 'lmice: a person reaches a site'"), "ufw_rule=ufw ")) {
			left = append(left, l)
		}
	}
	for _, l := range left {
		if strings.Contains(l, "10.78.0.7") || strings.Contains(l, "192.168.20.0/24") {
			t.Errorf("left behind: %s", l)
		}
	}
}

func TestServerLocationsArgs(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"add", "x", "--key", testLaptopKey, "--location", "North"}, "plain word"},
		{[]string{"add", "x", "--key", testLaptopKey, "--location", "a;b"}, "plain word"},
		{[]string{"add", "x", "--key", testLaptopKey, "--location", "none"}, "plain word"},
		{[]string{"add", "x", "--key", testLaptopKey, "--location", ""}, "plain word"},
		{[]string{"add", "x", "--key", testLaptopKey, "--admin", "--location", "north"}, "takes no --location"},
		{[]string{"add", "x", "--phone", "--admin", "--location", "north"}, "takes no --location"},
		{[]string{"remove", "x", "--location", "north"}, "add's or move's"},
		{[]string{"move", "x"}, "takes --location"},
		{[]string{"move", "x", "--key", testLaptopKey, "--location", "north"}, "add's"},
	} {
		if _, err := parseServerMembersArgs(c.args); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, err, c.want)
		}
	}
	a, err := parseServerMembersArgs([]string{"add", "office", "--key", testLaptopKey, "--site", "--lan", "192.168.10.0/24", "--location", "north"})
	if err != nil || a.location != "north" || !a.site {
		t.Errorf("%+v %v", a, err)
	}
	a, err = parseServerMembersArgs([]string{"move", "office", "--location", "none"})
	if err != nil || a.verb != "move" || a.location != "" || !a.locationGiven {
		t.Errorf("%+v %v", a, err)
	}
}

// move rewrites the comment above the member's [Peer] alone.
func TestServerRelocate(t *testing.T) {
	lines := append(slices.Clone(testHubConf), testLocatedLines()...)
	h := parseHubConf(lines)
	alice, _ := h.member("alice")
	out, ok := serverRelocate(lines, alice.PublicKey, "south")
	if !ok || !strings.Contains(out, "\n# alice (location south, lmice server members add, 2026-11-19)\n") {
		t.Fatalf("%v\n%s", ok, out)
	}
	h2 := parseHubConf(strings.Split(strings.TrimSuffix(out, "\n"), "\n"))
	if a, _ := h2.member("alice"); a.Location != "south" || h2.allowedFor(a) != "10.78.0.1/32, 192.168.20.0/24" {
		t.Errorf("after: %+v", a)
	}
	if b, _ := h2.member("bob"); b.Location != "south" || len(h2.members) != len(h.members) {
		t.Errorf("others changed: %+v", h2.members)
	}
	site, _ := h.member("site-n")
	out, ok = serverRelocate(lines, site.PublicKey, "")
	if !ok || !strings.Contains(out, "\n# site-n (site, lmice server members add, 2026-11-19)\n") {
		t.Errorf("site to none: %s", out)
	}
	if _, ok := serverRelocate(lines, "nobody", "north"); ok {
		t.Error("a key nobody holds")
	}
	// A removed member's commented-out key is never the one moved.
	if _, ok := serverRelocate(testHubConf, testHubKey, "north"); ok {
		t.Error("a removed member moved")
	}
}

// An add or a move hands the script every route rule that changes: the
// person's own, and, when a site's location makes the hub keep locations
// apart, the old "to SITE" rules out and each person's in, at once.
func TestServerLocationsRouteChange(t *testing.T) {
	f := testLocatedFacts(testLocatedRules()...)
	carol := ServerMember{Name: "carol", Address: "10.78.0.10", Role: "person", Location: "north"}
	after := f.hub
	after.members = append(slices.Clone(after.members), carol)
	if drop, add := f.routeChange(after); len(drop) > 0 || !slices.Equal(add, []string{"from 10.78.0.10 to 192.168.10.0/24"}) {
		t.Errorf("carol: drop %q add %q", drop, add)
	}
	// alice moved south: her north routes out, her south ones in.
	after = f.hub
	after.members = slices.Clone(after.members)
	for i := range after.members {
		if after.members[i].Name == "alice" {
			after.members[i].Location = "south"
		}
	}
	drop, add := f.routeChange(after)
	if !slices.Equal(add, []string{"from 10.78.0.7 to 192.168.20.0/24"}) || !slices.Equal(drop, []string{"route allow in on lmice0 out on lmice0 from 10.78.0.7 to 192.168.10.0/24"}) {
		t.Errorf("alice: drop %q add %q", drop, add)
	}
	if got := serverForget(drop); !slices.Equal(got, []string{"-s 10.78.0.7 -d 192.168.10.0/24"}) {
		t.Errorf("forget: %q", got)
	}
	alice, _ := f.hub.member("alice")
	if got := serverForgetMember(alice); !slices.Equal(got, []string{"-s 10.78.0.7", "-d 10.78.0.7"}) {
		t.Errorf("forget alice: %q", got)
	}
	site, _ := f.hub.member("site-n")
	if got := serverForgetMember(site); !slices.Equal(got, []string{"-s 10.78.0.5/32", "-d 10.78.0.5/32", "-s 192.168.10.0/24", "-d 192.168.10.0/24"}) {
		t.Errorf("forget site-n: %q", got)
	}
	// A hub without locations (one site, routes from anyone): a second
	// site added at a location turns the first's "to SITE" rules into the
	// admin's own (the first site has none, so only admins reach it).
	block := serverMemberBlock("site-n", "site", "", "U2l0ZU5vcnRoU2l0ZU5vcnRoU2l0ZU5vcnRoU2l0ZU4=", "10.78.0.5", "192.168.10.0/24", "2026-11-19")
	var conf []string
	for _, l := range strings.Split(strings.TrimSuffix(block, "\n"), "\n") {
		conf = append(conf, "wg_conf="+l)
	}
	g := testHubDone(append(conf, "ufw_rule=ufw allow in on lmice0", "ufw_rule=ufw route allow in on lmice0 out on lmice0 to 10.78.0.5", "ufw_rule=ufw route allow in on lmice0 out on lmice0 to 192.168.10.0/24")...)
	after = g.hub
	after.members = append(slices.Clone(after.members), ServerMember{Name: "site-s", Address: "10.78.0.6", Role: "site", LAN: "192.168.20.0/24", Location: "south"})
	drop, add = g.routeChange(after)
	if !slices.Equal(drop, []string{"route allow in on lmice0 out on lmice0 to 10.78.0.5", "route allow in on lmice0 out on lmice0 to 192.168.10.0/24"}) || !slices.Contains(add, "from 10.78.0.2 to 10.78.0.5") || !slices.Contains(add, "from 10.78.0.2 to 192.168.20.0/24") {
		t.Errorf("site-s at south: drop %q add %q", drop, add)
	}
	if got := serverForget(drop); !slices.Equal(got, []string{"-d 10.78.0.5", "-d 192.168.10.0/24"}) {
		t.Errorf("forget: %q", got)
	}
}

// member-move's script: the file checked against its sum, the old routes
// out, the new ones in, the ICMP chain rewritten, in that order.
func TestServerMemberMoveScript(t *testing.T) {
	needsPOSIXShell(t)
	if os.Getuid() == 0 {
		t.Skip("as root the script runs its commands without sudo")
	}
	dir := t.TempDir()
	bin, log := filepath.Join(dir, "bin"), filepath.Join(dir, "log")
	os.Mkdir(bin, 0o755)
	sudo := `#!/bin/sh
[ "$1" = -n ] && shift
echo "$*" >> "` + log + `"
case "$1 $2" in
"true "*) exit 0 ;;
"test -f"|"test -e") case "$3" in /etc/wireguard/lmice0.conf|/etc/wireguard/lmice0.rules) exit 0 ;; esac; exit 1 ;;
"sha256sum "*) echo "abc  $2" ;;
"tee "*) cat >/dev/null ;;
"cmp "*) exit 1 ;;
"ufw show") echo "ufw allow in on lmice0" ;;
"env "*) exit 1 ;;
esac
exit 0
`
	os.WriteFile(filepath.Join(bin, "sudo"), []byte(sudo), 0o755)
	vars := serverVars("member-move", "lmice0", "", "2026-11-19", nil,
		"WG_RULES="+base64.StdEncoding.EncodeToString([]byte("*filter\nCOMMIT\n")),
		"MEMBER=alice", "ADDR=10.78.0.7", "KEY="+testLaptopKey, "CONF=eA==", "SUM=abc",
		"DROP="+shellQuote("route allow in on lmice0 out on lmice0 from 10.78.0.7 to 192.168.10.0/24"),
		"ROUTES="+shellQuote("from 10.78.0.7 to 10.78.0.6\nfrom 10.78.0.7 to 192.168.20.0/24"),
		"CT_FORGET="+shellQuote("-s 10.78.0.7\n-d 10.78.0.7\nbad;filter"))
	os.WriteFile(filepath.Join(bin, "conntrack"), []byte("#!/bin/sh\nexit 0\n"), 0o755)
	cmd := exec.Command("sh", "-c", vars+serverSetupScript)
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
	out, _ := cmd.CombinedOutput()
	b, _ := os.ReadFile(log)
	calls := strings.Split(string(b), "\n")
	at := func(prefix string) int {
		i := slices.IndexFunc(calls, func(l string) bool { return strings.HasPrefix(l, prefix) })
		if i < 0 {
			t.Fatalf("no %q in:\n%s\n%s", prefix, b, out)
		}
		return i
	}
	mv, del := at("mv -f /etc/wireguard/lmice0.conf.new"), at("ufw --force route delete allow in on lmice0 out on lmice0 from 10.78.0.7 to 192.168.10.0/24")
	add := at("ufw route allow in on lmice0 out on lmice0 from 10.78.0.7 to 192.168.20.0/24 comment")
	rules := at("iptables-restore -n")
	// Its open connections end after the rules changed.
	forget := at("conntrack -D -s 10.78.0.7")
	if mv >= del || del >= add || add >= rules || rules >= forget || at("conntrack -D -d 10.78.0.7") < forget {
		t.Errorf("order mv %d, delete %d, add %d, rules %d, forget %d:\n%s", mv, del, add, rules, forget, b)
	}
	if !strings.Contains(string(out), "moved=alice") || !strings.Contains(string(out), "error=not a connection filter: bad;filter") || strings.Contains(string(b), "bad") {
		t.Errorf("%s", out)
	}
	// Without conntrack (and no apt to install it): said, never skipped.
	os.Remove(filepath.Join(bin, "conntrack"))
	if _, err := exec.LookPath("conntrack"); err != nil {
		cmd = exec.Command("sh", "-c", vars+serverSetupScript)
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
		if out, _ := cmd.CombinedOutput(); !strings.Contains(string(out), "warn=conntrack is not here") || !strings.Contains(string(out), "moved=alice") {
			t.Errorf("no conntrack: %s", out)
		}
	}
	// A changed file: nothing done.
	cmd = exec.Command("sh", "-c", strings.Replace(vars, "SUM=abc", "SUM=other", 1)+serverSetupScript)
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
	os.Remove(log)
	out, _ = cmd.CombinedOutput()
	b, _ = os.ReadFile(log)
	if !strings.Contains(string(out), "changed since lmice read it") || strings.Contains(string(b), "ufw --force") {
		t.Errorf("changed file: %s\n%s", out, b)
	}
}

// The check's blind spots of the first version (an independent review):
// a route from a site's own network, a refusal moved below
// any route allow, a person's AllowedIPs wider than its address, and every
// wrong finding named, never only the last.
func TestServerLocationsCheckFindsEveryLeak(t *testing.T) {
	judge := func(f serverFacts) ServerStep {
		return stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "firewall")
	}
	done := testLocatedRules()
	// a. From a site's network to another site's, whatever its form.
	for _, extra := range []string{
		"ufw route allow in on lmice0 out on lmice0 from 192.168.10.0/24 to 192.168.20.0/24",
		"ufw route allow in on lmice0 out on lmice0 from 192.168.10.0/25 to 10.78.0.0/24 port 22 proto tcp",
	} {
		if s := judge(testLocatedFacts(append(slices.Clone(done), "ufw_rule="+extra)...)); s.State != "blocked" || !strings.Contains(s.Detail, "lets the site's 192.168.10.0/24 start connections") {
			t.Errorf("%s: %+v", extra, s)
		}
	}
	// On a hub without locations too.
	plain := strings.Split(strings.TrimSuffix(serverMemberBlock("site-n", "site", "", "U2l0ZU5vcnRoU2l0ZU5vcnRoU2l0ZU5vcnRoU2l0ZU4=", "10.78.0.5", "192.168.10.0/24", "2026-11-19"), "\n"), "\n")
	var conf []string
	for _, l := range plain {
		conf = append(conf, "wg_conf="+l)
	}
	g := testHubDone(append(conf, "ufw_rule=ufw route allow in on lmice0 out on lmice0 from 192.168.10.0/24 to 10.78.0.2")...)
	if _, wrong := g.wgRouteLeaks(); len(wrong) != 1 || !strings.Contains(wrong[0], "site's 192.168.10.0/24") {
		t.Errorf("no locations: %q", wrong)
	}
	// b. A refusal below a route allow that is not lmice's own.
	bad := append([]string{"ufw_rule=ufw route allow in on lmice0 out on lmice0 to 10.78.0.0/24 port 443 proto tcp"}, done...)
	if s := judge(testLocatedFacts(bad...)); s.State != "blocked" || !strings.Contains(s.Detail, "route allow in on lmice0 out on lmice0 to 10.78.0.0/24 port 443 proto tcp comes before the refusal of a site's own connections") {
		t.Errorf("order: %+v", s)
	}
	// c. A person's AllowedIPs wider than its address; a site's network is its own.
	for _, wide := range []string{"AllowedIPs = 10.78.0.7/24", "AllowedIPs = 10.78.0.7/32, 10.78.0.0/24"} {
		var c []string
		for _, l := range testLocatedLines() {
			if l == "AllowedIPs = 10.78.0.7/32" {
				l = wide
			}
			c = append(c, "wg_conf="+l)
		}
		f := testHubDone(append(c, done...)...)
		if s := judge(f); s.State != "blocked" || !strings.Contains(s.Detail, "alice's AllowedIPs on the hub is 10.78.0.7") || !strings.Contains(s.Detail, "make it 10.78.0.7/32") {
			t.Errorf("%s: %+v", wide, s)
		}
	}
	// d. Two findings, both named.
	two := append(slices.Clone(done),
		"ufw_rule=ufw route allow in on lmice0 out on lmice0 from 192.168.10.0/24 to 192.168.20.0/24",
		"ufw_rule=ufw route allow in on lmice0 out on lmice0 from 10.78.0.7 to 192.168.20.0/24 port 443 proto tcp")
	if s := judge(testLocatedFacts(two...)); !strings.Contains(s.Detail, "site's 192.168.10.0/24") || !strings.Contains(s.Detail, "lets alice (north) reach site-s (south)") {
		t.Errorf("both: %+v", s)
	}
	// conntrack missing on a hub with sites: setup's to install.
	if s := judge(testLocatedFacts(append(slices.Clone(done), "conntrack=no")...)); s.State != "todo" || !strings.Contains(s.Fix, "install conntrack") {
		t.Errorf("conntrack: %+v", s)
	}
}
