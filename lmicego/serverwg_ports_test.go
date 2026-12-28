package main

import (
	"slices"
	"strings"
	"testing"
)

// A person limited to named ports (--only): carol at north, RustDesk's
// ports only, on the located hub of serverwg_locations_test.go.
func testLimitedLines() []string {
	b := serverMemberBlock("carol", "person", "north", "Q2Fyb2xDYXJvbENhcm9sQ2Fyb2xDYXJvbENhcm9sQ2E=", "10.78.0.9", "", "2026-12-02", "tcp/21116", "udp/21116")
	return append(testLocatedLines(), strings.Split(strings.TrimSuffix(b, "\n"), "\n")...)
}

func testLimitedHub() serverHub {
	h := parseHubConf(append(slices.Clone(testHubConf), testLimitedLines()...))
	h.publicKey = testHubKey
	return h
}

// The hub's firewall as setup leaves it, every route with setup's comment.
func testLimitedFacts(extra ...string) serverFacts {
	var lines []string
	for _, l := range testLimitedLines() {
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
	for _, r := range testLimitedHub().routes() {
		lines = append(lines, "ufw_rule="+r.rule("lmice0")+" comment "+serverRouteComment)
	}
	return testHubDone(append(lines, extra...)...)
}

func TestServerPortLimitRoutes(t *testing.T) {
	h := testLimitedHub()
	carol, ok := h.member("carol")
	if !ok || !slices.Equal(carol.Only, []string{"tcp/21116", "udp/21116"}) || carol.Location != "north" || carol.Role != "person" {
		t.Fatalf("carol: %+v", carol)
	}
	if alice, _ := h.member("alice"); alice.Only != nil {
		t.Errorf("alice is limited: %+v", alice)
	}
	if !slices.Contains(testLimitedLines(), "# carol (location north, only tcp/21116 udp/21116, lmice server members add, 2026-12-02)") {
		t.Errorf("carol's line: %q", testLimitedLines())
	}
	// Its tunnel carries its location's site network as anyone's; the
	// firewall limits it.
	if got := h.allowedFor(carol); got != "10.78.0.1/32, 192.168.10.0/24" {
		t.Errorf("carol's AllowedIPs: %s", got)
	}
	if r := strings.Join(carol.Reaches, "; "); !strings.Contains(r, "site-n") || strings.Contains(r, "site-s") || !strings.Contains(r, "at those sites only tcp/21116, udp/21116") {
		t.Errorf("carol reaches %s", r)
	}
	var routes []string
	for _, r := range h.routes() {
		if r.who == "carol" {
			routes = append(routes, r.rule("lmice0"))
		}
	}
	// The site's network on each port, never the site's own address.
	want := []string{
		"ufw route allow in on lmice0 out on lmice0 from 10.78.0.9 to 192.168.10.0/24 port 21116 proto tcp",
		"ufw route allow in on lmice0 out on lmice0 from 10.78.0.9 to 192.168.10.0/24 port 21116 proto udp",
	}
	if !slices.Equal(routes, want) {
		t.Errorf("carol's routes:\n%q\nwant\n%q", routes, want)
	}
	for _, r := range routes {
		if !serverOwnRoute.MatchString(r) || !serverMemberRule.MatchString(strings.TrimPrefix(r, "ufw ")) {
			t.Errorf("not in lmice's own form: %s", r)
		}
	}
	// No ping: no ICMP rule for carol; alice's stays.
	icmp := serverWGRules("lmice0", h, []string{"eth0"})
	if strings.Contains(icmp, "-s 10.78.0.9/32") || !strings.Contains(icmp, "-s 10.78.0.7/32 -d 192.168.10.0/24 -j RETURN") {
		t.Errorf("ICMP:\n%s", icmp)
	}
	// A line whose ports cannot be read limits to none, never to all.
	bad := strings.ReplaceAll(strings.Join(testLimitedLines(), "\n"), "only tcp/21116 udp/21116", "only tcp/99999")
	hb := parseHubConf(append(slices.Clone(testHubConf), strings.Split(bad, "\n")...))
	if k, _ := hb.member("carol"); k.Only == nil || len(k.Only) != 0 {
		t.Errorf("unreadable ports: %+v", k)
	}
	for _, r := range hb.routes() {
		if r.who == "carol" {
			t.Errorf("a route for unreadable ports: %+v", r)
		}
	}
}

// On a hub whose sites name no location, a limited person turns the routes
// from anyone into each person's own, so its limit holds.
func TestServerPortLimitWithoutLocations(t *testing.T) {
	site := serverMemberBlock("office", "site", "", "U2l0ZU5vcnRoU2l0ZU5vcnRoU2l0ZU5vcnRoU2l0ZU4=", "10.78.0.5", "192.168.10.0/24", "2026-11-16")
	carol := serverMemberBlock("carol", "person", "", "Q2Fyb2xDYXJvbENhcm9sQ2Fyb2xDYXJvbENhcm9sQ2E=", "10.78.0.9", "", "2026-12-02", "tcp/21116")
	lines := slices.Clone(testHubConf)
	for _, b := range []string{site, carol} {
		lines = append(lines, strings.Split(strings.TrimSuffix(b, "\n"), "\n")...)
	}
	h := parseHubConf(lines)
	if h.located() || !h.perPerson() {
		t.Fatalf("located %v, per person %v", h.located(), h.perPerson())
	}
	var routes []string
	for _, r := range h.routes() {
		routes = append(routes, r.words())
	}
	want := []string{
		"from 10.78.0.2 to 10.78.0.5", "from 10.78.0.2 to 192.168.10.0/24",
		"from 10.78.0.4 to 192.168.10.0/24",
		"from 10.78.0.9 to 192.168.10.0/24 port 21116 proto tcp",
	}
	if !slices.Equal(routes, want) {
		t.Errorf("routes:\n%q\nwant\n%q", routes, want)
	}
	// The old route from anyone is lmice's own: setup removes it.
	var facts []string
	for _, l := range lines[7:] {
		facts = append(facts, "wg_conf="+l)
	}
	f := testHubDone(append(facts, "ufw=active", "ufw_rule=ufw route allow in on lmice0 out on lmice0 to 192.168.10.0/24 comment "+serverRouteComment)...)
	f.hub = h
	if drop, wrong := f.wgRouteLeaks(); !slices.Equal(drop, []string{"route allow in on lmice0 out on lmice0 to 192.168.10.0/24"}) || len(wrong) != 0 {
		t.Errorf("drop %q, wrong %q", drop, wrong)
	}
}

func TestServerPortLimitFirewall(t *testing.T) {
	judge := func(f serverFacts) ServerStep {
		return stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "firewall")
	}
	if s := judge(testLimitedFacts()); s.State == "blocked" || s.State == "todo" {
		t.Fatalf("as setup leaves it: %+v", s)
	}
	// Without carol's routes: they are named.
	var bare []string
	for _, l := range testLimitedFacts().ufwRules {
		if !strings.Contains(l, "from 10.78.0.9 ") {
			bare = append(bare, "ufw_rule="+l)
		}
	}
	f := testLimitedFacts()
	f.ufwRules = nil
	for _, l := range bare {
		f.ufwRules = append(f.ufwRules, strings.TrimPrefix(l, "ufw_rule="))
	}
	if s := judge(f); s.State != "todo" || !strings.Contains(s.Fix, "let carol (10.78.0.9) reach the site site-n 192.168.10.0/24 on udp/21116") {
		t.Errorf("without carol's routes: %+v", s)
	}
	// lmice's own rules that the limit no longer holds: setup removes them.
	for _, extra := range []string{
		"ufw route allow in on lmice0 out on lmice0 from 10.78.0.9 to 192.168.10.0/24",
		"ufw route allow in on lmice0 out on lmice0 from 10.78.0.9 to 192.168.10.0/24 port 22 proto tcp comment " + serverRouteComment,
	} {
		f := testLimitedFacts("ufw_rule=" + extra)
		rule, _, _ := strings.Cut(extra, " comment ")
		if s := judge(f); s.State != "todo" || !strings.Contains(s.Fix, "remove "+strings.TrimPrefix(rule, "ufw ")) {
			t.Errorf("%s: %+v", extra, s)
		}
	}
	// By hand: a port beyond its own, named and left to remove by hand.
	for extra, want := range map[string]string{
		"ufw route allow in on lmice0 out on lmice0 from 10.78.0.9 to 192.168.10.0/24 port 22 proto tcp": "lets carol reach site-n on more than its ports (tcp/21116, udp/21116)",
		"ufw route allow from 10.78.0.9 to 192.168.10.5":                                                 "lets carol reach site-n on more than its ports",
		"ufw route allow in on lmice0 out on lmice0 from 10.78.0.9 to 192.168.10.0/24 port 21116":        "lets carol reach site-n on more than its ports",
	} {
		if s := judge(testLimitedFacts("ufw_rule=" + extra)); s.State != "blocked" || !strings.Contains(s.Detail, want) {
			t.Errorf("%s: %+v, want %q", extra, s, want)
		}
	}
	// One of its own ports, written by hand in another form: not more.
	if s := judge(testLimitedFacts("ufw_rule=ufw route allow from 10.78.0.9 to 192.168.10.0/24 port 21116 proto tcp")); s.State == "blocked" {
		t.Errorf("its own port: %+v", s)
	}
}

func TestServerPortLimitArgs(t *testing.T) {
	a, err := parseServerMembersArgs([]string{"add", "carol", "--key", testLaptopKey, "--location", "north", "--only", "tcp/21116,udp/21116,tcp/21116"})
	if err != nil || !slices.Equal(a.only, []string{"tcp/21116", "udp/21116"}) {
		t.Fatalf("%+v %v", a, err)
	}
	if a, err := parseServerMembersArgs([]string{"add", "carol", "--phone", "--only", "tcp/443"}); err != nil || !slices.Equal(a.only, []string{"tcp/443"}) {
		t.Errorf("a phone: %+v %v", a, err)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"add", "x", "--key", testLaptopKey, "--only", "tcp/0"}, "tcp/PORT or udp/PORT"},
		{[]string{"add", "x", "--key", testLaptopKey, "--only", "tcp/70000"}, "1 to 65535"},
		{[]string{"add", "x", "--key", testLaptopKey, "--only", "icmp/1"}, "tcp/PORT or udp/PORT"},
		{[]string{"add", "x", "--key", testLaptopKey, "--only", "tcp/22;id"}, "tcp/PORT or udp/PORT"},
		{[]string{"add", "x", "--key", testLaptopKey, "--only", ""}, "tcp/PORT or udp/PORT"},
		{[]string{"add", "x", "--key", testLaptopKey, "--only", "22"}, "tcp/PORT or udp/PORT"},
		{[]string{"add", "x", "--key", testLaptopKey, "--admin", "--only", "tcp/22"}, "--only limits a person"},
		{[]string{"add", "x", "--key", testLaptopKey, "--site", "--only", "tcp/22"}, "--only limits a person"},
		{[]string{"move", "x", "--location", "north", "--only", "tcp/22"}, "is add's"},
		{[]string{"add", "x", "--key", testLaptopKey, "--only"}, "needs a value"},
	} {
		if _, err := parseServerMembersArgs(c.args); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v, want %q", c.args, err, c.want)
		}
	}
	many := make([]string, 17)
	for i := range many {
		many[i] = "tcp/" + strings.Repeat("1", 1) + string(rune('0'+i%10)) + string(rune('0'+i/10))
	}
	if _, err := parseServerMembersArgs([]string{"add", "x", "--key", testLaptopKey, "--only", strings.Join(many, ",")}); err == nil || !strings.Contains(err.Error(), "1 to 16 ports") {
		t.Errorf("17 ports: %v", err)
	}
}

// members move keeps a person's ports.
func TestServerPortLimitMoveKeepsPorts(t *testing.T) {
	out, ok := serverRelocate(testLimitedLines(), "Q2Fyb2xDYXJvbENhcm9sQ2Fyb2xDYXJvbENhcm9sQ2E=", "south")
	if !ok || !strings.Contains(out, "# carol (location south, only tcp/21116 udp/21116, lmice server members add, 2026-12-02)\n") {
		t.Fatalf("moved:\n%s", out)
	}
	h := parseHubConf(append(slices.Clone(testHubConf), strings.Split(strings.TrimSuffix(out, "\n"), "\n")...))
	if k, _ := h.member("carol"); k.Location != "south" || !slices.Equal(k.Only, []string{"tcp/21116", "udp/21116"}) {
		t.Errorf("carol after the move: %+v", k)
	}
}

// A source port written by hand is the person's own pick: the rule reaches
// every port, so it is more than a limited person's ports (the review of
// 2026-12-02).
func TestServerPortLimitSourcePortIsEveryPort(t *testing.T) {
	f := testLimitedFacts("ufw_rule=ufw route allow in on lmice0 out on lmice0 from 10.78.0.9 port 21116 to 192.168.10.0/24 proto tcp")
	s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "firewall")
	if s.State != "blocked" || !strings.Contains(s.Detail, "lets carol reach site-n on more than its ports") {
		t.Errorf("a source port: %+v", s)
	}
}
