package main

import (
	"encoding/base64"
	"encoding/json"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A hub whose own address is private (a provider's NAT, the fresh-head
// drill's 10.0.2.15) says so when no --endpoint was given; a public one or
// a given endpoint says nothing.
func TestServerPrivateEndpoint(t *testing.T) {
	for _, own := range []string{"10.0.2.15", "192.168.1.4", "172.16.0.9", "100.64.3.2"} {
		if got := serverPrivateEndpoint("", own); !strings.Contains(got, own) {
			t.Errorf("%s: %q", own, got)
		}
	}
	for _, c := range [][2]string{{"", "203.0.113.7"}, {"vpn.example.com", "10.0.2.15"}, {"", ""}, {"", "not-an-address"}} {
		if got := serverPrivateEndpoint(c[0], c[1]); got != "" {
			t.Errorf("%v: %q", c, got)
		}
	}
	// The plan (what -n prints, up to its first "?") carries the note.
	note := serverEndpointPlanNote(serverPrivateEndpoint("", "10.0.2.15"))
	if !strings.Contains(note, "10.0.2.15") || !strings.Contains(note, "--endpoint HOST") || strings.Contains(note, "?") {
		t.Errorf("%q", note)
	}
	if serverEndpointPlanNote("") != "" {
		t.Error("a note without a private endpoint")
	}
}

const (
	testHubKey    = "eYqTcM3uhqI02xODXVR2K6tIl1SC69GLr9ALxV5GKnU="
	testLaptopKey = "YgA6MTT4e+st8161N+0bU8+x2Vc+v1UkJ/v+42jtngw="
	testPhoneKey  = "6Zv51TcMKYi1kkZxgZsBazM/fKdiaEgEI6W7ndt9tSU="
)

// A hub's file as setup writes it, with an admin, a member and one removed.
var testHubConf = []string{
	"# lmice server setup (2026-11-16): this server is the hub of its own WireGuard network.",
	"[Interface]",
	"Address = 10.78.0.1/24",
	"ListenPort = 51820",
	"PostUp = wg set %i private-key /etc/wireguard/%i.key",
	"",
	"# laptop (admin, lmice server members add, 2026-11-16)",
	"[Peer]",
	"PublicKey = " + testLaptopKey,
	"AllowedIPs = 10.78.0.2/32",
	"",
	"# removed 2026-11-16: # old (lmice server members add, 2026-11-16)",
	"# removed 2026-11-16: [Peer]",
	"# removed 2026-11-16: PublicKey = " + testHubKey,
	"# removed 2026-11-16: AllowedIPs = 10.78.0.3/32",
	"",
	"# phone (lmice server members add, 2026-11-16)",
	"[Peer]",
	"PublicKey = " + testPhoneKey,
	"AllowedIPs = 10.78.0.4/32",
}

// A member's own file (no ListenPort, its one [Peer] the hub at an
// Endpoint) is not read as a hub: lmice server members on a member says
// where the hub is instead of calling the member a hub on port 0.
func TestAMembersOwnFileIsNotAHub(t *testing.T) {
	member := parseHubConf([]string{
		"[Interface]",
		"Address = 10.78.0.2/32",
		"",
		"[Peer]",
		"PublicKey = " + testHubKey,
		"Endpoint = 198.51.100.7:51820",
		"AllowedIPs = 10.78.0.1/32",
	})
	if got := member.memberOf(); got != "198.51.100.7:51820" {
		t.Fatalf("a member's file: memberOf %q", got)
	}
	if got := parseHubConf(testHubConf).memberOf(); got != "" {
		t.Fatalf("the hub's file: memberOf %q", got)
	}
}

func TestServerHubFileRoundTrip(t *testing.T) {
	h := parseHubConf(testHubConf)
	if h.address != "10.78.0.1/24" || h.port != 51820 || len(h.members) != 2 || strings.Join(h.removed, ",") != "10.78.0.3" {
		t.Fatalf("%+v", h)
	}
	laptop, phone := h.members[0], h.members[1]
	if laptop.Name != "laptop" || !laptop.Admin || laptop.Address != "10.78.0.2" || laptop.PublicKey != testLaptopKey || laptop.Added != "2026-11-16" {
		t.Errorf("laptop: %+v", laptop)
	}
	if phone.Name != "phone" || phone.Admin || phone.Address != "10.78.0.4" {
		t.Errorf("phone: %+v", phone)
	}
	// The next address skips the hub, the members and the removed one.
	if a, err := h.nextFree(); err != nil || a != "10.78.0.5" {
		t.Errorf("next: %s %v", a, err)
	}
	// Added: the block lmice net's parser reads (name first, admin in the
	// brackets), and it parses back.
	block := serverMemberBlock("desk", "admin", "", testHubKey, "10.78.0.5", "", "2026-11-16")
	if block != "\n# desk (admin, lmice server members add, 2026-11-16)\n[Peer]\nPublicKey = "+testHubKey+"\nAllowedIPs = 10.78.0.5/32\n" {
		t.Errorf("block: %q", block)
	}
	lines := append(append([]string{}, testHubConf...), strings.Split(strings.TrimSuffix(block, "\n"), "\n")...)
	h = parseHubConf(lines)
	if d, ok := h.member("desk"); !ok || !d.Admin || d.Address != "10.78.0.5" || len(h.admins()) != 2 {
		t.Errorf("desk: %+v %v", d, ok)
	}
	// Removed: its lines commented out, the others as they were; it is no
	// member any more, its address never handed out again.
	out := serverCommentOut(lines, testPhoneKey, "2026-11-17")
	for _, want := range []string{"# removed 2026-11-17: # phone (lmice server members add, 2026-11-16)", "# removed 2026-11-17: [Peer]", "# removed 2026-11-17: AllowedIPs = 10.78.0.4/32", "\n# laptop (admin, lmice server members add, 2026-11-16)\n[Peer]\nPublicKey = " + testLaptopKey, "\n# desk (admin"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	h = parseHubConf(strings.Split(strings.TrimSuffix(out, "\n"), "\n"))
	if _, ok := h.member("phone"); ok || len(h.members) != 2 || !strings.Contains(strings.Join(h.removed, ","), "10.78.0.4") {
		t.Errorf("after remove: %+v", h)
	}
	if a, _ := h.nextFree(); a != "10.78.0.6" {
		t.Errorf("next after remove: %s", a)
	}
	// A removed or unknown member cannot be removed again: nothing holds its
	// key, so the file stays as it was.
	if again := serverCommentOut(strings.Split(strings.TrimSuffix(out, "\n"), "\n"), testPhoneKey, "2026-11-18"); again != out {
		t.Errorf("a second remove changed the file:\n%s", again)
	}
	// A name or key that is a member already is refused; a removed name is a
	// new member's to take.
	if _, err := serverMemberPlan(h, "laptop", testPhoneKey); err == nil || !strings.Contains(err.Error(), "member already") {
		t.Errorf("same name: %v", err)
	}
	if _, err := serverMemberPlan(h, "other", testLaptopKey); err == nil || !strings.Contains(err.Error(), "as laptop") {
		t.Errorf("same key: %v", err)
	}
	if a, err := serverMemberPlan(h, "phone", testPhoneKey); err != nil || a != "10.78.0.6" {
		t.Errorf("a removed name again: %s %v", a, err)
	}
}

func TestServerHubLiveAndFull(t *testing.T) {
	h := parseHubConf(testHubConf)
	h.withLive([]string{testLaptopKey + "|198.51.100.4:50115|10.78.0.2/32|1000|2048|4096", testPhoneKey + "|(none)|10.78.0.4/32|0|0|0"}, 1060)
	if m := h.members[0]; m.SeenSecondsAgo == nil || *m.SeenSecondsAgo != 60 || m.From != "198.51.100.4" || m.ReceivedBytes != 2048 || m.LastHandshake != "1970-01-01T00:16:40Z" {
		t.Errorf("laptop: %+v", m)
	}
	if m := h.members[1]; m.SeenSecondsAgo != nil || m.From != "" {
		t.Errorf("phone: %+v", m)
	}
	// A /30 has two addresses: the hub's and one member's.
	small := parseHubConf([]string{"[Interface]", "Address = 10.9.0.1/30", "ListenPort = 1"})
	if a, err := small.nextFree(); a != "10.9.0.2" || err != nil {
		t.Errorf("/30: %s %v", a, err)
	}
	small = parseHubConf([]string{"[Interface]", "Address = 10.9.0.1/30", "# x (lmice server members add, 2026-11-16)", "[Peer]", "AllowedIPs = 10.9.0.2/32"})
	if _, err := small.nextFree(); err == nil {
		t.Error("a full /30 gave an address")
	}
	h.publicAddr = "203.0.113.7"
	if ep, _ := h.endpoint(""); ep != "203.0.113.7:51820" {
		t.Errorf("endpoint: %s", ep)
	}
	if ep, _ := h.endpoint("vpn.example.com"); ep != "vpn.example.com:51820" {
		t.Errorf("endpoint: %s", ep)
	}
	h.publicAddr = ""
	if _, err := h.endpoint(""); err == nil || !strings.Contains(err.Error(), "--endpoint") {
		t.Errorf("no address: %v", err)
	}
	h.publicKey = testHubKey
	paste := serverMemberPaste(h, "person", "10.78.0.5", "203.0.113.7:51820")
	for _, want := range []string{"Address = 10.78.0.5/32", "PublicKey = " + testHubKey, "Endpoint = 203.0.113.7:51820", "AllowedIPs = 10.78.0.1/32"} {
		if !strings.Contains(paste, want) {
			t.Errorf("paste lacks %q:\n%s", want, paste)
		}
	}
	// It goes under the app's own [Interface] and PrivateKey lines: the
	// tunnel then has one of each, and every line is one WireGuard takes.
	tunnel := "[Interface]\nPrivateKey = " + testHubKey + "\n" + paste
	if strings.Count(tunnel, "[Interface]") != 1 || strings.Count(tunnel, "PrivateKey") != 1 {
		t.Errorf("the tunnel with the paste:\n%s", tunnel)
	}
	for _, line := range strings.Split(tunnel, "\n") {
		k, _, _ := strings.Cut(line, " = ")
		switch k {
		case "", "[Interface]", "[Peer]", "PrivateKey", "Address", "PublicKey", "Endpoint", "AllowedIPs", "PersistentKeepalive":
		default:
			t.Errorf("a line WireGuard does not take: %q", line)
		}
	}
}

// A head reads the members without root, from a list with no connection
// times: no member reads as never connected then, and the text says how
// to see them (not five connected members, each "never connected").
func TestHeadMembersSayTheirConnectionsAreUnread(t *testing.T) {
	r := ServerMembersReport{Device: "head", Private: "lmice0", Hub: "10.78.0.1/24", Port: 51820, Members: []ServerMember{{Name: "north", Address: "10.78.0.3", Role: "site"}}}
	if got := textServerMembers(r); !strings.Contains(got, "never connected") {
		t.Fatalf("with root, no handshake is never connected:\n%s", got)
	}
	r.HandshakesUnread = "read without root from /etc/linuxmice/lmice0.members"
	got := textServerMembers(r)
	if strings.Contains(got, "never connected") || !strings.Contains(got, "last connection not read here") || !strings.Contains(got, "connections: read without root") {
		t.Fatalf("without root:\n%s", got)
	}
}

func TestServerMembersArgsRefuse(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"add"}, "needs the member's name"},
		{[]string{"add", "a;b", "--key", testHubKey}, "a member's name"},
		{[]string{"add", "-x"}, "needs the member's name"},
		{[]string{"add", "laptop"}, "one of them"},
		{[]string{"add", "laptop", "--key", testHubKey, "--phone"}, "one of them"},
		{[]string{"add", "laptop", "--key", strings.TrimSuffix(testHubKey, "=")}, "44 characters"},
		{[]string{"add", "laptop", "--key", "!" + testHubKey[1:]}, "44 characters"},
		{[]string{"add", "laptop", "--key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}, "44 characters"},
		{[]string{"add", "laptop", "--key", testHubKey, "--endpoint", "a.example:51820"}, "without a port"},
		{[]string{"add", "laptop", "--key", testHubKey, "--endpoint", "$(reboot)"}, "without a port"},
		{[]string{"remove", "laptop", "--admin"}, "add's"},
		{[]string{"list", "--key", testHubKey}, "add's"},
		{[]string{"add", "laptop", "--phone", "--private", "tailscale0"}, "not Tailscale's"},
		{[]string{"rename", "laptop"}, "unexpected"},
	} {
		if _, err := parseServerMembersArgs(c.args); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, err, c.want)
		}
	}
	a, err := parseServerMembersArgs([]string{"add", "work-laptop", "--key", testHubKey, "--admin", "--endpoint", "203.0.113.7"})
	if err != nil || a.verb != "add" || a.name != "work-laptop" || !a.admin || a.private != "lmice0" || a.endpoint != "203.0.113.7" {
		t.Errorf("%+v %v", a, err)
	}
	if a, err := parseServerMembersArgs(nil); err != nil || a.verb != "list" {
		t.Errorf("%+v %v", a, err)
	}
}

// The facts of a hub that has an admin member and a member, read by the
// script's check over lmice0 from the admin's address.
func testHubFacts(extra ...string) serverFacts {
	lines := []string{
		"as=ops", "uid=1000", "root=yes", "apt=yes",
		"ssh_via=10.78.0.1", "ssh_from=10.78.0.2",
		"private=lmice0|10.78.0.1 ", "public_if=eth0 ",
		"ufw=inactive", "ufw_default=deny",
		"upgrades=on", "upgrades_security=yes",
		"wg_tools=yes", "wg_unit=enabled", "wg_file=yes", "wg_up=yes", "wg_pub=" + testHubKey, "now=100", "public_addr=203.0.113.7", "ip_forward=0",
	}
	for _, l := range testHubConf {
		lines = append(lines, "wg_conf="+l)
	}
	return parseServerFacts(strings.Join(append(lines, extra...), "\n"))
}

// testHubDone is testHubFacts with the hub's own iptables rules as the
// firewall step leaves them: written, loaded, and in the PostUp line.
func testHubDone(extra ...string) serverFacts {
	want := serverWGRules("lmice0", testHubFacts(extra...).hub, []string{"eth0"})
	var lines []string
	for _, l := range strings.Split(strings.TrimSuffix(want, "\n"), "\n") {
		lines = append(lines, "wg_rules="+l)
	}
	// The PostUp line lands in the last member's section, which the hub's
	// parser does not mind; extra comes last, so its facts win.
	lines = append(lines, "wg_rules_live="+strconv.Itoa(strings.Count(want, "\n-A ")), "wg_fwd_jump=yes", "wg_out_jump=yes", "conntrack=yes", "wg_conf="+serverWGPostUp)
	return testHubFacts(append(lines, extra...)...)
}

func TestServerWireGuardSteps(t *testing.T) {
	// A fresh server asked for its own network: the wireguard step makes it,
	// the firewall waits for it.
	fresh := parseServerFacts(strings.Replace(freshServerFacts, "private=tailscale0|missing", "private=lmice0|missing", 1))
	steps := serverJudge("vps", fresh, serverSSH{}, serverOpts{network: serverWGNetwork, port: serverWGPort})
	if s := stepOf(t, steps, "wireguard"); s.State != "todo" || !strings.Contains(s.Fix, "10.78.0.1/24 on udp 51820") || !strings.Contains(s.Fix, "never printed") {
		t.Errorf("wireguard: %+v", s)
	}
	if s := stepOf(t, steps, "firewall"); s.State != "blocked" || !strings.Contains(s.Fix, "wireguard step") {
		t.Errorf("firewall: %+v", s)
	}
	// Tailscale, or another interface of someone's: no wireguard step.
	for _, raw := range []string{freshServerFacts, strings.Replace(freshServerFacts, "private=tailscale0|missing", "private=nebula1|10.1.0.2", 1)} {
		for _, s := range serverJudge("vps", parseServerFacts(raw), serverSSH{}, serverOpts{}) {
			if s.Name == "wireguard" {
				t.Errorf("a wireguard step: %+v", s)
			}
		}
	}

	// The hub, no admin member yet: the firewall waits and says the commands.
	noAdmin := testHubFacts()
	noAdmin.hub.members[0].Admin = false
	steps = serverJudge("vps", noAdmin, serverSSH{}, serverOpts{})
	if s := stepOf(t, steps, "wireguard"); s.State != "ok" || !strings.Contains(s.Detail, "2 member(s), 0 admin(s)") {
		t.Errorf("wireguard ok: %+v", s)
	}
	if s := stepOf(t, steps, "firewall"); s.State != "blocked" || !strings.Contains(s.Fix, "lmice server members add NAME --key PUBKEY --admin -d vps -y") || !strings.Contains(s.Fix, "10.78.0.1") {
		t.Errorf("no admin: %+v", s)
	}

	// An admin, lmice in from it over lmice0: the firewall's rules to add.
	f := testHubFacts()
	s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "firewall")
	for _, want := range []string{"let WireGuard in on udp 51820", "let SSH in on lmice0 from 10.78.0.2 (laptop, admin)", "refuse SSH (port 22) to the other members", "let members reach the server's other ports on lmice0", "turn ufw on"} {
		if s.State != "todo" || !strings.Contains(s.Fix, want) {
			t.Errorf("firewall todo lacks %q: %+v", want, s)
		}
	}
	// lmice in from a member that is not admin: it would close itself out.
	f.sshFrom = "10.78.0.4"
	if s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "firewall"); s.State != "blocked" || !strings.Contains(s.Detail, "not from an admin member") {
		t.Errorf("from a member: %+v", s)
	}
	// Over the public address: blocked too.
	f.sshFrom, f.via = "198.51.100.4", "203.0.113.7"
	if s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "firewall"); s.State != "blocked" {
		t.Errorf("public: %+v", s)
	}
	// No admin's tunnel ever reached the hub (a provider's firewall dropping
	// udp 51820, say): the fix names the causes.
	never := f
	never.hub.members = slices.Clone(f.hub.members)
	for i := range never.hub.members {
		never.hub.members[i].LastHandshake = ""
	}
	if s := stepOf(t, serverJudge("vps", never, serverSSH{}, serverOpts{}), "firewall"); s.State != "blocked" || !strings.Contains(s.Fix, "never connected") || !strings.Contains(s.Fix, "must let udp 51820 in") {
		t.Errorf("never connected: %+v", s)
	}
	seen := f
	seen.hub.members = slices.Clone(f.hub.members)
	for i := range seen.hub.members {
		seen.hub.members[i].LastHandshake = "2026-11-20T00:00:00Z"
	}
	if s := stepOf(t, serverJudge("vps", seen, serverSSH{}, serverOpts{}), "firewall"); strings.Contains(s.Fix, "never connected") {
		t.Errorf("an admin that connected: %+v", s)
	}

	// --port or --network asked of a hub that runs: setup changes neither,
	// and says so (never --port 443 silently passed over).
	hub := testHubFacts()
	if s := wgStep(hub, serverOpts{wg: true, port: 443, portAsked: true, network: serverWGNetwork}); s.State != "warn" || !strings.Contains(s.Detail, "--port 443 (it listens on udp 51820)") || !strings.Contains(s.Fix, "another port by hand: ListenPort") || strings.Contains(s.Detail, "--network") {
		t.Errorf("--port on a running hub: %+v", s)
	}
	if s := wgStep(hub, serverOpts{wg: true, port: serverWGPort, network: "10.99.0.0/24", networkAsked: true}); s.State != "warn" || !strings.Contains(s.Detail, "--network 10.99.0.0/24 (it is 10.78.0.0/24)") || strings.Contains(s.Detail, "--port") {
		t.Errorf("--network on a running hub: %+v", s)
	}
	if s := wgStep(hub, serverOpts{wg: true, port: 51820, portAsked: true, network: serverWGNetwork}); s.State != "ok" {
		t.Errorf("the port it has: %+v", s)
	}

	// Done in the order setup adds them: ok.
	done := []string{
		"ufw=active",
		"ufw_rule=ufw allow in on lmice0 from 10.78.0.2 to any port 22 proto tcp comment 'lmice: SSH for an admin member'",
		"ufw_rule=ufw allow 51820/udp comment 'lmice: WireGuard'",
		"ufw_rule=ufw deny in on lmice0 to any port 22 proto tcp comment 'lmice: no SSH for members that are not admins'",
		"ufw_rule=ufw allow in on lmice0 comment 'lmice: members reach the server'",
	}
	// Without the hub's own iptables rules: still to do.
	if s := stepOf(t, serverJudge("vps", testHubFacts(done...), serverSSH{}, serverOpts{}), "firewall"); s.State != "todo" || !strings.Contains(s.Fix, "write /etc/wireguard/lmice0.rules") || !strings.Contains(s.Fix, "PostUp") {
		t.Errorf("no iptables rules: %+v", s)
	}
	// With them: done, and a warning while one admin member is the only
	// way in.
	if s := stepOf(t, serverJudge("vps", testHubDone(done...), serverSSH{}, serverOpts{}), "firewall"); s.State != "warn" || !strings.Contains(s.Detail, "SSH from admin members only (10.78.0.2)") || !strings.Contains(s.Detail, "one admin member only (laptop)") || !strings.Contains(s.Fix, "--admin -d vps -y adds a second") {
		t.Errorf("done: %+v", s)
	}
	two := testHubDone(done...)
	two.hub.members[1].Admin = true
	two.ufwRules = append([]string{"ufw allow in on lmice0 from 10.78.0.4 to any port 22 proto tcp"}, two.ufwRules...)
	if s := stepOf(t, serverJudge("vps", two, serverSSH{}, serverOpts{}), "firewall"); s.State != "ok" || !strings.Contains(s.Detail, "10.78.0.2, 10.78.0.4") {
		t.Errorf("two admins: %+v", s)
	}
	// Loaded no longer (a flush), or Docker running without lmice-docker in
	// its path: to do again.
	g := testHubDone(append(append([]string{}, done...), "wg_rules_live=0")...)
	if s := stepOf(t, serverJudge("vps", g, serverSSH{}, serverOpts{}), "firewall"); s.State != "todo" || !strings.Contains(s.Fix, "load /etc/wireguard/lmice0.rules now") {
		t.Errorf("not loaded: %+v", s)
	}
	g = testHubDone(append(append([]string{}, done...), "docker=active", "docker_user=chain")...)
	if s := stepOf(t, serverJudge("vps", g, serverSSH{}, serverOpts{}), "firewall"); s.State != "todo" || !strings.Contains(s.Fix, "lmice-docker") {
		t.Errorf("docker: %+v", s)
	}
	// ufw for IPv4 only: blocked, since SSH stays open on IPv6.
	g = testHubDone(append(append([]string{}, done...), "ufw_ipv6=no")...)
	if s := stepOf(t, serverJudge("vps", g, serverSSH{}, serverOpts{}), "firewall"); s.State != "blocked" || !strings.Contains(s.Fix, "IPV6=yes") {
		t.Errorf("IPV6=no: %+v", s)
	}
	// Orders ufw would keep but that open SSH to every member: blocked.
	for name, rules := range map[string][]string{
		"members first": {done[1], done[2], done[4], done[3]},
		"admin last":    {done[2], done[3], done[4], done[1]},
		"SSH for all":   {done[1], done[2], "ufw_rule=ufw allow in on lmice0 to any port 22 proto tcp", done[3], done[4]},
	} {
		if s := stepOf(t, serverJudge("vps", testHubFacts(append([]string{"ufw=active"}, rules...)...), serverSSH{}, serverOpts{}), "firewall"); s.State != "blocked" || !strings.Contains(s.Fix, "by hand") {
			t.Errorf("%s: %+v", name, s)
		}
	}
	// Forwarding on (Docker's) without ufw refusing routed traffic: a warning.
	f = testHubFacts("ip_forward=1", "ufw_routed=allow")
	if s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "wireguard"); s.State != "warn" || !strings.Contains(s.Fix, "deny routed") {
		t.Errorf("forwarding: %+v", s)
	}
	f = testHubFacts("ip_forward=1", "ufw_routed=deny")
	if s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "wireguard"); s.State != "ok" {
		t.Errorf("forwarding refused by ufw: %+v", s)
	}
	// Its file but not started at boot.
	f = testHubFacts("wg_unit=disabled")
	if s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "wireguard"); s.State != "todo" || !strings.Contains(s.Fix, "wg-quick@lmice0") {
		t.Errorf("not at boot: %+v", s)
	}
}

func TestServerRemoveKeepsAWayIn(t *testing.T) {
	f := testHubFacts("ufw_rule=ufw deny in on lmice0 to any port 22 proto tcp")
	laptop, _ := f.hub.member("laptop")
	phone, _ := f.hub.member("phone")
	// lmice comes in from the laptop: never removed from here.
	if err := serverRemoveGuard(f, laptop); err == nil || !strings.Contains(err.Error(), "reaches the server through laptop") {
		t.Errorf("own: %v", err)
	}
	// From the console: the last admin while only admins reach SSH.
	f.sshFrom = ""
	if err := serverRemoveGuard(f, laptop); err == nil || !strings.Contains(err.Error(), "last admin") {
		t.Errorf("last admin: %v", err)
	}
	if err := serverRemoveGuard(f, phone); err != nil {
		t.Errorf("a member: %v", err)
	}
	// Before the firewall step the last admin may go.
	g := testHubFacts()
	g.sshFrom = ""
	if err := serverRemoveGuard(g, laptop); err != nil {
		t.Errorf("no firewall yet: %v", err)
	}
}

func TestServerWireGuardTweak(t *testing.T) {
	done, failed := serverApplied("vps", "installed=wireguard-tools\nwrote=/etc/wireguard/lmice0.key\nwrote=/etc/wireguard/lmice0.conf\nunit=wg-quick@lmice0\nwg=lmice0 10.78.0.1/24 udp 51820\ndone=wireguard\n", "lmice0", func(s string) string { return s })
	if len(failed) != 0 || len(done) != 1 || !strings.Contains(done[0], "wireguard-hub") {
		t.Errorf("done %q failed %q", done, failed)
	}
	tw := serverTweak("wireguard", "lmice0", []string{"wrote=/etc/wireguard/lmice0.conf"}, nil, []string{"lmice0 10.78.0.1/24 udp 51820"})
	if tw.Name != "wireguard-hub" || !strings.Contains(tw.What, "10.78.0.1/24 udp 51820") || len(tw.Paths) != 2 {
		t.Errorf("%+v", tw)
	}
	tw = serverTweak("firewall", "lmice0", nil, nil, []string{"allow 51820/udp", "allow in on lmice0 from 10.78.0.2 to any port 22 proto tcp"})
	if !strings.Contains(tw.What, "SSH from admin members only") {
		t.Errorf("%+v", tw)
	}
}

// The script parses with each member mode's settings above it.
func TestServerMemberScriptsParse(t *testing.T) {
	needsPOSIXShell(t)
	for _, mode := range []string{"members", "member-add", "member-phone", "member-remove", "member-move"} {
		script := serverVars(mode, "lmice0", "", "2026-11-16", nil, "MEMBER=laptop", "ADDR=10.78.0.2", "KEY="+shellQuote(testHubKey), "BLOCK=eA==", "ADMINFLAG=yes", "CONF=eA==", "SUM=x") + serverSetupScript
		if out, err := exec.Command("sh", "-n", "-c", script).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", mode, err, out)
		}
	}
}

// A site: a device at a company's location with its network behind it.
// People's tunnels carry the hub and the sites; a site's the whole network;
// the firewall forwards people to sites only, and a site starts nothing.
func TestServerSites(t *testing.T) {
	siteKey := "Q2l0ZVNpdGVTaXRlU2l0ZVNpdGVTaXRlU2l0ZVNpdGU="
	if !validWGKey(siteKey) {
		t.Fatal("test key")
	}
	block := serverMemberBlock("office", "site", "", siteKey, "10.78.0.5", "192.168.10.0/24", "2026-11-16")
	lines := append(append([]string{}, testHubConf...), strings.Split(strings.TrimSuffix(block, "\n"), "\n")...)
	h := parseHubConf(lines)
	h.publicKey = testHubKey
	office, ok := h.member("office")
	if !ok || office.Role != "site" || office.Admin || office.Address != "10.78.0.5" || office.LAN != "192.168.10.0/24" {
		t.Fatalf("office: %+v", office)
	}
	// A person's tunnel carries the site's network, not the site's own
	// address (its SSH, the admins' alone).
	if got := h.allowedFor(ServerMember{Role: "person"}); got != "10.78.0.1/32, 192.168.10.0/24" {
		t.Errorf("people's AllowedIPs: %s", got)
	}
	if p := serverMemberPaste(h, "person", "10.78.0.6", "203.0.113.7:51820"); !strings.Contains(p, "AllowedIPs = 10.78.0.1/32, 192.168.10.0/24\n") {
		t.Errorf("person paste:\n%s", p)
	}
	if p := serverMemberPaste(h, "site", "10.78.0.6", "203.0.113.7:51820"); !strings.Contains(p, "AllowedIPs = 10.78.0.0/24") {
		t.Errorf("site paste:\n%s", p)
	}
	laptop, _ := h.member("laptop")
	if r := strings.Join(laptop.Reaches, "; "); !strings.Contains(r, "SSH") || !strings.Contains(r, "office (10.78.0.5, 192.168.10.0/24)") {
		t.Errorf("laptop reaches: %s", r)
	}
	if r := strings.Join(office.Reaches, "; "); !strings.HasPrefix(r, "nothing") {
		t.Errorf("office reaches: %s", r)
	}
	// --lan: never the WireGuard network, another site's, or not IPv4.
	for lan, want := range map[string]string{"10.78.0.0/16": "overlaps the WireGuard network", "192.168.10.128/25": "overlaps office's", "fd00::/64": "IPv4", "0.0.0.0/0": "not a private network", "8.8.8.0/24": "not a private network", "172.32.0.0/16": "not a private network"} {
		if _, err := serverLAN(h, lan); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("--lan %s: %v, want %q", lan, err, want)
		}
	}
	if l, err := serverLAN(h, "192.168.20.9/24"); err != nil || l != "192.168.20.0/24" {
		t.Errorf("--lan: %s %v", l, err)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"add", "office", "--key", siteKey, "--site", "--admin"}, "one of them"},
		{[]string{"add", "office", "--phone", "--site"}, "makes its own key"},
		{[]string{"add", "office", "--key", siteKey, "--lan", "192.168.10.0/24"}, "a site's network"},
		{[]string{"add", "office", "--key", siteKey, "--site", "--lan", "192.168.10.0/24;x"}, "IPv4 network"},
	} {
		if _, err := parseServerMembersArgs(c.args); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, err, c.want)
		}
	}

	// The firewall with a site: forwarding and its rules to add, then ok in
	// the order setup adds them, blocked when a route to a site comes first.
	var conf []string
	for _, l := range lines {
		conf = append(conf, "wg_conf="+l)
	}
	base := []string{
		"ufw=active",
		"ufw_rule=ufw allow in on lmice0 from 10.78.0.2 comment " + serverServicesComment,
		"ufw_rule=ufw deny in on lmice0 from 10.78.0.0/24 comment " + serverRefusalComment,
		"ufw_rule=ufw deny in on lmice0 from 10.78.0.5",
		"ufw_rule=ufw deny in on lmice0 from 192.168.10.0/24",
		"ufw_rule=ufw route deny in on lmice0 out on lmice0 from 10.78.0.5",
		"ufw_rule=ufw route deny in on lmice0 out on lmice0 from 192.168.10.0/24",
		"ufw_rule=ufw allow in on lmice0 from 10.78.0.2 to any port 22 proto tcp",
		"ufw_rule=ufw allow 51820/udp",
		"ufw_rule=ufw deny in on lmice0 to any port 22 proto tcp",
		"ufw_rule=ufw route allow in on lmice0 out on lmice0 from 10.78.0.2 to 10.78.0.5",
		"ufw_rule=ufw route allow in on lmice0 out on lmice0 to 192.168.10.0/24",
	}
	// testHubFacts reads testHubConf first; the office's lines follow.
	f := testHubFacts(conf[len(testHubConf):]...)
	s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "firewall")
	for _, want := range []string{"turn IP forwarding on", "refuse routed traffic", "refuse connections from the site 10.78.0.5 through the hub", "let people reach the site 192.168.10.0/24"} {
		if s.State != "todo" || !strings.Contains(s.Fix, want) {
			t.Errorf("site todo lacks %q: %+v", want, s)
		}
	}
	done := append(append(append([]string{}, conf[len(testHubConf):]...), base...), "ip_forward=1", "ufw_routed=deny")
	f = testHubDone(done...)
	if s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "firewall"); s.State != "warn" || !strings.Contains(s.Detail, "one admin member only") {
		t.Errorf("site done: %+v", s)
	}
	if s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "wireguard"); s.State != "ok" || !strings.Contains(s.Detail, "1 site(s)") {
		t.Errorf("wireguard with a site: %+v", s)
	}
	// Removing the site takes its refusals and routes; the laptop its SSH,
	// its rule to the server's own ports and its route to the site's address.
	if got := strings.Join(f.memberRules(laptop), "|"); got != "allow in on lmice0 from 10.78.0.2|allow in on lmice0 from 10.78.0.2 to any port 22 proto tcp|route allow in on lmice0 out on lmice0 from 10.78.0.2 to 10.78.0.5" {
		t.Errorf("laptop's rules: %s", got)
	}
	rules := f.memberRules(office)
	if len(rules) != 6 {
		t.Errorf("office's rules: %q", rules)
	}
	for _, r := range rules {
		if !serverMemberRule.MatchString(r) {
			t.Errorf("not handed to ufw: %s", r)
		}
	}
	bad := append([]string{}, base...)
	bad[5], bad[11] = bad[11], bad[5]
	f = testHubFacts(append(append(append([]string{}, conf[len(testHubConf):]...), bad...), "ip_forward=1", "ufw_routed=deny")...)
	if s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "firewall"); s.State != "blocked" {
		t.Errorf("route before refusal: %+v", s)
	}
}

// The rules that let SSH in on the hub, judged by place: one for
// members' sources before the refusal opens SSH to
// them; after it, it never applies and blocks nothing.
func TestServerWireGuardSSHByPlace(t *testing.T) {
	for line, want := range map[string]ufwRule{
		"ufw allow 22/tcp":  {action: "allow", from: "any", port: "22", proto: "tcp"},
		"ufw allow OpenSSH": {action: "allow", from: "any", port: "OpenSSH"},
		"ufw limit in on lmice0 from 10.78.0.0/24 to any port 22 proto tcp":     {action: "limit", iface: "lmice0", from: "10.78.0.0/24", port: "22", proto: "tcp"},
		"ufw allow from 10.78.0.0/24 comment 'x'":                               {action: "allow", from: "10.78.0.0/24"},
		"ufw route allow in on lmice0 out on lmice0 to 10.78.0.5":               {action: "allow", iface: "lmice0", from: "any", route: true, out: true},
		"ufw allow in on lmice0 to any app OpenSSH":                             {action: "allow", iface: "lmice0", from: "any", port: "OpenSSH"},
		"ufw allow out on eth0 to any port 22 proto tcp":                        {action: "allow", from: "any", port: "22", proto: "tcp", out: true},
		"ufw deny in on lmice0 from 192.168.10.0/24":                            {action: "deny", iface: "lmice0", from: "192.168.10.0/24"},
		"ufw allow in on lmice0 from 10.78.0.2 to any port 2200:2300 proto tcp": {action: "allow", iface: "lmice0", from: "10.78.0.2", port: "2200:2300", proto: "tcp"},
	} {
		if got, ok := parseUFWRule(line); !ok || got != want {
			t.Errorf("%s: %+v, want %+v", line, got, want)
		}
	}
	admin := "ufw_rule=ufw allow in on lmice0 from 10.78.0.2 to any port 22 proto tcp"
	wg := "ufw_rule=ufw allow 51820/udp"
	deny := "ufw_rule=ufw deny in on lmice0 to any port 22 proto tcp"
	members := "ufw_rule=ufw allow in on lmice0"
	judge := func(rules ...string) ServerStep {
		return stepOf(t, serverJudge("vps", testHubDone(append([]string{"ufw=active"}, rules...)...), serverSSH{}, serverOpts{}), "firewall")
	}
	// Before the refusal, a rule for the WireGuard network, any source, a
	// member that is not admin, or every port: blocked.
	for _, rule := range []string{
		"ufw_rule=ufw allow from 10.78.0.0/24 to any port 22 proto tcp",
		"ufw_rule=ufw allow in on lmice0 from 10.78.0.4 to any port 22 proto tcp",
		"ufw_rule=ufw allow from 10.78.0.0/16",
		"ufw_rule=ufw allow in on lmice0 to any port 22 proto tcp",
	} {
		if s := judge(admin, wg, rule, deny, members); s.State != "blocked" || !strings.Contains(s.Detail, "lets members that are not admins reach SSH") {
			t.Errorf("%s before: %+v", rule, s)
		}
		// After the refusal: never applied, so named, not blocked.
		if s := judge(admin, wg, deny, members, rule); s.State == "blocked" || !strings.Contains(s.Detail, "never applied: "+strings.TrimPrefix(rule, "ufw_rule=ufw ")) {
			t.Errorf("%s after: %+v", rule, s)
		}
	}
	// A source that cannot come in on lmice0, another interface, or another
	// port: not blocked, not a note.
	for _, rule := range []string{
		"ufw_rule=ufw allow from 192.168.99.0/24 to any port 22 proto tcp",
		"ufw_rule=ufw allow in on eth1 to any port 22 proto tcp",
		"ufw_rule=ufw allow in on lmice0 to any port 443 proto tcp",
	} {
		if s := judge(admin, wg, rule, deny, members); s.State == "blocked" || strings.Contains(s.Detail, "never applied") {
			t.Errorf("%s: %+v", rule, s)
		}
	}
	// SSH from anywhere that setup removes: setup's to remove, not blocked.
	if s := judge("ufw_rule=ufw allow 22/tcp", admin, wg, deny, members); s.State != "todo" || !strings.Contains(s.Fix, "remove ufw allow 22/tcp") {
		t.Errorf("public SSH: %+v", s)
	}
}

// The hub's own iptables rules: forwarded ICMP to the sites only, Docker's
// published ports never from a site or the public interface, no container
// to a site, and the hub's own new connections to a site only root's and
// the head's (an empty lmice-out without sites).
func TestServerWireGuardRules(t *testing.T) {
	h := parseHubConf(testHubConf)
	want := "*filter\n:lmice-forward - [0:0]\n:lmice-docker - [0:0]\n:lmice-out - [0:0]\n" +
		"-A lmice-forward -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n-A lmice-forward -j DROP\n" +
		"-A lmice-docker -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n-A lmice-docker -i eth0 -j DROP\nCOMMIT\n"
	if got := serverWGRules("lmice0", h, []string{"eth0", "eth0", "lmice0", "bad;if"}); !strings.HasSuffix(got, want) {
		t.Errorf("no sites:\n%s", got)
	}
	site := serverMemberBlock("office", "site", "", "Q2l0ZVNpdGVTaXRlU2l0ZVNpdGVTaXRlU2l0ZVNpdGU=", "10.78.0.5", "192.168.10.0/24", "2026-11-16")
	h = parseHubConf(append(append([]string{}, testHubConf...), strings.Split(strings.TrimSuffix(site, "\n"), "\n")...))
	got := serverWGRules("lmice0", h, []string{"eth0"})
	for _, w := range []string{
		"-A lmice-forward -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n-A lmice-forward -s 10.78.0.5/32 -j DROP\n-A lmice-forward -s 192.168.10.0/24 -j DROP\n-A lmice-forward -o lmice0 -s 10.78.0.2/32 -d 10.78.0.5/32 -j RETURN\n-A lmice-forward -o lmice0 -d 192.168.10.0/24 -j RETURN\n-A lmice-forward -j DROP\n",
		"-A lmice-docker -i lmice0 -s 10.78.0.5/32 -j DROP\n-A lmice-docker -i lmice0 -s 192.168.10.0/24 -j DROP\n-A lmice-docker ! -i lmice0 -o lmice0 -d 10.78.0.5/32 -j DROP\n-A lmice-docker ! -i lmice0 -o lmice0 -d 192.168.10.0/24 -j DROP\n-A lmice-docker -i eth0 -j DROP\n",
		// The hub answers no site's ping (ufw's before.rules lets the ping
		// in): the reply is dropped before replies pass. Without a head
		// nothing on the hub, root included, starts a connection to a site.
		"-A lmice-out -d 10.78.0.5/32 -p icmp --icmp-type echo-reply -j DROP\n-A lmice-out -d 192.168.10.0/24 -p icmp --icmp-type echo-reply -j DROP\n" +
			"-A lmice-out -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n-A lmice-out -d 10.78.0.5/32 -j DROP\n-A lmice-out -d 192.168.10.0/24 -j DROP\nCOMMIT\n",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("lacks\n%s\nin\n%s", w, got)
		}
	}
	// The fleet's head alone, to each site's own SSH (where it reads the
	// site as lmice-reader), never its network; root never; a name that is
	// not an account's never.
	h.head = "head-ops"
	if got := serverWGRules("lmice0", h, []string{"eth0"}); !strings.Contains(got, "-A lmice-out -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n-A lmice-out -d 10.78.0.5/32 -p tcp -m tcp --dport 22 -m owner --uid-owner head-ops -j RETURN\n-A lmice-out -d 10.78.0.5/32 -j DROP\n-A lmice-out -d 192.168.10.0/24 -j DROP\nCOMMIT\n") || strings.Contains(got, "--uid-owner 0") || strings.Contains(got, "-d 192.168.10.0/24 -p tcp") {
		t.Errorf("head:\n%s", got)
	}
	h.head = "x;y"
	if got := serverWGRules("lmice0", h, []string{"eth0"}); strings.Contains(got, "x;y") {
		t.Errorf("bad head:\n%s", got)
	}
	// The check: the head's fact names it only when it is an account name.
	f := testHubDone("wg_head=head-ops")
	if f.hub.head != "head-ops" || parseServerFacts("wg_head=root").hub.head != "" {
		t.Errorf("wg_head: %q", f.hub.head)
	}
	// Not jumped to from OUTPUT: load it now.
	if m := strings.Join(testHubDone("wg_out_jump=no").wgRules(), "; "); !strings.Contains(m, "load /etc/wireguard/lmice0.rules now") {
		t.Errorf("no OUTPUT jump: %s", m)
	}
}

// The PostUp line never takes the tunnel down: wg-quick runs it under set
// -e and deletes the interface when it fails (a container run once
// lost the hub that way), so with every iptables call failing it
// still ends well; an older line for the rules is to be replaced.
func TestServerWireGuardPostUpNeverFails(t *testing.T) {
	bin := t.TempDir()
	for name, body := range map[string]string{"iptables": "exit 1", "iptables-restore": "exit 0", "dockerd": "exit 0"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rules := filepath.Join(t.TempDir(), "lmice0.rules")
	os.WriteFile(rules, []byte("*filter\nCOMMIT\n"), 0o600)
	hook := strings.ReplaceAll(strings.ReplaceAll(strings.TrimPrefix(serverWGPostUp, "PostUp = "), "/etc/wireguard/%i.rules", rules), "%i", "lmice0")
	cmd := exec.Command("bash", "-c", "set -e; eval \"$HOOK\"; echo survived")
	cmd.Env = append(os.Environ(), "PATH="+bin+":/usr/bin:/bin", "HOOK="+hook)
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "survived") {
		t.Errorf("%v %s", err, out)
	}
	f := testHubDone()
	f.hub.lines = append(slices.Clone(testHubConf), "PostUp = test ! -f /etc/wireguard/%i.rules || iptables-restore -n /etc/wireguard/%i.rules # lmice-forward")
	if m := strings.Join(f.wgRules(), "; "); !strings.Contains(m, "at every start of lmice0") {
		t.Errorf("an older PostUp line: %s", m)
	}
}

// --lan and --network: private ranges only, never one of the server's own
// networks (its addresses, its routes, Docker's).
func TestServerNetworksPrivateAndFree(t *testing.T) {
	f := testHubFacts("net4=203.0.113.7/32|eth0", "net4=172.31.1.1|eth0", "net4=172.17.0.0/16|docker0", "net4=10.0.0.0/24|ens10")
	for lan, want := range map[string]string{"172.17.5.0/24": "server's own network 172.17.0.0/16 (on docker0)", "10.0.0.128/25": "on ens10", "172.31.1.0/24": "172.31.1.1/32 (on eth0)", "203.0.113.0/24": "not a private network", "100.64.10.0/24": "Tailscale"} {
		if _, err := serverLAN(f.hub, lan); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("--lan %s: %v, want %q", lan, err, want)
		}
	}
	for _, lan := range []string{"192.168.1.0/24", "172.16.0.0/16"} {
		if _, err := serverLAN(f.hub, lan); err != nil {
			t.Errorf("--lan %s: %v", lan, err)
		}
	}
	for _, n := range []string{"203.0.113.0/24", "8.0.0.0/16"} {
		if _, err := serverArgs([]string{"--network", n}, true); err == nil || !strings.Contains(err.Error(), "private IPv4 network") {
			t.Errorf("--network %s: %v", n, err)
		}
	}
	// A fresh hub's network on one the server has: blocked.
	fresh := parseServerFacts(strings.Replace(freshServerFacts, "private=tailscale0|missing", "private=lmice0|missing", 1) + "\nnet4=10.78.0.0/16|ens10")
	if s := stepOf(t, serverJudge("vps", fresh, serverSSH{}, serverOpts{network: serverWGNetwork, port: serverWGPort}), "wireguard"); s.State != "blocked" || !strings.Contains(s.Detail, "10.78.0.0/16 (on ens10)") {
		t.Errorf("network overlap: %+v", s)
	}
	// A --private that is not here and not lmice0: no WireGuard step (its
	// port never opens) unless --network or --port asked for one.
	other := parseServerFacts(strings.Replace(freshServerFacts, "private=tailscale0|missing", "private=wgtypo|missing", 1))
	for _, s := range serverJudge("vps", other, serverSSH{}, serverOpts{}) {
		if s.Name == "wireguard" {
			t.Errorf("a wireguard step for a missing interface: %+v", s)
		}
	}
	if s := stepOf(t, serverJudge("vps", other, serverSSH{}, serverOpts{}), "firewall"); s.State != "blocked" || !strings.Contains(s.Detail, "no wgtypo here") {
		t.Errorf("missing interface: %+v", s)
	}
	other.wgWanted = true
	if s := stepOf(t, serverJudge("vps", other, serverSSH{}, serverOpts{network: serverWGNetwork, port: serverWGPort, wg: true}), "wireguard"); s.State != "todo" {
		t.Errorf("asked for: %+v", s)
	}
	if o, err := serverArgs([]string{"--private", "wg1", "--port", "51821"}, true); err != nil || !o.wg {
		t.Errorf("%+v %v", o, err)
	}
}

// Docker's published ports: every one beyond loopback is a warning, on the
// hub too.
func TestServerDockerPublished(t *testing.T) {
	got := dockerPublished("127.0.0.1:5432->5432/tcp, 0.0.0.0:8080->80/tcp, [::]:8080->80/tcp, :::9000->9000/tcp, 10.78.0.1:3000->3000/tcp, [::1]:6379->6379/tcp, 80/tcp")
	if strings.Join(got, "|") != "0.0.0.0:8080->80/tcp|[::]:8080->80/tcp|:::9000->9000/tcp|10.78.0.1:3000->3000/tcp" {
		t.Errorf("%q", got)
	}
	f := testHubFacts("docker=active", "docker_user=chain", "docker_ports=web|10.78.0.1:3000->3000/tcp", "docker_ports=db|127.0.0.1:5432->5432/tcp")
	var warned []ServerStep
	for _, s := range serverJudge("vps", f, serverSSH{}, serverOpts{}) {
		if s.Name == "docker-ports" {
			warned = append(warned, s)
		}
	}
	if len(warned) != 1 || !strings.Contains(warned[0].Detail, "container web") || !strings.Contains(warned[0].Detail, "every person reaches it") || !strings.Contains(warned[0].Detail, "not yet") {
		t.Errorf("%+v", warned)
	}
}

// A site's refusals and the hub's rules are in before its key goes live, so a
// route that fails after wg set leaves no live key without them (the
// script's member_add, with every root command replaced and logged).
func TestServerMemberAddRefusalsFirst(t *testing.T) {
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
"wg show") echo ` + testHubKey + ` ;;
"awk "*) exit 1 ;;
"tee "*) cat >/dev/null ;;
"cmp "*) exit 1 ;;
"ufw show") echo "ufw allow in on lmice0" ;;
"ip -4") exit 1 ;;
esac
exit 0
`
	os.WriteFile(filepath.Join(bin, "sudo"), []byte(sudo), 0o755)
	vars := serverVars("member-add", "lmice0", "", "2026-11-16", nil,
		"LANS=192.168.50.0/24", "SITEFLAG=yes", "SITE_NETS='10.78.0.9/32 192.168.50.0/24'",
		"WG_RULES="+base64.StdEncoding.EncodeToString([]byte("*filter\nCOMMIT\n")),
		"MEMBER=office", "ADDR=10.78.0.9", "KEY="+testLaptopKey, "PEER_IPS=10.78.0.9/32,192.168.50.0/24",
		"BLOCK="+base64.StdEncoding.EncodeToString([]byte("[Peer]\nPublicKey = @KEY@\n")), "ADMINFLAG=no")
	cmd := exec.Command("sh", "-c", vars+serverSetupScript)
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
	out, _ := cmd.CombinedOutput()
	b, _ := os.ReadFile(log)
	calls := string(b)
	at := func(prefix string) int {
		for i, l := range strings.Split(calls, "\n") {
			if strings.HasPrefix(l, prefix) {
				return i
			}
		}
		t.Fatalf("no %q in:\n%s", prefix, calls)
		return -1
	}
	deny, rules, set, route := at("ufw insert 1 deny in on lmice0 from 192.168.50.0/24"), at("iptables-restore -n"), at("wg set lmice0 peer"), at("ip -4 route replace 192.168.50.0/24")
	if deny >= set || rules >= set || set >= route {
		t.Errorf("order deny %d, rules %d, wg set %d, route %d:\n%s", deny, rules, set, route, calls)
	}
	if !strings.Contains(string(out), "error=its key is in and its refusals hold") {
		t.Errorf("%s", out)
	}
}

// Docker's nftables backend has no DOCKER-USER: the hub's lmice-docker rules
// are not in its path, so the docker step is not handled, however it learnt
// the backend, and the firewall step never claims Docker's ports.
func TestServerDockerNFTables(t *testing.T) {
	conf := func(extra string) string {
		return "docker_json=" + base64.StdEncoding.EncodeToString([]byte(`{"live-restore":true,"log-opts":{"max-size":"10m","max-file":"3"}`+extra+`}`))
	}
	judge := func(facts ...string) (docker, firewall ServerStep, ports string) {
		f := testHubDone(append([]string{"docker=active", "docker_live=true", "docker_user=jump", "docker_ports=web|0.0.0.0:8080->80/tcp"}, facts...)...)
		for _, s := range serverJudge("vps", f, serverSSH{}, serverOpts{}) {
			switch s.Name {
			case "docker":
				docker = s
			case "firewall":
				firewall = s
			case "docker-ports":
				ports = s.Detail
			}
		}
		return docker, firewall, ports
	}
	d, fw, ports := judge(conf(""))
	if d.State != "ok" || strings.Contains(fw.Detail+fw.Fix, "Docker's published ports not") || !strings.Contains(ports, "they do)") || !strings.Contains(ports, "stops answering the internet") {
		t.Errorf("iptables backend: %+v\n%+v\n%s", d, fw, ports)
	}
	for _, facts := range [][]string{
		{conf(`,"firewall-backend":"nftables"`)},
		{conf(""), "docker_fw=nftables"},
		{conf(""), "docker_flag=nftables"},
	} {
		d, fw, ports := judge(facts...)
		if d.State != "warn" || !strings.Contains(d.Detail, "not handled") || !strings.Contains(d.Detail, "no DOCKER-USER chain") {
			t.Errorf("%v: docker %+v", facts, d)
		}
		if strings.Contains(fw.Detail, "lmice-docker)") || strings.Contains(fw.Detail+fw.Fix, "DOCKER-USER)") {
			t.Errorf("%v: firewall %+v", facts, fw)
		}
		if !strings.Contains(ports, "they do not") {
			t.Errorf("%v: ports %s", facts, ports)
		}
	}
	// A plan with a live-restore to add keeps its to do and says it too.
	d, _, _ = judge("docker_json=" + base64.StdEncoding.EncodeToString([]byte(`{"firewall-backend":"nftables"}`)))
	if d.State != "todo" || !strings.Contains(d.Detail, "and not handled") {
		t.Errorf("todo: %+v", d)
	}
}

// A phone's QR code holds its private key: never shown in an agent's shell.
func TestServerPhoneNotInAnAgent(t *testing.T) {
	for _, e := range cli.AgentEnv {
		t.Setenv(e.Name, "")
	}
	if got := cli.AgentShell(); got != "Claude Code" {
		t.Errorf("%q", got)
	}
	err := serverMembersRun(cli.Options{}, []string{"add", "phone", "--phone"}, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "own terminal, outside the agent") {
		t.Errorf("%v", err)
	}
}

// On a full disk no member change and no setup step starts: the hub's file
// was changed there while its .bak came out empty and the members list
// stayed behind.
func TestServerScriptRefusesAFullDisk(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	bin, log := filepath.Join(dir, "bin"), filepath.Join(dir, "log")
	os.Mkdir(bin, 0o755)
	// No space: dd cannot write its MiB.
	os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\n[ \"$1\" = -n ] && shift\necho \"$*\" >> \""+log+"\"\n[ \"$1\" = dd ] && exit 1\nexit 0\n"), 0o755)
	run := func(vars string) (string, string) {
		os.Remove(log)
		cmd := exec.Command("sh", "-c", vars+serverSetupScript)
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
		out, _ := cmd.CombinedOutput()
		b, _ := os.ReadFile(log)
		return string(out), string(b)
	}
	out, calls := run(serverVars("member-add", "lmice0", "", "2026-11-20", nil, "MEMBER=tester", "ADDR=10.78.0.3", "KEY="+testLaptopKey, "BLOCK=eA==", "ADMINFLAG=no", "PEER_IPS=10.78.0.3/32"))
	if !strings.Contains(out, "error=the disk is full (1 MiB could not be written where /etc is): nothing was changed") || strings.Contains(calls, "tee") || strings.Contains(calls, "cp ") {
		t.Fatalf("member-add on a full disk:\n%s\ncalls:\n%s", out, calls)
	}
	out, calls = run(serverVars("apply", "lmice0", "ops", "2026-11-20", []string{"updates", "firewall"}))
	if !strings.Contains(out, "failed=updates|the disk is full") || !strings.Contains(out, "failed=firewall|the disk is full") || strings.Contains(calls, "ufw") {
		t.Fatalf("apply on a full disk:\n%s\ncalls:\n%s", out, calls)
	}
}

// Re-adding a previously removed member name assigns a new address (retired
// addresses are never reused): parseHubConf tracks retired addresses by name,
// the add output/plan warns to update Address = NEW/32 on the client, and
// -o json exposes the assigned address directly.
func TestServerMemberReaddRetiredAddressNoticeAndJSON(t *testing.T) {
	h := parseHubConf(testHubConf)
	if got := h.retiredAddresses("old"); !slices.Equal(got, []string{"10.78.0.3"}) {
		t.Fatalf("retiredAddresses(old) = %v, want [10.78.0.3]", got)
	}
	if got := h.retiredAddresses("laptop"); len(got) != 0 {
		t.Fatalf("retiredAddresses(laptop) = %v, want empty", got)
	}
	// Removing phone and re-parsing records its retired address too.
	after := serverCommentOut(testHubConf, testPhoneKey, "2026-11-17")
	h2 := parseHubConf(strings.Split(strings.TrimSuffix(after, "\n"), "\n"))
	if got := h2.retiredAddresses("phone"); !slices.Equal(got, []string{"10.78.0.4"}) {
		t.Fatalf("retiredAddresses(phone) = %v, want [10.78.0.4]", got)
	}
	// Person and site notices both name the retired and new addresses.
	note := serverRetiredAddressNote("phone", "person", "10.78.0.5", []string{"10.78.0.4"})
	for _, want := range []string{"10.78.0.4", "retired", "10.78.0.5", "Address = 10.78.0.5/32"} {
		if !strings.Contains(note, want) {
			t.Errorf("person note %q lacks %q", note, want)
		}
	}
	siteNote := serverRetiredAddressNote("office", "site", "10.78.0.6", []string{"10.78.0.5"})
	for _, want := range []string{"10.78.0.5", "retired", "--address 10.78.0.6", "Address = 10.78.0.6/32"} {
		if !strings.Contains(siteNote, want) {
			t.Errorf("site note %q lacks %q", siteNote, want)
		}
	}
	if serverRetiredAddressNote("fresh", "person", "10.78.0.5", nil) != "" {
		t.Error("a fresh name got a retired-address note")
	}

	// Dry-run plan (-n) and applied report (JSON) for re-adding "old":
	f := testHubFacts()
	a := serverMembersArgs{verb: "add", name: "old", key: "Q2l0ZVNpdGVTaXRlU2l0ZVNpdGVTaXRlU2l0ZVNpdGU=", private: "lmice0"}
	r := ServerMembersReport{Schema: serverMembersSchema, Device: "vps", Private: "lmice0", Hub: f.hub.address, Port: f.hub.port, PublicKey: f.hub.publicKey, Members: f.hub.members}
	cli.PendingPlan = nil
	if err := serverMemberAdd(cli.Options{DryRun: true, JSON: true}, Machine{ID: "vps"}, "here", f, a, &r, &strings.Builder{}); err != cli.ErrPlanned {
		t.Fatalf("dry run err = %v", err)
	}
	if cli.PendingPlan == nil || !strings.Contains(cli.PendingPlan.Plan, "previous address 10.78.0.3 is retired") || !strings.Contains(cli.PendingPlan.Plan, "Address = 10.78.0.5/32") {
		t.Fatalf("dry-run plan lacks retired notice: %+v", cli.PendingPlan)
	}

	// JSON marshaling of ServerMembersReport exposes top-level address on add
	// and omits it on list.
	added := ServerMembersReport{Schema: serverMembersSchema, Device: "vps", Private: "lmice0", Change: "added", Member: "old", Address: "10.78.0.5", Members: []ServerMember{{Name: "old", Address: "10.78.0.5"}}}
	raw, err := json.Marshal(added)
	var top map[string]any
	if err != nil || json.Unmarshal(raw, &top) != nil || top["address"] != "10.78.0.5" {
		t.Fatalf("added JSON: %s (%v)", raw, err)
	}
	listed := ServerMembersReport{Schema: serverMembersSchema, Device: "vps", Private: "lmice0", Members: []ServerMember{{Name: "old", Address: "10.78.0.5"}}}
	raw, err = json.Marshal(listed)
	top = nil
	if err != nil || json.Unmarshal(raw, &top) != nil {
		t.Fatalf("list JSON: %s (%v)", raw, err)
	}
	for _, field := range []string{"change", "member", "address"} {
		if _, ok := top[field]; ok {
			t.Fatalf("list JSON leaked top-level %q: %s", field, raw)
		}
	}
}

// members psk output clearly distinguishes creating a first PSK from replacing
// an existing one (so -y never hides that an active key stopped working).
func TestServerMemberPSKOutputNamesReplacement(t *testing.T) {
	first := serverMemberPSKOutput("vps", "laptop", "lmice0", testPSK, "In WireGuard", false)
	if !strings.Contains(first, "has a new preshared key") || strings.Contains(first, "replaced") {
		t.Errorf("first PSK output: %s", first)
	}
	rep := serverMemberPSKOutput("vps", "laptop", "lmice0", testPSK, "In WireGuard", true)
	if !strings.Contains(rep, "replaced laptop's existing preshared key") || !strings.Contains(rep, "stopped working at once") {
		t.Errorf("replaced PSK output: %s", rep)
	}
}
