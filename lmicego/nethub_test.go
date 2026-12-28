package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

const (
	netTestKeyA       = "eYqTcM3uhqI02xODXVR2K6tIl1SC69GLr9ALxV5GKnU="
	netTestKeyB       = "YgA6MTT4e+st8161N+0bU8+x2Vc+v1UkJ/v+42jtngw="
	netHubTestPrivate = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	netHubTestPublic  = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
	netTestPsk        = "4jCz9yK3Zp0V1o1m8zX2rWb5HqfGq7mN0Cw6pD1sLtE="
	netTestOtherPsk   = "Qm3nS8tV0xZ2b4D6f8H0j2L4n6P8r0T2v4X6z8B0d2F="
)

func netHubForTest() netHub {
	return netHub{SSH: "hub", Endpoint: "192.0.2.1:51820", PublicKey: "vQ4JhdP2JLyCgFB7vv9r90NkyuCWL03n+gPjt/rG+go=", Address: "10.77.0.1/24", Interface: "lmice0", Operators: []string{"homeserver"}}
}

const netTestStatus = "conf=# LinuxMice's own network\nconf=[Interface]\nconf=Address = 10.77.0.1/24\nconf=\nconf=# homeserver\nconf=[Peer]\nconf=PublicKey = eYqTcM3uhqI02xODXVR2K6tIl1SC69GLr9ALxV5GKnU=\nconf=AllowedIPs = 10.77.0.2/32\nconf=\nconf=# macbox (the Mac)\nconf=[Peer]\nconf=PublicKey = YgA6MTT4e+st8161N+0bU8+x2Vc+v1UkJ/v+42jtngw=\nconf=AllowedIPs = 10.77.0.3/32\nlive=eYqTcM3uhqI02xODXVR2K6tIl1SC69GLr9ALxV5GKnU=|198.51.100.7:50115|10.77.0.2/32|1000\nlive=YgA6MTT4e+st8161N+0bU8+x2Vc+v1UkJ/v+42jtngw=|(none)|10.77.0.3/32|0\nnow=1060\n"

const netTestHubFile = "[Interface]\nAddress = 10.77.0.1/24\nListenPort = 51820\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n\n# homeserver (lmice net add, 2026-10-17)\n[Peer]\nPublicKey = eYqTcM3uhqI02xODXVR2K6tIl1SC69GLr9ALxV5GKnU=\nAllowedIPs = 10.77.0.2/32\n\n# macbox\n[Peer]\nPublicKey = YgA6MTT4e+st8161N+0bU8+x2Vc+v1UkJ/v+42jtngw=\nPresharedKey = Qm3nS8tV0xZ2b4D6f8H0j2L4n6P8r0T2v4X6z8B0d2F=\nAllowedIPs = 10.77.0.3/32\n"

// netTestFleet stands in for the hub (its answers in testdata/net), the
// hub's settings and the fleet: box1 to box3 and a Windows pc1, this
// device box4. It records every script the hub is given.
func netTestFleet(t *testing.T) *[]string {
	t.Helper()
	read := func(name string) string {
		raw, err := os.ReadFile(filepath.Join("testdata", "net", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	status, file := read("hub-answer.txt"), read("hub-file.txt")
	var scripts []string
	oldFile, oldRun, oldDevices, oldFleet, oldToday := netHubFile, netHubRunVar, netFleetDevices, netNewFleet, netToday
	t.Cleanup(func() {
		netHubFile, netHubRunVar, netFleetDevices, netNewFleet, netToday = oldFile, oldRun, oldDevices, oldFleet, oldToday
	})
	netHubFile = func() (string, []byte, bool, error) {
		return "/home/NAME/.config/linuxmice/lmice.toml", []byte("[hub]\nssh = \"hub1\"\nendpoint = \"192.0.2.10:51820\"\npublic_key = \"HUBkeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\naddress = \"10.77.0.1/24\"\noperators = [\"box1\"]\n"), true, nil
	}
	netHubRunVar = func(hub netHub, script string) (string, error) {
		scripts = append(scripts, script)
		switch {
		case strings.Contains(script, " dump |"):
			return status, nil
		case strings.Contains(script, `echo "sum=`):
			return file, nil
		case strings.Contains(script, "echo added=1"):
			return "added=1\n", nil
		case strings.Contains(script, "echo edited=1"):
			return "edited=1\n", nil
		case strings.Contains(script, "ufw route deny"):
			return "rules=2\n", nil
		}
		return "", fmt.Errorf("no answer for %s", script)
	}
	netFleetDevices = func(*toolsFleet) []netDevice {
		return []netDevice{{"box1", false}, {"box2", false}, {"box3", false}, {"pc1", true}}
	}
	netNewFleet = func(string) *toolsFleet { return &toolsFleet{this: "box4", loaded: true} }
	netToday = func() string { return "2026-12-11" }
	return &scripts
}

// lmice net answers as the Linux lmice's Rust part did: the goldens in
// testdata/net are its output for the same hub (hub-answer.txt, its masked
// file hub-file.txt; names, keys and addresses made up), and the scripts
// it sent the hub to add, remove and set the policy.
func TestNetAnswersAsTheRustPartDid(t *testing.T) {
	needsPOSIXShell(t)
	for _, c := range []struct {
		golden, script string
		args           []string
	}{
		{"status.txt", "", nil},
		{"status.json", "", nil},
		{"added.txt", "add-script.txt", []string{"add", "new1", "--key", "NEWkeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}},
		{"added.json", "add-script.txt", []string{"add", "new1", "--key", "NEWkeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}},
		{"already.txt", "", []string{"add", "other", "--key", "BOX1keyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}},
		{"already.json", "", []string{"add", "other", "--key", "BOX1keyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}},
		{"removed.txt", "remove-script.txt", []string{"remove", "box2"}},
		{"removed.json", "remove-script.txt", []string{"remove", "box2"}},
		{"policy.txt", "policy-script.txt", []string{"policy"}},
		{"policy.json", "policy-script.txt", []string{"policy"}},
	} {
		t.Run(c.golden, func(t *testing.T) {
			scripts := netTestFleet(t)
			setTestHome(t, t.TempDir())
			var got strings.Builder
			opts := cli.Options{Rest: c.args, Yes: true, JSON: strings.HasSuffix(c.golden, ".json")}
			if err := netLinux(opts, &got); err != nil {
				t.Fatal(err)
			}
			want, _ := os.ReadFile(filepath.Join("testdata", "net", c.golden))
			if got.String() != string(want) {
				t.Errorf("got:\n%s\nwant:\n%s", got.String(), want)
			}
			if c.script != "" {
				want, _ := os.ReadFile(filepath.Join("testdata", "net", c.script))
				if last := (*scripts)[len(*scripts)-1]; last != string(want) {
					t.Errorf("the hub got:\n%s\nwant:\n%s", last, want)
				}
			}
		})
	}
}

// What the Rust part refused, refused alike, before the hub is asked
// where it refused it first.
func TestNetRefusesAsTheRustPartDid(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"add", "new1", "--key", "NEWkeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "--address", "10.77.0.3"}, "10.77.0.3 is taken"},
		{[]string{"add", "new1", "--key", "NEWkeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "--address", "10.78.0.3"}, "10.78.0.3 is not a member address in 10.77.0.1/24"},
		{[]string{"add", "new1", "--key", "NEWkeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "--address", "10.77.0.1"}, "10.77.0.1 is not a member address in 10.77.0.1/24"},
		{[]string{"add", "new1", "--key", "NEWkeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "--address", "nonsense"}, "not an IPv4 address: invalid IPv4 address syntax"},
		{[]string{"add", "box2", "--key", "NEWkeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}, "box2 is already a member with another key; remove it first (lmice net remove box2)"},
		{[]string{"add", "bad_name", "--key", "NEWkeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}, "the name may hold only letters, digits and dashes"},
		{[]string{"add", "new1", "--key", "short"}, "that is not a WireGuard public key (44 characters of base64)"},
		{[]string{"add", "new1", "--phone"}, "lmice net add --phone shows the phone's private key once, as a QR code, so it runs only in a terminal you are looking at (not through a pipe, -o json or an agent's shell): run it in your own terminal"},
		{[]string{"remove", "nosuch"}, "nosuch is not a member"},
	} {
		netTestFleet(t)
		old := netTerminal
		netTerminal = func() bool { return false }
		err := netLinux(cli.Options{Rest: c.args, DryRun: true}, new(strings.Builder))
		netTerminal = old
		if err == nil || err.Error() != c.want || !errors.As(err, new(bareError)) {
			t.Errorf("%v: %v", c.args, err)
		}
	}
	// A dry run plans and changes nothing; without -y and a terminal it
	// needs approval.
	scripts := netTestFleet(t)
	if err := netLinux(cli.Options{Rest: []string{"remove", "box2"}, DryRun: true}, new(strings.Builder)); err != cli.ErrPlanned {
		t.Fatal(err)
	}
	if err := netLinux(cli.Options{Rest: []string{"policy"}}, new(strings.Builder)); err != cli.ErrNeedsApproval {
		t.Fatal(err)
	}
	for _, s := range *scripts {
		if !strings.Contains(s, " dump |") {
			t.Fatalf("a change went to the hub: %s", s)
		}
	}
	netHubFile = func() (string, []byte, bool, error) { return "/x/net.toml", nil, false, nil }
	if err := netLinux(cli.Options{}, new(strings.Builder)); err == nil || !strings.HasPrefix(err.Error(), "no lmice network here: neither lmice.toml's [net] nor ") {
		t.Fatal(err)
	}
	for text, want := range map[string]string{
		"[hub]\nssh = \"h\"\n": "missing field `endpoint`",
		"[hub]\nssh = \"h\"\nendpoint = \"e\"\npublic_key = \"k\"\naddress = \"10.77.0.1/24\"\n":                                              "hub settings are not valid",
		"[hub]\nssh = \"h;x\"\nendpoint = \"e\"\npublic_key = \"HUBkeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\naddress = \"10.77.0.1/24\"\n": "hub ssh must be a plain SSH alias",
		"[hub]\nssh = \"h\"\nfuture = 1\n": "unknown field `hub.future`",
	} {
		netHubFile = func() (string, []byte, bool, error) { return "/x/net.toml", []byte(text), true, nil }
		if _, err := readNetHub(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", text, err)
		}
	}
}

// net.rs's tests, the same checks.
func TestNetJoinDryRunReadsTheKeyAndInstallsOrWritesNothing(t *testing.T) {
	look := netKeyLookScript("lmice0")
	for _, writes := range []string{"apt-get", "pacman", "dnf", "genkey", "install -d", "umask"} {
		if strings.Contains(look, writes) {
			t.Fatalf("the -n script writes (%s): %s", writes, look)
		}
	}
	if !strings.Contains(look, "no_key=1") || !strings.Contains(look, "no_wg=1") || !strings.Contains(look, "wg pubkey") {
		t.Fatal(look)
	}
	if full := netKeyScript("lmice0"); !strings.Contains(full, "genkey") || !strings.Contains(full, "apt-get") {
		t.Fatal(full)
	}
	plan := netNewMemberPlan("box", "box", "lmice0", true, true)
	for _, want := range []string{"install wireguard-tools on box", "make box's WireGuard key in /etc/wireguard/lmice0.key", "write /etc/wireguard/lmice0.conf", "wg-quick@lmice0", "nothing was installed or written"} {
		if !strings.Contains(plan, want) {
			t.Fatal(plan)
		}
	}
	if strings.Contains(netNewMemberPlan("box", "box", "lmice0", false, true), "install wireguard") {
		t.Fatal("no install")
	}
	if plan := netNewMemberPlan("box", "box", "lmice0", false, false); strings.Contains(plan, "make box's") || !strings.Contains(plan, "use box's WireGuard key") {
		t.Fatal(plan)
	}
}

func TestNetMembersComeFromTheHubFileWithLiveState(t *testing.T) {
	r := netParseStatus(netHubForTest(), netTestStatus)
	if len(r.Members) != 2 || r.Members[0].Name != "homeserver" || r.Members[0].Address != "10.77.0.2" || *r.Members[0].SeenSecondsAgo != 60 || r.Members[0].From != "198.51.100.7" {
		t.Fatalf("%+v", r.Members)
	}
	if r.Members[1].Name != "macbox" || r.Members[1].SeenSecondsAgo != nil || r.Detail != "2 members, 1 connected now" {
		t.Fatalf("%+v", r)
	}
	if next, _ := netNextFree(netHubForTest(), r.Members); next != "10.77.0.4" {
		t.Fatal(next)
	}
}

func TestNetKeysAndAddressesAreChecked(t *testing.T) {
	if !netValidKey("vQ4JhdP2JLyCgFB7vv9r90NkyuCWL03n+gPjt/rG+go=") || netValidKey("vQ4JhdP2JLyCgFB7vv9r90NkyuCWL03n+gPjt/rG+go") || netValidKey("'; reboot; echo 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=") {
		t.Fatal("keys")
	}
	hub := netHubForTest()
	for address, in := range map[string]bool{"10.77.0.9": true, "10.77.0.1": false, "10.77.0.255": false, "10.78.0.9": false, "10.77.0.0": false} {
		a, _ := netIPv4(address)
		if hub.inNetwork(a) != in {
			t.Error(address)
		}
	}
	for _, bad := range []string{"10.77.0", "10.77.0.09", "10.77.0.256", "a.b.c.d", " 10.77.0.1"} {
		if _, ok := netIPv4(bad); ok {
			t.Error(bad)
		}
	}
}

func TestNetRemovingCommentsTheBlockOutAndKeepsTheRest(t *testing.T) {
	lines := []string{"[Interface]", "Address = 10.77.0.1/24", "", "# homeserver", "[Peer]", "PublicKey = " + netTestKeyA, "AllowedIPs = 10.77.0.2/32", "", "# old laptop", "[Peer]", "PublicKey = " + netTestKeyB, "AllowedIPs = 10.77.0.3/32"}
	edits, ok := netRemovalEdits(lines, netTestKeyB)
	if !ok {
		t.Fatal("not found")
	}
	out := netApplyEdits(t, lines, edits, "2026-10-17", "")
	if !strings.Contains(out, "# removed 2026-10-17: # old laptop") || !strings.Contains(out, "# removed 2026-10-17: [Peer]") || !strings.Contains(out, "\n# homeserver\n[Peer]\nPublicKey = eYqT") || strings.Count(out, "\n") != len(lines) {
		t.Fatal(out)
	}
}

// The hub is reached the way the server list reaches it: net.toml may name
// the hub by an SSH alias of an account without passwordless sudo; the
// server list names the same server with its admin alias.
func TestNetTheHubIsReachedTheWayTheServerListReachesIt(t *testing.T) {
	servers := []listServer{{Name: "web-vps", SSH: "web-vps-admin"}}
	if netHubAlias("web-vps", servers) != "web-vps-admin" || netHubAlias("some-alias", servers) != "some-alias" || netHubAlias("web-vps", nil) != "web-vps" {
		t.Fatal("alias")
	}
	if !strings.Contains(netStatusScript(netHubForTest()), "logged in as $(id -un)") {
		t.Fatal("script")
	}
}

func TestNetTheReportSaysTrafficThisDeviceAndWhoCouldJoin(t *testing.T) {
	status := strings.Replace(netTestStatus, "10.77.0.2/32|1000\n", "10.77.0.2/32|1000|123456|7890123\n", 1)
	r := netParseStatus(netHubForTest(), status).withFleet("homeserver", []netDevice{{"homeserver", false}, {"macbox", false}, {"sparebox", false}, {"tvpc", true}})
	if r.Members[0].ReceivedBytes != 123_456 || r.Members[0].SentBytes != 7_890_123 || !r.ThisIsMember || !slices.Equal(r.CouldJoin, []string{"sparebox"}) || r.Endpoint != "192.0.2.1:51820" {
		t.Fatalf("%+v", r)
	}
	text := netText(r)
	for _, want := range []string{"the way in when Tailscale is down", "homeserver       10.77.0.2    last handshake 60 s ago, 123 KB in, 7890 KB out, no preshared key (this device)", "macbox           10.77.0.3    no handshake since the hub started", "not members: sparebox (lmice net join -d DEVICE -y)", "lmice net add NAME --phone -y"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q not in:\n%s", want, text)
		}
	}
}

func TestNetAPhoneGetsASplitTunnelFileAsAQRCodeAndNothingIsKept(t *testing.T) {
	oldPair, oldPsk := netKeyPair, netNewPsk
	t.Cleanup(func() { netKeyPair, netNewPsk = oldPair, oldPsk })
	netKeyPair = func() (string, string, error) { return netHubTestPrivate, netHubTestPublic, nil }
	netNewPsk = func() (string, error) { return netTestPsk, nil }
	register := func(name, key, psk string) (NetAdded, error) {
		if key != netHubTestPublic || name != "iphone" || psk != netTestPsk {
			t.Fatalf("%s %s %s", name, key, psk)
		}
		return NetAdded{netSchema, name, "10.77.0.5", key, "added"}, nil
	}
	added, err := netAddPhone("iphone", netHubForTest(), register)
	if err != nil {
		t.Fatal(err)
	}
	if added.Address != "10.77.0.5" || added.Network != "10.77.0.0/24" || !strings.Contains(added.qr, "█") {
		t.Fatalf("%+v", added)
	}
	raw, _ := json.Marshal(added)
	if s := string(raw); strings.Contains(s, netHubTestPrivate) || strings.Contains(s, netTestPsk) || strings.Contains(s, "qr") {
		t.Fatal(s)
	}
	conf := netPhoneConf(netHubForTest(), netHubTestPrivate, netTestPsk, "10.77.0.5")
	if !strings.HasPrefix(conf, "[Interface]\nPrivateKey = yAnz") || !strings.Contains(conf, "\nPresharedKey = "+netTestPsk+"\n") || !strings.Contains(conf, "Address = 10.77.0.5/32") || !strings.Contains(conf, "AllowedIPs = 10.77.0.0/24") || strings.Contains(conf, "0.0.0.0/0") || strings.Contains(conf, "DNS") {
		t.Fatal(conf)
	}
	if _, err := netAddPhone("i phone;x", netHubForTest(), register); err == nil {
		t.Fatal("a bad name")
	}
	already := func(name, key, _ string) (NetAdded, error) {
		return NetAdded{netSchema, name, "10.77.0.5", key, "already"}, nil
	}
	if _, err := netAddPhone("iphone", netHubForTest(), already); err == nil {
		t.Fatal("a name taken")
	}
	// A key pair made here is WireGuard's: a clamped Curve25519 key and
	// its public key.
	private, public, err := oldPair()
	if err != nil || !netValidKey(private) || !netValidKey(public) || private == public {
		t.Fatal(private, public, err)
	}
}

func TestNetAMemberFileHoldsNoPrivateKey(t *testing.T) {
	conf := netMemberConf(netHubForTest(), "10.77.0.4")
	for _, want := range []string{"Address = 10.77.0.4/24", "AllowedIPs = 10.77.0.0/24", "PersistentKeepalive = 25", "PostUp = test ! -f /etc/wireguard/%i.psk || wg set %i peer vQ4JhdP2JLyCgFB7vv9r90NkyuCWL03n+gPjt/rG+go= preshared-key /etc/wireguard/%i.psk\n"} {
		if !strings.Contains(conf, want) {
			t.Fatal(conf)
		}
	}
	if strings.Contains(conf, "PrivateKey") || strings.Contains(conf, "PresharedKey") || len(netToday()) != 10 {
		t.Fatal(conf)
	}
}

func TestNetAPresharedKeyIs32RandomBytesInBase64(t *testing.T) {
	one, _ := netNewPsk()
	two, _ := netNewPsk()
	if !netValidKey(one) || !netValidKey(two) || one == two || strings.HasSuffix(one, "==") {
		t.Fatal(one, two)
	}
}

func TestNetTheHubAndTheMemberCompareSumsNeverKeys(t *testing.T) {
	for _, c := range []struct {
		hub, member string
		need        bool
	}{{"", "none", true}, {"", "0123456789abcdef", true}, {"0123456789abcdef", "none", true}, {"0123456789abcdef", "", true}, {"0123456789abcdef", "fedcba9876543210", true}, {"0123456789abcdef", "0123456789abcdef", false}} {
		if netPskNeeded(c.hub, c.member) != c.need {
			t.Errorf("%+v", c)
		}
	}
	status := strings.Replace(netTestStatus, "conf=AllowedIPs = 10.77.0.2/32", "conf=PresharedKey = (hidden 0123456789abcdef)\nconf=AllowedIPs = 10.77.0.2/32", 1)
	r := netParseStatus(netHubForTest(), status)
	if !r.Members[0].PresharedKey || r.Members[1].PresharedKey || r.Members[0].pskSum != "0123456789abcdef" {
		t.Fatalf("%+v", r.Members)
	}
	raw, _ := json.Marshal(r)
	if !strings.Contains(string(raw), `"preshared_key":true`) || strings.Contains(string(raw), "0123456789abcdef") {
		t.Fatal(string(raw))
	}
	if text := netText(r); !strings.Contains(text, "no preshared key") || !strings.Contains(text, "lmice net join -d DEVICE -y") {
		t.Fatal(text)
	}
	if netHiddenSum("(hidden 0123456789abcdef)") != "0123456789abcdef" || netHiddenSum(netTestPsk) != "" {
		t.Fatal("hidden sums")
	}
}

func netTestLines(text string) []string { return netLines(text) }

// netApplyEdits is what netEditScript's awk program makes of the file, run
// by awk itself.
func netApplyEdits(t *testing.T, lines []string, e netEdits, date, psk string) string {
	t.Helper()
	after := ""
	if e.pskAfter > 0 {
		after = fmt.Sprint(e.pskAfter)
	}
	cmd := exec.Command("awk", "-v", "C=,"+netNumbers(e.comment)+",", "-v", "D=,"+netNumbers(e.drop)+",", "-v", "A=,"+after+",", "-v", "R=# removed "+date+": ", netEditAwk)
	cmd.Env = append(os.Environ(), "P="+psk)
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestNetEditsFindTheMemberBlockAndReplaceItsPresharedKey(t *testing.T) {
	needsPOSIXShell(t)
	file := netTestLines(netTestHubFile)
	set, _ := netPskEdits(file, netTestKeyA, true)
	if set.pskAfter != 8 || len(set.drop) != 0 || len(set.comment) != 0 {
		t.Fatalf("%+v", set)
	}
	if out := netApplyEdits(t, file, set, "2026-12-03", netTestPsk); !strings.Contains(out, "PublicKey = "+netTestKeyA+"\nPresharedKey = "+netTestPsk+"\nAllowedIPs = 10.77.0.2/32") {
		t.Fatal(out)
	}
	set, _ = netPskEdits(file, netTestKeyB, true)
	if set.pskAfter != 13 || !slices.Equal(set.drop, []int{14}) {
		t.Fatalf("%+v", set)
	}
	if out := netApplyEdits(t, file, set, "2026-12-03", netTestPsk); strings.Contains(out, netTestOtherPsk) || strings.Count(out, "PresharedKey") != 1 {
		t.Fatal(out)
	}
	clear, _ := netPskEdits(file, netTestKeyB, false)
	if clear.pskAfter != 0 || !slices.Equal(clear.drop, []int{14}) {
		t.Fatalf("%+v", clear)
	}
	removal, _ := netRemovalEdits(file, netTestKeyB)
	out := netApplyEdits(t, file, removal, "2026-12-03", "")
	if !strings.Contains(out, "# removed 2026-12-03: PresharedKey = (dropped)") || strings.Contains(out, netTestOtherPsk) || !strings.Contains(out, "# removed 2026-12-03: # macbox") {
		t.Fatal(out)
	}
	if _, ok := netPskEdits(file, netHubTestPublic, true); ok {
		t.Fatal("no such block")
	}
	if _, ok := netRemovalEdits(file, netHubTestPublic); ok {
		t.Fatal("no such block")
	}
}

// netHubBench runs the hub's and a member's scripts in a folder of the
// test's own, with sudo and wg as stand-ins that log what they get.
type netHubBench struct{ dir string }

func newNetHubBench(t *testing.T) netHubBench {
	t.Helper()
	needsPOSIXShell(t)
	if _, err := exec.LookPath("sha256sum"); err != nil {
		t.Skip("no sha256sum")
	}
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "bin"), 0o755)
	writeText(t, filepath.Join(dir, "bin", "sudo"), "#!/bin/sh\n[ \"$1\" = -n ] && shift\nexec \"$@\"\n")
	writeText(t, filepath.Join(dir, "bin", "wg"), "#!/bin/sh\necho \"wg $*\" >> \"$WG_LOG\"\nfor a; do last=$a; done\ncase \"$*\" in *preshared-key*) if [ -f \"$last\" ] && [ \"$last\" != /dev/null ]; then printf 'psk-file: ' >> \"$WG_LOG\"; cat \"$last\" >> \"$WG_LOG\"; fi ;; esac\nexit 0\n")
	for _, f := range []string{"sudo", "wg"} {
		os.Chmod(filepath.Join(dir, "bin", f), 0o755)
	}
	os.MkdirAll(filepath.Join(dir, "wg"), 0o755)
	return netHubBench{dir}
}

func (b netHubBench) wg() string { return filepath.Join(b.dir, "wg") }

func (b netHubBench) run(t *testing.T, script string) (bool, string) {
	cmd := exec.Command("sh", "-s")
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(b.dir, "bin")+":/usr/bin:/bin", "WG_LOG="+filepath.Join(b.dir, "wg.log"))
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	return err == nil, string(out)
}

func (b netHubBench) log() string {
	raw, _ := os.ReadFile(filepath.Join(b.dir, "wg.log"))
	return string(raw)
}

// leftovers is what is in the WireGuard folder besides the conf, its
// backups and a member's files: a leftover temporary file would be here.
func (b netHubBench) leftovers() []string {
	entries, _ := os.ReadDir(b.wg())
	var out []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".lmice0.") && !strings.HasSuffix(e.Name(), ".psk.new") {
			out = append(out, e.Name())
		}
	}
	return out
}

func netSum16(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])[:16]
}

func TestNetTheHubGetsTheKeyInItsFileAndLiveAndNeverSaysIt(t *testing.T) {
	b := newNetHubBench(t)
	conf := filepath.Join(b.wg(), "lmice0.conf")
	writeText(t, conf, netTestHubFile)
	ok, read := b.run(t, netReadScript(b.wg(), "lmice0"))
	if !ok || strings.Contains(read, "yAnz5TF") || strings.Contains(read, netTestOtherPsk) || !strings.Contains(read, "conf=PresharedKey = (hidden "+netSum16(netTestOtherPsk+"\n")+")") {
		t.Fatal(read)
	}
	file, err := netParseHubFile(read)
	if err != nil {
		t.Fatal(err)
	}
	masked := strings.ReplaceAll(strings.ReplaceAll(netTestHubFile, netHubTestPrivate, "(hidden "+netSum16(netHubTestPrivate+"\n")+")"), netTestOtherPsk, "(hidden "+netSum16(netTestOtherPsk+"\n")+")")
	if !slices.Equal(file.lines, netTestLines(masked)) {
		t.Fatalf("%q", file.lines)
	}
	edits, _ := netPskEdits(file.lines, netTestKeyA, true)
	script := netEditScript(b.wg(), "lmice0", file, edits, netTestPsk, netPskLive(b.wg(), "lmice0", netTestKeyA), "2026-12-03")
	ok, out := b.run(t, script)
	if !ok || !strings.Contains(out, "edited=1") || strings.Contains(out, netTestPsk) {
		t.Fatal(out)
	}
	now, _ := os.ReadFile(conf)
	if !strings.Contains(string(now), "PublicKey = "+netTestKeyA+"\nPresharedKey = "+netTestPsk+"\nAllowedIPs = 10.77.0.2/32\n") || !strings.Contains(string(now), "PresharedKey = "+netTestOtherPsk) || !strings.Contains(string(now), "PrivateKey = yAnz5TF") {
		t.Fatal(string(now))
	}
	if log := b.log(); !strings.Contains(log, "wg set lmice0 peer "+netTestKeyA+" preshared-key ") || !strings.Contains(log, "psk-file: "+netTestPsk+"\n") {
		t.Fatal(log)
	}
	if left := b.leftovers(); len(left) != 0 {
		t.Fatal(left)
	}
	backups, _ := filepath.Glob(filepath.Join(b.wg(), "lmice0.conf.bak-*"))
	if len(backups) != 1 {
		t.Fatal(backups)
	}
	// The same edit again is refused: the file changed since its read.
	if ok, out := b.run(t, script); ok || !strings.Contains(out, "error=the hub's file changed") {
		t.Fatal(out)
	}
	// The hub's sum is the member's: its file holds the key and a newline.
	_, read = b.run(t, netReadScript(b.wg(), "lmice0"))
	var member NetMember
	for _, m := range netParseStatus(netHubForTest(), read).Members {
		if m.PublicKey == netTestKeyA {
			member = m
		}
	}
	if ok, out := b.run(t, netStageScript(b.wg(), "lmice0", netTestPsk)); !ok || strings.Contains(out, netTestPsk) {
		t.Fatal(out)
	}
	staged, _ := os.ReadFile(filepath.Join(b.wg(), ".lmice0.psk.new"))
	if string(staged) != netTestPsk+"\n" || member.pskSum != netSum16(string(staged)) || netPskSum(netTestPsk) != member.pskSum || netPskNeeded(member.pskSum, netSum16(string(staged))) {
		t.Fatal(member.pskSum)
	}
	// Taken back: the line goes, the live key cleared.
	file, _ = netParseHubFile(read)
	clear, _ := netPskEdits(file.lines, netTestKeyA, false)
	if ok, out := b.run(t, netEditScript(b.wg(), "lmice0", file, clear, "", "sudo -n wg set lmice0 peer '"+netTestKeyA+"' preshared-key /dev/null\n", "2026-12-03")); !ok {
		t.Fatal(out)
	}
	now, _ = os.ReadFile(conf)
	if strings.Contains(string(now), netTestPsk) || !strings.Contains(string(now), netTestOtherPsk) || !strings.Contains(b.log(), "preshared-key /dev/null") {
		t.Fatal(string(now))
	}
	// Removed: the removed block's key is dropped from the file (the
	// backup keeps it).
	_, read = b.run(t, netReadScript(b.wg(), "lmice0"))
	file, _ = netParseHubFile(read)
	removal, _ := netRemovalEdits(file.lines, netTestKeyB)
	if ok, out := b.run(t, netEditScript(b.wg(), "lmice0", file, removal, "", "sudo -n wg set lmice0 peer '"+netTestKeyB+"' remove\n", "2026-12-03")); !ok {
		t.Fatal(out)
	}
	now, _ = os.ReadFile(conf)
	if !strings.Contains(string(now), "# removed 2026-12-03: PresharedKey = (dropped)") || strings.Contains(string(now), netTestOtherPsk) || !strings.Contains(string(now), "# removed 2026-12-03: [Peer]") || !strings.Contains(string(now), "PrivateKey = yAnz5TF") {
		t.Fatal(string(now))
	}
	if left := b.leftovers(); len(left) != 0 {
		t.Fatal(left)
	}
}

func TestNetAPhoneIsAddedWithItsPresharedKeyOnTheHub(t *testing.T) {
	b := newNetHubBench(t)
	conf := filepath.Join(b.wg(), "lmice0.conf")
	writeText(t, conf, "[Interface]\nAddress = 10.77.0.1/24\n")
	if ok, out := b.run(t, netAddScript(b.wg(), "lmice0", "iphone", netTestKeyA, "10.77.0.5", netTestPsk, "2026-12-03")); !ok || strings.Contains(out, netTestPsk) {
		t.Fatal(out)
	}
	now, _ := os.ReadFile(conf)
	if !strings.HasSuffix(string(now), "\n# iphone (lmice net add, 2026-12-03)\n[Peer]\nPublicKey = "+netTestKeyA+"\nPresharedKey = "+netTestPsk+"\nAllowedIPs = 10.77.0.5/32\n") {
		t.Fatal(string(now))
	}
	if log := b.log(); !strings.Contains(log, "wg set lmice0 peer "+netTestKeyA+" allowed-ips 10.77.0.5/32 preshared-key ") || !strings.Contains(log, "psk-file: "+netTestPsk) {
		t.Fatal(log)
	}
	if left := b.leftovers(); len(left) != 0 {
		t.Fatal(left)
	}
	if ok, _ := b.run(t, netAddScript(b.wg(), "lmice0", "laptop", netTestKeyB, "10.77.0.6", "", "2026-12-03")); !ok {
		t.Fatal("added")
	}
	now, _ = os.ReadFile(conf)
	if !strings.HasSuffix(string(now), "[Peer]\nPublicKey = "+netTestKeyB+"\nAllowedIPs = 10.77.0.6/32\n") {
		t.Fatal(string(now))
	}
	if strings.Contains(netAddScript("/d", "lmice0", "x", netTestKeyA, "10.77.0.5", netTestPsk, "2026-12-03"), "wg set lmice0 peer "+netTestKeyA+" preshared-key "+netTestPsk) {
		t.Fatal("a key as an argument")
	}
}

// netFakeSteps record what ran; fail names the one that fails.
type netFakeSteps struct {
	ran                []string
	fail, finishOutput string
	// sum is what the member says its key's sum is when asked again; nil:
	// it does not answer.
	sum *string
}

func (f *netFakeSteps) stage(psk string) error {
	f.ran = append(f.ran, fmt.Sprintf("stage %v", psk == netTestPsk))
	if f.fail == "stage" {
		return errors.New("ssh: connect to host laptop port 22: Connection timed out")
	}
	return nil
}
func (f *netFakeSteps) unstage() { f.ran = append(f.ran, "unstage") }
func (f *netFakeSteps) hubSet(psk string) error {
	f.ran = append(f.ran, fmt.Sprintf("hub_set %v", psk == netTestPsk))
	if f.fail == "hub_set" {
		return errors.New("hub hub: the hub did not answer in time")
	}
	return nil
}
func (f *netFakeSteps) hubClear() error { f.ran = append(f.ran, "hub_clear"); return nil }
func (f *netFakeSteps) finish(staged bool) (string, error) {
	f.ran = append(f.ran, fmt.Sprintf("finish %v", staged))
	if f.fail == "finish" {
		return "", errors.New("ssh: connect to host laptop port 22: Connection refused")
	}
	return f.finishOutput, nil
}
func (f *netFakeSteps) memberSum() (string, error) {
	f.ran = append(f.ran, "member_sum")
	if f.sum == nil {
		return "", errors.New("ssh: connect to host laptop port 22: No route to host")
	}
	return *f.sum, nil
}

func TestNetBothSidesGetTheKeyTogetherOrNeitherDoes(t *testing.T) {
	make := func() (string, error) { return netTestPsk, nil }
	steps := &netFakeSteps{finishOutput: "psk_moved=1\nreach=1\n"}
	out, err := netRunJoinSteps(steps, true, make, "laptop")
	if err != nil || !slices.Equal(steps.ran, []string{"stage true", "hub_set true", "finish true"}) || !strings.Contains(out, "reach=1") {
		t.Fatal(steps.ran, out, err)
	}
	steps = &netFakeSteps{finishOutput: "reach=1\n"}
	if _, err := netRunJoinSteps(steps, false, func() (string, error) { panic("no key is made when none is due") }, "laptop"); err != nil || !slices.Equal(steps.ran, []string{"finish false"}) {
		t.Fatal(steps.ran, err)
	}
	steps = &netFakeSteps{fail: "stage"}
	if _, err := netRunJoinSteps(steps, true, make, "laptop"); err == nil || !slices.Equal(steps.ran, []string{"stage true"}) || !strings.Contains(err.Error(), "neither laptop nor the hub has a new preshared key") {
		t.Fatal(steps.ran, err)
	}
	steps = &netFakeSteps{fail: "hub_set"}
	if _, err := netRunJoinSteps(steps, true, make, "laptop"); err == nil || !slices.Equal(steps.ran, []string{"stage true", "hub_set true", "unstage"}) || !strings.Contains(err.Error(), "neither laptop nor the hub") {
		t.Fatal(steps.ran, err)
	}
	steps = &netFakeSteps{finishOutput: "error=systemctl failed\n"}
	if _, err := netRunJoinSteps(steps, true, make, "laptop"); err == nil || !slices.Equal(steps.ran, []string{"stage true", "hub_set true", "finish true", "unstage", "hub_clear"}) || !strings.Contains(err.Error(), "the hub's was taken back, so neither has the new key") {
		t.Fatal(steps.ran, err)
	}
	sum := netPskSum(netTestPsk)
	steps = &netFakeSteps{fail: "finish", sum: &sum}
	out, err = netRunJoinSteps(steps, true, make, "laptop")
	if err != nil || !slices.Equal(steps.ran, []string{"stage true", "hub_set true", "finish true", "member_sum"}) || !strings.Contains(out, netAnswerLost) || strings.Contains(out, netTestPsk) {
		t.Fatal(steps.ran, out, err)
	}
	for _, other := range []string{netPskSum(netTestOtherPsk), "none"} {
		steps = &netFakeSteps{fail: "finish", sum: &other}
		_, err := netRunJoinSteps(steps, true, make, "laptop")
		if err == nil || !slices.Equal(steps.ran, []string{"stage true", "hub_set true", "finish true", "member_sum", "unstage", "hub_clear"}) || !strings.Contains(err.Error(), "does not have the new key") || !strings.Contains(err.Error(), "neither has the new key") {
			t.Fatal(steps.ran, err)
		}
	}
	steps = &netFakeSteps{fail: "finish"}
	_, err = netRunJoinSteps(steps, true, make, "laptop")
	if err == nil || !slices.Equal(steps.ran, []string{"stage true", "hub_set true", "finish true", "member_sum"}) || !strings.Contains(err.Error(), "the state is unknown") || !strings.Contains(err.Error(), "The hub keeps the new key") || !strings.Contains(err.Error(), "lmice net join -d laptop again") || strings.Contains(err.Error(), netTestPsk) {
		t.Fatal(steps.ran, err)
	}
	if len(netPskSum(netTestPsk)) != 16 {
		t.Fatal("sum")
	}
}

func TestNetAMacIsToldWhichWgQuickStepPutsTheKeyToUse(t *testing.T) {
	say := func(output string) (string, error) {
		return netMacOutcome(output, "laptop", "laptop", "10.77.0.5", "lmice0")
	}
	if down, _ := say("psk_moved=1\ntunnel=down\n"); !strings.Contains(down, "sudo wg-quick up /usr/local/etc/wireguard/lmice0.conf brings it up") {
		t.Fatal(down)
	}
	if stale, _ := say("live=0\npsk_moved=1\ntunnel=up\nreach=0\n"); !strings.Contains(stale, "sudo wg-quick down") || !strings.Contains(stale, "sudo wg-quick up") {
		t.Fatal(stale)
	}
	if live, _ := say("live=1\npsk_moved=1\ntunnel=up\nreach=1\n"); !strings.Contains(live, "took the new key live, and reaches the hub") {
		t.Fatal(live)
	}
	if _, err := say("tunnel=up\nreach=0\n"); err == nil {
		t.Fatal("no reach")
	}
	if lost, _ := say("psk_moved=1\n" + netAnswerLost + "\n"); !strings.Contains(lost, "holds the new key") {
		t.Fatal(lost)
	}
	args, err := netMacFinishArgs(netHubForTest(), "10.77.0.5", true)
	if err != nil || strings.Join(args, " ") != "--hub-key "+netHubForTest().PublicKey+" --endpoint 192.0.2.1:51820 --hub-ip 10.77.0.1 --network 10.77.0.0/24 --address 10.77.0.5/24 --staged" {
		t.Fatal(args, err)
	}
	if _, err := netMacFinishArgs(netHubForTest(), "10.77.0.5;x", true); err == nil {
		t.Fatal("a bad address")
	}
}

// netAssertKeyless: no line of text carries a key: no PrivateKey or
// PresharedKey line, and no 44-character base64 key but the public keys.
func netAssertKeyless(t *testing.T, text string, public []string) {
	t.Helper()
	base64 := func(c byte) bool {
		return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/'
	}
	for _, line := range strings.Split(text, "\n") {
		lower := strings.NewReplacer(" ", "", "\t", "").Replace(strings.ToLower(line))
		if strings.Contains(lower, "privatekey=") || strings.Contains(lower, "presharedkey=") {
			t.Fatalf("a key line in: %s", text)
		}
		for start := 0; start < len(line); {
			if !base64(line[start]) {
				start++
				continue
			}
			end := start
			for end < len(line) && base64(line[end]) {
				end++
			}
			if end-start == 43 && end < len(line) && line[end] == '=' && !slices.Contains(public, line[start:end+1]) {
				t.Fatalf("a key in: %s", line)
			}
			start = end
		}
	}
}

// netMacSteps answer as a Mac member does (lmice net member's lines),
// recording what each step was given.
type netMacSteps struct {
	said, given []string
	member, hub string
	running     bool
}

func (m *netMacSteps) stage(psk string) error {
	m.given = append(m.given, "stage "+psk)
	m.member = netPskSum(psk)
	m.said = append(m.said, "staged=1\n")
	return nil
}
func (m *netMacSteps) unstage()                   { m.said = append(m.said, "unstaged=1\n") }
func (m *netMacSteps) hubSet(psk string) error    { m.hub = netPskSum(psk); return nil }
func (m *netMacSteps) hubClear() error            { m.hub = ""; return nil }
func (m *netMacSteps) memberSum() (string, error) { return cmpOrNone(m.member), nil }
func (m *netMacSteps) finish(staged bool) (string, error) {
	args, err := netMacFinishArgs(netHubForTest(), "10.77.0.5", staged)
	if err != nil {
		return "", err
	}
	m.given = append(m.given, "finish "+strings.Join(args, " "))
	out := "psk_moved=1\ntunnel=down\n"
	if m.running {
		out = "kept=lmice0.conf.bak-2026-12-03\nlive=1\npsk_moved=1\ntunnel=up\nreach=1\n"
	}
	m.said = append(m.said, out)
	return out, nil
}

func cmpOrNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// A Mac's join, plan and run: no message, plan or step's arguments carry a
// private or preshared key, the key goes only on the stage step's standard
// input, and both ends end up with the same one.
func TestNetAMacJoinNeverSaysAKey(t *testing.T) {
	public := []string{netTestKeyA, netHubForTest().PublicKey}
	for _, sudo := range []string{"personal/laptop-login", ""} {
		plan := netMacPlan("laptop", "laptop", "lmice0", sudo)
		netAssertKeyless(t, plan, nil)
		if !strings.Contains(plan, "/usr/local/etc/wireguard/lmice0.key (root:wheel, 0600") {
			t.Fatal(plan)
		}
	}
	for _, running := range []bool{true, false} {
		steps := &netMacSteps{said: []string{"os=macos\nmade=1\npublic_key=" + netTestKeyA + "\npsk_sum=none\nmoved=user-lmice0.conf.bak-2026-12-03,user-lmice0.key.bak-2026-12-03\n"}, running: running}
		output, err := netRunJoinSteps(steps, true, netNewPsk, "laptop")
		if err != nil {
			t.Fatal(err)
		}
		message, err := netMacOutcome(output, "laptop", "laptop", "10.77.0.5", "lmice0")
		if err != nil || steps.hub == "" || steps.hub != steps.member {
			t.Fatal(message, err)
		}
		for _, text := range append(steps.said, output, message) {
			netAssertKeyless(t, text, public)
		}
		if len(steps.given) != 2 || !strings.HasPrefix(steps.given[0], "stage ") {
			t.Fatal(steps.given)
		}
		netAssertKeyless(t, steps.given[1], public)
	}
}

// A Mac's member steps run as root through lmice vault sudo, the key on its
// standard input after the password, or through sudo -n; what they say
// comes back without vault sudo's own exit line.
func TestNetAMacMembersStepsRunAsRoot(t *testing.T) {
	old := netRootLmiceVar
	t.Cleanup(func() { netRootLmiceVar = old })
	var gotArgs []string
	var gotInput string
	netRootLmiceVar = func(_ *toolsFleet, secret, device string, args []string, input string, yes bool) (bool, string, error) {
		gotArgs, gotInput = args, input
		switch args[2] {
		case "stage":
			return true, "staged=1\n", nil
		case "key":
			return false, "error=install wireguard-tools first\n", nil
		}
		return false, "Error: lmice net member finish: no such step\n", nil
	}
	if out, err := netMacMember(nil, "v/mac", "mac", "lmice0", "stage", nil, netTestPsk+"\n", true); err != nil || out != "staged=1\n" || gotInput != netTestPsk+"\n" || strings.Join(gotArgs, " ") != "net member stage --interface lmice0 -y" {
		t.Fatal(out, err, gotArgs)
	}
	if _, err := netMacMember(nil, "", "mac", "lmice0", "key", nil, "", true); err == nil || err.Error() != "install wireguard-tools first" {
		t.Fatal(err)
	}
	if _, err := netMacMember(nil, "", "mac", "lmice0", "finish", []string{"--staged"}, "", true); err == nil || err.Error() != "Error: lmice net member finish: no such step" {
		t.Fatal(err)
	}
}

// The hub's scripts group with { ...; }: a doubled brace is a command
// named {{ and its exit runs every time (lmice net policy did nothing).
func TestNetScriptsHaveNoDoubledBraces(t *testing.T) {
	for _, name := range []string{"nethub.go", "netjoin.go", "testdata/net/policy-script.txt"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "|| {{") {
			t.Errorf("%s has || {{", name)
		}
	}
}

func TestNetSSHAllowScope(t *testing.T) {
	hub := netHubForTest()
	hub.Operators = []string{"operator", "target"}
	members := []NetMember{{Name: "target", Address: "10.77.0.2"}, {Name: "operator", Address: "10.77.0.3"}, {Name: "other", Address: "10.77.0.4"}}
	got, err := netSSHPlan(hub, members, "target")
	if err != nil || !slices.Equal(got, []string{"10.77.0.3"}) {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, operators := range [][]string{nil, {"missing"}, {"target"}} {
		hub.Operators = operators
		if _, err := netSSHPlan(hub, members, "target"); err == nil {
			t.Fatalf("accepted operators %v", operators)
		}
	}
	hub.Operators = []string{"operator"}
	if _, err := netSSHPlan(hub, members, "missing"); err == nil {
		t.Fatal("accepted unknown target")
	}
	members[1].Address = "0.0.0.0/0"
	if _, err := netSSHPlan(hub, members, "target"); err == nil {
		t.Fatal("accepted broad source")
	}
}

func TestNetSSHAllowPreviewAndApply(t *testing.T) {
	netTestFleet(t)
	fleet := &toolsFleet{this: "box4", loaded: true, machines: []Machine{{ID: "box2", Kind: "device"}}}
	old := toolsRunVar
	t.Cleanup(func() { toolsRunVar = old })
	var script string
	toolsRunVar = func(_ *toolsFleet, device, command string, _ time.Duration) (bool, string, *toolsUnreached) {
		if device != "box2" {
			t.Fatalf("wrong device %s", device)
		}
		script = command
		return true, "", nil
	}
	if _, err := netSSHAllow(cli.Options{DryRun: true}, fleet, "box2"); !errors.Is(err, cli.ErrPlanned) || script != "" {
		t.Fatalf("preview: %v, script %q", err, script)
	}
	if _, err := netSSHAllow(cli.Options{Yes: true}, fleet, "box2"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, "ufw allow in on lmice0 from 10.77.0.2 to 10.77.0.3 port 22 proto tcp") || strings.Contains(script, "10.77.0.0/24") {
		t.Fatalf("script: %s", script)
	}
	if _, err := netSSHAllow(cli.Options{Yes: true}, fleet, "unknown"); err == nil {
		t.Fatal("accepted unknown device")
	}
}
