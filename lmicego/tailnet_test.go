package main

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
)

const tailnetTestAnswer = `version=1.104.2
lock=Tailnet lock is NOT enabled.
prefs<<END
{"RunSSH": true, "ShieldsUp": false, "ExitNodeID": "", "AdvertiseRoutes": ["10.0.0.0/24"]}
END
serve<<END
{"TCP":{"10000":{"HTTPS":true}},"Web":{"a.ts.net:10000":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:5000"}}}},"AllowFunnel":{"a.ts.net:10000":true}}
END
self<<END
{"Self":{"ID":"n1","HostName":"a","OS":"linux","TailscaleIPs":["100.1.1.1"],"Tags":null}}
END
`

func TestTailnetLockSignersWarning(t *testing.T) {
	lockBlock := func(own string, keys []string) string {
		trusted := make([]string, len(keys))
		for i, k := range keys {
			trusted[i] = `{"Kind":"25519","Votes":1,"Public":"` + k + `"}`
		}
		return "version=1.104.2\nlock=Tailnet Lock is ENABLED.\nlockjson<<END\n" +
			`{"Enabled":true,"PublicKey":"` + own + `","TrustedKeys":[` + strings.Join(trusted, ",") + `]}` + "\nEND\n"
	}
	keys := []string{"tlpub:a", "tlpub:b", "tlpub:c", "tlpub:d"}
	signer := newTailnetNode()
	signer.Name, signer.Device = "homeserver", "homeserver"
	tailnetFold(&signer, lockBlock("tlpub:a", keys))
	other := newTailnetNode()
	other.Name, other.Device = "sparebox", "sparebox"
	tailnetFold(&other, lockBlock("tlpub:z", keys))
	if signer.LockSigners == nil || *signer.LockSigners != 4 || signer.LockSigner == nil || !*signer.LockSigner {
		t.Fatalf("signer lock: %+v", signer)
	}
	if other.LockSigner == nil || *other.LockSigner {
		t.Fatalf("other lock signer: %+v", other.LockSigner)
	}
	found := tailnetFindings([]TailnetNode{signer, other}, "")
	var warning *TailnetFinding
	for i := range found {
		if found[i].Code == "lock-signers" {
			warning = &found[i]
		}
	}
	if warning == nil || warning.Severity != "warn" || !strings.Contains(warning.Text, "trusts 4 signing keys") || !strings.Contains(warning.Text, "these hold one: homeserver") {
		t.Fatalf("lock-signers finding: %+v", warning)
	}
	tailnetFold(&signer, lockBlock("tlpub:a", keys[:3]))
	for _, f := range tailnetFindings([]TailnetNode{signer}, "") {
		if f.Code == "lock-signers" {
			t.Fatalf("unexpected lock-signers finding for 3 signers: %+v", f)
		}
	}
}

func TestTailnetFoldAndFindings(t *testing.T) {
	node := newTailnetNode()
	tailnetFold(&node, tailnetTestAnswer)
	if node.Status != "ok" || node.Version != "1.104.2" {
		t.Fatalf("status/version: %+v", node)
	}
	if node.SSH == nil || !*node.SSH || node.Funnel == nil || !*node.Funnel || node.Lock == nil || *node.Lock {
		t.Fatalf("ssh/funnel/lock: %v %v %v", node.SSH, node.Funnel, node.Lock)
	}
	if !reflect.DeepEqual(node.Serve, []string{"https://a.ts.net:10000/ -> http://127.0.0.1:5000"}) {
		t.Fatalf("serve: %v", node.Serve)
	}
	if !reflect.DeepEqual(node.AdvertisedRoutes, []string{"10.0.0.0/24"}) {
		t.Fatalf("routes: %v", node.AdvertisedRoutes)
	}
	if node.Name != "a" || node.Address != "100.1.1.1" {
		t.Fatalf("name/addr: %q %q", node.Name, node.Address)
	}
	found := tailnetFindings([]TailnetNode{node}, "1.106.0")
	codes := make([]string, len(found))
	for i, f := range found {
		codes[i] = f.Code
	}
	if !reflect.DeepEqual(codes, []string{"ssh", "funnel", "version", "routes"}) {
		t.Fatalf("codes = %v", codes)
	}
	if !strings.Contains(found[0].Fix, "--ssh=false") {
		t.Fatalf("fix = %q", found[0].Fix)
	}
}

func TestTailnetKeyExpiryFindings(t *testing.T) {
	node := newTailnetNode()
	tailnetFold(&node, tailnetTestAnswer)
	if node.KeyExpiry == nil || *node.KeyExpiry != "off" || node.KeyExpired == nil || *node.KeyExpired {
		t.Fatalf("key expiry default: %v %v", node.KeyExpiry, node.KeyExpired)
	}
	if kn := tailnetKeyNote(&node); kn == nil || *kn != "key expiry off" {
		t.Fatalf("key note: %v", kn)
	}
	soon := strings.Replace(tailnetTestAnswer, `"Tags":null}`, `"Tags":null,"KeyExpiry":"2027-01-10T08:00:00Z"}`, 1)
	node = newTailnetNode()
	tailnetFold(&node, soon)
	if node.KeyExpiry == nil || *node.KeyExpiry != "2027-01-10" {
		t.Fatalf("key expiry: %v", node.KeyExpiry)
	}
	day := func(s string) int64 {
		d, ok := tailnetEpochDay(s)
		if !ok {
			t.Fatalf("epochDay(%q) failed", s)
		}
		return d
	}
	if day("1970-01-01") != 0 || day("2027-01-10")-day("2026-12-31") != 10 {
		t.Fatal("epochDay arithmetic wrong")
	}
	found := tailnetKeyFindings([]TailnetNode{node}, day("2026-12-31"))
	if len(found) != 1 || !strings.Contains(found[0].Text, "in 10 day(s)") {
		t.Fatalf("10 days ahead: %+v", found)
	}
	if len(tailnetKeyFindings([]TailnetNode{node}, day("2026-12-10"))) != 0 {
		t.Fatal("month ahead should not warn")
	}
	node.KeyExpired = boolPtr(true)
	found = tailnetKeyFindings([]TailnetNode{node}, day("2027-01-11"))
	if len(found) != 1 || !strings.Contains(found[0].Text, "expired") {
		t.Fatalf("expired: %+v", found)
	}
	if kn := tailnetKeyNote(&node); kn == nil || *kn != "KEY EXPIRED 2027-01-10" {
		t.Fatalf("expired note: %v", kn)
	}
}

func TestTailnetAbsentAndCleanAndRosterKey(t *testing.T) {
	absent := newTailnetNode()
	tailnetFold(&absent, "tailscale=absent\n")
	if absent.Status != "no-tailscale" {
		t.Fatalf("absent status = %q", absent.Status)
	}
	clean := newTailnetNode()
	tailnetFold(&clean, "version=1.104.2\nlock=Tailnet lock is NOT enabled.\nprefs<<END\n{\"RunSSH\": false}\nEND\nserve<<END\n\nEND\nself<<END\n{\"Self\":{\"ID\":\"n2\",\"HostName\":\"b\"}}\nEND\n")
	if clean.SSH == nil || *clean.SSH || len(tailnetFindings([]TailnetNode{clean}, "1.104.2")) != 0 {
		t.Fatalf("clean node: %+v", clean)
	}
	if !tailnetVersionLess("1.104.2-tabc", "1.106.0") {
		t.Fatal("version comparison wrong")
	}

	roster := map[string]TailnetNode{
		"n1": {Name: "vps-node-1", Address: "100.64.0.50"},
		"n2": {Name: "sparebox", Address: "100.64.0.92"},
	}
	if k, ok := tailnetRosterKey(roster, "web-vps", "100.64.0.50"); !ok || k != "n1" {
		t.Fatalf("by ip: %q %v", k, ok)
	}
	if k, ok := tailnetRosterKey(roster, "web-vps", "vps-node-1.tail0.ts.net."); !ok || k != "n1" {
		t.Fatalf("by magicdns: %q %v", k, ok)
	}
	if k, ok := tailnetRosterKey(roster, "sparebox", ""); !ok || k != "n2" {
		t.Fatalf("by name: %q %v", k, ok)
	}
	if _, ok := tailnetRosterKey(roster, "web-vps", "203.0.113.9"); ok {
		t.Fatal("matched wrong ip")
	}
}

func TestTailnetExitNodeSeverity(t *testing.T) {
	mk := func(prefs, serve string) TailnetNode {
		n := newTailnetNode()
		tailnetFold(&n, "version=1.104.2\nprefs<<END\n"+prefs+"\nEND\nserve<<END\n"+serve+"\nEND\nself<<END\n{\"Self\":{\"ID\":\"n3\",\"HostName\":\"c\"}}\nEND\n")
		return n
	}
	serve := `{"TCP":{"443":{"HTTPS":true}},"Web":{"c.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:3773"}}}}}`
	server := mk(`{"ExitNodeID": "nExit1", "ExitNodeAllowLANAccess": false}`, serve)
	laptop := mk(`{"ExitNodeID": "nExit1", "ExitNodeAllowLANAccess": true}`, "")
	none := mk(`{"ExitNodeID": ""}`, serve)
	found := tailnetFindings([]TailnetNode{server, laptop, none}, "1.104.2")
	if len(found) != 2 || found[0].Severity != "warn" || !strings.Contains(found[0].Text, "local network") || found[1].Severity != "info" || strings.Contains(found[1].Text, "local network") {
		t.Fatalf("exit node findings: %+v", found)
	}
	if found[0].Fix != "tailscale set --exit-node= on c" {
		t.Fatalf("fix: %q", found[0].Fix)
	}
}

func TestTailnetDNSLinksAndServeDeadAndEndOnLastLine(t *testing.T) {
	_, blocks := tailnetSections("self<<END\r\n{\"Self\": {}\r\n}END\r\ndns<<END\r\n{\"TailscaleDNS\": true}\r\nEND\r\n")
	if blocks["self"] != "{\"Self\": {}\n}\n" || blocks["dns"] != "{\"TailscaleDNS\": true}\n" {
		t.Fatalf("sections: %#v", blocks)
	}

	const linksAnswer = `version=1.106.3
prefs<<END
{"CorpDNS": true}
END
dns<<END
{"TailscaleDNS": true,
 "CurrentTailnet": {"MagicDNSEnabled": true, "MagicDNSSuffix": "tail0.ts.net"},
 "Resolvers": [{"Addr": "9.9.9.9"}]}
END
sysdns<<END
Global:
Link 2 (eth0):
Link 4 (tailscale0): 100.100.100.100 fd7a:115c:a1e0::53
Link 6 (vpn0): 198.51.100.1
Link 7 (wlan0): 192.0.2.1
END
rdomain<<END
Global:
Link 2 (eth0):
Link 4 (tailscale0): tail0.ts.net ~.
Link 6 (vpn0): ~.
Link 7 (wlan0): lan
END
rdefault<<END
Global
         Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
Link 2 (eth0): no
Link 4 (tailscale0): yes
Link 6 (vpn0): yes
Link 7 (wlan0): yes
END
`
	node := newTailnetNode()
	tailnetFold(&node, linksAnswer)
	wantDNS := "dns: every name to tailscale0 (100.100.100.100, fd7a:115c:a1e0::53 -> 9.9.9.9) and vpn0 (198.51.100.1), each asked and the first answer counts; tail0.ts.net to tailscale0 only; lan to wlan0 (192.0.2.1); MagicDNS on"
	if got := tailnetDNSLine(&node); got == nil || *got != wantDNS {
		t.Fatalf("dnsLine:\n got: %v\nwant: %s", got, wantDNS)
	}

	const serveAnswer = `version=1.106.3
prefs<<END
{"RunSSH": false}
END
serve<<END
{"TCP":{"443":{"HTTPS":true,"TCPForward":"127.0.0.1:8080"},"8459":{"TCPForward":"127.0.0.1:18120"},"10000":{"TCPForward":"127.0.0.1:9000"}},"Web":{"alice.tail0.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:8080"}}},"alice.tail0.ts.net:8443":{"Handlers":{"/":{"Proxy":"https://localhost:3000"},"/files":{"Path":"/srv/files"},"/old":{"Proxy":"http://127.0.0.1:6000"}}},"alice.tail0.ts.net:9443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:7777"}}}}}
END
listen<<END
127.0.0.1:8080
*:9000
[::1]:3000
[::]:22
END
self<<END
{"Self":{"ID":"n5","HostName":"alice"}}
END
`
	alice := newTailnetNode()
	alice.Name, alice.Device = "alice", "alice"
	tailnetFold(&alice, serveAnswer)
	found := tailnetFindings([]TailnetNode{alice}, "")
	var dead []string
	for _, f := range found {
		if f.Code == "serve-dead" {
			dead = append(dead, f.Fix)
		}
	}
	wantDead := []string{
		"tailscale serve --https=8443 --set-path=/old off on alice",
		"tailscale serve --tcp=8459 off on alice",
		"tailscale serve --https=9443 off on alice",
	}
	if !reflect.DeepEqual(dead, wantDead) {
		t.Fatalf("dead serve fixes = %v, want %v", dead, wantDead)
	}
	report := TailnetReport{
		SchemaVersion: tailnetSchema,
		Tailnet:       "tail0.ts.net",
		NewestVersion: "1.106.3",
		Nodes:         []TailnetNode{alice},
		Findings:      found,
	}
	text := textTailnet(report)
	wantLine := "\n    serve: :443 -> 127.0.0.1:8080, tcp :443 -> 127.0.0.1:8080, :8443 -> localhost:3000, :8443/files -> /srv/files, :8443/old -> 127.0.0.1:6000 (nothing listens), tcp :8459 -> 127.0.0.1:18120 (nothing listens), :9443 -> 127.0.0.1:7777 (nothing listens), tcp :10000 -> 127.0.0.1:9000\n"
	if !strings.Contains(text, wantLine) {
		t.Fatalf("textTailnet missing serve line:\n%s", text)
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"listeners"`) {
		t.Fatalf("listeners leaked into JSON: %s", raw)
	}
}

func TestTailnetProbeOnlyReads(t *testing.T) {
	for _, probe := range []string{tailnetProbeUnix, tailnetProbeWindows} {
		lower := strings.ToLower(probe)
		for _, word := range []string{"set ", "set-", "up ", "down", "rm ", "funnel ", "login", "flush", "revert"} {
			if strings.Contains(lower, word) {
				t.Errorf("probe contains %q", word)
			}
		}
	}
}

func TestRunTailnetEndToEndWithFakes(t *testing.T) {
	setTestHome(t, t.TempDir())
	oldRoster, oldProbe, oldInv, oldSSH, oldHost, oldToday := tailnetRosterFunc, tailnetProbeFunc, readFleetInventory, serverSSHFunc, serverHostFunc, tailnetTodayFunc
	t.Cleanup(func() {
		tailnetRosterFunc, tailnetProbeFunc, readFleetInventory, serverSSHFunc, serverHostFunc, tailnetTodayFunc = oldRoster, oldProbe, oldInv, oldSSH, oldHost, oldToday
	})
	tailnetTodayFunc = func() int64 { d, _ := tailnetEpochDay("2026-12-28"); return d }
	tailnetRosterFunc = func() (map[string]TailnetNode, string) {
		n := newTailnetNode()
		n.Name, n.OS, n.Address, n.Online, n.Status = "box", "linux", "100.64.0.10", true, "unmanaged"
		n.KeyExpiry, n.KeyExpired = stringPtr("off"), boolPtr(false)
		return map[string]TailnetNode{"n1": n}, "tail0.ts.net"
	}
	readFleetInventory = func(string) (fleetInventory, error) {
		return fleetInventory{
			ThisDevice: "box",
			Devices:    []fleetDevice{{ID: "box", Target: "u@100.64.0.10"}},
			Machines:   []listMachine{{ID: "box", Kind: "device"}},
		}, nil
	}
	tailnetProbeFunc = func(Machine, string) (string, error) {
		return "version=1.106.3\nlock=Tailnet Lock is ENABLED.\nprefs<<END\n{\"RunSSH\": false}\nEND\nserve<<END\n\nEND\nself<<END\n{\"Self\":{\"ID\":\"n1\",\"HostName\":\"box\"}}\nEND\n", nil
	}
	serverHostFunc = func(fleetfile.Server) string { return "" }

	var out bytes.Buffer
	if err := runTailnet(cli.Options{JSON: true}, &out); err != nil {
		t.Fatal(err)
	}
	var report TailnetReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.SchemaVersion != tailnetSchema || report.Tailnet != "tail0.ts.net" || len(report.Nodes) != 1 || report.Nodes[0].Device != "box" {
		t.Fatalf("unexpected report: %+v", report)
	}
	if !strings.Contains(report.Detail, "Tailnet Lock on") {
		t.Fatalf("detail = %q", report.Detail)
	}
}
