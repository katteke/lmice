package gui

import (
	"encoding/json"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// runPageScript runs the part of fleet.html between two markers with node,
// after prelude (stand-ins for the page's helpers) and before tail (what
// prints the answer); where node is missing the test says so and skips.
func runPageScript(t *testing.T, marker, prelude, tail string) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed here: the page's script was not checked")
	}
	begin := strings.Index(fleetHTML, "// "+marker+":begin")
	end := strings.Index(fleetHTML, "// "+marker+":end")
	if begin < 0 || end < begin {
		t.Fatalf("fleet.html: the %s markers are missing", marker)
	}
	run := exec.Command(node, "--input-type=commonjs")
	run.Stdin = strings.NewReader(prelude + "\n" + fleetHTML[begin:end] + "\n" + tail + "\n")
	raw, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, raw)
	}
	return string(raw)
}

// The page's helpers, plainly: esc, pill and the buttons as text a test
// can read.
const pageStandIns = `
function esc(v) { return String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
function pill(code) { return "[" + code + "]"; }
function personText(text) { return String(text ?? ""); }
function attCommandLine(command) { return "<code>" + esc(command) + "</code>"; }
function jobButton(label, job, command, note, fields = {}) { return "<button data-job=\"" + job + "\" data-command=\"" + esc(command) + "\" data-note=\"" + esc(note) + "\" data-device=\"" + esc(fields.device || "") + "\">" + esc(label) + "</button>"; }
`

// The VPN page shows each check with ok, warn or broken, and on a VPN
// lmice set up the kill switch as an on/off switch whose confirmation says
// the VPN restarts for a few seconds, and Turn the VPN off; with changes
// off, the commands to run instead. A provider's app on Windows has its
// steps and no switch.
func TestVPNPageShowsEachCheckAndTheKillSwitch(t *testing.T) {
	row := map[string]any{"device": "server", "status": "broken", "interface": "vpn0", "kill_switch": true, "detail": "", "checks": []map[string]string{
		{"name": "route", "state": "ok", "detail": "the internet goes through vpn0"},
		{"name": "tailnet", "state": "broken", "detail": "the tailnet peer 100.64.0.9 is reached through vpn0, not tailscale0"},
		{"name": "dns", "state": "unknown", "detail": "not read"},
		{"name": "link:lmice0", "state": "ok", "detail": "lmice0's peer the physical way"},
	}}
	windows := map[string]any{"device": "pc", "status": "on", "checks": []map[string]string{}, "steps": []string{"Open the provider's app", "Turn on LAN access"}}
	given, _ := json.Marshal([]any{row, windows})
	out := runPageScript(t, "vpn-page", pageStandIns+"const state = { caps: { actions_enabled: true } };",
		"const rows = "+string(given)+"; console.log(JSON.stringify({ on: rows.map(vpnDevice), off: (state.caps.actions_enabled = false, vpnDevice(rows[0])) }));")
	var got struct {
		On  []string
		Off string
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	server, pc := got.On[0], got.On[1]
	for _, want := range []string{
		"The internet&#39;s route</th><td>[ok]", "The tailnet</th><td>[broken]", "DNS</th><td>[warn]", "The link lmice0</th><td>[ok]",
		`role="switch" aria-checked="true"`, `data-job="vpn-kill-switch" data-id="off" data-device="server"`,
		`data-command="lmice vpn kill-switch off -d server -y"`, "restarts for a few seconds",
		`data-job="vpn-off"`, `data-command="lmice vpn off -d server -y"`, `data-vpn-read="server"`,
	} {
		if !strings.Contains(server, want) {
			t.Errorf("the server's panel has no %s:\n%s", want, server)
		}
	}
	if strings.Contains(pc, "switch") || strings.Contains(pc, "vpn-off") || !strings.Contains(pc, "<li>Turn on LAN access</li>") {
		t.Errorf("a provider's app: %s", pc)
	}
	if strings.Contains(got.Off, `role="switch"`) || !strings.Contains(got.Off, "<code>lmice vpn kill-switch off -d server -y</code>") {
		t.Errorf("with changes off: %s", got.Off)
	}
}

func TestVPNPageShowsSavedAndNamespaceRows(t *testing.T) {
	hostOn := map[string]any{
		"device": "server", "status": "on", "interface": "vpn0", "kill_switch": false,
		"saved": []string{"alpha", "beta"},
		"checks": []map[string]string{
			{"name": "route", "state": "ok", "detail": "the internet goes through vpn0"},
			{"name": "server", "state": "ok", "detail": "alpha (192.0.2.10:51820)"},
		},
	}
	hostBroken := map[string]any{
		"device": "server", "status": "broken", "interface": "vpn0", "kill_switch": false,
		"saved": []string{"alpha", "beta"},
		"checks": []map[string]string{
			{"name": "route", "state": "broken", "detail": "wrong route"},
			{"name": "server", "state": "ok", "detail": "alpha (192.0.2.10:51820)"},
		},
	}
	nsOn := map[string]any{
		"device": "server", "namespace": "p2p", "status": "on", "interface": "wgp2p",
		"routes": []string{"default dev wgp2p", "10.200.200.0/30 dev vp2p-n"},
		"checks": []map[string]string{
			{"name": "route", "state": "ok", "detail": "the only way out is wgp2p"},
			{"name": "port", "state": "ok", "detail": "40001"},
		},
	}
	nsBroken := map[string]any{
		"device": "server", "namespace": "p2p", "status": "broken", "interface": "wgp2p",
		"routes": []string{"default dev wgp2p"},
		"checks": []map[string]string{
			{"name": "route", "state": "broken", "detail": "leak"},
			{"name": "port", "state": "unknown", "detail": "no port"},
		},
	}
	given, _ := json.Marshal([]any{hostOn, hostBroken, nsOn, nsBroken})
	out := runPageScript(t, "vpn-page", pageStandIns+"const state = { caps: { actions_enabled: true } };",
		"const rows = "+string(given)+"; console.log(JSON.stringify(rows.map(vpnDevice)));")
	var got []string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for i, name := range []string{"hostOn", "hostBroken"} {
		for _, want := range []string{"The VPN server</th><td>[ok]", "<p class=\"muted\"><b>Saved</b> alpha, beta</p>"} {
			if !strings.Contains(got[i], want) {
				t.Errorf("%s missing %s:\n%s", name, want, got[i])
			}
		}
	}
	for i, name := range []string{"nsOn", "nsBroken"} {
		html := got[i+2]
		for _, want := range []string{`data-section="vpn-server-p2p"`, "<h3>server, namespace p2p ", "Forwarded port</th>", "<b>Routes</b> <code>default dev wgp2p"} {
			if !strings.Contains(html, want) {
				t.Errorf("%s missing %s:\n%s", name, want, html)
			}
		}
		for _, bad := range []string{`role="switch"`, "vpn-kill-switch", "vpn-off"} {
			if strings.Contains(html, bad) {
				t.Errorf("%s must not contain %s:\n%s", name, bad, html)
			}
		}
	}
}

// The VPN's view and its two changes run fixed lmice words, and nothing
// but on or off reaches the kill switch.
func TestVPNJobsRunFixedWords(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "vpn-kill-switch", ID: "off", Device: "server"})
	if err != nil || !changes || strings.Join(args, " ") != "--yes vpn kill-switch off --device server --format json" {
		t.Fatalf("%v %v %v", args, changes, err)
	}
	args, _, err = linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "vpn-off", Device: "server"})
	if err != nil || strings.Join(args, " ") != "--yes vpn off --device server --format json" {
		t.Fatalf("%v %v", args, err)
	}
	for _, bad := range []LinuxMiceJobRequest{{Kind: "vpn-kill-switch", ID: "maybe", Device: "server"}, {Kind: "vpn-kill-switch", ID: "on", Device: "-x"}, {Kind: "vpn-off", Device: "a b"}} {
		if _, _, err := linuxmiceJobArgs(bad); err == nil {
			t.Errorf("%+v was taken", bad)
		}
	}
	if got := strings.Join(linuxmiceViews["vpn"], " "); got != "vpn --fleet --format json" {
		t.Fatalf("the VPN view runs %s", got)
	}
}

// A search for a feature opens its page: the page whose view runs its
// command (the views' commands as capabilities serves them), a panel's
// page for a view drawn on another page, or the page named as the
// command; a feature with no page has none.
func TestAFeatureFoundOpensItsPage(t *testing.T) {
	views, _ := json.Marshal(linuxmiceViewCommands())
	pages := map[string]bool{}
	for _, m := range regexpPageKeys.FindAllStringSubmatch(fleetHTML[strings.Index(fleetHTML, "const PAGES = {"):], -1) {
		pages[m[1]] = true
	}
	pagesJSON, _ := json.Marshal(pages)
	ids := []string{"vpn", "power recover", "net", "tailnet", "backups", "fleet file", "health", "attention", "zzqxv"}
	idsJSON, _ := json.Marshal(ids)
	out := runPageScript(t, "feature-page", "const PAGES = "+string(pagesJSON)+"; const state = {};",
		"const views = "+string(views)+"; console.log(JSON.stringify("+string(idsJSON)+".map((id) => featurePage({ id }, views))));")
	var got []string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	want := []string{"vpn", "devices", "net", "tailnet", "backups", "fleetfile", "devices", "attention", ""}
	if !slices.Equal(got, want) {
		t.Fatalf("pages %v, want %v", got, want)
	}
	if v := linuxmiceViewCommands(); v["power-recover"] != "power recover" || v["vpn"] != "vpn" || v["devices"] != "fleet status" {
		t.Fatalf("views: %v", v)
	}
	if _, ok := linuxmiceViewCommands()["local"]; ok {
		t.Fatal("the view that is not served is offered")
	}
}

// Attention puts what cut a device's internet first, critical first, each
// with the button its item carries (a page link is not one).
func TestAttentionPutsTheNetworkFirst(t *testing.T) {
	items := []map[string]any{
		{"id": "health:box:disk-full", "severity": "critical", "subject": "box", "title": "box: disk full"},
		{"id": "vpn:server:held", "severity": "warn", "subject": "server", "title": "server: the VPN is down and the kill switch holds the internet off", "network": true,
			"action": map[string]any{"kind": "vpn-off", "device": "server", "label": "Turn the VPN off: plain internet back", "command": "lmice vpn off -d server -y"}},
		{"id": "health:server:no-default-route", "severity": "critical", "subject": "server", "title": "server: no default route", "network": true,
			"action": map[string]any{"kind": "service-restart", "id": "NetworkManager", "device": "server", "label": "Restart NetworkManager"}},
		{"id": "vpn:laptop:broken", "severity": "warn", "subject": "laptop", "title": "laptop: the VPN and the fleet's ways do not work together", "network": true,
			"action": map[string]any{"kind": "open", "id": "vpn", "label": "Open VPN"}},
	}
	given, _ := json.Marshal(map[string]any{"items": items})
	out := runPageScript(t, "attention-groups", "", "console.log(JSON.stringify(attentionNetwork("+string(given)+")));")
	var got []struct {
		ID, Device, Title string
		Action            *struct{ Kind, Device string }
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if len(got) != 3 || got[0].ID != "health:server:no-default-route" || got[0].Title != "No default route" || got[0].Action == nil || got[0].Action.Kind != "service-restart" {
		t.Fatalf("%s", out)
	}
	if got[1].Action == nil || got[1].Action.Kind != "vpn-off" || got[1].Device != "server" || got[2].Action != nil {
		t.Fatalf("%s", out)
	}
	if !strings.Contains(fleetHTML, `"vpn-off": (id, device) => `+"`lmice vpn off -d ${device} -y`") {
		t.Fatal("Attention's vpn-off button has no command")
	}
}

// regexpPageKeys reads the page names of fleet.html's PAGES, one per line.
var regexpPageKeys = regexp.MustCompile(`(?m)^      "?([a-z][a-z-]*)"?: \["`)
