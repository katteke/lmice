package gui

import (
	"encoding/json"
	"strings"
	"testing"
)

// Network opens with each device's internet, from health, the VPN check
// and Attention's network items: trouble first, the devices that are off
// last and calm; lmice's own WireGuard network follows under its own
// heading.
func TestNetworkOpensWithEachDevicesInternet(t *testing.T) {
	health := map[string]any{"devices": []map[string]any{
		{"device": "laptop", "status": "offline", "detail": "laptop is offline (Tailscale; last seen 2026-11-27)", "os": ""},
		{"device": "server", "status": "ok", "detail": "nothing needs attention", "os": "Linux"},
		{"device": "box", "status": "critical", "detail": "", "os": "Linux", "no_default_route": true, "network_service": "NetworkManager.service"},
		{"device": "pc", "status": "ok", "detail": "", "os": "Windows"},
	}}
	vpn := map[string]any{"devices": []map[string]any{
		{"device": "server", "status": "on", "interface": "vpn0", "kill_switch": true, "checks": []map[string]string{
			{"name": "route", "state": "ok", "detail": "the internet goes through vpn0"},
			{"name": "lan", "state": "ok", "detail": "the LAN's router 192.0.2.1 is reached on eth0"},
		}},
	}}
	attention := map[string]any{"items": []map[string]any{
		{"id": "health:box:no-default-route", "subject": "box", "severity": "critical", "title": "box: no default route", "network": true},
		{"id": "disk:server", "subject": "server", "severity": "warn", "title": "server: disk 90% full"},
	}}
	h, _ := json.Marshal(health)
	v, _ := json.Marshal(vpn)
	a, _ := json.Marshal(attention)
	out := runPageScript(t, "internet-page", pageStandIns, "console.log(JSON.stringify(internetRows("+string(h)+", "+string(v)+", "+string(a)+")));")
	var rows string
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	at := func(s string) int { return strings.Index(rows, "<b>"+s+"</b>") }
	if !(at("box") >= 0 && at("box") < at("server") && at("server") < at("pc") && at("pc") < at("laptop")) {
		t.Errorf("not trouble first, off last:\n%s", rows)
	}
	for _, want := range []string{
		`[critical] no internet`, `[critical] none <span class="muted">(NetworkManager.service brings it up)</span>`, `[critical] no default route`,
		`[ok] online`, `the internet goes through vpn0<br><span class="muted">the LAN&#39;s router 192.0.2.1 is reached on eth0</span>`, `[on] <span class="muted mono">vpn0</span> <span class="muted">kill switch on</span>`,
		`not read on Windows`, `<tr class="dev-off"><td><b>laptop</b></td><td><span class="dev-off">off · last seen 2026-11-27</span>`,
	} {
		if !strings.Contains(rows, want) {
			t.Errorf("the rows have no %s:\n%s", want, rows)
		}
	}
	if strings.Contains(rows, "disk 90%") {
		t.Error("an item not marked network is on the Network page")
	}
}

// The internet part comes before lmice's own network, which has its own
// heading, also when lmice's own network gives no answer.
func TestNetworkPutsTheInternetFirst(t *testing.T) {
	start := strings.Index(fleetHTML, "    function renderNet(data) {")
	body := fleetHTML[start:]
	body = body[:strings.Index(body, "\n    }\n")]
	if !strings.Contains(body, `$("view").innerHTML = internetPanel() + OWN_NET_HEAD +`) {
		t.Error("renderNet does not open with the internet, then lmice's own network")
	}
	if !strings.Contains(fleetHTML, `const OWN_NET_HEAD = `+"`"+`<h3 data-section="own" class="own-net">lmice's own network (when Tailscale is down)</h3>`+"`") {
		t.Error("lmice's own network has no heading of its own")
	}
	if !strings.Contains(fleetHTML, `$("view").innerHTML = internetPanel() + OWN_NET_HEAD + failBox("lmice's own network"`) {
		t.Error("without lmice's own network, the internet part is not shown")
	}
}
