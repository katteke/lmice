package gui

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// A device Tailscale says is offline is off, the owner's choice: calm, with
// the day it was last seen, after the devices that answer. One the fleet
// keeps on, or one Tailscale sees but SSH does not reach, stays red.
func TestAnOffDeviceIsShownCalmAndLast(t *testing.T) {
	devices := []map[string]any{
		{"id": "laptop", "state": "unreachable", "detail": "laptop is offline (Tailscale; last seen 2026-11-27)", "duration_ms": 0},
		{"id": "server", "state": "online", "detail": "this device (no SSH needed)", "duration_ms": 0},
		{"id": "desktop", "state": "unreachable", "detail": "Connection timed out", "duration_ms": 5000},
		{"id": "nas", "state": "unreachable", "detail": "nas is offline (Tailscale; last seen 2026-12-01)", "duration_ms": 0},
		{"id": "pc", "state": "online", "detail": "non-interactive SSH succeeded", "duration_ms": 80},
	}
	given, _ := json.Marshal(devices)
	out := runPageScript(t, "device-state", pageStandIns+"const state = { views: {} }; function api() { return Promise.resolve({ data: {} }); }",
		"const d = "+string(given)+"; const kept = ['nas'];"+
			"console.log(JSON.stringify({ order: devicesInOrder(d, kept).map((x) => x.id), cells: d.map((x) => deviceStateCell(x, false, kept)), off: d.map((x) => deviceOff(x, kept)) }));")
	var got struct {
		Order []string
		Cells []string
		Off   []bool
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if want := "server pc desktop nas laptop"; strings.Join(got.Order, " ") != want {
		t.Errorf("order %v, want %s", got.Order, want)
	}
	if got.Cells[0] != `<span class="dev-off" title="laptop is offline (Tailscale; last seen 2026-11-27)">off · last seen 2026-11-27</span>` {
		t.Errorf("an off device: %s", got.Cells[0])
	}
	for i, id := range []string{"desktop", "nas"} {
		cell := got.Cells[2+i]
		if !strings.Contains(cell, "[not answering]") || strings.Contains(cell, "dev-off") {
			t.Errorf("%s should answer and does not, so it stays an alarm: %s", id, cell)
		}
	}
	if want := []bool{true, false, false, false, false}; !slices.Equal(got.Off, want) {
		t.Errorf("off: %v, want %v", got.Off, want)
	}
}

// Devices opens with the table; adding a device is below it, closed until
// opened (or opened by #devices/add).
func TestDevicesOpensWithTheTable(t *testing.T) {
	start := strings.Index(fleetHTML, "    function renderDevices(data) {")
	if start < 0 {
		t.Fatal("renderDevices not found")
	}
	body := fleetHTML[start:]
	body = body[:strings.Index(body, "\n    }\n")]
	table, add := strings.Index(body, `<table class="devices">`), strings.Index(body, "${addDevicePanel()}")
	if table < 0 || add < table {
		t.Errorf("Add a device is not below the device table")
	}
	if !strings.Contains(fleetHTML, `<details class="add-device" id="addDevice" data-section="add"${open ? " open" : ""}><summary>Add a device</summary>`) ||
		!strings.Contains(fleetHTML, `const open = state.addOpen || state.section === "add" || !!state.joinCode;`) {
		t.Error("Add a device is not a disclosure that #devices/add and a live join line open")
	}
}

// A service a timer starts, inactive between runs, waits for its timer; a
// static one waits to be started; a disabled one is off; none is unknown.
// Another inactive one stays unknown, a failed one critical.
func TestATimerServiceBetweenRunsIsNotUnknown(t *testing.T) {
	services := []map[string]string{
		{"kind": "user", "name": "backup.service", "state": "inactive", "detail": "static"},
		{"kind": "user", "name": "backup.timer", "state": "active", "detail": "enabled"},
		{"kind": "system", "name": "report.service", "state": "inactive", "detail": "static"},
		{"kind": "system", "name": "old.service", "state": "inactive", "detail": "disabled"},
		{"kind": "system", "name": "odd.service", "state": "inactive", "detail": "enabled"},
		{"kind": "system", "name": "web.service", "state": "failed", "detail": "enabled"},
	}
	given, _ := json.Marshal(services)
	out := runPageScript(t, "service-state", pageStandIns, "const s = "+string(given)+"; const timers = serviceTimers(s); console.log(JSON.stringify(s.map((x) => serviceStateCell(x, timers))));")
	var got []string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	want := []string{
		`<span class="muted">waits for its timer</span>`,
		`[ok] <span class="muted">active</span>`,
		`<span class="muted">waits to be started</span>`,
		`<span class="muted">off (disabled)</span>`,
		`[unknown] <span class="muted">inactive</span>`,
		`[critical] <span class="muted">failed</span>`,
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%s: %s, want %s", services[i]["name"], got[i], want[i])
		}
	}
}

// The Devices table fits the page: a long detail is its first sentence with
// the whole behind a disclosure, the cell wraps anywhere, and the table sits
// in a container that scrolls sideways on its own, never the page.
func TestDevicesDetailIsShortAndWraps(t *testing.T) {
	long := "Disk is nearly full: " + strings.Repeat("a-long-unbroken-token-", 10) + " and more words after it"
	given, _ := json.Marshal([]string{"ok", long})
	out := runPageScript(t, "device-detail", pageStandIns,
		"const g = "+string(given)+"; console.log(JSON.stringify([deviceDetail(g[0]), deviceDetail(g[1], '<br>battery 50%'), deviceDetail('ok', '<br>busiest: x 9%<br>battery 50%')]));")
	var got []string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got[0] != "ok" {
		t.Errorf("a short detail: %s", got[0])
	}
	if want := `<details class="dev-detail"><summary title="` + long + `">Disk is nearly full: <span class="muted">(1 more)</span></summary><div>` + long + `<br>battery 50%</div></details>`; got[1] != want {
		t.Errorf("a long detail is not summarised with the whole behind a disclosure:\n%s\nwant\n%s", got[1], want)
	}
	if want := `<details class="dev-detail"><summary title="ok">ok <span class="muted">(2 more)</span></summary><div>busiest: x 9%<br>battery 50%</div></details>`; got[2] != want {
		t.Errorf("a short detail with more lines:\n%s\nwant\n%s", got[2], want)
	}
	for _, rule := range []string{
		`.scroll { overflow-x: auto;`,
		`table.devices td.detail { min-width: 12em; max-width: 28em; overflow-wrap: anywhere; word-break: break-word; }`,
		`table.devices td.detail code { overflow-wrap: anywhere; word-break: break-all; white-space: normal; }`,
		`table.devices td button, table.devices span.dev-off { white-space: normal; }`,
		`<div class="scroll device-list"><table class="devices"><thead>`,
		`cell.dataset.label = table.tHead.rows[0].cells[cell.cellIndex].textContent;`,
		`table.devices td[data-label]::before { content: attr(data-label);`,
		"<td class=\"detail\">${deviceDetail(h.detail, `",
		`<td colspan="7" class="detail">${deviceDetail(`,
	} {
		if !strings.Contains(fleetHTML, rule) {
			t.Errorf("fleet.html lacks %q", rule)
		}
	}
}

func TestServicesAndPortsShowProblemsFirst(t *testing.T) {
	runPageScript(t, "service-state", pageStandIns, `
const assert = require("node:assert/strict");
const state = {caps:{actions_enabled:false}}, dom = {opsResult:{}, cards:{}}, $ = id => dom[id];
showServices({services:[
  {name:"ready", state:"running"},
  {name:'bad"<', state:"running (unhealthy)", detail:"<script>"}
]});
const services = dom.opsResult.innerHTML;
assert.match(services, /^<details[^>]+ open>[\s\S]*?bad&quot;&lt;/);
assert.ok(services.indexOf("[critical]") < services.indexOf("[ok]"));
assert.match(services, /data-restart="bad&quot;&lt;" disabled/);
assert.match(services, /&lt;script&gt;/);
assert.equal(services.split('role="status"').length, 3);
showPorts({findings:[{severity:"warn",title:"Check reach"}], ports:[
  {port:123, rules:null}, {port:456, open_to_anyone:true, open_why:"<rule>"}
]});
const ports = dom.opsResult.innerHTML;
assert.ok(ports.includes("Check reach") && ports.indexOf("Check reach") < ports.indexOf("<details"));
assert.match(ports, /<details[^>]+ open>\s*<summary><b>456/);
assert.match(ports, /&lt;rule&gt;/);
assert.match(ports, /No matching firewall rules/);
showServices({});
assert.match(dom.opsResult.innerHTML, /No services/);
showPorts({});
assert.match(dom.opsResult.innerHTML, /No listeners/);
`)
}
