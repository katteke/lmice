package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A device's https.toml as `lmice https` writes it: Forgejo's port behind
// nginx on 3443, a push service on loopback behind 2443.
const sampleSites = `# Sites lmice https serves on this device.
[[site]]
name = "forgejo"
port = 3443
to = "http://tailnet:3000"
max_body_mb = 512

[[site]]
name = "ntfy"
port = 2443
to = "http://127.0.0.1:2586"
`

func TestASiteGivesTheServiceItsHTTPSAddress(t *testing.T) {
	sites := httpsSites(sampleSites)
	if len(sites) != 2 || sites[0] != (servedSite{Port: 3443, Upstream: 3000}) {
		t.Fatalf("sites: %+v", sites)
	}
	rows := []serviceRow{
		{ID: "forgejo", URL: "http://server.tailnet.example:3000", Ports: []string{"3000/tcp tailnet", "2222/tcp tailnet"}},
		{ID: "forgejo-path", URL: "http://192.0.2.10:3000/explore?q=1"},
		{ID: "media", URL: "http://server.tailnet.example:8096", Ports: []string{"8096/tcp tailnet"}},
		{ID: "ntfy", Ports: []string{"2586/tcp localhost"}},
		{ID: "served", URL: "https://server.tailnet.example:8447", Ports: []string{"2586/tcp localhost"}},
		{ID: "dns", Ports: []string{"3000/udp tailnet"}},
	}
	siteAddresses(rows, "server.fleet.internal", sites)
	want := map[string]string{
		"forgejo":      "https://server.fleet.internal:3443",
		"forgejo-path": "https://server.fleet.internal:3443/explore?q=1",
		"media":        "http://server.tailnet.example:8096", // no site forwards to its port
		"ntfy":         "https://server.fleet.internal:2443", // no address of its own: the site's
		"served":       "https://server.tailnet.example:8447",
		"dns":          "", // UDP is no web address
	}
	for _, r := range rows {
		if r.URL != want[r.ID] {
			t.Errorf("%s: %q, want %q", r.ID, r.URL, want[r.ID])
		}
	}
	// No sites, an unreadable file or a host that is no name change nothing.
	for _, c := range []struct {
		host, text string
	}{{"server.fleet.internal", ""}, {"server.fleet.internal", "[[site]\nport = x"}, {"bad host;", sampleSites}} {
		rows := []serviceRow{{ID: "forgejo", URL: "http://h:3000"}}
		siteAddresses(rows, c.host, httpsSites(c.text))
		if rows[0].URL != "http://h:3000" {
			t.Errorf("%q %q: %s", c.host, c.text, rows[0].URL)
		}
	}
}

// lmice find reads each device's own sites: a site on one device never
// gives an address to a service on another.
func TestFindGivesEachDeviceOnlyItsOwnSites(t *testing.T) {
	runs := []bridgeAnswer{shippedServices(t)}
	status := "status=begin|plugroot\n[{\"id\":\"forgejo\",\"name\":\"Forgejo\",\"kind\":\"compose\",\"state\":\"online\",\"url\":\"http://h.tailnet.example:3000\",\"ports\":[\"3000/tcp tailnet\"]}]\nstatus=end|plugroot\n"
	decls := map[string]declared{
		"homeserver": {Runs: runs, HTTPSHost: "homeserver.fleet.internal"},
		"spare":      {Runs: runs, HTTPSHost: "spare.fleet.internal"},
	}
	reads := map[string]declarationRead{
		"homeserver": {output: status + sitesBegin + "\n" + sampleSites + "\n" + sitesEnd + "\n"},
		"spare":      {output: status},
	}
	r := findIndex([]Machine{{ID: "homeserver", Kind: "device"}, {ID: "spare", Kind: "device"}}, decls, reads)
	got := map[string]string{}
	for _, f := range r.Results {
		if f.Kind == "service" {
			got[f.Device] = f.URL
		}
	}
	if got["homeserver"] != "https://homeserver.fleet.internal:3443" || got["spare"] != "http://h.tailnet.example:3000" {
		t.Errorf("addresses: %v", got)
	}
}

// selfhostStandIn is the stand-in integration's command: a name no machine has,
// so the script never finds a real one in /usr/local/bin.
const selfhostStandIn = "lmice-test-standin"

// selfhostComponents is a components folder of the test's own with the
// shipped plugroot.toml, the one integration answering services.status,
// its command the stand-in's.
func selfhostComponents(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "components", "plugroot.toml"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(raw), `command = "plugroot"`, `command = "`+selfhostStandIn+`"`, 1)
	if text == string(raw) {
		t.Fatal(`plugroot.toml names no command = "plugroot"`)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "plugroot.toml"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The script runs as a device runs it, against a stand-in integration in a
// HOME of the test's own that holds the device's https.toml.
func TestSelfhostAsksStatusAndDoctorAndGivesTheSitesAddress(t *testing.T) {
	needsPOSIXShell(t)
	home := t.TempDir()
	bin := filepath.Join(home, ".local", "bin")
	conf := filepath.Join(home, ".config", "linuxmice")
	for _, d := range []string{bin, conf} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(conf, "https.toml"), []byte(sampleSites), 0o644); err != nil {
		t.Fatal(err)
	}
	stand := `#!/bin/sh
case "$1 $2" in
"status --json") echo '[{"id":"forgejo","name":"Forgejo","kind":"compose","state":"online","url":"http://box.tailnet.example:3000","ports":["3000/tcp tailnet"],"optional":false},{"id":"extra","name":"Extra","kind":"systemd","state":"offline","url":null,"optional":true}]' ;;
"doctor --json") echo '[{"severity":"ok","check":"disk","message":"fine"},{"severity":"warn","check":"ufw","message":"broad rule"}]'; exit 1 ;;
*) exit 2 ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, selfhostStandIn), []byte(stand), 0o755); err != nil {
		t.Fatal(err)
	}
	old := selfhostRun
	t.Cleanup(func() { selfhostRun = old })
	selfhostRun = func(m Machine, this, script string) (string, error) {
		if strings.Contains(script, "signup|") {
			// The sign-up read asks the app over the network: not here
			// (TestSelfhostSaysWhoCanSignUp).
			return "", nil
		}
		cmd := exec.Command("sh", "-s")
		cmd.Stdin = strings.NewReader(shellBlock(script))
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home}
		out, err := cmd.Output()
		return string(out), err
	}
	dir := selfhostComponents(t)
	r, err := selfhostStatus(Machine{ID: "box"}, "laptop", dir, nil, "fleet.example")
	if err != nil {
		t.Fatal(err)
	}
	if r.Schema != selfhostSchema || r.Device != "box" || r.Status != "attention" || r.Counts != (SelfhostCounts{Services: 2, Online: 1, OptionalNotOnline: 1, Warnings: 1}) {
		t.Errorf("report: %+v", r)
	}
	if len(r.Services) != 2 || r.Services[0].URL != "https://box.fleet.example:3443" || r.Services[1].URL != "" || r.Services[1].Ports == nil {
		t.Errorf("services: %+v", r.Services)
	}
	if len(r.Checks) != 2 || r.Checks[1].Check != "ufw" {
		t.Errorf("checks: %+v", r.Checks)
	}
	if text := textSelfhost(r); !strings.Contains(text, "https://box.fleet.example:3443") || !strings.Contains(text, "warn  ufw: broad rule") || !strings.Contains(text, "(optional)") {
		t.Errorf("text:\n%s", text)
	}

	// Without https.toml the address is the integration's own.
	if err := os.Remove(filepath.Join(conf, "https.toml")); err != nil {
		t.Fatal(err)
	}
	r, _ = selfhostStatus(Machine{ID: "box"}, "laptop", dir, nil, "fleet.example")
	if r.Services[0].URL != "http://box.tailnet.example:3000" {
		t.Errorf("no sites: %+v", r.Services[0])
	}

	// No integration there: absent, and optional.
	if err := os.Remove(filepath.Join(bin, selfhostStandIn)); err != nil {
		t.Fatal(err)
	}
	r, err = selfhostStatus(Machine{ID: "box"}, "laptop", dir, nil, "fleet.example")
	if err != nil || r.Status != "absent" || !strings.Contains(r.Detail, "not installed on this device") || r.Services == nil || r.Checks == nil {
		t.Errorf("absent: %+v %v", r, err)
	}
}

func TestSelfhostWithoutAnAnswer(t *testing.T) {
	old := selfhostRun
	t.Cleanup(func() { selfhostRun = old })
	selfhostRun = func(m Machine, this, script string) (string, error) {
		return "", errors.New("box: no answer within 1m30s")
	}
	dir := selfhostComponents(t)
	if r, _ := selfhostStatus(Machine{ID: "box"}, "laptop", dir, nil, "fleet.example"); r.Status != "unreachable" || !strings.Contains(r.Detail, "no answer") {
		t.Errorf("unreachable: %+v", r)
	}
	// Turned off here: not asked here; another device is still asked.
	if r, _ := selfhostStatus(Machine{ID: "laptop"}, "laptop", dir, []string{"plugroot"}, "fleet.example"); r.Status != "disabled" || !strings.Contains(r.Detail, "lmice integrations enable") {
		t.Errorf("disabled: %+v", r)
	}
	if r, _ := selfhostStatus(Machine{ID: "laptop"}, "laptop", t.TempDir(), nil, "fleet.example"); r.Status != "absent" || !strings.Contains(r.Detail, "no integration here answers services.status") {
		t.Errorf("no integration: %+v", r)
	}
	selfhostRun = func(m Machine, this, script string) (string, error) {
		return "status=error|plugroot plugroot: Permission denied\n", nil
	}
	if _, err := selfhostStatus(Machine{ID: "box"}, "laptop", dir, nil, "fleet.example"); err == nil || !strings.Contains(err.Error(), "Permission denied") {
		t.Errorf("a failed status: %v", err)
	}
}

// Optional services and checks that pass need no attention (ported from
// Rust's selfhost.rs).
func TestOptionalServicesAndPassingChecksNeedNoAttention(t *testing.T) {
	r := summariseSelfhost("homeserver", []serviceRow{{ID: "forgejo", State: "online"}, {ID: "project-a", State: "offline", Optional: true}}, []DoctorCheck{{Severity: "ok", Check: "ufw"}})
	if r.Status != "ok" || r.Counts.OptionalNotOnline != 1 {
		t.Errorf("%+v", r)
	}
	r = summariseSelfhost("homeserver", []serviceRow{{ID: "forgejo", State: "partial"}}, nil)
	if r.Status != "attention" || r.Counts.NotOnline != 1 || r.Checks == nil {
		t.Errorf("%+v", r)
	}
	if got := doctorChecks(doctorBegin + "\nnot json\n" + doctorEnd + "\n"); got == nil || len(got) != 0 {
		t.Errorf("a doctor that printed no JSON: %+v", got)
	}
}
