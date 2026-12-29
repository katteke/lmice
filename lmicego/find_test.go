package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
)

// What an integration's status printed on a server: one service with an
// address, one with a scheme no browser opens, and one already in the
// fleet file's services.
const findStatus = `status=begin|plugroot
[{"id":"vaultwarden","name":"Vaultwarden","kind":"compose","state":"online","detail":"selfhost-vaultwarden: healthy","url":"https://homeserver.example.internal:8449","ports":["8449/tcp tailnet"]},
 {"id":"files","name":"File share","kind":"systemd","state":"offline","url":"javascript:alert(1)","ports":[]},
 {"id":"lmice-inbox","name":"Inbox","kind":"user-systemd","state":"online","url":null}]
status=end|plugroot
`

func findMachines() []Machine {
	return []Machine{
		{ID: "homeserver", Kind: "device", Does: "The server: a password manager, a git forge"},
		{ID: "oldlaptop", Kind: "device", Offline: "oldlaptop is offline (Tailscale; last seen 2026-10-06)"},
		{ID: "tvpc", Kind: "device", Windows: true},
		{ID: "shop", Kind: "server", Does: "the web shop"},
	}
}

func TestFindListsWhatTheIntegrationsReport(t *testing.T) {
	runs := declared{Runs: []bridgeAnswer{shippedServices(t)}, Services: []string{"lmice-inbox", "lmice-agents.service", "bad name"}}
	decls := map[string]declared{
		"homeserver": runs,
		"oldlaptop":  {Runs: runs.Runs, Unknown: []string{"nothing"}},
	}
	reads := map[string]declarationRead{
		"homeserver": {output: findStatus},
		"oldlaptop":  {err: errors.New("oldlaptop: oldlaptop is offline")},
	}
	r := findIndex(findMachines(), decls, reads)
	byID := map[string]FoundItem{}
	for _, f := range r.Results {
		byID[f.Device+"/"+f.ID] = f
	}
	vw := byID["homeserver/vaultwarden"]
	if vw.Kind != "service" || vw.URL != "https://homeserver.example.internal:8449" || vw.How != "compose" || vw.FromName != "Plugroot" || vw.Command != "lmice selfhost -d homeserver" || len(vw.Ports) != 1 {
		t.Errorf("vaultwarden: %+v", vw)
	}
	if byID["homeserver/files"].URL != "" {
		t.Error("an address no browser should open was kept")
	}
	if f := byID["homeserver/lmice-inbox"]; f.From != "plugroot" {
		t.Errorf("a service the integration reports is listed again from the fleet file: %+v", f)
	}
	if f := byID["homeserver/lmice-agents"]; f.From != fromFleetFile || f.How != "user-unit" {
		t.Errorf("the fleet file's own service: %+v", f)
	}
	if _, ok := byID["homeserver/bad name"]; ok {
		t.Error("a name lmice would not put in a command was listed")
	}
	if f := byID["shop/shop"]; f.Kind != "server" || f.Does != "the web shop" {
		t.Errorf("a server: %+v", f)
	}
	if f := byID["oldlaptop/oldlaptop"]; f.Kind != "device" || f.Offline == "" {
		t.Errorf("an offline device: %+v", f)
	}
	notes := strings.Join(r.Notes, "\n")
	if !strings.Contains(notes, "oldlaptop's services were not read: oldlaptop: oldlaptop is offline") || !strings.Contains(notes, "oldlaptop: the fleet file says it runs nothing") {
		t.Errorf("notes: %s", notes)
	}
	// Every word must match, case ignored; a name that is the word first.
	got := matchFound(r.Results, findWords([]string{"VAULT"}))
	if len(got) != 1 || got[0].ID != "vaultwarden" {
		t.Errorf("vault: %+v", got)
	}
	got = matchFound(r.Results, findWords([]string{"homeserver"}))
	if len(got) < 4 || got[0].Kind != "device" || got[0].ID != "homeserver" {
		t.Errorf("homeserver first: %+v", got)
	}
	if got := matchFound(r.Results, findWords([]string{"password manager"})); len(got) != 1 || got[0].ID != "homeserver" {
		t.Errorf("what a device is for: %+v", got)
	}
	if got := matchFound(r.Results, findWords([]string{"8449"})); len(got) != 1 || got[0].ID != "vaultwarden" {
		t.Errorf("a port: %+v", got)
	}
	if got := matchFound(r.Results, findWords([]string{"tailnet"})); len(got) != 0 {
		t.Errorf("a port's reach matched: %+v", got)
	}
	if got := matchFound(r.Results, findWords([]string{"vault", "shop"})); len(got) != 0 {
		t.Errorf("not every word matched: %+v", got)
	}
}

// The whole command, against a fleet of the test's own: only a device that
// declares services is asked, and the JSON says what was looked for.
func TestFindAsksOnlyTheDevicesThatDeclare(t *testing.T) {
	needsPOSIXShell(t)
	fakeFleet(t)
	shippedComponents(t)
	savedFile, savedRun := declaredDevices, declaredRun
	defer func() { declaredDevices, declaredRun = savedFile, savedRun }()
	declaredDevices = func() ([]fleetfile.Device, error) {
		return []fleetfile.Device{{Name: "homeserver", Runs: []string{"plugroot"}}, {Name: "sparebox"}}, nil
	}
	var asked []string
	declaredRun = func(m Machine, this, script string) (string, error) {
		asked = append(asked, m.ID)
		if strings.Contains(script, "curl") {
			t.Error("find asked the checks too")
		}
		return findStatus, nil
	}
	out := new(strings.Builder)
	if err := runFind(cli.Options{JSON: true, Rest: []string{"Vaultwarden"}}, out); err != nil {
		t.Fatal(err)
	}
	var r FindReport
	if err := json.Unmarshal([]byte(out.String()), &r); err != nil {
		t.Fatal(err)
	}
	if strings.Join(asked, " ") != "homeserver" || len(r.Results) != 1 || r.Results[0].URL == "" || r.Words[0] != "vaultwarden" || r.Schema != findSchema {
		t.Errorf("asked %v: %s", asked, out)
	}
	out.Reset()
	if err := runFind(cli.Options{Rest: []string{"nosuchthing"}}, out); err != nil || !strings.Contains(out.String(), `nothing matches "nosuchthing"`) {
		t.Errorf("%v %s", err, out)
	}
	for _, bad := range []cli.Options{{Rest: []string{"--weird"}}, {Fleet: true}, {Devices: []string{"homeserver"}}} {
		if err := runFind(bad, out); cli.ExitCode(err) != 2 {
			t.Errorf("%+v: %v", bad, err)
		}
	}
}

// lmice's own features are the guide's tasks: "vpn" finds the VPN, with
// its command and what it does; "network" finds lmice's own network and
// whether a machine comes back after its network adapter hangs; a word
// lmice has no feature for finds none; a feature of a module that is off
// here is not listed.
func TestFindFeaturesFromTheGuide(t *testing.T) {
	features := findFeatures(guideBuiltLines(), attentionModules{})
	byID := map[string]FoundItem{}
	for _, f := range features {
		if f.Kind != "feature" || f.ID == "" || f.Does == "" || !strings.Contains(f.Command, "lmice ") {
			t.Errorf("a feature without its path, task or command: %+v", f)
		}
		if _, twice := byID[f.ID]; twice {
			t.Errorf("%s listed twice", f.ID)
		}
		byID[f.ID] = f
	}
	got := matchFound(features, findWords([]string{"vpn"}))
	if len(got) == 0 || got[0].ID != "vpn" || !strings.Contains(got[0].Command, "lmice vpn --fleet") || !strings.Contains(got[0].Does, "VPN") {
		t.Errorf("vpn: %+v", got)
	}
	ids := func(items []FoundItem) string {
		var s []string
		for _, f := range items {
			s = append(s, f.ID)
		}
		return " " + strings.Join(s, " ") + " "
	}
	network := ids(matchFound(features, findWords([]string{"network"})))
	for _, want := range []string{" net ", " power recover ", " tailnet ", " lan "} {
		if !strings.Contains(network, want) {
			t.Errorf("network does not find%s: %s", want, network)
		}
	}
	if got := matchFound(features, findWords([]string{"zzqxv"})); len(got) != 0 {
		t.Errorf("an unknown word found %+v", got)
	}
	off := findFeatures(guideBuiltLines(), attentionModules{Off: []string{"vpn"}, Commands: map[string]string{"vpn": "vpn"}})
	if strings.Contains(ids(off), " vpn ") {
		t.Error("the VPN is listed while its module is off")
	}
	for command, want := range map[string]string{
		"lmice power recover --fleet; lmice power recover on -d D -n": "power recover",
		"lmice describe --device D":                                   "describe",
		"lmice vault; lmice vault http VAULT/NAME URL":                "vault",
		"the GUI's Vault page; or lmice vault protect personal":       "vault protect",
		"no command here": "",
	} {
		if got := featurePath(command); got != want {
			t.Errorf("featurePath(%q) = %q, want %q", command, got, want)
		}
	}
	text := textFind(FindReport{Results: []FoundItem{byID["vpn"]}})
	if !strings.Contains(text, "vpn  feature") || !strings.Contains(text, "lmice vpn --fleet") {
		t.Errorf("text: %s", text)
	}
}

// Regression test: Windows devices in `lmice find` emit `lmice windows --device <host>`
// rather than `lmice describe -d <host>` (which is Linux/macOS only).
func TestFindEmitsWindowsCommandForWindowsDevices(t *testing.T) {
	machines := []Machine{
		{ID: "winpc", Windows: true, Does: "Windows workstation"},
		{ID: "linuxbox", Does: "Linux server"},
	}
	r := findIndex(machines, map[string]declared{}, map[string]declarationRead{})
	cmds := map[string]string{}
	for _, it := range r.Results {
		cmds[it.ID] = it.Command
	}
	if cmds["winpc"] != "lmice windows --device winpc" {
		t.Errorf("winpc command = %q, want %q", cmds["winpc"], "lmice windows --device winpc")
	}
	if cmds["linuxbox"] != "lmice describe -d linuxbox" {
		t.Errorf("linuxbox command = %q, want %q", cmds["linuxbox"], "lmice describe -d linuxbox")
	}
}
