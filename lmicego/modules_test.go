package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// modulesTestHome is a home of the test's own with no modules file, no
// fleet file and an empty change log (a fresh install), and bridgeProducts
// stubbed with the router integration whose settings file is router.toml.
func modulesTestHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	t.Setenv("LINUXMICE_MODULES_CONFIG", filepath.Join(home, "modules.toml"))
	t.Setenv("LINUXMICE_FLEET_CONFIG", filepath.Join(home, "fleet.toml"))
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "events.jsonl"))
	stubBridgeProducts(t, []bridgeProduct{{
		ID:   "routerwatch",
		Name: "Router watch",
		Bridge: bridgeSpec{
			Command: "routerwatch",
			Config:  []string{"router.toml"},
			Words: map[string]bridgeWordDef{
				"router": {About: "The home router", Example: "lmice router"},
			},
		},
	}})
	stopped := []string{}
	old := stopModuleTimer
	stopModuleTimer = func(unit string) { stopped = append(stopped, unit) }
	t.Cleanup(func() { stopModuleTimer = old })
	return home
}

// stubBridgeProducts replaces bridgeProducts for a test.
func stubBridgeProducts(t *testing.T, products []bridgeProduct) {
	t.Helper()
	old := bridgeProducts
	bridgeProducts = func() []bridgeProduct { return products }
	t.Cleanup(func() { bridgeProducts = old })
}

func TestEveryCommandBelongsToTheCoreOrOneModule(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range coreCommands {
		seen[c] = true
	}
	for _, m := range lmiceModules {
		for _, c := range m.Commands {
			if seen[c] {
				t.Errorf("%s is in two places", c)
			}
			seen[c] = true
		}
		for _, need := range m.Needs {
			if _, err := findModule(need); err != nil {
				t.Errorf("%s needs %s: %v", m.ID, need, err)
			}
		}
	}
	// Every command of this program takes its module from the one table.
	for _, c := range commands {
		want := "core"
		if m := lmiceModuleOf(c.Name); m != nil {
			want = m.ID
		}
		if c.Module != want {
			t.Errorf("lmice %s: module %q, the table says %q", c.Name, c.Module, want)
		}
	}
}

// ADR 0070's addendum: a fresh install starts with the core only; every
// module stays off until it is switched on, and the choice once written
// down keeps them off (a module added later too).
func TestEveryModuleStartsOffOnAFreshInstall(t *testing.T) {
	yes := func(string) bool { return true }
	no := func(string) bool { return false }
	none := moduleSettings{}
	for _, m := range lmiceModules {
		if moduleOn(m.ID, none, true, yes) {
			t.Errorf("%s is on on a fresh install", m.ID)
		}
	}
	if !moduleOn("fleet", none, true, yes) || !moduleOn("not-a-module", none, true, yes) {
		t.Fatal("the core and unknown names stay on")
	}
	written, ok := parseModuleSettings(modulesFreshFile())
	if !ok || !written.startOff || !startsOff(written, false) {
		t.Fatalf("fresh file: %+v %v", written, ok)
	}
	for _, m := range lmiceModules {
		if moduleOn(m.ID, written, false, yes) {
			t.Errorf("%s on after the fresh file", m.ID)
		}
	}
	switchedOn := moduleSettings{startOff: true, on: []string{"vault"}}
	if !moduleOn("vault", switchedOn, false, yes) || !moduleOn("vault", switchedOn, true, yes) || moduleOn("https", switchedOn, false, yes) {
		t.Fatal("switched on")
	}
	if !moduleOn("malware", moduleSettings{startOff: true, on: []string{"malware"}}, false, no) {
		t.Fatal("switched on, a module that needs setting up is on before it is set up")
	}
}

// A device set up before that addendum (a modules file written then, or a
// fleet file and no modules file) keeps every module it did not switch off,
// and writing its file again adds no default.
func TestADeviceSetUpBeforeKeepsItsModules(t *testing.T) {
	yes := func(string) bool { return true }
	written, ok := parseModuleSettings("# LinuxMice modules switched off (and personal ones on) on this device (lmice modules; ADR 0070, 0106).\noff = []\non = [\"agents\", \"integrations\", \"vault\", \"workspace\"]\n")
	if !ok || written.startOff || startsOff(written, false) {
		t.Fatalf("%+v", written)
	}
	for _, m := range lmiceModules {
		if !moduleOn(m.ID, written, false, yes) || !moduleOn(m.ID, moduleSettings{}, false, yes) {
			t.Errorf("%s off", m.ID)
		}
	}
	if moduleOn("malware", moduleSettings{}, false, func(string) bool { return false }) {
		t.Error("a module that needs setting up stays off until it is")
	}
	if moduleOn("https", moduleSettings{off: []string{"https"}}, false, yes) {
		t.Error("switched off")
	}
	text := moduleSettingsText(written)
	if strings.Contains(text, "\ndefault") {
		t.Fatal(text)
	}
	again, _ := parseModuleSettings(text)
	if again.startOff || !slices.Equal(again.on, written.on) {
		t.Fatalf("%+v", again)
	}
	// A file that is not one (an unknown setting, a wrong value) is no
	// settings, as the Rust part read it.
	for _, bad := range []string{"off = \"vault\"\n", "default = \"maybe\"\n", "other = 1\n", "not toml"} {
		if s, ok := parseModuleSettings(bad); ok || s.startOff || s.off != nil {
			t.Errorf("%q: %+v %v", bad, s, ok)
		}
	}
}

// A device used before that addendum that never wrote either file still
// counts as set up: its change log's first record is older, and it keeps
// what it had then (the personal modules off, the rest on).
func TestAChangeBeforeTheDayCountsAsSetUpBefore(t *testing.T) {
	had := usedBefore()
	for _, m := range lmiceModules {
		if got := moduleOn(m.ID, had, false, func(string) bool { return true }); got == slices.Contains(personalModules, m.ID) {
			t.Errorf("%s: on %v", m.ID, got)
		}
	}
	log := filepath.Join(t.TempDir(), "events.jsonl")
	if changedBefore(log, coreOnlySince) {
		t.Fatal("no log")
	}
	record := func(seconds int) string {
		return fmt.Sprintf("{\"product\":\"linuxmice\",\"unix_seconds\":%d,\"action\":\"tools.install\"}\n", seconds)
	}
	os.WriteFile(log, []byte(record(coreOnlySince-86_400)+record(coreOnlySince+60)), 0o644)
	if !changedBefore(log, coreOnlySince) {
		t.Fatal("a change before the day")
	}
	os.WriteFile(log, []byte(record(coreOnlySince+60)), 0o644)
	if changedBefore(log, coreOnlySince) {
		t.Fatal("a change made after the day is a fresh install's own")
	}
	os.WriteFile(log, []byte("not json\n"), 0o644)
	if changedBefore(log, coreOnlySince) {
		t.Fatal("not json")
	}
}

// `lmice modules on ID` says what the module brings before it asks: its
// commands, Attention's checks, its pages, what runs on its own and a
// measured cost; every page is a tab of the GUI, in one module.
func TestThePlanSaysWhatAModuleBrings(t *testing.T) {
	plan := func(id string) modulePlan {
		m, err := findModule(id)
		if err != nil {
			t.Fatal(err)
		}
		return modulePlan{Schema: modulesPlanSchema, moduleState: newModuleState(*m, false), Detail: id + " is off here; switched on, it brings"}
	}
	vault := textModulePlan(plan("vault"))
	for _, want := range []string{"lmice vault, lmice identity", "GUI pages  Vault, Sign-in", "no timer; its checks run inside each Attention run"} {
		if !strings.Contains(vault, want) {
			t.Errorf("missing %q in %s", want, vault)
		}
	}
	if b := textModulePlan(plan("backups")); !strings.Contains(b, "lmice-backups.timer, once started with lmice backups schedule on") {
		t.Error(b)
	}
	if m := textModulePlan(plan("malware")); !strings.Contains(m, "cost       measured 2026-11-08") {
		t.Error(m)
	}
	if ios := textModulePlan(plan("ios")); !strings.Contains(ios, "Attention  none") || !strings.Contains(ios, "nothing on its own") {
		t.Error(ios)
	}
	var b bytes.Buffer
	cli.WriteJSON(&b, plan("vault"))
	var got map[string]any
	json.Unmarshal(b.Bytes(), &got)
	if got["id"] != "vault" || got["schema_version"] != modulesPlanSchema || got["pages"].([]any)[0].(map[string]any)["id"] != "vault" || got["timer"] != nil {
		t.Fatalf("%s", b.String())
	}
	// The GUI page is cut into parts (micedale/internal/gui/fleet/); the menu's tabs are in one of them.
	parts, err := filepath.Glob(filepath.Join("..", "micedale", "internal", "gui", "fleet", "*"))
	if err != nil || len(parts) == 0 {
		t.Fatal("no GUI page parts", err)
	}
	var gui []byte
	for _, part := range parts {
		data, err := os.ReadFile(part)
		if err != nil {
			t.Fatal(err)
		}
		gui = append(gui, data...)
	}
	seen := map[string]bool{}
	for _, m := range lmiceModules {
		for _, p := range m.Pages {
			if seen[p[0]] {
				t.Errorf("%s is in two modules", p[0])
			}
			seen[p[0]] = true
			if !strings.Contains(string(gui), `data-tab="`+p[0]+`"`) {
				t.Errorf("%s is no GUI tab", p[0])
			}
		}
	}
}

// ADR 0119: the router module is off until a router is set up (its
// integration's settings file, as the Rust part's words say), so a device
// without one says nothing about it; modules on and off win.
func TestAModuleThatNeedsSettingUpIsOffUntilItIs(t *testing.T) {
	home := modulesTestHome(t)
	set := moduleSettings{}
	if moduleOn("router", set, false, moduleSetUp) {
		t.Fatal("router on without its settings")
	}
	os.WriteFile(filepath.Join(home, "router.toml"), nil, 0o644)
	if !moduleOn("router", set, false, moduleSetUp) {
		t.Fatal("router off with its settings")
	}
	if !moduleOn("router", moduleSettings{on: []string{"router"}}, true, func(string) bool { return false }) || moduleOn("router", moduleSettings{off: []string{"router"}}, false, moduleSetUp) {
		t.Fatal("on and off win")
	}
	if lmiceModuleOf("router").ID != "router" || lmiceModuleOf("fleet") != nil || lmiceModuleOf("vault").ID != "vault" {
		t.Fatal("module of")
	}
	for id := range modulesSetUpBy {
		if _, err := findModule(id); err != nil {
			t.Error(err)
		}
	}
	// Without the integration declared, a module an integration answers is
	// not set up.
	stubBridgeProducts(t, nil)
	if moduleSetUp("router") {
		t.Fatal("set up without a declared integration")
	}
}

// The command a line names, as the module check reads it: global options
// and their values before it skipped, help asked for is no command.
func TestTheCommandWordSkipsGlobalFlags(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--format", "json", "vault", "list"}, "vault"},
		{[]string{"--yes", "https", "apply"}, "https"},
		{[]string{"-no", "json", "tailnet"}, "tailnet"},
		{[]string{"-yo", "json", "malware"}, "malware"},
		{[]string{"-o=json", "vault"}, "vault"},
		{[]string{"vault", "--help"}, ""},
		{[]string{"-h"}, ""},
		{[]string{"help", "vault"}, "help"},
		{[]string{"fleet", "exec", "box", "--", "lmice", "vault", "-h"}, "fleet"},
		{nil, ""},
	} {
		if got := commandWord(c.args); got != c.want {
			t.Errorf("%q: %q, want %q", c.args, got, c.want)
		}
	}
}

// A component file's tools go with the module its [bridge] names (a
// viewer with display): each one a module of the table.
func TestComponentModulesAreModules(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("..", "components", "*.toml"))
	if len(files) == 0 {
		t.Fatal("no component files")
	}
	for _, file := range files {
		raw, _ := os.ReadFile(file)
		for _, m := range regexp.MustCompile(`(?m)^module = "([^"]+)"`).FindAllStringSubmatch(string(raw), -1) {
			if _, err := findModule(m[1]); err != nil {
				t.Errorf("%s: %v", file, err)
			}
		}
	}
}

// A fresh install: modules lists every module off; `on ID -n` shows what
// it brings and writes nothing; without -y and a terminal it stops with
// exit 3 and writes nothing; -y writes the choice with every other module
// still off, records the change, and `off` then switches it off again.
func TestModulesOnAFreshInstall(t *testing.T) {
	home := modulesTestHome(t)
	file := filepath.Join(home, "modules.toml")
	list := func() modulesReport {
		var b bytes.Buffer
		if err := run([]string{"-o", "json", "modules"}, &b); err != nil {
			t.Fatal(err)
		}
		var r modulesReport
		if err := json.Unmarshal(b.Bytes(), &r); err != nil {
			t.Fatal(err, b.String())
		}
		return r
	}
	on := func(r modulesReport) []string {
		var ids []string
		for _, m := range r.Modules {
			if m.On {
				ids = append(ids, m.ID)
			}
		}
		return ids
	}
	r := list()
	if r.Default != "off" || len(on(r)) != 0 || !strings.HasPrefix(r.Detail, "the core only: every module is off here") || !slices.Equal(r.Core, coreCommands) {
		t.Fatalf("%+v", r)
	}
	var plan bytes.Buffer
	if err := run([]string{"modules", "on", "vault", "-n"}, &plan); cli.ExitCode(err) != 0 {
		t.Fatal(err)
	}
	for _, want := range []string{"vault is off here; switched on, it brings:", "commands   lmice vault, lmice identity", "GUI pages  Vault, Sign-in"} {
		if !strings.Contains(plan.String(), want) {
			t.Errorf("missing %q in %s", want, plan.String())
		}
	}
	if err := run([]string{"modules", "on", "vault"}, &bytes.Buffer{}); cli.ExitCode(err) != 3 {
		t.Fatalf("without -y: %v", err)
	}
	var shown bytes.Buffer
	if err := run([]string{"modules", "on", "vault", "-o", "json"}, &shown); cli.ExitCode(err) != 3 || !errors.As(err, new(cli.Answered)) || !strings.Contains(shown.String(), `"schema_version": "linuxmice.modules.plan.v1"`) {
		t.Fatalf("-o json without -y: %v %s", err, shown.String())
	}
	if err := run([]string{"modules", "off", "vault"}, &bytes.Buffer{}); cli.ExitCode(err) != 3 || errors.As(err, new(cli.Answered)) {
		t.Fatalf("off without -y: %v", err)
	}
	if _, err := os.Stat(file); err == nil {
		t.Fatal("a plan wrote the modules file")
	}
	var said bytes.Buffer
	if err := run([]string{"-y", "modules", "on", "vault"}, &said); err != nil {
		t.Fatal(err)
	}
	if said.String() != "vault is on: lmice vault, lmice identity, lmice secrets, lmice private\n" {
		t.Fatalf("%q", said.String())
	}
	written, _ := os.ReadFile(file)
	if string(written) != modulesFreshFile()+"on = [\"vault\"]\n" {
		t.Fatalf("%s", written)
	}
	if got := on(list()); !slices.Equal(got, []string{"vault"}) {
		t.Fatalf("on: %v", got)
	}
	log, _ := os.ReadFile(filepath.Join(home, "events.jsonl"))
	if !strings.Contains(string(log), `"action":"modules.on"`) || !strings.Contains(string(log), "Switch module vault on here?") {
		t.Fatalf("change log: %s", log)
	}
	said.Reset()
	if err := run([]string{"-y", "-o", "json", "modules", "off", "pages"}, &said); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(said.String(), `"detail": "pages is off: its commands, checks and pages are hidden, nothing was deleted; its timer lmice-pages.timer is stopped"`) {
		t.Fatalf("%s", said.String())
	}
	written, _ = os.ReadFile(file)
	if !strings.Contains(string(written), "off = [\"pages\"]\non = [\"vault\"]\n") {
		t.Fatalf("%s", written)
	}
	if err := run([]string{"modules", "on", "nosuch", "-y"}, &bytes.Buffer{}); cli.ExitCode(err) != 1 || !errors.As(err, new(bareError)) || !strings.Contains(err.Error(), "no module nosuch; modules: workspace, agents") {
		t.Fatalf("unknown: %v", err)
	}
	for _, args := range [][]string{{"modules", "on"}, {"modules", "maybe", "vault"}} {
		if err := run(args, &bytes.Buffer{}); cli.ExitCode(err) != 2 {
			t.Errorf("%q: %v", args, err)
		}
	}
}

// The Rust part writes the modules down before this device's first fleet
// file (lmice-go modules settle): a fresh install's every module off, a
// device used before with what it had; a device with either file is left
// as it is.
func TestModulesSettle(t *testing.T) {
	home := modulesTestHome(t)
	file := filepath.Join(home, "modules.toml")
	if err := run([]string{"modules", "settle"}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(file); string(got) != modulesFreshFile() {
		t.Fatalf("%s", got)
	}
	os.WriteFile(file, []byte("off = [\"vault\"]\n"), 0o644)
	settleModules()
	if got, _ := os.ReadFile(file); string(got) != "off = [\"vault\"]\n" {
		t.Fatalf("a modules file was rewritten: %s", got)
	}
	os.Remove(file)
	os.WriteFile(filepath.Join(home, "events.jsonl"), []byte(fmt.Sprintf("{\"unix_seconds\":%d}\n", coreOnlySince-60)), 0o644)
	settleModules()
	got, _ := os.ReadFile(file)
	if !strings.Contains(string(got), "off = [\"agents\", \"integrations\", \"skills\", \"vault\", \"workspace\"]\n") || strings.Contains(string(got), "default") {
		t.Fatalf("used before: %s", got)
	}
}

// A module that needs setting up and is not, where modules start on, says
// how to set it up rather than to switch it on.
func TestARefusalNamesTheWayOn(t *testing.T) {
	home := modulesTestHome(t)
	os.WriteFile(filepath.Join(home, "modules.toml"), []byte("off = []\n"), 0o644)
	err := moduleRefusal("malware")
	if err == nil || err.Error() != "the malware module (Malware scan (trial)) is off here until it is set up: write ~/.config/linuxmice/malware.toml (lmice-go malware --help shows its lines)" {
		t.Fatal(err)
	}
	if err := moduleRefusal("vault"); err != nil {
		t.Fatal(err)
	}
	if err := moduleRefusal("fleet"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(home, "modules.toml"), []byte("off = [\"vault\"]\n"), 0o644)
	if err := moduleRefusal("identity"); err == nil || err.Error() != "the vault module (Vault) is off on this device; turn it on with: lmice modules on vault (-n first shows what it brings)" {
		t.Fatal(err)
	}
}

// Run as root through sudo, the module check reads the account's files
// (its modules.toml), and HOME is root's again after it.
func TestModulesAsRootThroughSudoAreTheAccounts(t *testing.T) {
	account := t.TempDir()
	os.MkdirAll(filepath.Join(account, ".config", "linuxmice"), 0o755)
	os.WriteFile(filepath.Join(account, ".config", "linuxmice", "modules.toml"), []byte("default = \"off\"\non = [\"handover\"]\n"), 0o644)
	rootHome := t.TempDir()
	t.Setenv("HOME", rootHome)
	t.Setenv("LINUXMICE_MODULES_CONFIG", "")
	t.Setenv("SUDO_USER", "someone")
	oldEuid, oldLookup := geteuid, lookupHome
	t.Cleanup(func() { geteuid, lookupHome = oldEuid, oldLookup })
	lookupHome = func(name string) (string, error) {
		if name != "someone" {
			t.Fatalf("looked up %q", name)
		}
		return account, nil
	}
	geteuid = func() int { return 0 }
	if err := moduleRefusal("handover-system"); err != nil {
		t.Errorf("as root: %v", err)
	}
	if os.Getenv("HOME") != rootHome {
		t.Errorf("HOME left as %s", os.Getenv("HOME"))
	}
	geteuid = func() int { return 1000 }
	if moduleHome() != rootHome {
		t.Errorf("not root: %s", moduleHome())
	}
	t.Setenv("SUDO_USER", "root")
	geteuid = func() int { return 0 }
	if moduleHome() != rootHome {
		t.Errorf("sudo from root: %s", moduleHome())
	}
}
