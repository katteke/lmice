package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The guide built in names nobody's devices, network or home (ported from
// guide.rs).
func TestTheGuideBuiltInIsNeutral(t *testing.T) {
	var texts []string
	for _, task := range guideTasks {
		texts = append(texts, task[0], task[1])
	}
	texts = append(texts, guideRules...)
	texts = append(texts, dataRule([]string{"laptop"}), shortHelp, longHelpIntro)
	for _, text := range texts {
		for _, private := range []string{".ts.net", "/home/", "/Users/", "192.168."} {
			if strings.Contains(text, private) {
				t.Errorf("%q in %q", private, text)
			}
		}
	}
	if guideModulesLine(nil) != "" || !strings.Contains(guideModulesLine([]string{"vault"}), "Modules off here: vault (lmice modules on ID).") {
		t.Fatal("modules line")
	}
	all := []string{}
	for _, m := range lmiceModules {
		all = append(all, m.ID)
	}
	if !strings.Contains(guideModulesLine(all), "The core only here") {
		t.Fatal("core only")
	}
	if !strings.HasPrefix(dataRule([]string{"laptop", "server"}), "Data on laptop, server stays there") {
		t.Fatal(dataRule([]string{"laptop", "server"}))
	}
}

// lmice windows run sends its script as text on the PC's stdin (no
// -EncodedCommand), and the guide says so.
func TestTheGuideSaysHowWindowsRunSendsItsScript(t *testing.T) {
	i := slices.IndexFunc(guideTasks, func(task [2]string) bool { return task[1] == "lmice windows run --device D -- SCRIPT" })
	if i < 0 || guideTasks[i][0] != "Run PowerShell on a Windows PC (as text on its stdin)" {
		t.Errorf("%v", guideTasks[max(i, 0)])
	}
}

// The guide is the tasks, then the commands written here, then the words
// integrations answer, then the fleet file's own; a line's mark is its
// risk, a module's lines are left out while it is off, and the devices
// whose data stays on them get their rule (ported from guide.rs).
func TestTheGuideListsEachCommandOnceInOrder(t *testing.T) {
	home := modulesTestHome(t)
	os.WriteFile(filepath.Join(home, "modules.toml"), []byte(modulesFreshFile()), 0o644)
	fleet := filepath.Join(home, "fleetfolder")
	t.Setenv("LMICE_FLEET", fleet)
	os.MkdirAll(fleet, 0o755)
	os.WriteFile(filepath.Join(fleet, "t.toml"), []byte("[fleet]\nname = \"t\"\n\n[[device]]\nname = \"laptop\"\ndoes = \"Daily work\"\ndata = \"local\"\n\n[guide]\nrules = [\"Ask first.\"]\n\n[[guide.task]]\ntask = \"Own task\"\ncommand = \"lmice own thing\"\n"), 0o644)
	os.MkdirAll(filepath.Join(home, ".local", "bin"), 0o755)
	os.WriteFile(filepath.Join(home, ".local", "bin", "sitecheck"), []byte("#!/bin/sh\n"), 0o755)
	stubBridgeProducts(t, []bridgeProduct{{
		ID:   "sitecheck",
		Name: "Site check",
		Bridge: bridgeSpec{
			Command: "sitecheck",
			Agent:   "lmice sitecheck",
			Words: map[string]bridgeWordDef{
				"sitecheck": {About: "Check the sites", Example: "lmice sitecheck"},
			},
		},
	}})
	g, err := buildLinuxGuide()
	if err != nil {
		t.Fatal(err)
	}
	var commands []string
	for _, task := range g.Tasks {
		commands = append(commands, task[1].(string))
	}
	at := func(c string) int { return slices.Index(commands, c) }
	if at("lmice describe --device D") != 0 {
		t.Errorf("describe is not first: %v", commands[:3])
	}
	if at("lmice sitecheck") < 0 || at("lmice own thing") != len(commands)-1 || at("lmice sitecheck") > at("lmice own thing") {
		t.Errorf("order: %v", commands)
	}
	for i, c := range commands {
		if slices.Index(commands, c) != i {
			t.Errorf("%s listed twice", c)
		}
		if strings.HasPrefix(c, "lmice vault") {
			t.Errorf("%s while vault is off", c)
		}
	}
	if roll := at("lmice tools roll NAME"); roll < 0 || g.Tasks[roll][2] != true || g.risks[roll] != "change" {
		t.Errorf("tools roll: %v %v", roll, g.risks[max(roll, 0)])
	}
	if len(g.Integrations) != 0 {
		t.Error("integrations while their module is off")
	}
	// The devices are this device's list (here only itself), described by
	// the fleet file where it names them.
	if len(g.Devices) == 0 {
		t.Errorf("devices: %v", g.Devices)
	}
	last := g.Rules[len(g.Rules)-2:]
	if !strings.HasPrefix(last[0], "Data on laptop stays there") || last[1] != "Ask first." {
		t.Errorf("rules: %v", last)
	}
	for _, r := range g.Rules {
		if strings.Contains(r, "`lmice vault`") {
			t.Error("the vault rule while vault is off")
		}
	}
	text := textLinuxGuide(g)
	if !strings.Contains(text, "Modules off here") && !strings.Contains(text, "The core only here") {
		t.Error(text)
	}

	os.WriteFile(filepath.Join(home, "modules.toml"), []byte("off = []\n"), 0o644)
	g, err = buildLinuxGuide()
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Integrations) != 1 || !slices.ContainsFunc(g.Tasks, func(t [3]any) bool { return strings.HasPrefix(t[1].(string), "lmice vault") }) {
		t.Errorf("every module on: %v %v", g.Integrations, len(g.Tasks))
	}
}

// `lmice` alone is the short menu without a module's commands while it is
// off; `--help` lists every command and the integrations' words, each once.
func TestTheHelpListsEachCommandOnce(t *testing.T) {
	modulesTestHome(t)
	short := shortHelpHere()
	if strings.Contains(short, "lmice vault") || !strings.Contains(short, "lmice guide") {
		t.Fatalf("%s", short)
	}
	stubBridgeProducts(t, []bridgeProduct{{
		ID:   "sitecheck",
		Name: "Site check",
		Bridge: bridgeSpec{
			Command: "sitecheck",
			Words: map[string]bridgeWordDef{
				"sitecheck": {About: "Check the sites", Example: "lmice sitecheck"},
			},
		},
	}})
	long, err := longHelp()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Usage: lmice [OPTIONS] <COMMAND>", "  help ", "The short command guide", "  flows ", "  sitecheck     Check the sites (Site check)", "  guide ", "  modules "} {
		if !strings.Contains(long, want) {
			t.Errorf("missing %q in:\n%s", want, long)
		}
	}
	if strings.Count(long, "\n  fleet ") != 1 {
		t.Error("fleet listed twice")
	}
}
