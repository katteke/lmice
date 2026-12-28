package main

import (
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A server's entry in this device's settings: the name lines of its
// [[server]], org device and exception, in each file; an alias, a longer
// name and a comment stay.
func TestRenameServerSettingsRenamesOnlyTheEntry(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".config", "linuxmice")
	os.MkdirAll(dir, 0o700)
	writeText(t, filepath.Join(dir, "attention.toml"), "# vps is production\n[[server]]\nname = \"vps\"\nssh = \"vps-admin\"\n\n[[server.owner]]\nproject = \"shop\"\n\n[[server]]\nname = \"vps-wireguard\"\nssh = \"vps-wg\"\nroute = true\n")
	writeText(t, filepath.Join(dir, "org.toml"), "[[device]]\nname = \"vps\"\nssh = \"vps-admin\"\nserver = true\n\n[[exception]]\ndevice = \"vps\"\npolicy = \"disk-encryption\"\n")
	writeText(t, filepath.Join(dir, "lmice.toml"), "[[attention.server]]\nname = \"vps\"\nssh = \"vps-admin\"\n\n[[org.device]]\nname = \"vps\"\n\n[[org.exception]]\ndevice = \"vps\"\n")
	os.Chmod(filepath.Join(dir, "attention.toml"), 0o600)
	changes, err := renameServerSettings(home, "vps", "desk")
	if err != nil || len(changes) != 6 {
		t.Fatalf("%v %+v", err, changes)
	}
	done, err := renameSettingsApply(changes, "2026-12-01")
	if err != nil || len(done) != 3 {
		t.Fatalf("%v %v", err, done)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "attention.toml"))
	if string(raw) != "# vps is production\n[[server]]\nname = \"desk\"\nssh = \"vps-admin\"\n\n[[server.owner]]\nproject = \"shop\"\n\n[[server]]\nname = \"vps-wireguard\"\nssh = \"vps-wg\"\nroute = true\n" {
		t.Fatalf("attention.toml:\n%s", raw)
	}
	// Unix modes only: Windows keeps who may read a file in its ACL, and Go
	// reports every writable file there as 0666.
	if info, _ := os.Stat(filepath.Join(dir, "attention.toml")); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "org.toml")); !strings.Contains(string(raw), "name = \"desk\"\nssh = \"vps-admin\"") || !strings.Contains(string(raw), "device = \"desk\"") {
		t.Fatalf("org.toml:\n%s", raw)
	}
	for _, f := range []string{"attention.toml", "org.toml", "lmice.toml"} {
		if _, err := os.Stat(filepath.Join(dir, f+".bak-2026-12-01")); err != nil {
			t.Errorf("no copy of %s", f)
		}
	}
	if again, _ := renameServerSettings(home, "vps", "desk"); len(again) != 0 {
		t.Errorf("again: %+v", again)
	}
	// Another server already called desk: refused.
	writeText(t, filepath.Join(dir, "attention.toml"), "[[server]]\nname = \"vps\"\nssh = \"a\"\n\n[[server]]\nname = \"desk\"\nssh = \"b\"\n")
	if _, err := renameServerSettings(home, "vps", "desk"); err == nil {
		t.Error("two servers under one name")
	}
}

// A record that names an SSH alias: the new name must be a Host too, in
// the file or one it includes; an alias that only starts with the name
// (vps-admin) is not renamed and asks for nothing.
func TestRenameSSHCheckRefusesAMissingAlias(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	config := filepath.Join(home, ".ssh", "config")
	os.MkdirAll(filepath.Dir(config), 0o700)
	writeText(t, config, "Host vps vps-admin\n  HostName 192.0.2.10\nHost *.example\n  User u\n")
	changes := []RenameChange{
		{File: "net.toml", Line: 7, Was: `ssh = "vps"`},
		{File: "site.toml", Line: 3, Was: `from = "vps:/var/lib/report.html"`},
		{File: "attention.toml", Line: 4, Was: `ssh = "vps-admin"`},
	}
	err := renameSSHCheck(changes, "vps", "desk", config)
	if err == nil || !strings.Contains(err.Error(), "Host desk (for vps in net.toml:7, vps in site.toml:3)") || strings.Contains(err.Error(), "desk-admin") {
		t.Fatalf("%v", err)
	}
	writeText(t, config, "Include more/*.conf\nHost vps vps-admin\n  HostName 192.0.2.10\n")
	os.MkdirAll(filepath.Join(home, ".ssh", "more"), 0o700)
	writeText(t, filepath.Join(home, ".ssh", "more", "a.conf"), "Host=desk\n  HostName 192.0.2.10\n")
	if err := renameSSHCheck(changes, "vps", "desk", config); err != nil {
		t.Fatal(err)
	}
	// No ssh config at all: nothing is an alias.
	if err := renameSSHCheck(changes, "vps", "desk", filepath.Join(home, "none")); err != nil {
		t.Fatal(err)
	}
}

// A server's rename: its entry in this device's settings, the fleet
// folder's records and servers/OLD/, one commit; its machine is not asked
// to change a name and no device is asked about its list; a record whose
// SSH alias has no Host for the new name stops the plan first.
func TestFleetRenameServerLeavesTheMachine(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stubs are sh scripts")
	}
	fleet, bin, home := t.TempDir(), t.TempDir(), t.TempDir()
	asked := filepath.Join(t.TempDir(), "asked")
	vpsSSH := filepath.Join(t.TempDir(), "ssh")
	writeText(t, vpsSSH, `#!/bin/sh
script=$(cat)
case "$script" in
*'echo reached'*) echo reached ;;
*) echo "$script" >> `+asked+` ;;
esac
`)
	os.Chmod(vpsSSH, 0o700)
	serverSSH := filepath.Join(t.TempDir(), "ssh")
	writeText(t, serverSSH, "#!/bin/sh\ncat >> "+asked+"\n")
	os.Chmod(serverSSH, 0o700)
	list := func(name string) string {
		return machinesJSON(t,
			Machine{ID: "here", Kind: "device", SSH: []string{"u@100.64.0.1"}},
			Machine{ID: "homeserver", Kind: "device", SSH: []string{serverSSH}},
			Machine{ID: name, Kind: "server", SSH: []string{vpsSSH}},
		)
	}
	for k, v := range map[string]string{"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com", "GIT_CONFIG_GLOBAL": filepath.Join(home, "none"), "GIT_CONFIG_NOSYSTEM": "1"} {
		t.Setenv(k, v)
	}
	for _, d := range []string{"tweaks", "servers/vps", "agents"} {
		os.MkdirAll(filepath.Join(fleet, d), 0o755)
	}
	file := filepath.Join(fleet, "example.toml")
	writeText(t, file, "[[device]]\nname = \"homeserver\"\nssh = \"u@100.64.0.2\"\n")
	writeText(t, filepath.Join(fleet, "net.toml"), "[[route]]\nname = \"vps\"\nssh = \"vps\"\n")
	writeText(t, filepath.Join(fleet, "tweaks", "vps.toml"), writeTweaks("vps", []Tweak{{Name: "firewall", What: "ufw on vps", Why: "public"}}))
	writeText(t, filepath.Join(fleet, "servers", "vps", "README.md"), "vps runs the shop\n")
	writeText(t, filepath.Join(fleet, "agents", "OPEN.md"), "vps open\n")
	for _, args := range [][]string{{"init", "-q"}, {"add", "-A"}, {"commit", "-q", "-m", "start"}} {
		if out, err := exec.Command("git", append([]string{"-C", fleet}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	settings := filepath.Join(home, ".config", "linuxmice")
	os.MkdirAll(settings, 0o700)
	attention := filepath.Join(settings, "attention.toml")
	writeText(t, attention, "[[server]]\nname = \"vps\"\nssh = \"vps-admin\"\n")
	config := filepath.Join(home, ".ssh", "config")
	os.MkdirAll(filepath.Dir(config), 0o700)
	writeText(t, config, "Host vps\n  HostName 192.0.2.10\nHost vps-admin\n  HostName 192.0.2.10\n")
	inventory := filepath.Join(t.TempDir(), "fleet.toml")
	writeText(t, inventory, "schema_version = 1\n\n[[devices]]\nid = \"homeserver\"\ntarget = \"u@100.64.0.2\"\n")
	writeText(t, filepath.Join(bin, "lmice"), "#!/bin/sh\ncase \"$1 $2\" in\n  \"fleet file\") printf '{\"fleet_file\": \""+file+"\"}' ;;\n  *) exit 1 ;;\nesac\n")
	os.Chmod(filepath.Join(bin, "lmice"), 0o755)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("LMICE_FLEET", fleet)
	t.Setenv("LINUXMICE_FLEET_CONFIG", inventory)
	useFleetListFrom(t, func() string {
		raw, _ := os.ReadFile(attention)
		name := "vps"
		if strings.Contains(string(raw), `"desk"`) {
			name = "desk"
		}
		return `{"this_device": "here", "config_path": "` + inventory + `", "machines": ` + list(name) + `}`
	})
	setTestHome(t, home)
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("LINUXMICE_HOLDS", filepath.Join(t.TempDir(), "holds.json"))

	var out strings.Builder
	// net.toml reaches vps by its alias: no Host desk yet, so no plan.
	if err := run([]string{"fleet", "rename", "vps", "desk", "-n"}, &out); err == nil || !strings.Contains(err.Error(), "Host desk (for vps in net.toml:2, vps in net.toml:3, vps in tweaks/vps.toml:1, and 2 more)") {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if err := run([]string{"fleet", "rename", "homeserver", "box", "--machine", "-n"}, &out); cli.ExitCode(err) != 2 {
		t.Errorf("--machine on a device: %v", err)
	}
	writeText(t, config, "Host vps desk\n  HostName 192.0.2.10\nHost vps-admin\n  HostName 192.0.2.10\n")
	out.Reset()
	if err := run([]string{"fleet", "rename", "vps", "desk"}, &out); cli.ExitCode(err) != 3 {
		t.Fatalf("unapproved: %v\n%s", err, out.String())
	}
	for _, want := range []string{"a server; its own name and its tailnet name stay", attention + ":2: name = \"desk\"", "servers/vps -> desk", "tweaks/vps.toml -> desk.toml", "net.toml"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the plan lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "Each reachable device") {
		t.Errorf("a device's list in the plan:\n%s", out.String())
	}
	out.Reset()
	if err := run([]string{"fleet", "rename", "vps", "desk", "-y"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if raw, _ := os.ReadFile(attention); string(raw) != "[[server]]\nname = \"desk\"\nssh = \"vps-admin\"\n" {
		t.Fatalf("attention.toml:\n%s", raw)
	}
	if _, err := os.Stat(attention + ".bak-" + backupDate()); err != nil {
		t.Error("no .bak of attention.toml")
	}
	if raw, _ := os.ReadFile(filepath.Join(fleet, "net.toml")); !strings.Contains(string(raw), `ssh = "desk"`) {
		t.Fatalf("net.toml:\n%s", raw)
	}
	for _, f := range []string{"servers/desk/README.md", "tweaks/desk.toml"} {
		if _, err := os.Stat(filepath.Join(fleet, f)); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	if raw, _ := os.ReadFile(filepath.Join(fleet, "agents", "OPEN.md")); string(raw) != "vps open\n" {
		t.Error("the open list was renamed")
	}
	if raw, err := os.ReadFile(asked); err == nil {
		t.Fatalf("a machine was asked to rename or change its list:\n%s", raw)
	}
	if status, _ := exec.Command("git", "-C", fleet, "status", "--porcelain").Output(); len(status) != 0 {
		t.Fatalf("left uncommitted:\n%s", status)
	}
	for _, want := range []string{"desk answers by its new name", "desk keeps its own name and its tailnet name"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the answer lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "computer-name") {
		t.Errorf("a computer-name tweak for a machine that kept its name:\n%s", out.String())
	}
}

// A line that names the new name already tells of the rename: it keeps
// the old one; the line beside it is renamed.
func TestRenameTextKeepsALineAboutTheRename(t *testing.T) {
	in := "what = \"aliases desk added beside the vps ones\"\nnote = \"vps runs the shop\"\n"
	if got := renameText(in, "vps", "desk"); got != "what = \"aliases desk added beside the vps ones\"\nnote = \"desk runs the shop\"\n" {
		t.Fatalf("%s", got)
	}
}
