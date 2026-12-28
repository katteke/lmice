package main

import (
	"bytes"
	"encoding/json"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// lmice fleet file, as the Rust lmice answered it (ported from its CLI test
// of a device whose data stays on it): the devices, data only where set,
// the servers beside them; runs checked against the component files, the
// owner's own in the fleet folder too; a typo named, not fatal.
func TestFleetFileAnswersFromTheFleetFolder(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("XDG_STATE_HOME", "")
	fleet := filepath.Join(home, "fleet")
	t.Setenv("LMICE_FLEET", fleet)
	t.Setenv("LMICE_COMPONENTS", filepath.Join("..", "components"))
	os.MkdirAll(filepath.Join(fleet, "components"), 0o755)
	os.MkdirAll(filepath.Join(home, ".config", "linuxmice"), 0o755)
	writeText(t, filepath.Join(fleet, "test.toml"), "[fleet]\nname = \"test\"\n\n[[device]]\nname = \"laptop\"\nssh = \"tester@laptop.invalid\"\ndata = \"local\"\n\n[[device]]\nname = \"other\"\nssh = \"tester@other.invalid\"\nruns = [\"plugroot\", \"mine\"]\nfutur = 1\n")
	writeText(t, filepath.Join(home, ".config", "linuxmice", "attention.toml"), "[[server]]\nname = \"web-vps\"\nssh = \"vps-admin\"\ndoes = \"production\"\n")
	run := func(json bool) (string, error) {
		var out bytes.Buffer
		err := runFleetFile(cli.Options{JSON: json}, nil, &out)
		return out.String(), err
	}
	if _, err := run(true); err == nil || !strings.Contains(err.Error(), `runs "mine" names no integration`) {
		t.Fatalf("an integration with no component file: %v", err)
	}
	own := filepath.Join(fleet, "components", "mine.toml")
	writeText(t, own, "id = \"example.mine\"\ndisplay_name = \"Mine\"\n[bridge]\ncommand = \"mine\"\n")
	// Unix modes alone say who may write (fleetfile_unix.go); Windows keeps
	// that in the file's ACL, which this check does not read.
	if runtime.GOOS != "windows" {
		os.Chmod(own, 0o666)
		if _, err := run(true); err == nil {
			t.Fatal("an own component file others may write was read")
		}
		os.Chmod(own, 0o644)
	}
	out, err := run(true)
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Schema  string           `json:"schema_version"`
		File    string           `json:"fleet_file"`
		Devices []map[string]any `json:"devices"`
		Servers []map[string]any `json:"servers"`
		Unknown []string         `json:"unknown_settings"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if v.Schema != "linuxmice.fleet.file.v1" || v.File != filepath.Join(fleet, "test.toml") || v.Devices[0]["data"] != "local" || v.Devices[1]["data"] != nil || v.Servers[0]["name"] != "web-vps" || strings.Join(v.Unknown, " ") != "device.other.futur" {
		t.Fatalf("%s", out)
	}
	text, err := run(false)
	if err != nil || !strings.Contains(text, "test ("+filepath.Join(fleet, "test.toml")+")") || !strings.Contains(text, "Plugroot services; Mine services") || !strings.Contains(text, "reached through the SSH alias vps-admin") {
		t.Fatalf("%v\n%s", err, text)
	}
	if err := runFleetFile(cli.Options{}, []string{"extra"}, &bytes.Buffer{}); err == nil {
		t.Fatal("a word after fleet file")
	}
	if err := runFleetFile(cli.Options{Fleet: true}, nil, &bytes.Buffer{}); err == nil {
		t.Fatal("--fleet with fleet file")
	}
}

// The Go readers that read the fleet file read it with the one reader: its
// devices, [fleet]'s words and sources, each device's checkouts and the
// devices lmice reaches directly, from a file written over several lines
// with comments, as the owner writes one.
func TestTheGoReadersReadTheFleetFileWithTheOneReader(t *testing.T) {
	text := `# a fleet
[fleet]
name = "acme" # its name
release_host = "server"
upload_limit_kbps = 1000
sources = { app = "https://git.example/app.git", "bad name" = "https://x" }

[[device]]
name = "server"
ssh = "admin@192.0.2.10"
data = "local"
checkouts = [
  "~/src/app", # the app
  "~/src/two words",
]

[[device]]
name = "pc"
ssh = "alex@192.0.2.11"
os = "windows"

[[device]]
name = "behind"
ssh = "u@192.0.2.12"
via = "server"
`
	names, local := fleetDevices(text, "server")
	if strings.Join(names, " ") != "server pc behind" || !local {
		t.Fatalf("%v %v", names, local)
	}
	if s := parseFleetTable(text); s["name"] != "acme" || s["release_host"] != "server" || s["upload_limit_kbps"] != "" {
		t.Fatalf("%v", s)
	}
	if s := fleetSources(text); len(s) != 1 || s["app"] != "https://git.example/app.git" {
		t.Fatalf("%v", s)
	}
	if c, err := fleetCheckouts(text, "server"); err != nil || len(c) != 2 {
		t.Fatalf("%v %v", c, err)
	}
	if c, err := fleetCheckouts(text, "pc"); err != nil || c != nil {
		t.Fatalf("%v %v", c, err)
	}
	if targets := fleetDeviceTargets(text); len(targets) != 1 || targets["server"] != "admin@192.0.2.10" {
		t.Fatalf("%v", targets)
	}
	if d := fleetFileDevices(text); len(d) != 3 || d[1].OS != "windows" || d[2].Via != "server" {
		t.Fatalf("%+v", d)
	}
	if _, err := fleetCheckouts("[[device]]\nname = \"a\"\ncheckouts = \"~/x\"\n", "a"); err == nil {
		t.Fatal("checkouts that are not a list")
	}
	if names, _ := fleetDevices("[[device\n", ""); names != nil || len(parseFleetTable("not toml")) != 0 {
		t.Fatal("a file that is not TOML has nothing")
	}
}
