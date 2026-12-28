//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

// integrationsWorld is a home with the components and tools of a test, one
// in each state a check can end in: the world testdata/integrations was
// recorded in from the Rust lmice's integrations.rs (its own components
// only, the home as HOME, the device as box).
func integrationsWorld(t *testing.T) (home string) {
	t.Helper()
	home = t.TempDir()
	setTestHome(t, home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("LINUXMICE_INTEGRATIONS_CONFIG", "")
	comps, bin := filepath.Join(home, "components"), filepath.Join(home, ".local", "bin")
	for _, dir := range []string{comps, bin, filepath.Join(home, ".config", "fakeok"), filepath.Join(home, ".config", "linuxmice")} {
		os.MkdirAll(dir, 0o755)
	}
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	command := func(name, executable, args string, timeout int) string {
		return fmt.Sprintf("[health]\nkind = \"command\"\nread_only = true\ntimeout_ms = %d\n\n[health.command]\nexecutable = %q\nargs = %s", timeout, executable, args)
	}
	status := `health = ["status"]`
	for _, c := range []struct{ name, health, bridge, tool string }{
		{"aaplain", "", status, `echo "  "; echo "  plain is fine  "; echo second`},
		{"abdetail", "", status + "\ndetail_line = \"url=\"\nagent = \"ask abdetail\"", "echo code=123; echo url=https://x/; echo token=abc"},
		{"acdetailfail", "", status + "\ndetail_line = \"url=\"", "echo url=x; exit 2"},
		{"adbroken", "", status + "\nbroken_when = \"not ready\"\nrepair = \"fix adbroken\"", `echo "browser: not ready"`},
		{"aejson", command("aejson", "/usr/bin/aejson", `["health", "--format", "json"]`, 3000), `config = [".config/fakeok", ".config/missing"]`, `printf "%s\n" "{\"detail\":\"3 samples\\nsecond\",\"findings\":[{\"code\":\"wan\",\"severity\":\"warn\",\"subject\":\"w\",\"title\":\"dropped\",\"detail\":\"4 times\",\"fix\":\"cable\"},{\"rule\":\"r\",\"key\":\"k\",\"severity\":\"critical\",\"title\":\"t\"}]}"`},
		{"afjsonfail", command("afjsonfail", "/usr/bin/afjsonfail", "[]", 3000), `config = [".config/missing"]`, `echo "{\"healthy\":false,\"findings\":[]}"; echo oops >&2; exit 1`},
		{"agslow", command("agslow", "/usr/bin/agslow", `["health"]`, 300), "", "exec sleep 3"},
		{"ahnoprog", command("ahnoprog", "/usr/bin/lmice-no-such-health-program", `["x"]`, 300), "", "echo hi"},
		{"akoff", "", status, "echo on"},
		{"almissing", "", status, ""},
		{"amstderr", "", status, "echo only-stderr >&2; exit 3"},
		{"annoprobe", "", "", "exit 9"},
		{"aolong", "", status, `printf "%0200d\n" 7`},
		{"apnotjson", "", status, `echo "[1,2]"`},
		{"aqnoexec", "", status, "-"},
		{"arbadexec", "", status, "!"},
	} {
		text := fmt.Sprintf("schema_version = \"linuxmice.component.v1\"\nid = \"test.%[1]s\"\ndisplay_name = \"%[1]s tool\"\n\n%[2]s\n\n[bridge]\ncommand = \"%[1]s\"\ninstall = \"install %[1]s\"\nupdate = \"update %[1]s\"\nsetup = \"set up %[1]s\"\noff = \"%[1]s things\"\npurpose = \"the %[1]s purpose\"\n%[3]s\n", c.name, c.health, c.bridge)
		os.WriteFile(filepath.Join(comps, c.name+".toml"), []byte(text), 0o644)
		switch c.tool {
		case "":
		case "-": // not executable: not installed
			os.WriteFile(filepath.Join(bin, c.name), []byte("#!/bin/sh\necho x\n"), 0o644)
		case "!": // executable, but no program
			os.WriteFile(filepath.Join(bin, c.name), []byte("not a script"), 0o755)
		default:
			os.WriteFile(filepath.Join(bin, c.name), []byte("#!/bin/sh\n"+c.tool+"\n"), 0o755)
		}
	}
	// A file without a [bridge] is no integration.
	os.WriteFile(filepath.Join(comps, "zznobridge.toml"), []byte("display_name = \"x\"\n"), 0o644)
	os.WriteFile(filepath.Join(home, ".config", "linuxmice", "integrations.toml"), []byte("# Optional LinuxMice integrations this device should not use.\ndisabled = [\"akoff\"]\n"), 0o644)
	old := toolComponentFiles
	toolComponentFiles = func() []string {
		files, _ := filepath.Glob(filepath.Join(comps, "*.toml"))
		return files
	}
	t.Cleanup(func() { toolComponentFiles = old })
	return home
}

func integrationsGolden(t *testing.T, name, home, got string) {
	t.Helper()
	want, err := os.ReadFile(filepath.Join("testdata", "integrations", name))
	if err != nil {
		t.Fatal(err)
	}
	if got = strings.ReplaceAll(got, home, "HOME"); got != string(want) {
		t.Errorf("%s differs from the Rust lmice's:\n%s", name, got)
	}
}

// Each state a check ends in, as the Rust lmice said it: the detail line
// alone, a failed status, output that says it is broken, a JSON answer's
// detail and findings, a timeout, a program that is missing or will not
// start, a long line cut; text, JSON, and one device's view of -d.
func TestIntegrationsOnLinuxAnswerAsTheRustLmiceDid(t *testing.T) {
	home := integrationsWorld(t)
	report, err := integrationsHere(home, "box")
	if err != nil {
		t.Fatal(err)
	}
	var json strings.Builder
	cli.WriteJSON(&json, report)
	integrationsGolden(t, "own.json", home, json.String())
	integrationsGolden(t, "own.txt", home, textIntegrations(report)+"\n")
	fleet := &toolsFleet{this: "box", loaded: true}
	devices, err := integrationsOnDevices(fleet, home, []string{"box"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	integrationsGolden(t, "own-fleet.txt", home, textFleetIntegrations(devices)+"\n")
}

// enable|disable writes the settings as the Rust lmice wrote them, after
// the question; -n and an unknown id write nothing.
func TestIntegrationsTurnedOffAndOnAreWrittenDown(t *testing.T) {
	home := integrationsWorld(t)
	settings := filepath.Join(home, ".config", "linuxmice", "integrations.toml")
	before, _ := os.ReadFile(settings)
	run := func(opts cli.Options, words ...string) (string, error) {
		opts.Rest = words
		var out strings.Builder
		err := runIntegrationsLinux(opts, &out)
		return out.String(), err
	}
	if _, err := run(cli.Options{DryRun: true}, "disable", "aaplain"); !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("-n: %v", err)
	}
	if _, err := run(cli.Options{Yes: true}, "disable", "nosuch"); err == nil || !strings.Contains(err.Error(), `unknown integration "nosuch"; known: aaplain, abdetail,`) {
		t.Fatalf("unknown: %v", err)
	}
	if now, _ := os.ReadFile(settings); string(now) != string(before) {
		t.Fatalf("written: %s", now)
	}
	out, err := run(cli.Options{Yes: true, JSON: true}, "disable", "aaplain")
	if err != nil || !strings.Contains(out, `"state": "disabled"`) {
		t.Fatalf("%v\n%s", err, out)
	}
	if now, _ := os.ReadFile(settings); string(now) != "# Optional LinuxMice integrations this device should not use.\ndisabled = [\"aaplain\", \"akoff\"]\n" {
		t.Fatalf("disable: %s", now)
	}
	run(cli.Options{Yes: true}, "enable", "akoff")
	run(cli.Options{Yes: true}, "enable", "aaplain")
	if now, _ := os.ReadFile(settings); string(now) != "# Optional LinuxMice integrations this device should not use.\ndisabled = []\n" {
		t.Fatalf("enable: %s", now)
	}
	if _, err := run(cli.Options{}, "enable"); cli.ExitCode(err) != 2 {
		t.Fatalf("no id: %v", err)
	}
}

// Another device's lmice is asked over the fleet's SSH, a change approved
// here passed on with --yes; each way it can fail is that device's status,
// never the whole view's.
func TestIntegrationsOnOtherDevicesAskTheirOwnLmice(t *testing.T) {
	home := integrationsWorld(t)
	fleet := &toolsFleet{this: "box", loaded: true, machines: []Machine{
		{ID: "ok", Kind: "device"}, {ID: "gone", Kind: "device"}, {ID: "vps", Kind: "server"},
		{ID: "old", Kind: "device"}, {ID: "odd", Kind: "device"}, {ID: "pc", Kind: "device", Windows: true},
	}}
	var lines []string
	var mu sync.Mutex
	old := integrationsRun
	integrationsRun = func(m Machine, this string, argv []string, stdin string, timeout time.Duration) ran {
		mu.Lock()
		lines = append(lines, m.ID+": "+strings.Join(argv, " "))
		mu.Unlock()
		switch m.ID {
		case "ok":
			return ran{Started: true, Stdout: `{"schema_version":"linuxmice.integrations.v1","device":"elsewhere","settings":"s","integrations":[]}`}
		case "gone":
			return ran{Started: true, Code: 255, Stderr: "\nssh: connect to host ok: No route to host\n", Err: errors.New("exit status 255")}
		case "vps":
			return ran{Started: true, Code: 127, Stderr: "lmice is not installed\n", Err: errors.New("exit status 127")}
		case "old":
			return ran{Started: true, Code: 2, Stderr: "error: unrecognized subcommand 'integrations'\n", Err: errors.New("exit status 2")}
		}
		return ran{Started: true, Stdout: "{}"}
	}
	t.Cleanup(func() { integrationsRun = old })
	report, err := integrationsOnDevices(fleet, home, []string{"ok", "gone", "vps", "old", "odd", "pc", "nosuch"}, &integrationChange{"aaplain", false})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ok: ok ",
		"gone: offline ssh: connect to host ok: No route to host",
		"vps: no lmice vps has no lmice: its integrations are what the lmice installed there finds",
		"old: endpoint-outdated install a current lmice on old: error: unrecognized subcommand 'integrations'",
		"odd: endpoint-outdated odd returned an unrecognised integrations report",
		"pc: not for Windows pc is a Windows device",
		"nosuch: offline unknown fleet device: nosuch",
	}
	for i, d := range report.Devices {
		if got := d.Device + ": " + d.Status + " " + d.Detail; !strings.HasPrefix(got, want[i]) {
			t.Errorf("%q, want %q", got, want[i])
		}
	}
	if r := report.Devices[0].Report; r == nil || r.Device != "ok" {
		t.Errorf("ok's report: %+v", r)
	}
	// Devices are asked at once, so in any order.
	slices.Sort(lines)
	if len(lines) != 5 || !strings.Contains(lines[2], `exec "$path" --yes integrations disable aaplain --format json`) || !strings.HasPrefix(lines[2], "ok: sh -c '") {
		t.Errorf("asked:\n%s", strings.Join(lines, "\n"))
	}
	text := textFleetIntegrations(report)
	if !strings.HasPrefix(text, "ok:\ngone: offline (ssh: connect to host ok: No route to host)\n") {
		t.Errorf("text:\n%s", text)
	}
}

// lmice.toml's [integrations] before integrations.toml, the order the
// Rust lmice's integration_allowed reads too (bridge.rs, its test
// integrations_turned_off_are_read_as_lmice_go_reads_them, same files).
func TestIntegrationsTurnedOffAreReadFromLmiceTomlFirst(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "home", ".config", "linuxmice")
	os.MkdirAll(dir, 0o755)
	own := filepath.Join(dir, "integrations.toml")
	os.WriteFile(own, []byte("disabled = [\"fromfile\"]\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "lmice.toml"), []byte("[fleet]\nname = \"home\"\n"), 0o644)
	if got, err := integrationsDisabled(own); err != nil || !slices.Equal(got, []string{"fromfile"}) {
		t.Errorf("without the part: %v %v", got, err)
	}
	os.WriteFile(filepath.Join(dir, "lmice.toml"), []byte("[fleet]\nname = \"home\"\n\n[integrations]\ndisabled = [\"fromsettings\"]\n"), 0o644)
	if got, err := integrationsDisabled(own); err != nil || !slices.Equal(got, []string{"fromsettings"}) {
		t.Errorf("with it: %v %v", got, err)
	}
}

// An offline or held Windows PC is offline, as the Rust lmice's fleet exec
// said before it looked at what the device is; one that is there is not
// for Windows. Neither is asked.
func TestIntegrationsSayAnOfflineOrHeldWindowsPCIsOffline(t *testing.T) {
	home := integrationsWorld(t)
	t.Setenv("LINUXMICE_HOLDS", filepath.Join(home, "holds.json"))
	if err := os.WriteFile(filepath.Join(home, "holds.json"), []byte(`{"schema_version":"linuxmice.holds.v1","holds":[{"device":"pcheld","until":253402300799,"until_local":"further notice","why":"a game","since":"2026-12-01"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	fleet := &toolsFleet{this: "box", loaded: true, machines: []Machine{
		{ID: "pcoff", Kind: "device", Windows: true, Offline: "pcoff is offline (Tailscale last saw it 3 days ago)"},
		{ID: "pcheld", Kind: "device", Windows: true},
		{ID: "pc", Kind: "device", Windows: true},
	}}
	var mu sync.Mutex
	asked := 0
	old := integrationsRun
	integrationsRun = func(Machine, string, []string, string, time.Duration) ran {
		mu.Lock()
		asked++
		mu.Unlock()
		return ran{Started: true, Stdout: "{}"}
	}
	t.Cleanup(func() { integrationsRun = old })
	report, err := integrationsOnDevices(fleet, home, []string{"pcoff", "pcheld", "pc"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"pcoff: offline pcoff is offline (Tailscale last saw it 3 days ago)",
		"pcheld: offline pcheld is held",
		"pc: not for Windows pc is a Windows device",
	}
	if len(report.Devices) != len(want) {
		t.Fatalf("%d devices, want %d: %+v", len(report.Devices), len(want), report.Devices)
	}
	for i, d := range report.Devices {
		if got := d.Device + ": " + d.Status + " " + d.Detail; !strings.HasPrefix(got, want[i]) {
			t.Errorf("%q, want %q", got, want[i])
		}
	}
	if asked != 0 {
		t.Errorf("asked %d devices", asked)
	}
}

// [health.http]: the declared status is active, another unhealthy, and
// nothing listening stopped (a device may keep a service off); a URL that
// is not plain HTTP on loopback is refused with its component file.
func TestIntegrationsHTTPCheckAsksTheService(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	url := "http://" + listener.Addr().String() + "/alive"
	go func() {
		for _, status := range []string{"200 OK", "503 Service Unavailable"} {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 1024)
			n, _ := conn.Read(buf)
			if !strings.HasPrefix(string(buf[:n]), "GET /alive HTTP/1.1\r\n") {
				status = "400 Bad Request"
			}
			io.WriteString(conn, "HTTP/1.1 "+status+"\r\nContent-Length: 0\r\n\r\n")
			conn.Close()
		}
	}()
	for _, want := range []string{"healthy declared HTTP endpoint returned 200", "unhealthy declared HTTP endpoint returned 503; expected 200"} {
		if state, detail := integrationHTTP(url, 200, 2*time.Second); state+" "+detail != want {
			t.Errorf("%s %s, want %s", state, detail, want)
		}
	}
	listener.Close()
	if state, detail := integrationHTTP(url, 200, 2*time.Second); state != "unavailable" || !strings.HasSuffix(detail, "Connection refused (os error 111)") {
		t.Errorf("closed: %s %s", state, detail)
	}
	for url, ok := range map[string]bool{
		"http://127.0.0.1:8080/x": true, "http://localhost/": true, "http://[::1]:9/": true,
		"https://127.0.0.1/": false, "http://192.0.2.1:9/": false, "http://127.0.0.1:0/": false,
		"http://127.0.0.1/?q": false, "http://[::1]x/": false, "http://127.0.0.1:/": false,
	} {
		if loopbackHTTPURL(url) != ok {
			t.Errorf("%s: %v", url, !ok)
		}
	}
	p, err := integrationProductIn("web", "display_name = \"Web\"\n[health]\nkind = \"http\"\nread_only = true\ntimeout_ms = 500\n[health.http]\nurl = \"http://192.0.2.1:9/\"\n"+webBridge)
	if p != nil || err == nil || err.Error() != "components/web.toml: [health] health HTTP URL must use plain HTTP on localhost, 127.0.0.1, or [::1]" {
		t.Errorf("%v %v", p, err)
	}
}

// webBridge is a [bridge] with every key the Rust lmice's Bridge needed.
const webBridge = "[bridge]\ncommand = \"web\"\noff = \"the web\"\ninstall = \"install web\"\nupdate = \"update web\"\nsetup = \"set up web\"\npurpose = \"a web of a test\"\n"

// Every component file this build ships has the shape both lmice parts read.
func TestEveryShippedComponentHasTheShapeLmiceReads(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("..", "components", "*.toml"))
	if len(files) == 0 {
		t.Fatal("no components")
	}
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := integrationProductIn(strings.TrimSuffix(filepath.Base(path), ".toml"), string(raw)); err != nil {
			t.Error(err)
		}
	}
}

// A component file whose [bridge] or [health] has a key the Rust lmice
// did not know, or lacks one it needed (serde's deny_unknown_fields and
// its fields without a default), is refused with the component's name, as
// the Rust lmice refused it; the right shape is read.
func TestIntegrationsRefuseAComponentOfAnotherShape(t *testing.T) {
	health := "[health]\nkind = \"command\"\nread_only = true\ntimeout_ms = 500\n[health.command]\nexecutable = \"/usr/bin/web\"\nargs = [\"health\"]\n"
	if p, err := integrationProductIn("web", "display_name = \"Web\"\n"+health+webBridge+"agent = \"ask web\"\n[[bridge.tool]]\nname = \"web\"\nbinary = \"web\"\nrepo = \"web\"\nanything = \"recipes take it\"\n[bridge.words.page]\nabout = \"a page\"\nexample = \"lmice page\"\ndata = \"machine\"\n"); p == nil || err != nil {
		t.Fatalf("the right shape: %v %v", p, err)
	}
	for text, want := range map[string]string{
		"display_name = \"Web\"\n" + health + webBridge + "colour = \"blue\"\n":                                        "components/web.toml: [bridge] unknown field `colour`",
		"display_name = \"Web\"\n" + strings.Replace(health, "read_only", "readonly", 1) + webBridge:                   "components/web.toml: [health] unknown field `readonly`",
		"display_name = \"Web\"\n" + health + "verbose = true\n" + webBridge:                                           "components/web.toml: [health.command] unknown field `verbose`",
		"display_name = \"Web\"\n" + health + strings.Replace(webBridge, "off = \"the web\"\n", "", 1):                 "components/web.toml: [bridge] missing field `off`",
		"display_name = \"Web\"\n" + strings.Replace(health, "timeout_ms = 500\n", "", 1) + webBridge:                  "components/web.toml: [health] missing field `timeout_ms`",
		"display_name = \"Web\"\n" + health + webBridge + "[bridge.words.page]\nabout = \"a page\"\nexample = \"x\"\n": "components/web.toml: [bridge.words.page] missing field `data`",
		"display_name = \"Web\"\n" + health + webBridge + "[bridge.rebuild]\nversion = \"v\"\nlater = \"x\"\n":         "components/web.toml: [bridge.rebuild] unknown field `later`",
		"display_name = \"Web\"\n" + health + webBridge + "[[bridge.tool]]\nname = \"web\"\nbinary = \"web\"\n":        "components/web.toml: [bridge.tool.0] missing field `repo`",
		health + webBridge: "components/web.toml: missing field `display_name`",
	} {
		if p, err := integrationProductIn("web", text); p != nil || err == nil || err.Error() != want {
			t.Errorf("%v %v, want %s\n%s", p, err, want, text)
		}
	}
}
