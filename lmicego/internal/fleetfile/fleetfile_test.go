package fleetfile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The tests ported from the Rust reader's (crates/lmice/src/features/
// fleetfile.rs): the rules of each value, the settings that are named and
// not fatal, the guide, pages, roles and data = "local"; then Load's
// fallback, the view's JSON and text, and attention.toml's servers.

const device = "[[device]]\nname = \"homeserver\"\nssh = \"me@192.0.2.10\"\nlinuxmice = [\"setup\"]\nfiles = [\"~/.config/app/app.toml\"]\nchecks = [\"http://127.0.0.1:8080/\"]\n"

// known: every integration is known (the component files are main's).
func known(id string) (string, bool) { return "Widget", id == "widget" }

func parse(t *testing.T, text string) (File, []string, error) {
	t.Helper()
	return Parse(text, known)
}

func TestBadFleetFilesAreRefused(t *testing.T) {
	base := "[fleet]\nname = \"k\"\n" + device
	if _, _, err := parse(t, base); err != nil {
		t.Fatal(err)
	}
	for name, extra := range map[string]string{
		"a shell in a path":            "not_kept = [\"/etc/$(rm -rf /)\"]\n",
		"a relative path":              "not_kept = [\"relative/path\"]\n",
		"a path going up":              "not_kept = [\"~/a/../b\"]\n",
		"a check that is no URL":       "checks = [\"127.0.0.1\"]\n",
		"a word that is no name":       "tools = [\"a b\"]\n",
		"a bad checkout":               "checkouts = [\"/abs\"]\n",
		"a misspelt role":              "role = \"gamer\"\n",
		"a misspelt data":              "data = \"locl\"\n",
		"local data restored":          "data = \"local\"\nrestore = true\n",
		"an unknown integration":       "runs = [\"nothing\"]\n",
		"a word with a quote":          "wireguard = [\"wg'0\"]\n",
		"an ftp check":                 "apps = [\"ok\"]\n[[device]]\nname = \"b\"\nchecks = [\"ftp://x\"]\n",
		"a device twice":               "[[device]]\nname = \"homeserver\"\n",
		"a device name with /":         "[[device]]\nname = \"a/b\"\n",
		"a device without a name":      "[[device]]\nssh = \"x@y\"\n",
		"a public port of no protocol": "public_ports = [\"443/icmp\"]\n",
		"a public port past 65535":     "public_ports = [\"70000\"]\n",
		"a public port range":          "public_ports = [\"80:90/tcp\"]\n",
		"a by_hand name with a quote":  "by_hand = [\"a\\\"b\"]\n",
		"an empty by_hand name":        "by_hand = [\"\"]\n",
		"a carry name with a quote":    "carry = [\"a\\\"b\"]\n",
		"an empty carry name":          "carry = [\"\"]\n",
		"an unknown lmice setting":     "settings = [\"rm -rf\"]\n",
		"a system service without ext": "system_services = [\"fan\"]\n",
		"a system service with shell":  "system_services = [\"a;reboot.service\"]\n",
		"a bad compose entry":          "compose = [\"app\"]\n",
		"a bad dirs entry":             "dirs = [\"/srv/x 755 a\"]\n",
	} {
		if _, _, err := parse(t, base+extra); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	if _, _, err := parse(t, base+"runs = [\"widget\"]\nnot_kept = [\"~/.config/app/app.env\"]\ncheckouts = [\"~/src/a b\", \"windows:~/src/c\"]\nrole = \"gaming\"\npublic_ports = [\"443/tcp\", \"41641/udp\", \"22\"]\nby_hand = [\"grok\", \"/usr/local/bin/stripe\", \"system:x.service\", \"python3 @/usr\"]\ncarry = [\"bun @~/.bun\", \"scratch\"]\nsettings = [\"harden\", \"virtual-display\"]\nsystem_services = [\"fan.service\", \"health.timer\"]\ncompose = [\"app:~/app/compose.yaml\"]\ndirs = [\"/srv/data 2775 svc:svc\"]\n"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := parse(t, "[fleet]\nname = \"t\"\nscreen_minutes = 5\n"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := parse(t, "[fleet]\nname = \"t\"\nscreen_minutes = 1441\n"); err == nil {
		t.Fatal("screen_minutes 1441 accepted")
	}
	if d, ok := ParseDirSpec("/srv/torrents 2775 qb-user:qb_group"); !ok || d.Entry() != "/srv/torrents 2775 qb-user:qb_group" {
		t.Fatalf("ParseDirSpec valid: %+v %v", d, ok)
	}
	for _, bad := range []string{
		"srv/x 755 a:a", "/ 755 a:a", "/srv/../etc 755 a:a", "/srv/x/ 755 a:a",
		"/srv/$(id) 755 a:a", "/srv/x 8755 a:a", "/srv/x 75 a:a", "/srv/x 755 a",
		"/srv/x 755 -a:a", "/srv/x 755 a:a extra", "/srv/a b 755 a:a",
	} {
		if _, ok := ParseDirSpec(bad); ok {
			t.Fatalf("ParseDirSpec accepted %q", bad)
		}
	}
	if !UnitName("wifi-keepalive.service") || UnitName("-x.service") || UnitName("plain") {
		t.Fatal("UnitName check failed")
	}
	if name, files, ok := ComposeEntry("two:/srv/two/a.yaml,/srv/two/b.yaml"); !ok || name != "two" || len(files) != 2 {
		t.Fatalf("ComposeEntry valid: %q %v %v", name, files, ok)
	}
	for _, bad := range []string{"App:~/c.yaml", "app", "app:", "app:c.yaml", "app:~/../c.yaml", "app:~/c'.yaml", ":~/c.yaml"} {
		if _, _, ok := ComposeEntry(bad); ok {
			t.Fatalf("ComposeEntry accepted %q", bad)
		}
	}
	if _, _, err := Parse(base+"runs = [\"anything\"]\n", nil); err != nil {
		t.Fatalf("without the component files runs is not checked: %v", err)
	}
	for text, says := range map[string]string{
		"":                    "[fleet] is missing",
		"[fleet]\n":           "[fleet] needs name",
		"[fleet]\nname = 5\n": "fleet.name is a string",
		"[fleet]\nname = \"k\"\n[[fleet.restore]]\npart = \"a\"\n":             "needs part and to",
		"[fleet]\nname = \"k\"\n[[guide.task]]\ntask = \"a\"\n":                "needs task and command",
		"[fleet]\nname = \"k\"\nupload_limit_kbps = -1\n":                      "whole number",
		"[fleet]\nname = \"k\"\n[[device]]\nname = \"a\"\nrestore = \"yes\"\n": "device.a.restore is true or false",
		"[fleet\nname = \"k\"\n":                                               "line 1",
	} {
		if _, _, err := parse(t, text); err == nil || !strings.Contains(err.Error(), says) {
			t.Fatalf("%q: got %v, want %q", text, err, says)
		}
	}
}

func TestTheCheckoutRootAndInboxAreFolders(t *testing.T) {
	for _, key := range []string{"checkout_root", "inbox_folder"} {
		for _, good := range []string{"", "~/code", "/srv/code"} {
			if _, _, err := parse(t, "[fleet]\nname = \"k\"\n"+key+" = \""+good+"\"\n"); err != nil {
				t.Fatalf("%s %q: %v", key, good, err)
			}
		}
		for _, bad := range []string{"code", "~/code/", "~/a/../b", "~/a b", "/x'y", "~"} {
			if _, _, err := parse(t, "[fleet]\nname = \"k\"\n"+key+" = \""+bad+"\"\n"); err == nil {
				t.Fatalf("%s %q accepted", key, bad)
			}
		}
	}
}

func TestTheFleetsNetworksArePrivate(t *testing.T) {
	for _, good := range []string{"", "100.64.0.0/10", "100.64.0.0/10, 10.78.0.0/24", "192.168.10.0/24 172.20.0.0/16"} {
		if _, _, err := parse(t, "[fleet]\nname = \"k\"\nnetworks = \""+good+"\"\n"); err != nil {
			t.Fatalf("%q: %v", good, err)
		}
	}
	for _, bad := range []string{"8.8.8.0/24", "10.0.0.0/7", "10.78.0.0/31", "10.78.0.1/24", "10.78.0.0/024", "fd00::/64", "10.78.0.5", "tailnet", "10.78.0.0/24;x", "010.78.0.0/24"} {
		if _, _, err := parse(t, "[fleet]\nname = \"k\"\nnetworks = \""+bad+"\"\n"); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestARestorePartIsChecked(t *testing.T) {
	part := func(p, to string) string {
		return "[fleet]\nname = \"k\"\n[[fleet.restore]]\npart = \"" + p + "\"\nto = \"" + to + "\"\n"
	}
	for _, good := range [][2]string{{"services/a", "/srv/a"}, {"services/a", "~/a"}} {
		file, _, err := parse(t, part(good[0], good[1]))
		if err != nil || !file.Fleet.Restore[0].Drill {
			t.Fatalf("%v: %v %+v", good, err, file.Fleet.Restore)
		}
	}
	for _, bad := range [][2]string{{"/etc", "/srv/a"}, {"../x", "/srv/a"}, {"services/a", "relative"}, {"services/a", "/srv/../etc"}, {"services/a", "/srv/a'b"}, {"services/a b", "/srv/a"}, {"", "/srv/a"}} {
		if _, _, err := parse(t, part(bad[0], bad[1])); err == nil {
			t.Fatalf("%v accepted", bad)
		}
	}
	file, _, err := parse(t, part("a", "/a")+"drill = false\n[[fleet.restore]]\npart = \"b\"\nto = \"/b\"\n")
	if err != nil || file.Fleet.Restore[0].Drill || !file.Fleet.Restore[1].Drill || file.Fleet.BackupPattern != DefaultBackupPattern {
		t.Fatalf("%v %+v", err, file.Fleet)
	}
	if _, _, err := parse(t, "[fleet]\nname = \"k\"\nbackup_marker = \"a b\"\n"); err == nil {
		t.Fatal("a backup marker that is no plain name")
	}
	if _, _, err := parse(t, "[fleet]\nname = \"k\"\nsources = { app = \"https://x/a b.git\" }\n"); err == nil {
		t.Fatal("a source with a space")
	}
}

func TestSettingsFromANewerLmiceAreNamedNotFatal(t *testing.T) {
	text := "[fleet]\nname = \"k\"\nnew_top = 1\n\n[[device]]\nname = \"box\"\nssh = \"me@192.0.2.1\"\nos = \"windows\"\nfuture = true\n"
	file, unknown, err := parse(t, text)
	if err != nil || file.Device[0].Name != "box" {
		t.Fatalf("%v %+v", err, file)
	}
	if want := []string{"device.box.future", "fleet.new_top"}; !reflect.DeepEqual(unknown, want) {
		t.Fatalf("%v, want %v", unknown, want)
	}
	// Every setting either reader knows is known here (2026-11-28: sleep,
	// debloat and display were written in Rust and in Go).
	all := "[fleet]\nname = \"k\"\nbackups = \"~/b\"\nbackup_pattern = \"*.age\"\ncheckout_root = \"~/c\"\ninbox_folder = \"~/i\"\nsources = { a = \"https://x/a.git\" }\ncheckouts = \"a\"\ncontrollers = \"pc\"\nbackup_marker = \"host\"\nrestore_first = \"forge\"\nrelease_host = \"s\"\nforgejo_url = \"http://f\"\nforgejo_owner = \"o\"\nforgejo_repo_token = \"v/t\"\ngithub_releases = \"o/r\"\nhttps_domain = \"fleet.internal\"\nca_device = \"s\"\ngui_device = \"s\"\nvault_device = \"s\"\nupload_limit_kbps = 1000\nreach = \"s\"\nreach_auto = \"pc@100.64.0.30\"\nnetworks = \"100.64.0.0/10\"\nsleep = \"never\"\ndebloat = \"essential\"\ndisplay = \"virtual\"\n[[fleet.restore]]\npart = \"a\"\nto = \"/a\"\ndrill = false\n" +
		"[[device]]\nname = \"d\"\nssh = \"u@h\"\nvia = \"s\"\nos = \"windows\"\ndoes = \"x\"\nhome = \"/home/u\"\nlinuxmice = []\nruns = []\nfiles = []\nnot_kept = []\nservices = []\nnot_in_drill = []\nschedules = []\ntools = []\nrestore = false\nfirewall = true\ntailscale_serve = true\nwireguard = []\napps = []\nchecks = []\ncheckouts = []\ncompose = [\"app:~/app/compose.yaml\"]\nsettings = [\"harden\"]\ndata = \"local\"\nrole = \"gaming\"\nmoved_to = \"e\"\nsleep = \"own\"\ndebloat = \"own\"\ndisplay = \"own\"\nby_hand = [\"grok\", \"/usr/local/bin/tool\"]\n" +
		"[[page]]\nname = 5\nanything = true\n[guide]\nrules = [\"r\"]\n[[guide.task]]\ntask = \"t\"\ncommand = \"c\"\n"
	file, unknown, err = parse(t, all)
	if err != nil || len(unknown) != 0 {
		t.Fatalf("%v %v", err, unknown)
	}
	if file.Guide.Rules[0] != "r" || file.Guide.Tasks[0].Command != "c" || len(file.Page) != 1 || *file.Fleet.UploadLimitKBps != 1000 || file.Device[0].Display != "own" || len(file.Device[0].ByHand) != 2 {
		t.Fatalf("%+v", file)
	}
}

// The view as the Rust lmice wrote it: every list as a list, the words
// after checkouts only when set, the servers beside the devices.
func TestTheViewIsTheRustLmicesJSON(t *testing.T) {
	file, _, err := parse(t, "[fleet]\nname = \"test\"\n[[device]]\nname = \"laptop\"\ndata = \"local\"\nlinuxmice = [\"modules\"]\nfiles = [\"~/work/notes.txt\"]\nplugroot = true\n[[device]]\nname = \"server\"\nfiles = [\"~/x\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	v := NewView(Loaded{File: file, Path: "/f/test.toml", Unknown: []string{"device.laptop.plugroot"}}, []Server{{Name: "web-vps", SSH: "vps-admin", Does: "production", Owner: []Owner{{Project: "webapps"}}}})
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	json.Unmarshal(raw, &got)
	devices := got["devices"].([]any)
	laptop, server := devices[0].(map[string]any), devices[1].(map[string]any)
	if laptop["data"] != "local" || server["data"] != nil || server["runs"] == nil || len(server["runs"].([]any)) != 0 {
		t.Fatalf("%s", raw)
	}
	keys := []string{}
	for k := range server {
		keys = append(keys, k)
	}
	if len(keys) != 21 {
		t.Fatalf("an ordinary device has the 21 fields the Rust lmice always wrote: %v", keys)
	}
	if got["schema_version"] != Schema || got["unknown_settings"].([]any)[0] != "device.laptop.plugroot" || got["servers"].([]any)[0].(map[string]any)["owners"].([]any)[0] != "webapps" || got["fallback"] != nil {
		t.Fatalf("%s", raw)
	}
	text := Text(v, nil)
	for _, want := range []string{"test (/f/test.toml)", "data = \"local\": its data stays on it", "Servers (attention.toml [[server]], not declared in the fleet file", "  web-vps      production", "reached through the SSH alias vps-admin; its applications belong to webapps", "  laptop       \n", "settings modules; files ~/work/notes.txt"} {
		if !strings.Contains(text+"\n", want) {
			t.Fatalf("no %q in:\n%s", want, text)
		}
	}
	file, _, _ = parse(t, "[fleet]\nname = \"t\"\n[[device]]\nname = \"a-much-longer-name\"\nruns = [\"widget\"]\nrestore = true\n")
	text = Text(NewView(Loaded{File: file}, nil), func(id string) string { n, _ := known(id); return n })
	if !strings.Contains(text, "  a-much-longer-name \n") || !strings.Contains(text, "Widget services; restored from the backup") {
		t.Fatalf("%q", text)
	}
}

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Load: the one fleet file of the folder; when it can't be read, the last
// copy that could (of that same folder only), said in Fallback.
func TestLoadFallsBackToTheLastGoodCopyOfTheSameFolder(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", "")
	dir := filepath.Join(home, "fleet")
	if _, err := Load(dir, known); err == nil || !strings.Contains(err.Error(), "no fleet folder at "+dir) {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "hardware.toml"), "x = 1\n")
	if _, err := Load(dir, known); err == nil || !strings.Contains(err.Error(), "has no fleet file (NAME.toml)") {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "acme.toml"), "[fleet]\nname = \"acme\"\n"+device+"extra = 1\n")
	l, err := Load(dir, known)
	if err != nil || l.Path != filepath.Join(dir, "acme.toml") || l.Fallback != "" || l.Unknown[0] != "device.homeserver.extra" {
		t.Fatalf("%+v %v", l, err)
	}
	saved, err := os.ReadFile(filepath.Join(home, ".local", "state", "linuxmice", "fleet-file.last-good.toml"))
	if err != nil || !strings.HasPrefix(string(saved), "# lmice: last good copy of the fleet file in "+dir+"\n[fleet]") {
		t.Fatalf("%q %v", saved, err)
	}
	writeFile(t, filepath.Join(dir, "acme.toml"), "[fleet]\nname = \"acme\"\n[[device]]\nname = \"a b\"\n")
	l, err = Load(dir, known)
	if err != nil || l.File.Device[0].Name != "homeserver" || !strings.Contains(l.Fallback, "the fleet file can't be read ("+filepath.Join(dir, "acme.toml")+": fleet file: device names are plain words") || !strings.Contains(l.Fallback, "using the last copy that could be, from a minute ago") {
		t.Fatalf("%+v %v", l, err)
	}
	other := filepath.Join(home, "other")
	writeFile(t, filepath.Join(other, "b.toml"), "nonsense")
	if _, err := Load(other, known); err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Fatalf("another folder's copy is never used: %v", err)
	}
	writeFile(t, filepath.Join(dir, "second.toml"), "")
	if l, err := Load(dir, known); err != nil || !strings.Contains(l.Fallback, "more than one .toml at the top") || l.Path != "" {
		t.Fatalf("%+v %v", l, err)
	}
}

func TestTheServersComeFromAttentionToml(t *testing.T) {
	home := t.TempDir()
	if s, err := Servers(home); err != nil || s != nil {
		t.Fatalf("no file, no servers: %v %v", s, err)
	}
	path := filepath.Join(home, ".config", "linuxmice", "attention.toml")
	writeFile(t, path, "[rules]\nx = 1\n")
	if s, err := Servers(home); err != nil || s != nil {
		t.Fatalf("no [[server]]: %v %v", s, err)
	}
	writeFile(t, path, "[rules]\nx = 1\n[[server]]\nname = \"web-vps\"\nssh = \"vps-admin\"\ndoes = \"production\"\nlater = true\n[[server.owner]]\nproject = \"webapps\"\nprefix = [\"webapps\", \"/srv/webapps\"]\n[[server.installed]]\nsource = \"/src/fw.sh\"\ncopy = \"/usr/local/sbin/fw\"\n[server.wall]\nrules = \"https://api.example/v1/firewalls/7\"\nset = \"https://api.example/v1/firewalls/7/actions/set_rules\"\nsecret = \"vault:biz/cloud-api\"\nlists = \"/var/lib/front\"\n[[server]]\nname = \"spare\"\nssh = \"vps-2\"\nroute = true\n")
	s, err := Servers(home)
	if err != nil || len(s) != 1 || s[0].Owner[0].Prefix[1] != "/srv/webapps" || s[0].Installed[0].Copy != "/usr/local/sbin/fw" || s[0].Wall.Secret != "vault:biz/cloud-api" {
		t.Fatalf("%+v %v", s, err)
	}
	for name, text := range map[string]string{
		"a name that is no word":    "[[server]]\nname = \"a b\"\nssh = \"x\"\n",
		"no ssh":                    "[[server]]\nname = \"a\"\n",
		"an owner's unknown field":  "[[server]]\nname = \"a\"\nssh = \"x\"\n[[server.owner]]\nproject = \"p\"\nprefix = []\nother = 1\n",
		"an owner without a prefix": "[[server]]\nname = \"a\"\nssh = \"x\"\n[[server.owner]]\nproject = \"p\"\n",
		"a relative copy":           "[[server]]\nname = \"a\"\nssh = \"x\"\n[[server.installed]]\nsource = \"/a\"\ncopy = \"b\"\n",
		"not TOML":                  "[[server]\n",
		"a bad public port":         "[[server]]\nname = \"a\"\nssh = \"x\"\npublic_ports = [\"0443/tcp\"]\n",
		"a wall without its secret": "[[server]]\nname = \"a\"\nssh = \"x\"\n[server.wall]\nrules = \"https://api.example/f\"\nset = \"https://api.example/f/set\"\n",
		"a wall's plain secret":     "[[server]]\nname = \"a\"\nssh = \"x\"\n[server.wall]\nrules = \"https://api.example/f\"\nset = \"https://api.example/f/set\"\nsecret = \"hunter2\"\n",
		"a wall's unknown field":    "[[server]]\nname = \"a\"\nssh = \"x\"\n[server.wall]\nrules = \"https://api.example/f\"\nset = \"https://api.example/f/set\"\nsecret = \"vault:a/b\"\nlists = \"/var/lib/front\"\ntoken = \"x\"\n",
	} {
		writeFile(t, path, text)
		if s, err := Servers(home); err == nil {
			t.Fatalf("%s: %+v", name, s)
		}
	}
}

// Where lmice.toml holds the fleet's tables, the view names it as their
// source, not the fleet file's place (moved aside on a machine with
// lmice.toml alone, 2026-11-30).
func TestTheViewNamesLmiceTomlAsItsSource(t *testing.T) {
	dir := t.TempDir()
	was := Settings
	t.Cleanup(func() { Settings = was })
	Settings = func(string) (string, string, bool, error) {
		return "[fleet]\nname = \"office\"\n\n[[device]]\nname = \"laptop\"\n", "/home/x/.config/linuxmice/lmice.toml", true, nil
	}
	l, err := Load(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v := NewView(l, nil); v.FleetFile != "/home/x/.config/linuxmice/lmice.toml" {
		t.Fatalf("the view's source: %q", v.FleetFile)
	}
}

// Dir: the old fleet folder while it is there; once it is gone and
// lmice.toml holds [fleet] (lmice config move), the records folder in
// lmice's state, where the files of their own format are beside lmice.toml;
// LMICE_FLEET before both.
func TestDirFollowsTheMove(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("LMICE_FLEET", "")
	t.Setenv("XDG_STATE_HOME", "")
	old := filepath.Join(home, ".config", "linuxmice", "fleet")
	records := filepath.Join(home, ".local", "state", "linuxmice", "fleet-records")
	if Dir() != old || RecordsDir(home) != records {
		t.Fatalf("nothing there: %s %s", Dir(), RecordsDir(home))
	}
	writeFile(t, filepath.Join(home, ".config", "linuxmice", "lmice.toml"), "[fleet]\nname = \"acme\"\n")
	if Dir() != records || !HomeFolder(home, records) || !HomeFolder(home, old) || HomeFolder(home, filepath.Join(home, "x")) {
		t.Fatalf("moved: %s", Dir())
	}
	if got := OwnFile("components/a.toml"); got != filepath.Join(home, ".config", "linuxmice", "components", "a.toml") {
		t.Fatalf("own file after the move: %s", got)
	}
	writeFile(t, filepath.Join(old, "acme.toml"), "[fleet]\nname = \"acme\"\n")
	if Dir() != old || OwnFile("repos.toml") != filepath.Join(old, "repos.toml") {
		t.Fatalf("the old folder is read while it is there: %s", Dir())
	}
	t.Setenv("LMICE_FLEET", filepath.Join(home, "elsewhere"))
	if Dir() != filepath.Join(home, "elsewhere") || OwnFile("repos.toml") != filepath.Join(home, "elsewhere", "repos.toml") {
		t.Fatalf("LMICE_FLEET: %s", Dir())
	}
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	if RecordsDir(home) != filepath.Join(home, "state", "linuxmice", "fleet-records") {
		t.Fatalf("XDG_STATE_HOME: %s", RecordsDir(home))
	}
}

func TestScreenMinutesValidation(t *testing.T) {
	for _, tc := range []struct {
		value string
		ok    bool
	}{{"5", true}, {"0", true}, {"1440", true}, {"1441", false}, {"-1", false}} {
		file, _, err := Parse("[fleet]\nname = \"test\"\nscreen_minutes = "+tc.value+"\n", nil)
		if (err == nil) != tc.ok {
			t.Fatalf("screen_minutes %s: %v", tc.value, err)
		}
		if tc.value == "5" && file.Fleet.ScreenMinutes != 5 {
			t.Fatalf("got %d", file.Fleet.ScreenMinutes)
		}
	}
}

func TestLastGoodPathUsesHomeFallback(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", "")
	wantHome := Home()
	if wantHome == "" {
		t.Skip("no home directory without HOME on this OS")
	}
	want := filepath.Join(wantHome, ".local", "state", "linuxmice", "fleet-file.last-good.toml")
	if got := lastGoodPath(); got != want {
		t.Fatalf("lastGoodPath() = %q, want %q", got, want)
	}
}
