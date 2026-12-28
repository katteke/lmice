package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// joinHome is a HOME of the test's own with an install site served by the
// GUI (base .../install, fleet.pub beside it).
func joinHome(t *testing.T, base string, pub bool) string {
	t.Helper()
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "changes.jsonl"))
	t.Setenv("LMICE_FLEET", "")
	t.Setenv("LINUXMICE_FLEET_KEY", "")
	if base == "" {
		return home
	}
	site := defaultSiteDir(home)
	if err := os.MkdirAll(site, 0o755); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(siteState{Base: base, Version: "1.2.3", Targets: []string{"linux-x86_64"}})
	if err := os.WriteFile(filepath.Join(site, "site.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	// The scripts as the site build writes them, with the line the code goes in.
	for file, marker := range map[string]string{"install.sh": "LMICE_JOIN=${LMICE_JOIN:-}\n", "install.ps1": "  $join = \"$env:LMICE_JOIN\"\n"} {
		if err := os.WriteFile(filepath.Join(site, file), []byte(marker), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if pub {
		if err := os.WriteFile(filepath.Join(site, "fleet.pub"), []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILvIPru4suMX6dVw0PP+yD3q5g2kLjtfmV8csLmGd00N lmice\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

func TestAJoinCodeIsEightCharactersWithoutLookAlikes(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		code, err := newJoinCode()
		if err != nil || !joinCodePattern.MatchString(code) {
			t.Fatalf("%q %v", code, err)
		}
		if strings.ContainsAny(code, "01ILO") {
			t.Fatalf("a look-alike in %s", code)
		}
		seen[code] = true
	}
	if len(seen) < 199 {
		t.Fatalf("codes repeat: %d of 200 different", len(seen))
	}
}

func TestFleetCodeWritesOneCodeAndItsLines(t *testing.T) {
	needsPOSIXShell(t)
	home := joinHome(t, "https://gui.example:7346/install", true)
	dir := filepath.Join(home, ".local", "state", "linuxmice", "join-codes")
	// Without -y and without a terminal: nothing made, exit 3.
	var out bytes.Buffer
	err := run([]string{"fleet", "code", "-o", "json"}, &out)
	if cli.ExitCode(err) != 3 {
		t.Fatalf("without -y: %v", err)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("a code was made without approval")
	}
	// -n: the plan only.
	if err := run([]string{"fleet", "code", "-n"}, &out); cli.ExitCode(err) != 0 {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("a code was made by -n")
	}
	out.Reset()
	if err := run([]string{"fleet", "code", "--os", "windows", "--minutes", "5", "-o", "json", "-y"}, &out); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Code    string            `json:"code"`
		Expires string            `json:"expires"`
		Lines   map[string]string `json:"lines"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || !joinCodePattern.MatchString(got.Code) {
		t.Fatalf("%s %v", out.String(), err)
	}
	if got.Lines["linux"] != "curl -fsSL https://gui.example:7346/install/join/"+got.Code+".sh | sh" || got.Lines["macos"] != got.Lines["linux"] || got.Lines["windows"] != "irm https://gui.example:7346/install/join/"+got.Code+".ps1 | iex" {
		t.Fatalf("lines: %v", got.Lines)
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("folder: %v %v", info, err)
	}
	file := filepath.Join(dir, got.Code+".json")
	info, err = os.Stat(file)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file: %v %v", info, err)
	}
	var saved joinCode
	raw, _ := os.ReadFile(file)
	if json.Unmarshal(raw, &saved) != nil || saved.Code != got.Code || saved.Expires != got.Expires || saved.Created == "" {
		t.Fatalf("saved: %s", raw)
	}
	// The change log says a code was made, never which.
	log, _ := os.ReadFile(filepath.Join(home, "changes.jsonl"))
	if !strings.Contains(string(log), "fleet.code") || strings.Contains(string(log), got.Code) {
		t.Fatalf("change log: %s", log)
	}
	// Text: the one line for the system asked.
	out.Reset()
	if err := run([]string{"fleet", "code", "--os", "linux", "-y"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "curl -fsSL https://gui.example:7346/install/join/") || strings.Contains(out.String(), "irm ") {
		t.Fatalf("text: %s", out.String())
	}
}

func TestFleetCodeRefusesWhatItCannotServe(t *testing.T) {
	for _, c := range []struct {
		name, base string
		pub        bool
		args       []string
		want       int
	}{
		{"no install site", "", false, nil, 1},
		{"a site served elsewhere", "https://downloads.example/lmice", true, nil, 1},
		{"no fleet.pub", "https://gui.example:7346/install", false, nil, 1},
		{"a site built before join codes", "https://gui.example:7346/install", true, []string{"--old-site"}, 1},
		{"no minutes", "https://gui.example:7346/install", true, []string{"--minutes", "0"}, 2},
		{"too many minutes", "https://gui.example:7346/install", true, []string{"--minutes", "61"}, 2},
		{"another system", "https://gui.example:7346/install", true, []string{"--os", "plan9"}, 2},
		{"another device", "https://gui.example:7346/install", true, []string{"-d", "server2"}, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			home := joinHome(t, c.base, c.pub)
			args := c.args
			if len(args) == 1 && args[0] == "--old-site" {
				os.WriteFile(filepath.Join(defaultSiteDir(home), "install.ps1"), []byte("& { }\n"), 0o644)
				args = nil
			}
			var out bytes.Buffer
			err := run(append([]string{"fleet", "code", "-y"}, args...), &out)
			if cli.ExitCode(err) != c.want {
				t.Fatalf("exit %d (%v), want %d", cli.ExitCode(err), err, c.want)
			}
			if _, err := os.Stat(filepath.Join(home, ".local", "state", "linuxmice", "join-codes")); err == nil {
				t.Fatal("a code was made")
			}
		})
	}
}

func TestExpiredCodesGoWhenANewOneIsMade(t *testing.T) {
	home := joinHome(t, "https://gui.example:7346/install", true)
	dir := filepath.Join(home, ".local", "state", "linuxmice", "join-codes")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	old := `{"code":"AAAA-BBBB","created":"2026-01-01T00:00:00Z","expires":"2026-01-01T00:15:00Z"}`
	if err := os.WriteFile(filepath.Join(dir, "AAAA-BBBB.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"fleet", "code", "-y"}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "AAAA-BBBB.json")); err == nil {
		t.Fatal("the expired code is still there")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("%d codes", len(entries))
	}
}

func writeAsk(t *testing.T, home string, r joinRequest) {
	t.Helper()
	dir := filepath.Join(home, ".local", "state", "linuxmice", "join-requests")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(r)
	if err := os.WriteFile(filepath.Join(dir, r.Name+".json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// askStandIns replaces the fleet's names and Tailscale for a test.
func askStandIns(t *testing.T, names []string, namesErr error, whois map[string]string) {
	t.Helper()
	oldNames, oldWhois, oldJoin := fleetDeviceNames, askedWhois, askedJoin
	t.Cleanup(func() { fleetDeviceNames, askedWhois, askedJoin = oldNames, oldWhois, oldJoin })
	oldAgain := askedAgain
	t.Cleanup(func() { askedAgain = oldAgain })
	fleetDeviceNames = func() ([]string, error) { return names, namesErr }
	askedAgain = func(name, target string) bool { return false }
	askedWhois = func(address string) (string, error) {
		if n, ok := whois[address]; ok {
			return n, nil
		}
		return "", errors.New("no such machine")
	}
}

func TestFleetAskedListsLetsInAndRefuses(t *testing.T) {
	home := joinHome(t, "", false)
	dir := filepath.Join(home, ".local", "state", "linuxmice", "join-requests")
	now := time.Now().UTC()
	at := func(ago time.Duration) string { return now.Add(-ago).Format(time.RFC3339) }
	writeAsk(t, home, joinRequest{Name: "server2", OS: "linux", User: "alex", Address: "100.64.0.20", Asked: at(time.Hour)})
	writeAsk(t, home, joinRequest{Name: "winpc", OS: "windows", User: "Alex.B", Address: "100.64.0.21", Asked: at(2 * time.Hour)})
	// A planted line that would reach a shell: not offered.
	writeAsk(t, home, joinRequest{Name: "evil", OS: "linux", User: "x;rm -rf ~", Address: "100.64.0.22", Asked: at(time.Minute)})
	// A fleet device's name, and an ask older than a day.
	writeAsk(t, home, joinRequest{Name: "homeserver", OS: "linux", User: "alex", Address: "100.64.0.23", Asked: at(time.Minute)})
	writeAsk(t, home, joinRequest{Name: "oldbox", OS: "linux", User: "alex", Address: "100.64.0.24", Asked: at(25 * time.Hour)})
	askStandIns(t, []string{"homeserver", "laptop-wsl"}, nil, map[string]string{"100.64.0.20": "server2", "100.64.0.23": "homeserver", "100.64.0.24": "oldbox"})
	var calls []string
	fail := false
	askedJoin = func(name, target string) (string, error) {
		calls = append(calls, name+" "+target)
		if fail {
			return "checking...\nerror: could not log in\n", errors.New("exit status 1")
		}
		return "server2 joined\n", nil
	}
	var out bytes.Buffer
	if err := run([]string{"fleet", "asked", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var list struct {
		Requests []joinAsk `json:"requests"`
		Skipped  []string  `json:"skipped"`
		Devices  []string  `json:"devices"`
	}
	if err := json.Unmarshal(out.Bytes(), &list); err != nil || len(list.Requests) != 4 || list.Requests[0].Name != "oldbox" || len(list.Skipped) != 1 || strings.Join(list.Devices, ",") != "homeserver,laptop-wsl" {
		t.Fatalf("%s %v", out.String(), err)
	}
	marks := map[string]string{}
	for _, r := range list.Requests {
		marks[r.Name] = fmt.Sprint(r.InFleet, r.Expired)
	}
	if marks["oldbox"] != "false true" || marks["homeserver"] != "true false" || marks["server2"] != "false false" {
		t.Fatalf("marks: %v", marks)
	}
	// Approval first.
	if err := run([]string{"fleet", "asked", "let-in", "server2"}, &out); cli.ExitCode(err) != 3 || len(calls) != 0 {
		t.Fatalf("without -y: %v %v", err, calls)
	}
	for _, bad := range []string{"evil", "../x", "nobody", "homeserver", "oldbox"} {
		if err := run([]string{"fleet", "asked", "let-in", bad, "-y"}, &out); err == nil {
			t.Fatalf("%s was let in", bad)
		}
	}
	// winpc's address is no longer its machine's: not let in.
	if err := run([]string{"fleet", "asked", "let-in", "winpc", "-y"}, &out); err == nil || !strings.Contains(err.Error(), "not let in") {
		t.Fatalf("winpc after its address moved: %v", err)
	}
	if len(calls) != 0 {
		t.Fatalf("join ran for a refused name: %v", calls)
	}
	// A join that fails keeps the ask.
	fail = true
	if err := run([]string{"fleet", "asked", "let-in", "server2", "-y"}, &out); err == nil {
		t.Fatal("a failed join was called done")
	}
	if _, err := os.Stat(filepath.Join(dir, "server2.json")); err != nil {
		t.Fatal("the ask went with a failed join")
	}
	fail = false
	out.Reset()
	if err := run([]string{"fleet", "asked", "let-in", "server2", "-y", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	if calls[len(calls)-1] != "server2 alex@100.64.0.20" {
		t.Fatalf("join: %v", calls)
	}
	if _, err := os.Stat(filepath.Join(dir, "server2.json")); err == nil {
		t.Fatal("the ask stayed after the join")
	}
	if done, _ := filepath.Glob(filepath.Join(dir, "done", "server2-*.json")); len(done) != 1 {
		t.Fatalf("done: %v", done)
	}
	out.Reset()
	if err := run([]string{"fleet", "asked", "refuse", "winpc", "-y"}, &out); err != nil {
		t.Fatal(err)
	}
	if refused, _ := filepath.Glob(filepath.Join(dir, "refused", "winpc-*.json")); len(refused) != 1 {
		t.Fatalf("refused: %v", refused)
	}
	if !strings.Contains(out.String(), "administrators_authorized_keys") {
		t.Fatalf("refuse does not say where the fleet key stays: %s", out.String())
	}
	if len(calls) != 2 {
		t.Fatalf("refuse ran a join: %v", calls)
	}
	log, _ := os.ReadFile(filepath.Join(home, "changes.jsonl"))
	if !strings.Contains(string(log), "fleet.asked.let-in") || !strings.Contains(string(log), "fleet.asked.refuse") || !strings.Contains(string(log), "unrestricted") {
		t.Fatalf("change log: %s", log)
	}
}

// A let-in whose join stopped after its first step left the name in this
// machine's fleet list with the ask's own USER@ADDRESS: it is let in again,
// as its failure said. A name at another address, or one the fleet file
// holds, is still refused.
func TestALetInThatStoppedPartWayIsLetInAgain(t *testing.T) {
	needsPOSIXShell(t)
	home := joinHome(t, "", false)
	at := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	writeAsk(t, home, joinRequest{Name: "pc1", OS: "windows", User: "Alex.B", Address: "100.64.0.9", Asked: at})
	writeAsk(t, home, joinRequest{Name: "pc2", OS: "linux", User: "alex", Address: "100.64.0.10", Asked: at})
	writeAsk(t, home, joinRequest{Name: "pc3", OS: "linux", User: "alex", Address: "100.64.0.11", Asked: at})
	again := askedAgain
	askStandIns(t, []string{"guibox", "pc1", "pc2", "pc3"}, nil, map[string]string{"100.64.0.9": "pc1", "100.64.0.10": "pc2", "100.64.0.11": "pc3"})
	askedAgain = again
	bin := filepath.Join(home, "bin")
	os.MkdirAll(bin, 0o755)
	os.WriteFile(filepath.Join(bin, "lmice"), []byte(`#!/bin/sh
[ "$2" = file ] && { echo "{\"fleet_file\":\"$HOME/.config/linuxmice/fleet/home.toml\"}"; exit 0; }
echo '{"this_device":"guibox","machines":[{"id":"guibox"}],"devices":[{"id":"guibox","target":"alex@100.64.0.1"},{"id":"pc1","target":"Alex.B@100.64.0.9","windows":true},{"id":"pc2","target":"alex@100.64.0.99"},{"id":"pc3","target":"alex@100.64.0.11"}]}'
`), 0o755)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	useFleetList(t, `{"this_device":"guibox","machines":[{"id":"guibox"}],"devices":[{"id":"guibox","target":"alex@100.64.0.1"},{"id":"pc1","target":"Alex.B@100.64.0.9","windows":true},{"id":"pc2","target":"alex@100.64.0.99"},{"id":"pc3","target":"alex@100.64.0.11"}]}`)
	folder := filepath.Join(home, ".config", "linuxmice", "fleet")
	os.MkdirAll(folder, 0o755)
	file := filepath.Join(folder, "home.toml")
	os.WriteFile(file, []byte("[fleet]\nname = \"home\"\n\n[[device]]\nname = \"pc3\"\n"), 0o644)
	var calls []string
	askedJoin = func(name, target string) (string, error) {
		calls = append(calls, name+" "+target)
		return name + " joined\n", nil
	}
	var out bytes.Buffer
	if err := run([]string{"fleet", "asked", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var list struct {
		Requests []joinAsk `json:"requests"`
	}
	json.Unmarshal(out.Bytes(), &list)
	marks := map[string]bool{}
	for _, r := range list.Requests {
		marks[r.Name] = r.InFleet
	}
	if len(marks) != 3 || marks["pc1"] || !marks["pc2"] || !marks["pc3"] {
		t.Fatalf("in_fleet marks: %v (%s)", marks, out.String())
	}
	for _, name := range []string{"pc2", "pc3"} {
		if err := run([]string{"fleet", "asked", "let-in", name, "-y"}, &out); err == nil || !strings.Contains(err.Error(), "never takes over one") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if len(calls) != 0 {
		t.Fatalf("join ran for a refused name: %v", calls)
	}
	if err := run([]string{"fleet", "asked", "let-in", "pc1", "-y"}, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Join(calls, ",") != "pc1 Alex.B@100.64.0.9" {
		t.Fatalf("join: %v", calls)
	}
	if raw, _ := os.ReadFile(file); !strings.Contains(string(raw), `name = "pc1"`) {
		t.Fatalf("the fleet file after the let-in: %s", raw)
	}
}

// Without the fleet's names nothing is let in, and every ask is marked.
func TestNoAskIsLetInWithoutTheFleetsNames(t *testing.T) {
	home := joinHome(t, "", false)
	writeAsk(t, home, joinRequest{Name: "server2", OS: "linux", User: "alex", Address: "100.64.0.20", Asked: time.Now().UTC().Format(time.RFC3339)})
	askStandIns(t, nil, errors.New("the fleet's devices could not be read"), map[string]string{"100.64.0.20": "server2"})
	ran := false
	askedJoin = func(name, target string) (string, error) { ran = true; return "", nil }
	var out bytes.Buffer
	if err := run([]string{"fleet", "asked", "let-in", "server2", "-y"}, &out); err == nil || ran {
		t.Fatalf("let in without the fleet's names: %v %v", err, ran)
	}
	out.Reset()
	if err := run([]string{"fleet", "asked", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"in_fleet": true`) || !strings.Contains(out.String(), `"devices_error": "the fleet's devices could not be read"`) {
		t.Fatalf("%s", out.String())
	}
}

func TestAJoinRequestNamesATargetOnlyWhenEveryPartIsPlain(t *testing.T) {
	for _, c := range []struct {
		r  joinRequest
		ok bool
	}{
		{joinRequest{Name: "macbook", OS: "macos", User: "alex", Address: "100.100.1.2"}, true},
		{joinRequest{Name: "pc", OS: "windows", User: "Alex.B", Address: "fd7a:115c:a1e0::5"}, true},
		{joinRequest{Name: "pc", OS: "linux", User: "Alex.B", Address: "100.100.1.2"}, false},
		{joinRequest{Name: "pc", OS: "windows", User: "-oProxyCommand", Address: "100.100.1.2"}, false},
		{joinRequest{Name: "pc", OS: "linux", User: "alex", Address: "192.168.1.5"}, false},
		{joinRequest{Name: "PC", OS: "linux", User: "alex", Address: "100.100.1.2"}, false},
		{joinRequest{Name: "pc", OS: "beos", User: "alex", Address: "100.100.1.2"}, false},
	} {
		if _, err := c.r.target(); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.r, err)
		}
	}
	// fleet join takes an IPv6 host in brackets only.
	if got, _ := (joinRequest{Name: "pc", OS: "windows", User: "Alex.B", Address: "fd7a:115c:a1e0::5"}).target(); got != "Alex.B@[fd7a:115c:a1e0::5]" {
		t.Errorf("IPv6: %s", got)
	}
}

// The names a join may not take: the fleet list, the fleet file's devices,
// and every server's name and alias, route servers included; any of them
// unreadable stops it.
func TestTheNamesAJoinMayNotTake(t *testing.T) {
	needsPOSIXShell(t)
	home := joinHome(t, "", false)
	bin := filepath.Join(home, "bin")
	os.MkdirAll(bin, 0o755)
	os.WriteFile(filepath.Join(bin, "lmice"), []byte("#!/bin/sh\necho '{\"this_device\":\"guibox\",\"machines\":[{\"id\":\"guibox\"},{\"id\":\"Laptop-WSL\"}]}'\n"), 0o755)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	useFleetList(t, `{"this_device":"guibox","machines":[{"id":"guibox"},{"id":"Laptop-WSL"}]}`)
	folder := filepath.Join(home, ".config", "linuxmice", "fleet")
	os.MkdirAll(folder, 0o755)
	os.WriteFile(filepath.Join(folder, "home.toml"), []byte("[fleet]\nname = \"home\"\n\n[[device]]\nname = \"homeserver\"\n"), 0o644)
	os.WriteFile(filepath.Join(folder, "hardware.toml"), []byte("[[machine]]\nname = \"not-a-device\"\n"), 0o644)
	settings := filepath.Join(home, ".config", "linuxmice", "attention.toml")
	os.WriteFile(settings, []byte("emergency_clean = true\n\n[[server]]\nname = \"vps1\"\nssh = \"root@VPS1.example\"\n\n[[server.owner]]\nproject = \"webapps\"\nprefix = [\"webapps\"]\n\n[[server]]\nname = 'vps1-spare'\nssh = \"vps-route\" # a spare route\nroute = true\n"), 0o644)
	names, err := fleetDeviceNames()
	want := "guibox,homeserver,laptop-wsl,vps-route,vps1,vps1-spare,vps1.example"
	if sort.Strings(names); err != nil || strings.Join(names, ",") != want {
		t.Fatalf("%v %v, want %s", names, err, want)
	}
	// A server list that is there and cannot be read: no names, an error.
	os.WriteFile(settings, []byte("[[server]]\nname = 42\n"), 0o644)
	if names, err := fleetDeviceNames(); err == nil {
		t.Fatalf("an unreadable server list gave %v", names)
	}
	os.Remove(settings)
	// Two fleet files: which is the fleet's is not known.
	os.WriteFile(filepath.Join(folder, "other.toml"), []byte("[[device]]\nname = \"x\"\n"), 0o644)
	if names, err := fleetDeviceNames(); err == nil {
		t.Fatalf("two fleet files gave %v", names)
	}
}

// A line made and not used can be cancelled: one code by name, or all; the
// change log never holds a code.
func TestACodeCanBeCancelled(t *testing.T) {
	home := joinHome(t, "", false)
	dir := filepath.Join(home, ".local", "state", "linuxmice", "join-codes")
	os.MkdirAll(dir, 0o700)
	for _, c := range []string{"K7QM-X2PA", "ABCD-EFGH"} {
		os.WriteFile(filepath.Join(dir, c+".json"), []byte(`{"code":"`+c+`"}`), 0o600)
	}
	var out strings.Builder
	if err := runFleetCode(cli.Options{Yes: true}, []string{"cancel", "k7qm-x2pa"}, &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "K7QM-X2PA.json")); !os.IsNotExist(err) {
		t.Fatal("the cancelled code is still there")
	}
	if err := runFleetCode(cli.Options{Yes: true}, []string{"cancel", "K7QM-X2PA"}, &out); err == nil || !strings.Contains(err.Error(), "no live join code") {
		t.Fatalf("a code cancelled twice: %v", err)
	}
	if err := runFleetCode(cli.Options{Yes: true}, []string{"cancel", "../../etc"}, &out); err == nil {
		t.Fatal("a path was taken as a code")
	}
	if err := runFleetCode(cli.Options{Yes: true}, []string{"cancel", "--all"}, &out); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("left after --all: %v", entries)
	}
	if log, _ := os.ReadFile(filepath.Join(home, "changes.jsonl")); strings.Contains(string(log), "K7QM") || strings.Contains(string(log), "ABCD-EFGH") {
		t.Fatalf("a code in the change log: %s", log)
	}
}

// A change whose plan is approve's line alone answers -n -o json in JSON
// too (it once printed the plan on stderr and nothing on stdout); a
// command with a JSON plan of its own keeps that one document.
func TestADryRunPlanIsJSONWithJSON(t *testing.T) {
	needsPOSIXShell(t)
	joinHome(t, "https://gui.example:7346/install", true)
	var out bytes.Buffer
	if err := run([]string{"fleet", "code", "-n", "-o", "json"}, &out); cli.ExitCode(err) != 0 {
		t.Fatal(err)
	}
	var plan cli.PlanDoc
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil || plan.Schema != "linuxmice.plan.v1" || !plan.DryRun || plan.Executed || !strings.Contains(plan.Plan, "join code") || !strings.HasSuffix(plan.Question, "?") {
		t.Fatalf("%v %s", err, out.String())
	}
	out.Reset()
	if err := run([]string{"fleet", "code", "-n"}, &out); cli.ExitCode(err) != 0 || out.Len() != 0 {
		t.Fatalf("text -n wrote stdout: %v %q", err, out.String())
	}
}
