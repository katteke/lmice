package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/platform"
)

// controllerBox is a home of the test's own with a fleet of three: this
// machine, a Linux device and a Windows PC, a fleet file with a server-less
// [fleet] and a key, and fakes for SSH and Tailscale.
type controllerBox struct {
	home, folder, this string
	runs               [][]string
}

func newControllerBox(t *testing.T, controllers string) *controllerBox {
	t.Helper()
	home := t.TempDir()
	for k, v := range map[string]string{"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": "", "XDG_STATE_HOME": "", "LINUXMICE_FLEET_CONFIG": "", "LINUXMICE_FLEET_KEY": "", "LINUXMICE_SSH_BIN": "", "LINUXMICE_DATA_CONFIG": "", "SSH_CONNECTION": "", "LINUXMICE_AUDIT_LOG": filepath.Join(home, "audit.jsonl"), "LMICE_GITHUB_RELEASES": "", "USER": "tester", "LINUXMICE_HOLDS": ""} {
		t.Setenv(k, v)
	}
	b := &controllerBox{home: home, folder: filepath.Join(home, ".config", "linuxmice", "fleet"), this: platform.DeviceName("")}
	t.Setenv("LMICE_FLEET", b.folder)
	write := func(rel, text string, mode os.FileMode) {
		p := filepath.Join(home, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(".config/linuxmice/fleet.toml", "schema_version = 1\n\n[[devices]]\nid = \""+b.this+"\"\ntarget = \"tester@localhost\"\n\n[[devices]]\nid = \"box1\"\ntarget = \"tester@box1\"\n\n[[devices]]\nid = \"pc1\"\ntarget = \"Pat@pc1\"\nwindows = true\n", 0o600)
	fleet := "[fleet]\nname = \"home\"\ngithub_releases = \"owner/releases\"\n"
	if controllers != "" {
		fleet += "controllers = \"" + controllers + "\"\n"
	}
	fleet += "\n[[device]]\nname = \"box1\"\nos = \"linux\"\ndoes = \"a box\"\n\n[[device]]\nname = \"vault1\"\nssh = \"tester@vault1\"\nos = \"linux\"\ndata = \"local\"\n"
	write(".config/linuxmice/fleet/home.toml", fleet, 0o644)
	write(".local/state/linuxmice/fleet/id_ed25519", "not a real key\n", 0o600)
	write(".local/state/linuxmice/fleet/known_hosts", "box1 ssh-ed25519 AAAAbox1\n", 0o600)
	oldRun, oldTail, oldStdin, oldWin, oldRefresh := fleetRun, fleetTailnetStatus, execStdinForwarded, platform.NativeWindows, refreshControllerHolds
	refreshControllerHolds = sync.OnceFunc(pullControllerHolds)
	t.Cleanup(func() {
		fleetRun, fleetTailnetStatus, execStdinForwarded, platform.NativeWindows, refreshControllerHolds = oldRun, oldTail, oldStdin, oldWin, oldRefresh
	})
	fleetTailnetStatus = func() []byte { return nil }
	execStdinForwarded = func() bool { return false }
	fleetRun = func(argv []string, stdin io.Reader, timeout time.Duration) (string, string, int, error) {
		b.runs = append(b.runs, argv)
		last := argv[len(argv)-1]
		switch {
		case strings.Contains(last, "exit 7"):
			return "out\n", "err\n", 7, nil
		case slices.Contains(argv, "Pat@pc1"):
			return "5\r\n", "", 0, nil
		}
		return "", "", 0, nil
	}
	// lmice fleet list and fleet file answer from this box's fleet file, as the whole
	// lmice's does (it hands fleet list to fleetlist.go), never from an lmice
	// installed on the machine running the tests.
	bin := filepath.Join(home, "bin")
	standIn(t, bin, "lmice", standInSpec{Fake: "fleet-list"})
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return b
}

func init() {
	standInFakes["fleet-list"] = func(c standInCall, stdout, stderr io.Writer) int {
		// lmice fleet file names this box's fleet file (keys.toml is kept
		// beside it), as the whole lmice's does.
		if len(c.Args) >= 2 && c.Args[0] == "fleet" && c.Args[1] == "file" {
			file, err := folderFleetFile()
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			raw, _ := json.Marshal(map[string]string{"fleet_file": file})
			fmt.Fprintln(stdout, string(raw))
			return 0
		}
		if len(c.Args) < 2 || c.Args[0] != "fleet" || c.Args[1] != "list" {
			fmt.Fprintln(stderr, "a test ran lmice", strings.Join(c.Args, " "))
			return 1
		}
		inv, err := goFleetList("")
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		raw, _ := json.Marshal(inv)
		fmt.Fprintln(stdout, string(raw))
		return 0
	}
}

func TestFleetListMergesOwnListFleetFileAndData(t *testing.T) {
	b := newControllerBox(t, "")
	inv, err := goFleetList("")
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, d := range inv.Devices {
		ids = append(ids, d.ID)
	}
	// The fleet file's vault1 joins the own list's three.
	if strings.Join(ids, ",") != b.this+",box1,pc1,vault1" {
		t.Fatalf("devices %v", ids)
	}
	var vault, pc listMachine
	for _, m := range inv.Machines {
		switch m.ID {
		case "vault1":
			vault = m
		case "pc1":
			pc = m
		}
	}
	if vault.Data != dataLocal || !pc.Windows {
		t.Fatalf("vault1 %+v, pc1 %+v", vault, pc)
	}
	// SSH as lmice's: the fleet key alone, the host key pinned by name.
	argv := strings.Join(pc.SSH, " ")
	for _, want := range []string{"BatchMode=yes", "IdentitiesOnly=yes", "HostKeyAlias=pc1", "StrictHostKeyChecking=yes", "Pat@pc1"} {
		if !strings.Contains(argv, want) {
			t.Fatalf("pc1's ssh %q lacks %s", argv, want)
		}
	}
}

func TestFleetListRefusesAnOpenList(t *testing.T) {
	needsPOSIXShell(t) // Unix file modes
	b := newControllerBox(t, "")
	if err := os.Chmod(filepath.Join(b.home, ".config", "linuxmice", "fleet.toml"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := goFleetList(""); err == nil || !strings.Contains(err.Error(), "owner-only") {
		t.Fatalf("an open device list: %v", err)
	}
	if _, err := parseOwnList("schema_version = 1\n[[devices]]\nid = \"a\"\ntarget = \"u@h;rm\"\n", "x"); err == nil {
		t.Fatal("a target with a shell character was taken")
	}
}

// Putting data = "local" or [[device]] into fleet.toml (the SSH target list)
// instead of the fleet file (~/.config/linuxmice/fleet/NAME.toml) fails with
// a clear error pointing to the fleet file.
func TestParseOwnListPointsDataLocalToFleetFile(t *testing.T) {
	if _, err := parseOwnList("schema_version = 1\n[[devices]]\nid = \"site1\"\ntarget = \"lmice-reader@10.78.0.6\"\ndata = \"local\"\n", "/home/u/.config/linuxmice/fleet.toml"); err == nil ||
		!strings.Contains(err.Error(), "unknown field data") ||
		!strings.Contains(err.Error(), "~/.config/linuxmice/fleet/NAME.toml") ||
		!strings.Contains(err.Error(), "lmice fleet file") {
		t.Fatalf("data in fleet.toml: %v", err)
	}
	if _, err := parseOwnList("schema_version = 1\n[[device]]\nname = \"site1\"\ndata = \"local\"\n", "/home/u/.config/linuxmice/fleet.toml"); err == nil ||
		!strings.Contains(err.Error(), "unexpected table [[device]]") ||
		!strings.Contains(err.Error(), "~/.config/linuxmice/fleet/NAME.toml") {
		t.Fatalf("[[device]] in fleet.toml: %v", err)
	}
}

// The Rust lmice reaches a server, a route server and an org.toml device
// by its SSH alias with alias_ssh: the same command a server's machine has.
func TestFleetListGivesTheAliasSSHCommand(t *testing.T) {
	newControllerBox(t, "")
	inv, err := goFleetList("")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(inv)
	if !strings.Contains(string(raw), `"alias_ssh":["ssh","-o","BatchMode=yes","-o","ConnectTimeout=8"]`) {
		t.Fatalf("alias_ssh: %s", raw)
	}
	if got := strings.Join(listServerSSH(listServer{SSH: "vps-admin"}), " "); got != strings.Join(inv.AliasSSH, " ")+" vps-admin" {
		t.Fatalf("a server's ssh %q", got)
	}
}

func TestFleetSSHOnWindowsHasNoDevNull(t *testing.T) {
	newControllerBox(t, "")
	platform.NativeWindows = true
	argv := strings.Join(fleetSSH(`C:\Users\a\key`, fleetDevice{ID: "box1", Target: "u@box1"}), " ")
	if strings.Contains(argv, "/dev/null") || !strings.Contains(argv, "-F none") {
		t.Fatalf("Windows ssh %q", argv)
	}
}

// The Rust lmice reaches a fleet device with fleetSSH's argv (`fleet list
// -o json`'s machines[].ssh) and every other SSH command to it with
// fleetSSHForms' (`fleet list --forms`), and builds none itself:
// testdata/fleet-ssh.json, a made-up fleet (a plain device, a Windows PC,
// one behind a jump), is the golden its tests check those argv against.
// WRITE_FLEET_SSH_GOLDEN=1 writes it anew.
func TestFleetSSHIsTheGoldenTheRustLmiceChecks(t *testing.T) {
	if platform.NativeWindows || runtime.GOOS == "windows" {
		t.Skip("the golden is a Linux controller's")
	}
	t.Setenv("LINUXMICE_SSH_BIN", "")
	t.Setenv("LINUXMICE_SCP_BIN", "")
	type device struct {
		ID        string `json:"id"`
		Target    string `json:"target"`
		Windows   bool   `json:"windows,omitempty"`
		Via       string `json:"via,omitempty"`
		ViaTarget string `json:"via_target,omitempty"`
	}
	type golden struct {
		Key     string                         `json:"key"`
		Devices []device                       `json:"devices"`
		SSH     map[string][]string            `json:"ssh"`
		Forms   map[string]map[string][]string `json:"forms"`
	}
	want := golden{Key: "/home/user/.local/state/linuxmice/fleet/id_ed25519", Devices: []device{
		{ID: "box1", Target: "admin@192.0.2.10"},
		{ID: "pc1", Target: "user@192.0.2.11", Windows: true},
		{ID: "inner", Target: "ops@10.0.0.5", Via: "box1", ViaTarget: "admin@192.0.2.10"},
	}, SSH: map[string][]string{}, Forms: map[string]map[string][]string{}}
	for _, d := range want.Devices {
		device := fleetDevice{ID: d.ID, Target: d.Target, Windows: d.Windows, Via: d.Via, viaTarget: d.ViaTarget}
		want.SSH[d.ID] = fleetSSH(want.Key, device)
		want.Forms[d.ID] = fleetSSHForms(want.Key, device)
	}
	got, _ := json.MarshalIndent(want, "", "  ")
	got = append(got, '\n')
	path := filepath.Join("testdata", "fleet-ssh.json")
	if os.Getenv("WRITE_FLEET_SSH_GOLDEN") != "" {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	held, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(held) != string(got) {
		t.Fatalf("fleetSSH changed; the Rust lmice checks %s against it:\n%s", path, got)
	}
}

func TestOfflinePeers(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	raw := []byte(`{"Peer":{"a":{"HostName":"box1","DNSName":"box1.tail.ts.net.","Online":false,"LastSeen":"2026-11-01T10:00:00Z"},"b":{"HostName":"box2","DNSName":"box2.tail.ts.net.","Online":true,"LastSeen":"2026-11-20T11:59:00Z"}}}`)
	peers := offlinePeers(raw, now)
	if _, ok := peers["box2"]; ok {
		t.Fatalf("an online peer is offline: %v", peers)
	}
	if !strings.Contains(away("box1", "u@box1.tail.ts.net", peers), "offline") {
		t.Fatalf("box1 not offline: %v", peers)
	}
}

func TestFleetExecRunsRecordsAndKeepsExitCode(t *testing.T) {
	b := newControllerBox(t, "")
	var out bytes.Buffer
	err := runFleetExec(cli.Options{}, []string{"box1", "--", "sh", "-c", "exit 7"}, &out)
	var exit cli.RemoteExit
	if !errors.As(err, &exit) || exit.Code != 7 || out.String() != "out\n" {
		t.Fatalf("exit 7: %v, %q", err, out.String())
	}
	raw, _ := os.ReadFile(filepath.Join(b.home, "audit.jsonl"))
	if !strings.Contains(string(raw), `"fleet.exec"`) || !strings.Contains(string(raw), `"target":"box1"`) || !strings.Contains(string(raw), `"exit_code":"7"`) {
		t.Fatalf("the change log: %s", raw)
	}
	// A Windows PC: PowerShell, its CRLF made plain.
	out.Reset()
	if err := runFleetExec(cli.Options{}, []string{"pc1", "--", "$PSVersionTable.PSVersion.Major"}, &out); err != nil || out.String() != "5\n" {
		t.Fatalf("pc1: %v, %q", err, out.String())
	}
	if last := strings.Join(b.runs[len(b.runs)-1], " "); !strings.Contains(last, "powershell") {
		t.Fatalf("pc1 ran %q", last)
	}
}

// The machine lmice runs on (a fleet's head reached from a PC is its own
// device, tester@localhost) runs the command itself: no SSH to itself,
// whose host key no known_hosts of the fleet pins; another device still
// goes over SSH with its key pinned under its name.
func TestFleetExecRunsOnThisMachineItself(t *testing.T) {
	b := newControllerBox(t, "")
	var out bytes.Buffer
	if err := runFleetExec(cli.Options{}, []string{b.this, "--", "uname", "-a"}, &out); err != nil {
		t.Fatal(err)
	}
	ran := b.runs[len(b.runs)-1]
	if len(ran) != 3 || ran[0] != "sh" || ran[1] != "-c" || !strings.HasSuffix(ran[2], "'uname' '-a'") || slices.Contains(ran, "tester@localhost") {
		t.Fatalf("this machine ran %q", ran)
	}
	if err := runFleetExec(cli.Options{}, []string{"box1", "--", "uname"}, &out); err != nil {
		t.Fatal(err)
	}
	box := strings.Join(b.runs[len(b.runs)-1], " ")
	for _, want := range []string{"StrictHostKeyChecking=yes", "HostKeyAlias=box1", "known_hosts", "-- tester@box1"} {
		if !strings.Contains(box, want) {
			t.Fatalf("box1's ssh %q lacks %s", box, want)
		}
	}
}

// One string after -- is a shell line of its own on every route, as ssh
// runs it: on a fleet device and on a server of attention.toml alike.
// Several words are each quoted.
func TestFleetExecRunsOneStringAsAShellLineOnEveryRoute(t *testing.T) {
	b := newControllerBox(t, "")
	os.WriteFile(filepath.Join(b.home, ".config", "linuxmice", "attention.toml"), []byte("[[server]]\nname = \"vps1\"\nssh = \"vps1-admin\"\n"), 0o600)
	var stdins []string
	run := fleetRun
	fleetRun = func(argv []string, stdin io.Reader, timeout time.Duration) (string, string, int, error) {
		in := ""
		if stdin != nil {
			raw, _ := io.ReadAll(stdin)
			in = string(raw)
		}
		stdins = append(stdins, in)
		return run(argv, nil, timeout)
	}
	for _, device := range []string{"box1", "vps1"} {
		var out bytes.Buffer
		if err := runFleetExec(cli.Options{}, []string{device, "--", "echo a && echo b"}, &out); err != nil {
			t.Fatalf("%s: %v", device, err)
		}
		sent := strings.Join(b.runs[len(b.runs)-1], " ") + "\n" + stdins[len(stdins)-1]
		if !strings.Contains(sent, "echo a && echo b") || strings.Contains(sent, "'echo a && echo b'") {
			t.Errorf("%s: one string was not a shell line:\n%s", device, sent)
		}
		if err := runFleetExec(cli.Options{}, []string{device, "--", "ls", "my dir"}, &out); err != nil {
			t.Fatalf("%s: %v", device, err)
		}
		if sent := strings.Join(b.runs[len(b.runs)-1], " ") + "\n" + stdins[len(stdins)-1]; !strings.Contains(sent, "'ls' 'my dir'") {
			t.Errorf("%s: several words not each quoted:\n%s", device, sent)
		}
	}
}

func TestFleetExecRefusals(t *testing.T) {
	b := newControllerBox(t, "")
	var out bytes.Buffer
	if err := runFleetExec(cli.Options{}, []string{"vault1", "--", "ls"}, &out); err == nil || !strings.Contains(err.Error(), "keeps its data on it") {
		t.Fatalf("data local: %v", err)
	}
	if err := runFleetExec(cli.Options{}, []string{"nosuch", "--", "true"}, &out); err == nil || err.Error() != "unknown fleet device: nosuch" {
		t.Fatalf("unknown: %v", err)
	}
	if err := runFleetExec(cli.Options{}, []string{"box1", "--", "confirm"}, &out); err == nil {
		t.Fatal("confirm ran")
	}
	if len(b.runs) != 0 {
		t.Fatalf("a refusal reached a device: %v", b.runs)
	}
	// Without the key: the next step on a Go-only machine is the reach line.
	os.Remove(filepath.Join(b.home, ".local", "state", "linuxmice", "fleet", "id_ed25519"))
	platform.NativeWindows = true
	if err := runFleetExec(cli.Options{}, []string{"box1", "--", "true"}, &out); err == nil || !strings.Contains(err.Error(), "--controller -y") {
		t.Fatalf("no key: %v", err)
	}
}

func TestFleetStatusReportsEachDevice(t *testing.T) {
	newControllerBox(t, "")
	fleetTailnetStatus = func() []byte {
		return []byte(`{"Peer":{"a":{"HostName":"pc1","DNSName":"pc1.","TailscaleIPs":["100.64.0.9"],"Online":false,"LastSeen":"2026-11-01T10:00:00Z"}}}`)
	}
	var out bytes.Buffer
	// A device that is off is the owner's choice: exit 0 (once exit 1
	// whenever any device was off, every day).
	if err := runFleetStatus(cli.Options{JSON: true}, nil, &out); err != nil {
		t.Fatalf("an offline pc1 is no failure: %v", err)
	}
	text := out.String()
	for _, want := range []string{`"id": "box1"`, `"state": "online"`, `"id": "pc1"`, `"state": "unreachable"`, `"off": true`, "this device (no SSH needed)"} {
		if !strings.Contains(text, want) {
			t.Fatalf("status lacks %s:\n%s", want, text)
		}
	}
	// One that is on and does not answer is a failure, named.
	fleetRun = func(argv []string, stdin io.Reader, timeout time.Duration) (string, string, int, error) {
		if slices.Contains(argv, "tester@box1") {
			return "", "ssh: connect to host box1 port 22: Connection refused\n", 255, nil
		}
		return "", "", 0, nil
	}
	out.Reset()
	if err := runFleetStatus(cli.Options{}, nil, &out); err == nil || !strings.Contains(err.Error(), "box1") || strings.Contains(err.Error(), "pc1") {
		t.Fatalf("box1 refused, pc1 off: %v", err)
	}
}

func TestParseExecAwareLeavesTheCommandsFlags(t *testing.T) {
	name, opts, err := cli.ParseExecAware([]string{"fleet", "exec", "box1", "-o", "json", "--", "ls", "-d", "/", "-y"})
	if err != nil || name != "fleet" || !opts.JSON || len(opts.Devices) != 0 || opts.Yes {
		t.Fatalf("%s %+v %v", name, opts, err)
	}
	if got := strings.Join(opts.Rest, " "); got != "exec box1 -- ls -d / -y" {
		t.Fatalf("rest %q", got)
	}
}

func TestControllerGate(t *testing.T) {
	b := newControllerBox(t, "")
	platform.NativeWindows = true
	if goController() {
		t.Fatal("a controller without [fleet] controllers")
	}
	why := notControllerRefusal("health", cli.Options{Devices: []string{"box1"}})
	if !strings.Contains(why, "/reach | iex") || !strings.Contains(why, "lmice fleet reach "+strings.ToLower(b.this)+" --controller -y") {
		t.Fatalf("refusal %q", why)
	}
	if notControllerRefusal("health", cli.Options{}) != "" {
		t.Fatal("this PC alone was refused")
	}
	b2 := newControllerBox(t, b.this)
	platform.NativeWindows = true
	if !goController() || !controllerHere("health", cli.Options{Devices: []string{"box1"}}) || controllerHere("fleet", cli.Options{Rest: []string{"move"}}) || controllerHere("inventory", cli.Options{Rest: []string{"compare"}}) {
		t.Fatal("the controller's commands")
	}
	this, machines, err := loadMachinesFrom("")
	if err != nil || this != b2.this {
		t.Fatalf("%s %v", this, err)
	}
	if m, err := findMachine(machines, "box1"); err != nil || m.Windows || len(m.SSH) == 0 {
		t.Fatalf("box1 %+v %v", m, err)
	}
	if m, _ := findMachine(machines, b2.this); !m.Windows {
		t.Fatalf("this PC is not itself: %+v", m)
	}
}

func TestWithController(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"[fleet]\nname = \"x\"\n", "[fleet]\ncontrollers = \"pc1\"\nname = \"x\"\n"},
		{"[fleet]\ncontrollers = \"pc0\"\n[[device]]\n", "[fleet]\ncontrollers = \"pc0, pc1\"\n[[device]]\n"},
		{"[fleet]\ncontrollers = \"pc1\"\n", "[fleet]\ncontrollers = \"pc1\"\n"},
	} {
		if got, _ := withController(c.in, "pc1"); got != c.want {
			t.Fatalf("%q: %q", c.in, got)
		}
	}
}

func TestControllerTargetsSkipWhatCannotTakeTheKey(t *testing.T) {
	machines := []Machine{{ID: "here", Kind: "device"}, {ID: "pc1", Kind: "device", Windows: true}, {ID: "box1", Kind: "device"}, {ID: "off", Kind: "device", Offline: "offline"}, {ID: "vps", Kind: "server"}, {ID: "vault1", Kind: "device", Refused: "keeps its data"}, {ID: "win2", Kind: "device", Windows: true}}
	targets, skipped := controllerTargets(machines, "pc1", "here")
	var got []string
	for _, m := range targets {
		got = append(got, m.ID)
	}
	if strings.Join(got, ",") != "here,box1,win2" || len(skipped) != 3 {
		t.Fatalf("targets %v, skipped %+v", got, skipped)
	}
}

func TestReachWindowsScriptKeepsAndRecords(t *testing.T) {
	s := reachWindowsScript(`from="100.64.0.9",restrict,port-forwarding,pty ssh-ed25519 AAAA lmice-reach@pc1`, "AAAA", "2026-11-20")
	for _, want := range []string{"administrators_authorized_keys", ".bak-2026-11-20", `"key $line"`, "added.txt", "already=", "S-1-5-32-544"} {
		if !strings.Contains(s, want) {
			t.Fatalf("script lacks %s", want)
		}
	}
	// ProgramData as Windows names it: the administrator's SSH session
	// gets the account's own variables.
	if !strings.Contains(s, "$programData = "+serverJoinProgramDataScript) || strings.Contains(strings.ToLower(s), "$env:programdata") {
		t.Errorf("ProgramData from the environment:\n%s", s)
	}
	// A quote in a value stays inside its string.
	if !strings.Contains(reachWindowsScript("a'b", "x", "d"), "'a''b'") {
		t.Fatal("quote")
	}
}

func TestControllerCopy(t *testing.T) {
	b := newControllerBox(t, "")
	oldHost := thisHostKey
	t.Cleanup(func() { thisHostKey = oldHost })
	thisHostKey = func() string { return "ssh-ed25519 AAAAhere" }
	os.MkdirAll(filepath.Join(b.folder, "tweaks"), 0o755)
	os.WriteFile(filepath.Join(b.folder, "tweaks", "box1.toml"), []byte("[[tweak]]\n"), 0o644)
	os.WriteFile(filepath.Join(b.folder, "keys.toml"), []byte("[[key]]\n"), 0o644)
	files, err := controllerCopy(filepath.Join(b.folder, "home.toml"), "[fleet]\n", b.this, "2026-11-20")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range files {
		got[f.Path] = string(f.Data)
	}
	if !strings.HasPrefix(got[".config/linuxmice/fleet/home.toml"], controllerCopyMark+b.this) || got[".config/linuxmice/fleet/keys.toml"] == "" || got[".config/linuxmice/fleet/tweaks/box1.toml"] == "" || !strings.Contains(got[".config/linuxmice/fleet.toml"], "pc1") {
		t.Fatalf("copy %v", got)
	}
	if got[".local/state/linuxmice/fleet/known_hosts"] != "box1 ssh-ed25519 AAAAbox1\n"+b.this+" ssh-ed25519 AAAAhere\n" {
		t.Fatalf("known_hosts %q", got[".local/state/linuxmice/fleet/known_hosts"])
	}
	s := controllerCopyScript(files, "2026-11-20")
	if strings.Contains(s, "Base64") || !strings.Contains(s, psQuoted(strings.SplitN(string(files[0].Data), "\n", 2)[0])) || !strings.Contains(s, "is a fleet file of this PC's own") || !strings.Contains(s, ".bak-2026-11-20") {
		t.Fatal("copy script")
	}
}

func TestACopyLeavesItsReleasesToTheInstallLine(t *testing.T) {
	b := newControllerBox(t, "")
	platform.NativeWindows = true
	if !strings.Contains(listFleetFile(), "owner/releases") || fleetFileIsCopy() {
		t.Fatal("setup")
	}
	path := filepath.Join(b.folder, "home.toml")
	raw, _ := os.ReadFile(path)
	os.WriteFile(path, append([]byte(controllerCopyMark+"x\n"), raw...), 0o644)
	if !fleetFileIsCopy() {
		t.Fatal("a marked copy is no copy")
	}
	github, _, _ := windowsUpdateSource(b.home)
	if github == "owner/releases" {
		t.Fatal("a copy's github_releases decided where lmice.exe updates from")
	}
}

// fleet list --forms gives each device the Rust lmice's other SSH commands
// (fleetSSHForms), and only then: the list itself stays as it was.
func TestFleetListFormsOnlyWhenAsked(t *testing.T) {
	newControllerBox(t, "")
	t.Setenv("LINUXMICE_SCP_BIN", "")
	list := func(words []string) fleetInventory {
		var out bytes.Buffer
		if err := runFleetList(cli.Options{JSON: true}, words, &out); err != nil {
			t.Fatal(err)
		}
		var inv fleetInventory
		if err := json.Unmarshal(out.Bytes(), &inv); err != nil {
			t.Fatal(err)
		}
		return inv
	}
	for _, m := range list(nil).Machines {
		if m.Forms != nil {
			t.Fatalf("forms unasked: %v", m)
		}
	}
	inv := list([]string{"--forms"})
	for _, m := range inv.Machines {
		if m.Kind != "device" {
			continue
		}
		f := m.Forms
		if len(f) != 9 || f["scp"][0] != "scp" || f["wrapper"][0] != "ssh" || !slices.Contains(f["terminal"], "RequestTTY=yes") || !slices.Contains(f["tunnel"], "ExitOnForwardFailure=yes") || slices.Contains(f["tunnel"], "ClearAllForwardings=yes") || !slices.Contains(f["first_contact"], "StrictHostKeyChecking=accept-new") || f["join"][len(f["join"])-1] != m.SSH[len(m.SSH)-1] {
			t.Fatalf("%s forms: %v", m.ID, f)
		}
		for name, argv := range f {
			// Each option once (ssh takes an option's first value).
			seen := map[string]bool{}
			for i := 0; i+1 < len(argv); i++ {
				if argv[i] == "-o" {
					key, _, _ := strings.Cut(strings.ToLower(argv[i+1]), "=")
					if seen[key] {
						t.Fatalf("%s %s sets %s twice: %v", m.ID, name, key, argv)
					}
					seen[key] = true
				}
			}
		}
	}
	if err := runFleetList(cli.Options{JSON: true}, []string{"--forms", "x"}, io.Discard); err == nil {
		t.Fatal("a word after --forms")
	}
}

// fleet list names a device whose data stays on it: from the fleet file, and
// with no fleet file from this device's own mark (ADR 0120).
func TestFleetListShowsWhereDataStays(t *testing.T) {
	b := newControllerBox(t, "")
	data := func() map[string]string {
		var out bytes.Buffer
		if err := runFleetList(cli.Options{JSON: true}, nil, &out); err != nil {
			t.Fatal(err)
		}
		var inv fleetInventory
		if err := json.Unmarshal(out.Bytes(), &inv); err != nil {
			t.Fatal(err)
		}
		seen := map[string]string{}
		for _, m := range inv.Machines {
			seen[m.ID] = m.Data
		}
		return seen
	}
	if seen := data(); seen["vault1"] != dataLocal || seen["box1"] != "" {
		t.Fatalf("from the fleet file: %v", seen)
	}
	os.RemoveAll(b.folder)
	os.Remove(filepath.Join(b.home, ".config", "linuxmice", "fleet.toml"))
	os.WriteFile(filepath.Join(b.home, ".config", "linuxmice", "data.toml"), []byte("data = \"local\"\n"), 0o600)
	if seen := data(); seen[b.this] != dataLocal {
		t.Fatalf("from the mark: %v", seen)
	}
}

// The copy goes as the text of its files, on stdin as every script does,
// and PowerShell writes them byte for byte (a blank line, a quote and a
// character beyond ASCII kept); a second run finds them the same.
func TestTheControllerCopyWritesItsFilesAsTheyAre(t *testing.T) {
	asRead(t)
	pwsh := pwshForTests(t)
	home := t.TempDir()
	files := []controllerFile{
		{Path: ".config/linuxmice/fleet/a.toml", Data: []byte(controllerCopyMark + "x\nx = 1\n\n[b]\nname = 'José'\n")},
		{Path: ".local/state/linuxmice/fleet/known_hosts", Data: []byte("box1 ssh-ed25519 AAAA")},
	}
	run := func() string {
		_, input := windowsCommand(controllerCopyScript(files, "2026-11-25"))
		out, err := pwshRun(t, func() *exec.Cmd {
			cmd := exec.Command(pwsh, powershellArgv()[1:]...)
			cmd.Stdin = strings.NewReader(input)
			cmd.Env = []string{"HOME=" + home, "USERPROFILE=" + home, "PATH=" + os.Getenv("PATH"), "TERM=dumb", "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off"}
			return cmd
		})
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return string(out)
	}
	if out := run(); strings.Count(out, "wrote=") != 2 {
		t.Fatal(out)
	}
	for _, f := range files {
		raw, err := os.ReadFile(filepath.Join(home, f.Path))
		if err != nil || string(raw) != string(f.Data) {
			t.Fatalf("%s: %q %v", f.Path, raw, err)
		}
	}
	if out := run(); strings.Count(out, "same=") != 2 {
		t.Fatal(out)
	}
}

// Once the controller's fleet is its lmice.toml's (lmice config move), the
// copy it writes onto a controller PC comes from lmice.toml (never the
// private words), with the keys and tweaks of its records folder, and says
// so; the PC then reads that copy, not a checkout of the old fleet
// repository, which no longer changes.
func TestControllerCopyFromLmiceToml(t *testing.T) {
	b := newControllerBox(t, "")
	oldHost := thisHostKey
	t.Cleanup(func() { thisHostKey = oldHost })
	thisHostKey = func() string { return "" }
	t.Setenv("LMICE_FLEET", "")
	if err := os.RemoveAll(b.folder); err != nil {
		t.Fatal(err)
	}
	settings := "[fleet]\nname = \"home\"\ncheckout_root = \"~/src\"\ncheckouts = \"homefleet\"\n\n[[device]]\nname = \"box1\"\nos = \"linux\"\n\n[private]\nwords = [\"ExampleCorp\"]\n"
	writeAt(t, filepath.Join(b.home, ".config", "linuxmice", "lmice.toml"), settings)
	records := fleetfile.RecordsDir(b.home)
	writeAt(t, filepath.Join(records, "keys.toml"), "[[key]]\n")
	writeAt(t, filepath.Join(records, "tweaks", "box1.toml"), "[[tweak]]\n")
	path, err := fleetFilePath()
	if err != nil || filepath.Dir(path) != records {
		t.Fatalf("the fleet file's place: %q %v", path, err)
	}
	raw, err := readFleetFile(path)
	if err != nil || strings.Contains(string(raw), "ExampleCorp") || !strings.Contains(string(raw), "box1") {
		t.Fatalf("the fleet's text: %v\n%s", err, raw)
	}
	files, err := controllerCopy(path, string(raw), b.this, "2026-12-06")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range files {
		got[f.Path] = string(f.Data)
	}
	copied := got[".config/linuxmice/fleet/home.toml"]
	if first, _, _ := strings.Cut(copied, "\n"); !strings.HasPrefix(first, controllerCopyMark+b.this) || !strings.Contains(first, controllerFromSettings) {
		t.Fatalf("the copy's mark: %q", first)
	}
	if got[".config/linuxmice/fleet/keys.toml"] == "" || got[".config/linuxmice/fleet/tweaks/box1.toml"] == "" || strings.Contains(copied, "ExampleCorp") {
		t.Fatalf("copy %v", got)
	}
	// On the PC: the copy, and a checkout of the old repository beside it.
	pc := t.TempDir()
	setTestHome(t, pc)
	copyPath := filepath.Join(pc, ".config", "linuxmice", "fleet", "home.toml")
	writeAt(t, copyPath, copied)
	writeAt(t, filepath.Join(pc, "src", "homefleet", "home.toml"), "[fleet]\nname = \"home\"\n")
	if file := fleetCheckoutFile(copyPath); file != "" {
		t.Fatalf("a copy from lmice.toml took the checkout %s", file)
	}
	// A copy from a fleet file still takes a checkout of the same fleet.
	writeAt(t, copyPath, strings.Replace(copied, ", "+controllerFromSettings, "", 1))
	if file := fleetCheckoutFile(copyPath); file != filepath.Join(pc, "src", "homefleet", "home.toml") {
		t.Fatalf("the checkout: %q", file)
	}
}
