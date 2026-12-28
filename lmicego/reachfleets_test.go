package main

import (
	"errors"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const workfleetList = `[fleet]
name = "workfleet"
members = "company-db"

[[device]]
name = "company-vps"
ssh = "alex@100.64.0.9"
`

// reachTwoFleets is a PC that reaches Acmefleet through its first reach.toml
// (no name in it, as an older one) and Workfleet through
// reach/workfleet.toml, each with a key of its own.
func reachTwoFleets(t *testing.T) (home string, calls *[][]string) {
	t.Helper()
	home, calls = reachHome(t, twoDevices)
	list, key, _ := reachFleetFiles(home, "workfleet")
	for _, dir := range []string{filepath.Dir(list), filepath.Dir(key)} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(list, []byte(workfleetList), 0o600)
	_ = os.WriteFile(key, []byte("PRIVATE"), 0o600)
	reachExec = func(args []string) (int, error) {
		*calls = append(*calls, args)
		return 0, nil
	}
	return home, calls
}

func TestAReachListNamesItsFleet(t *testing.T) {
	name, members, devices, err := parseReachFleet(workfleetList)
	if err != nil || name != "workfleet" || len(members) != 1 || members[0] != "company-db" || len(devices) != 1 || devices[0].SSH != "alex@100.64.0.9" {
		t.Fatalf("%q %v %v %v", name, members, devices, err)
	}
	if name, _, devices, err := parseReachFleet(twoDevices); err != nil || name != "" || len(devices) != 2 {
		t.Fatalf("the first reach.toml: %q %v %v", name, devices, err)
	}
	for _, bad := range []string{
		"[[device]]\nname = \"x\"\nssh = \"u@h\"\n[fleet]\nname = \"late\"\n",
		"[fleet]\nname = \"a b\"\n",
		"[fleet]\nowner = \"x\"\n",
		"[fleet]\n[fleet]\n",
		"[fleet]\nname = \"x\"\nssh = \"u@h\"\n",
	} {
		if _, _, _, err := parseReachFleet(bad); err == nil {
			t.Fatalf("taken: %q", bad)
		}
	}
}

func TestEachReachedFleetHasItsOwnKey(t *testing.T) {
	home, _ := reachTwoFleets(t)
	fleets, err := reachFleets()
	if err != nil || len(fleets) != 2 {
		t.Fatalf("%v %v", fleets, err)
	}
	_, firstKey, _ := reachFiles(home)
	_, ownKey, ownKnown := reachFleetFiles(home, "workfleet")
	if fleets[0].Name != "" || fleets[0].Key != firstKey || fleets[1].Name != "workfleet" || fleets[1].Key != ownKey || fleets[1].Known != ownKnown || fleets[0].Key == fleets[1].Key {
		t.Fatalf("%+v", fleets)
	}
	// A list named after one fleet that names another, or two lists for one
	// fleet: refused, nothing guessed.
	list, _, _ := reachFleetFiles(home, "other")
	_ = os.WriteFile(list, []byte(workfleetList), 0o600)
	if _, err := reachFleets(); err == nil || !strings.Contains(err.Error(), "named after its fleet") {
		t.Fatalf("misnamed: %v", err)
	}
	_ = os.Remove(list)
	first, _, _ := reachFiles(home)
	_ = os.WriteFile(first, []byte(workfleetList), 0o600)
	if _, err := reachFleets(); err == nil || !strings.Contains(err.Error(), "two reach lists") {
		t.Fatalf("twice: %v", err)
	}
}

func TestACommandGoesToTheFleetThatNamesItsDevice(t *testing.T) {
	_, calls := reachTwoFleets(t)
	last := func() (target, remote string) {
		t.Helper()
		if len(*calls) == 0 {
			t.Fatal("nothing ran")
		}
		args := (*calls)[len(*calls)-1]
		return args[len(args)-2], args[len(args)-1]
	}
	keyOf := func() string {
		args := (*calls)[len(*calls)-1]
		for i, a := range args {
			if a == "-i" {
				return args[i+1]
			}
		}
		return ""
	}
	// Two fleets: every command names its fleet (fleetword.go).
	// A device of Workfleet (its controller, or a member):
	// Workfleet's controller with Workfleet's key.
	for _, device := range []string{"company-vps", "company-db"} {
		if err := run([]string{"workfleet", "health", "-d", device}, &strings.Builder{}); err != nil {
			t.Fatal(err)
		}
		if target, _ := last(); target != "alex@100.64.0.9" || !strings.Contains(keyOf(), filepath.Join("reach", "workfleet")) {
			t.Fatalf("%s went to %s with %s", device, target, keyOf())
		}
	}
	// A device of Acmefleet (the first reach.toml named no fleet: its first
	// device's name is its word): homeserver, with the first key.
	if err := run([]string{"homeserver", "services", "-d", "macbox"}, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	if target, _ := last(); target != "ops@100.64.0.1" || strings.Contains(keyOf(), "workfleet") {
		t.Fatalf("macbox went to %s with %s", target, keyOf())
	}
	// The fleet as a whole: --in says which, and it does not leave the PC.
	if err := run([]string{"health", "--fleet", "--in", "workfleet"}, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	if target, remote := last(); target != "alex@100.64.0.9" || strings.Contains(remote, "--in") || !strings.Contains(remote, "'health' '--fleet'") {
		t.Fatalf("--in workfleet: %s %s", target, remote)
	}
	// The first reach.toml named no fleet: its first device's name picks it.
	if err := run([]string{"attention", "--in=homeserver"}, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	if target, remote := last(); target != "ops@100.64.0.1" || strings.Contains(remote, "--in") {
		t.Fatalf("--in=homeserver: %s %s", target, remote)
	}
	// Refused, with the names to choose from: any command without its
	// fleet (a device alone no longer picks it), a device the named fleet
	// does not have, a fleet this PC does not reach.
	*calls = nil
	for _, args := range [][]string{{"health", "--fleet"}, {"attention"}, {"health", "-d", "web-vps"}, {"health", "-d", "company-vps"}, {"services", "-d", "macbox"}, {"workfleet", "health", "-d", "macbox"}, {"homeserver", "health", "-d", "macbox", "-d", "company-vps"}, {"health", "--in", "nowhere"}, {"health", "--in", "a b"}} {
		err := run(args, &strings.Builder{})
		var usage cli.UsageError
		if !errors.As(err, &usage) {
			t.Fatalf("%v: %v", args, err)
		}
		if args[len(args)-1] != "a b" && !strings.Contains(err.Error(), "--in") && !strings.Contains(err.Error(), "not a device of the fleet") {
			t.Fatalf("%v: %v names no way to choose", args, err)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("a refused command ran: %v", *calls)
	}
}

// One fleet, as every PC had it before: nothing to choose, nothing changes.
func TestWithOneReachedFleetNothingIsAsked(t *testing.T) {
	_, calls := reachHome(t, twoDevices)
	reachExec = func(args []string) (int, error) {
		*calls = append(*calls, args)
		return 0, nil
	}
	if err := run([]string{"health", "--fleet"}, &strings.Builder{}); err != nil || len(*calls) != 1 {
		t.Fatalf("%v %v", err, *calls)
	}
}

// The install line carries the fleet's name first, and writes it into the
// reach list it makes.
func TestTheReachLineNamesItsFleet(t *testing.T) {
	ps := renderPowerShell("https://box.example:7346/install", "box", []string{"fleet acmefleet", "color #2563eb", "box alex@100.64.0.1 ssh-ed25519 AAAAhost"}, nil, nil)
	for _, want := range []string{"fleet acmefleet", "color #2563eb", `'^fleet [A-Za-z0-9._-]+$'`, `'^color #[0-9a-fA-F]{6}$'`, `"name = ` + "`" + `"$fleetName` + "`" + `""`, `"gui = ` + "`" + `"$gui` + "`" + `""`, `'[fleet]'`, `"lmice $fleetName link on -y"`, `& $exe $ownFleet health`} {
		if !strings.Contains(ps, want) {
			t.Fatalf("the reach ending lacks %q", want)
		}
	}
	// The site carries the fleet's colour and label after its name, and
	// nothing the script would refuse.
	lines := []string{"fleet acmefleet", "box alex@100.64.0.1 ssh-ed25519 AAAAhost"}
	if got := withLook(map[string]string{"color": "#2563EB", "label": "Acmefleet"}, lines); strings.Join(got, "|") != "fleet acmefleet|color #2563eb|label Acmefleet|"+lines[1] {
		t.Fatalf("look: %v", got)
	}
	if got := withLook(map[string]string{"color": "blue", "label": "a\"b"}, lines); len(got) != 2 {
		t.Fatalf("a colour or label the script refuses was carried: %v", got)
	}
	if got := withLook(map[string]string{"color": "#2563eb"}, lines[1:]); len(got) != 1 {
		t.Fatalf("a list without a name got a look: %v", got)
	}
}

// A second fleet's reach line writes its list, key and pinned host keys
// beside the first's, never over them (the two-fleets plan, step 4): the
// placement as PowerShell itself runs it, in each case.
func TestASecondFleetsReachLineKeepsTheFirst(t *testing.T) {
	pwsh := pwshForTests(t)
	begin, end := strings.Index(installPs1, "# reach-place begin"), strings.Index(installPs1, "# reach-place end")
	if begin < 0 || end < begin {
		t.Fatal("install.ps1 has no reach-place block")
	}
	dir := t.TempDir()
	settings, state := filepath.Join(dir, "config"), filepath.Join(dir, "state")
	cases := []struct {
		name, first, fleet, device, list, keys string
		refused                                bool
	}{
		{"no list yet", "", "acmefleet", "homeserver", "reach.toml", "fleet", false},
		{"the first list, unnamed, again", twoDevices, "acmefleet", "homeserver", "reach.toml", "fleet", false},
		{"the first list, named, again", "[fleet]\nname = \"acmefleet\"\n\n" + twoDevices, "acmefleet", "homeserver", "reach.toml", "fleet", false},
		{"a second fleet beside a named first", "[fleet]\nname = \"acmefleet\"\n\n" + twoDevices, "workfleet", "company-vps", filepath.Join("reach", "workfleet.toml"), filepath.Join("reach", "workfleet"), false},
		{"a second fleet beside an unnamed first", twoDevices, "workfleet", "company-vps", filepath.Join("reach", "workfleet.toml"), filepath.Join("reach", "workfleet"), false},
		{"a second fleet that names none", twoDevices, "", "company-vps", "", "", true},
	}
	var script strings.Builder
	script.WriteString(installPs1[begin:end] + "\n")
	for i, c := range cases {
		root := filepath.Join(settings, fmt.Sprint(i))
		if err := os.MkdirAll(root, 0o700); err != nil {
			t.Fatal(err)
		}
		if c.first != "" {
			_ = os.WriteFile(filepath.Join(root, "reach.toml"), []byte(c.first), 0o600)
		}
		fmt.Fprintf(&script, "$p = Get-LmiceReachPlace '%s' '%s' '%s' '%s'; Write-Output ('%d|' + $p.List + '|' + $p.State + '|' + [bool]$p.Refused)\n", root, filepath.Join(state, fmt.Sprint(i)), c.fleet, c.device, i)
	}
	// Run again: a second fleet's own list already there is that fleet's.
	again := filepath.Join(settings, "again")
	_ = os.MkdirAll(filepath.Join(again, "reach"), 0o700)
	_ = os.WriteFile(filepath.Join(again, "reach.toml"), []byte("[fleet]\nname = \"acmefleet\"\n\n"+twoDevices), 0o600)
	_ = os.WriteFile(filepath.Join(again, "reach", "workfleet.toml"), []byte(workfleetList), 0o600)
	fmt.Fprintf(&script, "$p = Get-LmiceReachPlace '%s' '%s' 'workfleet' 'company-vps'; Write-Output ('again|' + $p.List)\n", again, state)
	file := filepath.Join(dir, "place.ps1")
	if err := os.WriteFile(file, []byte(script.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := pwshRun(t, func() *exec.Cmd {
		cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", file)
		cmd.Env = append(os.Environ(), "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off")
		return cmd
	})
	if err != nil {
		t.Fatalf("pwsh: %v\n%s", err, out)
	}
	got := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		key, rest, _ := strings.Cut(strings.TrimSpace(line), "|")
		got[key] = rest
	}
	for i, c := range cases {
		want := "||True"
		if !c.refused {
			want = filepath.Join(settings, fmt.Sprint(i), c.list) + "|" + filepath.Join(state, fmt.Sprint(i), c.keys) + "|False"
		}
		if got[fmt.Sprint(i)] != want {
			t.Errorf("%s: %q, want %q", c.name, got[fmt.Sprint(i)], want)
		}
	}
	if got["again"] != filepath.Join(again, "reach", "workfleet.toml") {
		t.Errorf("again: %q", got["again"])
	}
}

// Every script of the install site carries the fleet's name first; the
// reach script was once given the list without it.
func TestTheInstallSiteNamesTheFleetOnce(t *testing.T) {
	lines := []string{"box alex@100.64.0.1 ssh-ed25519 AAAAhost"}
	if got := namedReach("acmefleet", lines); len(got) != 2 || got[0] != "fleet acmefleet" || got[1] != lines[0] {
		t.Fatalf("%v", got)
	}
	if got := namedReach("", lines); len(got) != 1 {
		t.Fatalf("no name: %v", got)
	}
	if got := namedReach("acmefleet", nil); len(got) != 0 {
		t.Fatalf("no devices: %v", got)
	}
	if got := namedReach("a b", lines); len(got) != 1 {
		t.Fatalf("not a plain name: %v", got)
	}
}
