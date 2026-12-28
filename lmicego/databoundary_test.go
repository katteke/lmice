package main

import (
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Every Go command says what it does with a device's data (ADR 0120), as
// every Rust command does in lmice's DATA table: a new one cannot skip the
// boundary.
func TestEveryCommandDeclaresWhatItDoesWithData(t *testing.T) {
	for _, c := range commands {
		switch c.Data {
		case dataMachine, dataSettings, dataShows, dataMoves:
		default:
			t.Errorf("lmice %s: Data is %q; say machine, settings, shows or moves (databoundary.go)", c.Name, c.Data)
		}
	}
}

// A local device's work is not shown elsewhere and nothing moves on it;
// what reads the machine works everywhere; at its own keyboard a view of
// it answers.
func TestALocalDeviceKeepsItsDataAndIsStillManaged(t *testing.T) {
	laptop := Machine{ID: "laptop", Kind: "device", Data: dataLocal}
	other := Machine{ID: "sparebox", Kind: "device"}
	for _, tc := range []struct {
		data, this string
		m          Machine
		ssh        bool
		refused    bool
	}{
		{dataShows, "server", laptop, false, true},
		{dataMoves, "server", laptop, false, true},
		{dataShows, "laptop", laptop, false, false},
		{dataShows, "laptop", laptop, true, true},
		{dataMoves, "laptop", laptop, false, true},
		{dataMachine, "server", laptop, true, false},
		{dataSettings, "server", laptop, false, false},
		{dataShows, "server", other, false, false},
		{dataMoves, "server", other, false, false},
	} {
		got := boundary(tc.data, "space", tc.m, tc.this, tc.ssh)
		if (got != "") != tc.refused {
			t.Errorf("%s of %s from %s (ssh %v): refused %q, want refused %v", tc.data, tc.m.ID, tc.this, tc.ssh, got, tc.refused)
		}
		if got != "" && !strings.Contains(got, `(data = "local"`) {
			t.Errorf("the refusal names the setting: %s", got)
		}
	}
	if got := boundary(dataShows, "space", laptop, "laptop", true); !strings.Contains(got, "over SSH") {
		t.Errorf("asked over SSH on the device itself says so: %s", got)
	}
}

// A refused machine is never run on, and a report says why.
func TestARefusedMachineIsNotReached(t *testing.T) {
	m := Machine{ID: "laptop", Kind: "device", Data: dataLocal, SSH: []string{"false"}, Refused: "laptop keeps its data on it"}
	r := runOn(m, "server", []string{"true"}, "", 0)
	if r.Started || r.Err == nil || r.Err.Error() != m.Refused {
		t.Fatalf("ran on a refused machine: %+v", r)
	}
	if _, status, detail := reportAnswer(m, "server", inventoryProbe()); status != "refused" || detail != m.Refused {
		t.Errorf("report: %s %s", status, detail)
	}
	if _, err := machinesFor("server", []Machine{m}, cli.Options{Devices: []string{"laptop"}}); err == nil || err.Error() != m.Refused {
		t.Errorf("named on its own it is the answer: %v", err)
	}
	if all, err := machinesFor("server", []Machine{m}, cli.Options{Fleet: true}); err != nil || len(all) != 1 {
		t.Errorf("with --fleet it is one line of the report: %v %v", all, err)
	}
}

// Inventory reads a local device without its repositories: the probes
// leave them out where they run, and the reader drops what still came.
func TestInventoryLeavesALocalDevicesRepositoriesOut(t *testing.T) {
	if !strings.Contains(inventoryShellProbe, `[ "${LMICE_DATA:-}" = local ] || for d in "${LMICE_CHECKOUTS:-$HOME/Documents/github}"/*/`) {
		t.Error("the shell probe lists repositories where the data stays")
	}
	t.Setenv("LMICE_DATA", "local")
	if !probeWithholds() {
		t.Error("the probe does not see it was told")
	}
	laptop := Machine{ID: "laptop", Data: dataLocal}
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_CLIENT", "")
	if !withholdsWork(laptop, "server") || withholdsWork(laptop, "laptop") || withholdsWork(Machine{ID: "sparebox"}, "server") {
		t.Error("withheld from elsewhere only")
	}
	t.Setenv("SSH_CONNECTION", "10.0.0.1 5000 10.0.0.2 22")
	if !withholdsWork(laptop, "laptop") {
		t.Error("asked over SSH on the laptop itself, its repositories leave it")
	}
}

// lmice-go's own changes on a device (power, a restart, clean) go over the
// fleet's SSH and record themselves, never through `lmice fleet exec`, which
// is off for a device whose data stays on it.
func TestNoGoCommandChangesADeviceThroughFleetExec(t *testing.T) {
	for _, file := range goSources(t) {
		// mcp.go's fleet_exec tool is an agent's own `lmice fleet exec`,
		// with that command's checks and record: no change of lmice-go's.
		if strings.HasSuffix(file, "_test.go") || file == "mcp.go" {
			continue
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), `"fleet", "exec"`) {
			t.Errorf("%s runs `lmice fleet exec`; reach the device with scriptOn and record the change instead", file)
		}
	}
}

// describe says it at the top, so an agent reads it first.
func TestDescribeSaysTheDataStays(t *testing.T) {
	d := parseDescription("", Machine{ID: "laptop", Kind: "device", Data: dataLocal})
	text := textDescription(d)
	if !strings.Contains(strings.SplitN(text, "\n", 3)[1], `data: stays on it (data = "local"`) {
		t.Errorf("describe:\n%s", text)
	}
	if strings.Contains(textDescription(parseDescription("", Machine{ID: "sparebox", Kind: "device"})), "data: stays") {
		t.Error("only a local device says it")
	}
}

// A device that carries its own mark keeps its data when its fleet file
// cannot be read: moveGuard reads data.toml first, as Rust's stays() does,
// instead of failing open on the error; with no mark nothing is refused.
func TestOwnMarkRefusesAMoveWhenTheFleetFileIsBroken(t *testing.T) {
	if runtime.GOOS == "windows" || platform.GoOnly() {
		t.Skip("the owner-only check that breaks the file is Unix's, and lmice on macOS reads this machine alone")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	fleet := filepath.Join(home, "fleet.toml")
	if err := os.WriteFile(fleet, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LINUXMICE_FLEET_CONFIG", fleet)
	if _, _, err := loadMachines(); err == nil {
		t.Fatal("a fleet config others can read should not load")
	}
	mark := filepath.Join(home, "data.toml")
	t.Setenv("LINUXMICE_DATA_CONFIG", mark)
	inbox := Command{Name: "inbox", Data: dataMoves}
	if err := moveGuard(inbox); err != nil {
		t.Fatalf("no mark: refused %v", err)
	}
	if err := os.WriteFile(mark, []byte("# this device\ndata = \"local\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := moveGuard(inbox)
	if err == nil || !strings.Contains(err.Error(), `(data = "local" in this device's ~/.config/linuxmice/data.toml)`) {
		t.Fatalf("own mark, broken fleet file: want a refusal naming the own-mark source, got %v", err)
	}
	fleetFetch := Command{Name: commandSubject(Command{Name: "fleet"}, []string{"fetch", "/etc/hostname", "~/out"}), Data: dataMoves}
	if err := moveGuard(fleetFetch); err == nil || !strings.Contains(err.Error(), "`lmice fleet fetch`") || !strings.Contains(err.Error(), `in this device's ~/.config/linuxmice/data.toml`) {
		t.Fatalf("fleet fetch own mark: want subcommand and source, got %v", err)
	}
	if err := moveGuard(Command{Name: "space", Data: dataShows}); err != nil {
		t.Errorf("only a move is refused here: %v", err)
	}
}

// lmice github push --releases copies lmice's own release files, no data of
// a device, so a device whose data stays on it runs it; every other github
// push stays refused there.
func TestGitHubReleasesCopyIsNoDataOfTheDevice(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	mark := filepath.Join(home, "data.toml")
	if err := os.WriteFile(mark, []byte("data = \"local\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LINUXMICE_DATA_CONFIG", mark)
	github := Command{Name: "github", Data: dataMachine}
	for _, rest := range [][]string{{}, {"schedule", "off"}, {"push", "--releases"}, {"push", "--releases", "-n"}} {
		c := github
		c.Data = commandData(github, rest)
		if err := moveGuard(c); err != nil {
			t.Errorf("%v: refused %v", rest, err)
		}
	}
	for _, rest := range [][]string{{"mirror"}, {"schedule", "on"}, {"push", "linuxmice"}, {"push", "--all"}, {"status"}, {"status", "--releases"}} {
		c := github
		c.Data = commandData(github, rest)
		if err := moveGuard(c); err == nil {
			t.Errorf("%v: not refused on a device whose data stays on it", rest)
		}
	}
	if got := commandData(Command{Name: "inbox", Data: dataMoves}, []string{"push", "--releases"}); got != dataMoves {
		t.Errorf("only lmice github has the exception: inbox is %q", got)
	}
}

// The mark is read as Rust's marked_here reads it: a literal string and a
// leading byte-order mark count; another value or another key does not; a
// run its link asked for keeps the data here without a mark.
func TestTheOwnMarkIsReadAsRustReadsIt(t *testing.T) {
	home := t.TempDir()
	mark := filepath.Join(home, "data.toml")
	t.Setenv("LINUXMICE_DATA_CONFIG", mark)
	t.Setenv(linkVar, "")
	for text, want := range map[string]bool{
		"data = \"local\"\n":       true,
		"data = 'local'\n":         true,
		"\ufeffdata = \"local\"\n": true,
		"data = 'local' # here\n":  true,
		"data = \"everywhere\"\n":  false,
		"other = \"local\"\n":      false,
		"data = local\n":           false,
	} {
		if err := os.WriteFile(mark, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := dataMarkedHere(); got != want {
			t.Errorf("%q: marked %v, want %v", text, got, want)
		}
	}
	if err := os.WriteFile(mark, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(linkVar, "1")
	if err := moveGuard(Command{Name: "inbox", Data: dataMoves}); err == nil {
		t.Error("a run its link asked for: a move is refused")
	}
}

func TestAgentsBackupsAndEverydayDataBoundary(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	mark := filepath.Join(home, "data.toml")
	if err := os.WriteFile(mark, []byte("data = \"local\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LINUXMICE_DATA_CONFIG", mark)
	t.Setenv(linkVar, "")
	for _, tc := range []struct {
		cmd     Command
		rest    []string
		want    string
		refused bool
	}{
		{cmdBackups, nil, dataMachine, false},
		{cmdBackups, []string{"verify"}, dataMachine, false},
		{cmdBackups, []string{"schedule", "off"}, dataSettings, false},
		{cmdBackups, []string{"schedule", "on"}, dataMoves, true},
		{cmdBackups, []string{"pull"}, dataMoves, true},
		{cmdBackups, []string{"usb"}, dataMoves, true},
		{cmdAgents, nil, dataMachine, false},
		{cmdAgents, []string{"stop"}, dataSettings, false},
		{cmdAgents, []string{"browser", "on"}, dataSettings, false},
		{cmdAgents, []string{"desktop", "on"}, dataSettings, false},
		{cmdAgents, []string{"desktop", "profiles"}, dataMachine, false},
		{cmdAgents, []string{"desktop", "connect"}, dataMoves, true},
		{cmdAgents, []string{"start"}, dataMoves, true},
		{cmdLeave, nil, dataMoves, true},
		{cmdBack, nil, dataMoves, true},
		{cmdSync, nil, dataMoves, true},
	} {
		got := commandData(tc.cmd, tc.rest)
		if got != tc.want {
			t.Errorf("%s %v: data %q, want %q", tc.cmd.Name, tc.rest, got, tc.want)
		}
		c := tc.cmd
		c.Data = got
		err := moveGuard(c)
		if (err != nil) != tc.refused {
			t.Errorf("%s %v: refused=%v (%v), want %v", tc.cmd.Name, tc.rest, err != nil, err, tc.refused)
		}
	}
}
