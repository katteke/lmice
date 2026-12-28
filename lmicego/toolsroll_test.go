package main

import (
	"errors"
	"linuxmice/lmicego/internal/cli"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLmiceGoesAfterTheToolBehindItsFacts(t *testing.T) {
	toolsTestHome(t)
	old := toolComponentFiles
	t.Cleanup(func() { toolComponentFiles = old })
	toolComponentFiles = func() []string {
		files, _ := filepath.Glob(filepath.Join("..", "components", "*.toml"))
		return files
	}
	first := rollFirst("lmice")
	if len(first) != len(rollNeeds) {
		t.Fatalf("%q for %q", first, rollNeeds)
	}
	for _, f := range first {
		if !slices.Contains(rollNeeds, f[0]) || f[1] == "" {
			t.Errorf("%q", f)
		}
	}
	if got := rollFirst("dash"); len(got) != 0 {
		t.Fatalf("%q", got)
	}
}

// toolTuple is a tool's name and state in a test's report.
type toolTuple struct{ name, state string }

func fleetReport(device, status, detail string, tools ...toolTuple) ToolsReport {
	r := ToolsReport{SchemaVersion: toolsSchema, Device: device, Status: status, Detail: detail, Tools: []ToolState{}}
	for _, tool := range tools {
		r.Tools = append(r.Tools, ToolState{Name: tool.name, State: tool.state, Updatable: true, Releasable: true})
	}
	return r
}

// Every device of the fleet file has a line in a roll's plan, whatever
// it is (Linux, a Mac, WSL, a native Windows PC, a server), reached or
// not, for lmice and for any other tool: a roll once left the Windows
// PCs out of its output, so nobody saw it never reached one.
func TestEveryFleetDeviceIsInARollsPlan(t *testing.T) {
	reports := []ToolsReport{
		fleetReport("linux1", "ok", "", toolTuple{"lmice", "current"}, toolTuple{"gitdcy", "current"}),
		fleetReport("mac1", "ok", "", toolTuple{"lmice", "outdated"}),
		fleetReport("wsl1", "offline", "wsl1 is offline (Tailscale)"),
		fleetReport("held1", "offline", "held1 is held until 23:00 (gaming)"),
		fleetReport("server1", "ok", "", toolTuple{"lmice", "not-installed"}),
		fleetReport("pc1", "error", "pc1 is a Windows device"),
		fleetReport("pc2", "error", "pc2 is a Windows device"),
	}
	allPCs := []string{"pc1", "pc2"}
	// Each with and without a Windows build: every device is listed once.
	for _, c := range []struct {
		name              string
		forLmice, windows bool
	}{
		{"lmice", false, true},
		{"gitdcy", true, true},
		{"gitdcy", true, false},
		{"dash", false, false},
	} {
		pcs := windowsTargets(c.windows, true, allPCs, nil)
		holders, outside := rollParts(c.name, c.forLmice, reports, allPCs, pcs, nil)
		for _, r := range reports {
			listed := 0
			for _, h := range holders {
				if h.device == r.Device {
					listed++
				}
			}
			for _, o := range outside {
				if o.Device == r.Device {
					listed++
				}
			}
			for _, pc := range pcs {
				if pc == r.Device {
					listed++
				}
			}
			if listed != 1 {
				t.Errorf("%s: %s is listed %d times", c.name, r.Device, listed)
			}
		}
	}
	pcs := windowsTargets(true, true, allPCs, nil)
	holders, outside := rollParts("lmice", false, reports, allPCs, pcs, nil)
	var names []string
	for _, h := range holders {
		names = append(names, h.device)
	}
	if strings.Join(names, " ") != "linux1 mac1 wsl1 held1" {
		t.Errorf("%q", names)
	}
	if len(outside) == 0 || outside[0].Device != "server1" || outside[0].State != "missing" {
		t.Errorf("%+v", outside)
	}
	if strings.Join(pcs, " ") != "pc1 pc2" {
		t.Errorf("%q", pcs)
	}
}

// A finished roll names each device it was meant to update that does
// not run the new version; a held one and one outside the roll are
// not counted.
func TestARollNamesTheDevicesItMissed(t *testing.T) {
	devices := []Rolled{
		{"linux1", "installed", "V"},
		{"pc1", "blocked", "Windows refused"},
		{"pc2", "skipped", "not reached: ssh timed out"},
		{"held1", "skipped", "held1 is held until 23:00 (gaming)"},
		{"mac1", "failed", "x"},
		{"server1", "missing", "lmice is not installed there"},
		{"box", "outside", "dash is not installed there"},
		{"pkg", "skipped", "dash there is the system package's, which its package manager updates"},
	}
	if got := strings.Join(rollMissed(devices), ", "); got != "pc1 (blocked), pc2 (not reached), mac1 (failed), server1 (lmice not installed)" {
		t.Fatalf("%q", got)
	}
	if got := rollMissed(devices[:1]); len(got) != 0 {
		t.Fatalf("%q", got)
	}
	report := RollReport{Schema: rollSchema, Tool: "lmice", Published: "V", Devices: devices, Status: "failed", Missed: []string{"pc1 (blocked)"}}
	if text := textRoll(report); !strings.HasSuffix(text, "\nNot on the new lmice after this roll: pc1 (blocked)") {
		t.Fatal(text)
	}
}

func TestARollOfAWindowsBuildReachesTheWindowsPCs(t *testing.T) {
	toolsTestHome(t)
	pcs := []string{"pc1", "pc2"}
	if got := strings.Join(windowsTargets(true, true, pcs, nil), " "); got != "pc1 pc2" {
		t.Errorf("%q", got)
	}
	if got := strings.Join(windowsTargets(true, true, pcs, []string{"pc1"}), " "); got != "pc1" {
		t.Errorf("%q", got)
	}
	if got := windowsTargets(true, true, pcs, []string{"server1"}); len(got) != 0 {
		t.Errorf("%q", got)
	}
	// A tool with no Windows build, or no release builds at all.
	if len(windowsTargets(false, true, pcs, nil)) != 0 || len(windowsTargets(true, false, pcs, nil)) != 0 {
		t.Error("a PC for a tool without a Windows release")
	}
	if !namedRecipe(t, toolCatalog(), "lmice").Windows {
		t.Error("lmice has no Windows build")
	}
}

func TestTheWindowsAnswerBecomesTheRollsLines(t *testing.T) {
	answer := []byte(`{"devices": [
		{"device": "pc1", "state": "current", "detail": "already V"},
		{"device": "pc2", "state": "skipped", "detail": "pc2 is held until 2026-12-01"},
		{"device": "pc3", "state": "blocked", "detail": "Windows refused"}
	]}`)
	rows := windowsRows(answer, []string{"pc1", "pc2", "pc3", "pc4"})
	var states []string
	for _, r := range rows {
		states = append(states, r.State)
	}
	if strings.Join(states, " ") != "installed skipped blocked failed" {
		t.Fatalf("%q", states)
	}
	if rows[1].Detail != "pc2 is held until 2026-12-01" {
		t.Fatalf("%q", rows[1].Detail)
	}
}

// A roll updates every reachable device at once, and its lines keep the fleet's order whichever device finishes
// first; an offline device is skipped without being reached.
func TestARollUpdatesEveryDeviceAtOnceInTheFleetsOrder(t *testing.T) {
	pendingTestHome(t)
	t.Setenv("LMICE_RELEASE_HOST", "server")
	t.Setenv("LMICE_FORGEJO_URL", "http://forgejo.example")
	t.Setenv("LMICE_FORGEJO_OWNER", "o")
	f := &toolsFleet{this: "server", loaded: true, machines: []Machine{
		{ID: "server", Kind: "device"},
		{ID: "laptop", Kind: "device"},
		{ID: "mac1", Kind: "device", Offline: "mac1 is offline (Tailscale)"},
		{ID: "laptop2", Kind: "device"},
		{ID: "pc1", Kind: "device", Windows: true},
	}}
	oldRun, oldStep, oldWin := toolsRunVar, rollDeviceStep, rollWindows
	t.Cleanup(func() { toolsRunVar, rollDeviceStep, rollWindows = oldRun, oldStep, oldWin })
	toolsRunVar = func(_ *toolsFleet, device, script string, _ time.Duration) (bool, string, *toolsUnreached) {
		switch {
		case device == "mac1":
			// The fleet's own runner says so from Tailscale's state,
			// without dialing.
			return false, "", &toolsUnreached{"offline", "mac1 is offline (Tailscale)"}
		case device == "pc1":
			return false, "", &toolsUnreached{"not for Windows", "pc1 is a Windows device"}
		case strings.Contains(script, "--upload-file"):
			return true, "version=V2\nuploaded=tool-a-V2-linux-x86_64.tar.gz\n", nil
		case strings.Contains(script, "site.json"):
			return true, "site=none\n", nil
		case strings.Contains(script, "tools prune"):
			return true, "prune=nothing to remove\n", nil
		}
		return true, "tool=tool-a|~/.local/bin/tool-a|100|abc1234567|x|0|0|x|x|0|0|\n", nil
	}
	// Every device waits until all of them have started: a roll one after
	// another would never get there.
	var started sync.WaitGroup
	started.Add(3)
	all := make(chan struct{})
	go func() { started.Wait(); close(all) }()
	wait := func() bool {
		started.Done()
		select {
		case <-all:
			return true
		case <-time.After(10 * time.Second):
			return false
		}
	}
	rollDeviceStep = func(_ *toolsFleet, _ toolRecipe, _, device, published string, _ [][2]string, _ map[string]*bool) Rolled {
		if !wait() {
			return Rolled{device, "failed", "one after another"}
		}
		if device == "server" {
			time.Sleep(50 * time.Millisecond)
		}
		return Rolled{device, "installed", published}
	}
	rollWindows = func(_ cli.Options, _ string, pcs []string) ([]byte, error) {
		return nil, errors.New("tool-a has no Windows build")
	}
	r, err := rollTool(cli.Options{Yes: true}, f, "tool-a")
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, d := range r.Devices {
		lines = append(lines, d.Device+":"+d.State)
	}
	if got := strings.Join(lines, " "); got != "server:installed laptop:installed mac1:skipped laptop2:installed pc1:outside" {
		t.Fatalf("%s (%+v)", got, r)
	}
}
