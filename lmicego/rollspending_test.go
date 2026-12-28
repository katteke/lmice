package main

import (
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pendingTestHome is a test's own HOME and state folder, a recipe for
// tool-a (with release builds), no holds and its own change log.
func pendingTestHome(t *testing.T) string {
	t.Helper()
	home := toolsTestHome(t)
	t.Cleanup(func() { cli.ChangeApproved, toolsQuestion = false, "" })
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("LINUXMICE_HOLDS", filepath.Join(home, "holds.json"))
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "events.jsonl"))
	dir := filepath.Join(home, ".config", "linuxmice")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	recipe := "[[tool]]\nname = \"tool-a\"\nbinary = \"~/.local/bin/tool-a\"\nrepo = \"~/src/tool-a\"\nrelease = \"true\"\n"
	if err := os.WriteFile(filepath.Join(dir, "tools.toml"), []byte(recipe), 0o644); err != nil {
		t.Fatal(err)
	}
	return home
}

// pendingFleet is a fleet whose reachability is known without asking
// anything: laptop and pc1 up, mac1 offline.
func pendingFleet() *toolsFleet {
	return &toolsFleet{this: "server", loaded: true, machines: []Machine{
		{ID: "server", Kind: "device"},
		{ID: "laptop", Kind: "device"},
		{ID: "mac1", Kind: "device", Offline: "mac1 is offline (Tailscale)"},
		{ID: "held1", Kind: "device"},
		{ID: "pc1", Kind: "device", Windows: true},
	}}
}

// pendingStandIns replace every device step: tried names each device
// reached, rolled is its answer.
func pendingStandIns(t *testing.T, rolled func(device string) Rolled) *[]string {
	t.Helper()
	var tried []string
	oldDev, oldWin, oldRun := pendingDeviceRoll, rollWindows, toolsRunVar
	t.Cleanup(func() { pendingDeviceRoll, rollWindows, toolsRunVar = oldDev, oldWin, oldRun })
	pendingDeviceRoll = func(_ *toolsFleet, _ toolRecipe, _, device, _ string, _ [][2]string, _ map[string]*bool) Rolled {
		tried = append(tried, device)
		return rolled(device)
	}
	rollWindows = func(_ cli.Options, _ string, pcs []string) ([]byte, error) {
		tried = append(tried, pcs...)
		return []byte(`{"devices": [{"device": "pc1", "state": "installed", "detail": "V2"}]}`), nil
	}
	toolsRunVar = func(_ *toolsFleet, device, _ string, _ time.Duration) (bool, string, *toolsUnreached) {
		t.Errorf("%s was reached", device)
		return false, "", &toolsUnreached{"offline", "no"}
	}
	return &tried
}

func pendingDevices(t *testing.T, tool string) []string {
	t.Helper()
	st, err := loadRollsPending()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, d := range st.Tools[tool].Devices {
		out = append(out, d.Device)
	}
	return out
}

// An approved roll remembers the devices it did not reach, and only
// those: not a held one, a failed or blocked one, or one outside it.
func TestAnApprovedRollRemembersOnlyTheDevicesItDidNotReach(t *testing.T) {
	pendingTestHome(t)
	devices := []Rolled{
		{"laptop", "installed", "V1"},
		{"mac1", "skipped", "mac1 is offline (Tailscale)"},
		{"wsl1", "skipped", "not reachable"},
		{"held1", "skipped", "held1 is held until 23:00 (gaming)"},
		{"pc1", "blocked", "Windows refused"},
		{"box", "failed", "x"},
		{"other", "outside", "tool-a is not installed there"},
	}
	now := time.Unix(1_800_000_000, 0)
	if err := rememberRoll("tool-a", "V1", "Publish tool-a?", nil, devices, now); err != nil {
		t.Fatal(err)
	}
	st, _ := loadRollsPending()
	entry := st.Tools["tool-a"]
	if got := strings.Join(pendingDevices(t, "tool-a"), " "); got != "mac1 wsl1" {
		t.Fatalf("%q", got)
	}
	if entry.Published != "V1" || entry.Approved != "Publish tool-a?" || entry.RolledAt != now.Unix() || entry.Devices[0].Reason != "mac1 is offline (Tailscale)" || entry.Devices[0].Since != now.Unix() {
		t.Fatalf("%+v", entry)
	}
	// A later roll replaces the entry: mac1 reached drops out, wsl1 keeps
	// its first since, laptop missed goes in.
	later := now.Add(time.Hour)
	if err := rememberRoll("tool-a", "V2", "Publish tool-a?", nil, []Rolled{{"mac1", "installed", "V2"}, {"wsl1", "skipped", "not reachable"}, {"laptop", "skipped", "not reachable"}}, later); err != nil {
		t.Fatal(err)
	}
	st, _ = loadRollsPending()
	if got := strings.Join(pendingDevices(t, "tool-a"), " "); got != "wsl1 laptop" || st.Tools["tool-a"].Published != "V2" || st.Tools["tool-a"].Devices[0].Since != now.Unix() || st.Tools["tool-a"].Devices[1].Since != later.Unix() {
		t.Fatalf("%+v", st.Tools["tool-a"])
	}
	// A roll limited to one device replaces that one's line only.
	if err := rememberRoll("tool-a", "V3", "Publish tool-a?", []string{"laptop"}, []Rolled{{"laptop", "installed", "V3"}}, later); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(pendingDevices(t, "tool-a"), " "); got != "wsl1" {
		t.Fatalf("%q", got)
	}
	// One that reached every device leaves nothing for the tool; twice is
	// the same.
	for range 2 {
		if err := rememberRoll("tool-a", "V4", "Publish tool-a?", nil, []Rolled{{"wsl1", "installed", "V4"}}, later); err != nil {
			t.Fatal(err)
		}
	}
	if st, _ := loadRollsPending(); st.pendingCount() != 0 || len(st.Tools) != 0 {
		t.Fatalf("%+v", st)
	}
	// Without an approval nothing is written at all.
	if err := rememberRoll("tool-b", "V1", "", nil, devices, now); err != nil {
		t.Fatal(err)
	}
	if st, _ := loadRollsPending(); st.pendingCount() != 0 {
		t.Fatalf("%+v", st)
	}
}

// A roll that is only planned (-n) or not approved remembers nothing.
func TestAnUnapprovedRollRemembersNothing(t *testing.T) {
	home := pendingTestHome(t)
	f := pendingFleet()
	old := toolsRunVar
	t.Cleanup(func() { toolsRunVar = old })
	toolsRunVar = func(_ *toolsFleet, device, _ string, _ time.Duration) (bool, string, *toolsUnreached) {
		return false, "", &toolsUnreached{"offline", device + " is offline (Tailscale)"}
	}
	for _, opts := range []cli.Options{{DryRun: true}, {}} {
		toolsQuestion = ""
		r, _ := rollTool(opts, f, "tool-a")
		if r.Status != "planned" {
			t.Fatalf("%+v", r)
		}
	}
	if _, err := os.Stat(filepath.Join(home, "state", "linuxmice", "rolls-pending.json")); !os.IsNotExist(err) {
		t.Fatalf("written: %v", err)
	}
}

// With nothing pending, finishing contacts nothing and needs no approval.
func TestNothingPendingContactsNothing(t *testing.T) {
	pendingTestHome(t)
	tried := pendingStandIns(t, func(d string) Rolled { return Rolled{d, "installed", "V1"} })
	f := &toolsFleet{this: "server"}
	r, err := finishPendingRolls(cli.Options{}, f, time.Now())
	if err != nil || r.Status != "none" || len(*tried) != 0 || f.loaded {
		t.Fatalf("%v %+v %q loaded=%v", err, r, *tried, f.loaded)
	}
	if !strings.HasPrefix(textPending(r), "No roll is pending") {
		t.Fatal(textPending(r))
	}
	if rollsPendingDue("") {
		t.Fatal("due with nothing pending")
	}
}

// Finishing tries the reachable devices only: one now reachable gets the
// roll and drops out, an offline one waits, a held one waits untried, and
// a failed one waits with why. Each one tried is in the change log.
func TestFinishingAPendingRoll(t *testing.T) {
	home := pendingTestHome(t)
	now := time.Now()
	if err := saveHolds([]Hold{{Device: "held1", Until: now.Add(time.Hour).Unix(), UntilLocal: "later", Why: "gaming"}}); err != nil {
		t.Fatal(err)
	}
	devices := []Rolled{
		{"laptop", "skipped", "not reachable"},
		{"mac1", "skipped", "mac1 is offline (Tailscale)"},
		{"held1", "skipped", "not reachable"},
		{"pc1", "skipped", "pc1 is offline (Tailscale)"},
		{"server", "skipped", "not reachable"},
	}
	if err := rememberRoll("tool-a", "V1", "Publish tool-a and update it?", nil, devices, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	tried := pendingStandIns(t, func(d string) Rolled {
		if d == "server" {
			return Rolled{d, "failed", "the install failed"}
		}
		return Rolled{d, "installed", "V1"}
	})
	f := pendingFleet()

	// The plan: no device is tried, the file stays as it is.
	r, err := finishPendingRolls(cli.Options{DryRun: true}, f, now)
	if err != nil || r.Status != "planned" || len(*tried) != 0 {
		t.Fatalf("%v %+v %q", err, r, *tried)
	}
	states := map[string]string{}
	for _, d := range r.Tools[0].Devices {
		states[d.Device] = d.State
	}
	if states["laptop"] != "planned" || states["mac1"] != "offline" || states["held1"] != "held" || states["pc1"] != "planned" {
		t.Fatalf("%+v", states)
	}
	// Without -y and without a terminal: nothing tried (exit 3).
	if _, err := finishPendingRolls(cli.Options{}, f, now); err != cli.ErrNeedsApproval || len(*tried) != 0 {
		t.Fatalf("%v %q", err, *tried)
	}

	r, err = finishPendingRolls(cli.Options{Yes: true}, f, now)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(*tried, " ") != "laptop server pc1" {
		t.Fatalf("tried %q", *tried)
	}
	if r.Status != "failed" {
		t.Fatalf("%+v", r)
	}
	if got := strings.Join(pendingDevices(t, "tool-a"), " "); got != "mac1 held1 server" {
		t.Fatalf("%q", got)
	}
	st, _ := loadRollsPending()
	for _, d := range st.Tools["tool-a"].Devices {
		if d.Device == "server" && (d.Reason != "the install failed" || d.Tried != now.Unix()) {
			t.Fatalf("%+v", d)
		}
	}
	if got := strings.Join(r.Pending, ", "); got != "tool-a on mac1, tool-a on held1, tool-a on server" {
		t.Fatalf("%q", got)
	}
	log, err := os.ReadFile(filepath.Join(home, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"laptop", "pc1", "server"} {
		if !strings.Contains(string(log), "tools roll tool-a -d "+d) {
			t.Errorf("%s not in the change log:\n%s", d, log)
		}
	}
	if strings.Contains(string(log), "-d mac1") || strings.Contains(string(log), "-d held1") {
		t.Errorf("an untried device in the change log:\n%s", log)
	}
	if !strings.Contains(string(log), "Publish tool-a and update it?") {
		t.Errorf("the roll's approval is not in the change log:\n%s", log)
	}
}

// A device already on the newest release drops out; one still not
// reached when tried waits.
func TestAPendingDeviceThatIsCurrentDropsOut(t *testing.T) {
	pendingTestHome(t)
	if err := rememberRoll("tool-a", "V1", "Publish tool-a?", nil, []Rolled{{"laptop", "skipped", "not reachable"}, {"server", "skipped", "not reachable"}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	pendingStandIns(t, func(d string) Rolled {
		if d == "laptop" {
			return Rolled{d, "current", "tool-a V1 is already active on laptop"}
		}
		return Rolled{d, "skipped", "not reachable"}
	})
	r, err := finishPendingRolls(cli.Options{Yes: true}, pendingFleet(), time.Now())
	if err != nil || r.Status != "done" {
		t.Fatalf("%v %+v", err, r)
	}
	if got := strings.Join(pendingDevices(t, "tool-a"), " "); got != "server" {
		t.Fatalf("%q", got)
	}
}

// The command: its JSON with a schema_version, and a name beside
// --pending is a usage error.
func TestTheRollPendingCommand(t *testing.T) {
	pendingTestHome(t)
	var out strings.Builder
	if err := run([]string{"tools", "roll", "--pending", "-o", "json"}, &out); err != nil || !strings.Contains(out.String(), `"schema_version": "`+rollPendingSchema+`"`) || !strings.Contains(out.String(), `"status": "none"`) {
		t.Fatalf("%v %s", err, out.String())
	}
	if err := run([]string{"tools", "roll", "--pending", "tool-a"}, new(strings.Builder)); cli.ExitCode(err) != 2 {
		t.Fatalf("%v", err)
	}
}

// tools-behind says a pending roll finishes on its own.
func TestToolsBehindSaysTheRollIsPending(t *testing.T) {
	r := HealthReport{Device: "laptop"}
	r.ComparedWith, r.RollsPending = "server", []string{"tool-a"}
	r.ReleasesBehind = []ReleaseBehind{{Name: "tool-a", Version: "2026.11.01-aaa", Newest: "2026.11.12-bbb"}}
	for _, f := range upkeepFindings(r, time.Date(2026, 11, 13, 0, 0, 0, 0, time.UTC)) {
		if f.Code != "tools-behind" {
			continue
		}
		if !strings.Contains(f.Detail, "the approved roll of tool-a is pending here and server finishes it once laptop is reachable") || strings.Contains(f.Fix, "tools install tool-a") || !strings.Contains(f.Fix, "lmice tools roll --pending -d laptop -y") {
			t.Fatalf("%+v", f)
		}
		return
	}
	t.Fatal("no tools-behind")
}

func TestPendingRollNeedsVerifiedVersion(t *testing.T) {
	pendingTestHome(t)
	t.Setenv("LMICE_RELEASE_HOST", "server")
	t.Setenv("LMICE_FORGEJO_URL", "http://forgejo.example")
	t.Setenv("LMICE_FORGEJO_OWNER", "o")
	t.Setenv("LMICE_GITHUB_RELEASES", "")
	f := pendingFleet()
	old := toolsRunVar
	t.Cleanup(func() { toolsRunVar = old })
	marker := "complete"
	missing := false
	active := "2026.11.01-aaaa"
	const newest = "2026.11.01-bbbb"
	toolsRunVar = func(_ *toolsFleet, device, script string, _ time.Duration) (bool, string, *toolsUnreached) {
		switch {
		case script == "uname -s; uname -m":
			return true, "Linux\nx86_64\n", nil
		case strings.Contains(script, "--format=%ct"):
			return false, "", nil
		case device == "server":
			return true, `[{"name":"tool-a","version":"2026.11.01-bbbb","created_at":"2026-11-01T10:00:00Z"}]`, nil
		case strings.Contains(script, "tool-a.installing"):
			return true, marker, nil
		case missing && strings.Contains(script, "tool=tool-a|"):
			return true, "tool=tool-a|||||0|0|0|0|0|0|\n", nil
		case script == linkScript("~/.local/bin/tool-a"):
			return true, "/home/test/.local/opt/tool-a/" + active + "/bin/tool-a\n", nil
		default:
			return true, "tool=tool-a|~/.local/bin/tool-a|100|abc1234567|x|0|0|x|x|0|0|\n", nil
		}
	}
	now := time.Now()
	if err := rememberRoll("tool-a", newest, "update?", nil, []Rolled{{"laptop", "skipped", "offline"}}, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	retry := func() PendingReport {
		t.Helper()
		r, err := finishPendingRolls(cli.Options{Yes: true}, f, now)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := retry()
	if r.Status != "failed" || len(pendingDevices(t, "tool-a")) != 1 || !strings.Contains(r.Tools[0].Devices[0].Detail, "cannot be ordered") {
		t.Fatalf("unverified commit cleared the pending roll: %+v", r)
	}
	active = newest
	marker = "incomplete"
	if plan, err := planInstall(f, "laptop", "tool-a", "", true); err != nil || plan.Success != nil {
		t.Fatalf("interrupted install must retry: %+v %v", plan, err)
	}
	// The registry may have rolled back after an interrupted install.
	active = "2026.11.02-cccc"
	if r = retry(); r.Status != "failed" || len(pendingDevices(t, "tool-a")) != 1 {
		t.Fatalf("interrupted newer install was considered current: %+v", r)
	}
	// A dangling binary during activation is not a deliberate uninstall.
	missing = true
	marker = "unreadable"
	if r = retry(); r.Status != "failed" || len(pendingDevices(t, "tool-a")) != 1 {
		t.Fatalf("missing link lost pending work: %+v", r)
	}
	missing = false
	active = newest
	marker = "unreadable"
	if r = retry(); r.Status != "failed" || len(pendingDevices(t, "tool-a")) != 1 {
		t.Fatalf("unchecked marker lost pending work: %+v", r)
	}
	marker = "complete"
	r = retry()
	if r.Status != "done" || len(pendingDevices(t, "tool-a")) != 0 || r.Tools[0].Devices[0].State != "current" {
		t.Fatalf("verified version still pending: %+v", r)
	}
}
