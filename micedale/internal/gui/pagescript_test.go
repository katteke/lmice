package gui

import (
	"encoding/json"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// Every script in the pages parses. A merge once dropped one
// closing brace in fleet.html; the whole page script then failed in the
// browser ("Unexpected end of input"), every page of the GUI stopped
// working, and every Go test still passed. node checks the syntax; where
// node is missing the test says so and skips.
func TestThePagesScriptsParse(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed here: the pages' scripts were not checked")
	}
	script := regexp.MustCompile(`(?s)<script[^>]*>(.*?)</script>`)
	for name, page := range map[string]string{"fleet.html": fleetHTML, "signin.html": signinHTML} {
		found := script.FindAllStringSubmatch(page, -1)
		if len(found) == 0 && name == "fleet.html" {
			t.Fatalf("%s: no script found", name)
		}
		for i, m := range found {
			check := exec.Command(node, "--input-type=commonjs", "--check")
			check.Stdin = strings.NewReader(m[1])
			if out, err := check.CombinedOutput(); err != nil {
				t.Fatalf("%s, script %d does not parse: %v\n%s", name, i+1, err, out)
			}
		}
	}
}

// pageFunction is the body of the page function that starts with head, up
// to the next function at the same indentation.
func pageFunction(t *testing.T, head string) string {
	t.Helper()
	begin := strings.Index(fleetHTML, head)
	if begin < 0 {
		t.Fatalf("fleet.html: %q is missing", head)
	}
	rest := fleetHTML[begin+len(head):]
	end := regexp.MustCompile(`\n    (async )?function `).FindStringIndex(rest)
	if end == nil {
		t.Fatalf("fleet.html: no function after %q", head)
	}
	return rest[:end[0]]
}

// A one-device page and the LAN sweep drop an answer that lands after
// another device or page was chosen: each answer is checked against the
// load that asked for it before anything is written into the page. A late
// answer once drew the Debloat table on Display, and Schedules failed on
// Display's answer.
func TestALateAnswerIsDroppedNotDrawn(t *testing.T) {
	for head, guard := range map[string]string{
		"    async function loadDeviceView(kind, force) {": "if (!current()) return;",
		"    async function runLan(explicit) {":            "if (!current()) return;",
	} {
		body := pageFunction(t, head)
		lines := strings.Split(body, "\n")
		asked := 0
		for i, line := range lines {
			if !strings.Contains(line, "await api(") {
				continue
			}
			asked++
			// The devices list is kept in state only; the guard follows the
			// block it is asked in.
			window := strings.Join(lines[i:min(i+5, len(lines))], "\n")
			if !strings.Contains(window, guard) {
				t.Errorf("%s: an answer is used without %q:\n%s", strings.TrimSpace(head), guard, window)
			}
		}
		if asked == 0 {
			t.Errorf("%s: no api call found", strings.TrimSpace(head))
		}
		if !strings.Contains(body, "} catch (error) {\n        if (!current()) return;") && !strings.Contains(body, "} catch (error) {\n          if (!current()) return;") {
			t.Errorf("%s: a late failure is drawn too", strings.TrimSpace(head))
		}
	}
}

// A fresh answer that lands after its page was left is kept, so the page
// shows it when opened again instead of the stale one it would never ask
// for again; a refresh's answer and a per-device view are handled as on
// the page shown.
func TestAFreshAnswerIsKeptForAPageLeft(t *testing.T) {
	out := runPageScript(t, "keep-fresh", "", `
const left = { map: { stale: true }, devices: { old: 1 } };
keepFresh(left, "/v1/linuxmice/map", "map", { fresh: 1 }, false, false);
const asked = { devices: { old: 1 } };
keepFresh(asked, "/v1/linuxmice/devices?refresh=1", "devices", { fresh: 1 }, false, false);
const shown = { devices: { old: 1 } };
keepFresh(shown, "/v1/linuxmice/devices?refresh=1", "devices", { fresh: 1 }, true, false);
const perDevice = { "guard:a": { old: 1 }, guard: { old: 1 } };
keepFresh(perDevice, "/v1/linuxmice/guard?device=a", "guard", { fresh: 1 }, false, true);
console.log(JSON.stringify({ left, asked, shown, perDevice }));`)
	var got map[string]map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if v, _ := got["left"]["map"].(map[string]any); v["fresh"] != 1.0 {
		t.Errorf("a page left keeps the fresh answer: %v", got["left"])
	}
	if v, _ := got["asked"]["devices"].(map[string]any); v["old"] != 1.0 {
		t.Errorf("a refresh's answer for a page not shown leaves its view: %v", got["asked"])
	}
	if got["shown"]["devices"] != nil {
		t.Errorf("a refresh's answer for the page shown is asked again: %v", got["shown"])
	}
	if got["perDevice"]["guard:a"] != nil {
		t.Errorf("a per-device view is asked again: %v", got["perDevice"])
	}
}

// Each one-device page opens on a device of a system it supports: Display
// and Schedules not on a Mac, iOS on a Mac only, Windows and Debloat on a
// Windows PC; a choice made on another page carries over only where it
// fits, and a device that answers comes before one that is off.
func TestEachDevicePageOpensOnASystemItSupports(t *testing.T) {
	out := runPageScript(t, "ops-devices", pageStandIns+`const state = { caps: { actions_enabled: true }, views: {} };`, `
const status = [{ id: "pc", windows: true, state: "online" }, { id: "mac", state: "online" }, { id: "off", state: "unreachable" }, { id: "box", state: "online" }];
const health = [{ device: "mac", os: "Darwin" }, { device: "box", os: "Linux" }, { device: "off", os: "Linux" }];
const devices = ["off", "pc", "mac", "box"];
const offline = new Set(["off"]);
const systemOf = (d) => deviceSystem(d, status, health);
console.log(JSON.stringify({
  display: pickOpsDevice("display", devices, "", "mac", offline, systemOf),
  displayOwn: pickOpsDevice("display", devices, "pc", "box", offline, systemOf),
  ios: pickOpsDevice("ios", devices, "", "pc", offline, systemOf),
  schedules: pickOpsDevice("schedules", devices, "", "pc", offline, systemOf),
  inventory: pickOpsDevice("inventory", devices, "", "mac", offline, systemOf),
  unknown: systemFits("ios", deviceSystem("new", status, health)),
  answering: answeringFirst(devices, status),
  winSchedule: scheduleSwitch({ name: "attention", on: true, switchable: true, switch: "lmice attention schedule" }, { device: "pc", schedules: [{ switch: "lmice attention schedule" }] }),
  linuxSchedule: scheduleSwitch({ name: "attention", on: false, switchable: true }, { device: "box", schedules: [] }),
  winDisplay: displayWindowsPanel({ device: "pc", screens: ["1024x768"], monitors: "0", virtual: "absent" }, true),
}));`)
	var got struct {
		Display, DisplayOwn, Ios, Schedules, Inventory string
		Unknown                                        bool
		Answering                                      []string
		WinSchedule, LinuxSchedule, WinDisplay         string
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got.Display != "pc" {
		t.Errorf("Display opened on %q, not the first device that answers and fits (a Mac was chosen elsewhere)", got.Display)
	}
	if got.DisplayOwn != "pc" {
		t.Errorf("Display's own choice: %q", got.DisplayOwn)
	}
	if got.Ios != "mac" {
		t.Errorf("iOS opened on %q, not the Mac", got.Ios)
	}
	if got.Schedules != "pc" {
		t.Errorf("Schedules takes the Windows PC chosen elsewhere: %q", got.Schedules)
	}
	if got.Inventory != "mac" {
		t.Errorf("Inventory reads every system: %q", got.Inventory)
	}
	if !got.Unknown {
		t.Error("a device whose system is not read yet is offered")
	}
	if strings.Join(got.Answering, ",") != "pc,mac,box,off" {
		t.Errorf("the devices that answer first: %v", got.Answering)
	}
	if strings.Contains(got.WinSchedule, "data-job") || !strings.Contains(got.WinSchedule, "lmice attention schedule off -y") {
		t.Errorf("a Windows task gives its own command, no button: %s", got.WinSchedule)
	}
	if !strings.Contains(got.LinuxSchedule, `data-job="schedule-on"`) {
		t.Errorf("a Linux timer keeps its button: %s", got.LinuxSchedule)
	}
	if !strings.Contains(got.WinDisplay, `data-display="on"`) || !strings.Contains(got.WinDisplay, "<li>1024x768</li>") {
		t.Errorf("Display on Windows: %s", got.WinDisplay)
	}
}

// GitHub copies judges a repository as lmice github does: fetched
// "unchanged" is ok and pushed "elsewhere" is neither ok nor failed; only
// a failed fetch or push is failed.
func TestGithubCopiesMarksOnlyAFailureFailed(t *testing.T) {
	out := runPageScript(t, "github-repos", pageStandIns, `
const repos = [{ fetched: "ok", pushed: "ok" }, { fetched: "unchanged", pushed: "-" }, { fetched: "ok", pushed: "elsewhere" }, { fetched: "failed", pushed: "-" }, { fetched: "unchanged", pushed: "failed" }];
console.log(JSON.stringify({ failed: repos.map(githubRepoFailed), unchanged: githubFetchedCell("unchanged"), elsewhere: githubPushedCell("elsewhere") }));`)
	var got struct {
		Failed               []bool
		Unchanged, Elsewhere string
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if want := []bool{false, false, false, true, true}; len(got.Failed) != len(want) || got.Failed[0] != want[0] || got.Failed[1] != want[1] || got.Failed[2] != want[2] || got.Failed[3] != want[3] || got.Failed[4] != want[4] {
		t.Errorf("failed: %v, want %v", got.Failed, want)
	}
	if !strings.Contains(got.Unchanged, "[ok]") {
		t.Errorf("unchanged: %s", got.Unchanged)
	}
	if strings.Contains(got.Elsewhere, "[failed]") || strings.Contains(got.Elsewhere, "[ok]") {
		t.Errorf("elsewhere: %s", got.Elsewhere)
	}
}

// Tests shows lmice's exit 4 (notice: something to read) as a warning,
// never as a failure.
func TestTestsShowsANoticeAsAWarning(t *testing.T) {
	out := runPageScript(t, "tests-state", pageStandIns, `console.log(JSON.stringify(["passed", "flaky", "notice", "failed"].map(testsStateCell)));`)
	var got []string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if !strings.HasPrefix(got[0], "[ok]") || !strings.HasPrefix(got[1], "[warn]") || !strings.HasPrefix(got[2], "[warn]") || !strings.HasPrefix(got[3], "[failed]") {
		t.Errorf("states: %v", got)
	}
}

// Attention's page button for an entry about one device opens the page at
// that device's section where the page has one; otherwise the page.
func TestAttentionOpensTheDevicesSection(t *testing.T) {
	out := runPageScript(t, "attention-groups", "", `console.log(JSON.stringify([
  attPageRoute({ page: "devices", devices: ["alpha"] }),
  attPageRoute({ page: "devices", devices: ["alpha", "beta"] }),
  attPageRoute({ page: "servers", devices: ["vps"] }),
  attPageRoute({ page: "repos", devices: ["alpha"] }),
]));`)
	var got []string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if strings.Join(got, " ") != "devices/device-alpha devices servers/server-vps repos" {
		t.Errorf("routes: %v", got)
	}
}

// The wait on Handover says it can take minutes (a first run hashes every
// file), and on a narrow window the whole page scrolls, More pages closes
// after a pick, and a toolbar's select stays within the window.
func TestHandoverWaitAndThePhoneLayout(t *testing.T) {
	if !regexp.MustCompile(`handover: "[^"]*minutes`).MatchString(fleetHTML) {
		t.Error("Handover's wait does not say it can take minutes")
	}
	narrow := fleetHTML[strings.Index(fleetHTML, "@media (max-width: 820px) {"):]
	narrow = narrow[:strings.Index(narrow, "\n    }\n")]
	for _, want := range []string{"html, body { height: auto; }", "body { display: block; overflow: visible; }", "main { flex: none; overflow: visible;"} {
		if !strings.Contains(narrow, want) {
			t.Errorf("the narrow layout has no %q", want)
		}
	}
	if !strings.Contains(fleetHTML, ".toolbar select { max-width: 100%; }") {
		t.Error("a toolbar's select can run past the window")
	}
	if !strings.Contains(pageFunction(t, "    function setTab(route, push = true) {"), `if (narrow) $("morePages").open = false;`) {
		t.Error("More pages stays open after a pick on a narrow window")
	}
}
