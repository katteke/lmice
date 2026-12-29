package gui

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// pageMarker is the page's script between two markers, to put before
// another part a test runs (runPageScript runs one).
func pageMarker(t *testing.T, marker string) string {
	t.Helper()
	begin := strings.Index(fleetHTML, "// "+marker+":begin")
	end := strings.Index(fleetHTML, "// "+marker+":end")
	if begin < 0 || end < begin {
		t.Fatalf("fleet.html: the %s markers are missing", marker)
	}
	return fleetHTML[begin:end]
}

// pageCSS is the page's style block.
func pageCSS(t *testing.T) string {
	t.Helper()
	begin, end := strings.Index(fleetHTML, "<style>"), strings.Index(fleetHTML, "</style>")
	if begin < 0 || end < begin {
		t.Fatal("fleet.html: no style block")
	}
	return fleetHTML[begin:end]
}

func TestPrivacyMessagesDescribeTheCheckAndFix(t *testing.T) {
	out := runPageScript(t, "privacy-messages", "", `
console.log(JSON.stringify({
  empty: privacySummary([]),
  healthy: privacySummary([{status: "ok", warn: 0}]),
  unread: privacySummary([{status: "ok", warn: 0}, {status: "offline"}]),
  warning: privacySummary([{status: "ok", warn: 2}, {status: "offline"}]),
  plan: privacyPlan({state: "done", view: {data: {dry_run: true, question: "Change?"}}}),
  unchanged: privacyPlan({state: "done", view: {data: {changed: [], by_hand: ["manual"]}}}),
  failed: privacyPlan({state: "failed", view: {error: "offline"}}),
  unavailable: privacyPlan({state: "done", view: {data: {}}}),
  badExit: privacyPlan({state: "done", view: {exit_code: 1, data: {dry_run: true, question: "Change?"}}})
}));`)
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got["empty"] != "No devices were checked." || got["healthy"] != "Nothing to fix." || !strings.Contains(got["unread"].(string), "check is incomplete") || !strings.Contains(got["warning"].(string), "2 thing(s) to fix") {
		t.Errorf("privacy summaries: %v", got)
	}
	if got["plan"].(map[string]any)["question"] != "Change?" || got["unchanged"].(map[string]any)["unchanged"] != true || got["failed"].(map[string]any)["error"] != "offline" || got["unavailable"].(map[string]any)["error"] == nil || got["badExit"].(map[string]any)["error"] == nil {
		t.Errorf("privacy plans: %v", got)
	}
	load := pageFunction(t, "    async function loadPrivacy(refresh) {")
	if !strings.Contains(load, "privacySummary(r.devices || [])") || !strings.Contains(load, "privacyPlan(await startJob(") {
		t.Error("the Privacy page must use the checked messages and plan")
	}
}

// A device's answer (Describe, Tweaks, What lmice added, What fills it?,
// Lid and sleep, Comes back by itself?) opens in one slot under the table,
// scrolled into view with the focus on it; an answer that lands later
// draws that slot only, without moving the page. No row button draws the
// whole page again: that put Describe's answer 59,000 px below its button
// and restarted every section's loader.
func TestADevicesAnswerOpensWhereThePersonLooks(t *testing.T) {
	out := runPageScript(t, "device-panel", `
const calls = [];
const box = { scrollIntoView: () => calls.push("scroll"), focus: (o) => calls.push(o && o.preventScroll ? "focus" : "focus-scroll") };
let slot = { innerHTML: "", querySelector: (q) => q === ".dev-panel" && slot.innerHTML ? box : null };
const $ = (id) => id === "devicePanel" ? slot : null;
const document = { activeElement: box };
const state = {};
const describePanel = () => "<h3>alpha, described</h3>";
const tweaksPanel = () => "<h3>alpha: tweaks</h3>";
const addedPanel = () => "", diskPanel = () => "", powerPanel = () => "<h3>Lid and sleep: alpha</h3>", recoverPanel = () => "";`, `
openDevicePanel("describe");
const opened = { html: slot.innerHTML, calls: calls.splice(0) };
openDevicePanel("power", false);
const quiet = { html: slot.innerHTML, calls: calls.splice(0) };
drawDevicePanel();
const redrawn = calls.splice(0);
slot.contains = () => true;
drawDevicePanel();
const kept = calls.splice(0);
slot = null;
const gone = drawDevicePanel();
console.log(JSON.stringify({ opened, quiet, redrawn, kept, gone }));`)
	var got struct {
		Opened, Quiet struct {
			HTML  string
			Calls []string
		}
		Redrawn []string
		Kept    []string
		Gone    any
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if !strings.Contains(got.Opened.HTML, "alpha, described") || !strings.Contains(got.Opened.HTML, `tabindex="-1"`) || !strings.Contains(got.Opened.HTML, "data-panel-close") {
		t.Errorf("the slot: %s", got.Opened.HTML)
	}
	if strings.Join(got.Opened.Calls, ",") != "scroll,focus" {
		t.Errorf("an answer opened is not brought into view and focused: %v", got.Opened.Calls)
	}
	if strings.Contains(got.Quiet.HTML, "described") || !strings.Contains(got.Quiet.HTML, "Lid and sleep") || len(got.Quiet.Calls) != 0 {
		t.Errorf("the newest answer takes the slot, and one drawn again after a change does not move the page: %+v", got.Quiet)
	}
	if strings.Join(got.Kept, ",") != "focus" {
		t.Errorf("an answer that lands takes the focus from its slot: %v", got.Kept)
	}
	if len(got.Redrawn) != 0 || got.Gone != nil {
		t.Errorf("a late answer moved the page (%v) or drew into a page left (%v)", got.Redrawn, got.Gone)
	}
	// The row buttons and the answers that land later draw the slot, never
	// the whole page.
	for _, head := range []string{"    function loadRecover(device, message) {", "    function loadPower(device, message) {", "    function loadAdded(device) {", "    function loadTweaks(device, quiet = false) {", "    function loadDiskCheck(device) {"} {
		if body := pageFunction(t, head); strings.Contains(body, "render()") {
			t.Errorf("%s draws the whole page:\n%s", strings.TrimSpace(head), body)
		}
	}
	handlers := fleetHTML[strings.Index(fleetHTML, `const describeButton = event.target.closest("button[data-describe]");`):]
	handlers = handlers[:strings.Index(handlers, `const debloatDo = `)]
	if strings.Contains(handlers, "render()") || !strings.Contains(handlers, `openDevicePanel("describe")`) || !strings.Contains(handlers, `openDevicePanel("disk")`) {
		t.Errorf("Describe and What fills it? draw the whole page:\n%s", handlers)
	}
	devices := pageFunction(t, "    function renderDevices(data) {")
	if table, slot := strings.Index(devices, "</tbody></table></div>"), strings.Index(devices, `<div id="devicePanel">${devicePanelHtml()}</div>`); slot < 0 || slot < table || slot > strings.Index(devices, "${addDevicePanel()}") {
		t.Error("the answer's slot is not right under the device table")
	}
}

// The Devices page's checks across the fleet are closed sections under the
// table, each with a one-line summary of what it found; #devices/NAME
// opens one.
func TestTheDevicesChecksAreClosedSections(t *testing.T) {
	out := runPageScript(t, "device-audits", pageStandIns+"const state = {};", `
console.log(JSON.stringify({
  closed: auditSection(["ssh", "SSH"]),
  open: (state.auditOpen = new Set(["ssh"]), auditSection(["ssh", "SSH"])),
  lines: [auditLine({ failed: true }), auditLine({ reading: true }), auditLine({ bad: 2, warn: 3 }), auditLine({ warn: 1, ok: 4 }), auditLine({ ok: 5 }), auditLine({})],
}));`)
	var got struct {
		Closed, Open string
		Lines        []string
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if !strings.HasPrefix(got.Closed, `<details class="audit" data-section="ssh" data-audit="ssh" hidden>`) || !strings.Contains(got.Closed, `<div id="sshResult" class="audit-body">`) || !strings.Contains(got.Closed, `<summary><span class="audit-title">SSH</span>`) {
		t.Errorf("a check is not a closed section holding its box: %s", got.Closed)
	}
	if !strings.Contains(got.Open, " hidden open>") {
		t.Errorf("a section opened does not stay open when drawn again: %s", got.Open)
	}
	if want := []string{"could not be read", "reading…", "2 to act on, 3 to look at", "1 to look at", "all ok", ""}; strings.Join(got.Lines, "|") != strings.Join(want, "|") {
		t.Errorf("summaries %q, want %q", got.Lines, want)
	}
	devices := pageFunction(t, "    function renderDevices(data) {")
	if !strings.Contains(devices, "${DEVICE_AUDITS.map(auditSection).join(\"\")}") || !strings.Contains(devices, `followAudits($("view"));`) {
		t.Error("renderDevices does not draw its checks as sections")
	}
	for _, name := range []string{"link", "watch", "standby", "lost", "rename", "privacy", "egress", "signins", "heat", "malware", "events", "intrusion", "ssh", "deps"} {
		if !strings.Contains(fleetHTML, `["`+name+`", "`) {
			t.Errorf("the %s check has no section", name)
		}
		if strings.Contains(devices, `<div id="`+name+`Result"></div>`) {
			t.Errorf("the %s check is still drawn open", name)
		}
	}
	if !strings.Contains(pageFunction(t, "    function jumpToSection() {"), `for (let up = part.closest("details"); up; up = up.parentElement?.closest("details")) up.open = true;`) {
		t.Error("a route to a part in a closed section does not open it")
	}
}

// Table cells wrap between words, never letter by letter: a column keeps 8
// characters and a word whole, a table wider than a phone scrolls in its
// own frame, and a long command or path wraps anywhere instead of
// widening the page.
func TestCellsAndCodeWrapOnAPhone(t *testing.T) {
	css := pageCSS(t)
	rule := regexp.MustCompile(`\n    th, td \{[^}]*\}`).FindString(css)
	if !strings.Contains(rule, "overflow-wrap: normal") || strings.Contains(rule, "anywhere") {
		t.Errorf("cells break inside a word: %s", rule)
	}
	for _, want := range []string{"\n    td { min-width: 8ch; }", "td.mono, td code, td .mono, td .att-cmd code { overflow-wrap: normal; }", "code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; overflow-wrap: anywhere; }", "padding: 12px 14px; margin-bottom: 12px; overflow-x: auto; }", "th.num, td.num { text-align: right; font-variant-numeric: tabular-nums; }"} {
		if !strings.Contains(css, want) {
			t.Errorf("the style has no %q", want)
		}
	}
	out := runPageScript(t, "handover-paths", pageStandIns, `console.log(JSON.stringify([handoverPaths(["~/a", "~/b"]), handoverPaths(["1", "2", "3", "4", "5", "6"])]));`)
	var got []string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got[0] != `<ul class="paths"><li><code>~/a</code></li><li><code>~/b</code></li></ul>` || !strings.HasPrefix(got[1], `<details class="paths"><summary>6 paths handed over</summary><ul class="paths">`) {
		t.Errorf("Handover's paths are not a list: %v", got)
	}
}

// Schedules opens on every system lmice reads one on (systemd, launchd,
// a Windows PC's tasks); Skills on Linux and macOS only (lmice skills
// answers "not for Windows").
func TestSchedulesAndSkillsOpenOnTheirSystems(t *testing.T) {
	out := runPageScript(t, "ops-devices", pageStandIns+`const state = { caps: { actions_enabled: true }, views: {} };`, `
const status = [{ id: "pc", windows: true, state: "online" }, { id: "mac", state: "online" }, { id: "box", state: "online" }];
const health = [{ device: "mac", os: "Darwin" }, { device: "box", os: "Linux" }];
const systemOf = (d) => deviceSystem(d, status, health);
const devices = ["pc", "mac", "box"];
console.log(JSON.stringify({
  skills: pickOpsDevice("skills", devices, "", "pc", new Set(), systemOf),
  schedulesMac: pickOpsDevice("schedules", devices, "", "mac", new Set(), systemOf),
  schedulesPC: pickOpsDevice("schedules", devices, "", "pc", new Set(), systemOf),
  skillsWindows: systemFits("skills", "windows"),
}));`)
	var got struct {
		Skills, SchedulesMac, SchedulesPC string
		SkillsWindows                     bool
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got.Skills != "mac" || got.SkillsWindows {
		t.Errorf("Skills opened on %q (Windows fits: %v)", got.Skills, got.SkillsWindows)
	}
	if got.SchedulesMac != "mac" || got.SchedulesPC != "pc" {
		t.Errorf("Schedules: a Mac %q, a Windows PC %q", got.SchedulesMac, got.SchedulesPC)
	}
}

// A device that is off is calm and last on every page: its pill says "off"
// in the muted, dashed look and never blinks; lmice's codes read as words;
// Files opens its FROM side on a device that answers.
func TestAnOffDeviceIsCalmAndLastEverywhere(t *testing.T) {
	out := runPageScript(t, "pill-words", "function esc(v) { return String(v ?? \"\"); }", `
const files = (() => {
  const state = { caps: { device: "here" }, views: { devices: { data: { devices: [{ id: "here", state: "online" }, { id: "gone", state: "unreachable" }, { id: "up", state: "online" }] } } } };
  const fleetDevices = () => ["here", "gone", "up"];
  `+pageMarker(t, "files-state")+`
  return filesState().from.device;
})();
console.log(JSON.stringify({
  off: [pill("offline"), pill("unreachable")],
  words: [pill("not-applied"), pill("no-tracker", "")],
  level: pill("not answering", "bad"),
  order: offLast([{ id: "a", s: "offline" }, { id: "b", s: "ok" }, { id: "c", s: "unreachable" }, { id: "d", s: "ok" }], (x) => stateOff(x.s)).map((x) => x.id),
  files,
}));`)
	var got struct {
		Off, Words   []string
		Level, Files string
		Order        []string
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for _, p := range got.Off {
		if p != `<span class="pill off">off</span>` {
			t.Errorf("an off device: %s", p)
		}
	}
	if got.Words[0] != `<span class="pill ">not applied</span>` || got.Words[1] != `<span class="pill ">no tracker</span>` {
		t.Errorf("codes: %v", got.Words)
	}
	if got.Level != `<span class="pill bad">not answering</span>` {
		t.Errorf("a device kept on that does not answer: %s", got.Level)
	}
	if strings.Join(got.Order, "") != "bdac" {
		t.Errorf("off last: %v", got.Order)
	}
	if got.Files != "up" {
		t.Errorf("Files opens on %q, not a device that answers", got.Files)
	}
	if !strings.Contains(pageCSS(t), ".pill.off { color: var(--muted); border-style: dashed; }") {
		t.Error("an off pill has no calm look")
	}
	for _, head := range []string{"    function renderTools(data) {", "    function renderUpkeep(data) {", "    function renderIntegrations(data) {", "    function renderBrowsers(data) {", "    function renderHardware(data) {", "    function deviceCards(data) {", "    function showCve(d) {", "    function renderCheckouts(data) {"} {
		if !strings.Contains(pageFunction(t, head), "offLast(") {
			t.Errorf("%s does not put an off device last", strings.TrimSpace(head))
		}
	}
}

// Every change button asks first: its label ends in "…", HTTPS's Add site
// shows the exact command before it runs and a field's Enter runs
// nothing, the VPN's kill switch says what it does, and Tools offers no
// install of the release a device already runs.
func TestEveryChangeButtonAsksFirst(t *testing.T) {
	out := runPageScript(t, "https-add", "", `
const asked = [], ran = [];
const fields = { name: { value: "web" }, port: { value: "7443" }, to: { value: " http://127.0.0.1:8080 " } };
const form = { valid: true, reportValidity() { return this.valid; }, elements: fields };
let yes = null;
httpsAddSite(form, (command, note, onYes) => { asked.push(command, note); yes = onYes; }, (request) => ran.push(request), "server.example");
const before = ran.length;
yes();
form.valid = false;
const refused = httpsAddSite(form, () => asked.push("again"), () => ran.push("again"));
console.log(JSON.stringify({ asked, ran, before, refused }));`)
	var got struct {
		Asked   []string
		Ran     []map[string]string
		Before  int
		Refused bool
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if len(got.Asked) != 2 || got.Asked[0] != "lmice https add web --port 7443 --to http://127.0.0.1:8080" || !strings.Contains(got.Asked[1], "https://server.example:7443") {
		t.Errorf("Add site asks: %v", got.Asked)
	}
	if got.Before != 0 || len(got.Ran) != 1 || got.Ran[0]["kind"] != "https-add" || got.Ran[0]["b"] != "http://127.0.0.1:8080" || got.Refused {
		t.Errorf("Add site ran before the yes, or with a field left wrong: %+v", got)
	}
	if strings.Contains(fleetHTML, `type="submit" ${canChange ? "" : "disabled"}>Add site`) || !strings.Contains(fleetHTML, `$("httpsForm").addEventListener("submit", (event) => event.preventDefault());`) {
		t.Error("Enter in HTTPS's form still adds a site")
	}
	for _, want := range []string{">Add site…</button>", ">Renew and re-apply…</button>", ">Capture and commit now…</button>", ">Turn off…</button>`;", ">Turn on…</button>`", ">Update…</button>", ">Install release…</button>", "Publish ${esc(name)}…</button>", ">Hold…</button>", ">Release…</button>", ">Turn the missing parts on…</button>", ">Add the receiver's receipt…</button>", "${esc(a.label)}…</button> <span class=\"muted\" id=\"stepMessage-", "type=\"button\" ${off}>${esc(label)}…</button>"} {
		if !strings.Contains(fleetHTML, want) {
			t.Errorf("a change button without its …: %s", want)
		}
	}
	if !strings.Contains(pageFunction(t, "    function renderTools(data) {"), `t.releasable && t.state !== "current" ?`) {
		t.Error("Tools offers to install the release a device runs already")
	}
	kill := runPageScript(t, "vpn-page", pageStandIns+"const state = { caps: { actions_enabled: true } };", `console.log(JSON.stringify([vpnKillSwitch({ device: "server", interface: "vpn0", kill_switch: true }), vpnKillSwitch({ device: "server", interface: "vpn0", kill_switch: false })]));`)
	var labels []string
	if err := json.Unmarshal([]byte(kill), &labels); err != nil {
		t.Fatalf("%v: %s", err, kill)
	}
	if !strings.Contains(labels[0], "on: no internet while the VPN is down…</button>") || !strings.Contains(labels[1], "off: the internet goes the direct way while the VPN is down…</button>") {
		t.Errorf("the kill switch does not say what it does: %v", labels)
	}
}

// What a page says matches what is so: a group says which of its devices
// are off, Network's Attention column takes the items about the router and
// the line, a size under 1 MB is in KB, the router's internet card is as
// bad as its worst row, and the headline counts rows as the menu does.
func TestThePagesSayWhatIsSo(t *testing.T) {
	out := runPageScript(t, "attention-groups", "", `
const now = 1800000000;
const items = [{ id: "a", subject: "alpha", off: now - 86400 }, { id: "b", subject: "beta" }, { id: "c", subject: "gamma" }];
console.log(JSON.stringify([
  attAge({ group: true, devices: ["alpha", "beta", "gamma"], items, off: now - 86400 }, now),
  attAge({ group: false, devices: ["alpha"], items: [items[0]], off: now - 86400 }, now),
]));`)
	var ages []string
	if err := json.Unmarshal([]byte(out), &ages); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if !strings.HasPrefix(ages[0], "alpha off since ") || !strings.HasPrefix(ages[1], "device off since ") {
		t.Errorf("ages: %v", ages)
	}
	rows := runPageScript(t, "internet-page", pageStandIns, `console.log(JSON.stringify(internetRows({ devices: [{ device: "server", status: "ok", os: "Linux" }] }, null, { items: [{ id: "integrations:server/watcher/latency-line/router/latency", subject: "server/watcher/latency-line/router/latency", severity: "warn", title: "server: the home internet line spiked" }, { id: "disk:server", subject: "server", severity: "warn", title: "server: disk full" }] })));`)
	if !strings.Contains(rows, "[warn] the home internet line spiked") || strings.Contains(rows, "disk full") {
		t.Errorf("Network's Attention column: %s", rows)
	}
	sizes := runPageScript(t, "formats", "", `console.log(JSON.stringify([bytes(21076), bytes(512), bytes(5 * 1048576)]));`)
	if strings.TrimSpace(sizes) != `["20.6 KB","512 B","5.0 MB"]` {
		t.Errorf("sizes: %s", sizes)
	}
	for _, head := range []string{"    function renderBackups(data) {", "    function renderUSBCopy(usb) {", "    function renderNet(data) {"} {
		if regexp.MustCompile(`1048576|1e6|toFixed\(1\)\} MB`).MatchString(pageFunction(t, head)) {
			t.Errorf("%s has a size formatter of its own", strings.TrimSpace(head))
		}
	}
	line := runPageScript(t, "router-line", "", `console.log(JSON.stringify([routerLine({ state: "up" }, null, { spikes_past_router: 740 }), routerLine({ state: "up" }, { wan: { drops: [{}] } }, null), routerLine({ state: "up" }, null, { spikes_past_router: 0 }), routerLine({ state: "down" })]));`)
	var lines []map[string]string
	if err := json.Unmarshal([]byte(line), &lines); err != nil {
		t.Fatalf("%v: %s", err, line)
	}
	if lines[0]["level"] != "warn" || !strings.Contains(lines[0]["why"], "740 spikes") || lines[1]["level"] != "warn" || lines[2]["level"] != "ok" || lines[3]["level"] != "failed" {
		t.Errorf("the router's internet card: %v", lines)
	}
	sentence := runPageScript(t, "attention-sentence", pageMarker(t, "formats"), `
const e = (n) => ({ items: Array(n).fill({}) });
console.log(JSON.stringify(attentionSentence({ now: [], todo: [e(5), e(3)], look: [e(9), e(9)], later: [e(1)] })));`)
	if strings.TrimSpace(sentence) != `"2 steps are yours to do and 2 things are worth a look."` {
		t.Errorf("the headline counts in two units: %s", sentence)
	}
}

// lmice's terminal words are said for a person: no "(-o json lists them)",
// no "commit(s)", and no "exit 1" where the command only met devices that
// are off.
func TestTerminalWordsAreSaidForAPerson(t *testing.T) {
	out := runPageScript(t, "formats", "", `console.log(JSON.stringify([
  personText("GHSA-1, GHSA-2, and 7 more (-o json lists them)); npm x"),
  personText("1 commit(s) ahead, 3 commit(s) behind"),
  personText("spiked 540 time(s); 1 known vulnerabilit(ies), 2 known vulnerabilit(ies)"),
]));`)
	var got []string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if want := []string{"GHSA-1, GHSA-2, and 7 more); npm x", "1 commit ahead, 3 commits behind", "spiked 540 times; 1 known vulnerability, 2 known vulnerabilities"}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %q, want %q", got, want)
	}
	exits := runPageScript(t, "exit-words", "function stateOff(s) { return s === \"offline\" || s === \"unreachable\"; }", `console.log(JSON.stringify([
  exitWords({ exit_code: 0 }),
  exitWords({ exit_code: 1, data: { devices: [{ state: "online" }, { state: "unreachable" }, { state: "unreachable" }] } }),
  exitWords({ exit_code: 1, data: { devices: [{ status: "failed" }, { status: "offline" }] } }),
  exitWords({ exit_code: 1, data: {} }),
  exitWords({ exit_code: 4 }),
]));`)
	if err := json.Unmarshal([]byte(exits), &got); err != nil {
		t.Fatalf("%v: %s", err, exits)
	}
	if want := []string{"", " · 2 devices not reached", " · exit 1", " · exit 1", " · found something to read"}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("exits %q, want %q", got, want)
	}
	if !strings.Contains(pageFunction(t, "    function renderAttention(data) {"), "data = attentionForPerson(data);") {
		t.Error("Attention draws lmice's terminal words")
	}
	// A record's detail, title and fix, as lmice wrote them, go through it.
	if raw := regexp.MustCompile(`esc\([a-z]\.(detail|title|fix)\)`).FindAllString(fleetHTML, -1); len(raw) > 0 {
		t.Errorf("drawn as lmice wrote them: %v", raw)
	}
	if strings.Contains(fleetHTML, "commit(s)") {
		t.Error("the page still says commit(s)")
	}
}

// The look's colours have names (night mode changes names only), night
// mode reads at 4.5:1 or more, an alarm blinks three times and then stays
// lit, a command is plain text, every control shows its focus, a phone's
// browser bar is black, table rows have a visible line, and a phone gets
// 44 px targets for the menu and Copy.
func TestTheLooksTokensContrastAndTargets(t *testing.T) {
	css := pageCSS(t)
	for _, literal := range []string{"#120c05", "#22180c", "#2a1d0c", "#1f1609", "#140e06", "#0f0b06", "#1d1004", "#8a0000", "#1a0505"} {
		if strings.Contains(css, literal) {
			t.Errorf("the colour %s is still a literal", literal)
		}
	}
	for _, token := range []string{"--surface-3: #1d1308;", "--line-soft: #33230f;", "--now-bg: #160505;", "--bad-bg: #5a0000;", "--bad-lit: #b00000;", "--on-accent: #000000;", "--code: var(--text);"} {
		if strings.Count(css, token) != 1 {
			t.Errorf("the token %s is not named once", token)
		}
	}
	night := css[strings.Index(css, `:root[data-mode="night"] {`):]
	night = night[:strings.Index(night, "}")]
	for _, want := range []string{"--muted: #8f7a5b;", "--accent: #c46000;", "--bad: #e04848;", "--now-bg: #0d0303;"} {
		if !strings.Contains(night, want) {
			t.Errorf("night mode lacks %s", want)
		}
	}
	for _, want := range []string{
		".pill.bad { color: #fff; background: var(--bad-lit); border-color: var(--bad); animation: alert 1.4s steps(2, jump-none) 3; }",
		"    code { color: var(--code); }", ".att-cmd code { padding: 4px 8px; overflow-wrap: anywhere; color: var(--code); }",
		":focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }",
		"td { border-bottom-color: var(--line-soft); }", ".meta:empty { display: none; }",
		"nav.tabs .pagelist button { min-height: 44px; }", ".att-cmd .att-copy, button[data-copy-line] { min-height: 44px; min-width: 64px; }",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("the style lacks %q", want)
		}
	}
	if strings.Contains(css, "infinite; }\n    @keyframes alert") {
		t.Error("an alarm blinks for ever")
	}
	if !strings.Contains(fleetHTML, `<meta name="theme-color" content="#000000">`) {
		t.Error("no theme-color")
	}
}

// A closed vault is asked less often each time (micedale refuses it until a
// person opens it), up to every 5 minutes; an open one every 10 seconds.
func TestAClosedVaultIsAskedLessOften(t *testing.T) {
	out := runPageScript(t, "vault-wait", "", `
const waits = []; let w;
for (let i = 0; i < 8; i++) { w = vaultNextWait(true, w); waits.push(w); }
console.log(JSON.stringify({ waits, open: vaultNextWait(false, 300000) }));`)
	var got struct {
		Waits []int
		Open  int
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got.Waits[0] != 10000 || got.Waits[1] != 20000 || got.Waits[7] != 300000 || got.Open != 10000 {
		t.Errorf("waits %v, open %d", got.Waits, got.Open)
	}
}

// Services lists what failed first, then what exited, then the rest in
// lmice's order.
func TestServicesListsWhatFailedFirst(t *testing.T) {
	out := runPageScript(t, "service-state", pageStandIns, `console.log(JSON.stringify(servicesInOrder([{ name: "a", state: "active" }, { name: "b", state: "exited" }, { name: "c", state: "running" }, { name: "d", state: "failed" }, { name: "e", state: "running (unhealthy)" }]).map((s) => s.name)));`)
	if strings.TrimSpace(out) != `["d","e","b","a","c"]` {
		t.Errorf("order: %s", out)
	}
}

// The band names the fleet once when its label is its name.
func TestTheBandNamesTheFleetOnce(t *testing.T) {
	page := withFleetBand("<title>lmice</title><body>", fleetIdentity{"acme", "acme", "#2563eb"})
	if strings.Contains(page, "· fleet acme") || !strings.Contains(page, ">acme</div>") {
		t.Errorf("the band: %s", page)
	}
	if page := withFleetBand("<body>", fleetIdentity{"acme", "Acme Works", "#2563eb"}); !strings.Contains(page, "· fleet acme</span>") {
		t.Errorf("a label other than the name keeps the name: %s", page)
	}
}

func TestPowerPanelKeepsDisplayAndSleepSeparate(t *testing.T) {
	out := runPageScript(t, "power-panel", `
const state={caps:{actions_enabled:true},power:{device:"box"}};
const esc=String;`, `
function show(row){state.power.row=row;return powerPanel();}
const c=show({cinnamon:{sleep_seconds:0,display_seconds:300,lock_enabled:false}});
const w=show({windows:{display_seconds:[600,0],policy:["display plugged in"]}});
const m=show({mac:{settings:{ac:{displaysleep:"10"}}}});
if (!c.includes("power-screen") || !c.includes("power-sleep") || !c.includes("power-lock") || !c.includes("after 5 min")) throw Error(c);
if (!w.includes("Managed by policy") || w.includes("power-screen")) throw Error(w);
if (!m.includes("power-screen") || !m.includes("after 10 min")) throw Error(m);
state.power.message="offline";if (!show(null).includes("offline")) throw Error("missing offline state");
console.log("ok");`)
	if strings.TrimSpace(out) != "ok" {
		t.Fatal(out)
	}
}

// Regression checks for OS-aware read-only commands, module group hiding,
// search "/" shortcut, lmice-reader read-only status, Windows ports fields,
// #changes route & aliases, #identity independent loading, #voice 403
// surfacing, and %USERPROFILE%\.lmice path normalization.
func TestUXAuditRegressions(t *testing.T) {
	// 1. OS-aware read-only enable commands and module paths.
	osOut := runPageScript(t, "os-commands", `const state = { caps: {} };`, `
console.log(JSON.stringify({
  winCmd: actionsOnCommand("windows"),
  linCmd: actionsOnCommand("linux"),
  macCmd: actionsOnCommand("darwin"),
  winHint: actionsOffHint("windows"),
  winMod: modulesFilePath("windows"),
  linMod: modulesFilePath("linux"),
  badges: [osShortLabel("windows"), osShortLabel("linux"), osShortLabel("darwin")],
}));`)
	var osGot struct {
		WinCmd, LinCmd, MacCmd, WinHint, WinMod, LinMod string
		Badges                                          []string
	}
	if err := json.Unmarshal([]byte(osOut), &osGot); err != nil {
		t.Fatalf("%v: %s", err, osOut)
	}
	if !strings.Contains(osGot.WinCmd, "$env:USERPROFILE") || strings.Contains(osGot.WinCmd, "systemctl") {
		t.Errorf("Windows actionsOnCommand wrong: %q", osGot.WinCmd)
	}
	if !strings.Contains(osGot.LinCmd, "systemctl --user restart micedale") {
		t.Errorf("Linux actionsOnCommand wrong: %q", osGot.LinCmd)
	}
	if !strings.Contains(osGot.MacCmd, "launchctl") {
		t.Errorf("macOS actionsOnCommand wrong: %q", osGot.MacCmd)
	}
	if !strings.Contains(osGot.WinMod, "%USERPROFILE%") || !strings.Contains(osGot.LinMod, "~/.config/linuxmice/modules.toml") {
		t.Errorf("modulesFilePath wrong: win=%q lin=%q", osGot.WinMod, osGot.LinMod)
	}
	if strings.Join(osGot.Badges, ",") != "Win,Linux,macOS" {
		t.Errorf("osShortLabel badges: %v", osGot.Badges)
	}

	// 2. hideOffModules uses #tabs .page-group and keeps local Windows pages visible.
	modOut := runPageScript(t, "modules-hide", `const state = { caps: { os: "windows" } };`, `
const buttons = {
  repos: { hidden: false },
  folders: { hidden: false },
  windows: { hidden: false },
  checkouts: { hidden: false },
  changes: { hidden: false },
};
const ghostGroup = { hidden: false, querySelectorAll: () => [buttons.repos, buttons.folders] };
const keptGroup = { hidden: false, querySelectorAll: () => [buttons.windows, buttons.checkouts] };
const root = {
  querySelector: (sel) => {
    const m = sel.match(/data-tab="([^"]+)"/);
    return m ? buttons[m[1]] : null;
  },
  querySelectorAll: (sel) => sel === "#tabs .page-group" ? [ghostGroup, keptGroup] : [],
};
applyModuleVisibility([
  { id: "dev", on: false, pages: [{ id: "repos" }, { id: "folders" }] },
  { id: "win", on: false, pages: [{ id: "windows" }, { id: "checkouts" }, { id: "changes" }] },
], root, "windows");
console.log(JSON.stringify({
  reposHidden: buttons.repos.hidden,
  ghostGroupHidden: ghostGroup.hidden,
  keptGroupHidden: keptGroup.hidden,
  windowsHidden: buttons.windows.hidden,
  changesHidden: buttons.changes.hidden,
  offModules: [...state.offModules],
}));`)
	var modGot struct {
		ReposHidden, GhostGroupHidden, KeptGroupHidden, WindowsHidden, ChangesHidden bool
		OffModules                                                                   []string
	}
	if err := json.Unmarshal([]byte(modOut), &modGot); err != nil {
		t.Fatalf("%v: %s", err, modOut)
	}
	if !modGot.ReposHidden || !modGot.GhostGroupHidden || modGot.KeptGroupHidden || modGot.WindowsHidden || modGot.ChangesHidden {
		t.Errorf("applyModuleVisibility failed: %+v", modGot)
	}

	// 3. Global "/" shortcut calls preventDefault() and does not fire inside inputs.
	slashOut := runPageScript(t, "search-slash", "", `
let prevented = 0, focused = 0;
const box = { focus() { focused++; }, select() {} };
const outside = handleGlobalSlash({ key: "/", target: { closest: () => null }, preventDefault() { prevented++; } }, box);
const inside = handleGlobalSlash({ key: "/", target: { closest: () => ({}) }, preventDefault() { prevented++; } }, box);
console.log(JSON.stringify({ outside, inside, prevented, focused }));`)
	var slashGot struct {
		Outside, Inside    bool
		Prevented, Focused int
	}
	if err := json.Unmarshal([]byte(slashOut), &slashGot); err != nil {
		t.Fatalf("%v: %s", err, slashOut)
	}
	if !slashGot.Outside || slashGot.Inside || slashGot.Prevented != 1 || slashGot.Focused != 1 {
		t.Errorf("handleGlobalSlash: %+v", slashGot)
	}

	// 4. lmice-reader nodes render a calm read-only pill, never red not answering,
	//    and local devices without duration_ms never render "undefined ms".
	roOut := runPageScript(t, "device-state", pageStandIns+"const state = { views: {} }; function api() { return Promise.resolve({ data: {} }); }", `
const a = { id: "site-a", state: "limited", read_only: true, detail: "site node", duration_ms: 42 };
const b = { id: "site-b", state: "unreachable", detail: "lmice-reader restricted shell", duration_ms: 15 };
const c = { id: "win-pc", state: "ok", local: true, detail: "local device" };
console.log(JSON.stringify([deviceStateCell(a, false, []), deviceStateCell(b, false, []), deviceOff(b, []), deviceStateCell(c, false, [])]));`)
	var roGot []any
	if err := json.Unmarshal([]byte(roOut), &roGot); err != nil {
		t.Fatalf("%v: %s", err, roOut)
	}
	for i := 0; i < 2; i++ {
		cell := roGot[i].(string)
		if !strings.Contains(cell, `class="pill ro"`) || !strings.Contains(cell, ">read-only<") || strings.Contains(cell, "not answering") {
			t.Errorf("lmice-reader cell %d wrong: %s", i, cell)
		}
	}
	if roGot[2] != false {
		t.Errorf("lmice-reader node must not be marked off")
	}
	if localCell := roGot[3].(string); strings.Contains(localCell, "undefined") || !strings.Contains(localCell, ">local<") {
		t.Errorf("local device state cell wrong: %s", localCell)
	}

	// 5. Windows showPorts() renders let_in / let_in_by / expected / object owner when rules is empty.
	portsOut := runPageScript(t, "service-state", pageStandIns+`
const state = { caps: { actions_enabled: false } };
const dom = { opsResult: {}, cards: {} };
const $ = (id) => dom[id];`, `
showPorts({ firewall: "Windows Defender", ports: [
  { port: 22, proto: "tcp", address: "0.0.0.0", process: "sshd.exe", reach: "tailnet", rules: [], owner: { pid: 1234, name: "sshd.exe", path: "C:\\Windows\\System32\\OpenSSH\\sshd.exe" }, expected: "yes", let_in: ["Private"], let_in_by: ["OpenSSH-Server-In-TCP"] },
] });
console.log(dom.opsResult.innerHTML);`)
	for _, want := range []string{"Owner: sshd.exe (PID 1234)", "Expected: yes", "Inbound: Private", "Allowed by: OpenSSH-Server-In-TCP"} {
		if !strings.Contains(portsOut, want) {
			t.Errorf("Windows showPorts missing %q:\n%s", want, portsOut)
		}
	}
	if strings.Contains(portsOut, "[object Object]") || strings.Contains(portsOut, "No matching firewall rules reported.") {
		t.Errorf("Windows showPorts rendered bad owner or fallback text:\n%s", portsOut)
	}

	// 6. #changes route and intuitive route aliases resolve cleanly.
	routeOut := runPageScript(t, "route-aliases", `const PAGES = { attention: [], net: [], identity: [], org: [], github: [], changes: [] };`, `
console.log(JSON.stringify([
  resolveRoute("changes"),
  resolveRoute("network"),
  resolveRoute("signin"),
  resolveRoute("sso"),
  resolveRoute("organization"),
  resolveRoute("github-copies"),
  resolveRoute("nonexistent"),
]));`)
	var routes []struct {
		Tab, Unknown string
	}
	if err := json.Unmarshal([]byte(routeOut), &routes); err != nil {
		t.Fatalf("%v: %s", err, routeOut)
	}
	wantTabs := []string{"changes", "net", "identity", "identity", "org", "github", "attention"}
	for i, want := range wantTabs {
		if routes[i].Tab != want {
			t.Errorf("route %d: got %q, want %q", i, routes[i].Tab, want)
		}
	}
	if routes[6].Unknown != "nonexistent" {
		t.Errorf("unknown route did not record unknown name: %+v", routes[6])
	}
	if !strings.Contains(fleetHTML, `data-open-page="modules">Open Modules</button>`) {
		t.Error("failBox missing actionable Open Modules button for module-off errors")
	}

	// 7. #identity loads browsers (/v1/session) and SSO independently when identity fails.
	idOut := runPageScript(t, "identity-independent", `
const calls = [], dom = { cards: {}, view: {} };
const $ = (id) => dom[id];
function failBox(w, e) { return "<fail>" + w + ":" + e.message + "</fail>"; }
function loadBrowsers() { calls.push("browsers"); }
function loadSSO() { calls.push("sso"); }`, `
renderIdentityUnavailable({ message: "module vault is off" });
console.log(JSON.stringify({ calls, view: dom.view.innerHTML }));`)
	var idGot struct {
		Calls []string
		View  string
	}
	if err := json.Unmarshal([]byte(idOut), &idGot); err != nil {
		t.Fatalf("%v: %s", err, idOut)
	}
	if strings.Join(idGot.Calls, ",") != "browsers,sso" || !strings.Contains(idGot.View, `id="browsers"`) || !strings.Contains(idGot.View, `id="ssoApps"`) {
		t.Errorf("renderIdentityUnavailable did not load browsers & SSO independently: %+v", idGot)
	}

	// 8. #voice surfaces HTTP 403 reason and uses MAGI CSS tokens (no --border or 8px radius).
	voiceOut := runPageScript(t, "voice-error", "", `
console.log(JSON.stringify([
  voiceErrorText({ status: 403, message: "sign in with your password" }),
  voiceErrorText({ status: 502, message: "backend offline" }),
]));`)
	var voiceGot []string
	if err := json.Unmarshal([]byte(voiceOut), &voiceGot); err != nil {
		t.Fatalf("%v: %s", err, voiceOut)
	}
	if !strings.Contains(voiceGot[0], "403") || !strings.Contains(voiceGot[0], "sign in with your password") {
		t.Errorf("voice 403 message wrong: %q", voiceGot[0])
	}
	css := pageCSS(t)
	if strings.Contains(css, "var(--border") || strings.Contains(css, ".voice-recorder, .voice-editor { padding: 20px; border: 1px solid var(--border") {
		t.Error("Voice CSS still uses undefined --border or non-MAGI styling")
	}

	// 9. Tools normalizes stale %LOCALAPPDATA%\lmice to %USERPROFILE%\.lmice.
	toolsOut := runPageScript(t, "tools-paths", "", `
console.log(JSON.stringify([
  normalizeInstallerPaths("Installs to %LOCALAPPDATA%\\lmice and adds PATH"),
  normalizeInstallerPaths("Remove-Item $env:LOCALAPPDATA\\lmice"),
]));`)
	var toolsGot []string
	if err := json.Unmarshal([]byte(toolsOut), &toolsGot); err != nil {
		t.Fatalf("%v: %s", err, toolsOut)
	}
	if !strings.Contains(toolsGot[0], `%USERPROFILE%\.lmice`) || strings.Contains(toolsGot[0], "LOCALAPPDATA") || !strings.Contains(toolsGot[1], `$env:USERPROFILE\.lmice`) {
		t.Errorf("normalizeInstallerPaths failed: %v", toolsGot)
	}
}
