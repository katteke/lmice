package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// srcDecode reads a test's JSON into v, or fails the test.
func srcDecode(t *testing.T, text string, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(text), v); err != nil {
		t.Fatal(err)
	}
}

// srcFind is the item with this id, or nil.
func srcFind(items []AttentionItem, id string) *AttentionItem {
	if i := attentionItemIndex(items, id); i >= 0 {
		return &items[i]
	}
	return nil
}

// srcAnswer has attentionGoJSON answer the canned JSON for the command
// whose first words are the key, for the rest of the test, and keeps the
// arguments and timeouts it was asked with.
func srcAnswer(t *testing.T, answers map[string]string) *[]string {
	t.Helper()
	asked := &[]string{}
	old := attentionGoJSON
	attentionGoJSON = func(args []string, timeout time.Duration, v any) error {
		line := strings.Join(args, " ")
		*asked = append(*asked, line+" @"+timeout.String())
		for key, answer := range answers {
			if strings.HasPrefix(line, key) {
				return json.Unmarshal([]byte(answer), v)
			}
		}
		t.Fatalf("no answer for %s", line)
		return nil
	}
	t.Cleanup(func() { attentionGoJSON = old })
	return asked
}

// A page's finding from pages becomes one warning with its fix, keyed by
// its machine, page and code; the source counts them.
func TestAPageThatIsOldOrFailedIsAWarningWithItsFix(t *testing.T) {
	var report attPagesReport
	srcDecode(t, `{"pages": [{"name": "report"}, {"name": "other"}], "findings": [
		{"code": "stale", "severity": "warn", "subject": "server1/pages/report",
		 "title": "the page Weekly report is 3 days old", "detail": "written 2026-11-14 04:38 on server1",
		 "fix": "lmice pages fetch report -y"}]}`, &report)
	items, sources := attentionPagesFrom(report)
	if len(items) != 1 || items[0].ID != "pages:server1/pages/report:stale" || items[0].Severity != "warn" || items[0].Fix != "lmice pages fetch report -y" {
		t.Fatalf("%+v", items)
	}
	if sources[0].Status != "ok" || sources[0].Detail != "2 page(s) declared, 1 to act on" {
		t.Fatalf("%+v", sources)
	}
}

// Health's upkeep readings become items with their own fix, and a device
// whose lmice release health already found older is not told so twice; one
// whose lmice is older without that still is (a device back after weeks
// must hear that its lmice is old). Run end to end, with health's answer
// canned.
func TestHealthUpkeepFindingsBecomeItemsWithTheirFix(t *testing.T) {
	setTestHome(t, t.TempDir())
	asked := srcAnswer(t, map[string]string{"health": `{"devices": [
		{"device": "controller", "status": "ok", "os": "Linux", "lmice_committed": 200, "findings": []},
		{"device": "mac", "status": "warn", "os": "Darwin", "lmice_committed": 100,
		 "releases_behind": [{"name": "lmice", "version": "2026.11.01-aaa", "newest": "2026.11.12-bbb"}],
		 "findings": [
			{"severity": "warn", "code": "tools-behind", "detail": "older releases than on controller: lmice 2026.11.01-aaa (2026.11.12-bbb)", "fix": "lmice tools install lmice -d mac -y"},
			{"severity": "warn", "code": "disk-filling", "detail": "/ is 86% full"}
		 ]},
		{"device": "laptop", "status": "ok", "os": "Linux", "lmice_committed": 150, "findings": []},
		{"device": "pc", "status": "ok", "os": "Windows", "lmice_committed": 120,
		 "lmice_kept_aside": "2026.11.16-ccc|2026-11-16 10:51", "findings": []},
		{"device": "away", "status": "offline"}
	]}`})
	items, sources := attentionHealth("/fleet/fleet.toml")
	if want := []string{"health --fleet --config /fleet/fleet.toml --format json @1m0s"}; !reflect.DeepEqual(*asked, want) {
		t.Fatalf("asked %q", *asked)
	}
	if sources[0].Status != "ok" || sources[0].Detail != "5 devices; offline: away" {
		t.Fatalf("%+v", sources)
	}
	if f := srcFind(items, "health:mac:tools-behind"); f == nil || f.Fix != "lmice tools install lmice -d mac -y" {
		t.Fatalf("%+v", f)
	}
	if f := srcFind(items, "health:mac:disk-filling"); f == nil || !strings.Contains(f.Fix, "lmice space --device mac") {
		t.Fatalf("%+v", f)
	}
	if srcFind(items, "health:mac:lmice-old") != nil {
		t.Fatal("mac's older lmice is said twice")
	}
	laptop := srcFind(items, "health:laptop:lmice-old")
	if laptop == nil || strings.Contains(laptop.Detail, "refused") {
		t.Fatalf("%+v", laptop)
	}
	// A Windows PC is told the command that reaches it, and that Windows
	// refused the build kept aside there.
	pc := srcFind(items, "health:pc:lmice-old")
	if pc == nil || pc.Fix != "lmice tools install lmice -d pc -y" {
		t.Fatalf("%+v", pc)
	}
	if !strings.HasSuffix(pc.Detail, "; Windows refused to start lmice 2026.11.16-ccc (Smart App Control on Windows 11, or a policy), kept aside on it since 2026-11-16 10:51") {
		t.Fatal(pc.Detail)
	}
	if srcFind(items, "health:controller:lmice-old") != nil {
		t.Fatal("the newest lmice is called older")
	}
	if srcFind(items, "health:away:site-down") != nil {
		t.Fatal("a device that is away, not a site, is raised")
	}
}

// A site box that does not answer is a warning: it is always on, and the
// people of its location have no way in without it; a laptop that is away
// stays a word in the source's line.
func TestASiteThatDoesNotAnswerIsAWarning(t *testing.T) {
	setTestHome(t, t.TempDir())
	srcAnswer(t, map[string]string{"health": `{"devices": [
		{"device": "head", "status": "ok", "os": "Linux", "findings": []},
		{"device": "branch-east", "status": "offline", "detail": "ssh: connect to host 10.78.0.3 port 22: Connection timed out"},
		{"device": "laptop", "status": "offline", "detail": "ssh: connect to host 10.78.0.2 port 22: Connection timed out"}
	]}`})
	old := attentionSites
	attentionSites = func(string) map[string]bool { return map[string]bool{"branch-east": true, "branch-west": true} }
	t.Cleanup(func() { attentionSites = old })
	items, sources := attentionHealth("")
	if sources[0].Detail != "3 devices; offline: branch-east, laptop" {
		t.Fatalf("%+v", sources)
	}
	f := srcFind(items, "health:branch-east:site-down")
	if f == nil || f.Severity != "warn" || !strings.Contains(f.Detail, "Connection timed out") || !strings.Contains(f.Fix, "lmice health -d branch-east") {
		t.Fatalf("%+v", items)
	}
	if srcFind(items, "health:laptop:site-down") != nil || srcFind(items, "health:branch-west:site-down") != nil {
		t.Fatalf("only the site that did not answer is raised: %+v", items)
	}
}

// A machine that should have answered and did not leaves the source ok
// (every other machine's findings are read as they are now) and names it;
// its own lookup item keeps its findings as last seen, and an answer with
// a lookup item is not kept, so the next run asks again.
func TestADepsAnswerMissingAMachineThatShouldHaveAnsweredIsNotKept(t *testing.T) {
	whole := attentionDepsSource(3, 2, nil, nil, nil)
	if whole.Status != "ok" || whole.Detail != "3 machine(s) read, 2 with something to act on" {
		t.Fatalf("%+v", whole)
	}
	part := attentionDepsSource(2, 2, nil, nil, []string{"web-vps"})
	if part.Status != "ok" || !strings.HasSuffix(part.Detail, "; not read, its findings as last seen: web-vps") {
		t.Fatalf("%+v", part)
	}
	path := filepath.Join(t.TempDir(), "deps.json")
	runs := 0
	run := func() ([]AttentionItem, []AttentionSource) {
		runs++
		return []AttentionItem{attentionItem("deps", "web-vps", "lookup", "info", "web-vps: its packages could not be read", "", "")}, []AttentionSource{part}
	}
	attentionKeptAt(path, time.Hour, nil, 1, 100, nil, run)
	attentionKeptAt(path, time.Hour, nil, 1, 160, nil, run)
	if runs != 2 {
		t.Fatalf("an answer with a lookup item was kept: %d run(s)", runs)
	}
}

func TestADepsListAnotherRunRefreshesIsSaidAsThat(t *testing.T) {
	source := attentionDepsSource(2, 1, nil, []string{"npm"}, nil)
	if source.Status != "error" ||
		!strings.HasSuffix(source.Detail, "; another lmice run is refreshing the advisory list of npm now, so this answer is not kept and the next run reads it") ||
		strings.Contains(source.Detail, "could not be brought up to date") {
		t.Fatalf("%+v", source)
	}
}

// A critical package is an item of its own, its title naming the package,
// version, where it is, its advisory and fix (once brotli's CVSS 9.8 sat
// inside "88 package versions with known vulnerabilities"); the rest to act
// on stays one warning per machine, information only is not raised.
func TestACriticalPackageIsAnItemOfItsOwn(t *testing.T) {
	var findings []attDepsFinding
	srcDecode(t, `[
	  {"rule": "vulnerability", "severity": "critical", "ecosystem": "PyPI", "package": "brotli", "version": "1.2.0",
	   "advisory": "PYSEC-2026-4322", "advisories": ["PYSEC-2026-4322"], "aliases": ["CVE-2026-111497", "GHSA-xxxx-yyyy-zzzz"],
	   "fixed": "1.2.1", "where": ["uv-tool: /home/u/.local/share/uv/tools/yt-dlp", "pipx: /home/u/.local/share/pipx/venvs/other"],
	   "title": "server1: PyPI brotli 1.2.0 has a known vulnerability (PYSEC-2026-4322)",
	   "detail": "PYSEC-2026-4322: out-of-bounds write. In uv-tool: /home/u/.local/share/uv/tools/yt-dlp; fixed in 1.2.1.",
	   "fix": "pin brotli to 1.2.1 or later and install again (one at least 14 days old); pipx upgrade or uv tool upgrade the tool that brings it"},
	  {"rule": "vulnerability", "severity": "critical", "ecosystem": "Go", "package": "golang.org/x/net", "version": "v0.1.0",
	   "advisory": "GO-2026-1", "advisories": ["GO-2026-1", "GO-2026-2"], "aliases": ["CVE-2026-1", "CVE-2026-2"],
	   "where": ["gomod: /home/u/code/app/go.mod"], "title": "server1: Go golang.org/x/net v0.1.0 has 2 known vulnerabilities", "fix": "go get"},
	  {"rule": "malware", "severity": "critical", "ecosystem": "npm", "package": "evil", "version": "1.0.0",
	   "advisory": "MAL-2026-9", "advisories": ["MAL-2026-9"], "where": ["npm: /home/u/code/site/package-lock.json"],
	   "title": "server1: malicious package npm evil 1.0.0 (MAL-2026-9)", "fix": "take it out"},
	  {"rule": "vulnerability", "severity": "warn", "ecosystem": "npm", "package": "left-pad", "version": "1.0.0",
	   "title": "server1: npm left-pad 1.0.0 has a known vulnerability (GHSA-1)"},
	  {"rule": "notice", "severity": "info", "ecosystem": "crates.io", "package": "old", "version": "0.1.0",
	   "title": "server1: crates.io old 0.1.0 is unmaintained"}
	]`, &findings)
	items := attentionDepsDeviceItems("server1", findings)
	var ids []string
	for _, it := range items {
		ids = append(ids, it.ID)
	}
	if want := []string{"deps:server1:critical:PyPI:brotli", "deps:server1:critical:Go:golang.org/x/net", "deps:server1:malware:npm:evil", "deps:server1:packages"}; !reflect.DeepEqual(ids, want) {
		t.Fatalf("%q", ids)
	}
	check := func(got, want string) {
		t.Helper()
		if got != want {
			t.Fatalf("got  %q\nwant %q", got, want)
		}
	}
	check(items[0].Title, "server1: PyPI brotli 1.2.0 in the uv tool yt-dlp and 1 more place (CVE-2026-111497, critical): fixed in 1.2.1")
	check(items[0].Severity, "critical")
	// A critical fix is taken now: no 14-day wait in it.
	check(items[0].Fix, "take 1.2.1 or later now: pin brotli to 1.2.1 or later and install again; pipx upgrade or uv tool upgrade the tool that brings it")
	check(items[1].Title, "server1: Go golang.org/x/net v0.1.0 in the Go module app (GO-2026-1 and 1 more, critical): no fixed version yet")
	check(items[1].Fix, "no fixed version is named yet: go get")
	check(items[2].Title, "server1: npm evil 1.0.0 in the JavaScript project site is malicious (MAL-2026-9)")
	check(items[2].Fix, "take it out")
	// The rest is one warning, the critical ones not counted in it.
	check(items[3].Severity, "warn")
	check(items[3].Title, "server1: 1 package version with a known vulnerability")
	// Only information: nothing.
	var quiet []attDepsFinding
	srcDecode(t, `[{"rule": "notice", "severity": "info", "title": "x"}]`, &quiet)
	if got := attentionDepsDeviceItems("server1", quiet); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	// Only a critical: no warning beside it, and without a fix line no
	// button.
	only := attentionDepsDeviceItems("server1", findings[:1])
	if len(only) != 1 || only[0].Action != nil {
		t.Fatalf("%+v", only)
	}
	// What lmice deps fix can do itself is named first, then the hand-made
	// fix; a layer not read is counted in the warning.
	var fixable []attDepsFinding
	srcDecode(t, `[
	  {"rule": "vulnerability", "severity": "critical", "ecosystem": "npm", "package": "proxy-addr", "version": "2.0.7",
	   "advisory": "GHSA-1", "fixed": "2.0.8", "where": ["npm-global: /n/lib/node_modules"], "title": "t",
	   "fix": "install the global package that brings it again", "fix_command": "lmice deps fix -d server1 --advisory GHSA-1 -y"},
	  {"rule": "unread", "severity": "warn", "title": "server1: in container x: not read: nothing in it"}
	]`, &fixable)
	items = attentionDepsDeviceItems("server1", fixable)
	check(items[0].Fix, "take 2.0.8 or later now: lmice deps fix -d server1 --advisory GHSA-1 -y (-n shows the plan; by hand: install the global package that brings it again)")
	// ... and is the item's button, which runs that advisory's fix.
	b := items[0].Action
	if b == nil || b.Kind != "deps-fix" || b.ID != "GHSA-1" || b.Device != "server1" {
		t.Fatalf("%+v", b)
	}
	check(items[1].Title, "server1: 1 layer not read")
	// A runtime behind its newest patch and a trust store with a root the
	// system distrusts are counted in the warning too.
	var layers []attDepsFinding
	srcDecode(t, `[
	  {"rule": "runtime", "severity": "warn", "title": "server1: ruby 3.4.8 (mise) is behind its branch's newest patch, 3.4.13"},
	  {"rule": "trust", "severity": "warn", "title": "server1: container ntfy trusts 1 root(s) the system distrusts"}
	]`, &layers)
	check(attentionDepsDeviceItems("server1", layers)[0].Title, "server1: 1 language runtime behind or past its end of life, 1 trust store with a root the system distrusts")
}

// A step with a job: its button runs the job, its page stays the title's
// (steps); a reminder opens its page at its section.
func TestAStepWithAJobRunsItAndKeepsItsPage(t *testing.T) {
	var step attentionGoReminder
	srcDecode(t, `{"code": "signing", "subject": "macbox", "title": "Keep macbox's permissions", "detail": "d", "fix": "f",
		"page": "devices", "page_name": "Devices", "section": "steps",
		"job": {"kind": "tools-signing", "device": "macbox", "label": "Keep macbox's permissions",
			"command": "lmice tools signing -d macbox -y", "note": "a dialog on macbox's screen"}}`, &step)
	job := step.item("steps").Action
	if job == nil || job.Kind != "tools-signing" || job.Device != "macbox" || job.Page != "devices/steps" || job.Command != "lmice tools signing -d macbox -y" {
		t.Fatalf("%+v", job)
	}
	// The helper the USB copy's reminders go through.
	items := attentionRemindersItems("usb backup", json.RawMessage(`[{"code": "usb-copy", "subject": "homeserver", "title": "Copy the backup to the USB drive",
		"detail": "d", "fix": "f", "page": "backups", "page_name": "Backups", "section": "usb"}]`))
	if len(items) != 1 || items[0].ID != "usb backup:homeserver:usb-copy" || items[0].Kind != attentionReminder || items[0].Severity != "info" {
		t.Fatalf("%+v", items)
	}
	if open := items[0].Action; open == nil || open.ID != "backups/usb" || open.Label != "Open Backups" {
		t.Fatalf("%+v", open)
	}
	if got := attentionRemindersItems("usb backup", json.RawMessage(`{"not": "a list"}`)); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

// A step done on a page or with a command of a module that is off here is
// left out (ADR 0070's addendum: a fresh install has the vault off, and its
// step would only nag).
func TestAStepOfAModuleThatIsOffIsLeftOut(t *testing.T) {
	reminder := func(page, command string) attentionGoReminder {
		return attentionGoReminder{Code: "c", Subject: "box", Title: "t", Detail: "d", Fix: "f", Page: page,
			Job: &attentionGoJob{Kind: "k", Label: "l", Command: command}}
	}
	off := attentionModules{Off: []string{"vault"}, Pages: map[string]string{"vault": "vault"}, Commands: map[string]string{"vault": "vault"}}
	on := attentionModules{Pages: off.Pages, Commands: off.Commands}
	if attentionReminderOn(reminder("vault", ""), off) {
		t.Fatal("the vault's page is on")
	}
	if attentionReminderOn(reminder("devices", "lmice vault sudo work/box-login -d box -y -- lmice ssh keys-only -d box -y"), off) {
		t.Fatal("a vault command is on")
	}
	if !attentionReminderOn(reminder("devices", "lmice tools signing -d box -y"), off) {
		t.Fatal("a core command is off")
	}
	if !attentionReminderOn(reminder("vault", ""), on) {
		t.Fatal("the vault's page is off where the vault is on")
	}
	// End to end: the steps' source counts what is left.
	setTestHome(t, t.TempDir())
	srcAnswer(t, map[string]string{"steps": `{"reminders": [
		{"code": "c", "subject": "box", "title": "t", "detail": "d", "fix": "f", "page": "vault"},
		{"code": "s", "subject": "box", "title": "t", "detail": "d", "fix": "f", "page": "devices"}]}`})
	items, sources := attentionSteps(off)
	if len(items) != 1 || items[0].ID != "steps:box:s" || sources[0].Detail != "1 step(s) left" {
		t.Fatalf("%+v %+v", items, sources)
	}
}

func TestABranchGithubIsAheadOnIsOneItem(t *testing.T) {
	found := attentionGithubStatusItems("server", []attentionGithubBranch{
		{"app", "main", "diverged", 22},
		{"app", "laptop/x", "github-only", 0},
		{"app", "dev", "ahead", 0},
		{"tool", "main", "behind", 3},
		{"tool", "next", "same", 0},
	})
	var titles []string
	for _, it := range found {
		titles = append(titles, it.Title)
	}
	if want := []string{"app: GitHub's main has 22 commit(s) Forgejo lacks", "tool: GitHub's main has 3 commit(s) Forgejo lacks"}; !reflect.DeepEqual(titles, want) {
		t.Fatalf("%q", titles)
	}
	if found[0].ID != "github-ahead:server:app:main" || !strings.Contains(found[0].Fix, "lmice github push app -y") {
		t.Fatalf("%+v", found[0])
	}
	// Without github.toml, nothing is asked.
	setTestHome(t, t.TempDir())
	srcAnswer(t, nil)
	if items, sources := attentionGithubAhead(); items != nil || sources != nil {
		t.Fatalf("%+v %+v", items, sources)
	}
}

func TestEveryFixMatchesACodeHealthEmits(t *testing.T) {
	// Health's findings are made in Go (ADR 0104).
	health, err := os.ReadFile("health.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range attentionFixedCodes {
		if !strings.Contains(string(health), `"`+code+`",`) {
			t.Errorf("health.go emits no finding %s, so its fix never matches", code)
		}
		if attentionHealthFix(code, "box", false, false) == "lmice health --device box" {
			t.Errorf("%s has no fix of its own", code)
		}
	}
	if !strings.Contains(attentionHealthFix("disk-filling", "box", false, false), "lmice space --device box") ||
		!strings.Contains(attentionHealthFix("disk-filling", "box", true, false), "lmice windows space") ||
		!strings.Contains(attentionHealthFix("swapping", "box", false, false), "busiest") {
		t.Fatal("a fix lost its command")
	}
}

// A critical Linux disk has the emergency clean as its button; a warning,
// another finding and a Windows drive have none.
func TestACriticalDiskIsCleanedOnItsOwnAndSaysSo(t *testing.T) {
	if attentionCleanAction("disk-full", "critical", "box", true) != nil {
		t.Fatal("a Windows drive has a clean")
	}
	if attentionCleanAction("disk-filling", "warn", "box", false) != nil {
		t.Fatal("a warning has a clean")
	}
	if a := attentionCleanAction("disk-full", "critical", "homeserver", false); a == nil || a.Kind != "clean-emergency" || a.Device != "homeserver" {
		t.Fatalf("%+v", a)
	}
}

// A stopped-service finding from services keeps its severity and the GUI's
// button, and names its units and containers for the fold; an older
// lmice-go's finding (no severity, no detail) is a warning with the old
// source line.
func TestServicesFindingsKeepTheirSeverityAndButton(t *testing.T) {
	var report attServicesReport
	srcDecode(t, `{
		"schema_version": "linuxmice.services.fleet.v1",
		"devices": [{"device": "homeserver", "status": "ok"}, {"device": "oldlaptop", "status": "offline"}],
		"findings": [
			{"rule": "stopped", "key": "homeserver/vaultwarden", "severity": "critical", "device": "homeserver",
			 "title": "homeserver: Vaultwarden has stopped", "detail": "d", "fix": "lmice fleet exec homeserver -- plugroot up vaultwarden starts it",
			 "instances": [{"device": "homeserver", "kind": "container", "names": ["selfhost-vaultwarden"]}],
			 "action": {"kind": "service-restart", "id": "selfhost-vaultwarden", "device": "homeserver", "label": "Start it"}},
			{"rule": "stopped", "key": "homeserver/motehold", "severity": "critical",
			 "title": "homeserver: Motehold has stopped", "instances": [{"device": "homeserver", "kind": "system", "names": ["motehold.service"]}]},
			{"rule": "duplicate", "key": "forgejo", "title": "forgejo runs on a and b", "instances": []}
		],
		"declared": [], "checks": [],
		"detail": "0 service(s) running on more than one device, 1 machine(s) read; declared on homeserver: 2 service(s), 2 stopped"
	}`, &report)
	items, sources, stopped := attentionServicesReport(report)
	if items[0].ID != "services:homeserver/vaultwarden:stopped" || items[0].Severity != "critical" {
		t.Fatalf("%+v", items[0])
	}
	if b := items[0].Action; b == nil || b.Kind != "service-restart" || b.ID != "selfhost-vaultwarden" || b.Device != "homeserver" {
		t.Fatalf("%+v", b)
	}
	if items[1].Action != nil || items[2].Severity != "warn" {
		t.Fatalf("%+v", items[1:])
	}
	// Its containers too, so health's "did not come back" does not name
	// them a second time.
	want := []attentionStoppedUnit{
		{Device: "homeserver", Unit: "selfhost-vaultwarden", Item: "services:homeserver/vaultwarden:stopped"},
		{Device: "homeserver", Unit: "motehold.service", Item: "services:homeserver/motehold:stopped"},
	}
	if !reflect.DeepEqual(stopped, want) {
		t.Fatalf("%+v", stopped)
	}
	if !strings.HasSuffix(sources[0].Detail, "2 stopped") {
		t.Fatal(sources[0].Detail)
	}
	var old attServicesReport
	srcDecode(t, `{"devices": [{"status": "ok"}], "findings": [{"rule": "duplicate", "key": "x", "title": "t"}]}`, &old)
	items, sources, _ = attentionServicesReport(old)
	if items[0].Severity != "warn" || sources[0].Detail != "1 service(s) running on more than one device, 1 machine(s) read" {
		t.Fatalf("%+v %+v", items, sources)
	}
}

func TestARebootInItsFirstDaysIsListedForLater(t *testing.T) {
	// As health -o json reports it: the reboot from the first day, health's
	// own warning after three.
	report := func(reboot, findings string) attHealthDevice {
		var d attHealthDevice
		srcDecode(t, `{"device": "sparebox", "status": "ok", "os": "Linux", "reboot_pending": `+reboot+`, "findings": `+findings+`}`, &d)
		return d
	}
	pending := func(waiting string) string {
		return `{"since": "2026-11-03", "waiting_seconds": ` + waiting + `, "packages": ["linux-image-7.0.0-42-generic"]}`
	}
	found := attentionRebootWaiting(report(pending("123058"), `[]`))
	if found == nil {
		t.Fatal("not listed for later")
	}
	if found.ID != "health:sparebox:reboot-pending" || found.Severity != "info" ||
		!strings.Contains(found.Detail, "since 2026-11-03") || !strings.Contains(found.Detail, "linux-image-7.0.0-42-generic") ||
		!strings.Contains(found.Fix, "restart sparebox") {
		t.Fatalf("%+v", found)
	}
	// After three days health's warning holds it, under the same id.
	late := report(pending("345600"), `[{"severity": "warn", "code": "reboot-pending", "detail": "a reboot has been waiting since 2026-11-03 (4 days)"}]`)
	if attentionRebootWaiting(late) != nil {
		t.Fatal("listed beside health's warning")
	}
	if attentionRebootWaiting(report(`null`, `[]`)) != nil {
		t.Fatal("listed without a reboot")
	}
}

// A device with no default route is a network finding: first on the GUI's
// Attention page, its button restarting the service that brings the
// network up; without a known service it has the fix in words only.
func TestNoDefaultRouteIsANetworkFindingWithItsButton(t *testing.T) {
	setTestHome(t, t.TempDir())
	srcAnswer(t, map[string]string{"health": `{"devices": [
		{"device": "server", "status": "critical", "os": "Linux", "network_service": "NetworkManager", "findings": [
			{"severity": "critical", "code": "no-default-route", "detail": "no default route", "fix": "lmice services restart NetworkManager --device server brings the network up again"}]},
		{"device": "box", "status": "critical", "os": "Linux", "findings": [
			{"severity": "critical", "code": "no-default-route", "detail": "no default route", "fix": "lmice power recover -d box"}]}
	]}`})
	items, _ := attentionHealth("")
	server := srcFind(items, "health:server:no-default-route")
	if server == nil || !server.Network || server.Severity != "critical" || server.Action == nil || server.Action.Kind != "service-restart" || server.Action.ID != "NetworkManager" || server.Action.Device != "server" {
		t.Fatalf("%+v", server)
	}
	if box := srcFind(items, "health:box:no-default-route"); box == nil || !box.Network || box.Action != nil {
		t.Fatalf("%+v", box)
	}
}

func TestAttentionTailnetCoordination(t *testing.T) {
	previous := recentCoordinationLoss
	defer func() { recentCoordinationLoss = previous }()
	recentCoordinationLoss = func() string { return "" }
	old := lostTailnet
	defer func() { lostTailnet = old }()
	for _, tc := range []struct {
		name, raw string
		want      bool
	}{
		{"healthy", `{"Health":[]}`, false},
		{"down", `{"Health":["Failed to connect to the Tailscale coordination server"]}`, true},
		{"unrelated", `{"Health":["DNS configuration unavailable"]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lostTailnet = func() ([]byte, error) { return []byte(tc.raw), nil }
			items, sources := attentionTailnetCoordination()
			if (len(items) == 1) != tc.want || len(sources) != 1 || sources[0].Status != "ok" {
				t.Fatalf("items=%+v sources=%+v", items, sources)
			}
			if tc.want && (items[0].Severity != "warn" || items[0].Detail == "") {
				t.Fatalf("warning=%+v", items[0])
			}
		})
	}
	recentCoordinationLoss = func() string { return "2026-01-02T03:04:05+0000" }
	lostTailnet = func() ([]byte, error) { return []byte(`{"Health":[]}`), nil }
	items, _ := attentionTailnetCoordination()
	if len(items) != 1 || items[0].Severity != "info" || !strings.Contains(items[0].Detail, "03:04:05") {
		t.Fatalf("recent: %+v", items)
	}
	lostTailnet = func() ([]byte, error) { return []byte(`{"Health":["not-in-map-poll"]}`), nil }
	items, _ = attentionTailnetCoordination()
	if len(items) != 1 || items[0].Severity != "warn" {
		t.Fatalf("active: %+v", items)
	}
	lostTailnet = func() ([]byte, error) { return []byte("bad"), nil }
	items, sources := attentionTailnetCoordination()
	if len(items) != 0 || len(sources) != 1 || sources[0].Status != "error" {
		t.Fatalf("unreadable: %+v %+v", items, sources)
	}

}

func TestRecentCoordinationLossReadsJournalTimestamp(t *testing.T) {
	if os.PathSeparator != '/' {
		t.Skip("journalctl runs on Unix")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	if err := os.WriteFile(filepath.Join(dir, "journalctl"), []byte("#!/bin/sh\nprintf '%s\\n' \"$JOURNAL_LINE\"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	for _, stamp := range []string{"2026-01-02T03:04:05+01:00", "2026-01-02T03:04:05-0500", "2026-01-02T03:04:05Z"} {
		t.Setenv("JOURNAL_LINE", stamp+" host tailscaled: health(warnable=not-in-map-poll): error: unavailable")
		if got := recentCoordinationLoss(); got != stamp {
			t.Errorf("timestamp %q, got %q", stamp, got)
		}
	}
	t.Setenv("JOURNAL_LINE", "-- No entries --")
	if got := recentCoordinationLoss(); got != "" {
		t.Errorf("empty journal gave %q", got)
	}
}
