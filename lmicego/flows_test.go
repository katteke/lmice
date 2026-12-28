package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/vault"
)

func testSet(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

func TestFlowsParseProbe(t *testing.T) {
	probe := flowsParseProbe("os=Darwin\ndir=github\ndir=notes\ndir=.hidden\nbaseline=homeserver--macbox|1792000000\nbaseline=a--b|\nhandoff=0\ntools=1792468423|success\nbackupcopy=1792400000\nnoise\n")
	if probe.reached == nil || !*probe.reached || probe.os != "Darwin" {
		t.Fatalf("probe header: %+v", probe)
	}
	if !reflect.DeepEqual(probe.dirs, testSet("github", "notes")) {
		t.Fatalf("dirs: %v", probe.dirs)
	}
	if at := probe.baselines["homeserver--macbox"]; at == nil || *at != 1792000000 {
		t.Fatalf("baseline: %v", probe.baselines)
	}
	if probe.baselines["a--b"] != nil || probe.handoff != nil {
		t.Fatalf("empty baseline/handoff: %+v", probe)
	}
	if probe.tools == nil || probe.tools.at == nil || *probe.tools.at != 1792468423 || probe.tools.result != "success" {
		t.Fatalf("tools: %+v", probe.tools)
	}
	if !probe.hasBackupCopy || probe.backupCopyTime == nil || *probe.backupCopyTime != 1792400000 {
		t.Fatalf("backupcopy: %v %v", probe.hasBackupCopy, probe.backupCopyTime)
	}
}

func TestFlowsSyncItems(t *testing.T) {
	pair := flowSyncPair{
		devices: [2]string{"macbox", "homeserver"},
		skip:    []string{"~/Documents/homeserver"},
	}
	items := flowsSyncItems(
		pair,
		testSet("github", "notes", "Codex"),
		testSet("github", "notes", "homeserver"),
		map[string]int{"github": 12},
	)
	byPath := map[string]string{}
	for _, it := range items {
		byPath[it.Path] = it.Detail
	}
	if byPath["~/Documents/github"] != "synced: on both, 12 files at the last sync" ||
		byPath["~/Documents/notes"] != "synced: on both" ||
		byPath["~/Documents/Codex"] != "not synced: only on macbox" ||
		byPath["~/Documents/homeserver"] != "skipped (sync.toml)" ||
		len(items) != 4 {
		t.Fatalf("sync items: %+v", items)
	}

	oneSide := flowsSyncItems(flowSyncPair{devices: [2]string{"macbox", "homeserver"}}, nil, testSet("github"), map[string]int{})
	wantOne := []FlowItem{{Path: "~/Documents/github", Detail: "on homeserver; synced if macbox has it too (macbox not reached)"}}
	if !reflect.DeepEqual(oneSide, wantOne) {
		t.Fatalf("one side: %+v", oneSide)
	}

	named := flowSyncPair{devices: [2]string{"macbox", "homeserver"}, roots: []string{"~/Desktop"}}
	namedItems := flowsSyncItems(named, testSet("x"), testSet("x"), map[string]int{})
	if len(namedItems) != 1 || namedItems[0].Path != "~/Desktop" {
		t.Fatalf("named roots: %+v", namedItems)
	}
}

func TestFlowsHelpersAndProbeQuoting(t *testing.T) {
	if got := flowsRemoteName("git@github.com:example/example-fleet.git"); got != "example/example-fleet" {
		t.Fatalf("ssh remote = %q", got)
	}
	if got := flowsRemoteName("https://github.com/example/example-fleet"); got != "example/example-fleet" {
		t.Fatalf("https remote = %q", got)
	}
	if flowsSizeWords(140000) != "140 KB" || flowsSizeWords(2209000000) != "2.2 GB" {
		t.Fatalf("size words wrong")
	}
	now := uint64(10 * 86400)
	if flowsFreshness(nil, now, flowsSyncStaleSeconds) != "never" ||
		flowsFreshness(uint64Ptr(now-86400), now, flowsSyncStaleSeconds) != "ok" ||
		flowsFreshness(uint64Ptr(now-6*86400), now, flowsSyncStaleSeconds) != "stale" {
		t.Fatal("freshness wrong")
	}
	script := flowsProbeScript("~/Backups/x y", "backup-*.tar.age")
	if !strings.Contains(script, `b="$HOME"/'Backups/x y'`) || !strings.Contains(script, `"$b"/backup-*.tar.age`) {
		t.Fatalf("probe script:\n%s", script)
	}
	if strings.Contains(flowsProbeScript("~/Backups", "a;rm *"), "backupcopy") {
		t.Fatal("accepted unsafe pattern")
	}
	if strings.Contains(flowsProbeScript("/etc", "x*"), "backupcopy") {
		t.Fatal("accepted non-home backups dir")
	}
}

func TestFlowsServerJobsAndCheckoutsAndReleases(t *testing.T) {
	server := fleetfile.Server{Name: "vps", SSH: "vps-admin", Does: "production"}
	sched := SchedulesReport{
		Schedules: []Schedule{
			{Name: "webapps-pull-deploy", About: "webapps-pull-deploy [webapps]", On: true, Last: "Wed 2026-11-04 16:29 UTC", LastResult: "success"},
			{Name: "webapps-backup", About: "webapps-backup [webapps]", On: true, Last: "Wed 2026-11-04 16:29 UTC", LastResult: "failed"},
		},
	}
	flow := flowsServerJobs(server, sched)
	if flow.From != "vps" || flow.To != "vps" || flow.State != "failed" || flow.Detail != "failed last time: webapps-backup" {
		t.Fatalf("server jobs flow: %+v", flow)
	}
	text := textFlows(FlowsReport{SchemaVersion: "x", Device: "here", Flows: []Flow{flow}})
	if !strings.Contains(text, "\n  on vps: production\n") {
		t.Fatalf("textFlows:\n%s", text)
	}

	run := flowsRun{
		here: "homeserver",
		now:  10 * 86400,
		hub:  "homeserver",
		fleet: fleetfile.Fleet{
			ForgejoURL:   "https://git.example.org",
			ForgejoOwner: "owner",
		},
		declared: []fleetfile.Device{
			{Name: "macbox", Checkouts: []string{"~/src/tool", "windows:~/src/tool"}},
			{Name: "homeserver", Tools: []string{"lmice"}},
			{Name: "laptop", Tools: []string{"lmice", "micedale"}},
		},
		probes: map[string]flowProbe{
			"homeserver": {reached: boolPtr(true), tools: &flowToolsTimer{at: uint64Ptr(10*86400 - 3600), result: "failed"}},
			"laptop":     {reached: boolPtr(false)},
		},
		outside: map[outsideKey]bool{},
	}
	run.checkoutFlows()
	run.releaseFlows()
	if len(run.flows) != 4 || run.flows[0].ID != "checkouts:macbox" || run.flows[1].ID != "release:publish" ||
		run.flows[2].State != "failed" || run.flows[3].State != "unknown" || run.flows[3].Detail != "laptop not reached" {
		t.Fatalf("checkout/release flows: %+v", run.flows)
	}
	report := run.report(flowsDeviceEndpoints(
		[]Machine{{ID: "laptop"}},
		map[string]flowProbe{"laptop": {reached: boolPtr(false), os: "Linux"}},
		nil,
	))
	if len(report.Endpoints) != 3 || report.Endpoints[0].Name != "laptop" || report.Endpoints[0].OS != "linux" {
		t.Fatalf("endpoints: %+v", report.Endpoints)
	}
	if !strings.Contains(strings.Join(report.Notes, "\n"), "not reached, so their side is unknown: laptop") {
		t.Fatalf("notes: %v", report.Notes)
	}
}

func TestRunFlowsDataBoundaryAndEndToEnd(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	// Data boundary: local device asked over SSH is refused.
	if err := os.MkdirAll(filepath.Join(home, ".config", "linuxmice"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".config", "linuxmice", "data.toml"), []byte("data = \"local\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSH_CONNECTION", "10.0.0.1 12345 10.0.0.2 22")
	var out bytes.Buffer
	err := runFlows(cli.Options{}, &out)
	if err == nil || !strings.Contains(err.Error(), `data = "local"`) {
		t.Fatalf("expected data boundary refusal over SSH, got: %v", err)
	}

	// Remove data.toml and SSH_CONNECTION; test full run with fakes.
	_ = os.Remove(filepath.Join(home, ".config", "linuxmice", "data.toml"))
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_CLIENT", "")
	t.Setenv(linkVar, "")
	t.Setenv("LMICE_RELEASE_HOST", "hub")

	oldInv, oldProbe, oldBackups, oldSched, oldGh, oldVRemote, oldVList, oldGit :=
		readFleetInventory, flowsProbeDeviceFunc, flowsBackupsFunc, flowsSchedulesFunc, flowsGithubFunc, flowsVaultRemoteFunc, flowsVaultListFunc, flowsGitRemoteFunc
	t.Cleanup(func() {
		readFleetInventory, flowsProbeDeviceFunc, flowsBackupsFunc, flowsSchedulesFunc, flowsGithubFunc, flowsVaultRemoteFunc, flowsVaultListFunc, flowsGitRemoteFunc =
			oldInv, oldProbe, oldBackups, oldSched, oldGh, oldVRemote, oldVList, oldGit
	})
	readFleetInventory = func(string) (fleetInventory, error) {
		return fleetInventory{
			ThisDevice: "hub",
			Machines:   []listMachine{{ID: "hub", Kind: "device"}},
		}, nil
	}
	flowsProbeDeviceFunc = func(Machine, string, string) flowProbe {
		return flowProbe{reached: boolPtr(true), os: "Linux", dirs: testSet("github")}
	}
	flowsBackupsFunc = func(string, string) (flowBackupsReport, error) {
		return flowBackupsReport{Device: "hub", Status: "ok", Scheduled: true, Pulls: []flowBackupPull{
			{Name: "app", From: "vps-backup", To: "~/Backups/app", State: "ok", Copies: 3, Bytes: 5_000_000, Retention: "7d"},
		}}, nil
	}
	flowsSchedulesFunc = func(string, string) (SchedulesReport, error) { return SchedulesReport{}, nil }
	flowsGithubFunc = func(string, string) (GitHubMirrorReport, error) {
		return GitHubMirrorReport{Device: "hub", Status: "ok", Owners: []string{"example"}, TotalKiB: 100, Scheduled: true}, nil
	}
	flowsVaultRemoteFunc = func() string { return "" }
	flowsVaultListFunc = func() (vault.VaultReport, error) {
		return vault.VaultReport{}, nil
	}
	flowsGitRemoteFunc = func(string) string { return "" }

	out.Reset()
	if err := runFlows(cli.Options{JSON: true}, &out); err != nil {
		t.Fatalf("runFlows err: %v", err)
	}
	var report FlowsReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.SchemaVersion != flowsSchema || report.Device != "hub" || len(report.Flows) != 2 {
		t.Fatalf("unexpected flows report: %+v", report)
	}
}
