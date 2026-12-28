package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/vault"
)

// Ported from crates/lmice/src/features/attention.rs: an installed tool whose
// health command fails is a warning, not info.
func TestAnUnhealthyIntegrationIsAWarning(t *testing.T) {
	var report attIntegrationsReport
	srcDecode(t, `{"schema_version":"x","device":"box1","settings":"","integrations":[
		{"id":"desk","display_name":"Desk","state":"unhealthy","binary":null,"configured":true,"detail":"image: not built yet","purpose":"","hint":"run desk health"},
		{"id":"other","display_name":"Other","state":"active","binary":null,"configured":true,"detail":"answers","purpose":"","hint":""}]}`, &report)
	items, source := attentionIntegrationItemsOf(report)
	if len(items) != 1 {
		t.Fatalf("got %d items: %+v", len(items), items)
	}
	if items[0].Severity != "warn" || !strings.Contains(items[0].Title, "Desk is installed but does not work") {
		t.Fatalf("%+v", items[0])
	}
	if !strings.Contains(source.Detail, "1 not working") {
		t.Fatalf("%+v", source)
	}
}

// Handed-over work found outside the paths: one item per device, every
// handover's hits on it together, each path once; a clean or offline device none.
func TestAHandoverFindHitIsOneItemPerDevice(t *testing.T) {
	dev := func(name, status string, hits ...string) attHandoverFindDevice {
		found := make([]attHandoverFound, 0, len(hits))
		for _, p := range hits {
			found = append(found, attHandoverFound{Kind: "name", Path: p})
		}
		return attHandoverFindDevice{Device: name, Status: status, Found: found}
	}
	report := attHandoverFindReport{
		Handovers: []attHandoverFindHandover{
			{
				Name:    "first",
				Markers: []string{"zorblat"},
				Devices: []attHandoverFindDevice{
					dev("box", "found", "~/a.tar"),
					dev("desk", "clean"),
					dev("far", "offline"),
				},
			},
			// A round with the same markers finds ~/a.tar again: counted once.
			{
				Name:    "second",
				Markers: []string{"zorblat"},
				Devices: []attHandoverFindDevice{
					dev("box", "found", "/opt/zorblat", "~/a.tar"),
				},
			},
		},
	}
	items := attentionHandoverReportItems(report)
	if len(items) != 1 {
		t.Fatalf("%+v", items)
	}
	if items[0].ID != "handover:box:found" {
		t.Fatalf("%+v", items[0])
	}
	if !strings.Contains(items[0].Title, "2 thing(s) of handover first, second") {
		t.Fatalf("%+v", items[0])
	}
	if !strings.Contains(items[0].Fix, "lmice handover find second -d box") {
		t.Fatalf("%+v", items[0])
	}
	if strings.Count(items[0].Detail, "~/a.tar") != 1 {
		t.Fatalf("%+v", items[0])
	}
}

// Attention reads lmice deps as its own source once a run: its CVE items
// never ask deps again, and still carry the advisory's findings.
func TestAttentionsCVEItemsDoNotAskLmiceDeps(t *testing.T) {
	var withDepsGiven []bool
	fakeCheck := func(_ string, ids []string, withDeps bool) (attCVEReport, error) {
		withDepsGiven = append(withDepsGiven, withDeps)
		advs := make([]attCVEAdvisory, 0, len(ids))
		for _, id := range ids {
			advs = append(advs, attCVEAdvisory{
				ID:     id,
				Status: "ok",
				Detail: "1 can update",
				Findings: []attCVEFinding{{
					Device:   "server1",
					Code:     "update",
					Severity: "warn",
					Text:     id + ": Ubuntu shipped a fix",
					Fix:      "lmice servers update -d server1",
				}},
			})
		}
		return attCVEReport{Advisories: advs}, nil
	}
	items, sources := attentionCVEWith(fakeCheck, "", []string{"CVE-2026-111497", "CVE-2026-98432"})
	if !reflect.DeepEqual(withDepsGiven, []bool{false}) {
		t.Fatalf("withDepsGiven=%v", withDepsGiven)
	}
	if len(items) != 2 || items[0].Severity != "warn" || items[0].Fix != "lmice servers update -d server1" {
		t.Fatalf("%+v", items)
	}
	if len(sources) != 1 || sources[0].Status != "ok" {
		t.Fatalf("%+v", sources)
	}
}

// The USB copy's reminder comes from `lmice backups`' usb with its Backups
// page; no usb (not set up) says nothing.
func TestTheUSBCopyReminderOpensTheBackupsPage(t *testing.T) {
	if items, sources := attentionUSBItems(nil); len(items) != 0 || len(sources) != 0 {
		t.Fatalf("%+v %+v", items, sources)
	}
	usb := json.RawMessage(`{
		"schema_version": "linuxmice.backups-usb.v1",
		"detail": "no copy on a USB drive yet; the marked drive is not plugged in",
		"reminders": [{"code": "usb-copy", "subject": "homeserver", "title": "Copy the backup to the USB drive",
			"detail": "No copy of the nightly backup was ever made on a USB drive.",
			"fix": "lmice GUI, Backups page, Copy to USB now…; or in a terminal: lmice backups usb -y",
			"page": "backups", "page_name": "Backups", "section": "usb"}]
	}`)
	items, sources := attentionUSBItems(usb)
	if len(items) != 1 {
		t.Fatalf("%+v", items)
	}
	r := items[0]
	if r.ID != "usb backup:homeserver:usb-copy" || r.Kind != attentionReminder || r.Severity != "info" || r.Title != "Copy the backup to the USB drive" {
		t.Fatalf("%+v", r)
	}
	if r.Action == nil || r.Action.ID != "backups/usb" || r.Action.Label != "Open Backups" {
		t.Fatalf("%+v", r.Action)
	}
	older := json.RawMessage(`{
		"detail": "x",
		"reminders": [{"code": "usb-copy", "subject": "homeserver", "title": "Copy", "detail": "d", "fix": "f", "page": "backups", "page_name": "Backups"}]
	}`)
	plain, _ := attentionUSBItems(older)
	if len(plain) != 1 || plain[0].Action == nil || plain[0].Action.ID != "backups" {
		t.Fatalf("%+v", plain)
	}
	if len(sources) != 1 || sources[0].Detail != "no copy on a USB drive yet; the marked drive is not plugged in" {
		t.Fatalf("%+v", sources)
	}
}

// A missing instructions file in the notes is copied by lmice config notes;
// one elsewhere is named.
func TestAMissingInstructionsFileNamesHowItGetsThere(t *testing.T) {
	notes := attentionInstructionsMissingFix("~/.config/linuxmice/notes/agents/AGENTS.md", "box1")
	if !strings.HasPrefix(notes, "lmice config notes -d box1 -y") || !strings.HasSuffix(notes, "lmice skills install --all --replace --device box1") || strings.Contains(notes, "clone") {
		t.Fatalf("%q", notes)
	}
	other := attentionInstructionsMissingFix("~/rules/AGENTS.md", "box1")
	if !strings.HasPrefix(other, "put ~/rules/AGENTS.md on box1") || strings.Contains(other, "clone") {
		t.Fatalf("%q", other)
	}
}

// Every timeout given to a check in attentionsources_fleet.go fits inside
// attentionCheckLimit (10 min), which itself fits inside attentionRunLimit
// (15 min) with two minutes to spare.
func TestEveryCheckEndsInsideTheRunsTime(t *testing.T) {
	if attentionCheckLimit+2*time.Minute > attentionRunLimit {
		t.Fatalf("check limit %v + 2m > run limit %v", attentionCheckLimit, attentionRunLimit)
	}
	if attentionHandoverLimit > attentionCheckLimit {
		t.Fatalf("handover limit %v > check limit %v", attentionHandoverLimit, attentionCheckLimit)
	}
	raw, err := os.ReadFile("attentionsources_fleet.go")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(\d+)\s*\*\s*time\.Second`)
	seen := 0
	for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
		secs, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatal(err)
		}
		if time.Duration(secs)*time.Second > attentionCheckLimit {
			t.Errorf("timeout %ds exceeds attentionCheckLimit (%v)", secs, attentionCheckLimit)
		}
		seen++
	}
	if seen < 5 {
		t.Fatalf("expected at least 5 timeouts in attentionsources_fleet.go, found %d", seen)
	}
	if !strings.Contains(string(raw), "min(attentionHandoverLimit, attentionRunLeft())") {
		t.Fatal("handover budget must be bounded by attentionRunLeft()")
	}
}

// lmice's own network: only this device's own link is judged; a laptop or a
// phone that comes and goes is not.
func TestAStaleLinkOnLmicesOwnNetworkIsAWarningForThisDeviceOnly(t *testing.T) {
	u64 := func(v uint64) *uint64 { return &v }
	report := func(this string, seen *uint64) attNetReport {
		return attNetReport{
			Hub:        "hub",
			Endpoint:   "192.0.2.1:51820",
			ThisDevice: this,
			Members: []attNetMember{
				{Name: "homeserver", SeenSecondsAgo: seen},
				{Name: "iphone", SeenSecondsAgo: nil},
			},
		}
	}
	if got := attentionNetReportItems(report("homeserver", u64(90))); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	stale := attentionNetReportItems(report("homeserver", u64(3600)))
	if len(stale) != 1 || stale[0].ID != "net:homeserver:link-down" || !strings.Contains(stale[0].Title, "last handshake 60 min ago") || !strings.Contains(stale[0].Detail, "when Tailscale is down") {
		t.Fatalf("%+v", stale)
	}
	never := attentionNetReportItems(report("homeserver", nil))
	if len(never) != 1 || !strings.Contains(never[0].Title, "no handshake since the hub started") {
		t.Fatalf("%+v", never)
	}
	if got := attentionNetReportItems(report("macbox", nil)); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestDeployCheckAsksGithubOnlyAfterAPushOrOnceADay(t *testing.T) {
	head := strings.Repeat("a", 40)
	done := attDeployAnswer{
		Head:       head,
		Status:     "completed",
		Conclusion: "success",
		AskedAt:    1_000_000,
	}
	if attentionDeployNeedsAsking(&done, head, 1_000_000+1800) {
		t.Fatal("should not re-ask when nothing pushed")
	}
	if !attentionDeployNeedsAsking(&done, strings.Repeat("b", 40), 1_000_000+1800) {
		t.Fatal("should ask on newer push")
	}
	running := done
	running.Status = "in_progress"
	if !attentionDeployNeedsAsking(&running, head, 1_000_000+1800) {
		t.Fatal("should ask while in progress")
	}
	if !attentionDeployNeedsAsking(nil, head, 1_000_000) {
		t.Fatal("should ask with no saved answer")
	}
	if !attentionDeployNeedsAsking(&done, "", 1_000_000+1800) {
		t.Fatal("should ask with unreadable checkout")
	}
	if !attentionDeployNeedsAsking(&done, head, 1_000_000+attentionDeployReask) {
		t.Fatal("should ask after 24h")
	}
	deploy := attDeploy{Repo: "o/r", Workflow: "ci.yml"}
	failed := done
	failed.Conclusion = "failure"
	if attentionDeployFailedItem(deploy, failed) == nil {
		t.Fatal("failed run should produce an item")
	}
	if attentionDeployFailedItem(deploy, done) != nil {
		t.Fatal("success should produce no item")
	}
	runningNoConclusion := running
	runningNoConclusion.Conclusion = ""
	if attentionDeployFailedItem(deploy, runningNoConclusion) != nil {
		t.Fatal("running without conclusion should produce no item")
	}
}

func TestAttentionSettingsStrictParsing(t *testing.T) {
	s, err := attentionParseSettings(
		"notify = \"http://100.64.0.10:2586/fleet\"\n[[server]]\nname = \"vps\"\nssh = \"web-vps\"\n[[deploy]]\nrepo = \"owner/webapps\"\nworkflow = \"deploy-production.yml\"\n",
		"attention.toml",
	)
	if err != nil || len(s.Server) != 1 || s.Deploy[0].Repo != "owner/webapps" {
		t.Fatalf("%v %+v", err, s)
	}
	if _, err := attentionParseSettings("[[server]]\nname = \"x\"\nssh = \"x\"\nextra = 1\n", "attention.toml"); err == nil {
		t.Fatal("expected unknown field error on server")
	}
	off, err := attentionParseSettings("emergency_clean = false\n", "attention.toml")
	if err != nil || off.EmergencyClean == nil || *off.EmergencyClean {
		t.Fatalf("%v %+v", err, off)
	}
	text := "[[server]]\nname = \"vps\"\nssh = \"vps-admin\"\ndoes = \"production\"\n[[server.owner]]\nproject = \"webapps\"\nprefix = [\"webapps\", \"/srv/webapps\"]\ndocs = \"deploy/infrastructure.md\"\n"
	withOwner, err := attentionParseSettings(text, "attention.toml")
	if err != nil || withOwner.Server[0].Does != "production" || withOwner.Server[0].Owner[0].Project != "webapps" || !reflect.DeepEqual(withOwner.Server[0].Owner[0].Prefix, []string{"webapps", "/srv/webapps"}) {
		t.Fatalf("%v %+v", err, withOwner)
	}
	if _, err := attentionParseSettings("[[server]]\nname = \"x\"\nssh = \"x\"\n[[server.owner]]\nproject = \"p\"\nprefixes = [\"p\"]\n", "attention.toml"); err == nil {
		t.Fatal("expected unknown field error on server.owner")
	}
}

// What only waits on a device that is off by choice is information: a
// conversation copy with it, and the backups' readability while the key's
// holder is off; with both ends on it warns.
func TestWhatWaitsOnADeviceThatIsOffIsInformation(t *testing.T) {
	away := map[string]string{
		"mac": "mac is offline (Tailscale; last seen 2026-11-15)",
	}
	gap := func(from, to string) attBehind {
		return attBehind{From: from, To: to, Days: 4, Detail: "unreachable"}
	}
	withMac := attentionBehindItem(gap("server", "mac"), away)
	if withMac.Severity != "info" || !strings.HasPrefix(withMac.Detail, "mac is offline (Tailscale; last seen 2026-11-15): the nightly copy") {
		t.Fatalf("%+v", withMac)
	}
	if got := attentionBehindItem(gap("server", "pc"), away); got.Severity != "warn" {
		t.Fatalf("%+v", got)
	}
	stale := attentionVerifyStaleItem(9*86400, "mac", away, "fix")
	if stale.Severity != "info" || stale.Title != "backups last proven readable 9 days ago" || !strings.Contains(stale.Detail, "holds the backup key") {
		t.Fatalf("%+v", stale)
	}
	on := attentionVerifyStaleItem(9*86400, "mac", map[string]string{}, "fix")
	if on.Severity != "warn" || on.Detail != "" {
		t.Fatalf("%+v", on)
	}
}

func TestGuardRemindersAreOneWarningPerRepositoryAndSayWhere(t *testing.T) {
	sp := func(s string) *string { return &s }
	report := attGuardScanReport{
		Device:       "sparebox",
		Since:        "7 days ago",
		Repositories: 3,
		Commits:      4,
		Findings: []attGuardPushedFinding{{
			Repository: "/r/app",
			Commit:     "abc",
			Place:      "README:3",
			Found:      "s…@example.com",
		}},
		WrongRemotes: []attGuardGuardedRepo{
			{Path: "/r/stage", PushURL: sp("github.com/x/stage")},
			{Path: "/r/stage", PushURL: sp("gitlab.com/x/stage")},
		},
		RulesFile: sp("/f/repos.toml"),
		Reminders: []attGuardRepoReminders{
			{
				Repository: "/r/app",
				Reminders: []attGuardReminder{
					{Kind: "dirty", Text: "2 file(s) changed and not committed", Fix: "commit"},
					{Kind: "branch", Text: "branch x not merged", Fix: "merge"},
					{Kind: "pull-requests-unknown", Text: "open pull requests unknown (gh)", Fix: "gh auth login"},
				},
			},
			{
				Repository: "/r/lib",
				Reminders: []attGuardReminder{
					{Kind: "pull-requests-unknown", Text: "open pull requests unknown (gh)", Fix: "gh auth login"},
				},
			},
		},
	}
	items := attentionGuardDeviceItems("homeserver", report)
	var ids []string
	for _, it := range items {
		ids = append(ids, it.ID)
	}
	wantIDs := []string{
		"guard:sparebox:/r/stage:remote",
		"guard:sparebox:leaked",
		"hygiene:sparebox:/r/app:dishes",
		"hygiene:sparebox:pull-requests-unknown",
	}
	if !reflect.DeepEqual(ids, wantIDs) {
		t.Fatalf("got %q, want %q", ids, wantIDs)
	}
	if !strings.Contains(items[0].Detail, "github.com/x/stage, gitlab.com/x/stage") || !strings.HasPrefix(items[0].Fix, "on sparebox: ") || !strings.Contains(items[0].Fix, "/f/repos.toml") {
		t.Fatalf("%+v", items[0])
	}
	if items[1].Severity != "critical" || !strings.HasSuffix(items[1].Fix, "--device sparebox") {
		t.Fatalf("%+v", items[1])
	}
	if items[2].Severity != "warn" || items[2].Title != "sparebox: app: 2 file(s) changed and not committed and 1 more" || items[2].Fix != "on sparebox: commit; merge" {
		t.Fatalf("%+v", items[2])
	}
	if items[3].Severity != "warn" {
		t.Fatalf("%+v", items[3])
	}
	// On this device itself, the fix is the command alone.
	here := attentionGuardDeviceItems("sparebox", report)
	if here[2].Fix != "commit; merge" {
		t.Fatalf("%+v", here[2])
	}
	// Unknown remotes must not collapse unrelated checkouts.
	copyFinding := report.Findings[0]
	copyFinding.Repository = "/r/other"
	report.Findings = append(report.Findings, copyFinding)
	if !strings.Contains(attentionGuardDeviceItems("homeserver", report)[1].Title, "2 distinct") {
		t.Fatalf("%+v", attentionGuardDeviceItems("homeserver", report)[1])
	}
	for i := range report.Findings {
		report.Findings[i].Remote = sp("origin-one")
	}
	copyFinding.Remote = sp("origin-two")
	report.Findings = append(report.Findings, copyFinding)
	copyFinding.Place = "README:4"
	report.Findings = append(report.Findings, copyFinding)
	leaked := attentionGuardDeviceItems("homeserver", report)[1]
	if !strings.Contains(leaked.Title, "3 distinct locations, 4 scan matches") || strings.Count(leaked.Detail, "README:3") != 2 || !strings.Contains(leaked.Detail, "README:4") {
		t.Fatalf("%+v", leaked)
	}
}

// A server that does not answer is tried once more before it is the critical
// "unreachable" item.
func TestAServerIsUnreachableOnlyWhenTheSecondTryFailsToo(t *testing.T) {
	srv := fleetfile.Server{Name: "server1", SSH: "server1"}
	run := func(answers ...string) ([]AttentionItem, AttentionSource) {
		idx := 0
		return attentionServerItemsProbed(srv, func(fleetfile.Server) ServerState {
			if idx >= len(answers) {
				t.Fatal("a third try")
			}
			st := answers[idx]
			idx++
			detail := "timed out"
			if st == "ok" {
				detail = "disk 10%"
			}
			return ServerState{Name: "server1", SSH: "server1", Status: st, Detail: detail, DiskPercent: 10, Kernel: "k"}
		}, 0)
	}
	items, src := run("unreachable", "ok")
	if len(items) != 0 || src.Status != "ok" || src.Detail != "disk 10% (answered at the second try; the first: timed out)" {
		t.Fatalf("%+v %+v", items, src)
	}
	items, src = run("unreachable", "unreachable")
	if len(items) != 1 || items[0].ID != "server:server1:unreachable" || items[0].Severity != "critical" || src.Status != "error" {
		t.Fatalf("%+v %+v", items, src)
	}
	items, src = run("ok")
	if len(items) != 0 || src.Detail != "disk 10%" {
		t.Fatalf("%+v %+v", items, src)
	}
}

// A certificate another account serves on this machine is raised 14 days
// before it ends, critical 3 days before; one far off, unreadable or missing
// says nothing.
func TestACertificateServedByAnotherAccountIsWatched(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed")
	}
	dir := t.TempDir()
	makeCert := func(days string) string {
		key := filepath.Join(dir, days+".key")
		crt := filepath.Join(dir, days+".crt")
		cmd := exec.Command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
			"-nodes", "-subj", "/CN=head", "-days", days, "-keyout", key, "-out", crt)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl: %v: %s", err, out)
		}
		return crt
	}
	near := attentionServedCertificateItem(makeCert("1"))
	if near == nil || near.Severity != "critical" || near.ID != "https:"+platform.DeviceName("")+":certificate" || !strings.Contains(near.Fix, "sudo -v, then lmice https apply -y") {
		t.Fatalf("%+v", near)
	}
	warn := attentionServedCertificateItem(makeCert("10"))
	if warn == nil || warn.Severity != "warn" {
		t.Fatalf("%+v", warn)
	}
	if far := attentionServedCertificateItem(makeCert("90")); far != nil {
		t.Fatalf("%+v", far)
	}
	junk := filepath.Join(dir, "junk.crt")
	os.WriteFile(junk, []byte("not a certificate"), 0o644)
	if attentionServedCertificateItem(junk) != nil {
		t.Fatal("junk cert should return nil")
	}
	if attentionServedCertificateItem(filepath.Join(dir, "missing.crt")) != nil {
		t.Fatal("missing cert should return nil")
	}
}

// Vault reminders: open uses requests and a plain personal vault key.
func TestAttentionVaultReminders(t *testing.T) {
	oldReq, oldNames, oldPlain, oldOrg := attentionVaultLoadRequests, attentionVaultNames, attentionVaultHasPlainKey, attentionVaultOrg
	t.Cleanup(func() {
		attentionVaultLoadRequests, attentionVaultNames, attentionVaultHasPlainKey, attentionVaultOrg = oldReq, oldNames, oldPlain, oldOrg
	})
	attentionVaultLoadRequests = func() []vault.Request {
		return []vault.Request{
			{ID: "req1", Secret: "work/api", Purpose: "allow http.", Via: "codex", Kind: vault.UsesRequest},
			{ID: "req2", Secret: "work/other", Purpose: "read", Via: "codex", Kind: ""},
		}
	}
	attentionVaultNames = func() []string { return []string{"personal", "business"} }
	attentionVaultHasPlainKey = func(v string) bool { return v == "personal" }
	attentionVaultOrg = func() string { return "business" }

	items, sources := attentionVault()
	if len(sources) != 0 || len(items) != 2 {
		t.Fatalf("%+v %+v", items, sources)
	}
	if items[0].ID != "vault:work/api:uses-request-req1" || items[0].Kind != attentionReminder || items[0].Severity != "info" {
		t.Fatalf("%+v", items[0])
	}
	if items[1].ID != "vault:personal:vault-key-plain" || items[1].Kind != attentionReminder || !strings.Contains(items[1].Detail, "business") {
		t.Fatalf("%+v", items[1])
	}
}

// Data boundary marks: local non-Windows devices without their own data.toml
// emit data:DEVICE:mark-missing.
func TestAttentionDataBoundaryMarkMissing(t *testing.T) {
	dir := t.TempDir()
	setTestHome(t, dir)
	fleetDir := filepath.Join(dir, "fleet")
	os.MkdirAll(fleetDir, 0o755)
	os.WriteFile(filepath.Join(fleetDir, "home.toml"), []byte("[fleet]\nname = \"home\"\n[[device]]\nname = \"alpha\"\n[[device]]\nname = \"beta\"\ndata = \"local\"\n[[device]]\nname = \"gamma\"\ndata = \"local\"\nos = \"windows\"\n"), 0o644)
	t.Setenv("LMICE_FLEET", fleetDir)

	old := attentionDataCarried
	t.Cleanup(func() { attentionDataCarried = old })
	attentionDataCarried = func(_ string, device string) (bool, bool) {
		if device == "beta" {
			return false, true
		}
		return true, true
	}
	items, sources := attentionData("")
	if len(items) != 1 || items[0].ID != "data:beta:mark-missing" || items[0].Severity != "warn" {
		t.Fatalf("%+v", items)
	}
	if len(sources) != 1 || sources[0].Name != "data boundary" || sources[0].Detail != "0 of 1 device(s) whose data stays on them carry their own mark" {
		t.Fatalf("%+v", sources)
	}
}

// Org policies and change log chain verification.
func TestAttentionOrgAndChanges(t *testing.T) {
	srcAnswer(t, map[string]string{
		"org": `{
			"status": "warn",
			"detail": "1 policy failure",
			"devices": [{"name": "box1", "checks": [
				{"policy": "tailnet-lock", "state": "fail", "detail": "off", "fix": "init"},
				{"policy": "firewall", "state": "fail", "detail": "ufw off", "fix": "ufw enable", "fixable": true}
			]}],
			"access": {"unknown": ["stranger@example.com"], "denied_24h": 6}
		}`,
		"changes": `{"devices": [{"device": "box1", "status": "broken", "detail": "line 3 altered"}]}`,
	})
	items, sources := attentionOrg("", true)
	var ids []string
	for _, it := range items {
		ids = append(ids, it.ID)
	}
	want := []string{"org:box1:firewall", "org:identity:unknown-stranger@example.com", "org:identity:denied", "changes:box1:chain-broken"}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("got %q, want %q", ids, want)
	}
	if items[0].Action == nil || items[0].Action.Kind != "org-fix" || items[0].Action.ID != "firewall" {
		t.Fatalf("%+v", items[0])
	}
	if items[3].Severity != "critical" {
		t.Fatalf("%+v", items[3])
	}
	if len(sources) != 1 || sources[0].Name != "organization policies" || sources[0].Status != "ok" {
		t.Fatalf("%+v", sources)
	}
}
