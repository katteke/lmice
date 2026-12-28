package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

func setupBackupsTestEnv(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LINUXMICE_AUDIT_LOG", home+"/events.jsonl")
	t.Setenv("LMICE_FLEET", home+"/no-fleet")

	oldNow := backupsNowFunc
	oldRun := backupsRunFunc
	oldSplit := backupsRunSplitFunc
	oldServers := backupsReadServersFunc
	oldSSH := backupsSSHHostFunc
	oldFleet := backupsFleetSettingsFunc
	oldDD := backupsPullDeviceDataFn
	t.Cleanup(func() {
		backupsNowFunc = oldNow
		backupsRunFunc = oldRun
		backupsRunSplitFunc = oldSplit
		backupsReadServersFunc = oldServers
		backupsSSHHostFunc = oldSSH
		backupsFleetSettingsFunc = oldFleet
		backupsPullDeviceDataFn = oldDD
	})
	backupsNowFunc = func() uint64 { return 1800000000 }
	backupsFleetSettingsFunc = func() backupsFleetInfo {
		return backupsFleetInfo{BackupPattern: "*.tar.age", UploadLimitKBps: 1000}
	}
	backupsReadServersFunc = func() ([]listServer, error) { return nil, nil }
	backupsSSHHostFunc = func(string) string { return "" }
	backupsPullDeviceDataFn = func() *BackupsPullState { return nil }
}

func samplePull() BackupPull {
	return BackupPull{
		Name:        "webapps",
		From:        "webapps-backup",
		Pattern:     "webapps-data-*.tar.gz",
		To:          "~/Backups/webapps",
		KeepDaily:   7,
		KeepWeekly:  4,
		KeepMonthly: 3,
	}
}

func TestBackupsFolderCopiesOneStat(t *testing.T) {
	setupBackupsTestEnv(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	backupsRunFunc = func(_, _, script string, _ time.Duration) (bool, string, error) {
		out, err := exec.Command("sh", "-c", script).CombinedOutput()
		return err == nil, string(out), nil
	}
	empty, ok, err := backupsFolderCopies("", "local", dir, "*")
	if err != nil || !ok || len(empty) != 0 {
		t.Fatalf("empty folder: %v %v %v", empty, ok, err)
	}
	_ = os.WriteFile(filepath.Join(dir, "a 1.tar.age"), []byte("12345"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "b.tar.age"), []byte("1"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "b.tar.age.sha256"), []byte("x"), 0o644)
	copies, ok, err := backupsFolderCopies("", "local", dir, "*")
	if err != nil || !ok || len(copies) != 2 {
		t.Fatalf("copies: %+v %v %v", copies, ok, err)
	}
	sort.Slice(copies, func(i, j int) bool { return copies[i].Name < copies[j].Name })
	if copies[0].Name != "a 1.tar.age" || copies[0].Bytes != 5 || copies[1].Name != "b.tar.age" || copies[1].Bytes != 1 {
		t.Fatalf("copies mismatch: %+v", copies)
	}
	missing, ok, err := backupsFolderCopies("", "local", filepath.Join(dir, "none"), "*")
	if err != nil || ok || len(missing) != 0 {
		t.Fatalf("missing folder: %v %v %v", missing, ok, err)
	}
}

func TestBackupsStalenessAndValidation(t *testing.T) {
	setupBackupsTestEnv(t)
	now := backupsNowFunc()
	atHours := func(h uint64) []backupCopy {
		return []backupCopy{{Name: "x-20261210T000000Z.tar.age", Bytes: 1, Mtime: now - h*3600}}
	}
	p := samplePull()
	if st := backupsStateOf(p, atHours(54)); st.State != "ok" {
		t.Errorf("54h should be ok, got %s", st.State)
	}
	if st := backupsStateOf(p, atHours(56)); st.State != "stale" {
		t.Errorf("56h should be stale, got %s", st.State)
	}
	h30 := uint64(30)
	daily := p
	daily.StaleAfterHours = &h30
	if st := backupsStateOf(daily, atHours(31)); st.State != "stale" || !strings.Contains(st.Detail, "30 hours") {
		t.Errorf("31h daily: %+v", st)
	}
	if st := backupsStateOf(daily, atHours(29)); st.State != "ok" {
		t.Errorf("29h daily: %+v", st)
	}
	zero := uint64(0)
	never := p
	never.StaleAfterHours = &zero
	if st := backupsStateOf(never, atHours(900)); st.State != "ok" {
		t.Errorf("0h never stale: %+v", st)
	}
	d3 := uint64(3)
	both := p
	both.StaleAfterDays = &d3
	both.StaleAfterHours = &h30
	if err := backupsValidatePull(both); err == nil {
		t.Error("setting both stale_after_days and stale_after_hours should fail")
	}
	for _, bad := range []BackupPull{
		func() BackupPull { x := p; x.To = "/etc"; return x }(),
		func() BackupPull { x := p; x.Pattern = "../*"; return x }(),
		func() BackupPull { x := p; x.From = "host; rm"; return x }(),
	} {
		if err := backupsValidatePull(bad); err == nil {
			t.Errorf("expected invalid pull: %+v", bad)
		}
	}
}

func TestBackupsRetentionDailyWeeklyMonthly(t *testing.T) {
	daysInMonth := [12]int{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	var names []string
	y, m, d := 2026, 10, 15
	for offset := 0; offset < 90; offset++ {
		if backupsCivilDays(y, m, d) != backupsCivilDays(2026, 10, 15)-int64(offset) {
			t.Fatalf("civil days mismatch at offset %d", offset)
		}
		names = append(names, fmt.Sprintf("webapps-data-%04d%02d%02dT050000Z.tar.gz", y, m, d))
		if d > 1 {
			d--
		} else {
			if m == 1 {
				m = 12
				y--
			} else {
				m--
			}
			d = daysInMonth[m-1]
		}
	}
	kept := backupsKeep(names, samplePull())
	if len(kept) < 7 || len(kept) > 14 {
		t.Fatalf("unexpected kept count %d", len(kept))
	}
	if !kept["webapps-data-20261015T050000Z.tar.gz"] || !kept["webapps-data-20261009T050000Z.tar.gz"] {
		t.Fatalf("missing recent dailies: %v", kept)
	}
	hasAug, hasJul := false, false
	for k := range kept {
		if strings.Contains(k, "202608") {
			hasAug = true
		}
		if strings.Contains(k, "202607") {
			hasJul = true
		}
	}
	if !hasAug || hasJul {
		t.Fatalf("monthlies: hasAug=%v hasJul=%v", hasAug, hasJul)
	}
}

func TestBackupsFleetCopyAndDeviceDataAndOutgoing(t *testing.T) {
	setupBackupsTestEnv(t)
	now := backupsNowFunc()
	info := backupsFleetInfo{Backups: "~/Backups/server-nightly", BackupPattern: "nightly-*.tar.age"}
	fresh := []backupCopy{{Name: "nightly-20261116T024023Z.tar.age", Bytes: 10, Mtime: now - 3600}}
	st := backupsFleetCopyState("laptop", info, "server", fresh)
	if st.Name != "server-nightly" || st.State != "ok" || !st.OwnJob || !strings.Contains(st.Detail, "laptop's own job") {
		t.Fatalf("fleet copy fresh: %+v", st)
	}
	old := []backupCopy{{Name: "nightly-20261101T024023Z.tar.age", Bytes: 10, Mtime: now - 9*86400}}
	st = backupsFleetCopyState("laptop", info, "server", old)
	if st.State != "stale" || !strings.Contains(st.Detail, "while laptop is off that is expected") {
		t.Fatalf("fleet copy old: %+v", st)
	}
	if backupsFleetCopy("", "server", info, "server", nil) != nil {
		t.Error("release host should not report fleet copy")
	}

	rows := backupsDeviceDataRows("copy=box/box-20261206-120000-home.tar.gz.age|2048|1\ncopy=box/box-20261206-120000-root.tar.gz.age|1024|1\ncopy=other/other-20261101-000000-home.tar.gz.age|10|1\nnoise\n")
	if len(rows) != 2 || rows[0].Name != "device-data-box" || rows[0].Copies != 2 || rows[0].Bytes != 3072 || rows[0].State != "ok" {
		t.Fatalf("device data rows: %+v", rows)
	}

	from, pat, ok := backupsParseOutgoing("from = \"/var/backups/outgoing\"\npattern = \"critical-*.tar.age\"\nmark = \"/media/x\"\n")
	if !ok || from != "/var/backups/outgoing" || pat != "critical-*.tar.age" {
		t.Fatalf("outgoing: %q %q %v", from, pat, ok)
	}
	if _, _, ok := backupsParseOutgoing("from = \"/x\"\n"); ok {
		t.Error("missing pattern should fail")
	}
}

func TestBackupsRecipientsHeaderOnly(t *testing.T) {
	dir := t.TempDir()
	two := append([]byte("age-encryption.org/v1\n-> X25519 AAAA\nxx\n-> X25519 BBBB\nyy\n--- sig\n"), []byte("-> X25519 not-a-stanza\n\x00\x01binary")...)
	_ = os.WriteFile(filepath.Join(dir, "two.tar.age"), two, 0o644)
	_ = os.WriteFile(filepath.Join(dir, "open.tar.age"), []byte("age-encryption.org/v1\n-> X25519 A\n"), 0o644)
	count := func(name string) *int {
		out, err := exec.Command("sh", "-c", backupsRecipientsScript(dir, name)).Output()
		if err != nil {
			t.Fatal(err)
		}
		return backupsParseRecipients(string(out))
	}
	if got := count("two.tar.age"); got == nil || *got != 2 {
		t.Fatalf("two.tar.age: %v", got)
	}
	if got := count("open.tar.age"); got != nil {
		t.Fatalf("open.tar.age: %v", got)
	}
}

func TestBackupsReachesServerByNameAndDryRunScheduleJSON(t *testing.T) {
	setupBackupsTestEnv(t)
	backupsReadServersFunc = func() ([]listServer, error) {
		return []listServer{{Name: "vps1", SSH: "vps1-alias"}}, nil
	}
	localToml := "[[pull]]\nname = \"web\"\nfrom = \"vps1-alias\"\npattern = \"web-*.tar.gz\"\nto = \"~/Backups/web\"\n\n[[pull]]\nname = \"other\"\nfrom = \"other-alias\"\npattern = \"o-*.tar.gz\"\nto = \"~/Backups/o\"\n"
	backupsRunFunc = func(_, device, script string, _ time.Duration) (bool, string, error) {
		if strings.Contains(script, "LMICE_BACKUPS") && strings.Contains(script, "backups.toml") {
			if device == "vps1" {
				return true, "", nil
			}
			return true, "LMICE_BACKUPS\n" + localToml, nil
		}
		if strings.Contains(script, "is-enabled") {
			return true, "scheduled=1\n", nil
		}
		return true, "", nil
	}
	backupsRunSplitFunc = func(_, _, _ string, _ time.Duration) (bool, string, string, error) {
		return true, "", "", nil
	}

	var out bytes.Buffer
	if err := runBackups(cli.Options{Devices: []string{"vps1"}, JSON: true}, &out); err != nil {
		t.Fatal(err)
	}
	var report BackupsReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out.String())
	}
	if report.Status != "ok" || len(report.Pulls) != 1 || report.Pulls[0].Name != "web" || !strings.Contains(report.Detail, "vps1 pulls nothing itself") {
		t.Fatalf("server report: %+v", report)
	}

	// `lmice backups schedule off -n -o json` writes linuxmice.plan.v1 via run()
	out.Reset()
	if err := run([]string{"backups", "schedule", "off", "-n", "-o", "json"}, &out); err != nil && !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("schedule off -n -o json: %v", err)
	}
	var plan map[string]any
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatalf("plan JSON: %v\n%s", err, out.String())
	}
	if plan["schema_version"] != "linuxmice.plan.v1" || plan["dry_run"] != true || plan["executed"] != false || plan["plan"] != "Stop the daily backup pulls" {
		t.Fatalf("plan: %+v", plan)
	}
}

func TestBackupsPullRefusesLocalDeviceAddress(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	fleetDir := filepath.Join(home, "fleet")
	if err := os.MkdirAll(fleetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fleetDir, "test.toml"), []byte("[fleet]\nname = \"test\"\n\n[[device]]\nname = \"laptop\"\nssh = \"alex@laptop.tail.example\"\ndata = \"local\"\n\n[[device]]\nname = \"sparebox\"\nssh = \"sam@sparebox\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LMICE_FLEET", fleetDir)
	fleetCfg := filepath.Join(home, "fleet.toml")
	if err := os.WriteFile(fleetCfg, []byte("schema_version = 1\n\n[[devices]]\nid = \"laptop\"\ntarget = \"alex@laptop.tail.example\"\n\n[[devices]]\nid = \"sparebox\"\ntarget = \"sam@sparebox\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"laptop", "backup@laptop", "backup@laptop.tail.example"} {
		if got := backupsAddressRefusal(fleetCfg, addr); !strings.Contains(got, "laptop keeps its data on it") {
			t.Errorf("%q: expected refusal, got %q", addr, got)
		}
	}
	for _, addr := range []string{"sparebox", "vps-backup"} {
		if got := backupsAddressRefusal(fleetCfg, addr); got != "" {
			t.Errorf("%q: unexpected refusal %q", addr, got)
		}
	}
}
