package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// gitdcy's rules scan (gitdcy.response.v1): one checkout with reminders,
// one with a remote its rule forbids, one whose pushed commits hold personal
// data (masked by gitdcy), one host whose fetches are refused.
const hygieneAnswer = `{"schema_version":"gitdcy.response.v1","component":"example.gitdcy","operation":"rules scan","outcome":"success","data":{
"rules_file":"/f/repos.toml","rules_file_found":true,"since":"2026-11-30","hygiene":{"branch_days":3},"pull_requests":"unknown",
"fetch_refused":[{"host":"git.example.org","at":1765000000,"error":"could not read Username","since":1764900000,"checkouts":2}],
"checkouts":[
{"path":"~/dev/app","state":"ok","repository":"~/dev/app","forbidden":[],"pushed_findings":[],"hygiene":{"changed":3,"behind":0,"unpushed":2,"unpushed_before_today":2,"reminders":[
 {"kind":"dirty","text":"3 file(s) changed and not committed","fix":"commit or stash them (git -C ~/dev/app status)"},
 {"kind":"unpushed","text":"2 commit(s) on no remote from before today","fix":"push them (git -C ~/dev/app log --branches --not --remotes --oneline lists them)"},
 {"kind":"branch","text":"branch a not merged into main for 4 day(s) (1 commit(s))","fix":"merge it, or delete it when it was merged another way (git -C ~/dev/app branch -d a)"},
 {"kind":"branch","text":"branch b not merged into main for 5 day(s) (2 commit(s))","fix":"merge it, or delete it when it was merged another way (git -C ~/dev/app branch -d b)"},
 {"kind":"pull-requests-unknown","text":"open pull requests unknown (gh is not signed in)","fix":"gh auth login, then ask again"}]}},
{"path":"~/dev/stage","state":"ok","repository":"~/dev/stage","forbidden":[{"name":"origin","url":"github.com/u/stage","allowed":false}],"pushed_findings":[],"hygiene":{"reminders":[]}},
{"path":"~/dev/site","state":"ok","repository":"~/dev/site","forbidden":[],"pushed_findings":[{"commit":"abc1234","place":"a.md:3","kind":"consumer-address","shown":"s…@gmail.com"}],"hygiene":null,"hygiene_off":"skipped"},
{"path":"~/dev/gone","state":"missing","repository":"","forbidden":[],"pushed_findings":[],"hygiene":null}]}}`

// hygieneHome is a home of its own with the components of this checkout,
// gitdcy's stand-in on lmice's path (installed: true) and runIntegration
// answering answer; asked is each command line it was asked.
func hygieneHome(t *testing.T, installed bool, answer string) (asked *[]string) {
	t.Helper()
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("LMICE_COMPONENTS", filepath.Join("..", "components"))
	t.Setenv("PATH", "")
	if installed {
		program := filepath.Join(home, ".local", "bin", "gitdcy")
		if runtime.GOOS == "windows" {
			program += ".exe"
		}
		writeAt(t, program, "stand-in")
		if err := os.Chmod(program, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var lines []string
	was := runIntegration
	t.Cleanup(func() { runIntegration = was })
	runIntegration = func(p string, args []string, _ time.Duration) ([]byte, error) {
		lines = append(lines, filepath.Base(p)+" "+strings.Join(args, " "))
		if answer == "" {
			return nil, errors.New("no answer")
		}
		return []byte(answer), nil
	}
	return &lines
}

func TestHygieneScanIsKeptAndAttentionReadsItWithoutAsking(t *testing.T) {
	asked := hygieneHome(t, true, "scanning...\n"+hygieneAnswer)
	var out bytes.Buffer
	err := runCheckoutsHygiene(cli.Options{JSON: true}, &out, true)
	if !errors.Is(err, cli.ErrFound) {
		t.Fatalf("a scan with warnings: %v", err)
	}
	if len(*asked) != 1 || !strings.HasSuffix((*asked)[0], " rules scan --format json") || !strings.HasPrefix((*asked)[0], "gitdcy") {
		t.Fatalf("asked %q", *asked)
	}
	// Attention's run reads the kept scan, asking nothing.
	out.Reset()
	if err := runCheckoutsHygiene(cli.Options{JSON: true}, &out, false); !errors.Is(err, cli.ErrFound) {
		t.Fatal(err)
	}
	if len(*asked) != 1 {
		t.Fatalf("the kept scan asked again: %q", *asked)
	}
	items, detail, err := hygieneAttention(out.Bytes())
	if err != nil || !strings.HasPrefix(detail, "4 checkout(s) scanned just now, 1 with reminders") {
		t.Fatalf("%v %q", err, detail)
	}
	byID := map[string]AttentionItem{}
	for _, it := range items {
		byID[it.ID] = it
	}
	d := platform.DeviceName("")
	app := byID["hygiene:"+d+":~/dev/app:dishes"]
	if app.Severity != "warn" || app.Title != d+": app: 3 changed, 2 unpushed, 2 branch(es) not merged" {
		t.Errorf("the reminders: %+v", app)
	}
	if !strings.Contains(app.Detail, "branch b not merged") || app.Fix != "commit or stash them (git -C ~/dev/app status); push them (git -C ~/dev/app log --branches --not --remotes --oneline lists them)" {
		t.Errorf("the reminders' detail and first two fixes: %+v", app)
	}
	if it := byID["hygiene:"+d+":pull-requests-unknown"]; it.Severity != "warn" || it.Fix != "gh auth login, then ask again" {
		t.Errorf("pull requests unknown, once for the device: %+v", it)
	}
	if it := byID["guard:"+d+":~/dev/stage:remote"]; it.Severity != "warn" || !strings.Contains(it.Detail, "origin github.com/u/stage") || !strings.Contains(it.Fix, "/f/repos.toml") {
		t.Errorf("a forbidden remote: %+v", it)
	}
	site := byID["guard:"+d+":~/dev/site:leaked"]
	if site.Severity != "critical" || site.Title != d+": possible personal data in remote history of site (1 scan match(es))" || site.Detail != "abc1234 a.md:3 consumer-address s…@gmail.com" || !strings.Contains(site.Fix, "rules scan ~/dev/site --since 2026-11-30") || strings.Contains(site.Fix, "allow list") {
		t.Errorf("personal data, masked as gitdcy gives it: %+v", site)
	}
	if it := byID["hygiene:"+d+":fetch-refused:git.example.org"]; it.Severity != "warn" || !strings.Contains(it.Detail, "2 checkout(s)") || !strings.Contains(it.Detail, "could not read Username") {
		t.Errorf("a refused fetch: %+v", it)
	}
	if len(items) != 5 {
		t.Errorf("%d items: %+v", len(items), items)
	}
	// Text for a person.
	out.Reset()
	_ = runCheckoutsHygiene(cli.Options{}, &out, false)
	if !strings.Contains(out.String(), "critical "+d+": possible personal data in remote history of site (1 scan match(es))") {
		t.Errorf("text:\n%s", out.String())
	}
}

// Without gitdcy, or without its rules file, Attention has no item and no
// error: its source line says git management is not set up.
func TestHygieneOffWithoutTheIntegrationOrItsRulesFile(t *testing.T) {
	asked := hygieneHome(t, false, hygieneAnswer)
	r := hygieneReportAt("pc1", time.Now())
	if r.Status != "off" || len(r.Attention) != 0 || !strings.HasPrefix(r.Detail, "gitdcy not set up: it is not installed here") {
		t.Fatalf("not installed: %+v", r)
	}
	if err := hygieneRefreshIfOld(time.Now()); err != nil || len(*asked) != 0 {
		t.Fatalf("the scheduled run asked a program that is not there: %v %q", err, *asked)
	}
	if err := runCheckoutsHygiene(cli.Options{}, &bytes.Buffer{}, true); err == nil || !strings.Contains(err.Error(), "not set up") {
		t.Errorf("scan without it: %v", err)
	}
	t.Setenv("LMICE_COMPONENTS", t.TempDir())
	if r := hygieneReportAt("pc1", time.Now()); r.Status != "off" || !strings.Contains(r.Detail, "nothing answers git.rules.scan") {
		t.Errorf("no integration at all: %+v", r)
	}

	hygieneHome(t, true, strings.Replace(hygieneAnswer, `"rules_file_found":true`, `"rules_file_found":false`, 1))
	if err := runCheckoutsHygiene(cli.Options{}, &bytes.Buffer{}, true); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(hygieneReportAt("pc1", time.Now()))
	items, detail, err := hygieneAttention(raw)
	if err != nil || len(items) != 0 || detail != "gitdcy not set up: it has no rules file (rules_file in its local.toml)" {
		t.Errorf("no rules file: %v %+v %q", err, items, detail)
	}
}

// Not scanned yet: no item, the line names the command; a failed scan
// keeps the last one; the scheduled run scans once the kept one is an hour
// old, and a day-old one is an item of its own.
func TestHygieneKeptScanAgeAndFailures(t *testing.T) {
	asked := hygieneHome(t, true, `{"outcome":"error","error":{"message":"the rules file does not read"}}`)
	if r := hygieneReportAt("pc1", time.Now()); r.Status != "unscanned" || len(r.Attention) != 0 || !strings.Contains(r.Detail, "lmice checkouts hygiene scan") {
		t.Fatalf("not scanned: %+v", r)
	}
	if err := hygieneScanNow(); err == nil || !strings.Contains(err.Error(), "the rules file does not read") {
		t.Fatalf("an error answer: %v", err)
	}
	if _, err := os.Stat(hygienePath()); err == nil {
		t.Fatal("an error answer was kept")
	}

	asked = hygieneHome(t, true, hygieneAnswer)
	now := time.Now()
	if err := hygieneRefreshIfOld(now); err != nil || len(*asked) != 1 {
		t.Fatalf("none kept: %v %q", err, *asked)
	}
	if err := hygieneRefreshIfOld(now); err != nil || len(*asked) != 1 {
		t.Fatalf("a fresh scan was asked again: %q", *asked)
	}
	old := now.Add(-2 * time.Hour)
	if err := os.Chtimes(hygienePath(), old, old); err != nil {
		t.Fatal(err)
	}
	if err := hygieneRefreshIfOld(now); err != nil || len(*asked) != 2 {
		t.Fatalf("an hour-old scan: %v %q", err, *asked)
	}
	old = now.Add(-50 * time.Hour)
	if err := os.Chtimes(hygienePath(), old, old); err != nil {
		t.Fatal(err)
	}
	r := hygieneReportAt("pc1", now)
	last := r.Attention[len(r.Attention)-1]
	if last.ID != "hygiene:pc1:scan-old" || last.Severity != "info" || !strings.Contains(last.Fix, "lmice checkouts hygiene scan") {
		t.Errorf("a day-old scan: %+v", last)
	}
	// A scan that fails keeps the one before.
	runIntegration = func(string, []string, time.Duration) ([]byte, error) {
		return nil, errors.New("no answer within 10m0s")
	}
	if err := hygieneScanNow(); err == nil {
		t.Fatal("a failed scan said nothing")
	}
	if r := hygieneReportAt("pc1", now); r.Status != "ok" || len(r.Attention) == 0 {
		t.Errorf("the kept scan went: %+v", r)
	}
}

// lmice checkouts hygiene [scan] is the command Attention runs; other words
// are refused.
func TestCheckoutsHygieneWords(t *testing.T) {
	asWindows(t, "")
	hygieneHome(t, false, "")
	// lmice.exe has them, and the fleet word of a PC of two fleets keeps
	// them here (ownHere), as Attention's readers run.
	for _, word := range []string{"hygiene", "cached"} {
		if err := onGoOnly("checkouts", cli.Options{Rest: []string{word}}); err != nil {
			t.Errorf("checkouts %s on lmice.exe: %v", word, err)
		}
	}
	if err := runCheckouts(cli.Options{Rest: []string{"hygiene"}}, &bytes.Buffer{}); err != nil {
		t.Errorf("hygiene: %v", err)
	}
	if err := runCheckouts(cli.Options{Rest: []string{"hygiene", "sideways"}}, &bytes.Buffer{}); cli.ExitCode(err) != 2 {
		t.Errorf("hygiene sideways: %v", err)
	}
	if s := attentionSourcesAll("pc1"); s[len(s)-1].name != "hygiene" || strings.Join(s[len(s)-1].args, " ") != "checkouts hygiene" {
		t.Errorf("Attention's source: %+v", s[len(s)-1])
	}
}
