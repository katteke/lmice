package main

import (
	"encoding/json"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const pagesFleet = `[fleet]
name = "test"

[[device]]
name = "homeserver"

[[page]]
name = "report"
title = "Weekly report"   # shown in the GUI
from = "server1:/srv/reports/week.html"
stale_days = 3
fetch_at = "05:45"

[[page]]
name = "local"
from = "homeserver:/tmp/x.html"

[other]
name = "not a page"
`

func TestPagesAreReadFromTheFleetFile(t *testing.T) {
	needsPOSIXShell(t)
	pages := parsePages(pagesFleet)
	if len(pages) != 2 {
		t.Fatalf("%+v", pages)
	}
	p := pages[0]
	if p.Err != "" || p.Name != "report" || p.Title != "Weekly report" || p.Device != "server1" || p.Path != "/srv/reports/week.html" || p.StaleDays != 3 || p.FetchAt != "05:45" {
		t.Errorf("%+v", p)
	}
	// Defaults: the title is the name, two days, 05:30 UTC.
	if q := pages[1]; q.Err != "" || q.Title != "local" || q.StaleDays != 2 || q.FetchAt != "05:30" {
		t.Errorf("%+v", q)
	}
}

func TestAPageThatCannotBeUsedSaysWhy(t *testing.T) {
	needsPOSIXShell(t)
	for entry, want := range map[string]string{
		`name = "Report"` + "\n" + `from = "a:/x.html"`:                      "lower-case",
		`name = "r"` + "\n" + `from = "a:/x/../etc/passwd.html"`:             "plain",
		`name = "r"` + "\n" + `from = "a:/x/y.txt"`:                          "ends in .html",
		`name = "r"` + "\n" + `from = "a:relative.html"`:                     "absolute",
		`name = "r"` + "\n" + `from = "/x.html"`:                             "DEVICE",
		`name = "r"` + "\n" + `from = "a:/x/.hidden/y.html"`:                 "hidden",
		`name = "r"` + "\n" + `from = "a:/x y.html"`:                         "plain",
		`name = "r"` + "\n" + `from = "a:/x.html"` + "\nstale_days = 0":      "stale_days",
		`name = "r"` + "\n" + `from = "a:/x.html"` + "\nfetch_at = \"5:30\"": "fetch_at",
		`name = "r"` + "\n" + `from = "a:/x.html"` + "\nurl = \"x\"":         "not a page's key",
		`name = r`: "string",
	} {
		pages := parsePages("[[page]]\n" + entry + "\n")
		if len(pages) != 1 || !strings.Contains(pages[0].Err, want) {
			t.Errorf("%q: %+v (want %q)", entry, pages, want)
		}
	}
	two := parsePages("[[page]]\nname = \"r\"\nfrom = \"a:/x.html\"\n[[page]]\nname = \"r\"\nfrom = \"a:/y.html\"\n")
	if two[0].Err != "" || !strings.Contains(two[1].Err, "second page") {
		t.Errorf("%+v", two)
	}
}

func TestEachPageIsJudgedByItsAgeAndItsLastFetch(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	now := time.Date(2026, 11, 17, 9, 0, 0, 0, time.UTC)
	decls := parsePages(`[[page]]
name = "fresh"
from = "s:/a.html"
[[page]]
name = "old"
from = "s:/b.html"
[[page]]
name = "failing"
from = "s:/c.html"
[[page]]
name = "never"
from = "s:/d.html"
[[page]]
name = "Bad"
from = "s:/e.html"
`)
	copyOf := func(name string, s pageState) {
		writeText(t, filepath.Join(dir, name+".html"), "<p>x</p>")
		if err := savePageState(dir, name, s); err != nil {
			t.Fatal(err)
		}
	}
	day := int64(24 * 3600)
	copyOf("fresh", pageState{FetchedAt: now.Unix() - 3600, WrittenAt: now.Unix() - 4*3600, LastTry: now.Unix() - 3600, LastOK: true})
	// Copied this morning, but the machine wrote it three days ago.
	copyOf("old", pageState{FetchedAt: now.Unix() - 3600, WrittenAt: now.Unix() - 3*day, LastTry: now.Unix() - 3600, LastOK: true})
	copyOf("failing", pageState{FetchedAt: now.Unix() - day, WrittenAt: now.Unix() - day, LastTry: now.Unix() - 3600, LastOK: false, LastError: "s: connection refused"})
	r := judgePages("homeserver", "/f/fleet.toml", dir, decls, "off", nil, now)
	states := map[string]string{}
	for _, p := range r.Pages {
		states[p.Name] = p.State
	}
	if states["fresh"] != "ok" || states["old"] != "stale" || states["failing"] != "failed" || states["never"] != "missing" || states["Bad"] != "invalid" {
		t.Fatalf("%v", states)
	}
	if r.Pages[0].AgeHours != 4 || r.Pages[0].Copy != filepath.Join(dir, "fresh.html") {
		t.Errorf("%+v", r.Pages[0])
	}
	codes := map[string]PagesFinding{}
	for _, f := range r.Findings {
		codes[f.Code] = f
		if f.Severity != "warn" || f.Fix == "" || !strings.Contains(f.Subject, "/pages/") {
			t.Errorf("%+v", f)
		}
	}
	if len(r.Findings) != 4 {
		t.Fatalf("%+v", r.Findings)
	}
	if f := codes["stale"]; !strings.Contains(f.Title, "3 days old") || !strings.Contains(f.Fix, "lmice pages fetch old -y") || !strings.Contains(f.Fix, "lmice pages schedule on -y") {
		t.Errorf("%+v", f)
	}
	if f := codes["failed"]; !strings.Contains(f.Detail, "connection refused") || !strings.Contains(f.Detail, "still shown") || f.Subject != "s/pages/failing" {
		t.Errorf("%+v", f)
	}
	if f := codes["missing"]; !strings.Contains(f.Fix, "lmice pages fetch never -y") {
		t.Errorf("%+v", f)
	}
	// With the daily copy on at the fleet file's times, nothing more; at
	// other times, the schedule is named.
	if r := judgePages("h", "f", dir, decls[:1], "on", []string{"05:30"}, now); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
	if r := judgePages("h", "f", dir, decls[:1], "on", []string{"04:00"}, now); len(r.Findings) != 1 || r.Findings[0].Code != "schedule" {
		t.Errorf("%+v", r.Findings)
	}
}

// pagesWorld is a home, a fleet file with one server page and one page on
// this device, an lmice that names them, and a transport the test answers.
func pagesWorld(t *testing.T, fleet string) string {
	t.Helper()
	bin := t.TempDir()
	writeText(t, filepath.Join(bin, "lmice"), `#!/bin/sh
case "$1 $2" in
  "fleet list") printf '{"this_device": "homeserver", "machines": [{"id": "homeserver", "kind": "device"}, {"id": "server1", "kind": "server", "ssh": ["ssh", "server1"]}, {"id": "pc", "kind": "device", "windows": true, "ssh": ["ssh", "pc"]}]}' ;;
  *) exit 1 ;;
esac
`)
	os.Chmod(filepath.Join(bin, "lmice"), 0o755)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	useFleetList(t, `{"this_device": "homeserver", "machines": [{"id": "homeserver", "kind": "device"}, {"id": "server1", "kind": "server", "ssh": ["ssh", "server1"]}, {"id": "pc", "kind": "device", "windows": true, "ssh": ["ssh", "pc"]}]}`)
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	oldText, oldStat, oldCopy, oldNow := pagesFleetText, pagesStat, pagesCopy, pagesNow
	t.Cleanup(func() { pagesFleetText, pagesStat, pagesCopy, pagesNow = oldText, oldStat, oldCopy, oldNow })
	pagesFleetText = func() (string, string, error) { return fleet, "/f/fleet.toml", nil }
	pagesStat = func(m Machine, _, path string) (int64, int64, error) {
		return 0, 0, errors.New("a test asked " + m.ID)
	}
	pagesCopy = func(device, _, _ string) error { return errors.New("a test copied from " + device) }
	pagesNow = func() time.Time { return time.Date(2026, 11, 17, 6, 0, 0, 0, time.UTC) }
	return home
}

func TestAPageIsCopiedWholeAndTheCopyBeforeIsKept(t *testing.T) {
	needsPOSIXShell(t)
	home := pagesWorld(t, "[[page]]\nname = \"report\"\nfrom = \"server1:/srv/week.html\"\n")
	body := "<html><p>week 1</p></html>"
	asked := 0
	pagesStat = func(m Machine, _, path string) (int64, int64, error) {
		asked++
		if m.ID != "server1" || path != "/srv/week.html" {
			t.Errorf("asked %s:%s", m.ID, path)
		}
		return int64(len(body)), 1794810000, nil
	}
	pagesCopy = func(device, remote, local string) error {
		if device != "server1" || remote != "/srv/week.html" {
			t.Errorf("copied %s:%s", device, remote)
		}
		if _, err := os.Stat(local); err == nil {
			t.Error("the copy's new file was there before the copy")
		}
		return os.WriteFile(local, []byte(body), 0o644)
	}
	out := new(strings.Builder)
	// Without -y nothing is copied (exit 3); -n shows the plan.
	if err := pagesFetch(cli.Options{}, out, home, "", false); cli.ExitCode(err) != 3 {
		t.Fatalf("without -y: %v", err)
	}
	if err := pagesFetch(cli.Options{DryRun: true}, out, home, "", false); err != cli.ErrPlanned {
		t.Fatalf("-n: %v", err)
	}
	if asked != 0 {
		t.Fatal("asked the server before the yes")
	}
	if err := pagesFetch(cli.Options{Yes: true}, out, home, "", false); err != nil {
		t.Fatal(err)
	}
	dir := pagesDir(home)
	if got, _ := os.ReadFile(filepath.Join(dir, "report.html")); string(got) != body {
		t.Fatalf("copy: %q", got)
	}
	if info, _ := os.Stat(filepath.Join(dir, "report.html")); info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}
	s := loadPageState(dir, "report")
	if !s.LastOK || s.WrittenAt != 1794810000 || s.Bytes != int64(len(body)) {
		t.Errorf("%+v", s)
	}
	first := body
	body = "<html><p>week 2</p></html>"
	if err := pagesFetch(cli.Options{Yes: true, JSON: true}, out, home, "report", false); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "report.prev.html")); string(got) != first {
		t.Errorf("the copy before: %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "report.html")); string(got) != body {
		t.Errorf("copy: %q", got)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*part")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	// The JSON is one document: the report, with what was fetched.
	text := out.String()
	var report PagesReport
	if err := json.Unmarshal([]byte(text[strings.Index(text, "{"):]), &report); err != nil || len(report.Fetched) != 1 || !report.Fetched[0].OK || report.Pages[0].State != "ok" {
		t.Errorf("%v %+v", err, report)
	}
}

func TestAPageOverTheLimitIsRefusedAndTheCopyBeforeStays(t *testing.T) {
	needsPOSIXShell(t)
	home := pagesWorld(t, "[[page]]\nname = \"report\"\nfrom = \"server1:/srv/week.html\"\n")
	dir := pagesDir(home)
	os.MkdirAll(dir, 0o700)
	writeText(t, filepath.Join(dir, "report.html"), "<p>kept</p>")
	copied := false
	pagesStat = func(Machine, string, string) (int64, int64, error) { return pagesMaxBytes + 1, 0, nil }
	pagesCopy = func(string, string, string) error { copied = true; return nil }
	out := new(strings.Builder)
	err := pagesFetch(cli.Options{Yes: true}, out, home, "", false)
	if err == nil || copied {
		t.Fatalf("%v, copied %v", err, copied)
	}
	s := loadPageState(dir, "report")
	if s.LastOK || !strings.Contains(s.LastError, "over the 5.0 MiB") {
		t.Errorf("%+v", s)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "report.html")); string(got) != "<p>kept</p>" {
		t.Errorf("%q", got)
	}
	// A file that grew between the question and the copy, and an empty one.
	for _, size := range []int{pagesMaxBytes + 10, 0} {
		pagesStat = func(Machine, string, string) (int64, int64, error) { return 10, 0, nil }
		pagesCopy = func(_, _, local string) error { return os.WriteFile(local, make([]byte, size), 0o644) }
		if err := pagesFetch(cli.Options{Yes: true}, out, home, "report", false); err == nil {
			t.Errorf("%d bytes: copied", size)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, "report.html")); string(got) != "<p>kept</p>" {
			t.Errorf("%d bytes: %q", size, got)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*part")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestAPageOnThisDeviceIsCopiedWithoutSSHAndAWindowsPCIsRefused(t *testing.T) {
	needsPOSIXShell(t)
	src := filepath.Join(t.TempDir(), "here.html")
	writeText(t, src, "<p>here</p>")
	home := pagesWorld(t, "[[page]]\nname = \"here\"\nfrom = \"homeserver:"+src+"\"\n[[page]]\nname = \"win\"\nfrom = \"pc:/x.html\"\n")
	out := new(strings.Builder)
	if err := pagesFetch(cli.Options{Yes: true}, out, home, "here", false); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(pagesDir(home), "here.html")); string(got) != "<p>here</p>" {
		t.Errorf("%q", got)
	}
	if err := pagesFetch(cli.Options{Yes: true}, out, home, "win", false); err == nil || !strings.Contains(loadPageState(pagesDir(home), "win").LastError, "Windows") {
		t.Errorf("%v", err)
	}
	if err := pagesFetch(cli.Options{Yes: true}, out, home, "nosuch", false); cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "here, win") {
		t.Errorf("%v", err)
	}
}

func TestDueFetchesOnlyThePagesWhoseTimeHasCome(t *testing.T) {
	needsPOSIXShell(t)
	home := pagesWorld(t, "[[page]]\nname = \"early\"\nfrom = \"server1:/a.html\"\nfetch_at = \"05:00\"\n[[page]]\nname = \"late\"\nfrom = \"server1:/b.html\"\nfetch_at = \"07:00\"\n")
	var copied []string
	pagesStat = func(Machine, string, string) (int64, int64, error) { return 3, 0, nil }
	pagesCopy = func(_, remote, local string) error {
		copied = append(copied, remote)
		return os.WriteFile(local, []byte("<p>"), 0o644)
	}
	out := new(strings.Builder)
	// 06:00 UTC: early's time has come today, late's was yesterday's 07:00.
	if err := pagesFetch(cli.Options{Yes: true}, out, home, "", true); err != nil {
		t.Fatal(err)
	}
	if strings.Join(copied, ",") != "/a.html,/b.html" {
		t.Fatalf("first run: %v", copied)
	}
	copied = nil
	if err := pagesFetch(cli.Options{Yes: true}, out, home, "", true); err != nil || len(copied) != 0 {
		t.Fatalf("second run the same hour: %v %v", err, copied)
	}
	pagesNow = func() time.Time { return time.Date(2026, 11, 17, 7, 10, 0, 0, time.UTC) }
	if err := pagesFetch(cli.Options{Yes: true}, out, home, "", true); err != nil || strings.Join(copied, ",") != "/b.html" {
		t.Fatalf("after 07:00: %v %v", err, copied)
	}
}

func TestTheDailyCopyRunsAtEachPagesTime(t *testing.T) {
	needsPOSIXShell(t)
	pagesWorld(t, pagesFleet)
	j, err := pagesJob("/home/u")
	if err != nil {
		t.Fatal(err)
	}
	if err := j.check(); err != nil {
		t.Fatal(err)
	}
	timer := j.units("%h/.local/bin/lmice-go")["lmice-pages.timer"]
	if !strings.Contains(timer, "OnCalendar=*-*-* 05:30:00 UTC\nOnCalendar=*-*-* 05:45:00 UTC\n") || !strings.Contains(timer, "Persistent=true") {
		t.Errorf("%s", timer)
	}
	if service := j.units("%h/.local/bin/lmice-go")["lmice-pages.service"]; !strings.Contains(service, "ExecStart=%h/.local/bin/lmice-go pages fetch --due --yes\n") {
		t.Errorf("%s", service)
	}
	bad := j
	bad.Calendar = "*-*-* 05:30\n\n"
	if bad.check() == nil {
		t.Error("an empty calendar line was taken")
	}
	pagesFleetText = func() (string, string, error) { return "[fleet]\n", "/f/fleet.toml", nil }
	if _, err := pagesJob("/home/u"); err == nil {
		t.Error("a daily copy of no page")
	}
}

func TestAMachinesAnswerAboutAPageIsRead(t *testing.T) {
	size, mtime, err := parsePageStat("s", "/a.html", "noise\npage=file size=10548 mtime=1794810000\n")
	if err != nil || size != 10548 || mtime != 1794810000 {
		t.Errorf("%d %d %v", size, mtime, err)
	}
	for answer, want := range map[string]string{"page=missing\n": "does not exist", "page=notfile\n": "not a file", "page=unreadable\n": "0644", "": "no answer"} {
		if _, _, err := parsePageStat("s", "/a.html", answer); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", answer, err)
		}
	}
}
