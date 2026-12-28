package main

import (
	"bytes"
	"errors"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The integration's scan of one owner's copies (made-up names and values):
// a public repository with two places of one finding and one of another, a
// private one (its finding is no public one), a fork, one GitHub does not
// list (read as public) and one it could not read.
const githubScanAnswerJSON = `{"schema_version":"gitdcy.response.v1","operation":"rules.scan","outcome":"success","data":{
"rules_file":"/f/repos.toml","rules_file_found":true,"since":"all","mirrors":"/m","detail":"tailscale is not running here: tailnet addresses were not read",
"checkouts":[
{"path":"/m/app.git","state":"ok","visibility":"public","fork":false,"pushed_commits":12,"pushed_findings":[
 {"commit":"abc1234","place":"notes.md:3","kind":"home-path","shown":"/home/j…"},
 {"commit":"abc1234","place":"docs/a.md:9","kind":"home-path","shown":"/home/j…"},
 {"commit":"def5678","place":"author","kind":"consumer-address","shown":"j…@gmail.com"}]},
{"path":"/m/diary.git","state":"ok","visibility":"private","fork":false,"pushed_commits":4,"pushed_findings":[
 {"commit":"0aa0aa0","place":"x.txt:1","kind":"consumer-address","shown":"j…@gmail.com"}]},
{"path":"/m/editor.git","state":"ok","visibility":"public","fork":true,"pushed_commits":2,"pushed_findings":[
 {"commit":"1bb1bb1","place":"src/x.rs:4","kind":"tailnet-address","shown":"100.…"}]},
{"path":"/m/old.git","state":"ok","pushed_commits":1,"pushed_findings":[
 {"commit":"2cc2cc2","place":"a.txt:1","kind":"iban","shown":"NL…"}]},
{"path":"/m/broken.git","state":"error","detail":"could not be read: fatal","pushed_commits":0,"pushed_findings":[]}]}}`

// githubScanHome is hygieneHome with github.toml for owner alice and her
// folder of copies.
func githubScanHome(t *testing.T, installed bool, answer string) (string, *[]string) {
	t.Helper()
	asked := hygieneHome(t, installed, answer)
	home := os.Getenv("HOME")
	writeAt(t, filepath.Join(home, ghpSettings), "owners = [\"alice\"]\n")
	if err := os.MkdirAll(filepath.Join(home, githubScanRoot, "alice"), 0o700); err != nil {
		t.Fatal(err)
	}
	return home, asked
}

func TestGithubScanReadsEachOwnersCopiesAndKeepsNoValue(t *testing.T) {
	home, asked := githubScanHome(t, true, "reading...\n"+githubScanAnswerJSON)
	var out bytes.Buffer
	if err := githubScanCommand(cli.Options{JSON: true}, &out, home, nil); !errors.Is(err, cli.ErrFound) {
		t.Fatalf("a public repository with findings: %v\n%s", err, out.String())
	}
	dir := filepath.Join(home, githubScanRoot, "alice")
	// Windows names the program with its .exe.
	if want := "gitdcy rules scan --mirrors " + dir + " --github-owner alice --format json"; len(*asked) != 1 || strings.Replace((*asked)[0], "gitdcy.exe ", "gitdcy ", 1) != want {
		t.Fatalf("asked %q", *asked)
	}
	kept, err := os.ReadFile(filepath.Join(home, githubScanKept))
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"/home/j", "gmail", "100.", "NL…", "shown"} {
		if strings.Contains(string(kept), value) || strings.Contains(out.String(), value) {
			t.Errorf("no value is kept or said (%s): %s", value, kept)
		}
	}
	items, sources := attentionGithubScan()
	if len(sources) != 1 || sources[0].Status != "ok" || !strings.Contains(sources[0].Detail, "5 finding(s) in public repositories") ||
		!strings.Contains(sources[0].Detail, "5 copies (2 public, 1 private, 1 forks)") || !strings.Contains(sources[0].Detail, "tailscale is not running") {
		t.Fatalf("%+v", sources)
	}
	device := platform.DeviceName("")
	var ids []string
	for _, it := range items {
		ids = append(ids, strings.TrimPrefix(it.ID, "github-scan:"+device+":"))
	}
	want := []string{"alice/app:abc1234:home-path", "alice/app:def5678:consumer-address", "alice/editor:1bb1bb1:tailnet-address", "alice/old:2cc2cc2:iban"}
	if strings.Join(ids, " ") != strings.Join(want, " ") {
		t.Fatalf("one item per repository, commit and kind; nothing of the private one: %q", ids)
	}
	if it := items[0]; it.Severity != "critical" || it.Detail != "at docs/a.md:9, notes.md:3" ||
		!strings.Contains(it.Title, "alice/app: home-path in commit abc1234") || !strings.Contains(it.Fix, dir) {
		t.Errorf("%+v", it)
	}
	if !strings.Contains(items[3].Detail, "GitHub could not be asked") || strings.Contains(items[0].Detail, "could not be asked") {
		t.Errorf("unknown visibility is said: %+v", items[3])
	}
}

func TestGithubScanSaysWhyItReadNothing(t *testing.T) {
	// No folder of copies yet: missing, nothing asked.
	home, asked := githubScanHome(t, true, githubScanAnswerJSON)
	if err := os.RemoveAll(filepath.Join(home, githubScanRoot)); err != nil {
		t.Fatal(err)
	}
	r, err := githubScan(home, time.Now())
	if err != nil || len(*asked) != 0 || r.Owners[0].Status != "missing" {
		t.Fatalf("%v %q %+v", err, *asked, r)
	}
	// Without the integration: off, and Attention says so without an item.
	home, asked = githubScanHome(t, false, githubScanAnswerJSON)
	r, err = githubScan(home, time.Now())
	if err != nil || len(*asked) != 0 || r.Status != "off" || !strings.Contains(r.Detail, "not installed") {
		t.Fatalf("%v %q %+v", err, *asked, r)
	}
	if items, sources := attentionGithubScan(); len(items) != 0 || sources[0].Status != "off" {
		t.Errorf("%+v %+v", items, sources)
	}
	// A failed read is an item of its own.
	home, _ = githubScanHome(t, true, "")
	if _, err := githubScan(home, time.Now()); err != nil {
		t.Fatal(err)
	}
	if items, _ := attentionGithubScan(); len(items) != 1 || !strings.HasSuffix(items[0].ID, ":alice:error") || items[0].Severity != "warn" {
		t.Errorf("%+v", items)
	}
	// No github.toml and no scan: not set up here, no line at all.
	home = t.TempDir()
	setTestHome(t, home)
	if items, sources := attentionGithubScan(); items != nil || sources != nil {
		t.Errorf("%+v %+v", items, sources)
	}
}

func TestGithubScanItemsStopAtTwentyAndCountTheRest(t *testing.T) {
	var findings []GitHubScanFinding
	for i := range 25 {
		findings = append(findings, GitHubScanFinding{Repo: "alice/app", Commit: fmt.Sprintf("c%06d", i), Place: "a.txt:1", Kind: "home-path"})
	}
	items := githubScanItemsOf(GitHubScanReport{Device: "box", Status: "ok", Owners: []GitHubScanOwner{{Owner: "alice", Status: "ok", Findings: findings}}})
	if len(items) != githubScanItems+1 || items[githubScanItems].ID != "github-scan:box:more" || !strings.Contains(items[githubScanItems].Title, "5 more") {
		t.Errorf("%d %+v", len(items), items[len(items)-1])
	}
}

func TestGithubScanAllVisibilityUnknownWarnsOnceInsteadOfCriticalFlood(t *testing.T) {
	items := githubScanItemsOf(GitHubScanReport{
		Device: "box",
		Status: "ok",
		Owners: []GitHubScanOwner{{
			Owner:        "alice",
			Status:       "ok",
			Detail:       "gh could not list alice's repositories (HTTP 401)",
			Repositories: 40,
			Public:       0,
			Private:      0,
			Findings: []GitHubScanFinding{
				{Repo: "alice/private-app", Commit: "abc1234", Place: "dump.sql:1", Kind: "consumer-address", VisibilityUnknown: true},
				{Repo: "alice/private-app", Commit: "def5678", Place: "dump.sql:2", Kind: "consumer-address", VisibilityUnknown: true},
			},
		}},
	})
	if len(items) != 1 || items[0].Severity != "warn" || items[0].ID != "github-scan:box:alice:visibility" {
		t.Fatalf("expected 1 warn item when all repo visibilities are unknown, got: %+v", items)
	}
}

func TestGithubScanRunsAtTheLowestPriority(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("nice and ionice are Unix programs")
	}
	bin := t.TempDir()
	for _, name := range []string{"nice", "ionice"} {
		writeAt(t, filepath.Join(bin, name), "#!/bin/sh\n")
		if err := os.Chmod(filepath.Join(bin, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	name, args := githubScanLowest("/x/scan", []string{"rules", "scan"})
	if name != filepath.Join(bin, "nice") || strings.Join(args, " ") != "-n 19 "+filepath.Join(bin, "ionice")+" -c3 /x/scan rules scan" {
		t.Errorf("%s %q", name, args)
	}
	t.Setenv("PATH", "")
	if name, args := githubScanLowest("/x/scan", []string{"rules"}); name != "/x/scan" || len(args) != 1 {
		t.Errorf("without them, as it is: %s %q", name, args)
	}
}
