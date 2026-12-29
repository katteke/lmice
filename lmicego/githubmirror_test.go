package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

func TestGitHubMirrorSettingsAcceptPlainNamesOnly(t *testing.T) {
	settings, err := ghmParseSettings(
		"owners = [\"octocat\", \"my-org\"]\nforks = [\"kept\"]\n[forgejo]\nurl = \"http://forge.example:3000\"\nssh = \"git@forge\"\norg = \"github-copies\"\n",
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(settings.Owners) != 2 || settings.Owners[0] != "octocat" || settings.Owners[1] != "my-org" {
		t.Fatalf("owners = %v", settings.Owners)
	}
	if len(settings.Forks) != 1 || settings.Forks[0] != "kept" {
		t.Fatalf("forks = %v", settings.Forks)
	}
	if settings.Forgejo == nil || settings.Forgejo.Org != "github-copies" {
		t.Fatalf("forgejo = %+v", settings.Forgejo)
	}
	working, err := ghmParseSettings(
		"owners = [\"octocat\"]\n[forgejo]\nurl = \"http://f:3000\"\nssh = \"git@f\"\norg = \"github-copies\"\nwork = \"team\"\n",
	)
	if err != nil {
		t.Fatal(err)
	}
	if working.Forgejo == nil || working.Forgejo.Work != "team" {
		t.Fatalf("work = %+v", working.Forgejo)
	}
	if _, err := ghmParseSettings(
		"owners = [\"x\"]\n[forgejo]\nurl = \"http://f\"\nssh = \"git@f\"\norg = \"o\"\nwork = \"O\"\n",
	); err == nil {
		t.Fatal("expected work matching org (case-insensitive) to fail")
	}

	skipping, err := ghmParseSettings("owners = [\"octocat\"]\nskip = [\"employer-data\", \"other\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	script := ghmMirrorScript(skipping, t.TempDir())
	if !strings.Contains(script, `case " employer-data other " in *" $name "*) continue ;; esac`) {
		t.Fatalf("missing skip check in script:\n%s", script)
	}
	if strings.Index(script, "employer-data other") >= strings.Index(script, `dir="$root/$owner/$name.git"`) {
		t.Fatalf("skip check must run before dir setup:\n%s", script)
	}

	for _, bad := range []string{
		"owners = []",
		`owners = ["a b"]`,
		"owners = [\"x\"]\nforks = [\"../x\"]",
		"owners = [\"x\"]\nskip = [\"x; rm -rf ~\"]",
		`owners = ["-x"]`,
		"owners = [\"x\"]\n[forgejo]\nurl = \"file:///etc\"\nssh = \"git@f\"\norg = \"o\"",
		"owners = [\"x\"]\n[forgejo]\nurl = \"http://f\"\nssh = \"-oProxyCommand=x\"\norg = \"o\"",
		"owners = [\"x\"]\n[forgejo]\nurl = \"http://f'\"\nssh = \"git@f\"\norg = \"o\"",
		"owners = [\"x\"]\nextra = 1",
		"owners = [\"x\"]\n[other]\na = 1",
	} {
		if _, err := ghmParseSettings(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestGitHubMirrorOverSSHWhenSettingsSaySo(t *testing.T) {
	home := t.TempDir()
	plainSettings, err := ghmParseSettings(`owners = ["octocat"]`)
	if err != nil {
		t.Fatal(err)
	}
	plain := ghmMirrorScript(plainSettings, home)
	if !strings.Contains(plain, `origin="https://github.com/$owner/$name.git"`) {
		t.Fatalf("missing HTTPS origin:\n%s", plain)
	}
	if strings.Contains(plain, "set-url") {
		t.Fatalf("unexpected set-url without ssh:\n%s", plain)
	}

	settings, err := ghmParseSettings("ssh = \"git@github-push\"\nowners = [\"octocat\"]")
	if err != nil {
		t.Fatal(err)
	}
	if settings.SSH != "git@github-push" {
		t.Fatalf("ssh = %q", settings.SSH)
	}
	script := ghmMirrorScript(settings, home)
	if !strings.Contains(script, `origin="git@github-push:$owner/$name.git"`) {
		t.Fatalf("missing SSH origin:\n%s", script)
	}
	if strings.Contains(script, "https://github.com/$owner") {
		t.Fatalf("unexpected HTTPS origin with ssh:\n%s", script)
	}
	if !strings.Contains(script, `git -C "$dir" remote add origin "$origin"`) {
		t.Fatalf("missing remote add:\n%s", script)
	}
	wantSwitch := `[ "$(git -C "$dir" remote get-url origin 2>/dev/null)" = "$origin" ] || git -C "$dir" remote set-url origin "$origin"`
	if !strings.Contains(script, wantSwitch) {
		t.Fatalf("missing set-url switch:\n%s", script)
	}
	if strings.Index(script, "set-url") >= strings.Index(script, "fetch -q origin") {
		t.Fatalf("set-url must come before fetch")
	}
	if _, err := ghmParseSettings("ssh = \"git@github.com\"\nowners = [\"x\"]"); err != nil {
		t.Fatalf("expected valid ssh: %v", err)
	}
	for _, bad := range []string{
		"-oProxyCommand=x",
		"git@github .com",
		"git@github.com'",
		`git@github.com\"`,
		"git@github.com;id",
		"git@github.com:x",
		"$(id)",
		"",
	} {
		text := fmt.Sprintf("ssh = %q\nowners = [\"x\"]", bad)
		if _, err := ghmParseSettings(text); err == nil {
			t.Errorf("expected error for %q", text)
		}
	}
	if _, err := ghmParseSettings("ssh = 1\nowners = [\"x\"]"); err == nil {
		t.Fatal("expected error for non-string ssh")
	}
}

func TestGitHubMirrorCopyOverHTTPSIsSwitchedToSSH(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	home := t.TempDir()
	bin := filepath.Join(home, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	gh := filepath.Join(bin, "gh")
	if err := os.WriteFile(gh, []byte("#!/bin/sh\necho 'a|false|2026-11-16T10:00:00Z'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, ghmRoot, "octocat", "a.git")
	gitRun := func(args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Env = append(os.Environ(), "HOME="+home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
		out, _ := cmd.Output()
		return strings.TrimSpace(string(out))
	}
	cmd := exec.Command("git", "init", "-q", "--bare", dir)
	cmd.Env = append(os.Environ(), "HOME="+home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	gitRun("-C", dir, "remote", "add", "origin", "https://github.com/octocat/a.git")

	settings, err := ghmParseSettings("ssh = \"git@github-push\"\nowners = [\"octocat\"]")
	if err != nil {
		t.Fatal(err)
	}
	script := ghmMirrorScript(settings, home)
	pathEnv := bin + ":" + os.Getenv("PATH")
	var origins []string
	for range 2 {
		c := exec.Command("sh", "-c", script)
		c.Env = append(os.Environ(), "HOME="+home, "PATH="+pathEnv, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_SSH_COMMAND=false")
		_ = c.Run()
		origins = append(origins, gitRun("-C", dir, "remote", "get-url", "--all", "origin"))
	}
	want := "git@github-push:octocat/a.git"
	if len(origins) != 2 || origins[0] != want || origins[1] != want {
		t.Fatalf("origins = %v, want [%s %s]", origins, want, want)
	}
}

func TestGitHubMirrorReportReadBack(t *testing.T) {
	now := uint64(1760000000)
	oldNow := ghmNowFunc
	ghmNowFunc = func() uint64 { return now }
	t.Cleanup(func() { ghmNowFunc = oldNow })

	output := fmt.Sprintf(
		"settings=1\ntoml:owners = [\"octocat\"]\ntoml:[forgejo]\ntoml:url = \"http://f:3000\"\ntoml:ssh = \"git@f\"\ntoml:org = \"gh\"\ntoken=1\nscheduled=1\nstarted=%d\nrepo=octocat/a|ok|ok|120|\nrepo=octocat/b|failed|-|8|fatal: repository not found\nskipped=octocat|3\nfinished=%d\ntotal=128\n",
		now-60, now,
	)
	report, err := ghmParseReport("box", output)
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != "failing" || len(report.Repos) != 2 {
		t.Fatalf("report = %+v", report)
	}
	if report.Repos[1].Detail != "fatal: repository not found" {
		t.Fatalf("detail = %q", report.Repos[1].Detail)
	}
	if !report.ForgejoReady || !report.Scheduled || report.Forgejo != "gh at http://f:3000" {
		t.Fatalf("forgejo/sched = %+v", report)
	}
	if !strings.Contains(ghmText(report), "octocat/b") {
		t.Fatalf("text missing failing repo:\n%s", ghmText(report))
	}
	if report.ForksSkipped != 3 {
		t.Fatalf("forks_skipped = %d", report.ForksSkipped)
	}

	fine, err := ghmParseReport("box", fmt.Sprintf("settings=1\ntoml:owners = [\"octocat\"]\nrepo=octocat/a|ok|-|1|\nfinished=%d\n", now))
	if err != nil || fine.Status != "ok" {
		t.Fatalf("fine = %+v, err = %v", fine, err)
	}
	old, err := ghmParseReport("box", fmt.Sprintf("settings=1\ntoml:owners = [\"octocat\"]\nfinished=%d\n", now-ghmStaleSeconds-10))
	if err != nil || old.Status != "stale" {
		t.Fatalf("old = %+v, err = %v", old, err)
	}
	unset, err := ghmParseReport("box", "")
	if err != nil || unset.Status != "unset" {
		t.Fatalf("unset = %+v, err = %v", unset, err)
	}
	never, err := ghmParseReport("box", "settings=1\ntoml:owners = [\"octocat\"]\n")
	if err != nil || never.Status != "never" {
		t.Fatalf("never = %+v, err = %v", never, err)
	}
}

func TestGitHubMirrorNeverPrunesAndKeepsHistory(t *testing.T) {
	settings, err := ghmParseSettings(`owners = ["octocat"]`)
	if err != nil {
		t.Fatal(err)
	}
	script := ghmMirrorScript(settings, t.TempDir())
	if strings.Contains(script, "--prune") {
		t.Fatal("mirror script must not prune")
	}
	if !strings.Contains(script, "gc.reflogExpireUnreachable never") {
		t.Fatal("mirror script must preserve reflogs")
	}
	if !strings.Contains(script, "for owner in octocat; do") {
		t.Fatal("mirror script missing owner loop")
	}
	if !strings.Contains(script, "url=''") {
		t.Fatal("expected empty forgejo url when unset")
	}
}

func TestGitHubMirrorRepositoryKeptElsewhereIsSkipped(t *testing.T) {
	now := uint64(1760000000)
	oldNow, oldBridge := ghmNowFunc, ghmBridgeFunc
	ghmNowFunc = func() uint64 { return now }
	ghmBridgeFunc = func(_, capability string) (bridgeAnswer, bool) {
		if capability != "git.rules.where" {
			return bridgeAnswer{}, false
		}
		return bridgeAnswer{Command: "rules-tool", Words: []string{"check", "remote"}}, true
	}
	t.Cleanup(func() {
		ghmNowFunc = oldNow
		ghmBridgeFunc = oldBridge
	})

	settings, err := ghmParseSettings("owners = [\"octocat\"]\n[forgejo]\nurl = \"http://f:3000\"\nssh = \"git@f\"\norg = \"gh\"\n")
	if err != nil {
		t.Fatal(err)
	}
	script := ghmMirrorScript(settings, t.TempDir())
	if !strings.Contains(script, `"$c" 'check' 'remote' --repo "$1" forgejo "$2"`) {
		t.Fatalf("missing bridge invocation:\n%s", script)
	}
	if !strings.Contains(script, "command -v rules-tool") {
		t.Fatalf("missing command lookup:\n%s", script)
	}
	if strings.Index(script, `kept_elsewhere "$dir"`) >= strings.Index(script, `/api/v1/orgs/$org/repos`) {
		t.Fatal("kept_elsewhere must run before creating Forgejo repo")
	}
	report, err := ghmParseReport("box", fmt.Sprintf(
		"settings=1\ntoml:owners = [\"octocat\"]\nrepo=octocat/a|ok|ok|1|\nrepo=octocat/private|ok|elsewhere|1|its rules keep it out of gh\nfinished=%d\n", now,
	))
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != "ok" {
		t.Fatalf("status = %q", report.Status)
	}
	if !strings.Contains(ghmText(report), "skipped   octocat/private: their rules keep them out") {
		t.Fatalf("text missing skipped note:\n%s", ghmText(report))
	}
}

func TestGitHubMirrorLockedKeyringIsNamed(t *testing.T) {
	home := t.TempDir()
	bin := filepath.Join(home, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"gh":     "echo 'Try authenticating with:  gh auth login' >&2; exit 4",
		"busctl": "echo 'b true'",
	} {
		p := filepath.Join(bin, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	settings, err := ghmParseSettings(`owners = ["octocat"]`)
	if err != nil {
		t.Fatal(err)
	}
	script := ghmMirrorScript(settings, home)
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = append(os.Environ(), "HOME="+home, "PATH="+bin+":"+os.Getenv("PATH"))
	out, _ := cmd.CombinedOutput()
	raw, _ := os.ReadFile(filepath.Join(home, ghmState, "last"))
	last := string(raw)
	if !strings.Contains(last, "owner=octocat|failed|gh's sign-in is in the login keyring, which is locked") {
		t.Fatalf("last = %q\nout = %s", last, string(out))
	}
}

func TestGitHubMirrorOnlyNewPushesAreFetched(t *testing.T) {
	home := t.TempDir()
	bin := filepath.Join(home, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"gh":  `cat "$HOME/list"`,
		"git": "for a; do last=$a; done\ncase \" $* \" in\n  *\" init \"*) mkdir -p \"$last\" ;;\n  *\" fetch \"*) echo \"$2\" >> \"$HOME/fetches\"; [ ! -e \"$HOME/fail\" ] ;;\nesac",
	} {
		p := filepath.Join(bin, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	settings, err := ghmParseSettings(`owners = ["octocat"]`)
	if err != nil {
		t.Fatal(err)
	}
	script := ghmMirrorScript(settings, home)
	pathEnv := bin + ":" + os.Getenv("PATH")
	night := func(list string, fail bool) (int, string) {
		if err := os.WriteFile(filepath.Join(home, "list"), []byte(list), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(filepath.Join(home, "fetches"))
		if fail {
			_ = os.WriteFile(filepath.Join(home, "fail"), nil, 0o600)
		} else {
			_ = os.Remove(filepath.Join(home, "fail"))
		}
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = append(os.Environ(), "HOME="+home, "PATH="+pathEnv)
		_ = cmd.Run()
		fetches, _ := os.ReadFile(filepath.Join(home, "fetches"))
		lines := 0
		for _, l := range strings.Split(strings.TrimSpace(string(fetches)), "\n") {
			if l != "" {
				lines++
			}
		}
		last, _ := os.ReadFile(filepath.Join(home, ghmState, "last"))
		return lines, string(last)
	}
	both := "a|false|2026-11-16T10:00:00Z\nb|false|2026-11-16T11:00:00Z\n"
	first, _ := night(both, false)
	quiet, last := night(both, false)
	one, afterPush := night("a|false|2026-11-17T08:00:00Z\nb|false|2026-11-16T11:00:00Z\n", true)
	retried, _ := night("a|false|2026-11-17T08:00:00Z\nb|false|2026-11-16T11:00:00Z\n", false)
	if first != 2 {
		t.Fatalf("first = %d, want 2", first)
	}
	if quiet != 0 || !strings.Contains(last, "repo=octocat/a|unchanged|-|") {
		t.Fatalf("quiet = %d, last = %s", quiet, last)
	}
	if one != 1 || !strings.Contains(afterPush, "repo=octocat/a|failed|") || !strings.Contains(afterPush, "repo=octocat/b|unchanged|") {
		t.Fatalf("one = %d, afterPush = %s", one, afterPush)
	}
	if retried != 1 {
		t.Fatalf("retried = %d, want 1", retried)
	}
	report, err := ghmParseReport("box", "settings=1\ntoml:owners = [\"octocat\"]\n"+last)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(report.Detail, "2 unchanged on GitHub") {
		t.Fatalf("detail = %q", report.Detail)
	}
}

func TestGitHubMirrorForgejoCopyWithExtraCommitsIsHeld(t *testing.T) {
	needsPOSIXShell(t)
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	home := t.TempDir()
	bin := filepath.Join(home, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"gh":   `cat "$HOME/list"`,
		"curl": `echo 201`,
	} {
		p := filepath.Join(bin, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	token := filepath.Join(home, ghpTokenFile)
	if err := os.MkdirAll(filepath.Dir(token), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(token, []byte("t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitconfig := filepath.Join(home, "gitconfig")
	cfg := fmt.Sprintf("[url \"%s/gh/\"]\n\tinsteadOf = https://github.com/\n[url \"%s/fj/\"]\n\tinsteadOf = git@f:\n[user]\n\tname = Test\n\temail = test@example.com\n", home, home)
	if err := os.WriteFile(gitconfig, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun := func(args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Env = append(os.Environ(), "HOME="+home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+gitconfig)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	gh := filepath.Join(home, "gh", "octocat", "a.git")
	fj := filepath.Join(home, "fj", "copies", "a.git")
	work := filepath.Join(home, "work")
	gitRun("init", "-q", "--bare", "-b", "main", gh)
	gitRun("init", "-q", "--bare", "-b", "main", fj)
	gitRun("init", "-q", "-b", "main", work)
	gitRun("-C", work, "commit", "-q", "--allow-empty", "-m", "one")
	gitRun("-C", work, "push", "-q", gh, "main")

	settings, err := ghmParseSettings("owners = [\"octocat\"]\n[forgejo]\nurl = \"http://f:3000\"\nssh = \"git@f\"\norg = \"copies\"\n")
	if err != nil {
		t.Fatal(err)
	}
	script := ghmMirrorScript(settings, home)
	pathEnv := bin + ":/usr/bin:/bin"
	night := func(pushedAt string) string {
		if err := os.WriteFile(filepath.Join(home, "list"), []byte(fmt.Sprintf("a|false|%s\n", pushedAt)), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = append(os.Environ(), "HOME="+home, "PATH="+pathEnv, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+gitconfig)
		_ = cmd.Run()
		last, _ := os.ReadFile(filepath.Join(home, ghmState, "last"))
		return string(last)
	}
	first := night("2026-12-01T10:00:00Z")
	gitRun("-C", work, "commit", "-q", "--allow-empty", "-m", "made while GitHub was down")
	gitRun("-C", work, "push", "-q", fj, "main")
	made := gitRun("-C", work, "rev-parse", "HEAD")
	second := night("2026-12-02T10:00:00Z")
	kept := gitRun("-C", fj, "rev-parse", "main")
	if !strings.Contains(first, "repo=octocat/a|ok|ok|") {
		t.Fatalf("first = %s", first)
	}
	if !strings.Contains(second, "repo=octocat/a|ok|held|") || !strings.Contains(second, "commits GitHub lacks on main") {
		t.Fatalf("second = %s", second)
	}
	if kept != made {
		t.Fatalf("Forgejo commit overwritten: kept %s, want %s", kept, made)
	}
	report, err := ghmParseReport("box", "settings=1\ntoml:owners = [\"octocat\"]\n"+second)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Repos) != 1 || !report.Repos[0].Failed() {
		t.Fatalf("held copy should count as failed: %+v", report.Repos)
	}
}

func TestGitHubMirrorCLIFlow(t *testing.T) {
	oldRun, oldNow := ghmRunFunc, ghmNowFunc
	now := uint64(1760000000)
	ghmNowFunc = func() uint64 { return now }
	t.Cleanup(func() {
		ghmRunFunc = oldRun
		ghmNowFunc = oldNow
	})
	var scripts []string
	statusOut := fmt.Sprintf("settings=1\ntoml:owners = [\"octocat\"]\nrepo=octocat/a|ok|-|12|\nfinished=%d\ntotal=12\n", now)
	ghmRunFunc = func(_, _ string, script string, _ time.Duration) (bool, string, error) {
		scripts = append(scripts, script)
		return true, statusOut, nil
	}
	var buf bytes.Buffer
	err := runGitHubMirrorStatus(cli.Options{JSON: true, Devices: []string{"box"}}, &buf)
	if err != nil {
		t.Fatal(err)
	}
	var got GitHubMirrorReport
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("json %q: %v", buf.String(), err)
	}
	if got.SchemaVersion != ghmSchema || got.Status != "ok" || got.Device != "box" {
		t.Fatalf("got = %+v", got)
	}
	buf.Reset()
	err = runGitHubMirror(cli.Options{DryRun: true, Devices: []string{"box"}, Rest: []string{"mirror"}}, &buf, t.TempDir())
	if !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("dry run err = %v, want ErrPlanned", err)
	}
	buf.Reset()
	err = runGitHubSchedule(cli.Options{Yes: true, JSON: true, Devices: []string{"box"}, Rest: []string{"schedule", "off"}}, &buf)
	if err != nil {
		t.Fatalf("schedule off err = %v", err)
	}
	if len(scripts) < 3 || !strings.Contains(scripts[len(scripts)-1], "disable --now lmice-github.timer") {
		t.Fatalf("unexpected scripts = %v", scripts)
	}
}
