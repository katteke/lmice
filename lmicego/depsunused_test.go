package main

import (
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const ownerWords = `Alex, 2026-11-08: "no i dont use those"`

func TestUnusedFileReadsBackAndRefuses(t *testing.T) {
	marks := []UnusedMark{
		{Path: "~/Documents/github/blog", Why: ownerWords, Recorded: "2026-11-08"},
		{Device: "sparebox", Path: "~/.local/bin/act", Why: ownerWords},
	}
	text := renderUnused(marks)
	back, err := parseUnused(text)
	if err != nil || len(back) != 2 || back[1] != marks[1] || back[0] != marks[0] {
		t.Fatalf("%v %+v\n%s", err, back, text)
	}
	for _, bad := range []string{
		"path = \"~/x\"\nwhy = \"y\"\n",                              // no [[unused]]
		"[[unused]]\npath = \"x\"\nwhy = \"y\"\n",                    // not a path
		"[[unused]]\npath = \"~/a/../b\"\nwhy = \"y\"\n",             // a .. step
		"[[unused]]\npath = \"~/a/\"\nwhy = \"y\"\n",                 // a trailing slash
		"[[unused]]\npath = \"/a|b\"\nwhy = \"y\"\n",                 // the probe's separator
		"[[unused]]\npath = \"~/a\"\n",                               // no why
		"[[unused]]\npath = \"~/a\"\nwhy = \"y\"\nowner = \"z\"\n",   // an unknown key
		"[[unused]]\ndevice = \"-x\"\npath = \"~/a\"\nwhy = \"y\"\n", // not a device name
		"[[unused]]\npath = \"~/a\"\nwhy = \"y\" trailing\n",         // not one string
	} {
		if _, err := parseUnused(bad); err == nil {
			t.Errorf("read: %q", bad)
		}
	}
}

func TestUnusedMarksMatchTheirPathOnly(t *testing.T) {
	marks := []UnusedMark{
		{Path: "~/Documents/github/shop/scaffolds/mobile/remote-web", Why: "every device"},
		{Device: "sparebox", Path: "~/.local/bin/act", Why: "sparebox only"},
		{Device: "sparebox", Path: "~/Documents/github/shop/scaffolds/mobile/remote-web", Why: "sparebox's own"},
		{Path: "/opt/old", Why: "absolute"},
	}
	for _, c := range []struct {
		device, home, path, want string
	}{
		{"homeserver", "/home/u", "/home/u/Documents/github/shop/scaffolds/mobile/remote-web/bun.lock", "every device"},
		{"sparebox", "/home/sam", "/home/sam/Documents/github/shop/scaffolds/mobile/remote-web/bun.lock", "sparebox's own"},
		// The rest of shop is not marked, nor a folder whose name only
		// starts the same.
		{"homeserver", "/home/u", "/home/u/Documents/github/shop/docker/caddy/go.mod", ""},
		{"homeserver", "/home/u", "/home/u/Documents/github/shop/scaffolds/mobile/remote-website/bun.lock", ""},
		{"sparebox", "/home/sam", "/home/sam/.local/bin/act", "sparebox only"},
		{"homeserver", "/home/u", "/home/u/.local/bin/act", ""},
		{"sparebox", "/home/sam", "/home/sam/.local/bin/actor", ""},
		{"vps", "/home/alex", "/opt/old/bun.lock", "absolute"},
		// Without the device's home a ~ mark matches nothing.
		{"homeserver", "", "/home/u/Documents/github/shop/scaffolds/mobile/remote-web/bun.lock", ""},
	} {
		got := ""
		if m := unusedFor(marks, c.device, c.home, c.path); m != nil {
			got = m.Why
		}
		if got != c.want {
			t.Errorf("%s %s: %q, want %q", c.device, c.path, got, c.want)
		}
	}
}

// Findings in what is marked unused are information with who said so; a
// malicious package is critical all the same, and a package that is also
// in a project in use is raised as before.
func TestUnusedFindingsAreListedNotRaised(t *testing.T) {
	d := parseDeps("homeserver", strings.Join([]string{
		"user=ops", "home=/home/u",
		"source=npm|/home/u/Documents/github/blog/package-lock.json",
		"p=left-pad|1.3.0", "p=evil-pkg|1.0.0", "p=fresh|2.0.0",
		"source=uv|/home/u/Documents/github/webapps/uv.lock",
		"p=Django|4.2.0",
		"source=pip|/home/u/Documents/github/blog/requirements.txt",
		"p=Django|4.2.0",
		"done=ok",
	}, "\n"))
	now := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	seen := &depsSeen{Devices: map[string]string{"homeserver": "2026-11-01"}, Versions: map[string]string{"npm|fresh|2.0.0": now.Add(-48 * time.Hour).Format(time.RFC3339)}}
	ads := sampleAdvisories()
	ads["PyPI"]["django"] = []advisory{{ID: "PYSEC-1", Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "5.0"}}}}}}
	marks := []UnusedMark{{Path: "~/Documents/github/blog", Why: ownerWords}}
	judgeDeps(&d, ads, seen, marks, now)
	by := map[string]DepsFinding{}
	for _, f := range d.Findings {
		by[f.Rule+" "+f.Package] = f
	}
	if f := by["vulnerability left-pad"]; f.Severity != "info" || f.Unused != ownerWords || !strings.Contains(f.Detail, "Unused (Alex, 2026-11-08") {
		t.Errorf("left-pad: %+v", f)
	}
	if f := by["young fresh"]; f.Severity != "info" || f.Unused == "" {
		t.Errorf("fresh: %+v", f)
	}
	if f := by["malware evil-pkg"]; f.Severity != "critical" || f.Unused != "" {
		t.Errorf("a malicious package in an unused project stays critical: %+v", f)
	}
	if f := by["vulnerability Django"]; f.Severity != "warn" || f.Unused != "" || len(f.Where) != 2 || !strings.HasPrefix(f.Where[0], "uv: ") || !strings.HasSuffix(f.Where[1], "requirements.txt (unused)") {
		t.Errorf("a package also in a project in use is raised, the place in use first: %+v", f)
	}
	if f := by["vulnerability left-pad"]; strings.Join(f.Where, ",") != "npm: /home/u/Documents/github/blog/package-lock.json (unused)" {
		t.Errorf("%q", f.Where)
	}
	if strings.Join(d.Unused, ";") != "~/Documents/github/blog ("+ownerWords+")" {
		t.Errorf("the marks that applied: %q", d.Unused)
	}
	text := textDeps(DepsReport{Devices: []DepsDevice{d}})
	if !strings.Contains(text, "in what is marked unused, listed and not raised: 2 finding(s)") || strings.Contains(text, "left-pad 1.3.0 has") {
		t.Errorf("%s", text)
	}
}

// A mark on a repository covers its linked worktrees wherever they lie:
// the probe names each worktree with its main checkout (from git, or from
// the .git file where git cannot answer; a submodule is no worktree), and
// a finding in one is information. A worktree of a repository not marked
// is raised as before.
func TestAMarkOnARepositoryCoversItsWorktrees(t *testing.T) {
	needsPOSIXShell(t)
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("needs git")
	}
	dir := t.TempDir()
	code := filepath.Join(dir, "code")
	git := func(where string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", where, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	writeText := func(t *testing.T, path, text string) {
		t.Helper()
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	lock := "{\n  \"lockfileVersion\": 3,\n  \"packages\": {\n    \"node_modules/left-pad\": {\n      \"version\": \"1.3.0\"\n    }\n  }\n}\n"
	for _, name := range []string{"shop", "blog"} {
		repo := filepath.Join(code, name)
		writeText(t, filepath.Join(repo, "README"), "x\n")
		git(repo, "init", "-q")
		git(repo, "add", ".")
		git(repo, "commit", "-q", "-m", "first")
		git(repo, "worktree", "add", "-q", "-b", "feature", filepath.Join(code, name+"-feature"))
		writeText(t, filepath.Join(code, name+"-feature/web/package-lock.json"), lock)
	}
	// A worktree whose repository is gone (git cannot answer: its .git
	// file names the main checkout) and a submodule's .git file.
	writeText(t, filepath.Join(code, "orphan/.git"), "gitdir: /gone/shop/.git/worktrees/orphan\n")
	writeText(t, filepath.Join(code, "orphan/package-lock.json"), lock)
	writeText(t, filepath.Join(code, "sub/.git"), "gitdir: ../.git/modules/sub\n")
	home := filepath.Join(dir, "home")
	os.MkdirAll(home, 0o755)
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(shellBlock(depsProbe))
	cmd.Env = append(os.Environ(), "HOME="+home, "DEPS_ROOTS="+code+"/", "DEPS_SYSROOT="+filepath.Join(dir, "no-system"), "DEPS_RUNTIMES=")
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	out := string(raw)
	real, _ := filepath.EvalSymlinks(code)
	for _, want := range []string{
		"worktree=" + code + "/shop-feature|" + real + "/shop\n",
		"worktree=" + code + "/blog-feature|" + real + "/blog\n",
		"worktree=" + code + "/orphan|/gone/shop\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the probe did not print %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "worktree="+code+"/sub|") {
		t.Errorf("a submodule counted as a worktree:\n%s", out)
	}
	d := parseDeps("homeserver", out)
	marks := []UnusedMark{{Path: real + "/shop", Why: ownerWords}, {Path: "/gone/shop", Why: "gone"}}
	judgeDeps(&d, sampleAdvisories(), &depsSeen{Devices: map[string]string{"homeserver": "2026-11-01"}}, marks, time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC))
	var raised, listed []string
	for _, f := range d.Findings {
		if f.Package != "left-pad" || f.Rule != "vulnerability" {
			continue
		}
		if f.Unused != "" {
			listed = append(listed, f.Where...)
		} else {
			raised = append(raised, f.Where...)
		}
	}
	if strings.Join(raised, ",") != "npm: "+code+"/blog-feature/web/package-lock.json,npm: "+code+"/orphan/package-lock.json (unused),npm: "+code+"/shop-feature/web/package-lock.json (unused)" {
		t.Errorf("raised: %q", raised)
	}
	if len(listed) != 0 {
		// One finding per package version: the blog's worktree, in use,
		// raises it; the shop's places are listed as unused in it.
		t.Errorf("listed: %q", listed)
	}
	if !strings.Contains(strings.Join(d.Unused, ";"), real+"/shop ("+ownerWords+")") || !strings.Contains(strings.Join(d.Unused, ";"), "/gone/shop (gone)") {
		t.Errorf("the marks that applied: %q", d.Unused)
	}
	// Without the blog in use, the shop's worktree alone is information.
	marks = append(marks, UnusedMark{Path: real + "/blog", Why: "also"})
	d = parseDeps("homeserver", out)
	judgeDeps(&d, sampleAdvisories(), &depsSeen{Devices: map[string]string{"homeserver": "2026-11-01"}}, marks, time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC))
	n := 0
	for _, f := range d.Findings {
		if f.Package == "left-pad" {
			n++
			if f.Severity != "info" || f.Unused == "" {
				t.Errorf("%+v", f)
			}
		}
	}
	if n == 0 {
		t.Fatal("no left-pad finding")
	}
}

// fakeFleet puts an lmice on PATH that names a fleet file in a folder of
// the test's own and two machines, and a home of its own.
func fakeFleet(t *testing.T) string {
	t.Helper()
	dir, bin := t.TempDir(), t.TempDir()
	writeText(t, filepath.Join(dir, "fleet.toml"), "")
	writeText(t, filepath.Join(bin, "lmice"), `#!/bin/sh
case "$1 $2" in
  "fleet file") printf '{"fleet_file": "`+dir+`/fleet.toml"}' ;;
  "fleet list") printf '{"this_device": "homeserver", "machines": [{"id": "homeserver", "kind": "device"}, {"id": "sparebox", "kind": "device"}]}' ;;
  *) exit 1 ;;
esac
`)
	os.Chmod(filepath.Join(bin, "lmice"), 0o755)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("LMICE_FLEET", dir)
	useFleetList(t, `{"this_device": "homeserver", "machines": [{"id": "homeserver", "kind": "device"}, {"id": "sparebox", "kind": "device"}]}`)
	setTestHome(t, t.TempDir())
	t.Setenv("XDG_STATE_HOME", "")
	return dir
}

func TestUnusedIsMarkedAndTakenBack(t *testing.T) {
	needsPOSIXShell(t)
	dir := fakeFleet(t)
	file := filepath.Join(dir, "deps", "unused.toml")
	out := new(strings.Builder)
	// Refused before anything is asked.
	for _, c := range []struct {
		devices []string
		args    []string
	}{
		{nil, nil},
		{nil, []string{"Documents/x", "--why", "w"}},
		{nil, []string{"~/a/../b", "--why", "w"}},
		{nil, []string{"~/x"}},
		{nil, []string{"~/x", "--why", "two\nlines"}},
		{nil, []string{"~/x", "--why", "w", "--anywhere"}},
		{[]string{"nosuch"}, []string{"~/x", "--why", "w"}},
		{[]string{"homeserver", "sparebox"}, []string{"~/x", "--why", "w"}},
	} {
		if err := markUnused(cli.Options{Yes: true, Devices: c.devices}, c.args, false, out); cli.ExitCode(err) != 2 {
			t.Errorf("%v %q: %v", c.devices, c.args, err)
		}
	}
	args := []string{"~/.local/bin/act", "--why", ownerWords}
	// Without -y and no terminal: exit 3; -n: the plan, exit 0; nothing written.
	if err := markUnused(cli.Options{Devices: []string{"sparebox"}}, args, false, out); cli.ExitCode(err) != 3 {
		t.Errorf("without -y: %v", err)
	}
	if err := markUnused(cli.Options{DryRun: true, Devices: []string{"sparebox"}}, args, false, out); err != cli.ErrPlanned {
		t.Errorf("-n: %v", err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("written without approval: %v", err)
	}
	if err := markUnused(cli.Options{Yes: true, Devices: []string{"sparebox"}}, args, false, out); err != nil {
		t.Fatal(err)
	}
	if err := markUnused(cli.Options{Yes: true}, []string{"~/Documents/github/blog/", "--why", ownerWords}, false, out); err != nil {
		t.Fatal(err)
	}
	_, marks, err := loadUnused()
	if err != nil || len(marks) != 2 || marks[0].Device != "sparebox" || marks[0].Path != "~/.local/bin/act" || marks[1].Path != "~/Documents/github/blog" || marks[1].Why != ownerWords {
		t.Fatalf("%v %+v", err, marks)
	}
	// The same again changes nothing; taking it back removes only it.
	out.Reset()
	if err := markUnused(cli.Options{Yes: true, Devices: []string{"sparebox"}}, args, false, out); err != nil || !strings.Contains(out.String(), "already marked") {
		t.Errorf("%v %q", err, out)
	}
	if err := markUnused(cli.Options{Yes: true}, []string{"~/.local/bin/act"}, true, out); err != nil {
		t.Fatal(err)
	}
	if _, marks, _ = loadUnused(); len(marks) != 2 {
		t.Errorf("the every-device act is not marked; sparebox's stays: %+v", marks)
	}
	if err := markUnused(cli.Options{Yes: true, Devices: []string{"sparebox"}}, []string{"~/.local/bin/act"}, true, out); err != nil {
		t.Fatal(err)
	}
	if _, marks, _ = loadUnused(); len(marks) != 1 || marks[0].Path != "~/Documents/github/blog" {
		t.Errorf("%+v", marks)
	}
	// Through lmice's command line, with -o json.
	out.Reset()
	if err := run([]string{"deps", "used", "~/Documents/github/blog", "-y", "-o", "json"}, out); err != nil || !strings.Contains(out.String(), `"changed": true`) {
		t.Errorf("%v %s", err, out)
	}
	if raw, _ := os.ReadFile(file); !strings.HasPrefix(string(raw), "# What lmice deps keeps listing") || strings.Contains(string(raw), "[[unused]]") {
		t.Errorf("%s", raw)
	}
}
