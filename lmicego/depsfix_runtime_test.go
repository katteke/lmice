package main

import (
	"encoding/json"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDepsFixMovesARuntimeToItsNewestPatch(t *testing.T) {
	needsPOSIXShell(t)
	w := newFixWorld(t)
	old := filepath.Join(w.home, ".local/share/mise/installs/ruby/3.4.8")
	cfg := w.write(filepath.Join(w.home, ".config/mise/config.toml"), "[settings]\nruby = \"3.4.8\"\n\n[tools]\ngo = \"1.26.11\"\nruby = \"3.4.8\" # pinned\n", 0o644)
	// An earlier copy of the same day: the new one takes a suffix.
	w.write(cfg+".bak-"+fixToday(), "earlier\n", 0o644)
	// mise: logs, and installs by making the version's folder.
	w.write(filepath.Join(w.bin, "mise"), `#!/bin/sh
echo "mise $*" >>"$FAKE_LOG"
case "$1" in
  install) mkdir -p "$HOME/.local/share/mise/installs/${2%%@*}/${2#*@}" ;;
  where) [ -d "$HOME/.local/share/mise/installs/${2%%@*}/${2#*@}" ] ;;
esac
`, 0o755)
	finding := DepsFinding{Rule: "runtime", Severity: "warn", Ecosystem: "mise", Package: "ruby", Version: "3.4.8", Fixed: "3.4.13", Where: []string{"runtime: " + old}}
	w.before = DepsReport{Devices: []DepsDevice{{Device: "box", Status: "ok",
		Languages: []DepsLanguage{{Tool: "ruby", Version: "3.4.8", Path: old, Manager: "mise", Branch: "3.4", Latest: "3.4.13", Status: "behind",
			PinnedBy: []string{"global " + cfg + ": 3.4.8", "project /src/app/.ruby-version: 3.4.8", "project /src/other/mise.toml: 3.4"}}},
		Pins: []DepsPin{
			{Scope: "global", Tool: "ruby", Version: "3.4.8", File: cfg},
			{Scope: "project", Tool: "ruby", Version: "3.4.8", File: "/src/app/.ruby-version"},
		},
		Findings: []DepsFinding{finding, vuln("lodash", "4.0.0", "4.17.21", "GHSA-lo", "critical", "npm: /src/app/package-lock.json")}}}}
	w.after = DepsReport{Devices: []DepsDevice{{Device: "box", Status: "ok", Findings: []DepsFinding{
		{Rule: "runtime", Severity: "info", Ecosystem: "mise", Package: "ruby", Version: "3.4.8", Where: []string{"runtime: " + old}},
	}}}}

	// Refused: not a runtime's name; both selectors at once.
	if _, err := w.run("--runtime", "ruby;rm"); err == nil || !strings.Contains(err.Error(), "which runtime") {
		t.Fatalf("%v", err)
	}
	if _, err := w.run("--runtime", "ruby", "--advisory", "GHSA-lo"); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("%v", err)
	}
	out, err := w.run("--runtime", "ruby", "-n")
	if err != cli.ErrPlanned || !strings.Contains(out, "[apply] mise's ruby 3.4.8 to 3.4.13, the newest patch of its branch 3.4") ||
		!strings.Contains(out, "command: mise install ruby@3.4.13; in "+cfg+", ruby 3.4.8 becomes 3.4.13") ||
		!strings.Contains(out, "a project's pin that does not take 3.4.13 is its own step, not changed here: /src/app/.ruby-version: 3.4.8") ||
		!strings.Contains(out, "finding: mise ruby 3.4.8 (behind 3.4.13)") || strings.Contains(out, "lodash") {
		t.Fatalf("%v\n%s", err, out)
	}
	if w.log() != "" {
		t.Fatalf("the plan ran mise: %s", w.log())
	}
	w.reads = 0
	if _, err := w.run("--runtime", "ruby"); !errors.Is(err, cli.ErrNeedsApproval) || w.log() != "" {
		t.Fatalf("%v %s", err, w.log())
	}
	w.reads = 0
	out, err = w.run("--runtime", "ruby", "-y")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := w.log(); got != "mise install ruby@3.4.13\nmise where ruby@3.4.13\n" {
		t.Errorf("mise ran: %q", got)
	}
	raw, _ := os.ReadFile(cfg)
	if string(raw) != "[settings]\nruby = \"3.4.8\"\n\n[tools]\ngo = \"1.26.11\"\nruby = \"3.4.13\" # pinned\n" {
		t.Errorf("the settings file:\n%s", raw)
	}
	kept, _ := os.ReadFile(cfg + ".bak-" + fixToday() + "-1")
	if !strings.Contains(string(kept), "ruby = \"3.4.8\" # pinned") {
		t.Errorf("the copy kept: %q", kept)
	}
	if earlier, _ := os.ReadFile(cfg + ".bak-" + fixToday()); string(earlier) != "earlier\n" {
		t.Errorf("an earlier copy was written over: %q", earlier)
	}
	if !strings.Contains(out, "done: mise installed ruby@3.4.13 beside 3.4.8; the pin moved") || !strings.Contains(out, "mise ruby 3.4.8 (behind 3.4.13) in runtime: "+old+": fixed") {
		t.Errorf("%s", out)
	}
	if len(w.tweaks) != 1 || !strings.Contains(w.tweaks[0], "box deps-fix-mise-ruby-3.4.13 | mise's ruby 3.4.13 installed beside 3.4.8") || !strings.Contains(w.tweaks[0], "the global pin in "+cfg+" moved from 3.4.8 to 3.4.13") {
		t.Errorf("tweaks: %q", w.tweaks)
	}
}

func TestDepsFixNamesWhatItDoesNotDoForARuntime(t *testing.T) {
	w := newFixWorld(t)
	langs := []DepsLanguage{
		{Tool: "node", Version: "22.1.0", Path: "/n/22.1.0", Manager: "nvm", Branch: "22", Latest: "22.9.0", Status: "behind"},
		{Tool: "ruby", Version: "3.1.6", Path: "/r/3.1.6", Manager: "mise", Branch: "3.1", Latest: "3.1.7", EOL: "2025-03-31", Status: "end-of-life"},
		{Tool: "python", Version: "3.13.1", Path: "/p/3.13.1", Manager: "mise", Branch: "3.13", Latest: "3.13.9", Status: "behind"},
	}
	w.before = DepsReport{Devices: []DepsDevice{{Device: "box", Status: "ok", Languages: langs, Findings: []DepsFinding{
		{Rule: "runtime", Severity: "warn", Ecosystem: "nvm", Package: "node", Version: "22.1.0", Fixed: "22.9.0", Where: []string{"runtime: /n/22.1.0"}},
		// A vulnerability only a later branch fixes.
		{Rule: "vulnerability", Severity: "critical", Ecosystem: "Bitnami", Package: "python", Version: "3.13.1", Fixed: "3.14.2", Advisory: "GHSA-py", Advisories: []string{"GHSA-py"}, Where: []string{"runtime: /p/3.13.1"}},
	}}}}
	w.after = w.before
	out, err := w.run("--all", "-y")
	if err != cli.ErrFound || !strings.Contains(out, "[plan] nvm's node 22.1.0") || !strings.Contains(out, "command: nvm install 22.9.0") ||
		!strings.Contains(out, "command: mise install python@3.14.2") || !strings.Contains(out, "does not have the fix (3.14.2): a later branch is a person's choice") || w.log() != "" {
		t.Fatalf("%v %s\n%s", err, w.log(), out)
	}
}

// goLockWorld is an account whose mise has Go 1.26.5 and 1.26.11, whose
// settings pin "1.26" with lockfile = true and whose mise.lock names
// 1.26.5, and whose ~/.local/bin/go and gofmt are links into 1.26.5 (made
// by LinuxMice's bootstrap when owned). deps reads it with the real probe
// each time; mise is a fake that installs, and locks FAKE_LOCKS.
func goLockWorld(t *testing.T, owned bool) (w *fixWorld, lock string) {
	t.Helper()
	w = newFixWorld(t)
	inst := filepath.Join(w.home, ".local/share/mise/installs/go")
	for _, v := range []string{"1.26.5", "1.26.11"} {
		for _, c := range []string{"go", "gofmt"} {
			w.write(filepath.Join(inst, v, "bin", c), "#!/bin/sh\necho go version go"+v+"\n", 0o755)
		}
	}
	os.Symlink("./1.26.11", filepath.Join(inst, "latest"))
	for _, c := range []string{"go", "gofmt"} {
		link := filepath.Join(w.home, ".local/bin", c)
		os.MkdirAll(filepath.Dir(link), 0o755)
		if err := os.Symlink(filepath.Join(inst, "1.26.5/bin", c), link); err != nil {
			t.Fatal(err)
		}
		if owned {
			w.write(link+".linuxmice", "# Managed by LinuxMice: generated path ownership v1.\npath="+link+"\n", 0o644)
		}
	}
	w.write(filepath.Join(w.home, ".config/mise/config.toml"), "[settings]\nlockfile = true\n\n[tools]\ngo = \"1.26\"\n", 0o644)
	lock = w.write(filepath.Join(w.home, ".config/mise/mise.lock"), "[[tools.bun]]\nversion = \"1.4.5\"\nbackend = \"core:bun\"\n\n[tools.bun.\"platforms.linux-x64\"]\nurl = \"x\"\n\n[[tools.go]]\nversion = \"1.26.5\"\nbackend = \"core:go\"\n", 0o644)
	w.write(lock+".linuxmice", "# Managed by LinuxMice: generated path ownership v1.\npath="+lock+"\n", 0o644)
	w.write(filepath.Join(w.bin, "mise"), `#!/bin/sh
echo "mise $*" >>"$FAKE_LOG"
case "$1" in
  install) d="$HOME/.local/share/mise/installs/${2%%@*}/${2#*@}"; mkdir -p "$d/bin"
    for c in go gofmt; do printf '#!/bin/sh\necho go version go%s\n' "${2#*@}" >"$d/bin/$c"; chmod +x "$d/bin/$c"; done ;;
  where) [ -d "$HOME/.local/share/mise/installs/${2%%@*}/${2#*@}" ] ;;
  lock) f="$HOME/.config/mise/mise.lock"; sed "s/^version = \"1.26.5\"/version = \"$FAKE_LOCKS\"/" "$f" >"$f.new" && mv "$f.new" "$f" ;;
esac
`, 0o755)
	t.Setenv("FAKE_LOCKS", "1.26.12")
	empty := filepath.Join(w.dir, "empty")
	os.MkdirAll(empty, 0o755)
	cat := func(product string) []Cycle {
		if product == "go" {
			return []Cycle{{Cycle: "1.26", EOL: json.RawMessage(`false`), Latest: "1.26.12", LatestReleaseDate: "2026-01-02"}}
		}
		return nil
	}
	fixCollect = func(string, []Machine, string, string) (DepsReport, error) {
		w.reads++
		cmd := exec.Command("sh", "-s")
		cmd.Stdin = strings.NewReader(shellBlock(depsProbe))
		cmd.Env = []string{"PATH=" + filepath.Join(w.home, ".local/bin") + ":" + w.bin + ":/usr/bin:/bin", "HOME=" + w.home, "DEPS_ROOTS=" + empty + "/", "DEPS_SYSROOT=" + empty, "DEPS_RUNTIMES=" + filepath.Join(empty, "none")}
		raw, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v\n%s", err, raw)
		}
		d := parseDeps("box", string(raw))
		d.Findings = nil
		judgeLanguages(&d, func() catalog { return cat }, time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC))
		fixCommands(&d, false)
		return DepsReport{Devices: []DepsDevice{d}}, nil
	}
	return w, lock
}

// The Go a lock file and links run is the one read, planned and moved;
// fixed only once the account's PATH runs the new one.
func TestDepsFixMovesTheGoALockAndLinksRun(t *testing.T) {
	needsPOSIXShell(t)
	w, lock := goLockWorld(t, true)
	inst := filepath.Join(w.home, ".local/share/mise/installs/go")
	link := filepath.Join(w.home, ".local/bin/go")

	// The read: 1.26.5 is what runs, by the lock and the link; 1.26.11
	// is only installed.
	before, _ := fixCollect("", nil, "", "")
	w.reads = 0
	text := textDeps(before)
	if !strings.Contains(text, "go 1.26.5 (mise, behind of 1.26.12, pinned, run)") || !strings.Contains(text, "go 1.26.11 (mise, kept)") {
		t.Fatalf("%s", text)
	}
	for _, f := range before.Devices[0].Findings {
		if f.Version == "1.26.5" && (!strings.Contains(f.Detail, "lock "+lock+": 1.26.5") || !strings.Contains(f.Detail, "Run by "+link) || !strings.Contains(f.Detail, "though mise has 1.26.11 installed too")) {
			t.Errorf("1.26.5: %+v", f)
		}
		if f.Version == "1.26.11" && (f.Severity != "info" || !strings.Contains(f.Fix, "moved by go 1.26.5's own fix")) {
			t.Errorf("1.26.11: %+v", f)
		}
	}

	out, err := w.run("--runtime", "go", "-n")
	if err != cli.ErrPlanned || !strings.Contains(out, "[apply] mise's go 1.26.5 to 1.26.12") || strings.Contains(out, "1.26.11 to") ||
		!strings.Contains(out, "mise lock -g --bump go moves "+lock+" from 1.26.5 to 1.26.12") ||
		!strings.Contains(out, "the link "+link+", into 1.26.5, points to "+filepath.Join(inst, "1.26.12/bin/go")) ||
		!strings.Contains(out, "installing 1.26.12 alone would leave 1.26.5 running") ||
		!strings.Contains(out, "LinuxMice's bootstrap owns "+lock) {
		t.Fatalf("%v\n%s", err, out)
	}
	if w.log() != "" {
		t.Fatalf("the plan ran mise: %s", w.log())
	}

	w.reads = 0
	out, err = w.run("--runtime", "go", "-y")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := w.log(); got != "mise install go@1.26.12\nmise where go@1.26.12\nmise lock -g --bump go\n" {
		t.Errorf("mise ran: %q", got)
	}
	if raw, _ := os.ReadFile(lock); !strings.Contains(string(raw), "version = \"1.26.12\"") {
		t.Errorf("the lock:\n%s", raw)
	}
	if kept, _ := os.ReadFile(lock + ".bak-" + fixToday()); !strings.Contains(string(kept), "version = \"1.26.5\"") {
		t.Errorf("the lock kept: %q", kept)
	}
	for _, c := range []string{"go", "gofmt"} {
		if to, _ := os.Readlink(filepath.Join(w.home, ".local/bin", c)); to != filepath.Join(inst, "1.26.12/bin", c) {
			t.Errorf("%s leads to %s", c, to)
		}
	}
	if !strings.Contains(out, "in runtime: "+filepath.Join(inst, "1.26.5")+": fixed") {
		t.Errorf("%s", out)
	}
}

// What deps fix cannot move (a link LinuxMice does not own) leaves the
// old Go running: named in the plan, and not recorded as fixed.
func TestDepsFixDoesNotCallAGoStillRunFixed(t *testing.T) {
	needsPOSIXShell(t)
	w, _ := goLockWorld(t, false)
	link := filepath.Join(w.home, ".local/bin/go")
	out, err := w.run("--runtime", "go", "-y")
	if err != cli.ErrFound || !strings.Contains(out, link+" leads into 1.26.5 and LinuxMice does not own it") || strings.Contains(out, ": fixed") ||
		!strings.Contains(out, "go 1.26.5 (behind 1.26.12) in runtime: "+filepath.Join(w.home, ".local/share/mise/installs/go/1.26.5")+": still there") {
		t.Fatalf("%s", out)
	}
	if to, _ := os.Readlink(link); !strings.Contains(to, "1.26.5") {
		t.Errorf("a link not LinuxMice's was changed: %s", to)
	}
}

// A lock that mise would move past the planned version (a newer patch
// still under the release age) is put back, and nothing is linked.
func TestDepsFixPutsBackALockMiseMovesElsewhere(t *testing.T) {
	needsPOSIXShell(t)
	w, lock := goLockWorld(t, true)
	t.Setenv("FAKE_LOCKS", "1.26.13")
	out, _ := w.run("--runtime", "go", "-y")
	if raw, _ := os.ReadFile(lock); !strings.Contains(string(raw), "version = \"1.26.5\"") {
		t.Errorf("the lock was not put back:\n%s", raw)
	}
	if to, _ := os.Readlink(filepath.Join(w.home, ".local/bin/go")); !strings.Contains(to, "1.26.5") {
		t.Errorf("linked after a failed lock: %s", to)
	}
	if !strings.Contains(out, "mise lock locks go 1.26.13, not 1.26.12") || strings.Contains(out, ": fixed") {
		t.Fatalf("%s", out)
	}
}

func TestDepsFixMovesLinksPastAnOrphanLock(t *testing.T) {
	needsPOSIXShell(t)
	w, lock := goLockWorld(t, true)
	w.write(filepath.Join(w.home, ".config/mise/config.toml"), "[settings]\nlockfile = true\n", 0o644)
	out, err := w.run("--runtime", "go", "-y")
	if err != nil || !strings.Contains(out, "has no matching global selector and is left unchanged") || !strings.Contains(out, ": fixed") {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := w.log(); got != "mise install go@1.26.12\nmise where go@1.26.12\n" {
		t.Fatalf("mise ran: %q", got)
	}
	if raw, _ := os.ReadFile(lock); !strings.Contains(string(raw), "version = \"1.26.5\"") {
		t.Errorf("orphan lock changed: %s", raw)
	}
	if to, _ := os.Readlink(filepath.Join(w.home, ".local/bin/go")); !strings.Contains(to, "1.26.12") {
		t.Errorf("link did not move: %s", to)
	}
}

func TestOrphanLockKeepsOldRuntimeAdvisoryVisible(t *testing.T) {
	d := DepsDevice{Languages: []DepsLanguage{
		{Tool: "go", Manager: "mise", Version: "1.26.5", Path: "/go/1.26.5"},
		{Tool: "go", Manager: "mise", Version: "1.26.12", Path: "/go/1.26.12"},
	}, Pins: []DepsPin{{Scope: "lock", Tool: "go", Version: "1.26.5", File: "/config/mise.lock"}},
		Runs:     []DepsRun{{Kind: "path", Tool: "go", Command: "/bin/go", Target: "/go/1.26.12/bin/go"}},
		Findings: []DepsFinding{{Rule: "vulnerability", Severity: "critical", Package: "stdlib", Version: "1.26.5", Where: []string{"runtime: /go/1.26.5"}}}}
	judgeLanguages(&d, func() catalog {
		return func(string) []Cycle {
			return []Cycle{{Cycle: "1.26", Latest: "1.26.12", EOL: json.RawMessage(`false`)}}
		}
	}, time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC))
	if len(d.Findings) == 0 || d.Findings[0].Rule != "vulnerability" || d.Findings[0].Severity != "info" {
		t.Fatalf("old runtime advisory lost: %+v", d.Findings)
	}
}

// After a runtime's fix, what the account's PATH runs is read again: a
// fix that left it on the old install is not fixed, even with no finding.
func TestARuntimeFixIsFixedOnlyWhenWhatRunsMoved(t *testing.T) {
	place := "runtime: /m/go/1.26.5"
	d := &FixDevice{Device: "box", Steps: []*FixStep{{Action: "apply", Outcome: "done", Place: place,
		rt:   &fixRuntime{tool: "go", from: "1.26.5", to: "1.26.12", runs: "/h/.local/bin/go"},
		pkgs: []fixPkg{{Eco: "mise", Name: "go", Version: "1.26.5", Fixed: "1.26.12"}}}}}
	read := func(version string) DepsReport {
		return DepsReport{Devices: []DepsDevice{{Device: "box", Status: "ok", Runs: []DepsRun{{Kind: "path", Tool: "go", Command: "/h/.local/bin/go", Version: version}}}}}
	}
	for version, want := range map[string]string{"1.26.12": "fixed", "1.26.5": "still there", "": "still there"} {
		r := fixResults(d, read(version), nil)
		if len(r) != 1 || r[0].Outcome != want {
			t.Errorf("runs %q: %+v", version, r)
		}
	}
}
