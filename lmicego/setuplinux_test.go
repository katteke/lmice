package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/cli"
)

func TestPackageScriptReportsSeparateFailures(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("omarchy-pkg-add", `if [ "$#" -gt 1 ]; then exit 1; fi
case "$1" in
  missing) echo 'error: download returned 404' >&2; echo 'transaction failed' >&2; exit 1 ;;
  broken) echo 'error: conflicting files' >&2; echo 'transaction failed' >&2; exit 1 ;;
  good) exit 0 ;;
  *) echo "unexpected package $1" >&2; exit 1 ;;
esac
`)
	write("pacman", "[ \"$3\" = good ] || [ \"$3\" = steam ] || [ \"$3\" = signal-desktop ]\n")
	for _, name := range []string{"omarchy-install-gaming-steam", "omarchy-install-service-signal"} {
		write(name, "echo "+name+" >> \"$HOME/used\"\n")
	}
	script := packageScript("omarchy-pkg-add", "pacman -Qq --", []string{"missing", "broken", "good"}, []setupCuratedPackage{{"steam", "omarchy-install-gaming-steam"}, {"signal-desktop", "omarchy-install-service-signal"}})
	cmd := exec.Command("sh", "-c", script)
	home := t.TempDir()
	cmd.Env = append(os.Environ(), "HOME="+home, "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("script: %v: %s", err, out)
	}
	used, err := os.ReadFile(filepath.Join(home, "used"))
	if err != nil || !strings.Contains(string(used), "omarchy-install-gaming-steam") || !strings.Contains(string(used), "omarchy-install-service-signal") {
		t.Fatalf("native installers: %q, %v", used, err)
	}
	done := map[string]bool{}
	for _, line := range rustLines(string(out)) {
		if name, ok := strings.CutPrefix(line, "done="); ok {
			done[name] = true
		}
	}
	r := &SetupReport{}
	for _, name := range []string{"missing", "broken", "good", "steam", "signal-desktop"} {
		r.Items = append(r.Items, SetupItem{Kind: "package", Name: name, Target: name, State: "missing"})
	}
	markPackages(r, done, string(out))
	if !strings.Contains(r.Items[0].Detail, "404") || !strings.Contains(r.Items[0].Detail, "mirror") || strings.Contains(r.Items[0].Detail, "conflicting") {
		t.Errorf("404 detail: %+v", r.Items[0])
	}
	if !strings.Contains(r.Items[1].Detail, "conflicting files") || strings.Contains(r.Items[1].Detail, "404") {
		t.Errorf("conflict detail: %+v", r.Items[1])
	}
	for _, item := range r.Items[2:] {
		if item.State != "added" || item.Detail != "" {
			t.Errorf("success: %+v", item)
		}
	}
}

func TestOmarchyClaudeDesktopNeedsLocalInstall(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		omarchy, installed, dependency bool
		want                           string
	}{
		{"missing on Omarchy", true, false, false, "unavailable"},
		{"installed on Omarchy", true, true, false, "ok"},
		{"installed dependency on Omarchy", true, true, true, "ok"},
		{"missing on Arch", false, false, false, "missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := newSetupObserved()
			o.system, o.omarchy = "arch", tc.omarchy
			o.installed["claude-desktop"], o.auto["claude-desktop"] = tc.installed, tc.dependency
			r := setupPlan("target", "source", "setup.toml", LinuxSetup{System: "arch", Packages: []string{"claude-desktop", "git"}}, o)
			judgeAvailability(r, "avail=claude-desktop|repo|omarchy|packager\navail=git|repo|extra|packager\n")
			if got := r.Items[0]; got.State != tc.want {
				t.Fatalf("Claude: %+v, want %s", got, tc.want)
			} else if tc.want == "unavailable" && (got.Detail != omarchyClaudeAction || setupAsked(got, true)) {
				t.Fatalf("local action: %+v", got)
			}
			if r.Items[1].State != "missing" {
				t.Fatalf("ordinary package: %+v", r.Items[1])
			}
			if tc.want == "unavailable" {
				r.Executed = true
				finishSetup(r)
				if r.Counts.Unavailable != 1 || r.Counts.Added != 0 {
					t.Fatalf("apply report: %+v", r)
				}
			}
		})
	}

	r := &SetupReport{System: "arch", Omarchy: true, Items: []SetupItem{{Kind: "package", Name: "other", Target: "other", State: "review"}}, filesOf: map[string][]string{"other": {"claude"}}}
	judgeAvailability(r, "avail=other|none\nhas=claude|omarchy/claude-desktop\nsi=claude-desktop|omarchy|packager\nnames=done\n")
	if got := r.Items[0]; got.State != "unavailable" || got.Target != "claude-desktop" || got.Detail != omarchyClaudeAction || len(r.Confirmed) != 0 {
		t.Fatalf("file lookup: %+v, confirmed: %+v", got, r.Confirmed)
	}
}

// setupStandIns makes a made-up home (alice's) with a made-up fleet whose
// devices answer through a stand-in ssh (testdata/setup/stand-in/ssh.sh,
// on PATH): dev1 is Debian with its own setup file, dev2 Omarchy, dev3
// plain Arch without sudo, hub1 the release host keeping gone1's copy. The
// Rust lmice's setup.rs was recorded against the same stand-ins. It gives
// the folder the stand-in logs each script it was sent in.
func setupStandIns(t *testing.T) string {
	t.Helper()
	needsPOSIXShell(t)
	if runtime.GOOS != "linux" {
		t.Skip("lmice setup's Linux part: run on Linux")
	}
	w := t.TempDir()
	home := filepath.Join(w, "home", "alice")
	write := func(path, text string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	devices := [][2]string{{"box1", "20"}, {"dev1", "31"}, {"dev2", "32"}, {"dev3", "33"}, {"hub1", "34"}}
	list := "schema_version = 1\n"
	fleet := "[fleet]\nname = \"t\"\nrelease_host = \"hub1\"\n\n[fleet.sources]\nother = \"https://example.org/alice/other.git\"\n"
	for _, d := range devices {
		list += "\n[[devices]]\nid = \"" + d[0] + "\"\ntarget = \"alice@100.64.0." + d[1] + "\"\n"
		fleet += "\n[[device]]\nname = \"" + d[0] + "\"\nssh = \"alice@100.64.0." + d[1] + "\"\n"
	}
	write(filepath.Join(home, ".config", "linuxmice", "fleet.toml"), list, 0o600)
	write(filepath.Join(home, ".config", "linuxmice", "fleet", "t.toml"), fleet, 0o600)
	write(filepath.Join(home, ".local", "state", "linuxmice", "fleet", "id_ed25519"), "not a real key\n", 0o600)
	stand := filepath.Join("testdata", "setup", "stand-in")
	entries, err := os.ReadDir(stand)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(stand, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if e.Name() == "ssh.sh" {
			write(filepath.Join(w, "bin", "ssh"), string(data), 0o755)
		} else {
			write(filepath.Join(w, "fixtures", e.Name()), string(data), 0o644)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("PATH", filepath.Join(w, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("USER", "alice")
	for _, v := range []string{"XDG_STATE_HOME", "XDG_CONFIG_HOME", "SSH_CONNECTION", "SSH_CLIENT", "LMICE_RELEASE_HOST", "LINUXMICE_CONFIG"} {
		t.Setenv(v, "")
	}
	t.Cleanup(func() { cli.ChangeApproved, cli.PendingPlan = false, nil })
	return filepath.Join(w, "log")
}

// The lines the Rust lmice's setup.rs answered, against the same
// stand-ins: testdata/setup holds its output, its error and its exit code,
// and the SHA-256 of every script it sent. lmice-go gives them byte for
// byte, and sends the same scripts in the same order.
func TestSetupAnswersAsTheRustLmiceDid(t *testing.T) {
	lines := map[string]struct {
		env  map[string]string
		args []string
	}{
		"look-dev1":           {nil, []string{"setup", "-d", "dev1"}},
		"look-dev1-json":      {nil, []string{"setup", "-d", "dev1", "-o", "json"}},
		"look-dev2-like":      {nil, []string{"setup", "-d", "dev2", "--like", "dev1"}},
		"look-dev2-like-json": {nil, []string{"setup", "--device=dev2", "--like=dev1", "--format", "json"}},
		"look-dev2-nolists":   {map[string]string{"FAKE_FILES": "files=missing"}, []string{"setup", "-d", "dev2", "--like", "dev1"}},
		"look-dev2-down":      {map[string]string{"FAKE_DOWN": "dev2"}, []string{"setup", "-d", "dev2", "--like", "dev1"}},
		"look-dev3-gone":      {nil, []string{"setup", "-d", "dev3", "--like", "gone1"}},
		"look-dev1-gone":      {nil, []string{"setup", "-d", "dev1", "--like", "gone1"}},
		"look-dev3-none":      {nil, []string{"setup", "-d", "dev3"}},
		"look-unknown":        {nil, []string{"setup", "-d", "nosuch", "--like", "dev1"}},
		"look-hub-down":       {map[string]string{"FAKE_DOWN": "dev1"}, []string{"setup", "-d", "dev2", "--like", "dev1"}},
		"save-n":              {nil, []string{"setup", "save", "-d", "dev1", "-n"}},
		"save-noyes":          {nil, []string{"setup", "save", "-d", "dev1"}},
		"save-n-json":         {nil, []string{"setup", "save", "-d", "dev1", "-n", "-o", "json"}},
		"save-dev2-n":         {nil, []string{"setup", "save", "-d", "dev2", "-n"}},
		"save-y":              {nil, []string{"setup", "save", "-d", "dev1", "-y"}},
		"save-y-json":         {nil, []string{"setup", "save", "-d", "dev1", "-y", "-o", "json"}},
		"save-y-hubfail":      {map[string]string{"FAKE_WRITE": "hub1"}, []string{"setup", "save", "-d", "dev1", "-y"}},
		"save-y-fail":         {map[string]string{"FAKE_WRITE": "dev1"}, []string{"setup", "save", "-d", "dev1", "-y"}},
		"save-y-dev2":         {nil, []string{"setup", "save", "-d", "dev2", "-y"}},
		"confirm-n":           {nil, []string{"setup", "confirm", "python3-requests", "code", "--for", "arch", "-d", "dev1", "-n"}},
		"confirm-named-n":     {nil, []string{"setup", "confirm", "nosuchpkg=nosuch-tools", "fd-find", "--for", "arch", "-d", "dev1", "-n"}},
		"confirm-noyes":       {nil, []string{"setup", "confirm", "python3-requests", "--for", "arch", "-d", "dev1"}},
		"confirm-y":           {nil, []string{"setup", "confirm", "python3-requests", "nosuchpkg=nosuch-tools", "--for", "arch", "-d", "dev1", "-y"}},
		"confirm-y-json":      {nil, []string{"setup", "confirm", "python3-requests", "--for", "arch", "-d", "dev1", "-y", "-o", "json"}},
		"confirm-already":     {nil, []string{"setup", "confirm", "wireguard-tools", "--for", "arch", "-d", "dev1", "-y"}},
		"confirm-aur":         {nil, []string{"setup", "confirm", "code=aur/code", "--for", "arch", "-d", "dev1", "-y"}},
		"confirm-notlisted":   {nil, []string{"setup", "confirm", "vim", "--for", "arch", "-d", "dev1", "-y"}},
		"confirm-same":        {nil, []string{"setup", "confirm", "git", "--for", "debian", "-d", "dev1", "-y"}},
		"confirm-badsys":      {nil, []string{"setup", "confirm", "git", "--for", "macos", "-d", "dev1", "-y"}},
		"confirm-skip":        {nil, []string{"setup", "confirm", "libfoo-dev", "--for", "arch", "-d", "dev1", "-y"}},
		"confirm-gone-y":      {map[string]string{"FAKE_DOWN": "dev1"}, []string{"setup", "confirm", "python3-requests", "--for", "arch", "-d", "dev1", "-y"}},
		"confirm-hubfail":     {map[string]string{"FAKE_WRITE": "hub1"}, []string{"setup", "confirm", "python3-requests", "--for", "arch", "-d", "dev1", "-y"}},
		"apply-n":             {nil, []string{"setup", "apply", "-d", "dev2", "--like", "dev1", "-n"}},
		"apply-noyes":         {nil, []string{"setup", "apply", "-d", "dev2", "--like", "dev1"}},
		"apply-n-json":        {nil, []string{"setup", "apply", "-d", "dev2", "--like", "dev1", "-n", "-o", "json"}},
		"apply-nothing":       {nil, []string{"setup", "apply", "-d", "dev3", "--like", "dev3"}},
		"apply-y":             {nil, []string{"setup", "apply", "-d", "dev2", "--like", "dev1", "-y"}},
		"apply-y-json":        {nil, []string{"setup", "apply", "-d", "dev2", "--like", "dev1", "-y", "-o", "json"}},
		"apply-y-fail":        {map[string]string{"FAKE_FAIL": "python-requests,org.example.Other,node@22.1.0,release"}, []string{"setup", "apply", "-d", "dev2", "--like", "dev1", "-y"}},
		"apply-y-own":         {nil, []string{"setup", "apply", "-d", "dev1", "-y"}},
		"apply-y-dev3":        {nil, []string{"setup", "apply", "-d", "dev3", "--like", "dev1", "-y"}},
		"apply-y-gone":        {nil, []string{"setup", "apply", "-d", "dev3", "--like", "gone1", "-y"}},
	}
	dir := filepath.Join("testdata", "setup")
	exits, err := os.ReadFile(filepath.Join(dir, "exits.txt"))
	if err != nil {
		t.Fatal(err)
	}
	sent, err := os.ReadFile(filepath.Join(dir, "scripts.txt"))
	if err != nil {
		t.Fatal(err)
	}
	scripts := map[string][]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(sent)), "\n") {
		name, sum, _ := strings.Cut(line, " ")
		scripts[name] = append(scripts[name], sum)
	}
	log := setupStandIns(t)
	for _, line := range strings.Split(strings.TrimSpace(string(exits)), "\n") {
		name, code, _ := strings.Cut(line, " ")
		c, ok := lines[name]
		if !ok {
			t.Fatalf("no command line for %s", name)
		}
		t.Run(name, func(t *testing.T) {
			for _, v := range []string{"FAKE_FILES", "FAKE_DOWN", "FAKE_WRITE", "FAKE_FAIL", "FAKE_BAD"} {
				t.Setenv(v, c.env[v])
			}
			t.Setenv("LOGCASE", name)
			cli.ChangeApproved, cli.PendingPlan = false, nil
			var out bytes.Buffer
			err := run(c.args, &out)
			want, _ := os.ReadFile(filepath.Join(dir, name+".out"))
			if out.String() != string(want) {
				t.Errorf("lmice %s:\ngot:\n%s\nwant:\n%s", strings.Join(c.args, " "), out.String(), want)
			}
			if code != "0" && code != "3" {
				said, _ := os.ReadFile(filepath.Join(dir, name+".err"))
				if err == nil || err.Error()+"\n" != string(said) {
					t.Errorf("lmice %s: error %v, want %s", strings.Join(c.args, " "), err, said)
				}
			}
			if got := strconv.Itoa(cli.ExitCode(err)); got != code {
				t.Errorf("exit %s, want %s (%v)", got, code, err)
			}
			got, _ := filepath.Glob(filepath.Join(log, name+"-[0-9][0-9][0-9].script"))
			slices.Sort(got)
			var sums []string
			for _, f := range got {
				data, err := os.ReadFile(f)
				if err != nil {
					t.Fatal(err)
				}
				sum := sha256.Sum256(data)
				sums = append(sums, hex.EncodeToString(sum[:]))
			}
			if !slices.Equal(sums, scripts[name]) {
				t.Errorf("lmice %s sent %d scripts, not the %d expected (got %v, want %v; logged in %s)", strings.Join(c.args, " "), len(sums), len(scripts[name]), sums, scripts[name], log)
			}
		})
	}
}

// The scripts a rebuild's setup step sends that no recorded line does:
// mise's install on Debian, the language versions' defaults, the trim of
// mise's settings. Each reads as sh, and the trim, run on a made-up
// settings file, comments out the workbench's tools (a multi-line list
// whole) and keeps the file as it was.
func TestSetupScriptsReadAndTrimMiseSettings(t *testing.T) {
	needsPOSIXShell(t)
	for name, script := range map[string]string{
		"mise debian":  miseScript("debian"),
		"mise arch":    miseScript("arch"),
		"defaults":     runtimeDefaultsScript([]string{"node@24.2.0", "uv@0.5.1"}),
		"trim":         miseTrimScript([]string{"ruby", "go"}),
		"activation":   miseActivationScript([]string{"bash", "zsh", "fish", "shims"}),
		"runtimes":     runtimesScript([]string{"node@24.2.0"}),
		"release deb":  releaseScript("pkg", SetupDownloaded{URL: "https://example.org/pkg.deb", SHA256: strings.Repeat("a", 64)}, "deb"),
		"release bin":  releaseScript("tool", SetupDownloaded{URL: "https://example.org/tool.tar.gz", SHA256: strings.Repeat("a", 64), Signature: "https://example.org/tool.asc", Key: "https://example.org/key", Fingerprint: strings.Repeat("A", 40), Bin: "tool"}, "bin"),
		"availability": availabilityScript("arch", "true", []setupLookupName{{"nosuch", []string{"nosuch-posix"}}}, true),
		"repos":        reposScript(`"$HOME"/'src'`, [][2]string{{"other", "git@example.org:alice/other.git"}}, map[string]string{"other": "https://example.org/alice/other.git"}),
	} {
		if out, err := exec.Command("sh", "-n", "-c", script).CombinedOutput(); err != nil {
			t.Errorf("%s does not read as sh: %v %s\n%s", name, err, out, script)
		}
	}
	home := t.TempDir()
	settings := filepath.Join(home, ".config", "mise", "config.toml")
	if err := os.MkdirAll(filepath.Dir(settings), 0o755); err != nil {
		t.Fatal(err)
	}
	before := "[tools]\nnode = \"24\"\nruby = [\n  \"3.4\",\n  \"3.3\",\n]\ngo = \"1.25\"\n\n[settings]\ngo = \"kept\"\n"
	if err := os.WriteFile(settings, []byte(before), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", miseTrimScript([]string{"ruby", "go"}))
	cmd.Env = append(os.Environ(), "HOME="+home)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got := strings.Fields(string(out)); !slices.Equal(got, []string{"trimmed=ruby", "trimmed=go"}) {
		t.Errorf("said %q", got)
	}
	after, _ := os.ReadFile(settings)
	for _, want := range []string{"node = \"24\"\n", "# ruby = [\n#   \"3.4\",\n#   \"3.3\",\n# ]\n", "# go = \"1.25\"\n", "[settings]\ngo = \"kept\"\n"} {
		if !strings.Contains(string(after), want) {
			t.Errorf("trimmed file lacks %q:\n%s", want, after)
		}
	}
	baks, _ := filepath.Glob(settings + ".bak-*")
	if len(baks) != 1 {
		t.Fatalf("backups %v", baks)
	}
	if kept, _ := os.ReadFile(baks[0]); string(kept) != before {
		t.Errorf("backup is not the file as it was:\n%s", kept)
	}
}

// A rebuild leaves the workbench out: what it names is skipped (one there
// already stays ok), and only mise tools no carried item shares a name
// with are trimmed from mise's settings.
func TestSetupLeavesTheWorkbench(t *testing.T) {
	r := &SetupReport{Items: []SetupItem{
		{"language", "ruby", "ruby", "missing", ""},
		{"runtime", "ruby@3.4.1", "ruby@3.4.1", "ok", ""},
		{"runtime", "node@24.2.0", "node@24.2.0", "missing", "with mise"},
		{"language", "node", "node", "missing", ""},
		{"repo", "notes", "git@example.org:alice/notes.git", "missing", ""},
	}}
	workbench := []SetupItemRef{{"language", "ruby"}, {"runtime", "ruby@3.4.1"}, {"runtime", "node@24.2.0"}, {"repo", "notes"}}
	leaveWorkbench(r, workbench)
	var states []string
	for _, item := range r.Items {
		states = append(states, item.State)
	}
	if !slices.Equal(states, []string{"skipped", "ok", "skipped", "missing", "skipped"}) {
		t.Errorf("states %q", states)
	}
	if want := setupNotCarried + `; carry = ["notes"] in its entry brings it`; r.Items[4].Detail != want {
		t.Errorf("detail %q", r.Items[4].Detail)
	}
	// node stays: the carried language node shares its name.
	if got := miseWorkbenchTools(r, workbench); !slices.Equal(got, []string{"ruby"}) {
		t.Errorf("trimmed %q", got)
	}
}

// lmice setup's confirm is a subcommand, and --like and --for take any value.
func TestSetupWordsAndRoute(t *testing.T) {
	_, opts, err := cli.Parse([]string{"setup", "confirm", "json", "--for", "confirm", "-d", "dev1"})
	if err != nil || !slices.Equal(opts.Rest, []string{"confirm", "json", "--for", "confirm"}) {
		t.Errorf("parse: %v %q", err, opts.Rest)
	}
	a, err := parseSetupLinux(opts.Rest)
	if err != nil || a.sub != "confirm" || a.system != "confirm" || !slices.Equal(a.names, []string{"json"}) {
		t.Errorf("setup words: %+v %v", a, err)
	}
	for _, rest := range [][]string{{"confirm", "a"}, {"confirm", "--for", "arch"}, {"bogus"}, {"apply", "--leave-workbench"}} {
		if _, err := parseSetupLinux(rest); err == nil {
			t.Errorf("%q: no usage error", rest)
		}
	}
	if commandData(cmdSetup, []string{"--like", "x", "apply"}) != dataSettings || commandData(cmdSetup, []string{"save"}) != dataMachine {
		t.Error("setup's data")
	}
}

// A repository that cannot clone (no sign-in on the device yet) fails
// only its own item: the files after it are still put in place, the run
// exits 1, and the failed line says what to run next. (A rebuild once
// stopped at its setup step this way; the rebuild's own steps after it,
// the services and the firewall, are the Rust Runner's, whose test
// a_failed_step_skips_nothing_after_it_and_a_failed_gate_skips_the_rest
// holds them.)
func TestSetupKeepsGoingPastAFailedClone(t *testing.T) {
	setupStandIns(t)
	for _, v := range []string{"FAKE_FILES", "FAKE_DOWN", "FAKE_WRITE", "FAKE_BAD"} {
		t.Setenv(v, "")
	}
	t.Setenv("FAKE_FAIL", "proj")
	t.Setenv("LOGCASE", "clone-fails")
	var out bytes.Buffer
	err := run([]string{"setup", "apply", "-d", "dev2", "--like", "dev1", "-y"}, &out)
	text := out.String()
	if got := cli.ExitCode(err); got != 1 {
		t.Errorf("exit %d, want 1 (%v)", got, err)
	}
	for _, want := range []string{
		"dev2: 20 added, 1 failed,",
		"  repos     0 of 2 in place\n    added: other\n    failed: proj - clone failed, after sign-in (no access from this device yet): sign in to its git host here, then `lmice setup apply --device dev2 --like dev1` again\n",
		"  files     0 of 2 in place\n    added: ~/.gitconfig, ~/.config/mise/config.toml\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	// All passing: the recorded output, unchanged, and exit 0.
	t.Setenv("FAKE_FAIL", "")
	t.Setenv("LOGCASE", "clone-ok")
	cli.ChangeApproved, cli.PendingPlan = false, nil
	out.Reset()
	err = run([]string{"setup", "apply", "-d", "dev2", "--like", "dev1", "-y"}, &out)
	want, _ := os.ReadFile(filepath.Join("testdata", "setup", "apply-y.out"))
	if cli.ExitCode(err) != 0 || out.String() != string(want) {
		t.Errorf("all passing: exit %d (%v), output:\n%s\nwant:\n%s", cli.ExitCode(err), err, out.String(), want)
	}
}
