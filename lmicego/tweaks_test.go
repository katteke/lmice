package main

import (
	"context"
	"errors"
	"io"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

const spareboxWifi = `# a person's comment
[[tweak]]
name = "broadcom-wifi"
what = "Wi-Fi stays up"
why = "the \"b43\" card drops"   # why it exists
since = "2026-08-11"
paths = [
  "/etc/modprobe.d/b43.conf",
  "/usr/local/sbin/wifi-*",  # the helpers
]
units = ["wifi-keepalive", "wifi-stabilize.service"]
packages = ["firmware-b43-installer"]

[[tweak]]
name = "hdmi-stable"
what = "No black flashes on the TV"
why = ""
kernel = ["i915.*"]
shell = ["ll"]
`

func TestTheTweaksFileReadsAndWritesTheSameTweaks(t *testing.T) {
	tweaks, err := parseTweaks(spareboxWifi)
	if err != nil {
		t.Fatal(err)
	}
	if len(tweaks) != 2 || tweaks[0].Why != `the "b43" card drops` || len(tweaks[0].Paths) != 2 || tweaks[1].Kernel[0] != "i915.*" {
		t.Fatalf("parsed: %+v", tweaks)
	}
	again, err := parseTweaks(writeTweaks("sparebox", tweaks))
	if err != nil {
		t.Fatalf("its own output: %v\n%s", err, writeTweaks("sparebox", tweaks))
	}
	if !reflect.DeepEqual(again, tweaks) {
		t.Fatalf("round trip:\n%+v\n%+v", tweaks, again)
	}
}

func TestATweaksFileIsNeverHalfUnderstood(t *testing.T) {
	for _, bad := range []string{
		"name = \"x\"", // before [[tweak]]
		"[[tweak]]\nname = \"x\"\ncolour = \"red\"",        // unknown key
		"[[tweak]]\nname = \"x\"\npaths = \"/etc/x\"",      // a list as a string
		"[[tweak]]\nname = \"x y\"",                        // not a plain name
		"[[tweak]]\nname = \"x\"\n[[tweak]]\nname = \"x\"", // twice
		"[[tweak]]\nname = \"x\"\nwhat = \"no end",         // open string
		"[[tweak]]\nname = \"x\"\n[tweak]",                 // a plain table
	} {
		if _, err := parseTweaks(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestATweakCoversItsOwnChangesOnly(t *testing.T) {
	tweaks, _ := parseTweaks(spareboxWifi)
	wifi, hdmi := tweaks[0], tweaks[1]
	for _, c := range []Change{
		{Kind: "file", Item: "/etc/modprobe.d/b43.conf"},
		{Kind: "file", Item: "/usr/local/sbin/wifi-keepalive"},
		{Kind: "file", Item: "/etc/systemd/system/wifi-keepalive.service"},
		{Kind: "file", Item: "/etc/systemd/system/wifi-stabilize.service.d/override.conf"},
		{Kind: "unit", Item: "wifi-keepalive.service"},
		{Kind: "package", Item: "firmware-b43-installer"},
	} {
		if !covers(wifi, c) {
			t.Errorf("broadcom-wifi should cover %+v", c)
		}
	}
	for _, c := range []Change{
		{Kind: "file", Item: "/etc/modprobe.d/i915-hdmi-stable.conf"},
		{Kind: "file", Item: "/usr/local/sbin/other"},
		{Kind: "unit", Item: "ytdlp-web.service"},
		{Kind: "kernel", Item: "i915.enable_fbc=0"},
	} {
		if covers(wifi, c) {
			t.Errorf("broadcom-wifi should not cover %+v", c)
		}
	}
	if !covers(hdmi, Change{Kind: "kernel", Item: "i915.enable_fbc=0"}) || !covers(hdmi, Change{Kind: "shell", Item: "ll"}) {
		t.Error("hdmi-stable should cover its kernel argument and shell name")
	}
	removed := Tweak{Name: "x", Paths: []string{"!/etc/apparmor.d/nautilus"}}
	if !covers(removed, Change{Kind: "file", Item: "/etc/apparmor.d/nautilus"}) {
		t.Error("!PATH covers the file it removed")
	}
	if script := presenceScript([]Tweak{removed}); !strings.Contains(script, "case \"$1\" in yes) have path '!/etc/apparmor.d/nautilus' no;; no) have path '!/etc/apparmor.d/nautilus' yes;;") {
		t.Errorf("!PATH is there when it is gone:\n%s", script)
	}
	home := Tweak{Name: "x", Paths: []string{"~/.local/bin/claudeunsafe"}}
	if !covers(home, Change{Kind: "file", Item: "/home/u/.local/bin/claudeunsafe"}) || covers(home, Change{Kind: "file", Item: "/etc/claudeunsafe"}) {
		t.Error("~/ stands for a user's home, and only that")
	}
}

func TestChangesComeFromDescribesFacts(t *testing.T) {
	m := Machine{ID: "sparebox", Kind: "device"}
	raw := strings.Join([]string{
		"custom\tchanged_conffile\t/etc/mbpfan.conf",
		"custom\tetc_file\t/etc/modprobe.d/b43.conf\t2026-08-11",
		"custom\tetc_file\t/etc/linuxmice/harden.nft\t2026-11-03",
		"custom\tprogram\t/usr/local/sbin/wifi-keepalive",
		"custom\tinstalled\tgit tmux mbpfan",
		"custom\tkernel_arg\ti915.enable_fbc=0",
		"custom\tshell\tsleep\t~/.bashrc\talias\tll",
		"runs\tuser_unit\thdmi-audio-keepalive.service\tactive",
	}, "\n")
	changes, packages := changesOf(parseDescription(raw, m))
	if packages != 3 {
		t.Fatalf("packages: %d", packages)
	}
	kinds := map[string]bool{}
	for _, c := range changes {
		kinds[c.Kind+" "+c.Item] = true
		if c.Item == "/etc/linuxmice/harden.nft" && c.Owner != "linuxmice" {
			t.Fatalf("LinuxMice's own file is LinuxMice's: %+v", c)
		}
	}
	for _, want := range []string{"file /etc/mbpfan.conf", "file /etc/modprobe.d/b43.conf", "file /usr/local/sbin/wifi-keepalive", "kernel i915.enable_fbc=0", "shell ll", "unit hdmi-audio-keepalive.service"} {
		if !kinds[want] {
			t.Errorf("missing %q in %v", want, kinds)
		}
	}
}

func TestARebuildLosesAUnitsFilesAndWhatAPatternCovers(t *testing.T) {
	// A spare: "a rebuild would come back without" named only
	// tweaks' plain paths, never their units or a ~/.local/bin/* pattern.
	m := Machine{ID: "sparebox", Kind: "device"}
	raw := strings.Join([]string{
		"custom\tetc_file\t/etc/systemd/system/motehold.service\t2026-10-16",
		"custom\tetc_file\t/etc/systemd/system/motehold.service.d/x.conf\t2026-10-16",
		"custom\tuser_program\t/home/johndoe/.local/bin/clip-tool",
		"custom\tuser_program\t/home/johndoe/.local/bin/kept-one",
		"custom\topt\t/opt/plugroot",
		"runs\tuser_unit\trustopviewer.service\tactive",
	}, "\n")
	changes, _ := changesOf(parseDescription(raw, m))
	tweaks := []Tweak{
		{Name: "drill", Units: []string{"motehold"}},
		{Name: "shortcuts", Paths: []string{"~/.local/bin/*"}},
		{Name: "viewers", Units: []string{"rustopviewer*"}},
		{Name: "plugroot", Paths: []string{"/opt/plugroot"}},
	}
	mt := MachineTweaks{Tweaks: make([]TweakState, len(tweaks))}
	for i, tw := range tweaks {
		mt.Tweaks[i].Tweak = tw
	}
	explain(&mt, tweaks, changes, []string{"~/.local/bin/kept-one"})
	got := map[string][]string{}
	for _, s := range mt.Tweaks {
		got[s.Name] = s.NotKept
	}
	want := map[string][]string{
		"drill":     {"/etc/systemd/system/motehold.service", "/etc/systemd/system/motehold.service.d/x.conf"},
		"shortcuts": {"~/.local/bin/clip-tool"},
		"viewers":   {"~/.config/systemd/user/rustopviewer.service"},
		// A folder is data the backup keeps, not a file to put back.
		"plugroot": nil,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("not kept:\n got %v\nwant %v", got, want)
	}
	if len(mt.Unexplained) != 0 {
		t.Fatalf("unexplained: %+v", mt.Unexplained)
	}
}

func TestWhatNobodyExplainedIsGroupedNeverReasoned(t *testing.T) {
	// A server: 79 changes in one list.
	changes := []Change{
		{Kind: "file", Item: "/etc/ufw/user.rules", Detail: "added 2026-10-16"},
		{Kind: "file", Item: "/usr/local/bin/plugroot", Detail: "a program added by hand"},
		{Kind: "file", Item: "/etc/systemd/system/mobailmux.service.d/20-background-priority.conf"},
		{Kind: "file", Item: "/etc/systemd/system/webdash.service.d/20-background-priority.conf"},
		{Kind: "file", Item: "/etc/systemd/system/webdash.service"},
		{Kind: "file", Item: "/etc/systemd/system/plugroot-web.service"},
		{Kind: "file", Item: "/etc/systemd/system/docker.service.d/plugroot-firewall.conf"},
		{Kind: "file", Item: "/opt/plugroot-state"},
		{Kind: "file", Item: "/etc/ufw/user6.rules", Detail: "added 2026-10-16"},
		{Kind: "file", Item: "/etc/sudoers", Detail: "a package's file, changed by hand"},
		{Kind: "shell", Item: "PATH", Detail: "export in ~/.bashrc of ops"},
		{Kind: "unit", Item: "dash.service", Detail: "a user service"},
	}
	groupUnexplained(changes)
	text := textGroups(changes, nil, 7)
	for _, want := range []string{
		"    plugroot (4): /etc/systemd/system/docker.service.d/plugroot-firewall.conf, /etc/systemd/system/plugroot-web.service, /opt/plugroot-state, /usr/local/bin/plugroot\n",
		// A drop-in goes with its unit, not with another unit's drop-in.
		"    webdash (2): /etc/systemd/system/webdash.service, /etc/systemd/system/webdash.service.d/20-background-priority.conf\n",
		"    /etc/ufw (2): user.rules (2026-10-16), user6.rules (2026-10-16)\n",
		"    /etc (1): sudoers (changed by hand)\n",
		"    shell start files (1): PATH (export in ~/.bashrc of ops)\n",
		"    user services (1): dash.service\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("lacks %q in\n%s", want, text)
		}
	}
	if strings.Index(text, "plugroot (4)") > strings.Index(text, "webdash (2)") || strings.Index(text, "webdash (2)") > strings.Index(text, "/etc/ufw") {
		t.Errorf("shared names first, the biggest first:\n%s", text)
	}
	if strings.Contains(strings.ToLower(text), "why") || strings.Contains(text, "because") {
		t.Errorf("a group says nothing about why:\n%s", text)
	}
}

func TestThePresenceProbeOnlyTakesSafeWords(t *testing.T) {
	script := presenceScript([]Tweak{{Name: "x", Paths: []string{"/etc/ok.conf", "/etc/x; rm -rf /", "~/.bashrc"}, Units: []string{"wifi-*"}}})
	// An unsafe item only ever reaches the probe as one quoted word.
	for _, line := range strings.Split(script, "\n") {
		if strings.Contains(line, "rm -rf") && line != `have path '/etc/x; rm -rf /' unknown` {
			t.Fatalf("an unsafe item reached the probe unquoted:\n%s", line)
		}
	}
	if !strings.Contains(script, "look '/etc/ok.conf';") || !strings.Contains(script, "look '/home/'*'/.bashrc' '/Users/'*'/.bashrc' '/root/.bashrc';") {
		t.Fatalf("safe items missing:\n%s", script)
	}
	// An item that cannot go in a probe is unknown, never gone.
	if !strings.Contains(script, `have path '/etc/x; rm -rf /' unknown`) {
		t.Fatalf("an unsafe item should read unknown:\n%s", script)
	}
	got := presence("have\tpath\t/etc/ok.conf\tyes\tfile\nhave\tunit\twifi-*\tno\nhave\tpath\t/etc/sudoers.d/x\tunknown\n")
	if a := got["path\t/etc/ok.conf"]; !a.yes || !a.checked || !a.file {
		t.Fatalf("a file that is there: %+v", a)
	}
	if a := got["unit\twifi-*"]; a.yes || !a.checked {
		t.Fatalf("a unit that is gone: %+v", a)
	}
	if a := got["path\t/etc/sudoers.d/x"]; a.yes || a.checked {
		t.Fatalf("unknown is not gone: %+v", a)
	}
}

// A command in a probe that reads stdin must not swallow the rest of the
// script, which arrives over the same stdin (sh -s): describe's probe had
// one, and the checks lmice tweaks adds after it were lost.
func TestAProbeCannotSwallowItsOwnScript(t *testing.T) {
	m := Machine{ID: "here"}
	out, err := runProbe(m, "here", "cat >/dev/null\n"+strings.Repeat("# padding\n", 2000)+"echo after\n", 10*time.Second)
	if err != nil || strings.TrimSpace(out) != "after" {
		t.Fatalf("got %q, %v", out, err)
	}
}

// What the second review found.
func TestTweaksMatchingAsReviewed(t *testing.T) {
	wifi := Tweak{Name: "w", Units: []string{"wifi-*", "docker"}}
	if covers(wifi, Change{Kind: "file", Item: "/etc/systemd/network/wifi-x.network"}) {
		t.Error("a unit pattern covers unit files only, in systemd's unit folders")
	}
	if !covers(wifi, Change{Kind: "unit", Item: "docker.socket"}) || !covers(wifi, Change{Kind: "file", Item: "/etc/systemd/system/docker.service.d/override.conf"}) {
		t.Error("unit docker covers docker.socket and docker.service's drop-ins")
	}
	if !covers(Tweak{Name: "k", Kernel: []string{"resume=*"}}, Change{Kind: "kernel", Item: "resume=/dev/sda2"}) {
		t.Error("a kernel pattern's * crosses /")
	}
	if !keptBy([]string{"~/.local/bin/claudeunsafe"}, "/home/u/.local/bin/claudeunsafe") {
		t.Error("~/ in the fleet file is the same file as /home/USER/ on the machine")
	}
	for _, bad := range []string{
		"[[tweak]]\nname = \"x\"\nwhy = \"a\"\nwhy = \"b\"",
		"[[tweak]]\nname = \"x\"\npaths = [\"\"]",
		"[[tweak]]\nname = \"x\"\npaths = [\"/\"]",
		"[[tweak]]\nname = \"x\"\nwhat = \"\\x41\"",
	} {
		if _, err := parseTweaks(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// note rewrites only its own tweak: a person's comments elsewhere and in it
// stay (a note once dropped every comment).
func TestNoteKeepsWhatAPersonWrote(t *testing.T) {
	text := spareboxWifi
	updated := Tweak{Name: "broadcom-wifi", What: "Wi-Fi stays up", Why: "the card drops", Paths: []string{"/etc/modprobe.d/b43.conf"}}
	out, err := withTweak(text, "sparebox", updated)
	if err != nil {
		t.Fatal(err)
	}
	for _, kept := range []string{"# a person's comment", "name = \"hdmi-stable\"", "shell = [\"ll\"]"} {
		if !strings.Contains(out, kept) {
			t.Fatalf("lost %q:\n%s", kept, out)
		}
	}
	tweaks, err := parseTweaks(out)
	if err != nil || len(tweaks) != 2 || tweaks[0].Why != "the card drops" || len(tweaks[0].Paths) != 1 {
		t.Fatalf("after the edit: %+v %v\n%s", tweaks, err, out)
	}
	added, _ := withTweak(text, "sparebox", Tweak{Name: "new-one", What: "x"})
	if !strings.Contains(added, "# a person's comment") || !strings.HasSuffix(strings.TrimSpace(added), "why = \"\"") {
		t.Fatalf("a new tweak goes at the end:\n%s", added)
	}
}

// A Mac keeps settings under ~/Library/Application Support (a tweak there
// must be able to name its file). A path may have
// spaces; quotes, $, ;, $( and newlines are refused before anything is read
// or written. The fleet is fakeFleet's with a machine box1.
func TestANotedPathMayHaveSpacesButNoShellCharacters(t *testing.T) {
	fleet, bin := t.TempDir(), t.TempDir()
	writeText(t, filepath.Join(fleet, "fleet.toml"), "")
	standIn(t, bin, "lmice", standInSpec{Answers: []standInAnswer{
		{When: "fleet file", Stdout: `{"fleet_file": ` + jsonText(filepath.Join(fleet, "fleet.toml")) + `}`},
		{When: "fleet list", Stdout: `{"this_device": "box0", "machines": [{"id": "box0", "kind": "device"}, {"id": "box1", "kind": "device"}]}`},
		{Exit: 1},
	}})
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("LMICE_FLEET", fleet)
	useFleetList(t, `{"this_device": "box0", "machines": [{"id": "box0", "kind": "device"}, {"id": "box1", "kind": "device"}]}`)
	setTestHome(t, t.TempDir())
	t.Setenv("XDG_STATE_HOME", "")
	for _, bad := range []string{
		"/etc/x'y",
		`/etc/x"y`,
		"/etc/x; rm -rf /",
		"/etc/$(id)",
		"/etc/`id`",
		"/etc/x\nrm -rf /",
		"/etc/x\ty",
		`/etc/x\y`,
		"/etc/a|b",
		" /etc/x",
		"/etc/x ",
		"/etc/a  b",
		"! /etc/x",
	} {
		err := noteTweak(cli.Options{Devices: []string{"box1"}, Yes: true}, []string{"t", "--what", "x", "--path", bad}, io.Discard)
		var usage cli.UsageError
		if !errors.As(err, &usage) || !strings.Contains(err.Error(), "a path has no quotes") {
			t.Errorf("%q: want the path refused, got %v", bad, err)
		}
	}
	// A Windows path is refused with the form that is noted instead.
	err := noteTweak(cli.Options{Devices: []string{"box1"}, Yes: true}, []string{"t", "--what", "x", "--path", `C:\Users\NAME\Documents\github\fleet\.git\config`}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "--path '~/Documents/github/fleet/.git/config'") {
		t.Errorf("a Windows path: want the ~/ form named, got %v", err)
	}
	if err := noteTweak(cli.Options{Devices: []string{"box1"}, Yes: true}, []string{"t", "--what", "x", "--path", `D:\data\x`}, io.Discard); err == nil || !strings.Contains(err.Error(), "forward slashes") {
		t.Errorf("a Windows path outside the home folder: %v", err)
	}
	// A path Git Bash rewrote (/Program Files/OpenSSH, put under Git's own
	// folder) is refused with the path that was meant.
	if err := noteTweak(cli.Options{Devices: []string{"box1"}, Yes: true}, []string{"t", "--what", "x", "--path", "C:/Program Files/Git/Program Files/OpenSSH"}, io.Discard); err == nil || !strings.Contains(err.Error(), "Git Bash rewrote") || !strings.Contains(err.Error(), "--path 'C:/Program Files/OpenSSH'") {
		t.Errorf("a path Git Bash rewrote: %v", err)
	}
	// Units and the other kinds stay one word.
	if err := noteTweak(cli.Options{Devices: []string{"box1"}, Yes: true}, []string{"t", "--what", "x", "--unit", "a b"}, io.Discard); err == nil || !strings.Contains(err.Error(), "an item has no spaces") {
		t.Errorf("a unit with a space: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fleet, "tweaks")); !os.IsNotExist(err) {
		t.Fatalf("a refused note wrote a tweaks file: %v", err)
	}
	// A path with spaces is noted as it was given.
	spaced := "~/Library/Application Support/dev.gitdcy.GitDCY/local.toml"
	if err := noteTweak(cli.Options{Devices: []string{"box1"}, Yes: true}, []string{"gitdcy-rules-file", "--what", "x", "--path", spaced}, io.Discard); err != nil {
		t.Fatal(err)
	}
	tweaks, err := loadTweaks(filepath.Join(fleet, "fleet.toml"), "box1")
	if err != nil || len(tweaks) != 1 || len(tweaks[0].Paths) != 1 || tweaks[0].Paths[0] != spaced {
		t.Fatalf("%+v %v", tweaks, err)
	}
}

// --drop-path retires one item: -n changes nothing, -y takes the path out
// of the tweak and keeps it as a dated comment in the record; a path the
// tweak does not list is refused. The fleet is box0 and box1, as above.
func TestANoteRetiresOnePathAsADatedComment(t *testing.T) {
	fleet, bin := t.TempDir(), t.TempDir()
	writeText(t, filepath.Join(fleet, "fleet.toml"), "")
	list := `{"this_device": "box0", "machines": [{"id": "box0", "kind": "device"}, {"id": "box1", "kind": "device"}]}`
	standIn(t, bin, "lmice", standInSpec{Answers: []standInAnswer{
		{When: "fleet file", Stdout: `{"fleet_file": ` + jsonText(filepath.Join(fleet, "fleet.toml")) + `}`},
		{When: "fleet list", Stdout: list},
		{Exit: 1},
	}})
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("LMICE_FLEET", fleet)
	useFleetList(t, list)
	setTestHome(t, t.TempDir())
	t.Setenv("XDG_STATE_HOME", "")
	file := tweaksPath(filepath.Join(fleet, "fleet.toml"), "box1")
	writeAt(t, file, "[[tweak]]\n# a person's comment\nname = \"monitor\"\nwhat = \"a watch\"\nwhy = \"\"\npaths = [\"/etc/systemd/system/watch.service\", \"/etc/systemd/system/watch.timer\", \"/etc/watch.conf\"]\n")
	before, _ := os.ReadFile(file)
	drop := []string{"monitor", "--drop-path", "/etc/systemd/system/watch.service", "--drop-path", "/etc/systemd/system/watch.timer"}
	if err := noteTweak(cli.Options{Devices: []string{"box1"}, DryRun: true}, drop, io.Discard); err != cli.ErrPlanned {
		t.Fatalf("-n: %v", err)
	}
	if after, _ := os.ReadFile(file); string(after) != string(before) {
		t.Fatalf("-n changed the file:\n%s", after)
	}
	if err := noteTweak(cli.Options{Devices: []string{"box1"}, Yes: true}, drop, io.Discard); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(file)
	day := time.Now().Format("2006-01-02")
	for _, want := range []string{"# a person's comment", "# retired " + day + " (lmice tweaks note --drop-path): paths \"/etc/systemd/system/watch.service\"", "# retired " + day + " (lmice tweaks note --drop-path): paths \"/etc/systemd/system/watch.timer\"", "paths = [\"/etc/watch.conf\"]"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("no %q in:\n%s", want, raw)
		}
	}
	tweaks, err := loadTweaks(filepath.Join(fleet, "fleet.toml"), "box1")
	if err != nil || len(tweaks) != 1 || !reflect.DeepEqual(tweaks[0].Paths, []string{"/etc/watch.conf"}) {
		t.Fatalf("%+v %v", tweaks, err)
	}
	// A later note keeps the retired lines.
	if err := noteTweak(cli.Options{Devices: []string{"box1"}, Yes: true}, []string{"monitor", "--why", "it watches"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(file); strings.Count(string(raw), "# retired ") != 2 {
		t.Fatalf("a later note lost the retired lines:\n%s", raw)
	}
	var usage cli.UsageError
	for _, bad := range [][]string{
		{"monitor", "--drop-path", "/etc/systemd/system/watch.service"},
		{"other", "--drop-path", "/etc/watch.conf"},
		{"monitor", "--drop-path", "/etc/x; rm -rf /"},
	} {
		if err := noteTweak(cli.Options{Devices: []string{"box1"}, Yes: true}, bad, io.Discard); !errors.As(err, &usage) {
			t.Errorf("%q: want refused, got %v", bad, err)
		}
	}
}

// The probe looks at a path with spaces as one word, its * still a pattern,
// and a path it will not take reads unknown as one quoted word.
func TestThePresenceProbeQuotesAPathWithSpaces(t *testing.T) {
	needsPOSIXShell(t) // the probe is sh
	dir := t.TempDir()
	settings := filepath.Join(dir, "Application Support", "dev.x")
	if err := os.MkdirAll(settings, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(settings, "local.toml")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	pattern := filepath.Join(dir, "Application Sup*", "dev.x", "*.toml")
	// Removed on purpose, but there: not as the tweak says.
	removed := "!" + file
	unsafe := filepath.Join(dir, "x $(touch "+filepath.Join(dir, "ran")+")")
	script := "sudo() { return 1; }\n" + presenceScript([]Tweak{{Name: "t", Paths: []string{file, pattern, removed, unsafe}}})
	present := presence(runScripts(t, script))
	if a := present["path\t"+file]; !a.yes || !a.checked || !a.file {
		t.Errorf("%s: %+v", file, a)
	}
	if a := present["path\t"+pattern]; !a.yes || !a.checked || !a.file {
		t.Errorf("%s: %+v", pattern, a)
	}
	if a := present["path\t"+removed]; a.yes || !a.checked {
		t.Errorf("%s: %+v", removed, a)
	}
	if a := present["path\t"+unsafe]; a.checked {
		t.Errorf("an unsafe path should read unknown: %+v", a)
	}
	if _, err := os.Stat(filepath.Join(dir, "ran")); err == nil {
		t.Fatal("an unsafe path ran in the probe")
	}
}

// tweaks' probe asks sudo -n true once: describe's probe answers it
// (lm_sudo) for the presence look and copies.sh after it; alone, each asks.
func TestTweaksProbeAsksSudoOnce(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("needs an account that is not root")
	}
	// copies.sh's own access line only: the rest would read the machine.
	i := strings.Index(copiesScript, "\nif [ -n \"$CR\" ]")
	if i < 0 {
		t.Fatal("copies.sh lacks its access line")
	}
	line := copiesScript[i+1 : i+1+strings.Index(copiesScript[i+1:], "\n")]
	ask := "sudo() { [ \"$*\" = \"-n true\" ] && echo ASKED; return 1; }\n"
	tail := presenceScript(nil) + "echo \"see=$SEE\"\nCR=; cp_see=no\n" + line + "\necho \"cp_see=$cp_see\"\n"
	for set, want := range map[string]string{"lm_sudo=yes\n": "see=yes\ncp_see=yes\n", "lm_sudo=no\n": "see=no\ncp_see=no\n", "": "ASKED\nsee=no\nASKED\ncp_see=no\n"} {
		if out := runScripts(t, ask+set+tail); out != want {
			t.Errorf("%q: %q, want %q", set, out, want)
		}
	}
}

func TestANotedPathInTheSendersHomeIsRefused(t *testing.T) {
	needsPOSIXShell(t) // a Windows home is C:\Users\NAME, which a test's temporary home is not
	home := t.TempDir()
	setTestHome(t, home)
	err := noteTweak(cli.Options{Devices: []string{"sparebox"}}, []string{"keys", "--what", "x", "--path", home + "/.ssh/config"}, io.Discard)
	var usage cli.UsageError
	if !errors.As(err, &usage) || !strings.Contains(err.Error(), "'~/.ssh/config'") {
		t.Fatalf("want a usage error naming '~/.ssh/config', got %v", err)
	}
}

// The pattern a path's look would reach: the path and each folder it lies
// in, a * one name, never a mount point beside or below them.
func TestNetMountPatternMatchesWhatALookReaches(t *testing.T) {
	for _, c := range []struct {
		path string
		yes  []string
		no   []string
	}{
		{"/srv/share/a.conf", []string{"/", "/srv", "/srv/share", "/srv/share/a.conf"}, []string{"/srv/share/a.conf/x", "/srv/other", "/srvx", "/srv/sharex"}},
		{"/home/*/.config/x.toml", []string{"/home/john", "/home/john/.config", "/home"}, []string{"/home/john/mnt", "/home/john/.config/other", "/home/john/xconfig"}},
		{"~/.ssh/config", []string{"/home/john", "/Users/jane/.ssh", "/root", "/root/.ssh/config"}, []string{"/home/john/net", "/mnt"}},
		{"/opt/a+b/*.d", []string{"/opt/a+b", "/opt/a+b/x.d"}, []string{"/opt/aab", "/opt/a+b/x.dd/y"}},
	} {
		re := regexp.MustCompile(netMountPattern(c.path))
		for _, m := range c.yes {
			if !re.MatchString(m) {
				t.Errorf("%s: %s not matched by %s", c.path, m, re)
			}
		}
		for _, m := range c.no {
			if re.MatchString(m) {
				t.Errorf("%s: %s matched by %s", c.path, m, re)
			}
		}
	}
}

// The presence probe skips a path on a network file system (NFS, sshfs,
// SMB, WebDAV over FUSE) and never looks at it; a local one, and WSL's own
// drive, it looks at as before. The mounts come from a sample mountinfo.
func TestThePresenceProbeSkipsNetworkFileSystems(t *testing.T) {
	needsPOSIXShell(t) // the probe is sh
	dir := t.TempDir()
	local := filepath.Join(dir, "local")
	if err := os.MkdirAll(local, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(local, "a.conf"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	info := filepath.Join(dir, "mountinfo")
	sample := "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n" +
		"40 22 0:40 / " + dir + "/nfs rw,relatime shared:2 - nfs4 192.0.2.10:/export rw,vers=4.2\n" +
		"41 22 0:41 / " + dir + "/peer rw,nosuid shared:3 - fuse.sshfs ops@box.example:/ rw,user_id=1000\n" +
		"42 22 0:42 / /mnt/c rw,noatime - 9p C:\\134 rw,dirsync,aname=drvfs;path=C:\\;uid=1000\n" +
		"43 22 0:43 / " + dir + "/office\\040share rw - cifs //192.0.2.20/share rw,vers=3.0\n" +
		"44 22 0:44 / " + dir + "/dav rw - fuse https://box.example/dav rw\n" +
		"45 22 0:45 / /home/john rw - fuse.sshfs john@box.example:/home/john rw\n"
	if err := os.WriteFile(info, []byte(sample), 0o644); err != nil {
		t.Fatal(err)
	}
	old := mountInfoPath
	t.Cleanup(func() { mountInfoPath = old })
	mountInfoPath = info
	skipped := []string{dir + "/nfs/x.conf", "!" + dir + "/nfs/old.conf", dir + "/*/y.conf", dir + "/office share/z", dir + "/dav", "~/.config/x"}
	looked := []string{filepath.Join(local, "a.conf"), "/mnt/c/Windows/x.ini"}
	// Each look is logged with what it was asked to look at.
	calls := filepath.Join(dir, "look.log")
	script := "sudo() { return 1; }\n" + strings.Replace(presenceScript([]Tweak{{Name: "t", Paths: append(append([]string{}, skipped...), looked...)}}),
		"look() { ", "look() { echo \"$*\" >> "+shellQuote(calls)+"; ", 1)
	out := runScripts(t, script)
	present := presence(out)
	for _, p := range skipped {
		if a := present["path\t"+p]; !a.skipped || a.checked || a.yes {
			t.Errorf("%s: %+v\n%s", p, a, out)
		}
	}
	if a := present["path\t"+looked[0]]; !a.yes || !a.checked || a.skipped {
		t.Errorf("%s: %+v", looked[0], a)
	}
	asked, _ := os.ReadFile(calls)
	for _, p := range []string{dir + "/nfs", dir + "/peer", "office", dir + "/dav", dir + "/*", "/home/john"} {
		if strings.Contains(string(asked), p) {
			t.Errorf("%s was looked at: %s", p, asked)
		}
	}
	if !strings.Contains(string(asked), "/mnt/c/Windows/x.ini") || !strings.Contains(string(asked), looked[0]) {
		t.Errorf("looked at: %s", asked)
	}
	mt := linuxTweaksFrom(MachineTweaks{Machine: "box", State: "ok", Tweaks: []TweakState{}, Unexplained: []Change{}}, Machine{ID: "box"}, out, []Tweak{{Name: "t", Paths: skipped[:1]}}, nil, 7)
	if text := textTweaks(TweaksReport{Machines: []MachineTweaks{mt}}); !strings.Contains(text, "skipped, on a network file system (never looked at): path "+skipped[0]) || strings.Contains(text, "could not check") {
		t.Errorf("%s", text)
	}
}

func TestAUnitPatternNamesTheUnitFilesARebuildPutsBack(t *testing.T) {
	// A tweak's `unit health*` named no file, so capture left the health
	// check's timer out of the rebuild: the probe resolves the pattern to
	// the unit files systemd has for it.
	script := presenceScript([]Tweak{{Name: "health", Units: []string{"health*"}}})
	if !strings.Contains(script, "list-unit-files --no-legend -- 'health*' 'health*.service'") || !strings.Contains(script, "show -p FragmentPath -p DropInPaths --value") {
		t.Fatalf("the probe does not ask for the unit files:\n%s", script)
	}
	raw := strings.Join([]string{
		"have\tunit\thealth*\tyes",
		"unitfile\thealth*\t/etc/systemd/system/health.service",
		"unitfile\thealth*\t/etc/systemd/system/health.timer",
		"unitfile\thealth*\t/etc/systemd/system/health.service.d/10-nice.conf",
		"unitfile\thealth*\t/usr/lib/systemd/system/health-pkg.service",
		"unitfile\thealth*\t/run/systemd/generator/health-gen.service",
		"unitfile\thealth*\t/etc/systemd/system/health.timer",
		"unitfile\tother\t/home/johndoe/.config/systemd/user/other.service",
	}, "\n")
	got := tweakUnitFiles(raw)
	want := map[string][]string{
		"health*": {"/etc/systemd/system/health.service", "/etc/systemd/system/health.timer", "/etc/systemd/system/health.service.d/10-nice.conf"},
		"other":   {"/home/johndoe/.config/systemd/user/other.service"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unit files:\n got %v\nwant %v", got, want)
	}
	m := Machine{ID: "sparebox", Kind: "device"}
	tweaks := []Tweak{{Name: "health", Units: []string{"health*"}}, {Name: "other", Units: []string{"other"}}}
	mt := linuxTweaksFrom(MachineTweaks{Machine: "sparebox"}, m, raw+"\nhave\tunit\tother\tyes", tweaks, []string{"/etc/systemd/system/health.timer"}, 7)
	lost := map[string][]string{}
	for _, s := range mt.Tweaks {
		lost[s.Name] = s.NotKept
	}
	wantLost := map[string][]string{
		// The timer is kept by the fleet file already.
		"health": {"/etc/systemd/system/health.service", "/etc/systemd/system/health.service.d/10-nice.conf"},
		"other":  {"~/.config/systemd/user/other.service"},
	}
	if !reflect.DeepEqual(lost, wantLost) {
		t.Fatalf("a rebuild comes back without:\n got %v\nwant %v", lost, wantLost)
	}
}

// gone and actors.sh's ar_gone walk up a path one slash at a time; a word
// without a slash (a remote resource id, an empty word) ended no step and
// looped for ever. Each must return on any input.
func TestGoneEndsOnAnyWord(t *testing.T) {
	needsPOSIXShell(t)
	script := presenceScript(nil)
	i := strings.Index(script, "gone() {")
	if i < 0 {
		t.Fatal("the presence script lacks gone")
	}
	goneFn := script[i : i+strings.Index(script[i:], "\n")+1]
	a := strings.Index(actorsScript, "ar_gone() {")
	arFn := actorsScript[a : a+strings.Index(actorsScript[a:], "\n}\n")+3]
	dir := t.TempDir()
	for _, word := range []string{"hetzner:firewalls/12223345", "", "/", "a", "x:y", "a/b/c", "/nowhere/at/all"} {
		for name, call := range map[string]string{"gone": goneFn + `gone "$1"`, "ar_gone": arFn + `ar_gone "$1"`} {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			cmd := exec.CommandContext(ctx, "sh", "-c", call+"; echo $?", "sh", word)
			cmd.Dir = dir
			out, err := cmd.CombinedOutput()
			late := ctx.Err() == context.DeadlineExceeded
			cancel()
			if late {
				t.Fatalf("%s %q did not end", name, word)
			}
			if err != nil {
				t.Errorf("%s %q: %v %s", name, word, err, out)
			}
		}
	}
}
