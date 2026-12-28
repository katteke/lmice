package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// homeFiles is every file, folder and link under a home with its content's
// sum (a link: where it points), so two lists say whether the home is as it
// was; the paths in skip (relative, a folder counts with all below it) are
// left out.
func homeFiles(t *testing.T, home string, skip ...string) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(home, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == home {
			return nil
		}
		rel, _ := filepath.Rel(home, path)
		for _, s := range skip {
			if rel == s || strings.HasPrefix(rel, s+string(filepath.Separator)) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			to, _ := os.Readlink(path)
			out = append(out, rel+" -> "+to)
		case d.IsDir():
			out = append(out, rel+"/")
		default:
			raw, _ := os.ReadFile(path)
			sum := sha256.Sum256(raw)
			out = append(out, rel+" "+hex.EncodeToString(sum[:6]))
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// standIns are the programs uninstall.sh calls on the system (systemctl,
// launchctl, security, and uname to be a Mac), each writing down how it was
// called; the rest are this machine's own, linked into a folder of their
// own so nothing else on PATH answers.
func standIns(t *testing.T, root string, mac bool) (string, string) {
	t.Helper()
	tools := filepath.Join(root, "tools")
	calls := filepath.Join(root, "calls")
	if err := os.MkdirAll(tools, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sh", "curl", "tar", "gzip", "od", "head", "tail", "sed", "tr", "cut", "sha256sum", "shasum", "openssl", "minisign", "mktemp", "rm", "mkdir", "mv", "ln", "cp", "readlink", "ls", "date", "grep", "cat", "wc", "find", "awk", "rmdir", "chmod", "touch", "uname"} {
		if path, err := exec.LookPath(name); err == nil {
			_ = os.Symlink(path, filepath.Join(tools, name))
		}
	}
	for _, need := range []string{"sh", "grep", "sed", "awk", "mktemp", "mv", "cp", "rm", "rmdir", "readlink", "date"} {
		if _, err := os.Stat(filepath.Join(tools, need)); err != nil {
			t.Skipf("no %s here", need)
		}
	}
	write := func(name, script string) {
		_ = os.Remove(filepath.Join(tools, name))
		if err := os.WriteFile(filepath.Join(tools, name), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	log := "echo \"${0##*/} $*\" >> '" + calls + "'\n"
	write("id", "case \"$1\" in -u) echo 1000 ;; *) echo tester ;; esac\n")
	write("hostname", "echo testbox\n")
	write("systemctl", log)
	if mac {
		write("uname", "case \"$1\" in -m) echo arm64 ;; *) echo Darwin ;; esac\n")
		write("launchctl", log)
		// The keychain list: the person's and lmice's; -s writes the new one.
		write("security", log+"case \"$*\" in 'list-keychains -d user') printf '    \"%s\"\\n' \"$HOME/Library/Keychains/login.keychain-db\" \"$HOME/Library/Keychains/lmice-signing.keychain-db\" ;; esac\n")
	}
	return tools, calls
}

// uninstallEnv is a home of the test's own: nothing of this machine's
// HOME, systemd, keychain or root folders is read or changed.
func uninstallEnv(t *testing.T, root, home, tools string) {
	t.Helper()
	setTestHome(t, home)
	t.Setenv("PATH", tools)
	t.Setenv("TMPDIR", filepath.Join(root, "tmp"))
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(root, "run"))
	t.Setenv("LINUXMICE_AUDIT_LOG", "")
	t.Setenv("LMICE_UNINSTALL_ROOT", filepath.Join(root, "sys"))
	t.Setenv("LMICE_UNINSTALL", "")
	t.Setenv("LMICE_FLEET", "")
	if err := os.MkdirAll(filepath.Join(root, "tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func putFiles(t *testing.T, files map[string]string) {
	t.Helper()
	for path, text := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func uninstallJSON(t *testing.T, args ...string) (UninstallReport, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(append([]string{"uninstall"}, args...), &out)
	var r UninstallReport
	if jerr := json.Unmarshal(out.Bytes(), &r); jerr != nil {
		t.Fatalf("lmice uninstall %q: %v %v\n%s", args, err, jerr, out.String())
	}
	return r, err
}

func itemKinds(r UninstallReport) map[string][]string {
	kinds := map[string][]string{}
	for _, i := range r.Items {
		kinds[i.Kind] = append(kinds[i.Kind], i.What)
	}
	return kinds
}

// install.sh puts lmice and a product into a home of the test's own (from a
// site folder, no network), a fleet's key goes in as the join puts it, and
// lmice runs as it does (its settings, state, cache, a schedule, a product's
// service); then lmice uninstall's plan names each item and changes nothing,
// the removal leaves the home as it was before the install (but for the
// kept folder and authorized_keys' .bak), with your settings kept, and a
// second run finds nothing.
func TestInstallThenUninstallLeavesTheHomeAsItWas(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("uninstall.sh refuses root")
	}
	s := newSigner(t)
	if s == nil {
		t.Skip("no minisign here to sign the test builds")
	}
	if _, err := os.Stat("/usr/bin/lmice"); err == nil {
		t.Skip("a packaged lmice is here: install.sh refuses beside it")
	}
	root := t.TempDir()
	home := filepath.Join(root, "home")
	tools, calls := standIns(t, root, false)
	uninstallEnv(t, root, home, tools)

	// The person's own files, some where lmice puts its own.
	mine := "ssh-ed25519 AAAAminekey me@laptop\n"
	putFiles(t, map[string]string{
		filepath.Join(home, ".ssh", "authorized_keys"):                    mine,
		filepath.Join(home, ".config", "other", "keep.txt"):               "another program's",
		filepath.Join(home, ".config", "systemd", "user", "mine.service"): "[Service]\nExecStart=/usr/bin/true\n",
		filepath.Join(home, ".local", "bin", "widget"):                    "#!/bin/sh\necho my own widget\n",
		filepath.Join(home, ".local", "bin", "other-tool"):                "#!/bin/sh\n",
		filepath.Join(home, ".cache", "other", "x"):                       "x",
	})
	before := homeFiles(t, home)

	// The install line, with widget beside lmice.
	target := shTarget()
	site := filepath.Join(root, "site")
	lv, wv := "2026.11.16-aaaaaaaaaa", "2026.11.15-bbbbbbbbbb"
	siteBuild(t, s, site, "lmice", lv, target, releaseArchive(t, map[string]string{"bin/lmice": "#!/bin/sh\ncase \"$1\" in --version) echo 'lmice " + lv + "' ;; esac\n", "bin/lmice-go": "#!/bin/sh\n"}))
	siteBuild(t, s, site, "widget", wv, target, releaseArchive(t, map[string]string{"bin/widget": "#!/bin/sh\necho widget runs\n"}))
	for tool, latest := range map[string]string{"lmice": latestFile(lv, []string{target}), "widget": latestFile(wv, []string{target})} {
		putFiles(t, map[string]string{filepath.Join(site, tool, "latest"): latest})
	}
	script := renderInstaller(installSh, "file://"+site, "widget")
	script = regexp.MustCompile(`(?m)^LMICE_KEY='[^']*'$`).ReplaceAllString(script, "LMICE_KEY='"+s.pub+"'")
	putFiles(t, map[string]string{filepath.Join(site, "install.sh"): script})
	cmd := exec.Command(filepath.Join(tools, "sh"), filepath.Join(site, "install.sh"), "--with", "widget")
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "Installed: widget "+wv) {
		t.Fatalf("install.sh: %v\n%s", err, out)
	}
	// A fleet's key as the join adds it (install.sh's own function), and
	// one from an install before the record, known by lmice's comment.
	lib := strings.TrimSuffix(strings.TrimSpace(installSh), `main "$@"`)
	join := lib + "\nprintf '%s\\n' 'ssh-ed25519 AAAAfleetkey controller' >>\"$HOME/.ssh/authorized_keys\"\nadded 'key ssh-ed25519 AAAAfleetkey controller'\n"
	if out, err := exec.Command(filepath.Join(tools, "sh"), "-c", join).CombinedOutput(); err != nil {
		t.Fatalf("the join's key: %v\n%s", err, out)
	}
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	f, _ := os.OpenFile(keys, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString("ssh-ed25519 AAAAmeshkey linuxmice-fleet@box2\n")
	f.Close()
	record, _ := os.ReadFile(filepath.Join(home, ".local", "state", "linuxmice", "added.txt"))
	if string(record) != "program lmice\nprogram widget\nkey ssh-ed25519 AAAAfleetkey controller\n" {
		t.Fatalf("the record:\n%s", record)
	}
	// lmice at work: settings, state, cache, a schedule it turned on, and a
	// product's service that runs from its link.
	units := filepath.Join(home, ".config", "systemd", "user")
	putFiles(t, map[string]string{
		filepath.Join(home, ".config", "linuxmice", "fleet.toml"):              "[fleet]\nname = \"test\"\n",
		filepath.Join(home, ".local", "state", "linuxmice", "deps-seen.json"):  "{}",
		filepath.Join(home, ".local", "share", "linuxmice", "install", "x.sh"): "x",
		filepath.Join(home, ".cache", "linuxmice", "osv", "state.json"):        "{}",
		filepath.Join(units, "lmice-tools.service"):                            "[Service]\nExecStart=" + home + "/.local/bin/lmice tools update\n",
		filepath.Join(units, "lmice-tools.timer"):                              "[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target\n",
		filepath.Join(units, "widget.service"):                                 "[Service]\nExecStart=" + home + "/.local/bin/widget serve\n[Install]\nWantedBy=default.target\n",
	})
	_ = os.MkdirAll(filepath.Join(units, "timers.target.wants"), 0o755)
	_ = os.Symlink(filepath.Join(units, "lmice-tools.timer"), filepath.Join(units, "timers.target.wants", "lmice-tools.timer"))
	// lmice's root helper, in the test's own root folder.
	putFiles(t, map[string]string{filepath.Join(root, "sys", "usr", "libexec", "linuxmice", "lmice-root"): "x"})

	// The plan: every item, nothing changed.
	installed := homeFiles(t, home)
	plan, err := uninstallJSON(t, "-n", "-o", "json")
	if err != nil || !plan.Planned || plan.Nothing || plan.System != "linux" {
		t.Fatalf("the plan: %v %+v", err, plan)
	}
	kinds := itemKinds(plan)
	for kind, want := range map[string][]string{
		"job":     {"~/.config/systemd/user/lmice-tools.timer", "~/.config/systemd/user/lmice-tools.service", "~/.config/systemd/user/widget.service"},
		"key":     {"controller", "linuxmice-fleet@box2"},
		"link":    {"~/.local/bin/lmice", "~/.local/bin/lmice-go", "~/.local/bin/widget"},
		"program": {"~/.local/opt/lmice", "~/.local/opt/widget"},
		"record":  {"~/.local/state/linuxmice/added.txt", "~/.local/state/linuxmice/tools/lmice.commit", "~/.local/state/linuxmice/tools/widget.commit"},
		"cache":   {"~/.cache/linuxmice"},
		"keep":    {"~/.config/linuxmice", "~/.local/state/linuxmice", "~/.local/share/linuxmice"},
		"left":    {"/usr/libexec/linuxmice"},
	} {
		for _, what := range want {
			if !strings.Contains(strings.Join(kinds[kind], "\n"), what) {
				t.Errorf("the plan has no %s %s: %v", kind, what, kinds[kind])
			}
		}
	}
	if len(kinds["restore"]) != 1 || !strings.HasPrefix(kinds["restore"][0], "~/.local/bin/widget.bak-") {
		t.Errorf("the plan does not put the person's widget back: %v", kinds["restore"])
	}
	for _, i := range plan.Items {
		if strings.Contains(i.What, "mine") || strings.Contains(i.What, "other") || strings.Contains(i.What, "me@laptop") {
			t.Errorf("the plan takes something of the person's: %+v", i)
		}
	}
	if !strings.HasPrefix(plan.Kept, "~/lmice-removed-") || plan.DeleteKept != "rm -rf "+plan.Kept || !strings.Contains(plan.RootCommand, "/usr/libexec/linuxmice") {
		t.Errorf("kept %q, delete %q, root %q", plan.Kept, plan.DeleteKept, plan.RootCommand)
	}
	if after := homeFiles(t, home); strings.Join(after, "\n") != strings.Join(installed, "\n") {
		t.Fatalf("the plan changed the home")
	}
	if said, _ := os.ReadFile(calls); len(said) > 0 {
		t.Fatalf("the plan called: %s", said)
	}
	var text bytes.Buffer
	if err := run([]string{"uninstall", "-n"}, &text); err != nil || !strings.Contains(text.String(), "lmice uninstall would, on ") || !strings.Contains(text.String(), "Nothing changed.") {
		t.Fatalf("the plan as text: %v\n%s", err, text.String())
	}

	// The removal.
	done, err := uninstallJSON(t, "-y", "-o", "json")
	if err != nil || done.Planned || done.Failed {
		t.Fatalf("the removal: %v %+v", err, done)
	}
	backups, _ := filepath.Glob(filepath.Join(home, ".ssh", "authorized_keys.bak-*"))
	keptDirs, _ := filepath.Glob(filepath.Join(home, "lmice-removed-*"))
	if len(backups) != 1 || len(keptDirs) != 1 {
		t.Fatalf("backups %v, kept %v", backups, keptDirs)
	}
	after := homeFiles(t, home, filepath.Base(keptDirs[0]), filepath.Join(".ssh", filepath.Base(backups[0])))
	if strings.Join(after, "\n") != strings.Join(before, "\n") {
		t.Fatalf("the home is not as it was before the install:\nbefore:\n%s\nafter:\n%s", strings.Join(before, "\n"), strings.Join(after, "\n"))
	}
	if got, _ := os.ReadFile(keys); string(got) != mine {
		t.Fatalf("authorized_keys: %q", got)
	}
	for _, rel := range []string{"config/fleet.toml", "state/deps-seen.json", "state/audit/events.jsonl", "data/install/x.sh", "jobs/lmice-tools.timer", "jobs/widget.service"} {
		if _, err := os.Stat(filepath.Join(keptDirs[0], filepath.FromSlash(rel))); err != nil {
			t.Errorf("%s was not kept: %v", rel, err)
		}
	}
	if _, err := os.Stat(filepath.Join(keptDirs[0], "state", "added.txt")); err == nil {
		t.Error("lmice's record was kept, not removed")
	}
	said, _ := os.ReadFile(calls)
	for _, want := range []string{"systemctl --user disable --now lmice-tools.timer", "systemctl --user disable --now widget.service", "systemctl --user daemon-reload"} {
		if !strings.Contains(string(said), want) {
			t.Errorf("missing %q in:\n%s", want, said)
		}
	}
	if strings.Contains(string(said), "mine.service") {
		t.Error("the person's own unit was stopped")
	}
	if _, err := os.Stat(filepath.Join(root, "sys", "usr", "libexec", "linuxmice", "lmice-root")); err != nil {
		t.Error("the root helper was touched")
	}

	// Again: only the root helper is left, so there is nothing to change;
	// once it is gone too, nothing of lmice is found.
	again, err := uninstallJSON(t, "-y", "-o", "json")
	if err != nil || !again.Planned || len(again.Items) != 1 || again.Items[0].Kind != "left" {
		t.Fatalf("again: %v %+v", err, again)
	}
	_ = os.RemoveAll(filepath.Join(root, "sys", "usr", "libexec", "linuxmice"))
	if gone, err := uninstallJSON(t, "-y", "-o", "json"); err != nil || !gone.Nothing {
		t.Fatalf("once the root helper is gone: %v %+v", err, gone)
	}
}

// A Mac as lmice tools install leaves one (programs in
// ~/.local/opt/NAME/current, a launchd agent, the signing keychain, the
// change log in Application Support): each taken off or kept, the person's
// own agent and keychain left alone.
func TestUninstallOnAMac(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("uninstall.sh refuses root")
	}
	root := t.TempDir()
	home := filepath.Join(root, "home")
	tools, calls := standIns(t, root, true)
	uninstallEnv(t, root, home, tools)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "Library", "Application Support", "LinuxMice", "audit", "events.jsonl"))
	agents := filepath.Join(home, "Library", "LaunchAgents")
	putFiles(t, map[string]string{
		filepath.Join(agents, "com.other.thing.plist"):                      "<plist/>",
		filepath.Join(home, "Library", "Keychains", "login.keychain-db"):    "login",
		filepath.Join(home, "Documents", "notes.txt"):                       "mine",
		filepath.Join(home, "Library", "Logs", "other.log"):                 "other",
		filepath.Join(home, "Library", "Application Support", "Other", "x"): "x",
	})
	before := homeFiles(t, home)

	opt := filepath.Join(home, ".local", "opt", "lmice")
	putFiles(t, map[string]string{
		filepath.Join(opt, "2026.11.16-abc", "bin", "lmice"):                                 "go",
		filepath.Join(opt, "current", "bin", "lmice"):                                        "go",
		filepath.Join(opt, "current", ".version"):                                            "2026.11.16-abc\n",
		filepath.Join(home, ".local", "state", "linuxmice", "tools", "lmice.commit"):         "abc\n",
		filepath.Join(home, ".local", "state", "linuxmice", "added.txt"):                     "program lmice\n",
		filepath.Join(agents, "com.linuxmice.tools.plist"):                                   "<plist><string>" + home + "/.local/bin/lmice</string></plist>",
		filepath.Join(home, "Library", "Keychains", "lmice-signing.keychain-db"):             "lmice",
		filepath.Join(home, ".config", "linuxmice", "macos-signing", "cert.pem"):             "cert",
		filepath.Join(home, "Library", "Application Support", "LinuxMice", "audit", "x.log"): "{}",
		filepath.Join(home, "Library", "Logs", "lmice-tools.log"):                            "ran",
		filepath.Join(home, ".cache", "linuxmice", "x"):                                      "x",
	})
	_ = os.MkdirAll(filepath.Join(home, ".local", "bin"), 0o755)
	_ = os.Symlink(filepath.Join(opt, "current", "bin", "lmice"), filepath.Join(home, ".local", "bin", "lmice"))
	_ = os.Symlink("lmice", filepath.Join(home, ".local", "bin", "lmice-go"))

	plan, err := uninstallJSON(t, "-n", "-o", "json")
	if err != nil || plan.System != "macos" {
		t.Fatalf("the plan: %v %+v", err, plan)
	}
	kinds := itemKinds(plan)
	if len(kinds["job"]) != 1 || !strings.HasSuffix(kinds["job"][0], "com.linuxmice.tools.plist") || len(kinds["keychain"]) != 1 || len(kinds["link"])+len(kinds["file"]) != 2 {
		t.Fatalf("the plan: %+v", plan.Items)
	}
	trust := false
	for _, i := range plan.Items {
		trust = trust || i.Kind == "left" && strings.Contains(i.Detail, "security remove-trusted-cert")
	}
	if !trust {
		t.Errorf("the plan does not name the signing certificate's trust: %+v", plan.Items)
	}

	done, err := uninstallJSON(t, "-y", "-o", "json")
	if err != nil || done.Failed {
		t.Fatalf("the removal: %v %+v", err, done)
	}
	keptDirs, _ := filepath.Glob(filepath.Join(home, "lmice-removed-*"))
	if len(keptDirs) != 1 {
		t.Fatalf("kept: %v", keptDirs)
	}
	after := homeFiles(t, home, filepath.Base(keptDirs[0]))
	if strings.Join(after, "\n") != strings.Join(before, "\n") {
		t.Fatalf("the home is not as it was:\nbefore:\n%s\nafter:\n%s", strings.Join(before, "\n"), strings.Join(after, "\n"))
	}
	for _, rel := range []string{"config/macos-signing/cert.pem", "support/audit/x.log", "logs/lmice-tools.log", "keychain/lmice-signing.keychain-db", "jobs/com.linuxmice.tools.plist"} {
		if _, err := os.Stat(filepath.Join(keptDirs[0], filepath.FromSlash(rel))); err != nil {
			t.Errorf("%s was not kept: %v", rel, err)
		}
	}
	said, _ := os.ReadFile(calls)
	for _, want := range []string{"launchctl bootout gui/1000/com.linuxmice.tools", "security list-keychains -d user -s " + filepath.Join(home, "Library", "Keychains", "login.keychain-db") + "\n"} {
		if !strings.Contains(string(said), want) {
			t.Errorf("missing %q in:\n%s", want, said)
		}
	}
	if strings.Contains(string(said), "com.other.thing") || strings.Contains(string(said), "systemctl") {
		t.Errorf("called more than lmice's: %s", said)
	}
}

// What a person may and may not ask: another machine's removal, words it
// does not take, the whole fleet.
func TestUninstallRefusesWhatItCannotDo(t *testing.T) {
	for _, args := range [][]string{{"-y", "-d", "elsewhere"}, {"now"}, {"--fleet", "-n"}, {"-n", "-d", "a", "-d", "b"}} {
		var out bytes.Buffer
		err := run(append([]string{"uninstall"}, args...), &out)
		if cli.ExitCode(err) != 2 {
			t.Errorf("lmice uninstall %q: %v (exit %d)", args, err, cli.ExitCode(err))
		}
	}
}

// lmice.exe: the plan is uninstall.ps1's, run from a file of its own; the
// removal opens it in a window of its own, with the settings word that
// makes it wait for Enter, and lmice.exe ends.
func TestUninstallOnWindowsRunsTheSettingsScript(t *testing.T) {
	home, log := asWindows(t, "item=remove|program|C:\\Users\\a\\AppData\\Local\\lmice|lmice.exe\r\nitem=keep, in C:\\Users\\a\\lmice-removed-x|keep|C:\\Users\\a\\.config\\linuxmice|your settings\r\nkept=C:\\Users\\a\\lmice-removed-x\r\n")
	// The script copies go to the temporary folder: TMPDIR on Linux, TMP
	// (then TEMP) on Windows.
	for _, k := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(k, home)
	}
	plan, err := uninstallJSON(t, "-n", "-o", "json")
	if err != nil || plan.System != "windows" || len(plan.Items) != 2 || plan.DeleteKept != "Remove-Item -Recurse -Force 'C:\\Users\\a\\lmice-removed-x'" {
		t.Fatalf("the plan: %v %+v", err, plan)
	}
	args, _ := os.ReadFile(log)
	if !strings.Contains(string(args), "-File\n") || !strings.HasSuffix(strings.TrimSpace(string(args)), "plan\nlines") {
		t.Fatalf("the plan was not uninstall.ps1 from a file: %q", args)
	}
	if left, _ := filepath.Glob(filepath.Join(home, "lmice-uninstall-plan-*")); len(left) > 0 {
		t.Fatalf("the plan's script stayed: %v", left)
	}
	done, err := uninstallJSON(t, "-y", "-o", "json")
	if err != nil || !done.Started {
		t.Fatalf("the removal: %v %+v", err, done)
	}
	script := handed(t, log)
	copies, _ := filepath.Glob(filepath.Join(home, "lmice-uninstall-run-*.ps1"))
	if len(copies) != 1 || !strings.Contains(script, "Start-Process") || !strings.Contains(script, filepath.Base(copies[0])) || !strings.Contains(script, "'settings'") {
		t.Fatalf("the removal's window: %v\n%s", copies, script)
	}
	if raw, _ := os.ReadFile(copies[0]); string(raw) != uninstallPs1 {
		t.Fatal("the window runs another script than uninstall.ps1")
	}
}
