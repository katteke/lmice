package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
)

func TestServerInstalledScriptOnlyComparesPlainPaths(t *testing.T) {
	script := serverInstalledScript([]fleetfile.Installed{
		{Source: "/srv/app/deploy/fw.sh", Copy: "/usr/local/sbin/app-fw"},
		{Source: "/srv/app/x'; rm -rf /", Copy: "/usr/local/sbin/y"},
		{Source: "relative/path", Copy: "/usr/local/sbin/z"},
	})
	if !strings.Contains(script, "cmp -s '/srv/app/deploy/fw.sh' '/usr/local/sbin/app-fw'") {
		t.Fatalf("missing valid cmp: %s", script)
	}
	if !strings.Contains(script, "echo 'outdated=/usr/local/sbin/app-fw'") {
		t.Fatalf("missing outdated line: %s", script)
	}
	if strings.Contains(script, "rm -rf") || strings.Contains(script, "sbin/z") {
		t.Fatalf("unsafe path reached script: %s", script)
	}
	if serverPlainPath("/a/../etc/shadow") {
		t.Fatal("accepted path traversal")
	}
}

func TestServerUpdateWordValidation(t *testing.T) {
	for _, bad := range []string{
		"tmux",
		"tmux=1;reboot",
		"-o=x",
		"tmux=1 --allow-downgrades",
		"Tmux=1",
		"tmux=$(id)",
		"",
		"tmux=",
		"=1",
	} {
		if serverUpdateWord(bad) {
			t.Errorf("serverUpdateWord(%q) = true, want false", bad)
		}
	}
	for _, good := range []string{
		"libstdc++6=16-20260322-1ubuntu1.1",
		"qemu-guest-agent=1:10.2.1+ds-1ubuntu3.4",
		"tailscale=1.106.5",
	} {
		if !serverUpdateWord(good) {
			t.Errorf("serverUpdateWord(%q) = false, want true", good)
		}
	}
}

func TestServerBlockProtectsScriptFromStdinReaders(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh test")
	}
	script := "echo first\ncat >/dev/null\n" + strings.Repeat("# a long probe\n", 8000) + "echo second\nexit 3"
	runSh := func(input string) (string, int) {
		cmd := exec.Command("sh", "-s")
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.Output()
		code := 0
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			}
		}
		return string(out), code
	}
	bareOut, _ := runSh(script)
	if bareOut != "first\n" {
		t.Fatalf("bare stdout = %q, want first\\n", bareOut)
	}
	blockedOut, code := runSh(serverScriptBlock(script))
	if blockedOut != "first\nsecond\n" || code != 3 {
		t.Fatalf("blocked = (%q, %d), want (first\\nsecond\\n, 3)", blockedOut, code)
	}
}

func serverStandIns(t *testing.T, dir string, scripts map[string]string, real []string) {
	t.Helper()
	for name, body := range scripts {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range real {
		found := ""
		for _, folder := range []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"} {
			cand := filepath.Join(folder, name)
			if _, err := os.Stat(cand); err == nil {
				found = cand
				break
			}
		}
		if found == "" {
			t.Fatalf("%s is not on this machine", name)
		}
		_ = os.Remove(filepath.Join(dir, name))
		if err := os.Symlink(found, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
}

func serverRunWith(t *testing.T, dir, home, script string) string {
	t.Helper()
	cmd := exec.Command(filepath.Join(dir, "sh"), "-s")
	cmd.Env = []string{"PATH=" + dir, "HOME=" + home}
	cmd.Stdin = strings.NewReader(script)
	out, _ := cmd.Output()
	return string(out)
}

func TestServerProbeArchAndOmarchy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh test")
	}
	dir := t.TempDir()
	home := t.TempDir()
	real := []string{"sh", "ls", "uname", "wc", "grep", "cut", "tr", "awk", "df", "cat"}
	serverStandIns(t, dir, map[string]string{
		"pacman":       "exit 0",
		"checkupdates": "printf 'linux 7.2.10.arch1-1 -> 7.2.14.arch1-1\\nopenssh 10.1p1-1 -> 10.2p1-1\\n'",
	}, real)
	out := serverRunWith(t, dir, home, serverProbeScript)
	if !strings.Contains(out, "\nupdates=2\n") || !strings.Contains(out, "family=arch") || strings.Contains(out, "security=") {
		t.Fatalf("arch probe:\n%s", out)
	}
	_ = os.Remove(filepath.Join(dir, "checkupdates"))
	if err := os.MkdirAll(filepath.Join(home, ".local/state/omarchy"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".local/state/omarchy/reboot-required"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	serverStandIns(t, dir, map[string]string{"omarchy": "exit 0"}, nil)
	out = serverRunWith(t, dir, home, serverProbeScript)
	if !strings.Contains(out, "reboot=1") || !strings.Contains(out, "updates_unread=") || !strings.Contains(out, "family=omarchy") {
		t.Fatalf("omarchy probe:\n%s", out)
	}
}

func TestServerUpdateStartAptArchAndOmarchy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh test")
	}
	dir := t.TempDir()
	home := t.TempDir()
	logPath := filepath.Join(dir, "calls")
	logged := "echo \"$(basename \"$0\") $*\" >> '" + logPath + "'"
	serverStandIns(t, dir, map[string]string{
		"sudo":        logged + "\n[ \"$1\" = -n ] && shift\n[ \"$1\" = true ] || \"$@\"",
		"systemd-run": logged,
		"systemctl":   "exit 0",
		"apt-get":     "exit 0",
	}, []string{"sh"})
	runStart := func(pkgs string) (string, string) {
		_ = os.Remove(logPath)
		script := strings.ReplaceAll(serverUpdateStart, "@NAME@", "server1")
		script = strings.ReplaceAll(script, "@UNIT@", "lmice-update")
		script = strings.ReplaceAll(script, "@PACKAGES@", pkgs)
		out := serverRunWith(t, dir, home, "lmr=sudo\n"+script)
		calls, _ := os.ReadFile(logPath)
		return out, string(calls)
	}
	out, calls := runStart("tmux=3.6a-2ubuntu0.3 libstdc++6=16-20260322-1ubuntu1.1")
	if out != "started\n" {
		t.Fatalf("out = %q", out)
	}
	if !strings.Contains(calls, "systemd-run --unit lmice-update --collect --setenv=DEBIAN_FRONTEND=noninteractive apt-get -y -q -o Dpkg::Options::=--force-confold install --only-upgrade tmux=3.6a-2ubuntu0.3 libstdc++6=16-20260322-1ubuntu1.1") {
		t.Fatalf("calls:\n%s", calls)
	}
	if strings.Contains(calls, "update -q") {
		t.Fatalf("apt-get update ran for planned versions:\n%s", calls)
	}
	_, calls = runStart("")
	if !strings.Contains(calls, "sh -c apt-get update -q && apt-get -y -q -o Dpkg::Options::=--force-confold --with-new-pkgs upgrade") {
		t.Fatalf("all-updates calls:\n%s", calls)
	}

	// Switch to Arch, then Omarchy.
	_ = os.Remove(filepath.Join(dir, "apt-get"))
	serverStandIns(t, dir, map[string]string{"pacman": "exit 0"}, []string{"id"})
	out, calls = runStart("")
	if out != "started\n" || !strings.Contains(calls, "systemd-run --unit lmice-update --collect pacman -Syu --noconfirm") {
		t.Fatalf("arch update: %q\n%s", out, calls)
	}
	serverStandIns(t, dir, map[string]string{"omarchy": "exit 0"}, nil)
	_, calls = runStart("")
	for _, want := range []string{`"$1" update -y`, " lmice-update /", "--setenv=OMARCHY_PATH=/", "--uid=", "--property=RuntimeMaxSec=3h"} {
		if !strings.Contains(calls, want) {
			t.Fatalf("omarchy update missing %q:\n%s", want, calls)
		}
	}
	if strings.Contains(calls, "pacman -Syu") {
		t.Fatalf("omarchy ran pacman -Syu:\n%s", calls)
	}
}

func TestServerOmarchySnapshotOnlyKeptWhenPackagesChanged(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh test")
	}
	dir := t.TempDir()
	home := t.TempDir()
	snaps := filepath.Join(dir, "snapshots")
	logPath := filepath.Join(dir, "pacman.log")
	unitOut := filepath.Join(dir, "unit.out")
	serverStandIns(t, dir, map[string]string{
		"sudo":        "[ -e '" + dir + "/nosudo' ] && [ -n \"$OMARCHY_UPDATE_UNATTENDED\" ] && exit 1\n[ \"$1\" = -n ] && shift\n[ \"$1\" = true ] || exec \"$@\"",
		"systemctl":   "exit 0",
		"systemd-run": "while :; do case $1 in --unit) shift 2 ;; --setenv=*) export \"${1#--setenv=}\"; shift ;; --*) shift ;; *) break ;; esac; done\n\"$@\" > '" + unitOut + "' 2>&1",
		"snapper":     "f='" + snaps + "'\ncase \"$3\" in\n  --csvout) echo number; cat \"$f\" ;;\n  create) n=$(( $(tail -n 1 \"$f\") + 1 )); echo $n >> \"$f\" ;;\n  delete) grep -vx \"$4\" \"$f\" > \"$f.new\"; mv \"$f.new\" \"$f\" ;;\nesac",
		"mise":        "echo \"mise $1 with a release age of $MISE_MINIMUM_RELEASE_AGE\"",
		"pacman":      "exit 0",
		"omarchy":     "[ -n \"$OMARCHY_PATH\" ] || { echo 'OMARCHY_PATH: unbound variable' >&2; exit 1; }\nomarchy-update-mise\nomarchy-update-aur-pkgs\nsudo -n snapper -c root create\n[ \"$(cat '" + dir + "/changes')\" = yes ] && echo '[2026-12-06T20:00:00+0100] [ALPM] transaction started' >> '" + logPath + "'\nexit $(cat '" + dir + "/exit')",
	}, []string{"sh", "id", "cat", "tail", "wc", "grep", "awk", "mv", "mktemp", "chmod", "rm", "tr"})
	script := strings.ReplaceAll(serverUpdateStart, "@NAME@", "server1")
	script = strings.ReplaceAll(script, "@UNIT@", "lmice-update")
	script = strings.ReplaceAll(script, "@PACKAGES@", "")
	runCase := func(changesVal, exitVal string) string {
		_ = os.WriteFile(filepath.Join(dir, "changes"), []byte(changesVal), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "exit"), []byte(exitVal), 0o644)
		serverRunWith(t, dir, home, "LMICE_PACMAN_LOG='"+logPath+"'\nexport LMICE_PACMAN_LOG\nlmr=sudo\n"+script)
		b, _ := os.ReadFile(unitOut)
		return string(b)
	}
	kept := func() string {
		b, _ := os.ReadFile(snaps)
		return string(b)
	}
	_ = os.WriteFile(snaps, []byte("0\n1\n2\n"), 0o644)
	_ = os.WriteFile(logPath, nil, 0o644)

	out := runCase("no", "1")
	if !strings.Contains(out, "deleted its snapshot 3") || !strings.Contains(out, "mise up with a release age of 14d") || !strings.Contains(out, "Omarchy AUR step skipped, yay not run") || kept() != "0\n1\n2\n" {
		t.Fatalf("no-change fail: %s / snaps=%q", out, kept())
	}
	out = runCase("yes", "1")
	if strings.Contains(out, "deleted") || kept() != "0\n1\n2\n3\n" {
		t.Fatalf("changed fail: %s / snaps=%q", out, kept())
	}
	out = runCase("no", "0")
	if !strings.Contains(out, "deleted its snapshot 4") || kept() != "0\n1\n2\n3\n" {
		t.Fatalf("no-change ok: %s / snaps=%q", out, kept())
	}
	runCase("yes", "0")
	if kept() != "0\n1\n2\n3\n4\n" {
		t.Fatalf("changed ok: snaps=%q", kept())
	}
	_ = os.WriteFile(filepath.Join(dir, "nosudo"), nil, 0o644)
	out = runCase("yes", "0")
	if !strings.Contains(out, "no update ran") || kept() != "0\n1\n2\n3\n4\n" {
		t.Fatalf("nosudo: %s / snaps=%q", out, kept())
	}
}

func TestRunServersStatusUpdateAndReboot(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	cfgDir := filepath.Join(home, ".config", "linuxmice")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "attention.toml"), []byte(`
[[server]]
name = "vps1"
ssh = "vps1-alias"
does = "production"

[[server]]
name = "vps1-spare"
ssh = "vps1-wg"
route = true
`), 0o644); err != nil {
		t.Fatal(err)
	}

	oldSSH, oldPlan, oldSleep := serverSSHFunc, serverUpdatePlanFunc, serverSleepFunc
	t.Cleanup(func() {
		serverSSHFunc, serverUpdatePlanFunc, serverSleepFunc = oldSSH, oldPlan, oldSleep
	})
	serverSleepFunc = func(time.Duration) {}

	probeCount := 0
	serverSSHFunc = func(s fleetfile.Server, input string, _ time.Duration) (string, error) {
		switch {
		case strings.Contains(input, "systemctl is-active -q lmice-update"):
			return "finished\nupgraded 1 package\n", nil
		case strings.Contains(input, "lmice-update"):
			return "started\n", nil
		case strings.Contains(input, "systemctl reboot"):
			return "rebooting\n", nil
		default:
			probeCount++
			uptime := "9000"
			if probeCount > 2 {
				uptime = "12"
			}
			return "reboot=1\nupdates=3\nsecurity=1\nfailed=\ndisk=42\nunhealthy=\nrestarting=\nuptime=" + uptime + "\nkernel=6.8.0-1\n", nil
		}
	}

	// Status JSON & text.
	var out bytes.Buffer
	if err := runServers(cli.Options{JSON: true}, &out); err != nil {
		t.Fatal(err)
	}
	var report ServersReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.SchemaVersion != serversSchema || len(report.Servers) != 1 || report.Servers[0].Name != "vps1" || !report.Servers[0].RebootRequired {
		t.Fatalf("unexpected report: %+v", report)
	}
	out.Reset()
	if err := runServers(cli.Options{}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "vps1: needs attention - kernel 6.8.0-1, disk 42%, 3 update(s), reboot needed") {
		t.Fatalf("text output: %s", out.String())
	}

	// Update plan with all held -> returns nil without asking.
	serverUpdatePlanFunc = func(name string) (ServerUpdatePlan, error) {
		return ServerUpdatePlan{
			Device:     name,
			System:     "apt",
			MinAgeDays: 14,
			Updates:    []ServerPlannedUpdate{{Name: "curl", From: "8.1", To: "8.2", Action: "held", Why: "2 days old"}},
			Now:        []string{},
		}, nil
	}
	out.Reset()
	if err := runServers(cli.Options{Devices: []string{"vps1"}, Rest: []string{"update"}}, &out); err != nil {
		t.Fatalf("held plan err: %v", err)
	}
	if !strings.Contains(out.String(), "0 to install now, 1 held") {
		t.Fatalf("held plan text: %s", out.String())
	}

	// Update plan with due package: dry-run returns ErrPlanned, -y executes.
	serverUpdatePlanFunc = func(name string) (ServerUpdatePlan, error) {
		return ServerUpdatePlan{
			Device:     name,
			System:     "apt",
			MinAgeDays: 14,
			Updates:    []ServerPlannedUpdate{{Name: "openssl", From: "3.0-1", To: "3.0-2", Action: "now", Why: "security"}},
			Now:        []string{"openssl=3.0-2"},
		}, nil
	}
	out.Reset()
	err := runServers(cli.Options{Devices: []string{"vps1"}, DryRun: true, Rest: []string{"update"}}, &out)
	if !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("dry-run err = %v, want ErrPlanned", err)
	}
	out.Reset()
	if err := runServers(cli.Options{Devices: []string{"vps1"}, Yes: true, JSON: true, Rest: []string{"update"}}, &out); err != nil {
		t.Fatalf("update -y err: %v", err)
	}
	var change ServerChange
	if err := json.Unmarshal(out.Bytes(), &change); err != nil || !change.Success || change.Action != "update" {
		t.Fatalf("update change: %+v (%v)", change, err)
	}

	// Reboot -y succeeds once uptime drops.
	out.Reset()
	if err := runServers(cli.Options{Devices: []string{"vps1"}, Yes: true, Rest: []string{"reboot"}}, &out); err != nil {
		t.Fatalf("reboot -y err: %v", err)
	}
	if !strings.Contains(out.String(), "vps1 reboot: done") {
		t.Fatalf("reboot text: %s", out.String())
	}
}

func TestServerTargetAndOfflinePlans(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, verb := range []string{"reboot", "update"} {
		var out bytes.Buffer
		args := []string{"servers", verb, "-n", "-o", "json"}
		if verb == "update" {
			args = append(args, "--all")
		}
		if err := run(append(args, "demo"), &out); cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "-d demo") {
			t.Errorf("%s positional target: %v", verb, err)
		}
		out.Reset()
		err := run(append(args, "-d", "demo"), &out)
		var plan cli.PlanDoc
		if cli.ExitCode(err) != 0 || json.Unmarshal(out.Bytes(), &plan) != nil || !strings.Contains(plan.Plan, "demo") {
			t.Errorf("%s dry run: %v %s", verb, err, out.String())
		}
	}
}
