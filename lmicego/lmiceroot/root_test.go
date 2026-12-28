//go:build !windows

package lmiceroot

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// sandbox makes lmice-root run here as if root, with programs only from a
// folder of fakes that write each call to calls.log, and its change log in
// the same folder. It returns the folder.
func sandbox(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	dirs, root, uid, log := programDirs, isRoot, trustedUID, LogPath
	programDirs, isRoot, trustedUID, LogPath = []string{bin}, func() bool { return true }, uint32(os.Getuid()), filepath.Join(dir, "log", "root.jsonl")
	t.Cleanup(func() { programDirs, isRoot, trustedUID, LogPath = dirs, root, uid, log })
	return dir
}

// fake puts a program into the sandbox: it logs `NAME ARGS` and then runs
// body (sh).
func fake(t *testing.T, dir, name, body string) {
	t.Helper()
	script := "#!/bin/sh\necho \"" + name + " $*\" >> " + filepath.Join(dir, "calls.log") + "\n" + body + "\n"
	if err := os.WriteFile(filepath.Join(dir, "bin", name), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "bin", name), 0o755); err != nil {
		t.Fatal(err)
	}
}

func calls(dir string) string {
	raw, _ := os.ReadFile(filepath.Join(dir, "calls.log"))
	return string(raw)
}

func run(stdin []byte, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Main(args, bytes.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func records(t *testing.T) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(LogPath)
	if err != nil || strings.TrimSpace(string(raw)) == "" {
		return nil
	}
	var list []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var r map[string]any
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("not a record: %q", line)
		}
		list = append(list, r)
	}
	return list
}

func TestEveryRefusedInputRunsNothingAndLogsNothing(t *testing.T) {
	refused := [][]string{
		{},
		{"nonsense"},
		{"sh", "-c", "id"},
		{"--help"},
		{"check", "extra"},
		{"version", "x"},
		{"facts", "--all"},
		{"listeners", "--all"},
		{"listeners", "--mptcp", "x"},
		{"listeners", "-ltnup"},
		{"firewall"},
		{"firewall", "flush"},
		{"firewall", "ufw", "reset"},
		{"firewall", "ufw-added", "x"},
		{"firewall", "nft-ruleset", "-f", "/tmp/x"},
		{"firewall", "nft-table", "ip"},
		{"firewall", "nft-table", "evil", "t"},
		{"firewall", "nft-table", "ip", "-a"},
		{"firewall", "nft-table", "ip", "a;b"},
		{"firewall", "iptables", "-F"},
		{"firewall", "iptables", "--flush"},
		{"firewall", "iptables", "INPUT", "-F"},
		{"firewall", "ip6tables", "A$(id)"},
		{"firewall", "iptables", "a-chain-name-that-is-far-too-long"},
		{"memory-slots", "-t", "bios"},
		{"sshd-config", "-f", "/tmp/evil"},
		{"cpu-watts", "/etc/shadow"},
		{"harden"},
		{"harden", "flush"},
		{"harden", "status", "x"},
		{"harden", "apply", "--rules", "/tmp/x"},
		{"harden", "apply", "-y"},
		{"harden", "off", "--now"},
		{"https"},
		{"https", "remove"},
		{"https", "apply", "--from", "/tmp/x"},
		{"restart"},
		{"restart", "a", "b"},
		{"restart", ""},
		{"restart", "-nginx"},
		{"restart", "--help"},
		{"restart", "../../etc/x.service"},
		{"restart", "nginx/x"},
		{"restart", "a b"},
		{"restart", "a;reboot"},
		{"restart", "x..service"},
		{"restart", "reboot.target"},
		{"restart", "multi-user.target"},
		{"restart", "x.socket"},
		{"restart", "home.mount"},
		{"restart", "dbus"},
		{"restart", "dbus.service"},
		{"restart", "lightdm"},
		{"restart", "gdm3.service"},
		{"restart", "display-manager"},
		{"restart", "systemd-journald"},
		{"restart", "systemd-reboot.service"},
		{"restart", "user@1000.service"},
		{"restart", "user-runtime-dir@1000"},
		{"restart", "getty@tty1"},
		{"restart", "rescue"},
		{"restart", "emergency.service"},
		{"updates", "--all"},
		{"updates", "tmux"},
		{"updates", "tmux=1;reboot"},
		{"updates", "-o=x"},
		{"wsl-interop", ":x:M::MZ::/tmp/evil:PF"},
	}
	for _, args := range refused {
		dir := sandbox(t)
		for _, name := range []string{"ss", "ufw", "nft", "iptables", "ip6tables", "dmidecode", "systemctl", "systemd-run", "apt-get", "sh", "nginx", "docker", "nsenter"} {
			fake(t, dir, name, "")
		}
		code, out, errb := run(nil, args...)
		if code != 2 {
			t.Errorf("%q: exit %d, want 2 (refused); stdout %q stderr %q", args, code, out, errb)
		}
		if got := calls(dir); got != "" {
			t.Errorf("%q ran %q", args, got)
		}
		if r := records(t); len(r) != 0 {
			t.Errorf("%q was logged: %v", args, r)
		}
	}
}

func TestNotRootRunsNoVerbButVersion(t *testing.T) {
	dir := sandbox(t)
	isRoot = func() bool { return false }
	fake(t, dir, "ss", "echo listening")
	for _, verb := range []string{"listeners", "facts", "restart", "updates", "check"} {
		code, out, errb := run(nil, verb)
		if code != 1 || out != "" || !strings.Contains(errb, "sudo -n "+Path) {
			t.Errorf("%s as a plain account: exit %d, %q %q", verb, code, out, errb)
		}
	}
	if calls(dir) != "" {
		t.Errorf("ran %q", calls(dir))
	}
	if code, out, _ := run(nil, "version"); code != 0 || !strings.HasPrefix(out, "lmice-root ") {
		t.Errorf("version: %d %q", code, out)
	}
}

func TestReadsRunTheirFixedCommandAndPassItsOutput(t *testing.T) {
	cases := map[string]string{
		"listeners":                          "ss -H -ltnup",
		"listeners --mptcp":                  "ss -H -Mlnp",
		"firewall ufw":                       "ufw status verbose",
		"firewall ufw-rules":                 "ufw status",
		"firewall ufw-added":                 "ufw show added",
		"firewall nft-tables":                "nft list tables",
		"firewall nft-ruleset":               "nft list ruleset",
		"firewall nft-table ip lmice_harden": "nft list table ip lmice_harden",
		"firewall iptables":                  "iptables -S",
		"firewall iptables DOCKER-USER":      "iptables -S DOCKER-USER",
		"firewall ip6tables ufw6-user-input": "ip6tables -S ufw6-user-input",
		"firewall iptables-nat":              "iptables -t nat -S",
		"firewall ip6tables-nat":             "ip6tables -t nat -S",
		"memory-slots":                       "dmidecode -t memory",
		"sshd-config":                        "sshd -T",
	}
	for words, want := range cases {
		dir := sandbox(t)
		name := strings.Fields(want)[0]
		fake(t, dir, name, "echo \"out $*\"; exit 3")
		code, out, _ := run(nil, strings.Fields(words)...)
		if code != 3 || out != "out "+strings.TrimPrefix(want, name+" ")+"\n" {
			t.Errorf("%s: exit %d, %q", words, code, out)
		}
		if got := strings.TrimSpace(calls(dir)); got != want {
			t.Errorf("%s ran %q, want %q", words, got, want)
		}
		if r := records(t); len(r) != 0 {
			t.Errorf("a read was logged as a change: %v", r)
		}
	}
}

func TestProgramsGetNoneOfTheCallersEnvironment(t *testing.T) {
	dir := sandbox(t)
	fake(t, dir, "ss", "env | sort; pwd")
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")
	t.Setenv("PATH", "/tmp/evil:"+os.Getenv("PATH"))
	t.Setenv("SECRET_TOKEN", "x")
	_, out, _ := run(nil, "listeners")
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		switch line {
		case "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "HOME=/root", "/":
		default:
			// sh itself sets PWD, SHLVL and _.
			if !strings.HasPrefix(line, "PWD=") && !strings.HasPrefix(line, "SHLVL=") && !strings.HasPrefix(line, "_=") && !strings.HasPrefix(line, "OLDPWD") {
				t.Errorf("the program saw %q", line)
			}
		}
	}
}

func TestAProgramOthersCanChangeIsNotRun(t *testing.T) {
	dir := sandbox(t)
	fake(t, dir, "ss", "echo ran")
	if err := os.Chmod(filepath.Join(dir, "bin", "ss"), 0o775); err != nil {
		t.Fatal(err)
	}
	if code, out, errb := run(nil, "listeners"); code != 1 || out != "" || !strings.Contains(errb, "not installed") {
		t.Errorf("group-writable ss: %d %q %q", code, out, errb)
	}
}

func TestRestartOnlyWhatRunsOrFailed(t *testing.T) {
	for state, ok := range map[string]bool{"active": true, "failed": true, "reloading": true, "inactive": false, "": false} {
		dir := sandbox(t)
		t.Setenv("SUDO_USER", "agent")
		load := "loaded"
		if state == "" {
			load = "not-found"
		}
		fake(t, dir, "systemctl", `case "$1" in show) printf 'LoadState=`+load+`\nActiveState=`+state+`\n' ;; esac`)
		code, out, _ := run(nil, "restart", "webdash")
		restarted := strings.Contains(calls(dir), "systemctl restart -- webdash.service")
		if ok != (code == 0) || ok != restarted || ok != (out == "restarted=webdash.service\n") {
			t.Errorf("%q: exit %d, restarted %v, %q", state, code, restarted, out)
		}
		r := records(t)
		if !ok {
			// Refused (exit 2, the caller may ask another way): no change, no record.
			if code != 2 || len(r) != 0 {
				t.Errorf("%q: exit %d, %d records", state, code, len(r))
			}
			continue
		}
		if len(r) != 1 {
			t.Fatalf("%q: %d records", state, len(r))
		}
		details := r[0]["details"].(map[string]any)
		if r[0]["action"] != "root.restart" || details["command"] != "lmice-root restart webdash.service" || details["user"] != "agent" || details["via"] != "lmice-root" {
			t.Errorf("record: %v", r[0])
		}
		if want := map[bool]string{true: "success", false: "failure"}[ok]; r[0]["outcome"] != want {
			t.Errorf("%q: outcome %v", state, r[0]["outcome"])
		}
	}
}

func TestUnitNames(t *testing.T) {
	for in, want := range map[string]string{
		"nginx": "nginx.service", "webdash.service": "webdash.service", "wg-quick@lmice0": "wg-quick@lmice0.service",
		"lmice-https.timer": "lmice-https.timer", `systemd\x2dx`: `systemd\x2dx.service`, "ssh": "ssh.service",
		"-x": "", "a.target": "", "systemd-logind": "", "": "",
	} {
		got, err := unitName(in)
		if want == "" {
			if err == nil {
				t.Errorf("%q accepted as %q", in, got)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
}

func TestUpdatesStartDetachedWithTheSystemsSourcesOnly(t *testing.T) {
	dir := sandbox(t)
	fake(t, dir, "systemctl", `[ "$1" = is-active ] && echo inactive; true`)
	fake(t, dir, "systemd-run", "")
	fake(t, dir, "apt-get", "")
	fake(t, dir, "sh", "")
	code, out, _ := run(nil, "updates")
	bin := filepath.Join(dir, "bin")
	want := "systemd-run --unit lmice-update --collect --setenv=DEBIAN_FRONTEND=noninteractive -- " + bin + "/sh -c " + bin + "/apt-get update -q && " + bin + "/apt-get -y -q -o Dpkg::Options::=--force-confold --with-new-pkgs upgrade"
	if code != 0 || out != "started=lmice-update\n" || !strings.Contains(calls(dir), want) {
		t.Errorf("updates: %d %q\n%s", code, out, calls(dir))
	}
	if r := records(t); len(r) != 1 || r[0]["action"] != "root.updates" {
		t.Errorf("records: %v", r)
	}
	// Named versions (lmice servers update's plan): only those, from the
	// lists as they are, no shell.
	dir = sandbox(t)
	fake(t, dir, "systemctl", `[ "$1" = is-active ] && echo inactive; true`)
	fake(t, dir, "systemd-run", "")
	fake(t, dir, "apt-get", "")
	fake(t, dir, "sh", "")
	code, out, _ = run(nil, "updates", "tmux=3.6a-2ubuntu0.3", "libstdc++6=16-20260322-1ubuntu1.1", "qemu-guest-agent=1:10.2.1+ds-1ubuntu3.4")
	bin = filepath.Join(dir, "bin")
	want = "systemd-run --unit lmice-update --collect --setenv=DEBIAN_FRONTEND=noninteractive -- " + bin + "/apt-get -y -q -o Dpkg::Options::=--force-confold install --only-upgrade tmux=3.6a-2ubuntu0.3 libstdc++6=16-20260322-1ubuntu1.1 qemu-guest-agent=1:10.2.1+ds-1ubuntu3.4"
	if code != 0 || out != "started=lmice-update\n" || !strings.Contains(calls(dir), want) || strings.Contains(calls(dir), "update -q") {
		t.Errorf("named: %d %q\n%s", code, out, calls(dir))
	}
	// Running already: nothing new starts.
	dir = sandbox(t)
	fake(t, dir, "systemctl", `[ "$1" = is-active ] && echo active; true`)
	fake(t, dir, "systemd-run", "")
	fake(t, dir, "apt-get", "")
	fake(t, dir, "sh", "")
	if code, out, _ := run(nil, "updates"); code != 0 || out != "running=lmice-update\n" || strings.Contains(calls(dir), "systemd-run") {
		t.Errorf("while running: %d %q %s", code, out, calls(dir))
	}
}

func TestChangeRecordsChainAsLmicesOwn(t *testing.T) {
	dir := sandbox(t)
	fake(t, dir, "systemctl", `[ "$1" = show ] && printf 'LoadState=loaded\nActiveState=active\n'; true`)
	for i := 0; i < 2; i++ {
		if code, _, _ := run(nil, "restart", "nginx"); code != 0 {
			t.Fatal("restart failed")
		}
	}
	raw, _ := os.ReadFile(LogPath)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d lines", len(lines))
	}
	sum := sha256.Sum256([]byte(lines[0]))
	var second struct {
		Details map[string]string `json:"details"`
	}
	json.Unmarshal([]byte(lines[1]), &second)
	if second.Details["prev"] != hex.EncodeToString(sum[:8]) {
		t.Errorf("prev %q", second.Details["prev"])
	}
	if info, _ := os.Stat(LogPath); info.Mode().Perm() != 0o644 {
		t.Errorf("log mode %v", info.Mode())
	}
}

func TestCheckListsEveryVerb(t *testing.T) {
	sandbox(t)
	code, out, _ := run(nil, "check")
	if code != 0 || !strings.HasPrefix(out, "lmice-root ") {
		t.Fatalf("check: %d %q", code, out)
	}
	for _, v := range verbs {
		if !strings.Contains(out, "  "+v.usage) {
			t.Errorf("check does not list %s", v.name)
		}
	}
}

func TestCPUWattsIsOneAverage(t *testing.T) {
	sandbox(t)
	f := filepath.Join(t.TempDir(), "energy_uj")
	os.WriteFile(f, []byte("1000000\n"), 0o644)
	old, interval := RAPLEnergy, raplInterval
	RAPLEnergy, raplInterval = f, 50*time.Millisecond
	t.Cleanup(func() { RAPLEnergy, raplInterval = old, interval })
	go func() { time.Sleep(10 * time.Millisecond); os.WriteFile(f, []byte("31000000\n"), 0o644) }()
	if code, out, _ := run(nil, "cpu-watts"); code != 0 || out != "cpu_watts=15\n" {
		t.Errorf("cpu-watts: %d %q", code, out)
	}
	RAPLEnergy = filepath.Join(t.TempDir(), "absent")
	if code, out, _ := run(nil, "cpu-watts"); code != 0 || out != "" {
		t.Errorf("no counter: %d %q", code, out)
	}
}

func TestWSLInteropOnlyOnWSLAndOnlyItsLine(t *testing.T) {
	sandbox(t)
	dir := t.TempDir()
	oldRelease, oldInit, oldDir := osRelease, wslInit, binfmtDir
	t.Cleanup(func() { osRelease, wslInit, binfmtDir = oldRelease, oldInit, oldDir })
	osRelease, wslInit, binfmtDir = filepath.Join(dir, "osrelease"), filepath.Join(dir, "init"), dir
	os.WriteFile(osRelease, []byte("6.8.0-47-generic\n"), 0o644)
	os.WriteFile(wslInit, nil, 0o755)
	os.WriteFile(filepath.Join(dir, "register"), nil, 0o644)
	if code, _, errb := run(nil, "wsl-interop"); code != 1 || !strings.Contains(errb, "not WSL") {
		t.Errorf("off WSL: %d %q", code, errb)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "register")); len(raw) != 0 {
		t.Error("registered off WSL")
	}
	os.WriteFile(osRelease, []byte("6.6.87.2-microsoft-standard-WSL2\n"), 0o644)
	if code, out, _ := run(nil, "wsl-interop"); code != 0 || out != "interop=registered\n" {
		t.Errorf("on WSL: %d %q", code, out)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "register")); string(raw) != wslInterop {
		t.Errorf("wrote %q", raw)
	}
}

// The shell side (caller.sh) runs the same command for each read where
// lmice-root is not installed.
func TestCallerScriptRunsTheSameCommands(t *testing.T) {
	for _, words := range [][]string{
		{"listeners"}, {"listeners", "--mptcp"}, {"firewall", "ufw"}, {"firewall", "ufw-rules"}, {"firewall", "ufw-added"},
		{"firewall", "nft-tables"}, {"firewall", "nft-ruleset"}, {"firewall", "iptables-nat"}, {"firewall", "ip6tables-nat"}, {"memory-slots"}, {"sshd-config"},
	} {
		argv, err := ReadCommand(words)
		if err != nil {
			t.Fatal(err)
		}
		line := "\"" + strings.Join(words, " ") + "\") $lmr_s " + strings.Join(argv, " ") + " ;;"
		if !strings.Contains(CallerScript, line) {
			t.Errorf("caller.sh lacks %s", line)
		}
	}
	for _, line := range []string{`"firewall nft-table "*) $lmr_s nft list table "$3" "$4" ;;`, `"firewall iptables" | "firewall ip6tables") $lmr_s "$2" -S ;;`, `"firewall iptables "* | "firewall ip6tables "*) $lmr_s "$2" -S "$3" ;;`} {
		if !strings.Contains(CallerScript, line) {
			t.Errorf("caller.sh lacks %s", line)
		}
	}
}

func TestReadArgvForEachAccess(t *testing.T) {
	if argv, _ := ReadArgv("sudo", "firewall", "iptables", "DOCKER-USER"); strings.Join(argv, " ") != "sudo -n iptables -S DOCKER-USER" {
		t.Errorf("sudo: %q", argv)
	}
	if argv, _ := ReadArgv("root", "listeners"); strings.Join(argv, " ") != "ss -H -ltnup" {
		t.Errorf("root: %q", argv)
	}
	if os.Geteuid() != 0 {
		if argv, _ := ReadArgv("helper", "listeners", "--mptcp"); strings.Join(argv, " ") != "sudo -n "+Path+" listeners --mptcp" {
			t.Errorf("helper: %q", argv)
		}
	}
	if argv, _ := ReadArgv("", "listeners"); strings.Join(argv, " ") != "ss -H -ltnup" {
		t.Errorf("no root: %q", argv)
	}
	if _, err := ReadArgv("sudo", "firewall", "iptables", "-F"); err == nil {
		t.Error("a refused read got a command line")
	}
}

func TestScriptsAreValidSh(t *testing.T) {
	for name, script := range map[string]string{"facts.sh": FactsScript, "facts-user.sh": UserFactsScript, "caller.sh": CallerScript, "install.sh": InstallScript, "probe-install.sh": ProbeInstallScript} {
		cmd := exec.Command("sh", "-n")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %v %s", name, err, out)
		}
	}
}

// Without lmice-root and without passwordless sudo a read runs as this
// account (and sees less), as `$s ss` did with an empty $s; with sudo it
// goes through sudo -n.
func TestCallerScriptFallsBackAsTheProbesDid(t *testing.T) {
	if os.Geteuid() == 0 || Installed() {
		t.Skip("needs an account without lmice-root")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "sudo"), []byte("#!/bin/sh\n[ -n \"$NO_SUDO\" ] && exit 1\nshift; [ \"$1\" = true ] && exit 0\necho \"through sudo:\"; exec \"$@\"\n"), 0o755)
	os.WriteFile(filepath.Join(dir, "ss"), []byte("#!/bin/sh\necho \"ss $*\"\n"), 0o755)
	for env, want := range map[string]string{"NO_SUDO=1": "lmr=\nss -H -ltnup\n", "NO_SUDO=": "lmr=sudo\nthrough sudo:\nss -H -ltnup\n"} {
		cmd := exec.Command("sh", "-c", strings.ReplaceAll(CallerScript, "/var/lib/lmice-probe", t.TempDir())+"\necho \"lmr=$lmr\"; lmroot listeners")
		cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", env}
		if out, _ := cmd.CombinedOutput(); string(out) != want {
			t.Errorf("%s: got %q", env, out)
		}
	}
}

func TestUserFactsNameWhatShellFilesAddNeverTheValues(t *testing.T) {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	os.MkdirAll(filepath.Join(home, ".local", "bin"), 0o755)
	os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), []byte("# a comment\nssh-ed25519 AAAAC3x laptop\ncommand=\"x\" ssh-ed25519 AAAAC3y backup\n"), 0o600)
	os.WriteFile(filepath.Join(home, ".zshrc"), []byte("export GITHUB_TOKEN=ghp_secretvalue\nalias ll='ls -l'\nwork() {\n"), 0o644)
	os.WriteFile(filepath.Join(home, ".local", "bin", "mine"), []byte("#!/bin/sh\necho\n"), 0o755)
	os.WriteFile(filepath.Join(home, ".local", "bin", "pip-entry"), []byte("#!/usr/bin/python3\nsys.exit(main())\n"), 0o755)
	cmd := exec.Command("sh", "-c", UserFactsScript, "sh", "someone", "1000", home, "/bin/zsh")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	for _, want := range []string{"access\tuser\tsomeone\t1000\tzsh\t2\t", "laptop, forced:backup", "custom\tshell\tsomeone\t~/.zshrc\texport\tGITHUB_TOKEN", "custom\tshell\tsomeone\t~/.zshrc\talias\tll", "custom\tshell\tsomeone\t~/.zshrc\tfunction\twork", "custom\tuser_program\t" + home + "/.local/bin/mine"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	if strings.Contains(text, "secretvalue") || strings.Contains(text, "pip-entry") || strings.Contains(text, "ls -l") {
		t.Errorf("a value or a pip entry point leaked:\n%s", text)
	}
}

func TestLoginAccountsAreThoseWithAShell(t *testing.T) {
	f := filepath.Join(t.TempDir(), "passwd")
	os.WriteFile(f, []byte("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nsync:x:4:65534:sync:/bin:/bin/sync\nalex:x:1000:1000:Alex,,,:/home/alex:/bin/zsh\nbad name:x:1001:1001::/home/x:/bin/sh\nnohome:x:1002:1002:::/bin/sh\n"), 0o644)
	old := passwdFile
	passwdFile = f
	t.Cleanup(func() { passwdFile = old })
	list, err := loginAccounts()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, a := range list {
		names = append(names, a.name)
	}
	if strings.Join(names, ",") != "root,alex" {
		t.Errorf("accounts %v", names)
	}
}

func TestFactsRunsTheMachinesPartAsRoot(t *testing.T) {
	dir := sandbox(t)
	// The sandbox's sh is the real one: facts.sh is a shell script.
	real, _ := exec.LookPath("sh")
	os.Symlink(real, filepath.Join(dir, "bin", "sh"))
	trustedUID = uint32(os.Getuid())
	passwd := filepath.Join(dir, "passwd")
	os.WriteFile(passwd, nil, 0o644)
	old := passwdFile
	passwdFile = passwd
	t.Cleanup(func() { passwdFile = old })
	code, out, errb := run(nil, "facts")
	if code != 0 {
		t.Fatalf("facts: %d %s", code, errb)
	}
	scan := bufio.NewScanner(strings.NewReader(out))
	for scan.Scan() {
		if f := strings.Split(scan.Text(), "\t"); len(f) < 3 {
			t.Errorf("not a fact: %q", scan.Text())
		}
	}
	if r := records(t); len(r) != 0 {
		t.Errorf("facts was logged: %v", r)
	}
}

// The snapshot takes every fixed read whole, removes one that failed (so
// its callers fall back to sudo), and writes taken last.
func TestTheSnapshotTakesEveryReadWhole(t *testing.T) {
	noOwnTakes(t)
	old, oldRead, oldEnergy := SnapshotDir, snapshotRead, RAPLEnergy
	t.Cleanup(func() { SnapshotDir, snapshotRead, RAPLEnergy = old, oldRead, oldEnergy })
	SnapshotDir = t.TempDir()
	// A machine without the counter: nothing is written, nothing said.
	RAPLEnergy = filepath.Join(t.TempDir(), "no-energy_uj")
	os.WriteFile(filepath.Join(SnapshotDir, "firewall-ufw"), []byte("stale"), 0o640)
	snapshotRead = func(ctx context.Context, argv []string) ([]byte, error) {
		if argv[0] == "ufw" {
			return nil, errors.New("ufw is not installed here")
		}
		return []byte(strings.Join(argv, " ") + "\n"), nil
	}
	var out bytes.Buffer
	if err := runSnapshot(&call{ctx: context.Background(), stdout: &out}, nil); err != nil {
		t.Fatal(err)
	}
	read := func(name string) string { raw, _ := os.ReadFile(filepath.Join(SnapshotDir, name)); return string(raw) }
	if read("listeners") != "ss -H -ltnup\n" || read("listeners-mptcp") != "ss -H -Mlnp\n" || read("firewall-iptables") != "iptables -S\n" || read("memory-slots") != "dmidecode -t memory\n" || read("sshd-config") != "sshd -T\n" {
		t.Fatalf("the files: %q %q %q", read("listeners"), read("listeners-mptcp"), read("firewall-iptables"))
	}
	if _, err := os.Stat(filepath.Join(SnapshotDir, "firewall-ufw")); err == nil || !strings.Contains(out.String(), "not taken: firewall ufw: ufw is not installed here") {
		t.Fatalf("a failed read stays: %v %s", err, out.String())
	}
	if time.Since(SnapshotTaken()) > time.Minute {
		t.Fatalf("taken: %v", SnapshotTaken())
	}
	if _, err := os.Stat(filepath.Join(SnapshotDir, EnergyFile)); err == nil || strings.Contains(out.String(), EnergyFile) {
		t.Fatalf("no counter, no reading and nothing said: %v %s", err, out.String())
	}
	if SnapshotFile("firewall", "iptables", "INPUT") != "" || SnapshotFile("cpu-watts") != "" || SnapshotFile("listeners", "--mptcp") != filepath.Join(SnapshotDir, "listeners-mptcp") {
		t.Fatal("which reads the snapshot holds")
	}
	if argv, _ := ReadArgv("sudo", "firewall", "nft-ruleset"); strings.Join(argv, " ") != "cat "+filepath.Join(SnapshotDir, "firewall-nft-ruleset") {
		t.Fatalf("a fresh snapshot is read without sudo: %v", argv)
	}
	if argv, _ := ReadArgv("sudo", "firewall", "ufw"); argv[0] != "sudo" {
		t.Fatalf("a read the snapshot lacks goes through sudo: %v", argv)
	}
	os.WriteFile(filepath.Join(SnapshotDir, "taken"), []byte(fmt.Sprint(time.Now().Add(-time.Hour).Unix())), 0o640)
	if argv, _ := ReadArgv("sudo", "firewall", "nft-ruleset"); argv[0] != "sudo" {
		t.Fatalf("a stale snapshot is not read: %v", argv)
	}
}

// The snapshot keeps the CPU package's energy counter with when and in
// which boot it was read and the counter's range; one it cannot read is
// said and its old reading goes, so nobody averages over a stale one.
func TestTheSnapshotKeepsTheEnergyCounter(t *testing.T) {
	noOwnTakes(t)
	old, oldRead, oldEnergy, oldMax, oldBoot := SnapshotDir, snapshotRead, RAPLEnergy, RAPLMax, BootID
	t.Cleanup(func() {
		SnapshotDir, snapshotRead, RAPLEnergy, RAPLMax, BootID = old, oldRead, oldEnergy, oldMax, oldBoot
	})
	SnapshotDir = t.TempDir()
	snapshotRead = func(context.Context, []string) ([]byte, error) { return []byte("x\n"), nil }
	sys := t.TempDir()
	RAPLEnergy, RAPLMax, BootID = filepath.Join(sys, "energy_uj"), filepath.Join(sys, "max_energy_range_uj"), filepath.Join(sys, "boot_id")
	os.WriteFile(RAPLEnergy, []byte("123456789\n"), 0o600)
	os.WriteFile(RAPLMax, []byte("262143328850\n"), 0o444)
	os.WriteFile(BootID, []byte("b0b0-1\n"), 0o444)
	var out bytes.Buffer
	if err := runSnapshot(&call{ctx: context.Background(), stdout: &out}, nil); err != nil {
		t.Fatal(err)
	}
	var e Energy
	raw, _ := os.ReadFile(filepath.Join(SnapshotDir, EnergyFile))
	if err := json.Unmarshal(raw, &e); err != nil || e.UJ != 123456789 || e.MaxUJ != 262143328850 || e.Boot != "b0b0-1" || time.Since(time.Unix(e.T, 0)) > time.Minute || out.Len() != 0 {
		t.Fatalf("%v %+v %q %s", err, e, raw, out.String())
	}
	os.WriteFile(RAPLEnergy, []byte("not a number\n"), 0o600)
	out.Reset()
	if err := runSnapshot(&call{ctx: context.Background(), stdout: &out}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(SnapshotDir, EnergyFile)); err == nil || !strings.Contains(out.String(), "not taken: cpu-energy: ") {
		t.Fatalf("an unreadable counter keeps no reading: %v %s", err, out.String())
	}
}

// caller.sh reads a fresh snapshot instead of sudo, a chain from the whole
// listing, and goes to sudo when it is stale or lacks the read.
func TestCallerScriptReadsAFreshSnapshot(t *testing.T) {
	if os.Geteuid() == 0 || Installed() {
		t.Skip("needs an account without lmice-root")
	}
	snap, bin := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\nshift; [ \"$1\" = true ] && exit 0\necho \"through sudo: $*\"\n"), 0o755)
	os.WriteFile(filepath.Join(snap, "listeners"), []byte("LISTEN 0 4096 0.0.0.0:22\n"), 0o640)
	os.WriteFile(filepath.Join(snap, "firewall-iptables"), []byte("-P INPUT DROP\n-P FORWARD DROP\n-N ufw-before-input\n-A INPUT -j ufw-before-input\n-A ufw-before-input -i lo -j ACCEPT\n"), 0o640)
	script := strings.ReplaceAll(CallerScript, "/var/lib/lmice-probe", snap)
	run := func(taken int64, line string) string {
		os.WriteFile(filepath.Join(snap, "taken"), []byte(fmt.Sprint(taken)), 0o640)
		cmd := exec.Command("sh", "-c", script+"\n"+line)
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	now := time.Now().Unix()
	if got := run(now, "lmroot listeners"); got != "LISTEN 0 4096 0.0.0.0:22\n" {
		t.Fatalf("fresh: %q", got)
	}
	if got := run(now, "lmroot firewall iptables INPUT"); got != "-P INPUT DROP\n-A INPUT -j ufw-before-input\n" {
		t.Fatalf("a chain: %q", got)
	}
	if got := run(now, "lmroot firewall iptables nochain; echo $?"); got != "1\n" {
		t.Fatalf("a chain that is not there: %q", got)
	}
	if got := run(now, "lmroot firewall nft-ruleset"); got != "through sudo: nft list ruleset\n" {
		t.Fatalf("a read the snapshot lacks: %q", got)
	}
	if got := run(now-3600, "lmroot listeners"); got != "through sudo: ss -H -ltnup\n" {
		t.Fatalf("stale: %q", got)
	}
}

// lmice-go's reads (ReadArgv) use a fresh snapshot the same way, one chain
// included: what `lmice ports` once sent through sudo.
func TestReadArgvReadsAFreshSnapshotChain(t *testing.T) {
	snap := t.TempDir()
	old := SnapshotDir
	SnapshotDir = snap
	t.Cleanup(func() { SnapshotDir = old })
	os.WriteFile(filepath.Join(snap, "firewall-iptables"), []byte("-P INPUT DROP\n-N DOCKER-USER\n-A DOCKER-USER -j RETURN\n-A INPUT -j ACCEPT\n"), 0o640)
	run := func(taken int64, words ...string) ([]string, string, int) {
		os.WriteFile(filepath.Join(snap, "taken"), []byte(fmt.Sprint(taken)), 0o640)
		argv, err := ReadArgv("sudo", words...)
		if err != nil {
			t.Fatal(err)
		}
		if argv[0] == "sudo" {
			return argv, "", -1
		}
		out, err := exec.Command(argv[0], argv[1:]...).Output()
		code := 0
		if e, ok := err.(*exec.ExitError); ok {
			code = e.ExitCode()
		}
		return argv, string(out), code
	}
	now := time.Now().Unix()
	if argv, out, code := run(now, "firewall", "iptables", "DOCKER-USER"); code != 0 || out != "-N DOCKER-USER\n-A DOCKER-USER -j RETURN\n" {
		t.Fatalf("a chain: %v %q %d", argv, out, code)
	}
	if _, out, code := run(now, "firewall", "iptables", "NOPE"); code != 1 || out != "" {
		t.Fatalf("a chain that is not there: %q %d", out, code)
	}
	if argv, _, code := run(now-3600, "firewall", "iptables", "DOCKER-USER"); code != -1 || argv[0] != "sudo" {
		t.Fatalf("stale: %v", argv)
	}
	// ip6tables has no snapshot here: through sudo, as before.
	if argv, _, _ := run(now, "firewall", "ip6tables", "DOCKER-USER"); argv[0] != "sudo" {
		t.Fatalf("no ip6tables snapshot: %v", argv)
	}
}
