package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

func TestOrgISOSeconds(t *testing.T) {
	if got := orgISOSeconds("1970-01-01T00:00:00.000Z"); got != 0 {
		t.Errorf("epoch: %d", got)
	}
	if got := orgISOSeconds("2026-10-15T18:20:01.123Z"); got != 1_792_088_401 {
		t.Errorf("2026: %d", got)
	}
	if got := orgISOSeconds("garbage"); got != 0 {
		t.Errorf("garbage: %d", got)
	}
}

func TestOrgFileParsingAndSecurityUpdatesRebuildPolicy(t *testing.T) {
	org, err := parseOrgFile(`
name = "o"
policies = ["security-updates"]
[[device]]
name = "server"
[[device]]
name = "kept"
[[exception]]
device = "kept"
policy = "security-updates"
reason = "r"
`)
	if err != nil {
		t.Fatal(err)
	}
	if !orgWantsSecurityUpdates(&org, "server") {
		t.Error("expected server to want security-updates")
	}
	if orgWantsSecurityUpdates(&org, "kept") {
		t.Error("expected excepted device not to want security-updates")
	}
	if orgWantsSecurityUpdates(&org, "stranger") {
		t.Error("expected unknown device not to want security-updates")
	}

	noneOrg, err := parseOrgFile("name = \"o\"\npolicies = [\"firewall\"]\n[[device]]\nname = \"server\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if orgWantsSecurityUpdates(&noneOrg, "server") {
		t.Error("expected no security-updates when policy absent")
	}

	// Probe plumbing `probe org-security-updates NAME`.
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(filepath.Join(home, ".config", "linuxmice"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".config", "linuxmice", "org.toml"), []byte("name = \"o\"\npolicies = [\"security-updates\"]\n[[device]]\nname = \"server\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var probeOut bytes.Buffer
	if err := runProbes(cli.Options{Rest: []string{"org-security-updates", "server"}}, &probeOut); err != nil {
		t.Fatal(err)
	}
	var gotProbe map[string]string
	if err := json.Unmarshal(probeOut.Bytes(), &gotProbe); err != nil || !strings.Contains(gotProbe["script"], "unattended-upgrades") {
		t.Fatalf("probe org-security-updates: err=%v out=%s", err, probeOut.String())
	}

	// Invalid org.toml cases.
	for _, bad := range []string{
		"name = \"o\"\nunknown_key = 1\n",
		"name = \"o\"\naur = \"maybe\"\n",
		"name = \"o\"\npolicies = [\"bogus\"]\n",
		"name = \"o\"\n[[device]]\nname = \"bad name\"\n",
	} {
		if _, err := parseOrgFile(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestOrgAURPolicyAndProbe(t *testing.T) {
	mk := func(aur string) orgFile {
		org, err := parseOrgFile("name = \"o\"\npolicies = [\"firewall\"]\naur = \"" + aur + "\"\n[[device]]\nname = \"laptop\"\n[[device]]\nname = \"server\"\nserver = true\n")
		if err != nil {
			t.Fatal(err)
		}
		return org
	}
	has := func(o orgFile, idx int) bool {
		return slices.Contains(orgDevicePolicies(&o, o.Device[idx]), orgAURPolicy)
	}
	if !has(mk("none"), 0) || !has(mk("none"), 1) {
		t.Fatal("aur=none should check all devices")
	}
	if has(mk(""), 0) || !has(mk(""), 1) {
		t.Fatal("aur unset should check servers only")
	}
	if has(mk("any"), 0) || has(mk("any"), 1) {
		t.Fatal("aur=any should check no device")
	}

	if runtime.GOOS != "linux" || kernelIsWSL() {
		return
	}
	dir := t.TempDir()
	foreign := filepath.Join(dir, "foreign")
	pacman := filepath.Join(dir, "pacman")
	if err := os.WriteFile(pacman, []byte("#!/bin/sh\ncat '"+foreign+"' 2>/dev/null\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	runProbe := func() string {
		cmd := exec.Command("sh", "-c", "say() { printf '%s=%s:%s\\n' \"$1\" \"$2\" \"$3\"; }\n"+orgAURProbe)
		cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	clean := runProbe()
	if clean != "aur=pass:no foreign package (nothing from the AUR)\n" {
		t.Fatalf("clean: %q", clean)
	}
	if err := os.WriteFile(foreign, []byte("foo-test\nbar-bin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dirty := runProbe()
	if !strings.HasPrefix(dirty, "aur=fail:") || !strings.Contains(dirty, "foo-test bar-bin\n") {
		t.Fatalf("dirty: %q", dirty)
	}
}

func TestOrgSecurityUpdatesOnOmarchy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix shell test")
	}
	dir := t.TempDir()
	bin, root, home := filepath.Join(dir, "bin"), filepath.Join(dir, "root"), filepath.Join(dir, "home")
	for _, f := range []string{bin, root, home} {
		if err := os.MkdirAll(f, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	calls := filepath.Join(dir, "calls")
	rules := filepath.Join(dir, "sudo-l")
	timerOn := filepath.Join(dir, "timer-on")
	put := func(name, body string) {
		p := filepath.Join(bin, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	put("sudo", "[ \"$1\" = -n ] && shift\n[ \"$1\" = -l ] && exec cat '"+rules+"'\n[ \"$1\" = true ] || exec \"$@\"")
	put("systemctl", "echo \"systemctl $*\" >> '"+calls+"'\ncase \"$1\" in is-enabled|is-active) [ -f '"+timerOn+"' ] ;; esac")
	for _, realBin := range []string{"sh", "id", "tee", "mkdir", "chmod", "cat", "grep"} {
		found := ""
		for _, folder := range []string{"/usr/bin", "/bin"} {
			p := filepath.Join(folder, realBin)
			if _, err := os.Stat(p); err == nil {
				found = p
				break
			}
		}
		if found == "" {
			t.Fatalf("missing %s", realBin)
		}
		if err := os.Symlink(found, filepath.Join(bin, realBin)); err != nil {
			t.Fatal(err)
		}
	}
	script, ok := orgFixScript("security-updates")
	if !ok {
		t.Fatal("missing security-updates script")
	}
	runScript := func(extra string) (int, string) {
		cmd := exec.Command(filepath.Join(bin, "sh"), "-c", extra+script)
		cmd.Env = []string{"PATH=" + bin, "HOME=" + home, "LMICE_ROOT=" + root}
		out, err := cmd.Output()
		code := 0
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			} else {
				t.Fatal(err)
			}
		}
		return code, string(out)
	}

	// Plain Arch: refused.
	if code, out := runScript(""); code != 1 || !strings.Contains(out, "sudo pacman -Syu") {
		t.Fatalf("plain arch: code=%d out=%s", code, out)
	}

	put("omarchy", "exit 0")
	// Timed grant: refused.
	if err := os.WriteFile(rules, []byte("User u may run:\n    (ALL) NOTAFTER=20261207120000Z NOPASSWD: ALL\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := runScript(""); code != 3 || !strings.Contains(out, "permanent") {
		t.Fatalf("timed grant: code=%d out=%s", code, out)
	}

	// Standing grant: installs unit and enables timer.
	if err := os.WriteFile(rules, []byte("User u may run:\n    (ALL) NOPASSWD: ALL\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := runScript(""); code != 0 || !strings.Contains(out, "every night") {
		t.Fatalf("standing grant: code=%d out=%s", code, out)
	}
	unitRaw, err := os.ReadFile(filepath.Join(root, "etc/systemd/system/lmice-omarchy-update.service"))
	if err != nil || !strings.Contains(string(unitRaw), "TimeoutStartSec=3h") {
		t.Fatalf("unit: err=%v raw=%s", err, unitRaw)
	}
	runFile, err := os.ReadFile(filepath.Join(root, "usr/local/libexec/lmice-omarchy-update"))
	if err != nil || !strings.Contains(string(runFile), `"$1" update -y </dev/null`) {
		t.Fatalf("run file: err=%v raw=%s", err, runFile)
	}

	// Drill with LMICE_TIMERS_OFF=1 when timer was already on disables it.
	if err := os.WriteFile(timerOn, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(calls)
	if code, out := runScript("LMICE_TIMERS_OFF=1\n"); code != 0 || !strings.Contains(out, "was on before the drill") {
		t.Fatalf("drill with active timer: code=%d out=%s", code, out)
	}
	said, _ := os.ReadFile(calls)
	if !strings.Contains(string(said), "disable --now lmice-omarchy-update.timer") {
		t.Fatalf("expected disable --now, got: %s", said)
	}
}

func TestOrgSecurityUpdatesOnAptAndProbe(t *testing.T) {
	if runtime.GOOS != "linux" || kernelIsWSL() {
		return
	}
	dir := t.TempDir()
	bin, root, home := filepath.Join(dir, "bin"), filepath.Join(dir, "root"), filepath.Join(dir, "home")
	for _, f := range []string{bin, root, home, filepath.Join(root, "etc/apt/apt.conf.d")} {
		if err := os.MkdirAll(f, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	put := func(name, body string) {
		p := filepath.Join(bin, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	put("sudo", "[ \"$1\" = -n ] && shift\n[ \"$1\" = true ] || exec \"$@\"")
	put("apt-get", "exit 0")
	put("date", "echo 20261225120000")
	for _, realBin := range []string{"sh", "env", "tee", "mkdir", "cp", "basename", "grep", "printf", "cat", "head"} {
		found := ""
		for _, folder := range []string{"/usr/bin", "/bin"} {
			p := filepath.Join(folder, realBin)
			if _, err := os.Stat(p); err == nil {
				found = p
				break
			}
		}
		if found == "" {
			t.Fatalf("missing %s", realBin)
		}
		if err := os.Symlink(found, filepath.Join(bin, realBin)); err != nil {
			t.Fatal(err)
		}
	}
	existing51 := filepath.Join(root, "etc/apt/apt.conf.d/51unattended-upgrades-ubuntu-security")
	blacklist := "Unattended-Upgrade::Package-Blacklist {\n  \"docker.io\";\n};\n"
	if err := os.WriteFile(existing51, []byte(blacklist), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/os-release"), []byte("ID=linuxmint\nVERSION_CODENAME=zena\nUBUNTU_CODENAME=noble\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	script, _ := orgFixScript("security-updates")
	cmd := exec.Command(filepath.Join(bin, "sh"), "-c", script)
	cmd.Env = []string{"PATH=" + bin, "HOME=" + home, "LMICE_ROOT=" + root}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("apt mint fix: %v\n%s", err, out)
	}
	dropin, err := os.ReadFile(filepath.Join(root, "etc/apt/apt.conf.d/52unattended-upgrades-lmice-security"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"origin=Ubuntu,archive=noble-security";`,
		`"origin=Ubuntu,archive=noble-updates";`,
		`"origin=linuxmint,archive=zena";`,
		`"site=updates.signal.org";`,
	} {
		if !strings.Contains(string(dropin), want) {
			t.Errorf("missing %s in dropin:\n%s", want, dropin)
		}
	}
	if got51, _ := os.ReadFile(existing51); string(got51) != blacklist {
		t.Fatalf("existing 51 modified")
	}

	// Probe flags missing Mint / browser origins and passes once present.
	uuFile := filepath.Join(dir, "uu-dump")
	put("uname", "echo Linux")
	put("lsblk", "echo crypt")
	put("findmnt", "echo /dev/sda1")
	put("dpkg-query", "echo 'install ok installed'")
	put("apt-config", "if [ \"$2\" = APT::Periodic::Unattended-Upgrade ]; then echo 'APT::Periodic::Unattended-Upgrade \"1\";'; else cat '"+uuFile+"'; fi")
	put("apt-cache", "printf 'origin brave-browser-apt-release.s3.brave.com\\norigin updates.signal.org\\n'")
	put("tailscale", "echo 'Tailnet lock is ENABLED'")
	runProbe := func() string {
		c := exec.Command(filepath.Join(bin, "sh"), "-c", orgProbe)
		c.Env = []string{"PATH=" + bin, "LMICE_ROOT=" + root}
		out, _ := c.Output()
		return string(out)
	}
	_ = os.WriteFile(uuFile, []byte("Unattended-Upgrade::Origins-Pattern:: \"origin=Ubuntu,archive=noble-security\";\n"), 0o644)
	if out := runProbe(); !strings.Contains(out, "security-updates=fail:unattended-upgrades skips Ubuntu's noble-updates fixes") {
		t.Fatalf("missing noble-updates: %s", out)
	}
	_ = os.WriteFile(uuFile, []byte("Unattended-Upgrade::Origins-Pattern:: \"origin=Ubuntu,archive=noble-security\";\nUnattended-Upgrade::Origins-Pattern:: \"origin=Ubuntu,archive=noble-updates\";\nUnattended-Upgrade::Origins-Pattern:: \"origin=linuxmint,archive=zena\";\nUnattended-Upgrade::Origins-Pattern:: \"origin=Brave Software,site=brave-browser-apt-release.s3.brave.com\";\nUnattended-Upgrade::Origins-Pattern:: \"site=updates.signal.org\";\n"), 0o644)
	if out := runProbe(); !strings.Contains(out, "security-updates=pass:unattended-upgrades on") {
		t.Fatalf("expected pass: %s", out)
	}
}

func TestOrgReportAccessAndFixCLI(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	auditLog := filepath.Join(home, "events.jsonl")
	t.Setenv("LINUXMICE_AUDIT_LOG", auditLog)

	// Missing org.toml -> status: "none".
	var noneOut bytes.Buffer
	if err := run([]string{"org", "-o", "json"}, &noneOut); err != nil {
		t.Fatalf("org missing: %v", err)
	}
	var noneRep orgReport
	if err := json.Unmarshal(noneOut.Bytes(), &noneRep); err != nil || noneRep.Status != "none" {
		t.Fatalf("missing org report: err=%v rep=%+v", err, noneRep)
	}

	if err := os.MkdirAll(filepath.Join(home, ".config", "linuxmice"), 0o755); err != nil {
		t.Fatal(err)
	}
	orgTOML := `
name = "Example Co"
kind = "sole-trader"
policies = ["disk-encryption", "screen-lock", "firewall", "tailnet-lock"]
identity = "idbox"
[[person]]
name = "Alex"
role = "owner"
accounts = ["alex"]
[[device]]
name = "box"
person = "Alex"
purpose = "laptop"
[[device]]
name = "web-vps"
ssh = "web-vps"
server = true
[[exception]]
device = "box"
policy = "firewall"
reason = "managed by router"
`
	if err := os.WriteFile(filepath.Join(home, ".config", "linuxmice", "org.toml"), []byte(orgTOML), 0o644); err != nil {
		t.Fatal(err)
	}

	oldFleet, oldSSH, oldBridge, oldNow := orgRunOnFleetFunc, orgRunSSHFunc, identityBridgeFunc, orgNowFunc
	t.Cleanup(func() {
		orgRunOnFleetFunc, orgRunSSHFunc, identityBridgeFunc, orgNowFunc = oldFleet, oldSSH, oldBridge, oldNow
	})
	orgNowFunc = func() time.Time { return time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC) }
	identityBridgeFunc = func(home, cap string) (bridgeAnswer, bool) {
		return bridgeAnswer{Command: "idctl", Words: []string{"access"}}, true
	}

	fixedScreenLock := false
	orgRunOnFleetFunc = func(config, device, script string, timeout time.Duration) (string, error) {
		if device == "idbox" {
			return `{"data":{"users":[{"username":"alex","email":"alex@example.com","is_admin":true,"enabled":true,"last_login":"2026-12-28T10:00:00Z"},{"username":"stranger","email":"s@example.com","is_admin":false,"enabled":true,"last_login":""}],"events":[{"at":"2026-12-28T11:00:00Z","event":"login","outcome":"denied","email":"alex@example.com","source_ip":"10.0.0.1"}]}}`, nil
		}
		if strings.Contains(script, "gsettings set") {
			fixedScreenLock = true
			return "screen lock on: org.gnome.desktop.screensaver\n", nil
		}
		sl := "screen-lock=fail:the screen never locks"
		if fixedScreenLock {
			sl = "screen-lock=pass:locks when idle"
		}
		return "os=linux\ndisk-encryption=pass:LUKS\n" + sl + "\nfirewall=fail:no firewall on\ntailnet-lock=pass:Tailnet Lock on\n", nil
	}
	orgRunSSHFunc = func(alias, script string, timeout time.Duration) (string, error) {
		return "os=linux\ndisk-encryption=pass:LUKS\nfirewall=pass:ufw on\ntailnet-lock=pass:Tailnet Lock on\naur=pass:no foreign package (nothing from the AUR)\n", nil
	}

	// `lmice org -o json`
	var repOut bytes.Buffer
	if err := run([]string{"org", "-o", "json"}, &repOut); err != nil {
		t.Fatalf("org report: %v", err)
	}
	var rep orgReport
	if err := json.Unmarshal(repOut.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.SchemaVersion != orgSchema || rep.Status != "failing" || rep.TailnetLock == nil || !*rep.TailnetLock {
		t.Fatalf("unexpected org report: %+v", rep)
	}
	if rep.Access.Status != "warn" || len(rep.Access.Unknown) != 1 || rep.Access.Unknown[0] != "stranger" || rep.Access.Denied24h != 1 {
		t.Fatalf("unexpected access: %+v", rep.Access)
	}
	if !strings.Contains(textOrgReport(&rep), "Example Co (sole-trader)") || !strings.Contains(textOrgReport(&rep), "stranger") {
		t.Fatalf("unexpected textOrgReport: %s", textOrgReport(&rep))
	}

	// `org fix` plans only what it would run: excepted policy & unknown device refused BEFORE -n plan.
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"org", "fix", "firewall", "-d", "box", "-n"}, "recorded exception for firewall"},
		{[]string{"org", "fix", "screen-lock", "-d", "elsewhere", "-n"}, "elsewhere is not a device in org.toml"},
	} {
		err := run(tc.args, &bytes.Buffer{})
		if cli.ExitCode(err) != 1 || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: exit=%d err=%v, want %q", tc.args, cli.ExitCode(err), err, tc.want)
		}
	}

	// Older form `org fix DEVICE POLICY` refused exit 2.
	if err := run([]string{"org", "fix", "box", "screen-lock"}, &bytes.Buffer{}); cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "the device goes after -d") {
		t.Errorf("older form: exit=%d err=%v", cli.ExitCode(err), err)
	}

	// Dry-run `-n` plans fix cleanly (exit 0).
	var dryOut bytes.Buffer
	if err := run([]string{"org", "fix", "screen-lock", "-d", "box", "-n", "-o", "json"}, &dryOut); cli.ExitCode(err) != 0 {
		t.Fatalf("dry-run: exit=%d err=%v", cli.ExitCode(err), err)
	}

	// `-y` executes fix, re-checks, and writes audit log.
	var fixOut bytes.Buffer
	if err := run([]string{"org", "fix", "screen-lock", "-d", "box", "-y", "-o", "json"}, &fixOut); err != nil {
		t.Fatalf("org fix -y: %v\n%s", err, fixOut.String())
	}
	var fixRes orgFixResult
	if err := json.Unmarshal(fixOut.Bytes(), &fixRes); err != nil || !fixRes.Success || fixRes.SchemaVersion != orgFixSchema {
		t.Fatalf("org fix result: err=%v res=%+v", err, fixRes)
	}
	logRaw, err := os.ReadFile(auditLog)
	if err != nil || !strings.Contains(string(logRaw), `"action":"org.fix"`) {
		t.Fatalf("audit log missing org.fix: err=%v log=%s", err, logRaw)
	}

	// Already passing now -> returns message without running fix.
	var alreadyOut bytes.Buffer
	if err := run([]string{"org", "fix", "screen-lock", "-d", "box", "-y", "-o", "json"}, &alreadyOut); err != nil {
		t.Fatalf("already fixed: %v", err)
	}
	if !strings.Contains(alreadyOut.String(), "nothing to fix") {
		t.Fatalf("expected nothing to fix, got %s", alreadyOut.String())
	}
}

func TestOrgCommandDataBoundary(t *testing.T) {
	if got := commandData(cmdOrg, nil); got != dataMachine {
		t.Fatalf("org data = %q", got)
	}
	if got := commandData(cmdOrg, []string{"fix", "screen-lock"}); got != dataSettings {
		t.Fatalf("org fix data = %q", got)
	}
}
