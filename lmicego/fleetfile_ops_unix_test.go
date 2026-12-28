//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
)

func fleetStandIns(t *testing.T, fakes map[string]string, real []string) string {
	t.Helper()
	home := t.TempDir()
	bin := filepath.Join(home, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range fakes {
		p := filepath.Join(bin, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, tool := range real {
		found, err := exec.LookPath(tool)
		if err != nil {
			t.Fatalf("missing tool %s: %v", tool, err)
		}
		if err := os.Symlink(found, filepath.Join(bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

func fleetRunWith(t *testing.T, home, script string) string {
	t.Helper()
	cmd := exec.Command(filepath.Join(home, "bin", "sh"), "-c", script)
	cmd.Env = []string{
		"PATH=" + filepath.Join(home, "bin"),
		"HOME=" + home,
		"XDG_RUNTIME_DIR=" + home,
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("script failed: %v\n%s", err, out)
	}
	return string(out)
}

func TestFleetRebuildStepsAreValidShell(t *testing.T) {
	t.Setenv("LMICE_COMPONENTS", filepath.Join("..", "components"))
	if len(fleetDeviceRuns(testFleetDevice())) != 1 {
		t.Fatalf("expected 1 device run, got %d", len(fleetDeviceRuns(testFleetDevice())))
	}
	for _, p := range bridgeProducts() {
		if p.Bridge.Rebuild == nil {
			continue
		}
		st := p.Bridge.Rebuild
		for _, script := range []string{st.Install, st.Live, st.Stop, st.Rehome, st.Converge, st.Version} {
			full := fleetWithEnv([][2]string{
				{"SOURCE", "https://example.invalid/x.git"},
				{"COMMIT", strings.Repeat("a", 40)},
				{"SRC_HOME", "/home/user"},
			}, script)
			if err := exec.Command("sh", "-n", "-c", full).Run(); err != nil {
				t.Fatalf("%s invalid shell: %v\n%s", p.ID, err, full)
			}
		}
	}
}

func TestFleetLeaveOutNeverFollowsSymlink(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	staging := filepath.Join(base, "staging", "devices", "server", "app")
	os.MkdirAll(outside, 0o755)
	os.MkdirAll(staging, 0o755)
	writeText(t, filepath.Join(outside, ".env"), "KEY=x\n")
	os.WriteFile(filepath.Join(outside, "db.bin"), []byte{0xff, 0x00}, 0o644)
	os.Symlink(outside, filepath.Join(staging, "data"))
	os.Symlink(filepath.Join(outside, ".env"), filepath.Join(staging, ".env"))
	left, err := fleetLeaveOut(filepath.Join(base, "staging"))
	if err != nil || len(left) != 0 {
		t.Fatalf("left=%v err=%v", left, err)
	}
	if _, err := os.Stat(filepath.Join(outside, ".env")); err != nil {
		t.Fatal("outside .env deleted")
	}
	if _, err := os.Stat(filepath.Join(outside, "db.bin")); err != nil {
		t.Fatal("outside db.bin deleted")
	}
}

func TestFleetDrillRestoreRecordsPlacesAndSignInStore(t *testing.T) {
	dir := t.TempDir()
	bin, home, tmp := filepath.Join(dir, "bin"), filepath.Join(dir, "home"), filepath.Join(dir, "t")
	for _, folder := range []string{bin, filepath.Join(home, ".local", "state", "linuxmice"), filepath.Join(tmp, "a"), filepath.Join(tmp, "b"), filepath.Join(home, "old")} {
		os.MkdirAll(folder, 0o755)
	}
	os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\n[ \"$1\" = -n ] && shift\nexec \"$@\"\n"), 0o755)
	record := filepath.Join(home, ".local", "state", "linuxmice", "drill.record")
	writeText(t, record, "role=server1\n")
	script := fleetRestoreScript(nil, "/home/x", true, "", nil)
	place := script[strings.Index(script, "place() {"):strings.Index(script, "# This device's home")]
	run := "stamp=20261108-1\nme=$(id -u):$(id -g)\nt=" + tmp + "\nrec=\"$HOME/.local/state/linuxmice/drill.record\"\n" + place + "place a \"$HOME/old\"\nplace b \"$HOME/new/b\"\nplace c \"$HOME/c\"\n"
	cmd := exec.Command("sh", "-c", run)
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + home}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	raw, _ := os.ReadFile(record)
	want := "role=server1\nrestored=" + home + "/old|" + home + "/old.pre-restore-20261108-1\nrestored=" + home + "/new/b|\n"
	if string(raw) != want {
		t.Fatalf("record:\n%s\nwant:\n%s", raw, want)
	}

	// Sign-in store restore
	t.Setenv("LMICE_COMPONENTS", filepath.Join("..", "components"))
	dir2 := t.TempDir()
	bin2, home2, tmp2 := filepath.Join(dir2, "bin"), filepath.Join(dir2, "home"), filepath.Join(dir2, "t")
	store := filepath.Join(home2, ".local", "share", "linuxmice-identity")
	for _, f := range []string{bin2, store, filepath.Join(tmp2, "linuxmice-identity", "state")} {
		os.MkdirAll(f, 0o755)
	}
	writeText(t, filepath.Join(tmp2, "linuxmice-identity", "state", "identity.json"), "{\"fake\":\"backed up\"}\n")
	writeText(t, filepath.Join(store, "identity.json"), "{\"fake\":\"was here\"}\n")
	os.WriteFile(filepath.Join(bin2, "sudo"), []byte("#!/bin/sh\n[ \"$1\" = -n ] && shift\nexec \"$@\"\n"), 0o755)
	var idMap [][2]string
	for _, pair := range fleetRestoreMap(fleetfile.Fleet{}, false) {
		if strings.HasSuffix(pair[0], "identity.json") {
			idMap = append(idMap, pair)
		}
	}
	if len(idMap) != 1 {
		t.Fatalf("idMap = %v", idMap)
	}
	s2 := fleetRestoreScript(idMap, "/home/x", false, "", nil)
	body := s2[strings.Index(s2, "place() {"):strings.Index(s2, "# This device's home")]
	cmd2 := exec.Command("sh", "-c", "stamp=20261113-1\nme=$(id -u):$(id -g)\nt="+tmp2+"\nrec=''\n"+body)
	cmd2.Env = []string{"PATH=" + bin2 + ":/usr/bin:/bin", "HOME=" + home2}
	out2, err := cmd2.CombinedOutput()
	if err != nil || !strings.Contains(string(out2), "placed=linuxmice-identity/state/identity.json") {
		t.Fatalf("%v\n%s", err, out2)
	}
	if got, _ := os.ReadFile(filepath.Join(store, "identity.json")); string(got) != "{\"fake\":\"backed up\"}\n" {
		t.Fatalf("restored=%q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(store, "identity.json.pre-restore-20261113-1")); string(got) != "{\"fake\":\"was here\"}\n" {
		t.Fatalf("aside=%q", got)
	}
}

func TestFleetFirewallScriptsEndToEnd(t *testing.T) {
	// 1) ufw-docker tailnet rule
	dir := t.TempDir()
	bin, sys := filepath.Join(dir, "bin"), filepath.Join(dir, "net")
	os.MkdirAll(bin, 0o755)
	os.MkdirAll(sys, 0o755)
	logFile := filepath.Join(dir, "calls.log")
	putBin := func(name, body string) {
		os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755)
	}
	putBin("sudo", "[ \"$1\" = -n ] && shift\ncase \"$1\" in grep) exec \"$@\" ;; esac\necho \"sudo $*\" >> '"+logFile+"'")
	putBin("ufw", "exit 0")
	putBin("hostname", "echo sparebox")
	putBin("ip", "true")
	after := filepath.Join(dir, "after.rules")
	runRules := func(rules string) (string, string) {
		script, err := fleetFirewallScript(rules, "sparebox", nil, "lmice0")
		if err != nil {
			t.Fatal(err)
		}
		script = strings.ReplaceAll(script, "/sys/class/net", sys)
		script = strings.ReplaceAll(script, "/etc/ufw/after.rules", after)
		_ = os.Remove(logFile)
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		calls, _ := os.ReadFile(logFile)
		return string(out), string(calls)
	}
	onTailnet := "# tailnet 100.64.0.10\nufw allow 22/tcp comment 'ssh'\n"
	if out, calls := runRules(onTailnet); strings.Contains(calls, "route") || strings.Contains(out, "route") {
		t.Fatalf("no ufw-docker: %s %s", calls, out)
	}
	writeText(t, after, "-A DOCKER-USER -j ufw-docker-logging-deny\n")
	if out, calls := runRules(onTailnet); strings.Contains(calls, "route") || !strings.Contains(out, "held=ufw route allow in on tailscale0 comment 'lmice-tailnet-to-containers' (sparebox has no tailscale0 yet: sudo tailscale up)") {
		t.Fatalf("ufw-docker no tailnet: %s %s", calls, out)
	}
	os.MkdirAll(filepath.Join(sys, "tailscale0"), 0o755)
	if _, calls := runRules(onTailnet); !strings.Contains(calls, "sudo ufw route allow in on tailscale0 comment lmice-tailnet-to-containers") {
		t.Fatalf("ufw-docker with tailnet: %s", calls)
	}
	if out, calls := runRules("ufw allow 22/tcp comment 'ssh'\n"); strings.Contains(calls, "route") || strings.Contains(out, "route") {
		t.Fatalf("off tailnet: %s %s", calls, out)
	}

	// 2) Docker subnet follows its network
	probe := "tailnet=100.64.0.10\nufw allow from 172.21.0.0/16 to 100.64.0.10 port 8443 proto tcp comment 'oidc'\nufw allow from 172.20.0.0/16 to any port 21117 proto tcp comment 'relay'\nufw allow 22/tcp\ndnet=bridge 172.17.0.0/16 \ndnet=forge_default 172.21.0.0/16 fd00::/64 \ndnet=desk_default 172.20.0.0/16 \ndnet=vault_default 172.22.0.0/16 \ndnet=bad;name 172.20.0.0/16 \n"
	var probeRules []string
	for _, l := range splitRustLines(probe) {
		if strings.HasPrefix(l, "ufw ") {
			probeRules = append(probeRules, l)
		}
	}
	if got := fleetDockerNetworksNamed(probe, probeRules); !reflect.DeepEqual(got, [][2]string{{"forge_default", "172.21.0.0/16"}, {"desk_default", "172.20.0.0/16"}}) {
		t.Fatalf("docker nets: %v", got)
	}
	dir2 := t.TempDir()
	bin2 := filepath.Join(dir2, "bin")
	os.MkdirAll(bin2, 0o755)
	log2 := filepath.Join(dir2, "calls.log")
	for name, body := range map[string]string{
		"sudo":     "[ \"$1\" = -n ] && shift\ncase \"$1\" in grep) exit 1 ;; esac\necho \"sudo $*\" >> '" + log2 + "'",
		"docker":   "case \"$*\" in info) exit 0 ;; *forge_default) echo '172.18.0.0/16 ' ;; *) exit 1 ;; esac",
		"ufw":      "exit 0",
		"hostname": "echo sparebox",
		"ip":       "case \"$*\" in *tailscale0*) echo '3: tailscale0    inet 100.64.0.92/32 scope global tailscale0' ;; esac; true",
	} {
		os.WriteFile(filepath.Join(bin2, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755)
	}
	dText := "# tailnet 100.64.0.10\n# docker forge_default 172.21.0.0/16\n# docker desk_default 172.20.0.0/16\nufw allow from 172.21.0.0/16 to 100.64.0.10 port 8443 proto tcp comment 'oidc'\nufw allow from 172.20.0.0/16 to any port 21117 proto tcp comment 'relay'\nufw allow 22/tcp\n"
	dScript, err := fleetFirewallScript(dText, "sparebox", nil, "lmice0")
	if err != nil {
		t.Fatal(err)
	}
	cmd2 := exec.Command("sh", "-c", dScript)
	cmd2.Env = []string{"PATH=" + bin2 + ":/usr/bin:/bin"}
	out2, err := cmd2.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out2)
	}
	calls2, _ := os.ReadFile(log2)
	if !strings.Contains(string(calls2), "sudo ufw allow from 172.18.0.0/16 to 100.64.0.92 port 8443 proto tcp comment oidc") || !strings.Contains(string(calls2), "sudo ufw allow 22/tcp") || strings.Contains(string(calls2), "172.21.") {
		t.Fatalf("calls2:\n%s", calls2)
	}
	said2 := fleetFirewallSummary(string(out2))
	if !strings.Contains(said2, "rules follow their Docker network's subnet: forge_default is 172.18.0.0/16 here, 172.21.0.0/16 on the source") ||
		!strings.Contains(said2, "held back, not opened on the LAN: ufw allow from (Docker network desk_default) to any port 21117 proto tcp comment 'relay' (sparebox has no Docker network desk_default yet: its compose project makes it)") {
		t.Fatalf("said2: %s", said2)
	}

	// 3) Private interface rules never move to LAN
	dir3 := t.TempDir()
	bin3, sys3 := filepath.Join(dir3, "bin"), filepath.Join(dir3, "net")
	os.MkdirAll(bin3, 0o755)
	os.MkdirAll(filepath.Join(sys3, "wlp2s0b1"), 0o755)
	log3 := filepath.Join(dir3, "calls.log")
	for name, body := range map[string]string{
		"sudo":     "echo \"sudo $*\" >> '" + log3 + "'",
		"ufw":      "exit 0",
		"hostname": "echo sparebox",
		"ip":       "case \"$*\" in *'route show default'*) echo 'default via 192.168.1.1 dev wlp2s0b1 proto dhcp' ;; *tailscale0*) [ -e \"$NET/tailscale0\" ] && echo '3: tailscale0    inet 100.64.0.92/32 scope global tailscale0' ;; esac; true",
	} {
		os.WriteFile(filepath.Join(bin3, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755)
	}
	rules3 := "# tailnet 100.64.0.10\nufw allow in on tailscale0 comment 'tailnet'\nufw allow in on wlp1s0 from 192.168.1.0/24 to any port 22 proto tcp comment 'lan-ssh'\nufw allow in on eno1 from 192.168.1.0/24 to any port 8096 proto tcp comment 'lan-media'\nufw allow in on lmice0 to any port 3443 proto tcp comment 'lmice-https'\nufw allow in on lmdesk0 to any port 5900 proto tcp comment 'agent-desktop'\n"
	s3, err := fleetFirewallScript(rules3, "sparebox", []string{"lmice0"}, "lmice0")
	if err != nil {
		t.Fatal(err)
	}
	s3 = strings.ReplaceAll(s3, "/sys/class/net", sys3)
	run3 := func() (string, string) {
		_ = os.Remove(log3)
		c := exec.Command("sh", "-c", s3)
		c.Env = []string{"PATH=" + bin3 + ":/usr/bin:/bin", "NET=" + sys3}
		o, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, o)
		}
		calls, _ := os.ReadFile(log3)
		return string(o), string(calls)
	}
	o3, c3 := run3()
	if !strings.Contains(c3, "sudo -n ufw allow in on wlp2s0b1 from 192.168.1.0/24 to any port 22 proto tcp comment lan-ssh") || strings.Contains(c3, "3443") || strings.Contains(c3, "tailscale0") {
		t.Fatalf("c3:\n%s", c3)
	}
	if !strings.Contains(o3, "held=ufw allow in on lmice0 to any port 3443 proto tcp comment 'lmice-https' (sparebox has no lmice0 yet: lmice net join --device sparebox)") {
		t.Fatalf("o3:\n%s", o3)
	}
	os.MkdirAll(filepath.Join(sys3, "lmice0"), 0o755)
	os.MkdirAll(filepath.Join(sys3, "tailscale0"), 0o755)
	o3, c3 = run3()
	if !strings.Contains(c3, "sudo -n ufw allow in on lmice0 to any port 3443 proto tcp comment lmice-https") || strings.Count(o3, "held=") != 1 {
		t.Fatalf("after join: c3=%s o3=%s", c3, o3)
	}
}

func TestFleetGuiDeviceGetsMicedaleBack(t *testing.T) {
	spec := fleetfile.Device{
		Name:       "homeserver",
		Services:   []string{"notes", "agents"},
		NotInDrill: []string{"agents"},
	}
	if !reflect.DeepEqual(fleetUserServices(spec, false, "homeserver"), []string{"notes", "agents", "micedale"}) {
		t.Fatal("normal gui device")
	}
	if !reflect.DeepEqual(fleetUserServices(spec, true, "homeserver"), []string{"notes", "micedale"}) {
		t.Fatal("drill gui device")
	}
	if !reflect.DeepEqual(fleetUserServices(spec, false, "laptop"), []string{"notes", "agents"}) {
		t.Fatal("other gui device")
	}

	dir := t.TempDir()
	home, packaged, bin := filepath.Join(dir, "home"), filepath.Join(dir, "packaged"), filepath.Join(dir, "bin")
	for _, f := range []string{home, packaged, bin} {
		os.MkdirAll(f, 0o755)
	}
	callsFile := filepath.Join(dir, "calls.log")
	os.WriteFile(filepath.Join(bin, "systemctl"), []byte("#!/bin/sh\necho \"$*\" >> '"+callsFile+"'\n[ \"$2\" = show ] && printf 'ActiveState=active\\nResult=success\\nJob=\\n'\nexit 0\n"), 0o755)
	script := strings.ReplaceAll(fleetUserServicesScript(fleetUserServices(spec, false, "homeserver"), false), "/usr/lib/systemd/user", packaged)
	run := func() string {
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = []string{"HOME=" + home, "XDG_RUNTIME_DIR=" + dir, "PATH=" + bin + ":/usr/bin:/bin"}
		o, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, o)
		}
		return string(o)
	}
	unit := filepath.Join(home, ".config", "systemd", "user", "micedale.service")
	out := run()
	if raw, _ := os.ReadFile(unit); string(raw) != micedaleUnit {
		t.Fatalf("unit mismatch: %q", raw)
	}
	if !strings.Contains(out, "on=micedale.service") {
		t.Fatalf("out:\n%s", out)
	}
	writeText(t, unit, "# changed by hand\n")
	run()
	if raw, _ := os.ReadFile(unit); string(raw) != "# changed by hand\n" {
		t.Fatalf("custom unit overwritten: %q", raw)
	}
}

func TestFleetWaitingUnitNeverHoldsServicesStep(t *testing.T) {
	dir := t.TempDir()
	callsFile := filepath.Join(dir, "calls.log")
	systemctl := filepath.Join(dir, "systemctl")
	os.WriteFile(systemctl, []byte(`#!/bin/sh
echo "$*" >> '`+callsFile+`'
eval u=\${$#}
case "$1" in
  enable) [ "$2" = no-enable.service ] && exit 1; exit 0 ;;
  start) exit 0 ;;
  show) case "$*" in
    *" User "*|*" Group "*|*ExecStart*|*ReadWritePaths*|*WorkingDirectory*) ;;
    *EnvironmentFiles*) [ "$u" = identity.service ] && printf 'EnvironmentFiles=%s/.config/id/identity.env (ignore_errors=no)\nEnvironmentFiles=%s/here.env (ignore_errors=no)\nEnvironmentFiles=/opt/optional.env (ignore_errors=yes)\n' "$HOME" "$HOME" ;;
    *--value*) case "$u" in identity.service) echo resources ;; *) echo exit-code ;; esac ;;
    *) case "$u" in
      up.service) printf 'ActiveState=active\nSubState=running\nResult=success\nJob=\n' ;;
      after-tailnet.service) printf 'ActiveState=inactive\nSubState=dead\nResult=success\nJob=41\n' ;;
      oneshot.service) printf 'ActiveState=inactive\nSubState=dead\nResult=success\nJob=\n' ;;
      slow.service) printf 'ActiveState=activating\nSubState=start\nResult=success\nJob=42\n' ;;
      identity.service) printf 'ActiveState=activating\nSubState=auto-restart\nResult=resources\nJob=\n' ;;
      *) printf 'ActiveState=failed\nSubState=failed\nResult=exit-code\nJob=\n' ;;
    esac ;;
  esac ;;
esac
`), 0o755)
	os.WriteFile(filepath.Join(dir, "journalctl"), []byte("#!/bin/sh\nprintf 'Starting...\\nFailed to load environment files: No such file or directory\\nFailed to run start job\\n'\n"), 0o755)
	home := filepath.Join(dir, "home")
	os.MkdirAll(home, 0o755)
	writeText(t, filepath.Join(home, "here.env"), "")
	units := "up.service after-tailnet.service oneshot.service slow.service broken.service no-enable.service identity.service"
	script := strings.ReplaceAll(fleetStartUnitsScript(systemctl, units, false, nil), "-lt 60", "-lt 2")
	started := time.Now()
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = append(os.Environ(), "HOME="+home)
	out, err := cmd.CombinedOutput()
	if err != nil || time.Since(started) >= 10*time.Second {
		t.Fatalf("err=%v elapsed=%v out=%s", err, time.Since(started), out)
	}
	spec := fleetfile.Device{Name: "homeserver"}
	missing := func(p string) string { return fleetEnvFileMissing(spec, true, p) }
	_, uErr := fleetUnitsStarted(string(out), missing)
	if uErr == nil {
		t.Fatal("expected failure")
	}
	said := uErr.Error()
	if !strings.Contains(said, "not starting: broken.service (failed, Result=exit-code; log: Starting... / Failed to load environment files: No such file or directory / Failed to run start job), no-enable.service (could not be enabled), identity.service (failed, Result=resources; its EnvironmentFile ~/.config/id/identity.env is missing: it comes from the backup, which a drill does not restore (restore = false); log: ") {
		t.Fatalf("said: %s", said)
	}
	if !strings.Contains(said, "; still starting: slow.service; waiting for what they are ordered after (such as the tailnet, after tailscale up): after-tailnet.service") {
		t.Fatalf("said: %s", said)
	}
}

func TestFleetHasUpstreamAndUnitFilesAndComposeAndPackageUnits(t *testing.T) {
	// 1) has_upstream
	dir := t.TempDir()
	origin, local := filepath.Join(dir, "origin.git"), filepath.Join(dir, "fleet")
	os.MkdirAll(local, 0o755)
	runGit := func(at string, args ...string) {
		c := exec.Command("git", append([]string{"-C", at, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main"}, args...)...)
		c.Env = []string{"HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "PATH=" + os.Getenv("PATH")}
		if o, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, o)
		}
	}
	runGit(local, "init", "-q")
	runGit(local, "commit", "-q", "--allow-empty", "-m", "start")
	if fleetHasUpstream(local) {
		t.Fatal("folder without remote should have no upstream")
	}
	runGit(dir, "init", "-q", "--bare", origin)
	runGit(local, "remote", "add", "origin", origin)
	if fleetHasUpstream(local) {
		t.Fatal("untracked remote should have no upstream")
	}
	runGit(local, "push", "-q", "-u", "origin", "HEAD:main")
	if !fleetHasUpstream(local) {
		t.Fatal("tracking branch should have upstream")
	}

	// 2) unit_files_script & unit_files_from
	uDir := t.TempDir()
	os.WriteFile(filepath.Join(uDir, "systemctl"), []byte(`#!/bin/sh
user=; [ "$1" = --user ] && { shift; user=1; }
for u; do :; done
for p in $(echo "$*" | grep -o -- '-p [A-Za-z]*' | cut -d' ' -f2); do
  case "$p:$u" in
    FragmentPath:health.timer) echo /etc/systemd/system/health.timer ;;
    Triggers:health.timer) echo health.service ;;
    FragmentPath:health.service) echo /etc/systemd/system/health.service ;;
    DropInPaths:health.service) echo /etc/systemd/system/health.service.d/x.conf ;;
    FragmentPath:pkg.service) echo /usr/lib/systemd/system/pkg.service ;;
    FragmentPath:viewer.service) [ -n "$user" ] && echo /home/u/.config/systemd/user/viewer.service ;;
  esac
done
`), 0o755)
	uCmd := exec.Command("sh", "-c", fleetUnitFilesScript([]fleetUnitRef{
		{Name: "health.timer", User: false},
		{Name: "pkg.service", User: false},
		{Name: "gone.service", User: false},
		{Name: "viewer.service", User: true},
	}))
	uCmd.Env = []string{"PATH=" + uDir + ":/usr/bin:/bin"}
	uOut, err := uCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, uOut)
	}
	files, none := fleetUnitFilesFrom(string(uOut))
	wantFiles := [][2]string{
		{"health.timer", "/etc/systemd/system/health.timer"},
		{"health.timer", "/etc/systemd/system/health.service"},
		{"health.timer", "/etc/systemd/system/health.service.d/x.conf"},
		{"viewer.service", "~/.config/systemd/user/viewer.service"},
	}
	if !reflect.DeepEqual(files, wantFiles) || !reflect.DeepEqual(none, []string{"gone.service"}) {
		t.Fatalf("files=%v none=%v", files, none)
	}

	// 3) compose missing + restarting + fix-image rebuild
	cHome := t.TempDir()
	cBin := filepath.Join(cHome, "bin")
	os.MkdirAll(cBin, 0o755)
	os.WriteFile(filepath.Join(cBin, "docker"), []byte("#!/bin/sh\ncase \"$*\" in *\"-p bad \"*) echo ' Network bad_default  Creating' >&2; printf 'env file /h/bad/.env not found\\r\\n\\n' >&2; exit 1 ;; esac\nexit 0\n"), 0o755)
	os.MkdirAll(filepath.Join(cHome, "app"), 0o755)
	writeText(t, filepath.Join(cHome, "app", "compose.yaml"), "services: {}\n")
	cCmd := exec.Command("sh", "-c", fleetComposeScript([]string{"gone:~/gone/compose.yaml", "app:~/app/compose.yaml", "bad:~/app/compose.yaml"}))
	cCmd.Env = []string{"HOME=" + cHome, "PATH=" + cBin + ":" + os.Getenv("PATH")}
	cOut, _ := cCmd.Output()
	if string(cOut) != "missing=gone: ~/gone/compose.yaml\nfailed=bad: env file /h/bad/.env not found\nup=app\n" {
		t.Fatalf("cOut = %q", cOut)
	}

	// Restarting container
	rHome := t.TempDir()
	rBin := filepath.Join(rHome, "bin")
	os.MkdirAll(rBin, 0o755)
	os.WriteFile(filepath.Join(rBin, "docker"), []byte(`#!/bin/sh
case "$*" in
  *"-p loop "*" ps -aq") echo c1 ;;
  *"-p flap "*" ps -aq") echo c3 ;;
  *"-p steady "*" ps -aq") echo c2 ;;
  "inspect -f {{.RestartCount}} c1"|"inspect -f {{.RestartCount}} c3") echo 1 ;;
  "inspect -f {{.RestartCount}} c2") echo 0 ;;
  "inspect -f {{.State.Status}} {{.RestartCount}} {{.Name}} c1") echo "restarting 4 /loop-web-1" ;;
  "inspect -f {{.State.Status}} {{.RestartCount}} {{.Name}} c3") echo "running 3 /flap-app-1" ;;
  "inspect -f {{.State.Status}} {{.RestartCount}} {{.Name}} c2") echo "running 0 /steady-app-1" ;;
  "logs --tail 1 c1") printf 'starting\nunable to open database file: permission denied\r\n\n' >&2 ;;
  "logs --tail 1 c3") echo "listening on :80" ;;
esac
exit 0
`), 0o755)
	os.MkdirAll(filepath.Join(rHome, "app"), 0o755)
	writeText(t, filepath.Join(rHome, "app", "compose.yaml"), "services: {}\n")
	rEntries := []string{"loop:~/app/compose.yaml", "flap:~/app/compose.yaml", "steady:~/app/compose.yaml"}
	rCmd := exec.Command("sh", "-c", fleetComposeScript(rEntries))
	rCmd.Env = []string{"HOME=" + rHome, "LMICE_COMPOSE_SETTLE=0", "PATH=" + rBin + ":" + os.Getenv("PATH")}
	rOut, _ := rCmd.Output()
	wantROut := "failed=loop: container loop-web-1 keeps restarting (state restarting, 3 restart(s) in 0 s); its last log line: unable to open database file: permission denied\nfailed=flap: container flap-app-1 keeps restarting (state running, 2 restart(s) in 0 s); its last log line: listening on :80\nup=steady\n"
	if string(rOut) != wantROut {
		t.Fatalf("rOut:\n%s\nwant:\n%s", rOut, wantROut)
	}

	// Fix images built from Dockerfile
	fHome := t.TempDir()
	fBin := filepath.Join(fHome, "bin")
	os.MkdirAll(fBin, 0o755)
	buildsLog := filepath.Join(fHome, "builds")
	os.WriteFile(filepath.Join(fBin, "docker"), []byte("#!/bin/sh\ncase \"$1 $2\" in \"image inspect\") exit 1 ;; esac\n[ \"$1\" = build ] && echo \"$*\" >> '"+buildsLog+"'\nexit 0\n"), 0o755)
	os.MkdirAll(filepath.Join(fHome, "media"), 0o755)
	writeText(t, filepath.Join(fHome, "media", "compose.yaml"), "services:\n  media:\n    image: lmice-fix/selfhost-media:2026-12-04\n  web:\n    image: \"lmice-fix/gone:2026-01-01\"\n  db:\n    image: postgres:17\n")
	fixDir := filepath.Join(fHome, ".local", "share", "linuxmice", "deps-fix", "selfhost-media")
	os.MkdirAll(fixDir, 0o755)
	writeText(t, filepath.Join(fixDir, "Dockerfile"), "FROM example/media@sha256:00\n")
	nCmd := exec.Command("sh", "-c", fleetFixImagesNamed([]string{"~/media/compose.yaml", "~/none.yaml"}))
	nCmd.Env = []string{"HOME=" + fHome, "PATH=" + os.Getenv("PATH")}
	nOut, _ := nCmd.Output()
	if got := fleetFixDockerfiles(string(nOut)); !reflect.DeepEqual(got, []string{"~/.local/share/linuxmice/deps-fix/selfhost-media/Dockerfile", "~/.local/share/linuxmice/deps-fix/gone/Dockerfile"}) {
		t.Fatalf("fixDockerfiles = %v", got)
	}
	if len(fleetFixDockerfiles("../x\nA\n")) != 0 {
		t.Fatal("bad image names accepted")
	}
	fCmd := exec.Command("sh", "-c", fleetComposeScript([]string{"media:~/media/compose.yaml"}))
	fCmd.Env = []string{"HOME=" + fHome, "PATH=" + fBin + ":" + os.Getenv("PATH")}
	fOut, _ := fCmd.Output()
	if string(fOut) != "nofix=lmice-fix/gone:2026-01-01\nbuilt=lmice-fix/selfhost-media:2026-12-04\nup=media\n" {
		t.Fatalf("fOut = %q", fOut)
	}
	if got, _ := os.ReadFile(buildsLog); string(got) != "build -q -t lmice-fix/selfhost-media:2026-12-04 "+fixDir+"\n" {
		t.Fatalf("buildsLog = %q", got)
	}

	// 4) Carried package units
	pHome := fleetStandIns(t, map[string]string{
		"systemctl": `[ "$1" = --user ] && { user=1; shift; }
case "$1" in
  list-unit-files)
    if [ -n "$user" ]; then printf 'pipewire.service enabled enabled\nsync.service enabled enabled\n'
    else printf 'web.service enabled enabled\nclamav-freshclam.service enabled enabled\nssh.service enabled enabled\ngetty@.service enabled enabled\nlocal.service enabled enabled\nother.timer enabled enabled\n'; fi ;;
  show)
    case "$6" in
      local.service) echo /etc/systemd/system/local.service ;;
      web.service) echo /usr/lib/systemd/system/web.service ;;
      sync.service|pipewire.service) echo "/usr/lib/systemd/user/$6" ;;
      *) echo "/lib/systemd/system/$6" ;;
    esac ;;
esac`,
		"dpkg": `case "$2" in
  /usr/lib/*) exit 1 ;;
  */web.service) echo "web-common: $2" ;;
  */clamav-freshclam.service) echo "clamav-freshclam: $2" ;;
  */ssh.service) echo "openssh-server: $2" ;;
  */other.timer) echo "notcarried: $2" ;;
  */sync.service) echo "sync: $2" ;;
  */pipewire.service) echo "pipewire: $2" ;;
  *) exit 1 ;;
esac`,
	}, []string{"sh", "head", "cut", "id"})
	pAns := fleetRunWith(t, pHome, fleetPackageUnitsScript)
	sys, usr := fleetPackageUnitsFrom(pAns, []string{"web", "clamav-freshclam", "openssh-server", "pipewire", "sync"})
	if !reflect.DeepEqual(sys, []string{"web.service", "clamav-freshclam.service"}) || !reflect.DeepEqual(usr, []string{"sync"}) {
		t.Fatalf("sys=%v usr=%v", sys, usr)
	}
}

func TestFleetBootRegenAndForeignAndDrillTimersAndUnitsAndUserAndContainers(t *testing.T) {
	// 1) Boot setting regeneration
	if got := fleetRegenerations([]string{"/etc/default/grub", "/etc/modprobe.d/b43.conf", "~/.profile"}); len(got) != 2 || !strings.Contains(got[0], "update-grub") || !strings.Contains(got[1], "omarchy-boot-rebuild") {
		t.Fatalf("regen = %v", got)
	}
	if len(fleetRegenerations([]string{"/etc/hosts"})) != 0 {
		t.Fatal("hosts should not regenerate")
	}
	rHome := fleetStandIns(t, map[string]string{
		"sudo":        "[ \"$1\" = -n ] && shift\nexec \"$@\"",
		"update-grub": "echo grub ran >> \"$LOG\"",
		"dracut":      "echo 'dracut: no kernel here'\nexit 1",
	}, []string{"sh", "grep", "tail", "printf"})
	changed := filepath.Join(rHome, "changed")
	logFile := filepath.Join(rHome, "log")
	writeText(t, changed, "/etc/default/grub\n/etc/crypttab\n")
	runRegen := func() string {
		c := exec.Command(filepath.Join(rHome, "bin", "sh"), "-c", "c="+changed+"\n"+fleetRegenerateScript())
		c.Env = []string{"PATH=" + filepath.Join(rHome, "bin"), "LOG=" + logFile}
		o, _ := c.Output()
		return string(o)
	}
	if out := runRegen(); !strings.Contains(out, "regenerated=update-grub\n") || !strings.Contains(out, "regenfail=dracut --force: dracut: no kernel here") {
		t.Fatalf("regen out: %s", out)
	}
	_ = os.Remove(filepath.Join(rHome, "bin", "dracut"))
	os.WriteFile(filepath.Join(rHome, "bin", "mkinitcpio"), []byte("#!/bin/sh\nexit 1\n"), 0o755)
	os.WriteFile(filepath.Join(rHome, "bin", "limine-mkinitcpio"), []byte("#!/bin/sh\necho limine ran >> \"$LOG\"\n"), 0o755)
	writeText(t, changed, "/etc/modprobe.d/evdi.conf\n")
	if out := runRegen(); out != "regenerated=limine-mkinitcpio\n" {
		t.Fatalf("limine out: %q", out)
	}
	os.WriteFile(filepath.Join(rHome, "bin", "omarchy-boot-rebuild"), []byte("#!/bin/sh\necho omarchy ran >> \"$LOG\"\n"), 0o755)
	if out := runRegen(); out != "regenerated=omarchy-boot-rebuild\n" {
		t.Fatalf("omarchy out: %q", out)
	}

	// 2) Foreign system files
	fPaths := []string{
		"/etc/apt/sources.list.d/x.list", "/etc/netplan/01-network-manager-all.yaml",
		"/etc/initramfs-tools/modules", "/etc/apparmor.d/signal-desktop", "/etc/timezone",
		"/etc/default/grub", "/etc/pacman.conf", "/etc/hosts", "/etc/aptitude.conf",
	}
	askForeign := func(have []string) string {
		fakes := map[string]string{}
		for _, p := range have {
			fakes[p] = ""
		}
		h := fleetStandIns(t, fakes, []string{"sh"})
		var sb strings.Builder
		sb.WriteString(fleetForeignScript())
		for _, p := range fPaths {
			sb.WriteString("if why=$(foreign " + p + "); then echo \"foreign=" + p + "|$why\"; fi\n")
		}
		return fleetRunWith(t, h, sb.String())
	}
	archOut := askForeign([]string{"pacman"})
	wantArch := "left out (AppArmor's: no apparmor_parser here): /etc/apparmor.d/signal-desktop; left out (Debian's: no dpkg here): /etc/apt/sources.list.d/x.list, /etc/initramfs-tools/modules, /etc/timezone; left out (GRUB's: no update-grub, grub-mkconfig, grub2-mkconfig here): /etc/default/grub; left out (netplan's: no netplan here): /etc/netplan/01-network-manager-all.yaml"
	if got := fleetForeignSummary(archOut); got != wantArch {
		t.Fatalf("arch:\n%s\nwant:\n%s", got, wantArch)
	}
	if got := fleetForeignSummary(askForeign([]string{"dpkg", "netplan", "apparmor_parser", "update-grub"})); got != "left out (Arch's: no pacman here): /etc/pacman.conf" {
		t.Fatalf("debian: %s", got)
	}

	// 3) Drill timers off
	tHome := fleetStandIns(t, map[string]string{
		"sudo": "[ \"$1\" = -n ] && shift\nexec \"$@\"",
		"systemctl": `user=; [ "$1" = --user ] && { user=1; shift; }
case "$1" in
  list-unit-files)
    if [ -n "$user" ]; then printf 'lmice-tools.timer enabled enabled\nmine.timer enabled enabled\n'
    else printf 'lmice-omarchy-update.timer enabled enabled\nenergy.timer enabled enabled\nfstrim.timer enabled enabled\n'; fi ;;
  disable) echo "${user:+--user }$*" >> "$HOME/calls.log" ;;
esac`,
	}, []string{"sh", "awk", "id", "mkdir", "grep"})
	tSpec := fleetfile.Device{Name: "homeserver", SystemServices: []string{"energy.timer", "web.service"}}
	tOut := fleetRunWith(t, tHome, fleetDrillTimersOffScript(tSpec))
	if tOut != "off=lmice-omarchy-update.timer\noff=energy.timer\noff=lmice-tools.timer (user)\n" {
		t.Fatalf("tOut = %q", tOut)
	}
	if said, err := fleetDrillTimersOff(tOut); err != nil || said != "stopped and turned off, so none fires during the drill: lmice-omarchy-update.timer, energy.timer, lmice-tools.timer (user)" {
		t.Fatalf("said=%q err=%v", said, err)
	}
	if _, err := fleetDrillTimersOff("stuck=energy.timer\noff=lmice-a.timer\n"); err == nil || err.Error() != "could not turn off: energy.timer; stopped and turned off, so none fires during the drill: lmice-a.timer" {
		t.Fatalf("stuck err=%v", err)
	}

	// 4) Unit renamed in package
	renHome := fleetStandIns(t, map[string]string{
		"systemctl": `[ "$1" = --user ] && shift
for u; do :; done
case "$1" in
  show) case "$*" in
    *" User "*|*" Group "*) ;;
    *LoadState*) case "$u" in smartmontools.service|nginx.service|multi.service|bare.service) echo not-found ;; *) echo loaded ;; esac ;;
    *) printf 'ActiveState=active\nSubState=running\nResult=success\nJob=\n' ;;
  esac ;;
  enable) echo "enable $u" >> "$HOME/calls.log" ;;
esac`,
		"pacman": `case "$2" in
  smartmontools) printf '/usr/\n/usr/bin/smartctl\n/usr/bin/smartd\n/usr/lib/systemd/system/\n/usr/lib/systemd/system/smartd.service\n/usr/lib/systemd/system/smartd@.service\n/usr/lib/systemd/system/smartd-extra.service\n' ;;
  multi) printf '/usr/lib/systemd/system/a.service\n/usr/lib/systemd/system/b.service\n' ;;
  bare) printf '/usr/bin/bare\n' ;;
  *) echo "error: package '$2' was not found" >&2; exit 1 ;;
esac`,
	}, []string{"sh", "grep", "sed", "sort", "wc", "tr", "sleep", "tail"})
	renOut := fleetRunWith(t, renHome, fleetStartUnitsScript("systemctl", "up.service smartmontools.service nginx.service multi.service bare.service", false, nil))
	if _, err := fleetUnitsStarted(renOut, func(string) string { return "" }); err == nil || err.Error() != "on: up.service, smartd.service; named differently: smartmontools.service is smartd.service here (package smartmontools); not starting: nginx.service (no such unit here, and no installed package nginx ships one), multi.service (no such unit here, and package multi ships several: a.service, b.service), bare.service (no such unit here, and package bare ships none)" {
		t.Fatalf("ren err = %v", err)
	}

	// 5) Unit failed by dependency & drill.enabled recording
	depHome := fleetStandIns(t, map[string]string{
		"systemctl": `[ "$1" = --user ] && shift
for u; do :; done
case "$1" in
  list-unit-files) echo 'was-on.service enabled enabled'; [ -f "$HOME/on" ] && sed 's/$/ enabled enabled/' "$HOME/on"; exit 0 ;;
  enable) echo "enable $u" >> "$HOME/calls.log"
    [ "$u" = was-on.service ] || grep -qxF "$u" "$HOME/on" 2>/dev/null || echo "$u" >> "$HOME/on"
    [ "$u" = up.service ] && { grep -qxF up.socket "$HOME/on" || echo up.socket >> "$HOME/on"; } ;;
  show) case "$*" in
    *LoadState*) echo loaded ;;
    *" User "*|*" Group "*|*EnvironmentFiles*) ;;
    *Requires*) case "$u" in needs.service) echo 'tunnel.service sysinit.target' ;; chain.service) echo 'needs.service' ;; esac ;;
    *ConditionResult*) [ "$u" = skipped.service ] && echo no || echo yes ;;
    *"ActiveState --value"*) [ "$u" = tunnel.service ] && echo failed || echo inactive ;;
    *"Result --value"*) echo exit-code ;;
    *) case "$u" in
        tunnel.service) printf 'ActiveState=failed\nSubState=failed\nResult=exit-code\nJob=\nInactiveExitTimestampMonotonic=5\n' ;;
        up.service|was-on.service) printf 'ActiveState=active\nSubState=running\nResult=success\nJob=\nInactiveExitTimestampMonotonic=5\n' ;;
        oneshot.service) printf 'ActiveState=inactive\nSubState=dead\nResult=success\nJob=\nInactiveExitTimestampMonotonic=7\n' ;;
        *) printf 'ActiveState=inactive\nSubState=dead\nResult=success\nJob=\nInactiveExitTimestampMonotonic=0\n' ;;
      esac ;;
  esac ;;
esac
true`,
		"journalctl": "true",
	}, []string{"sh", "grep", "sed", "sort", "wc", "tr", "sleep", "tail", "mkdir"})
	depUnits := "up.service was-on.service tunnel.service needs.service chain.service skipped.service oneshot.service"
	depOut := fleetRunWith(t, depHome, "set -eu\n"+fleetStartUnitsScript("systemctl", depUnits, true, nil))
	if _, err := fleetUnitsStarted(depOut, func(string) string { return "" }); err == nil || err.Error() != "on: up.service, was-on.service, oneshot.service; skipped by a condition in its unit file: skipped.service; not starting: tunnel.service (failed, Result=exit-code), needs.service (failed because tunnel.service failed), chain.service (failed because tunnel.service failed)" {
		t.Fatalf("dep err = %v", err)
	}
	wantRec := "system|up.service\nsystem|up.socket\nsystem|tunnel.service\nsystem|needs.service\nsystem|chain.service\nsystem|skipped.service\nsystem|oneshot.service\n"
	if raw, _ := os.ReadFile(filepath.Join(depHome, ".local", "state", "linuxmice", "drill.enabled")); string(raw) != wantRec {
		t.Fatalf("drill.enabled = %q", raw)
	}

	// 6) Own log line first
	ownHome := fleetStandIns(t, map[string]string{
		"systemctl": `[ "$1" = --user ] && shift
for u; do :; done
case "$1" in
  show) case "$*" in
    *LoadState*) echo loaded ;;
    *" User "*|*" Group "*|*EnvironmentFiles*|*Requires*) ;;
    *"Result --value"*) echo exit-code ;;
    *) printf 'ActiveState=failed\nSubState=failed\nResult=exit-code\nJob=\nInactiveExitTimestampMonotonic=5\n' ;;
  esac ;;
esac
true`,
		"journalctl": `case "$2" in
  netns.service) printf '%s\n' 'Starting Network namespace...' 'netns: /etc/x/wg.conf is missing (it comes from the backup); not bringing it up' 'netns.service: Main process exited, code=exited, status=1/FAILURE' "netns.service: Failed with result 'exit-code'." 'Failed to start Network namespace.' ;;
  plain.service) printf '%s\n' 'Starting Plain...' 'plain.service: Main process exited, code=exited, status=1/FAILURE' "plain.service: Failed with result 'exit-code'." 'Failed to start Plain.' ;;
esac`,
	}, []string{"sh", "grep", "sed", "sort", "wc", "tr", "sleep", "tail", "mkdir"})
	ownOut := fleetRunWith(t, ownHome, "set -eu\n"+fleetStartUnitsScript("systemctl", "netns.service plain.service", false, nil))
	if _, err := fleetUnitsStarted(ownOut, func(string) string { return "" }); err == nil || !strings.Contains(err.Error(), "netns.service (failed, Result=exit-code; log: netns: /etc/x/wg.conf is missing") {
		t.Fatalf("own err = %v", err)
	}

	// 7) Unit user mapping drop-in + dirs creation
	usrHome := fleetStandIns(t, map[string]string{
		"systemctl": `[ "$1" = --user ] && shift
for u; do :; done
case "$1" in
  show) case "$*" in
    *LoadState*) echo loaded ;;
    *" User "*) case "$u" in torrent.service) echo debianuser ;; ghost.service) echo ghost ;; multi.service) echo many ;; fine.service) echo root ;; esac ;;
    *" Group "*) [ "$u" = torrent.service ] && echo debianuser ;;
    *ExecStart*) case "$u" in torrent.service) echo '{ path=/usr/bin/torrentd ; argv[]=/usr/bin/torrentd --x ; ignore_errors=no }' ;; ghost.service) echo '{ path=/usr/bin/ghostd ; argv[]=/usr/bin/ghostd }' ;; multi.service) echo '{ path=/usr/bin/multid ; argv[]=/usr/bin/multid }' ;; esac ;;
    *ReadWritePaths*) [ "$u" = torrent.service ] && echo '/var/lib/torrent -/srv/missing /etc/elsewhere /var' ;;
    *WorkingDirectory*) [ "$u" = torrent.service ] && echo '/var/lib/torrent' ;;
    *--value*) echo start-limit-hit ;;
    *) case "$u" in torrent.service|fine.service) printf 'ActiveState=active\nSubState=running\nResult=success\nJob=\n' ;; *) printf 'ActiveState=failed\nSubState=failed\nResult=start-limit-hit\nJob=\n' ;; esac ;;
  esac ;;
  daemon-reload) echo daemon-reload >> "$HOME/calls.log" ;;
esac
true`,
		"pacman": `case "$1" in
  -Qoq) case "$3" in /usr/bin/torrentd) echo torrentd ;; /usr/bin/ghostd) echo ghost ;; /usr/bin/multid) echo multi ;; *) exit 1 ;; esac ;;
  -Qlq) case "$2" in torrentd) printf '/usr/bin/torrentd\n/usr/lib/sysusers.d/torrentd.conf\n' ;; ghost) echo /usr/bin/ghostd ;; multi) echo /usr/lib/sysusers.d/multi.conf ;; esac ;;
esac`,
		"getent": `case "$1:$2" in
  passwd:root) echo 'root:x:0:0::/root:/bin/sh' ;;
  passwd:archuser) echo 'archuser:x:959:959:Torrent User:/var/lib/torrent:/usr/bin/nologin' ;;
  group:root) echo 'root:x:0:' ;;
  group:959|group:archuser) echo 'archuser:x:959:' ;;
  *) exit 2 ;;
esac`,
		"find": `echo "find $*" >> "$HOME/calls.log"
case "$*" in
  *-nouser*-print0*) printf '%s\0' "$1/a" "$1/b" ;;
  *-nouser*) printf '%s\n' "$1/a" "$1/b" ;;
  *-nogroup*-print0*) printf '%s\0' "$1/a" ;;
  *-nogroup*) printf '%s\n' "$1/a" ;;
esac`,
		"chown":      `echo "chown $*" >> "$HOME/calls.log"`,
		"chgrp":      `echo "chgrp $*" >> "$HOME/calls.log"`,
		"chmod":      `echo "chmod $*" >> "$HOME/calls.log"`,
		"test":       `test "$@"`,
		"sudo":       "[ \"$1\" = -n ] && shift\nexec \"$@\"",
		"journalctl": "printf 'Start request repeated too quickly.\\nFailed with result start-limit-hit.\\n'",
	}, []string{"sh", "grep", "sed", "sort", "wc", "tr", "sleep", "tail", "head", "awk", "cut", "cmp", "mkdir", "tee", "xargs", "cp", "date"})
	root := filepath.Join(usrHome, "root")
	os.MkdirAll(filepath.Join(root, "usr", "lib", "sysusers.d"), 0o755)
	os.MkdirAll(filepath.Join(root, "var", "lib", "torrent"), 0o755)
	os.MkdirAll(filepath.Join(root, "etc", "elsewhere"), 0o755)
	writeText(t, filepath.Join(root, "usr", "lib", "sysusers.d", "torrentd.conf"), "g archuser - -\nu! archuser - \"Torrent User\" /var/lib/torrent\n")
	writeText(t, filepath.Join(root, "usr", "lib", "sysusers.d", "multi.conf"), "u one - - /\nu two - - /\n")
	d1, _ := fleetfile.ParseDirSpec("/srv/torrent 2775 debianuser:debianuser")
	d2, _ := fleetfile.ParseDirSpec("/var/lib/torrent 0750 debianuser:debianuser")
	d3, _ := fleetfile.ParseDirSpec("/srv/orphan 0755 nobodyhere:nobodyhere")
	uScript := "set -eu\nLMICE_ROOT='" + root + "'; export LMICE_ROOT\n" + fleetStartUnitsScript("sudo -n systemctl", "torrent.service ghost.service multi.service fine.service", false, []fleetfile.DirSpec{d1, d2, d3})
	usrOut := fleetRunWith(t, usrHome, uScript)
	if raw, _ := os.ReadFile(filepath.Join(root, "etc", "systemd", "system", "torrent.service.d", "50-lmice-user.conf")); string(raw) != "[Service]\nUser=archuser\nGroup=archuser\n" {
		t.Fatalf("dropin = %q", raw)
	}
	if _, err := fleetUnitsStarted(usrOut, func(string) string { return "" }); err == nil ||
		!strings.Contains(err.Error(), "user here: torrent.service runs as archuser here") ||
		!strings.Contains(err.Error(), "folders made empty (their contents are not carried): /srv/torrent (2775, archuser:archuser); folders not made: /srv/orphan (its owner nobodyhere has no user here, and no unit's user became another)") {
		t.Fatalf("usr err = %v", err)
	}

	// 8) Containers restarting during the run
	cHome := fleetStandIns(t, map[string]string{
		"docker": `case "$1" in
  info) exit 0 ;;
  ps) printf 'aaa111\nbbb222\nccc333\n' ;;
  inspect) for id; do :; done
    case "$3:$id" in
      *Status*:aaa111) echo 'running 3 /old' ;;
      *Status*:bbb222) echo 'restarting 22 /relay' ;;
      *Status*:ccc333) echo 'running 2 /fresh' ;;
      *:aaa111) echo 3 ;;
      *:bbb222) echo 22 ;;
      *:ccc333) echo 2 ;;
    esac ;;
  logs) for id; do :; done; printf 'starting\nerror: the relay setting is empty\n\n' ;;
esac`,
	}, []string{"sh", "grep", "cut", "tr", "tail", "wc"})
	cOut := fleetRunWith(t, cHome, fleetContainersScript("aaa111 3\nbbb222 0\nx'; touch $HOME/bad; ' 1\n"))
	if _, err := os.Stat(filepath.Join(cHome, "bad")); !os.IsNotExist(err) {
		t.Fatal("injection ran")
	}
	if _, err := fleetContainersOutcome(cOut); err == nil || err.Error() != "container relay keeps restarting (state restarting, 22 restart(s) during the run); its last log line: error: the relay setting is empty; container fresh keeps restarting (state running, 2 restart(s) during the run); its last log line: error: the relay setting is empty" {
		t.Fatalf("containers err = %v", err)
	}
	if got, err := fleetContainersOutcome("checked=3\n"); err != nil || got != "3 checked, none restarting" {
		t.Fatalf("got=%q err=%v", got, err)
	}
}

// --- Ported integration tests from crates/lmice/tests/cli.rs ---

// Ported from `the_fleet_schedule_says_what_is_already_so` in crates/lmice/tests/cli.rs.
func TestFleetScheduleSaysWhatIsAlreadySo(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	bin := filepath.Join(home, "bin")
	os.MkdirAll(bin, 0o755)
	state := filepath.Join(bin, "state")
	calls := filepath.Join(bin, "calls")
	os.WriteFile(filepath.Join(bin, "systemctl"), []byte("#!/bin/sh\ncase \"$*\" in *is-enabled*) cat '"+state+"' ;; *) echo \"$*\" >> '"+calls+"' ;; esac\n"), 0o755)
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))

	writeText(t, state, "disabled\n")
	var out bytes.Buffer
	if err := run([]string{"fleet", "schedule", "off", "-y"}, &out); err != nil {
		t.Fatalf("off: %v", err)
	}
	if !strings.Contains(out.String(), "nightly capture is off already; nothing to do") {
		t.Fatalf("off out: %q", out.String())
	}
	if _, err := os.Stat(calls); !os.IsNotExist(err) {
		t.Fatal("systemd was changed")
	}

	writeText(t, state, "enabled\n")
	out.Reset()
	err := run([]string{"fleet", "schedule", "on", "-n", "-o", "json"}, &out)
	if err != nil && err != cli.ErrPlanned {
		t.Fatalf("on -n: %v", err)
	}
	var plan struct {
		Schema   string `json:"schema_version"`
		DryRun   bool   `json:"dry_run"`
		Executed bool   `json:"executed"`
		Plan     string `json:"plan"`
	}
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatalf("plan json: %v\n%s", err, out.String())
	}
	if plan.Schema != "linuxmice.plan.v1" || !plan.DryRun || plan.Executed || !strings.Contains(plan.Plan, "(it is on already: ") {
		t.Fatalf("plan = %+v", plan)
	}
}

// Ported from `a_rebuild_pins_a_new_machines_host_key_through_its_jump_host` in crates/lmice/tests/cli.rs.
func TestRebuildPinsNewMachinesHostKeyThroughJumpHost(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	os.MkdirAll(home, 0o755)
	setTestHome(t, home)
	configPath := filepath.Join(root, "fleet.toml")
	keyDir := filepath.Join(root, "state")
	os.MkdirAll(keyDir, 0o755)
	key := filepath.Join(keyDir, "id_ed25519")
	known := filepath.Join(keyDir, "known_hosts")
	ssh := filepath.Join(root, "ssh")
	calls := filepath.Join(root, "ssh-calls.txt")
	fleet := filepath.Join(root, "fleet")
	os.MkdirAll(filepath.Join(fleet, "devices", "spare", "files", "root", "etc", "default"), 0o755)
	writeText(t, filepath.Join(fleet, "devices", "spare", "files", "root", "etc", "default", "grub"), "GRUB_CMDLINE_LINUX=\"\"\n")
	writeText(t, filepath.Join(fleet, "home.toml"), "[fleet]\nname = \"home\"\n\n[[device]]\nname = \"spare\"\nfiles = [\"/etc/default/grub\"]\n")
	writeText(t, configPath, "schema_version = 1\n\n[[devices]]\nid = \"jump\"\ntarget = \"admin@192.0.2.10\"\n\n[[devices]]\nid = \"vm\"\ntarget = \"admin@192.0.2.20\"\nvia = \"jump\"\n")
	writeText(t, key, "private")
	writeText(t, filepath.Join(keyDir, "id_ed25519.pub"), "ssh-ed25519 AAAAFLEET linuxmice-test\n")
	writeText(t, known, "jump ssh-ed25519 AAAAJUMP linuxmice-fleet\n")
	for _, f := range []string{configPath, key, known} {
		os.Chmod(f, 0o600)
	}
	os.WriteFile(ssh, []byte(`#!/bin/sh
printf '%s\n' "$*" | tr '\n' ' ' >> "$LINUXMICE_TEST_SSH_ARGS"; echo >> "$LINUXMICE_TEST_SSH_ARGS"
case "$*" in
  *ssh-keyscan*) echo '192.0.2.20 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPFOeZa6ZfjAHBwknZ+zDhyWNeNvcjrAjUa76e3w8T3E' ;;
  *StrictHostKeyChecking=accept-new*HostKeyAlias=vm*) printf 'vm ssh-ed25519 AAAAVM\n' >> "$LINUXMICE_TEST_KNOWN" ;;
  *'id -un'*) printf 'admin\n/home/admin\n' ;;
esac
exit 0
`), 0o700)

	t.Setenv("LINUXMICE_FLEET_CONFIG", configPath)
	t.Setenv("LINUXMICE_FLEET_KEY", key)
	t.Setenv("LINUXMICE_SSH_BIN", ssh)
	t.Setenv("LINUXMICE_TEST_SSH_ARGS", calls)
	t.Setenv("LINUXMICE_TEST_KNOWN", known)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(root, "audit.jsonl"))
	t.Setenv("LMICE_FLEET", fleet)

	var planOut bytes.Buffer
	err := run([]string{"fleet", "rebuild", "-d", "vm", "--as", "spare", "-n", "-o", "json"}, &planOut)
	if err != nil && err != cli.ErrPlanned {
		t.Fatalf("plan err: %v", err)
	}
	if !strings.Contains(planOut.String(), "first it pins vm's host key in the fleet's known_hosts (read through its jump host") || !strings.Contains(planOut.String(), "makes the boot menu (update-grub") {
		t.Fatalf("plan:\n%s", planOut.String())
	}
	if _, err := os.Stat(calls); !os.IsNotExist(err) {
		t.Fatal("plan reached a machine")
	}

	var runOut bytes.Buffer
	if err := run([]string{"fleet", "rebuild", "-d", "vm", "--as", "spare", "--yes", "--format", "json"}, &runOut); err != nil {
		t.Fatalf("rebuild err: %v\nout=%s", err, runOut.String())
	}
	var report FleetRunReport
	if err := json.Unmarshal(runOut.Bytes(), &report); err != nil {
		t.Fatalf("json: %v\n%s", err, runOut.String())
	}
	if len(report.Steps) == 0 || report.Steps[0].Name != "host key" || report.Steps[0].State != "done" {
		t.Fatalf("steps = %+v", report.Steps)
	}
	if !strings.Contains(report.Steps[0].Detail, "ED25519 SHA256:") || !strings.Contains(report.Steps[0].Detail, "pinned through jump on first contact") {
		t.Fatalf("detail = %q", report.Steps[0].Detail)
	}
	callsRaw, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	foundScan := false
	for _, line := range splitRustLines(string(callsRaw)) {
		if strings.Contains(line, "ssh-keyscan") && strings.Contains(line, "HostKeyAlias=jump") && strings.Contains(line, "admin@192.0.2.10") && strings.Contains(line, "192.0.2.20") {
			foundScan = true
			break
		}
	}
	if !foundScan {
		t.Fatalf("no keyscan through jump in:\n%s", callsRaw)
	}
	if kh, _ := os.ReadFile(known); !strings.Contains(string(kh), "vm ssh-ed25519 AAAAVM") {
		t.Fatalf("known_hosts = %q", kh)
	}

	// Pinned once: next rebuild plan does not mention pinning host key.
	planOut.Reset()
	_ = run([]string{"fleet", "rebuild", "-d", "vm", "--as", "spare", "-n", "-o", "json"}, &planOut)
	if strings.Contains(planOut.String(), "pins vm's host key") {
		t.Fatalf("second plan still pins:\n%s", planOut.String())
	}
}

// Ported from `the_fleet_is_read_from_lmice_toml_once_the_folder_moved` in crates/lmice/tests/cli.rs.
func TestFleetIsReadFromLmiceTomlOnceFolderMoved(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LMICE_FLEET", "")
	os.MkdirAll(filepath.Join(home, ".config", "linuxmice"), 0o755)
	writeText(t, filepath.Join(home, ".config", "linuxmice", "lmice.toml"),
		"[fleet]\nname = \"office\"\n\n[[device]]\nname = \"laptop\"\nssh = \"me@192.0.2.10\"\n\n[net.hub]\nssh = \"hub\"\n")

	var out bytes.Buffer
	err := run([]string{"fleet", "capture", "-n", "-o", "json"}, &out)
	if err != nil && err != cli.ErrPlanned {
		t.Fatalf("capture -n: %v", err)
	}
	wantDir := filepath.Join(home, ".local", "state", "linuxmice", "fleet-records", "devices", "DEVICE")
	if !strings.Contains(out.String(), "laptop") || !strings.Contains(out.String(), wantDir) || strings.Contains(out.String(), "then commit it") {
		t.Fatalf("moved plan:\n%s", out.String())
	}

	// An existing old fleet folder is read as before.
	old := filepath.Join(home, ".config", "linuxmice", "fleet")
	os.MkdirAll(old, 0o755)
	writeText(t, filepath.Join(old, "office.toml"), "[fleet]\nname = \"office\"\n\n[[device]]\nname = \"desktop\"\n")
	os.Remove(filepath.Join(home, ".config", "linuxmice", "lmice.toml"))
	out.Reset()
	err = run([]string{"fleet", "capture", "-n", "-o", "json"}, &out)
	if err != nil && err != cli.ErrPlanned {
		t.Fatalf("old capture -n: %v", err)
	}
	if !strings.Contains(out.String(), "desktop") || !strings.Contains(out.String(), filepath.Join(old, "devices", "DEVICE")) {
		t.Fatalf("old plan:\n%s", out.String())
	}
}

// Data boundary for `fleet restore`: refused for data = "local" in fleet file
// or data.toml, even on -n.
func TestFleetRestoreRefusesLocalDataDevice(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	fleet := filepath.Join(home, "fleet")
	os.MkdirAll(fleet, 0o755)
	t.Setenv("LMICE_FLEET", fleet)
	writeText(t, filepath.Join(fleet, "test.toml"), "[fleet]\nname = \"test\"\n\n[[device]]\nname = \"laptop\"\nssh = \"tester@laptop.invalid\"\ndata = \"local\"\n")

	var out bytes.Buffer
	err := run([]string{"fleet", "restore", "--as", "laptop", "-n"}, &out)
	if err == nil || !strings.Contains(err.Error(), `laptop keeps its data on it (data = "local" in the fleet file)`) || !strings.Contains(err.Error(), "Nothing was read or copied") {
		t.Fatalf("err = %v", err)
	}
}
