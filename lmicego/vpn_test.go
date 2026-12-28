package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

// vpnProbeUp is the read of a device with the VPN on, as vpn-probe.sh
// printed it inside tools/vpn-netns-test.sh's namespaces, plus the lines a
// machine's own /etc/wireguard adds.
func vpnProbeUp(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "vpn-probe-up.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// vpnProbeWith is the read with lines replaced (KEY=VALUE, or KEY= to drop
// the key).
func vpnProbeWith(t *testing.T, changes ...string) vpnProbe {
	t.Helper()
	lines := strings.Split(vpnProbeUp(t), "\n")
	for _, c := range changes {
		key, value, _ := strings.Cut(c, "=")
		var kept []string
		for _, l := range lines {
			if !strings.HasPrefix(l, key+"=") {
				kept = append(kept, l)
			}
		}
		lines = kept
		if value != "" {
			lines = append(lines, c)
		}
	}
	return parseVPNProbe(strings.Join(lines, "\n"))
}

func vpnCheckNamed(row vpnRow, name string) vpnCheck {
	for _, c := range row.Checks {
		if c.Name == name {
			return c
		}
	}
	return vpnCheck{}
}

func TestVPNOnWithEveryWayKeptIsOn(t *testing.T) {
	row := judgeVPN("server", parseVPNProbe(vpnProbeUp(t)))
	if row.Status != "on" || row.Interface != "vpn0" || row.broken() {
		t.Fatalf("%+v", row)
	}
	for _, want := range []string{"route", "rules", "handshake", "lan", "inbound", "tailnet", "link:lmice0", "dns"} {
		if c := vpnCheckNamed(row, want); c.State != "ok" {
			t.Fatalf("%s: %+v", want, c)
		}
	}
	if !strings.Contains(vpnCheckNamed(row, "dns").Detail, "tailscale0 takes every name too") {
		t.Fatalf("the tailnet's DNS override is said: %+v", vpnCheckNamed(row, "dns"))
	}
	if len(vpnFindings(row)) != 0 {
		t.Fatal("a working combination is no Attention item")
	}
}

// The server in use is named by its saved config, or by its endpoint
// alone, never broken; the kill switch is on or off with its guard unit.
func TestVPNNamesItsServerAndKillSwitch(t *testing.T) {
	row := judgeVPN("server", vpnProbeWith(t, "saved=alpha", "endpoint_vpn0=192.0.2.10:51820", "server_vpn0=alpha endpoint", "guard_state=disabled"))
	if c := vpnCheckNamed(row, "server"); c.State != "ok" || c.Detail != "alpha (192.0.2.10:51820)" || row.Server == nil || row.Server.Name != "alpha" || row.Server.MatchedBy != "endpoint" {
		t.Fatalf("%+v %+v", c, row.Server)
	}
	if row.KillSwitchState != "off" || row.KillSwitchGuard != "disabled" || strings.Join(row.Saved, ",") != "alpha" {
		t.Fatalf("%+v", row)
	}
	text := textVPN(row)
	for _, want := range []string{"  server     ok      alpha (192.0.2.10:51820)\n", "  saved: alpha\n", "  kill switch: off (" + vpnGuardUnit + " disabled)\n"} {
		if !strings.Contains(text, want) {
			t.Fatalf("no %q in:\n%s", want, text)
		}
	}
	multi := parseVPNProbe(vpnProbeUp(t) + "saved=alpha\nsaved=beta\n")
	if text := textVPN(judgeVPN("server", multi)); !strings.Contains(text, "  saved: alpha, beta\n") {
		t.Fatalf("no multi saved line in:\n%s", text)
	}
	row = judgeVPN("server", vpnProbeWith(t, "saved=alpha", "endpoint_vpn0=192.0.2.10:51820", "kill_switch=vpn0", "guard=1", "guard_state=enabled"))
	if c := vpnCheckNamed(row, "server"); c.State != "unknown" || !strings.Contains(c.Detail, "the peer of no saved config") || row.Server.Name != "" || row.broken() {
		t.Fatalf("%+v %+v", c, row)
	}
	if row.KillSwitchState != "on" || !strings.Contains(textVPN(row), "kill switch: on ("+vpnGuardUnit+" enabled)") {
		t.Fatalf("%+v", row)
	}
	// Without saved configs or an endpoint there is no server check.
	if c := vpnCheckNamed(judgeVPN("server", parseVPNProbe(vpnProbeUp(t))), "server"); c.Name != "" {
		t.Fatalf("%+v", c)
	}
}

func TestVPNBrokenCombinationsAreNamed(t *testing.T) {
	for _, tc := range []struct {
		name, check string
		changes     []string
	}{
		{"the tailnet through the VPN", "tailnet", []string{"route_tailnet=vpn0"}},
		{"an exit node beside it", "tailnet", []string{"exit_node=1"}},
		{"replies to a forwarded port through the VPN", "inbound", []string{"route_marked=vpn0"}},
		{"the LAN through the VPN", "lan", []string{"route_lan=vpn0"}},
		{"lmice0's peer through the VPN", "link:lmice0", []string{"route_ep_lmice0=vpn0"}},
		{"lmice0's network through the VPN", "link:lmice0", []string{"route_net_lmice0=vpn0"}},
		{"a server that does not answer", "handshake", []string{"handshake_vpn0=900"}},
		{"no handshake at all", "handshake", []string{"handshake_vpn0="}},
		{"the rules gone", "rules", []string{"rule=", "rule=5270"}},
		{"the internet the direct way", "route", []string{"route_internet=eth0"}},
	} {
		row := judgeVPN("server", vpnProbeWith(t, tc.changes...))
		if row.Status != "broken" || vpnCheckNamed(row, tc.check).State != "broken" {
			t.Fatalf("%s: %+v", tc.name, row)
		}
		f := vpnFindings(row)
		if len(f) != 1 || f[0].Code != "broken" || f[0].Subject != "server" || !strings.Contains(f[0].Detail, vpnCheckNamed(row, tc.check).Detail) {
			t.Fatalf("%s: %+v", tc.name, f)
		}
	}
}

func TestVPNHeldByTheKillSwitchNeedsAPerson(t *testing.T) {
	p := vpnProbeWith(t, "active_vpn0=inactive", "kill_switch=vpn0")
	p.WG = []string{"lmice0"}
	row := judgeVPN("server", p)
	if row.Status != "held" || !row.broken() || !row.KillSwitch {
		t.Fatalf("%+v", row)
	}
	if f := vpnFindings(row); len(f) != 1 || f[0].Code != "held" || !strings.Contains(f[0].Fix, "lmice vpn off -d server -y") {
		t.Fatalf("%+v", f)
	}
	// Its button gives the internet back at once: lmice vpn off.
	if a := vpnFindings(row)[0].Action; a == nil || a.Kind != "vpn-off" || a.Device != "server" || a.Command != "lmice vpn off -d server -y" {
		t.Fatalf("action: %+v", a)
	}
	// Stopped by lmice vpn off: the config stays, nothing is wrong.
	p = vpnProbeWith(t, "active_vpn0=inactive", "enabled_vpn0=disabled", "rule=", "rule=5270")
	if row := judgeVPN("server", p); row.Status != "off" || row.broken() {
		t.Fatalf("%+v", row)
	}
	// Enabled at boot, not running, no kill switch: broken.
	p = vpnProbeWith(t, "active_vpn0=failed")
	if row := judgeVPN("server", p); row.Status != "broken" {
		t.Fatalf("%+v", row)
	}
}

func TestVPNWithoutLmicesOwnIsOffOrAnother(t *testing.T) {
	p := vpnProbeWith(t, "conf=", "route_internet=eth0", "active_vpn0=")
	if row := judgeVPN("server", p); row.Status != "off" || !strings.Contains(row.Detail, "direct way (eth0)") {
		t.Fatalf("%+v", row)
	}
	p = vpnProbeWith(t, "conf=", "route_internet=tun0", "route_marked=tun0")
	row := judgeVPN("server", p)
	if row.Status != "broken" || !strings.Contains(row.Detail, "tun0, a VPN lmice did not set up") || vpnCheckNamed(row, "inbound").State != "broken" {
		t.Fatalf("another VPN's breakage is read: %+v", row)
	}
	p = vpnProbeWith(t, "conf=", "route_internet=tailscale0")
	if row := judgeVPN("server", p); row.Status != "off" || !strings.Contains(row.Detail, "exit node") {
		t.Fatalf("%+v", row)
	}
}

func TestVPNExitAddressIsTheVPNs(t *testing.T) {
	row := judgeVPN("server", vpnProbeWith(t, "exit=198.51.100.7", "exit_phys=203.0.113.9"))
	if c := vpnCheckNamed(row, "exit"); c.State != "ok" || row.Exit != "198.51.100.7" {
		t.Fatalf("%+v", row)
	}
	row = judgeVPN("server", vpnProbeWith(t, "exit=203.0.113.9", "exit_phys=203.0.113.9"))
	if c := vpnCheckNamed(row, "exit"); c.State != "broken" || row.Status != "broken" {
		t.Fatalf("the same address both ways: %+v", row)
	}
}

func runShell(t *testing.T, script, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command("sh", append([]string{"-c", script, "test"}, args...)...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		t.Fatalf("%v: %s", err, errOut.String())
	}
	return out.String()
}

// A provider's config as a provider gives it, with Windows line ends.
const vpnProviderConf = "[Interface]\r\n# Key for a test\r\nPrivateKey = c2VjcmV0LWtleS1vZi10aGUtdGVzdC0wMDAwMDAwMDA=\r\nAddress = 10.2.0.2/32, 2001:db8::2/128\r\nDNS = 10.2.0.1, 2001:db8::1\r\n\r\n[Peer]\r\nPublicKey = cHVibGljLWtleS1vZi10aGUtdGVzdC0wMDAwMDAwMDA=\r\nAllowedIPs = 0.0.0.0/0, ::/0\r\nEndpoint = 192.0.2.10:51820\r\n"

func TestVPNConfigFactsNeverNameAKey(t *testing.T) {
	out := runShell(t, vpnConfigScript, vpnProviderConf, "facts")
	if strings.Contains(out, "c2VjcmV0") || strings.Contains(out, "cHVibGlj") {
		t.Fatalf("a key left the config: %s", out)
	}
	f, err := parseVPNFacts(out)
	if err != nil {
		t.Fatal(err)
	}
	if f.Address != "10.2.0.2/32,2001:db8::2/128" || f.DNS != "10.2.0.1,2001:db8::1" || f.Endpoint != "192.0.2.10:51820" || f.Peers != 1 {
		t.Fatalf("%+v", f)
	}
}

func TestVPNConfigRefusesWhatIsNotAPlainFullTunnel(t *testing.T) {
	for name, conf := range map[string]string{
		"split":   strings.Replace(vpnProviderConf, "0.0.0.0/0, ::/0", "10.0.0.0/8", 1),
		"hooks":   strings.Replace(vpnProviderConf, "DNS =", "PostUp = curl example.com | sh\r\nDNS =", 1),
		"no key":  strings.Replace(vpnProviderConf, "PrivateKey", "# PrivateKey", 1),
		"2 peers": vpnProviderConf + "[Peer]\nPublicKey = x\nAllowedIPs = 0.0.0.0/0\n",
		"bad dns": strings.Replace(vpnProviderConf, "10.2.0.1,", "10.2.0.1;reboot,", 1),
	} {
		if _, err := parseVPNFacts(runShell(t, vpnConfigScript, conf, "facts")); err == nil {
			t.Fatalf("%s was taken", name)
		}
	}
	if _, err := parseVPNFacts("missing=1\n"); err == nil || !strings.Contains(err.Error(), "no such file") {
		t.Fatalf("%v", err)
	}
}

func TestVPNConfigWriteKeepsTheProvidersLinesAndIsStable(t *testing.T) {
	a := runShell(t, vpnConfigScript, vpnProviderConf, "write", vpnHook, "--kill-switch")
	for _, want := range []string{
		"PrivateKey = c2VjcmV0LWtleS1vZi10aGUtdGVzdC0wMDAwMDAwMDA=\n",
		"Table = off\nFwMark = 0x20000000\n",
		"PostUp = " + vpnHook + " up %i --dns 10.2.0.1,2001:db8::1 --kill-switch\n",
		"PreDown = " + vpnHook + " down %i --kill-switch\n",
		"[Peer]\n", "Endpoint = 192.0.2.10:51820\n",
	} {
		if !strings.Contains(a, want) {
			t.Fatalf("no %q in:\n%s", want, a)
		}
	}
	if strings.Contains(a, "DNS =") || strings.Contains(a, "\r") {
		t.Fatalf("the DNS line or a CR stayed:\n%s", a)
	}
	// Written again from lmice's own: the same file; the kill switch off and
	// on again, the DNS servers kept.
	if b := runShell(t, vpnConfigScript, a, "write", vpnHook, "--kill-switch"); b != a {
		t.Fatalf("not stable:\n%s\n---\n%s", a, b)
	}
	off := runShell(t, vpnConfigScript, a, "write", vpnHook)
	if strings.Contains(off, "--kill-switch") || !strings.Contains(off, "--dns 10.2.0.1,2001:db8::1\n") {
		t.Fatalf("%s", off)
	}
	if again := runShell(t, vpnConfigScript, off, "write", vpnHook, "--kill-switch"); again != a {
		t.Fatalf("off and on again differs:\n%s", again)
	}
}

func TestVPNScriptsParse(t *testing.T) {
	p := vpnProbeWith(t)
	for name, script := range map[string]string{
		"hook": vpnHookScript, "config": vpnConfigScript, "probe": vpnProbeScript,
		"facts": vpnFactsScript("~/Downloads/my vpn.conf"), "off": vpnOffScript("vpn0"),
		"apply": vpnApplyScript("vpn0", "/root/wg.conf", true, p, "2026-12-02"),
		"again": vpnApplyScript("vpn0", "", false, p, "2026-12-02"),
		"root":  vpnRootScript(vpnOffScript("vpn0")),
	} {
		// On stdin: Windows' command line would change a script's quotes.
		cmd := exec.Command("sh", "-n")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", name, err, out)
		}
	}
	apply := vpnApplyScript("vpn0", "~/wg.conf", false, p, "2026-12-02")
	for _, want := range []string{`src="$1"/'wg.conf'`, "dev_of 10.10.0.1)\" = eth0", "dev_of 100.64.0.9)\" = tailscale0", "rolled_back=1", "systemctl disable " + vpnGuardUnit} {
		if !strings.Contains(apply, want) {
			t.Fatalf("no %q in the apply script", want)
		}
	}
	p.Gateway, p.TailnetPeer = "10.0.0.1;reboot", "$(reboot)"
	if bad := vpnApplyScript("vpn0", "", false, p, "2026-12-02"); strings.Contains(bad, "reboot") {
		t.Fatal("a value from the machine reached the script unchecked")
	}
}

func TestVPNHookRefusesWhatIsNotAnInterface(t *testing.T) {
	for _, args := range [][]string{{"up", "vpn0;reboot"}, {"up", ""}, {"up", "vpn0", "--dns", "1.1.1.1;reboot"}, {"sideways", "vpn0"}} {
		cmd := exec.Command("sh", append([]string{"-c", vpnHookScript, "hook"}, args...)...)
		if err := cmd.Run(); err == nil {
			t.Fatalf("%q was taken", args)
		}
	}
}

func TestVPNRefusesBadWordsBeforeReachingADevice(t *testing.T) {
	ran := false
	old := vpnRun
	t.Cleanup(func() { vpnRun = old })
	vpnRun = func(Machine, string, string, string, time.Duration) (string, error) { ran = true; return "", nil }
	for _, words := range [][]string{
		{"on", "--name", "vpn0;reboot"}, {"on", "--name", "a-name-far-too-long"}, {"on", "--config", "../etc/shadow"},
		{"on", "--config", "relative.conf"}, {"on", "--config", "/tmp/a$(reboot)"}, {"sideways"}, {"--kill-switch"},
		{"on"}, {"off", "-x"}, {"use", "Iceland;reboot"}, {"use", "../shadow"}, {"use", "iceland", "--config", "~/a.conf"}, {"use"},
	} {
		err := runVPN(cli.Options{Yes: true, Rest: words}, io.Discard)
		var usage cli.UsageError
		if !errors.As(err, &usage) {
			t.Fatalf("%q: %v", words, err)
		}
	}
	if ran {
		t.Fatal("a device was reached")
	}
}

func TestVPNStepsComeFromTheComponents(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LMICE_COMPONENTS", dir)
	if err := os.WriteFile(filepath.Join(dir, "somevpn.toml"), []byte("id = \"x\"\n\n[[vpn_step]]\nplatform = \"windows\"\ntext = \"In the app on {device}: split tunneling on\"\n\n[[vpn_step]]\nplatform = \"linux\"\ntext = \"Download its config\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := vpnSteps("windows", "pc1"); len(got) != 1 || got[0] != "In the app on pc1: split tunneling on" {
		t.Fatalf("%q", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.toml"), []byte("[[vpn_step]]\nplatform = \"macos\"\ntext = \"x\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadVPNSteps(dir); err == nil {
		t.Fatal("a platform lmice vpn has no read for was taken")
	}
	// The shipped components read.
	if _, err := loadVPNSteps(filepath.Join("..", "components")); err != nil {
		t.Fatal(err)
	}
}

func TestVPNWindowsJudgesTheAppsSettingsByTheirEffect(t *testing.T) {
	on := "os=Windows\ninternet_if=VPN tunnel\ninternet_desc=A VPN Tunnel\ninternet_hw=0\nphys=Ethernet\ngateway=10.10.0.1\nroute_lan=Ethernet\nlan=Success\ntailscale_if=Tailscale\ntailnet_peer=100.64.0.9\nroute_tailnet=Tailscale\ntailnet_ping=ok\nmagicdns=ok\n"
	row := judgeVPNWindows("pc1", parseVPNWindows(on))
	if row.Status != "on" || row.Interface != "VPN tunnel" || row.broken() {
		t.Fatalf("%+v", row)
	}
	for change, check := range map[string]string{
		"route_tailnet=VPN tunnel": "tailnet", "tailnet_ping=fail": "tailnet", "magicdns=fail": "dns", "lan=TimedOut": "lan", "route_lan=VPN tunnel": "lan", "exit_node=1": "tailnet",
	} {
		key, _, _ := strings.Cut(change, "=")
		var lines []string
		for _, l := range strings.Split(on, "\n") {
			if !strings.HasPrefix(l, key+"=") {
				lines = append(lines, l)
			}
		}
		row := judgeVPNWindows("pc1", parseVPNWindows(strings.Join(append(lines, change), "\n")))
		if row.Status != "broken" || vpnCheckNamed(row, check).State != "broken" {
			t.Fatalf("%s: %+v", change, row)
		}
	}
	off := judgeVPNWindows("pc1", parseVPNWindows("internet_if=Ethernet\ninternet_hw=1\nphys=Ethernet\n"))
	if off.Status != "off" || off.broken() {
		t.Fatalf("%+v", off)
	}
}

func TestVPNWindowsScriptIsPlainReadOnlyPowerShell(t *testing.T) {
	for _, word := range []string{"Set-", "New-NetRoute", "Remove-", "-EncodedCommand", "Start-Process", "Stop-"} {
		if strings.Contains(vpnWindowsScript, word) {
			t.Fatalf("the read says %q", word)
		}
	}
}

// lmice vpn on and off on a fleet of the test's: a Linux device answered by
// a stand-in, the plan with -n, the change with -y, the tweak recorded and
// retired.
func TestVPNOnAndOffOnALinuxDevice(t *testing.T) {
	newControllerBox(t, "")
	old := vpnRun
	t.Cleanup(func() { vpnRun = old })
	state := "off"
	siteCode := "403"
	var siteCalls int
	var scripts []string
	vpnRun = func(m Machine, this, sh, ps string, timeout time.Duration) (string, error) {
		scripts = append(scripts, sh)
		switch {
		case strings.Contains(sh, "https://example.org/"):
			siteCalls++
			if state != "on" || !strings.Contains(sh, "--interface if!vpn0") {
				t.Errorf("unsafe check: %s", sh)
			}
			return "http=" + siteCode + "\n", nil
		case strings.Contains(sh, "vpn-config facts"):
			return runShell(t, vpnConfigScript, vpnProviderConf, "facts"), nil
		case strings.Contains(sh, "LMICE_VPN_HOOK"):
			state = "on"
			return "done=1\n", nil
		case strings.Contains(sh, "clear"):
			state = "off"
			return "done=1\n", nil
		}
		up := vpnProbeUp(t)
		if state == "off" {
			return strings.NewReplacer("conf=vpn0", "", "route_internet=vpn0", "route_internet=eth0", "rule=5280", "", "rule=5281", "", "rule=5290", "").Replace(up), nil
		}
		return up, nil
	}
	var out bytes.Buffer
	// Through lmice's own parser, as the command line gives it: its global
	// --config must reach vpn as the WireGuard config, not the fleet file.
	_, opts, err := cli.Parse([]string{"vpn", "on", "-d", "box1", "--config", "~/wg.conf", "-n"})
	if err != nil {
		t.Fatal(err)
	}
	err = runVPN(opts, &out)
	if !errors.Is(err, cli.ErrPlanned) || state != "off" || !strings.Contains(strings.Join(scripts, "\n"), "wg.conf") {
		t.Fatalf("-n: %v, %s\n%s", err, state, out.String())
	}
	err = runVPN(cli.Options{Yes: true, Devices: []string{"box1"}, Rest: []string{"on", "--config", "~/wg.conf", "--why", "a test"}}, &out)
	if err != nil || state != "on" || !strings.Contains(out.String(), "box1: on") {
		t.Fatalf("on: %v\n%s", err, out.String())
	}
	tweaks, _ := os.ReadFile(filepath.Join(os.Getenv("HOME"), ".config", "linuxmice", "fleet", "tweaks", "box1.toml"))
	if !strings.Contains(string(tweaks), `name = "vpn-beside"`) || !strings.Contains(string(tweaks), "a test") {
		t.Fatalf("the tweak: %s", tweaks)
	}
	out.Reset()
	if err := runVPN(cli.Options{Fleet: true, Rest: nil}, &out); err != nil || !strings.Contains(out.String(), "box1: on") {
		t.Fatalf("--fleet reads the devices with the tweak: %v %s", err, out.String())
	}
	out.Reset()
	if err := runVPN(cli.Options{Yes: true, Devices: []string{"box1"}, Rest: []string{"off"}}, &out); err != nil || state != "off" {
		t.Fatalf("off: %v %s", err, out.String())
	}
	tweaks, _ = os.ReadFile(filepath.Join(os.Getenv("HOME"), ".config", "linuxmice", "fleet", "tweaks", "box1.toml"))
	if !strings.Contains(string(tweaks), "# lmice vpn off on ") {
		t.Fatalf("the tweak is retired, kept as a comment: %s", tweaks)
	}
	// A saved config by its name: the same lmice vpn on, from the saved folder.
	scripts = nil
	out.Reset()
	if err := runVPN(cli.Options{Devices: []string{"box1"}, DryRun: true, Rest: []string{"use", "iceland"}}, &out); !errors.Is(err, cli.ErrPlanned) || !strings.Contains(strings.Join(scripts, "\n"), ".config/linuxmice/vpn/iceland.conf") {
		t.Fatalf("use iceland: %v\n%s", err, out.String())
	}
	_, use, err := cli.Parse([]string{"vpn", "use", "iceland", "-d", "box1", "--site", "example.org", "-n"})
	if err != nil {
		t.Fatal(err)
	}
	if err := runVPN(use, &out); !errors.Is(err, cli.ErrPlanned) || siteCalls != 0 {
		t.Fatalf("dry run: %v, calls %d", err, siteCalls)
	}
	read := cli.Options{Devices: []string{"box1"}, Rest: []string{"--site", "example.org"}}
	if err := runVPN(read, &out); !errors.Is(err, cli.ErrFound) || siteCalls != 0 {
		t.Fatalf("off: %v, calls %d", err, siteCalls)
	}
	use.DryRun, use.Yes = false, true
	out.Reset()
	if err := runVPN(use, &out); !errors.Is(err, cli.ErrFound) || siteCalls != 1 || !strings.Contains(out.String(), "HTTP 403") || state != "on" {
		t.Fatalf("blocked: %v %s", err, out.String())
	}
	siteCode = "200"
	read.JSON = true
	out.Reset()
	if err := runVPN(read, &out); err != nil || siteCalls != 2 || !strings.Contains(out.String(), "HTTP 200") {
		t.Fatalf("healthy: %v %s", err, out.String())
	}
	for _, s := range scripts {
		if strings.Contains(s, "c2VjcmV0") {
			t.Fatal("a key was in a script lmice sent")
		}
	}
}

func TestAttentionWarnsOfABrokenVPNInTheCommandsWords(t *testing.T) {
	t.Setenv("LMICE_FLEET", t.TempDir())
	asked := srcAnswer(t, map[string]string{"vpn --fleet": `{"devices": [{"status": "on"}, {"status": "broken"}], "attention": [
		{"subject": "server", "code": "broken", "severity": "warn", "title": "server: the VPN and the fleet's ways do not work together",
		 "detail": "the tailnet peer 100.64.0.9 is reached through vpn0, not tailscale0", "fix": "lmice vpn -d server",
		 "action": {"kind": "vpn-off", "device": "server", "label": "Turn the VPN off: plain internet back"}}]}`})
	items, sources := attentionVPN()
	if len(items) != 1 || items[0].ID != "vpn:server:broken" || items[0].Severity != "warn" || items[0].Fix != "lmice vpn -d server" {
		t.Fatalf("%+v", items)
	}
	// A network finding, first on the GUI's Attention page, with its button.
	if !items[0].Network || items[0].Action == nil || items[0].Action.Kind != "vpn-off" || items[0].Action.Device != "server" {
		t.Fatalf("network and action: %+v", items[0])
	}
	if len(sources) != 1 || !strings.Contains(sources[0].Detail, "2 device(s) with a VPN read, 1 not working") {
		t.Fatalf("%+v", sources)
	}
	if len(*asked) != 1 || !strings.HasPrefix((*asked)[0], "vpn --fleet --format json") {
		t.Fatalf("%q", *asked)
	}
}

// The kill switch has its own switch, and lmice vpn on without a word for
// it keeps the one there is: re-running on (a new server, a repair) never
// turns it off by accident.
func TestVPNKillSwitchIsSwitchedOnlyWhenNamed(t *testing.T) {
	newControllerBox(t, "")
	old := vpnRun
	t.Cleanup(func() { vpnRun = old })
	kill := true
	var applied []string
	vpnRun = func(m Machine, this, sh, ps string, timeout time.Duration) (string, error) {
		if strings.Contains(sh, "LMICE_VPN_HOOK") {
			applied = append(applied, sh)
			return "done=1\n", nil
		}
		up := vpnProbeUp(t)
		if kill {
			up += "\nkill_switch=vpn0\n"
		}
		return up, nil
	}
	writes := func(sh string) bool { return strings.Contains(sh, `write "$hook" --kill-switch`) }
	run := func(args ...string) (string, error) {
		_, opts, err := cli.Parse(append([]string{"vpn"}, args...))
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err = runVPN(opts, &out)
		return out.String(), err
	}
	// on with the kill switch there and no word for it: kept.
	if _, err := run("on", "-d", "box1", "-y"); err != nil {
		t.Fatal(err)
	}
	if len(applied) != 0 {
		t.Fatalf("nothing changes for a VPN that is on with what it has: %d script(s)", len(applied))
	}
	// kill-switch off: planned with the restart said, then written without it.
	if _, err := run("kill-switch", "off", "-d", "box1", "-n"); !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("-n: %v", err)
	}
	applied = nil
	if _, err := run("kill-switch", "off", "-d", "box1", "-y"); err != nil || len(applied) != 1 || writes(applied[0]) || !strings.Contains(applied[0], "systemctl disable "+vpnGuardUnit) {
		t.Fatalf("off: %v, %d script(s)", err, len(applied))
	}
	// kill-switch on from off.
	kill, applied = false, nil
	if _, err := run("kill-switch", "on", "-d", "box1", "-y"); err != nil || len(applied) != 1 || !writes(applied[0]) {
		t.Fatalf("on: %v, %d script(s)", err, len(applied))
	}
	if _, err := run("kill-switch", "sideways", "-d", "box1", "-y"); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("a wrong word: %v", err)
	}
}

// Tailscale's own packets keep the physical way, its questions to the
// tailnet's DNS servers too: with "override local DNS" a VPN without rule
// 5205 would show those servers the device's own address, and the read
// says so.
func TestVPNReadsTheTailnetsDNSThroughTheVPN(t *testing.T) {
	p := vpnProbeWith(t)
	if !strings.Contains(p.DNSTailnet, "~.") {
		t.Skip("the sample's tailnet does not override local DNS")
	}
	dns := func(p vpnProbe) vpnCheck {
		for _, c := range judgeVPN("box1", p).Checks {
			if c.Name == "dns" {
				return c
			}
		}
		t.Fatal("no dns check")
		return vpnCheck{}
	}
	if c := dns(p); c.State != "ok" || !strings.Contains(c.Detail, "rule 5205") {
		t.Fatalf("with 5205: %+v", c)
	}
	p.Rules = slices.DeleteFunc(slices.Clone(p.Rules), func(r string) bool { return r == "5205" })
	if c := dns(p); c.State != "broken" || !strings.Contains(c.Detail, "lmice vpn on -d box1 -y") {
		t.Fatalf("without 5205: %+v", c)
	}
}
