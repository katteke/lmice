//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/lmiceroot"
)

// standInBin is a folder of stand-in programs: sudo writes what it was asked
// to the file asked and fails, and each of loud fails loudly if it runs
// (the machine's own wg, nft ... must not be read by a test).
func standInBin(t *testing.T, loud ...string) (bin, asked string) {
	t.Helper()
	bin = t.TempDir()
	asked = filepath.Join(bin, "asked")
	os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\necho \"$*\" >> "+asked+"\nexit 1\n"), 0o755)
	for _, name := range loud {
		os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\necho \"the stand-in "+name+" ran: $*\" >> "+asked+"\nexit 9\n"), 0o755)
	}
	return bin, asked
}

// freshSnapshot is a made-up probe snapshot taken now, with files.
func freshSnapshot(t *testing.T, files map[string]string) string {
	t.Helper()
	snap := t.TempDir()
	for name, body := range files {
		os.WriteFile(filepath.Join(snap, name), []byte(body), 0o640)
	}
	os.WriteFile(filepath.Join(snap, "taken"), []byte(fmt.Sprint(time.Now().Unix())), 0o640)
	return snap
}

func runWith(t *testing.T, script string, env ...string) string {
	t.Helper()
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sh: %v\n%s", err, out)
	}
	return string(out)
}

// lmice vpn's report (Attention, the GUI's VPN page) reads WireGuard's
// configs, handshakes and endpoints and lmice's nftables table from a
// fresh snapshot and asks sudo nothing; a handshake older than the
// snapshot is answered for by what the link received since.
func TestTheVPNReportReadsTheSnapshotAndAsksSudoNothing(t *testing.T) {
	needsPOSIXShell(t)
	if os.Geteuid() == 0 {
		t.Skip("needs an account that is not root")
	}
	bin, asked := standInBin(t, "wg", "nft", "find", "curl")
	os.WriteFile(filepath.Join(bin, "ip"), []byte(`#!/bin/sh
case "$*" in
"-o link show type wireguard") echo "7: vpn0: <POINTOPOINT,NOARP,UP> mtu 1420" ;;
"link show tailscale0") exit 1 ;;
"-4 route show default table main") echo "default via 192.168.1.1 dev eth0" ;;
"-4 rule show") printf '0:\tfrom all lookup local\n5290:\tfrom all lookup 51820\n' ;;
"route get"*) echo "192.0.2.1 dev vpn0 src 10.2.0.2" ;;
esac
`), 0o755)
	os.WriteFile(filepath.Join(bin, "systemctl"), []byte("#!/bin/sh\ncase \"$1\" in is-active) echo active ;; is-enabled) echo enabled ;; esac\n"), 0o755)
	os.WriteFile(filepath.Join(bin, "resolvectl"), []byte("#!/bin/sh\necho 'Link 7 (vpn0): ~.'\n"), 0o755)
	now := time.Now().Unix()
	snap := freshSnapshot(t, map[string]string{
		"wireguard":            fmt.Sprintf("conf vpn0 1 1\nconf other 0 0\nhandshake vpn0 %d\nrx vpn0 1000\nendpoint vpn0 198.51.100.7:51820\n", now-900),
		"firewall-nft-ruleset": "table inet lmice_vpn {\n\tchain prerouting {\n\t}\n}\n",
	})
	sys := t.TempDir()
	os.MkdirAll(filepath.Join(sys, "vpn0", "statistics"), 0o755)
	os.WriteFile(filepath.Join(sys, "vpn0", "statistics", "rx_bytes"), []byte("5000\n"), 0o644)
	script := lmiceroot.SnapshotReadOnly + strings.ReplaceAll(lmiceroot.CallerScript, testSnapshotDir, snap) + vpnProbeScript
	out := runWith(t, script, "PATH="+bin+":/usr/bin:/bin", "LMICE_VPN_SYS="+sys)
	if b, _ := os.ReadFile(asked); len(b) > 0 {
		t.Fatalf("sudo or a root read was asked: %s\n%s", b, out)
	}
	p := parseVPNProbe(out)
	if !p.Root || strings.Join(p.Confs, ",") != "vpn0" || strings.Join(p.Kill, ",") != "vpn0" || !p.MarkTable || p.Endpoint["vpn0"] != "198.51.100.7" || !p.Answered["vpn0"] {
		t.Fatalf("%+v\n%s", p, out)
	}
	if age := p.Handshake["vpn0"]; age < 900 || age > 960 {
		t.Fatalf("handshake age %d\n%s", age, out)
	}
	if hs := vpnCheckNamed(judgeVPN("server", vpnProbeWith(t, "handshake_vpn0=900", "answered_vpn0=1")), "handshake"); hs.State != "ok" {
		t.Fatalf("received since the snapshot: %+v", hs)
	}
	if hs := vpnCheckNamed(judgeVPN("server", vpnProbeWith(t, "handshake_vpn0=900")), "handshake"); hs.State != "broken" {
		t.Fatalf("nothing received since: %+v", hs)
	}
	// lmice vpn use made the link again after the snapshot: its counter
	// started over below the snapshot's, so the snapshot's 900 s old
	// handshake is the old link's and what it received came after.
	os.WriteFile(filepath.Join(sys, "vpn0", "statistics", "rx_bytes"), []byte("640\n"), 0o644)
	p = parseVPNProbe(runWith(t, script, "PATH="+bin+":/usr/bin:/bin", "LMICE_VPN_SYS="+sys))
	if !p.Remade["vpn0"] || !p.Answered["vpn0"] {
		t.Fatalf("remade link: %+v", p)
	}
	if hs := vpnCheckNamed(judgeVPN("server", p), "handshake"); hs.State != "ok" || !strings.Contains(hs.Detail, "made again") {
		t.Fatalf("remade link that received: %+v", hs)
	}
	os.WriteFile(filepath.Join(sys, "vpn0", "statistics", "rx_bytes"), []byte("0\n"), 0o644)
	p = parseVPNProbe(runWith(t, script, "PATH="+bin+":/usr/bin:/bin", "LMICE_VPN_SYS="+sys))
	if hs := vpnCheckNamed(judgeVPN("server", p), "handshake"); !p.Remade["vpn0"] || p.Answered["vpn0"] || hs.State != "unknown" {
		t.Fatalf("remade link that received nothing yet: %+v %+v", p, hs)
	}
	// on and off read live: the access check, as before.
	os.Remove(asked)
	runWith(t, lmiceroot.CallerScript+vpnProbeScript, "PATH="+bin+":/usr/bin:/bin")
	if b, _ := os.ReadFile(asked); !strings.HasPrefix(string(b), "-n true\n") {
		t.Fatalf("live: %q", b)
	}
}

// lmice vpn names the server in use: the saved config whose [Peer] the
// link has, by its endpoint from the snapshot (which keeps no key) and by
// the peer's public key when read live; no key of a config is printed.
func TestTheVPNProbeNamesTheSavedConfigOfTheServerInUse(t *testing.T) {
	needsPOSIXShell(t)
	if os.Geteuid() == 0 {
		t.Skip("needs an account that is not root")
	}
	home := t.TempDir()
	saved := filepath.Join(home, ".config", "linuxmice", "vpn")
	os.MkdirAll(saved, 0o700)
	os.WriteFile(filepath.Join(saved, "alpha.conf"), []byte("[Interface]\nPrivateKey = PRIVATEAAAA=\nAddress = 10.2.0.2/32\n\n[Peer]\nPublicKey = PEERAAAA=\nEndpoint = 198.51.100.7:51820\n"), 0o600)
	os.WriteFile(filepath.Join(saved, "beta.conf"), []byte("[Interface]\r\nPrivateKey=PRIVATEBBBB=\r\n[Peer]\r\npublickey=PEERBBBB=\r\nEndpoint = vpn.example:51820\r\n"), 0o600)
	bin, _ := standInBin(t, "nft", "find", "curl")
	os.WriteFile(filepath.Join(bin, "ip"), []byte(`#!/bin/sh
case "$*" in
"-o link show type wireguard") echo "7: vpn0: <POINTOPOINT,NOARP,UP> mtu 1420" ;;
"link show tailscale0") exit 1 ;;
esac
`), 0o755)
	os.WriteFile(filepath.Join(bin, "systemctl"), []byte("#!/bin/sh\ncase \"$1\" in is-active) echo active ;; is-enabled) echo disabled; exit 1 ;; esac\n"), 0o755)
	snap := freshSnapshot(t, map[string]string{"wireguard": "conf vpn0 1 0\nendpoint vpn0 198.51.100.7:51820\n"})
	script := lmiceroot.SnapshotReadOnly + strings.ReplaceAll(lmiceroot.CallerScript, testSnapshotDir, snap) + vpnProbeScript
	out := runWith(t, script, "PATH="+bin+":/usr/bin:/bin", "HOME="+home)
	if strings.Contains(out, "PRIVATE") || strings.Contains(out, "PEER") {
		t.Fatalf("a key was printed:\n%s", out)
	}
	p := parseVPNProbe(out)
	if strings.Join(p.Saved, ",") != "alpha,beta" || p.PeerAt["vpn0"] != "198.51.100.7:51820" || p.Server["vpn0"] != "alpha endpoint" || p.GuardState != "disabled" {
		t.Fatalf("%+v\n%s", p, out)
	}
	// Live, through sudo: the peer's key names beta, whose endpoint is a
	// name rather than the address wg shows.
	os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\n[ \"$1\" = -n ] && shift\nexec \"$@\"\n"), 0o755)
	os.WriteFile(filepath.Join(bin, "wg"), []byte("#!/bin/sh\ncase \"$*\" in \"show vpn0 endpoints\") printf 'PEERBBBB=\\t203.0.113.9:51820\\n' ;; esac\n"), 0o755)
	out = runWith(t, lmiceroot.CallerScript+vpnProbeScript, "PATH="+bin+":/usr/bin:/bin", "HOME="+home)
	if strings.Contains(out, "PRIVATE") || strings.Contains(out, "PEER") {
		t.Fatalf("a key was printed:\n%s", out)
	}
	if p := parseVPNProbe(out); p.PeerAt["vpn0"] != "203.0.113.9:51820" || p.Server["vpn0"] != "beta key" {
		t.Fatalf("%+v\n%s", p, out)
	}
}

// A namespaced VPN is read without root through /proc/PID/net of a unit
// joined to it: its routes, its links' received bytes, its units and the
// port its NAT-PMP unit logged; every name is discovered.
func TestTheVPNProbeReadsANamespaceWithoutRoot(t *testing.T) {
	needsPOSIXShell(t)
	if os.Geteuid() == 0 {
		t.Skip("needs an account that is not root")
	}
	bin, asked := standInBin(t, "wg", "nft", "find", "curl")
	os.WriteFile(filepath.Join(bin, "ip"), []byte(`#!/bin/sh
case "$*" in
"netns list") echo "tun1 (id: 3)" ;;
"link show tailscale0") exit 1 ;;
esac
`), 0o755)
	os.WriteFile(filepath.Join(bin, "systemctl"), []byte(`#!/bin/sh
case "$1" in
show) printf '%s\n' 'MainPID=41' 'NetworkNamespacePath=/run/netns/tun1' 'Id=client-tun1.service' '' 'MainPID=42' 'NetworkNamespacePath=/run/netns/tun1' 'Id=tun1-natpmp.service' '' 'MainPID=7' 'NetworkNamespacePath=' 'Id=sshd.service' ;;
esac
`), 0o755)
	now := time.Now().Unix()
	os.WriteFile(filepath.Join(bin, "journalctl"), []byte(fmt.Sprintf(`#!/bin/sh
[ "$2" = tun1-natpmp.service ] || exit 1
printf '%%s\n' '%d.000001 box1 tun1-natpmp[42]: Mapped public port 40000 protocol TCP to local port 0 lifetime 60' '%d.000001 box1 tun1-natpmp[42]: listen port 40001' '%d.000001 box1 tun1-natpmp[42]: natpmpc failed; trying again'
`, now-7200, now-3600, now-600)), 0o755)
	proc := t.TempDir()
	net := filepath.Join(proc, "41", "net")
	os.MkdirAll(net, 0o755)
	os.WriteFile(filepath.Join(net, "route"), []byte("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\nwgt\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\nveth-n\t00C8C80A\t00000000\t0001\t0\t0\t0\tFCFFFFFF\t0\t0\t0\n"), 0o644)
	os.WriteFile(filepath.Join(net, "ipv6_route"), []byte(
		"00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000400 00000001 00000000 00000001      wgt\n"+
			"fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001   veth-n\n"+
			"fe800000000000003855f9fffebb26d6 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000002 00000000 80200001   veth-n\n"+
			"ff000000000000000000000000000000 08 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000003 00000000 00000001      wgt\n"), 0o644)
	os.WriteFile(filepath.Join(net, "dev"), []byte("Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo:   17100      82    0    0    0     0          0         0    17100      82    0    0    0     0       0          0\nveth-n: 1862943    8954    0    0    0     0          0         0  2000000    9000    0    0    0     0       0          0\n   wgt: 4461992   41461    0    0    0     0          0         0  1000000   20000    0    0    0     0       0          0\n"), 0o644)
	// No snapshot here: nothing of this machine's own is read.
	script := lmiceroot.SnapshotReadOnly + strings.ReplaceAll(lmiceroot.CallerScript, testSnapshotDir, t.TempDir()) + vpnProbeScript
	out := runWith(t, script, "PATH="+bin+":/usr/bin:/bin", "LMICE_VPN_PROC="+proc)
	if b, _ := os.ReadFile(asked); len(b) > 0 && !strings.HasPrefix(string(b), "-n true\n") {
		t.Fatalf("asked: %s\n%s", b, out)
	}
	p := parseVPNProbe(out)
	ns := p.NS["tun1"]
	if strings.Join(p.NSOrder, ",") != "tun1" || ns == nil || !ns.Read || strings.Join(ns.Units, ",") != "client-tun1.service,tun1-natpmp.service" ||
		ns.NatPMP != "tun1-natpmp.service" || ns.Port != "40001" || ns.PortAge < 3600 || ns.FailedAge < 600 || ns.FailedAge > 660 || ns.RX["wgt"] != 4461992 {
		t.Fatalf("%+v\n%s", ns, out)
	}
	var routes []string
	for _, r := range ns.Routes {
		routes = append(routes, r.String())
	}
	if strings.Join(routes, "; ") != "default dev wgt; 10.200.200.0/30 dev veth-n; ::/0 dev wgt; fe80::/64 dev veth-n" {
		t.Fatalf("%q\n%s", routes, out)
	}
}

// actors.sh takes a root-only script's acts from a fresh snapshot (the
// probe's own run of it as root) instead of reading it through sudo, only
// for the units that name that script, each act once.
func TestActorsTakeARootOnlyScriptFromTheSnapshot(t *testing.T) {
	needsPOSIXShell(t)
	if os.Geteuid() == 0 {
		t.Skip("needs an account that is not root")
	}
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"etc/systemd/system/vpn-watch.service": "[Service]\nExecStart=/etc/wireguard/watch.sh\n",
		"etc/systemd/system/other.service":     "[Service]\nExecStart=/usr/local/bin/other.sh\n",
		"usr/local/bin/other.sh":               "#!/bin/sh\nsystemctl restart nginx\n",
		"etc/wireguard/watch.sh":               "#!/bin/sh\nsystemctl restart wg-quick@vpn0\n",
	})
	locked := filepath.Join(root, "etc/wireguard/watch.sh")
	os.Chmod(locked, 0o000)
	t.Cleanup(func() { os.Chmod(locked, 0o600) })
	snap := freshSnapshot(t, map[string]string{"actors": "runs\tacts\tvpn-watch.service\tsystem\trestart\twg-quick@vpn0\t/etc/wireguard/watch.sh\n" +
		"runs\tacts\tsomething-else.service\tsystem\treboot\t-\t/etc/wireguard/watch.sh\n"})
	bin, asked := standInBin(t)
	out := runWith(t, actorsScript, "PATH="+bin+":/usr/bin:/bin", "ACTORS_ROOT="+root, "ACTORS_SNAP="+snap, "HOME="+t.TempDir())
	if b, _ := os.ReadFile(asked); len(b) > 0 {
		t.Fatalf("sudo asked: %s", b)
	}
	var got []string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Split(line, "\t"); len(f) == 7 && f[1] == "acts" {
			got = append(got, f[2]+" "+f[4]+" "+f[5]+" "+f[6])
		}
	}
	if want := "other.service restart nginx /usr/local/bin/other.sh,vpn-watch.service restart wg-quick@vpn0 /etc/wireguard/watch.sh"; strings.Join(got, ",") != want {
		t.Fatalf("got %v, want %s\n%s", got, want, out)
	}
	if !strings.Contains(out, "runs\tlogs_as\tvpn-watch.service\tsystem\t") || !strings.Contains(out, "watch.sh") {
		t.Fatalf("the unit's names: %s", out)
	}
}

// lmice power recover's report takes the firmware's power-loss value from a
// fresh snapshot and reads the kernel's journal as the account where it is
// in adm, asking sudo nothing; without adm the journal goes through sudo.
func TestTheRecoverReportReadsTheSnapshotAndTheJournalAsTheAccount(t *testing.T) {
	needsPOSIXShell(t)
	if os.Geteuid() == 0 {
		t.Skip("needs an account that is not root")
	}
	bin, asked := standInBin(t)
	os.WriteFile(filepath.Join(bin, "modinfo"), []byte("#!/bin/sh\nexit 1\n"), 0o755)
	os.WriteFile(filepath.Join(bin, "journalctl"), []byte("#!/bin/sh\necho \"journalctl as the account: $*\" >> "+filepath.Join(bin, "journal")+"\n"), 0o755)
	os.WriteFile(filepath.Join(bin, "systemctl"), []byte("#!/bin/sh\necho inactive\n"), 0o755)
	os.WriteFile(filepath.Join(bin, "ip"), []byte("#!/bin/sh\n"), 0o755)
	os.WriteFile(filepath.Join(bin, "id"), []byte("#!/bin/sh\ncase \"$1\" in -u) echo 1000 ;; -nG) echo \"$GROUPS_SAID\" ;; esac\n"), 0o755)
	fw := t.TempDir()
	attr := filepath.Join(fw, "thinklmi", "attributes", "After Power Loss")
	os.MkdirAll(attr, 0o755)
	os.WriteFile(filepath.Join(attr, "possible_values"), []byte("Power Off;Power On;Last State\n"), 0o644)
	os.WriteFile(filepath.Join(attr, "current_value"), []byte("not readable\n"), 0o000)
	snap := freshSnapshot(t, map[string]string{"power-loss": "attr " + attr + "\nvalue Power On\n"})
	script := strings.ReplaceAll(recoverProbeFor(false), testSnapshotDir, snap)
	out := runWith(t, script, "PATH="+bin+":/usr/bin:/bin", "LMICE_FIRMWARE_ATTRS="+fw, "GROUPS_SAID=user adm docker")
	if b, _ := os.ReadFile(asked); len(b) > 0 {
		t.Fatalf("sudo asked: %s", b)
	}
	p := parseRecoverProbe(out)
	if p.BiosValue != "Power On" || !p.Root {
		t.Fatalf("%+v\n%s", p, out)
	}
	if b, _ := os.ReadFile(filepath.Join(bin, "journal")); !strings.Contains(string(b), "-k --since") {
		t.Fatalf("the journal as the account: %q", b)
	}
	runWith(t, script, "PATH="+bin+":/usr/bin:/bin", "LMICE_FIRMWARE_ATTRS="+fw, "GROUPS_SAID=user")
	if b, _ := os.ReadFile(asked); !strings.Contains(string(b), "-n journalctl -q -k") {
		t.Fatalf("not in adm: the journal through sudo: %q", b)
	}
}

// The tweaks' presence look asks sudo nothing for a path this account can
// tell is not there, and one command (not three) for a path in a folder it
// may not look into.
func TestThePresenceLookAsksSudoOnceAPathAndNeverForWhatIsGone(t *testing.T) {
	needsPOSIXShell(t)
	if os.Geteuid() == 0 {
		t.Skip("needs an account that is not root")
	}
	dir := t.TempDir()
	closed := filepath.Join(dir, "closed")
	os.Mkdir(closed, 0o700)
	os.WriteFile(filepath.Join(closed, "x.conf"), []byte("x"), 0o600)
	os.Chmod(closed, 0o000)
	t.Cleanup(func() { os.Chmod(closed, 0o700) })
	gone, hidden := filepath.Join(dir, "apparmor.d", "nautilus"), filepath.Join(closed, "x.conf")
	bin, asked := standInBin(t)
	os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\necho \"$*\" | cut -c 1-40 >> "+asked+"\n[ \"$1\" = -n ] && shift\n[ \"$1\" = true ] && exit 0\nchmod 700 "+closed+"\n\"$@\"; r=$?\nchmod 000 "+closed+"\nexit $r\n"), 0o755)
	script := "lm_sudo=yes\n" + presenceScript([]Tweak{{Name: "t", Paths: []string{gone, hidden}}})
	out := runWith(t, script, "PATH="+bin+":/usr/bin:/bin")
	present := presence(out)
	if a := present["path\t"+gone]; a.yes || !a.checked {
		t.Errorf("gone: %+v\n%s", a, out)
	}
	if a := present["path\t"+hidden]; !a.yes || !a.file {
		t.Errorf("hidden: %+v\n%s", a, out)
	}
	b, _ := os.ReadFile(asked)
	if n := strings.Count(string(b), "\n"); n != 1 || !strings.HasPrefix(string(b), "-n sh -c kindof()") {
		t.Fatalf("sudo asked %d times: %q", n, b)
	}
}
