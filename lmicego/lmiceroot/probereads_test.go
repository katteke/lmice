//go:build !windows

package lmiceroot

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// noOwnTakes keeps a snapshot test from the snapshot's own reads, which
// read this machine; each of them has its own test below.
func noOwnTakes(t *testing.T) {
	old := snapshotTakes
	snapshotTakes = nil
	t.Cleanup(func() { snapshotTakes = old })
}

// standInWG puts a wg program lmice-root accepts in a folder of its own and
// makes it the only place programs are found.
func standInWG(t *testing.T) {
	t.Helper()
	bin := t.TempDir()
	os.WriteFile(filepath.Join(bin, "wg"), []byte("#!/bin/sh\necho 'the stand-in wg must not run' >&2\nexit 9\n"), 0o755)
	oldDirs, oldUID := programDirs, trustedUID
	programDirs, trustedUID = []string{bin}, uint32(os.Getuid())
	t.Cleanup(func() { programDirs, trustedUID = oldDirs, oldUID })
}

// The snapshot's WireGuard read says which configs carry lmice's hook and
// kill switch, each link's newest handshake, its endpoints and what it had
// received, and nothing of a key: not the config's private key, not a
// peer's public key.
func TestTheSnapshotTakesWireGuardWithoutAKey(t *testing.T) {
	oldDir, oldNet, oldRead := wireguardDir, sysClassNet, snapshotRead
	t.Cleanup(func() { wireguardDir, sysClassNet, snapshotRead = oldDir, oldNet, oldRead })
	wireguardDir, sysClassNet = t.TempDir(), t.TempDir()
	standInWG(t)
	os.WriteFile(filepath.Join(wireguardDir, "vpn0.conf"), []byte("[Interface]\nPrivateKey = SECRETKEYvpn0=\nPostUp = /etc/wireguard/lmice-vpn-beside.sh up %i --kill-switch\n"), 0o600)
	os.WriteFile(filepath.Join(wireguardDir, "lmice0.conf"), []byte("[Interface]\nPrivateKey = SECRETKEYlmice0=\nPostUp = /etc/wireguard/lmice-vpn-beside.sh up %i\n"), 0o600)
	os.WriteFile(filepath.Join(wireguardDir, "other.conf"), []byte("[Interface]\nPrivateKey = SECRETKEYother=\n"), 0o600)
	os.MkdirAll(filepath.Join(sysClassNet, "vpn0", "statistics"), 0o755)
	os.WriteFile(filepath.Join(sysClassNet, "vpn0", "statistics", "rx_bytes"), []byte("123456\n"), 0o644)
	var asked []string
	snapshotRead = func(_ context.Context, argv []string) ([]byte, error) {
		asked = append(asked, strings.Join(argv, " "))
		switch strings.Join(argv, " ") {
		case "wg show all latest-handshakes":
			return []byte("vpn0\tPEERPUBLICKEYa=\t1700000000\nvpn0\tPEERPUBLICKEYb=\t1700000100\nlmice0\tPEERPUBLICKEYc=\t0\n"), nil
		case "wg show all endpoints":
			return []byte("vpn0\tPEERPUBLICKEYa=\t198.51.100.7:51820\nvpn0\tPEERPUBLICKEYb=\t[2001:db8::1]:51820\nlmice0\tPEERPUBLICKEYc=\t(none)\n"), nil
		}
		return nil, errors.New("not a read of this test: " + strings.Join(argv, " "))
	}
	text, err := takeWireGuard(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := "conf lmice0 1 0\nconf other 0 0\nconf vpn0 1 1\nhandshake vpn0 1700000100\nrx vpn0 123456\nhandshake lmice0 0\nendpoint vpn0 198.51.100.7:51820\nendpoint vpn0 [2001:db8::1]:51820\n"
	if text != want {
		t.Fatalf("got\n%s\nwant\n%s", text, want)
	}
	if strings.Contains(text, "KEY") {
		t.Fatalf("a key left: %s", text)
	}
	snapshotRead = func(context.Context, []string) ([]byte, error) { return nil, errors.New("Operation not permitted") }
	if _, err := takeWireGuard(context.Background()); err == nil {
		t.Fatal("a wg that fails must not leave a file its readers trust")
	}
}

// The firmware's power-loss setting is read where powerrecover.go's probe
// looks, by the same names; none is no lines, not an error.
func TestTheSnapshotTakesThePowerLossSetting(t *testing.T) {
	old := firmwareAttributes
	t.Cleanup(func() { firmwareAttributes = old })
	firmwareAttributes = t.TempDir()
	if text, err := takePowerLoss(context.Background()); text != "" || err != nil {
		t.Fatalf("no firmware attributes: %q %v", text, err)
	}
	for _, a := range []string{"Boot Order", "After Power Loss"} {
		dir := filepath.Join(firmwareAttributes, "thinklmi", "attributes", a)
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(dir, "current_value"), []byte("Power On\n"), 0o600)
	}
	text, err := takePowerLoss(context.Background())
	if want := "attr " + filepath.Join(firmwareAttributes, "thinklmi", "attributes", "After Power Loss") + "\nvalue Power On\n"; text != want || err != nil {
		t.Fatalf("got %q %v, want %q", text, err, want)
	}
	for name, want := range map[string]bool{"AC Recovery": true, "Restore_on_AC_Power_Loss": true, "AcPwrRcvry": true, "BootOrder": false} {
		if PowerLossName(name) != want {
			t.Errorf("%s: %v", name, !want)
		}
	}
}

// The snapshot's acts are actors.sh's as root over the system's units, a
// root-only script's included, and only its acts lines: never a line of a
// script, never this account's own units.
func TestTheSnapshotTakesTheSystemUnitsActs(t *testing.T) {
	root := t.TempDir()
	old := actorsEnv
	actorsEnv = []string{"ACTORS_ROOT=" + root}
	t.Cleanup(func() { actorsEnv = old })
	write := func(name, body string) {
		p := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(body), 0o755)
	}
	write("etc/systemd/system/vpn-watch.service", "[Service]\nExecStart=/etc/wireguard/watch.sh\n")
	write("etc/wireguard/watch.sh", "#!/bin/sh\nTOKEN=secret-value\nsystemctl restart wg-quick@vpn0\n")
	write("home/.config/systemd/user/mine.service", "[Service]\nExecStart=/bin/sh -c 'systemctl --user restart other'\n")
	text, err := takeActors(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if text != "runs\tacts\tvpn-watch.service\tsystem\trestart\twg-quick@vpn0\t/etc/wireguard/watch.sh\n" {
		t.Fatalf("%q", text)
	}
}

// lmice-netns.service's read: each namespace other than the host's with the
// processes whose parent is elsewhere (a container's first process), its
// multipath TCP and listeners, read once a namespace inside it; a
// namespace whose sysctl is missing says absent.
func TestTheNetnsReadNamesEachContainersNamespace(t *testing.T) {
	oldProc, oldRead, oldDir := procDir, netnsRead, SnapshotDir
	t.Cleanup(func() { procDir, netnsRead, SnapshotDir = oldProc, oldRead, oldDir })
	procDir, SnapshotDir = t.TempDir(), t.TempDir()
	proc := func(pid, ppid int, ns, name string) {
		dir := filepath.Join(procDir, strconv.Itoa(pid))
		os.MkdirAll(filepath.Join(dir, "ns"), 0o755)
		os.Symlink("net:["+ns+"]", filepath.Join(dir, "ns", "net"))
		os.WriteFile(filepath.Join(dir, "stat"), []byte(fmt.Sprintf("%d (%s) S %d 1 1 0 -1\n", pid, name, ppid)), 0o644)
	}
	proc(1, 0, "4026531840", "systemd")
	proc(900, 1, "4026531840", "containerd-shim")
	proc(901, 900, "4026532001", "nginx: master (x)")
	proc(902, 901, "4026532001", "nginx: worker")
	proc(910, 900, "4026532002", "postgres")
	var asked []string
	netnsRead = func(_ context.Context, pid int, argv ...string) ([]byte, error) {
		asked = append(asked, fmt.Sprint(pid, " ", strings.Join(argv, " ")))
		switch {
		case pid == 901 && argv[0] == "sysctl":
			return []byte("1\n"), nil
		case pid == 901 && argv[0] == "ss":
			return []byte("LISTEN 0 4096 0.0.0.0:443 0.0.0.0:*\n"), nil
		case pid == 910 && argv[0] == "sysctl":
			return nil, errors.New("sysctl: cannot stat /proc/sys/net/mptcp/enabled")
		}
		return nil, nil
	}
	var out bytes.Buffer
	if err := runNetns(&call{ctx: context.Background(), stdout: &out}, nil); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(SnapshotDir, NetnsFile))
	got := string(raw)
	first, rest, _ := strings.Cut(got, "\n")
	if !strings.HasPrefix(first, "taken ") || rest != "pid 901 4026532001\nmptcp 4026532001 1\nlistener 4026532001 0.0.0.0:443\npid 910 4026532002\nmptcp 4026532002 absent\n" {
		t.Fatalf("%q", got)
	}
	if strings.Join(asked, ",") != "901 sysctl -n net.mptcp.enabled,901 ss -H -Mln,910 sysctl -n net.mptcp.enabled,910 ss -H -Mln" {
		t.Fatalf("read in each namespace once: %v", asked)
	}
	if err := runNetns(&call{ctx: context.Background(), stdout: &out}, []string{"--pid", "1"}); err == nil {
		t.Fatal("netns takes no input")
	}
}

// Every read of the snapshot's own lands in its file whole; one that fails
// is removed (its callers fall back to sudo -n) and said.
func TestTheSnapshotsOwnReadsLandOrGo(t *testing.T) {
	oldDir, oldTakes, oldRead, oldEnergy := SnapshotDir, snapshotTakes, snapshotRead, RAPLEnergy
	t.Cleanup(func() { SnapshotDir, snapshotTakes, snapshotRead, RAPLEnergy = oldDir, oldTakes, oldRead, oldEnergy })
	SnapshotDir = t.TempDir()
	RAPLEnergy = filepath.Join(t.TempDir(), "none")
	snapshotRead = func(_ context.Context, argv []string) ([]byte, error) { return []byte("x\n"), nil }
	os.WriteFile(filepath.Join(SnapshotDir, "b"), []byte("old"), 0o640)
	snapshotTakes = []struct {
		file string
		read func(context.Context) (string, error)
	}{
		{"a", func(context.Context) (string, error) { return "conf vpn0 1 1\n", nil }},
		{"b", func(context.Context) (string, error) { return "", errors.New("wg: Operation not permitted") }},
	}
	var out bytes.Buffer
	if err := runSnapshot(&call{ctx: context.Background(), stdout: &out}, nil); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(filepath.Join(SnapshotDir, "a")); string(raw) != "conf vpn0 1 1\n" {
		t.Fatalf("a: %q", raw)
	}
	if _, err := os.Stat(filepath.Join(SnapshotDir, "b")); err == nil || !strings.Contains(out.String(), "not taken: b: wg: Operation not permitted") {
		t.Fatalf("b stays: %v %s", err, out.String())
	}
}

// lmice harden's read (HardenProbe, after the read-only caller) takes each
// container's multipath TCP and listeners from lmice-netns.service's fresh
// read and asks sudo nothing; a container that read lacks goes through sudo
// -n nsenter, as before; one on the host's network asks nothing.
func TestHardenReadsTheContainersFromTheNetnsRead(t *testing.T) {
	if os.Geteuid() == 0 || Installed() {
		t.Skip("needs an account without lmice-root")
	}
	probe := HardenProbe
	snap, bin := t.TempDir(), t.TempDir()
	asked := filepath.Join(bin, "asked")
	os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\necho \"$*\" >> "+asked+"\nexit 1\n"), 0o755)
	os.WriteFile(filepath.Join(bin, "nsenter"), []byte("#!/bin/sh\necho \"nsenter as the account: $*\" >> "+asked+"\nexit 1\n"), 0o755)
	os.WriteFile(filepath.Join(bin, "nft"), []byte("#!/bin/sh\nexit 1\n"), 0o755)
	os.WriteFile(filepath.Join(bin, "docker"), []byte(`#!/bin/sh
case "$*" in
"ps -q") printf 'c1\nc2\nc3\n' ;;
"inspect -f {{.State.Pid}} c1") echo 901 ;;
"inspect -f {{.Name}} c1") echo /web ;;
"inspect -f {{.State.Pid}} c2") echo 977 ;;
"inspect -f {{.Name}} c2") echo /new ;;
"inspect -f {{.State.Pid}} c3") echo 1500 ;;
"inspect -f {{.Name}} c3") echo /monitor ;;
"inspect -f {{.HostConfig.NetworkMode}} c3") echo host ;;
esac
`), 0o755)
	// The host's own setting, as this account reads it.
	os.WriteFile(filepath.Join(bin, "sysctl"), []byte("#!/bin/sh\necho 0\n"), 0o755)
	now := time.Now().Unix()
	os.WriteFile(filepath.Join(snap, "taken"), []byte(fmt.Sprint(now)), 0o640)
	os.WriteFile(filepath.Join(snap, "listeners-mptcp"), []byte("LISTEN 0 4096 0.0.0.0:8080 0.0.0.0:* users:((\"monitor\",pid=1500,fd=3))\n"), 0o640)
	os.WriteFile(filepath.Join(snap, "firewall-nft-ruleset"), []byte("table ip lmice_harden {\n\tcounter packets 4 bytes 9 drop\n}\n"), 0o640)
	os.WriteFile(filepath.Join(snap, NetnsFile), []byte(fmt.Sprintf("taken %d\npid 901 4026532001\nmptcp 4026532001 1\nlistener 4026532001 0.0.0.0:443\n", now)), 0o640)
	script := "lmr_reads=1\n" + strings.ReplaceAll(CallerScript, "/var/lib/lmice-probe", snap) + probe
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// A container on the host's network is the host's namespace: its
	// setting and listeners are the host's, read without nsenter.
	if !strings.Contains(string(out), "container=web|1\nlistener=0.0.0.0:443|container web\n") || !strings.Contains(string(out), "options=on\ndropped=4\n") || !strings.Contains(string(out), "container=monitor|0\nlistener=0.0.0.0:8080|container monitor\n") {
		t.Fatalf("%s", out)
	}
	// The container started since the read: through sudo -n, as before.
	if b, _ := os.ReadFile(asked); string(b) != "-n nsenter -t 977 -n sysctl -n net.mptcp.enabled\n-n nsenter -t 977 -n ss -H -Mln\n" {
		t.Fatalf("asked: %q\n%s", b, out)
	}
}

// cpu-watts, the counter over two seconds live, is never asked of sudo by a
// read-only caller with a fresh snapshot (lmice hardware's measured power
// is the snapshot's readings); a caller that may change still asks.
func TestCPUWattsAsksSudoNothingWithAFreshSnapshot(t *testing.T) {
	if os.Geteuid() == 0 || Installed() {
		t.Skip("needs an account without lmice-root")
	}
	snap, bin := t.TempDir(), t.TempDir()
	asked := filepath.Join(bin, "asked")
	os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\necho \"$*\" >> "+asked+"\nexit 1\n"), 0o755)
	os.WriteFile(filepath.Join(snap, "taken"), []byte(fmt.Sprint(time.Now().Unix())), 0o640)
	script := strings.ReplaceAll(CallerScript, "/var/lib/lmice-probe", snap)
	run := func(prefix string) (string, string) {
		os.Remove(asked)
		cmd := exec.Command("sh", "-c", prefix+script+"\nlmroot cpu-watts; echo \"exit=$?\"")
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
		out, _ := cmd.CombinedOutput()
		b, _ := os.ReadFile(asked)
		return string(out), string(b)
	}
	if out, b := run(SnapshotReadOnly); out != "exit=0\n" || b != "" {
		t.Fatalf("read-only, fresh: %q (sudo asked %q)", out, b)
	}
	if _, b := run(""); !strings.HasPrefix(b, "-n true\n") {
		t.Fatalf("a caller that may change: sudo asked %q", b)
	}
}
