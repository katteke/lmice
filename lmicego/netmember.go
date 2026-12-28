package main

// lmice net member: a Mac member's own side of `lmice net join` (ADR 0073
// item 9), run there as root by the Linux lmice's join (netjoin.go),
// through sudo (with the Mac's login password from the vault, as `lmice
// vault sudo` gives it, or where sudo asks none). The rest of lmice net is
// the Linux lmice's (nethub.go, netjoin.go).
//
// A Mac has no wg-quick service: its tunnel is brought up by hand with
// `sudo wg-quick up`. Its key, its preshared key and its configuration are
// root's (root:wheel, 0600) in a folder only root opens (0700), wg-quick's
// own place on macOS, so no program of the signed-in user, an agent's
// included, reads a key. The key is made there by `wg genkey` writing
// straight into its file; only `wg pubkey`'s answer and sums leave. Every
// step prints name=value lines and never a key.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// netMacDir is where a Mac member's tunnel is: wg-quick's folder on macOS.
const netMacDir = "/usr/local/etc/wireguard"

// netUserDir is where an earlier lmice kept a Mac's tunnel, in the user's
// home: its files move into netMacDir as backups.
const netUserDir = ".config/linuxmice/wireguard"

const netMemberOptions = "Options: member key|stage|unstage|finish (a Mac's side of the Linux lmice's net join, run there as root through sudo); --interface NAME (lmice0); finish: --hub-key KEY --endpoint HOST:PORT --hub-ip IP --network CIDR --address CIDR [--staged]; stage reads the preshared key on standard input; -o json, -n, -y\n"

// netMember is one member's files and the programs its steps run (a test
// brings its own folder and stand-ins).
type netMember struct {
	dir, iface   string
	wg, ping     string
	runDir       string
	home         string // whose netUserDir moves in; "" for none
	pingInterval time.Duration
}

// netPeer is the hub as finish writes it into the member's file; nothing
// in it is secret.
type netPeer struct {
	hubKey, endpoint, hubIP, network, address string
}

// netValidKey: a WireGuard key, 32 bytes in base64.
func netValidKey(key string) bool {
	if len(key) != 44 || !strings.HasSuffix(key, "=") {
		return false
	}
	for _, r := range key[:43] {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '+' || r == '/') {
			return false
		}
	}
	return true
}

// netPskSum is the sum lmice net's MASK shows of a key: the first 16 hex
// digits of the SHA-256 of the key and a new line, as the hub's is.
func netPskSum(psk string) string {
	sum := sha256.Sum256([]byte(psk + "\n"))
	return hex.EncodeToString(sum[:])[:16]
}

func netCIDR(text string) bool {
	ip, network, err := net.ParseCIDR(text)
	if err != nil || ip.To4() == nil {
		return false
	}
	ones, _ := network.Mask.Size()
	return ones >= 8 && ones <= 30
}

// newNetPeer checks every part before any of it reaches a file.
func newNetPeer(hubKey, endpoint, hubIP, network, address string) (netPeer, error) {
	if !netValidKey(hubKey) {
		return netPeer{}, cli.UsageError("--hub-key is not a WireGuard public key")
	}
	i := strings.LastIndex(endpoint, ":")
	if i < 0 {
		return netPeer{}, cli.UsageError("--endpoint is HOST:PORT")
	}
	host, port := endpoint[:i], endpoint[i+1:]
	number, err := strconv.Atoi(port)
	if host == "" || len(host) > 253 || err != nil || number < 1 || number > 65535 || strings.Trim(port, "0123456789") != "" ||
		strings.Trim(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-[]:") != "" {
		return netPeer{}, cli.UsageError("--endpoint is HOST:PORT")
	}
	if ip := net.ParseIP(hubIP); ip == nil || ip.To4() == nil {
		return netPeer{}, cli.UsageError("--hub-ip is an IPv4 address")
	}
	if !netCIDR(network) || !netCIDR(address) {
		return netPeer{}, cli.UsageError("--network and --address are IPv4 addresses with a prefix (10.77.0.5/24)")
	}
	return netPeer{hubKey, endpoint, hubIP, network, address}, nil
}

// netValue is the value of the first `NAME = value` line (NAME in any
// case) of a WireGuard file.
func netValue(text, name string) string {
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok && strings.EqualFold(strings.TrimSpace(key), name) {
			if value = strings.TrimSpace(value); value != "" {
				return value
			}
		}
	}
	return ""
}

// cmdNet is `lmice net` in the command table (main.go): its help and how it runs.
var cmdNet = Command{
	Name:    "net",
	About:   "lmice's own network: plain WireGuard through a hub, the way in when Tailscale is down. Shows the hub, every member with its address, last handshake and traffic, and the Linux fleet devices that are not members yet; join -d D makes a Linux or macOS fleet device a member (its key made there, root's, never moved; one preshared key shared with the hub, made here and carried over SSH, never shown; a Mac's side is its own lmice net member as root, --sudo VAULT/NAME giving sudo its login password from the vault), add NAME --key KEY registers a key made elsewhere, add NAME --phone makes a phone a member (its keys shown once as a QR code in a terminal, kept nowhere), remove NAME revokes one (its lines kept, commented out), policy lets only the operators open SSH between members; ssh-allow NAME permits those operators to reach SSH on one Linux member through its UFW firewall. The hub is lmice.toml's [net]; the members are the hub's own WireGuard file",
	Details: "The hub (a server every device can reach) is named in lmice.toml's [net] (the fleet folder's net.toml before lmice config move), by a server of lmice's server list or an SSH alias with passwordless sudo there; the members are the hub's own WireGuard file. A Mac's key, preshared key and file are root's (root:wheel, 0600) in /usr/local/etc/wireguard (0700); nothing starts its tunnel at boot (sudo wg-quick up /usr/local/etc/wireguard/lmice0.conf), and a running one takes a new preshared key live. Each member shares a WireGuard preshared key with the hub, one per member, so recorded traffic stays closed to a future quantum computer that breaks Curve25519: join gives a member without one, or one whose key differs from the hub's, a new one (asked first): the member's side is staged first, then the hub's is set, then the member takes it, so a side that cannot be reached leaves both without the new key; running it again changes nothing. A key registered with add --key gets no preshared key; lmice net marks every member without one. conf NAME prints the member file a device of that name gets (no key in it), for lmice windows kit. On a Mac, lmice net member key|stage|unstage|finish is that Mac's side of join, run as root through sudo. When Tailscale is down: recovery.md, \"Tailscale is down\".",
	Example: "lmice net; lmice net join -d server2 -n; lmice net join -d mac --sudo personal/mac-login -y; lmice net add iphone --phone -y; lmice net add laptop-wsl --key KEY --address 10.77.0.4; lmice net remove old-laptop; lmice net policy -n; lmice net ssh-allow server2 -n",
	Changes: true,
	Data:    dataSettings,
	words:   true,
	options: netOptions,
	run:     runNet,
	Systems: []string{"mac"},
}

// netOptions are lmice net's own options on Linux, and on a Mac its member
// side's.
const netOptions = "Options: join [-d DEVICE] [--as NAME] [--sudo VAULT/NAME] (default: this device); add NAME --key KEY [--address A]; add NAME --phone (in a terminal); remove NAME; policy; conf NAME; -n, -y, -o json\n" + netMemberOptions

func runNet(opts cli.Options, out io.Writer) (err error) {
	rest := opts.Rest
	if len(rest) == 0 || rest[0] != "member" {
		if runtime.GOOS == "darwin" || platform.GoOnly() {
			return cli.UsageError("here lmice net has only member, a Mac's side of lmice net join; lmice net itself is the Linux lmice's (run it on the fleet's Linux controller)")
		}
		return netLinux(opts, out)
	}
	rest = rest[1:]
	if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
		return cli.UsageError("lmice net member key|stage|unstage|finish")
	}
	step := rest[0]
	flags := map[string]string{"--interface": "lmice0"}
	staged := false
	for i := 1; i < len(rest); i++ {
		switch arg := rest[i]; arg {
		case "--staged":
			staged = true
		case "--interface", "--hub-key", "--endpoint", "--hub-ip", "--network", "--address":
			if i+1 >= len(rest) {
				return cli.UsageError(arg + " needs a value")
			}
			i++
			flags[arg] = rest[i]
		default:
			return cli.UsageError(fmt.Sprintf("lmice net member: unexpected %q", arg))
		}
	}
	iface := flags["--interface"]
	if iface == "" || len(iface) > 15 || strings.Trim(iface, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") != "" {
		return cli.UsageError("--interface is a plain name (lmice0)")
	}
	var peer netPeer
	switch step {
	case "key", "stage", "unstage":
	case "finish":
		if peer, err = newNetPeer(flags["--hub-key"], flags["--endpoint"], flags["--hub-ip"], flags["--network"], flags["--address"]); err != nil {
			return err
		}
	default:
		return cli.UsageError(fmt.Sprintf("lmice net member %s: no such step (key, stage, unstage, finish)", step))
	}
	if runtime.GOOS != "darwin" {
		return cli.UsageError("lmice net member is a Mac's side of lmice net join; on Linux, join keeps the tunnel in /etc/wireguard")
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("lmice net member runs as root: lmice net join runs it through sudo")
	}
	m, err := netMemberOnThisMac(iface)
	if err != nil {
		return err
	}
	question := fmt.Sprintf("%s lmice's network on this Mac, in %s (root's)?", step, m.dir)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("net.member."+step, question, err) }()
	var said string
	switch step {
	case "key":
		said, err = m.key()
	case "stage":
		input, readErr := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if readErr != nil {
			return readErr
		}
		said, err = m.stage(string(input))
	case "unstage":
		said, err = m.unstage()
	case "finish":
		said, err = m.finish(peer, staged)
	}
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, lineValues(said))
	}
	_, err = io.WriteString(out, said)
	return err
}

// netMemberOnThisMac: netMacDir, Homebrew's wg, and the home of the user
// who ran sudo.
func netMemberOnThisMac(iface string) (*netMember, error) {
	m := &netMember{dir: netMacDir, iface: iface, ping: "/sbin/ping", runDir: "/var/run/wireguard", pingInterval: time.Second}
	for _, wg := range []string{"/opt/homebrew/bin/wg", "/usr/local/bin/wg"} {
		if info, err := os.Stat(wg); err == nil && info.Mode().IsRegular() {
			m.wg = wg
			break
		}
	}
	if m.wg == "" {
		return nil, fmt.Errorf("install wireguard-tools first (brew install wireguard-tools)")
	}
	if user := os.Getenv("SUDO_USER"); user != "" && user != "root" && cli.PlainName(user) {
		if info, err := os.Stat(filepath.Join("/Users", user)); err == nil && info.IsDir() {
			m.home = filepath.Join("/Users", user)
		}
	}
	return m, nil
}

func (m *netMember) file(suffix string) string { return filepath.Join(m.dir, m.iface+suffix) }

func (m *netMember) staged() string { return filepath.Join(m.dir, "."+m.iface+".psk.new") }

// folder makes the folder when missing, owned by this account (root on a
// Mac) and closed to every other.
func (m *netMember) folder() error {
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return err
	}
	info, err := os.Stat(m.dir)
	if err != nil {
		return err
	}
	if !ownedHere(info) {
		return fmt.Errorf("%s belongs to another account or others may write it; lmice leaves it alone", m.dir)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return os.Chmod(m.dir, 0o700)
	}
	return nil
}

// temporary is a new file in the folder, 0600 from its first byte.
func (m *netMember) temporary() (*os.File, error) {
	name := fmt.Sprintf(".%s.%d-%d", m.iface, os.Getpid(), time.Now().UnixNano())
	return os.OpenFile(filepath.Join(m.dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

// commit puts a finished temporary file in its place.
func commit(file *os.File, path string) error {
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(syncErr, closeErr); err != nil {
		os.Remove(file.Name())
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		os.Remove(file.Name())
		return err
	}
	return nil
}

func (m *netMember) secretFile(path string, text []byte) error {
	file, err := m.temporary()
	if err != nil {
		return err
	}
	if _, err := file.Write(text); err != nil {
		file.Close()
		os.Remove(file.Name())
		return err
	}
	return commit(file, path)
}

// keep copies path into the folder as PREFIXNAME.bak-DATE (0600) and says
// the copy's name.
func (m *netMember) keep(path, prefix string) (string, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	base := filepath.Join(m.dir, prefix+filepath.Base(path)+".bak-"+time.Now().Format("2006-01-02"))
	backup := base
	for n := 2; ; n++ {
		if _, err := os.Lstat(backup); errors.Is(err, fs.ErrNotExist) {
			break
		}
		backup = fmt.Sprintf("%s-%d", base, n)
	}
	if err := m.secretFile(backup, text); err != nil {
		return "", err
	}
	return filepath.Base(backup), nil
}

// moveUserFiles moves an earlier lmice's files in the user's home into the
// folder as user-NAME.bak-DATE: they held the private key where any program
// of that user could read it, so their key is not used again.
func (m *netMember) moveUserFiles() ([]string, error) {
	if m.home == "" {
		return nil, nil
	}
	var moved []string
	for _, suffix := range []string{".conf", ".key"} {
		path := filepath.Join(m.home, netUserDir, m.iface+suffix)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		name, err := m.keep(path, "user-")
		if err != nil {
			return moved, err
		}
		if err := os.Remove(path); err != nil {
			return moved, err
		}
		moved = append(moved, name)
	}
	return moved, nil
}

func (m *netMember) pubkey(key string) (string, error) {
	file, err := os.Open(key)
	if err != nil {
		return "", err
	}
	defer file.Close()
	command := exec.Command(m.wg, "pubkey")
	command.Stdin = file
	said, err := command.Output()
	public := strings.TrimSpace(string(said))
	if err != nil || !netValidKey(public) {
		return "", fmt.Errorf("wg pubkey gave no public key for %s", key)
	}
	return public, nil
}

// running is the utun interface behind the name and its public key, when
// the tunnel runs (wg-quick records the interface it took).
func (m *netMember) running() (string, string, bool) {
	name, err := os.ReadFile(filepath.Join(m.runDir, m.iface+".name"))
	if err != nil {
		return "", "", false
	}
	real := strings.TrimSpace(string(name))
	digits := strings.TrimPrefix(real, "utun")
	if digits == real || digits == "" || strings.Trim(digits, "0123456789") != "" {
		return "", "", false
	}
	said, err := exec.Command(m.wg, "show", real, "public-key").Output()
	public := strings.TrimSpace(string(said))
	if err != nil || !netValidKey(public) {
		return "", "", false
	}
	return real, public, true
}

// key makes the key once (wg genkey straight into its 0600 file), moves the
// user's old files in, and says public_key=, made=1 when the key was made
// now, running_key= when the tunnel runs, psk_sum= (MASK's sum of the
// file's preshared key, or none) and moved= (the backups the user's files
// became).
func (m *netMember) key() (string, error) {
	if err := m.folder(); err != nil {
		return "", err
	}
	moved, err := m.moveUserFiles()
	if err != nil {
		return "", err
	}
	var out strings.Builder
	out.WriteString("os=macos\n")
	key := m.file(".key")
	if info, err := os.Stat(key); err != nil || info.Size() == 0 {
		file, err := m.temporary()
		if err != nil {
			return "", err
		}
		command := exec.Command(m.wg, "genkey")
		command.Stdout = file
		if err := command.Run(); err != nil {
			file.Close()
			os.Remove(file.Name())
			return "", fmt.Errorf("wg genkey failed")
		}
		if err := commit(file, key); err != nil {
			return "", err
		}
		out.WriteString("made=1\n")
	}
	public, err := m.pubkey(key)
	if err != nil {
		return "", err
	}
	fmt.Fprintf(&out, "public_key=%s\n", public)
	if _, running, ok := m.running(); ok {
		fmt.Fprintf(&out, "running_key=%s\n", running)
	}
	sum := "none"
	if text, err := os.ReadFile(m.file(".conf")); err == nil {
		if psk := netValue(string(text), "PresharedKey"); psk != "" {
			sum = netPskSum(psk)
		}
	}
	fmt.Fprintf(&out, "psk_sum=%s\n", sum)
	if len(moved) > 0 {
		fmt.Fprintf(&out, "moved=%s\n", strings.Join(moved, ","))
	}
	return out.String(), nil
}

// stage puts the preshared key on its input's first line beside the
// tunnel as .IFACE.psk.new, not in use until finish.
func (m *netMember) stage(input string) (string, error) {
	psk, _, _ := strings.Cut(input, "\n")
	if psk = strings.TrimSpace(psk); !netValidKey(psk) {
		return "", fmt.Errorf("no preshared key on standard input")
	}
	if err := m.folder(); err != nil {
		return "", err
	}
	if err := m.secretFile(m.staged(), []byte(psk+"\n")); err != nil {
		return "", err
	}
	return "staged=1\n", nil
}

// unstage removes a staged key the hub did not take.
func (m *netMember) unstage() (string, error) {
	err := os.Remove(m.staged())
	if errors.Is(err, fs.ErrNotExist) {
		return "unstaged=0\n", nil
	}
	if err != nil {
		return "", err
	}
	return "unstaged=1\n", nil
}

// finish writes IFACE.conf (the old one kept as .bak-DATE when it differs)
// with the key and the staged preshared key (else the one the file had); a
// running tunnel takes a staged key live (live=1) and is tried against the
// hub. A stopped tunnel stays stopped.
func (m *netMember) finish(peer netPeer, staged bool) (string, error) {
	confPath := m.file(".conf")
	keyText, _ := os.ReadFile(m.file(".key"))
	key := strings.TrimSpace(string(keyText))
	if !netValidKey(key) {
		return "", fmt.Errorf("%s holds no key: run lmice net join again", m.file(".key"))
	}
	oldText, oldErr := os.ReadFile(confPath)
	old := string(oldText)
	psk := ""
	if staged {
		text, _ := os.ReadFile(m.staged())
		if psk = strings.TrimSpace(string(text)); !netValidKey(psk) {
			return "", fmt.Errorf("no staged preshared key")
		}
	} else if oldErr == nil {
		psk = netValue(old, "PresharedKey")
	}
	var text strings.Builder
	fmt.Fprintf(&text, "# LinuxMice's own network (lmice net, ADR 0073), root's: no other\n# account reads it. Brought up by hand: sudo wg-quick up %s\n[Interface]\nPrivateKey = %s\nAddress = %s\n\n# hub\n[Peer]\nPublicKey = %s\n", confPath, key, peer.address, peer.hubKey)
	if psk != "" {
		fmt.Fprintf(&text, "PresharedKey = %s\n", psk)
	}
	fmt.Fprintf(&text, "Endpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = 25\n", peer.endpoint, peer.network)
	var out strings.Builder
	if oldErr == nil && old != text.String() {
		kept, err := m.keep(confPath, "")
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&out, "kept=%s\n", kept)
	}
	if oldErr != nil || old != text.String() {
		if err := m.secretFile(confPath, []byte(text.String())); err != nil {
			return "", err
		}
	}
	real, _, running := m.running()
	if staged {
		if running {
			live := exec.Command(m.wg, "set", real, "peer", peer.hubKey, "preshared-key", m.staged()).Run() == nil
			if live {
				out.WriteString("live=1\n")
			} else {
				out.WriteString("live=0\n")
			}
		}
		if err := os.Remove(m.staged()); err != nil {
			return "", err
		}
		out.WriteString("psk_moved=1\n")
	}
	if !running {
		out.WriteString("tunnel=down\n")
		return out.String(), nil
	}
	out.WriteString("tunnel=up\n")
	hubIP := strings.Split(peer.hubIP, "/")[0]
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(m.pingInterval)
		}
		if exec.Command(m.ping, "-c", "1", "-t", "2", hubIP).Run() == nil {
			out.WriteString("reach=1\n")
			return out.String(), nil
		}
	}
	out.WriteString("reach=0\n")
	return out.String(), nil
}
