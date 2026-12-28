package main

// lmice server join --psk USER@HOST, on lmice.exe: a preshared key
// (WireGuard's post-quantum layer) for the tunnel this Windows PC has
// already, one that joined before lmice server join made one. As with a
// join, the work is one step that Windows' own prompt (UAC) lets run as
// administrator, and no key leaves it: the preshared key goes to the
// server on SSH's standard input, and the result file holds no secret.
//
// Keeping the tunnel's own key. WireGuard for Windows seals a tunnel's
// file to Local System alone (DPAPI; the file's ACL lets an administrator
// only delete it), so an administrator cannot read the stored file. The
// running tunnel answers wg.exe showconf to an administrator, its private
// key included; the step reads it there, in memory, writes it into the new
// file and nowhere else. The new file is built as join builds one (its own
// key, the address the server lists for this PC, the hub's key, the
// Endpoint, AllowedIPs and keepalive the tunnel runs with), so a line added
// by hand in WireGuard's window (DNS, MTU) is not kept.
//
// Writing WireGuard's store. Its manager service seals a new NAME.conf in
// %ProgramFiles%\WireGuard\Data\Configurations to NAME.conf.dpapi and
// removes the plain file, but never over a NAME.conf.dpapi that is there
// (conf.MigrateUnencryptedConfigs calls Save(false)): the sealed file is
// renamed aside to NAME.conf.dpapi.lmice-old first, which the manager does
// not list, then the new file goes in. wireguard.exe /installtunnelservice
// with a file elsewhere is not a way: the service reads the file it was
// installed with at every start, and it refuses while the tunnel runs
// (manager/install.go; saved in fetchedwebpages/wireguard-windows/).
// Each of these writes, renames and removals is an op of a store step as
// Local System (serverjoinstore.go): replace, restore and drop-old below.
// The new file has MTU 1280 (serverJoinConf) as join's does.
//
// The order, so that the server holding a key this PC does not use cannot
// last past one restart of the tunnel:
//
//  1. The new file goes into the store while the tunnel runs on, on the
//     file it started with (a tunnel reads its file only when it starts).
//     A failure here puts the old file back: nothing changed anywhere.
//  2. The server takes the key (lmice server members psk NAME --stdin).
//     WireGuard on the server keeps the session it has until the next
//     rekey (two minutes at most), so SSH over the tunnel still answers.
//     A refusal puts the old file back: the tunnel never stopped.
//  3. The tunnel restarts on the new file, and a handshake shows both ends
//     have the same key; only then does the old file go.
//
// When the server took the key and the restart makes no handshake, both
// ends hold the same new key, so the cause is elsewhere (the UDP port, the
// network): the result says how to turn the tunnel on again, and how to
// go back to the state before on both ends. When the server's answer was
// not clear (SSH broke off), the step tries the new file; without a
// handshake it puts the old file back and tries that.
//
// A server whose admin account has sudo by password only (a fleet's head
// after runbook step 7) cannot take the key over a batch SSH connection:
// the key then goes on SSH's standard input into a file only that account
// reads, in memory (/dev/shm), and a window opens here in which the owner
// types the sudo password, where lmice server members psk NAME --stdin
// reads that file and removes it.

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// serverJoinPSKOld is the suffix of the tunnel's sealed file while it is
// kept aside.
const serverJoinPSKOld = ".lmice-old"

// serverJoinPSKStaged: the file on the server that holds the key between
// the batch SSH connection and the owner's window.
var serverJoinPSKStaged = regexp.MustCompile(`^/dev/shm/lmice-psk\.[A-Za-z0-9]{8}$`)

// The parts a test replaces, beside serverjoin.go's.
var (
	// serverJoinRestartService stops a Windows service, waits until it has
	// stopped, starts it and waits until it runs.
	serverJoinRestartService = func(name string) error {
		sc := func(args ...string) string {
			cmd := serverJoinProgram(windowsSystemProgram("sc.exe"), args...)
			out, _ := cmd.Output()
			return string(out)
		}
		sc("stop", name)
		for end := time.Now().Add(serverJoinWait); !strings.Contains(sc("query", name), "STOPPED"); time.Sleep(500 * time.Millisecond) {
			if time.Now().After(end) {
				return fmt.Errorf("%s did not stop in %s", name, serverJoinWait)
			}
		}
		sc("start", name)
		for end := time.Now().Add(serverJoinWait); ; time.Sleep(500 * time.Millisecond) {
			if _, running := serverJoinService(name); running {
				return nil
			}
			if time.Now().After(end) {
				return fmt.Errorf("%s did not start again in %s", name, serverJoinWait)
			}
		}
	}
	// serverJoinTunnelAddress is the IPv4 address of this PC's network
	// adapter of a tunnel (WireGuard for Windows names it after the
	// tunnel); "" when there is none.
	serverJoinTunnelAddress = func(iface string) string {
		i, err := net.InterfaceByName(iface)
		if err != nil {
			return ""
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
				return n.IP.String()
			}
		}
		return ""
	}
	// serverJoinSSHWindow runs ssh -t with remote in a window of its own,
	// where the owner types what the server asks (the sudo password), and
	// waits for it. remote holds checked words only, no key. The ssh is the
	// join's own (serverJoinSSHArgs: no config, the pinned host key), and
	// the PowerShell that opens its window runs by its fixed path, without a
	// profile, in the join's clean environment (serverJoinSSHEnv), which
	// the window's ssh gets from it.
	serverJoinSSHWindow = func(r serverJoinRequest, remote string, timeout time.Duration) error {
		if strings.ContainsAny(remote, "\r\n") {
			return errors.New("the window's command is more than one line")
		}
		program, err := serverJoinSSHProgram()
		if err != nil {
			return err
		}
		args, err := serverJoinSSHArgs(r)
		if err != nil {
			return err
		}
		line := windowsCommandLine(append(args, "-t", "--", r.Host, remote))
		script := "$ErrorActionPreference = 'Stop'\n" +
			"try {\n" +
			"  $p = Start-Process -FilePath $env:LMICE_JOIN_SSH -ArgumentList $env:LMICE_JOIN_ARGS -WorkingDirectory $env:LMICE_JOIN_DIR -PassThru\n" +
			"  $null = $p.Handle\n" +
			"  if ($p.WaitForExit([int]$env:LMICE_JOIN_WAIT)) { 'exit=' + $p.ExitCode } else { Stop-Process -Id $p.Id -Force; 'timeout' }\n" +
			"} catch { 'failed=' + $_.Exception.Message }\n"
		argv, stdin := windowsCommand(script)
		argv[0] = localPowerShell()
		cmd := exec.Command(argv[0], argv[1:]...)
		hideWindow(cmd)
		cmd.Env = append(serverJoinSSHEnv(), "LMICE_JOIN_SSH="+program, "LMICE_JOIN_ARGS="+line, "LMICE_JOIN_DIR="+filepath.Dir(r.known), "LMICE_JOIN_WAIT="+strconv.Itoa(int(timeout/time.Millisecond)))
		cmd.Dir = filepath.Dir(r.known)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.Output()
		if err != nil {
			return fmt.Errorf("the window did not open: %v", err)
		}
		said := lastNonEmpty(string(out))
		switch {
		case said == "timeout":
			return fmt.Errorf("the window was closed after %s without an answer", timeout)
		case strings.HasPrefix(said, "failed="):
			return fmt.Errorf("the window did not open: %s", strings.TrimPrefix(said, "failed="))
		case said != "exit=0":
			return fmt.Errorf("ssh in the window ended with %s", strings.TrimPrefix(said, "exit="))
		}
		return nil
	}
	// serverJoinWindowWait is how long the owner's window waits for the
	// sudo password.
	serverJoinWindowWait = 5 * time.Minute
	// serverJoinRevertAfter is the hub's way back (members psk
	// --revert-after): how long this PC has for its handshake with the new
	// key before the hub puts the one it had back.
	serverJoinRevertAfter = 5 * time.Minute
)

// serverJoinPSK is lmice server join --psk, the owner's side: it checks
// first, asks, and has the administrator's step do the rest.
func serverJoinPSK(opts cli.Options, r serverJoinRequest, out io.Writer) (err error) {
	service := serverJoinTunnelService(r.Private)
	there, running := serverJoinService(service)
	if !there {
		return fmt.Errorf("this PC has no tunnel %s (no service %s): lmice server join %s -y makes one, with a preshared key", r.Private, service, r.Target)
	}
	if !running {
		return fmt.Errorf("the tunnel %s is off (the service %s): WireGuard's window turns it on, then this again; the new file is written from the running tunnel", r.Private, service)
	}
	hub, me, err := serverJoinPSKMember(r)
	if err != nil {
		return err
	}
	help, _ := serverJoinSSH(r, serverJoinLmice+" help server", "", time.Minute)
	if !strings.Contains(help, "psk NAME --stdin") {
		return fmt.Errorf("%s: its lmice takes no preshared key from another device yet (lmice server members psk NAME --stdin): update lmice there first (a release with it), then this again", r.Target)
	}
	had := ""
	if me.PresharedKey != nil {
		had = map[bool]string{true: ", in place of the one it has", false: ", which has none yet"}[*me.PresharedKey]
	}
	how := fmt.Sprintf("%s takes the same key on SSH's standard input (lmice server members psk %s --stdin)", r.host(), r.Name)
	if hub.HandshakesUnread != "" {
		user, _, _ := strings.Cut(r.Target, "@")
		how = fmt.Sprintf("%s takes the same key in a window that opens here for your sudo password there (%s has sudo by password only): the key goes on SSH's standard input into a file only %s reads, in memory (/dev/shm), which lmice server members psk %s --stdin in that window reads and removes", r.host(), user, user, r.Name)
	}
	// The hub's way back: a lmice there that takes --revert-after puts the
	// key it had back by itself unless this PC's handshake with the new one
	// comes; an older one cannot, and the join warns.
	r.Revert = strings.Contains(help, "--revert-after")
	back := fmt.Sprintf(" %s arms its way back first: unless this PC's handshake with the new key comes within %s, it puts the key it had back by itself, and this PC goes back to its old file (the tunnel is then down for up to %s); after the handshake this PC tells it to keep the key (members psk %s --confirm).", r.host(), serverJoinRevertAfter, serverJoinRevertAfter, r.Name)
	if hub.HandshakesUnread != "" {
		back = fmt.Sprintf(" %s arms its way back first: unless this PC's handshake with the new key comes within %s, it puts the key it had back by itself, and this PC goes back to its old file (the tunnel is then down for up to %s); its timer sees the handshake and keeps the key, so no second sudo window.", r.host(), serverJoinRevertAfter, serverJoinRevertAfter)
	}
	if !r.Revert {
		back = fmt.Sprintf(" Warning: %s's lmice has no way back of its own yet (members psk --revert-after): when it takes the key and the new file makes no handshake, the tunnel stays down until it is fixed by hand at both ends, and with SSH closed to the internet only the provider's console reaches the server; updating lmice there first avoids that.", r.host())
		fmt.Fprintln(os.Stderr, strings.TrimSpace(back))
	}
	question := fmt.Sprintf("Give this PC's tunnel %s to %s (hub %s, this PC %s as %s) a preshared key, WireGuard's post-quantum layer%s? In one step as administrator (Windows asks first): the key is made here; the tunnel's file is written again in WireGuard for Windows' own store (DPAPI, Local System only) from the running tunnel, its own key kept, and %s's list, with the key in its [Peer], while the tunnel runs on as it was; %s; then the service %s restarts on the new file, and its handshake and SSH over the tunnel are checked; Windows Firewall's rule %s then blocks every inbound connection on the tunnel (set again, for the tunnel's interface as it is now). No key is shown. When %s takes no key, the old file is put back and the tunnel never stopped.%s", r.Private, r.host(), hub.Hub, me.Address, r.Name, had, r.host(), how, service, serverJoinBlockRule(r.Private), r.host(), back)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("server.join.psk", question, err) }()
	res, err := serverJoinAsAdministrator(r)
	if err != nil {
		return err
	}
	if res.Schema == "" {
		return fmt.Errorf("the administrator's step left no result: WireGuard's window shows the tunnel %s, and lmice server members on %s whether %s has a preshared key", r.Private, r.Target, r.Name)
	}
	if res.Handshake {
		serverJoinReach(r, &res)
	}
	// A tweak once the change is known to hold: the tunnel made its
	// handshake with the new key.
	if res.Stored && res.PresharedKey && res.Handshake {
		said := saveTweak(platform.DeviceName(""), Tweak{
			Name:  "wireguard-" + r.Private + "-psk",
			What:  fmt.Sprintf("A preshared key (WireGuard's post-quantum layer) in the [Peer] of the tunnel %s to %s, the same key in %s's [Peer] on the hub; the tunnel's file written again by lmice from the running tunnel and the hub's list, in WireGuard's own store (DPAPI, Local System only)", r.Private, r.host(), r.Name),
			Why:   "lmice server join --psk: the tunnel joined before lmice server join made a preshared key",
			Undo:  fmt.Sprintf("in WireGuard's window (as administrator), Edit %s and remove its PresharedKey line; on the server, sudo wg set %s peer %s preshared-key /dev/null and the PresharedKey line out of %s's [Peer] in /etc/wireguard/%s.conf", r.Private, r.Private, cmp.Or(res.PublicKey, "PCKEY"), r.Name, r.Private),
			Paths: []string{"C:/Program Files/WireGuard/Data/Configurations/" + r.Private + ".conf.dpapi"},
			Units: []string{service},
		}, "lmice server join --psk", false)
		res.Next = append(res.Next, "tweak wireguard-"+r.Private+"-psk: "+said)
	}
	if res.BlockedInbound {
		res.Next = append(res.Next, "tweak firewall-"+serverJoinBlockRule(r.Private)+": "+serverJoinBlockTweak(r.Private, "lmice server join --psk"))
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, res); err != nil {
			return err
		}
	} else {
		io.WriteString(out, textServerJoinPSK(res))
	}
	if len(res.Problems) > 0 {
		return cli.ErrFound
	}
	return nil
}

func textServerJoinPSK(r ServerJoinResult) string {
	var b strings.Builder
	yes := map[bool]string{true: "yes", false: "no"}
	fmt.Fprintf(&b, "%s on %s's %s: preshared key %s, stored in WireGuard %s, tunnel restarted %s, handshake %s, server reached %s, inbound on %s blocked %s\n", r.Name, r.Server, r.Private, yes[r.PresharedKey], yes[r.Stored], yes[r.Restarted], yes[r.Handshake], yes[r.Reached], r.Private, yes[r.BlockedInbound])
	if r.Restored {
		fmt.Fprintf(&b, "  the tunnel's old file was put back\n")
	}
	if r.Confirmed {
		fmt.Fprintf(&b, "  the hub keeps the key: told of the handshake, it stopped its way back\n")
	}
	for _, p := range r.Problems {
		fmt.Fprintf(&b, "  problem: %s\n", p)
	}
	for _, n := range r.Next {
		fmt.Fprintf(&b, "  next: %s\n", n)
	}
	return b.String()
}

// serverJoinPSKMember reads the server's members over SSH and finds this
// PC among them: the member named r.Name, whose address is the one this
// PC's tunnel adapter has (so the key goes to this PC's [Peer], never to
// another device's of that name).
func serverJoinPSKMember(r serverJoinRequest) (hub ServerMembersReport, me ServerMember, err error) {
	list, err := serverJoinSSH(r, serverJoinRemote("members", "--private", r.Private, "-o", "json"), "", time.Minute)
	if err != nil {
		return hub, me, fmt.Errorf("%s: its members were not read over SSH (%v): ssh %s must log in without a question (its key in ssh-agent, its host key known), and lmice must be at %s there", r.Target, err, r.Target, serverJoinLmice)
	}
	if json.Unmarshal([]byte(list), &hub) != nil || !serverJoinHubAddress(hub.Hub) {
		return ServerMembersReport{}, me, fmt.Errorf("%s: lmice server members gave no hub (%s): this PC's tunnel %s is to a server's own WireGuard network (lmice server setup --private %s)", r.Target, cleanText(firstLine(list)), r.Private, r.Private)
	}
	found := false
	for _, m := range hub.Members {
		if strings.EqualFold(m.Name, r.Name) {
			me, found = m, true
		}
	}
	if !found {
		return hub, me, fmt.Errorf("%s: %s is not a member there (lmice server members there lists them): lmice server join %s -y makes this PC one, or --name NAME names the member this PC joined as", r.Target, r.Name, r.Target)
	}
	if a, err := netip.ParseAddr(me.Address); err != nil || !a.Is4() {
		return hub, me, fmt.Errorf("%s: lmice server members gave no address for %s", r.Target, me.Name)
	}
	if got := serverJoinTunnelAddress(r.Private); got != me.Address {
		return hub, me, fmt.Errorf("%s: %s's address there is %s, and this PC's tunnel %s has %s: that member is another device; --name NAME names the member this PC joined as", r.Target, me.Name, me.Address, r.Private, cmp.Or(got, "no address"))
	}
	return hub, me, nil
}

// serverJoinHubAddress: the hub's address as members gives it, an IPv4
// address and prefix (10.78.0.1/24); the server's text is printed and
// dialled only when it is one.
func serverJoinHubAddress(hub string) bool {
	p, err := netip.ParsePrefix(hub)
	return err == nil && p.Addr().Is4()
}

// serverJoinRunningConf is what the step takes from the running tunnel
// (wg.exe showconf), each field checked.
type serverJoinRunningConf struct {
	private, peerKey, endpoint, allowed string
	keepalive                           int
}

// serverJoinRunning reads wg.exe showconf's text: the tunnel's own key and
// its one peer, the hub. No error quotes a line of it, as the text holds
// the tunnel's key.
func serverJoinRunning(text, hubKey string) (c serverJoinRunningConf, err error) {
	section, peers := "", 0
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		line = strings.TrimSpace(line)
		switch strings.ToLower(line) {
		case "[interface]":
			section = "interface"
			continue
		case "[peer]":
			section = "peer"
			peers++
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch {
		case section == "interface" && strings.EqualFold(key, "PrivateKey"):
			c.private = value
		case section == "peer" && strings.EqualFold(key, "PublicKey"):
			c.peerKey = value
		case section == "peer" && strings.EqualFold(key, "Endpoint"):
			c.endpoint = value
		case section == "peer" && strings.EqualFold(key, "AllowedIPs"):
			c.allowed = value
		case section == "peer" && strings.EqualFold(key, "PersistentKeepalive"):
			if c.keepalive, err = strconv.Atoi(value); err != nil || c.keepalive < 0 || c.keepalive > 600 {
				return c, errors.New("its PersistentKeepalive is not seconds")
			}
		}
	}
	switch {
	case !validWGKey(c.private):
		return c, errors.New("wg.exe showconf gave no key of its own")
	case peers != 1:
		return c, fmt.Errorf("it has %d peers, and a tunnel lmice server join made has one, the hub", peers)
	case !validWGKey(c.peerKey):
		return c, errors.New("its peer has no key")
	case validWGKey(hubKey) && c.peerKey != hubKey:
		return c, fmt.Errorf("its peer is not the hub (the server lists the hub's key as %s)", hubKey)
	}
	host, port, err := net.SplitHostPort(c.endpoint)
	n, perr := strconv.Atoi(port)
	if _, aerr := netip.ParseAddr(host); err != nil || perr != nil || n < 1 || n > 65535 || (aerr != nil && !serverEndpointHost.MatchString(host)) {
		return c, fmt.Errorf("its Endpoint %q is not a host and port", c.endpoint)
	}
	var nets []string
	for _, s := range strings.Split(c.allowed, ",") {
		pre, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil || !pre.Addr().Is4() {
			return c, fmt.Errorf("its AllowedIPs %q are not IPv4 networks", c.allowed)
		}
		nets = append(nets, pre.String())
	}
	c.allowed = strings.Join(nets, ", ")
	return c, nil
}

// serverJoinPSKAsAdmin is join --psk's administrator's step; the order of
// its parts is the file's comment.
func serverJoinPSKAsAdmin(r serverJoinRequest, res *ServerJoinResult) error {
	res.Mode = "psk"
	store := filepath.Join(serverJoinWireGuardDir(), "Data", "Configurations")
	conf := filepath.Join(store, r.Private+".conf")
	sealed := conf + ".dpapi"
	old := sealed + serverJoinPSKOld
	fresh := conf + ".lmice-new"
	service := serverJoinTunnelService(r.Private)
	switch {
	case !fileThere(sealed):
		return fmt.Errorf("WireGuard has no stored tunnel %s (no %s): lmice server join %s -y makes one, with a preshared key; nothing was changed", r.Private, sealed, r.Target)
	case fileThere(conf) || fileThere(old) || fileThere(fresh):
		return fmt.Errorf("%s holds a file of a step that did not finish (%s, %s or %s): nothing was changed; as administrator, remove it (a %s file is the tunnel's file from before that step: renamed back to %s, it is the tunnel as it was)", store, filepath.Base(conf), filepath.Base(old), filepath.Base(fresh), serverJoinPSKOld, filepath.Base(sealed))
	}
	if there, running := serverJoinService(service); !there || !running {
		return fmt.Errorf("the tunnel's service %s is not running: WireGuard's window turns %s on, then this again; nothing was changed", service, r.Private)
	}
	if err := serverJoinStoreAsSystem("", "ready"); err != nil {
		return err
	}
	hub, me, err := serverJoinPSKMember(r)
	if err != nil {
		return fmt.Errorf("%v; nothing was changed", err)
	}
	res.Hub, res.Address = hub.Hub, me.Address
	shown, err := serverJoinWG("", "showconf", r.Private)
	if err != nil {
		return fmt.Errorf("wg.exe showconf %s did not read the running tunnel (%v): nothing was changed", r.Private, err)
	}
	run, err := serverJoinRunning(shown, hub.PublicKey)
	shown = ""
	if err != nil {
		return fmt.Errorf("the running tunnel %s: %v: nothing was changed", r.Private, err)
	}
	public, err := serverJoinWG(run.private+"\n", "pubkey")
	public = strings.TrimSpace(public)
	if err != nil || !validWGKey(public) {
		return errors.New("wg.exe pubkey gave no public key: nothing was changed")
	}
	if validWGKey(me.PublicKey) && me.PublicKey != public {
		return fmt.Errorf("%s: %s's key there is not this PC's tunnel key (%s): nothing was changed; --name NAME names the member this PC joined as", r.Target, me.Name, public)
	}
	res.PublicKey, res.Endpoint = public, run.endpoint
	psk, err := serverJoinWG("", "genpsk")
	psk = strings.TrimSpace(psk)
	if err != nil || !validWGKey(psk) {
		return errors.New("wg.exe genpsk made no preshared key: nothing was changed")
	}
	peer := serverJoinHub{hubKey: run.peerKey, address: me.Address, hub: hub.Hub, endpoint: run.endpoint, allowed: run.allowed, keepalive: run.keepalive}
	// 1. The new file in the store, as Local System; the tunnel runs on, on
	// its old one.
	if err := serverJoinStoreAsSystem(serverJoinConf(run.private, psk, peer), "replace:"+r.Private); err != nil {
		return err
	}
	run.private = ""
	res.Stored = true
	// 2. The server.
	sudo := hub.HandshakesUnread != ""
	took, refused, said := serverJoinPSKHub(r, psk, sudo)
	psk = ""
	if refused {
		if err := serverJoinStoreAsSystem("", "restore:"+r.Private); err != nil {
			return fmt.Errorf("%s took no preshared key (%s), and the tunnel's old file %s did not go back (%v): the tunnel runs on as it was until it restarts; as administrator, rename %s to %s in %s before then", r.Target, said, old, err, filepath.Base(old), filepath.Base(sealed), store)
		}
		res.Stored, res.Restored = false, true
		return fmt.Errorf("%s took no preshared key (%s): the tunnel's file is back as it was, and the tunnel ran on throughout; nothing was changed", r.Target, said)
	}
	// 3. The tunnel on the new file.
	var restartErr error
	res.Restarted, res.Handshake, restartErr = serverJoinPSKApply(service, r.Private, run.peerKey, hub.Hub, serverJoinWait)
	if res.Handshake {
		res.PresharedKey = true
		if err := serverJoinStoreAsSystem("", "drop-old:"+r.Private); err != nil {
			res.Next = append(res.Next, fmt.Sprintf("the tunnel's old file %s is still there (%v): as administrator, remove it", old, err))
		}
		if r.Revert {
			serverJoinPSKConfirm(r, sudo, res)
		}
		return nil
	}
	why := "no handshake came in " + serverJoinWait.String()
	if restartErr != nil {
		why = restartErr.Error()
	}
	if took && !r.Revert {
		// A hub without a way back of its own: both ends hold the new key.
		res.PresharedKey = true
		res.Problems = append(res.Problems, serverJoinPSKStuck(r, res.PublicKey, store, why))
		return nil
	}
	// The new key makes no handshake, and the hub did not take it, may not
	// have (its answer was not clear), or took it with its way back armed:
	// the old file again. With the way back armed, the hub puts its old key
	// back by itself within serverJoinRevertAfter, so the handshake on the
	// old file is waited for that long.
	if err := serverJoinStoreAsSystem("", "restore:"+r.Private); err != nil {
		res.Problems = append(res.Problems, fmt.Sprintf("%s %s, the new file makes no handshake (%s), and the tunnel's old file did not go back (%v). %s", r.Target, serverJoinPSKTook(took, said), why, err, serverJoinPSKBack(r, res.PublicKey, store)))
		return nil
	}
	res.Stored, res.Restored = false, true
	wait := serverJoinWait
	if r.Revert {
		wait += serverJoinRevertAfter
	}
	if _, back, _ := serverJoinPSKApply(service, r.Private, run.peerKey, hub.Hub, wait); back {
		res.Handshake = true
		if took {
			return fmt.Errorf("%s took the preshared key, and the new file made no handshake (%s): its timer put the key it had back by itself, and the tunnel is back on its old file and makes its handshake; nothing was changed", r.Target, why)
		}
		return fmt.Errorf("%s did not take the preshared key (%s; the new file made no handshake): the tunnel is back on its old file and makes its handshake; nothing was changed", r.Target, said)
	}
	res.Problems = append(res.Problems, fmt.Sprintf("%s %s, and neither the new file nor the tunnel's old one makes a handshake (%s; waited %s on the old one). The tunnel is on its old file. %s", r.Target, serverJoinPSKTook(took, said), why, wait, serverJoinPSKBack(r, res.PublicKey, store)))
	return nil
}

// serverJoinPSKTook says what the hub did with the key, for a problem.
func serverJoinPSKTook(took bool, said string) string {
	if took {
		return "took the preshared key with its way back armed (it puts the key it had back by itself when no handshake comes)"
	}
	return "did not say whether it took the preshared key (" + said + ")"
}

// serverJoinPSKConfirm tells the hub the handshake with the new key came
// (members psk NAME --confirm), which stops its revert timer; the hub
// checks the handshake itself, and keeps the key when its timer runs
// after one anyway. A hub whose lmice has sudo by password only is not
// asked: that would be a second sudo window.
func serverJoinPSKConfirm(r serverJoinRequest, sudo bool, res *ServerJoinResult) {
	later := fmt.Sprintf("its revert timer sees this PC's handshake when it runs (%s after the change) and keeps the key", serverJoinRevertAfter)
	if sudo {
		res.Next = append(res.Next, r.host()+": "+later)
		return
	}
	why := ""
	for i := 0; i < 3; i++ {
		if i > 0 {
			time.Sleep(serverJoinWait / 10)
		}
		answer, err := serverJoinSSH(r, serverJoinRemote("members", "psk", r.Name, "--confirm", "--private", r.Private, "-y", "-o", "json"), "", time.Minute)
		st, ok := serverJoinPSKStatus(answer)
		if ok && (st.Status == "confirmed" || st.Status == "kept" || st.Status == "none") {
			res.Confirmed = true
			return
		}
		// The hub's timer ran first, saw no handshake and put the key it
		// had back: asking again changes nothing.
		if ok && st.Status == "reverted" {
			res.Problems = append(res.Problems, fmt.Sprintf("%s's revert timer ran before the confirmation and put the preshared key it had back, so this PC's new key no longer matches: lmice server join --psk %s -y again", r.host(), r.Target))
			return
		}
		why = cmp.Or(st.Error, lastNonEmpty(answer))
		if err != nil {
			why = err.Error()
		}
	}
	res.Next = append(res.Next, fmt.Sprintf("%s did not confirm the new key (%s): %s", r.host(), cleanText(cmp.Or(why, "no answer")), later))
}

// serverJoinPSKStore puts the new file in WireGuard's store in place of
// the tunnel's sealed one, which it keeps aside as old, and waits until
// WireGuard's manager service has sealed it. On a failure the plain file,
// which holds the tunnel's key, goes, and the old file comes back.
func serverJoinPSKStore(fresh, conf, sealed, old, text string) error {
	if err := os.WriteFile(fresh, []byte(text), 0o600); err != nil {
		os.Remove(fresh)
		return fmt.Errorf("%s: %v: nothing was changed", fresh, err)
	}
	if err := os.Rename(sealed, old); err != nil {
		os.Remove(fresh)
		return fmt.Errorf("%s could not be kept aside (%v): nothing was changed", sealed, err)
	}
	if err := os.Rename(fresh, conf); err != nil {
		os.Remove(fresh)
		if berr := os.Rename(old, sealed); berr != nil {
			return fmt.Errorf("%s: %v, and %s did not go back (%v): as administrator, rename %s to %s", conf, err, old, berr, filepath.Base(old), filepath.Base(sealed))
		}
		return fmt.Errorf("%s: %v: nothing was changed", conf, err)
	}
	for end := time.Now().Add(serverJoinWait); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if fileThere(sealed) && !fileThere(conf) {
			return nil
		}
	}
	os.Remove(conf)
	if err := os.Rename(old, sealed); err != nil {
		return fmt.Errorf("WireGuard's manager service did not seal the new file in %s, and %s did not go back (%v): as administrator, rename %s to %s before the tunnel restarts", serverJoinWait, old, err, filepath.Base(old), filepath.Base(sealed))
	}
	return fmt.Errorf("WireGuard's manager service did not seal the new file in %s (WireGuard's window starts it): the tunnel's file is back as it was; nothing was changed", serverJoinWait)
}

// serverJoinPSKHub gives the server the key: took when its lmice says so,
// refused when it surely changed nothing, neither when that is not known
// (SSH broke off). said is the server's answer in a line, never the key,
// its control characters taken out.
func serverJoinPSKHub(r serverJoinRequest, psk string, sudo bool) (took, refused bool, said string) {
	words := []string{"members", "psk", r.Name, "--stdin", "--private", r.Private}
	if r.Revert {
		words = append(words, "--revert-after", strconv.Itoa(int(serverJoinRevertAfter/time.Second))+"s")
	}
	words = append(words, "-y", "-o", "json")
	if !sudo {
		answer, err := serverJoinSSH(r, serverJoinRemote(words...), psk+"\n", 2*time.Minute)
		return serverJoinPSKAnswer(answer, err)
	}
	// sudo by password: the key into a file only the account reads, in
	// memory; the owner's window, where lmice reads it; its answer read
	// back. The key's file goes whatever happens: the staging command's
	// trap removes it when the staging itself fails, a sweeper it starts
	// removes it and the answer once the window can no longer use them,
	// and the window's own trap removes it when its shell ends (a closed
	// window included).
	keep := int((serverJoinWindowWait + 2*time.Minute) / time.Second)
	staged, err := serverJoinSSH(r, fmt.Sprintf(`umask 077; f=$(mktemp /dev/shm/lmice-psk.XXXXXXXX) || exit 1; trap 'rm -f "$f"' EXIT; cat >"$f" || exit 1; (sleep %d; rm -f "$f" "$f.out") >/dev/null 2>&1 </dev/null & trap - EXIT; echo "lmice-staged=$f"`, keep), psk+"\n", time.Minute)
	path := ""
	for _, line := range strings.Split(strings.ReplaceAll(staged, "\r", ""), "\n") {
		if p, ok := strings.CutPrefix(strings.TrimSpace(line), "lmice-staged="); ok && serverJoinPSKStaged.MatchString(p) {
			path = p
		}
	}
	if err != nil || path == "" {
		return false, true, cleanText(fmt.Sprintf("the key did not reach a file there (%v %s)", err, firstLine(staged)))
	}
	werr := serverJoinSSHWindow(r, "trap 'rm -f "+path+"' EXIT HUP INT TERM; umask 077; sudo -v && "+serverJoinRemote(words...)+" <"+path+" >"+path+".out 2>&1", serverJoinWindowWait)
	// The answer file is there once the window's shell got past sudo -v.
	answer, err := serverJoinSSH(r, "if [ -e "+path+".out ]; then echo lmice-ran; cat "+path+".out; fi; rm -f "+path+" "+path+".out", "", time.Minute)
	if err == nil && strings.TrimSpace(answer) == "" {
		why := "sudo took no password, or the window was closed"
		if werr != nil {
			why = werr.Error()
		}
		return false, true, cleanText("its lmice did not run in the window: " + why)
	}
	if err == nil && werr != nil {
		err = werr
	}
	return serverJoinPSKAnswer(strings.TrimPrefix(strings.TrimSpace(answer), "lmice-ran"), err)
}

// serverJoinPSKStatus reads the hub's JSON answer (ServerPSKStatus), or
// lmice's error document ({"error": {code, message}}), from the first
// brace on: ok when it is either.
func serverJoinPSKStatus(answer string) (st ServerPSKStatus, ok bool) {
	i := strings.Index(answer, "{")
	if i < 0 {
		return st, false
	}
	var doc struct {
		ServerPSKStatus
		Error json.RawMessage `json:"error"`
	}
	if json.NewDecoder(strings.NewReader(answer[i:])).Decode(&doc) != nil {
		return st, false
	}
	st = doc.ServerPSKStatus
	var e struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	switch {
	case len(doc.Error) == 0:
	case json.Unmarshal(doc.Error, &st.Error) == nil:
	case json.Unmarshal(doc.Error, &e) == nil:
		// lmice's own error: a usage error or no approval changed nothing.
		st.Error = e.Message
		if st.Status == "" && (e.Code == "usage" || e.Code == "needs-approval") {
			st.Status = "refused"
		}
	}
	st.Error = cleanText(st.Error)
	return st, true
}

// serverJoinPSKAnswer reads members psk --stdin's answer by its status,
// never its words: set is taken (and, from a hub's lmice older than the
// status, preshared_key true), refused changed nothing; anything else
// (SSH broke off, a change stopped partway, an older hub's failure) is not
// known.
func serverJoinPSKAnswer(answer string, err error) (took, refused bool, said string) {
	st, ok := serverJoinPSKStatus(answer)
	switch {
	case ok && (st.Status == "set" || st.Status == "" && st.PresharedKey && st.Error == ""):
		return true, false, "taken"
	case ok && st.Status == "refused":
		return false, true, cmp.Or(st.Error, "refused")
	}
	said = lastNonEmpty(answer)
	if ok && st.Error != "" {
		said = st.Error
	}
	if err != nil {
		said = err.Error()
	}
	return false, false, cleanText(cmp.Or(said, "no answer"))
}

// serverJoinPSKApply restarts the tunnel on its stored file and waits for
// a handshake with the hub; traffic to the hub's SSH makes one.
func serverJoinPSKApply(service, iface, hubKey, hub string, wait time.Duration) (restarted, handshake bool, err error) {
	if err := serverJoinRestartService(service); err != nil {
		return false, false, err
	}
	hubIP, _, _ := strings.Cut(hub, "/")
	for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(time.Second) {
		if hubIP != "" {
			serverJoinDial(net.JoinHostPort(hubIP, "22"))
		}
		hs, _ := serverJoinWG("", "show", iface, "latest-handshakes")
		for _, line := range strings.Split(hs, "\n") {
			if f := strings.Fields(line); len(f) == 2 && f[0] == hubKey && f[1] != "0" {
				return true, true, nil
			}
		}
	}
	return true, false, nil
}

// serverJoinPSKStuck is the way back when the server took the key and the
// tunnel makes no handshake on the new file.
func serverJoinPSKStuck(r serverJoinRequest, public, store, why string) string {
	service := serverJoinTunnelService(r.Private)
	return fmt.Sprintf("%s took the new preshared key for %s, and this PC's stored tunnel %s has the same one, but %s: the tunnel is down until it makes a handshake. To turn it on: Deactivate and Activate %s in WireGuard's window, or as administrator sc.exe stop %s, then sc.exe start %s; the server's WireGuard UDP port must be open. %s", r.Target, r.Name, r.Private, why, r.Private, service, service, serverJoinPSKBack(r, public, store))
}

// serverJoinPSKBack says how to go back to the state before on both ends.
func serverJoinPSKBack(r serverJoinRequest, public, store string) string {
	old := r.Private + ".conf.dpapi" + serverJoinPSKOld
	return fmt.Sprintf("To go back to the state before: on %s as root (its provider's console, when the tunnel was the only way in), put back the newest /etc/wireguard/%s.conf.bak-DATE that members psk kept, then systemctl restart wg-quick@%s (or, for a member that had no preshared key, wg set %s peer %s preshared-key /dev/null and the PresharedKey line out of %s's [Peer]); here, as administrator, in %s, when %s is there: delete %s.conf.dpapi and rename %s to %s.conf.dpapi; then Deactivate and Activate the tunnel in WireGuard's window.", r.host(), r.Private, r.Private, r.Private, cmp.Or(public, "PCKEY"), r.Name, store, old, r.Private, old, r.Private)
}
