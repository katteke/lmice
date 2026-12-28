package main

// lmice server join USER@HOST, on lmice.exe: this Windows PC joins a
// server's own WireGuard network (lmice server setup --private lmice0) as
// an admin member, its tunnel set up by lmice in one step that Windows'
// own prompt (UAC) lets run as administrator.
//
// What is secret stays where only an administrator reaches it: the PC's
// private key is made by wg.exe in that step and goes straight into
// WireGuard for Windows' own store (%ProgramFiles%\WireGuard\Data\
// Configurations, which its manager service encrypts with DPAPI and opens
// to Local System alone, so that file is written there by a store step as
// Local System: serverjoinstore.go); the preshared key (WireGuard's post-quantum
// layer) is made there too and goes to the server on SSH's standard input
// (lmice server members psk NAME --stdin), shown nowhere. Only the public
// key, the address and sums leave the step, in a result file that holds
// no secret. The server's answers are data: the tunnel's lines are built
// from its checked fields (a key, an address, a host and port, networks),
// never copied from its text.
//
// By hand, the same is: WireGuard's Add empty tunnel, lmice server
// members add NAME --key KEY --admin on the server, the lines pasted, and
// lmice server members psk NAME in the owner's own terminal
// (docs/fleet/company-fleet.md, step 6).

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/probe"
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

const serverJoinUsage = "lmice server join USER@HOST [--identity FILE] [--name NAME] [--endpoint HOST] [--private lmice0] -n|-y (on a Windows PC, with WireGuard for Windows: lmice setup install WireGuard.WireGuard -y) | lmice server join --psk USER@HOST [--identity FILE] [--name NAME] [--private lmice0] -n|-y (a preshared key for the tunnel this PC has already)"

// serverJoinLmice is lmice on the server, as its install line puts it.
const serverJoinLmice = "~/.local/bin/lmice"

// serverJoinUser: an account name on the server.
var serverJoinUser = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// serverJoinRequest is what the administrator's step is asked to do;
// nothing in it is secret.
type serverJoinRequest struct {
	Target   string `json:"target"`
	Identity string `json:"identity,omitempty"`
	Name     string `json:"name"`
	Endpoint string `json:"endpoint,omitempty"`
	Private  string `json:"private"`
	// PSK: give the tunnel this PC has already a preshared key
	// (serverjoinpsk.go), in place of making a new tunnel.
	PSK bool `json:"psk,omitempty"`
	// What every ssh of the join reaches (serverjoinssh.go), resolved in
	// the owner's own step: the server's name, port and account (ssh -G),
	// its pinned host keys ("TYPE BASE64") and the key files to log in
	// with.
	Host       string   `json:"host,omitempty"`
	Port       int      `json:"port,omitempty"`
	User       string   `json:"user,omitempty"`
	HostKeys   []string `json:"host_keys,omitempty"`
	Identities []string `json:"identities,omitempty"`
	// Revert: the hub's lmice takes members psk --revert-after
	// (serverjoinpsk.go).
	Revert bool `json:"revert,omitempty"`
	// known is the known_hosts file this step's ssh reads, written by the
	// step itself.
	known string
}

// ServerJoinResult is what the administrator's step did; nothing in it is
// secret.
type ServerJoinResult struct {
	Schema       string   `json:"schema_version"`
	Name         string   `json:"name"`
	Server       string   `json:"server"`
	Private      string   `json:"private"`
	PublicKey    string   `json:"public_key,omitempty"`
	Address      string   `json:"address,omitempty"`
	Hub          string   `json:"hub,omitempty"`
	Endpoint     string   `json:"endpoint,omitempty"`
	Added        bool     `json:"added"`
	PresharedKey bool     `json:"preshared_key"`
	Stored       bool     `json:"stored"`
	Service      string   `json:"service,omitempty"`
	Handshake    bool     `json:"handshake"`
	Reached      bool     `json:"reached"`
	Problems     []string `json:"problems,omitempty"`
	Next         []string `json:"next,omitempty"`
	// Mode: psk for join --psk (serverjoinpsk.go); Restarted: its tunnel
	// was restarted on the new file; Restored: the tunnel's old file was
	// put back.
	Mode      string `json:"mode,omitempty"`
	Restarted bool   `json:"restarted,omitempty"`
	Restored  bool   `json:"restored,omitempty"`
	// Confirmed: the hub was told the handshake came (members psk
	// --confirm), which stopped its way back.
	Confirmed bool `json:"confirmed,omitempty"`
	// BlockedInbound: Windows Firewall's rule lmice-block-in-IFACE blocks
	// every inbound connection on the tunnel's interface
	// (serverjoinfirewall.go).
	BlockedInbound bool `json:"blocked_inbound"`
}

// The parts a test replaces: SSH to the server, the programs of WireGuard
// for Windows, the administrator's step, Windows' services and the dial
// that checks the tunnel.
var (
	// serverJoinSSH runs remote on the server with stdin, without a
	// terminal, with the join's own options alone (serverJoinSSHArgs).
	serverJoinSSH = func(r serverJoinRequest, remote, stdin string, timeout time.Duration) (string, error) {
		program, err := serverJoinSSHProgram()
		if err != nil {
			return "", err
		}
		args, err := serverJoinSSHArgs(r)
		if err != nil {
			return "", err
		}
		cmd := exec.Command(program, append(args, "-T", "--", r.Host, remote)...)
		hideWindow(cmd)
		cmd.Env, cmd.Dir = serverJoinSSHEnv(), filepath.Dir(r.known)
		cmd.Stdin = strings.NewReader(stdin)
		var stdout, stderr strings.Builder
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		done := make(chan error, 1)
		if err := cmd.Start(); err != nil {
			return "", err
		}
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				return stdout.String(), fmt.Errorf("%v: %s", err, cleanText(lastNonEmpty(stderr.String(), stdout.String())))
			}
			return stdout.String(), nil
		case <-time.After(timeout):
			cmd.Process.Kill()
			return stdout.String(), fmt.Errorf("no answer in %s", timeout)
		}
	}
	// serverJoinWireGuardDir is WireGuard for Windows' folder in Program
	// Files, as Windows names that folder (windowsFolder), never from
	// %ProgramFiles%: the administrator's step runs wg.exe from it.
	serverJoinWireGuardDir = func() string {
		return filepath.Join(windowsFolder("ProgramFiles"), "WireGuard")
	}
	// serverJoinWG runs wg.exe with stdin and gives its output.
	serverJoinWG = func(stdin string, args ...string) (string, error) {
		cmd := serverJoinProgram(filepath.Join(serverJoinWireGuardDir(), "wg.exe"), args...)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.Output()
		return string(out), err
	}
	// serverJoinWireGuard runs wireguard.exe (/installtunnelservice).
	serverJoinWireGuard = func(args ...string) (string, error) {
		cmd := serverJoinProgram(filepath.Join(serverJoinWireGuardDir(), "wireguard.exe"), args...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	// serverJoinService says whether a Windows service is there and running.
	serverJoinService = func(name string) (there, running bool) {
		cmd := serverJoinProgram(windowsSystemProgram("sc.exe"), "query", name)
		out, err := cmd.Output()
		if err != nil {
			return false, false
		}
		return true, strings.Contains(string(out), "RUNNING")
	}
	serverJoinStartService = func(name string) {
		cmd := serverJoinProgram(windowsSystemProgram("sc.exe"), "start", name)
		cmd.Run()
	}
	// serverJoinElevate runs this program with args (server join
	// --elevated ...) through Windows' own prompt, as administrator, and
	// waits for it: a copy of it in a folder only administrators may
	// change, checked against this one's SHA-256 first
	// (serverjoinelevate.go). The request is on its command line, which
	// no program changes once Windows started it; nothing in it is
	// secret.
	serverJoinElevate = serverJoinElevateCopy
	// serverJoinDial says whether addr takes a TCP connection.
	serverJoinDial = func(addr string) bool {
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}
	// serverJoinWait is how long the step waits for WireGuard's manager to
	// store the file and for the first handshake.
	serverJoinWait = 30 * time.Second
)

// serverJoinProgram is a program of the administrator's step (wg.exe,
// wireguard.exe, sc.exe) by its whole path, without a window, with the
// join's small fixed environment (serverJoinSSHEnv) in place of the
// owner's own variables, which an elevated process gets and his programs
// may write.
func serverJoinProgram(path string, args ...string) *exec.Cmd {
	cmd := exec.Command(path, args...)
	hideWindow(cmd)
	cmd.Env = serverJoinSSHEnv()
	return cmd
}

// lastNonEmpty is the last non-empty line of the first text that has one.
func lastNonEmpty(texts ...string) string {
	for _, text := range texts {
		lines := strings.Split(strings.ReplaceAll(text, "\r", ""), "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			if l := strings.TrimSpace(lines[i]); l != "" {
				return l
			}
		}
	}
	return ""
}

// serverJoinElevatedArgs are the administrator's step's own arguments:
// its folder (--elevated DIR), the owner's SID (--reader) and the request
// as JSON (--request).
type serverJoinElevatedArgs struct {
	dir, reader, request string
	// system is a store step's folder and ops its ops (serverjoinstore.go),
	// the arguments of the run as Local System.
	system, ops string
}

func parseServerJoin(args []string) (r serverJoinRequest, elevated serverJoinElevatedArgs, err error) {
	r.Private = serverWGIface
	for i := 0; i < len(args); i++ {
		value := func() (string, error) {
			if i+1 >= len(args) {
				return "", cli.UsageError(args[i] + " needs a value: " + serverJoinUsage)
			}
			i++
			return args[i], nil
		}
		switch args[i] {
		case "--psk":
			r.PSK = true
		case "--elevated":
			if elevated.dir, err = value(); err != nil {
				return
			}
		case "--reader":
			if elevated.reader, err = value(); err != nil {
				return
			}
		case "--request":
			if elevated.request, err = value(); err != nil {
				return
			}
		case "--system-store":
			if elevated.system, err = value(); err != nil {
				return
			}
		case "--ops":
			if elevated.ops, err = value(); err != nil {
				return
			}
		case "--identity":
			if r.Identity, err = value(); err != nil {
				return
			}
			// ~/ is the home folder, as ssh reads it; the administrator's
			// step gets the whole path.
			if rest, ok := strings.CutPrefix(filepath.ToSlash(r.Identity), "~/"); ok {
				if home, herr := os.UserHomeDir(); herr == nil {
					r.Identity = filepath.Join(home, filepath.FromSlash(rest))
				}
			}
		case "--name":
			if r.Name, err = value(); err != nil {
				return
			}
		case "--endpoint":
			if r.Endpoint, err = value(); err != nil {
				return
			}
		case "--private":
			if r.Private, err = value(); err != nil {
				return
			}
		default:
			if r.Target != "" || strings.HasPrefix(args[i], "-") {
				return r, elevated, cli.UsageError(fmt.Sprintf("unexpected %q: %s", args[i], serverJoinUsage))
			}
			r.Target = args[i]
		}
	}
	if elevated.dir != "" || elevated.system != "" {
		return r, elevated, nil
	}
	if elevated.reader != "" || elevated.request != "" || elevated.ops != "" {
		return r, elevated, cli.UsageError("--reader, --request and --ops are the administrator's steps' own: " + serverJoinUsage)
	}
	if r.Name == "" {
		r.Name = strings.ToLower(platform.DeviceName(""))
	}
	return r, elevated, r.check()
}

// check validates a request, in both steps: what reaches SSH, wg.exe or a
// file name is checked first.
func (r serverJoinRequest) check() error {
	user, host, ok := strings.Cut(r.Target, "@")
	switch {
	case !ok || !serverJoinUser.MatchString(user) || !serverEndpointHost.MatchString(host):
		return cli.UsageError("the server is USER@HOST: its admin account and its name or address, such as admin@192.0.2.10: " + serverJoinUsage)
	case !serverMemberName.MatchString(r.Name):
		return cli.UsageError("--name is the member's name on the server: letters, digits and -, at most 32 (this PC's own name by default)")
	case r.PSK && r.Endpoint != "":
		return cli.UsageError("--endpoint is a new tunnel's; --psk keeps the Endpoint the tunnel runs with: " + serverJoinUsage)
	case r.Endpoint != "" && !serverEndpointHost.MatchString(r.Endpoint):
		return cli.UsageError("--endpoint is the server's public name or address, without a port")
	case !serverIface.MatchString(r.Private) || r.Private == "tailscale0":
		return cli.UsageError("--private is the server's own WireGuard interface (lmice0)")
	case r.Identity != "" && (strings.ContainsAny(r.Identity, "\"\r\n") || !fileThere(r.Identity)):
		return cli.UsageError("--identity is the SSH key file the server takes, such as ~/.ssh/server_ed25519 (its passphrase in ssh-agent)")
	}
	return nil
}

func (r serverJoinRequest) host() string {
	_, host, _ := strings.Cut(r.Target, "@")
	return host
}

// serverJoinTunnelService is WireGuard for Windows' service for a tunnel.
func serverJoinTunnelService(private string) string { return "WireGuardTunnel$" + private }

// serverJoinRemote is lmice on the server with checked words.
func serverJoinRemote(words ...string) string {
	return serverJoinLmice + " server " + strings.Join(words, " ")
}

// serverJoin is lmice server join.
func serverJoin(opts cli.Options, args []string, out io.Writer) (err error) {
	r, elevated, err := parseServerJoin(args)
	if err != nil {
		return err
	}
	if elevated.dir != "" {
		return serverJoinElevated(elevated)
	}
	if elevated.system != "" {
		return serverJoinStoreRunAsSystem(elevated)
	}
	if !platform.NativeWindows {
		return cli.UsageError("lmice server join sets up a Windows PC's tunnel (WireGuard for Windows); on Linux a location's device joins with lmice server site -y, a person's with the lines lmice server members add prints")
	}
	if opts.Fleet || len(opts.Devices) > 0 {
		return cli.UsageError("lmice server join runs on the PC that joins: " + serverJoinUsage)
	}
	dir := serverJoinWireGuardDir()
	if !fileThere(filepath.Join(dir, "wg.exe")) || !fileThere(filepath.Join(dir, "wireguard.exe")) {
		return fmt.Errorf("WireGuard for Windows is not in %s: lmice setup install WireGuard.WireGuard -y installs it (its installer checked first), then this again", dir)
	}
	// The server as the owner's ssh resolves it, its host key pinned, in a
	// known_hosts of this step's own: every ssh after this reads no config.
	work, err := os.MkdirTemp("", "lmice-join-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	if err := serverJoinResolve(&r); err != nil {
		return err
	}
	if err := serverJoinWriteKnown(&r, work); err != nil {
		return err
	}
	if r.PSK {
		return serverJoinPSK(opts, r, out)
	}
	service := serverJoinTunnelService(r.Private)
	if there, _ := serverJoinService(service); there {
		return fmt.Errorf("this PC has a tunnel %s already (the service %s): lmice server join makes a new one only, and lmice server join --psk %s -y gives the one there a preshared key; WireGuard's window shows it", r.Private, service, r.Target)
	}
	// What the server has: its network, the name still free, and a lmice
	// that takes a preshared key on standard input.
	list, err := serverJoinSSH(r, serverJoinRemote("members", "--private", r.Private, "-o", "json"), "", time.Minute)
	if err != nil {
		return fmt.Errorf("%s: its members were not read over SSH (%v): ssh %s must log in without a question (its key in ssh-agent, its host key known), and lmice must be at %s there", r.Target, err, r.Target, serverJoinLmice)
	}
	var hub ServerMembersReport
	if json.Unmarshal([]byte(list), &hub) != nil || !validWGKey(hub.PublicKey) || !serverJoinHubAddress(hub.Hub) {
		return fmt.Errorf("%s: lmice server members gave no hub (%s): lmice server setup --private %s -y makes the server's WireGuard network first", r.Target, cleanText(firstLine(list)), r.Private)
	}
	for _, m := range hub.Members {
		if strings.EqualFold(m.Name, r.Name) {
			return fmt.Errorf("%s: %s is a member there already (%s): lmice server members remove %s -y there first, or --name NAME for another name", r.Target, m.Name, m.Address, m.Name)
		}
	}
	help, _ := serverJoinSSH(r, serverJoinLmice+" help server", "", time.Minute)
	if !strings.Contains(help, "psk NAME --stdin") {
		return fmt.Errorf("%s: its lmice takes no preshared key from another device yet (lmice server members psk NAME --stdin): update lmice there first (a release with it), then this again", r.Target)
	}
	if _, running := serverJoinService("WireGuardManager"); !running {
		fmt.Fprintln(os.Stderr, "WireGuard's manager service is not running: the administrator's step installs or starts it (wireguard.exe /installmanagerservice)")
	}
	question := fmt.Sprintf("Join %s to %s's WireGuard network %s (hub %s) as an admin member? In one step as administrator (Windows asks first), this PC makes its WireGuard key in WireGuard for Windows' own store (DPAPI, Local System only; never shown), %s adds it (lmice server members add %s --admin), a preshared key made here goes to %s on SSH's standard input (shown nowhere), the tunnel %s starts as the Windows service %s, every time Windows starts, and Windows Firewall's rule %s blocks every inbound connection on it (the answers to this PC's own connections still come in).", r.Name, r.host(), r.Private, hub.Hub, r.host(), r.Name, r.host(), r.Private, service, serverJoinBlockRule(r.Private))
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("server.join", question, err) }()
	res, err := serverJoinAsAdministrator(r)
	if err != nil {
		return err
	}
	if res.Schema == "" {
		return fmt.Errorf("the administrator's step left no result: lmice server members on %s and WireGuard's window say what it did", r.Target)
	}
	serverJoinReach(r, &res)
	if res.Stored {
		// A change from a stock Windows, as lmice tweaks shows it.
		said := saveTweak(platform.DeviceName(""), Tweak{
			Name:  "wireguard-" + r.Private,
			What:  fmt.Sprintf("WireGuard tunnel %s to %s's network (hub %s, this PC %s, preshared key %t), its key made in WireGuard's own store (DPAPI, Local System only), the service %s", r.Private, r.host(), res.Hub, res.Address, res.PresharedKey, cmp.Or(res.Service, "not installed")),
			Why:   "lmice server join: this PC reaches the server over its own WireGuard network as an admin member",
			Undo:  fmt.Sprintf("wireguard.exe /uninstalltunnelservice %s and its Remove in WireGuard's window, as administrator; lmice server members remove %s -y on the server", r.Private, r.Name),
			Paths: []string{"C:/Program Files/WireGuard/Data/Configurations/" + r.Private + ".conf.dpapi"},
			Units: []string{serverJoinTunnelService(r.Private)},
		}, "lmice server join", false)
		res.Next = append(res.Next, "tweak wireguard-"+r.Private+": "+said)
	}
	if res.BlockedInbound {
		res.Next = append(res.Next, "tweak firewall-"+serverJoinBlockRule(r.Private)+": "+serverJoinBlockTweak(r.Private, "lmice server join"))
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, res); err != nil {
			return err
		}
	} else {
		io.WriteString(out, textServerJoin(res))
	}
	if len(res.Problems) > 0 {
		return cli.ErrFound
	}
	return nil
}

// serverJoinReach dials SSH on the hub's own address, over the tunnel, a
// few times, and says so in the result.
func serverJoinReach(r serverJoinRequest, res *ServerJoinResult) {
	if res.Hub == "" {
		return
	}
	hubIP, _, _ := strings.Cut(res.Hub, "/")
	for i := 0; i < 3 && !res.Reached; i++ {
		if res.Reached = serverJoinDial(net.JoinHostPort(hubIP, "22")); !res.Reached && i < 2 {
			time.Sleep(3 * time.Second)
		}
	}
	if res.Reached {
		res.Next = append(res.Next, fmt.Sprintf("ssh %s@%s reaches the server over the tunnel (runbook step 7)", strings.SplitN(r.Target, "@", 2)[0], hubIP))
	} else if res.Stored {
		res.Problems = append(res.Problems, fmt.Sprintf("SSH on %s (the server over the tunnel) did not answer", hubIP))
	}
}

func textServerJoin(r ServerJoinResult) string {
	var b strings.Builder
	yes := map[bool]string{true: "yes", false: "no"}
	fmt.Fprintf(&b, "%s on %s's %s: added %s, address %s, public key %s\n", r.Name, r.Server, r.Private, yes[r.Added], cmp.Or(r.Address, "none"), cmp.Or(r.PublicKey, "none"))
	fmt.Fprintf(&b, "  preshared key %s, stored in WireGuard %s, service %s, handshake %s, server reached %s, inbound on %s blocked %s\n", yes[r.PresharedKey], yes[r.Stored], cmp.Or(r.Service, "none"), yes[r.Handshake], yes[r.Reached], r.Private, yes[r.BlockedInbound])
	for _, p := range r.Problems {
		fmt.Fprintf(&b, "  problem: %s\n", p)
	}
	for _, n := range r.Next {
		fmt.Fprintf(&b, "  next: %s\n", n)
	}
	return b.String()
}

// serverJoinAsAdministrator runs the administrator's step for r through
// Windows' prompt and reads its result: the request goes on the step's
// command line, the result comes back in the step's own folder in
// ProgramData, which the owner's account may read but not write.
func serverJoinAsAdministrator(r serverJoinRequest) (res ServerJoinResult, err error) {
	dir, err := serverJoinStepDir()
	if err != nil {
		return res, err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return res, err
	}
	if err := serverJoinElevate([]string{"server", "join", "--elevated", dir, "--reader", serverJoinReader(), "--request", string(raw)}); err != nil {
		return res, err
	}
	result := filepath.Join(dir, "result.json")
	b, rerr := os.ReadFile(result)
	os.Remove(result)
	if rerr != nil || json.Unmarshal(b, &res) != nil {
		return ServerJoinResult{}, nil
	}
	return res, nil
}

// serverJoinElevated is the administrator's step: it makes its own folder
// in ProgramData (only administrators write there; ProgramData as Windows
// names it, checked by serverJoinProgramDataCheck), checks the request,
// writes the pinned host keys there for its ssh, does the join and leaves
// the result there; nothing secret leaves it.
func serverJoinElevated(e serverJoinElevatedArgs) error {
	programData, err := serverJoinProgramData()
	if err != nil {
		return fmt.Errorf("%v: nothing was changed", err)
	}
	switch {
	case !serverJoinDirName.MatchString(filepath.Base(e.dir)) || !strings.EqualFold(filepath.Clean(filepath.Dir(e.dir)), filepath.Clean(programData)):
		return cli.UsageError("--elevated is the step's folder, ProgramData\\lmice-join-HEX")
	case e.reader != "" && !serverJoinSID.MatchString(e.reader):
		return cli.UsageError("--reader is the owner's account's SID")
	}
	if err := serverJoinProgramDataCheck(programData); err != nil {
		return fmt.Errorf("%v: nothing was changed", err)
	}
	serverJoinSweep()
	if err := serverJoinMakeDir(e.dir, e.reader); err != nil {
		return fmt.Errorf("the step's own folder was not made (%v): nothing was changed", err)
	}
	res := ServerJoinResult{Schema: "linuxmice.server.join.v1"}
	err = func() error {
		var r serverJoinRequest
		if err := json.Unmarshal([]byte(e.request), &r); err != nil {
			return fmt.Errorf("the request: %v", err)
		}
		if err := r.check(); err != nil {
			return err
		}
		if err := r.checkResolved(); err != nil {
			return fmt.Errorf("%v: nothing was changed", err)
		}
		res.Name, res.Server, res.Private = r.Name, r.host(), r.Private
		if err := serverJoinWriteKnown(&r, e.dir); err != nil {
			return err
		}
		defer os.Remove(r.known)
		if r.PSK {
			if err := serverJoinPSKAsAdmin(r, &res); err != nil {
				return err
			}
			// A PC joined before join set the rule gets it here.
			serverJoinBlockInbound(r.Private, &res)
			return nil
		}
		return serverJoinAsAdmin(r, &res)
	}()
	if err != nil {
		res.Problems = append(res.Problems, err.Error())
	}
	raw, _ := json.Marshal(res)
	if werr := os.WriteFile(filepath.Join(e.dir, "result.json"), raw, 0o600); werr != nil {
		return werr
	}
	return err
}

// serverJoinAsAdmin does the join, as administrator.
func serverJoinAsAdmin(r serverJoinRequest, res *ServerJoinResult) error {
	store := filepath.Join(serverJoinWireGuardDir(), "Data", "Configurations")
	conf := filepath.Join(store, r.Private+".conf")
	sealed := conf + ".dpapi"
	service := serverJoinTunnelService(r.Private)
	if fileThere(sealed) || fileThere(conf) {
		return fmt.Errorf("WireGuard has a tunnel %s already (%s): nothing was changed", r.Private, store)
	}
	if there, _ := serverJoinService(service); there {
		return fmt.Errorf("the service %s is there already: nothing was changed", service)
	}
	// The store takes a write and WireGuard's manager runs: checked as
	// Local System, before the server is asked anything.
	if err := serverJoinStoreAsSystem("", "ready"); err != nil {
		return err
	}
	private, err := serverJoinWG("", "genkey")
	private = strings.TrimSpace(private)
	if err != nil || !validWGKey(private) {
		return fmt.Errorf("wg.exe genkey made no key: nothing was changed")
	}
	public, err := serverJoinWG(private+"\n", "pubkey")
	public = strings.TrimSpace(public)
	if err != nil || !validWGKey(public) {
		return fmt.Errorf("wg.exe pubkey gave no public key: nothing was changed")
	}
	res.PublicKey = public
	add := []string{"members", "add", r.Name, "--key", public, "--admin", "--private", r.Private}
	if r.Endpoint != "" {
		add = append(add, "--endpoint", r.Endpoint)
	}
	answer, err := serverJoinSSH(r, serverJoinRemote(append(add, "-y", "-o", "json")...), "", 2*time.Minute)
	if err != nil {
		return fmt.Errorf("%s did not add %s (%v): nothing was changed here", r.Target, r.Name, err)
	}
	peer, err := serverJoinPeer(answer, r.Name)
	if err != nil {
		return fmt.Errorf("%s: %v; lmice server members there says whether %s was added", r.Target, err, r.Name)
	}
	res.Added, res.Address, res.Hub, res.Endpoint = true, peer.address, peer.hub, peer.endpoint
	psk, err := serverJoinWG("", "genpsk")
	psk = strings.TrimSpace(psk)
	if err == nil && validWGKey(psk) {
		said, err := serverJoinSSH(r, serverJoinRemote("members", "psk", r.Name, "--stdin", "--private", r.Private, "-y", "-o", "json"), psk+"\n", 2*time.Minute)
		var set struct {
			PresharedKey bool `json:"preshared_key"`
		}
		switch {
		case err != nil:
			res.Problems = append(res.Problems, fmt.Sprintf("%s took no preshared key (%v): the tunnel runs without one; lmice server members psk %s in your own terminal there makes one, for the tunnel's [Peer] in WireGuard's window", r.Target, err, r.Name))
		case json.Unmarshal([]byte(said), &set) != nil || !set.PresharedKey:
			res.Problems = append(res.Problems, fmt.Sprintf("%s took no preshared key (%s): the tunnel runs without one; lmice server members psk %s in your own terminal there makes one, for the tunnel's [Peer] in WireGuard's window", r.Target, cleanText(firstLine(said)), r.Name))
		default:
			res.PresharedKey = true
		}
	} else {
		res.Problems = append(res.Problems, "wg.exe genpsk made no preshared key: the tunnel runs without one")
	}
	if !res.PresharedKey {
		psk = ""
	}
	// The new file goes into the store as Local System; WireGuard's manager
	// seals it there (serverJoinStoreNew).
	text := serverJoinConf(private, psk, peer)
	if err := serverJoinStoreAsSystem(text, "new:"+r.Private); err != nil {
		return fmt.Errorf("%v (%s is a member on %s now: lmice server members remove %s -y there takes it out)", err, r.Name, r.Target, r.Name)
	}
	res.Stored = true
	if text, err := serverJoinWireGuard("/installtunnelservice", sealed); err != nil {
		return fmt.Errorf("wireguard.exe /installtunnelservice: %v %s (the tunnel is stored: WireGuard's window turns it on)", err, firstLine(text))
	}
	res.Service = service
	serverJoinBlockInbound(r.Private, res)
	for end := time.Now().Add(serverJoinWait); time.Now().Before(end); time.Sleep(time.Second) {
		hs, _ := serverJoinWG("", "show", r.Private, "latest-handshakes")
		for _, line := range strings.Split(hs, "\n") {
			if f := strings.Fields(line); len(f) == 2 && f[0] == peer.hubKey && f[1] != "0" {
				res.Handshake = true
			}
		}
		if res.Handshake {
			break
		}
	}
	if !res.Handshake {
		res.Problems = append(res.Problems, fmt.Sprintf("no handshake with %s in %s: its UDP port %s open, and the server's lmice server members", peer.endpoint, serverJoinWait, peer.port))
	}
	return nil
}

// serverJoinStoreReady checks, as Local System (the "ready" op), that the
// store takes a write and that WireGuard's manager service, which seals
// what goes in it, runs; it installs or starts that service when it does
// not.
func serverJoinStoreReady(store string) error {
	// The folder is the manager service's: only Local System writes in it,
	// so a refusal here means the step is not running as Local System.
	probe := filepath.Join(store, ".lmice-join-check")
	if err := os.MkdirAll(store, 0o700); err != nil {
		return fmt.Errorf("%s: %v (the store step runs as Local System)", store, err)
	}
	if err := os.WriteFile(probe, nil, 0o600); err != nil {
		return fmt.Errorf("%s cannot be written (%v): the store step runs as Local System", store, err)
	}
	os.Remove(probe)
	// WireGuard's manager service seals what goes into its store. A silent
	// install of WireGuard for Windows has none until its window first
	// starts; /installmanagerservice is its own way for that.
	if there, running := serverJoinService("WireGuardManager"); !there {
		if text, err := serverJoinWireGuard("/installmanagerservice"); err != nil {
			return fmt.Errorf("wireguard.exe /installmanagerservice: %v %s: nothing was changed", err, firstLine(text))
		}
	} else if !running {
		serverJoinStartService("WireGuardManager")
	}
	for end := time.Now().Add(serverJoinWait); ; time.Sleep(500 * time.Millisecond) {
		if _, running := serverJoinService("WireGuardManager"); running {
			return nil
		}
		if time.Now().After(end) {
			return fmt.Errorf("WireGuard's manager service (WireGuardManager) does not run, and it is what seals the tunnel's file: nothing was changed; WireGuard's window starts it")
		}
	}
}

// serverJoinHub is the hub as the server's answer gives it, checked.
type serverJoinHub struct {
	hubKey, address, hub, endpoint, port, allowed string
	keepalive                                     int
}

// serverJoinPeer reads members add's JSON answer: the hub's key, the new
// member's address and the lines it gives (Endpoint, AllowedIPs,
// PersistentKeepalive), each checked; nothing else of it is used.
func serverJoinPeer(answer, name string) (p serverJoinHub, err error) {
	var r ServerMembersReport
	if err := json.Unmarshal([]byte(answer), &r); err != nil {
		return p, fmt.Errorf("its answer is not lmice's JSON: %s", cleanText(firstLine(answer)))
	}
	if r.Change != "added" || r.Member != name {
		return p, fmt.Errorf("its answer says no %s was added", name)
	}
	if !validWGKey(r.PublicKey) {
		return p, errors.New("its answer has no hub key")
	}
	if !serverJoinHubAddress(r.Hub) {
		return p, errors.New("its answer has no hub address")
	}
	p.hubKey, p.hub = r.PublicKey, r.Hub
	for _, m := range r.Members {
		if m.Name == name {
			p.address = m.Address
		}
	}
	if a, err := netip.ParseAddr(p.address); err != nil || !a.Is4() {
		return p, fmt.Errorf("its answer has no address for %s", name)
	}
	for _, kv := range probe.Lines(r.Paste) {
		key, value := strings.TrimSpace(kv.Key), strings.TrimSpace(kv.Value)
		switch key {
		case "Endpoint":
			host, port, err := net.SplitHostPort(value)
			n, perr := strconv.Atoi(port)
			if err != nil || perr != nil || n < 1 || n > 65535 || !serverEndpointHost.MatchString(host) {
				return p, fmt.Errorf("its Endpoint %q is not a host and port", value)
			}
			p.endpoint, p.port = value, port
		case "AllowedIPs":
			var nets []string
			for _, n := range strings.Split(value, ",") {
				pre, err := netip.ParsePrefix(strings.TrimSpace(n))
				if err != nil || !pre.Addr().Is4() {
					return p, fmt.Errorf("its AllowedIPs %q are not IPv4 networks", value)
				}
				nets = append(nets, pre.String())
			}
			p.allowed = strings.Join(nets, ", ")
		case "PersistentKeepalive":
			if p.keepalive, err = strconv.Atoi(value); err != nil || p.keepalive < 0 || p.keepalive > 600 {
				return p, fmt.Errorf("its PersistentKeepalive %q is not seconds", value)
			}
		}
	}
	if p.endpoint == "" || p.allowed == "" {
		return p, errors.New("its answer has no Endpoint or AllowedIPs lines")
	}
	return p, nil
}

// serverJoinConf is the tunnel's file, built from checked fields. MTU 1280
// is set because WireGuard's default of 1420 lost tunnel packets above
// about 1330 bytes on a mobile network that carries IPv4 over IPv6 (an
// iPhone hotspot), and SSH stalled in its post-quantum key exchange. 1280
// is the MTU IPv6 requires every link to carry, the lowest one the tunnel
// can run with on such a path.
func serverJoinConf(private, psk string, p serverJoinHub) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s/32\nMTU = 1280\n\n[Peer]\nPublicKey = %s\n", private, p.address, p.hubKey)
	if psk != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", psk)
	}
	fmt.Fprintf(&b, "Endpoint = %s\nAllowedIPs = %s\n", p.endpoint, p.allowed)
	if p.keepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", p.keepalive)
	}
	return b.String()
}
