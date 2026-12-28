package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Made-up keys for the join's tests (32 bytes of base64 each).
const (
	joinPrivate = "cHJpdmF0ZS1rZXktZm9yLXRlc3RzLW9ubHktbm90LXI="
	joinPublic  = "cHVibGljLWtleS1mb3ItdGVzdHMtb25seS1ub3QtcmU="
	joinPSK     = "cHJlc2hhcmVkLWtleS1mb3ItdGVzdHMtb25seS1ub3Q="
)

// joinAnswer is members add's JSON answer for the laptop.
func joinAnswer(name, paste string) string {
	r := ServerMembersReport{Schema: serverMembersSchema, Device: "vps", Private: "lmice0", Hub: "10.78.0.1/24", Port: 51820, PublicKey: testHubKey,
		Members: []ServerMember{{Name: name, Address: "10.78.0.2", Role: "admin", PublicKey: joinPublic}}, Change: "added", Member: name, Paste: paste}
	b, _ := json.Marshal(r)
	return string(b)
}

const joinPaste = "Address = 10.78.0.2/32\n\n[Peer]\nPublicKey = " + testHubKey + "\nEndpoint = 192.0.2.10:51820\nAllowedIPs = 10.78.0.0/24\nPersistentKeepalive = 25\n"

// joinFakes stands in for SSH, wg.exe, wireguard.exe, the services and
// WireGuard's manager (which seals a new .conf to .conf.dpapi); it records
// what each was asked and the file the manager took.
type joinFakes struct {
	mu        sync.Mutex
	ssh       []string // remote commands
	sshStdin  []string
	wireguard []string
	sealed    string // the .conf as the manager read it
	dir       string
	members   string // members' JSON answer (the read before the step)
	help      string
	pskAnswer string
	stop      chan struct{}
	manager   bool       // WireGuard's manager service installed and running
	elevated  [][]string // the administrator's steps' arguments
	// systemRuns: the ops of each store step run as Local System.
	systemRuns [][]string
	// firewall: the interfaces the block rule was set for, after what
	// wireguard.exe had done by then; firewallSays is the rule step's
	// output.
	firewall     []string
	firewallSays string
}

// testJoinHostKey is a server's pinned host key ("TYPE BASE64"), its blob
// an ed25519 key's form.
var testJoinHostKey = func() string {
	blob := []byte{0, 0, 0, 11}
	blob = append(blob, "ssh-ed25519"...)
	blob = append(blob, 0, 0, 0, 32)
	blob = append(blob, make([]byte, 32)...)
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
}()

// runJoinStep runs the administrator's step for r, resolved as the
// owner's step resolves it, and reads its result from its folder.
func runJoinStep(t *testing.T, r serverJoinRequest) (ServerJoinResult, error) {
	t.Helper()
	if err := serverJoinResolve(&r); err != nil {
		t.Fatal(err)
	}
	dir, err := serverJoinStepDir()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(r)
	err = serverJoinElevated(serverJoinElevatedArgs{dir: dir, request: string(raw)})
	var res ServerJoinResult
	b, rerr := os.ReadFile(filepath.Join(dir, "result.json"))
	if rerr != nil || json.Unmarshal(b, &res) != nil {
		t.Fatalf("no result: %v", rerr)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Errorf("the step left %v beside its result", left)
	}
	return res, err
}

func newJoinFakes(t *testing.T) *joinFakes {
	t.Helper()
	f := &joinFakes{dir: t.TempDir(), stop: make(chan struct{}),
		members:   `{"schema_version":"x","hub":"10.78.0.1/24","public_key":"` + testHubKey + `","members":[]}`,
		help:      "lmice server members psk NAME --stdin -d D -y",
		pskAnswer: `{"device":"vps","member":"laptop","preshared_key":true}`}
	ws, wg, wgw, svc, start, dial, wait := serverJoinSSH, serverJoinWG, serverJoinWireGuard, serverJoinService, serverJoinStartService, serverJoinDial, serverJoinWait
	dirf, folder, mkdir, resolve, elevate, pdcheck, fw := serverJoinWireGuardDir, windowsFolder, serverJoinMakeDir, serverJoinResolve, serverJoinElevate, serverJoinProgramDataCheck, serverJoinFirewall
	system, protected := serverJoinStoreAsSystem, serverJoinWriteProtected
	t.Cleanup(func() {
		close(f.stop)
		serverJoinSSH, serverJoinWG, serverJoinWireGuard, serverJoinService, serverJoinStartService, serverJoinDial, serverJoinWait = ws, wg, wgw, svc, start, dial, wait
		serverJoinWireGuardDir, windowsFolder, serverJoinMakeDir, serverJoinResolve, serverJoinElevate, serverJoinProgramDataCheck, serverJoinFirewall = dirf, folder, mkdir, resolve, elevate, pdcheck, fw
		serverJoinStoreAsSystem, serverJoinWriteProtected = system, protected
	})
	// The store step as Local System runs its ops here, in the test's
	// store, with the same code; the task that starts it is the real one's.
	serverJoinStoreAsSystem = func(text string, ops ...string) error {
		f.mu.Lock()
		f.systemRuns = append(f.systemRuns, ops)
		f.mu.Unlock()
		if res := serverJoinStoreRunOps(text, ops); res.Error != "" {
			return errors.New(res.Error)
		}
		return nil
	}
	serverJoinWriteProtected = func(path, text string) error { return os.WriteFile(path, []byte(text), 0o600) }
	f.firewallSays = "blocked=lmice-block-in-lmice0|{5b1c3b2e-0000-4000-8000-000000000001}\n"
	serverJoinFirewall = func(iface string) (string, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.firewall = append(f.firewall, iface+" after "+strings.Join(f.wireguard, ", "))
		return f.firewallSays, nil
	}
	serverJoinWait = 3 * time.Second
	// Windows' own folders are the test's; the step's folder in its
	// ProgramData is made as a plain one (the real one's access list needs
	// an administrator).
	folders := t.TempDir()
	windowsFolder = func(name string) string { return filepath.Join(folders, name) }
	os.MkdirAll(windowsFolder("ProgramData"), 0o700)
	serverJoinMakeDir = func(path, _ string) error { return os.Mkdir(path, 0o700) }
	serverJoinProgramDataCheck = func(string) error { return nil }
	// The owner's ssh -G and the pinned host key, as a reached server has
	// them.
	serverJoinResolve = func(r *serverJoinRequest) error {
		r.User, r.Host, _ = strings.Cut(r.Target, "@")
		r.Port, r.HostKeys = 22, []string{testJoinHostKey}
		return nil
	}
	// Windows' prompt approved: the administrator's step runs here, its
	// arguments read as lmice reads them.
	serverJoinElevate = func(args []string) error {
		f.mu.Lock()
		f.elevated = append(f.elevated, args)
		f.mu.Unlock()
		if len(args) < 3 || args[0] != "server" || args[1] != "join" {
			return fmt.Errorf("not the step: %q", args)
		}
		_, e, err := parseServerJoin(args[2:])
		if err != nil {
			return err
		}
		serverJoinElevated(e)
		return nil
	}
	serverJoinWireGuardDir = func() string { return f.dir }
	os.WriteFile(filepath.Join(f.dir, "wg.exe"), nil, 0o600)
	os.WriteFile(filepath.Join(f.dir, "wireguard.exe"), nil, 0o600)
	serverJoinSSH = func(r serverJoinRequest, remote, stdin string, _ time.Duration) (string, error) {
		f.mu.Lock()
		f.ssh, f.sshStdin = append(f.ssh, remote), append(f.sshStdin, stdin)
		f.mu.Unlock()
		switch {
		case strings.Contains(remote, " members add "):
			return joinAnswer(r.Name, joinPaste), nil
		case strings.Contains(remote, " members psk "):
			if strings.TrimSpace(stdin) != joinPSK {
				return "", errors.New("no key on stdin")
			}
			return f.pskAnswer, nil
		case strings.HasSuffix(remote, " help server"):
			return f.help, nil
		case strings.Contains(remote, " members "):
			return f.members, nil
		}
		return "", fmt.Errorf("unexpected %q", remote)
	}
	serverJoinWG = func(stdin string, args ...string) (string, error) {
		switch args[0] {
		case "genkey":
			return joinPrivate + "\n", nil
		case "pubkey":
			if strings.TrimSpace(stdin) != joinPrivate {
				return "", errors.New("pubkey of another key")
			}
			return joinPublic + "\n", nil
		case "genpsk":
			return joinPSK + "\n", nil
		case "show":
			return testHubKey + "\t1764800000\n", nil
		}
		return "", errors.New("unexpected wg")
	}
	serverJoinWireGuard = func(args ...string) (string, error) {
		f.mu.Lock()
		f.wireguard = append(f.wireguard, strings.Join(args, " "))
		if args[0] == "/installmanagerservice" {
			f.manager = true
		}
		f.mu.Unlock()
		return "", nil
	}
	serverJoinService = func(name string) (bool, bool) {
		f.mu.Lock()
		defer f.mu.Unlock()
		return name == "WireGuardManager" && f.manager, name == "WireGuardManager" && f.manager
	}
	serverJoinStartService = func(string) {}
	serverJoinDial = func(string) bool { return true }
	// WireGuard's manager: a new .conf in its folder is sealed and removed,
	// never over a sealed file of that name (its Save(false)). The fake's
	// sealed file is the text itself.
	store := filepath.Join(f.dir, "Data", "Configurations")
	go func() {
		for {
			select {
			case <-f.stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
			matches, _ := filepath.Glob(filepath.Join(store, "*.conf"))
			for _, m := range matches {
				if fileThere(m + ".dpapi") {
					continue
				}
				b, err := os.ReadFile(m)
				if err != nil {
					continue
				}
				f.mu.Lock()
				f.sealed = string(b)
				f.mu.Unlock()
				os.WriteFile(m+".dpapi", b, 0o600)
				os.Remove(m)
			}
		}
	}()
	return f
}

func TestServerJoinStepKeepsTheKeysToItself(t *testing.T) {
	f := newJoinFakes(t)
	req := serverJoinRequest{Target: "admin@192.0.2.10", Name: "laptop", Private: "lmice0"}
	res, err := runJoinStep(t, req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(res)
	if !res.Added || !res.PresharedKey || !res.Stored || !res.Handshake || res.Service != "WireGuardTunnel$lmice0" || res.Address != "10.78.0.2" || res.PublicKey != joinPublic || !res.BlockedInbound || len(res.Problems) > 0 {
		t.Errorf("%+v", res)
	}
	// The block rule is set once, for the tunnel's interface, after its
	// service was installed.
	if len(f.firewall) != 1 || !strings.HasPrefix(f.firewall[0], "lmice0 after ") || !strings.HasSuffix(f.firewall[0], "lmice0.conf.dpapi") {
		t.Errorf("firewall: %v", f.firewall)
	}
	// The result holds no secret; nor does any SSH command line.
	for _, secret := range []string{joinPrivate, joinPSK} {
		if strings.Contains(string(b), secret) {
			t.Errorf("a secret in the result: %s", b)
		}
		for _, c := range f.ssh {
			if strings.Contains(c, secret) {
				t.Errorf("a secret on SSH's command line: %s", c)
			}
		}
	}
	// The preshared key went on standard input to psk --stdin alone.
	for i, c := range f.ssh {
		if strings.Contains(f.sshStdin[i], joinPSK) != strings.Contains(c, "members psk laptop --stdin") {
			t.Errorf("stdin %q for %q", f.sshStdin[i], c)
		}
	}
	if !strings.Contains(f.ssh[0], "~/.local/bin/lmice server members add laptop --key "+joinPublic+" --admin --private lmice0 -y -o json") {
		t.Errorf("add: %v", f.ssh)
	}
	want := "[Interface]\nPrivateKey = " + joinPrivate + "\nAddress = 10.78.0.2/32\nMTU = 1280\n\n[Peer]\nPublicKey = " + testHubKey + "\nPresharedKey = " + joinPSK + "\nEndpoint = 192.0.2.10:51820\nAllowedIPs = 10.78.0.0/24\nPersistentKeepalive = 25\n"
	if f.sealed != want {
		t.Errorf("the manager took:\n%s\nwant:\n%s", f.sealed, want)
	}
	store := filepath.Join(f.dir, "Data", "Configurations")
	if len(f.wireguard) != 2 || f.wireguard[0] != "/installmanagerservice" || f.wireguard[1] != "/installtunnelservice "+filepath.Join(store, "lmice0.conf.dpapi") {
		t.Errorf("wireguard.exe: %v", f.wireguard)
	}
	if left, _ := filepath.Glob(filepath.Join(store, "*.conf*")); len(left) != 1 {
		t.Errorf("files left in the store: %v", left)
	}
	// The store's writes ran as Local System: the readiness check, then the
	// new file; nothing else.
	if len(f.systemRuns) != 2 || strings.Join(f.systemRuns[0], " ") != "ready" || strings.Join(f.systemRuns[1], " ") != "new:lmice0" {
		t.Errorf("store steps: %v", f.systemRuns)
	}
	// A second join finds the tunnel and changes nothing.
	f.ssh = nil
	if _, err := runJoinStep(t, req); err == nil || !strings.Contains(err.Error(), "already") || len(f.ssh) != 0 {
		t.Errorf("again: %v, ssh %v", err, f.ssh)
	}
}

func TestServerJoinStepWithoutAPSKStillJoins(t *testing.T) {
	f := newJoinFakes(t)
	f.pskAnswer = `{"preshared_key":false}`
	var res ServerJoinResult
	if err := serverJoinAsAdmin(serverJoinRequest{Target: "admin@192.0.2.10", Name: "laptop", Private: "lmice0"}, &res); err != nil {
		t.Fatal(err)
	}
	if res.PresharedKey || !res.Stored || len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "took no preshared key") || strings.Contains(f.sealed, "PresharedKey") {
		t.Errorf("%+v\n%s", res, f.sealed)
	}
}

func TestServerJoinReadsTheServersAnswerAsData(t *testing.T) {
	p, err := serverJoinPeer(joinAnswer("laptop", joinPaste+"PostUp = calc.exe\nDNS = 192.0.2.53\n"), "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if c := serverJoinConf(joinPrivate, "", p); strings.Contains(c, "PostUp") || strings.Contains(c, "DNS") || strings.Contains(c, "PresharedKey") {
		t.Errorf("lines beyond the checked fields:\n%s", c)
	}
	for _, bad := range []struct{ answer, want string }{
		{joinAnswer("other", joinPaste), "no laptop was added"},
		{"not json", "not lmice's JSON"},
		{joinAnswer("laptop", strings.Replace(joinPaste, "192.0.2.10:51820", "x;calc:51820", 1)), "not a host and port"},
		{joinAnswer("laptop", strings.Replace(joinPaste, "192.0.2.10:51820", "192.0.2.10:99999", 1)), "not a host and port"},
		{joinAnswer("laptop", strings.Replace(joinPaste, "10.78.0.0/24", "10.78.0.0/24, ::/0", 1)), "not IPv4 networks"},
		{joinAnswer("laptop", strings.Replace(joinPaste, "AllowedIPs = 10.78.0.0/24\n", "", 1)), "no Endpoint or AllowedIPs"},
		{strings.Replace(joinAnswer("laptop", joinPaste), testHubKey, "nokey", 1), "no hub key"},
	} {
		if _, err := serverJoinPeer(bad.answer, "laptop"); err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("%q: %v, want %q", bad.answer, err, bad.want)
		}
	}
}

func TestServerJoinChecksFirstAndAsks(t *testing.T) {
	f := newJoinFakes(t)
	was := platform.NativeWindows
	t.Cleanup(func() { platform.NativeWindows = was })
	platform.NativeWindows = true
	args := []string{"admin@192.0.2.10", "--name", "laptop"}
	var out strings.Builder
	if err := serverJoin(cli.Options{DryRun: true}, args, &out); !errors.Is(err, cli.ErrPlanned) || len(f.elevated) != 0 {
		t.Errorf("-n: %v, elevated %d", err, len(f.elevated))
	}
	if err := serverJoin(cli.Options{}, args, &out); !errors.Is(err, cli.ErrNeedsApproval) || len(f.elevated) != 0 {
		t.Errorf("no -y: %v", err)
	}
	f.members = `{"hub":"10.78.0.1/24","public_key":"` + testHubKey + `","members":[{"name":"Laptop","address":"10.78.0.5"}]}`
	if err := serverJoin(cli.Options{Yes: true}, args, &out); err == nil || !strings.Contains(err.Error(), "a member there already") || len(f.elevated) != 0 {
		t.Errorf("a name taken: %v", err)
	}
	f.members = `{"hub":"10.78.0.1/24","public_key":"` + testHubKey + `","members":[]}`
	f.help = "lmice server members psk NAME -d D -y"
	if err := serverJoin(cli.Options{Yes: true}, args, &out); err == nil || !strings.Contains(err.Error(), "update lmice there first") || len(f.elevated) != 0 {
		t.Errorf("an old lmice there: %v", err)
	}
	f.help = "lmice server members psk NAME --stdin -d D -y"
	serverJoinService = func(name string) (bool, bool) { return name == "WireGuardTunnel$lmice0", true }
	if err := serverJoin(cli.Options{Yes: true}, args, &out); err == nil || !strings.Contains(err.Error(), "has a tunnel lmice0 already") || len(f.elevated) != 0 {
		t.Errorf("a tunnel there: %v", err)
	}
	serverJoinService = func(name string) (bool, bool) { return name == "WireGuardManager", name == "WireGuardManager" }
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	out.Reset()
	if err := serverJoin(cli.Options{Yes: true}, args, &out); err != nil || len(f.elevated) != 1 {
		t.Fatalf("%v, elevated %d", err, len(f.elevated))
	}
	for _, want := range []string{"laptop on 192.0.2.10's lmice0: added yes, address 10.78.0.2", "preshared key yes, stored in WireGuard yes, service WireGuardTunnel$lmice0, handshake yes, server reached yes", "ssh admin@10.78.0.1"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), joinPrivate) || strings.Contains(out.String(), joinPSK) {
		t.Errorf("a secret in the output:\n%s", out.String())
	}
}

func TestServerJoinTakesCheckedWordsOnly(t *testing.T) {
	for _, args := range [][]string{nil, {"192.0.2.10"}, {"Admin@192.0.2.10"}, {"admin@x;calc"}, {"admin@192.0.2.10", "--name", "a b"}, {"admin@192.0.2.10", "--endpoint", "x y"}, {"admin@192.0.2.10", "--private", "tailscale0"}, {"admin@192.0.2.10", "--identity", "no-such-file"}, {"admin@192.0.2.10", "extra"}, {"admin@192.0.2.10", "--name"}} {
		var u cli.UsageError
		if _, _, err := parseServerJoin(args); !errors.As(err, &u) {
			t.Errorf("%q: %v", args, err)
		}
	}
	r, _, err := parseServerJoin([]string{"admin@vps.example", "--name", "pc1", "--endpoint", "vps.example"})
	if err != nil || r.Private != "lmice0" || r.Name != "pc1" {
		t.Errorf("%+v %v", r, err)
	}
}

// A manager service that never runs stops the step before the server is
// asked anything.
func TestServerJoinStepNeedsWireGuardsManager(t *testing.T) {
	f := newJoinFakes(t)
	serverJoinService = func(name string) (bool, bool) { return name == "WireGuardManager", false }
	serverJoinWait = 500 * time.Millisecond
	var res ServerJoinResult
	err := serverJoinAsAdmin(serverJoinRequest{Target: "admin@192.0.2.10", Name: "laptop", Private: "lmice0"}, &res)
	if err == nil || !strings.Contains(err.Error(), "nothing was changed") || len(f.ssh) != 0 || res.Added {
		t.Errorf("%v, ssh %v", err, f.ssh)
	}
}

func TestServerJoinIdentityFromHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	os.WriteFile(filepath.Join(home, ".ssh", "server_ed25519"), nil, 0o600)
	r, _, err := parseServerJoin([]string{"admin@192.0.2.10", "--identity", "~/.ssh/server_ed25519", "--name", "pc1"})
	if err != nil || r.Identity != filepath.Join(home, ".ssh", "server_ed25519") {
		t.Errorf("%q %v", r.Identity, err)
	}
}
