package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pskOld is the tunnel's stored file as a join before preshared keys made
// it; pskStaged is the server's file for the key in the sudo window.
const (
	pskOld    = "[Interface]\nPrivateKey = " + joinPrivate + "\nAddress = 10.78.0.2/32\n\n[Peer]\nPublicKey = " + testHubKey + "\nEndpoint = 192.0.2.10:51820\nAllowedIPs = 10.78.0.0/24\nPersistentKeepalive = 25\n"
	pskNew    = "[Interface]\nPrivateKey = " + joinPrivate + "\nAddress = 10.78.0.2/32\nMTU = 1280\n\n[Peer]\nPublicKey = " + testHubKey + "\nPresharedKey = " + joinPSK + "\nEndpoint = 192.0.2.10:51820\nAllowedIPs = 10.78.0.0/24\nPersistentKeepalive = 25\n"
	pskStaged = "/dev/shm/lmice-psk.Ab12Cd34"
)

// pskFakes: join's fakes, with a tunnel lmice0 that runs (its stored file
// and its service), the server's members with this PC among them, wg.exe's
// showconf of the running tunnel, the restart, and a handshake that comes
// only when the running tunnel's preshared key is the server's.
type pskFakes struct {
	*joinFakes
	store      string
	address    string // this PC's tunnel adapter's
	tunnel     bool   // the service WireGuardTunnel$lmice0
	hubPSK     string // the server's preshared key for the member
	runPSK     string // the running tunnel's
	takes      bool   // the server takes the key
	answerLost bool   // SSH breaks off after the server's answer
	refuse     string // the server's refusal: its JSON status says refused
	failText   string // an older server's failure: words, no status
	udpBlocked bool   // no handshake whatever the keys
	newFails   bool   // no handshake with the new key (the old one makes one)
	restarts   int
	restartErr error
	windows    []string
	staged     string // the key in the server's file
	sudoOK     bool   // the owner typed the sudo password
	// The hub's way back (members psk --revert-after): armed, the key it
	// had, whether its timer put that back, and the confirmations it got.
	armed     bool
	hubOld    string
	reverted  bool
	confirms  int
	confirmed bool
}

func newPSKFakes(t *testing.T, sudo bool) *pskFakes {
	t.Helper()
	f := &pskFakes{joinFakes: newJoinFakes(t), address: "10.78.0.2", tunnel: true, takes: true, sudoOK: true}
	f.manager = true
	f.store = filepath.Join(f.dir, "Data", "Configurations")
	os.MkdirAll(f.store, 0o700)
	os.WriteFile(filepath.Join(f.store, "lmice0.conf.dpapi"), []byte(pskOld), 0o600)
	restart, addr, window := serverJoinRestartService, serverJoinTunnelAddress, serverJoinSSHWindow
	t.Cleanup(func() { serverJoinRestartService, serverJoinTunnelAddress, serverJoinSSHWindow = restart, addr, window })
	member := `{"name":"laptop","address":"10.78.0.2","role":"admin","public_key":"` + joinPublic + `","preshared_key":false}`
	f.members = `{"hub":"10.78.0.1/24","public_key":"` + testHubKey + `","members":[` + member + `]}`
	if sudo {
		// Read without root: names and addresses, no key.
		f.members = `{"hub":"10.78.0.1/24","members":[{"name":"laptop","address":"10.78.0.2","role":"admin"}],"handshakes_unread":"read without root"}`
	}
	take := func(remote, psk string) (string, error) {
		switch {
		case f.refuse != "":
			return `{"device":"vps","member":"laptop","preshared_key":false,"status":"refused","error":"` + f.refuse + `"}`, errors.New("exit status 1")
		case f.failText != "":
			return `{"error":{"code":"failed","exit":1,"message":"` + f.failText + `"}}`, errors.New("exit status 1")
		case !f.takes:
			return "", errors.New("Connection to 192.0.2.10 closed by remote host.")
		}
		if strings.Contains(remote, " --revert-after ") && !f.armed {
			f.armed, f.hubOld = true, f.hubPSK
		}
		f.hubPSK = psk
		if f.answerLost {
			return "", errors.New("Connection to 192.0.2.10 closed by remote host.")
		}
		return f.pskAnswer, nil
	}
	serverJoinSSH = func(r serverJoinRequest, remote, stdin string, _ time.Duration) (string, error) {
		f.mu.Lock()
		f.ssh, f.sshStdin = append(f.ssh, remote), append(f.sshStdin, stdin)
		f.mu.Unlock()
		switch {
		case strings.Contains(remote, " members psk laptop --confirm "):
			f.confirms++
			if sudo || !f.armed {
				return `{"status":"refused","error":"no"}`, errors.New("exit status 1")
			}
			f.armed, f.confirmed = false, true
			return `{"device":"vps","member":"laptop","preshared_key":true,"status":"confirmed"}`, nil
		case strings.Contains(remote, " members psk "):
			if sudo {
				return "", errors.New("lmice runs without root there")
			}
			return take(remote, strings.TrimSpace(stdin))
		case strings.HasPrefix(remote, "umask 077; f=$(mktemp /dev/shm/lmice-psk."):
			f.staged = strings.TrimSpace(stdin)
			return "lmice-staged=" + pskStaged + "\n", nil
		case strings.HasPrefix(remote, "if [ -e "+pskStaged+".out ]"):
			if !f.sudoOK {
				return "", nil
			}
			out, _ := take(f.windows[len(f.windows)-1], f.staged)
			return "lmice-ran\n" + out + "\n", nil
		case strings.HasSuffix(remote, " help server"):
			return f.help, nil
		case strings.Contains(remote, " members "):
			return f.members, nil
		}
		return "", errors.New("unexpected " + remote)
	}
	serverJoinSSHWindow = func(r serverJoinRequest, remote string, _ time.Duration) error {
		f.windows = append(f.windows, remote)
		return nil
	}
	serverJoinWG = func(stdin string, args ...string) (string, error) {
		switch args[0] {
		case "showconf":
			text := "[Interface]\nPrivateKey = " + joinPrivate + "\nListenPort = 51000\n\n[Peer]\nPublicKey = " + testHubKey + "\n"
			if f.runPSK != "" {
				text += "PresharedKey = " + f.runPSK + "\n"
			}
			return text + "AllowedIPs = 10.78.0.0/24\nEndpoint = 192.0.2.10:51820\nPersistentKeepalive = 25\n", nil
		case "pubkey":
			if strings.TrimSpace(stdin) != joinPrivate {
				return "", errors.New("pubkey of another key")
			}
			return joinPublic + "\n", nil
		case "genpsk":
			return joinPSK + "\n", nil
		case "show":
			// The hub's timer, when the PC runs its old file again: no
			// handshake with the new key came, so the old key goes back.
			if f.armed && f.runPSK == f.hubOld && f.hubPSK != f.hubOld {
				f.hubPSK, f.armed, f.reverted = f.hubOld, false, true
			}
			if f.runPSK == f.hubPSK && !f.udpBlocked && !(f.newFails && f.runPSK == joinPSK) {
				return testHubKey + "\t1764800000\n", nil
			}
			return testHubKey + "\t0\n", nil
		}
		return "", errors.New("unexpected wg")
	}
	serverJoinService = func(name string) (bool, bool) {
		switch name {
		case "WireGuardManager":
			return true, true
		case "WireGuardTunnel$lmice0":
			return f.tunnel, f.tunnel
		}
		return false, false
	}
	// A restart runs the stored file.
	serverJoinRestartService = func(string) error {
		f.restarts++
		if f.restartErr != nil {
			return f.restartErr
		}
		b, _ := os.ReadFile(filepath.Join(f.store, "lmice0.conf.dpapi"))
		f.runPSK = ""
		for _, line := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(line, "PresharedKey = "); ok {
				f.runPSK = v
			}
		}
		return nil
	}
	serverJoinTunnelAddress = func(string) string { return f.address }
	return f
}

func (f *pskFakes) stored(t *testing.T) string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(f.store, "lmice0.conf.dpapi"))
	return string(b)
}

// left: the files in WireGuard's store beside the tunnel's sealed one.
func (f *pskFakes) left() []string {
	var names []string
	entries, _ := os.ReadDir(f.store)
	for _, e := range entries {
		if e.Name() != "lmice0.conf.dpapi" {
			names = append(names, e.Name())
		}
	}
	return names
}

func pskRequest() serverJoinRequest {
	return serverJoinRequest{Target: "admin@192.0.2.10", Name: "laptop", Private: "lmice0", PSK: true}
}

// noSecret fails when a key is in any of texts.
func noSecret(t *testing.T, where string, texts ...string) {
	t.Helper()
	for _, text := range texts {
		for _, secret := range []string{joinPrivate, joinPSK} {
			if strings.Contains(text, secret) {
				t.Errorf("a key in %s: %s", where, text)
			}
		}
	}
}

func TestServerJoinPSKKeepsTheTunnelsKey(t *testing.T) {
	f := newPSKFakes(t, false)
	was := platform.NativeWindows
	t.Cleanup(func() { platform.NativeWindows = was })
	platform.NativeWindows = true
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	args := []string{"--psk", "admin@192.0.2.10", "--name", "laptop"}
	var out strings.Builder
	if err := serverJoin(cli.Options{DryRun: true}, args, &out); !errors.Is(err, cli.ErrPlanned) || len(f.elevated) != 0 || f.hubPSK != "" {
		t.Errorf("-n: %v, elevated %d", err, len(f.elevated))
	}
	if err := serverJoin(cli.Options{Yes: true}, args, &out); err != nil || len(f.elevated) != 1 {
		t.Fatalf("%v, elevated %d\n%s", err, len(f.elevated), out.String())
	}
	// The step's request is on its command line, nothing secret in it,
	// and the step's folder is in ProgramData.
	step := f.elevated[0]
	if len(step) != 8 || step[2] != "--elevated" || filepath.Dir(step[3]) != windowsFolder("ProgramData") || step[6] != "--request" || !strings.Contains(step[7], `"host":"192.0.2.10"`) {
		t.Errorf("the step: %q", step)
	}
	noSecret(t, "the step's command line", step...)
	if !strings.Contains(out.String(), "laptop on 192.0.2.10's lmice0: preshared key yes, stored in WireGuard yes, tunnel restarted yes, handshake yes, server reached yes") {
		t.Errorf("output:\n%s", out.String())
	}
	// The tunnel's own key kept, the server's key in its [Peer], the
	// lines a join writes and no other (no ListenPort).
	if got := f.stored(t); got != pskNew {
		t.Errorf("stored:\n%s\nwant:\n%s", got, pskNew)
	}
	if left := f.left(); len(left) != 0 || f.restarts != 1 || f.hubPSK != joinPSK || f.runPSK != joinPSK {
		t.Errorf("left %v, restarts %d", left, f.restarts)
	}
	// The key went on standard input to psk --stdin alone.
	for i, c := range f.ssh {
		if strings.Contains(f.sshStdin[i], joinPSK) != strings.Contains(c, "members psk laptop --stdin --private lmice0 -y -o json") {
			t.Errorf("stdin %q for %q", f.sshStdin[i], c)
		}
	}
	noSecret(t, "the output", out.String())
	noSecret(t, "an SSH command line", f.ssh...)
	// Nor in any file lmice wrote (the change log, the tweak).
	filepath.WalkDir(home, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(p)
			noSecret(t, p, string(b))
		}
		return nil
	})
	// -o json says the same, without a key.
	os.WriteFile(filepath.Join(f.store, "lmice0.conf.dpapi"), []byte(pskOld), 0o600)
	f.hubPSK, f.runPSK = "", ""
	out.Reset()
	if err := serverJoin(cli.Options{Yes: true, JSON: true}, args, &out); err != nil {
		t.Fatal(err)
	}
	var res ServerJoinResult
	if err := json.Unmarshal([]byte(out.String()), &res); err != nil || res.Mode != "psk" || !res.PresharedKey || !res.Handshake || res.PublicKey != joinPublic {
		t.Errorf("%v %+v", err, res)
	}
	noSecret(t, "the JSON", out.String())
}

func TestServerJoinPSKThroughTheSudoWindow(t *testing.T) {
	f := newPSKFakes(t, true)
	var res ServerJoinResult
	if err := serverJoinPSKAsAdmin(pskRequest(), &res); err != nil {
		t.Fatal(err)
	}
	if !res.PresharedKey || !res.Handshake || f.stored(t) != pskNew || len(f.left()) != 0 {
		t.Errorf("%+v\n%s", res, f.stored(t))
	}
	want := "trap 'rm -f " + pskStaged + "' EXIT HUP INT TERM; umask 077; sudo -v && ~/.local/bin/lmice server members psk laptop --stdin --private lmice0 -y -o json <" + pskStaged + " >" + pskStaged + ".out 2>&1"
	if len(f.windows) != 1 || f.windows[0] != want {
		t.Errorf("window: %q", f.windows)
	}
	if f.staged != joinPSK {
		t.Errorf("staged %q", f.staged)
	}
	noSecret(t, "the window", f.windows...)
	noSecret(t, "an SSH command line", f.ssh...)
	b, _ := json.Marshal(res)
	noSecret(t, "the result", string(b))
	// No password in the window: lmice never ran there; nothing changed.
	g := newPSKFakes(t, true)
	g.sudoOK = false
	res = ServerJoinResult{}
	err := serverJoinPSKAsAdmin(pskRequest(), &res)
	if err == nil || !strings.Contains(err.Error(), "its lmice did not run in the window") || !strings.Contains(err.Error(), "nothing was changed") || g.stored(t) != pskOld || g.restarts != 0 || len(g.left()) != 0 {
		t.Errorf("%v, restarts %d, left %v", err, g.restarts, g.left())
	}
}

func TestServerJoinPSKServerRefuses(t *testing.T) {
	f := newPSKFakes(t, false)
	f.refuse = "vps: laptop has no new preshared key: error=no preshared key (wg genpsk made none, or the one given is not a key): nothing was changed"
	var res ServerJoinResult
	err := serverJoinPSKAsAdmin(pskRequest(), &res)
	if err == nil || !strings.Contains(err.Error(), "took no preshared key") || !strings.Contains(err.Error(), "the tunnel ran on throughout; nothing was changed") {
		t.Errorf("%v", err)
	}
	// The old file back, byte for byte; the tunnel never restarted.
	if f.stored(t) != pskOld || f.restarts != 0 || len(f.left()) != 0 || res.Stored || !res.Restored || res.PresharedKey {
		t.Errorf("%+v, restarts %d, left %v", res, f.restarts, f.left())
	}
	noSecret(t, "the error", err.Error())
}

func TestServerJoinPSKNeedsTheTunnelAndTheMember(t *testing.T) {
	f := newPSKFakes(t, false)
	was := platform.NativeWindows
	t.Cleanup(func() { platform.NativeWindows = was })
	platform.NativeWindows = true
	args := []string{"--psk", "admin@192.0.2.10", "--name", "laptop"}
	var out strings.Builder
	f.tunnel = false
	if err := serverJoin(cli.Options{Yes: true}, args, &out); err == nil || !strings.Contains(err.Error(), "has no tunnel lmice0") || len(f.ssh) != 0 {
		t.Errorf("no tunnel: %v, ssh %v", err, f.ssh)
	}
	f.tunnel = true
	f.members = `{"hub":"10.78.0.1/24","public_key":"` + testHubKey + `","members":[{"name":"phone","address":"10.78.0.3"}]}`
	if err := serverJoin(cli.Options{Yes: true}, args, &out); err == nil || !strings.Contains(err.Error(), "laptop is not a member there") {
		t.Errorf("not a member: %v", err)
	}
	f.members = `{"hub":"10.78.0.1/24","public_key":"` + testHubKey + `","members":[{"name":"laptop","address":"10.78.0.5"}]}`
	if err := serverJoin(cli.Options{Yes: true}, args, &out); err == nil || !strings.Contains(err.Error(), "that member is another device") {
		t.Errorf("another device's member: %v", err)
	}
	f.members = `{"hub":"10.78.0.1/24","public_key":"` + testHubKey + `","members":[{"name":"laptop","address":"10.78.0.2"}]}`
	f.help = "lmice server members psk NAME -d D -y"
	if err := serverJoin(cli.Options{Yes: true}, args, &out); err == nil || !strings.Contains(err.Error(), "update lmice there first") {
		t.Errorf("an old lmice there: %v", err)
	}
	if len(f.elevated) != 0 || f.hubPSK != "" {
		t.Errorf("elevated %d", len(f.elevated))
	}
	// In the step: a member whose key is not this tunnel's.
	f.members = `{"hub":"10.78.0.1/24","public_key":"` + testHubKey + `","members":[{"name":"laptop","address":"10.78.0.2","public_key":"` + joinPSK + `"}]}`
	var res ServerJoinResult
	if err := serverJoinPSKAsAdmin(pskRequest(), &res); err == nil || !strings.Contains(err.Error(), "not this PC's tunnel key") || f.stored(t) != pskOld || len(f.left()) != 0 {
		t.Errorf("another key: %v", err)
	}
	// In the step: no stored tunnel.
	os.Remove(filepath.Join(f.store, "lmice0.conf.dpapi"))
	if err := serverJoinPSKAsAdmin(pskRequest(), &res); err == nil || !strings.Contains(err.Error(), "no stored tunnel lmice0") {
		t.Errorf("no stored tunnel: %v", err)
	}
	// --endpoint is a new tunnel's.
	var u cli.UsageError
	if _, _, err := parseServerJoin([]string{"--psk", "admin@192.0.2.10", "--endpoint", "vps.example"}); !errors.As(err, &u) {
		t.Errorf("--endpoint: %v", err)
	}
}

func TestServerJoinPSKAfterTheServerTookIt(t *testing.T) {
	f := newPSKFakes(t, false)
	serverJoinWait = 300 * time.Millisecond
	f.udpBlocked = true
	var res ServerJoinResult
	if err := serverJoinPSKAsAdmin(pskRequest(), &res); err != nil {
		t.Fatal(err)
	}
	// Both ends have the new key; the way on and the way back are named.
	if !res.PresharedKey || res.Handshake || !res.Stored || f.stored(t) != pskNew || len(res.Problems) != 1 {
		t.Fatalf("%+v", res)
	}
	p := res.Problems[0]
	for _, want := range []string{"took the new preshared key for laptop", "the tunnel is down", "sc.exe stop WireGuardTunnel$lmice0, then sc.exe start WireGuardTunnel$lmice0", "/etc/wireguard/lmice0.conf.bak-DATE", "wg set lmice0 peer " + joinPublic + " preshared-key /dev/null", "rename lmice0.conf.dpapi.lmice-old to lmice0.conf.dpapi"} {
		if !strings.Contains(p, want) {
			t.Errorf("no %q in:\n%s", want, p)
		}
	}
	if left := f.left(); len(left) != 1 || left[0] != "lmice0.conf.dpapi.lmice-old" {
		t.Errorf("left %v", left)
	}
	noSecret(t, "the problem", p)
	// A restart that fails says so, with the same way back.
	g := newPSKFakes(t, false)
	g.restartErr = errors.New("WireGuardTunnel$lmice0 did not start again in 30s")
	res = ServerJoinResult{}
	if err := serverJoinPSKAsAdmin(pskRequest(), &res); err != nil || len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "did not start again") || res.Restarted {
		t.Errorf("%v %+v", err, res)
	}
}

func TestServerJoinPSKWhenTheAnswerIsLost(t *testing.T) {
	// The server took the key, its answer lost: the new file's handshake
	// shows it did.
	f := newPSKFakes(t, false)
	f.answerLost = true
	var res ServerJoinResult
	if err := serverJoinPSKAsAdmin(pskRequest(), &res); err != nil || !res.PresharedKey || !res.Handshake || f.stored(t) != pskNew || f.restarts != 1 {
		t.Errorf("%v %+v", err, res)
	}
	// The server did not take it, and said nothing: the old file again.
	g := newPSKFakes(t, false)
	serverJoinWait = 300 * time.Millisecond
	g.takes = false
	res = ServerJoinResult{}
	err := serverJoinPSKAsAdmin(pskRequest(), &res)
	if err == nil || !strings.Contains(err.Error(), "did not take the preshared key") || !strings.Contains(err.Error(), "back on its old file and makes its handshake; nothing was changed") {
		t.Errorf("%v", err)
	}
	if g.stored(t) != pskOld || g.restarts != 2 || len(g.left()) != 0 || !res.Restored || !res.Handshake || res.PresharedKey {
		t.Errorf("%+v, restarts %d, left %v", res, g.restarts, g.left())
	}
}

func TestServerJoinRunningReadsTheTunnelAsData(t *testing.T) {
	good := "[Interface]\nPrivateKey = " + joinPrivate + "\nListenPort = 51000\n\n[Peer]\nPublicKey = " + testHubKey + "\nAllowedIPs = 10.78.0.0/24, 192.168.10.0/24\nEndpoint = 192.0.2.10:51820\nPersistentKeepalive = 25\n"
	c, err := serverJoinRunning(good, testHubKey)
	if err != nil || c.private != joinPrivate || c.peerKey != testHubKey || c.endpoint != "192.0.2.10:51820" || c.allowed != "10.78.0.0/24, 192.168.10.0/24" || c.keepalive != 25 {
		t.Errorf("%v %+v", err, c)
	}
	for _, bad := range []struct{ text, want string }{
		{strings.Replace(good, joinPrivate, "nokey", 1), "no key of its own"},
		{good + "\n[Peer]\nPublicKey = " + joinPublic + "\n", "2 peers"},
		{strings.Replace(good, testHubKey, joinPublic, 1), "is not the hub"},
		{strings.Replace(good, "192.0.2.10:51820", "x;calc:51820", 1), "not a host and port"},
		{strings.Replace(good, "10.78.0.0/24, ", "::/0, ", 1), "not IPv4 networks"},
		{strings.Replace(good, "25", "forever", 1), "not seconds"},
	} {
		_, err := serverJoinRunning(bad.text, testHubKey)
		if err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("%v, want %q", err, bad.want)
		}
		if err != nil {
			noSecret(t, "an error", err.Error())
		}
	}
}

// pskRevertRequest is a join --psk to a hub whose lmice has a way back.
func pskRevertRequest() serverJoinRequest {
	r := pskRequest()
	r.Revert = true
	return r
}

// A refusal is the hub's status, never its words: an older hub's failure
// that says "nothing was changed" is not known to have changed nothing, so
// the new file is tried, and without a handshake the old one comes back.
func TestServerJoinPSKJudgesTheStatusNotTheWords(t *testing.T) {
	f := newPSKFakes(t, false)
	serverJoinWait = 300 * time.Millisecond
	f.failText = "vps: laptop has no new preshared key: nothing was changed"
	var res ServerJoinResult
	err := serverJoinPSKAsAdmin(pskRequest(), &res)
	if err == nil || !strings.Contains(err.Error(), "did not take the preshared key") || f.restarts != 2 || !res.Restored || f.stored(t) != pskOld {
		t.Errorf("%v %+v, restarts %d", err, res, f.restarts)
	}
	for in, want := range map[string][3]any{
		`{"status":"set","preshared_key":true}`:                       {true, false, "taken"},
		`{"preshared_key":true}`:                                      {true, false, "taken"},
		`{"status":"refused","error":"x \u001b[2Jy"}`:                 {false, true, "x [2Jy"},
		`{"error":{"code":"usage","message":"unexpected"}}`:           {false, true, "unexpected"},
		`{"error":{"code":"failed","message":"nothing was changed"}}`: {false, false, "nothing was changed"},
		`{"status":"unknown","error":"could not write"}`:              {false, false, "could not write"},
		`Connection closed`:                                           {false, false, "Connection closed"},
	} {
		took, refused, said := serverJoinPSKAnswer(in, nil)
		if took != want[0] || refused != want[1] || said != want[2] {
			t.Errorf("%s: %v %v %q", in, took, refused, said)
		}
	}
}

// The hub took the key with its way back armed and the new file makes no
// handshake: this PC goes back to its old file, and the hub's timer puts
// its old key back; both ends are as they were, and no tweak is recorded.
func TestServerJoinPSKRevertFires(t *testing.T) {
	f := newPSKFakes(t, false)
	serverJoinWait = 300 * time.Millisecond
	serverJoinRevertAfter = 300 * time.Millisecond
	t.Cleanup(func() { serverJoinRevertAfter = 5 * time.Minute })
	f.newFails = true
	var res ServerJoinResult
	err := serverJoinPSKAsAdmin(pskRevertRequest(), &res)
	if err == nil || !strings.Contains(err.Error(), "its timer put the key it had back by itself") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Errorf("%v", err)
	}
	if !f.reverted || f.hubPSK != "" || f.stored(t) != pskOld || len(f.left()) != 0 || !res.Restored || !res.Handshake || res.PresharedKey || f.confirms != 0 {
		t.Errorf("%+v, reverted %v, left %v", res, f.reverted, f.left())
	}
	if !strings.Contains(f.ssh[len(f.ssh)-1], "members psk laptop --stdin --private lmice0 --revert-after 0s -y -o json") {
		t.Errorf("ssh: %q", f.ssh)
	}
}

// After its handshake this PC confirms, which stops the hub's way back.
func TestServerJoinPSKConfirmCancelsTheRevert(t *testing.T) {
	f := newPSKFakes(t, false)
	var res ServerJoinResult
	if err := serverJoinPSKAsAdmin(pskRevertRequest(), &res); err != nil {
		t.Fatal(err)
	}
	if !res.Handshake || !res.PresharedKey || !res.Confirmed || f.confirms != 1 || !f.confirmed || f.armed || f.reverted || f.stored(t) != pskNew {
		t.Errorf("%+v, confirms %d", res, f.confirms)
	}
	if !strings.Contains(textServerJoinPSK(res), "the hub keeps the key") {
		t.Errorf("%s", textServerJoinPSK(res))
	}
	// A hub with sudo by password only is not asked again: its timer sees
	// the handshake.
	g := newPSKFakes(t, true)
	res = ServerJoinResult{}
	if err := serverJoinPSKAsAdmin(pskRevertRequest(), &res); err != nil {
		t.Fatal(err)
	}
	if !res.Handshake || res.Confirmed || g.confirms != 0 || len(res.Next) != 1 || !strings.Contains(res.Next[0], "revert timer sees this PC's handshake") {
		t.Errorf("%+v, confirms %d", res, g.confirms)
	}
	if len(g.windows) != 1 || !strings.Contains(g.windows[0], "--revert-after 300s") {
		t.Errorf("window: %q", g.windows)
	}
}

// A hub whose lmice has no way back: the join warns before it asks, sends
// no --revert-after, and a missing handshake leaves both ends on the new
// key, said with the way back; no tweak is recorded for it.
func TestServerJoinPSKOldHub(t *testing.T) {
	f := newPSKFakes(t, false)
	was := platform.NativeWindows
	t.Cleanup(func() { platform.NativeWindows = was })
	platform.NativeWindows = true
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	serverJoinWait = 300 * time.Millisecond
	f.newFails = true
	var out strings.Builder
	err := serverJoin(cli.Options{Yes: true}, []string{"--psk", "admin@192.0.2.10", "--name", "laptop"}, &out)
	if !errors.Is(err, cli.ErrFound) || !strings.Contains(out.String(), "the tunnel is down until it makes a handshake") || strings.Contains(out.String(), "tweak wireguard-lmice0-psk") {
		t.Errorf("%v\n%s", err, out.String())
	}
	for _, c := range f.ssh {
		if strings.Contains(c, "--revert-after") || strings.Contains(c, "--confirm") {
			t.Errorf("an old hub asked: %s", c)
		}
	}
	// With its way back, the same join records the tweak after the
	// handshake.
	g := newPSKFakes(t, false)
	g.help = "lmice server members psk NAME --stdin --revert-after 5m -d D -y"
	out.Reset()
	if err := serverJoin(cli.Options{Yes: true}, []string{"--psk", "admin@192.0.2.10", "--name", "laptop"}, &out); err != nil || !strings.Contains(out.String(), "tweak wireguard-lmice0-psk") || !g.confirmed {
		t.Errorf("%v\n%s", err, out.String())
	}
}
