package main

import (
	"bufio"
	"errors"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const desktopTestKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// desktopTestComponent is a desktop viewer's component file: lmice names no
// viewer of its own (ADR 0114).
const desktopTestComponent = `id = "example.viewer"
display_name = "Example Viewer"

[bridge]
command = "exampleviewer"
install = "lmice tools install exampleviewer --device {device}"
install_windows = "its own install line for Windows"

[bridge.capabilities]
"desktop.serve" = ["serve", "--until-stdin-closes"]
`

// desktopTestViewer points this build's components at a folder holding the
// test's viewer only.
func desktopTestViewer(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "exampleviewer.toml"), []byte(desktopTestComponent), 0o644); err != nil {
		t.Fatal(err)
	}
	old := componentsDir
	t.Cleanup(func() { componentsDir = old })
	componentsDir = func() string { return dir }
}

// desktopHome is a reaching PC (reachHome) whose ssh, probe and browser are
// replaced: nothing reaches a device or opens a browser.
func desktopHome(t *testing.T) (urls chan string) {
	t.Helper()
	reachHome(t, twoDevices)
	desktopTestViewer(t)
	reachExec = func(args []string) (int, error) { t.Fatalf("passed on to the fleet: %v", args); return 0, nil }
	oldAsk, oldSSH, oldBrowser, oldGrace := desktopAsk, desktopSSH, desktopBrowser, desktopGrace
	t.Cleanup(func() { desktopAsk, desktopSSH, desktopBrowser, desktopGrace = oldAsk, oldSSH, oldBrowser, oldGrace })
	desktopAsk = func(args []string, _ string) (string, string, error) {
		return "home=/home/u\nviewer=yes\n", "", nil
	}
	desktopSSH = func(args []string) (*exec.Cmd, error) { t.Fatalf("ssh started: %v", args); return nil, nil }
	urls = make(chan string, 1)
	desktopBrowser = func(url string) error { urls <- url; return nil }
	desktopGrace = 50 * time.Millisecond
	return urls
}

// The desktop is this machine's browser showing another device: it runs
// here, -d D included, on a PC and on a Mac, never with the fleet's lmice.
func TestDesktopRunsHereNeverOnTheFleet(t *testing.T) {
	for _, system := range []string{"windows", "mac"} {
		goOnlyAs(t, system)
		for _, args := range [][]string{{"desktop", "homeserver"}, {"desktop", "-d", "homeserver"}, {"desktop", "--device", "macbox", "--display", ":1"}} {
			name, opts, err := cli.Parse(args)
			if err != nil {
				t.Fatal(err)
			}
			if reachWanted(name, opts) {
				t.Errorf("%s %v: passed on to the fleet", system, args)
			}
		}
	}
	goOnlyAs(t, "windows")
	// Run end to end on a PC with a reach list: the probe goes to the
	// device named, never a command line to the fleet's lmice.
	desktopHome(t)
	var asked []string
	desktopAsk = func(args []string, _ string) (string, string, error) {
		asked = args
		return "", "", errors.New("exit status 255")
	}
	err := run([]string{"desktop", "-d", "macbox"}, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "macbox did not answer") || !strings.Contains(err.Error(), "lmice fleet reach") {
		t.Fatalf("err %v", err)
	}
	if asked[len(asked)-2] != "mac@100.64.0.2" || asked[len(asked)-1] != desktopProbeScript("exampleviewer") || !slices.Contains(asked, "HostKeyAlias=macbox") {
		t.Fatalf("probe: %v", asked)
	}
}

func TestDesktopRefusesWhatItCannotShow(t *testing.T) {
	desktopHome(t)
	for _, c := range []struct {
		args []string
		want string
		code int
	}{
		{[]string{"desktop"}, "one device", 2},
		{[]string{"desktop", "homeserver", "macbox"}, "one device", 2},
		{[]string{"desktop", "homeserver", "--fleet"}, "one device", 2},
		{[]string{"desktop", "homeserver", "--display", "localhost:0"}, "--display must look like", 2},
		{[]string{"desktop", "homeserver", "--display", ":0; id"}, "--display must look like", 2},
		{[]string{"desktop", "homeserver", "--display=$(id)"}, "--display must look like", 2},
		{[]string{"desktop", "homeserver", "--nope"}, "unexpected", 2},
		// Only the devices this PC reaches.
		{[]string{"desktop", "oldlaptop"}, "homeserver, macbox", 2},
	} {
		err := run(c.args, &strings.Builder{})
		if err == nil || !strings.Contains(err.Error(), c.want) || cli.ExitCode(err) != c.code {
			t.Errorf("%v: %v (exit %d)", c.args, err, cli.ExitCode(err))
		}
	}
	// Passed on by another machine, or asked over SSH without a terminal:
	// a browser on this machine is not opened for it.
	t.Setenv("LMICE_REACHED", "1")
	if err := run([]string{"desktop", "homeserver"}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "at this machine's keyboard") {
		t.Errorf("passed on: %v", err)
	}
	t.Setenv("LMICE_REACHED", "")
	t.Setenv("SSH_CONNECTION", "100.64.0.1 5000 100.64.0.9 22")
	if err := run([]string{"desktop", "homeserver"}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "at this machine's keyboard") {
		t.Errorf("over SSH: %v", err)
	}
	t.Setenv("SSH_CONNECTION", "")
	// What the device answers.
	for answer, want := range map[string]string{
		"home=/home/u\n":                          "no Example Viewer in ~/.local/bin/exampleviewer",
		"home=/home/u\nviewer=no\n":               "lmice tools install exampleviewer --device homeserver",
		"home=/home/u\nviewer=yes\ndata=local\n":  `keeps its data on it (data = "local"`,
		"home=relative\nviewer=yes\n":             "did not answer",
		"home=/home/it's\nviewer=yes\n":           "did not answer",
		"viewer=yes\n":                            "did not answer",
		"home=/home/u\nviewer=yes; rm -rf ~\n":    "no Example Viewer",
		"home=/home/u\nviewer=yes\nnot-a-line\n":  "",
		"home=/home/u\r\nviewer=yes\r\n":          "",
		"home=/home/u\nviewer=yes\ndata=shared\n": "",
	} {
		answer := answer
		desktopAsk = func([]string, string) (string, string, error) { return answer, "", nil }
		viewer, err := desktopViewer()
		if err != nil {
			t.Fatal(err)
		}
		_, err = desktopProbe("/k", "/kh", reachDevice{"homeserver", "ops@100.64.0.1"}, viewer)
		switch {
		case want == "" && err != nil:
			t.Errorf("%q refused: %v", answer, err)
		case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("%q: %v, want %q", answer, err, want)
		}
	}
}

// The probe script on a real shell, in a home made for the test: the home,
// whether the viewer is there, and the data mark.
func TestDesktopProbeScriptReadsTheDevice(t *testing.T) {
	needsPOSIXShell(t)
	home := t.TempDir()
	run := func() map[string]string {
		t.Helper()
		cmd := exec.Command("sh", "-c", desktopProbeScript("exampleviewer"))
		cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v %s", err, out)
		}
		return lineValues(string(out))
	}
	if got := run(); got["home"] != home || got["viewer"] != "" || got["data"] != "" {
		t.Fatalf("bare home: %v", got)
	}
	viewer := filepath.Join(home, ".local", "bin", "exampleviewer")
	os.MkdirAll(filepath.Dir(viewer), 0o755)
	os.WriteFile(viewer, []byte("#!/bin/sh\n"), 0o755)
	os.MkdirAll(filepath.Join(home, ".config", "linuxmice"), 0o700)
	os.WriteFile(filepath.Join(home, ".config", "linuxmice", "data.toml"), []byte("# the mark\ndata = \"local\"\n"), 0o600)
	if got := run(); got["viewer"] != "yes" || got["data"] != "local" {
		t.Fatalf("viewer and mark: %v", got)
	}
}

// The session's ssh: the fleet's policy (no config file, this machine's key,
// the pinned host key, no agent or X11) with exactly one forward, as
// OpenSSH itself reads it.
func TestDesktopSSHArgsAreOpenSSHs(t *testing.T) {
	needsPOSIXShell(t)
	ssh, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no ssh here")
	}
	args := desktopSSHArgs("/x/id_ed25519", "/home/a b/known_hosts", reachDevice{"homeserver", "ops@100.64.0.1"}, "127.0.0.1:47811:/home/u/.local/state/linuxmice/desktop/viewer.sock", "exec viewer")
	if args[len(args)-3] != "--" || args[len(args)-2] != "ops@100.64.0.1" || args[len(args)-1] != "exec viewer" {
		t.Fatalf("args: %v", args)
	}
	out, err := exec.Command(ssh, append([]string{"-G"}, args[:len(args)-1]...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh -G: %v %s", err, out)
	}
	text := string(out)
	for _, want := range []string{"hostname 100.64.0.1", "user ops", "hostkeyalias homeserver", "userknownhostsfile /home/a b/known_hosts\n", "batchmode yes", "stricthostkeychecking true", "identitiesonly yes", "globalknownhostsfile none", "forwardagent no", "forwardx11 no", "permitlocalcommand no", "exitonforwardfailure yes", "clearallforwardings no", "localforward [127.0.0.1]:47811 /home/u/.local/state/linuxmice/desktop/viewer.sock\n", "requesttty false"} {
		if !strings.Contains(text, want) {
			t.Errorf("ssh -G has no %q", want)
		}
	}
	// ssh -G prints a forward to a socket also as a dynamicforward line of
	// the same address (its dump takes a forward without a host for one;
	// OpenSSH 9.6); a real one would be a second forward on that port, which
	// ExitOnForwardFailure would stop.
	if strings.Count(text, "localforward ") != 1 || strings.Contains(text, "remoteforward ") || strings.Count(text, "dynamicforward ") > 1 || strings.Contains(text, "dynamicforward ") && !strings.Contains(text, "dynamicforward [127.0.0.1]:47811\n") {
		t.Errorf("forwards: %s", text)
	}
	// The probe and the fleet's commands still clear every forward.
	out, _ = exec.Command(ssh, append([]string{"-G"}, reachSSHOptions("/x/k", "/kh", reachDevice{"homeserver", "ops@100.64.0.1"}, false)...)...).CombinedOutput()
	if !strings.Contains(string(out), "clearallforwardings yes") {
		t.Errorf("reach's ssh: %s", out)
	}
}

// fakeViewer is the device's viewer as the tunnel reaches it: /info with the
// session's cookie, the page's key exchange, and a stream that stays open.
func fakeViewer(t *testing.T, port string, clipboard bool) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" && r.URL.Query().Get("k") == desktopTestKey {
			http.SetCookie(w, &http.Cookie{Name: "rov", Value: desktopTestKey, Path: "/"})
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if c, err := r.Cookie("rov"); err != nil || c.Value != desktopTestKey {
			http.Error(w, "no key: open the address serve printed (ready key=KEY) through your SSH tunnel", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/info":
			fmt.Fprintf(w, `{"width": 1920, "height": 1080, "error": "", "clipboard": %v}`, clipboard)
		case "/stream":
			w.Header().Set("Content-Type", "multipart/x-mixed-replace; boundary=rovframe")
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		default:
			fmt.Fprint(w, "<html>viewer</html>")
		}
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
}

// desktopFakeSSH is ssh for a session: it serves the fake viewer on the
// port the -L forward names and, like the real one, prints the viewer's
// ready line and runs until its input closes.
// An empty script is a device that refuses the forward: nothing answers on
// it, and ssh says so.
func desktopFakeSSH(t *testing.T, got *[]string, clipboard bool, script string) {
	refused := script == ""
	if refused {
		script = "echo 'ready key=" + desktopTestKey + "'; echo 'channel 2: open failed: connect failed: open failed' >&2; cat >/dev/null"
	}
	desktopSSH = func(args []string) (*exec.Cmd, error) {
		*got = args
		for i, a := range args {
			if a == "-L" && i+1 < len(args) && !refused {
				fakeViewer(t, strings.Split(args[i+1], ":")[1], clipboard)
			}
		}
		return exec.Command("sh", "-c", script), nil
	}
}

// A whole session against a fake ssh and viewer: the viewer is started on
// its socket, the tunnel checked with the session's key, the browser
// opened on the relay, and closing the tab (its stream ends) ends it.
func TestDesktopSessionEndsWhenTheTabCloses(t *testing.T) {
	urls := desktopHome(t)
	var args []string
	desktopFakeSSH(t, &args, true, "echo 'ready key="+desktopTestKey+"'; cat >/dev/null")
	out := &syncBuilder{}
	done := make(chan error, 1)
	go func() { done <- run([]string{"desktop", "homeserver"}, out) }()
	var url string
	select {
	case url = <-urls:
	case err := <-done:
		t.Fatalf("ended before the browser: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("no browser opened")
	}
	if !strings.HasPrefix(url, "http://127.0.0.1:") || !strings.HasSuffix(url, "/?k="+desktopTestKey) {
		t.Fatalf("url %s", url)
	}
	remote := args[len(args)-1]
	if remote != `exec "$HOME/.local/bin/exampleviewer" 'serve' '--until-stdin-closes' --socket '/home/u/.local/state/linuxmice/desktop/viewer.sock' --display ':0'` || args[len(args)-2] != "ops@100.64.0.1" {
		t.Fatalf("remote: %v", args)
	}
	if !slices.Contains(args, "ExitOnForwardFailure=yes") || slices.Contains(args, "ClearAllForwardings=yes") {
		t.Fatalf("ssh: %v", args)
	}
	// The browser: the key for a cookie, the page, then the stream.
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	resp, err := browser.Get(url)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("page: %v %v", resp, err)
	}
	resp.Body.Close()
	page := strings.TrimSuffix(strings.TrimPrefix(url, "http://"), "/?k="+desktopTestKey)
	stream, err := net.Dial("tcp", page)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(stream, "GET /stream HTTP/1.1\r\nHost: %s\r\nCookie: rov=%s\r\n\r\n", page, desktopTestKey)
	status, _ := bufio.NewReader(stream).ReadString('\n')
	if !strings.Contains(status, "200") {
		t.Fatalf("stream: %q", status)
	}
	// Open, it keeps the session: past the grace nothing ends.
	select {
	case err := <-done:
		t.Fatalf("ended with the tab open: %v", err)
	case <-time.After(4 * desktopGrace):
	}
	stream.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the session did not end with the tab")
	}
	text := out.String()
	if !strings.Contains(text, "open in your browser") || !strings.Contains(text, "Copy and paste go both ways") || !strings.Contains(text, "the browser tab was closed") {
		t.Fatalf("output:\n%s", text)
	}
}

// ssh ending ends the session; a viewer without a clipboard is said; and a
// tunnel the device refuses says how to renew the PC's key line.
func TestDesktopSessionEndsAndRefusalsSayWhatToDo(t *testing.T) {
	urls := desktopHome(t)
	var args []string
	desktopFakeSSH(t, &args, false, "echo 'ready key="+desktopTestKey+"'")
	out := &syncBuilder{}
	if err := run([]string{"desktop", "homeserver"}, out); err != nil {
		t.Fatal(err)
	}
	<-urls
	if text := out.String(); !strings.Contains(text, "Copy and paste are off") || !strings.Contains(text, "The session with homeserver ended") {
		t.Fatalf("output:\n%s", text)
	}
	// The tunnel refused: nothing answers on the forward.
	desktopFakeSSH(t, &args, false, "")
	err := run([]string{"desktop", "homeserver"}, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "open failed") || !strings.Contains(err.Error(), "lmice fleet reach "+strings.ToLower(platform.DeviceName(""))+" -y") {
		t.Fatalf("refused tunnel: %v", err)
	}
	// The viewer does not start, or says something else.
	desktopFakeSSH(t, &args, false, "echo 'exampleviewer: cannot open display :0' >&2; exit 1")
	if err := run([]string{"desktop", "homeserver"}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "cannot open display") {
		t.Fatalf("no viewer: %v", err)
	}
	desktopFakeSSH(t, &args, false, "echo 'ready key=../../etc'; cat >/dev/null")
	if err := run([]string{"desktop", "homeserver"}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "malformed key") {
		t.Fatalf("bad key: %v", err)
	}
}

// A Mac in a fleet shows the desktop of any device its fleet file reaches
// directly, with its own fleet key.
func TestDesktopOnAMacReachesTheFleetFilesDevices(t *testing.T) {
	macHome(t)
	desktopTestViewer(t)
	oldAsk := desktopAsk
	t.Cleanup(func() { desktopAsk = oldAsk })
	var asked []string
	desktopAsk = func(args []string, _ string) (string, string, error) {
		asked = args
		return "home=/home/c\n", "", nil
	}
	err := run([]string{"desktop", "srv2"}, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "no Example Viewer") || asked[len(asked)-2] != "sam@100.64.0.3" {
		t.Fatalf("err %v, asked %v", err, asked)
	}
	// Reached through another device, or a Windows PC: not one it shows.
	for _, name := range []string{"box", "pc"} {
		if err := run([]string{"desktop", name}, &strings.Builder{}); cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "srv1, srv2") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The key line fleet reach writes, on a real OpenSSH server of this
// machine's own (a test sshd on 127.0.0.1, as this user, in a test folder):
// it lets the session's forward to a Unix socket through with
// desktopSSHArgs, and the older line without forwarding does not.
func TestTheReachLineLetsTheDesktopTunnelThroughARealSSHD(t *testing.T) {
	sshd := "/usr/sbin/sshd"
	ssh, err := exec.LookPath("ssh")
	keygen, err2 := exec.LookPath("ssh-keygen")
	if _, err3 := os.Stat(sshd); err != nil || err2 != nil || err3 != nil {
		t.Skip("no OpenSSH server or client here")
	}
	dir, err := os.MkdirTemp("", "rov")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	for _, k := range []string{"host", "pc"} {
		if out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(dir, k)).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	hostPub, _ := os.ReadFile(filepath.Join(dir, "host.pub"))
	pcPub, _ := os.ReadFile(filepath.Join(dir, "pc.pub"))
	blob := strings.Fields(string(pcPub))[1]
	port, _ := freeLoopbackPort()
	config := fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nPidFile %s\nAuthorizedKeysFile %s\nUsePAM no\nStrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
		port, filepath.Join(dir, "host"), filepath.Join(dir, "sshd.pid"), filepath.Join(dir, "authorized_keys"))
	os.WriteFile(filepath.Join(dir, "sshd_config"), []byte(config), 0o600)
	os.WriteFile(filepath.Join(dir, "known_hosts"), []byte("testdevice "+strings.Join(strings.Fields(string(hostPub))[:2], " ")+"\n"), 0o600)
	server := exec.Command(sshd, "-D", "-f", filepath.Join(dir, "sshd_config"), "-E", filepath.Join(dir, "sshd.log"))
	if err := server.Start(); err != nil {
		t.Skipf("the test sshd does not start here: %v", err)
	}
	t.Cleanup(func() { server.Process.Kill(); server.Wait() })
	up := false
	for i := 0; i < 50 && !up; i++ {
		if c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port)); err == nil {
			c.Close()
			up = true
		} else {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if !up {
		log, _ := os.ReadFile(filepath.Join(dir, "sshd.log"))
		t.Skipf("the test sshd does not listen here: %s", log)
	}
	// The viewer's socket on the "device".
	socket := filepath.Join(dir, "v.sock")
	viewer, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer viewer.Close()
	go func() {
		for {
			c, err := viewer.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("viewer\n"))
			c.Close()
		}
	}()
	me := os.Getenv("USER")
	if me == "" {
		t.Skip("no USER")
	}
	through := func(line string) string {
		t.Helper()
		os.WriteFile(filepath.Join(dir, "authorized_keys"), []byte(line+"\n"), 0o600)
		local, _ := freeLoopbackPort()
		args := desktopSSHArgs(filepath.Join(dir, "pc"), filepath.Join(dir, "known_hosts"), reachDevice{"testdevice", me + "@127.0.0.1"}, fmt.Sprintf("127.0.0.1:%d:%s", local, socket), "sleep 5")
		cmd := exec.Command(ssh, append([]string{"-p", strconv.Itoa(port)}, args...)...)
		var errs strings.Builder
		cmd.Stderr = &errs
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { cmd.Process.Kill(); cmd.Wait() }()
		for i := 0; i < 50; i++ {
			c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(local))
			if err != nil {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			got, _ := bufio.NewReader(c).ReadString('\n')
			c.Close()
			return got
		}
		t.Fatalf("no tunnel: %s", errs.String())
		return ""
	}
	ip := net.ParseIP("127.0.0.1")
	if got := through(reachEntry(ip, blob, "pc")); got != "viewer\n" {
		t.Fatalf("the new line: %q", got)
	}
	if got := through(reachEntryBefore(ip, blob, "pc")); got != "" {
		t.Fatalf("the old line let the tunnel through: %q", got)
	}
}

// syncBuilder is a strings.Builder a session writes to while the test reads.
type syncBuilder struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuilder) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuilder) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
