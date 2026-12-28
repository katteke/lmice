package main

// `lmice desktop DEVICE` where lmice is its Go part alone: lmice.exe on a
// PC that reaches the fleet one way (reach.go), and lmice on macOS. Built
// after RustDesk's copy and paste failed between a laptop and a server:
// copy and paste to a remote desktop is essential.
//
// A fleet device's desktop in this machine's browser, clipboard text both
// ways, through the desktop viewer (ADR 0075: the integration whose
// component answers desktop.serve, ADR 0114), as the whole lmice's `lmice
// desktop` does it from a Linux controller (crates/lmice/src/features/
// desktop.rs): one SSH login asks the device for its home, its viewer and
// its data mark; a second runs the viewer's words there with a private Unix
// socket and forwards a loopback port here to it. lmice passes the browser's connections on to that port, opens the
// browser with the session's one-time key, and ends the session on Enter,
// Ctrl+C, the browser tab closed, or the SSH session ending; closing ssh's
// input stops the viewer. Nothing listens on the network on either side.
//
// It always runs here, never with a fleet device's lmice (reachWanted):
// the browser and the screen it shows are this machine's. The logins use
// this machine's own key and the host keys it pinned (reachSSHBase), so
// the device's line for that key must allow port forwarding: `lmice fleet
// reach` writes it with port-forwarding (reachEntry).

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// desktopServe is the capability the desktop viewer answers.
const desktopServe = "desktop.serve"

var (
	desktopDisplayPattern = regexp.MustCompile(`^:[0-9]{1,3}(\.[0-9]{1,2})?$`)
	desktopKeyPattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// desktopProbeScript asks the device for its home, whether it has the
// viewer (command, a plain name) where lmice tools install puts it, and its
// own data mark (ADR 0120: data = "local" in its data.toml).
func desktopProbeScript(command string) string {
	return `printf 'home=%s\n' "$HOME"; [ -x "$HOME/.local/bin/` + command + `" ] && echo viewer=yes; grep -qx 'data = "local"' "${XDG_CONFIG_HOME:-$HOME/.config}/linuxmice/data.toml" 2>/dev/null && echo data=local; true`
}

// desktopViewer is the integration answering desktop.serve in this build's
// components, unless integrations.toml turns it off.
func desktopViewer() (bridgeAnswer, error) {
	home, _ := os.UserHomeDir()
	dir := componentsDir()
	if a, ok := bridgeFor(dir, desktopServe, disabledIntegrations(home)); ok {
		return a, nil
	}
	return bridgeAnswer{}, fmt.Errorf("no integration answers %s here (%s): a desktop viewer's component file says it does, and lmice integrations names the ones this lmice knows", desktopServe, cmp.Or(dir, "this build has no component files"))
}

// Variables, so a test never reaches a device, starts ssh or opens a
// browser.
var (
	// desktopAsk runs ssh with these arguments (and stdin, none when
	// empty) and returns its output.
	desktopAsk = func(args []string, stdin string) (stdout, stderr string, err error) {
		ssh, err := sshProgram()
		if err != nil {
			return "", "", err
		}
		var out, errs bytes.Buffer
		cmd := exec.Command(ssh, args...)
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		cmd.Stdout, cmd.Stderr = &out, &errs
		err = runSSHClient(cmd)
		return out.String(), errs.String(), err
	}
	// desktopSSH is the ssh that carries the session.
	desktopSSH = func(args []string) (*exec.Cmd, error) {
		ssh, err := sshProgram()
		if err != nil {
			return nil, err
		}
		return exec.Command(ssh, args...), nil
	}
	// desktopBrowser opens a URL in this machine's default browser, the URL
	// as one argument, never through a shell.
	desktopBrowser = func(url string) error {
		switch {
		case platform.NativeWindows:
			return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Run()
		case platform.NativeMac:
			return exec.Command("open", url).Run()
		}
		return exec.Command("xdg-open", url).Run()
	}
	// desktopGrace is how long the page may be gone before the session
	// ends: a reload is back within it.
	desktopGrace = 10 * time.Second
	// desktopReadyWait is how long the viewer may take to say it is ready.
	desktopReadyWait = 30 * time.Second
)

// cmdDesktop is `lmice desktop` in the command table (main.go): its help and how it runs.
var cmdDesktop = Command{
	// lmice.exe's and lmice on macOS's; on Linux `lmice desktop` is the
	// whole lmice's (crates/lmice), so the first example is its guide
	// line and the guide does not list it twice.
	Name:    "desktop",
	About:   "A fleet device's desktop in this machine's browser, clipboard text both ways (the desktop viewer integration over SSH: the one whose component answers desktop.serve): an SSH login with this machine's own key and pinned host keys runs the viewer on the device and forwards a loopback port here to its private socket (or 127.0.0.1:47800 on a plain Windows device), the browser opens with the session's one-time key, and closing the tab, Enter or Ctrl+C ends it and the viewer; nothing listens on the network. The device needs the viewer (lmice integrations names it and its install) and an X11 desktop on Linux (or the viewer for Windows on Windows); a PC's key line needs port forwarding (fleet reach writes it; an older line is renewed by running fleet reach again)",
	Example: "lmice desktop --device D; lmice desktop server1; lmice desktop server1 --display :1",
	Data:    dataShows,
	words:   true,
	options: "Options: DEVICE or -d DEVICE (one of the devices this machine reaches), --display :N (the X display there, default :0), -o json (the session's address, then it runs until ended)\n",
	run:     runDesktop,
	Systems: []string{"windows", "mac"},
}

// runDesktop: `lmice desktop DEVICE [--display :0]` (or -d DEVICE).
func runDesktop(opts cli.Options, out io.Writer) error {
	if !platform.GoOnly() {
		// On Linux this program shows Linux, macOS and plain Windows fleet
		// devices (desktopwindows.go).
		return desktopFromLinux(opts, out)
	}
	name, display, err := desktopArgs(opts)
	if err != nil {
		return err
	}
	this := platform.DeviceName("")
	if os.Getenv(reachedVar) != "" || overSSH() && !reachTTY() {
		return fmt.Errorf("lmice desktop opens a browser on the machine it runs on, and %s on %s was asked by another machine (passed on, or over SSH without a terminal): run it at this machine's keyboard", platform.GoOnlyName(), this)
	}
	d, err := desktopDevice(name, this)
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	_, key, known := reachFiles(home)
	if f, ok := reachFleetOf(d.Name); ok {
		key, known = f.Key, f.Known
	}
	if _, err := os.Stat(key); err != nil {
		if platform.NativeWindows {
			return fmt.Errorf("this PC has no key to reach %s with (%s): run the install line's reach ending again", d.Name, key)
		}
		return fmt.Errorf("this machine has no fleet key to reach %s with (%s)", d.Name, key)
	}
	viewer, err := desktopViewer()
	if err != nil {
		return err
	}
	devHome, err := desktopProbe(key, known, d, viewer)
	if err != nil {
		return err
	}
	return desktopSession(key, known, d, viewer, devHome, display, opts, out)
}

// desktopArgs: the one device (DEVICE or -d DEVICE) and the X display.
func desktopArgs(opts cli.Options) (device, display string, err error) {
	usage := "lmice desktop DEVICE [--display :0]"
	display = ":0"
	names := append([]string{}, opts.Devices...)
	for i := 0; i < len(opts.Rest); i++ {
		a := opts.Rest[i]
		switch {
		case a == "--display" && i+1 < len(opts.Rest):
			i++
			display = opts.Rest[i]
		case strings.HasPrefix(a, "--display="):
			display = strings.TrimPrefix(a, "--display=")
		case cli.PlainName(a):
			names = append(names, a)
		default:
			return "", "", cli.UsageError(fmt.Sprintf("unexpected %q: %s", a, usage))
		}
	}
	if opts.Fleet || len(names) != 1 {
		return "", "", cli.UsageError("one device: " + usage)
	}
	if !desktopDisplayPattern.MatchString(display) {
		return "", "", cli.UsageError("--display must look like :0 or :1.0: " + usage)
	}
	return names[0], display, nil
}

// desktopDevices are the devices this machine shows the desktop of, each
// with the user@host it reaches it at: a PC's reach list (reach.toml),
// else the fleet file's devices lmice reaches directly (a Mac in a fleet).
func desktopDevices(this string) ([]reachDevice, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	if list, _, _ := reachFiles(home); platform.NativeWindows || fileThere(list) || fileThere(strings.TrimSuffix(list, ".toml")) {
		return reachList()
	}
	path, err := nativeFleetFile()
	if err != nil {
		return nil, nil
	}
	raw, err := readFleetFile(path)
	if err != nil {
		return nil, err
	}
	var out []reachDevice
	for name, target := range fleetDeviceTargets(string(raw)) {
		if !strings.EqualFold(name, this) {
			out = append(out, reachDevice{name, target})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func fileThere(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// desktopDevice is the named device among desktopDevices.
func desktopDevice(name, this string) (reachDevice, error) {
	devices, err := desktopDevices(this)
	if err != nil {
		return reachDevice{}, err
	}
	names := make([]string, len(devices))
	for i, d := range devices {
		if strings.EqualFold(d.Name, name) {
			return d, nil
		}
		names[i] = d.Name
	}
	switch {
	case len(devices) > 0:
		return reachDevice{}, cli.UsageError(fmt.Sprintf("%s is not a device this machine reaches; lmice desktop shows one of: %s", name, strings.Join(names, ", ")))
	case platform.NativeWindows:
		return reachDevice{}, errors.New("this PC reaches no fleet: the install line's reach ending lets it reach one, and lmice desktop then shows those devices' screens")
	}
	return reachDevice{}, errors.New("this machine reaches no fleet device directly (no fleet file here naming a device at user@host)")
}

// desktopProbe asks the device for its home, and refuses a device without
// the viewer, or one whose data stays on it.
func desktopProbe(key, known string, d reachDevice, viewer bridgeAnswer) (string, error) {
	stdout, stderr, err := desktopAsk(reachSSHArgs(key, known, d, false, desktopProbeScript(viewer.Command)), "")
	answer := lineValues(stdout)
	home := answer["home"]
	if err != nil || !strings.HasPrefix(home, "/") || strings.ContainsAny(home, "'\"\\\r\n") {
		why := cmp.Or(lastLine(stderr), "no answer")
		if platform.NativeWindows {
			why += "; is Tailscale signed in here, and was this PC let in (lmice fleet reach)?"
		}
		return "", fmt.Errorf("%s did not answer over SSH (%s)", d.Name, why)
	}
	if answer["data"] == "local" {
		return "", errors.New(dataRefusal(dataShows, "desktop", d.Name, false))
	}
	if answer["viewer"] != "yes" {
		return "", fmt.Errorf("%s has no %s in ~/.local/bin/%s (it shows Linux desktops on X11 and a Mac's screen): %s", d.Name, cmp.Or(viewer.Name, viewer.Command), viewer.Command, strings.ReplaceAll(viewer.Install, "{device}", d.Name))
	}
	return home, nil
}

// desktopSSHArgs carry the session: the fleet's SSH policy with one
// forward, a loopback port here to the viewer's socket there, and the
// viewer as the remote command.
func desktopSSHArgs(key, known string, d reachDevice, forward, remote string) []string {
	return append(reachSSHBase(key, known, d), "-o", "ExitOnForwardFailure=yes", "-L", forward, "-T", "--", d.SSH, remote)
}

// desktopSession runs one session with a Linux or Mac device until the
// person ends it.
func desktopSession(key, known string, d reachDevice, viewer bridgeAnswer, home, display string, opts cli.Options, out io.Writer) error {
	socket := home + "/.local/state/linuxmice/desktop/viewer.sock"
	tunnel, err := freeLoopbackPort()
	if err != nil {
		return err
	}
	words := make([]string, 0, len(viewer.Words))
	for _, w := range viewer.Words {
		words = append(words, shellQuote(w))
	}
	remote := fmt.Sprintf(`exec "$HOME/.local/bin/%s" %s --socket %s --display %s`, viewer.Command, strings.Join(words, " "), shellQuote(socket), shellQuote(display))
	return desktopRun(d.Name, tunnel, desktopSSHArgs(key, known, d, fmt.Sprintf("127.0.0.1:%d:%s", tunnel, socket), remote), opts, out)
}

// desktopRun runs one session until the person ends it: ssh with args
// forwards 127.0.0.1:tunnel here to the viewer there and runs it.
func desktopRun(name string, tunnel int, args []string, opts cli.Options, out io.Writer) error {
	d := reachDevice{Name: name}
	page, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer page.Close()
	cmd, err := desktopSSH(args)
	if err != nil {
		return err
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	ready := &readyWriter{key: make(chan string, 1)}
	errs := &tailWriter{}
	cmd.Stdout, cmd.Stderr = ready, errs
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start ssh: %w", err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	stop := func() {
		// Closing ssh's input ends the viewer (--until-stdin-closes), then
		// the session.
		_ = stdin.Close()
		select {
		case <-exited:
		case <-time.After(2 * time.Second):
			_ = cmd.Process.Kill()
			<-exited
		}
	}
	var viewerKey string
	select {
	case viewerKey = <-ready.key:
	case <-exited:
		// Its output is all written by now: a ready line before the end
		// still counts.
		select {
		case viewerKey = <-ready.key:
		default:
			return fmt.Errorf("%s: the viewer did not start (%s)", d.Name, cmp.Or(lastLine(errs.String()), "ssh ended without a message"))
		}
	case <-time.After(desktopReadyWait):
		stop()
		return fmt.Errorf("%s: the viewer did not say it was ready within %s (%s)", d.Name, desktopReadyWait, cmp.Or(lastLine(errs.String()), "no message"))
	}
	if !desktopKeyPattern.MatchString(viewerKey) {
		stop()
		return fmt.Errorf("%s: the viewer answered with a malformed key", d.Name)
	}
	clipboard, err := desktopInfo(tunnel, viewerKey)
	if err != nil {
		// ssh says why the forward failed a moment after the connection
		// closed.
		time.Sleep(300 * time.Millisecond)
		why := cmp.Or(lastLine(errs.String()), err.Error())
		stop()
		if platform.NativeWindows && strings.Contains(why, "open failed") {
			why += "; a key line from an older lmice lets no port forwarding through: lmice fleet reach " + strings.ToLower(platform.DeviceName("")) + " -y on a fleet device renews it"
		}
		return fmt.Errorf("%s: the tunnel to its viewer did not answer (%s)", d.Name, why)
	}
	relay := &desktopRelay{tunnel: fmt.Sprintf("127.0.0.1:%d", tunnel), gone: make(chan struct{})}
	go relay.serve(page)
	url := fmt.Sprintf("http://127.0.0.1:%d/?k=%s", page.Addr().(*net.TCPAddr).Port, viewerKey)
	opened := desktopBrowser(url) == nil
	enter := cli.Terminal(os.Stdin)
	say := out
	if opts.JSON {
		if err := cli.WriteJSON(out, map[string]any{"device": d.Name, "url": url, "browser": opened, "clipboard": clipboard}); err != nil {
			stop()
			return err
		}
		say = os.Stderr
	} else {
		if opened {
			fmt.Fprintf(out, "The desktop of %s is open in your browser.\n", d.Name)
		} else {
			fmt.Fprintf(out, "Open the desktop of %s in a browser: %s\n", d.Name, url)
		}
		if clipboard {
			fmt.Fprintln(out, "Copy and paste go both ways: Ctrl+V there pastes this machine's text, and what you copy there comes here.")
		} else {
			fmt.Fprintf(out, "Copy and paste are off: the viewer on %s answers without a clipboard (an older viewer, or no X clipboard there); lmice integrations names the viewer and how to update it\n", d.Name)
		}
		end := "close the browser tab, or press Ctrl+C here"
		if enter {
			end = "close the browser tab, or press Enter or Ctrl+C here"
		}
		fmt.Fprintf(out, "To end it: %s.\n", end)
	}
	typed := make(chan struct{})
	if enter {
		go func() {
			_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
			close(typed)
		}()
	}
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)
	defer signal.Stop(interrupt)
	why := ""
	select {
	case <-typed:
	case <-interrupt:
	case <-relay.gone:
		why = " (the browser tab was closed)"
	case <-exited:
		fmt.Fprintf(say, "The session with %s ended (%s).\n", d.Name, cmp.Or(lastLine(errs.String()), "ssh ended"))
		return nil
	}
	stop()
	fmt.Fprintf(say, "The session with %s ended%s.\n", d.Name, why)
	return nil
}

// freeLoopbackPort is a TCP port free on 127.0.0.1 a moment ago, for ssh's
// end of the tunnel (ExitOnForwardFailure stops it if it was taken since).
func freeLoopbackPort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// desktopInfo asks the viewer through the tunnel what it shows, with the
// session's key: whether the tunnel works, and whether the clipboard does.
func desktopInfo(port int, key string) (clipboard bool, err error) {
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/info", port), nil)
	if err != nil {
		return false, err
	}
	req.AddCookie(&http.Cookie{Name: "rov", Value: key})
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("the viewer answered %s", resp.Status)
	}
	var info struct {
		Clipboard bool `json:"clipboard"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&info); err != nil {
		return false, fmt.Errorf("the viewer's answer: %w", err)
	}
	return info.Clipboard, nil
}

// desktopRelay passes the browser's connections on to the tunnel, and
// closes gone once the page is closed: the screen's stream (GET /stream,
// open for as long as the page shows it) ended and none came back within
// desktopGrace.
type desktopRelay struct {
	tunnel  string
	gone    chan struct{}
	mu      sync.Mutex
	streams int
	timer   *time.Timer
	ended   bool
}

func (r *desktopRelay) serve(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go r.pass(c)
	}
}

func (r *desktopRelay) pass(browser net.Conn) {
	defer browser.Close()
	viewer, err := net.DialTimeout("tcp", r.tunnel, 10*time.Second)
	if err != nil {
		return
	}
	defer viewer.Close()
	go func() {
		_, _ = io.Copy(browser, viewer)
		browser.Close()
	}()
	stream := false
	buf := make([]byte, 32<<10)
	for {
		n, err := browser.Read(buf)
		if n > 0 {
			if !stream && bytes.Contains(buf[:n], []byte("GET /stream ")) {
				stream = true
				r.opened()
			}
			if _, err := viewer.Write(buf[:n]); err != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}
	if stream {
		r.closed()
	}
}

func (r *desktopRelay) opened() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.streams++
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
}

func (r *desktopRelay) closed() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.streams--
	if r.streams > 0 {
		return
	}
	r.timer = time.AfterFunc(desktopGrace, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.streams == 0 && !r.ended {
			r.ended = true
			close(r.gone)
		}
	})
}

// readyWriter is ssh's output: it hands on the key of the viewer's
// "ready key=KEY" line, once.
type readyWriter struct {
	key  chan string
	mu   sync.Mutex
	buf  []byte
	sent bool
}

func (w *readyWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.sent {
		return len(p), nil
	}
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		line := strings.TrimSpace(string(w.buf[:i]))
		w.buf = w.buf[i+1:]
		if key, ok := strings.CutPrefix(line, "ready key="); ok {
			w.key <- key
			w.sent, w.buf = true, nil
			break
		}
	}
	if len(w.buf) > 4096 {
		w.buf = w.buf[len(w.buf)-4096:]
	}
	return len(p), nil
}

// tailWriter keeps the last few KiB of ssh's errors, for the message.
type tailWriter struct {
	mu  sync.Mutex
	buf []byte
}

func (w *tailWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	if len(w.buf) > 8192 {
		w.buf = w.buf[len(w.buf)-8192:]
	}
	return len(p), nil
}

func (w *tailWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return string(w.buf)
}
