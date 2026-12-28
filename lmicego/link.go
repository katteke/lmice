package main

// lmice link: the fleet's lmice reads a PC that reaches it one way, and the
// fleet is still never let in (a PC whose data must stay on it, such as an
// employer's laptop, can be looked into safely: nothing logs in to the PC).
//
// The PC calls out and nothing listens on it. At logon a task of its own
// user (Task Scheduler, no administrator) runs `lmice link run`, which opens
// the PC's own SSH to the first device of its reach list that answers (its
// key, the host key it pinned: reach.go) and runs `lmice link serve` there.
// Over that one connection the device asks with lmice command lines, and
// the PC answers those it allows by running its own lmice.exe:
//
//   - only the shapes in linkShapes: health (without process names),
//     power, hardware and version, and power's two changes (lid, sleep),
//     with -o json, -y and -n; never one for another device, never one
//     passed on. What would carry names (programs, services, ports with
//     their processes, logins, settings, files) is read at the PC's own
//     keyboard only (nothing that leaves holds paths, file or folder names, command lines or user
//     names). Each runs as asked from another device with its data kept
//     local (LMICE_LINK, ADR 0120's boundary);
//   - no code comes from the device: the PC runs its own program and its
//     own scripts, so a device taken over can ask only these questions;
//   - every request is written to the PC's link log (link.log beside its
//     reach key), answered or refused.
//
// The device keeps a socket for the PC while it is connected
// (~/.local/state/linuxmice/link/PC.sock, its user only), and `lmice health
// -d PC` there goes through it (linkedTarget, main.go). The PC's name is
// the one `lmice fleet reach` let in from the connection's address
// (authorized_keys), never what the PC says.
//
// At home and plugged in, the PC stays awake: the controller (the first
// device of the fleet's reach list) tells it when Tailscale reaches it
// directly over a private address, which only happens on the controller's
// own network, and the PC then holds a Windows power request (powercfg
// /requests shows it with its reason). Only while Windows locks itself
// within 10 minutes without input (the machine inactivity limit, which
// Intune sets): a PC that stays awake must lock (the audit's condition).
// Its screen still turns off as its policy says. On battery, away from
// home, or with the link down, it sleeps as before.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

// linkVar marks a run the link asked for: lmice answers as asked from
// another device, with the machine's data kept on it (databoundary.go).
const linkVar = "LMICE_LINK"

// linkShapes are the command lines a PC answers through its link, after
// the global flags (-o json|text, --json, -y, -n) are taken out; N is a
// whole number of one to three digits.
var linkShapes = []string{
	"health", "power", "power lid stay-on", "power lid sleep", "power sleep never", "power sleep N",
	"hardware", "version",
}

// linkLockLimit is the longest idle time after which Windows must lock
// itself for the link to keep the PC awake.
const linkLockLimit = 600

// linkRequestLimit is how long one answer may take: health on Windows takes
// up to a minute (windowsHealthTimeout), tweaks and intrusion 90 s.
const linkRequestLimit = 3 * time.Minute

// linkMessage is one line over the link. From the device: a request (ID,
// Args) or whether the PC is home (Home). From the PC: a hello, its power
// state, or a reply (ID, Code, Out, Err).
type linkMessage struct {
	ID    int        `json:"id,omitempty"`
	Args  []string   `json:"args,omitempty"`
	Home  *bool      `json:"home,omitempty"`
	Hello *linkHello `json:"hello,omitempty"`
	State *linkPower `json:"state,omitempty"`
	Code  *int       `json:"code,omitempty"`
	Out   string     `json:"out,omitempty"`
	Err   string     `json:"err,omitempty"`
}

// linkHello is what the PC says when it connects (shown, never trusted for
// its name).
type linkHello struct {
	Version string `json:"version"`
	OS      string `json:"os"`
}

// linkPower is the PC's power: plugged in, and held awake by the link.
type linkPower struct {
	Plugged bool `json:"plugged"`
	Awake   bool `json:"awake"`
	// Why it is not kept awake at home and plugged in.
	Why string `json:"why,omitempty"`
}

// linkState is a PC's link as the device keeps it (link/PC.json), and as
// lmice link lists it.
type linkState struct {
	PC string `json:"pc"`
	// Device is the fleet device the PC's link is up to (the PC's own view).
	Device    string `json:"device,omitempty"`
	PID       int    `json:"pid,omitempty"`
	From      string `json:"from"`
	Connected bool   `json:"connected"`
	Since     string `json:"since"`
	Seen      string `json:"seen"`
	Version   string `json:"version,omitempty"`
	OS        string `json:"os,omitempty"`
	Home      bool   `json:"home"`
	Plugged   bool   `json:"plugged"`
	Awake     bool   `json:"awake"`
	Why       string `json:"why,omitempty"`
}

// cmdLink is `lmice link` in the command table (main.go): its help and how it runs.
var cmdLink = Command{
	Name:    "link",
	About:   "A PC that reaches the fleet one way (a work laptop) answers this device about itself, and nothing logs in to it: on the PC, lmice link on starts its link at each logon (no administrator), which calls out over its own SSH and answers only health, power, hardware and version (power's lid and sleep changes too), keeping it awake at home while plugged in and locking itself; on the fleet's device, lmice link lists the linked PCs and lmice health -d PC asks one",
	Example: "lmice link; lmice health -d PC; lmice power -d PC; on the PC: lmice link on -y; lmice link off -y",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	run:     runLink,
	Systems: []string{"windows"},
}

func runLink(opts cli.Options, out io.Writer) error {
	verb := ""
	if len(opts.Rest) > 0 {
		verb = opts.Rest[0]
	}
	switch {
	case verb == "serve" && len(opts.Rest) == 1:
		return linkServe(os.Stdin, os.Stdout)
	case verb == "run" && len(opts.Rest) == 1:
		return linkRun()
	case (verb == "on" || verb == "off") && len(opts.Rest) == 1:
		return linkSwitch(opts, verb == "on", out)
	case verb == "" && platform.GoOnly():
		return linkStatusHere(opts, out)
	case verb == "":
		return linkList(opts, out)
	}
	return cli.UsageError("usage: lmice link [-o json] (the PCs linked to this device; on a PC, its own link) | on a PC: lmice link on|off -y")
}

// --- the PC's end -----------------------------------------------------

// linkRefusal says why the PC does not answer this command line, or "".
func linkRefusal(args []string) string {
	var words []string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-o" || a == "--format":
			if i+1 >= len(args) || args[i+1] != "json" && args[i+1] != "text" {
				return a + " takes json or text"
			}
			i++
		case a == "--json" || a == "-y" || a == "--yes" || a == "-n" || a == "--dry-run":
		default:
			words = append(words, a)
		}
	}
	if len(words) == 0 || len(words) > 4 {
		return "the link answers one lmice command about this PC"
	}
	shape := make([]string, len(words))
	for i, w := range words {
		shape[i] = w
		if i > 0 && len(w) <= 3 && strings.Trim(w, "0123456789") == "" && w[0] != '0' {
			shape[i] = "N"
		}
	}
	if slices.Contains(linkShapes, strings.Join(shape, " ")) {
		return ""
	}
	return fmt.Sprintf("lmice %s is not one the link answers: it answers %s about this PC, and power lid and sleep; what carries names (programs, services, ports, logins, settings, files) is read at its own keyboard", strings.Join(words, " "), strings.Join(linkReads(), ", "))
}

// linkReads are the commands of linkShapes, once each.
func linkReads() []string {
	var names []string
	for _, s := range linkShapes {
		name, _, _ := strings.Cut(s, " ")
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// linkAnswer runs one allowed command line with this PC's own lmice, as
// asked from another device (a variable: a test runs no program).
var linkAnswer = func(args []string) (code int, stdout, stderr string) {
	self, err := os.Executable()
	if err != nil {
		return 1, "", err.Error()
	}
	ctx, cancel := context.WithTimeout(context.Background(), linkRequestLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, args...)
	cmd.Env = append(os.Environ(), linkVar+"=1", reachedVar+"=1", "LMICE_DATA="+dataLocal)
	hideWindow(cmd)
	var o, e limitedBuffer
	o.limit, e.limit = probeLimit, 64<<10
	cmd.Stdout, cmd.Stderr = &o, &e
	cmd.WaitDelay = 2 * time.Second
	err = cmd.Run()
	code = 0
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	if err != nil && code == 0 {
		code = 1
	}
	if ctx.Err() == context.DeadlineExceeded {
		e.Write([]byte(fmt.Sprintf("\nthe PC stopped it after %s", linkRequestLimit)))
	}
	return code, o.String(), e.String()
}

// linkHandle answers one request, and logs it.
func linkHandle(req linkMessage, log func(string)) linkMessage {
	reply := linkMessage{ID: req.ID}
	if why := linkRefusal(req.Args); why != "" {
		code := 2
		reply.Code, reply.Err = &code, why
		log(fmt.Sprintf("refused: lmice %s (%s)", strings.Join(req.Args, " "), why))
		return reply
	}
	code, stdout, stderr := linkAnswer(req.Args)
	reply.Code, reply.Out, reply.Err = &code, stdout, stderr
	log(fmt.Sprintf("answered: lmice %s (exit %d)", strings.Join(req.Args, " "), code))
	return reply
}

// linkDial opens the PC's end of the link to the first device of its
// reach list that answers: ssh, its input to write to and its output to
// read (a variable: a test reaches no device).
var linkDial = func() (name string, to io.WriteCloser, from io.Reader, wait func() error, err error) {
	fleets, err := reachFleets()
	if err != nil {
		return "", nil, nil, nil, err
	}
	if len(fleets) == 0 {
		return "", nil, nil, nil, errors.New("this PC reaches no fleet (the reach line, irm https://CONTROLLER:7346/reach | iex, adds one)")
	}
	f := fleets[0]
	ssh, err := sshProgram()
	if err != nil {
		return "", nil, nil, nil, err
	}
	d, err := f.firstAnswer(reachProbe, io.Discard)
	if err != nil {
		return "", nil, nil, nil, err
	}
	if d == nil {
		return "", nil, nil, nil, errors.New("no device of the reach list answered (Tailscale off, or this PC asleep a moment ago)")
	}
	cmd := exec.Command(ssh, reachSSHArgs(f.Key, f.Known, *d, false, remoteLmice([]string{"link", "serve"}))...)
	hideWindow(cmd)
	to, err = cmd.StdinPipe()
	if err != nil {
		return "", nil, nil, nil, err
	}
	from, err = cmd.StdoutPipe()
	if err != nil {
		return "", nil, nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return "", nil, nil, nil, err
	}
	return d.Name, to, from, cmd.Wait, nil
}

// linkTaskXML is the task: at this user's logon, as this user with the
// least rights, on battery too, never stopped for running long, started
// again a minute after it fails, one at a time.
func linkTaskXML(sid, exe string) string {
	return taskXML(schedTask{
		About:       "lmice link: this PC answers the fleet's controller about its own state (health, power, updates, security), and stays awake at home when plugged in. Nothing listens on this PC; what was asked is in link.log beside its reach key. lmice link off -y removes this task.",
		User:        sid,
		Limit:       "PT0S",
		Missed:      true,
		Restart:     true,
		Command:     exe,
		CommandNote: "<!-- window: Task Scheduler restarts the link on lmice.exe's own exit code, which conhost.exe --headless would hide -->",
		Args:        taskEscape(strings.Join(linkRunArgs(), " ")),
	})
}

// linkRunArgs are the link's own command line (its logon task and its
// windowless restart): on a machine of several fleets it names the fleet it
// links to (fleetword.go), so it reaches that fleet's controller alone.
func linkRunArgs() []string {
	if chosenFleet != nil && chosenFleet.Reach != nil {
		return []string{"link", "run", "--in", chosenFleet.Name}
	}
	return []string{"link", "run"}
}

// linkRun is the PC's link: connected while the PC runs, again after a
// drop (10 s, doubling to 5 minutes), held awake only at home and plugged
// in. On Windows the task's own process starts it without a window and
// ends (linkDetach).
func linkRun() error {
	if started, err := linkDetach(); started || err != nil {
		return err
	}
	release, running := linkSingle()
	if running {
		return nil
	}
	defer release()
	log := linkLogger()
	var hold awakeHold
	wait := 10 * time.Second
	for {
		start := time.Now()
		err := linkSession(&hold, log)
		hold.set(false)
		log("link down: " + err.Error())
		if time.Since(start) > 2*time.Minute {
			wait = 10 * time.Second
		}
		time.Sleep(wait)
		wait = min(wait*2, 5*time.Minute)
	}
}

// linkSession is one connection: hello, the power state every minute,
// requests answered one at a time, the hold set from what the device says.
func linkSession(hold *awakeHold, log func(string)) error {
	device, to, from, wait, err := linkDial()
	if err != nil {
		return err
	}
	defer wait()
	defer to.Close()
	log("link up to " + device)
	var mu sync.Mutex
	send := func(m linkMessage) error {
		raw, _ := json.Marshal(m)
		mu.Lock()
		defer mu.Unlock()
		_, err := to.Write(append(raw, '\n'))
		return err
	}
	var home bool
	var homeMu sync.Mutex
	report := func() {
		homeMu.Lock()
		h := home
		homeMu.Unlock()
		plugged := pluggedIn()
		why := awakeRefusal(h, plugged, locksAfter())
		hold.set(h && plugged && why == "")
		send(linkMessage{State: &linkPower{Plugged: plugged, Awake: hold.on, Why: why}})
		linkSaveHere(linkState{PC: platform.DeviceName(""), Device: device, PID: os.Getpid(), Connected: true, Seen: time.Now().Format(time.RFC3339), Home: h, Plugged: plugged, Awake: hold.on, Why: why})
	}
	if err := send(linkMessage{Hello: &linkHello{Version: Version, OS: osName()}}); err != nil {
		return err
	}
	report()
	done := make(chan struct{})
	defer close(done)
	go func() {
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				report()
			}
		}
	}()
	requests := make(chan linkMessage, 16)
	defer close(requests)
	go func() {
		for req := range requests {
			send(linkHandle(req, log))
		}
	}()
	lines := bufio.NewScanner(from)
	lines.Buffer(make([]byte, 64<<10), 64<<10)
	for lines.Scan() {
		var m linkMessage
		if json.Unmarshal(lines.Bytes(), &m) != nil {
			continue
		}
		switch {
		case m.Home != nil:
			homeMu.Lock()
			home = *m.Home
			homeMu.Unlock()
			report()
		case m.ID > 0 && m.Args != nil:
			select {
			case requests <- m:
			default:
				code := 1
				send(linkMessage{ID: m.ID, Code: &code, Err: "the PC is busy with 16 requests"})
			}
		}
	}
	if err := lines.Err(); err != nil {
		return err
	}
	return errors.New(device + " ended the connection")
}

// awakeRefusal says why a PC at home and plugged in is not kept awake: it
// does not lock itself soon enough when idle ("" when it does, or when it
// is not at home and plugged in).
func awakeRefusal(home, plugged bool, lockSeconds uint32) string {
	if !home || !plugged || lockSeconds > 0 && lockSeconds <= linkLockLimit {
		return ""
	}
	return fmt.Sprintf("not kept awake: Windows does not lock itself within %d minutes without input (Intune: Local Policies Security Options, Interactive Logon Machine Inactivity Limit, %d seconds or less), and a PC that stays awake must lock", linkLockLimit/60, linkLockLimit)
}

// osName is this system as the link reports it.
func osName() string {
	switch {
	case platform.NativeWindows:
		return "windows"
	case platform.NativeMac:
		return "macos"
	}
	return "linux"
}

// linkLogger appends to the PC's link log, one dated line each (the old
// log kept as link.log.1 past 1 MB).
func linkLogger() func(string) {
	path := filepath.Join(fleetStateDir(), "link.log")
	var mu sync.Mutex
	return func(line string) {
		mu.Lock()
		defer mu.Unlock()
		if info, err := os.Stat(path); err == nil && info.Size() > 1<<20 {
			os.Rename(path, path+".1")
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return
		}
		defer f.Close()
		fmt.Fprintf(f, "%s %s\n", time.Now().Format(time.RFC3339), line)
	}
}

// linkHereFile is the PC's own view of its link, which lmice link shows.
func linkHereFile() string { return filepath.Join(fleetStateDir(), "link-state.json") }

func linkSaveHere(s linkState) {
	raw, _ := json.MarshalIndent(s, "", "  ")
	os.WriteFile(linkHereFile(), append(raw, '\n'), 0o600)
}

// linkTaskName is the task in Task Scheduler that starts the link at logon,
// in lmice's own folder (tweaks reads tasks there as lmice's).
const linkTaskName = `\LinuxMice\lmice link`

// linkSeen is what the link on this PC last saw, and whether it runs: it
// reported in the last 3 minutes.
func linkSeen() (s linkState, seen time.Time, running bool) {
	raw, err := os.ReadFile(linkHereFile())
	if err == nil {
		json.Unmarshal(raw, &s)
	}
	seen, _ = time.Parse(time.RFC3339, s.Seen)
	return s, seen, err == nil && time.Since(seen) < 3*time.Minute
}

// linkRunsHere: a link runs on this PC.
func linkRunsHere() bool {
	_, _, running := linkSeen()
	return running
}

// linkStatusHere is lmice link on the PC: whether the task is there, and
// what the link last saw.
func linkStatusHere(opts cli.Options, out io.Writer) error {
	s, seen, running := linkSeen()
	task := linkTaskThere()
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"task": task, "running": running, "device": s.Device, "home": s.Home, "plugged": s.Plugged, "awake": s.Awake, "seen": s.Seen, "log": filepath.Join(fleetStateDir(), "link.log")})
	}
	switch {
	case !task && !running:
		fmt.Fprintln(out, "The link is off: the fleet's controller cannot read this PC. lmice link on -y starts it at each logon (no administrator).")
		return nil
	case running:
		awake := "sleeps as its settings say"
		switch {
		case s.Awake:
			awake = "kept awake (at home and plugged in; it still locks itself)"
		case s.Why != "":
			awake = s.Why
		}
		fmt.Fprintf(out, "The link is up to %s (seen %s): at home %s, plugged in %s, %s.\n", s.Device, seen.Format("15:04"), yesNo(s.Home), yesNo(s.Plugged), awake)
	default:
		fmt.Fprintln(out, "The link starts at each logon but is not connected now (Tailscale off, or no device of the reach list answered).")
	}
	fmt.Fprintf(out, "What the controller asked and what this PC answered: %s\n", filepath.Join(fleetStateDir(), "link.log"))
	return nil
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// linkSwitch is lmice link on|off on the PC: the logon task in Task
// Scheduler, as this user and without administrator, started at once or
// stopped.
func linkSwitch(opts cli.Options, on bool, out io.Writer) (err error) {
	if !platform.NativeWindows {
		return cli.UsageError("lmice link on|off is for a Windows PC that reaches the fleet (lmice.exe); a fleet device is reached over its own SSH")
	}
	question := "Start lmice link at each logon of this user (Task Scheduler, " + linkTaskName + ", no administrator) and now, so the fleet's controller can read this PC's state and keep it awake at home when plugged in?"
	if !on {
		question = "Stop lmice link and remove its logon task (" + linkTaskName + ")?"
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("link."+map[bool]string{true: "on", false: "off"}[on], question, err) }()
	if on {
		if err := linkTaskAdd(); err != nil {
			return err
		}
		fmt.Fprintln(out, "The link starts at each logon, and now. lmice link shows it; the log of what the controller asked is "+filepath.Join(fleetStateDir(), "link.log"))
		return nil
	}
	if err := linkTaskRemove(); err != nil {
		return err
	}
	fmt.Fprintln(out, "The link is off and its logon task removed; the controller cannot read this PC.")
	return nil
}

// --- the device's end ---------------------------------------------------

// linkDir is where the device keeps each PC's socket and state.
func linkDir() string {
	state := os.Getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(state) {
		home, _ := os.UserHomeDir()
		state = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(state, "linuxmice", "link")
}

// reachKeyLine reads `lmice fleet reach`'s authorized_keys line: its
// address and the PC's name.
var reachKeyLine = regexp.MustCompile(`^from="([^",]+)",\S*\s+ssh-ed25519\s+\S+\s+lmice-reach@([A-Za-z0-9._-]+)\s*$`)

// linkPeer is the PC at the other end of this SSH connection: the name
// fleet reach let in from its address.
func linkPeer(authorizedKeys string) (pc, from string, err error) {
	conn := strings.Fields(os.Getenv("SSH_CONNECTION"))
	if len(conn) < 1 || net.ParseIP(conn[0]) == nil {
		return "", "", errors.New("lmice link serve is what a PC's link runs here over its SSH; it is not for a person")
	}
	for _, line := range strings.Split(authorizedKeys, "\n") {
		if m := reachKeyLine.FindStringSubmatch(strings.TrimSpace(line)); m != nil && m[1] == conn[0] && cli.PlainName(m[2]) {
			return strings.ToLower(m[2]), conn[0], nil
		}
	}
	return "", "", fmt.Errorf("no PC was let in here from %s (lmice fleet reach), so it has no link", conn[0])
}

// linkHome: Tailscale reaches the PC with this tailnet address directly
// over a private address, which is this network (a variable: a test reads
// no Tailscale).
var linkHome = func(from string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, "tailscale", "status", "--json").Output()
	if err != nil {
		return false
	}
	return tailscaleDirect(raw, from)
}

// tailscaleDirect reads `tailscale status --json`: the peer with this
// tailnet address is reached directly at a private address.
func tailscaleDirect(raw []byte, from string) bool {
	var status struct {
		Peer map[string]struct {
			TailscaleIPs []string
			CurAddr      string
		}
	}
	if json.Unmarshal(raw, &status) != nil {
		return false
	}
	for _, p := range status.Peer {
		if !slices.Contains(p.TailscaleIPs, from) {
			continue
		}
		host, _, err := net.SplitHostPort(p.CurAddr)
		ip := net.ParseIP(host)
		return err == nil && ip != nil && ip.IsPrivate()
	}
	return false
}

// linkController: this device is the fleet's controller (the first of its
// reach list), the one machine at home; another device never says home.
var linkController = func() bool {
	this := platform.DeviceName("")
	names := reachNames(nil, this)
	return len(names) > 0 && strings.EqualFold(names[0], this)
}

// linkServe is the device's end: the socket for this PC, requests passed
// on, replies passed back, home said every minute.
func linkServe(in io.Reader, out io.Writer) error {
	home, _ := os.UserHomeDir()
	keys, _ := os.ReadFile(filepath.Join(home, ".ssh", "authorized_keys"))
	pc, from, err := linkPeer(string(keys))
	if err != nil {
		return err
	}
	return linkServeAs(pc, from, in, out)
}

func linkServeAs(pc, from string, in io.Reader, out io.Writer) error {
	dir := linkDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	sock := filepath.Join(dir, pc+".sock")
	if len(sock) > 104 {
		// Unix sockets take a path of 104 to 108 bytes at most.
		return fmt.Errorf("the link's socket path is too long for a Unix socket (%d bytes, at most 104): %s; a shorter XDG_STATE_HOME fixes it", len(sock), sock)
	}
	os.Remove(sock)
	listener, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	defer listener.Close()
	os.Chmod(sock, 0o600)
	state := linkState{PC: pc, From: from, Connected: true, Since: time.Now().Format(time.RFC3339)}
	var stateMu sync.Mutex
	save := func(change func(*linkState)) {
		stateMu.Lock()
		defer stateMu.Unlock()
		change(&state)
		state.Seen = time.Now().Format(time.RFC3339)
		raw, _ := json.MarshalIndent(state, "", "  ")
		os.WriteFile(filepath.Join(dir, pc+".json"), append(raw, '\n'), 0o600)
	}
	save(func(*linkState) {})
	defer save(func(s *linkState) { s.Connected = false })

	var outMu sync.Mutex
	send := func(m linkMessage) error {
		raw, _ := json.Marshal(m)
		outMu.Lock()
		defer outMu.Unlock()
		_, err := out.Write(append(raw, '\n'))
		return err
	}
	var pendMu sync.Mutex
	pending := map[int]chan linkMessage{}
	nextID := 0
	closed := make(chan struct{})

	go func() {
		// Home, now and every minute, from the controller only.
		for {
			h := linkController() && linkHome(from)
			save(func(s *linkState) { s.Home = h })
			if send(linkMessage{Home: &h}) != nil {
				return
			}
			select {
			case <-closed:
				return
			case <-time.After(time.Minute):
			}
		}
	}()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var req linkMessage
				if json.NewDecoder(io.LimitReader(conn, 64<<10)).Decode(&req) != nil || len(req.Args) == 0 {
					return
				}
				pendMu.Lock()
				nextID++
				id, ch := nextID, make(chan linkMessage, 1)
				pending[id] = ch
				pendMu.Unlock()
				defer func() { pendMu.Lock(); delete(pending, id); pendMu.Unlock() }()
				reply := linkMessage{ID: id}
				if err := send(linkMessage{ID: id, Args: req.Args}); err != nil {
					reply.Err = "the link to " + pc + " is closed"
				} else {
					select {
					case reply = <-ch:
					case <-closed:
						reply.Err = "the link to " + pc + " closed before it answered"
					case <-time.After(linkRequestLimit + 15*time.Second):
						reply.Err = pc + " did not answer within " + linkRequestLimit.String()
					}
				}
				json.NewEncoder(conn).Encode(reply)
			}()
		}
	}()

	lines := bufio.NewScanner(in)
	lines.Buffer(make([]byte, 64<<10), 4<<20)
	for lines.Scan() {
		var m linkMessage
		if json.Unmarshal(lines.Bytes(), &m) != nil {
			continue
		}
		switch {
		case m.Hello != nil:
			save(func(s *linkState) { s.Version, s.OS = m.Hello.Version, m.Hello.OS })
		case m.State != nil:
			save(func(s *linkState) { s.Plugged, s.Awake, s.Why = m.State.Plugged, m.State.Awake, m.State.Why })
		case m.ID > 0 && m.Code != nil:
			pendMu.Lock()
			ch := pending[m.ID]
			pendMu.Unlock()
			if ch != nil {
				ch <- m
			}
		}
	}
	close(closed)
	return nil
}

// linkStates are the PCs that ever linked to this device, by name.
func linkStates() []linkState {
	files, _ := filepath.Glob(filepath.Join(linkDir(), "*.json"))
	var states []linkState
	for _, file := range files {
		raw, err := os.ReadFile(file)
		var s linkState
		if err != nil || json.Unmarshal(raw, &s) != nil || !cli.PlainName(s.PC) {
			continue
		}
		// A link whose device end ended without a word (the machine
		// restarted) has no socket that answers.
		s.Connected = s.Connected && linkAnswers(s.PC)
		states = append(states, s)
	}
	sort.Slice(states, func(i, j int) bool { return states[i].PC < states[j].PC })
	return states
}

// linkAnswers: the PC's socket is there and its device end listens.
func linkAnswers(pc string) bool {
	conn, err := net.DialTimeout("unix", filepath.Join(linkDir(), pc+".sock"), time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// linkList is lmice link on a fleet device: each PC linked to it.
func linkList(opts cli.Options, out io.Writer) error {
	states := linkStates()
	if opts.JSON {
		if states == nil {
			states = []linkState{}
		}
		return cli.WriteJSON(out, map[string]any{"schema_version": "linuxmice.link.v1", "links": states})
	}
	if len(states) == 0 {
		fmt.Fprintln(out, "No PC has linked to this device. On a PC that reaches the fleet: lmice link on -y (the reach line offers it).")
		return nil
	}
	for _, s := range states {
		fmt.Fprintln(out, linkLine(s))
	}
	return nil
}

// linkLine is one PC's link in words.
func linkLine(s linkState) string {
	seen, _ := time.Parse(time.RFC3339, s.Seen)
	if !s.Connected {
		return fmt.Sprintf("%s  not connected, last seen %s (asleep, off, or away from the tailnet)", s.PC, seen.Format("2006-01-02 15:04"))
	}
	since, _ := time.Parse(time.RFC3339, s.Since)
	where := "away from home"
	if s.Home {
		where = "at home"
	}
	power := "on battery"
	if s.Plugged {
		power = "plugged in"
	}
	awake := ""
	switch {
	case s.Awake:
		awake = ", kept awake"
	case s.Why != "":
		awake = "; " + s.Why
	}
	return fmt.Sprintf("%s  connected since %s, %s, %s%s (lmice %s): lmice health -d %s", s.PC, since.Format("2006-01-02 15:04"), where, power, awake, s.Version, s.PC)
}

// linkedTarget is the PC one -d names when it is linked to this device and
// is not a fleet machine; an error when it was linked but is not now.
func linkedTarget(name string, opts cli.Options) (string, error) {
	if platform.GoOnly() || name == "link" || opts.Fleet || len(opts.Devices) != 1 {
		return "", nil
	}
	pc := strings.ToLower(opts.Devices[0])
	if !cli.PlainName(pc) {
		return "", nil
	}
	if _, err := os.Stat(filepath.Join(linkDir(), pc+".json")); err != nil {
		return "", nil
	}
	if !linkAnswers(pc) {
		for _, s := range linkStates() {
			if s.PC == pc {
				return "", errors.New(linkLine(s))
			}
		}
	}
	return pc, nil
}

// linkArgs is the command line for the PC: the same words without -d PC.
func linkArgs(args []string, pc string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case (a == "-d" || a == "--device") && i+1 < len(args) && strings.EqualFold(args[i+1], pc):
			i++
		case strings.EqualFold(a, "--device="+pc) || strings.EqualFold(a, "-d="+pc):
		default:
			out = append(out, a)
		}
	}
	return out
}

// linkAsk asks the PC through its link and shows its answer as its own,
// with its exit code; a change (-y) is in this device's change log too.
func linkAsk(pc string, args []string, out io.Writer) (err error) {
	if slices.Contains(args, "-y") || slices.Contains(args, "--yes") {
		defer func() {
			changes.Record("link.ask", "lmice "+strings.Join(args, " "), "asked "+pc+" through its link", pc, err)
		}()
	}
	conn, err := net.DialTimeout("unix", filepath.Join(linkDir(), pc+".sock"), 2*time.Second)
	if err != nil {
		return fmt.Errorf("%s: its link is not answering (%v)", pc, err)
	}
	defer conn.Close()
	if err := json.NewEncoder(conn).Encode(linkMessage{Args: args}); err != nil {
		return err
	}
	var reply linkMessage
	if err := json.NewDecoder(conn).Decode(&reply); err != nil {
		return fmt.Errorf("%s: the link gave no answer (%v)", pc, err)
	}
	if reply.Code == nil {
		return fmt.Errorf("%s: %s", pc, reply.Err)
	}
	if *reply.Code == 2 && reply.Out == "" {
		return cli.UsageError(pc + ": " + strings.TrimSpace(reply.Err))
	}
	io.WriteString(out, reply.Out)
	os.Stderr.WriteString(reply.Err)
	if *reply.Code != 0 {
		return cli.RemoteExit{Code: *reply.Code}
	}
	return nil
}
