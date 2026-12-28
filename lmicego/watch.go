package main

// lmice watch: a device that is not the controller tells the owner when a
// device it watches stops answering, through a push channel that device does
// not host (preparing for the controller suddenly dying).
//
// Why the existing parts cannot say it alone: Attention runs on the
// controller and pushes through ntfy on
// the controller, so the one failure it can never report is the controller's
// own; the phone's ntfy app fetches every notice from the controller's
// server, so even a second Attention elsewhere pushing to that topic would
// reach nothing; the iOS app's pushes go through the same topic. The rest of
// lmice has no controller (every device reaches every other with its own
// key), so what is missing is only the alarm, and this is it.
//
// One job on jobs.go's helper (lmice-watch.timer, every 5 minutes, a user
// unit, no root) runs `lmice watch run`: each watched device is asked over
// the fleet's own SSH command (runOn, `true`, the path every lmice command
// takes), and one that has not answered for `after` (10 minutes) gets one
// push (a device that should always answer, gone, is danger: the one push
// lmice makes besides Attention's danger items); it answering again is no
// danger and pushes nothing. A notice that could not be delivered is tried
// again on the next run. Nothing listens anywhere, and a
// device whose own tailnet is down judges nothing (it would blame the
// others). The push goes to an ntfy topic URL (ntfy's plain HTTP publish) on
// the fleet's own network, never a server outside it (no public ntfy.sh,
// nothing it does is announced to the internet): the watcher itself, a
// name on the watcher's own tailnet (not any *.ts.net: another tailnet is
// another person's network) or a tailnet address, or a .internal name, and
// not on a watched device.
// `--push own` is the watcher's own ntfy on its tailnet name, port 8447 (an
// ntfy the watcher runs, published by Tailscale Serve, as the controller's is),
// with a topic of a random name.
//
// The settings are ~/.config/linuxmice/watch.json (0600: the topic's name
// is its password), the state ~/.local/state/linuxmice/watch/state.json.
// `lmice watch --fleet` reads both from every Linux device (the GUI's
// "Who watches" panel).

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
)

const (
	watchSchema = "linuxmice.watch.v1"
	// watchEvery is the job's pace; watchAfter how long a device may not
	// answer before the push (two runs in a row, so a restart is no alarm).
	watchEvery = 5 * time.Minute
	watchAfter = 10 * time.Minute
	// watchAsk is how long one device may take to answer.
	watchAsk   = 30 * time.Second
	watchUsage = "lmice watch [-d D|--fleet] [-o json]; lmice watch set DEVICE... --push own|URL [--after 10m] [-d D] -y; lmice watch run; lmice watch test [-d D] -y; lmice watch schedule on|off [-d D] -y"
)

// watchConfig is watch.json.
type watchConfig struct {
	Targets []string `json:"targets"`
	Push    string   `json:"push"`
	After   string   `json:"after,omitempty"`
}

// watchRecord is one watched device's state between runs.
type watchRecord struct {
	OK bool `json:"ok"`
	// Since is when the device last started to answer or to not answer.
	Since   int64  `json:"since"`
	Checked int64  `json:"checked"`
	Error   string `json:"error,omitempty"`
	// Told is "down" from the push that said so until the device answers
	// again (which is not pushed).
	Told string `json:"told,omitempty"`
	// PushError is why the last push was not delivered.
	PushError string `json:"push_error,omitempty"`
}

// WatchTarget is one watched device, as the report gives it.
type WatchTarget struct {
	Device string `json:"device"`
	// State: answers, down (no answer for `after` or longer), not answering
	// (shorter), not checked yet.
	State     string `json:"state"`
	Since     string `json:"since,omitempty"`
	Checked   string `json:"checked,omitempty"`
	Error     string `json:"error,omitempty"`
	Told      bool   `json:"told"`
	PushError string `json:"push_error,omitempty"`
}

// WatchState is one device's watch.
type WatchState struct {
	Device string `json:"device"`
	// Schedule: on, off, or "" when it could not be read.
	Schedule string        `json:"schedule"`
	Push     string        `json:"push,omitempty"`
	After    string        `json:"after,omitempty"`
	Targets  []WatchTarget `json:"targets"`
	Detail   string        `json:"detail"`
	Error    string        `json:"error,omitempty"`
}

// WatchReport is `lmice watch`'s answer.
type WatchReport struct {
	Schema   string       `json:"schema"`
	Watchers []WatchState `json:"watchers"`
	// Unwatched names a device asked about that no device answering here
	// watches (with --fleet: this device, the controller), with the fix.
	Unwatched string `json:"unwatched,omitempty"`
}

var (
	// watchTopic is an ntfy topic's name: ntfy's own rule.
	watchTopic = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	// watchPush delivers one notice (a variable: tests reach no phone).
	watchPush = ntfyPublish
	// watchTailnet is this device's `tailscale status --json` (a variable:
	// tests run no Tailscale).
	watchTailnet = func() ([]byte, error) {
		return exec.Command("tailscale", "status", "--json").Output()
	}
)

func watchConfigPath(home string) string {
	return filepath.Join(home, ".config", "linuxmice", "watch.json")
}

func watchStatePath(home string) string {
	return filepath.Join(home, ".local", "state", "linuxmice", "watch", "state.json")
}

// cmdWatch is `lmice watch` in the command table (main.go): its help and how it runs.
var cmdWatch = Command{
	Name:    "watch",
	About:   "Who tells you when a device stops answering, from another device and through a push channel the watched one does not host (the one failure Attention on the controller cannot report is its own): lmice watch set names the devices this one watches and the ntfy topic it pushes to on the fleet's own network, never a public server (--push own: the watcher's own ntfy with a topic nobody can guess), lmice watch schedule on asks them every 5 minutes over the fleet's SSH and pushes once when one has not answered for 10 minutes (danger; it answering again is not pushed); nothing listens; exit 4 when a watched device is down",
	Example: "lmice watch --fleet; lmice watch set server1 --push own -d server2 -y; lmice watch test -d server2 -y; lmice watch schedule on -d server2 -y",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Options: -d D (that device's watch), --fleet (every Linux device's, and whether any watches this one), -o json; set: DEVICE... --push URL|own [--after 10m] -y|-n; run (the timer's check, here); test -y (a notice now); schedule on|off -y\n",
	run:     runWatch,
}

func runWatch(opts cli.Options, out io.Writer) error {
	rest := opts.Rest
	verb := ""
	if len(rest) > 0 {
		verb = rest[0]
	}
	switch {
	case len(rest) == 0:
		return watchStatus(opts, out)
	case verb == "set":
		return watchSet(opts, rest[1:], out)
	case verb == "run" && len(rest) == 1:
		if len(opts.Devices) > 0 || opts.Fleet {
			return cli.UsageError("lmice watch run runs here (its timer runs it): lmice watch -d D reads another device's watch")
		}
		return watchRun(opts, out)
	case verb == "test" && len(rest) == 1:
		return watchTest(opts, out)
	case verb == "schedule" && len(rest) == 2 && (rest[1] == "on" || rest[1] == "off"):
		return scheduleCommand(opts, out, "watch", rest[1] == "on", watchJob)
	}
	return cli.UsageError(fmt.Sprintf("lmice watch: unexpected %q (usage: %s)", strings.Join(rest, " "), watchUsage))
}

// --- settings -------------------------------------------------------------------

// checkPushURL refuses a push address that is not an ntfy topic URL, that
// is outside the fleet's own network (what it says would leave it), or that
// lies on a device it should report (it would go down with it).
func checkPushURL(raw string, targets []string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return cli.UsageError(fmt.Sprintf("--push %q: an ntfy topic URL on the fleet's own network, such as https://server2.TAILNET.ts.net:8447/TOPIC (or --push own: the watcher's own ntfy)", raw))
	}
	if !insideFleet(u.Hostname()) {
		tailnet := "this device's tailnet is not known: tailscale status names none"
		if domain := ownTailnet(); domain != "" {
			tailnet = "this device's tailnet is " + domain
		}
		return cli.UsageError(fmt.Sprintf("--push %s is outside the fleet's own network (%s): what the watch says would leave it. Use an ntfy on the tailnet (--push own: the watcher's own, its tailnet name, port 8447)", raw, tailnet))
	}
	if topic := strings.TrimPrefix(u.Path, "/"); !watchTopic.MatchString(topic) {
		return cli.UsageError(fmt.Sprintf("--push %q: the topic is one word of letters, digits, - and _ (up to 64)", raw))
	}
	host := strings.ToLower(u.Hostname())
	for _, t := range targets {
		t = strings.ToLower(t)
		if host == t || strings.HasPrefix(host, t+".") {
			return cli.UsageError(fmt.Sprintf("--push %s is on %s, which it is to report: it would go down with it (--push own uses the watcher's own ntfy)", raw, t))
		}
	}
	return nil
}

// insideFleet says whether a push host is on the fleet's own network: this
// machine, a name on this device's own tailnet (another tailnet's *.ts.net
// name is someone else's network), a tailnet address (100.64.0.0/10,
// fd7a:115c:a1e0::/48), an address of the fleet's own WireGuard networks
// ([fleet] networks), or a private .internal name.
func insideFleet(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "localhost" || strings.HasSuffix(host, ".internal") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		// The tailnet's ranges always, and the fleet's own WireGuard
		// networks (the fleet file's [fleet] networks).
		nets, _ := fleetNetworks()
		return ip.IsLoopback() || tailnetAddress(ip) || fleetAddress(nets, ip)
	}
	domain := ownTailnet()
	return domain != "" && strings.HasSuffix(host, "."+domain)
}

// tailnetSelfName is this machine's own name on its tailnet
// ("here.example.ts.net"), from `tailscale status --json`.
func tailnetSelfName() (string, error) {
	raw, err := watchTailnet()
	if err != nil {
		return "", err
	}
	var st struct{ Self struct{ DNSName string } }
	if json.Unmarshal(raw, &st) != nil || strings.TrimSuffix(st.Self.DNSName, ".") == "" {
		return "", errors.New("tailscale status names none")
	}
	return strings.ToLower(strings.TrimSuffix(st.Self.DNSName, ".")), nil
}

// ownTailnet is this machine's tailnet domain ("example.ts.net": its own
// name without the first label), or "" when Tailscale does not say. A
// domain of one label, or ts.net itself, would take in every tailnet: "".
func ownTailnet() string {
	name, err := tailnetSelfName()
	if err != nil {
		return ""
	}
	_, domain, _ := strings.Cut(name, ".")
	if !strings.Contains(domain, ".") || domain == "ts.net" {
		return ""
	}
	return domain
}

// watchOwnPort is where a watcher's own ntfy is published on the tailnet
// (Tailscale Serve, https), as the controller's is.
const watchOwnPort = "8447"

// ownNtfyTopic is a topic on this machine's own ntfy, by its tailnet name,
// with a name nobody can guess (on the tailnet, every device could read a
// topic it knows the name of).
func ownNtfyTopic() (string, error) {
	name, err := tailnetSelfName()
	if err != nil {
		return "", fmt.Errorf("--push own needs this machine's tailnet name (tailscale status): %v", err)
	}
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "https://" + name + ":" + watchOwnPort + "/lmice-watch-" + hex.EncodeToString(b), nil
}

func loadWatchConfig(home string) (watchConfig, bool, error) {
	var cfg watchConfig
	raw, err := os.ReadFile(watchConfigPath(home))
	if errors.Is(err, os.ErrNotExist) {
		return cfg, false, nil
	}
	if err != nil {
		return cfg, false, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, true, fmt.Errorf("%s: %w", watchConfigPath(home), err)
	}
	return cfg, true, nil
}

func (c watchConfig) after() time.Duration {
	if d, err := time.ParseDuration(c.After); err == nil && d >= watchEvery {
		return d
	}
	return watchAfter
}

// watchSet is `lmice watch set DEVICE... --push own|URL [--after D]`:
// what this device (or -d D) watches, and where it pushes.
func watchSet(opts cli.Options, words []string, out io.Writer) (err error) {
	var targets []string
	push, after := "", ""
	for i := 0; i < len(words); i++ {
		switch w := words[i]; {
		case w == "--push" || w == "--after":
			if i+1 >= len(words) {
				return cli.UsageError(w + " needs a value")
			}
			i++
			if w == "--push" {
				push = words[i]
			} else {
				after = words[i]
			}
		case strings.HasPrefix(w, "-") || !cli.PlainName(w):
			return cli.UsageError(fmt.Sprintf("lmice watch set: unexpected %q (usage: %s)", w, watchUsage))
		default:
			targets = append(targets, w)
		}
	}
	if len(targets) == 0 || push == "" {
		return cli.UsageError("lmice watch set names the devices to watch and --push (usage: " + watchUsage + ")")
	}
	if after != "" {
		d, perr := time.ParseDuration(after)
		if perr != nil || d < watchEvery || d > 24*time.Hour {
			return cli.UsageError(fmt.Sprintf("--after %q: a time from 5m to 24h (the check runs every 5 minutes)", after))
		}
		after = d.String()
	}
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("lmice watch set sets one device's watch at a time: -d D")
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	watcher := this
	if len(opts.Devices) == 1 {
		watcher = opts.Devices[0]
	}
	sort.Strings(targets)
	for i, t := range targets {
		if i > 0 && targets[i-1] == t {
			return cli.UsageError(fmt.Sprintf("%s is named twice", t))
		}
		if t == watcher {
			return cli.UsageError(fmt.Sprintf("%s cannot watch itself: a device that is down tells nobody", t))
		}
		m, ferr := findMachine(machines, t)
		if ferr != nil {
			return ferr
		}
		if m.Windows {
			return cli.UsageError(fmt.Sprintf("%s is a Windows PC: lmice watch asks a device over the fleet's SSH with a Linux shell command; watch it from its WSL device or the Linux it runs", t))
		}
	}
	// own is the watcher's own ntfy: its tailnet name is known there.
	if watcher != this && push == "own" {
		return watchSetThere(opts, machines, this, watcher, targets, push, after, out)
	}
	if push == "own" {
		if push, err = ownNtfyTopic(); err != nil {
			return err
		}
	}
	if err := checkPushURL(push, targets); err != nil {
		return err
	}
	if watcher != this {
		return watchSetThere(opts, machines, this, watcher, targets, push, after, out)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	cfg := watchConfig{Targets: targets, Push: push, After: after}
	question := fmt.Sprintf("Watch %s from %s and push to %s when one has not answered for %s? Writes %s (0600); lmice watch schedule on -y starts the checks.", strings.Join(targets, ", "), this, push, cfg.after(), watchConfigPath(home))
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("watch.set", question, err) }()
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(watchConfigPath(home)), 0o700); err != nil {
		return err
	}
	if err := writeWhole0600(watchConfigPath(home), append(raw, '\n')); err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"schema": watchSchema, "device": this, "targets": targets, "push": push, "after": cfg.after().String()})
	}
	fmt.Fprintf(out, "%s watches %s and pushes to %s after %s without an answer.\n", this, strings.Join(targets, ", "), push, cfg.after())
	if u, perr := url.Parse(push); perr == nil {
		fmt.Fprintf(out, "Once, on the phone: the ntfy app, +, topic %s, \"Use another server\" %s://%s. Then lmice watch test -y sends a notice to see it arrive.\n", strings.TrimPrefix(u.Path, "/"), u.Scheme, u.Host)
	}
	fmt.Fprintln(out, "Start the checks: lmice watch schedule on -y")
	return nil
}

// watchSetThere asks another device's lmice-go to set its watch, every
// word checked here first.
func watchSetThere(opts cli.Options, machines []Machine, this, watcher string, targets []string, push, after string, out io.Writer) (err error) {
	m, err := findMachine(machines, watcher)
	switch {
	case err != nil:
		return err
	case m.Refused != "":
		return errors.New(m.Refused)
	case m.Windows || m.Kind == "server":
		return fmt.Errorf("%s: lmice watch runs on a Linux fleet device (its timer is a user unit of lmice-go)", m.ID)
	case m.leftAlone() != "":
		return fmt.Errorf("%s: %s", m.ID, m.leftAlone())
	}
	question := fmt.Sprintf("Have %s watch %s and push to %s when one has not answered for a while? Its own lmice-go writes its watch.json.", m.ID, strings.Join(targets, ", "), push)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.Record("watch.set", changes.Command(os.Args[1:]), question, m.ID, err) }()
	words := append([]string{"watch", "set"}, targets...)
	words = append(words, "--push", push)
	if after != "" {
		words = append(words, "--after", after)
	}
	r := lmiceGoOn(m, this, append(words, "--yes"), 2*time.Minute)
	fmt.Fprint(out, r.Stdout)
	if r.Code != 0 {
		return lmiceGoFailed(m, r)
	}
	return nil
}

// writeWhole0600 writes a file whole (a new one renamed over it), 0600.
func writeWhole0600(path string, data []byte) error {
	tmp := path + ".new"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// --- the run --------------------------------------------------------------------

func loadWatchState(home string) map[string]watchRecord {
	state := map[string]watchRecord{}
	if raw, err := os.ReadFile(watchStatePath(home)); err == nil {
		json.Unmarshal(raw, &state)
	}
	return state
}

// tailnetUp says whether this device's own Tailscale is running; "" when
// it is, else why the run judges nothing. A device without Tailscale
// reaches the fleet another way and is not held back.
func tailnetUp() string {
	raw, err := watchTailnet()
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return ""
		}
		return "this device's Tailscale did not answer (" + err.Error() + ")"
	}
	var st struct{ BackendState string }
	if json.Unmarshal(raw, &st) == nil && st.BackendState != "" && st.BackendState != "Running" {
		return "this device's Tailscale is " + st.BackendState
	}
	return ""
}

// watchRun is the job's run: every watched device asked once, its record
// moved on, a push where one is due.
func watchRun(opts cli.Options, out io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	cfg, ok, err := loadWatchConfig(home)
	if err != nil {
		return err
	}
	if !ok || len(cfg.Targets) == 0 {
		return errors.New("this device watches nothing: lmice watch set DEVICE --push own -y")
	}
	// Before the push address, which is judged by this device's own
	// tailnet: a device off its tailnet cannot name it.
	if why := tailnetUp(); why != "" {
		fmt.Fprintf(out, "nothing judged: %s\n", why)
		return nil
	}
	if err := checkPushURL(cfg.Push, cfg.Targets); err != nil {
		return fmt.Errorf("%s: %w", watchConfigPath(home), err)
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	state := loadWatchState(home)
	now := time.Now()
	down := false
	for _, t := range cfg.Targets {
		rec, seen := state[t]
		answer := watchAnswer(machines, this, t)
		state[t] = watchStep(rec, seen, answer, now, cfg.after(), this, t, cfg.Push)
		r := state[t]
		if !r.OK && now.Sub(time.Unix(r.Since, 0)) >= cfg.after() {
			down = true
		}
		fmt.Fprintf(out, "%s: %s\n", t, watchLine(r, seen || answer == nil, now, cfg.after()))
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(watchStatePath(home)), 0o700); err != nil {
		return err
	}
	if err := writeWhole0600(watchStatePath(home), append(raw, '\n')); err != nil {
		return err
	}
	if down {
		return cli.ErrFound
	}
	return nil
}

// watchAnswer asks one device over the fleet's SSH command: nil when it
// answered.
func watchAnswer(machines []Machine, this, name string) error {
	m, err := findMachine(machines, name)
	if err != nil {
		return errors.New("not in the fleet file any more")
	}
	if m.leftAlone() != "" {
		return errors.New(m.leftAlone())
	}
	r := runOn(m, this, []string{"true"}, "", watchAsk)
	switch {
	case r.TimedOut:
		return fmt.Errorf("no answer within %s", watchAsk)
	case r.Code == 0:
		return nil
	}
	detail := firstLine(strings.TrimSpace(r.Stderr))
	if detail == "" && r.Err != nil {
		detail = r.Err.Error()
	}
	if detail == "" {
		detail = fmt.Sprintf("exit %d", r.Code)
	}
	return errors.New(detail)
}

// watchStep is one device's record after one answer (nil: it answered),
// with the push that is due sent: "down" once it has not answered for
// after. It answering again is no danger: nothing is pushed, the record
// just says it answers. A push that fails is sent again on the next run,
// the record saying why.
func watchStep(rec watchRecord, seen bool, answer error, now time.Time, after time.Duration, watcher, device, push string) watchRecord {
	if !seen || rec.OK != (answer == nil) {
		rec.Since = now.Unix()
	}
	rec.OK, rec.Checked = answer == nil, now.Unix()
	rec.Error = ""
	if answer != nil {
		rec.Error = answer.Error()
	}
	since := time.Unix(rec.Since, 0)
	switch {
	case rec.OK && rec.Told == "down":
		rec.Told, rec.PushError = "", ""
	case !rec.OK && rec.Told != "down" && now.Sub(since) >= after:
		// The push carries names and times only, no addresses or SSH
		// error text: the error stays in this device's record (lmice
		// watch shows it), and the phone's push service sees the least.
		body := fmt.Sprintf("%s has had no answer from %s since %s (%s).%s Every other device still reaches the rest of the fleet with its own key: lmice fleet status there; lmice watch -d %s says why.",
			watcher, device, since.Format("15:04"), now.Sub(since).Round(time.Minute), tailnetSays(device, now), watcher)
		err := watchPush(push, device+" does not answer", body, "high", "rotating_light")
		rec.PushError = ""
		if err != nil {
			rec.PushError = err.Error()
		} else {
			rec.Told = "down"
		}
	}
	return rec
}

// tailnetSays is what this device's Tailscale says of a device, as one
// sentence for the notice, or "".
func tailnetSays(device string, now time.Time) string {
	raw, err := watchTailnet()
	if err != nil {
		return ""
	}
	var st struct {
		Peer map[string]struct {
			HostName, DNSName string
			Online            bool
			LastSeen          time.Time
		}
	}
	if json.Unmarshal(raw, &st) != nil {
		return ""
	}
	for _, p := range st.Peer {
		if !strings.EqualFold(p.HostName, device) && !strings.HasPrefix(strings.ToLower(p.DNSName), strings.ToLower(device)+".") {
			continue
		}
		if p.Online {
			return " Tailscale sees it online, so the machine runs but its SSH does not answer."
		}
		if !p.LastSeen.IsZero() {
			return fmt.Sprintf(" Tailscale last saw it at %s.", p.LastSeen.Local().Format("15:04"))
		}
	}
	return ""
}

// watchLine is a record in one line.
func watchLine(r watchRecord, known bool, now time.Time, after time.Duration) string {
	if !known && !r.OK && r.Checked == 0 {
		return "not checked yet"
	}
	since := time.Unix(r.Since, 0)
	var s string
	switch {
	case r.OK:
		s = "answers"
	case now.Sub(since) >= after:
		s = fmt.Sprintf("down: no answer since %s (%s): %s", since.Format("2006-01-02 15:04"), now.Sub(since).Round(time.Minute), r.Error)
	default:
		s = fmt.Sprintf("not answering since %s (%s), pushed after %s: %s", since.Format("15:04"), now.Sub(since).Round(time.Minute), after, r.Error)
	}
	if r.Told == "down" {
		s += "; the phone was told it is down"
	}
	if r.PushError != "" {
		s += "; the last push failed, tried again next run: " + r.PushError
	}
	return s
}

// ntfyPublish sends one notice to an ntfy topic URL (ntfy's plain publish:
// the body is the message, the headers its title, priority and tags).
func ntfyPublish(topic, title, body, priority, tags string) error {
	req, err := http.NewRequest("POST", topic, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Title", title)
	req.Header.Set("Priority", priority)
	req.Header.Set("Tags", tags)
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("ntfy answered %s", resp.Status)
	}
	return nil
}

// watchTest pushes one notice now, from this device or -d D's, so the
// person sees it arrive on the phone.
func watchTest(opts cli.Options, out io.Writer) (err error) {
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("lmice watch test pushes from one device: -d D")
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	if len(opts.Devices) == 1 && opts.Devices[0] != this {
		m, ferr := findMachine(machines, opts.Devices[0])
		switch {
		case ferr != nil:
			return ferr
		case m.Refused != "":
			return errors.New(m.Refused)
		case m.Windows || m.Kind == "server":
			return fmt.Errorf("%s: lmice watch runs on a Linux fleet device", m.ID)
		case m.leftAlone() != "":
			return fmt.Errorf("%s: %s", m.ID, m.leftAlone())
		}
		question := fmt.Sprintf("Push a test notice from %s's watch now?", m.ID)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		r := lmiceGoOn(m, this, []string{"watch", "test", "--yes"}, time.Minute)
		fmt.Fprint(out, r.Stdout)
		if r.Code != 0 {
			return lmiceGoFailed(m, r)
		}
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	cfg, ok, err := loadWatchConfig(home)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("this device watches nothing: lmice watch set DEVICE --push own -y")
	}
	question := fmt.Sprintf("Push a test notice to %s now?", cfg.Push)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("watch.test", question, err) }()
	body := fmt.Sprintf("A test from %s: this is how it will say that %s stopped answering.", this, strings.Join(cfg.Targets, " or "))
	if err := watchPush(cfg.Push, "lmice watch on "+this, body, "default", "bell"); err != nil {
		return err
	}
	fmt.Fprintf(out, "sent to %s\n", cfg.Push)
	return nil
}

// --- the schedule ---------------------------------------------------------------

// watchJob is the 5-minute check, a job on jobs.go's helper. It reaches the
// fleet over SSH and pushes over HTTPS, so it keeps the network; it writes
// only its state.
func watchJob(home string) (job, error) {
	cfg, ok, err := loadWatchConfig(home)
	if err != nil {
		return job{}, err
	}
	if !ok || len(cfg.Targets) == 0 {
		return job{}, errors.New("this device watches nothing yet: lmice watch set DEVICE --push own -y first")
	}
	return job{
		Name:     "watch",
		Does:     "ask the watched devices whether they answer, push once when one stops (lmice watch run)",
		When:     "check the watched devices every 5 minutes (lmice watch schedule)",
		Args:     []string{"watch", "run"},
		Every:    watchEvery,
		Boot:     3 * time.Minute,
		Accuracy: 30 * time.Second,
		Dirs:     []string{filepath.Dir(watchStatePath(home))},
		Service: backgroundPriority + `TimeoutStartSec=3min
# Exit 4 is a watched device that does not answer: the run worked.
SuccessExitStatus=4
NoNewPrivileges=yes
PrivateTmp=yes
`,
		Ask: fmt.Sprintf("Ask %s every 5 minutes whether it answers (the fleet's SSH, `true`) and push to %s once when one has not answered for %s,? Writes lmice-watch.service and lmice-watch.timer; it runs as this account, listens on nothing, and writes only %s.", strings.Join(cfg.Targets, ", "), cfg.Push, cfg.after(), watchStatePath(home)),
	}, nil
}

// --- the report -----------------------------------------------------------------

// watchProbe prints a device's watch.json and state.json (each one line:
// lmice writes them without line breaks) and its timer's state.
const watchProbe = `c="$HOME/.config/linuxmice/watch.json"
s="$HOME/.local/state/linuxmice/watch/state.json"
printf 'config='; [ -f "$c" ] && tr -d '\n' <"$c"; echo
printf 'state='; [ -f "$s" ] && tr -d '\n' <"$s"; echo
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
printf 'timer=%s\n' "$(systemctl --user is-enabled lmice-watch.timer 2>/dev/null)"`

func watchStatus(opts cli.Options, out io.Writer) error {
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	targets, err := machinesFor(this, machines, opts)
	if err != nil {
		return err
	}
	report := WatchReport{Schema: watchSchema, Watchers: make([]WatchState, len(targets))}
	done := make(chan struct{}, len(targets))
	for i, m := range targets {
		go func() {
			report.Watchers[i] = readWatch(m, this, time.Now())
			done <- struct{}{}
		}()
	}
	for range targets {
		<-done
	}
	down := false
	watched := map[string]bool{}
	for _, w := range report.Watchers {
		for _, t := range w.Targets {
			watched[t.Device] = true
			down = down || t.State == "down"
		}
	}
	if opts.Fleet && !watched[this] {
		report.Unwatched = fmt.Sprintf("No device watches %s: if it stops, nothing says so. On another Linux device that is always on: lmice watch set %s --push own -y (its own ntfy, on the tailnet), subscribe to the topic it names in the phone's ntfy app, then lmice watch schedule on -y (from here: add -d DEVICE to both).", this, this)
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, report); err != nil {
			return err
		}
	} else {
		for _, w := range report.Watchers {
			if opts.Fleet && len(w.Targets) == 0 {
				// With --fleet the text names only the devices that watch
				// (the JSON has every device, read or not).
				continue
			}
			fmt.Fprintf(out, "%-14s %s\n", w.Device, w.Detail)
			for _, t := range w.Targets {
				line := t.State
				if t.Error != "" && t.State != "answers" {
					line += ": " + t.Error
				}
				fmt.Fprintf(out, "%-14s   %s %s\n", "", t.Device, line)
			}
		}
		if report.Unwatched != "" {
			fmt.Fprintln(out, report.Unwatched)
		}
	}
	if down {
		return cli.ErrFound
	}
	return nil
}

// readWatch is one device's watch, read from its files.
func readWatch(m Machine, this string, now time.Time) WatchState {
	w := WatchState{Device: m.ID, Targets: []WatchTarget{}}
	switch {
	case m.Windows:
		w.Detail = "a Windows PC: lmice watch runs on Linux devices"
		return w
	case m.Kind == "server":
		w.Detail = "a server: lmice's jobs run on fleet devices"
		return w
	}
	raw, err := runProbe(m, this, watchProbe, 30*time.Second)
	if err != nil {
		w.Error, w.Detail = err.Error(), "not read: "+err.Error()
		return w
	}
	return judgeWatch(m.ID, raw, now)
}

// judgeWatch is a device's watch from what watchProbe printed.
func judgeWatch(device, raw string, now time.Time) WatchState {
	w := WatchState{Device: device, Targets: []WatchTarget{}}
	field := func(key string) string {
		for _, line := range strings.Split(raw, "\n") {
			if v, ok := strings.CutPrefix(line, key+"="); ok {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	switch field("timer") {
	case "enabled":
		w.Schedule = "on"
	case "disabled", "not-found", "":
		w.Schedule = "off"
	}
	var cfg watchConfig
	if c := field("config"); c != "" {
		if err := json.Unmarshal([]byte(c), &cfg); err != nil {
			w.Error = "watch.json: " + err.Error()
		}
	}
	state := map[string]watchRecord{}
	if s := field("state"); s != "" {
		json.Unmarshal([]byte(s), &state)
	}
	if len(cfg.Targets) == 0 {
		w.Detail = "watches nothing"
		if w.Error != "" {
			w.Detail = w.Error
		}
		return w
	}
	w.Push, w.After = cfg.Push, cfg.after().String()
	stale := false
	for _, t := range cfg.Targets {
		rec, seen := state[t]
		wt := WatchTarget{Device: t, State: "not checked yet", Told: rec.Told == "down", PushError: rec.PushError}
		if seen {
			since := time.Unix(rec.Since, 0)
			wt.Since, wt.Checked, wt.Error = since.Format(time.RFC3339), time.Unix(rec.Checked, 0).Format(time.RFC3339), rec.Error
			switch {
			case rec.OK:
				wt.State = "answers"
			case now.Sub(since) >= cfg.after():
				wt.State = "down"
			default:
				wt.State = "not answering"
			}
			if now.Sub(time.Unix(rec.Checked, 0)) > 3*watchEvery {
				stale = true
			}
		}
		w.Targets = append(w.Targets, wt)
	}
	w.Detail = fmt.Sprintf("watches %s; pushes to %s after %s without an answer; checks %s", strings.Join(cfg.Targets, ", "), cfg.Push, cfg.after(), w.Schedule)
	switch {
	case w.Schedule != "on":
		w.Detail += " (off: lmice watch schedule on -d " + device + " -y)"
	case stale:
		w.Detail += " (but its last check is older than 15 minutes: systemctl --user status lmice-watch.timer there)"
	}
	return w
}
