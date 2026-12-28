package main

// lmice standby: a second device keeps a warm copy of the controller's
// essentials and takes over when the controller is gone: like
// Kubernetes, another device comes up when the controller goes down, but
// lean, as an emergency: only the essentials (Forgejo, the management,
// lmice), not every self-hosted app such as Jellyfin or Navidrome.
//
// What exists and what this adds (ADR 0068's addendum):
//   - The cold path stays `lmice fleet rebuild NEW --as CONTROLLER` from the
//     encrypted backups (hours, the whole stack).
//   - The management is already everywhere: every device reaches every
//     other with its own key, and a PC's lmice tries the next device of its
//     reach list when the controller does not answer.
//   - `lmice watch` (watch.go) already says when the controller is down,
//     through a push channel the controller does not host.
//   - What was missing is the warm path: the git server and the GUI back
//     within minutes on a device that is already on. That is this file.
//
// Essentials only: Forgejo (its repositories and database, so work can be
// pushed) and the GUI (micedale, opened with the standby's own token). Not
// the media services, remote desktops, agents' tools, the password server (its
// apps keep an offline copy), lmice's vault (its keys stay on the controller),
// the sign-in service (its signing key and issuer name are the
// controller's; the standby's GUI opens with its own token instead) and no
// releases (the signing key stays on the controller).
//
// The standby pulls; nothing is pushed to it and nothing listens for it:
//   - `lmice standby set DEVICE` (from any device; DEVICE's own lmice-go
//     does it) asks the controller what runs there (a Forgejo container,
//     its /data folder, its database, the LAN addresses), writes
//     ~/.config/linuxmice/standby.json on DEVICE (0600) and turns on its
//     lmice-standby.timer.
//   - The timer (`lmice standby run`, every 5 minutes, a user unit, no root)
//     copies every 15 minutes over the fleet's own SSH: the database as a
//     consistent copy (sqlite's VACUUM INTO on the controller, then rsync),
//     the repositories' refs before their objects (so no copied ref names an
//     object the copy lacks), Forgejo's own files without its package
//     registry, logs, queues, sessions and indexes, and the Forgejo program
//     itself out of the running container (a static binary, the exact
//     version that runs there; nothing is downloaded, at a takeover
//     least of all).
//   - `lmice standby take-over` on the standby: refused while the controller
//     answers over the fleet's SSH or its LAN addresses answer a ping (two
//     ways in, so a dead tailnet alone does not make two servers);
//     `--force` names the risk. It starts Forgejo from the copy (its own
//     settings file, the copy's paths, its built-in SSH server, never the
//     account's authorized_keys) and the GUI as transient user units, puts
//     them on the tailnet (behind an https site the device already
//     publishes with Tailscale Serve where its loopback port is free, else
//     a site it adds as Tailscale's operator, else plain http on the
//     tailnet address) and records the takeover; nothing is pushed (the
//     watch's "does not answer" was the danger; a takeover is status).
//   - While a takeover is recorded, each run checks the controller: when it
//     answers again, its Forgejo container is stopped (the fence: only one
//     Forgejo takes git pushes), nothing pushed to a phone; `lmice standby` there
//     (Attention, the GUI's banner) names it critical.
//   - `lmice standby hand-back` on the standby, once the controller answers:
//     the standby's Forgejo stops, its copy goes back (the controller's
//     Forgejo stopped meanwhile, every replaced or deleted file kept in
//     DATA/.pre-hand-back-STAMP), the controller's Forgejo starts and
//     regenerates its hooks, the standby's units and Serve sites stop, the
//     record is cleared.
//   - `--auto 30m` lets the run take over by itself after the controller
//     has not answered over SSH for that long and no LAN address answers.
//
// Files on the standby: ~/.config/linuxmice/standby.json (the settings),
// ~/.local/state/linuxmice/standby/ (0700: state.json and forgejo/: the
// copy, the program, the standby's settings file). On the controller only
// ~/.cache/linuxmice/standby/ (the database copy and the program).

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/probe"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	standbySchema = "linuxmice.standby.v1"
	// standbyEvery is the timer's pace (the fence and the automatic takeover
	// react this fast), standbyCopyEvery how old the copy may grow.
	standbyEvery     = 5 * time.Minute
	standbyCopyEvery = 15 * time.Minute
	// standbyStale is when an old copy is a warning.
	standbyStale = time.Hour
	standbyUsage = "lmice standby [-d D|--fleet] [-o json]; lmice standby take-over --from-backup [--key-on DEVICE] [--for CONTROLLER] [--force] -y; lmice standby hand-back [--to ssh://git@HOST:PORT/] -y; with a warm copy: lmice standby set DEVICE [--for CONTROLLER] [--auto 30m] -y; lmice standby copy [-d D]; lmice standby run; lmice standby take-over [-d D] [--force] -y; lmice standby hand-back [-d D] -y; lmice standby schedule on|off [-d D] -y"
	// The ports the standby serves, the controller's own: the GUI's
	// tailnet port and the git server's https and SSH ports.
	standbyGUIPort       = "7346"
	standbyGUILocal      = "7347"
	standbyForgejoHTTPS  = "3443"
	standbyForgejoHTTP   = "3000"
	standbyForgejoSSH    = "2222"
	standbyForgejoUnit   = "lmice-standby-forgejo"
	standbyMicedaleUnit  = "lmice-standby-micedale"
	standbyContainerPath = "/data/" // the Forgejo image's data folder
	// standbyImageProgram is the Forgejo image's program, a static binary
	// that runs outside it (/usr/local/bin/forgejo there is a wrapper
	// script around it, found when the copy took the wrapper).
	standbyImageProgram = "/app/gitea/gitea"
)

// standbyConfig is standby.json, written by `standby set` on the standby.
type standbyConfig struct {
	For     string          `json:"for"`
	Auto    string          `json:"auto,omitempty"`
	LAN     []string        `json:"lan,omitempty"`
	Forgejo *standbyForgejo `json:"forgejo,omitempty"`
}

// standbyForgejo is the controller's Forgejo: its container, its /data
// folder on the controller, its sqlite database below that folder.
type standbyForgejo struct {
	Container string `json:"container"`
	Data      string `json:"data"`
	DB        string `json:"db"`
}

// standbyRecord is state.json on the standby.
type standbyRecord struct {
	Copied    int64  `json:"copied,omitempty"`
	CopyError string `json:"copy_error,omitempty"`
	Bytes     int64  `json:"bytes,omitempty"`
	Version   string `json:"forgejo_version,omitempty"`
	// DownSince is when the controller last stopped answering (the
	// automatic takeover's clock).
	DownSince int64 `json:"down_since,omitempty"`
	TookOver  int64 `json:"took_over,omitempty"`
	// TookBy: "person" or "auto"; Forced says what answered when --force
	// overrode the fence.
	TookBy string   `json:"took_by,omitempty"`
	Forced string   `json:"forced,omitempty"`
	Served []string `json:"served,omitempty"`
	Where  []string `json:"where,omitempty"`
	// Fenced is when the returning controller's Forgejo was stopped.
	Fenced     int64  `json:"fenced,omitempty"`
	PushError  string `json:"push_error,omitempty"`
	HandedBack int64  `json:"handed_back,omitempty"`
	// A takeover from a backup (standbybackup.go): the controller, the
	// archive the repositories came from and when it was taken, how many.
	For       string `json:"for,omitempty"`
	From      string `json:"from,omitempty"`
	FromTaken int64  `json:"from_taken,omitempty"`
	Repos     int    `json:"repositories,omitempty"`
}

// StandbyState is one device's standby, as the report gives it.
type StandbyState struct {
	Device   string `json:"device"`
	For      string `json:"for,omitempty"`
	Auto     string `json:"auto,omitempty"`
	Schedule string `json:"schedule"`
	// State: none, copying (no copy yet), ready, stale, taken over.
	State      string   `json:"state"`
	Copied     string   `json:"copied,omitempty"`
	CopyAge    string   `json:"copy_age,omitempty"`
	CopyError  string   `json:"copy_error,omitempty"`
	Bytes      int64    `json:"bytes,omitempty"`
	Version    string   `json:"forgejo_version,omitempty"`
	TookOver   string   `json:"took_over,omitempty"`
	TookBy     string   `json:"took_by,omitempty"`
	Fenced     string   `json:"fenced,omitempty"`
	Where      []string `json:"where,omitempty"`
	Micedale   bool     `json:"micedale"`
	Operator   bool     `json:"operator"`
	Steps      []string `json:"steps,omitempty"`
	Detail     string   `json:"detail"`
	Error      string   `json:"error,omitempty"`
	TakeOver   string   `json:"take_over,omitempty"`
	HandBack   string   `json:"hand_back,omitempty"`
	standbyCfg *standbyConfig
}

// StandbyFinding is one thing Attention says about a standby.
type StandbyFinding struct {
	Device   string `json:"device"`
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix"`
}

// StandbyReport is `lmice standby`'s answer.
type StandbyReport struct {
	Schema   string           `json:"schema"`
	Standbys []StandbyState   `json:"standbys"`
	Findings []StandbyFinding `json:"findings"`
}

var (
	standbyNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)
	standbyPathPattern = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
	// standbyExec runs a program on this machine and returns its combined
	// output (a variable: tests start no rsync, systemd unit or ping).
	standbyExec = func(name string, args ...string) (string, error) {
		out, err := exec.Command(name, args...).CombinedOutput()
		return string(out), err
	}
	// standbyRemote runs a sh script on a machine over the fleet's SSH (a
	// variable: tests reach no device).
	standbyRemote = runProbe
	standbyNow    = time.Now
)

func standbyConfigPath(home string) string {
	return filepath.Join(home, ".config", "linuxmice", "standby.json")
}

func standbyDir(home string) string {
	return filepath.Join(home, ".local", "state", "linuxmice", "standby")
}

func standbyStatePath(home string) string { return filepath.Join(standbyDir(home), "state.json") }

// standbyData is the copy of the controller's Forgejo /data folder.
func standbyData(home string) string { return filepath.Join(standbyDir(home), "forgejo", "data") }

// cmdStandby is `lmice standby` in the command table (main.go): its help and how it runs.
var cmdStandby = Command{
	Name:    "standby",
	About:   "When the controller is gone, its essentials on the device you are at, with nothing running beforehand: lmice standby take-over --from-backup restores its repositories from the newest nightly backup as plain git repositories served by this device's own SSH (Linux and a Mac alike; the backup opened here with the backup key, or on the device that holds it with --key-on DEVICE, which sends only the repositories), refused while the controller answers over SSH or is online on the tailnet (--force names the risk); lmice standby hand-back pushes what changed there into the returning controller's Forgejo (nothing forced) and removes the copy. Optional, for a Linux device that is on anyway: a warm copy, lmice standby set DEVICE (Forgejo and the GUI copied every 15 minutes over the fleet's SSH by a user timer), take-over starts them from it, the returning controller's Forgejo is stopped while it stands, hand-back copies the changes back (what they replace kept in DATA/.pre-hand-back-STAMP), --auto 30m takes over by itself; exit 4 while a takeover stands",
	Example: "lmice standby --fleet; lmice standby take-over --from-backup -y; lmice standby take-over --from-backup --key-on mac1 -y; lmice standby hand-back -y; lmice standby set server2 -y",
	Changes: true,
	Data:    dataMoves,
	words:   true,
	options: "Options: -d D (that device's standby), --fleet (every Linux device's), -o json; take-over --from-backup [--key-on DEVICE] [--for CONTROLLER] [--force] -y|-n; hand-back [--to ssh://git@HOST:PORT/] -y|-n; with a warm copy: set DEVICE [--for CONTROLLER] [--auto 30m] -y|-n; copy (a copy now); run (the timer's run, here); take-over [--force] -y|-n; hand-back -y|-n; schedule on|off -y\n",
	run:     runStandby,
	Systems: []string{"mac"},
}

func runStandby(opts cli.Options, out io.Writer) error {
	rest := opts.Rest
	verb := ""
	if len(rest) > 0 {
		verb = rest[0]
	}
	here := func(what string) error {
		if opts.Fleet || len(opts.Devices) > 1 {
			return cli.UsageError("lmice standby " + what + " acts on one standby at a time: -d D")
		}
		return nil
	}
	switch {
	case len(rest) == 0:
		return standbyStatus(opts, out)
	case verb == "set":
		return standbySet(opts, rest[1:], out)
	case verb == "run" && len(rest) == 1:
		if len(opts.Devices) > 0 || opts.Fleet {
			return cli.UsageError("lmice standby run runs here (its timer runs it): lmice standby -d D reads another device's standby")
		}
		return standbyRunHere(opts, out)
	case verb == "copy" && len(rest) == 1:
		if err := here("copy"); err != nil {
			return err
		}
		return standbyElsewhere(opts, []string{"copy"}, out, func() error { return standbyCopyHere(opts, out) })
	case verb == "take-over":
		if err := here("take-over"); err != nil {
			return err
		}
		force, fromBackup, controller, keyOn := false, false, "", ""
		for i := 1; i < len(rest); i++ {
			switch w := rest[i]; {
			case w == "--force":
				force = true
			case w == "--from-backup":
				fromBackup = true
			case (w == "--for" || w == "--key-on") && i+1 < len(rest) && cli.PlainName(rest[i+1]):
				i++
				if w == "--for" {
					controller = rest[i]
				} else {
					keyOn = rest[i]
				}
			default:
				return cli.UsageError(fmt.Sprintf("lmice standby take-over: unexpected %q (usage: %s)", w, standbyUsage))
			}
		}
		if !fromBackup && (controller != "" || keyOn != "") {
			return cli.UsageError("--for and --key-on go with --from-backup (a warm standby knows its controller and copy)")
		}
		if fromBackup {
			return standbyElsewhere(opts, rest, out, func() error { return standbyTakeOverFromBackup(opts, force, controller, keyOn, out) })
		}
		return standbyElsewhere(opts, rest, out, func() error { return standbyTakeOver(opts, force, "person", out) })
	case verb == "hand-back" && (len(rest) == 1 || len(rest) == 3 && rest[1] == "--to"):
		if err := here("hand-back"); err != nil {
			return err
		}
		to := ""
		if len(rest) == 3 {
			if to = rest[2]; strings.ContainsAny(to, " \t\n'\"`$;|&<>\\") || strings.HasPrefix(to, "-") {
				return cli.UsageError(fmt.Sprintf("--to %q: a Forgejo SSH address such as ssh://git@HOST:2222/ or an SSH alias with a colon", to))
			}
		}
		return standbyElsewhere(opts, rest, out, func() error {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			if rec := loadStandbyRecord(home); rec.From != "" && rec.TookOver != 0 {
				return standbyHandBackFromBackup(opts, rec, to, out)
			}
			if to != "" {
				return cli.UsageError("--to goes with a takeover from a backup (this device's takeover is from its warm copy)")
			}
			return standbyHandBack(opts, out)
		})
	case verb == "backup-repos" && len(rest) == 1:
		// Asked over the fleet's SSH by a device taking over from a backup
		// (standbybackup.go): the repositories of the newest backup, as a
		// tar stream on standard output.
		if len(opts.Devices) > 0 || opts.Fleet {
			return cli.UsageError("lmice standby backup-repos runs on the device that holds the backup key, asked by lmice standby take-over --from-backup --key-on DEVICE")
		}
		this, _, err := loadMachinesFrom(opts.Config)
		if err != nil {
			this = platform.DeviceName("")
		}
		return standbyBackupSend(this, out)
	case verb == "schedule" && len(rest) == 2 && (rest[1] == "on" || rest[1] == "off"):
		return scheduleCommand(opts, out, "standby", rest[1] == "on", standbyJob)
	}
	return cli.UsageError(fmt.Sprintf("lmice standby: unexpected %q (usage: %s)", strings.Join(rest, " "), standbyUsage))
}

// standbyElsewhere runs a verb here, or with -d D on that device by its
// own lmice-go over the fleet's SSH (its timer, its units, its copy).
func standbyElsewhere(opts cli.Options, words []string, out io.Writer, local func() error) (err error) {
	if len(opts.Devices) == 0 {
		return local()
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	if opts.Devices[0] == this {
		return local()
	}
	m, err := findMachine(machines, opts.Devices[0])
	switch {
	case err != nil:
		return err
	case m.Refused != "":
		return errors.New(m.Refused)
	case m.Windows || m.Kind == "server":
		return fmt.Errorf("%s: a standby is a Linux fleet device (its timer and units are lmice-go's user units)", m.ID)
	case m.leftAlone() != "":
		return fmt.Errorf("%s: %s", m.ID, m.leftAlone())
	}
	args := append([]string{"standby"}, words...)
	switch {
	case opts.Yes:
		args = append(args, "--yes")
	case opts.DryRun:
		args = append(args, "--dry-run")
	}
	if opts.JSON {
		args = append(args, "--format", "json")
	}
	r := lmiceGoOn(m, this, args, 30*time.Minute)
	fmt.Fprint(out, r.Stdout)
	switch r.Code {
	case 0:
		// The device's plan (-n) and notes are on its stderr, where
		// approve writes them: shown here as they would be there.
		fmt.Fprint(os.Stderr, r.Stderr)
		return nil
	case 3:
		fmt.Fprint(os.Stderr, r.Stderr)
		return cli.ErrNeedsApproval
	}
	return lmiceGoFailed(m, r)
}

// --- settings -------------------------------------------------------------------

func loadStandbyConfig(home string) (standbyConfig, bool, error) {
	var cfg standbyConfig
	raw, err := os.ReadFile(standbyConfigPath(home))
	if os.IsNotExist(err) {
		return cfg, false, nil
	}
	if err != nil {
		return cfg, false, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, false, fmt.Errorf("%s: %w", standbyConfigPath(home), err)
	}
	return cfg, true, cfg.check()
}

// check refuses settings that would reach a shell unchecked.
func (c standbyConfig) check() error {
	if !standbyNamePattern.MatchString(c.For) {
		return fmt.Errorf("standby.json: %q is not a device's name", c.For)
	}
	if c.Auto != "" {
		if _, err := parseStandbyAuto(c.Auto); err != nil {
			return err
		}
	}
	for _, ip := range c.LAN {
		if p := net.ParseIP(ip); p == nil || p.To4() == nil {
			return fmt.Errorf("standby.json: %q is not an IPv4 address", ip)
		}
	}
	if f := c.Forgejo; f != nil {
		if !standbyNamePattern.MatchString(f.Container) || !standbyPathPattern.MatchString(f.Data) || strings.Contains(f.Data, "..") ||
			!regexp.MustCompile(`^gitea/[A-Za-z0-9_.-]+\.db$`).MatchString(f.DB) {
			return fmt.Errorf("standby.json: the Forgejo settings are not plain names and paths: %+v", *f)
		}
	}
	return nil
}

func (c standbyConfig) auto() time.Duration {
	d, _ := parseStandbyAuto(c.Auto)
	return d
}

func parseStandbyAuto(v string) (time.Duration, error) {
	if v == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 15*time.Minute || d > 24*time.Hour {
		return 0, cli.UsageError(fmt.Sprintf("--auto %q: a time from 15m to 24h (or leave it out: the takeover is then a person's command)", v))
	}
	return d, nil
}

func loadStandbyRecord(home string) standbyRecord {
	var r standbyRecord
	if raw, err := os.ReadFile(standbyStatePath(home)); err == nil {
		json.Unmarshal(raw, &r)
	}
	return r
}

func saveStandbyRecord(home string, r standbyRecord) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(standbyDir(home), 0o700); err != nil {
		return err
	}
	return writeWhole0600(standbyStatePath(home), append(raw, '\n'))
}

// standbySet is `lmice standby set DEVICE [--for C] [--auto D]`: DEVICE's
// own lmice-go asks the controller what it runs, writes its settings and
// turns its timer on.
func standbySet(opts cli.Options, words []string, out io.Writer) (err error) {
	device, controller, auto := "", "", ""
	for i := 0; i < len(words); i++ {
		switch w := words[i]; {
		case w == "--for" || w == "--auto":
			if i+1 >= len(words) {
				return cli.UsageError(w + " needs a value")
			}
			i++
			if w == "--for" {
				controller = words[i]
			} else {
				auto = words[i]
			}
		case strings.HasPrefix(w, "-") || !standbyNamePattern.MatchString(w) || device != "":
			return cli.UsageError(fmt.Sprintf("lmice standby set: unexpected %q (usage: %s)", w, standbyUsage))
		default:
			device = w
		}
	}
	if device == "" {
		return cli.UsageError("lmice standby set names the device that stands by (usage: " + standbyUsage + ")")
	}
	if _, err := parseStandbyAuto(auto); err != nil {
		return err
	}
	if opts.Fleet || len(opts.Devices) > 0 {
		return cli.UsageError("lmice standby set DEVICE names its device itself; no -d")
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	if controller == "" {
		controller = this
	}
	if controller == device {
		return cli.UsageError(fmt.Sprintf("%s cannot stand by for itself: a device that is down takes nothing over", device))
	}
	if !standbyNamePattern.MatchString(controller) {
		return cli.UsageError(fmt.Sprintf("--for %q is not a device's name", controller))
	}
	if device != this {
		words := []string{"set", device, "--for", controller}
		if auto != "" {
			words = append(words, "--auto", auto)
		}
		opts.Devices = []string{device}
		return standbyElsewhere(opts, words, out, nil)
	}
	c, err := findMachine(machines, controller)
	switch {
	case err != nil:
		return err
	case c.Windows || c.Kind == "server":
		return fmt.Errorf("%s: lmice standby stands by for a Linux controller", c.ID)
	case c.leftAlone() != "":
		return fmt.Errorf("%s: %s (the settings are read from it while it is up)", c.ID, c.leftAlone())
	}
	raw, err := standbyRemote(c, this, standbyDiscoverScript, time.Minute)
	if err != nil {
		return err
	}
	cfg, err := parseStandbyDiscovery(controller, raw)
	if err != nil {
		return err
	}
	cfg.Auto = auto
	if err := cfg.check(); err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	j := standbyJobFor(cfg)
	what := fmt.Sprintf("no Forgejo runs on %s, so nothing is copied; at a takeover the GUI starts here with this device's own token", controller)
	if cfg.Forgejo != nil {
		what = fmt.Sprintf("copy its Forgejo (container %s; repositories, database and its own files, not its package registry) here every 15 minutes over the fleet's SSH into %s; at a takeover it and the GUI start here", cfg.Forgejo.Container, standbyDir(home))
	}
	question := fmt.Sprintf("Stand by for %s on %s: %s, on `lmice standby take-over`%s? Writes %s (0600) and %s and %s; runs as this account, listens on nothing.",
		controller, this, what, map[bool]string{true: " or by itself after " + cfg.auto().String() + " without an answer", false: ""}[cfg.Auto != ""],
		standbyConfigPath(home), j.service(), j.timer())
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("standby.set", question, err) }()
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(standbyConfigPath(home)), 0o700); err != nil {
		return err
	}
	if err := writeWhole0600(standbyConfigPath(home), append(data, '\n')); err != nil {
		return err
	}
	if err := os.MkdirAll(standbyDir(home), 0o700); err != nil {
		return err
	}
	opts.Yes = true
	if err := switchJob(opts, io.Discard, j, home, true); err != nil {
		return err
	}
	st := judgeStandby(this, standbyProbeHere(home), standbyNow())
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"schema": standbySchema, "device": this, "for": controller, "config": cfg, "steps": st.Steps})
	}
	fmt.Fprintf(out, "%s stands by for %s: lmice-standby.timer copies every 15 minutes (the first copy within 3 minutes; lmice standby -d %s says when).\n", this, controller, this)
	for _, s := range st.Steps {
		fmt.Fprintln(out, "  to do:", s)
	}
	return nil
}

//go:embed standby-discover.sh
var standbyDiscoverFile string

// standbyDiscoverScript asks the controller what the standby copies: the
// Forgejo container (an image named forgejo), its /data folder, its
// database's kind and path, and the LAN addresses (for the fence). It reads
// no secret: two keys of app.ini's [database] section.
// It is standby-discover.sh without its last new line.
var standbyDiscoverScript = strings.TrimSuffix(standbyDiscoverFile, "\n")

// parseStandbyDiscovery reads standbyDiscoverScript's answer.
func parseStandbyDiscovery(controller, raw string) (standbyConfig, error) {
	cfg := standbyConfig{For: controller}
	field := map[string]string{}
	for _, kv := range probe.TrimmedLines(raw) {
		k, v := kv.Key, kv.Value
		if k == "addr" {
			// The machine's own network cards (en*, eth*, wl*), private
			// IPv4: not the tailnet, a VPN, Docker's bridges.
			parts := strings.Fields(v)
			if len(parts) != 2 || !(strings.HasPrefix(parts[0], "en") || strings.HasPrefix(parts[0], "eth") || strings.HasPrefix(parts[0], "wl")) {
				continue
			}
			ip, _, err := net.ParseCIDR(parts[1])
			if err == nil && ip.To4() != nil && ip.IsPrivate() {
				cfg.LAN = append(cfg.LAN, ip.String())
			}
			continue
		}
		field[k] = strings.TrimSpace(v)
	}
	if name := field["container"]; name != "" {
		switch {
		case field["data"] == "":
			return cfg, fmt.Errorf("%s: the Forgejo container %s has no /data folder on the machine", controller, name)
		case field["db_type"] != "" && field["db_type"] != "sqlite3":
			return cfg, fmt.Errorf("%s: Forgejo keeps its data in %s; lmice standby copies a sqlite3 database only (its own dump would be needed)", controller, field["db_type"])
		case field["sqlite3"] != "yes":
			return cfg, fmt.Errorf("%s has no sqlite3 to copy Forgejo's database consistently: install the sqlite3 package there", controller)
		}
		db := field["db_path"]
		if db == "" {
			db = "/data/gitea/gitea.db"
		}
		if !strings.HasPrefix(db, standbyContainerPath) {
			return cfg, fmt.Errorf("%s: Forgejo's database %s is outside its /data folder", controller, db)
		}
		cfg.Forgejo = &standbyForgejo{Container: name, Data: field["data"], DB: strings.TrimPrefix(db, standbyContainerPath)}
	}
	sort.Strings(cfg.LAN)
	return cfg, nil
}

// --- the copy -------------------------------------------------------------------

// The Forgejo files the copy leaves out: rebuilt by Forgejo itself
// (indexes, queues, sessions, temporary files, logs) or not essential (the
// package registry, Actions' logs and artifacts). Forgejo's own names.
var standbyGiteaSkip = []string{"/packages/", "/actions_artifacts/", "/actions_log/", "/sessions/", "/queues/", "/indexers/", "/tmp/", "/log/"}

// rsyncSSH splits a machine's SSH command into rsync's -e and its target.
func rsyncSSH(m Machine) (string, string, error) {
	cut := -1
	for i, w := range m.SSH {
		if w == "--" {
			cut = i
		}
	}
	if cut < 1 || cut != len(m.SSH)-2 {
		return "", "", fmt.Errorf("%s: its SSH command does not end in -- USER@HOST", m.ID)
	}
	words := make([]string, cut)
	for i, w := range m.SSH[:cut] {
		words[i] = shellWord(w)
	}
	return strings.Join(words, " "), m.SSH[cut+1], nil
}

// standbyRsync copies src on the controller into dst here (or, reversed,
// dst there), files whole, no owners (this account owns the copy).
func standbyRsync(e string, args ...string) error {
	out, err := standbyExec("rsync", append([]string{"-rlptD", "--partial-dir=.rsync-partial", "-e", e}, args...)...)
	if err != nil {
		return fmt.Errorf("rsync: %s", firstLine(lastLines(out, 1)+" "+err.Error()))
	}
	return nil
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " ")
}

// standbyPrepScript makes the copies the controller has to make itself:
// the database through sqlite's VACUUM INTO (one read transaction, so it is
// whole while Forgejo writes), and the Forgejo program out of the container
// when its version changed. Container, folder and database are checked
// names (standbyConfig.check).
func standbyPrepScript(f standbyForgejo) string {
	return `set -eu
t="$HOME/.cache/linuxmice/standby"
mkdir -p "$t"; chmod 700 "$t"
rm -f "$t/forgejo.db.new"
sqlite3 '` + f.Data + `/` + f.DB + `' "VACUUM INTO '$t/forgejo.db.new'"
mv -f "$t/forgejo.db.new" "$t/forgejo.db"
v=$(docker exec '` + f.Container + `' forgejo --version 2>/dev/null | head -n1)
if [ ! -x "$t/forgejo" ] || [ "$(cat "$t/forgejo.version" 2>/dev/null)" != "$v" ]; then
  docker cp -L '` + f.Container + `':` + standbyImageProgram + ` "$t/forgejo.new"
  chmod 755 "$t/forgejo.new"; mv -f "$t/forgejo.new" "$t/forgejo"
  printf '%s\n' "$v" >"$t/forgejo.version"
fi
echo "version=$v"`
}

// standbyCopyHere is one copy, on the standby.
func standbyCopyHere(opts cli.Options, out io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	cfg, ok, err := loadStandbyConfig(home)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("this device stands by for nothing: lmice standby set DEVICE --for CONTROLLER -y")
	}
	rec := loadStandbyRecord(home)
	if rec.TookOver != 0 {
		return fmt.Errorf("this device has taken over from %s since %s: the copy is the truth now and is not copied over (lmice standby hand-back -y once %s answers)", cfg.For, time.Unix(rec.TookOver, 0).Format("2006-01-02 15:04"), cfg.For)
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	err = standbyCopy(cfg, home, this, machines, &rec)
	if serr := saveStandbyRecord(home, rec); err == nil {
		err = serr
	}
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"schema": standbySchema, "device": this, "copied": time.Unix(rec.Copied, 0).Format(time.RFC3339), "bytes": rec.Bytes, "forgejo_version": rec.Version})
	}
	fmt.Fprintf(out, "Copied %s's essentials to %s (%s, Forgejo %s).\n", cfg.For, this, humanBytes(rec.Bytes), cmp.Or(forgejoVersion(rec.Version), "none"))
	return nil
}

// standbyCopy copies the controller's essentials into the standby folder
// and moves the record on; the error is also kept in the record.
func standbyCopy(cfg standbyConfig, home, this string, machines []Machine, rec *standbyRecord) (err error) {
	defer func() {
		rec.CopyError = ""
		if err != nil {
			rec.CopyError = err.Error()
		}
	}()
	c, err := findMachine(machines, cfg.For)
	if err != nil {
		return err
	}
	if c.leftAlone() != "" {
		return fmt.Errorf("%s: %s", c.ID, c.leftAlone())
	}
	if cfg.Forgejo == nil {
		rec.Copied = standbyNow().Unix()
		return nil
	}
	f := *cfg.Forgejo
	e, target, err := rsyncSSH(c)
	if err != nil {
		return err
	}
	raw, err := standbyRemote(c, this, standbyPrepScript(f), 10*time.Minute)
	if err != nil {
		return err
	}
	version := ""
	for _, line := range strings.Split(raw, "\n") {
		if v, ok := strings.CutPrefix(line, "version="); ok {
			version = strings.TrimSpace(v)
		}
	}
	if version == "" {
		return fmt.Errorf("%s: the database copy and the Forgejo program could not be made there: %s", c.ID, firstLine(raw))
	}
	data := standbyData(home)
	for _, d := range []string{filepath.Join(data, "gitea"), filepath.Join(data, "git")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	os.Chmod(standbyDir(home), 0o700)
	db := filepath.Join(data, filepath.FromSlash(f.DB))
	// Remote paths without a leading / are in the remote account's home.
	if err := standbyRsync(e, target+":.cache/linuxmice/standby/forgejo.db", db); err != nil {
		return err
	}
	os.Remove(db + "-wal")
	os.Remove(db + "-shm")
	if err := standbyRsync(e, target+":.cache/linuxmice/standby/forgejo", filepath.Join(standbyDir(home), "forgejo", "forgejo")); err != nil {
		return err
	}
	// Forgejo's own files, without what it rebuilds or the copy leaves
	// out, and without the database (copied whole above).
	args := []string{"--delete"}
	for _, s := range standbyGiteaSkip {
		args = append(args, "--exclude="+s)
	}
	base := strings.TrimPrefix(f.DB, "gitea/")
	args = append(args, "--exclude=/"+base, "--exclude=/"+base+"-wal", "--exclude=/"+base+"-shm", target+":"+f.Data+"/gitea/", filepath.Join(data, "gitea")+"/")
	if err := standbyRsync(e, args...); err != nil {
		return err
	}
	// The repositories: refs first, then objects, so every copied ref
	// names an object the copy has (a push between the two passes adds
	// objects, never a ref without its objects). The container's own SSH
	// folder is the image's, not needed by the standby's built-in server.
	src, dst := target+":"+f.Data+"/git/", filepath.Join(data, "git")+"/"
	if err := standbyRsync(e, "--delete", "--exclude=/.ssh/", "--exclude=objects/", src, dst); err != nil {
		return err
	}
	if err := standbyRsync(e, "--delete", "--exclude=/.ssh/", "--include=*/", "--include=objects/**", "--exclude=*", src, dst); err != nil {
		return err
	}
	rec.Copied, rec.Version, rec.Bytes = standbyNow().Unix(), version, dirBytes(filepath.Join(standbyDir(home), "forgejo"))
	return nil
}

// dirBytes is the size of the files below a folder.
func dirBytes(dir string) int64 {
	var n int64
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if info, err := d.Info(); err == nil {
				n += info.Size()
			}
		}
		return nil
	})
	return n
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.0f MB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%d KB", n>>10)
}

// --- the run --------------------------------------------------------------------

// standbyRunHere is the timer's run: the fence while a takeover is
// recorded, else the copy when it is due and the automatic takeover.
func standbyRunHere(opts cli.Options, out io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	cfg, ok, err := loadStandbyConfig(home)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("this device stands by for nothing: lmice standby set DEVICE --for CONTROLLER -y")
	}
	if why := tailnetUp(); why != "" {
		fmt.Fprintf(out, "nothing done: %s\n", why)
		return nil
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	rec := loadStandbyRecord(home)
	now := standbyNow()
	c, cerr := findMachine(machines, cfg.For)
	answers := cerr == nil && c.leftAlone() == "" && standbyAnswers(c, this) == nil
	switch {
	case rec.TookOver != 0:
		if answers {
			standbyFence(cfg, c, this, home, &rec, out)
		}
		fmt.Fprintf(out, "%s has taken over from %s since %s\n", this, cfg.For, time.Unix(rec.TookOver, 0).Format("15:04"))
		if err := saveStandbyRecord(home, rec); err != nil {
			return err
		}
		return cli.ErrFound
	case answers:
		rec.DownSince = 0
		if now.Sub(time.Unix(rec.Copied, 0)) >= standbyCopyEvery-time.Minute {
			if err := standbyCopy(cfg, home, this, machines, &rec); err != nil {
				fmt.Fprintf(out, "copy failed: %v\n", err)
			} else {
				fmt.Fprintf(out, "copied %s's essentials (%s)\n", cfg.For, humanBytes(rec.Bytes))
			}
		} else {
			fmt.Fprintf(out, "%s answers; the copy of %s is fresh\n", cfg.For, time.Unix(rec.Copied, 0).Format("15:04"))
		}
	default:
		if rec.DownSince == 0 {
			rec.DownSince = now.Unix()
		}
		down := now.Sub(time.Unix(rec.DownSince, 0))
		fmt.Fprintf(out, "%s does not answer (since %s)\n", cfg.For, time.Unix(rec.DownSince, 0).Format("15:04"))
		if auto := cfg.auto(); auto > 0 && down >= auto && rec.Copied != 0 {
			if lan := standbyLANAnswers(cfg); lan != "" {
				fmt.Fprintf(out, "no automatic takeover: %s\n", lan)
			} else {
				if err := saveStandbyRecord(home, rec); err != nil {
					return err
				}
				opts.Yes = true
				return standbyTakeOver(opts, false, "auto", out)
			}
		}
	}
	return saveStandbyRecord(home, rec)
}

// standbyAnswers asks the controller over the fleet's SSH: nil when it
// answered.
func standbyAnswers(c Machine, this string) error {
	_, err := standbyRemote(c, this, "true", 30*time.Second)
	return err
}

// standbyLANAnswers pings the controller's LAN addresses: "" when none
// answers, else which did (it is up; its tailnet or SSH is not).
func standbyLANAnswers(cfg standbyConfig) string {
	for _, ip := range cfg.LAN {
		if _, err := standbyExec("ping", "-c", "2", "-W", "2", ip); err == nil {
			return fmt.Sprintf("%s answers a ping on its home network (%s) though its SSH does not: it runs, so a second server would split the data", cfg.For, ip)
		}
	}
	return ""
}

// standbyFence stops the returning controller's Forgejo while the takeover
// stands, and says so once.
func standbyFence(cfg standbyConfig, c Machine, this, home string, rec *standbyRecord, out io.Writer) {
	if cfg.Forgejo == nil {
		return
	}
	raw, err := standbyRemote(c, this, `if [ "$(docker inspect -f '{{.State.Running}}' '`+cfg.Forgejo.Container+`' 2>/dev/null)" = true ]; then docker stop '`+cfg.Forgejo.Container+`' >/dev/null && echo stopped; else echo idle; fi`, 2*time.Minute)
	if err != nil {
		fmt.Fprintf(out, "%s answers again, but its Forgejo could not be stopped: %v\n", cfg.For, err)
		return
	}
	if strings.TrimSpace(raw) != "stopped" {
		return
	}
	rec.Fenced = standbyNow().Unix()
	fmt.Fprintf(out, "%s answers again: its Forgejo was stopped, so only %s's takes pushes until the hand-back\n", cfg.For, this)
}

// --- take over and hand back ----------------------------------------------------

// standbySelf is this device's tailnet name and IPv4 address.
func standbySelf() (dns, ip string, err error) {
	raw, err := watchTailnet()
	if err != nil {
		return "", "", fmt.Errorf("this device's Tailscale did not answer: %v", err)
	}
	var st struct {
		Self struct {
			DNSName      string
			TailscaleIPs []string
		}
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return "", "", err
	}
	for _, a := range st.Self.TailscaleIPs {
		if p := net.ParseIP(a); p != nil && p.To4() != nil {
			ip = a
		}
	}
	dns = strings.TrimSuffix(st.Self.DNSName, ".")
	if dns == "" || ip == "" {
		return "", "", errors.New("this device has no tailnet name or address")
	}
	return dns, ip, nil
}

// standbyOperator says whether this account may run `tailscale serve`
// (Tailscale's operator), so a takeover can add an https site itself.
func standbyOperator() bool {
	raw, err := standbyExec("tailscale", "debug", "prefs")
	if err != nil {
		return false
	}
	var prefs struct{ OperatorUser string }
	if json.Unmarshal([]byte(raw), &prefs) != nil || prefs.OperatorUser == "" {
		return false
	}
	u, err := user.Current()
	return err == nil && u.Username == prefs.OperatorUser
}

// standbyPlace is where one essential listens on the standby and how it is
// reached: a loopback port behind a Tailscale Serve site the device already
// publishes (no root needed), a site this account adds as Tailscale's
// operator, or plain http on the tailnet address.
type standbyPlace struct {
	Addr, Port, URL string
	// Serve is the https port this takeover adds with `tailscale serve`
	// ("" when it adds none); the hand-back turns it off again.
	Serve string
}

var (
	// standbyServeRoutes is this device's Tailscale Serve sites: each https
	// port and the loopback port it proxies to (a variable: tests run no
	// Tailscale).
	standbyServeRoutes = func() map[string]string {
		raw, err := standbyExec("tailscale", "serve", "status", "--json")
		if err != nil {
			return map[string]string{}
		}
		return parseServeRoutes(raw)
	}
	// standbyPortFree says whether nothing listens on a loopback port (a
	// variable: tests open no port).
	standbyPortFree = func(port string) bool {
		l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
		if err != nil {
			return false
		}
		l.Close()
		return true
	}
	standbyPortPattern = regexp.MustCompile(`^[0-9]{1,5}$`)
)

// parseServeRoutes reads `tailscale serve status --json`: https port → the
// loopback port its "/" proxies to; other sites (a folder, a path, an
// address that is not this machine's loopback) are left out.
func parseServeRoutes(raw string) map[string]string {
	routes := map[string]string{}
	var st struct {
		Web map[string]struct {
			Handlers map[string]struct{ Proxy string }
		}
	}
	if json.Unmarshal([]byte(raw), &st) != nil {
		return routes
	}
	for hostPort, web := range st.Web {
		_, port, err := net.SplitHostPort(hostPort)
		h, ok := web.Handlers["/"]
		if err != nil || !ok {
			continue
		}
		target, found := strings.CutPrefix(strings.TrimSuffix(h.Proxy, "/"), "http://127.0.0.1:")
		if found && standbyPortPattern.MatchString(target) && standbyPortPattern.MatchString(port) {
			routes[port] = target
		}
	}
	return routes
}

func standbyHTTPS(dns, port string) string {
	if port == "443" {
		return "https://" + dns + "/"
	}
	return "https://" + dns + ":" + port + "/"
}

// standbyPlaceFor places one essential: on the first of the https ports it
// wants that the device already publishes to a free loopback port; else,
// as Tailscale's operator, on a site it adds (add → local) where no site
// is yet; else plain http on the tailnet address.
func standbyPlaceFor(want []string, add, local, plain, dns, ip string, routes map[string]string, operator bool) standbyPlace {
	for _, p := range want {
		if lp, ok := routes[p]; ok && standbyPortFree(lp) {
			return standbyPlace{Addr: "127.0.0.1", Port: lp, URL: standbyHTTPS(dns, p)}
		}
	}
	if _, taken := routes[add]; operator && !taken {
		return standbyPlace{Addr: "127.0.0.1", Port: local, URL: standbyHTTPS(dns, add), Serve: add}
	}
	return standbyPlace{Addr: ip, Port: plain, URL: "http://" + dns + ":" + plain + "/"}
}

// standbyPlaces places Forgejo (the device's main https name first) and the
// GUI (lmice's GUI port), each nil when it does not run here.
func standbyPlaces(cfg standbyConfig, home, dns, ip string) (web, gui *standbyPlace) {
	routes, operator := standbyServeRoutes(), standbyOperator()
	if cfg.Forgejo != nil {
		p := standbyPlaceFor([]string{"443", standbyForgejoHTTPS}, standbyForgejoHTTPS, standbyForgejoHTTP, standbyForgejoHTTP, dns, ip, routes, operator)
		web = &p
	}
	if _, err := os.Stat(filepath.Join(home, ".local", "bin", "micedale")); err == nil {
		// Not the port Forgejo just took.
		if web != nil && web.Addr == "127.0.0.1" {
			for k, v := range routes {
				if v == web.Port {
					delete(routes, k)
				}
			}
		}
		p := standbyPlaceFor([]string{standbyGUIPort}, standbyGUIPort, standbyGUILocal, standbyGUILocal, dns, ip, routes, operator)
		gui = &p
	}
	return web, gui
}

// standbyIni is the copy's app.ini made the standby's: the image's /data/
// paths moved to the copy, this account as Forgejo's user, the standby's
// name and addresses, the built-in SSH server, and never the account's
// own authorized_keys.
func standbyIni(src, data, account, dns, ip string, web standbyPlace) string {
	server := map[string]string{
		"DOMAIN": dns, "SSH_DOMAIN": dns, "HTTP_ADDR": web.Addr, "HTTP_PORT": web.Port, "ROOT_URL": web.URL,
		"START_SSH_SERVER": "true", "SSH_LISTEN_HOST": ip, "SSH_LISTEN_PORT": standbyForgejoSSH, "SSH_PORT": standbyForgejoSSH,
		"DISABLE_SSH": "false", "SSH_CREATE_AUTHORIZED_KEYS_FILE": "false", "SSH_CREATE_AUTHORIZED_PRINCIPALS_FILE": "false",
		"SSH_ROOT_PATH": data + "/git/.ssh",
	}
	top := map[string]string{"RUN_USER": account, "WORK_PATH": data + "/gitea"}
	set := map[string]map[string]string{"": top, "server": server}
	var b strings.Builder
	section := ""
	flush := func() {
		keys := make([]string, 0, len(set[section]))
		for k := range set[section] {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "%s = %s\n", k, set[section][k])
		}
		delete(set, section)
	}
	for _, line := range strings.Split(strings.TrimRight(src, "\n"), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			flush()
			section = strings.Trim(t, "[]")
			b.WriteString(line + "\n")
			continue
		}
		if k, v, ok := strings.Cut(t, "="); ok && !strings.HasPrefix(t, "#") && !strings.HasPrefix(t, ";") {
			k = strings.TrimSpace(k)
			if _, mine := set[section][k]; mine {
				continue
			}
			v = strings.TrimSpace(v)
			if strings.HasPrefix(v, standbyContainerPath) {
				line = k + " = " + data + "/" + strings.TrimPrefix(v, standbyContainerPath)
			}
		}
		b.WriteString(line + "\n")
	}
	flush()
	if _, ok := set["server"]; ok {
		b.WriteString("\n[server]\n")
		section = "server"
		flush()
	}
	return b.String()
}

// standbyTakeOver starts the essentials here from the copy.
func standbyTakeOver(opts cli.Options, force bool, by string, out io.Writer) (err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	cfg, ok, err := loadStandbyConfig(home)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("this device stands by for nothing: lmice standby set DEVICE --for CONTROLLER -y")
	}
	rec := loadStandbyRecord(home)
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	if rec.TookOver != 0 {
		return fmt.Errorf("%s has taken over from %s since %s already: lmice standby -d %s says where things run", this, cfg.For, time.Unix(rec.TookOver, 0).Format("2006-01-02 15:04"), this)
	}
	if rec.Copied == 0 {
		return fmt.Errorf("%s has no copy of %s's essentials yet: lmice standby copy -y while %s is up", this, cfg.For, cfg.For)
	}
	// The fence: the controller must be gone by both ways in.
	answered := ""
	if c, ferr := findMachine(machines, cfg.For); ferr == nil && c.leftAlone() == "" && standbyAnswers(c, this) == nil {
		answered = cfg.For + " answers over the fleet's SSH"
	} else if lan := standbyLANAnswers(cfg); lan != "" {
		answered = lan
	}
	if answered != "" && !force {
		return fmt.Errorf("no takeover: %s. Two servers would each take pushes and split the data; if it is broken anyway, lmice standby take-over --force -y names that risk", answered)
	}
	dns, ip, err := standbySelf()
	if err != nil {
		return err
	}
	web, gui := standbyPlaces(cfg, home, dns, ip)
	age := standbyNow().Sub(time.Unix(rec.Copied, 0)).Round(time.Minute)
	where := standbyWhere(cfg, dns, web, gui)
	question := fmt.Sprintf("Take over %s's essentials on %s from the copy of %s (%s old): %s? Changes on %s after that copy are not in it (the hand-back keeps them aside).%s",
		cfg.For, this, time.Unix(rec.Copied, 0).Format("15:04"), age, strings.Join(where, "; "), cfg.For,
		map[bool]string{true: " FORCED: " + answered + ", so two servers may take pushes until the hand-back.", false: ""}[answered != ""])
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("standby.take-over", question, err) }()
	serve := func(p *standbyPlace) error {
		if p == nil || p.Serve == "" {
			return nil
		}
		if o, err := standbyExec("tailscale", "serve", "--bg", "--https="+p.Serve, "http://127.0.0.1:"+p.Port); err != nil {
			return fmt.Errorf("tailscale serve: %s", firstLine(o))
		}
		rec.Served = append(rec.Served, p.Serve)
		return nil
	}
	if web != nil {
		if err := standbyStartForgejo(home, standbyData(home), dns, ip, *web); err != nil {
			return err
		}
		if err := serve(web); err != nil {
			return err
		}
	}
	if gui != nil {
		if err := standbyStartGUI(home, *gui); err != nil {
			return err
		}
		if err := serve(gui); err != nil {
			return err
		}
	}
	rec.TookOver, rec.TookBy, rec.Where, rec.Fenced, rec.HandedBack = standbyNow().Unix(), by, where, 0, 0
	if answered != "" {
		rec.Forced = answered
	}
	if err := saveStandbyRecord(home, rec); err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"schema": standbySchema, "device": this, "took_over": time.Unix(rec.TookOver, 0).Format(time.RFC3339), "where": where})
	}
	fmt.Fprintf(out, "%s has taken over from %s:\n", this, cfg.For)
	for _, w := range where {
		fmt.Fprintln(out, "  "+w)
	}
	fmt.Fprintf(out, "Hand back once %s is back: lmice standby hand-back -d %s -y\n", cfg.For, this)
	return nil
}

// standbyWhere says where the essentials run on the standby.
func standbyWhere(cfg standbyConfig, dns string, web, gui *standbyPlace) []string {
	var w []string
	if web != nil {
		w = append(w, fmt.Sprintf("Forgejo at %s, git over SSH at ssh://git@%s:%s/OWNER/REPO.git (git remote add standby ...)", strings.TrimSuffix(web.URL, "/"), dns, standbyForgejoSSH))
	}
	if gui != nil {
		w = append(w, "the GUI at "+strings.TrimSuffix(gui.URL, "/")+" (its key: micedale token, in a terminal there)")
	} else {
		w = append(w, "no GUI (micedale is not installed here: lmice tools install micedale -d DEVICE -y)")
	}
	w = append(w, "lmice itself on every device as always (a PC's lmice tries the next device when the controller does not answer)")
	return w
}

// standbyStartForgejo writes the standby's settings file, points the
// repositories' hooks at this copy and starts Forgejo as a transient user
// unit (gone at a restart, as a takeover should be decided again).
func standbyStartForgejo(home, data, dns, ip string, web standbyPlace) error {
	if o, _ := standbyExec("systemctl", "--user", "is-active", standbyForgejoUnit); strings.TrimSpace(o) == "active" {
		return nil
	}
	src, err := os.ReadFile(filepath.Join(data, "gitea", "conf", "app.ini"))
	if err != nil {
		return fmt.Errorf("the copy has no Forgejo settings: %v", err)
	}
	u, err := user.Current()
	if err != nil {
		return err
	}
	dir := filepath.Join(standbyDir(home), "forgejo")
	ini := filepath.Join(dir, "app.ini")
	if err := writeWhole0600(ini, []byte(standbyIni(string(src), data, u.Username, dns, ip, web))); err != nil {
		return err
	}
	bin := filepath.Join(dir, "forgejo")
	work := filepath.Join(data, "gitea")
	flags := []string{"--config", ini, "--work-path", work, "--custom-path", work}
	if o, err := standbyExec(bin, append([]string{"admin", "regenerate", "hooks"}, flags...)...); err != nil {
		return fmt.Errorf("forgejo admin regenerate hooks: %s", firstLine(lastLines(o, 2)))
	}
	args := []string{"--user", "--unit=" + standbyForgejoUnit, "--collect", "--property=Restart=on-failure", "--setenv=HOME=" + home, bin, "web"}
	args = append(args, flags...)
	args = append(args, "--pid", filepath.Join(dir, "forgejo.pid"))
	if o, err := standbyExec("systemd-run", args...); err != nil {
		return fmt.Errorf("starting Forgejo: %s", firstLine(o))
	}
	return nil
}

// standbyStartGUI starts micedale with this device's own token (`micedale
// token` makes one here when there is none: a key is made where it is
// used; what it prints is not kept or shown).
func standbyStartGUI(home string, gui standbyPlace) error {
	if o, _ := standbyExec("systemctl", "--user", "is-active", standbyMicedaleUnit); strings.TrimSpace(o) == "active" {
		return nil
	}
	bin := filepath.Join(home, ".local", "bin", "micedale")
	if _, err := standbyExec(bin, "token"); err != nil {
		return fmt.Errorf("micedale has no token here and could not make one: %v", err)
	}
	args := []string{"--user", "--unit=" + standbyMicedaleUnit, "--collect", "--property=Restart=on-failure"}
	if gui.Addr != "127.0.0.1" {
		args = append(args, "--setenv=MICEDALE_SCOPE=tailnet")
	}
	args = append(args, bin, "serve", "--listen", net.JoinHostPort(gui.Addr, gui.Port))
	if o, err := standbyExec("systemd-run", args...); err != nil {
		return fmt.Errorf("starting the GUI: %s", firstLine(o))
	}
	return nil
}

// standbyBackScript prepares the controller for the copy coming back: its
// Forgejo stopped, its database's journal written into it and moved aside
// with the rest of what the copy replaces.
func standbyBackScript(f standbyForgejo, stamp string) string {
	b := f.Data + "/.pre-hand-back-" + stamp
	return `set -eu
docker stop '` + f.Container + `' >/dev/null 2>&1 || true
mkdir -p '` + b + `/gitea' '` + b + `/git'
sqlite3 '` + f.Data + `/` + f.DB + `' 'PRAGMA wal_checkpoint(TRUNCATE);' >/dev/null
for x in wal shm; do
  [ -e '` + f.Data + `/` + f.DB + `'-$x ] && mv '` + f.Data + `/` + f.DB + `'-$x '` + b + `/` + f.DB + `'-$x
done
echo ready`
}

// standbyStartScript starts the controller's Forgejo again and points its
// repositories' hooks back at its own program.
func standbyStartScript(f standbyForgejo) string {
	return `set -eu
docker start '` + f.Container + `' >/dev/null
sleep 5
docker exec -u git '` + f.Container + `' forgejo admin regenerate hooks >/dev/null
echo started`
}

// standbyHandBack gives the controller its essentials back.
func standbyHandBack(opts cli.Options, out io.Writer) (err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	cfg, ok, err := loadStandbyConfig(home)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("this device stands by for nothing")
	}
	rec := loadStandbyRecord(home)
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	if rec.TookOver == 0 {
		return fmt.Errorf("%s has not taken over from %s: nothing to hand back", this, cfg.For)
	}
	c, err := findMachine(machines, cfg.For)
	if err != nil {
		return err
	}
	if c.leftAlone() != "" || standbyAnswers(c, this) != nil {
		return fmt.Errorf("%s does not answer over the fleet's SSH yet: hand back once it does (lmice health -d %s)", cfg.For, cfg.For)
	}
	stamp := standbyNow().Format("20060102-150405")
	question := fmt.Sprintf("Hand %s's essentials back from %s: stop %s's Forgejo and GUI, copy its Forgejo data (taken over at %s) back to %s with %s's Forgejo stopped meanwhile, every file it replaces or removes kept in %s, then start %s's Forgejo?",
		cfg.For, this, this, time.Unix(rec.TookOver, 0).Format("15:04"), cfg.For, cfg.For, standbyBackupDir(cfg, stamp), cfg.For)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("standby.hand-back", question, err) }()
	for _, unit := range []string{standbyForgejoUnit, standbyMicedaleUnit} {
		standbyExec("systemctl", "--user", "stop", unit)
	}
	for _, port := range rec.Served {
		standbyExec("tailscale", "serve", "--https="+port, "off")
	}
	rec.Served = nil
	if f := cfg.Forgejo; f != nil {
		data := standbyData(home)
		db := filepath.Join(data, filepath.FromSlash(f.DB))
		if o, err := standbyExec("sqlite3", db, "PRAGMA wal_checkpoint(TRUNCATE);"); err != nil {
			return fmt.Errorf("sqlite3 %s: %s", db, firstLine(o))
		}
		e, target, err := rsyncSSH(c)
		if err != nil {
			return err
		}
		if raw, err := standbyRemote(c, this, standbyBackScript(*f, stamp), 5*time.Minute); err != nil || !strings.Contains(raw, "ready") {
			return fmt.Errorf("%s: its Forgejo could not be readied for the copy: %v %s", cfg.For, err, firstLine(raw))
		}
		back := "--backup-dir=../.pre-hand-back-" + stamp
		args := []string{"--delete", "--backup", back + "/gitea", "--exclude=/conf/"}
		for _, s := range standbyGiteaSkip {
			args = append(args, "--exclude="+s)
		}
		base := strings.TrimPrefix(f.DB, "gitea/")
		args = append(args, "--exclude=/"+base+"-wal", "--exclude=/"+base+"-shm", filepath.Join(data, "gitea")+"/", target+":"+f.Data+"/gitea/")
		if err := standbyRsync(e, args...); err != nil {
			return fmt.Errorf("copying Forgejo's files back (its own are in %s): %v; start it again by hand if this cannot be fixed: docker start %s", standbyBackupDir(cfg, stamp), err, f.Container)
		}
		if err := standbyRsync(e, "--delete", "--backup", back+"/git", "--exclude=/.ssh/", filepath.Join(data, "git")+"/", target+":"+f.Data+"/git/"); err != nil {
			return fmt.Errorf("copying the repositories back (its own are in %s): %v", standbyBackupDir(cfg, stamp), err)
		}
		if raw, err := standbyRemote(c, this, standbyStartScript(*f), 5*time.Minute); err != nil || !strings.Contains(raw, "started") {
			return fmt.Errorf("%s: its Forgejo did not start again: %v %s (docker start %s there)", cfg.For, err, firstLine(raw), f.Container)
		}
	}
	rec.TookOver, rec.TookBy, rec.Forced, rec.Where, rec.Fenced, rec.DownSince = 0, "", "", nil, 0, 0
	rec.HandedBack, rec.Copied = standbyNow().Unix(), 0
	if err := saveStandbyRecord(home, rec); err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"schema": standbySchema, "device": this, "handed_back": time.Unix(rec.HandedBack, 0).Format(time.RFC3339), "kept": standbyBackupDir(cfg, stamp)})
	}
	fmt.Fprintf(out, "%s is back in charge; what the copy replaced there is in %s. %s copies again from its next run.\n", cfg.For, standbyBackupDir(cfg, stamp), this)
	return nil
}

func standbyBackupDir(cfg standbyConfig, stamp string) string {
	if cfg.Forgejo == nil {
		return "(nothing copied back)"
	}
	return cfg.Forgejo.Data + "/.pre-hand-back-" + stamp
}

// --- the schedule ---------------------------------------------------------------

func standbyJob(home string) (job, error) {
	cfg, ok, err := loadStandbyConfig(home)
	if err != nil {
		return job{}, err
	}
	if !ok {
		return job{}, errors.New("this device stands by for nothing yet: lmice standby set DEVICE --for CONTROLLER -y first")
	}
	return standbyJobFor(cfg), nil
}

// standbyJobFor is the 5-minute run on jobs.go's helper. It reaches the
// controller over SSH, starts the essentials' user units at an automatic
// takeover and pushes to the watch's own address, so it keeps the network
// and the user's systemd; it writes its copy and its state.
func standbyJobFor(cfg standbyConfig) job {
	home, _ := os.UserHomeDir()
	return job{
		Name:     "standby",
		Does:     "copy the controller's essentials, fence it after a takeover (lmice standby run)",
		When:     "stand by for " + cfg.For + " every 5 minutes (lmice standby schedule)",
		Args:     []string{"standby", "run"},
		Every:    standbyEvery,
		Boot:     3 * time.Minute,
		Accuracy: 30 * time.Second,
		Dirs:     []string{standbyDir(home)},
		Service: backgroundPriority + `TimeoutStartSec=2h
# Exit 4 is a takeover that stands: the run worked.
SuccessExitStatus=4
PrivateTmp=yes
`,
		Ask: fmt.Sprintf("Copy %s's essentials every 15 minutes and stand by for it (lmice standby run every 5 minutes)? Writes lmice-standby.service and lmice-standby.timer; it runs as this account, listens on nothing, and writes %s.", cfg.For, standbyDir(home)),
	}
}

// --- the report -----------------------------------------------------------------

//go:embed standby-probe.sh
var standbyProbeFile string

// standbyProbe prints a device's standby.json and state.json (one line
// each), its timer, whether micedale is installed, whether this account is
// Tailscale's operator and the Serve sites it publishes (one line).
// It is standby-probe.sh without its last new line.
var standbyProbe = strings.TrimSuffix(standbyProbeFile, "\n")

// standbyProbeHere is standbyProbe's answer on this device, without a shell.
func standbyProbeHere(home string) string {
	var b strings.Builder
	read := func(p string) string {
		raw, _ := os.ReadFile(p)
		return strings.ReplaceAll(string(raw), "\n", "")
	}
	fmt.Fprintf(&b, "config=%s\nstate=%s\n", read(standbyConfigPath(home)), read(standbyStatePath(home)))
	if on, _ := jobOn(job{Name: "standby"}, home); on {
		b.WriteString("timer=enabled\n")
	}
	if _, err := os.Stat(filepath.Join(home, ".local", "bin", "micedale")); err == nil {
		b.WriteString("micedale=yes\n")
	}
	if standbyOperator() {
		b.WriteString("operator=yes\n")
	}
	if raw, err := standbyExec("tailscale", "serve", "status", "--json"); err == nil {
		b.WriteString("serve=" + strings.ReplaceAll(raw, "\n", "") + "\n")
	}
	if u, err := user.Current(); err == nil {
		b.WriteString("user=" + u.Username + "\n")
	}
	return b.String()
}

func standbyStatus(opts cli.Options, out io.Writer) error {
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	targets, err := machinesFor(this, machines, opts)
	if err != nil {
		return err
	}
	report := StandbyReport{Schema: standbySchema, Standbys: make([]StandbyState, len(targets)), Findings: []StandbyFinding{}}
	done := make(chan struct{}, len(targets))
	now := standbyNow()
	for i, m := range targets {
		go func() {
			report.Standbys[i] = readStandby(m, this, now)
			done <- struct{}{}
		}()
	}
	for range targets {
		<-done
	}
	for _, s := range report.Standbys {
		report.Findings = append(report.Findings, standbyFindings(s)...)
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, report); err != nil {
			return err
		}
	} else {
		shown := 0
		for _, s := range report.Standbys {
			if opts.Fleet && s.State == "none" {
				continue
			}
			shown++
			fmt.Fprintf(out, "%-14s %s\n", s.Device, s.Detail)
			for _, w := range s.Where {
				fmt.Fprintf(out, "%-14s   %s\n", "", w)
			}
			for _, st := range s.Steps {
				fmt.Fprintf(out, "%-14s   to do: %s\n", "", st)
			}
		}
		if shown == 0 {
			fmt.Fprintln(out, "No takeover stands and no device keeps a warm copy. If the controller dies: lmice standby take-over --from-backup -y on the device you are at (where the backup key is; elsewhere add --key-on DEVICE) brings its repositories back from the newest backup; lmice fleet rebuild brings back everything.")
		}
	}
	for _, f := range report.Findings {
		if f.Severity == "critical" {
			return cli.ErrFound
		}
	}
	return nil
}

// readStandby is one device's standby, read from its files.
func readStandby(m Machine, this string, now time.Time) StandbyState {
	s := StandbyState{Device: m.ID, State: "none"}
	switch {
	case m.Windows:
		s.Detail = "a Windows PC: a standby is a Linux device for now"
		return s
	case m.Kind == "server":
		s.Detail = "a server: a standby is a fleet device"
		return s
	}
	var raw string
	if m.ID == this {
		home, _ := os.UserHomeDir()
		raw = standbyProbeHere(home)
	} else {
		var err error
		if raw, err = standbyRemote(m, this, standbyProbe, 30*time.Second); err != nil {
			s.Error, s.Detail = err.Error(), "not read: "+err.Error()
			return s
		}
	}
	return judgeStandby(m.ID, raw, now)
}

// judgeStandby is a device's standby from what standbyProbe printed.
func judgeStandby(device, raw string, now time.Time) StandbyState {
	s := StandbyState{Device: device, State: "none", Schedule: "off"}
	field := func(key string) string {
		for _, line := range strings.Split(raw, "\n") {
			if v, ok := strings.CutPrefix(line, key+"="); ok {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	if field("timer") == "enabled" {
		s.Schedule = "on"
	}
	s.Micedale, s.Operator = field("micedale") == "yes", field("operator") == "yes"
	var cfg standbyConfig
	if c := field("config"); c != "" {
		if err := json.Unmarshal([]byte(c), &cfg); err != nil {
			s.Error = "standby.json: " + err.Error()
		}
	}
	var rec standbyRecord
	if r := field("state"); r != "" {
		json.Unmarshal([]byte(r), &rec)
	}
	if rec.From != "" && rec.TookOver != 0 {
		// A takeover from a backup (standbybackup.go): the repositories as
		// plain git on this device, whether or not it keeps a warm copy.
		s.For, s.State, s.TookOver, s.TookBy, s.Where = rec.For, "taken over", time.Unix(rec.TookOver, 0).Format(time.RFC3339), rec.TookBy, rec.Where
		s.Detail = fmt.Sprintf("HAS TAKEN OVER %d of %s's repositories since %s, from the backup of %s (%s), as plain git over its own SSH", rec.Repos, rec.For, time.Unix(rec.TookOver, 0).Format("2006-01-02 15:04"), time.Unix(rec.FromTaken, 0).Format("2006-01-02 15:04"), rec.From)
		if rec.Forced != "" {
			s.Detail += "; forced while " + rec.Forced
		}
		s.HandBack = "lmice standby hand-back -d " + device + " -y (once " + rec.For + " is back: it pushes what changed into its Forgejo)"
		return s
	}
	if cfg.For == "" {
		s.Detail = "stands by for nothing (on demand: lmice standby take-over --from-backup -y on the device you are at)"
		if s.Error != "" {
			s.Detail = s.Error
		}
		return s
	}
	s.standbyCfg = &cfg
	s.For, s.Auto, s.Bytes, s.Version, s.CopyError, s.Where, s.TookBy = cfg.For, cfg.Auto, rec.Bytes, rec.Version, rec.CopyError, rec.Where, rec.TookBy
	at := func(t int64) string { return time.Unix(t, 0).Format(time.RFC3339) }
	if rec.Copied != 0 {
		s.Copied, s.CopyAge = at(rec.Copied), now.Sub(time.Unix(rec.Copied, 0)).Round(time.Minute).String()
	}
	if rec.Fenced != 0 {
		s.Fenced = at(rec.Fenced)
	}
	what := "management and GUI"
	if cfg.Forgejo != nil {
		what = "Forgejo and the GUI"
	}
	auto := ""
	if cfg.Auto != "" {
		auto = ", takes over by itself after " + cfg.Auto
	}
	switch {
	case rec.TookOver != 0:
		s.State, s.TookOver = "taken over", at(rec.TookOver)
		s.Detail = fmt.Sprintf("HAS TAKEN OVER from %s since %s (%s)", cfg.For, time.Unix(rec.TookOver, 0).Format("2006-01-02 15:04"), map[string]string{"auto": "by itself", "person": "by command"}[rec.TookBy])
		if rec.Fenced != 0 {
			s.Detail += fmt.Sprintf("; %s answered again at %s and its Forgejo was stopped", cfg.For, time.Unix(rec.Fenced, 0).Format("15:04"))
		}
		s.HandBack = "lmice standby hand-back -d " + device + " -y"
	case rec.Copied == 0:
		s.State = "copying"
		s.Detail = fmt.Sprintf("stands by for %s (%s%s); no copy yet", cfg.For, what, auto)
		if rec.CopyError != "" {
			s.Detail += ": " + rec.CopyError
		}
	case now.Sub(time.Unix(rec.Copied, 0)) > standbyStale || rec.CopyError != "":
		s.State = "stale"
		s.Detail = fmt.Sprintf("stands by for %s (%s%s); its copy is of %s (%s old)", cfg.For, what, auto, time.Unix(rec.Copied, 0).Format("2006-01-02 15:04"), s.CopyAge)
		if rec.CopyError != "" {
			s.Detail += "; the last copy failed: " + rec.CopyError
		}
	default:
		s.State = "ready"
		s.Detail = fmt.Sprintf("ready for %s (%s%s): copy of %s, %s", cfg.For, what, auto, time.Unix(rec.Copied, 0).Format("15:04"), humanBytes(rec.Bytes))
		if v := forgejoVersion(rec.Version); v != "" {
			s.Detail += ", Forgejo " + v
		}
	}
	if s.State != "taken over" && rec.Copied != 0 {
		s.TakeOver = "lmice standby take-over -d " + device + " -y (refused while " + cfg.For + " answers)"
	}
	if s.Schedule != "on" && s.State != "taken over" {
		s.Steps = append(s.Steps, "lmice standby schedule on -d "+device+" -y (its timer is off: no copy, no fence)")
	}
	if !s.Micedale {
		s.Steps = append(s.Steps, "lmice tools install micedale -d "+device+" -y (the GUI at a takeover)")
	}
	// The operator step only where the device publishes no https site the
	// takeover can use (a site on 443 or 3443 for Forgejo, on 7346 for
	// the GUI).
	routes := parseServeRoutes(field("serve"))
	needed := routes[standbyGUIPort] == "" || cfg.Forgejo != nil && routes["443"] == "" && routes[standbyForgejoHTTPS] == ""
	if !s.Operator && needed {
		u := cmp.Or(field("user"), "ITS_USER")
		s.Steps = append(s.Steps, fmt.Sprintf("in a terminal on %s: sudo tailscale set --operator=%s (once, so a takeover serves https on its tailnet name; without it, plain http on the tailnet address)", device, u))
	}
	return s
}

// forgejoVersion is the number in `forgejo --version`'s line ("forgejo
// version 15.0.10+gitea-1.22.0 (release name ...)").
func forgejoVersion(line string) string {
	f := strings.Fields(line)
	if len(f) >= 3 && f[1] == "version" {
		return f[2]
	}
	return ""
}

// standbyFindings is what Attention says about one standby.
func standbyFindings(s StandbyState) []StandbyFinding {
	switch s.State {
	case "taken over":
		until := "Until the hand-back, push to and read from " + s.Device + "; " + s.For + "'s own Forgejo is stopped by " + s.Device + " whenever it answers."
		if s.standbyCfg == nil {
			until = "Until the hand-back, push the work to " + s.Device + "'s copies with git; what " + s.For + "'s Forgejo takes meanwhile stays there, and the hand-back pushes the copies' changes on top (a branch that moved on both sides is refused and named, never forced)."
		}
		return []StandbyFinding{{Device: s.Device, Rule: "taken-over", Severity: "critical",
			Title:  fmt.Sprintf("%s has taken over from %s", s.Device, s.For),
			Detail: s.Detail + ". " + until,
			Fix:    "once " + s.For + " is back and checked: " + s.HandBack}}
	case "stale", "copying":
		if s.Schedule != "on" && s.State == "copying" {
			return nil
		}
		return []StandbyFinding{{Device: s.Device, Rule: "copy-stale", Severity: "warn",
			Title:  fmt.Sprintf("%s's copy of %s's essentials is not fresh", s.Device, s.For),
			Detail: s.Detail,
			Fix:    "lmice standby -d " + s.Device + "; lmice standby copy -d " + s.Device}}
	}
	return nil
}
