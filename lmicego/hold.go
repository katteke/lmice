package main

// `lmice hold`: leave a device alone for a while. A person playing a game
// on a laptop, giving a talk from it or in a call says so once, and until
// the time given or `hold off` the device takes no change: whatever comes
// after a command's approval (-y, or yes at its question) skips it and says
// why: rolls, installs, deps fix, agents setup, restarts, power and setting
// changes. Reads still reach it (Attention, health, every probe), as they
// are made light enough to run beside a game (a hold is only there to keep
// disruptive changes off while someone uses the machine). A hold kept
// until `hold off` (--always: a device lmice should never touch, such as a
// small PC with too little memory for anything else) still leaves the device out of
// reads too, as for a device Tailscale says is offline.
//
// The holds are kept on the machine that sets them, in
// ~/.local/state/linuxmice/holds.json: the device whose timers and agents
// reach the others (the controller) is where they matter. The Rust lmice reads
// the same file where it decides a device is away (fleet_access.rs, away).
// An expired hold is simply over; nothing has to clear it.

import (
	"encoding/json"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

const holdsSchema = "linuxmice.holds.v1"

// holdAlways is the end of a hold kept until `lmice hold off` (--always): a
// time no clock reaches, so every reader, lmice-go's and the Rust side's,
// treats it as running without knowing about --always (a device left alone
// for good).
const holdAlways = int64(253402300799) // 9999-12-31 23:59:59 UTC

const holdAlwaysLocal = "further notice"

// Hold is one device left alone until a time.
type Hold struct {
	Device string `json:"device"`
	// Until is when the hold ends (Unix seconds), UntilLocal the same as
	// this machine's clock shows it, for every reader to print as it is.
	Until      int64  `json:"until"`
	UntilLocal string `json:"until_local"`
	Why        string `json:"why,omitempty"`
	Since      string `json:"since"`
}

type holdsFile struct {
	SchemaVersion string `json:"schema_version"`
	Holds         []Hold `json:"holds"`
}

// holdsPath is the holds file; LINUXMICE_HOLDS stands in for it in tests.
func holdsPath() string {
	if path := os.Getenv("LINUXMICE_HOLDS"); path != "" {
		return path
	}
	if state := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(state) {
		return filepath.Join(state, "linuxmice", "holds.json")
	}
	// The profile, not $HOME: plain PowerShell on Windows sets no HOME, and
	// a path made from an empty one lands in the folder lmice was started in.
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "linuxmice", "holds.json")
}

// loadHolds is the holds still running at now; an unreadable file is no
// hold (a hold only ever makes LinuxMice do less).
func loadHolds(now time.Time) []Hold {
	raw, err := os.ReadFile(holdsPath())
	if err != nil {
		return nil
	}
	var file holdsFile
	if json.Unmarshal(raw, &file) != nil {
		return nil
	}
	var running []Hold
	for _, h := range file.Holds {
		if h.Until > now.Unix() {
			running = append(running, h)
		}
	}
	sort.Slice(running, func(i, j int) bool { return running[i].Device < running[j].Device })
	return running
}

func saveHolds(holds []Hold) error {
	path := holdsPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(holdsFile{SchemaVersion: holdsSchema, Holds: holds}, "", "  ")
	if err != nil {
		return err
	}
	temporary := fmt.Sprintf("%s.%d.part", path, os.Getpid())
	if err := os.WriteFile(temporary, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

// holdReason is what every command says for a held device.
func holdReason(h Hold) string {
	reason := fmt.Sprintf("%s is held until %s", h.Device, h.UntilLocal)
	if h.Why != "" {
		reason += " (" + h.Why + ")"
	}
	if h.Until < holdAlways {
		return reason + ": lmice makes no change on it, reads only; lmice hold off -d " + h.Device + " ends it"
	}
	return reason + ": lmice leaves it alone; lmice hold off -d " + h.Device + " ends it"
}

// heldNow is why device takes no change now (any running hold, this
// machine's own and on a controller PC the controller's, or this Windows
// PC in a call: inCallHold), "" when none.
func heldNow(device string) string {
	for _, h := range activeHolds(time.Now()) {
		if strings.EqualFold(h.Device, device) {
			return holdReason(h)
		}
	}
	return inCallHold(device)
}

// micCamNow is micCamInUse (a variable: tests say what is in use).
var micCamNow = micCamInUse

// unattended says no person started this run at a terminal: a scheduled
// task (lmicew.exe, which gives lmice.exe no input), an agent's shell, a
// service.
var unattended = func() bool { return !cli.Terminal(os.Stdin) }

// inCallHold is a hold no one has to set: this Windows PC while Windows says
// its microphone or camera is in use (a call, a recording), for a run no
// person started at a terminal (the daily update, an agent's change). A
// person at a terminal is asked as always and their yes goes ahead. ""
// when not.
func inCallHold(device string) string {
	if !platform.NativeWindows || !strings.EqualFold(device, platform.DeviceName("")) || !unattended() {
		return ""
	}
	using := micCamNow(time.Now())
	if using == "" {
		return ""
	}
	return fmt.Sprintf("%s is in use, so this PC is in a call or recording: lmice takes no change here until it ends, unless a person runs the command at a terminal (lmice hold, by itself)", using)
}

// heldAway is why device is left out of reads too: a hold kept until hold
// off (--always), "" otherwise. A timed hold stops changes only.
func heldAway(device string) string {
	for _, h := range activeHolds(time.Now()) {
		if strings.EqualFold(h.Device, device) && h.Until >= holdAlways {
			return holdReason(h)
		}
	}
	return ""
}

// leftAlone is why this run does not reach m now: offline (Tailscale, or a
// hold kept until hold off), or held once its change is approved.
func (m Machine) leftAlone() string {
	if m.Offline != "" {
		return m.Offline
	}
	if cli.ChangeApproved {
		return m.Held
	}
	return ""
}

// cmdHold is `lmice hold` in the command table (main.go): its help and how it runs.
var cmdHold = Command{
	Name:    "hold",
	About:   "Keep changes off a device for a while (a game, a call, a talk): until the time given or `hold off`, every step that comes after a command's approval (-y, or yes at its question) skips it and says why: rolls, installs, deps fix, restarts, power and setting changes; reads still reach it (Attention, health, probes, fleet status), and fleet exec runs with a note to keep it light. --always leaves it out of reads too, as for a device that is offline; 4 hours unless --for or --until says otherwise, at most 7 days; without -d it lists the holds",
	Example: "lmice hold -d D --for 3h --why 'a video call'; lmice hold -d D --until 23:30; lmice hold -d D --always --why 'not for lmice'; lmice hold off -d D; lmice hold",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Options: -d/--device D (repeatable), --for 30m|4h|2d (5 minutes to 7 days; 4h), --until HH:MM (today, or tomorrow once it has passed), --always (until lmice hold off, for a device lmice should never touch), --why TEXT, -o json, -y, -n\n",
	run:     runHold,
	Systems: []string{"windows"},
}

func runHold(opts cli.Options, out io.Writer) (err error) {
	now := time.Now()
	off := len(opts.Rest) > 0 && opts.Rest[0] == "off"
	rest := opts.Rest
	if off {
		rest = rest[1:]
	}
	length, until, why, always, err := holdArgs(rest, now)
	if err != nil {
		return err
	}
	holds := loadHolds(now)
	if len(opts.Devices) == 0 {
		if off || length != 0 || always || why != "" {
			return cli.UsageError("which device? lmice hold -d D [--for 4h | --until 23:30 | --always] [--why TEXT] -y; lmice hold off -d D -y")
		}
		// On a Windows PC, the hold no one sets: its microphone or camera in
		// use, which keeps changes of runs without a terminal off (inCallHold).
		call := ""
		if platform.NativeWindows {
			if using := micCamNow(now); using != "" {
				call = fmt.Sprintf("%s: %s is in use (a call or recording), so changes from runs without a terminal (the daily update, an agent's) wait until it ends", platform.DeviceName(""), using)
			}
		}
		if opts.JSON {
			report := map[string]any{"schema_version": holdsSchema, "holds": orEmpty(holds)}
			if call != "" {
				report["in_call"] = call
			}
			return cli.WriteJSON(out, report)
		}
		if call != "" {
			fmt.Fprintln(out, call)
		}
		if len(holds) == 0 {
			if call == "" {
				fmt.Fprintln(out, "No device is held: lmice reaches every device it can (lmice hold -d D --for 4h leaves one alone).")
			}
			return nil
		}
		for _, h := range holds {
			fmt.Fprintln(out, holdReason(h))
		}
		return nil
	}
	this, machines, err := loadMachines()
	if err != nil {
		return err
	}
	for _, name := range opts.Devices {
		m, err := findMachine(machines, name)
		if err != nil {
			return err
		}
		switch {
		case m.Kind == "server":
			return cli.UsageError(fmt.Sprintf("%s is a server: a hold is for a fleet device someone uses (a server's updates are lmice servers)", name))
		case m.ID == this && !off && !platform.NativeWindows:
			// On lmice.exe the PC itself is held: its own scheduled jobs
			// (the daily update, Attention's) and agents change it.
			return cli.UsageError(fmt.Sprintf("%s is the device lmice runs on: a hold leaves another device alone", name))
		}
	}
	kept := holds[:0:0]
	for _, h := range holds {
		if !slices.Contains(opts.Devices, h.Device) {
			kept = append(kept, h)
		}
	}
	var question string
	var set []Hold
	if off {
		if len(kept) == len(holds) {
			if opts.JSON {
				return cli.WriteJSON(out, map[string]any{"changed": false, "holds": orEmpty(holds)})
			}
			fmt.Fprintf(out, "%s: not held; nothing to change\n", strings.Join(opts.Devices, ", "))
			return nil
		}
		question = fmt.Sprintf("End the hold on %s, so lmice reaches it again (rolls and checks catch up on their next run)?", strings.Join(opts.Devices, ", "))
	} else {
		end := until
		if end.IsZero() {
			if length == 0 {
				length = 4 * time.Hour
			}
			end = now.Add(length)
		}
		endUnix, endLocal := end.Unix(), end.Format("2006-01-02 15:04")
		if always {
			endUnix, endLocal = holdAlways, holdAlwaysLocal
		}
		for _, name := range opts.Devices {
			set = append(set, Hold{Device: name, Until: endUnix, UntilLocal: endLocal, Why: why, Since: now.Format("2006-01-02 15:04")})
		}
		question = fmt.Sprintf("Hold %s until %s: no change reaches it (rolls, installs, fixes, restarts, settings), reads still do, until then or lmice hold off?", strings.Join(opts.Devices, ", "), endLocal)
		if always {
			question = fmt.Sprintf("Hold %s until lmice hold off: nothing of lmice reaches it, neither changes nor reads?", strings.Join(opts.Devices, ", "))
		}
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("hold", question, err) }()
	kept = append(kept, set...)
	sort.Slice(kept, func(i, j int) bool { return kept[i].Device < kept[j].Device })
	if err := saveHolds(kept); err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"changed": true, "holds": orEmpty(kept)})
	}
	if off {
		fmt.Fprintf(out, "%s: no longer held; lmice reaches it again\n", strings.Join(opts.Devices, ", "))
		return nil
	}
	for _, h := range set {
		fmt.Fprintln(out, holdReason(h))
	}
	return nil
}

func orEmpty(holds []Hold) []Hold {
	if holds == nil {
		return []Hold{}
	}
	return holds
}

// holdArgs reads --for DURATION (30m to 7 days), --until HH:MM (today, or
// tomorrow when that time has passed) and --why TEXT.
func holdArgs(rest []string, now time.Time) (time.Duration, time.Time, string, bool, error) {
	var length time.Duration
	var until time.Time
	why := ""
	usage := "lmice hold -d D [--for 4h | --until 23:30 | --always] [--why TEXT] -y; lmice hold off -d D -y"
	var always bool
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		if arg == "--always" {
			always = true
			continue
		}
		if i+1 >= len(rest) {
			return 0, until, "", false, cli.UsageError(fmt.Sprintf("unexpected %q: %s", arg, usage))
		}
		value := rest[i+1]
		i++
		switch arg {
		case "--for":
			d, err := parseHoldLength(value)
			if err != nil {
				return 0, until, "", false, err
			}
			length = d
		case "--until":
			t, err := time.ParseInLocation("15:04", value, now.Location())
			if err != nil {
				return 0, until, "", false, cli.UsageError(fmt.Sprintf("--until takes a time of day, 23:30, got %q", value))
			}
			until = time.Date(now.Year(), now.Month(), now.Day(), t.Hour(), t.Minute(), 0, 0, now.Location())
			if !until.After(now) {
				until = until.AddDate(0, 0, 1)
			}
		case "--why":
			why = strings.TrimSpace(value)
			if strings.ContainsAny(why, "\x00\r\n") || len(why) > 200 {
				return 0, until, "", false, cli.UsageError("--why is one line of at most 200 characters")
			}
		default:
			return 0, until, "", false, cli.UsageError(fmt.Sprintf("unexpected %q: %s", arg, usage))
		}
	}
	if length != 0 && !until.IsZero() {
		return 0, until, "", false, cli.UsageError("--for or --until, not both")
	}
	if always && (length != 0 || !until.IsZero()) {
		return 0, until, "", false, cli.UsageError("--always or --for/--until, not both")
	}
	return length, until, why, always, nil
}

// parseHoldLength takes 30m, 4h, 2d (and Go's 1h30m): from 5 minutes to 7
// days, so a forgotten hold ends on its own.
func parseHoldLength(value string) (time.Duration, error) {
	d, err := time.ParseDuration(value)
	if strings.HasSuffix(value, "d") {
		var days int
		if _, scanErr := fmt.Sscanf(value, "%dd", &days); scanErr == nil && fmt.Sprintf("%dd", days) == value {
			d, err = time.Duration(days)*24*time.Hour, nil
		}
	}
	if err != nil || d < 5*time.Minute || d > 7*24*time.Hour {
		return 0, cli.UsageError(fmt.Sprintf("--for takes 30m, 4h or 2d, from 5 minutes to 7 days, got %q", value))
	}
	return d, nil
}
