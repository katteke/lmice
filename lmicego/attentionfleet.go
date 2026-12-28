package main

// lmice attention on Linux (ADR 0132 step 3): everything that needs a
// human, across every device, server, backup and deploy, with what fixes
// it. All checks run here in Go (attentionsources.go,
// attentionsources_fleet.go). This program puts them in one list, keeps
// the regular run's state, pushes what is imminent danger (notify,
// internal/attention/danger.go), and answers last, failed and schedule.
// Windows and macOS have their own Attention for the machine itself
// (attentionlocal.go).

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/attention"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
)

const (
	attentionTimer         = "lmice-attention"
	attentionSettingsFile  = ".config/linuxmice/attention.toml"
	attentionFleetState    = ".local/state/linuxmice/attention-state.json"
	attentionLockFile      = ".local/state/linuxmice/attention-state.lock"
	attentionPendingFile   = ".local/state/linuxmice/attention-pending.json"
	attentionFailedSources = ".local/state/linuxmice/attention-failed-sources.json"
	attentionKeptDir       = ".cache/linuxmice/attention-slow"
	attentionStillRunning  = ".cache/linuxmice/attention-still-running"
	attentionLastSchema    = "linuxmice.attention.last.v1"
	// attentionRunLimit is the scheduled run's time (its unit's
	// TimeoutStartSec); every check's own limit fits inside it.
	attentionRunLimit = 15 * time.Minute
	// attentionSlowEvery: sources whose answer changes slowly (end of life,
	// tweaks) are asked again after six hours.
	attentionSlowEvery = 6 * time.Hour
	// attentionWorkEvery: sources a day's work changes but no single file
	// tells (the third-party packages of every device) are asked again as
	// soon as what they read here changed, else every two hours.
	attentionWorkEvery = 2 * time.Hour
	// attentionLastFresh: how old the last regular run may be before last
	// says it may be out of date (four missed runs of the 30-minute timer).
	attentionLastFresh = 2 * 3600
	// attentionEmergencyLimit: an emergency clean as the scheduled run
	// starts it, at most ten minutes and never past the run's time.
	attentionEmergencyLimit = 10 * time.Minute
	// attentionRollLimit: finishing the pending rolls as the scheduled run
	// starts it, at most ten minutes and never past the run's time.
	attentionRollLimit = 10 * time.Minute
)

// attentionFleetDetails and attentionFleetOptions are the help of
// `lmice attention` on Linux (main.go renders them).
const attentionFleetDetails = "One list of what needs a human: health findings of every fleet device, stale or failed backups, agent desktops that failed their isolation check, servers that need a reboot or updates or have failed services or unhealthy containers, and failed deploys. Servers and deploy pipelines are listed in ~/.config/linuxmice/attention.toml. `lmice attention notify` records what appeared and was resolved, and pushes only imminent danger to the ntfy topic in that file: a security threat (an intrusion, malware, a leaked secret, a service let in from a public network), data about to be lost (a failing disk, a server's disk nearly full, a backup the backup key cannot read), or production down (a server or declared site that does not answer, a certificate ending within 3 days). One notice per run for what is new and for danger still open a day after its last push (with its age); nothing when it resolves. Everything else, critical included (failed build or timer jobs, updates, a CVE without a known exploit), stays in the list and is never pushed. Each item says how long it is open. `lmice attention last` reads what the last run listed without checking anything. `lmice attention schedule on` runs it every 30 minutes, with a 15-minute limit; a failed or hung run is written to the journal (`lmice attention failed`, which systemd runs) and listed by the next run, never pushed. `lmice attention log` is its logbook. A finding whose check did not answer (its source failed, or its device could not be read) stays as last seen, its title saying since when it was not checked; a finding about a device no longer in the fleet's list (renamed or forgotten) is dropped, and `lmice fleet rename` moves the saved findings to the new name.\n\nExit codes: 0 by default; with --exit-code, 4 when something is warn or critical."

const attentionFleetOptions = `Usage: lmice attention [notify [--wait] | last [--critical] | failed | schedule on|off | log [WORD]] [--exit-code] [--config FILE] [-o json]

  notify          record what appeared and resolved; push only imminent danger (one notice per run; never a resolution); one run at a time: --wait, while another runs, waits for it and answers its record as last does
  last            what the last regular run listed, each with how long it is open; no check runs, so it answers at once (for an agent session's start); --critical: only the critical items, and nothing at all when there are none and the run is recent
  failed          push once that the scheduled run failed or hung (systemd runs this; at most every 6 hours)
  schedule on|off run notify every 30 minutes (a systemd user timer with a 15-minute limit), or stop it; asks first (-y approves, -n shows the plan)
  log             Attention's logbook: every item that appeared or was resolved (lmice attention log --help)
  --exit-code     exit 4 when something needs you (warn or critical), for scripts and checks
  --config FILE   another fleet inventory file than this device's own

`

// attentionLogHelp is `lmice attention log --help`, on every system.
const attentionLogHelp = `lmice attention log: Attention's logbook: every item that appeared or was resolved on Attention's regular run, at any severity, kept whole on the device that watches the fleet and in its nightly backup; only imminent danger reaches a phone, the rest are on record here; WORD keeps the entries that name it (a device), --since and --severity narrow it

Examples:
  lmice attention log
  lmice attention log mac1 --since 30d
  lmice attention log --severity warn --since all -o json

` + attentionLogOptions + `Exit codes: 0 done, 1 failed, 2 usage error
`

// attentionHelp is the help `lmice attention ... --help` asked for when
// it is not the command's own (main.go): its logbook's, or this machine's
// where lmice is Go alone; "" for the fleet one's.
func attentionHelp(rest []string) string {
	switch {
	case len(rest) > 0 && rest[0] == "log":
		return attentionLogHelp
	case platform.GoOnly():
		return attentionLocalHelp
	}
	return ""
}

// AttentionLast is `lmice attention last`: what the last regular run
// listed, read from the state it wrote.
type AttentionLast struct {
	SchemaVersion string `json:"schema_version"`
	Device        string `json:"device"`
	GeneratedAt   int64  `json:"generated_at"`
	// RunAt is when the last regular run wrote its state; 0 for none.
	RunAt int64 `json:"run_at"`
	// Stale: no run is recorded, or the last is older than two hours.
	Stale        bool             `json:"stale"`
	CriticalOnly bool             `json:"critical_only"`
	Status       string           `json:"status"`
	Detail       string           `json:"detail"`
	Items        []AttentionItem  `json:"items"`
	Groups       []attentionGroup `json:"groups"`
	// Running: a run holds Attention's lock now (the timer's, or one
	// started by hand with lmice attention notify), since RunningSince;
	// its record replaces this one when it ends.
	Running      bool  `json:"running"`
	RunningSince int64 `json:"running_since,omitempty"`
	// Sources are the checks the last run could not read (status error).
	Sources []AttentionSource `json:"sources"`
	// Recent is the newest events of the logbook first.
	Recent    []attentionEvent `json:"recent"`
	Notify    string           `json:"notify"`
	Scheduled bool             `json:"scheduled"`
}

// attentionRunStart is when this run started; attentionRunLeft counts
// from it.
var attentionRunStart = time.Now()

// attentionRunLeft is what is left of the run's time, two minutes kept for
// its end: a step that runs after others (the Rust checks after the
// Windows batch, an emergency clean after every check) gets no more.
func attentionRunLeft() time.Duration {
	left := attentionRunLimit - 2*time.Minute - time.Since(attentionRunStart)
	if left < 0 {
		return 0
	}
	return left
}

// attentionRunning are the checks of this run still running, for
// watchTheRun.
var attentionRunning = struct {
	sync.Mutex
	names map[string]int
}{names: map[string]int{}}

// attentionStart marks a check running; the function it returns marks it
// done.
func attentionStart(name string) func() {
	attentionRunning.Lock()
	attentionRunning.names[name]++
	attentionRunning.Unlock()
	// LMICE_ATTENTION_TIMES=1 prints how long each source took, on stderr,
	// so a slow run is measured, not guessed.
	began := time.Now()
	return func() {
		if os.Getenv("LMICE_ATTENTION_TIMES") == "1" {
			fmt.Fprintf(os.Stderr, "attention source %s: %d ms\n", name, time.Since(began).Milliseconds())
		}
		attentionRunning.Lock()
		if attentionRunning.names[name]--; attentionRunning.names[name] <= 0 {
			delete(attentionRunning.names, name)
		}
		attentionRunning.Unlock()
	}
}

func attentionHome(rel string) string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, filepath.FromSlash(rel))
}

// attentionPlainName reports whether v consists only of plain ASCII word characters.
func attentionPlainName(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		b := v[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.IndexByte("._-/", b) >= 0) {
			return false
		}
	}
	return true
}

// attentionLoadSettings reads and strictly validates attention.toml (or
// lmice.toml's [attention]): none is empty settings; one that is there must
// parse, know every setting, keep server names, SSH aliases, deploy
// repositories and workflows plain words, and name an http(s) ntfy topic,
// or Attention does not run.
func attentionLoadSettings() (attSettings, error) {
	path := attentionHome(attentionSettingsFile)
	raw, err := settingsFile("attention", path)
	if errors.Is(err, os.ErrNotExist) {
		return attSettings{}, nil
	}
	if err != nil {
		return attSettings{}, fmt.Errorf("read %s: %w", path, err)
	}
	return attentionParseSettings(string(raw), path)
}

func attentionParseSettings(text, path string) (attSettings, error) {
	doc, err := toml.Parse(text)
	if err != nil {
		return attSettings{}, fmt.Errorf("parse %s: %w", path, err)
	}
	var s attSettings
	unknown, err := toml.Decode(doc, &s)
	if err != nil {
		return attSettings{}, fmt.Errorf("parse %s: %w", path, err)
	}
	if len(unknown) > 0 {
		return attSettings{}, fmt.Errorf("parse %s: unknown field `%s`", path, unknown[0])
	}
	for _, srv := range s.Server {
		if !attentionPlainName(srv.Name) || !attentionPlainName(srv.SSH) || strings.Contains(srv.SSH, "/") {
			return attSettings{}, errors.New("attention.toml: server names and ssh aliases are plain words")
		}
	}
	for _, dep := range s.Deploy {
		if !attentionPlainName(dep.Repo) || !attentionPlainName(dep.Workflow) {
			return attSettings{}, errors.New("attention.toml: deploy repo and workflow are plain names")
		}
	}
	if s.Notify != "" && !strings.HasPrefix(s.Notify, "http://") && !strings.HasPrefix(s.Notify, "https://") {
		return attSettings{}, errors.New("attention.toml: notify is an http(s) ntfy topic URL")
	}
	return s, nil
}

// attentionSettings reads attention.toml and returns its notify topic URL.
func attentionSettings() (notify string, err error) {
	s, err := attentionLoadSettings()
	return s.Notify, err
}

// cmdAttention is `lmice attention` in the command table (main.go): its help and how it runs.
var cmdAttention = Command{
	// lmice attention (attentionfleet.go, ADR 0132 step 3): all checks run
	// in Go; its log is attentionlog.go's. Windows and macOS have the
	// machine's own (attentionlocal.go).
	Name:    "attention",
	About:   "What needs you, across every device, server, backup and deploy, with what fixes it: notify records what appeared and was resolved and pushes only imminent danger (a threat, data about to be lost, production down), last reads the last regular run at once, schedule on runs it every 30 minutes, log is its logbook (every item that appeared or was resolved, at any severity)",
	Example: "lmice attention; lmice attention --exit-code -o json; lmice attention last --critical; lmice attention notify; lmice attention schedule on; lmice attention log --since 30d",
	Changes: true,
	// Its per-device sources that carry the work (the push check's
	// scan) leave a local device out.
	Data:    dataMachine,
	words:   true,
	Details: attentionFleetDetails,
	options: attentionFleetOptions,
	run:     runAttentionFleet,
}

// runAttentionFleet is `lmice attention` on Linux: the list now, or one of
// its subcommands.
func runAttentionFleet(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 0 && opts.Rest[0] == "log" {
		return runAttention(opts, out)
	}
	if len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("lmice attention reads the whole fleet from the device that watches it; it takes no -d or --fleet (lmice attention --help)")
	}
	attentionRunStart = time.Now()
	exitCode, critical, wait := false, false, false
	var words []string
	for _, arg := range opts.Rest {
		switch arg {
		case "--exit-code":
			exitCode = true
		case "--critical":
			critical = true
		case "--wait":
			wait = true
		default:
			if strings.HasPrefix(arg, "-") {
				return cli.UsageError(fmt.Sprintf("lmice attention: unexpected %q (lmice attention --help)", arg))
			}
			words = append(words, arg)
		}
	}
	sub := ""
	if len(words) > 0 {
		sub = words[0]
	}
	if critical && sub != "last" {
		return cli.UsageError("lmice attention: --critical is lmice attention last's")
	}
	if wait && sub != "notify" {
		return cli.UsageError("lmice attention: --wait is lmice attention notify's")
	}
	switch {
	case sub == "schedule":
		if len(words) != 2 || words[1] != "on" && words[1] != "off" {
			return cli.UsageError("lmice attention schedule on|off")
		}
	case len(words) > 1:
		return cli.UsageError(fmt.Sprintf("lmice attention %s: unexpected %q", sub, words[1]))
	}
	switch sub {
	case "":
		report, err := attentionFleet(opts.Config)
		if err != nil {
			return err
		}
		if err := attentionEmit(opts, out, report, attentionFleetText(report)); err != nil {
			return err
		}
		if exitCode && (report.Status == "warn" || report.Status == "critical") {
			return cli.ErrFound
		}
		return nil
	case "notify":
		report, err := attentionNotify(opts.Config)
		if errors.Is(err, errAttentionBusy) && wait {
			// The run going on is this one's answer: its record, once it
			// ends, and no second run.
			attentionWaitForRun()
			last, err := attentionLastReport(false)
			if err != nil {
				return err
			}
			return attentionEmit(opts, out, last, attentionLastText(last))
		}
		if err != nil {
			return err
		}
		return attentionEmit(opts, out, report, attentionNotifyText(report))
	case "failed":
		line, err := attentionFailedRun()
		if err != nil {
			return err
		}
		return attentionSay(opts, out, line)
	case "last":
		report, err := attentionLastReport(critical)
		if err != nil {
			return err
		}
		text := attentionLastText(report)
		if !opts.JSON && text == "" {
			// With --critical and nothing to say, nothing at all: a
			// session's start hook prints only what needs it.
			return nil
		}
		return attentionEmit(opts, out, report, text)
	case "schedule":
		on := words[1] == "on"
		enabled := userUnitEnabled(attentionTimer + ".timer")
		if !on && !enabled {
			// Already so: nothing to ask, nothing to change.
			return attentionSay(opts, out, "attention checks are off already; nothing to do")
		}
		question := "Stop the regular attention checks?"
		if on {
			already := ""
			if enabled {
				already = " (it is on already: its units are written again, and the same text changes nothing)"
			}
			question = "Check what needs attention every 30 minutes (a systemd user timer) and push imminent danger" + already + "?"
		}
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		line, err := attentionSchedule(on)
		changes.RecordApproved("attention.schedule", question, err)
		if err != nil {
			return err
		}
		return attentionSay(opts, out, line)
	}
	return cli.UsageError(fmt.Sprintf("lmice attention: no subcommand %q (notify, last, failed, schedule, log)", sub))
}

func attentionEmit(opts cli.Options, out io.Writer, report any, text string) error {
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err := fmt.Fprintln(out, text)
	return err
}

// attentionSay is one line, as lmice says a result (-o json: a message).
func attentionSay(opts cli.Options, out io.Writer, line string) error {
	if opts.JSON {
		return cli.WriteJSON(out, map[string]string{"schema_version": "linuxmice.message.v1", "detail": line})
	}
	_, err := fmt.Fprintln(out, line)
	return err
}

// attentionFound is one check's answer.
type attentionFound struct {
	items   []AttentionItem
	sources []AttentionSource
}

// attentionModulesRead is this device's modules (modules.go; a variable
// for tests).
var attentionModulesRead = attentionModulesHere

// attentionAway are the fleet devices off now, with why, and apart the
// devices held now (still read). The always-on devices (the fleet file's
// release host and GUI device) are never away. windows says whether a
// Windows PC other than this device is in the fleet (for the batch).
var attentionAway = func(config string) (away, held map[string]string, windows bool) {
	away, held = map[string]string{}, map[string]string{}
	inv, err := goFleetList(config)
	if err != nil {
		return away, held, false
	}
	for _, d := range inv.Devices {
		if d.Windows && d.ID != inv.ThisDevice {
			windows = true
		}
	}
	markOffline(&inv)
	fleet := parseFleetTable(listFleetFile())
	for _, m := range inv.Machines {
		if m.Kind != "device" {
			continue
		}
		if m.Held != "" {
			held[m.ID] = m.Held
		}
		if m.Offline != "" && m.ID != fleet["release_host"] && m.ID != fleet["gui_device"] {
			away[m.ID] = m.Offline
		}
	}
	return away, held, windows
}

// attentionBatchFolder is this run's folder for the Windows batch's
// answers, made private; "" when it cannot be made (then each reader reads
// the PC itself).
func attentionBatchFolder() string {
	base := os.Getenv("XDG_RUNTIME_DIR")
	if info, err := os.Stat(base); base == "" || !filepath.IsAbs(base) || err != nil || !info.IsDir() {
		base = attentionHome(".cache/linuxmice")
	}
	dir := filepath.Join(base, fmt.Sprintf("linuxmice-batch-%d", os.Getpid()))
	if os.MkdirAll(dir, 0o700) != nil || os.Chmod(dir, 0o700) != nil {
		return ""
	}
	return dir
}

// attentionWindowsBatch reads each Windows PC's health, services and
// intrusion in one SSH session (lmice-go batch) into dir, then marks it
// ready (batchReady): the run's readers, which wait for that, take their
// answers from it. When the batch fails its answers go and each reader
// reads the PC itself. With kept (a run a person started) a PC whose
// answers the scheduled run kept, young, is not read now (lmice batch
// --kept); the source line it returns names those PCs and how old their
// answers are, nil when none.
func attentionWindowsBatch(config, dir string, kept bool) []AttentionSource {
	args := []string{"batch", "--into", dir, "--fleet"}
	if kept {
		args = append(args, "--kept")
	}
	if config != "" {
		args = append(args, "--config", config)
	}
	args = append(args, "--format", "json")
	var answer struct {
		Devices []batchLine `json:"devices"`
	}
	defer func() { _ = os.WriteFile(filepath.Join(dir, batchReady), nil, 0o600) }()
	if attentionGoJSON(args, batchTimeout, &answer) != nil {
		answers, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		for _, a := range answers {
			_ = os.Remove(a)
		}
		return nil
	}
	var said []string
	now := time.Now()
	for _, d := range answer.Devices {
		switch {
		case d.KeptAt != 0 && d.Detail == unreachedDetail:
			said = append(said, fmt.Sprintf("%s as found unreachable %d min ago", d.Device, int(now.Sub(time.Unix(d.KeptAt, 0)).Minutes())))
		case d.KeptAt != 0:
			said = append(said, fmt.Sprintf("%s as read %d min ago", d.Device, int(now.Sub(time.Unix(d.KeptAt, 0)).Minutes())))
		}
	}
	if len(said) == 0 {
		return nil
	}
	sort.Strings(said)
	return []AttentionSource{attentionSourceLine("windows", "ok",
		"health, services and intrusion of "+strings.Join(said, ", ")+", kept from an earlier run (lmice attention notify reads them now)")}
}

// attentionStamp is a fingerprint of files and folders by their times and
// sizes (a folder's entries included, not its subfolders' contents): what a
// source reads changed when it changes. Stat calls only.
func attentionStamp(paths []string) string {
	line := func(path string) string {
		info, err := os.Stat(path)
		if err != nil {
			return path + "|-\n"
		}
		return fmt.Sprintf("%s|%d|%d\n", path, info.ModTime().UnixNano(), info.Size())
	}
	hash := sha256.New()
	for _, path := range paths {
		io.WriteString(hash, line(path))
		entries, err := os.ReadDir(path)
		if err != nil {
			continue
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, filepath.Join(path, e.Name()))
		}
		sort.Strings(names)
		for _, name := range names {
			io.WriteString(hash, line(name))
		}
	}
	return fmt.Sprintf("%x", hash.Sum(nil))
}

// attentionKeptAnswer is a source's last answer.
type attentionKeptAnswer struct {
	At       int64             `json:"at"`
	Revision int64             `json:"revision"`
	Input    *string           `json:"input"`
	Items    []AttentionItem   `json:"items"`
	Sources  []AttentionSource `json:"sources"`
}

// A release can reuse successful slow checks. Bump the revision beside
// the source name if its rules or saved answer change (ADR 0115).
// Only deps can explain a lookup failure with an unreachable device in
// its input. Every other lookup failure needs another check.
func attentionKept(name string, revision int64, every time.Duration, input string, unreached []string, run func() ([]AttentionItem, []AttentionSource)) ([]AttentionItem, []AttentionSource) {
	path := filepath.Join(attentionHome(attentionKeptDir), name+".json")
	return attentionKeptAt(path, every, &input, revision, time.Now().Unix(), unreached, run)
}

func attentionKeptAt(path string, every time.Duration, input *string, revision, now int64, unreached []string, run func() ([]AttentionItem, []AttentionSource)) ([]AttentionItem, []AttentionSource) {
	same := func(a, b *string) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }
	var held attentionKeptAnswer
	if raw, err := os.ReadFile(path); err == nil && json.Unmarshal(raw, &held) == nil &&
		held.Revision == revision && revision > 0 && held.At > 0 && held.At <= now &&
		same(held.Input, input) &&
		held.Items != nil && held.Sources != nil && attentionKeepable(held.Items, held.Sources, unreached) {
		// Browser installs and checkout updates can resolve these between runs.
		// Keep the longer interval for clean scans.
		if len(held.Items) > 0 && len(held.Sources) == 1 {
			switch held.Sources[0].Name {
			case "eol", "actions":
				every = min(every, 30*time.Minute)
			}
		}
		if now-held.At < int64(every/time.Second) {
			minutes := (now - held.At) / 60
			rule := fmt.Sprintf("every %d h", int64(every/time.Hour))
			if every < time.Hour {
				rule = fmt.Sprintf("every %d min", int64(every/time.Minute))
			} else if input != nil {
				rule = fmt.Sprintf("again when what it reads changes, else after %d h", int64(every/time.Hour))
			}
			for i := range held.Sources {
				held.Sources[i].Detail = fmt.Sprintf("%s (checked %d min ago; %s)", held.Sources[i].Detail, minutes, rule)
			}
			return held.Items, held.Sources
		}
	}
	items, sources := run()
	if !attentionKeepable(items, sources, unreached) {
		_ = os.Remove(path)
		return items, sources
	}
	answer := attentionKeptAnswer{At: now, Revision: revision, Input: input, Items: items, Sources: sources}
	if answer.Items == nil {
		answer.Items = []AttentionItem{}
	}
	if answer.Sources == nil {
		answer.Sources = []AttentionSource{}
	}
	if raw, err := json.Marshal(answer); err == nil && os.MkdirAll(filepath.Dir(path), 0o755) == nil {
		part := fmt.Sprintf("%s.%d.part", strings.TrimSuffix(path, ".json"), os.Getpid())
		if os.WriteFile(part, raw, 0o644) == nil {
			_ = os.Rename(part, path)
		}
	}
	return items, sources
}

func attentionKeepable(items []AttentionItem, sources []AttentionSource, unreached []string) bool {
	for _, s := range sources {
		if s.Status != "ok" {
			return false
		}
	}
	for _, it := range items {
		if it.ID == "" || strings.HasSuffix(it.ID, ":lookup") && !slices.Contains(unreached, it.Subject) {
			return false
		}
	}
	return true
}

// attentionFleetUnreadable says why the fleet file itself can't be read
// right now (the commands go on with the last copy that could), "" when it
// reads.
func attentionFleetUnreadable() string {
	dir := fleetfile.Dir()
	if text, from, ok, err := fleetFromSettings(dir); err != nil {
		return err.Error()
	} else if ok {
		if _, _, err := fleetfile.Parse(text, fleetIntegrations(dir)); err != nil {
			return fmt.Sprintf("%s: %v", from, err)
		}
		return ""
	}
	path, err := fleetfile.Path(dir)
	if err != nil {
		return err.Error()
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Sprintf("%s: %v", path, err)
	}
	if _, _, err := fleetfile.Parse(string(raw), fleetIntegrations(dir)); err != nil {
		return fmt.Sprintf("%s: %v", path, err)
	}
	return ""
}

// attentionTimerEnabled says whether the regular run's timer is on (a
// variable for tests).
var attentionTimerEnabled = func() bool {
	return attentionUserSystemctl("is-enabled "+attentionTimer+".timer") == "enabled"
}

// attentionLastRun is how the scheduled run last ended (success,
// exit-code, timeout...), "" when the unit has not run.
var attentionLastRun = func() string {
	return attentionUserSystemctl("show " + attentionTimer + ".service -p Result --value")
}

// attentionLingerOff says whether systemd's linger is off for this account.
var attentionLingerOff = func() bool {
	out, _ := exec.Command("sh", "-c", `loginctl show-user "$(id -un)" -p Linger --value 2>/dev/null`).Output()
	return strings.TrimSpace(string(out)) == "no"
}

func attentionUserSystemctl(args string) string {
	out, _ := exec.Command("sh", "-c", `export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"; systemctl --user `+args+" 2>/dev/null").Output()
	return strings.TrimSpace(string(out))
}

// attentionFleet is `lmice attention`: everything that needs a human, now.
func attentionFleet(config string) (AttentionReport, error) {
	return attentionGather(config, true)
}

// attentionGather runs every check in Go and gives the report. With
// keptWindows (a run a person started) a Windows PC's batched reads come
// from the scheduled run's while young (batch.go), so the run does not
// wait on the PC.
func attentionGather(config string, keptWindows bool) (AttentionReport, error) {
	settings, err := attentionLoadSettings()
	if err != nil {
		return AttentionReport{}, err
	}
	notify := settings.Notify
	away, held, windows := attentionAway(config)
	awayNames := make([]string, 0, len(away))
	for name := range away {
		awayNames = append(awayNames, name)
	}
	sort.Strings(awayNames)
	// The Windows batch runs beside the other reads: only a Windows PC's
	// reader waits for it (batchedAnswer), where the whole run once waited
	// (7 s for one PC that answers).
	var batching sync.WaitGroup
	var keptLine []AttentionSource
	// The Windows PCs SSH could not connect to at the last batch, while
	// young (a run a person started): every reader gets that answer at once
	// instead of each waiting SSH's ConnectTimeout on its own.
	var unreached []string
	if windows {
		if dir := attentionBatchFolder(); dir != "" {
			attentionBatchDir = dir
			if keptWindows {
				unreached = batchUnreachedFromKept(attentionHome(batchKeptDir), dir, time.Now())
			}
			done := attentionStart("windows-batch")
			batching.Add(1)
			go func() {
				defer batching.Done()
				defer done()
				keptLine = attentionWindowsBatch(config, dir, keptWindows)
			}()
		}
	}
	defer func() {
		batching.Wait()
		if attentionBatchDir != "" {
			_ = os.RemoveAll(attentionBatchDir)
			attentionBatchDir = ""
		}
	}()
	mods := attentionModulesRead()
	// Do not carry answers from one fleet or configuration to another.
	paths := []string{attentionHome(".config/linuxmice/lmice.toml"), attentionHome(attentionSettingsFile)}
	if config != "" {
		paths = append(paths, config)
	}
	if fleet, err := fleetfile.Path(fleetfile.Dir()); err == nil {
		paths = append(paths, fleet)
	}
	scope := attentionStamp(paths)
	askedEvery := attentionAskedEvery
	if attentionFresh {
		askedEvery = 0
	}
	// One SSH connection to each Linux or macOS machine for the whole run
	// (sshshare.go), closed when the run's reads have ended.
	defer attentionSSHShare(config)()

	var wg sync.WaitGroup
	found := map[string]attentionFound{}
	var mu sync.Mutex
	check := func(name string, run func() ([]AttentionItem, []AttentionSource)) {
		wg.Add(1)
		done := attentionStart(name)
		go func() {
			defer wg.Done()
			defer done()
			items, sources := run()
			mu.Lock()
			found[name] = attentionFound{items, sources}
			mu.Unlock()
		}()
	}
	var stopped []attentionStoppedUnit
	none := func() ([]AttentionItem, []AttentionSource) { return nil, nil }
	check("health", func() ([]AttentionItem, []AttentionSource) { return attentionHealth(config) })
	check("agents", func() ([]AttentionItem, []AttentionSource) {
		if !mods.on("agents") {
			return none()
		}
		return attentionAgentsGroup(config, away)
	})
	check("tailnet", func() ([]AttentionItem, []AttentionSource) {
		return attentionTailnetGroup(config, mods)
	})
	check("tailnet-coordination", attentionTailnetCoordination)
	check("lan", func() ([]AttentionItem, []AttentionSource) {
		if !settings.Lan || !mods.on("lan") {
			return none()
		}
		return attentionLan(config)
	})
	check("integrations", func() ([]AttentionItem, []AttentionSource) {
		if !mods.on("integrations") {
			return none()
		}
		return attentionIntegrations()
	})
	check("malware", func() ([]AttentionItem, []AttentionSource) {
		var items []AttentionItem
		var sources []AttentionSource
		if mods.on("malware") {
			items, sources = attentionMalware()
		}
		if mods.on("pages") {
			i, s := attentionPages()
			items, sources = append(items, i...), append(sources, s...)
		}
		return items, sources
	})
	check("signin", func() ([]AttentionItem, []AttentionSource) {
		if !mods.on("vault") {
			return none()
		}
		return attentionSignin()
	})
	check("vault", func() ([]AttentionItem, []AttentionSource) {
		if !mods.on("vault") {
			return none()
		}
		return attentionVault()
	})
	check("steps", func() ([]AttentionItem, []AttentionSource) { return attentionSteps(mods) })
	check("eol", func() ([]AttentionItem, []AttentionSource) {
		if !mods.on("inventory") {
			return none()
		}
		return attentionKept("eol", 1, attentionSlowEvery, scope, nil, attentionEOL)
	})
	check("events", attentionEvents)
	check("intrusion", attentionIntrusion)
	check("standby", attentionStandby)
	check("recover", attentionRecover)
	check("vpn", func() ([]AttentionItem, []AttentionSource) {
		if !mods.on("vpn") {
			return none()
		}
		return attentionVPN()
	})
	check("egress", func() ([]AttentionItem, []AttentionSource) {
		return attentionBridgeFindingsSource(config, askedEvery, mods)
	})
	check("egress-own", attentionEgressOwn)
	check("actions", func() ([]AttentionItem, []AttentionSource) {
		if !mods.on("backups") {
			return none()
		}
		return attentionKept("actions", 1, attentionWorkEvery, scope, nil, attentionActions)
	})
	check("deps", func() ([]AttentionItem, []AttentionSource) {
		// A package marked unused, a device back from being off, and a fix
		// lmice deps fix made (it touches its stamp) are read at the next
		// run.
		// A PC SSH could not connect to is part of the input: its lookup
		// item is then no reason to ask again, and the answer goes when the
		// PC answers again.
		input := attentionStamp([]string{filepath.Join(fleetfile.Dir(), "deps"), attentionHome(".local/state/linuxmice/deps")}) + " off=" + strings.Join(awayNames, ",") + " unreached=" + strings.Join(unreached, ",")
		return attentionKept("deps", 1, attentionWorkEvery, scope+input, unreached, attentionDeps)
	})
	check("tweaks", func() ([]AttentionItem, []AttentionSource) {
		if !mods.on("inventory") {
			return none()
		}
		input := attentionStamp([]string{filepath.Join(fleetfile.Dir(), "tweaks")})
		return attentionKept("tweaks", 1, attentionSlowEvery, scope+input, nil, attentionTweaks)
	})
	check("debloat", func() ([]AttentionItem, []AttentionSource) {
		if !mods.on("inventory") {
			return none()
		}
		input := attentionStamp([]string{filepath.Join(fleetfile.Dir(), "tweaks")})
		return attentionKept("debloat", 1, attentionSlowEvery, scope+input, nil, attentionDebloat)
	})
	check("skills", func() ([]AttentionItem, []AttentionSource) {
		if !mods.on("skills") {
			return none()
		}
		return attentionKept("skills", 1, attentionSlowEvery, scope, nil, func() ([]AttentionItem, []AttentionSource) {
			return attentionSkills(config)
		})
	})
	check("github-ahead", attentionGithubAhead)
	check("github-scan", attentionGithubScan)
	check("handover", func() ([]AttentionItem, []AttentionSource) {
		if !mods.on("handover") {
			return none()
		}
		input := scope
		if p := attentionHandoverSettingsPath(); p != "" {
			input += attentionStamp([]string{p})
		}
		return attentionKept("handover-find", 1, attentionHandoverEvery, input, nil, func() ([]AttentionItem, []AttentionSource) {
			return attentionHandover(config)
		})
	})
	check("advisories", func() ([]AttentionItem, []AttentionSource) {
		if !mods.on("cve") {
			return none()
		}
		return attentionKept("cve", 1, attentionSlowEvery, scope, nil, func() ([]AttentionItem, []AttentionSource) {
			return attentionCVE(config, settings.CVE)
		})
	})
	check("org", func() ([]AttentionItem, []AttentionSource) {
		return attentionOrg(config, mods.on("org"))
	})
	check("guard", func() ([]AttentionItem, []AttentionSource) {
		if !mods.on("backups") {
			return none()
		}
		return attentionGuard(config, askedEvery)
	})
	check("data", func() ([]AttentionItem, []AttentionSource) {
		return attentionData(config)
	})
	check("servers", func() ([]AttentionItem, []AttentionSource) {
		if !mods.on("servers") {
			return none()
		}
		return attentionServersGroup(settings)
	})
	check("backups", func() ([]AttentionItem, []AttentionSource) {
		return attentionBackupsGroup(mods, away)
	})
	check("wall", func() ([]AttentionItem, []AttentionSource) {
		// The provider's API is asked every 2 hours, and again at the next
		// run after lmice ports wall apply.
		input := attentionStamp([]string{attentionHome(wallStamp)})
		return attentionKept("wall", 1, attentionWorkEvery, scope+input, nil, attentionWall)
	})
	wg.Add(1)
	doneServices := attentionStart("services")
	go func() {
		defer wg.Done()
		defer doneServices()
		items, sources, units := attentionServices()
		mu.Lock()
		found["services"] = attentionFound{items, sources}
		stopped = units
		mu.Unlock()
	}()
	var unreadable string
	if fleetSetUp() {
		unreadable = attentionFleetUnreadable()
	}
	wg.Wait()

	report := AttentionReport{SchemaVersion: attentionSchema, Items: []AttentionItem{}, Groups: []attentionGroup{}, Sources: []AttentionSource{}, Recent: []attentionEvent{}, Changes: []attentionEvent{}, Notify: notify, Away: away, Held: held}
	add := func(f attentionFound) {
		report.Items = append(report.Items, f.items...)
		report.Sources = append(report.Sources, f.sources...)
	}
	add(found["backups"])
	if unreadable != "" {
		report.Items = append(report.Items, attentionItem("fleet", "fleet-file", "unreadable", "warn",
			"the fleet file can't be read; every command uses its last good copy", unreadable,
			"lmice fleet file says why; fix the file (one fleet file at the top of the fleet folder, beside hardware.toml, net.toml, repos.toml and keys.toml)"))
	}
	for _, name := range []string{"health", "agents", "tailnet", "tailnet-coordination", "lan", "integrations", "malware", "signin", "vault", "steps", "eol", "events", "intrusion", "standby", "recover", "vpn", "egress", "egress-own", "actions", "deps", "tweaks", "debloat", "skills", "github-ahead", "github-scan", "handover", "advisories", "org", "guard", "data", "servers", "wall", "services"} {
		add(found[name])
	}
	// The batch's own line; it has ended by now unless no reader waited
	// for it.
	batching.Wait()
	report.Sources = append(report.Sources, keptLine...)
	report.Scheduled = attentionTimerEnabled()
	device := platform.DeviceName("")
	if result := attentionLastRun(); report.Scheduled && result != "" && result != "success" {
		report.Items = append(report.Items, attentionItem("attention", device, "run-failed", "critical",
			fmt.Sprintf("%s: Attention's last scheduled run failed (%s)", device, result),
			"until it runs again, nothing is checked on its own or pushed",
			fmt.Sprintf("lmice services logs %s --device %s shows why; lmice attention notify runs it by hand", attentionTimer, device)))
	}
	// A user timer stops at the account's last logout unless it lingers.
	if report.Scheduled && attentionLingerOff() {
		report.Items = append(report.Items, attentionItem("attention", device, "linger-off", "warn",
			fmt.Sprintf("%s: Attention's checks stop when this account's last login ends", device),
			"systemd's linger is off for this account, so its timers (Attention's, the fleet capture's) run only while someone is logged in",
			"loginctl enable-linger (one's own account needs no root), or lmice schedules on attention, which does it"))
	}
	report.Items = attentionFoldStoppedUnits(report.Items, stopped)
	report.Items = attentionOneItemPerFailedUnit(report.Items)
	recent := attentionReadEvents()
	state, _ := attentionReadState(recent)
	now := time.Now().Unix()
	report.Items = attentionWithState(report.Items, state, away, now)
	report.Items, report.Status, _ = attentionOrder(report.Items)
	report.Groups = attention.Groups(report.Items)
	report.Detail = attention.Detail(report.Groups)
	report.Recent = attentionRecent(recent)
	report.GeneratedAt = now
	return report, nil
}

// attentionRecent is the newest 30 events, newest first.
func attentionRecent(events []attentionEvent) []attentionEvent {
	out := []attentionEvent{}
	for i := len(events) - 1; i >= 0 && len(out) < 30; i-- {
		out = append(out, events[i])
	}
	return out
}

// attentionDeviceOf is the device an item is about: its subject's first
// part (dev, dev:/path, dev/rule/what), as the GUI reads it.
func attentionDeviceOf(item AttentionItem) string {
	if i := strings.IndexAny(item.Subject, ":/"); i >= 0 {
		return item.Subject[:i]
	}
	return item.Subject
}

// attentionWithState gives each item its age from the regular run's
// state, and lists a device off or held as last seen: its items the state
// kept, each marked since when it is off.
func attentionWithState(items []AttentionItem, state map[string]AttentionItem, away map[string]string, at int64) []AttentionItem {
	listed := map[string]bool{}
	for i := range items {
		items[i].Since = nil
		if kept, ok := state[items[i].ID]; ok && kept.Since != nil {
			since := *kept.Since
			items[i].Since = &since
		}
		listed[items[i].ID] = true
	}
	for _, id := range attentionSortedKeys(state) {
		kept := state[id]
		if _, off := away[attentionDeviceOf(kept)]; off && !listed[kept.ID] {
			kept.Pushed = nil
			items = append(items, kept)
		}
	}
	for i := range items {
		items[i].Off = nil
		if _, off := away[attentionDeviceOf(items[i])]; off {
			since := at
			if kept, ok := state[items[i].ID]; ok && kept.Off != nil {
				since = *kept.Off
			}
			items[i].Off = &since
		}
	}
	return items
}

func attentionSortedKeys(m map[string]AttentionItem) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// attentionOrder sorts the items (critical, warnings, for later by id;
// then the reminders in the order their source gave them), drops repeats,
// and gives the status (the worst severity) and the one-line count.
func attentionOrder(items []AttentionItem) ([]AttentionItem, string, string) {
	key := func(it AttentionItem) (int, string) {
		switch {
		case it.Kind == attentionReminder:
			return 3, ""
		case it.Severity == "critical":
			return 0, it.ID
		case it.Severity == "warn":
			return 1, it.ID
		}
		return 2, it.ID
	}
	sort.SliceStable(items, func(i, j int) bool {
		ri, ii := key(items[i])
		rj, ij := key(items[j])
		if ri != rj {
			return ri < rj
		}
		return ii < ij
	})
	out := items[:0]
	for _, it := range items {
		if len(out) > 0 && out[len(out)-1].ID == it.ID {
			continue
		}
		out = append(out, it)
	}
	// Where the agent-management integration answers for a device, its own
	// items say what health's reading of the same files says.
	said := map[string]bool{}
	for _, it := range out {
		if rest, ok := strings.CutPrefix(it.ID, "skills:"); ok {
			if device, _, ok := strings.Cut(rest, "/"); ok {
				said["health:"+device+":instructions-unlinked"] = true
			}
		}
	}
	kept := out[:0]
	for _, it := range out {
		if !said[it.ID] {
			kept = append(kept, it)
		}
	}
	status := "ok"
	if len(kept) > 0 {
		status = kept[0].Severity
	}
	count := func(severity string) int {
		n := 0
		for _, it := range kept {
			if it.Severity == severity && it.Kind != attentionReminder {
				n++
			}
		}
		return n
	}
	reminders := 0
	for _, it := range kept {
		if it.Kind == attentionReminder {
			reminders++
		}
	}
	detail := "nothing needs you"
	if len(kept) > 0 {
		detail = fmt.Sprintf("%d critical, %d warnings, %d for later", count("critical"), count("warn"), count("info"))
		if reminders > 0 {
			detail += fmt.Sprintf(", %d for you to do", reminders)
		}
	}
	return kept, status, detail
}

// attentionFoldStoppedUnits: one item per failed unit, for the declared
// services too. A unit a stopped-service item names leaves health's
// failed-unit list (the item goes when nothing is left), a container it
// names leaves health's "did not come back" list, and its events of the
// last day join the stopped-service item.
func attentionFoldStoppedUnits(items []AttentionItem, stopped []attentionStoppedUnit) []AttentionItem {
	if len(stopped) == 0 {
		return items
	}
	covered := func(device, unit string) *attentionStoppedUnit {
		for i := range stopped {
			if stopped[i].Device == device && stopped[i].Unit == unit {
				return &stopped[i]
			}
		}
		return nil
	}
	type join struct{ id, said string }
	var joins []join
	out := items[:0]
	for _, found := range items {
		if rest, ok := strings.CutPrefix(found.ID, "health:"); ok {
			if device, ok := strings.CutSuffix(rest, ":units-failed"); ok {
				if list, ok := strings.CutPrefix(found.Detail, "failed: "); ok {
					// "failed: A, B; A: its last log line": the why of a
					// unit that is left stays with it.
					parts := strings.Split(list, "; ")
					var left []string
					for _, unit := range strings.Split(parts[0], ", ") {
						if covered(device, strings.TrimSpace(unit)) == nil {
							left = append(left, unit)
						}
					}
					if len(left) == 0 {
						continue
					}
					lines := []string{"failed: " + strings.Join(left, ", ")}
					for _, why := range parts[1:] {
						unit, _, ok := strings.Cut(why, ": ")
						if !ok || slices.Contains(left, unit) {
							lines = append(lines, why)
						}
					}
					found.Detail = strings.Join(lines, "; ")
					out = append(out, found)
					continue
				}
			}
			if device, ok := strings.CutSuffix(rest, ":containers-down"); ok {
				if list, ok := strings.CutPrefix(found.Detail, "should run but did not come back: "); ok {
					nameOf := func(part string) string {
						name, _, ok := strings.Cut(part, " (restart ")
						if !ok || strings.Contains(name, " ") {
							return ""
						}
						return name
					}
					var parts []string
					for _, piece := range strings.Split(list, "; ") {
						if nameOf(piece) == "" && len(parts) > 0 {
							parts[len(parts)-1] += "; " + piece
						} else {
							parts = append(parts, piece)
						}
					}
					first := ""
					if len(parts) > 0 {
						first = nameOf(parts[0])
					}
					var left []string
					for _, p := range parts {
						if name := nameOf(p); name == "" || covered(device, name) == nil {
							left = append(left, p)
						}
					}
					if len(left) == 0 {
						continue
					}
					// The fix names the first container: the first one left.
					if newFirst := nameOf(left[0]); first != "" && newFirst != "" && first != newFirst {
						found.Fix = strings.ReplaceAll(found.Fix, " "+first+" ", " "+newFirst+" ")
					}
					found.Detail = "should run but did not come back: " + strings.Join(left, "; ")
					out = append(out, found)
					continue
				}
			}
		}
		if strings.HasPrefix(found.ID, "events:") {
			parts := strings.SplitN(found.Subject, "/", 3)
			if len(parts) == 3 && (parts[1] == "unit-failed" || parts[1] == "unit-restart") {
				if s := covered(parts[0], parts[2]); s != nil {
					said := found.Title
					if _, rest, ok := strings.Cut(found.Title, ": "); ok {
						said = rest
					}
					joins = append(joins, join{s.Item, said})
					continue
				}
			}
		}
		out = append(out, found)
	}
	for _, j := range joins {
		for i := range out {
			if out[i].ID == j.id {
				out[i].Detail = fmt.Sprintf("%s; %s.", strings.TrimRight(out[i].Detail, "."), j.said)
				break
			}
		}
	}
	return out
}

// attentionOneItemPerFailedUnit: health lists what is failed now on every
// device and server, the server probe the same for a server, and events
// how often a unit failed or restarted in the last day. So the server's
// list goes where health has the device's, and an event about a unit
// folds into health's item when the unit is failed now, or into the
// unit's failed event when it only restarted.
func attentionOneItemPerFailedUnit(items []AttentionItem) []AttentionItem {
	healthFailed := func(device string) string { return "health:" + device + ":units-failed" }
	ids := map[string]bool{}
	for _, it := range items {
		ids[it.ID] = true
	}
	kept := items[:0]
	for _, it := range items {
		if strings.HasPrefix(it.ID, "server:") && strings.HasSuffix(it.ID, ":units-failed") && ids[healthFailed(it.Subject)] {
			continue
		}
		kept = append(kept, it)
	}
	items = kept
	type fold struct{ from, to int }
	var folds []fold
	for index, found := range items {
		rest, ok := strings.CutPrefix(found.ID, "events:")
		if !ok {
			continue
		}
		parts := strings.SplitN(found.Subject, "/", 3)
		if len(parts) != 3 {
			continue
		}
		device, rule, unit := parts[0], parts[1], parts[2]
		if rule != "unit-failed" && rule != "unit-restart" || !strings.HasSuffix(rest, ":"+rule) {
			continue
		}
		target := -1
		for i, other := range items {
			if other.ID != healthFailed(device) {
				continue
			}
			list, _, _ := strings.Cut(strings.TrimPrefix(other.Detail, "failed: "), "; ")
			for _, name := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' }) {
				if strings.TrimSpace(name) == unit {
					target = i
					break
				}
			}
			if target >= 0 {
				break
			}
		}
		if target < 0 && rule == "unit-restart" {
			for i, other := range items {
				if other.ID == "events:"+device+"/unit-failed/"+unit+":unit-failed" {
					target = i
					break
				}
			}
		}
		if target >= 0 {
			folds = append(folds, fold{index, target})
		}
	}
	gone := map[int]bool{}
	for _, f := range folds {
		said := items[f.from].Title
		if _, rest, ok := strings.Cut(said, ": "); ok {
			said = rest
		}
		if items[f.to].Detail == "" {
			items[f.to].Detail = said
		} else {
			items[f.to].Detail = strings.TrimRight(items[f.to].Detail, ".") + "; " + said
		}
		gone[f.from] = true
	}
	out := items[:0]
	for i, it := range items {
		if !gone[i] {
			out = append(out, it)
		}
	}
	return out
}

// attentionReadEvents is the logbook, oldest first.
func attentionReadEvents() []attentionEvent {
	raw, _ := os.ReadFile(attentionHome(attentionLogFile))
	var events []attentionEvent
	for _, line := range strings.Split(string(raw), "\n") {
		var e attentionEvent
		if line != "" && json.Unmarshal([]byte(line), &e) == nil {
			events = append(events, e)
		}
	}
	return events
}

// attentionReadItems is items as Attention keeps them by id; none when the
// file is not there.
func attentionReadItems(path string) (map[string]AttentionItem, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]AttentionItem{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	items := map[string]AttentionItem{}
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return items, nil
}

// attentionReadState is the items the last regular run kept, each with
// when it was first seen. A state written by an older lmice has no since:
// the item's last new line in the logbook stands in, and for an item with
// none, the logbook's first line.
func attentionReadState(events []attentionEvent) (map[string]AttentionItem, error) {
	state, err := attentionReadItems(attentionHome(attentionFleetState))
	if err != nil {
		return map[string]AttentionItem{}, err
	}
	appeared := map[string]int64{}
	for _, e := range events {
		if e.Kind == "new" {
			appeared[e.ID] = e.At
		}
	}
	for id, it := range state {
		if it.Since != nil {
			continue
		}
		if at, ok := appeared[id]; ok {
			it.Since = &at
		} else if len(events) > 0 {
			begins := events[0].At
			it.Since = &begins
		}
		state[id] = it
	}
	return state, nil
}

// attentionLastReport is `lmice attention last [--critical]`: what the
// last regular run listed, from the state it wrote; no check runs.
func attentionLastReport(criticalOnly bool) (AttentionLast, error) {
	var runAt int64
	if info, err := os.Stat(attentionHome(attentionFleetState)); err == nil {
		runAt = info.ModTime().Unix()
	}
	goneOnce, err := attentionReadItems(attentionHome(attentionPendingFile))
	if err != nil {
		return AttentionLast{}, err
	}
	events := attentionReadEvents()
	state, err := attentionReadState(events)
	if err != nil {
		return AttentionLast{}, err
	}
	items := []AttentionItem{}
	for _, id := range attentionSortedKeys(state) {
		it := state[id]
		if _, gone := goneOnce[it.ID]; gone || criticalOnly && it.Severity != "critical" {
			continue
		}
		it.Pushed = nil
		items = append(items, attentionSayUnchecked(it))
	}
	items, status, _ := attentionOrder(items)
	groups := attention.Groups(items)
	at := time.Now().Unix()
	// The checks the last run could not read, by name: the run keeps no
	// more of its sources.
	sources := []AttentionSource{}
	var failed []string
	if raw, err := os.ReadFile(attentionHome(attentionFailedSources)); err == nil {
		_ = json.Unmarshal(raw, &failed)
	}
	for _, name := range failed {
		sources = append(sources, attentionSourceLine(name, "error", "could not be read on the last run"))
	}
	// A run holds the lock while it checks (attentionNotify); a lock older
	// than the run's time is a run that died, as notify reads it.
	var runningSince int64
	if info, err := os.Stat(attentionHome(attentionLockFile)); err == nil && time.Since(info.ModTime()) <= attentionRunLimit {
		runningSince = info.ModTime().Unix()
	}
	notify, _ := attentionSettings()
	return AttentionLast{
		Running:       runningSince != 0,
		RunningSince:  runningSince,
		Sources:       sources,
		Recent:        attentionRecent(events),
		Notify:        notify,
		Scheduled:     attentionTimerEnabled(),
		SchemaVersion: attentionLastSchema,
		Device:        platform.DeviceName(""),
		GeneratedAt:   at,
		RunAt:         runAt,
		Stale:         runAt == 0 || at-runAt > attentionLastFresh,
		CriticalOnly:  criticalOnly,
		Status:        status,
		Detail:        attention.Detail(groups),
		Items:         items,
		Groups:        groups,
	}, nil
}

// attentionRank is how serious a severity is: a rise is a change.
func attentionSeverityRank(severity string) int {
	switch severity {
	case "critical":
		return 2
	case "warn":
		return 1
	}
	return 0
}

// attentionFleetDiff is what changed since the last run, the next state and the
// items gone once. An item gone once is kept without a word (a source that
// failed this time looks the same as a fix); gone a second time, it is
// resolved. An item under a blind prefix (its check did not answer) is
// unseen, not gone. A severity that rose is a change too, raised.
func attentionFleetDiff(previous, pending, current map[string]AttentionItem, blind []string, at int64) ([]attentionEvent, map[string]AttentionItem, map[string]AttentionItem) {
	event := func(kind, id string, it AttentionItem) attentionEvent {
		return attentionEvent{At: at, Kind: kind, ID: id, Severity: it.Severity, Title: it.Title}
	}
	changes := []attentionEvent{}
	state := map[string]AttentionItem{}
	goneOnce := map[string]AttentionItem{}
	for _, id := range attentionSortedKeys(current) {
		it := current[id]
		before, ok := previous[id]
		if !ok {
			changes = append(changes, event("new", id, it))
			since := at
			it.Since, it.Pushed = &since, nil
		} else {
			if attentionSeverityRank(it.Severity) > attentionSeverityRank(before.Severity) {
				changes = append(changes, event("raised", id, it))
			}
			since := at
			if before.Since != nil {
				since = *before.Since
			}
			it.Since, it.Pushed = &since, before.Pushed
		}
		state[id] = it
	}
	for _, id := range attentionSortedKeys(previous) {
		it := previous[id]
		if _, ok := current[id]; ok {
			continue
		}
		_, wasPending := pending[id]
		if attentionBlind(id, blind) {
			if it.Unchecked == nil {
				unchecked := at
				it.Unchecked = &unchecked
			}
			state[id] = it
			if wasPending {
				goneOnce[id] = it
			}
			continue
		}
		if wasPending {
			changes = append(changes, event("resolved", id, it))
		} else {
			state[id] = it
			goneOnce[id] = it
		}
	}
	return changes, state, goneOnce
}

// attentionSayUnchecked puts in an item's title since when its check has
// not answered, so a finding kept as last seen never reads as fresh.
func attentionSayUnchecked(it AttentionItem) AttentionItem {
	if it.Unchecked != nil {
		it.Title += " (as last seen; not checked since " + attentionUTCDate(*it.Unchecked) + ")"
	}
	return it
}

// attentionKnownDevices are the names of every machine the fleet's list
// holds (its devices and attention.toml's servers); nil when it cannot be
// read. A variable for tests.
var attentionKnownDevices = func(config string) map[string]bool {
	inv, err := goFleetList(config)
	if err != nil || len(inv.Machines) == 0 {
		return nil
	}
	known := map[string]bool{}
	for _, m := range inv.Machines {
		known[m.ID] = true
	}
	return known
}

// attentionForgotten says whether an item is about a device the fleet no
// longer has (renamed or forgotten): an item of a kind that is per device
// (its command takes the device) whose device is not in known.
func attentionForgotten(it AttentionItem, known map[string]bool) bool {
	if len(known) == 0 {
		return false
	}
	if !strings.Contains(attention.DeviceCommand(it), "{d}") {
		return false
	}
	device := attention.Device(it)
	return device != "" && !known[device]
}

// attentionBlind says whether an id is under a blind prefix.
func attentionBlind(id string, blind []string) bool {
	for _, prefix := range blind {
		if strings.HasPrefix(id, prefix) {
			return true
		}
	}
	return false
}

// attentionBlindPrefixes are the item prefixes whose check did not answer
// in this run: a source that failed, or one lookup of a source that
// answered for the rest (an item SOURCE:SUBJECT:lookup).
func attentionBlindPrefixes(sources []AttentionSource, current map[string]AttentionItem) []string {
	blind := []string{}
	for _, s := range sources {
		if s.Status != "error" {
			continue
		}
		switch {
		case s.Name == "advisories":
			blind = append(blind, "cve:")
		case s.Name == "backup readability":
			blind = append(blind, "backups:verify:")
		case s.Name == "organization policies":
			blind = append(blind, "org:")
		case s.Name == "guard":
			blind = append(blind, "guard:", "hygiene:")
		case strings.HasPrefix(s.Name, "server "):
			blind = append(blind, "server:"+strings.TrimPrefix(s.Name, "server ")+":")
		case strings.HasPrefix(s.Name, "deploy "):
			blind = append(blind, "deploy:"+strings.TrimPrefix(s.Name, "deploy ")+":")
		case strings.HasPrefix(s.Name, "route "):
			blind = append(blind, "route:"+strings.TrimPrefix(s.Name, "route ")+":")
		default:
			blind = append(blind, s.Name+":")
		}
	}
	for _, id := range attentionSortedKeys(current) {
		if prefix, ok := strings.CutSuffix(id, ":lookup"); ok {
			blind = append(blind, prefix+":")
		}
	}
	return blind
}

// attentionSourceItems are the sources that failed in this run and the one
// before, as items.
func attentionSourceItems(failedNow []AttentionSource, failedBefore []string) []AttentionItem {
	var items []AttentionItem
	for _, s := range failedNow {
		if slices.Contains(failedBefore, s.Name) {
			items = append(items, attentionItem("attention", s.Name, "source-failed", "warn",
				fmt.Sprintf("Attention could not read %s twice in a row", s.Name), s.Detail,
				"lmice attention --format json shows the source's error; what it reads stays unwatched until it works"))
		}
	}
	return items
}

// attentionNewRepairs is the repairs lmice made by itself that this run
// sees for the first time, in the order of the changes.
func attentionNewRepairs(changes []attentionEvent, current map[string]AttentionItem) []AttentionItem {
	var repairs []AttentionItem
	for _, c := range changes {
		if it, ok := current[c.ID]; ok && c.Kind == "new" && it.Repair {
			repairs = append(repairs, it)
		}
	}
	return repairs
}

// attentionRecordRepairs writes each repair lmice made by itself, seen for
// the first time, into this machine's change log: the device it was made
// on as the target, by lmice on its own (via automatic), down when the
// repair did not bring the device back.
func attentionRecordRepairs(path string, repairs []AttentionItem, now time.Time) {
	for _, it := range repairs {
		device, _, _ := strings.Cut(it.Subject, "/")
		var failure error
		if it.Severity != "info" {
			failure = errors.New(it.Title)
		}
		details := map[string]string{"command": "lmice-netreset (lmice power recover, adapter part)", "via": "automatic", "user": "root", "device": device, "change": it.Title + ": " + it.Detail}
		if err := changes.AppendRecord(path, "power.recover.adapter-reset", device, details, failure, now); err != nil {
			fmt.Fprintln(os.Stderr, "warning: an automatic repair was not written to the change log:", err)
		}
	}
}

// attentionPush is one ntfy push, of imminent danger only; a failed push is
// not an error (the item stays listed). A variable: a test never reaches a
// phone.
var attentionPush = func(url, title, body, priority, tags string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "curl", "-fsS", "--max-time", "10",
		"-H", "Title: "+title, "-H", "Priority: "+priority, "-H", "Tags: "+tags,
		"-d", body, url)
	cmd.Stdout, cmd.Stderr = &limitedBuffer{limit: 64 << 10}, &limitedBuffer{limit: 64 << 10}
	_ = cmd.Run()
}

// attentionEmergencyCleans: a Linux disk found critical gets an emergency
// clean on its own (lmice clean --emergency --auto clears rebuildable build
// output there), and the item then says what was freed and what is left;
// run is the clean for a device, answering with that one line.
func attentionEmergencyCleans(items []AttentionItem, run func(device string) (string, error)) {
	for i := range items {
		it := &items[i]
		if it.Severity != "critical" || it.Action == nil || it.Action.Kind != "clean-emergency" {
			continue
		}
		summary, err := run(it.Action.Device)
		switch {
		case err != nil:
			it.Detail = fmt.Sprintf("%s; the emergency clean could not run: %v", it.Detail, err)
		case summary != "":
			it.Detail = fmt.Sprintf("%s; %s", it.Detail, summary)
		}
	}
}

// attentionEmergencyClean is lmice-go clean --emergency --auto --device D
// --yes -o json, its summary.
func attentionEmergencyClean(device string) (string, error) {
	limit := min(attentionEmergencyLimit, attentionRunLeft())
	if limit < time.Minute {
		return "", errors.New("not run: the time for this run ran out")
	}
	defer attentionStart("emergency-clean")()
	var report struct {
		Emergency *struct {
			Summary string `json:"summary"`
		} `json:"emergency"`
	}
	if err := attentionGoJSON([]string{"clean", "--emergency", "--auto", "--device", device, "--yes", "--format", "json"}, limit, &report); err != nil {
		return "", err
	}
	if report.Emergency == nil {
		return "", nil
	}
	return report.Emergency.Summary, nil
}

// attentionFinishRolls finishes the approved rolls that missed a device
// once it is reachable again (lmice-go tools roll --pending --yes, under
// the roll's own approval, rollspending.go): only when a pending device is
// reachable by the fleet's own check, so with none pending it reads one
// small file and contacts nothing. What it did is in the change log; a
// device it could not finish stays pending, and health's tools-behind
// says so.
func attentionFinishRolls(config string) {
	if !attentionRollsDue(config) {
		return
	}
	limit := min(attentionRollLimit, attentionRunLeft())
	if limit < time.Minute {
		return
	}
	defer attentionStart("rolls-pending")()
	args := []string{"tools", "roll", "--pending", "--yes", "--format", "json"}
	if config != "" {
		args = append(args, "--config", config)
	}
	var report PendingReport
	if err := attentionGoJSON(args, limit, &report); err != nil {
		fmt.Fprintln(os.Stderr, "the pending rolls were not finished:", err)
	}
}

// attentionRollsDue is rollsPendingDue (a variable: a test reads no fleet).
var attentionRollsDue = rollsPendingDue

// attentionNotify is `lmice attention notify`: record what appeared and
// resolved since the last run, and push what is imminent danger (one
// notice per run, internal/attention/danger.go) to the ntfy topic; a resolution is
// not pushed. One run at a time; a
// lock older than the run's time is left over from a crash and taken over.
func attentionNotify(config string) (AttentionReport, error) {
	lock := attentionHome(attentionLockFile)
	if err := os.MkdirAll(filepath.Dir(lock), 0o755); err != nil {
		return AttentionReport{}, err
	}
	if info, err := os.Stat(lock); err == nil && time.Since(info.ModTime()) > attentionRunLimit {
		_ = os.Remove(lock)
	}
	f, err := os.OpenFile(lock, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return AttentionReport{}, errAttentionBusy
	}
	f.Close()
	defer os.Remove(lock)
	return attentionNotifyLocked(config)
}

// errAttentionBusy: another run holds Attention's lock.
var errAttentionBusy = errors.New("another `lmice attention notify` is running")

// attentionWaitEvery is how often notify --wait looks whether the run going
// on has ended (a variable for tests).
var attentionWaitEvery = 2 * time.Second

// attentionWaitForRun waits until no run holds Attention's lock, or the
// lock is older than a run's time (a run that died).
func attentionWaitForRun() {
	lock := attentionHome(attentionLockFile)
	for {
		info, err := os.Stat(lock)
		if err != nil || time.Since(info.ModTime()) > attentionRunLimit {
			return
		}
		time.Sleep(attentionWaitEvery)
	}
}

// attentionFresh is set for the scheduled run: every device is asked again
// instead of reusing kept answers for slow reads (attentionAskedEvery).
var attentionFresh bool

func attentionNotifyLocked(config string) (AttentionReport, error) {
	attentionFresh = true
	defer func() { attentionFresh = false }()
	watchTheRun()
	report, err := attentionGather(config, false)
	if err != nil {
		return report, err
	}
	attentionEmergencyCleans(report.Items, attentionEmergencyClean)
	attentionFinishRolls(config)
	// This is the scheduled run and it works: the item about the last
	// failure is failed's to push, not a change.
	kept := report.Items[:0]
	for _, it := range report.Items {
		if !strings.HasSuffix(it.ID, ":run-failed") {
			kept = append(kept, it)
		}
	}
	report.Items = kept
	report.Groups = attention.Groups(report.Items)
	// A source that could not be read twice in a row is an item of its own.
	failedPath := attentionHome(attentionFailedSources)
	var failedBefore []string
	if raw, err := os.ReadFile(failedPath); err == nil {
		_ = json.Unmarshal(raw, &failedBefore)
	}
	var failedNow []AttentionSource
	failedNames := []string{}
	for _, s := range report.Sources {
		if s.Status == "error" {
			failedNow = append(failedNow, s)
			failedNames = append(failedNames, s.Name)
		}
	}
	report.Items = append(report.Items, attentionSourceItems(failedNow, failedBefore)...)
	previous, _ := attentionReadState(attentionReadEvents())
	pending, err := attentionReadItems(attentionHome(attentionPendingFile))
	if err != nil {
		pending = map[string]AttentionItem{}
	}
	current := map[string]AttentionItem{}
	for _, it := range report.Items {
		current[it.ID] = it
	}
	blind := attentionBlindPrefixes(report.Sources, current)
	at := time.Now().Unix()
	events, next, nextPending := attentionFleetDiff(previous, pending, current, blind, at)
	// A device no longer in the fleet's list keeps none of the findings
	// this run did not see (one renamed by lmice fleet rename has them
	// moved first); what a check reports now stays.
	if known := attentionKnownDevices(config); known != nil {
		for _, m := range []map[string]AttentionItem{next, nextPending} {
			for id, it := range m {
				if _, now := current[id]; !now && attentionForgotten(it, known) {
					delete(m, id)
				}
			}
		}
	}
	// This run's items as the state keeps them.
	seen := map[string]AttentionItem{}
	for id := range current {
		if it, ok := next[id]; ok {
			seen[id] = it
		}
	}
	for i := range report.Items {
		report.Items[i].Since = nil
		if it, ok := seen[report.Items[i].ID]; ok {
			report.Items[i].Since = it.Since
		}
	}
	var found []attention.Notice
	if report.Notify != "" {
		var pushed []string
		servers := attentionServers(config)
		found, pushed = attention.Notices(events, seen, previous, at, func(it AttentionItem) bool { return attention.Danger(it, servers) })
		for _, id := range pushed {
			if it, ok := next[id]; ok {
				now := at
				it.Pushed = &now
				next[id] = it
			}
		}
	}
	statePath := attentionHome(attentionFleetState)
	if err := os.MkdirAll(filepath.Dir(statePath), 0o755); err != nil {
		return report, err
	}
	for path, value := range map[string]any{statePath: next, attentionHome(attentionPendingFile): nextPending, failedPath: failedNames} {
		raw, err := json.Marshal(value)
		if err == nil {
			err = os.WriteFile(path, raw, 0o644)
		}
		if err != nil {
			return report, err
		}
	}
	if len(events) > 0 {
		// Appended, never trimmed: it is the logbook.
		var text strings.Builder
		for _, e := range events {
			if raw, err := json.Marshal(e); err == nil {
				text.Write(raw)
				text.WriteByte('\n')
			}
		}
		f, err := os.OpenFile(attentionHome(attentionLogFile), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return report, err
		}
		_, err = f.WriteString(text.String())
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return report, err
		}
	}
	attentionRecordRepairs(changes.Path(), attentionNewRepairs(events, current), time.Now())
	for _, n := range found {
		attentionPush(report.Notify, n.Title, strings.TrimSpace(n.Body), n.Priority, n.Tags)
	}
	report.Changes = events
	report.Recent = attentionRecent(attentionReadEvents())
	return report, nil
}

// watchTheRun: under systemd only (the scheduled run), a minute before the
// run's time is up, the checks still running are written down, for failed
// to name.
func watchTheRun() {
	if os.Getenv("INVOCATION_ID") == "" {
		return
	}
	path := attentionHome(attentionStillRunning)
	_ = os.Remove(path)
	go func() {
		time.Sleep(attentionRunLimit - time.Minute)
		attentionRunning.Lock()
		names := make([]string, 0, len(attentionRunning.names))
		for name := range attentionRunning.names {
			names = append(names, name)
		}
		attentionRunning.Unlock()
		if len(names) == 0 {
			return
		}
		sort.Strings(names)
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		_ = os.WriteFile(path, []byte(strings.Join(names, ", ")+"\n"), 0o644)
	}()
}

// attentionStillRunningNames are the checks the last scheduled run left
// unfinished, when it was stopped within the last half hour.
func attentionStillRunningNames() string {
	path := attentionHome(attentionStillRunning)
	info, err := os.Stat(path)
	if err != nil || time.Since(info.ModTime()) >= 30*time.Minute {
		return ""
	}
	raw, _ := os.ReadFile(path)
	return strings.TrimSpace(string(raw))
}

// attentionFailedRun is `lmice attention failed`: the scheduled run failed
// or hit its time limit (systemd's OnFailure runs this). It says so in the
// unit's journal and pushes nothing: a failed run is no danger, and the
// next run lists it (attention:DEVICE:run-failed).
func attentionFailedRun() (string, error) {
	device := platform.DeviceName("")
	result := attentionLastRun()
	if result == "" {
		result = "an unknown result"
	}
	if names := attentionStillRunningNames(); names != "" {
		result += "; still running when it was stopped: " + names
	}
	return fmt.Sprintf("attention failed on %s (%s); listed by lmice attention, not pushed (no danger); why: lmice services logs %s --device %s", device, result, attentionTimer, device), nil
}

// attentionFindLmice finds the device's own lmice in a script, as the
// units name it: ~/.local/bin/lmice where LinuxMice installed it, else
// the one on PATH or the package's.
const attentionFindLmice = `lmice=
for l in "$HOME/.local/bin/lmice" "$(command -v lmice 2>/dev/null)" /opt/homebrew/bin/lmice /usr/local/bin/lmice; do
  if [ -n "$l" ] && [ -x "$l" ]; then lmice=$l; break; fi
done`

// attentionUnit is shell that writes a systemd user unit to file (a shell
// word), with @LMICE@ in body standing for the device's own lmice by a path
// that outlives an update.
func attentionUnit(file, body string) string {
	parts := strings.Split(body, "@LMICE@")
	for i, p := range parts {
		parts[i] = shellQuote(p)
	}
	return fmt.Sprintf("%s\ncase $lmice in \"\" | \"$HOME/.local/bin/lmice\") unit_lmice=%%h/.local/bin/lmice ;; *) unit_lmice=$lmice ;; esac\nprintf '%%s' %s > %s\n",
		attentionFindLmice, strings.Join(parts, ` "$unit_lmice" `), file)
}

// attentionOnScript is the script lmice attention schedule on runs: the
// units, the timer started again, and the account's own linger.
func attentionOnScript() string {
	notify := attentionUnit(`"$d/`+attentionTimer+`.service"`, fmt.Sprintf("[Unit]\nDescription=LinuxMice: record what needs attention and notify (lmice attention notify)\nOnFailure=%s-failed.service\n\n[Service]\nType=oneshot\nNice=10\nCPUWeight=20\nIOSchedulingClass=idle\nEnvironment=PATH=%%h/.local/bin:/usr/local/bin:/usr/bin:/bin\nExecStart=@LMICE@ attention notify --yes\nTimeoutStartSec=%dmin\n", attentionTimer, int(attentionRunLimit/time.Minute)))
	failed := attentionUnit(`"$d/`+attentionTimer+`-failed.service"`, "[Unit]\nDescription=LinuxMice: push that Attention's scheduled run failed (lmice attention failed)\n\n[Service]\nType=oneshot\nEnvironment=PATH=%h/.local/bin:/usr/local/bin:/usr/bin:/bin\nExecStart=@LMICE@ attention failed\nTimeoutStartSec=2min\n")
	return `set -eu
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
d="$HOME/.config/systemd/user"; mkdir -p "$d"
` + notify + failed + `cat > "$d/` + attentionTimer + `.timer" <<'EOF'
[Unit]
Description=LinuxMice: check what needs attention every 30 minutes

[Timer]
OnBootSec=5m
OnActiveSec=5m
OnUnitActiveSec=30m
Persistent=true

[Install]
WantedBy=timers.target
EOF
# OnActiveSec and the restart: OnBootSec is past when the user manager
# starts after boot, and OnUnitActiveSec counts from a run in this manager
# only, so the timer had no next run.
systemctl --user daemon-reload
systemctl --user enable ` + attentionTimer + `.timer >/dev/null 2>&1
systemctl --user restart ` + attentionTimer + `.timer
echo "attention is checked every 30 minutes on $(hostname)"
# A user timer stops at the last logout unless the account lingers; one's
# own linger needs no root (logind's set-self-linger).
if command -v loginctl >/dev/null 2>&1 && [ "$(loginctl show-user "$(id -un)" -p Linger --value 2>/dev/null)" = no ]; then
  if loginctl enable-linger >/dev/null 2>&1; then
echo "linger on for $(id -un) (loginctl enable-linger): the checks run while nobody is logged in"
  else
echo "linger is off and loginctl enable-linger was refused, so the checks stop at the last logout: sudo loginctl enable-linger $(id -un)"
  fi
fi
`
}

// attentionSchedule is lmice attention schedule on|off: run notify every
// 30 minutes, or stop it.
func attentionSchedule(on bool) (string, error) {
	script := `export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"; systemctl --user disable --now ` + attentionTimer + `.timer >/dev/null 2>&1 || true; echo 'attention checks are off'`
	if on {
		script = attentionOnScript()
	}
	cmd := exec.Command("sh", "-c", script)
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return "", fmt.Errorf("run systemctl: %w", err)
		}
		return "", errors.New(strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(stdout.String()), nil
}

// attentionFleetText is lmice attention's list: one line per entry
// (critical, then the steps only the person can take, then the rest).
func attentionFleetText(r AttentionReport) string {
	lines := []string{"Nothing needs you."}
	if len(r.Items) > 0 {
		lines[0] = "Needs you: " + r.Detail
	}
	saidYours := false
	for _, g := range r.Groups {
		if g.Reminder && !saidYours {
			lines = append(lines, "  For you to do (stays until done, never sent to the phone):")
			saidYours = true
		}
		lines = append(lines, attentionGroupLines(g, r.GeneratedAt, true)...)
	}
	var failed []string
	for _, s := range r.Sources {
		if s.Status != "ok" {
			failed = append(failed, fmt.Sprintf("%s (%s)", s.Name, s.Detail))
		}
	}
	if len(failed) > 0 {
		lines = append(lines, "  could not check: "+strings.Join(failed, "; "))
	}
	for _, c := range r.Changes {
		lines = append(lines, fmt.Sprintf("  %s: %s", c.Kind, c.Title))
	}
	heldNames := make([]string, 0, len(r.Held))
	for name := range r.Held {
		heldNames = append(heldNames, name)
	}
	sort.Strings(heldNames)
	for _, name := range heldNames {
		lines = append(lines, "  held: "+r.Held[name])
	}
	if !r.Scheduled {
		lines = append(lines, "  (not checked automatically; lmice attention schedule on)")
	}
	return strings.Join(lines, "\n")
}

// attentionGroupLines is one entry: its mark and title with its age, its
// detail (a group's members one per line) when full, and its fix.
func attentionGroupLines(g attentionGroup, at int64, full bool) []string {
	mark := "- "
	switch {
	case g.Reminder:
		mark = "[]"
	case g.Severity == "critical":
		mark = "!!"
	case g.Severity == "warn":
		mark = "! "
	}
	lines := []string{fmt.Sprintf("  %s %s%s", mark, g.Title, attentionOpenSince(g.Since, g.Off, at))}
	switch {
	case full && len(g.Members) > 1:
		for _, line := range strings.Split(g.Detail, "\n") {
			lines = append(lines, "       - "+line)
		}
	case full && g.Detail != "":
		lines = append(lines, "       "+g.Detail)
	}
	if g.Fix != "" {
		label := "fix"
		if g.Reminder {
			label = "where"
		}
		lines = append(lines, fmt.Sprintf("       %s: %s", label, g.Fix))
	}
	return lines
}

// attentionOpenSince is " (open 3 days)" for an item the regular run has
// seen, and whether its device is off ("device off since 2026-11-15").
func attentionOpenSince(since, off *int64, at int64) string {
	var parts []string
	if since != nil {
		parts = append(parts, "open "+attention.OpenFor(*since, at))
	}
	if off != nil {
		parts = append(parts, "device off since "+attentionUTCDate(*off))
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, "; ") + ")"
}

func attentionUTCDate(at int64) string { return time.Unix(at, 0).UTC().Format("2006-01-02") }

// attentionLastText is lmice attention last: when the run was, then its
// items as lmice attention lists them. With --critical and none while the
// run is recent: nothing.
func attentionLastText(r AttentionLast) string {
	if r.RunAt == 0 {
		return fmt.Sprintf("No regular run of Attention is recorded on %s: lmice attention checks everything now; lmice attention schedule on runs it every 30 minutes (on the device that watches the fleet).", r.Device)
	}
	if r.CriticalOnly && len(r.Items) == 0 && !r.Stale {
		return ""
	}
	at := r.GeneratedAt
	day := attentionUTCDate(r.RunAt)
	when := fmt.Sprintf("%02d:%02d UTC", r.RunAt%86400/3600, r.RunAt%3600/60)
	if day != attentionUTCDate(at) {
		when = day + " " + when
	}
	what := r.Detail
	switch {
	case r.CriticalOnly && len(r.Items) == 0:
		what = "nothing critical"
	case r.CriticalOnly && len(r.Items) == 1:
		what = "1 critical item"
	case r.CriticalOnly:
		what = fmt.Sprintf("%d critical items", len(r.Items))
	case len(r.Items) == 0:
		what = "nothing needs you"
	}
	lines := []string{fmt.Sprintf("Attention's last run on %s, %s (%s ago): %s", r.Device, when, attention.OpenFor(r.RunAt, at), what)}
	if r.Stale {
		lines = append(lines, "  That run is older than 2 hours, so this may be out of date: lmice attention checks everything now; lmice attention schedule on runs it every 30 minutes.")
	}
	for _, g := range r.Groups {
		lines = append(lines, attentionGroupLines(g, at, false)...)
	}
	return strings.Join(lines, "\n")
}

// attentionNotifyText is lmice attention notify's journal line: the count,
// then only what changed and any check that failed.
func attentionNotifyText(r AttentionReport) string {
	count := func(kind string) int {
		n := 0
		for _, c := range r.Changes {
			if c.Kind == kind {
				n++
			}
		}
		return n
	}
	lines := []string{fmt.Sprintf("%d item(s): %s; %d new, %d raised, %d resolved", len(r.Items), r.Detail, count("new"), count("raised"), count("resolved"))}
	for _, c := range r.Changes {
		lines = append(lines, fmt.Sprintf("  %s: %s", c.Kind, c.Title))
	}
	for _, s := range r.Sources {
		if s.Status != "ok" {
			lines = append(lines, fmt.Sprintf("  could not check %s: %s", s.Name, s.Detail))
		}
	}
	return strings.Join(lines, "\n")
}
