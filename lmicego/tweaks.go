package main

// lmice tweaks (ADR 0112): every change from a stock install on a machine,
// grouped into named tweaks with what they do and why, and the changes no
// tweak explains yet. The machine is read with describe's probe (one SSH
// call, read-only); the tweaks come from tweaks/NAME.toml in the fleet
// folder, in git with the fleet file, which says what a rebuild puts back.

import (
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Change is one thing that differs from a stock install, as the probe saw it.
type Change struct {
	Kind   string `json:"kind"`
	Item   string `json:"item"`
	Detail string `json:"detail,omitempty"`
	// Owner is the project (ADR 0105) or "tweak NAME" that explains it.
	Owner string `json:"owner,omitempty"`
	// Group, for a change nobody explained: the name it shares with other
	// such changes (an integration's name: its units, programs and /opt
	// folders), else its folder. It says what belongs together, never why.
	Group string `json:"group,omitempty"`
	// ActsOn: what the unit, or the script, restarts, stops, starts or
	// takes down (actors.sh): a unit that changes other units outranks a
	// config file.
	ActsOn []string `json:"acts_on,omitempty"`
	// path is the file a rebuild would have to put back (empty for a
	// folder, a package, a removed file or a shell name).
	path string
	// windows: read on Windows (tweaks-windows.ps1), matched by a tweak's
	// windows items; its Group comes from the reader.
	windows bool
	// org: a policy on a PC an organization manages that no provider
	// claims (windowstweaks.go): the organization's when no tweak names it.
	org bool
}

// Item is one thing a tweak names, and whether the machine still has it.
type Item struct {
	Kind    string `json:"kind"`
	Item    string `json:"item"`
	Present bool   `json:"present"`
	// Checked is false when the machine could not tell (an item lmice will
	// not put in a probe, or a root-only folder without passwordless sudo).
	Checked bool `json:"checked"`
	// File: a path that is a plain file (only those go back by a rebuild's
	// files list; folders are data, kept by the backup).
	File bool `json:"file,omitempty"`
	// Skipped: a path on a network file system (nfs, cifs, sshfs, 9p ...),
	// never looked at, since that would reach the host that serves it.
	Skipped bool `json:"skipped,omitempty"`
	// Hint: what is wrong with the item as recorded, and its fix (a path
	// Git Bash rewrote before it was noted).
	Hint string `json:"hint,omitempty"`
}

// TweakState is a tweak as found on its machine.
type TweakState struct {
	Tweak
	Items   []Item `json:"items"`
	Missing int    `json:"missing"`
	Covers  int    `json:"covers"`
	// NotKept are its files (named, not patterns) the fleet file's files
	// list does not hold: a rebuild would come back without them.
	NotKept []string `json:"not_kept_on_rebuild"`
	// ActsOn: what its units and scripts act on.
	ActsOn []string `json:"acts_on,omitempty"`
}

// MachineTweaks is one machine's tweaks and what nobody explained.
type MachineTweaks struct {
	Machine     string       `json:"machine"`
	State       string       `json:"state"`
	Error       string       `json:"error,omitempty"`
	File        string       `json:"file"`
	Tweaks      []TweakState `json:"tweaks"`
	Unexplained []Change     `json:"unexplained"`
	// Owned counts changes a project explains (linuxmice, webapps ...).
	Owned map[string]int `json:"owned,omitempty"`
	// Packages counts the packages asked for by name: software, kept by
	// `lmice setup`, not tweaks.
	Packages int `json:"packages_asked_for"`
	// Actors are the units a person added that act on others, with how
	// often the journal shows them acting in the last RestartDays days.
	Actors      []Actor `json:"actors,omitempty"`
	RestartDays int     `json:"restart_days,omitempty"`
	// Windows: a Windows PC, or the Windows side of a WSL device (Machine
	// is then DEVICE/windows); Packages counts its programs.
	Windows bool `json:"windows,omitempty"`
	// Intune: an Intune enrollment is there; IntuneAreas are the areas its
	// settings are in, with how many (they are Intune's, in Owned).
	Intune      bool     `json:"intune_enrolled,omitempty"`
	IntuneAreas []string `json:"intune_areas,omitempty"`
	// InstalledCopies: files an installer (an integration) put on the
	// machine from a copy kept there, each compared with that copy (copies.go);
	// CopiesUnchecked says why an installer's could not all be compared.
	InstalledCopies []InstalledCopy `json:"installed_copies,omitempty"`
	CopiesUnchecked []string        `json:"installed_copies_unchecked,omitempty"`
}

// Actor is a unit a person added that acts on others: a timer's service or
// any other unit whose commands restart, stop or start units, take the
// network down, reboot, restart containers or kill processes.
type Actor struct {
	Unit  string `json:"unit"`
	Scope string `json:"scope"`
	// Timer: the timer, path or socket that starts it, if one does.
	Timer  string   `json:"timer,omitempty"`
	ActsOn []string `json:"acts_on"`
	Says   string   `json:"says"`
	// Scripts: the files its acts were found in ("unit": its own Exec line).
	Scripts []string `json:"scripts"`
	// Acted: the times the journal shows it acting in the window (a minute
	// apart), -1 when the journal could not be read.
	Acted int    `json:"acted"`
	Last  string `json:"last_acted,omitempty"`
	// Explained: a tweak or a project covers it.
	Explained bool   `json:"explained"`
	Owner     string `json:"owner,omitempty"`
	Title     string `json:"title"`
	Detail    string `json:"detail"`
	Fix       string `json:"fix"`
	// reach orders the actors (actorsFirst).
	reach int
}

// TweaksReport is `lmice tweaks` for one machine or the fleet.
type TweaksReport struct {
	Schema   string          `json:"schema_version"`
	Machines []MachineTweaks `json:"machines"`
}

// cmdTweaks is `lmice tweaks` in the command table (main.go): its help and how it runs.
var cmdTweaks = Command{
	Name:       "tweaks",
	About:      "Every change from a stock install on a machine, grouped into named tweaks with what each does and why, which of their parts are still there, and the changes nobody explained yet, the units that act on others (restart units, take the network down) first with how often they did; each file an installer (an integration whose component answers services.plan) put there compared with the copy it installs from, a difference a warning with both ways back; a Windows PC, and the Windows a WSL device runs on, too: Intune's settings shown as Intune's, a person's services, tasks, startup entries, policies and switches; a path on a network file system (NFS, SMB, sshfs, 9p, WebDAV) is skipped, never looked at, and said so; `note` records one",
	Example:    "lmice tweaks --device D; lmice tweaks --fleet; lmice tweaks note NAME --device D --what TEXT --why TEXT --path P; lmice tweaks note NAME --device D --what TEXT --windows 'task:\\FOLDER\\NAME'; lmice tweaks note NAME --device D --drop-path P -n (a path retired: a dated comment in the record)",
	Changes:    true,
	Data:       dataMachine,
	words:      true,
	run:        runTweaks,
	Systems:    []string{"windows", "mac"},
	Controller: true,
}

func runTweaks(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 0 && opts.Rest[0] == "note" {
		return noteTweak(opts, opts.Rest[1:], out)
	}
	if len(opts.Rest) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice tweaks: unexpected %q (lmice tweaks [-d D | --fleet]; lmice tweaks note NAME -d D --what ... --why ... --path P)", opts.Rest[0]))
	}
	this, machines, err := loadMachines()
	if err != nil {
		return err
	}
	fleetFile, err := fleetFilePath()
	if err != nil {
		if !platform.GoOnly() && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		// A machine with no fleet folder yet (a fresh install), or a PC
		// that only reaches a fleet, such as a work laptop: its changes
		// are read all the same, each one
		// unexplained; noting one needs the folder, and lmice tweaks note
		// says so.
		fleetFile = ""
	}
	var targets []Machine
	switch {
	case opts.Fleet:
		targets = machines
	case len(opts.Devices) > 0:
		for _, name := range opts.Devices {
			m, err := findMachine(machines, name)
			if err != nil {
				return err
			}
			targets = append(targets, m)
		}
	default:
		m, err := findMachine(machines, this)
		if err != nil {
			return err
		}
		targets = []Machine{m}
	}
	kept := keptFiles()
	sides := make([][]MachineTweaks, len(targets))
	var wg sync.WaitGroup
	for i, m := range targets {
		wg.Add(1)
		go func(i int, m Machine) {
			defer wg.Done()
			sides[i] = machineTweaks(m, this, fleetFile, kept[m.ID])
		}(i, m)
	}
	wg.Wait()
	report := TweaksReport{Schema: "linuxmice.tweaks.v1", Machines: []MachineTweaks{}}
	for _, s := range sides {
		report.Machines = append(report.Machines, s...)
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err = io.WriteString(out, textTweaks(report))
	return err
}

// fleetFilePath is the fleet file (its folder holds devices/NAME/ and
// tweaks/): the one NAME.toml in the fleet folder, a controller PC's
// checkout of it where lmice is its Go part alone (native.go). A fresh
// install has no fleet folder yet: the error says how to make one.
func fleetFilePath() (string, error) {
	if platform.GoOnly() {
		return nativeFleetFile()
	}
	return folderFleetFile()
}

// keptFiles is each device's files list in the fleet file: what a rebuild
// puts back.
func keptFiles() map[string][]string {
	out := map[string][]string{}
	l, err := loadFleetFile()
	if err != nil {
		return out
	}
	for _, d := range l.File.Device {
		out[d.Name] = d.Files
	}
	return out
}

// machineTweaks reads one machine: a Windows PC is its Windows; a WSL
// device is its Linux and, after it, the Windows it runs on (DEVICE/windows).
func machineTweaks(m Machine, this, fleetFile string, kept []string) []MachineTweaks {
	file := ""
	var tweaks []Tweak
	if fleetFile != "" {
		file = tweaksPath(fleetFile, m.ID)
	}
	mt := MachineTweaks{Machine: m.ID, State: "ok", File: file, Tweaks: []TweakState{}, Unexplained: []Change{}}
	if fleetFile != "" {
		var err error
		if tweaks, err = loadTweaks(fleetFile, m.ID); err != nil {
			mt.State, mt.Error = "error", err.Error()
			return []MachineTweaks{mt}
		}
	}
	if m.Windows {
		// Its tweaks' Windows paths are looked for first, then the reader.
		raw, err := wholeAnswer(m, this, "", windowsPathsScript(tweaks)+tweaksWindowsProbe, 90*time.Second)
		if err != nil {
			mt.State, mt.Error, mt.Windows = "offline", err.Error(), true
			return []MachineTweaks{mt}
		}
		w := parseWindowsTweaks(raw)
		if w.Paths == nil {
			w.Paths = map[string]bool{}
		}
		return []MachineTweaks{windowsSide(m.ID, file, tweaks, w)}
	}
	_, days := restartSettings()
	linuxTweaks := linuxTweaksOf(tweaks)
	var raw string
	var err error
	if m.ID != this && readerSite(m) {
		// A site read as lmice-reader runs its own script; the tweaks'
		// items go as data (sitereader.go).
		raw, err = readerTweaks(m, this, days, linuxTweaks)
	} else {
		raw, err = tweaksProbe(m, this, days, linuxTweaks)
	}
	if err != nil && raw == "" {
		mt.State, mt.Error = "offline", err.Error()
		return []MachineTweaks{mt}
	}
	raw, winRaw, wsl := splitWindows(raw)
	out := []MachineTweaks{linuxTweaksFrom(mt, m, raw, linuxTweaks, kept, days)}
	if wsl {
		out = append(out, windowsSide(m.ID+"/windows", file, windowsTweaksOf(tweaks), parseWindowsTweaks(winRaw)))
	}
	return out
}

// tweaksProbe reads a Linux (or Mac) machine for tweaks: describe's probe
// with the restarts, then whether the tweaks' items are there, the
// installed copies and on WSL its Windows. The two halves need nothing of
// each other (the second asks sudo itself when describe has not), so they
// run at once, and their answers are joined in that order, as one script
// printed them.
func tweaksProbe(m Machine, this string, days int, tweaks []Tweak) (string, error) {
	var rest string
	var restErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		rest, restErr = runProbe(m, this, presenceScript(tweaks)+copiesProbe()+tweaksWSLScript(), 90*time.Second)
	}()
	raw, err := runProbe(m, this, describeScript()+restartScript(days), 90*time.Second)
	<-done
	if raw != "" && !strings.HasSuffix(raw, "\n") {
		raw += "\n"
	}
	return raw + rest, errors.Join(err, restErr)
}

// linuxTweaksFrom is a Linux (or Mac) machine's tweaks from its probe.
func linuxTweaksFrom(mt MachineTweaks, m Machine, raw string, tweaks []Tweak, kept []string, days int) MachineTweaks {
	d := parseDescription(raw, m)
	changes, packages := changesOf(d)
	mt.Packages = packages
	actors := actorsFrom(d.Parts["runs"])
	withActs(changes, actors)
	present := presence(raw)
	units := tweakUnitFiles(raw)
	for _, t := range tweaks {
		state := TweakState{Tweak: t}
		for _, item := range itemsOf(t) {
			answer, asked := present[item.Kind+"\t"+item.Item]
			if item.Kind == "shell" {
				answer, asked = haveAnswer{yes: hasShellName(changes, item.Item), checked: true}, true
			}
			if item.Kind == "mac" {
				// A Mac's setting (pmset:disablesleep): there while describe
				// still sees it.
				answer, asked = haveAnswer{yes: hasMacItem(changes, item.Item), checked: true}, true
			}
			item.Present, item.Checked, item.File, item.Skipped = answer.yes, asked && answer.checked, answer.file, answer.skipped
			if item.Checked && !item.Present {
				state.Missing++
			}
			if item.Kind == "path" && item.Present && item.File && !strings.ContainsAny(item.Item, "*!") && !keptBy(kept, item.Item) {
				state.NotKept = append(state.NotKept, item.Item)
			}
			// A unit item's files (a pattern resolved to the units there),
			// though describe dated them with the install.
			if item.Kind == "unit" && item.Present {
				for _, file := range units[item.Item] {
					if rel := homeRelative(file); !keptBy(kept, rel) && !keptBy(kept, file) && !hasPath(state.NotKept, file) {
						state.NotKept = append(state.NotKept, rel)
					}
				}
			}
			state.Items = append(state.Items, item)
		}
		mt.Tweaks = append(mt.Tweaks, state)
	}
	explain(&mt, tweaks, changes, kept)
	mt.InstalledCopies, mt.CopiesUnchecked = installedCopies(m.ID, raw, time.Now())
	mt.RestartDays = days
	mt.Actors = actorsOf(m.ID, changes, actors, judgeRestarts(parseRestartRead(raw, days), actors), days)
	actorsFirst(mt.Unexplained, mt.Actors)
	return mt
}

// actorsFirst puts the groups with a unit that acts on others first: the
// one whose acts reach furthest into the machine first (a unit that
// restarts services and takes the network down before one that stops a
// service for its backup), then the one the journal shows acting most; the
// rest keep their order.
func actorsFirst(changes []Change, actors []Actor) {
	rank := map[string][2]int{}
	for _, c := range changes {
		if len(c.ActsOn) == 0 {
			continue
		}
		r := rank[c.Group]
		r[0] = max(r[0], 1)
		for _, a := range actors {
			if actorIn(a, []Change{c}) {
				r[0], r[1] = max(r[0], a.reach), max(r[1], a.Acted+1)
			}
		}
		rank[c.Group] = r
	}
	sort.SliceStable(changes, func(i, j int) bool {
		a, b := rank[changes[i].Group], rank[changes[j].Group]
		if a[0] != b[0] {
			return a[0] > b[0]
		}
		return a[1] > b[1]
	})
}

// actsReach is how far a unit's acts reach into the machine: the network, a
// reboot or a driver weigh 3, restarting or signalling a named unit 2,
// anything else (a stop or a start, a container, a process, a unit a
// variable names) 1.
func actsReach(acts []Act) int {
	seen, n := map[string]bool{}, 0
	for _, a := range acts {
		if k := a.Verb + " " + a.Target; !seen[k] {
			seen[k] = true
			switch {
			case a.Verb == "network" || a.Verb == "link" || a.Verb == "reboot" || a.Verb == "module":
				n += 3
			case (a.Verb == "restart" || a.Verb == "kill") && a.Target != "?":
				n += 2
			default:
				n++
			}
		}
	}
	return n
}

// withActs gives each change what it acts on: a unit's file or a user unit
// its unit's acts (a timer's, those of what it starts), a script its own.
func withActs(changes []Change, actors actorSet) {
	for i, c := range changes {
		var acts []Act
		dir, base := path.Split(c.Item)
		switch {
		case c.Kind == "unit":
			acts = actors.of("user", c.Item)
		case c.Kind == "file" && dir == "/etc/systemd/system/" && isUnitName(base):
			acts = actors.of("system", base)
		case c.Kind == "file" && strings.HasSuffix(strings.TrimSuffix(dir, "/"), ".d") && path.Dir(strings.TrimSuffix(dir, "/")) == "/etc/systemd/system":
			acts = actors.of("system", strings.TrimSuffix(path.Base(strings.TrimSuffix(dir, "/")), ".d"))
		case c.Kind == "file":
			acts = actors.via(c.Item)
		}
		changes[i].ActsOn = actsOn(acts)
	}
}

// unitChange is the change that is a unit's own file (a user unit, or its
// file or drop-in in /etc/systemd/system).
func unitChange(changes []Change, scope, unit string) *Change {
	for i, c := range changes {
		dir, base := path.Split(c.Item)
		switch {
		case scope == "user" && c.Kind == "unit" && c.Item == unit:
			return &changes[i]
		case scope == "system" && c.Kind == "file" && dir == "/etc/systemd/system/" && base == unit:
			return &changes[i]
		case scope == "system" && c.Kind == "file" && strings.TrimSuffix(dir, "/") == "/etc/systemd/system/"+unit+".d":
			return &changes[i]
		}
	}
	return nil
}

// actorsOf are the machine's actors, each with how often the journal shows
// it acting and whether anything explains it; an unexplained one is a
// warning of its own (Attention).
func actorsOf(machine string, changes []Change, actors actorSet, h restartHistory, days int) []Actor {
	var out []Actor
	for _, k := range actors.units() {
		scope, unit, _ := strings.Cut(k, ":")
		acts := actors.of(scope, unit)
		a := Actor{Unit: unit, Scope: scope, Timer: actors.triggerOf(scope, unit), ActsOn: actsOn(acts), Says: actsSay(acts, 0), Acted: -1, reach: actsReach(acts)}
		for _, act := range acts {
			if !slices.Contains(a.Scripts, act.Via) {
				a.Scripts = append(a.Scripts, act.Via)
			}
		}
		if h.read.Status == "ok" {
			a.Acted = len(h.acted[k])
			if n := len(h.acted[k]); n > 0 {
				a.Last = stamp(h.acted[k][n-1])
			}
		}
		// Explained when a tweak or a project covers its unit (or its timer).
		for _, u := range []string{unit, a.Timer} {
			if c := unitChange(changes, scope, u); u != "" && c != nil && c.Owner != "" {
				a.Explained, a.Owner = true, c.Owner
			}
		}
		if unitChange(changes, scope, unit) == nil && (a.Timer == "" || unitChange(changes, scope, a.Timer) == nil) {
			// Not a change from a stock install (a package's unit): not ours to explain.
			a.Explained, a.Owner = true, "a package"
		}
		kind := "a service"
		switch {
		case strings.HasSuffix(a.Timer, ".timer"):
			kind = "a timer"
		case strings.HasSuffix(a.Timer, ".path"):
			kind = "a path unit"
		case strings.HasSuffix(a.Timer, ".socket"):
			kind = "a socket"
		}
		if scope == "user" {
			kind += " of the user's"
		}
		name := strings.TrimSuffix(unit, ".service")
		acted := fmt.Sprintf("the journal shows it acting %d times in %d days", a.Acted, days)
		switch {
		case a.Acted < 0:
			acted = "its journal could not be read, so how often it acts is not known"
		case a.Acted == 1:
			acted = fmt.Sprintf("it did so once in %d days", days)
		case a.Acted > 1:
			acted = fmt.Sprintf("it did so %d times in %d days", a.Acted, days)
		}
		a.Title = fmt.Sprintf("%s: %s added by hand (%s) %s; %s", machine, kind, name, actsSay(acts, 3), acted)
		var scripts []string
		for _, s := range a.Scripts {
			if s == "unit" {
				scripts = append(scripts, "its own Exec lines")
			} else {
				scripts = append(scripts, s)
			}
		}
		a.Detail = fmt.Sprintf("%s", unit)
		if a.Timer != "" {
			a.Detail = fmt.Sprintf("%s runs %s, which", a.Timer, unit)
		}
		a.Detail += fmt.Sprintf(" %s (read from %s; nothing was run).", a.Says, andList(scripts))
		if a.Last != "" {
			a.Detail += " Last seen acting " + a.Last + "."
		}
		if !a.Explained {
			a.Detail += " No tweak and no project says what it is for or why."
		}
		a.Fix = fmt.Sprintf("lmice tweaks --device %s shows it; record what it is for (and why, when known): lmice tweaks note NAME --device %s --what TEXT [--why TEXT] --unit %s", machine, machine, name)
		for _, s := range a.Scripts {
			if s != "unit" {
				a.Fix += " --path " + s
			}
		}
		// Where its restarts show, each with who did it.
		for _, act := range acts {
			if act.Verb == "restart" && act.Target != "?" && a.Acted > 0 {
				a.Fix += fmt.Sprintf("; lmice services logs %s --device %s shows each restart of %s and who did it", act.Target, machine, act.Target)
				break
			}
		}
		out = append(out, a)
	}
	return out
}

// explain gives each change the tweak that covers it (or a project that
// owns it), counts what each tweak covers and what a rebuild would lose,
// and groups what nobody explained.
func explain(mt *MachineTweaks, tweaks []Tweak, changes []Change, kept []string) {
	for idx, c := range changes {
		if c.Owner == "" {
			for i, t := range tweaks {
				if covers(t, c) {
					c.Owner = "tweak " + t.Name
					mt.Tweaks[i].Covers++
					for _, a := range c.ActsOn {
						if !slices.Contains(mt.Tweaks[i].ActsOn, a) {
							mt.Tweaks[i].ActsOn = append(mt.Tweaks[i].ActsOn, a)
						}
					}
					// A unit's files and what a pattern (~/.local/bin/*)
					// covers are lost on a rebuild too, unless kept: only
					// named paths were counted before.
					if c.path != "" && !keptBy(kept, c.path) && !hasPath(mt.Tweaks[i].NotKept, c.path) {
						mt.Tweaks[i].NotKept = append(mt.Tweaks[i].NotKept, homeRelative(c.path))
					}
					break
				}
			}
		}
		// A tweak explains first; what none names on an organization's PC
		// is the organization's.
		if c.Owner == "" && c.org {
			c.Owner = "the organization"
		}
		// The caller's list knows who explains each (an actor's warning).
		changes[idx].Owner = c.Owner
		switch {
		case c.Owner == "":
			mt.Unexplained = append(mt.Unexplained, c)
		case !strings.HasPrefix(c.Owner, "tweak "):
			if mt.Owned == nil {
				mt.Owned = map[string]int{}
			}
			mt.Owned[c.Owner]++
		}
	}
	groupUnexplained(mt.Unexplained)
}

// hasPath says whether the list names the path, ~/ or not.
func hasPath(list []string, p string) bool {
	for _, q := range list {
		if homeRelative(q) == homeRelative(p) {
			return true
		}
	}
	return false
}

// groupUnexplained gives each change nobody explained the name it shares
// with at least one other (an integration's name: its units, programs and
// /opt folders; a unit's drop-ins go with the unit), else its folder: a server's 79
// changes were one long list. It sorts them by group, the
// shared names first. It only says what belongs together, never why.
func groupUnexplained(changes []Change) {
	count := map[string]int{}
	for _, c := range changes {
		if c.windows {
			continue
		}
		seen := map[string]bool{}
		for _, s := range stemsOf(c) {
			if !seen[s] {
				seen[s] = true
				count[s]++
			}
		}
	}
	shared := map[string]bool{}
	for i, c := range changes {
		if c.windows {
			continue
		}
		for _, s := range stemsOf(c) {
			if count[s] >= 2 {
				changes[i].Group, shared[s] = s, true
				break
			}
		}
		if changes[i].Group == "" {
			changes[i].Group = folderOf(c)
		}
	}
	size := map[string]int{}
	for _, c := range changes {
		size[c.Group]++
	}
	// A group with a unit that acts on others comes first (a server's
	// watchdog was one of 79 lines).
	acting := map[string]bool{}
	for _, c := range changes {
		if len(c.ActsOn) > 0 {
			acting[c.Group] = true
		}
	}
	sort.SliceStable(changes, func(a, b int) bool {
		ga, gb := changes[a].Group, changes[b].Group
		if acting[ga] != acting[gb] {
			return acting[ga]
		}
		if shared[ga] != shared[gb] {
			return shared[ga]
		}
		if shared[ga] && size[ga] != size[gb] {
			return size[ga] > size[gb]
		}
		if ga != gb {
			return ga < gb
		}
		return changes[a].Item < changes[b].Item
	})
}

// stemsOf are the names a change may share with others, best first: a
// drop-in's unit (myapp.service.d/20-x.conf is myapp's), then the
// first word of its own name.
func stemsOf(c Change) []string {
	switch c.Kind {
	case "shell", "kernel", "pmset", "profile":
		return nil
	case "unit", "package":
		return nonEmpty(stem(unitBase(c.Item)))
	}
	dir, base := path.Split(c.Item)
	d := strings.TrimSuffix(dir, "/")
	if strings.HasSuffix(d, ".d") && unitFolder.MatchString(path.Dir(d)+"/") {
		return nonEmpty(stem(unitBase(strings.TrimSuffix(path.Base(d), ".d"))), stem(base))
	}
	return nonEmpty(stem(base))
}

func nonEmpty(words ...string) []string {
	var out []string
	for _, w := range words {
		if w != "" {
			out = append(out, w)
		}
	}
	return out
}

// stem is the first word of a name, in lower case, without a leading
// number (51unattended-upgrades, 60-arp-multihomed.conf): selfhost-web
// and selfhost-firewall are selfhost's. A word under three letters is none.
func stem(name string) string {
	name = strings.TrimLeft(strings.ToLower(name), "0123456789")
	name = strings.TrimLeft(name, "-_.")
	// A reverse-DNS name (a Mac's launchd jobs: com.docker.socket) shares
	// its vendor, not its "com".
	for _, tld := range []string{"com.", "org.", "io.", "net.", "ai.", "dev.", "app."} {
		if rest, ok := strings.CutPrefix(name, tld); ok && strings.Contains(rest, ".") {
			name = rest
			break
		}
	}
	if i := strings.IndexAny(name, "-_. "); i >= 0 {
		name = name[:i]
	}
	if len(name) < 3 {
		return ""
	}
	return name
}

// folderOf is where a change without a shared name is listed.
func folderOf(c Change) string {
	switch c.Kind {
	case "shell":
		return "shell start files"
	case "unit":
		return "user services"
	case "package":
		return "packages"
	case "kernel":
		return "kernel command line"
	case "pmset":
		return "power settings (pmset)"
	case "profile":
		return "configuration profiles"
	}
	return homeRelative(strings.TrimSuffix(path.Dir(c.Item), "/"))
}

// changesOf turns describe's facts into changes, one per item, and counts
// the packages asked for by name.
func changesOf(d Description) ([]Change, int) {
	var out []Change
	packages := 0
	for _, part := range []string{"custom", "runs"} {
		for _, f := range d.Parts[part] {
			if f.Key == "installed" || f.Key == "foreign" || f.Key == "snap" || f.Key == "brew" || f.Key == "cask" {
				if len(f.Fields) > 0 {
					packages += len(strings.Fields(f.Fields[0]))
				}
				continue
			}
			out = append(out, factChanges(f)...)
		}
	}
	return out, packages
}

// factChanges is what one describe fact counts as: none for a fact that is
// not a change from a stock install.
func factChanges(f Fact) []Change {
	first := ""
	if len(f.Fields) > 0 {
		first = f.Fields[0]
	}
	one := func(kind, item, detail string) []Change {
		return []Change{{Kind: kind, Item: item, Detail: detail, Owner: f.Owner}}
	}
	// A file a rebuild has to put back; a folder (/opt, /srv) is data the
	// backup keeps.
	file := func(item, detail string) []Change {
		return []Change{{Kind: "file", Item: item, Detail: detail, Owner: f.Owner, path: item}}
	}
	switch f.Key {
	case "changed_conffile":
		if item, removed := strings.CutSuffix(first, " (removed)"); removed {
			return one("file", item, "a package's file, removed by hand")
		}
		return file(first, "a package's file, changed by hand")
	case "etc_file":
		// Linux gives the day it was added, a Mac what it is.
		detail := "added"
		if len(f.Fields) > 1 && f.Fields[1] != "" {
			detail = "added " + f.Fields[1]
			if !dayPattern.MatchString(f.Fields[1]) {
				detail = f.Fields[1]
			}
		}
		return file(first, detail)
	case "launchd":
		// scope, label, state, program, plist: the plist is the change.
		if len(f.Fields) > 4 {
			return file(f.Fields[4], "a launchd "+f.Fields[0]+" ("+f.Fields[1]+")")
		}
	case "pmset":
		if len(f.Fields) > 2 {
			return one("pmset", first, "pmset "+first+" "+f.Fields[1]+": "+f.Fields[2])
		}
	case "managed":
		return one("profile", strings.TrimSuffix(first, ".plist"), "a configuration profile's settings")
	case "program", "user_program":
		return file(first, "a program added by hand")
	case "opt", "srv":
		return one("file", first, "")
	case "crontab":
		return file("/var/spool/cron/crontabs/"+first, "a crontab")
	case "apt_hold":
		return one("package", first, "held at its version")
	case "pacman_hold":
		return one("package", first, "pacman never upgrades it (IgnorePkg)")
	case "kernel_arg":
		return one("kernel", first, "on the kernel command line")
	case "shell":
		// user, file, kind (alias, export, function), name
		if len(f.Fields) >= 4 {
			return one("shell", f.Fields[3], f.Fields[2]+" in "+f.Fields[1]+" of "+f.Fields[0])
		}
	case "user_unit":
		// The unit file of the user the probe ran as.
		return []Change{{Kind: "unit", Item: first, Detail: "a user service", Owner: f.Owner, path: "~/.config/systemd/user/" + first}}
	}
	return nil
}

// tagTweaks marks each fact a tweak explains with "tweak NAME", unless a
// project already owns it.
func tagTweaks(d *Description, tweaks []Tweak) {
	for part, facts := range d.Parts {
		for i, f := range facts {
			if f.Owner != "" {
				continue
			}
			for _, c := range factChanges(f) {
				if name := tweakCovering(tweaks, c); name != "" {
					d.Parts[part][i].Owner = "tweak " + name
					break
				}
			}
		}
	}
}

func tweakCovering(tweaks []Tweak, c Change) string {
	for _, t := range tweaks {
		if covers(t, c) {
			return t.Name
		}
	}
	return ""
}

// keptBy says whether the fleet file's files list holds the path (or a
// folder it is in).
func keptBy(files []string, p string) bool {
	p = homeRelative(p)
	for _, f := range files {
		f = homeRelative(f)
		if f == p || strings.HasPrefix(p, strings.TrimSuffix(f, "/")+"/") {
			return true
		}
	}
	return false
}

// homeRelative writes a path in a home folder as ~/...: the fleet file says
// ~/.local/bin/x where the probe sees /home/u/.local/bin/x.
func homeRelative(p string) string {
	parts := strings.SplitN(strings.TrimPrefix(p, "/"), "/", 3)
	switch {
	case len(parts) == 3 && (parts[0] == "home" || parts[0] == "Users"):
		return "~/" + parts[2]
	case len(parts) >= 2 && parts[0] == "root":
		return "~/" + strings.Join(parts[1:], "/")
	}
	return p
}

// dayPattern is a date as the probe writes one (2026-11-11).
var dayPattern = regexp.MustCompile(`^\d{4}-\d\d-\d\d$`)

// macKinds are the kinds a tweak's mac items name (KIND:ITEM): a pmset
// setting describe sees off its default, and a configuration profile's
// preference domain.
var macKinds = []string{"pmset", "profile"}

// macItem is KIND:ITEM for a Mac's change, as a tweak's mac list names it.
func macItem(c Change) string { return c.Kind + ":" + c.Item }

// hasMacItem says whether describe still sees a Mac's setting.
func hasMacItem(changes []Change, pattern string) bool {
	for _, c := range changes {
		if slices.Contains(macKinds, c.Kind) && globMatch(pattern, macItem(c)) {
			return true
		}
	}
	return false
}

func hasShellName(changes []Change, pattern string) bool {
	for _, c := range changes {
		if c.Kind == "shell" && globMatch(pattern, c.Item) {
			return true
		}
	}
	return false
}

// itemsOf lists a tweak's items with their kinds.
func itemsOf(t Tweak) []Item {
	var items []Item
	for _, kind := range []struct {
		name  string
		items []string
	}{{"path", t.Paths}, {"unit", t.Units}, {"package", t.Packages}, {"kernel", t.Kernel}, {"shell", t.Shell}, {"mac", t.Mac}} {
		for _, item := range kind.items {
			items = append(items, Item{Kind: kind.name, Item: item})
		}
	}
	return items
}

// covers says whether a tweak explains a change.
func covers(t Tweak, c Change) bool {
	if c.windows {
		return windowsCovers(t, c)
	}
	switch c.Kind {
	case "file":
		for _, p := range t.Paths {
			if pathCovers(p, c.Item) {
				return true
			}
		}
		// A unit's own files: NAME.service (or .timer, .socket ...) in a
		// systemd system or user folder, and its NAME.service.d/ drop-ins.
		dir, base := path.Split(c.Item)
		if unitFolder.MatchString(dir) && isUnitName(base) {
			for _, u := range t.Units {
				if unitCovers(u, base) {
					return true
				}
			}
		}
		if d := strings.TrimSuffix(dir, "/"); strings.HasSuffix(d, ".d") && unitFolder.MatchString(path.Dir(d)+"/") {
			for _, u := range t.Units {
				if unitCovers(u, strings.TrimSuffix(path.Base(d), ".d")) {
					return true
				}
			}
		}
	case "unit":
		for _, u := range t.Units {
			if unitCovers(u, c.Item) {
				return true
			}
		}
	case "package":
		for _, p := range t.Packages {
			if globMatch(p, c.Item) {
				return true
			}
		}
	case "kernel":
		// A kernel argument's value may hold a / (resume=/dev/...): * crosses it.
		for _, k := range t.Kernel {
			if wordMatch(k, c.Item) {
				return true
			}
		}
	case "pmset", "profile":
		for _, m := range t.Mac {
			if globMatch(m, macItem(c)) {
				return true
			}
		}
	case "shell":
		for _, a := range t.Shell {
			if globMatch(a, c.Item) {
				return true
			}
		}
	}
	return false
}

// pathCovers: the same path, a file under the folder, or a * pattern in the
// last part. ~/ stands for any user's home; a leading ! marks a file the
// tweak removed on purpose.
func pathCovers(pattern, item string) bool {
	pattern = strings.TrimPrefix(pattern, "!")
	if rest, ok := strings.CutPrefix(pattern, "~/"); ok {
		parts := strings.SplitN(strings.TrimPrefix(item, "/"), "/", 3)
		switch {
		case len(parts) == 3 && (parts[0] == "home" || parts[0] == "Users"):
			item = parts[2]
		case len(parts) >= 2 && parts[0] == "root":
			item = strings.Join(parts[1:], "/")
		default:
			return false
		}
		pattern = rest
	}
	if pattern == item || strings.HasPrefix(item, strings.TrimSuffix(pattern, "/")+"/") {
		return true
	}
	return globMatch(pattern, item)
}

// unitFolder is a folder systemd reads units from.
var unitFolder = regexp.MustCompile(`(^/etc/systemd/(system|user)/$|^/usr/local/lib/systemd/(system|user)/$|^/(home/[^/]+|root)/\.config/systemd/user/$)`)

var unitSuffixes = []string{".service", ".timer", ".socket", ".path", ".target", ".mount", ".automount", ".slice", ".scope"}

func isUnitName(name string) bool {
	for _, suffix := range unitSuffixes {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

func unitBase(name string) string {
	for _, suffix := range unitSuffixes {
		if base, ok := strings.CutSuffix(name, suffix); ok {
			return base
		}
	}
	return name
}

// unitCovers matches a unit with or without its suffix: docker covers
// docker.service and docker.socket, wifi-* every wifi- unit.
func unitCovers(pattern, unit string) bool {
	return globMatch(pattern, unit) || globMatch(unitBase(pattern), unitBase(unit))
}

// wordMatch is a * pattern in which * may cross a /.
func wordMatch(pattern, s string) bool {
	re := "^" + strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, ".*") + "$"
	ok, err := regexp.MatchString(re, s)
	return err == nil && ok
}

func globMatch(pattern, s string) bool {
	ok, err := path.Match(pattern, s)
	return err == nil && ok
}

// safeItem is what a tweak item may contain: it goes into a probe as a
// word (a * stays a pattern), so no spaces, quotes or shell characters.
var safeItem = regexp.MustCompile(`^!?[A-Za-z0-9_./~*@+:=,-]+$`)

// safePath is what a path item may contain: safeItem's characters with
// single spaces between them (a Mac keeps settings under ~/Library/Application
// Support). The probe quotes every part of it but its *s (globWord), so a
// space never splits it; quotes, $, ;, ( and newlines stay refused.
var safePath = regexp.MustCompile(`^!?[A-Za-z0-9_./~*@+:=,-]+( [A-Za-z0-9_./~*@+:=,-]+)*$`)

var windowsHomePath = regexp.MustCompile(`(?i)^[a-z]:/users/[^/]+/(.+)$`)

// windowsPathHint names the form a Windows path is noted in, forward slashes
// from the home folder, when value has a backslash; "" otherwise.
func windowsPathHint(value string) string {
	if !strings.Contains(value, `\`) {
		return ""
	}
	slashed := strings.ReplaceAll(value, `\`, "/")
	if m := windowsHomePath.FindStringSubmatch(slashed); m != nil && safePath.MatchString("~/"+m[1]) {
		return fmt.Sprintf("; a Windows path is written with forward slashes from the home folder, in quotes: --path '~/%s'", m[1])
	}
	return "; a Windows path is written with forward slashes, from the home folder as '~/...' where it is under it"
}

// safeFor says whether an item of this kind may go into a probe.
func safeFor(kind, item string) bool {
	if kind == "path" {
		return safePath.MatchString(item)
	}
	return safeItem.MatchString(item)
}

// globWord is one word for sh in which only the *s are a pattern: every
// other part is quoted, spaces included.
func globWord(p string) string {
	parts := strings.Split(p, "*")
	for i, part := range parts {
		if part != "" {
			parts[i] = shellQuote(part)
		}
	}
	return strings.Join(parts, "*")
}

// mountInfoPath is where the presence probe reads the mounts (a variable:
// a test gives a sample of its own).
var mountInfoPath = "/proc/self/mountinfo"

// netMountAwk prints the mount point of each network file system in
// mountinfo (the type is the field after "-"; \040 and \011 in a mount
// point decoded): NFS, SMB, sshfs, 9p, WebDAV and the other remote ones,
// and a FUSE mount whose source is a URL. WSL's own drives (9p with
// aname=drvfs) are this machine's.
const netMountAwk = `{ for (i = 7; i < NF; i++) if ($i == "-") break; t = $(i + 1); src = $(i + 2); o = $(i + 3) }
t == "9p" && o ~ /aname=drvfs/ { next }
t ~ /^(nfs|nfs4|cifs|smb3|smbfs|ncpfs|9p|afs|ceph|glusterfs|lustre|coda|davfs|sshfs|fuse\.(sshfs|davfs|davfs2|glusterfs|cephfs|rclone|s3fs|gcsfuse|curlftpfs|smbnetfs))$/ || (t ~ /^fuse/ && src ~ /:\/\//) {
  m = $5; gsub(/\\040/, " ", m); gsub(/\\011/, "\t", m); print m
}`

// netMountPattern is an extended regular expression matching each mount
// point the presence probe's look at path p would reach: p itself or a
// folder it lies in, each * of p one name (a mount point deeper than p,
// or beside the folders a * lists, is not reached).
func netMountPattern(p string) string {
	patterns := []string{p}
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		patterns = []string{"/home/*/" + rest, "/Users/*/" + rest, "/root/" + rest}
	}
	quote := strings.NewReplacer(".", `\.`, "+", `\+`, "*", "[^/]*")
	alts := []string{"/"}
	for _, pat := range patterns {
		parts := strings.Split(strings.TrimSuffix(pat, "/"), "/")
		for i := range parts {
			if prefix := strings.Join(parts[:i+1], "/"); prefix != "" {
				alts = append(alts, quote.Replace(prefix))
			}
		}
	}
	return "^(" + strings.Join(alts, "|") + ")$"
}

// presenceScript asks the machine, after describe's probe, whether each of
// the tweaks' items is still there: one "have" line per item, KIND ITEM and
// yes, no or unknown (it could not tell), and for a path file or dir. An
// item lmice will not put in a probe gets unknown too, never "gone".
func presenceScript(tweaks []Tweak) string {
	var b strings.Builder
	// runProbe runs it after describe's probe as one block from /dev/null.
	b.WriteString("\n# --- lmice tweaks: are the tweaks' items there\n")
	b.WriteString("have() { printf 'have\\t%s\\t%s\\t%s\\t%s\\n' \"$1\" \"$2\" \"$3\" \"$4\"; }\n")
	// A root read for look, through sudo -n where that needs no password, as
	// describe reads. It is defined here since describe's own went into the
	// root facts' shell; until it was, every path item read "could not
	// check" because s was not there.
	// describe's probe, which runs before it, asked sudo already (lm_sudo).
	b.WriteString(`S=; SEE=no; if [ "$(id -u)" = 0 ]; then SEE=yes; elif [ "${lm_sudo:-}" = yes ] || { [ -z "${lm_sudo:-}" ] && sudo -n true 2>/dev/null </dev/null; }; then S="sudo -n"; SEE=yes; fi` + "\n")
	b.WriteString(`s() { $S "$@" </dev/null; }` + "\n")
	// A path: yes (and whether it is a file), no, or unknown when it is not
	// there and the probe has no root to look into root-only folders. It
	// looks as the account first and through sudo only for what that missed.
	// The mount points of network file systems: a path on one, or a
	// pattern that would walk into one, is skipped and never looked at
	// (netMountPattern), as that would reach the host that serves it.
	b.WriteString("NETFS=$(awk " + shellQuote(netMountAwk) + " " + shellQuote(mountInfoPath) + " 2>/dev/null)\n")
	b.WriteString(`onnet() { [ -n "$NETFS" ] && printf '%s\n' "$NETFS" | grep -Eq -- "$1"; }` + "\n")
	// Through sudo it is one command a path, not three (ls -d, test -f,
	// test -L), and none for a path this account can tell is not there
	// (gone: no pattern, and the nearest folder above it that exists is one
	// it may look into), as actors.sh's ar_gone. Each step drops one
	// slash; a word with none left ends it, so a remote id such as
	// "provider:things/123" stops too.
	b.WriteString(`gone() { for g in "$@"; do case "$g" in *[*?[]*) return 1 ;; esac; { [ -e "$g" ] || [ -L "$g" ]; } && return 1; d=$g; while case "$d" in */*) d=${d%/*} ;; *) d= ;; esac; [ -n "$d" ] && [ ! -e "$d" ]; do :; done; [ -x "${d:-/}" ] || return 1; done; return 0; }` + "\n")
	b.WriteString(`KINDOF='kindof() { f=$(ls -d -- "$@" 2>/dev/null | head -n 1); [ -n "$f" ] || return 0; if [ -f "$f" ] && [ ! -L "$f" ]; then echo file; else echo dir; fi; }'; eval "$KINDOF"` + "\n")
	// The account's own look is kindof without a process a path: ls -d
	// prints the paths that are there (as lstat sees them) in sorted order,
	// so where one is there it is that one; ls sorts only where several are
	// (or the one's name has a newline). It sets lk_k. A tweaks file has
	// hundreds of paths, and three processes each took seconds.
	b.WriteString(`kindhere() { lk_k=; lk_f=; lk_n=0; for lk_a in "$@"; do if [ -e "$lk_a" ] || [ -L "$lk_a" ]; then lk_n=$((lk_n + 1)); lk_f=$lk_a; fi; done; if [ "$lk_n" -gt 1 ]; then lk_f=$(ls -d -- "$@" 2>/dev/null | head -n 1); else case "$lk_f" in *"
"*) lk_f=$(ls -d -- "$@" 2>/dev/null | head -n 1) ;; esac; fi; [ -n "$lk_f" ] || return 0; if [ -f "$lk_f" ] && [ ! -L "$lk_f" ]; then lk_k=file; else lk_k=dir; fi; }` + "\n")
	// look sets lk to its answer: yes and file or dir, no or unknown.
	b.WriteString(`look() { kindhere "$@"; if [ -z "$lk_k" ] && [ -n "$S" ] && ( ! gone "$@" ); then lk_k=$(s sh -c "$KINDOF; kindof \"\$@\"" sh "$@" 2>/dev/null); fi; if [ -n "$lk_k" ]; then lk="yes $lk_k"; elif [ "$SEE" = no ]; then lk=unknown; else lk=no; fi; }` + "\n")
	for _, t := range tweaks {
		for _, item := range itemsOf(t) {
			word := item.Item
			if !safeFor(item.Kind, word) {
				fmt.Fprintf(&b, "have %s %s unknown\n", item.Kind, shellQuote(word))
				continue
			}
			switch item.Kind {
			case "path":
				target := strings.TrimPrefix(word, "!")
				// ~/ is any user's home, as when the change was matched.
				args := globWord(target)
				if rest, ok := strings.CutPrefix(target, "~/"); ok {
					args = globWord("/home/*/"+rest) + " " + globWord("/Users/*/"+rest) + " " + globWord("/root/"+rest)
				}
				said := shellQuote(word)
				// On a network file system: skipped, never looked at.
				fmt.Fprintf(&b, "if onnet %s; then have path %s skipped; else ", shellQuote(netMountPattern(target)), said)
				if strings.HasPrefix(word, "!") {
					// Removed on purpose: there when it is gone.
					fmt.Fprintf(&b, "look %s; set -- $lk; case \"$1\" in yes) have path %s no;; no) have path %s yes;; *) have path %s unknown;; esac; fi\n", args, said, said, said)
				} else {
					fmt.Fprintf(&b, "look %s; set -- $lk; have path %s \"$1\" \"$2\"; fi\n", args, said)
				}
			case "unit":
				fmt.Fprintf(&b, "if systemctl list-unit-files --no-legend -- '%s' '%s.service' 2>/dev/null | grep -q . || systemctl --user list-unit-files --no-legend -- '%s' '%s.service' 2>/dev/null | grep -q .; then have unit '%s' yes; else have unit '%s' no; fi\n", word, word, word, word, word, word)
				// The unit files its name (or pattern: name*) stands for,
				// with their drop-ins, so a rebuild knows what to put back.
				b.WriteString(unitFilesLines(word))
			case "package":
				// dpkg's database, or pacman's on an Arch family system.
				fmt.Fprintf(&b, "if dpkg-query -W -f='${db:Status-Abbrev}' -- '%s' 2>/dev/null | grep -q '^ii' || pacman -Q -- '%s' >/dev/null 2>&1; then have package '%s' yes; else have package '%s' no; fi\n", word, word, word, word)
			case "kernel":
				fmt.Fprintf(&b, "k=no; for a in $(cat /proc/cmdline 2>/dev/null); do case \"$a\" in %s) k=yes;; esac; done; have kernel '%s' $k\n", word, word)
			}
		}
	}
	return b.String()
}

// unitFilesLines prints a "unitfile" line for each file of the units a
// tweak's unit item names, system and the account's own: the unit's file
// and its drop-ins, as systemd itself says where they are
// (FragmentPath, DropInPaths). The item is checked by safeFor first.
func unitFilesLines(word string) string {
	var b strings.Builder
	for _, sc := range []string{"systemctl", "systemctl --user"} {
		fmt.Fprintf(&b, "for u in $(%[1]s list-unit-files --no-legend -- '%[2]s' '%[2]s.service' 2>/dev/null | awk '{print $1}'); do for f in $(%[1]s show -p FragmentPath -p DropInPaths --value -- \"$u\" 2>/dev/null); do printf 'unitfile\\t%%s\\t%%s\\n' '%[2]s' \"$f\"; done; done\n", sc, word)
	}
	return b.String()
}

// tweakUnitFiles are the "unitfile" lines: per unit item, the files it stands
// for that a rebuild puts back. A package's own (under /usr/lib, /lib) and
// generated ones (/run) are left out: the package or the boot brings them.
func tweakUnitFiles(raw string) map[string][]string {
	out := map[string][]string{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 3 || f[0] != "unitfile" || !strings.HasPrefix(f[2], "/") {
			continue
		}
		file := path.Clean(f[2])
		if strings.HasPrefix(file, "/usr/") || strings.HasPrefix(file, "/lib/") || strings.HasPrefix(file, "/run/") || file == "/dev/null" {
			continue
		}
		if !slices.Contains(out[f[1]], file) {
			out[f[1]] = append(out[f[1]], file)
		}
	}
	return out
}

// haveAnswer is one "have" line.
type haveAnswer struct{ yes, checked, file, skipped bool }

// presence reads the "have" lines.
func presence(raw string) map[string]haveAnswer {
	out := map[string]haveAnswer{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Split(line, "\t")
		if len(f) >= 4 && f[0] == "have" {
			out[f[1]+"\t"+f[2]] = haveAnswer{yes: f[3] == "yes", checked: f[3] == "yes" || f[3] == "no", file: len(f) > 4 && f[4] == "file", skipped: f[3] == "skipped"}
		}
	}
	return out
}

// shellQuote is one word for sh, whatever it holds.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// noteTweak records or extends a tweak: `lmice tweaks note NAME -d D --what
// ... --why ... --path P ...`. It asks first, writes the file and commits it
// in the fleet folder's git, so its history is the repository's.
func noteTweak(opts cli.Options, args []string, out io.Writer) (err error) {
	usage := "lmice tweaks note NAME -d D [--what TEXT] [--why TEXT] [--since DATE] [--source TEXT] [--undo TEXT] [--path P]... [--unit U]... [--package NAME]... [--kernel ARG]... [--shell NAME]... [--windows KIND:PATTERN]... [--mac KIND:ITEM]... [--drop-path P]..."
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return cli.UsageError("which tweak? " + usage)
	}
	name := args[0]
	if !cli.PlainName(name) {
		return cli.UsageError(fmt.Sprintf("%q is not a plain name (letters, digits, - . _)", name))
	}
	if len(opts.Devices) != 1 {
		return cli.UsageError("which machine? " + usage)
	}
	var given Tweak
	var drops []string
	set := map[string]bool{}
	for i := 1; i < len(args); i++ {
		key := strings.TrimPrefix(args[i], "--")
		if key == args[i] || i+1 >= len(args) {
			return cli.UsageError(fmt.Sprintf("unexpected %q: %s", args[i], usage))
		}
		value := args[i+1]
		i++
		switch {
		case key == "drop-path":
			// A path retired from the tweak: its item becomes a dated
			// comment in the record, so the history stays.
			if !safeFor("path", value) || checkItem(value) != nil {
				return cli.UsageError(fmt.Sprintf("%q: --drop-path takes a path as the tweak lists it", value))
			}
			drops = append(drops, value)
		case given.str(key) != nil && key != "name":
			*given.str(key) = value
			set[key] = true
		case key == "windows":
			// Read from the Windows reader's answer, never put in a shell.
			if err := checkWindowsItem(value); err != nil {
				return cli.UsageError(err.Error())
			}
			given.Windows = append(given.Windows, value)
		case key == "mac":
			// Matched against describe's answer, never put in a shell.
			if err := checkMacItem(value); err != nil {
				return cli.UsageError(err.Error())
			}
			given.Mac = append(given.Mac, value)
		case given.list(strings.TrimSuffix(key, "s")+"s") != nil || key == "shell" || key == "package" || key == "path" || key == "unit" || key == "kernel":
			listKey := map[string]string{"path": "paths", "unit": "units", "package": "packages", "kernel": "kernel", "shell": "shell"}[key]
			if listKey == "" {
				return cli.UsageError(fmt.Sprintf("unexpected --%s: %s", key, usage))
			}
			if !safeFor(key, value) {
				if key == "path" {
					return cli.UsageError(fmt.Sprintf("%q: a path has no quotes, shell characters, tabs or newlines, and spaces only one at a time between its parts (* is allowed in the last part)%s", value, windowsPathHint(value)))
				}
				return cli.UsageError(fmt.Sprintf("%q: an item has no spaces, quotes or shell characters (* is allowed in the last part)", value))
			}
			if err := checkItem(value); err != nil {
				return cli.UsageError(err.Error())
			}
			// A path is read on the machine the tweak is for, whose home can
			// have another name: ~ stays ~ (an unquoted ~ became the
			// sender's home folder in another machine's tweak).
			if home, _ := os.UserHomeDir(); key == "path" && home != "" {
				if rest, ok := underHome(value, home); ok {
					return cli.UsageError(fmt.Sprintf("%q is this shell's home folder: write '~%s' in quotes, so the shell keeps the ~ (a tweak's path is read on the machine it is for)", value, rest))
				}
			}
			// Git Bash rewrites an argument that looks like a POSIX path,
			// quoted or not, before lmice gets it.
			if meant, ok := msysRewrite(value); ok && key == "path" {
				return cli.UsageError(fmt.Sprintf("%q is a path Git Bash rewrote (its MSYS path conversion puts /Program Files/... under Git's own folder): write the Windows path with its drive, in quotes: --path '%s'", value, meant))
			}
			*given.list(listKey) = append(*given.list(listKey), value)
		default:
			return cli.UsageError(fmt.Sprintf("unexpected --%s: %s", key, usage))
		}
	}
	machine := opts.Devices[0]
	_, machines, err := loadMachines()
	if err != nil {
		return err
	}
	if _, err := findMachine(machines, machine); err != nil {
		return err
	}
	fleetFile, err := fleetFilePath()
	if err != nil {
		return err
	}
	file := tweaksPath(fleetFile, machine)
	// One note at a time per file: a GUI note and an agent's at the same
	// moment would otherwise each write the file without the other's tweak.
	unlock, err := lockFile(file)
	if err != nil {
		return err
	}
	defer unlock()
	raw, err := os.ReadFile(file)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	tweaks, err := parseTweaks(string(raw))
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	var t Tweak
	found := false
	for _, old := range tweaks {
		if old.Name == name {
			t, found = old, true
		}
	}
	if !found {
		if given.What == "" {
			return cli.UsageError("a new tweak needs --what (and --why when it is known; an unknown reason stays empty, never guessed)")
		}
		t = Tweak{Name: name}
	}
	before := t
	before.Paths, before.Units, before.Packages, before.Kernel, before.Shell = append([]string(nil), t.Paths...), append([]string(nil), t.Units...), append([]string(nil), t.Packages...), append([]string(nil), t.Kernel...), append([]string(nil), t.Shell...)
	var changed []string
	for _, key := range tweakStrings {
		if set[key] && *t.str(key) != *given.str(key) {
			// A reason already recorded is replaced only by another one,
			// never wiped by an empty --why.
			if key == "why" && *given.str(key) == "" && *t.str(key) != "" {
				continue
			}
			*t.str(key) = *given.str(key)
			changed = append(changed, key)
		}
	}
	added := 0
	for _, key := range tweakLists {
		for _, item := range *given.list(key) {
			if !slices.Contains(*t.list(key), item) {
				*t.list(key) = append(*t.list(key), item)
				added++
			}
		}
	}
	var retired []string
	for _, p := range drops {
		if !found || !slices.Contains(t.Paths, p) {
			return cli.UsageError(fmt.Sprintf("tweak %s on %s lists no path %q (lmice tweaks -d %s shows its items)", name, machine, p, machine))
		}
		kept := []string{}
		for _, q := range t.Paths {
			if q != p {
				kept = append(kept, q)
			}
		}
		t.Paths = kept
		retired = append(retired, fmt.Sprintf("# retired %s (lmice tweaks note --drop-path): paths %s", time.Now().Format("2006-01-02"), toml.Quote(p)))
	}
	if found && added == 0 && len(changed) == 0 && len(retired) == 0 {
		if opts.JSON {
			return cli.WriteJSON(out, map[string]any{"machine": machine, "tweak": before, "file": file, "committed": false, "changed": false})
		}
		fmt.Fprintf(out, "%s: tweak %s already says that; nothing to change\n", machine, name)
		return nil
	}
	verb := "Record new"
	if found {
		verb = "Update"
	}
	detail := fmt.Sprintf("%d new item(s)", added)
	if len(retired) > 0 {
		detail += fmt.Sprintf(", %d item(s) retired (%s)", len(retired), strings.Join(drops, ", "))
	}
	if len(changed) > 0 {
		detail += ", " + strings.Join(changed, " and ") + " changed"
	}
	question := fmt.Sprintf("%s tweak %s on %s (%s) in %s?", verb, name, machine, detail, file)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("tweaks.note", question, err) }()
	text, err := withTweak(string(raw), machine, t, retired...)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		return err
	}
	committed := commitTweaks(filepath.Dir(fleetFile), file, fmt.Sprintf("%s: tweak %s noted (lmice tweaks note)", machine, name))
	// Pushed right away: a noted tweak that stays on one machine is not
	// written down for the others (they piled up unpushed).
	push := ""
	if committed {
		push = pushTweaks(filepath.Dir(fleetFile))
	}
	pushed := push == "pushed"
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"machine": machine, "tweak": t, "file": file, "committed": committed, "pushed": pushed, "changed": true})
	}
	fmt.Fprintf(out, "%s: tweak %s noted in %s", machine, name, file)
	switch {
	case pushed:
		fmt.Fprint(out, ", committed and pushed")
	case push == "failed":
		fmt.Fprint(out, " and committed; the push failed, so it is on this machine only (git push in the fleet folder)")
	case push == "backup":
		fmt.Fprint(out, " and committed; its GitHub copy is a backup that gets a push when a piece of work is finished (git push in the fleet folder)")
	case committed:
		fmt.Fprint(out, " and committed")
	}
	fmt.Fprintln(out)
	return nil
}

// underHome says whether p is home or under it, with what follows it
// ("/x"): as the shell wrote it, or, for a Windows home (C:\Users\NAME),
// as Git Bash hands an unquoted ~ to a Windows program (C:/Users/NAME/x,
// any case).
func underHome(p, home string) (string, bool) {
	if p == home || strings.HasPrefix(p, home+"/") {
		return strings.TrimPrefix(p, home), true
	}
	slashed := strings.ReplaceAll(home, `\`, "/")
	if slashed == home || len(p) < len(slashed) || !strings.EqualFold(p[:len(slashed)], slashed) {
		return "", false
	}
	if rest := p[len(slashed):]; rest == "" || rest[0] == '/' {
		return rest, true
	}
	return "", false
}

// lockFiletakes the file's lock (a folder next to it, which mkdir makes
// atomically on every system); a lock older than a minute is from a run that
// died and is taken over.
func lockFile(file string) (func(), error) {
	lock := file + ".lock"
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return nil, err
	}
	for start := time.Now(); ; {
		err := os.Mkdir(lock, 0o700)
		if err == nil {
			return func() { os.Remove(lock) }, nil
		}
		if info, statErr := os.Stat(lock); statErr == nil && time.Since(info.ModTime()) > time.Minute {
			os.Remove(lock)
			continue
		}
		if time.Since(start) > 15*time.Second {
			return nil, fmt.Errorf("%s is being changed by another lmice tweaks note (%s); try again", file, lock)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// commitTweaks commits the one file in the fleet folder's repository, if it
// is one; a folder without git just keeps the file.
func commitTweaks(dir, file, message string) bool {
	run := func(args ...string) error {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
		return cmd.Run()
	}
	if run("rev-parse", "--git-dir") != nil {
		return false
	}
	rel, err := filepath.Rel(dir, file)
	if err != nil || run("add", "--", rel) != nil {
		return false
	}
	return run("commit", "-q", "-m", message, "--", rel) == nil
}

// pushTweaks pushes the fleet folder's repository to its live home:
// "pushed", "failed" (the guard refused, no network: reported, never
// forced), "backup" when the branch's upstream is a GitHub copy, or ""
// without a remote. A GitHub copy is a backup that gets one push when a
// piece of work is finished, never one per change (a push to GitHub is
// deliberate and complete): the commit stays here until then.
func pushTweaks(dir string) string {
	git := func(args ...string) string {
		out, _ := exec.Command("git", append([]string{"-C", dir}, args...)...).Output()
		return strings.TrimSpace(string(out))
	}
	if git("remote") == "" {
		return ""
	}
	if branch := git("symbolic-ref", "--short", "HEAD"); branch != "" {
		if remote := git("config", "branch."+branch+".remote"); remote != "" && isGitHubURL(git("remote", "get-url", "--push", remote)) {
			return "backup"
		}
	}
	cmd := exec.Command("git", "-C", dir, "push", "-q")
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if cmd.Run() != nil {
		return "failed"
	}
	return "pushed"
}

// isGitHubURL is a remote on GitHub, in any of the forms git takes.
func isGitHubURL(url string) bool {
	u := strings.ToLower(url)
	return strings.HasPrefix(u, "git@github.com:") || strings.Contains(u, "://github.com/") || strings.Contains(u, "@github.com/") || strings.Contains(u, "://www.github.com/")
}

// --- text

// textGroups is one line per group of changes nobody explained, in the
// order groupUnexplained left them: what each item is, short.
func textGroups(changes []Change, actors []Actor, days int) string {
	var b strings.Builder
	for i := 0; i < len(changes); {
		j := i
		for j < len(changes) && changes[j].Group == changes[i].Group {
			j++
		}
		var items []string
		// A folder's group names the folder once; a shared name's group
		// gives each item's full path.
		folder := strings.HasPrefix(changes[i].Group, "/") || strings.HasPrefix(changes[i].Group, "~")
		for _, c := range changes[i:j] {
			item := c.Item
			switch {
			case c.Kind == "file" && folder:
				item = path.Base(item)
			case c.Kind == "file":
				item = homeRelative(item)
			}
			// The group says where; the detail says what kind, or when.
			detail := strings.NewReplacer("a package's file, ", "", "a program added by hand", "", "a user service", "", "added ", "").Replace(c.Detail)
			if detail != "" {
				item += " (" + detail + ")"
			}
			items = append(items, item)
		}
		// A Windows group can hold hundreds of policy values: the first
		// twelve, then how many more (-o json lists them all).
		if changes[i].windows && len(items) > 12 {
			items = append(items[:12], fmt.Sprintf("and %d more (-o json lists them)", len(items)-12))
		}
		fmt.Fprintf(&b, "    %s (%d): %s\n", changes[i].Group, j-i, strings.Join(items, ", "))
		if line := actsLine(changes[i:j], actors, days); line != "" {
			fmt.Fprintf(&b, "      %s\n", line)
		}
		i = j
	}
	return b.String()
}

// actsLine is what a group's units and scripts act on, and how often the
// journal shows its actor acting: "acts on: example-agent, example-app, the
// network connection; it did so 3 times in 7 days (last 2030-01-02 03:04)".
func actsLine(group []Change, actors []Actor, days int) string {
	var on []string
	for _, c := range group {
		for _, a := range c.ActsOn {
			if !slices.Contains(on, a) {
				on = append(on, a)
			}
		}
	}
	if len(on) == 0 {
		return ""
	}
	line := "acts on: " + strings.Join(on, ", ")
	for _, a := range actors {
		if !actorIn(a, group) {
			continue
		}
		switch {
		case a.Acted < 0:
			line += "; its journal could not be read"
		case a.Acted == 0:
			line += fmt.Sprintf("; the journal shows it acting 0 times in %d days", days)
		default:
			line += fmt.Sprintf("; the journal shows it acting %d time(s) in %d days, last %s", a.Acted, days, a.Last)
		}
		break
	}
	return line
}

// actorIn: one of the group's changes is the actor's unit, timer or script.
func actorIn(a Actor, group []Change) bool {
	for _, c := range group {
		if unitChange([]Change{c}, a.Scope, a.Unit) != nil || a.Timer != "" && unitChange([]Change{c}, a.Scope, a.Timer) != nil || slices.Contains(a.Scripts, c.Item) {
			return true
		}
	}
	return false
}

func textTweaks(r TweaksReport) string {
	var b strings.Builder
	for i, m := range r.Machines {
		if i > 0 {
			b.WriteString("\n")
		}
		if m.State != "ok" {
			fmt.Fprintf(&b, "%s: %s: %s\n", m.Machine, m.State, m.Error)
			continue
		}
		unreasoned := 0
		for _, t := range m.Tweaks {
			if t.Why == "" {
				unreasoned++
			}
		}
		// What it means, in that order: what is explained, what has no reason
		// yet, what nobody explained.
		fmt.Fprintf(&b, "%s: %d tweak(s)", m.Machine, len(m.Tweaks))
		if unreasoned > 0 {
			fmt.Fprintf(&b, " (%d without a recorded reason)", unreasoned)
		}
		if len(m.Unexplained) == 0 {
			b.WriteString("; every change from a stock install is in one")
		} else {
			fmt.Fprintf(&b, "; %d change(s) from a stock install in none (below)", len(m.Unexplained))
		}
		var owned []string
		for project, n := range m.Owned {
			// Windows', not Windows's.
			possessive := project + "'s"
			if strings.HasSuffix(project, "s") {
				possessive = project + "'"
			}
			owned = append(owned, fmt.Sprintf("%d %s", n, possessive))
		}
		sort.Strings(owned)
		if len(owned) > 0 {
			fmt.Fprintf(&b, "; %s", strings.Join(owned, ", "))
		}
		switch {
		case m.Packages > 0 && m.Windows:
			fmt.Fprintf(&b, "; %d programs installed (software, not tweaks)", m.Packages)
		case m.Packages > 0:
			fmt.Fprintf(&b, "; %d packages asked for by name (software, not tweaks: lmice setup)", m.Packages)
		}
		b.WriteString("\n")
		if m.Intune {
			fmt.Fprintf(&b, "  Intune manages this Windows: %d setting(s) are Intune's", m.Owned["Intune"])
			if len(m.IntuneAreas) > 0 {
				fmt.Fprintf(&b, " (%s)", strings.Join(m.IntuneAreas, ", "))
			}
			b.WriteString("; change them in Intune, lmice shows them\n")
		}
		if n := m.Owned[mdmOwner]; n > 0 && !m.Windows {
			fmt.Fprintf(&b, "  configuration profiles (the organisation's MDM) set %d preference domain(s) on this Mac; change them where the profiles are made, lmice shows them\n", n)
		}
		b.WriteString(textCopies(m.InstalledCopies, m.CopiesUnchecked))
		lost := 0
		for _, t := range m.Tweaks {
			fmt.Fprintf(&b, "  %s: %s\n", t.Name, t.What)
			why := t.Why
			if why == "" {
				why = "not recorded"
			}
			fmt.Fprintf(&b, "      why: %s", why)
			if t.Source != "" {
				fmt.Fprintf(&b, " (source: %s)", t.Source)
			}
			b.WriteString("\n")
			var gone, unknown, skipped []string
			for _, item := range t.Items {
				switch {
				case item.Skipped:
					skipped = append(skipped, item.Kind+" "+item.Item)
				case !item.Checked:
					unknown = append(unknown, item.Kind+" "+item.Item)
				case !item.Present:
					gone = append(gone, item.Kind+" "+item.Item)
				}
			}
			unseen := len(unknown) + len(skipped)
			state := fmt.Sprintf("%d item(s), all there", len(t.Items))
			if len(gone) > 0 {
				state = fmt.Sprintf("%d of %d item(s) there; gone: %s", len(t.Items)-len(gone)-unseen, len(t.Items), strings.Join(gone, ", "))
			} else if unseen > 0 {
				state = fmt.Sprintf("%d of %d item(s) there", len(t.Items)-unseen, len(t.Items))
			}
			if len(unknown) > 0 {
				state += "; could not check: " + strings.Join(unknown, ", ")
			}
			if len(skipped) > 0 {
				state += "; skipped, on a network file system (never looked at): " + strings.Join(skipped, ", ")
			}
			if t.Since != "" {
				state = "since " + t.Since + "; " + state
			}
			fmt.Fprintf(&b, "      %s\n", state)
			for _, item := range t.Items {
				if item.Hint != "" {
					fmt.Fprintf(&b, "      ! %s %s: %s\n", item.Kind, item.Item, item.Hint)
				}
			}
			var listed []string
			for _, item := range t.Items {
				listed = append(listed, item.Kind+" "+item.Item)
			}
			if len(listed) > 0 {
				fmt.Fprintf(&b, "      items: %s\n", strings.Join(listed, ", "))
			}
			if t.Undo != "" {
				fmt.Fprintf(&b, "      undo: %s\n", t.Undo)
			}
			if len(t.ActsOn) > 0 {
				fmt.Fprintf(&b, "      acts on: %s\n", strings.Join(t.ActsOn, ", "))
			}
			if len(t.NotKept) > 0 {
				lost++
				fmt.Fprintf(&b, "      a rebuild would come back without: %s\n", strings.Join(t.NotKept, ", "))
			}
		}
		if lost > 0 {
			b.WriteString("  (a rebuild puts back only the files the fleet file's files list holds)\n")
		}
		if len(m.Unexplained) > 0 {
			fmt.Fprintf(&b, "  nobody explained (%d), grouped by the name they share, else by folder (no reason is guessed):\n", len(m.Unexplained))
			b.WriteString(textGroups(m.Unexplained, m.Actors, m.RestartDays))
			if m.Windows {
				fmt.Fprintf(&b, "  explain a group: lmice tweaks note NAME -d %s --what TEXT [--why TEXT] --windows KIND:PATTERN (service:NAME, task:\\FOLDER\\*, policy:KEY\\*, startup:..., feature:..., file:...); a reason nobody knows stays out\n", strings.TrimSuffix(m.Machine, "/windows"))
			} else {
				fmt.Fprintf(&b, "  explain a group: lmice tweaks note NAME -d %s --what TEXT [--why TEXT] --path P (or --unit, --package, --kernel, --shell, on a Mac --mac pmset:SETTING); a reason nobody knows stays out\n", m.Machine)
			}
		}
	}
	return b.String()
}
