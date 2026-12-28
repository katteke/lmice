package main

// lmice drill: a rebuild drill's copy on the machine it ran on, and its
// teardown (ADR 0068's addendum).
//
// `lmice fleet rebuild -d SPARE --as DEVICE --drill` proves DEVICE can be
// rebuilt on SPARE. Once it put a server's whole self-hosted stack
// on a spare and nothing took it down: the spare served a stale second Forgejo,
// Jellyfin, Navidrome and RustDesk server for three weeks, kept 20 nightly
// exports (48 GB) and had firewall rules open for it, until it was cleaned
// up by hand. Now a drill ends with a teardown:
//
//   - begin (run by the drill after its prerequisites) records SPARE's state
//     before the drill in ~/.local/state/linuxmice/drill.record there: the
//     units enabled, the containers running, the firewall's added rules,
//     the lmice https sites served, the tailscale serve ports. The drill's
//     restore adds a line for every place it fills (restored=PLACE|ASIDE).
//     A record that is there is kept: it is the state before the first drill.
//   - end stops what the drill started and takes away what it put there:
//     the services of each integration that runs there stopped (its
//     services.stop with all) and every unit its plan (services.plan) puts
//     in place disabled (a boot unit and a backup timer among them, whatever
//     the record says);
//     every unit the drill's steps enabled (drill.enabled, begun empty
//     with the record) and every lmice-* unit enabled since the record
//     disabled, while a unit a package enabled on install stays and is
//     named (a drill begun by an older lmice, without that list, takes
//     every unit enabled since the record for the drill's), containers started
//     since stopped, HTTPS sites added since removed (lmice https remove),
//     firewall rules added since deleted, serve ports added since turned
//     off; the restored copies removed and what was in their places before
//     put back. Then the record is moved aside and the tweak rebuild-drill
//     says what was done and what stays.
//     The timers the drill's first step turned off (drill.timers-off
//     beside the record) stay off, and the plan names them: a standby
//     must not run the device's nightly jobs as the device it copies.
//   - keep marks a standby wanted on purpose (fleet rebuild --drill --keep):
//     the record says kept, and the tweak rebuild-drill says what runs and
//     how to end it.
//   - lmice drill [-d D]... [--fleet] shows which machine holds a drill's
//     copy and what end would take down; exit 4 for one not kept.
//
// The restored copies are removed, not moved aside: they are copies of a
// backup that stays on the device with the backup key and of data that
// lives on the real device; they hold its secrets (the services' settings,
// the sign-in service's database and settings), which must not stay on a spare,
// and a copy moved aside keeps the disk as full as before (a spare: 86%). The
// question says that anything written to them since is lost.
//
// A part the record could not read (user units without a user manager, the
// firewall without sudo) is never compared: nothing the machine had before
// is taken for the drill's. The units lmice reaches the machine through
// (sshd, tailscaled, the network manager) are never turned off.

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/probe"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const drillSchema = "linuxmice.drill.v1"

// drillTweakName is the tweak a teardown and a kept drill are recorded in.
const drillTweakName = "rebuild-drill"

//go:embed drill-probe.sh
var drillProbe string

//go:embed drill-end.sh
var drillEndScript string

// drillStays is what a teardown leaves, in every answer.
const drillStays = "the files the drill put in place from the fleet file (the old ones kept as .bak-fleet-DATE), the unit files of the units it disabled, the code of the integrations it runs, the tools and packages it installed, and whatever the copy wrote outside the places it restored (lmice space -d D shows what fills the disk)"

// drillNeverOff are the units lmice reaches a machine through: a teardown
// never turns them off, whatever the record says.
var drillNeverOff = []string{"ssh.service", "sshd.service", "ssh.socket", "tailscaled.service", "NetworkManager.service", "systemd-networkd.service", "wpa_supplicant.service"}

var (
	drillUnitPattern = matchOnDemand(`^(system|user)\|[A-Za-z0-9@._:\\-]{1,200}$`)
	// A ufw rule as `ufw show added` prints it, with nothing a shell reads
	// beyond words and single quotes; a forwarding rule (ufw route) too.
	drillRulePattern = matchOnDemand(`^ufw (route )?(allow|limit|deny|reject) [A-Za-z0-9 ._:/,'=-]{1,400}$`)
	drillNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	drillAside       = regexp.MustCompile(`^\.pre-restore-[0-9-]{1,40}$`)
)

// RestoredPlace is a place the drill's restore filled, and where what was
// there before went (empty: nothing was there).
type RestoredPlace struct {
	Place string `json:"place"`
	Aside string `json:"aside,omitempty"`
}

// DrillStop is an integration whose services a teardown stops: its
// component id, its name and the line that stops every one of them.
type DrillStop struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Line string `json:"line"`
}

// DrillPlan is what a teardown does on the machine.
type DrillPlan struct {
	// Stop: the integrations whose services stop.
	Stop       []DrillStop     `json:"stop"`
	Units      []string        `json:"units"`
	Containers []string        `json:"containers"`
	Sites      []string        `json:"https_sites"`
	Rules      []string        `json:"firewall_rules"`
	Serve      []int           `json:"serve_ports"`
	Restored   []RestoredPlace `json:"restored"`
	// TimersOff: the timers the drill turned off at its start (SCOPE|UNIT),
	// which end leaves off.
	TimersOff []string `json:"timers_left_off"`
	// Notes: what was not compared, and why; items refused.
	Notes []string `json:"notes"`
	Stays string   `json:"stays"`
}

// DrillDevice is one machine's answer.
type DrillDevice struct {
	Device string `json:"device"`
	// Status: copy (it holds a drill's copy), none, offline, refused,
	// unsupported or error; after a change: recorded or already (begin),
	// kept, torn-down or failed (end).
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
	Role   string `json:"role,omitempty"`
	From   string `json:"from,omitempty"`
	Began  string `json:"began,omitempty"`
	// Kept: the day the copy was kept as a standby on purpose.
	Kept   string     `json:"kept,omitempty"`
	Plan   *DrillPlan `json:"plan,omitempty"`
	Done   []string   `json:"done,omitempty"`
	Failed []string   `json:"failed,omitempty"`
	Tweak  string     `json:"tweak,omitempty"`
	// Summary is one line of what was done, for lmice fleet rebuild's step.
	Summary string `json:"summary,omitempty"`
}

// DrillReport is `lmice drill`'s answer.
type DrillReport struct {
	Schema  string        `json:"schema_version"`
	Devices []DrillDevice `json:"devices"`
}

// drillState is what a machine had at one moment: the record's, or now.
type drillState struct {
	read       map[string]bool
	units      []string
	containers []string
	rules      []string
	sites      []string
	serve      []int
}

// drillRead is a machine's read: its record, its state now, the
// integrations that run there and the units their plans put in place.
type drillRead struct {
	record                  bool
	role, from, began, kept string
	restored                []RestoredPlace
	refused                 []string
	was, now                drillState
	runs                    []string
	plansRead               map[string]bool
	planned                 []string
	timersOff               []string
	// enabledList: the drill keeps the list of units it enabled
	// (drill.enabled, from lmice 2026-12-07 on); enabled is that list.
	enabledList bool
	enabled     []string
}

// cmdDrill is `lmice drill` in the command table (main.go): its help and how it runs.
var cmdDrill = Command{
	Name:    "drill",
	About:   "A rebuild drill's copy on the machine it ran on (lmice fleet rebuild --drill), read-only: whose role, since when, whether it was kept as a standby on purpose, and what `end` takes down; `end` tears it down: the services of each integration running there stopped and every unit its plan puts in place disabled (a boot unit and backup timer too), the units, containers, HTTPS sites, firewall rules and serve ports added since the drill's record taken away, the restored copies removed and what was in their places put back, recorded as the tweak rebuild-drill; `keep` records a standby wanted on purpose; `begin` records the machine's state before a drill (fleet rebuild --drill runs it, and end with it unless --keep); exit 4 for a copy not kept",
	Example: "lmice drill --fleet; lmice drill -d D; lmice drill end -d D -n; lmice drill end -d D -y; lmice drill keep -d D --why TEXT -y",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Options: -d/--device D (repeatable), --fleet (every device), -o json; end: -d D (one), -y, -n (shows what it would take down, changes nothing); keep: -d D (one), --why TEXT (the tweak's reason; empty when not known), -y, -n; begin: -d D (one), --as DEVICE (whose drill), -y\n",
	run:     runDrill,
}

func runDrill(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 0 {
		switch opts.Rest[0] {
		case "begin":
			return drillBegin(opts, opts.Rest[1:], out)
		case "end":
			return drillEnd(opts, opts.Rest[1:], out)
		case "keep":
			return drillKeep(opts, opts.Rest[1:], out)
		}
		return cli.UsageError(fmt.Sprintf("lmice drill: unexpected %q (usage: lmice drill [-d D]... [--fleet] [-o json]; lmice drill end -d D [-y|-n]; lmice drill keep -d D [--why TEXT] [-y|-n]; lmice drill begin -d D --as DEVICE [-y])", opts.Rest[0]))
	}
	this, targets, err := reportTargets(opts, false)
	if err != nil {
		return err
	}
	report := DrillReport{Schema: drillSchema, Devices: eachMachine(targets, func(m Machine) DrillDevice { return drillLook(m, this) })}
	if opts.JSON {
		err = cli.WriteJSON(out, report)
	} else {
		_, err = io.WriteString(out, textDrill(report))
	}
	if err != nil {
		return err
	}
	for _, d := range report.Devices {
		if d.Status == "copy" && d.Kept == "" {
			return cli.ErrFound
		}
	}
	return nil
}

// drillLook reads one machine for lmice drill.
func drillLook(m Machine, this string) DrillDevice {
	d := DrillDevice{Device: m.ID}
	switch {
	case m.Refused != "":
		d.Status, d.Detail = "refused", m.Refused
		return d
	case m.Windows:
		d.Status, d.Detail = "unsupported", "a Windows PC is not rebuilt from the fleet file"
		return d
	case m.ID != this && m.leftAlone() != "":
		d.Status, d.Detail = "offline", m.leftAlone()
		return d
	}
	r, err := drillReadOn(m, this)
	if err != nil {
		d.Status, d.Detail = "error", strings.TrimPrefix(err.Error(), m.ID+": ")
		return d
	}
	return drillDevice(m.ID, r)
}

// drillDevice is a machine's answer from its read: the plan when it holds
// a drill's copy.
func drillDevice(machine string, r drillRead) DrillDevice {
	d := DrillDevice{Device: machine, Status: "none", Detail: "no rebuild drill's copy (lmice fleet rebuild --drill records one)"}
	if !r.record {
		return d
	}
	plan := planDrill(r)
	d.Status, d.Detail, d.Role, d.From, d.Began, d.Kept, d.Plan = "copy", "", r.role, r.from, r.began, r.kept, &plan
	return d
}

// drillScript is the probe with its variables above it, and plans: a call
// for each integration that runs services (drillIntegrations).
func drillScript(mode, role, from string) string {
	var plans strings.Builder
	plans.WriteString("plans() {\n")
	for _, a := range drillIntegrations() {
		plans.WriteString("  plan")
		for _, w := range append([]string{a.File, a.Command, a.State}, a.Caps[servicesPlan]...) {
			plans.WriteString(" " + shellQuote(w))
		}
		plans.WriteString("\n")
	}
	plans.WriteString("  :\n}\n")
	return fmt.Sprintf("MODE=%s\nROLE=%s\nFROM=%s\n", shellQuote(mode), shellQuote(role), shellQuote(from)) + plans.String() + drillProbe
}

// drillIntegrations are the integrations a drill's copy can run services
// of: each component answering services.plan with its state folder (a
// teardown takes down whatever ran, so none is left out as turned off).
func drillIntegrations() []bridgeAnswer {
	var out []bridgeAnswer
	for _, a := range bridgesFor(componentsDir(), servicesPlan, nil) {
		if cli.PlainName(a.File) && strings.HasPrefix(a.State, "/") {
			out = append(out, a)
		}
	}
	return out
}

func drillReadOn(m Machine, this string) (drillRead, error) {
	output, err := wholeAnswer(m, this, drillScript("read", "", ""), "", 90*time.Second)
	if err != nil {
		return drillRead{}, err
	}
	if !strings.Contains(output, "done=ok") {
		return drillRead{}, fmt.Errorf("%s: the drill's read did not finish: %s", m.ID, cmp.Or(lastLine(output), "no answer"))
	}
	return parseDrillRead(output), nil
}

// parseDrillRead reads the probe's read.
func parseDrillRead(raw string) drillRead {
	r := drillRead{was: drillState{read: map[string]bool{}}, now: drillState{read: map[string]bool{}}, plansRead: map[string]bool{}}
	serve := map[*drillState]string{}
	for _, line := range rustLines(raw) {
		state := (*drillState)(nil)
		switch {
		case strings.HasPrefix(line, "was."):
			line, state = line[4:], &r.was
			r.record = true
		case strings.HasPrefix(line, "now."):
			line, state = line[4:], &r.now
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if state == nil {
			switch key {
			case "runs":
				if cli.PlainName(value) && !slices.Contains(r.runs, value) {
					r.runs = append(r.runs, value)
				}
			case "read":
				if id, ok := strings.CutPrefix(value, "plan|"); ok {
					r.plansRead[id] = true
				}
			case "planned":
				if drillUnitPattern(value) {
					r.planned = append(r.planned, value)
				}
			case "timeroff":
				if drillUnitPattern(value) && !slices.Contains(r.timersOff, value) {
					r.timersOff = append(r.timersOff, value)
				}
			case "enabledlist":
				r.enabledList = true
			case "drillenabled":
				if drillUnitPattern(value) && !slices.Contains(r.enabled, value) {
					r.enabled = append(r.enabled, value)
				}
			}
			continue
		}
		switch key {
		case "role":
			r.role = value
		case "from":
			r.from = value
		case "began":
			r.began = value
		case "kept":
			if r.kept == "" {
				r.kept = value
			}
		case "restored":
			if p, ok := restoredPlace(value); ok {
				r.restored = append(r.restored, p)
			} else {
				r.refused = append(r.refused, value)
			}
		case "read":
			state.read[value] = true
		case "unit":
			state.units = append(state.units, value)
		case "container":
			state.containers = append(state.containers, value)
		case "ufw":
			state.rules = append(state.rules, value)
		case "site":
			state.sites = append(state.sites, value)
		case "serve":
			serve[state] = value
		}
	}
	for _, state := range []*drillState{&r.was, &r.now} {
		if !state.read["serve"] {
			continue
		}
		ports, ok := servePorts(serve[state])
		if !ok {
			delete(state.read, "serve")
		}
		state.serve = ports
	}
	return r
}

// servePorts is the HTTPS ports in `tailscale serve status --json`; false
// when it does not read as that.
func servePorts(raw string) ([]int, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, true
	}
	var config struct {
		TCP map[string]struct {
			HTTPS bool `json:"HTTPS"`
		} `json:"TCP"`
		Web map[string]json.RawMessage `json:"Web"`
	}
	if json.Unmarshal([]byte(raw), &config) != nil {
		return nil, false
	}
	set := map[int]bool{}
	add := func(port string) {
		if n, err := strconv.Atoi(port); err == nil && n > 0 && n < 65536 {
			set[n] = true
		}
	}
	for port, handler := range config.TCP {
		if handler.HTTPS {
			add(port)
		}
	}
	for host := range config.Web {
		if i := strings.LastIndexByte(host, ':'); i >= 0 {
			add(host[i+1:])
		}
	}
	ports := make([]int, 0, len(set))
	for n := range set {
		ports = append(ports, n)
	}
	sort.Ints(ports)
	return ports, true
}

// restoredPlace reads a restored=PLACE|ASIDE line, refusing a place that is
// not deep inside a folder (so a damaged record can never remove / or a
// home) or an aside that is not the place's .pre-restore-STAMP.
func restoredPlace(value string) (RestoredPlace, bool) {
	place, aside, _ := strings.Cut(value, "|")
	ok := filepath.IsAbs(place) && filepath.Clean(place) == place && strings.Count(place, "/") >= 3 &&
		!strings.ContainsAny(place, "\x00\n")
	if aside != "" {
		ok = ok && strings.HasPrefix(aside, place) && drillAside.MatchString(aside[len(place):])
	}
	return RestoredPlace{Place: place, Aside: aside}, ok
}

// planDrill is what end takes down, from a machine's read.
func planDrill(r drillRead) DrillPlan {
	p := DrillPlan{Stop: []DrillStop{}, Units: []string{}, Containers: []string{}, Sites: []string{}, Rules: []string{}, Serve: []int{}, Restored: []RestoredPlace{}, TimersOff: append([]string{}, r.timersOff...), Notes: []string{}, Stays: drillStays}
	notRead := func(what, part string) bool {
		switch {
		case !r.was.read[part]:
			p.Notes = append(p.Notes, what+": not read before the drill, so not compared and left as they are")
		case !r.now.read[part]:
			p.Notes = append(p.Notes, what+": could not be read now, so not compared and left as they are")
		default:
			return false
		}
		return true
	}
	units := map[string]bool{}
	for _, u := range r.planned {
		units[u] = true
	}
	for _, id := range r.runs {
		a, ok := componentNamed(componentsDir(), id)
		name := cmp.Or(a.Name, id)
		line := append(append([]string{a.Command}, a.Caps[servicesStop]...), "all")
		plain := len(a.Caps[servicesStop]) > 0
		for _, w := range line {
			plain = plain && plainWord.MatchString(w)
		}
		if ok && plain {
			p.Stop = append(p.Stop, DrillStop{ID: id, Name: name, Line: strings.Join(line, " ")})
		} else {
			p.Notes = append(p.Notes, name+"'s services: no component file here says how to stop them, so they are left as they are")
		}
		if !r.plansRead[id] {
			p.Notes = append(p.Notes, fmt.Sprintf("%s's units: %s did not answer, so only the units the drill enabled are disabled", name, askLine(a, servicesPlan)))
		}
	}
	// What the drill enabled: the units its steps enabled from the fleet
	// entry (drill.enabled) and lmice's own. A unit a package enabled on
	// install (a driver's, pulled in by a package the setup put in) is no
	// part of the drill and stays as it is, named. A drill begun by an
	// older lmice has no list: every unit enabled since the record is
	// taken for the drill's, as before.
	for _, u := range r.enabled {
		units[u] = true
	}
	if !r.enabledList {
		p.Notes = append(p.Notes, "this drill has no list of the units it enabled (begun by an older lmice), so every unit enabled since the record is disabled")
	}
	var packages []string
	for _, scope := range []string{"system", "user"} {
		if notRead(scope+" units", "units-"+scope) {
			continue
		}
		for _, u := range missingFrom(r.now.units, r.was.units) {
			if !strings.HasPrefix(u, scope+"|") || !drillUnitPattern(u) {
				continue
			}
			name := u[len(scope)+1:]
			// The units lmice reaches the machine through go with the
			// rest, to be named as left on below.
			if !r.enabledList || strings.HasPrefix(name, "lmice-") || slices.Contains(drillNeverOff, name) {
				units[u] = true
			} else if !units[u] {
				packages = append(packages, u)
			}
		}
	}
	if len(packages) > 0 {
		p.Notes = append(p.Notes, "left enabled: "+strings.Join(packages, ", ")+" (enabled since the drill began, not by the drill: a package's install)")
	}
	for u := range units {
		if slices.Contains(drillNeverOff, u[strings.IndexByte(u, '|')+1:]) {
			p.Notes = append(p.Notes, "left on: "+u+" (lmice reaches the machine through it)")
			continue
		}
		p.Units = append(p.Units, u)
	}
	sort.Strings(p.Units)
	sort.Strings(p.Notes)
	if !notRead("containers", "containers") {
		for _, c := range missingFrom(r.now.containers, r.was.containers) {
			if drillNamePattern.MatchString(c) {
				p.Containers = append(p.Containers, c)
			}
		}
	}
	for _, s := range missingFrom(r.now.sites, r.was.sites) {
		if drillNamePattern.MatchString(s) {
			p.Sites = append(p.Sites, s)
		}
	}
	if !notRead("firewall rules", "ufw") {
		for _, rule := range missingFrom(r.now.rules, r.was.rules) {
			if drillRulePattern(rule) && strings.Count(rule, "'")%2 == 0 {
				p.Rules = append(p.Rules, rule)
			} else {
				p.Notes = append(p.Notes, "a firewall rule that does not read as ufw's is left as it is: "+rule)
			}
		}
	}
	if !notRead("tailscale serve ports", "serve") {
		for _, port := range r.now.serve {
			if !slices.Contains(r.was.serve, port) {
				p.Serve = append(p.Serve, port)
			}
		}
	}
	for i := len(r.restored) - 1; i >= 0; i-- {
		p.Restored = append(p.Restored, r.restored[i])
	}
	for _, line := range r.refused {
		p.Notes = append(p.Notes, "a restored place in the record that lmice does not remove (not deep inside a folder, or an unexpected aside): "+line)
	}
	return p
}

// missingFrom is what now has that before lacks, in now's order, once each.
func missingFrom(now, before []string) []string {
	had := map[string]bool{}
	for _, s := range before {
		had[s] = true
	}
	var out []string
	for _, s := range now {
		if !had[s] {
			out = append(out, s)
			had[s] = true
		}
	}
	return out
}

func (p DrillPlan) empty() bool {
	return len(p.Stop)+len(p.Units)+len(p.Containers)+len(p.Sites)+len(p.Rules)+len(p.Serve)+len(p.Restored) == 0
}

// drillTarget is the one Linux machine a drill's change is for.
func drillTarget(opts cli.Options, usage string) (string, Machine, error) {
	if len(opts.Devices) != 1 || opts.Fleet {
		return "", Machine{}, cli.UsageError("which machine? one -d D: " + usage)
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return "", Machine{}, err
	}
	m, err := findMachine(machines, opts.Devices[0])
	if err != nil {
		return "", Machine{}, err
	}
	switch {
	case m.Refused != "":
		return "", Machine{}, fmt.Errorf("%s: %s", m.ID, m.Refused)
	case m.Windows:
		return "", Machine{}, fmt.Errorf("%s is a Windows PC: a rebuild drill runs on a Linux machine", m.ID)
	}
	return this, m, nil
}

// drillWords reads a drill verb's own words: --as DEVICE (begin) and
// --why TEXT (keep), refusing the rest.
func drillWords(args []string, usage string) (role, why string, err error) {
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--as" && i+1 < len(args):
			i++
			role = args[i]
			if !cli.PlainName(role) {
				return "", "", cli.UsageError(fmt.Sprintf("%q is not a device name", role))
			}
		case args[i] == "--why" && i+1 < len(args):
			i++
			why = strings.TrimSpace(args[i])
			if strings.ContainsAny(why, "\x00\r\n") || len(why) > 1000 {
				return "", "", cli.UsageError("--why is one line of at most 1000 characters")
			}
		default:
			return "", "", cli.UsageError(fmt.Sprintf("unexpected %q: %s", args[i], usage))
		}
	}
	return role, why, nil
}

// drillBegin: `lmice drill begin -d D --as DEVICE [-y|-n]`, run by lmice
// fleet rebuild --drill (and fleet apply and restore with --drill).
func drillBegin(opts cli.Options, args []string, out io.Writer) (err error) {
	usage := "lmice drill begin -d D --as DEVICE -y"
	role, why, err := drillWords(args, usage)
	switch {
	case err != nil:
		return err
	case role == "" || why != "":
		return cli.UsageError("whose drill? --as DEVICE, and no --why: " + usage)
	}
	this, m, err := drillTarget(opts, usage)
	if err != nil {
		return err
	}
	if role == m.ID {
		// Its teardown takes down every unit the integrations put in place:
		// on the device itself that is its own services.
		return cli.UsageError(fmt.Sprintf("a drill proves a rebuild on another machine: %s cannot hold a drill of itself (its teardown would take down its own services)", m.ID))
	}
	question := fmt.Sprintf("Record %s's state before %s's rebuild drill (its enabled units, running containers, firewall rules, HTTPS sites and serve ports, in ~/.local/state/linuxmice/drill.record there), so lmice drill end takes down only what the drill starts?", m.ID, role)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("drill.begin", question, err) }()
	output, _, err := scriptOn(m, this, drillScript("begin", role, platform.DeviceName(this)), "", 90*time.Second)
	if err != nil {
		return err
	}
	values := lineValues(output)
	d := DrillDevice{Device: m.ID, Role: role}
	switch {
	case values["error"] != "":
		return fmt.Errorf("%s: %s", m.ID, values["error"])
	case values["recorded"] != "":
		d.Status, d.From = "recorded", platform.DeviceName(this)
		d.Summary = fmt.Sprintf("%s's state before the drill recorded in %s", m.ID, values["recorded"])
	case values["kept"] != "":
		// ROLE|BEGAN|KEPT of the record that is there.
		parts := append(strings.Split(values["kept"], "|"), "", "")
		d.Status, d.Role, d.Began, d.Kept = "already", parts[0], parts[1], parts[2]
		d.Summary = fmt.Sprintf("%s already holds the record of %s's drill begun %s (the state before the first drill), kept", m.ID, cmp.Or(d.Role, "a"), cmp.Or(d.Began, "earlier"))
		if d.Kept != "" {
			d.Summary += fmt.Sprintf("; that copy was kept as a standby on %s, and this drill's teardown takes it down too", d.Kept)
		}
	default:
		return fmt.Errorf("%s: the record was not confirmed: %s", m.ID, cmp.Or(lastLine(output), "no answer"))
	}
	if opts.JSON {
		return cli.WriteJSON(out, d)
	}
	_, err = fmt.Fprintln(out, d.Summary)
	return err
}

// drillHTTPSRemove takes one lmice https site off the machine, with lmice
// https remove (nginx and its firewall rules); tests replace it.
var drillHTTPSRemove = func(device, site string) error {
	cmd := exec.Command(lmiceBinary(), "--yes", "https", "remove", site, "--device", device)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s", cmp.Or(lastLine(string(output)), err.Error()))
	}
	return nil
}

// drillEnd: `lmice drill end -d D [-y|-n]`.
func drillEnd(opts cli.Options, args []string, out io.Writer) (err error) {
	usage := "lmice drill end -d D -y"
	if len(args) > 0 {
		return cli.UsageError(fmt.Sprintf("unexpected %q: %s", args[0], usage))
	}
	this, m, err := drillTarget(opts, usage)
	if err != nil {
		return err
	}
	r, err := drillReadOn(m, this)
	if err != nil {
		return err
	}
	d := drillDevice(m.ID, r)
	if d.Status == "none" {
		d.Summary = fmt.Sprintf("%s holds no rebuild drill's record: nothing to take down", m.ID)
		return writeDrillResult(opts, out, d)
	}
	question := drillQuestion(d)
	switch asked := cli.Approve(opts, question); {
	case errors.Is(asked, cli.ErrPlanned):
		return writeDrillResult(opts, out, d)
	case asked != nil:
		if err := writeDrillResult(opts, out, d); err != nil {
			return err
		}
		return cli.Answered{Err: asked}
	}
	defer func() { changes.RecordApproved("drill.end", question, err) }()
	d = endDrillOn(m, this, d, time.Now())
	what := drillEndWhat(d)
	d.Tweak = saveTweak(m.ID, Tweak{Name: drillTweakName, What: what, Why: "lmice fleet rebuild --drill proves a rebuild on another machine; its copy is taken down afterwards so it never runs beside the real device", Since: backupDate(), Units: drillUnitNames(d.Plan.Units)}, "lmice drill", false)
	if err := writeDrillResult(opts, out, d); err != nil {
		return err
	}
	if len(d.Failed) > 0 {
		return cli.Answered{Err: fmt.Errorf("%s: %d step(s) of the teardown failed; lmice drill end -d %s -y tries them again", m.ID, len(d.Failed), m.ID)}
	}
	return nil
}

// drillQuestion asks for a teardown, naming every kind of thing it takes down.
func drillQuestion(d DrillDevice) string {
	p := d.Plan
	var parts []string
	for _, s := range p.Stop {
		parts = append(parts, "stop "+s.Name+"'s services")
	}
	count := func(n int, what string) {
		if n > 0 {
			parts = append(parts, fmt.Sprintf(what, n))
		}
	}
	count(len(p.Units), "disable %d unit(s)")
	count(len(p.Containers), "stop %d container(s)")
	count(len(p.Sites), "remove %d HTTPS site(s)")
	count(len(p.Rules), "delete %d firewall rule(s)")
	count(len(p.Serve), "turn off %d serve port(s)")
	if len(p.Restored) > 0 {
		parts = append(parts, fmt.Sprintf("remove %d restored cop(ies) of %s's backup (anything written to them since is lost) and put back what was in their places before", len(p.Restored), cmp.Or(d.Role, "the device")))
	}
	if len(parts) == 0 {
		parts = append(parts, "nothing the drill started is up, so only its record is moved aside")
	}
	if len(p.TimersOff) > 0 {
		parts = append(parts, fmt.Sprintf("and leave off the %d timer(s) the drill turned off (%s)", len(p.TimersOff), strings.Join(drillUnitNames(p.TimersOff), ", ")))
	}
	kept := ""
	if d.Kept != "" {
		kept = fmt.Sprintf(", kept as a standby since %s", d.Kept)
	}
	return fmt.Sprintf("Tear down %s's rebuild drill on %s (begun %s from %s%s): %s?", cmp.Or(d.Role, "a device"), d.Device, cmp.Or(d.Began, "earlier"), cmp.Or(d.From, "another device"), kept, strings.Join(parts, ", "))
}

// endDrillOn runs the teardown: the HTTPS sites through lmice https remove,
// then the rest in one script on the machine.
func endDrillOn(m Machine, this string, d DrillDevice, now time.Time) DrillDevice {
	p := d.Plan
	for _, site := range p.Sites {
		if err := drillHTTPSRemove(m.ID, site); err != nil {
			d.Failed = append(d.Failed, fmt.Sprintf("lmice https remove %s -d %s: %v", site, m.ID, err))
		} else {
			d.Done = append(d.Done, "removed the HTTPS site "+site)
		}
	}
	output, _, err := scriptOn(m, this, drillEndText(*p, now), "", 20*time.Minute)
	if err != nil {
		d.Failed = append(d.Failed, err.Error())
	}
	for _, kv := range probe.Lines(output) {
		key, value := kv.Key, kv.Value
		switch key {
		case "error":
			d.Failed = append(d.Failed, value)
		case "failed":
			d.Failed = append(d.Failed, value)
		case "down":
			name := value
			for _, s := range p.Stop {
				if s.Line == value {
					name = s.Name
				}
			}
			d.Done = append(d.Done, "stopped "+name+"'s services ("+value+")")
		case "disabled":
			d.Done = append(d.Done, "disabled the "+strings.Replace(value, "|", " unit ", 1))
		case "stopped":
			d.Done = append(d.Done, "stopped the "+value)
		case "deleted":
			d.Done = append(d.Done, "deleted the firewall rule "+value)
		case "serveoff":
			d.Done = append(d.Done, "turned tailscale serve off on port "+value)
		case "removed":
			d.Done = append(d.Done, "removed the restored copy "+value)
		case "putback":
			d.Done = append(d.Done, "put back what was in "+value+" before the drill")
		case "ended":
			d.Done = append(d.Done, "moved the drill's record aside as "+value)
		}
	}
	if !strings.Contains(output, "done=") && err == nil {
		d.Failed = append(d.Failed, "the teardown did not finish: "+cmp.Or(lastLine(output), "no answer"))
	}
	d.Status = "torn-down"
	if len(d.Failed) > 0 {
		d.Status = "failed"
	}
	d.Summary = drillSummary(d)
	return d
}

// drillEndText is the teardown script with the plan above it.
func drillEndText(p DrillPlan, now time.Time) string {
	lines := func(items []string) string { return shellQuote(strings.Join(items, "\n")) }
	var stop, ports, restored []string
	for _, s := range p.Stop {
		stop = append(stop, s.Line)
	}
	for _, n := range p.Serve {
		ports = append(ports, strconv.Itoa(n))
	}
	for _, r := range p.Restored {
		restored = append(restored, r.Place+"|"+r.Aside)
	}
	return fmt.Sprintf("STOP=%s\nUNITS=%s\nCONTAINERS=%s\nRULES=%s\nPORTS=%s\nRESTORED=%s\nSTAMP=%s\n", lines(stop), lines(p.Units), lines(p.Containers), lines(p.Rules), lines(ports), lines(restored), now.UTC().Format("20060102-150405")) + drillEndScript
}

// drillSummary is one line of what a teardown did, every unit, site,
// container and port named; rules and copies counted (-o json lists them).
func drillSummary(d DrillDevice) string {
	var units, rest []string
	rules, removed, putBack := 0, 0, 0
	for _, line := range d.Done {
		switch {
		case strings.HasPrefix(line, "disabled the "):
			units = append(units, line[strings.LastIndexByte(line, ' ')+1:])
		case strings.HasPrefix(line, "deleted the firewall rule"):
			rules++
		case strings.HasPrefix(line, "removed the restored copy"):
			removed++
		case strings.HasPrefix(line, "put back what was in"):
			putBack++
		case strings.HasPrefix(line, "moved the drill's record"):
		default:
			rest = append(rest, line)
		}
	}
	if len(units) > 0 {
		rest = append(rest, "disabled "+strings.Join(units, ", "))
	}
	if rules > 0 {
		rest = append(rest, fmt.Sprintf("deleted %d firewall rule(s)", rules))
	}
	if removed > 0 {
		rest = append(rest, fmt.Sprintf("removed %d restored cop(ies), put back %d", removed, putBack))
	}
	summary := cmp.Or(strings.Join(rest, "; "), "nothing was up")
	if len(d.Failed) > 0 {
		summary += "; FAILED: " + strings.Join(d.Failed, "; ")
	}
	return summary
}

// drillEndWhat is the tweak's what after a teardown.
func drillEndWhat(d DrillDevice) string {
	return fmt.Sprintf("%s's rebuild drill (begun %s from %s) torn down on %s with lmice drill end: %s. Left: %s", cmp.Or(d.Role, "a device"), cmp.Or(d.Began, "earlier"), cmp.Or(d.From, "another device"), backupDate(), d.Summary, drillStays)
}

// drillUnitNames are a plan's units without their scope, for a tweak.
func drillUnitNames(units []string) []string {
	var names []string
	for _, u := range units {
		names = append(names, u[strings.IndexByte(u, '|')+1:])
	}
	return names
}

// drillKeep: `lmice drill keep -d D [--why TEXT] [-y|-n]`, run by lmice
// fleet rebuild --drill --keep.
func drillKeep(opts cli.Options, args []string, out io.Writer) (err error) {
	usage := "lmice drill keep -d D [--why TEXT] -y"
	role, why, err := drillWords(args, usage)
	switch {
	case err != nil:
		return err
	case role != "":
		return cli.UsageError("keep takes no --as: " + usage)
	}
	this, m, err := drillTarget(opts, usage)
	if err != nil {
		return err
	}
	r, err := drillReadOn(m, this)
	if err != nil {
		return err
	}
	d := drillDevice(m.ID, r)
	if d.Status == "none" {
		return fmt.Errorf("%s holds no rebuild drill's record, so there is no drill to keep", m.ID)
	}
	what := drillKeptWhat(d)
	question := fmt.Sprintf("Keep %s's rebuild drill on %s running as a standby on purpose? It is recorded as the tweak %s (%s).", cmp.Or(d.Role, "a device"), m.ID, drillTweakName, what)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("drill.keep", question, err) }()
	script := fmt.Sprintf(`f="$HOME/.local/state/linuxmice/drill.record"
[ -f "$f" ] || { echo "error=no drill record at $f"; exit 1; }
grep -q '^kept=' "$f" || printf 'kept=%%s\n' %s >>"$f" || { echo "error=could not write $f"; exit 1; }
echo "kept=$(sed -n 's/^kept=//p' "$f" | head -n 1)"
`, shellQuote(backupDate()))
	output, _, err := scriptOn(m, this, script, "", 60*time.Second)
	if err != nil {
		return err
	}
	values := lineValues(output)
	if values["error"] != "" {
		return fmt.Errorf("%s: %s", m.ID, values["error"])
	}
	if values["kept"] == "" {
		return fmt.Errorf("%s: keeping was not confirmed: %s", m.ID, cmp.Or(lastLine(output), "no answer"))
	}
	d.Status, d.Kept = "kept", values["kept"]
	var places []string
	for _, p := range d.Plan.Restored {
		if !slices.Contains(places, p.Place) {
			places = append(places, p.Place)
		}
	}
	d.Tweak = saveTweak(m.ID, Tweak{Name: drillTweakName, What: what, Why: why, Since: d.Kept, Undo: "lmice drill end -d " + m.ID + " -y", Units: drillUnitNames(d.Plan.Units), Paths: places}, "lmice drill", false)
	d.Summary = fmt.Sprintf("kept as a standby on purpose since %s (tweak %s %s); lmice drill end -d %s -y takes it down", d.Kept, drillTweakName, d.Tweak, m.ID)
	return writeDrillResult(opts, out, d)
}

// drillKeptWhat is the tweak's what for a standby kept on purpose.
func drillKeptWhat(d DrillDevice) string {
	p := d.Plan
	var up []string
	for _, s := range p.Stop {
		up = append(up, s.Name+"'s services")
	}
	if len(p.Units) > 0 {
		up = append(up, "the units "+strings.Join(drillUnitNames(p.Units), ", "))
	}
	if len(p.Containers) > 0 {
		up = append(up, "the containers "+strings.Join(p.Containers, ", "))
	}
	if len(p.Sites) > 0 {
		up = append(up, "the HTTPS sites "+strings.Join(p.Sites, ", "))
	}
	if len(p.Rules) > 0 {
		up = append(up, fmt.Sprintf("%d firewall rule(s)", len(p.Rules)))
	}
	if len(p.Serve) > 0 {
		var ports []string
		for _, n := range p.Serve {
			ports = append(ports, strconv.Itoa(n))
		}
		up = append(up, "tailscale serve on "+strings.Join(ports, ", "))
	}
	if len(p.Restored) > 0 {
		up = append(up, fmt.Sprintf("%d restored cop(ies) of its backup", len(p.Restored)))
	}
	return fmt.Sprintf("%s's rebuild drill (begun %s from %s) kept running here as a standby on purpose: %s; lmice drill end -d %s -y tears it down", cmp.Or(d.Role, "a device"), cmp.Or(d.Began, "earlier"), cmp.Or(d.From, "another device"), cmp.Or(strings.Join(up, "; "), "nothing of it is up"), d.Device)
}

func writeDrillResult(opts cli.Options, out io.Writer, d DrillDevice) error {
	if opts.JSON {
		return cli.WriteJSON(out, d)
	}
	_, err := io.WriteString(out, textDrill(DrillReport{Devices: []DrillDevice{d}}))
	return err
}

func textDrill(r DrillReport) string {
	var b strings.Builder
	for _, d := range r.Devices {
		switch d.Status {
		case "copy", "kept", "torn-down", "failed":
		default:
			line := cmp.Or(d.Summary, cmp.Or(d.Detail, d.Status))
			if !strings.HasPrefix(line, d.Device+" ") {
				line = d.Device + ": " + line
			}
			fmt.Fprintln(&b, line)
			continue
		}
		head := fmt.Sprintf("%s's rebuild drill, begun %s from %s", cmp.Or(d.Role, "a device"), cmp.Or(d.Began, "earlier"), cmp.Or(d.From, "another device"))
		switch {
		case d.Status == "torn-down":
			head += ": torn down"
		case d.Status == "failed":
			head += ": the teardown did not finish"
		case d.Kept != "":
			head += fmt.Sprintf("; kept as a standby on purpose since %s (lmice drill end -d %s -y takes it down)", d.Kept, d.Device)
		default:
			head += fmt.Sprintf("; not kept: lmice drill end -d %s -y takes it down", d.Device)
		}
		fmt.Fprintf(&b, "%s: %s\n", d.Device, head)
		if d.Done != nil || d.Failed != nil {
			for _, line := range d.Done {
				fmt.Fprintf(&b, "  done    %s\n", line)
			}
			for _, line := range d.Failed {
				fmt.Fprintf(&b, "  FAILED  %s\n", line)
			}
		} else if p := d.Plan; p != nil {
			row := func(what string, items []string) {
				if len(items) > 0 {
					fmt.Fprintf(&b, "  %-18s %s\n", what, strings.Join(items, "; "))
				}
			}
			var stop []string
			for _, s := range p.Stop {
				stop = append(stop, s.Name+"'s services ("+s.Line+")")
			}
			row("stop", stop)
			row("disable", p.Units)
			row("stop containers", p.Containers)
			row("remove HTTPS", p.Sites)
			row("delete rules", p.Rules)
			var ports, copies []string
			for _, n := range p.Serve {
				ports = append(ports, strconv.Itoa(n))
			}
			for _, c := range p.Restored {
				if c.Aside != "" {
					copies = append(copies, c.Place+" (put back: "+c.Aside+")")
				} else {
					copies = append(copies, c.Place)
				}
			}
			row("serve off", ports)
			row("remove copies", copies)
			if p.empty() {
				fmt.Fprintf(&b, "  %-18s %s\n", "up", "nothing the drill started")
			}
		}
		// The plan and the teardown name alike what end leaves as it is.
		if p := d.Plan; p != nil {
			if len(p.TimersOff) > 0 {
				fmt.Fprintf(&b, "  %-18s %s\n", "timers left off", strings.Join(p.TimersOff, ", ")+": the drill turned them off at its start, and end does not turn them on (a standby must not run the device's nightly jobs as the device it copies); turn one on by hand only where the copy takes over")
			}
			if len(p.Notes) > 0 {
				fmt.Fprintf(&b, "  %-18s %s\n", "note", strings.Join(p.Notes, "; "))
			}
			fmt.Fprintf(&b, "  %-18s %s\n", "stays", strings.ReplaceAll(p.Stays, " -d D ", " -d "+d.Device+" "))
		}
		if d.Tweak != "" {
			fmt.Fprintf(&b, "  %-18s %s %s\n", "tweak", drillTweakName, d.Tweak)
		}
	}
	return b.String()
}
