package main

// Units that act on others, and restarts whoever causes them (ADR 0112,
// ADR 0115). A timer added by hand on a server restarted tailscaled about
// daily for 40 days and reconnected the network 21 times; LinuxMice listed
// its three files among the changes nobody explained and nothing said what
// it did or how often (lmice should have caught that watchdog).
//
// Two read-only scripts run on the machine. actors.sh reads each unit a
// person added, and the scripts its Exec lines run, for the commands that
// restart, stop or kill other units, take the network down, reboot, restart
// containers or kill processes; only the action and its target leave the
// machine. restarts.sh reads the journal once (its matches side by side):
// every restart job and systemd's own restarts of system services in the
// last days, the actors' own lines, NetworkManager's audit lines, and the
// package manager's runs from dpkg.log or pacman.log; only times and names leave it.
// Here those become: what each actor acts on (describe, tweaks), how often
// the journal shows it acting (tweaks, Attention), and each service's
// restarts with who did each (events, services logs).
//
// Linux only: describe's probe stops on macOS before it, lmice events says
// a Mac or a Windows PC keeps its log elsewhere, tweaks skips both, and
// services logs reads a launchd agent's or a Windows service's own log
// without a restart history.

import (
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/probe"
	"linuxmice/lmicego/lmiceroot"
)

// actorsScript is actors.sh, kept with lmice-root: its snapshot runs it too.
var actorsScript = lmiceroot.ActorsScript

//go:embed restarts.sh
var restartsScript string

// describeScript is describe's probe with the actors read after it.
func describeScript() string { return describeProbe + "\n" + actorsScript }

// restartScript reads the restarts of the last days (after actors.sh).
func restartScript(days int) string {
	return fmt.Sprintf("\nRESTART_DAYS=%d\n", days) + lmiceroot.PacmanLib + restartsScript
}

// Act is one thing a unit's commands act on, as actors.sh matched it.
type Act struct {
	Unit  string `json:"unit"`
	Scope string `json:"scope"`
	// Verb: restart, stop, start, kill (a unit), network, link, reboot,
	// container-restart|stop|kill|start, kill-process, tailscale.
	Verb string `json:"verb"`
	// Target: a unit, container, process or link name, "?" when a variable
	// names it, or the thing itself ("the network connection").
	Target string `json:"target"`
	// Via: the script it is in, or "unit" for the unit's own Exec line.
	Via string `json:"via"`
}

// actorSet is what actors.sh found on one machine.
type actorSet struct {
	acts []Act
	// triggers: "scope:timer" -> the unit it starts.
	triggers map[string]string
}

func actorKey(scope, unit string) string { return scope + ":" + unit }

// actorsFrom reads actors.sh's lines (runs, acts|triggers, fields...) from
// describe's facts or a probe's raw lines.
func actorsFrom(facts []Fact) actorSet {
	set := actorSet{triggers: map[string]string{}}
	for _, f := range facts {
		switch {
		case f.Key == "acts" && len(f.Fields) >= 5:
			set.acts = append(set.acts, Act{Unit: f.Fields[0], Scope: f.Fields[1], Verb: f.Fields[2], Target: f.Fields[3], Via: f.Fields[4]})
		case f.Key == "triggers" && len(f.Fields) >= 3:
			set.triggers[actorKey(f.Fields[1], f.Fields[0])] = f.Fields[2]
		}
	}
	return set
}

func actorsInRaw(raw string) actorSet {
	var facts []Fact
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) >= 3 && fields[0] == "runs" {
			facts = append(facts, Fact{Key: fields[1], Fields: fields[2:]})
		}
	}
	return actorsFrom(facts)
}

// of is one unit's acts; a timer, path or socket has the acts of what it starts.
func (s actorSet) of(scope, unit string) []Act {
	if target, ok := s.triggers[actorKey(scope, unit)]; ok {
		unit = target
	}
	var out []Act
	for _, a := range s.acts {
		if a.Unit == unit && a.Scope == scope {
			out = append(out, a)
		}
	}
	return out
}

// via are the acts found in one script.
func (s actorSet) via(script string) []Act {
	var out []Act
	for _, a := range s.acts {
		if a.Via == script {
			out = append(out, a)
		}
	}
	return out
}

// units are the actors, in order, each once: "scope:unit".
func (s actorSet) units() []string {
	var out []string
	seen := map[string]bool{}
	for _, a := range s.acts {
		if k := actorKey(a.Scope, a.Unit); !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

// triggerOf is the timer (path, socket) that starts the unit, if one does.
func (s actorSet) triggerOf(scope, unit string) string {
	var names []string
	for k, target := range s.triggers {
		if sc, name, _ := strings.Cut(k, ":"); sc == scope && target == unit {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return ""
	}
	return names[0]
}

// verbOrder is the order acts are said in.
var verbOrder = []string{"restart", "stop", "start", "kill", "network", "link", "reboot", "module", "container-restart", "container-stop", "container-kill", "container-start", "kill-process", "tailscale"}

func unitVerb(verb string) bool {
	return verb == "restart" || verb == "stop" || verb == "start" || verb == "kill"
}

// byVerb groups acts' targets by verb, each target once, named ones first.
func byVerb(acts []Act) map[string][]string {
	out := map[string][]string{}
	for _, a := range acts {
		if !slices.Contains(out[a.Verb], a.Target) {
			out[a.Verb] = append(out[a.Verb], a.Target)
		}
	}
	for verb, targets := range out {
		sort.SliceStable(targets, func(i, j int) bool { return targets[i] != "?" && targets[j] == "?" })
		out[verb] = targets
	}
	return out
}

// andList is "a", "a and b", "a, b and c".
func andList(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

// named says targets in words: names, and "one named in a variable" for "?".
func named(targets []string, one, single, many string) string {
	var names []string
	variable := false
	for _, t := range targets {
		if t == "?" {
			variable = true
			continue
		}
		names = append(names, t)
	}
	switch {
	case len(names) == 0:
		return one + " named in a variable"
	case variable:
		return many + " " + andList(names) + " (and one named in a variable)"
	case len(names) == 1:
		return single + " " + names[0]
	}
	return many + " " + andList(names)
}

func unitTargets(targets []string) string {
	var names []string
	variable := false
	for _, t := range targets {
		if t == "?" {
			variable = true
		} else {
			names = append(names, t)
		}
	}
	if variable {
		names = append(names, "a unit named in a variable")
	}
	return andList(names)
}

// actsSay is what the acts do, in words, at most max phrases (0: all):
// "restarts tailscaled and rustdesk, reconnects the network and restarts
// containers rustdesk-hbbr and rustdesk-hbbs".
func actsSay(acts []Act, max int) string {
	targets := byVerb(acts)
	var phrases []string
	for _, verb := range verbOrder {
		t := targets[verb]
		if len(t) == 0 {
			continue
		}
		switch {
		case unitVerb(verb):
			phrases = append(phrases, map[string]string{"restart": "restarts", "stop": "stops", "start": "starts", "kill": "signals"}[verb]+" "+unitTargets(t))
		case verb == "network":
			phrases = append(phrases, "reconnects the network")
		case verb == "link":
			phrases = append(phrases, "takes "+named(t, "a network link", "network link", "network links")+" down or up")
		case verb == "reboot":
			phrases = append(phrases, "reboots the machine")
		case verb == "module":
			phrases = append(phrases, "unloads "+named(t, "a kernel module", "kernel module", "kernel modules"))
		case strings.HasPrefix(verb, "container-"):
			phrases = append(phrases, strings.TrimPrefix(verb, "container-")+"s "+named(t, "a container", "container", "containers"))
		case verb == "kill-process":
			phrases = append(phrases, "kills "+named(t, "a process", "process", "processes"))
		case verb == "tailscale":
			phrases = append(phrases, "runs tailscale "+andList(t))
		}
	}
	if max > 0 && len(phrases) > max {
		phrases = append(phrases[:max], "more")
	}
	return andList(phrases)
}

// actsOn are the things acted on, as nouns: "tailscaled", "rustdesk", "the
// network connection", "containers rustdesk-hbbr and rustdesk-hbbs".
func actsOn(acts []Act) []string {
	targets := byVerb(acts)
	var out []string
	add := func(s string) {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, verb := range verbOrder {
		t := targets[verb]
		if len(t) == 0 {
			continue
		}
		switch {
		case unitVerb(verb):
			for _, name := range t {
				if name == "?" {
					add("a unit named in a variable")
				} else {
					add(name)
				}
			}
		case verb == "network":
			add("the network connection")
		case verb == "link":
			add(named(t, "a network link", "network link", "network links"))
		case verb == "reboot":
			add("the machine (reboot)")
		case verb == "module":
			add(named(t, "a kernel module", "kernel module", "kernel modules"))
		case strings.HasPrefix(verb, "container-"):
			// One entry for the containers, whatever is done to them.
			var all []string
			for _, v := range []string{"container-restart", "container-stop", "container-kill", "container-start"} {
				for _, name := range targets[v] {
					if !slices.Contains(all, name) {
						all = append(all, name)
					}
				}
			}
			sort.SliceStable(all, func(i, j int) bool { return all[i] != "?" && all[j] == "?" })
			add(named(all, "a container", "container", "containers"))
		case verb == "kill-process":
			add(named(t, "a process", "process", "processes"))
		case verb == "tailscale":
			add("Tailscale")
		}
	}
	return out
}

// --- the journal's restarts

// restartRead is what restarts.sh printed.
type restartRead struct {
	// Status: ok, no-access, none, or "" when nothing was read.
	Status             string
	Since, Now, Oldest int64
	Entries            int
	// Cut: a read reached its cap, so its oldest days are missing.
	Cut      bool
	restarts []restartAt
	acted    map[string][]int64
	net      []int64
	pkg      [][2]int64
	deps     map[string][]string
	days     int
}

type restartAt struct {
	at   int64
	unit string
	auto bool
	// stop: a stop job, not a restart; only who did it counts (an actor acting).
	stop   bool
	deploy bool
}

func parseRestartRead(raw string, days int) restartRead {
	type confirmation struct {
		at   int64
		unit string
	}
	deploys := map[confirmation]bool{}
	r := restartRead{acted: map[string][]int64{}, deps: map[string][]string{}, days: days}
	num := func(s string) int64 { n, _ := strconv.ParseInt(s, 10, 64); return n }
	for _, kv := range probe.TrimmedLines(raw) {
		name, value := kv.Key, kv.Value
		f := kv.Fields
		switch name {
		case "rjournal":
			r.Status = value
		case "rcut":
			r.Cut = true
		case "rwin":
			if len(f) == 4 {
				r.Since, r.Now, r.Oldest = num(f[0]), num(f[1]), num(f[2])
				r.Entries = int(num(f[3]))
			}
		case "rst":
			if len(f) == 3 && num(f[0]) > 0 && validServiceName(f[1]) {
				r.restarts = append(r.restarts, restartAt{at: num(f[0]), unit: f[1], auto: f[2] == "auto", stop: f[2] == "stop"})
			}
		case "rdeploy":
			if len(f) == 2 && num(f[0]) > 0 && validServiceName(f[1]) {
				deploys[confirmation{num(f[0]), f[1]}] = true
			}
		case "ract":
			if len(f) == 3 && num(f[0]) > 0 {
				k := actorKey(f[2], f[1])
				r.acted[k] = append(r.acted[k], num(f[0]))
			}
		case "rnet":
			if len(f) == 2 && num(f[0]) > 0 {
				r.net = append(r.net, num(f[0]))
			}
		case "rpkg":
			if len(f) == 2 && num(f[0]) > 0 && num(f[1]) >= num(f[0]) {
				r.pkg = append(r.pkg, [2]int64{num(f[0]), num(f[1])})
			}
		case "rdep":
			if len(f) == 2 {
				r.deps[f[0]] = strings.Split(f[1], ",")
			}
		}
	}
	sort.Slice(r.restarts, func(i, j int) bool { return r.restarts[i].at < r.restarts[j].at })
	// Newest job first. Consume every matching confirmation so duplicate
	// health checks cannot excuse an earlier restart of the same unit.
	for i := len(r.restarts) - 1; i >= 0 && len(deploys) > 0; i-- {
		job := &r.restarts[i]
		if job.auto || job.stop {
			continue
		}
		for delay := int64(0); delay <= 10; delay++ {
			key := confirmation{job.at + delay, job.unit}
			if deploys[key] {
				job.deploy = true
				delete(deploys, key)
			}
		}
	}
	for k := range r.acted {
		sort.Slice(r.acted[k], func(i, j int) bool { return r.acted[k][i] < r.acted[k][j] })
	}
	sort.Slice(r.net, func(i, j int) bool { return r.net[i] < r.net[j] })
	return r
}

// Restart is one restart of a system service and what the journal shows
// caused it.
type Restart struct {
	At   string `json:"at"`
	Unit string `json:"unit"`
	// By: the unit that logged just before it (an actor whose script acts on
	// it), "systemd" (its own restart after the service stopped, Restart=),
	// or empty when the journal does not show who.
	By string `json:"by,omitempty"`
	// With: the unit whose restart spread to this one (it is part of it,
	// binds to it or requires it); not counted for this one.
	With string `json:"with,omitempty"`
	// Package: during a package manager run; not counted.
	Package    bool `json:"package,omitempty"`
	Deployment bool `json:"deployment,omitempty"`
	at         int64
}

// UnitRestarts is one service's restarts in the window.
type UnitRestarts struct {
	Unit string `json:"unit"`
	// Count leaves out confirmed deployments, package runs and restarts that spread
	// from another unit.
	Count int    `json:"count"`
	First string `json:"first,omitempty"`
	Last  string `json:"last,omitempty"`
	// Days: "11-03 (2)", one per day with a counted restart.
	Days []string `json:"days,omitempty"`
	// By: who did the counted ones ("" is "not shown").
	By map[string]int `json:"by,omitempty"`
	// With: units restarted with this one, Followed: units this one was
	// restarted with.
	With        []string `json:"restarted_with_it,omitempty"`
	Followed    []string `json:"restarted_with,omitempty"`
	Packages    int      `json:"during_package_runs,omitempty"`
	Deployments int      `json:"deployments,omitempty"`
	// Daily: every counted restart came at about the same time of day (a
	// schedule's, not a failure's).
	Daily bool `json:"daily,omitempty"`
	// Named: actors whose script acts on it, seen acting or not.
	Named    []string  `json:"named_by,omitempty"`
	Restarts []Restart `json:"restarts"`
}

// restartHistory is the window's restarts, judged.
type restartHistory struct {
	read  restartRead
	units map[string]*UnitRestarts
	// acted: per actor ("scope:unit"), the moments the journal shows it
	// acting (a restart or a reconnect it was seen doing), a minute apart.
	acted map[string][]int64
}

// windows of the attribution, in seconds.
const (
	actorBefore  = 120 // an actor's line at most this long before ...
	actorAfter   = 15  // ... or this long after
	spreadWindow = 10  // a restart spread from another this close
	packageAfter = 120 // a package run's restarts end this long after its last line
)

// judgeRestarts names each restart's cause and counts each unit's.
func judgeRestarts(read restartRead, actors actorSet) restartHistory {
	h := restartHistory{read: read, units: map[string]*UnitRestarts{}, acted: map[string][]int64{}}
	if read.Status != "ok" {
		return h
	}
	// Who may have done it: actors whose script restarts, stops, starts or
	// signals the unit (by name, or by a variable).
	byName := map[string][]string{}
	variable := []string{}
	network := []string{}
	for _, a := range actors.acts {
		k := actorKey(a.Scope, a.Unit)
		switch {
		case unitVerb(a.Verb) && a.Target == "?":
			if !slices.Contains(variable, k) {
				variable = append(variable, k)
			}
		case unitVerb(a.Verb):
			name := a.Target
			if !strings.Contains(name, ".") {
				name += ".service"
			}
			if !slices.Contains(byName[name], k) {
				byName[name] = append(byName[name], k)
			}
		case a.Verb == "network" || a.Verb == "link":
			if !slices.Contains(network, k) {
				network = append(network, k)
			}
		}
	}
	// seen: the actor among candidates whose line is nearest before t.
	seen := func(candidates []string, t int64) string {
		best, bestAt := "", int64(0)
		for _, k := range candidates {
			for _, at := range read.acted[k] {
				if at >= t-actorBefore && at <= t+actorAfter && (best == "" || at > bestAt) {
					best, bestAt = k, at
				}
			}
		}
		return best
	}
	var moments = map[string][]int64{}
	for _, r := range read.restarts {
		x := Restart{At: stamp(r.at), Unit: r.unit, at: r.at, Deployment: r.deploy}
		for _, p := range read.pkg {
			if r.at >= p[0]-30 && r.at <= p[1]+packageAfter {
				x.Package = true
			}
		}
		k := seen(byName[r.unit], r.at)
		if k == "" {
			k = seen(variable, r.at)
		}
		// A stop is no restart: it only shows an actor acting.
		if r.stop {
			if k != "" && !x.Package {
				moments[k] = append(moments[k], r.at)
			}
			continue
		}
		for _, dep := range read.deps[r.unit] {
			for _, o := range read.restarts {
				if o.unit == dep && !o.stop && o.at >= r.at-spreadWindow && o.at <= r.at+spreadWindow {
					x.With = dep
				}
			}
		}
		switch {
		case r.auto:
			x.By = "systemd"
		case k != "":
			x.By = actorName(k)
			if !x.Package && !x.Deployment {
				moments[k] = append(moments[k], r.at)
			}
		}
		u := h.units[r.unit]
		if u == nil {
			u = &UnitRestarts{Unit: r.unit, By: map[string]int{}}
			h.units[r.unit] = u
		}
		u.Restarts = append(u.Restarts, x)
	}
	for _, t := range read.net {
		if k := seen(network, t); k != "" {
			moments[k] = append(moments[k], t)
		}
	}
	for k, times := range moments {
		sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
		var kept []int64
		for _, t := range times {
			if len(kept) == 0 || t-kept[len(kept)-1] > 60 {
				kept = append(kept, t)
			}
		}
		h.acted[k] = kept
	}
	for name, u := range h.units {
		perDay := map[string]int{}
		var days []string
		var counted []int64
		for _, x := range u.Restarts {
			switch {
			case x.Deployment:
				u.Deployments++
				continue
			case x.Package:
				u.Packages++
				continue
			case x.With != "":
				if !slices.Contains(u.Followed, x.With) {
					u.Followed = append(u.Followed, x.With)
				}
				if w := h.units[x.With]; w != nil && !slices.Contains(w.With, name) {
					w.With = append(w.With, name)
				}
				continue
			}
			u.Count++
			u.By[x.By]++
			counted = append(counted, x.at)
			day := time.Unix(x.at, 0).Local().Format("01-02")
			if perDay[day] == 0 {
				days = append(days, day)
			}
			perDay[day]++
		}
		for _, d := range days {
			if perDay[d] > 1 {
				u.Days = append(u.Days, fmt.Sprintf("%s (%d)", d, perDay[d]))
			} else {
				u.Days = append(u.Days, d)
			}
		}
		if len(counted) > 0 {
			u.First, u.Last = stamp(counted[0]), stamp(counted[len(counted)-1])
		}
		u.Daily = sameTimeOfDay(counted)
		for _, k := range byName[name] {
			if n := actorName(k); !slices.Contains(u.Named, n) {
				u.Named = append(u.Named, n)
			}
		}
		for _, x := range u.Restarts {
			if x.By != "" && x.By != "systemd" && !slices.Contains(u.Named, x.By) {
				u.Named = append(u.Named, x.By)
			}
		}
	}
	// Each unit's own: the units restarted with it, sorted.
	for _, u := range h.units {
		sort.Strings(u.With)
		sort.Strings(u.Followed)
	}
	return h
}

// sameTimeOfDay: on three or more days, and all within 30 minutes of one
// time of day (a nightly job's restarts, not a failure's; 25 restarts in
// one afternoon are a loop).
func sameTimeOfDay(times []int64) bool {
	minutes := make([]int, len(times))
	days := map[string]bool{}
	for i, t := range times {
		lt := time.Unix(t, 0).Local()
		minutes[i] = lt.Hour()*60 + lt.Minute()
		days[lt.Format("2006-01-02")] = true
	}
	if len(days) < 3 {
		return false
	}
	for _, centre := range minutes {
		all := true
		for _, m := range minutes {
			d := m - centre
			if d < 0 {
				d = -d
			}
			if d > 720 {
				d = 1440 - d
			}
			if d > 30 {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}

// sortedUnits are the units with a counted restart, the most restarted first.
func (h restartHistory) sortedUnits() []*UnitRestarts {
	var out []*UnitRestarts
	for _, u := range h.units {
		if u.Count > 0 {
			out = append(out, u)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Unit < out[j].Unit
	})
	return out
}

// whoSays is who did a unit's counted restarts, in words: "by
// watch.service" or "by x (4), systemd after it
// stopped (2); 1 not shown".
func whoSays(u *UnitRestarts) string {
	type who struct {
		name string
		n    int
	}
	var list []who
	unknown := u.By[""]
	for name, n := range u.By {
		if name != "" {
			list = append(list, who{name, n})
		}
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].n > list[j].n || list[i].n == list[j].n && list[i].name < list[j].name
	})
	var parts []string
	for _, w := range list {
		name := w.name
		if name == "systemd" {
			name = "systemd itself after it stopped (Restart=)"
		}
		if len(list) == 1 && unknown == 0 {
			parts = append(parts, name)
		} else {
			parts = append(parts, fmt.Sprintf("%s (%d)", name, w.n))
		}
	}
	switch {
	case len(parts) == 0:
		return ""
	case unknown > 0:
		return "by " + strings.Join(parts, ", ") + fmt.Sprintf("; %d by a unit or person the journal does not show", unknown)
	}
	return "by " + strings.Join(parts, ", ")
}

// restartLimit and restartDays: a service restarted more than limit times
// in days days is a warning. attention.toml may set them (restart_limit,
// restart_days); 5 and 7 otherwise.
func restartSettings() (limit, days int) {
	limit, days = 5, 7
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	raw, err := settingsFile("attention", filepath.Join(home, ".config", "linuxmice", "attention.toml"))
	if err != nil {
		return
	}
	return restartSettingsFrom(string(raw))
}

var settingLine = regexp.MustCompile(`^\s*(restart_limit|restart_days)\s*=\s*([0-9]+)\s*(#.*)?$`)

func restartSettingsFrom(text string) (limit, days int) {
	limit, days = 5, 7
	for _, line := range strings.Split(text, "\n") {
		// Only top-level keys: a [table] ends them.
		if strings.HasPrefix(strings.TrimSpace(line), "[") {
			break
		}
		m := settingLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		n, _ := strconv.Atoi(m[2])
		switch {
		case m[1] == "restart_limit" && n >= 1 && n <= 1000:
			limit = n
		case m[1] == "restart_days" && n >= 1 && n <= 31:
			days = n
		}
	}
	return limit, days
}

// historyText is a unit's restarts for the top of lmice services logs.
func historyText(device, unit string, u *UnitRestarts, days int, read restartRead) string {
	var b strings.Builder
	if u == nil || len(u.Restarts) == 0 {
		fmt.Fprintf(&b, "%s: %s was not restarted in the last %d days (restart jobs and systemd's own restarts, from the journal)\n--- recent log lines:\n", device, unit, days)
		return b.String()
	}
	fmt.Fprintf(&b, "%s: %s restarted %d time(s) in the last %d days", device, u.Unit, u.Count, days)
	if len(u.Days) > 0 {
		fmt.Fprintf(&b, ", on %s", strings.Join(u.Days, ", "))
	}
	if who := whoSays(u); who != "" {
		b.WriteString(", " + who)
	}
	b.WriteString(" (deployments, package upgrades, the first 5 minutes after a boot and restarts that spread from another unit not counted):\n")
	for _, x := range u.Restarts {
		why := "who: not shown in the journal"
		switch {
		case x.Deployment:
			why = "during a deployment (not counted)"
		case x.Package:
			why = "during a package upgrade (not counted)"
		case x.With != "":
			why = "with " + x.With + ", which it is part of or needs (not counted)"
		case x.By == "systemd":
			why = "by systemd itself, after it stopped (Restart=)"
		case x.By != "":
			why = "by " + x.By + " (it logged just before, and its script acts on this unit)"
		}
		fmt.Fprintf(&b, "  %s  %s\n", x.At, why)
	}
	if len(u.With) > 0 {
		fmt.Fprintf(&b, "  restarted with it: %s\n", strings.Join(u.With, ", "))
	}
	var silent []string
	for _, n := range u.Named {
		if u.By[n] == 0 {
			silent = append(silent, n)
		}
	}
	if len(silent) > 0 {
		fmt.Fprintf(&b, "  the script of %s acts on it too\n", andList(silent))
	}
	if read.Cut {
		b.WriteString("  (a journal read reached its cap of 20000 lines: the oldest days may be missing)\n")
	}
	b.WriteString("--- recent log lines:\n")
	return b.String()
}

// unitOf is a name as systemd names the unit: tailscaled is tailscaled.service.
func unitOf(name string) string {
	if isUnitName(name) {
		return name
	}
	return name + ".service"
}

// actorName is an actor ("scope:unit") as it is shown: a system unit by its
// name, a user's with "(a user service)".
func actorName(k string) string {
	scope, unit, _ := strings.Cut(k, ":")
	if scope == "user" {
		return unit + " (a user service)"
	}
	return unit
}
