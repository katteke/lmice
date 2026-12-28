package main

// `lmice deps`' language runtimes: each Ruby, Python, Node, Go (and the
// like) that mise or nvm installed for the account on a Linux or macOS
// machine (deps-probe.sh's rt= lines), and the versions the account's own
// mise settings and the projects' pin files name (pin= lines).
//
// Judged against the newest patch of the runtime's own branch and the end
// of that branch's support, from endoflife.date as `lmice eol` reads it
// (one answer a day per runtime, kept on this machine and used stale when
// the site does not answer; eol.go's catalog); and, where OSV's lists name
// the runtime, against those too: Go's standard library as Go's own list
// names it, Node, Python, Ruby and PHP as Bitnami's list does (the same
// matching as a container's runtimes, deps_layers.go).
//
// An install a newer patch of the same branch stands beside, and that no
// pin names, is kept rather than used (mise runs the newest install a pin
// such as "3.4" or "latest" matches): it is listed, not raised. Its fix
// (`lmice deps fix --runtime TOOL`, depsfix_runtime.go) installs the newest
// patch through mise and moves a global pin that named the old version; a
// project's pin is named as the project's own step, never changed.

import (
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// DepsLanguage is one language runtime mise or nvm installed, judged.
type DepsLanguage struct {
	Tool    string `json:"tool"`
	Version string `json:"version"`
	Path    string `json:"path"`
	// Manager: mise or nvm.
	Manager string `json:"manager"`
	// Branch, Latest, EOL: its release line, that line's newest patch and
	// the end of its support (a date, or "ended"), from endoflife.date.
	Branch string `json:"branch,omitempty"`
	Latest string `json:"latest,omitempty"`
	EOL    string `json:"eol,omitempty"`
	// Status: ok, behind (a newer patch of its branch is out), end-of-life,
	// kept (a newer patch of its branch is installed beside it and no pin
	// names it), unknown (no release data).
	Status string `json:"status"`
	// LatestDate: the day Latest was published (endoflife.date), when known.
	LatestDate string `json:"latest_date,omitempty"`
	// HeldUntil: the day Latest may be taken under the fleet's release-age
	// rule (deps' min_age_days), or "unknown" when its publishing day is
	// not known; empty when it may be taken now (old enough, or it fixes
	// a known vulnerability of this install).
	HeldUntil string `json:"held_until,omitempty"`
	// PinnedBy: the pins that resolve to it, as SCOPE FILE: VERSION (scope
	// lock: mise's lock file beside the account's settings).
	PinnedBy []string `json:"pinned_by,omitempty"`
	// RunBy: the account's commands that lead into it (its PATH's, the
	// links in ~/.local/bin).
	RunBy []string `json:"run_by,omitempty"`
	Note  string   `json:"note,omitempty"`
}

// DepsRun is a command the account runs a mise runtime by: the one its
// PATH finds for the runtime (kind path) or a link in ~/.local/bin into a
// mise install (kind link), and where it leads.
type DepsRun struct {
	Kind    string `json:"kind"`
	Tool    string `json:"tool,omitempty"`
	Command string `json:"command"`
	Target  string `json:"target"`
	// Version: the mise install it leads into, if it does.
	Version string `json:"version,omitempty"`
	// LinuxMice: LinuxMice's bootstrap owns it (COMMAND.linuxmice).
	LinuxMice bool `json:"linuxmice,omitempty"`
}

// DepsPin is one version a mise settings file or a project's pin file
// names: global (the account's own mise settings) or project.
type DepsPin struct {
	Scope   string `json:"scope"`
	Tool    string `json:"tool"`
	Version string `json:"version"`
	File    string `json:"file"`
	// LinuxMice: a lock file LinuxMice's bootstrap owns (FILE.linuxmice).
	LinuxMice bool `json:"linuxmice,omitempty"`
}

// depsCatalog is where a runtime's release lines come from: eol.go's
// endoflife.date catalog; a test replaces it.
var depsCatalog = func() catalog { return newCatalog() }

// runtimeTool is a runtime's name as eol.go's products know it (mise's and
// asdf's names: nodejs, golang).
func runtimeTool(name string) string {
	switch name = strings.ToLower(strings.TrimPrefix(name, "core:")); name {
	case "nodejs":
		return "node"
	case "golang":
		return "go"
	case "python3":
		return "python"
	}
	return name
}

// runtimeBitnami: the runtimes Bitnami's list names by the same name.
var runtimeBitnami = map[string]bool{"node": true, "python": true, "ruby": true, "php": true}

// parseRuntimeLine reads an rt=, pin=, active=, link= or owned= line of
// the probe.
func parseRuntimeLine(d *DepsDevice, name string, f []string) {
	switch {
	case name == "active" && len(f) >= 3 && f[1] != "":
		d.Runs = append(d.Runs, DepsRun{Kind: "path", Tool: runtimeTool(f[0]), Command: f[1], Target: strings.Join(f[2:], "|")})
	case name == "link" && len(f) >= 2 && f[0] != "":
		d.Runs = append(d.Runs, DepsRun{Kind: "link", Command: f[0], Target: strings.Join(f[1:], "|")})
	case name == "owned":
		path := strings.Join(f, "|")
		for i := range d.Runs {
			if d.Runs[i].Command == path {
				d.Runs[i].LinuxMice = true
			}
		}
		for i := range d.Pins {
			if d.Pins[i].Scope == "lock" && d.Pins[i].File == path {
				d.Pins[i].LinuxMice = true
			}
		}
	case name == "rt" && len(f) >= 4 && f[1] != "" && f[2] != "":
		l := DepsLanguage{Manager: f[0], Tool: runtimeTool(f[1]), Version: strings.TrimPrefix(f[2], "v"), Path: strings.Join(f[3:], "|")}
		d.Languages = append(d.Languages, l)
		// Matched against OSV's lists as any package: Go's standard
		// library, or Bitnami's runtime of that name.
		s := DepsSource{Kind: "runtime", Path: l.Path, built: map[string][]string{}, bins: map[string][]string{}}
		switch {
		case l.Tool == "go":
			s.Ecosystem, s.pkgs = "Go", [][2]string{{"stdlib", l.Version}}
		case runtimeBitnami[l.Tool]:
			s.Ecosystem, s.pkgs = "Bitnami", [][2]string{{l.Tool, l.Version}}
		default:
			return
		}
		d.Sources = append(d.Sources, s)
	case name == "pin" && len(f) >= 4 && f[1] != "" && f[2] != "":
		d.Pins = append(d.Pins, DepsPin{Scope: f[0], Tool: runtimeTool(f[1]), Version: strings.TrimPrefix(f[2], "v"), File: strings.Join(f[3:], "|")})
	}
}

// resolvePin is the install a pin runs (an index into langs, or -1): the
// one it names exactly, else the newest whose version the pin is a dotted
// prefix of; latest (and lts, for Node) the newest. mise resolves a pin
// to what is installed in the same way.
func resolvePin(langs []DepsLanguage, p DepsPin) int {
	best := -1
	for i, l := range langs {
		if l.Tool != p.Tool || l.Manager != "mise" {
			continue
		}
		if l.Version == p.Version {
			return i
		}
		match := p.Version == "latest" || strings.HasPrefix(p.Version, "lts") || strings.HasPrefix(l.Version, p.Version+".")
		if match && (best < 0 || older(langs[best].Version, l.Version)) {
			best = i
		}
	}
	return best
}

// lockFor is the lock pin mise runs for a pin of a mise settings file
// (the account's own or a project's): the one of mise.lock in the same
// folder, for the same tool, that the pin takes; nil when there is none.
func lockFor(pins []DepsPin, p DepsPin) *DepsPin {
	if !strings.HasSuffix(p.File, ".toml") {
		return nil
	}
	for i, lk := range pins {
		if filepath.Base(lk.File) == "mise.lock" && (lk.Scope == "lock") == (p.Scope == "global") && lk.Tool == p.Tool && filepath.Dir(lk.File) == strings.TrimSuffix(filepath.Dir(p.File), "/conf.d") && pinTakes(p.Version, lk.Version) {
			return &pins[i]
		}
	}
	return nil
}

func activeGlobalLock(pins []DepsPin, lock DepsPin) bool {
	for _, pin := range pins {
		if pin.Scope == "global" {
			if lk := lockFor(pins, pin); lk != nil && lk.File == lock.File && lk.Tool == lock.Tool && lk.Version == lock.Version {
				return true
			}
		}
	}
	return false
}

// runsBy says what decides that an install runs: the commands that lead
// into it and the lock files that name it; "" when nothing does.
func runsBy(l DepsLanguage) string {
	var by []string
	if len(l.RunBy) > 0 {
		by = append(by, strings.Join(l.RunBy, ", "))
	}
	for _, p := range l.PinnedBy {
		if f, ok := strings.CutPrefix(p, "lock "); ok {
			if at := strings.LastIndex(f, ": "); at >= 0 {
				f = f[:at]
			}
			by = append(by, "the lock file "+f)
		}
	}
	return strings.Join(by, " and ")
}

// runtimeRunning is the version of mise's install the account's PATH runs
// a runtime from by command, as read; "" when it was not read so.
func runtimeRunning(d DepsDevice, tool, command string) string {
	for _, r := range d.Runs {
		if r.Kind == "path" && r.Tool == tool && r.Command == command {
			return r.Version
		}
	}
	return ""
}

// branchOf is the branch an install is judged in: its release line, or
// its major.minor when no release data is known.
func branchOf(l DepsLanguage) string {
	if l.Branch != "" {
		return l.Branch
	}
	parts := strings.SplitN(l.Version, ".", 3)
	if len(parts) >= 2 {
		return parts[0] + "." + parts[1]
	}
	return l.Version
}

// judgeLanguages judges a machine's language runtimes and adds their
// findings; cycles is asked only when there is one to judge.
func judgeLanguages(d *DepsDevice, cycles func() catalog, now time.Time) {
	if len(d.Languages) == 0 {
		return
	}
	today := now.Format("2006-01-02")
	var cat catalog
	for _, p := range d.Pins {
		if p.Scope == "lock" && !activeGlobalLock(d.Pins, p) {
			continue
		}
		i := resolvePin(d.Languages, p)
		// mise runs the version the lock file beside the settings names
		// for a pin that takes it, not the newest install the pin takes.
		if lk := lockFor(d.Pins, p); lk != nil && i >= 0 {
			if j := resolvePin(d.Languages, DepsPin{Tool: p.Tool, Version: lk.Version}); j >= 0 && d.Languages[j].Version == lk.Version {
				i = j
			}
		}
		if i >= 0 {
			pin := fmt.Sprintf("%s %s: %s", p.Scope, p.File, p.Version)
			if !slices.Contains(d.Languages[i].PinnedBy, pin) {
				d.Languages[i].PinnedBy = append(d.Languages[i].PinnedBy, pin)
			}
		}
	}
	// What the account's commands lead into.
	for r := range d.Runs {
		run := &d.Runs[r]
		for i := range d.Languages {
			l := &d.Languages[i]
			if l.Manager != "mise" || !strings.HasPrefix(run.Target, l.Path+"/") {
				continue
			}
			run.Version = l.Version
			if run.Tool == "" {
				run.Tool = l.Tool
			}
			if !slices.Contains(l.RunBy, run.Command) {
				l.RunBy = append(l.RunBy, run.Command)
			}
		}
	}
	noData := map[string]bool{}
	for i := range d.Languages {
		l := &d.Languages[i]
		l.Status = "unknown"
		if products[l.Tool] == "" {
			l.Note = "no release data lmice judges it by"
			continue
		}
		if cat == nil {
			cat = cycles()
		}
		r := verdict(l.Tool, l.Version, cat, today)
		l.Branch, l.Latest, l.EOL, l.Status = r.Cycle, r.Latest, r.EOL, r.Status
		if c := matchCycle(cat(products[l.Tool]), l.Version); c != nil && c.Latest == l.Latest {
			l.LatestDate = c.LatestReleaseDate
		}
		if r.Status == "unknown" {
			l.Note = r.Note
			noData[l.Tool] = true
		}
	}
	for tool := range noData {
		d.Unread = append(d.Unread, fmt.Sprintf("the release data of %s (endoflife.date did not answer and no copy is kept, or it lists no such branch): its installs are not judged against their branch's newest patch", tool))
	}
	// The release data can lag a day or two behind a patch already
	// installed here: the branch's newest is never older than that install.
	for i := range d.Languages {
		l := &d.Languages[i]
		for _, o := range d.Languages {
			if l.Latest != "" && o.Tool == l.Tool && o.Branch == l.Branch && older(l.Latest, o.Version) {
				l.Latest, l.LatestDate = o.Version, ""
			}
		}
	}
	// Kept: a newer patch of the same branch beside it, by the same
	// manager, and no pin names it.
	for i := range d.Languages {
		l := &d.Languages[i]
		if len(l.PinnedBy) > 0 || len(l.RunBy) > 0 {
			continue
		}
		for _, o := range d.Languages {
			if o.Tool == l.Tool && o.Manager == l.Manager && branchOf(o) == branchOf(*l) && older(l.Version, o.Version) {
				l.Status = "kept"
				l.Note = fmt.Sprintf("kept beside %s %s, which its pins run; nothing pins %s", o.Tool, o.Version, l.Version)
				break
			}
		}
	}
	// Where a lock file or a command on PATH decides what runs, an
	// install nothing pins or runs beside the one they run is kept too,
	// even when it is the newer: installing a version is not running it.
	for i := range d.Languages {
		l := &d.Languages[i]
		if l.Status == "kept" || len(l.PinnedBy) > 0 || len(l.RunBy) > 0 {
			continue
		}
		for _, o := range d.Languages {
			if o.Tool == l.Tool && o.Manager == l.Manager && branchOf(o) == branchOf(*l) && o.Version != l.Version && runsBy(o) != "" {
				l.Status = "kept"
				l.Note = fmt.Sprintf("installed beside %s %s, which %s runs; nothing runs %s", o.Tool, o.Version, runsBy(o), l.Version)
				break
			}
		}
	}
	// The install the account runs, said where mise has another of its
	// branch installed: installing that one did not make it run.
	for i := range d.Languages {
		l := &d.Languages[i]
		if l.Status == "kept" || runsBy(*l) == "" {
			continue
		}
		var beside []string
		for _, o := range d.Languages {
			if o.Tool == l.Tool && o.Manager == l.Manager && o.Version != l.Version && branchOf(o) == branchOf(*l) {
				beside = append(beside, o.Version)
			}
		}
		if len(beside) > 0 {
			l.Note = fmt.Sprintf("the account runs %s %s (%s), though mise has %s installed too", l.Tool, l.Version, runsBy(*l), strings.Join(beside, ", "))
		}
	}
	sort.SliceStable(d.Languages, func(i, j int) bool {
		a, b := d.Languages[i], d.Languages[j]
		if a.Tool != b.Tool {
			return a.Tool < b.Tool
		}
		if a.Manager != b.Manager {
			return a.Manager < b.Manager
		}
		return older(a.Version, b.Version)
	})
	kept := map[string]string{}
	for _, l := range d.Languages {
		if l.Status == "kept" {
			kept["runtime: "+l.Path] = l.Note
		}
	}
	// A known vulnerability of a runtime: judged by the install's own
	// branch (an advisory's ranges are per branch), its fix the runtime's,
	// and in an install that is only kept it is information.
	urgent := map[string]bool{}
	for i := range d.Findings {
		f := &d.Findings[i]
		if f.Rule != "vulnerability" {
			continue
		}
		var rts []DepsLanguage
		all := len(f.Where) > 0
		quiet := all
		for _, w := range f.Where {
			kind, path, _ := strings.Cut(w, ": ")
			if kind != "runtime" {
				all, quiet = false, false
				continue
			}
			if kept[w] == "" {
				quiet = false
			}
			for _, l := range d.Languages {
				if l.Path == path {
					rts = append(rts, l)
				}
			}
		}
		if len(rts) == 0 {
			continue
		}
		// The fix is that of the copy still run: an install that is only
		// kept beside a newer patch is not what an install line fixes,
		// and its manager may not be the one that holds the copy left.
		l := rts[0]
		for _, r := range rts {
			if kept["runtime: "+r.Path] == "" {
				l = r
				break
			}
		}
		var lines []Cycle
		if cat != nil && products[l.Tool] != "" {
			lines = cat(products[l.Tool])
		}
		fix := runtimeFix(d, l, f.Fixed, runtimeWhen(l, true, now))
		if fixed, fixedIn, none, ok := runtimeBranchFix(l, f.advs, lines); ok {
			f.Fixed = fixed
			if f.detailBase != "" {
				f.Detail = f.detailBase + "; " + fixedIn + "."
			}
			switch {
			case l.Status == "end-of-life":
				fix = runtimeFix(d, l, "", "")
			case fixed != "":
				for _, r := range rts {
					urgent[r.Path] = true
				}
				fix = runtimeFix(d, l, fixed, runtimeWhen(l, true, now))
				if none > 0 {
					fix += fmt.Sprintf("; the %d with no released fix on branch %s wait for its next patch (lmice deps raises it then), or a later branch, a person's choice", none, l.Branch)
				}
			default:
				fix = fmt.Sprintf("no released fix on branch %s yet: its next patch (lmice deps raises it then), or a later branch that has one, a branch change being a person's choice as code may need changes for it", l.Branch)
			}
		}
		if all {
			f.Fix = fix
		} else {
			f.Fix = fix + "; " + f.Fix
		}
		if quiet {
			f.Fix = fmt.Sprintf("nothing to install: a newer patch is installed beside it and its pins run that; once nothing runs %s by its path, %s removes it", l.Version, strings.Replace(installLine(l, l.Version), " install ", " uninstall ", 1))
			if f.Severity != "info" {
				f.Severity = "info"
				f.Detail += " Only in an install that is kept, not run: " + kept[f.Where[0]] + "."
			}
		}
	}
	for i := range d.Languages {
		l := &d.Languages[i]
		l.HeldUntil = runtimeHold(*l, urgent[l.Path], now)
	}
	for _, l := range d.Languages {
		if f, ok := runtimeFinding(d, l, runtimeWhen(l, urgent[l.Path], now)); ok {
			d.Findings = append(d.Findings, f)
		}
	}
	sort.SliceStable(d.Findings, func(i, j int) bool {
		return severityRank(d.Findings[i].Severity) > severityRank(d.Findings[j].Severity)
	})
}

// runtimeFinding is what an install's status says, if anything.
func runtimeFinding(d *DepsDevice, l DepsLanguage, when string) (DepsFinding, bool) {
	f := DepsFinding{Rule: "runtime", Ecosystem: l.Manager, Package: l.Tool, Version: l.Version, Where: []string{"runtime: " + l.Path}}
	what := fmt.Sprintf("%s %s (%s)", l.Tool, l.Version, l.Manager)
	pins := "No pin names it."
	if len(l.PinnedBy) > 0 {
		pins = "Pinned by " + strings.Join(l.PinnedBy, "; ") + "."
	}
	if len(l.RunBy) > 0 {
		pins += " Run by " + strings.Join(l.RunBy, ", ") + "."
	}
	if l.Note != "" && l.Status != "kept" {
		pins += " " + strings.ToUpper(l.Note[:1]) + l.Note[1:] + "."
	}
	switch l.Status {
	case "end-of-life":
		f.Severity = "warn"
		f.Title = fmt.Sprintf("%s: %s is past its branch's end of life (%s ended %s)", d.Device, what, l.Branch, l.EOL)
		f.Detail = fmt.Sprintf("Its branch %s gets no security releases any more. In %s. %s", l.Branch, l.Path, pins)
		f.Fix = fmt.Sprintf("move to a supported branch of %s (lmice eol lists them); a branch change is a person's choice, as code may need changes for it: then %s, and the pins that name %s moved by hand", l.Tool, installLine(l, "VERSION"), l.Version)
	case "behind":
		f.Severity, f.Fixed = "warn", l.Latest
		f.Title = fmt.Sprintf("%s: %s is behind its branch's newest patch, %s", d.Device, what, l.Latest)
		f.Detail = fmt.Sprintf("A patch release of a runtime is mostly security fixes; %s is out for branch %s. In %s. %s", l.Latest, l.Branch, l.Path, pins)
		f.Fix = runtimeFix(d, l, l.Latest, when)
	case "kept":
		f.Severity = "info"
		f.Title = fmt.Sprintf("%s: %s is kept, not run", d.Device, what)
		f.Detail = l.Note + "."
		f.Fix = fmt.Sprintf("nothing; once nothing runs it by its path, %s removes it", strings.Replace(installLine(l, l.Version), " install ", " uninstall ", 1))
		for _, o := range d.Languages {
			if o.Tool == l.Tool && o.Manager == l.Manager && older(o.Version, l.Version) && runsBy(o) != "" {
				f.Fix = fmt.Sprintf("nothing here: what runs %s %s is moved by %s %s's own fix", o.Tool, o.Version, o.Tool, o.Version)
				break
			}
		}
	default:
		return f, false
	}
	return f, true
}

// installLine is the manager's own install of a version of the runtime.
func installLine(l DepsLanguage, version string) string {
	if l.Manager == "nvm" {
		return "nvm install " + version
	}
	return fmt.Sprintf("mise install %s@%s", l.Tool, version)
}

// runtimeFix is how an install is moved on: the newest patch of its
// branch, by its manager, when (runtimeWhen), and the pins that name the
// old one.
func runtimeFix(d *DepsDevice, l DepsLanguage, to, when string) string {
	if to == "" {
		to = "a version without it"
	}
	if l.Latest != "" && (to == l.Latest || older(to, l.Latest)) {
		to = l.Latest
	}
	// Only a later branch has it (or the branch has ended): a person's
	// choice, as code may need changes for it.
	if l.Status == "end-of-life" || l.Latest != "" && older(l.Latest, to) {
		newest := ""
		if l.Latest != "" && l.Status != "end-of-life" {
			newest = fmt.Sprintf("; meanwhile %s, the newest patch of its branch", installLine(l, l.Latest))
		}
		return fmt.Sprintf("a later branch: %s or later (%s), a branch change being a person's choice as code may need changes for it, and the pins that name %s moved by hand%s", to, installLine(l, to), l.Version, newest)
	}
	// The pins that still run the old version once the new one is
	// installed: one naming it exactly in the account's own settings is
	// moved by deps fix; any other is a person's or the project's step.
	var moved, global, project, locks []string
	for _, p := range l.PinnedBy {
		at := strings.LastIndex(p, ": ")
		if at < 0 || pinTakes(p[at+2:], to) {
			continue
		}
		switch {
		case strings.HasPrefix(p, "lock "):
			locks = append(locks, strings.TrimSuffix(strings.TrimPrefix(p[:at], "lock "), ":"))
		case strings.HasPrefix(p, "project "):
			project = append(project, strings.TrimPrefix(p, "project "))
		case p[at+2:] == l.Version && l.Manager == "mise":
			moved = append(moved, strings.TrimPrefix(p, "global "))
		default:
			global = append(global, strings.TrimPrefix(p, "global "))
		}
	}
	fix := installLine(l, to) + " " + when
	// The same manager has that version already: nothing to install, only
	// what runs it.
	for _, o := range d.Languages {
		if o.Tool == l.Tool && o.Manager == l.Manager && o.Version == to {
			fix = fmt.Sprintf("%s %s is installed already (%s); run it %s", l.Tool, to, o.Path, when)
			break
		}
	}
	if len(moved) > 0 {
		fix += fmt.Sprintf(", and the pin that names %s moved to it (%s)", l.Version, strings.Join(moved, "; "))
	}
	if len(locks) > 0 {
		fix += fmt.Sprintf(", the lock file that names %s moved to it by mise lock -g --bump %s (%s)", l.Version, l.Tool, strings.Join(locks, "; "))
	}
	if len(l.RunBy) > 0 {
		fix += fmt.Sprintf(", and the commands that lead into %s pointed into %s (%s)", l.Version, to, strings.Join(l.RunBy, ", "))
	}
	if l.Manager == "mise" {
		then := ""
		if !strings.HasPrefix(when, "now") {
			then = " then (before that it only shows the plan)"
		}
		fix += fmt.Sprintf("; lmice deps fix -d %s --runtime %s -y does that%s, keeping %s and the settings file as it was", d.Device, l.Tool, then, l.Version)
	}
	if len(global) > 0 {
		fix += fmt.Sprintf("; a pin that does not take %s, changed by hand: %s", to, strings.Join(global, "; "))
	}
	if len(project) > 0 {
		fix += fmt.Sprintf("; a project's pin that does not take %s is its own step: %s", to, strings.Join(project, "; "))
	}
	return fix
}

// pinTakes: a pin runs version once it is installed (it names it, is a
// dotted prefix of it, or is latest or lts).
func pinTakes(pin, version string) bool {
	return pin == version || pin == "latest" || strings.HasPrefix(pin, "lts") || strings.HasPrefix(version, pin+".")
}

// runtimeFixable: deps fix moves the install at path on itself (mise's,
// and the newest patch of its branch has the fix).
func runtimeFixable(d DepsDevice, path, fixed string) bool {
	for _, l := range d.Languages {
		if l.Path == path {
			return l.Manager == "mise" && (l.Status == "behind" || l.Status == "ok") && l.Latest != "" && older(l.Version, l.Latest) && fixed != "" && !older(l.Latest, fixed)
		}
	}
	return false
}

// textLanguages is a machine's runtimes on one line.
func textLanguages(d DepsDevice) string {
	if len(d.Languages) == 0 {
		return ""
	}
	var parts []string
	for _, l := range d.Languages {
		s := fmt.Sprintf("%s %s (%s, %s", l.Tool, l.Version, l.Manager, l.Status)
		if l.Status == "behind" {
			s += " of " + l.Latest
		}
		if len(l.PinnedBy) > 0 {
			s += ", pinned"
		}
		if len(l.RunBy) > 0 {
			s += ", run"
		}
		parts = append(parts, s+")")
	}
	return "   language runtimes: " + strings.Join(parts, ", ") + "\n"
}

// runtimeBranchFix judges a runtime's advisories by the install's own
// branch: each advisory's fixed version is that of the range holding the
// installed version, and only one on this branch and released (no newer
// than the branch's newest patch) counts. fixed is the lowest patch that
// fixes every advisory with such a fix; none counts the others. ok is
// false when the branch is not known (no release data).
func runtimeBranchFix(l DepsLanguage, advs []advFix, lines []Cycle) (fixed, fixedIn string, none int, ok bool) {
	if l.Branch == "" || l.Latest == "" || len(advs) == 0 {
		return "", "", 0, false
	}
	onBranch := func(v string) bool { return v == l.Branch || strings.HasPrefix(v, l.Branch+".") }
	var without []string
	n := 0
	for _, a := range advs {
		if a.fixed != "" && onBranch(a.fixed) && !older(l.Latest, a.fixed) {
			n++
			if fixed == "" || older(fixed, a.fixed) {
				fixed = a.fixed
			}
			continue
		}
		s := a.id
		// A released later branch that has it, named; an unreleased
		// version never is.
		if c := matchCycle(lines, a.fixed); a.fixed != "" && !onBranch(a.fixed) && c != nil && c.Latest != "" && !older(c.Latest, a.fixed) {
			s += fmt.Sprintf(" (fixed in %s, branch %s)", a.fixed, c.Cycle)
		}
		without = append(without, s)
	}
	switch {
	case fixed != "" && len(without) == 0:
		fixedIn = fmt.Sprintf("on its branch %s, %s fixes them", l.Branch, fixed)
	case fixed != "":
		fixedIn = fmt.Sprintf("on its branch %s, %s fixes %d; no released fix on branch %s for %s", l.Branch, fixed, n, l.Branch, listOf(without, 6, nil))
	default:
		fixedIn = fmt.Sprintf("no released fix on branch %s for %s", l.Branch, listOf(without, 6, nil))
	}
	return fixed, fixedIn, len(without), true
}

// runtimeWhen is when the newest patch of an install's branch is taken:
// at once when it fixes a known vulnerability of the installed version
// (the fleet's CVE rule), else once it is deps' min_age_days old.
func runtimeWhen(l DepsLanguage, urgent bool, now time.Time) string {
	if urgent {
		return fmt.Sprintf("now (it fixes a known vulnerability of %s, so it is not held to the %d days)", l.Version, depsMinAge)
	}
	t, err := time.Parse("2006-01-02", l.LatestDate)
	if err != nil {
		return fmt.Sprintf("once it is %d days old (lmice does not know when %s was published: check its date first)", depsMinAge, l.Latest)
	}
	due := t.AddDate(0, 0, depsMinAge)
	if !now.Before(due) {
		return fmt.Sprintf("now (published %s, older than the fleet's %d days)", l.LatestDate, depsMinAge)
	}
	return fmt.Sprintf("from %s (published %s; a patch that fixes no known vulnerability of %s waits the fleet's %d days)", due.Format("2006-01-02"), l.LatestDate, l.Version, depsMinAge)
}

// runtimeHold is the day the newest patch may be taken, "unknown", or
// empty when it may be taken now.
func runtimeHold(l DepsLanguage, urgent bool, now time.Time) string {
	if urgent || l.Latest == "" || !older(l.Version, l.Latest) {
		return ""
	}
	return releaseHeldUntil(l.LatestDate, false, now)
}

// runtimeHeld is HeldUntil of the install at path.
func runtimeHeld(d DepsDevice, path string) string {
	for _, l := range d.Languages {
		if l.Path == path {
			return l.HeldUntil
		}
	}
	return ""
}
