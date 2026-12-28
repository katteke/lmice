package main

// `lmice deps fix`: what `lmice deps` found, moved on. For each known
// vulnerability that names a fixed version (critical by default, --all for
// every one, --advisory ID for one advisory), the smallest move that
// brings the fixed version on its machine, planned from the place it is in:
//
//   - a global JavaScript tool (npm, pnpm): the top-level package that
//     brings it installed again, the release-age setting choosing; when
//     only a release younger than the setting has the fix, once without it
//   - pip's user packages: the fixed release into the site of the Python
//     that owns it, when PyPI says that release runs on that Python; the
//     old package's folders copied aside first; otherwise --move-aside,
//     after every other package of the site imports without it
//   - a container: the newest official tag of its image and major version
//     whose inside, read before it ever runs, has the fixed version of at
//     least one finding and no package older than the running image's (the
//     findings no build has yet stay findings, named); when none has, a
//     one-package layer of lmice's own on the running image;
//     switched by its lmice component's own compose file and checked, and
//     switched back when it does not answer; a container the device's
//     services integration runs (a compose service of its services.status)
//     is switched in its compose file and started again only through the
//     integration's own start verb, which brings the settings the file
//     names; a compose file naming variables docker compose has no value
//     for is never started by docker compose; a container lmice does not
//     run gets the verified image and the exact step; a major version only
//     on a person's --major
//   - the system's own packages, a server: the person's own root command
//     (ADR 0123); a tool lmice publishes: lmice tools roll; a project's
//     lockfile: the project's own command, never an edit to its checkout
//   - a Windows PC's .NET runtimes: Microsoft's own installer of the same
//     major.minor's newest patch, each file checked by its SHA-512 and
//     signature before any installs, run by an administrator's SSH session,
//     then each Windows service left running on a runtime folder they
//     removed restarted and any other such program named for the PC's
//     restart, a follow-up (depsfix_dotnet.go); the rest of a Windows PC is
//     planned there
//
// The rule: a release that fixes a
// known vulnerability on a device of ours is taken at once from the same
// official source, read inside before it runs where that can be done, the
// old version kept to go back to. -n shows the plan and changes nothing; -y
// applies it, records each change as a tweak of its machine and in the
// change log, reads the machine's packages again and says per finding
// whether it is fixed.

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/probe"
)

const depsFixSchema = "linuxmice.deps.fix.v1"

// depsFixRule is the why of every change deps fix makes.
const depsFixRule = "a release that fixes a known vulnerability on a device of ours is taken at once from the same official source, read inside before it runs where that can be done, the old version kept to go back to (the fleet's rule)"

// FixStep is one move on one machine and the findings it is for.
type FixStep struct {
	Kind string `json:"kind"`
	// Action: apply (-y does it), verify (-y reads the candidate and names
	// the step: a container lmice does not run or may not start), plan (a
	// person's command),
	// none (nothing to take here).
	Action string `json:"action"`
	// Major: a container image's later major version, taken only with a
	// person's --major.
	Major    string   `json:"major,omitempty"`
	Place    string   `json:"place"`
	What     string   `json:"what"`
	Command  string   `json:"command,omitempty"`
	Back     string   `json:"back,omitempty"`
	Why      string   `json:"why,omitempty"`
	Findings []string `json:"findings"`
	// After -y: done, failed, verified or skipped, with what happened.
	Outcome string `json:"outcome,omitempty"`
	Detail  string `json:"detail,omitempty"`
	// FollowUp, after -y: what a person still does for a done step to be
	// complete (a Windows PC restarted before its next shutdown). The step
	// is then done with a follow-up, never fully done: its findings read
	// fixed say "fixed, follow-up" and deps fix exits 4.
	FollowUp string `json:"follow_up,omitempty"`
	Tweak    string `json:"tweak,omitempty"`
	// Files: the installers a Windows PC's .NET step downloads, checks and
	// runs, each with its address and check.
	Files []FixFile `json:"files,omitempty"`
	// Processes: on a Windows PC's .NET step, the processes on a runtime
	// folder its installers replace, read by the PC (depsfix_dotnet.go).
	Processes *FixProcesses `json:"processes,omitempty"`

	pkgs []fixPkg
	// after: what the step did besides its What, for the change log (a
	// Windows service restarted, a follow-up).
	after string
	path  string
	// npm and pnpm: the top-level packages that bring it, their versions,
	// what is installed (each NAME@^VERSION, its major held, unless
	// --major), the tool's path.
	tops     []string
	topsWas  map[string]string
	specs    []string
	tool     string
	writable bool
	// pip: the Python that owns the site, its version, the package's
	// .dist-info folder.
	py, pyVersion, dist string
	ctr                 *fixContainer
	rt                  *fixRuntime
	// open: a container's findings (labels) the image it takes leaves open,
	// no build of it having their fix yet.
	open []string
}

type fixPkg struct {
	Eco, Name, Version, Fixed, Advisory, Container string
	bins                                           []string
	// where: the one place it is moved on in, when its step holds several
	// (a Windows PC's .NET runtimes).
	where string
}

func (p fixPkg) label() string {
	s := fmt.Sprintf("%s %s %s (%s)", p.Eco, p.Name, p.Version, p.Advisory)
	if p.Advisory == "" {
		// A runtime behind its branch's newest patch: no advisory names it.
		s = fmt.Sprintf("%s %s %s (behind %s)", p.Eco, p.Name, p.Version, p.Fixed)
	}
	if p.Container != "" {
		s = "in container " + p.Container + ": " + s
	}
	return s
}

// fixContainer is what the machine said of a container and what the
// registry offers it.
type fixContainer struct {
	Name, Config, ImageID, User, Dir, Files, Service string
	Digests                                          []string
	ref                                              imageRef
	same, major                                      []string
	// component: the lmice component that runs it ([health.http] url).
	component, health string
	layer             string
	// via: the integration that runs it, as lmice services --fleet reads
	// it (a compose service of its services.status whose containers include
	// this one); viaService its id there, viaVerb the capability that
	// starts it (services.start, else services.restart).
	via                 *bridgeAnswer
	viaService, viaVerb string
	// writable: this account may write its compose file and its folder.
	// unset: the variables its compose file names that docker compose has
	// no value for here (compose's own warnings; names only, never values).
	writable bool
	unset    []string
}

// FixResult is one finding after -y: fixed, still there, or not fixable
// here and why.
type FixResult struct {
	Finding string `json:"finding"`
	Place   string `json:"place"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
}

// FixDevice is one machine's plan and, after -y, what came of it.
type FixDevice struct {
	Device  string      `json:"device"`
	Status  string      `json:"status"`
	Detail  string      `json:"detail,omitempty"`
	Steps   []*FixStep  `json:"steps"`
	Results []FixResult `json:"results,omitempty"`
	m       Machine
}

// FixReport is the answer of `lmice deps fix`.
type FixReport struct {
	SchemaVersion string       `json:"schema_version"`
	Rule          string       `json:"rule"`
	Applied       bool         `json:"applied"`
	Devices       []*FixDevice `json:"devices"`
}

// The world deps fix reaches, variables so a test replaces them.
var (
	fixCollect = func(this string, targets []Machine, only, container string) (DepsReport, error) {
		return collectDeps(this, targets, false, only, container)
	}
	fixTargets = func(opts cli.Options) (string, []Machine, error) { return reportTargets(opts, true) }
	// fixRun runs a script on the machine: sh, or on a Windows PC the
	// PowerShell the step wrote.
	fixRun = func(m Machine, this, script string, timeout time.Duration) (string, error) {
		out, r, err := scriptOn(m, this, script, script, timeout)
		if err == nil && r.Err != nil {
			err = fmt.Errorf("%s: %v: %s", m.ID, r.Err, lastLine(strings.TrimSpace(r.Stderr+"\n"+out)))
		}
		return out, err
	}
	fixTweak    = func(machine string, t Tweak) string { return saveTweak(machine, t, "lmice deps fix", true) }
	fixRecord   = changes.Record
	fixToolList = func() map[string]bool {
		tools := map[string]bool{}
		raw, err := lmiceJSON("tools")
		if err != nil {
			return tools
		}
		var answer struct {
			Tools []struct {
				Name       string `json:"name"`
				Releasable bool   `json:"releasable"`
			} `json:"tools"`
		}
		if json.Unmarshal(raw, &answer) == nil {
			for _, t := range answer.Tools {
				if t.Releasable {
					tools[t.Name] = true
				}
			}
		}
		return tools
	}
	fixToday = func() string { return time.Now().Format("2006-01-02") }
	// fixIntegrations: the integrations a device runs services with (the
	// fleet file's runs answering services.status), as lmice services
	// --fleet reads them.
	fixIntegrations = func(device string) []bridgeAnswer {
		decl, _ := fleetDeclarations()
		return decl[device].Runs
	}
	// fixHealthWait: how long a switched container has to run its new
	// image (and be healthy, where its image has a health check).
	fixHealthWait = 2 * time.Minute
)

// fixStamp is the file a fix touches, so Attention reads deps again at its
// next run (its fingerprint for deps includes this folder).
func fixStamp() string {
	return filepath.Join(fleetHome(), ".local", "state", "linuxmice", "deps", "fixed")
}

type fixOptions struct {
	only                  string
	all, major, moveAside bool
	// runtime: --runtime TOOL, the language runtime of that name alone
	// moved to its branch's newest patch (depsfix_runtime.go).
	runtime string
	// container: --container NAME, that running container's findings
	// alone, every one with a fixed version (as --all for it).
	container string
}

func runDepsFix(opts cli.Options, args []string, out io.Writer) (err error) {
	usage := "usage: lmice deps fix [-d D]... [--fleet] [--advisory ID|LINK | --runtime TOOL | --container NAME] [--all] [--major] [--move-aside] [-n|-y] [-o json]"
	var fo fixOptions
	asked := false
	for i := 0; i < len(args); i++ {
		switch arg := args[i]; {
		case arg == "--runtime" || strings.HasPrefix(arg, "--runtime="):
			fo.runtime = strings.TrimPrefix(arg, "--runtime=")
			if arg == "--runtime" {
				fo.runtime = ""
				if i+1 < len(args) {
					i++
					fo.runtime = args[i]
				}
			}
			if !runtimeWord.MatchString(fo.runtime) {
				return cli.UsageError("lmice deps fix --runtime: which runtime? its name as lmice deps names it, such as ruby, python, node or go (" + usage + ")")
			}
		case arg == "--container" || strings.HasPrefix(arg, "--container="):
			fo.container = strings.TrimPrefix(arg, "--container=")
			if arg == "--container" {
				fo.container = ""
				if i+1 < len(args) {
					i++
					fo.container = args[i]
				}
			}
			if !containerNameWord.MatchString(fo.container) {
				return cli.UsageError("lmice deps fix --container: which container? its name as lmice deps names it (" + usage + ")")
			}
		case arg == "--all":
			fo.all = true
		case arg == "--major":
			fo.major = true
		case arg == "--move-aside":
			fo.moveAside = true
		case arg == "--advisory":
			asked = true
			if i+1 < len(args) {
				i++
				fo.only = args[i]
			}
		case strings.HasPrefix(arg, "--advisory="):
			asked, fo.only = true, strings.TrimPrefix(arg, "--advisory=")
		default:
			return cli.UsageError(fmt.Sprintf("lmice deps fix: unexpected %q (%s)", arg, usage))
		}
	}
	if asked && fo.runtime != "" {
		return cli.UsageError("lmice deps fix: --advisory or --runtime, not both (" + usage + ")")
	}
	if fo.container != "" && (asked || fo.runtime != "") {
		return cli.UsageError("lmice deps fix: --container with neither --advisory nor --runtime (" + usage + ")")
	}
	if asked {
		id, isLink, err := keepRepoAdvisory(fo.only, time.Now())
		if err != nil {
			return err
		}
		if isLink {
			fo.only = id
		} else if !osvIDPattern.MatchString(fo.only) {
			return cli.UsageError("lmice deps fix --advisory: which advisory? its id or an alias, such as CVE-YYYY-NNNNN, or a GitHub advisory's page (" + usage + ")")
		}
	}
	this, targets, err := fixTargets(opts)
	if err != nil {
		return err
	}
	deps, err := fixCollect(this, targets, fo.only, fo.container)
	if err != nil {
		return err
	}
	report := planFixes(this, targets, deps, fo)
	todo, where := 0, []string{}
	for _, d := range report.Devices {
		n := 0
		for _, st := range d.Steps {
			if st.Action == "apply" || st.Action == "verify" {
				n++
			}
		}
		if n > 0 {
			todo += n
			where = append(where, d.Device)
		}
	}
	show := func() error {
		if opts.JSON {
			return cli.WriteJSON(out, report)
		}
		_, err := io.WriteString(out, textFix(report))
		return err
	}
	if todo == 0 {
		if err := show(); err != nil {
			return err
		}
		for _, d := range report.Devices {
			if len(d.Steps) > 0 {
				return cli.ErrFound
			}
		}
		return nil
	}
	question := fmt.Sprintf("Apply %d fix(es) on %s (each change recorded as a tweak, the old version kept)?", todo, strings.Join(where, ", "))
	if !opts.Yes {
		if err := show(); err != nil {
			return err
		}
	}
	if err := cli.Approve(opts, question); err != nil {
		if opts.JSON && errors.Is(err, cli.ErrNeedsApproval) {
			return cli.Answered{Err: err}
		}
		return err
	}
	report.Applied = true
	var again []Machine
	for _, d := range report.Devices {
		ran := false
		for _, st := range d.Steps {
			if st.Action != "apply" && st.Action != "verify" {
				continue
			}
			ran = true
			applyStep(this, d, st, fo)
		}
		if ran {
			again = append(again, d.m)
		}
	}
	// Attention reads deps again at its next run.
	stampErr := os.MkdirAll(filepath.Dir(fixStamp()), 0o755)
	if stampErr == nil {
		stampErr = os.WriteFile(fixStamp(), []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o644)
	}
	if stampErr != nil {
		fmt.Fprintln(os.Stderr, "warning: Attention was not told to read deps again at its next run:", stampErr)
	}
	// What the machines hold now.
	if len(again) > 0 {
		now, err := fixCollect(this, again, fo.only, fo.container)
		for _, d := range report.Devices {
			if containsMachine(again, d.Device) {
				d.Results = fixResults(d, now, err)
			}
		}
	}
	for _, d := range report.Devices {
		if !containsMachine(again, d.Device) {
			d.Results = fixResults(d, DepsReport{}, nil)
		}
	}
	if err := show(); err != nil {
		return err
	}
	for _, d := range report.Devices {
		for _, st := range d.Steps {
			if st.Outcome == "failed" {
				return cli.Answered{Err: fmt.Errorf("%s: a fix failed: %s", d.Device, st.Detail)}
			}
		}
	}
	for _, d := range report.Devices {
		for _, st := range d.Steps {
			if st.FollowUp != "" {
				return cli.ErrFound
			}
		}
		for _, r := range d.Results {
			if r.Outcome == "still there" || r.Outcome == "not fixable here" {
				return cli.ErrFound
			}
		}
	}
	return nil
}

func containsMachine(ms []Machine, id string) bool {
	for _, m := range ms {
		if m.ID == id {
			return true
		}
	}
	return false
}

// containerNameWord is a container's name as docker allows it.
var containerNameWord = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// fixWanted: the findings deps fix acts on.
func fixWanted(f DepsFinding, fo fixOptions) bool {
	// One container: its vulnerabilities with a fixed version, any severity.
	if fo.container != "" {
		return f.Rule == "vulnerability" && f.Unused == "" && f.Container == fo.container && f.Fixed != ""
	}
	// A runtime behind its branch's newest patch: --runtime TOOL, or --all.
	if f.Rule == "runtime" {
		return f.Fixed != "" && f.Severity != "info" && fo.only == "" && (fo.runtime == f.Package || fo.runtime == "" && fo.all)
	}
	if f.Rule != "vulnerability" || f.Unused != "" || fo.runtime != "" {
		return false
	}
	if fo.only != "" {
		// One advisory: said even when it names no fix yet.
		return aboutAdvisory(f, fo.only)
	}
	return f.Fixed != "" && (fo.all || f.Severity == "critical")
}

// fixAdvisory is the id a finding is named by in a command: its CVE when
// it has one, else its first advisory.
func fixAdvisory(f DepsFinding) string {
	for _, a := range f.Aliases {
		if strings.HasPrefix(a, "CVE-") {
			return a
		}
	}
	return f.Advisory
}

// fixCommands names, on each finding deps fix can move on by itself, its
// command: on a Linux or macOS machine a global JavaScript tool, pip's user
// packages, a container; on a Windows PC the .NET runtimes in Program Files.
func fixCommands(d *DepsDevice, windows bool) {
	for i := range d.Findings {
		f := &d.Findings[i]
		if f.Rule == "runtime" && f.Ecosystem == "mise" && f.Fixed != "" && f.Severity != "info" && !windows {
			if len(f.Where) > 0 && runtimeHeld(*d, strings.TrimPrefix(f.Where[0], "runtime: ")) != "" {
				continue
			}
			f.FixCommand = fmt.Sprintf("lmice deps fix -d %s --runtime %s -y", d.Device, f.Package)
			continue
		}
		if f.Rule != "vulnerability" || f.Fixed == "" {
			continue
		}
		can := f.Container != "" && !windows
		for _, w := range f.Where {
			kind, path, _ := strings.Cut(w, ": ")
			if !windows && kind == "runtime" && runtimeFixable(*d, path, f.Fixed) {
				can = true
			}
			if !windows && !strings.HasSuffix(w, " (unused)") && (kind == "npm-global" || kind == "pnpm-global" || kind == "pip-user") {
				can = true
			}
		}
		for _, w := range dotnetPlaces(*f) {
			_, path, _ := strings.Cut(w, ": ")
			can = can || windows && !dotnetForAccount(path)
		}
		if can {
			f.FixCommand = fmt.Sprintf("lmice deps fix -d %s --advisory %s -y", d.Device, fixAdvisory(*f))
		}
	}
}

var pipWord = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+!-]*$`)

// jsVersion: an installed npm package's version as lmice puts it into
// NAME@^VERSION (semver, with an optional pre-release and build part).
var jsVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)

// sysPkgWord is a system package's name as dpkg and apk allow it. The
// names come from a machine's or a container's own package database, which
// a hostile image writes: one that is not such a name never reaches a
// command (a layer's RUN line, the plan's sudo line).
var sysPkgWord = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]*$`)

// planFixes makes each machine's plan: one step per place (a global
// install, a site, a container), with every finding it moves on.
func planFixes(this string, targets []Machine, deps DepsReport, fo fixOptions) *FixReport {
	report := &FixReport{SchemaVersion: depsFixSchema, Rule: depsFixRule, Devices: []*FixDevice{}}
	machines := map[string]Machine{}
	for _, m := range targets {
		machines[m.ID] = m
	}
	var tools map[string]bool
	// Each major.minor's .NET metadata, read once for every Windows PC.
	dotnetMemo := map[string]dotnetChannel{}
	for _, dd := range deps.Devices {
		d := &FixDevice{Device: dd.Device, Status: dd.Status, Detail: dd.Detail, Steps: []*FixStep{}, m: machines[dd.Device]}
		report.Devices = append(report.Devices, d)
		if dd.Status != "ok" {
			continue
		}
		steps := map[string]*FixStep{}
		var order []string
		var dotnet []fixPkg
		step := func(key, kind, place string) *FixStep {
			if st := steps[key]; st != nil {
				return st
			}
			st := &FixStep{Kind: kind, Place: place, Findings: []string{}}
			steps[key] = st
			order = append(order, key)
			return st
		}
		add := func(st *FixStep, p fixPkg) {
			st.pkgs = append(st.pkgs, p)
			if !slices.Contains(st.Findings, p.label()) {
				st.Findings = append(st.Findings, p.label())
			}
		}
		for _, f := range dd.Findings {
			if !fixWanted(f, fo) {
				continue
			}
			p := fixPkg{Eco: f.Ecosystem, Name: f.Package, Version: f.Version, Fixed: f.Fixed, Advisory: fixAdvisory(f), Container: f.Container, bins: f.bins}
			if f.Fixed == "" {
				st := step("none|"+p.label(), "none", strings.Join(f.Where, "; "))
				st.Action, st.What, st.Why = "none", fmt.Sprintf("%s %s %s", f.Ecosystem, f.Package, f.Version), "no fixed version is named yet: nothing to take (follow its advisory)"
				add(st, p)
				continue
			}
			if places := dotnetPlaces(f); d.m.Windows && len(places) > 0 {
				for _, w := range places {
					p.where = w
					dotnet = append(dotnet, p)
				}
				continue
			}
			if d.m.Windows {
				st := step("windows|"+p.label(), "windows", strings.Join(f.Where, "; "))
				st.Action, st.What, st.Command, st.Why = "plan", fmt.Sprintf("%s %s %s to %s", f.Ecosystem, f.Package, f.Version, f.Fixed), f.Fix, "a Windows PC: deps fix makes the .NET runtimes' change there, and this one is made on the PC"
				add(st, p)
				continue
			}
			if f.Container != "" {
				st := step("container|"+f.Container, "container", "container "+f.Container)
				if st.ctr == nil {
					st.ctr = &fixContainer{Name: f.Container, Config: f.Image}
				}
				add(st, p)
				continue
			}
			for _, w := range f.Where {
				if strings.HasSuffix(w, " (unused)") {
					continue
				}
				kind, path, _ := strings.Cut(w, ": ")
				switch kind {
				case "npm-global", "pnpm-global", "bun-global":
					st := step(kind+"|"+path, kind, w)
					st.path = path
					add(st, p)
				case "pip-user":
					st := step(kind+"|"+path+"|"+pypiName(f.Package), kind, w)
					st.path = path
					add(st, p)
				case "dpkg", "apk":
					st := step("system", "system", "the system's packages")
					add(st, p)
				case "runtime":
					st := step("runtime|"+path, "runtime", w)
					st.path = path
					add(st, p)
				case "go-binary":
					if tools == nil {
						tools = fixToolList()
					}
					name := filepath.Base(path)
					if i := strings.Index(path, "/.local/opt/"); i >= 0 {
						name, _, _ = strings.Cut(path[i+len("/.local/opt/"):], "/")
					}
					// A release's other programs (NAME-go beside NAME) are
					// its tool's.
					for cut := name; !tools[name] && strings.Contains(cut, "-"); {
						cut = cut[:strings.LastIndex(cut, "-")]
						if tools[cut] {
							name = cut
						}
					}
					st := step("tool|"+name, "tool", w)
					st.path = name
					if tools[name] {
						st.Action, st.Command = "plan", fmt.Sprintf("lmice tools roll %s -y", name)
						st.Why = "a tool lmice publishes: built once on the release host with the fixed version and rolled to every device that has it"
					}
					add(st, p)
				default:
					st := step("project|"+w, "project", w)
					st.path = path
					add(st, p)
				}
			}
		}
		for _, key := range order {
			d.Steps = append(d.Steps, steps[key])
		}
		d.Steps = append(d.Steps, planDotnet(this, d, dd, dotnet, dotnetMemo)...)
		planDevice(this, d, dd, fo)
	}
	return report
}

// planDevice fills in each step: what the machine says of it (one
// read-only look), what the official sources offer, and its words.
func planDevice(this string, d *FixDevice, dd DepsDevice, fo fixOptions) {
	look := ""
	need := false
	containers := false
	for _, st := range d.Steps {
		switch st.Kind {
		case "npm-global", "pnpm-global", "pip-user":
			need = true
		case "container":
			need, containers = true, true
		case "system":
			need = need || aptStep(st)
		}
	}
	var runs []bridgeAnswer
	if containers {
		runs = fixIntegrations(d.Device)
	}
	if need {
		out, err := fixRun(d.m, this, fixLookScript(d.Steps, runs), 2*time.Minute)
		if err != nil {
			for _, st := range d.Steps {
				switch st.Kind {
				case "npm-global", "pnpm-global", "pip-user", "container":
					if st.Action == "" {
						st.Action, st.Why = "none", "the machine could not be asked: "+err.Error()
					}
				}
			}
		}
		look = out
	}
	facts := parseLook(look)
	if containers {
		runBy(d.Steps, look, runs)
	}
	ageSet := false
	for _, s := range dd.Settings {
		if s.Tool == "npm" && s.Key == "min-release-age" && s.Value != "" && s.Value != "0" {
			ageSet = true
		}
	}
	for _, st := range d.Steps {
		if st.Kind == "tool" {
			st.What = fmt.Sprintf("the Go program %s: %s", st.path, pkgsTo(st.pkgs))
		}
		if st.Action != "" {
			continue
		}
		switch st.Kind {
		case "npm-global", "pnpm-global":
			planJS(d, st, facts, ageSet, fo.major)
		case "bun-global":
			st.Action = "plan"
			st.What = fmt.Sprintf("bun's global packages in %s: %s", st.path, pkgsTo(st.pkgs))
			st.Command = "bun add -g PACKAGE for the global package that brings it, then lmice deps -d " + d.Device
			st.Why = "bun's global folder is one flat tree, so which global package brings it cannot be told from it"
		case "pip-user":
			planPip(d, st, facts, fo)
		case "container":
			planContainer(d, st, facts, fo)
		case "system":
			planSystem(d, st, facts)
		case "tool":
			st.Action, st.Why = "plan", "a program lmice does not publish: its project builds it again with the fixed version"
			st.Command = fixGoCommand(st.pkgs, "in its project, then go install or build and install it again")
		case "project":
			planProject(st)
		case "runtime":
			planRuntime(d, st, dd)
		}
	}
}

// runBy marks each container step whose container an integration runs:
// a compose service in that integration's services.status (as lmice
// services --fleet reads it, parseDeclared) whose containers include it,
// with the verb that starts it again, services.start where the service
// has the start control, else services.restart.
func runBy(steps []*FixStep, look string, runs []bridgeAnswer) {
	read := parseDeclared(look, declared{Runs: runs})
	for _, st := range steps {
		if st.Kind != "container" || st.ctr == nil {
			continue
		}
		for i := range runs {
			for _, row := range read.rows[runs[i].File] {
				if row.Kind != "compose" || row.ID == "" {
					continue
				}
				for _, c := range containerStates(row.Detail) {
					if c[0] != st.ctr.Name || st.ctr.via != nil {
						continue
					}
					st.ctr.via, st.ctr.viaService = &runs[i], row.ID
					for _, verb := range []string{servicesStart, servicesRestart} {
						control := strings.TrimPrefix(verb, "services.")
						if st.ctr.viaVerb == "" && slices.Contains(row.Controls, control) && integrationRun(runs[i], verb, row.ID) != "" {
							st.ctr.viaVerb = verb
						}
					}
				}
			}
		}
	}
}

func pkgsTo(pkgs []fixPkg) string {
	var parts []string
	for _, p := range pkgs {
		parts = append(parts, fmt.Sprintf("%s %s to %s", p.Name, p.Version, p.Fixed))
	}
	return strings.Join(parts, ", ")
}

func fixGoCommand(pkgs []fixPkg, then string) string {
	var cmds []string
	for _, p := range pkgs {
		v := p.Fixed
		if !strings.HasPrefix(v, "v") {
			v = "v" + v
		}
		if p.Name == "stdlib" {
			cmds = append(cmds, "Go "+p.Fixed+" or later (go.mod's toolchain line, or the Go that builds it)")
			continue
		}
		cmds = append(cmds, fmt.Sprintf("go get %s@%s && go mod tidy", p.Name, v))
	}
	return strings.Join(cmds, "; ") + " " + then
}

// planProject: a project's lockfile is that project's to change.
func planProject(st *FixStep) {
	kind, path, _ := strings.Cut(st.Place, ": ")
	dir := filepath.Dir(path)
	st.Action = "plan"
	st.What = fmt.Sprintf("the project in %s (%s): %s", dir, kind, pkgsTo(st.pkgs))
	st.Why = "a project's lockfile is changed by that project's own work, never by lmice in its checkout"
	var cmds []string
	for _, p := range st.pkgs {
		switch kind {
		case "cargo":
			cmds = append(cmds, fmt.Sprintf("cargo update -p %s --precise %s", p.Name, p.Fixed))
		case "gomod":
			cmds = append(cmds, fixGoCommand([]fixPkg{p}, ""))
		case "npm":
			cmds = append(cmds, fmt.Sprintf("npm install %s@%s (an override in package.json for a dependency of a dependency)", p.Name, p.Fixed))
		case "bun":
			cmds = append(cmds, fmt.Sprintf("bun update %s", p.Name))
		case "pnpm":
			cmds = append(cmds, fmt.Sprintf("pnpm update %s", p.Name))
		case "uv":
			cmds = append(cmds, fmt.Sprintf("uv lock --upgrade-package %s==%s", p.Name, p.Fixed))
		case "pip":
			cmds = append(cmds, fmt.Sprintf("%s==%s in %s", p.Name, p.Fixed, filepath.Base(path)))
		case "pub":
			cmds = append(cmds, fmt.Sprintf("dart pub upgrade %s", p.Name))
		case "pipx":
			cmds = append(cmds, fmt.Sprintf("pipx upgrade %s", filepath.Base(path)))
			st.What, st.Why = fmt.Sprintf("the pipx tool %s: %s", filepath.Base(path), pkgsTo(st.pkgs)), "a tool's own environment: its upgrade brings what its newest release pins"
		case "uv-tool":
			cmds = append(cmds, fmt.Sprintf("uv tool upgrade %s", filepath.Base(path)))
			st.What, st.Why = fmt.Sprintf("the uv tool %s: %s", filepath.Base(path), pkgsTo(st.pkgs)), "a tool's own environment: its upgrade brings what its newest release pins"
		case "cargo-install":
			cmds = append(cmds, fmt.Sprintf("cargo install %s --locked", p.Name))
			st.What, st.Why = "cargo's installed programs: "+pkgsTo(st.pkgs), "cargo install builds on the device; a program lmice publishes is rolled instead"
		default:
			cmds = append(cmds, fmt.Sprintf("%s to %s", p.Name, p.Fixed))
		}
	}
	st.Command = strings.Join(cmds, "; ")
	if kind != "pipx" && kind != "uv-tool" && kind != "cargo-install" {
		st.Command = "in " + dir + ": " + st.Command
	}
}

// aptStep: a step of the system's own packages that apt installs (Debian,
// Ubuntu and their derivatives), whose archive the look asks.
func aptStep(st *FixStep) bool {
	for _, p := range st.pkgs {
		if strings.HasPrefix(p.Eco, "Debian:") || strings.HasPrefix(p.Eco, "Ubuntu:") {
			return true
		}
	}
	return false
}

// aptPolicy is what apt-cache policy said of one binary package: its
// candidate and each version a source publishes, with that source's
// priority (the dpkg status file is no source).
type aptPolicy struct {
	candidate string
	versions  [][2]string
}

// aptPolicies reads the look's aptcand and aptver lines.
func aptPolicies(facts lookFacts) map[string]*aptPolicy {
	out := map[string]*aptPolicy{}
	get := func(b string) *aptPolicy {
		if out[b] == nil {
			out[b] = &aptPolicy{}
		}
		return out[b]
	}
	for _, f := range facts["aptcand"] {
		if len(f) == 2 {
			get(f[0]).candidate = f[1]
		}
	}
	for _, f := range facts["aptver"] {
		if len(f) >= 3 {
			a := get(f[0])
			a.versions = append(a.versions, [2]string{f[1], f[2]})
		}
	}
	return out
}

// priority is the highest priority a source gives version v.
func (a *aptPolicy) priority(v string) string {
	best := -1
	for _, x := range a.versions {
		if n, err := strconv.Atoi(x[1]); err == nil && x[0] == v && n > best {
			best = n
		}
	}
	if best < 0 {
		return "?"
	}
	return strconv.Itoa(best)
}

// newestFrom is the newest version a source publishes at or after fixed,
// "" when none does.
func (a *aptPolicy) newestFrom(fixed string) string {
	best := ""
	for _, x := range a.versions {
		if compareDpkg(x[0], fixed) >= 0 && (best == "" || compareDpkg(x[0], best) > 0) {
			best = x[0]
		}
	}
	return best
}

// planSystem: the system's own packages are root's, the person's own
// command (ADR 0123). With apt, the archive is asked first (apt-cache
// policy, in the look): a binary whose fixed build no source publishes is
// left out, as apt would do nothing for it; one whose fixed build is
// published while another source's pin keeps an older one the candidate (a
// derivative distribution's own build) is installed at that version.
func planSystem(d *FixDevice, st *FixStep, facts lookFacts) {
	var bins, odd []string
	alpine := false
	fixedOf := map[string]string{}
	for _, p := range st.pkgs {
		alpine = alpine || strings.HasPrefix(p.Eco, "Alpine:")
		for _, b := range p.bins {
			switch {
			case !sysPkgWord.MatchString(b):
				odd = append(odd, strconv.Quote(b))
			case !slices.Contains(bins, b):
				bins = append(bins, b)
				fixedOf[b] = p.Fixed
			}
		}
	}
	sort.Strings(bins)
	st.Action = "plan"
	st.What = "the system's packages: " + pkgsTo(st.pkgs)
	st.Why = "a change as root is the person's own command"
	if len(odd) > 0 {
		st.Why += "; left out of the command, as no package manager names a package so: " + strings.Join(odd, ", ")
	}
	if alpine {
		st.Command = "sudo apk upgrade " + strings.Join(bins, " ")
		if d.m.Kind == "server" {
			st.Command = "lmice servers update -d " + d.Device
		}
		return
	}
	policy := aptPolicies(facts)
	var upgrade, pinned, unpublished, why []string
	for _, b := range bins {
		a, fixed := policy[b], fixedOf[b]
		if a == nil || a.candidate == "" || fixed == "" || !debVersionWord.MatchString(a.candidate) {
			// Not asked, or nothing to compare: the upgrade, as before.
			upgrade = append(upgrade, b)
			continue
		}
		switch to := a.newestFrom(fixed); {
		case compareDpkg(a.candidate, fixed) >= 0:
			upgrade = append(upgrade, b)
		case to == "" || !debVersionWord.MatchString(to):
			unpublished = append(unpublished, fmt.Sprintf("%s %s (the archive's newest is %s)", b, fixed, a.candidate))
		default:
			pinned = append(pinned, b+"="+to)
			why = append(why, fmt.Sprintf("%s: %s is published at priority %s, but %s at priority %s wins (a pin of another source, such as a derivative distribution's own build), so --only-upgrade would keep it", b, to, a.priority(to), a.candidate, a.priority(a.candidate)))
		}
	}
	if len(unpublished) > 0 {
		st.Why += "; the fix is not published in the archive yet (apt-cache policy, as of the machine's last apt-get update), so apt has nothing to take for " + strings.Join(unpublished, ", ") + ": lmice deps -d " + d.Device + " again once it is"
	}
	if len(why) > 0 {
		st.Why += "; installed at the fixed version by name: " + strings.Join(why, "; ")
	}
	var cmds []string
	switch {
	case d.m.Kind == "server" && len(upgrade) > 0:
		cmds = append(cmds, "lmice servers update -d "+d.Device)
	case len(upgrade) > 0:
		cmds = append(cmds, "sudo apt-get install --only-upgrade "+strings.Join(upgrade, " "))
	}
	if len(pinned) > 0 {
		cmds = append(cmds, "sudo apt-get install "+strings.Join(pinned, " "))
	}
	if len(cmds) == 0 {
		st.Action = "none"
		st.Why = "the fix is not published in the archive yet: " + strings.Join(unpublished, ", ") + " (apt-cache policy, as of the machine's last apt-get update); lmice deps -d " + d.Device + " again once it is"
		return
	}
	if !strings.HasPrefix(cmds[0], "lmice ") {
		cmds[0] = "sudo apt-get update && " + cmds[0]
	}
	st.Command = strings.Join(cmds, " && ")
}

// debVersionWord is a Debian version as it may reach a command: what
// dpkg allows, nothing a shell reads.
var debVersionWord = regexp.MustCompile(`^[0-9][A-Za-z0-9.+~:-]*$`)

// lookFacts is what the read-only look said, line by line.
type lookFacts map[string][][]string

func parseLook(raw string) lookFacts {
	facts := lookFacts{}
	for _, kv := range probe.Lines(raw) {
		facts[kv.Key] = append(facts[kv.Key], strings.Split(strings.TrimRight(kv.Value, "\r"), "|"))
	}
	return facts
}

// fixLookFuncs are the look's helpers: read only, as the account lmice
// logs in with. npmlook KIND ROOT PKG VERSION: the root's tool, whether
// this account may write it, and each top-level package whose tree holds
// PKG at VERSION (a linked one, a project's own checkout, left out);
// pylook SITE PKG: the Python whose user site it is and PKG's .dist-info;
// ctrlook NAME: the container's image, its compose file and digests.
const fixLookFuncs = `PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
pkgver() { sed -n 's/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$1" 2>/dev/null | head -n 1; }
norm() { printf '%s' "$1" | tr 'A-Z' 'a-z' | tr -- '-.' '__'; }
npmlook() {
  k=$1 root=$2 pkg=$3 ver=$4
  [ -d "$root" ] || { echo "npmroot=$root|missing|"; return 0; }
  nm=$root; L=; [ "$k" = pnpm-global ] && { nm=$root/node_modules; L=-L; }
  w=no; [ -w "$nm" ] && w=yes
  if [ "$k" = npm-global ]; then tool=${root%/lib/node_modules}/bin/npm; [ -x "$tool" ] || tool=$(command -v npm 2>/dev/null); else tool=$(command -v pnpm 2>/dev/null); fi
  echo "npmroot=$root|$w|$tool"
  for t in "$nm"/* "$nm"/@*/*; do
    [ -f "$t/package.json" ] || continue
    top=${t#"$nm"/}
    [ "$k" = npm-global ] && [ -L "$t" ] && continue
    if [ "$top" = "$pkg" ]; then
      [ "$(pkgver "$t/package.json")" = "$ver" ] && echo "npmtop=$root|$pkg|$ver|$top|$ver"
      continue
    fi
    find $L "$t" -path "*/node_modules/$pkg/package.json" 2>/dev/null | while IFS= read -r f; do
      [ "$(pkgver "$f")" = "$ver" ] && { echo "npmtop=$root|$pkg|$ver|$top|$(pkgver "$t/package.json")"; break; }
    done
  done
}
pylook() {
  site=$1 pkg=$2
  v=$(printf '%s\n' "$site" | sed -n -E -e 's#.*/python([0-9]+\.[0-9]+)/site-packages$#\1#p' -e 's#.*/Library/Python/([0-9]+\.[0-9]+)/lib/python/site-packages$#\1#p')
  echo "pysite=$site|$v"
  [ -n "$v" ] || return 0
  for py in $(command -v "python$v" 2>/dev/null) "$HOME"/.local/share/mise/installs/python/$v*/bin/python$v "$HOME"/.local/share/uv/python/cpython-$v*/bin/python$v "$HOME"/.pyenv/versions/$v*/bin/python$v /opt/homebrew/bin/python$v /usr/local/bin/python$v /usr/bin/python$v /usr/bin/python3 $(command -v python3 2>/dev/null); do
    [ -x "$py" ] || continue
    us=$("$py" -c 'import site; print(site.getusersitepackages())' 2>/dev/null) || continue
    [ "$us" = "$site" ] || continue
    echo "pyowner=$site|$py|$("$py" -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])' 2>/dev/null)"
    break
  done
  for d in "$site"/*.dist-info; do
    [ -d "$d" ] || continue
    b=${d##*/}; n=${b%%-*}
    [ "$(norm "$n")" = "$(norm "$pkg")" ] && echo "pydist=$site|$pkg|$b"
  done
  return 0
}
aptlook() {
  command -v apt-cache >/dev/null 2>&1 || return 0
  LC_ALL=C apt-cache policy -- "$1" 2>/dev/null </dev/null | awk -v b="$1" '
    /^  Candidate:/ { print "aptcand=" b "|" $2; next }
    /^ \*\*\* / { v = $2; next }
    /^     [^ ]/ { v = $1; next }
    /^        [0-9]/ { if ($2 != "/var/lib/dpkg/status") print "aptver=" b "|" v "|" $1 "|" $2 }'
  return 0
}
ctrlook() {
  i=$(docker inspect -f '{{.Config.Image}}|{{.Image}}|{{.Config.User}}|{{index .Config.Labels "com.docker.compose.project.working_dir"}}|{{index .Config.Labels "com.docker.compose.project.config_files"}}|{{index .Config.Labels "com.docker.compose.service"}}' "$1" 2>/dev/null </dev/null) || { echo "ctr=$1|missing"; return 0; }
  d=$(docker image inspect -f '{{join .RepoDigests " "}}' "$(printf '%s' "$i" | cut -d'|' -f2)" 2>/dev/null </dev/null)
  echo "ctr=$1|$i|$d" | sed 's/<no value>//g'
  f=$(printf '%s' "$i" | cut -d'|' -f5 | cut -d, -f1)
  [ -r "$f" ] && echo "ctrhead=$1|$(head -n 1 "$f" | tr -d '|')"
  [ -n "$f" ] && [ -w "$f" ] && [ -w "$(dirname "$f")" ] && echo "ctrw=$1|yes"
  # The variables docker compose has no value for here: its own warnings
  # when it reads the file, names only (its output, the values, unread).
  if [ -r "$f" ] && docker compose version >/dev/null 2>&1 </dev/null; then
    dir=$(printf '%s' "$i" | cut -d'|' -f4)
    u=$(docker compose --project-directory "${dir:-$(dirname "$f")}" -f "$f" config -q 2>&1 >/dev/null </dev/null | sed -n 's/.*The "\([A-Za-z_][A-Za-z0-9_]*\)" variable is not set.*/\1/p' | sort -u | tr '\n' ' ')
    echo "ctrunset=$1|$u"
  fi
  return 0
}
`

// fixLookScript is the look for the steps; with a container among them,
// each integration in runs is asked its services' status too (statusFor),
// so a container it runs is switched through it.
func fixLookScript(steps []*FixStep, runs []bridgeAnswer) string {
	var b strings.Builder
	b.WriteString(fixLookFuncs)
	for _, st := range steps {
		if st.Kind == "container" {
			for _, a := range runs {
				b.WriteString(statusFor(a))
			}
			break
		}
	}
	for _, st := range steps {
		switch st.Kind {
		case "npm-global", "pnpm-global":
			for _, p := range st.pkgs {
				fmt.Fprintf(&b, "npmlook %s %s %s %s\n", st.Kind, shellQuote(st.path), shellQuote(p.Name), shellQuote(p.Version))
			}
		case "pip-user":
			fmt.Fprintf(&b, "pylook %s %s\n", shellQuote(st.path), shellQuote(st.pkgs[0].Name))
		case "container":
			fmt.Fprintf(&b, "ctrlook %s\n", shellQuote(st.ctr.Name))
		case "system":
			if !aptStep(st) {
				continue
			}
			var asked []string
			for _, p := range st.pkgs {
				for _, bin := range p.bins {
					if sysPkgWord.MatchString(bin) && !slices.Contains(asked, bin) {
						asked = append(asked, bin)
						fmt.Fprintf(&b, "aptlook %s\n", shellQuote(bin))
					}
				}
			}
		}
	}
	return b.String()
}

// planJS: the top-level packages that bring it, installed again within
// their major version (NAME@^VERSION): a bare name takes the registry's
// latest, a later major for an older install (npm 11 to 12, say),
// which is a person's yes (--major), as for a container.
func planJS(d *FixDevice, st *FixStep, facts lookFacts, ageSet, major bool) {
	st.topsWas = map[string]string{}
	for _, f := range facts["npmroot"] {
		if len(f) == 3 && f[0] == st.path {
			st.writable, st.tool = f[1] == "yes", f[2]
		}
	}
	for _, f := range facts["npmtop"] {
		// npm allows a name that starts with "-"; one in the install's words
		// would be read as an option (--no-ignore-scripts turns install
		// scripts back on), so such a top is never installed again here.
		if len(f) == 5 && f[0] == st.path && npmName.MatchString(f[3]) && !strings.HasPrefix(f[3], "-") && !slices.Contains(st.tops, f[3]) {
			st.tops = append(st.tops, f[3])
			st.topsWas[f[3]] = f[4]
		}
	}
	sort.Strings(st.tops)
	label := "npm's"
	add := "npm install -g"
	if st.Kind == "pnpm-global" {
		label, add = "pnpm's", "pnpm add -g"
	}
	st.What = fmt.Sprintf("%s global packages in %s: %s", label, st.path, pkgsTo(st.pkgs))
	switch {
	case len(st.tops) == 0:
		st.Action, st.Why = "none", "no top-level global package that brings that version was found (a linked package is a project's own checkout)"
		return
	case st.tool == "":
		st.Action, st.Why = "none", "no "+strings.TrimSuffix(label, "'s")+" found beside it"
		return
	}
	var was, back []string
	st.specs = nil
	for _, t := range st.tops {
		v := st.topsWas[t]
		if !major && !jsVersion.MatchString(v) {
			st.Action, st.Why = "none", fmt.Sprintf("%s's installed version (%q) is not one lmice reads, so its major version cannot be held; a later major only with --major", t, v)
			return
		}
		was = append(was, t+" "+v)
		back = append(back, t+"@"+v)
		if major {
			st.specs = append(st.specs, t)
		} else {
			st.specs = append(st.specs, t+"@^"+v)
		}
	}
	st.Command = add + " " + strings.Join(st.specs, " ")
	st.Back = add + " " + strings.Join(back, " ") + " (the registry keeps every release)"
	if major {
		st.What += fmt.Sprintf("; brought by %s, installed again at their newest release, a later major version included (--major)", strings.Join(was, ", "))
	} else {
		st.What += fmt.Sprintf("; brought by %s, installed again at their newest release of the same major version (a later major only on a person's yes: --major)", strings.Join(was, ", "))
	}
	if !st.writable {
		st.Action, st.Command = "plan", "sudo "+st.Command
		st.Why = "the folder is root's: a change as root is the person's own command"
		return
	}
	st.Action = "apply"
	if st.Kind == "npm-global" && ageSet {
		st.What += "; npm's min-release-age chooses, and when only a younger release has the fix it is installed once with --min-release-age=0 (a fix is not held to the 14 days)"
	}
}

// planPip: the fixed release into the site of the Python that owns it,
// when PyPI says it runs on that Python.
func planPip(d *FixDevice, st *FixStep, facts lookFacts, fo fixOptions) {
	p := st.pkgs[0]
	if !pipWord.MatchString(p.Name) || !pipWord.MatchString(p.Fixed) {
		st.Action, st.Why = "none", "its name or version is not one lmice puts into a command line"
		return
	}
	for _, f := range facts["pyowner"] {
		if len(f) == 3 && f[0] == st.path {
			st.py, st.pyVersion = f[1], f[2]
		}
	}
	for _, f := range facts["pydist"] {
		if len(f) == 3 && f[0] == st.path {
			st.dist = f[2]
		}
	}
	retired := fmt.Sprintf("~/.local/share/linuxmice/retired/%s-pip-%s", fixToday(), pypiName(p.Name))
	st.What = fmt.Sprintf("pip's user packages in %s: %s", st.path, pkgsTo(st.pkgs))
	if st.py == "" {
		st.Action, st.Why = "none", "no Python on the machine has this user site, so pip cannot be run for it"
		return
	}
	requires, err := pypiRequiresPython(p.Name, p.Fixed)
	if err != nil {
		st.Action, st.Why = "none", "PyPI did not say which Python "+p.Name+" "+p.Fixed+" needs: "+err.Error()
		return
	}
	if requires == "" || pythonAllows(requires, st.pyVersion) {
		st.Action = "apply"
		st.Command = fmt.Sprintf("%s -m pip install --user %s==%s", st.py, p.Name, p.Fixed)
		st.Back = fmt.Sprintf("%s -m pip install --user %s==%s (its folders copied first to %s)", st.py, p.Name, p.Version, retired)
		st.What += fmt.Sprintf(" with %s (Python %s; %s %s needs %s)", st.py, st.pyVersion, p.Name, p.Fixed, cmp.Or(requires, "any Python"))
		return
	}
	why := fmt.Sprintf("%s %s needs Python %s and this site's is %s (%s): no fixed release runs on it", p.Name, p.Fixed, requires, st.pyVersion, st.py)
	if !fo.moveAside {
		st.Action, st.Why = "none", why+"; --move-aside moves the package out of the site, once every other package there imports without it"
		st.Command = fmt.Sprintf("lmice deps fix -d %s --advisory %s --move-aside -y", d.Device, p.Advisory)
		return
	}
	st.Kind, st.Action = "pip-user-aside", "apply"
	st.Why = why
	st.Command = fmt.Sprintf("move %s out of %s to %s, after every other package of the site imports with it blocked", p.Name, st.path, retired)
	st.Back = fmt.Sprintf("cp -a %s/* %s/", retired, st.path)
}

// planContainer: the registry's newer tags of its image, read inside at -y.
func planContainer(d *FixDevice, st *FixStep, facts lookFacts, fo fixOptions) {
	c := st.ctr
	for _, f := range facts["ctr"] {
		if len(f) >= 8 && f[0] == c.Name {
			c.Config, c.ImageID, c.User, c.Dir, c.Files, c.Service = f[1], f[2], f[3], f[4], f[5], f[6]
			c.Digests = strings.Fields(f[7])
		}
	}
	head := ""
	for _, f := range facts["ctrhead"] {
		if len(f) == 2 && f[0] == c.Name {
			head = f[1]
		}
	}
	for _, f := range facts["ctrw"] {
		c.writable = c.writable || len(f) == 2 && f[0] == c.Name && f[1] == "yes"
	}
	for _, f := range facts["ctrunset"] {
		if len(f) == 2 && f[0] == c.Name {
			c.unset = strings.Fields(f[1])
		}
	}
	st.What = fmt.Sprintf("container %s (%s): %s", c.Name, c.Config, pkgsTo(st.pkgs))
	ref, ok := parseImageRef(c.Config)
	if !ok || c.ImageID == "" {
		st.Action, st.Why = "none", "its image could not be read from the machine (docker inspect "+c.Name+")"
		return
	}
	c.ref = ref
	if len(c.Digests) == 0 || ref.Registry == "localhost" || strings.HasPrefix(ref.Registry, "localhost:") {
		st.Action, st.Why = "none", "an image built on the machine, from no registry: its newer build is made where it was built (its Dockerfile, on the newest base image), then lmice deps -d "+d.Device
		return
	}
	component, health, adapterHead := componentFor(ref)
	// Its lmice component's own copy of the compose file (the same first
	// line as the adapter's), not another's that runs the same image.
	if component != "" && head != "" && head == adapterHead {
		c.component, c.health = component, health
	}
	if _, _, _, versioned := tagVersion(ref.Tag); versioned {
		tags, err := registryTags(ref)
		if err != nil {
			st.Why = "its registry gave no tag list: " + err.Error()
		}
		c.same, c.major = newerTags(ref.Tag, tags)
		if len(c.same) > 3 {
			c.same = c.same[:3]
		}
	}
	// Last, the same tag's current build (latest, main, a major's own tag
	// such as 15 move on; a full version's is mostly the running image).
	c.same = append(c.same, ref.Tag)
	layer := containerLayerable(st.pkgs)
	var lines []string
	if newer := c.same[:len(c.same)-1]; len(newer) > 0 {
		lines = append(lines, fmt.Sprintf("the newest official %s tag of its major version with the fix, tried newest first: %s, then %s's current build", ref.Name, strings.Join(newer, ", "), ref.Tag))
	} else {
		lines = append(lines, fmt.Sprintf("no newer %s tag of its major version: %s's current build", ref.Name, ref.Tag))
	}
	lines[0] += ", each pulled by digest, created without starting and read inside, the first whose read fixes a finding with no package older than the running image's taken (the findings it leaves open stay findings)"
	if layer != "" {
		lines = append(lines, "else a one-package layer of lmice's own on the running image ("+layer+"), built, read inside")
	}
	if len(c.major) > 0 {
		if fo.major {
			// The later major versions first, newest first, each by its
			// newest tag: the newest whose build fixes a finding with
			// nothing older than the running image's is taken, before a
			// newer build of the running major.
			majors := newestPerMajor(c.major, 3)
			c.same = append(majors, c.same...)
			lines[0] = "then " + lines[0]
			lines = append([]string{"first the later major versions, newest first: " + strings.Join(majors, ", ") + " (--major)"}, lines...)
		} else {
			st.Major = c.major[0]
			lines = append(lines, "a later major version exists ("+c.major[0]+"): only on a person's yes, lmice deps fix -d "+d.Device+" --advisory "+st.pkgs[0].Advisory+" --major -y")
		}
	}
	st.What += "; " + strings.Join(lines, "; ")
	file := firstOf(strings.Split(c.Files, ","))
	bak := fmt.Sprintf("%s.bak-%s", file, fixToday())
	if c.via != nil {
		// Run by an integration: started only through it, which brings the
		// settings its compose file names (plain docker compose would start
		// it with them empty).
		name := cmp.Or(c.via.Name, c.via.File)
		switch {
		case c.viaVerb == "":
			st.Action = "verify"
			st.Why = fmt.Sprintf("run by %s (its service %s), which gives no start or restart for it: -y reads the candidate inside and names the verified image, the switch is its owner's, through %s", name, c.viaService, name)
		case file == "" || c.ref.Digest == "":
			st.Action = "verify"
			st.Why = fmt.Sprintf("run by %s (its service %s), but its compose file or its image's pinned digest could not be read: -y reads the candidate inside and names the verified image, the switch is its owner's, through %s", name, c.viaService, name)
		case !c.writable:
			st.Action = "verify"
			st.Why = fmt.Sprintf("run by %s (its service %s), but its compose file %s is not this account's to change: -y reads the candidate inside and names the verified image, the switch is its owner's, through %s", name, c.viaService, file, name)
		default:
			verb := askLine(*c.via, c.viaVerb) + " " + c.viaService
			st.Action = "apply"
			to := c.ref.Name + ":TAG@DIGEST"
			if layer != "" {
				to += " (or lmice's own layer, lmice-fix/NAME:DATE)"
			}
			st.Command = fmt.Sprintf("in %s (kept first as %s): the line image: %s becomes image: %s, the first candidate read inside with the fix, then %s", file, bak, c.Config, to, verb)
			st.Why = fmt.Sprintf("run by %s (its service %s): started again only through %s, which brings the settings its compose file names, never by plain docker compose; checked that the container runs the new image, and is healthy where its image has a health check, within %d seconds; else the copy goes back and %s starts it again. The same pin belongs in %s's own declaration of the service, or its next apply may write the old one back", name, c.viaService, verb, int(fixHealthWait/time.Second), verb, name)
			st.Back = fmt.Sprintf("copy %s back to %s, then %s", bak, file, verb)
		}
		return
	}
	if c.component != "" && file != "" && c.Service != "" && c.ref.Digest != "" && len(c.unset) > 0 {
		st.Action = "verify"
		st.Why = fmt.Sprintf("run by lmice's %s component, but its compose file %s names variables docker compose has no value for here (%s): docker compose up would start it with them empty, so -y reads the candidate inside and names the verified image, the switch is its owner's", c.component, file, strings.Join(c.unset, ", "))
		return
	}
	if c.component != "" && file != "" && c.Service != "" && c.ref.Digest != "" {
		st.Action = "apply"
		st.Why = fmt.Sprintf("run by lmice's %s component (compose file %s): its image pin there is changed, the service checked at %s, and switched back when it does not answer; the same pin belongs in adapters/%s/compose.yaml of lmice's checkout by a reviewed change, or its next install takes the old one back", c.component, file, cmp.Or(c.health, "its running state"), c.component)
		st.Back = fmt.Sprintf("the compose file before, kept as %s.bak-%s: copy it back and docker compose --project-directory %s -f %s up -d %s", file, fixToday(), c.Dir, file, c.Service)
		return
	}
	st.Action = "verify"
	st.Why = "lmice does not run this container: -y reads the candidate inside and names the verified image and the exact step, the switch is its owner's"
}

// containerLayerable is the package manager's upgrade a one-package layer
// would run, when every finding is a package of the container's system.
func containerLayerable(pkgs []fixPkg) string {
	var bins []string
	manager := ""
	for _, p := range pkgs {
		m := "apt"
		if strings.HasPrefix(p.Eco, "Alpine:") {
			m = "apk"
		} else if !strings.HasPrefix(p.Eco, "Debian:") && !strings.HasPrefix(p.Eco, "Ubuntu:") {
			return ""
		}
		if len(p.bins) == 0 || manager != "" && manager != m {
			return ""
		}
		manager = m
		for _, b := range p.bins {
			if !sysPkgWord.MatchString(b) {
				return ""
			}
			if !slices.Contains(bins, b) {
				bins = append(bins, b)
			}
		}
	}
	if manager == "apk" {
		return "apk upgrade --no-cache " + strings.Join(bins, " ")
	}
	return "apt-get update && apt-get install -y --only-upgrade " + strings.Join(bins, " ") + " && rm -rf /var/lib/apt/lists/*"
}

func firstOf(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return strings.TrimSpace(list[0])
}

// componentFor is the lmice component whose adapter runs an image (its
// adapters/NAME/compose.yaml names the same image), with its health URL
// and its compose file's first line.
func componentFor(ref imageRef) (string, string, string) {
	dir := ssoComponentsDir()
	adapters := filepath.Join(filepath.Dir(dir), "adapters")
	entries, _ := os.ReadDir(adapters)
	for _, e := range entries {
		compose, err := os.ReadFile(filepath.Join(adapters, e.Name(), "compose.yaml"))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(compose), "\n") {
			image, ok := strings.CutPrefix(strings.TrimSpace(line), "image:")
			if !ok {
				continue
			}
			r, ok := parseImageRef(strings.Trim(strings.TrimSpace(image), `"'`))
			if !ok || r.Registry != ref.Registry || r.Repo != ref.Repo {
				continue
			}
			health := ""
			files, _ := filepath.Glob(filepath.Join(dir, "*.toml"))
			for _, f := range files {
				raw, _ := os.ReadFile(f)
				text := string(raw)
				if !strings.Contains(text, "adapters/"+e.Name()+"/") {
					continue
				}
				table := ""
				for _, l := range strings.Split(text, "\n") {
					l = strings.TrimSpace(stripComment(l))
					if strings.HasPrefix(l, "[") {
						table = l
					}
					if k, v, ok := strings.Cut(l, "="); ok && table == "[health.http]" && strings.TrimSpace(k) == "url" {
						health, _, _ = readString(strings.TrimSpace(v))
					}
				}
			}
			first, _, _ := strings.Cut(string(compose), "\n")
			return e.Name(), health, strings.ReplaceAll(first, "|", "")
		}
	}
	return "", "", ""
}

// applyStep makes one change, records it and says how it went.
func applyStep(this string, d *FixDevice, st *FixStep, fo fixOptions) {
	if why := d.m.leftAlone(); why != "" && d.m.ID != this {
		// Held (lmice hold): read for the plan, changed by no step.
		st.Outcome, st.Detail = "skipped", why
		return
	}
	var tweak *Tweak
	switch st.Kind {
	case "npm-global", "pnpm-global":
		tweak = applyJS(this, d, st)
	case "pip-user":
		tweak = applyPip(this, d, st)
	case "pip-user-aside":
		tweak = applyAside(this, d, st)
	case "container":
		tweak = applyContainer(this, d, st)
	case "dotnet":
		tweak = applyDotnet(this, d, st)
	case "runtime":
		tweak = applyRuntime(this, d, st)
	}
	var failure error
	if st.Outcome == "failed" {
		failure = errors.New(st.Detail)
	}
	if st.Outcome == "done" || st.Outcome == "failed" || st.Outcome == "verified" {
		what := st.What + " (" + strings.Join(st.Findings, "; ") + ")"
		if st.after != "" {
			what += "; " + st.after
		}
		fixRecord("deps.fix", changes.Command(os.Args[1:]), what, d.Device, failure)
	}
	if tweak != nil && st.Outcome == "done" {
		tweak.Why = fmt.Sprintf("%s: %s", strings.Join(st.Findings, "; "), depsFixRule)
		tweak.Since = fixToday()
		tweak.Undo = st.Back
		st.Tweak = tweak.Name + " " + fixTweak(d.Device, *tweak)
	}
}

// tweakName is a tweak's name from a package's or container's.
func tweakName(what string) string {
	name := "deps-fix-" + strings.Trim(regexp.MustCompile(`[^A-Za-z0-9._-]+`).ReplaceAllString(what, "-"), "-")
	if len(name) > 64 {
		name = name[:64]
	}
	return name
}

// jsCheck prints, after the install, the version of each finding's
// package in the trees of the packages installed again.
func jsCheck(st *FixStep) string {
	var b strings.Builder
	b.WriteString(fixLookFuncs)
	for _, p := range st.pkgs {
		fmt.Fprintf(&b, "npmlook %s %s %s %s\n", st.Kind, shellQuote(st.path), shellQuote(p.Name), shellQuote(p.Version))
	}
	return b.String()
}

func applyJS(this string, d *FixDevice, st *FixStep) *Tweak {
	install := func(specs []string, extra string) error {
		var args []string
		for _, t := range specs {
			args = append(args, shellQuote(t))
		}
		verb := "install -g"
		if st.Kind == "pnpm-global" {
			verb = "add -g"
		}
		env := ""
		if st.Kind == "pnpm-global" {
			// Over SSH no shell profile set it: pnpm's home is two levels
			// above its global folder (~/.local/share/pnpm/global/5).
			env = fmt.Sprintf(": \"${PNPM_HOME:=%s}\"; export PNPM_HOME; PATH=\"$PNPM_HOME:$PATH\"\n", shellQuote(filepath.Dir(filepath.Dir(st.path))))
		}
		script := fmt.Sprintf("PATH=%s:\"$PATH\"; export PATH\n%sout=$(%s %s %s%s 2>&1) || { printf '%%s\\n' \"$out\" | tail -n 5; exit 1; }\n", shellQuote(filepath.Dir(st.tool)), env, shellQuote(st.tool), verb, strings.Join(args, " "), extra)
		out, err := fixRun(d.m, this, script, 15*time.Minute)
		if err != nil {
			return fmt.Errorf("%v %s", err, lastLine(strings.TrimSpace(out)))
		}
		return nil
	}
	still := func() bool {
		out, err := fixRun(d.m, this, jsCheck(st), 2*time.Minute)
		return err != nil || len(parseLook(out)["npmtop"]) > 0
	}
	if err := install(st.specs, ""); err != nil {
		st.Outcome, st.Detail = "failed", err.Error()
		return nil
	}
	st.Outcome, st.Detail = "done", "installed again: "+strings.Join(st.tops, ", ")
	if still() && st.Kind == "npm-global" {
		if err := install(st.specs, " --min-release-age=0"); err != nil {
			st.Outcome, st.Detail = "failed", err.Error()
			return nil
		}
		st.Detail += "; the release-age setting held the fix back, so it was installed once more with --min-release-age=0"
		// No release of that major has the fix either (npm 10.9.11 of
		// 2026-11-18 still brought ip-address 10.1.0): a young release
		// that fixes nothing is not kept, the versions before go back.
		if still() {
			var back []string
			for _, t := range st.tops {
				back = append(back, t+"@"+st.topsWas[t])
			}
			// Under the release-age setting first: with it off, the
			// versions before come back with every dependency at its
			// newest, days-old releases that fix nothing; off only when
			// they are themselves younger than the setting allows.
			err := install(back, "")
			if err != nil {
				err = install(back, " --min-release-age=0")
			}
			if err != nil {
				st.Outcome, st.Detail = "failed", "no release of the same major version has the fix, and putting back "+strings.Join(back, " ")+" failed: "+err.Error()
				return nil
			}
			st.Outcome, st.Detail = "skipped", "no release of the same major version has the fix, so "+strings.Join(back, " ")+" was put back (it is still there); a later major only on a person's yes: lmice deps fix -d "+d.Device+" --advisory "+st.pkgs[0].Advisory+" --major -y"
			return nil
		}
	}
	return &Tweak{Name: tweakName(strings.Join(st.tops, "-")), What: fmt.Sprintf("%s installed again in %s for %s (lmice deps fix); before: %s", strings.Join(st.tops, ", "), st.path, pkgsTo(st.pkgs), mapList(st.topsWas)), Paths: []string{st.path}}
}

func mapList(m map[string]string) string {
	var out []string
	for k, v := range m {
		out = append(out, k+" "+v)
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

// pipRetire copies (or moves) a user package's folders, by its RECORD's
// first path parts, into the retired folder, and says it.
const pipRetire = `site=$1 dist=$2 to=$3 how=$4
[ -f "$site/$dist/RECORD" ] || { echo "error=no RECORD in $site/$dist"; exit 0; }
# A folder of that name already (a second fix the same day): one with a
# suffix, never into it.
base=$to; n=1
while [ -e "$to" ]; do to="$base-$n"; n=$((n+1)); done
mkdir -p "$to" || { echo "error=cannot make $to"; exit 0; }
parts=$(cut -d, -f1 "$site/$dist/RECORD" | cut -d/ -f1 | sort -u)
for part in $parts; do
  case "$part" in .*|*..*) continue ;; esac
  [ -e "$site/$part" ] || continue
  if [ "$how" = move ]; then
    mv "$site/$part" "$to/" || { echo "error=could not move $part"; exit 0; }
  else
    cp -a "$site/$part" "$to/" || { echo "error=could not copy $part"; exit 0; }
  fi
done
echo "kept=$to"
`

func pipRetired(p fixPkg) string {
	return fmt.Sprintf("\"$HOME\"/.local/share/linuxmice/retired/%s-pip-%s", fixToday(), pypiName(p.Name))
}

func applyPip(this string, d *FixDevice, st *FixStep) *Tweak {
	p := st.pkgs[0]
	script := ""
	if st.dist != "" {
		script = "set -- " + shellQuote(st.path) + " " + shellQuote(st.dist) + " " + pipRetired(p) + " copy\n" + pipRetire
	}
	script += fmt.Sprintf(`out=$(%[1]s -m pip install --user --disable-pip-version-check %[2]s 2>&1); rc=$?
if [ $rc -ne 0 ] && printf '%%s' "$out" | grep -q externally-managed-environment; then
  echo "note=pip refused this Python as the system's (PEP 668); the user site is the account's own, so it was installed with --break-system-packages"
  out=$(%[1]s -m pip install --user --break-system-packages --disable-pip-version-check %[2]s 2>&1); rc=$?
fi
[ $rc -eq 0 ] || { echo "error=$(printf '%%s' "$out" | tail -n 1)"; exit 0; }
echo "installed=1"
`, shellQuote(st.py), shellQuote(p.Name+"=="+p.Fixed))
	out, err := fixRun(d.m, this, script, 15*time.Minute)
	facts := parseLook(out)
	switch {
	case err != nil:
		st.Outcome, st.Detail = "failed", err.Error()
		return nil
	case len(facts["error"]) > 0:
		st.Outcome, st.Detail = "failed", strings.Join(facts["error"][0], "|")
		return nil
	case len(facts["installed"]) == 0:
		st.Outcome, st.Detail = "failed", "pip did not say it installed it: "+lastLine(strings.TrimSpace(out))
		return nil
	}
	st.Outcome, st.Detail = "done", fmt.Sprintf("%s %s installed for %s", p.Name, p.Fixed, st.py)
	if len(facts["kept"]) > 0 {
		st.Detail += "; the old folders kept in " + facts["kept"][0][0]
		st.Back = fmt.Sprintf("%s -m pip install --user %s==%s (its folders kept in %s)", st.py, p.Name, p.Version, facts["kept"][0][0])
	}
	if len(facts["note"]) > 0 {
		st.Detail += "; " + facts["note"][0][0]
	}
	return &Tweak{Name: tweakName("pip-" + pypiName(p.Name)), What: fmt.Sprintf("%s %s in %s, installed with %s (lmice deps fix); before: %s", p.Name, p.Fixed, st.path, st.py, p.Version), Paths: []string{st.path}}
}

// pipAsideCheck imports every other package of the site with the one to
// move blocked; it prints bad=NAME for each that fails.
const pipAsideCheck = `import importlib.metadata as md, re, subprocess, sys
site, pkg = sys.argv[1], sys.argv[2]
norm = lambda n: re.sub(r"[-_.]+", "_", n).lower()
def tops(d):
    t = (d.read_text("top_level.txt") or "").split()
    if t:
        return t
    out = []
    for f in d.files or []:
        part = str(f).split("/")[0]
        if part.endswith(".dist-info") or part.startswith(".") or part == "__pycache__" or part.endswith(".pth"):
            continue
        part = part[:-3] if part.endswith(".py") else part
        if part and part not in out and part.isidentifier():
            out.append(part)
    return out
blocked, others = [], []
for d in md.distributions(path=[site]):
    (blocked if norm(d.metadata["Name"] or "") == norm(pkg) else others).append(d)
blocked = [t for d in blocked for t in tops(d)]
print("blocked=" + ",".join(blocked))
for d in others:
    for t in tops(d):
        code = "import sys\n" + "".join("sys.modules[%r] = None\n" % b for b in blocked) + "import " + t
        try:
            failed = subprocess.run([sys.executable, "-c", code], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120).returncode != 0
        except Exception:
            failed = True
        if failed:
            print("bad=" + (d.metadata["Name"] or t) + "|" + t)
`

func applyAside(this string, d *FixDevice, st *FixStep) *Tweak {
	p := st.pkgs[0]
	if st.dist == "" {
		st.Outcome, st.Detail = "failed", "no .dist-info of "+p.Name+" in "+st.path
		return nil
	}
	check := fmt.Sprintf("%s - %s %s <<'LMICE_PY'\n%sLMICE_PY\n", shellQuote(st.py), shellQuote(st.path), shellQuote(p.Name), pipAsideCheck)
	out, err := fixRun(d.m, this, check, 10*time.Minute)
	facts := parseLook(out)
	if err != nil || len(facts["blocked"]) == 0 {
		st.Outcome, st.Detail = "failed", fmt.Sprintf("the import check did not run: %v %s", err, lastLine(strings.TrimSpace(out)))
		return nil
	}
	if bad := facts["bad"]; len(bad) > 0 {
		var names []string
		for _, b := range bad {
			names = append(names, b[0])
		}
		st.Outcome, st.Detail = "skipped", fmt.Sprintf("not moved: %s import %s, so it stays (it is still there)", strings.Join(names, ", "), p.Name)
		return nil
	}
	out, err = fixRun(d.m, this, "set -- "+shellQuote(st.path)+" "+shellQuote(st.dist)+" "+pipRetired(p)+" move\n"+pipRetire, 2*time.Minute)
	facts = parseLook(out)
	if err != nil || len(facts["error"]) > 0 || len(facts["kept"]) == 0 {
		st.Outcome, st.Detail = "failed", fmt.Sprintf("the move did not finish: %v %s", err, strings.TrimSpace(out))
		return nil
	}
	st.Outcome, st.Detail = "done", fmt.Sprintf("%s %s moved out of %s to %s; every other package there imports without it", p.Name, p.Version, st.path, facts["kept"][0][0])
	st.Back = fmt.Sprintf("cp -a %s/* %s/", facts["kept"][0][0], st.path)
	return &Tweak{Name: tweakName("pip-" + pypiName(p.Name) + "-aside"), What: fmt.Sprintf("%s %s moved out of %s (lmice deps fix --move-aside): no fixed release runs on its Python (%s)", p.Name, p.Version, st.path, st.py), Paths: []string{st.path}}
}

// candidateRead creates a container of the image without starting it,
// reads it with deps' own probe, and removes it again. running is the
// container it would replace (empty: none): the programs that one runs
// are looked for in the candidate as well, the way deps reads a running
// container, since a candidate's entrypoint often names only a supervisor
// or a script whose children are the programs.
func candidateRead(this string, m Machine, image, running string) (DepsDevice, error) {
	script := fmt.Sprintf(`img=%s like=%s
cid=$(docker create --pull never "$img" 2>/dev/null </dev/null) || cid=$(docker create --pull never --entrypoint /lmice-never-runs "$img" 2>/dev/null </dev/null) || { echo "error=docker create failed"; exit 0; }
DEPS_CANDIDATES="$cid|lmice-candidate|$img|$like"; LMICE_DATA=local; DEPS_RUNTIMES=docker; export DEPS_CANDIDATES LMICE_DATA DEPS_RUNTIMES
(
%s
)
docker rm -f "$cid" >/dev/null 2>&1 </dev/null
`, shellQuote(image), shellQuote(running), depsProbe)
	out, err := fixRun(m, this, script, 5*time.Minute)
	if err != nil {
		return DepsDevice{}, err
	}
	if f := parseLook(out)["error"]; len(f) > 0 {
		return DepsDevice{}, errors.New(f[0][0])
	}
	return parseDeps(m.ID, out), nil
}

// candidateCheck is what a read candidate image does to a step's
// findings: the ones it fixes, the ones it leaves open, the packages it has
// at a lower version than the running image (regressions), and the
// versions read.
type candidateCheck struct {
	fixed, open, regressed []string
	versions               string
	unread                 bool
}

// takeable: it fixes every finding, or, when the running image was read
// and nothing in the candidate is older than there, at least one (the rest
// wait for a build that has them, and stay findings).
func (k candidateCheck) takeable(runningRead bool) bool {
	if k.unread || len(k.fixed) == 0 {
		return false
	}
	return len(k.open) == 0 || runningRead && len(k.regressed) == 0
}

// why says, for the tried list, what kept a candidate from being taken.
func (k candidateCheck) why() string {
	s := k.versions
	if len(k.regressed) > 0 {
		s += "; older than the running image: " + strings.Join(k.regressed, ", ")
	}
	return s
}

// candidateFixes reads, per finding's package in the read candidate,
// whether it is at its fixed version or later (or gone), and, against the
// running image's read (nil when it could not be read), every package the
// candidate has at a lower version.
func candidateFixes(d DepsDevice, running *DepsDevice, pkgs []fixPkg) candidateCheck {
	var k candidateCheck
	if len(d.Containers) == 0 || d.Status != "ok" {
		k.unread, k.versions = true, "it could not be read"
		return k
	}
	family := func(eco string) string { f, _, _ := strings.Cut(eco, ":"); return f }
	var seen []string
	for _, p := range pkgs {
		cmp := versionCompare(p.Eco)
		read, found, good := false, false, true
		for _, s := range d.Sources {
			if s.Container == "" || family(s.Ecosystem) != family(p.Eco) {
				continue
			}
			read = true
			for _, have := range s.pkgs {
				if packageKey(p.Eco, have[0]) != packageKey(p.Eco, p.Name) {
					continue
				}
				found = true
				seen = append(seen, have[0]+" "+have[1])
				if cmp(have[1], p.Fixed) < 0 {
					good = false
				}
			}
		}
		switch {
		case !read:
			// Nothing of its kind could be read in it: not known, not taken.
			good = false
			seen = append(seen, p.Name+": nothing of "+family(p.Eco)+" read in it")
		case !found:
			seen = append(seen, p.Name+": not in it")
		}
		if good {
			k.fixed = append(k.fixed, p.label())
		} else {
			k.open = append(k.open, p.label())
		}
	}
	k.versions = strings.Join(seen, ", ")
	if running != nil {
		k.regressed = olderIn(*running, d)
	}
	return k
}

// olderIn lists the packages a candidate image's read has at a lower
// version than the running image's, each by the lowest version read of it
// (a Go module in several binaries counts by its oldest copy).
func olderIn(running, cand DepsDevice) []string {
	lowest := func(d DepsDevice) map[string][2]string {
		m := map[string][2]string{}
		for _, s := range d.Sources {
			if s.Container == "" {
				continue
			}
			cmp := versionCompare(s.Ecosystem)
			family, _, _ := strings.Cut(s.Ecosystem, ":")
			for _, have := range s.pkgs {
				key := family + "|" + packageKey(s.Ecosystem, have[0])
				if was, ok := m[key]; !ok || cmp(have[1], was[1]) < 0 {
					m[key] = [2]string{s.Ecosystem, have[1]}
				}
			}
		}
		return m
	}
	run, now := lowest(running), lowest(cand)
	var out []string
	for key, c := range now {
		r, ok := run[key]
		if ok && versionCompare(c[0])(c[1], r[1]) < 0 {
			_, name, _ := strings.Cut(key, "|")
			out = append(out, fmt.Sprintf("%s %s (runs %s)", name, c[1], r[1]))
		}
	}
	sort.Strings(out)
	return out
}

func applyContainer(this string, d *FixDevice, st *FixStep) *Tweak {
	c := st.ctr
	var chosen, chosenID, verified string
	var tried, open []string
	// The running image, read once: a candidate that fixes only some
	// findings is taken when nothing in it is older than there.
	var running *DepsDevice
	if r, err := candidateRead(this, d.m, c.ImageID, c.Name); err == nil && r.Status == "ok" && len(r.Containers) > 0 {
		running = &r
	}
	for _, tag := range c.same {
		script := fmt.Sprintf(`ref=%s
before=$(docker images -q --no-trunc 2>/dev/null </dev/null)
docker pull -q "$ref" >/dev/null 2>&1 </dev/null || { echo "error=docker pull $ref failed"; exit 0; }
id=$(docker image inspect -f '{{.Id}}' "$ref" 2>/dev/null </dev/null)
case "$before" in *"$id"*) echo "existed=yes" ;; *) echo "existed=no" ;; esac
echo "id=$id"
echo "digests=$(docker image inspect -f '{{join .RepoDigests " "}}' "$ref" 2>/dev/null </dev/null)"
`, shellQuote(c.ref.Name+":"+tag))
		out, err := fixRun(d.m, this, script, 20*time.Minute)
		facts := parseLook(out)
		if err != nil || len(facts["error"]) > 0 || len(facts["id"]) == 0 {
			tried = append(tried, tag+": not pulled")
			continue
		}
		id := facts["id"][0][0]
		if id == c.ImageID {
			tried = append(tried, tag+": the running image itself")
			continue
		}
		digest := ""
		if f := facts["digests"]; len(f) > 0 {
			for _, dg := range strings.Fields(f[0][0]) {
				if name, at, ok := strings.Cut(dg, "@"); ok && (name == c.ref.Name || strings.HasSuffix(name, "/"+c.ref.Name) || strings.TrimPrefix(name, "docker.io/") == c.ref.Name) {
					digest = at
				}
			}
		}
		read, err := candidateRead(this, d.m, id, c.Name)
		k := candidateCheck{unread: true}
		if err == nil {
			k = candidateFixes(read, running, st.pkgs)
		} else {
			k.versions = err.Error()
		}
		if k.takeable(running != nil) && digest != "" {
			chosen, chosenID, verified, open = c.ref.Name+":"+tag+"@"+digest, id, k.versions, k.open
			break
		}
		tried = append(tried, tag+": "+k.why())
		if f := facts["existed"]; len(f) > 0 && f[0][0] == "no" {
			fixRun(d.m, this, "docker rmi "+shellQuote(id)+" >/dev/null 2>&1 </dev/null", time.Minute)
		}
	}
	if chosen == "" {
		if layer := containerLayerable(st.pkgs); layer != "" && len(c.Digests) > 0 {
			chosen, chosenID, verified = buildLayer(this, d, st, layer, &tried)
		}
	}
	if chosen == "" {
		st.Outcome, st.Detail = "failed", "no candidate fixes a finding without a package older than the running image's: "+strings.Join(tried, "; ")
		if st.Major != "" {
			st.Detail += fmt.Sprintf("; a later major version exists (%s), taken only on a person's yes: lmice deps fix -d %s --advisory %s --major -y", st.Major, d.Device, st.pkgs[0].Advisory)
		}
		return nil
	}
	if len(open) > 0 {
		// Taken for what it fixes; the rest stay findings until a build
		// has them.
		verified += "; still open, in no build yet: " + strings.Join(open, ", ")
		st.open = open
	}
	file := firstOf(strings.Split(c.Files, ","))
	if st.Action == "verify" {
		st.Outcome = "verified"
		st.Detail = fmt.Sprintf("%s read inside: %s", chosen, verified)
		st.Command = fmt.Sprintf("pin %s to %s where it is declared and recreate the container", c.Config, chosen)
		switch {
		case file != "" && c.via != nil && c.viaVerb != "":
			st.Command = fmt.Sprintf("in %s: image %s, then %s %s (never plain docker compose: %s brings the settings the file names)", file, chosen, askLine(*c.via, c.viaVerb), c.viaService, cmp.Or(c.via.Name, c.via.File))
		case file != "" && c.via != nil:
			st.Command = fmt.Sprintf("in %s: image %s, then start it again through %s (never plain docker compose: it brings the settings the file names)", file, chosen, cmp.Or(c.via.Name, c.via.File))
		case file != "" && c.Service != "":
			st.Command = fmt.Sprintf("in %s: image %s, then docker compose --project-directory %s -f %s up -d %s", file, chosen, c.Dir, file, c.Service)
			if len(c.unset) > 0 {
				st.Command += fmt.Sprintf(" with %s given the values its owner starts it with (docker compose has none for them here)", strings.Join(c.unset, ", "))
			}
		}
		if !strings.HasPrefix(chosen, "lmice-fix/") {
			// Pulled, not switched to: removed; the step pulls it again.
			fixRun(d.m, this, "docker rmi "+shellQuote(chosenID)+" >/dev/null 2>&1 </dev/null", time.Minute)
		}
		return nil
	}
	// How it is started: through the integration that runs it (its own
	// verb, which brings the settings the compose file names), else docker
	// compose for lmice's own component.
	starter := fmt.Sprintf("start() { docker compose --project-directory %s -f %s up -d %s </dev/null; }\n", shellQuote(c.Dir), shellQuote(file), shellQuote(c.Service))
	words := fmt.Sprintf("docker compose --project-directory %s -f %s up -d %s", c.Dir, file, c.Service)
	if c.via != nil {
		starter = integrationRun(*c.via, c.viaVerb, c.viaService) + "start() { bridge; }\n"
		words = askLine(*c.via, c.viaVerb) + " " + c.viaService
	}
	tries := int(fixHealthWait / (2 * time.Second))
	if tries < 1 {
		tries = 1
	}
	script := fmt.Sprintf(`f=%s old=%s new=%s name=%s url=%s want=%s was=%s words=%s tries=%d
%s%s
grep -qF "image: $old" "$f" || { echo "error=$f does not pin image: $old"; exit 0; }
bak="$f.bak-%s"; n=1; while [ -e "$bak" ]; do bak="$f.bak-%s-$n"; n=$((n+1)); done
cp -p "$f" "$bak" || { echo "error=could not keep $f"; exit 0; }
echo "bak=$bak"
awk -v old="image: $old" -v new="image: $new" '{ i = index($0, old); if (i) $0 = substr($0, 1, i - 1) new substr($0, i + length(old)); print }' "$bak" >"$f.new" && cat "$f.new" >"$f" && rm -f "$f.new"
o=$(start 2>&1); c=$?
if [ "$c" = 0 ] && health "$want"; then echo "switched=1"; exit 0; fi
if [ "$c" = 0 ]; then why="it did not run the new image within $((tries * 2)) seconds: $state"
else why="$words exited $c: $(printf '%%s\n' "$o" | tail -n 1 | tr -d '|' | cut -c 1-200)"; fi
cat "$bak" >"$f"
o=$(start 2>&1); c=$?
if [ "$c" = 0 ] && health "$was"; then back="started again with $words, it runs $old again"
elif [ "$c" = 0 ]; then back="started again with $words, but it does not run $old ($state): start it with $words"
else back="$words exited $c starting it again ($(printf '%%s\n' "$o" | tail -n 1 | tr -d '|' | cut -c 1-200)): start it with $words"; fi
echo "error=$why; so $f was put back from $bak and $back"
`, shellQuote(file), shellQuote(c.Config), shellQuote(chosen), shellQuote(c.Name), shellQuote(c.health), shellQuote(chosenID), shellQuote(c.ImageID), shellQuote(words), tries,
		starter, fixHealthScript, fixToday(), fixToday())
	out, err := fixRun(d.m, this, script, fixHealthWait*2+10*time.Minute)
	facts := parseLook(out)
	if f := facts["bak"]; len(f) > 0 {
		st.Back = fmt.Sprintf("copy %s back to %s, then %s", f[0][0], file, words)
	}
	if err != nil || len(facts["error"]) > 0 || len(facts["switched"]) == 0 {
		detail := fmt.Sprint(err)
		if f := facts["error"]; len(f) > 0 {
			detail = strings.Join(f[0], "|")
		}
		st.Outcome, st.Detail = "failed", detail
		return nil
	}
	st.Outcome, st.Detail = "done", fmt.Sprintf("switched to %s (read inside: %s), started with %s and running it; the old image stays on the machine", chosen, verified, words)
	where := fmt.Sprintf("lmice's adapters/%s/compose.yaml", c.component)
	if c.via != nil {
		where = cmp.Or(c.via.Name, c.via.File) + "'s own declaration of " + c.viaService
	}
	return &Tweak{Name: tweakName(c.Name + "-image"), What: fmt.Sprintf("container %s on %s, pinned in %s (lmice deps fix) and started with %s; before: %s; the same pin belongs in %s", c.Name, chosen, file, words, c.Config, where), Paths: []string{file}}
}

// fixHealthScript is health WANT: whether the container $name runs the
// image WANT (an image id) within $tries tries two seconds apart, healthy
// where its image has a health check, and $url answers when set; $state
// says what it saw last.
const fixHealthScript = `health() {
  state="no container $name"; i=0
  while [ "$i" -lt "$tries" ]; do
    i=$((i + 1)); sleep 2
    s=$(docker inspect -f '{{.Image}}|{{.State.Running}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$name" 2>/dev/null </dev/null) || { state="no container $name"; continue; }
    img=${s%%|*}; rest=${s#*|}; run=${rest%%|*}; hl=${rest#*|}
    state="running $run${hl:+, $hl}"
    [ "$run" = true ] || continue
    [ "$img" = "$1" ] || { state="$state, on image $img"; continue; }
    [ -z "$hl" ] || [ "$hl" = healthy ] || continue
    if [ -n "$url" ]; then
      { curl -fsS -m 5 -o /dev/null "$url" 2>/dev/null || wget -q -T 5 -O /dev/null "$url" 2>/dev/null; } || { state="$state, $url does not answer"; continue; }
    fi
    return 0
  done
  return 1
}
`

// buildLayer builds lmice's own one-package layer on the running image,
// kept with its Dockerfile in ~/.local/share/linuxmice/deps-fix/NAME, and
// reads it.
func buildLayer(this string, d *FixDevice, st *FixStep, layer string, tried *[]string) (string, string, string) {
	c := st.ctr
	base := ""
	for _, dg := range c.Digests {
		if _, at, ok := strings.Cut(dg, "@"); ok {
			base = c.ref.Name + "@" + at
		}
	}
	if base == "" {
		*tried = append(*tried, "a layer: the running image has no registry digest to build on")
		return "", "", ""
	}
	tag := "lmice-fix/" + strings.ToLower(regexp.MustCompile(`[^A-Za-z0-9._-]+`).ReplaceAllString(c.Name, "-")) + ":" + fixToday()
	user := ""
	if c.User != "" {
		user = "USER " + c.User + "\n"
	}
	dockerfile := fmt.Sprintf("# lmice deps fix: %s on %s, its findings: %s\nFROM %s\nUSER root\nRUN %s\n%s", tag, base, strings.Join(st.Findings, "; "), base, layer, user)
	script := fmt.Sprintf(`dir="$HOME/.local/share/linuxmice/deps-fix/"%s
mkdir -p "$dir" || { echo "error=cannot make $dir"; exit 0; }
[ -f "$dir/Dockerfile" ] && { b="$dir/Dockerfile.bak-%s"; n=1; while [ -e "$b" ]; do b="$dir/Dockerfile.bak-%s-$n"; n=$((n+1)); done; cp -p "$dir/Dockerfile" "$b"; }
printf '%%s' %s >"$dir/Dockerfile"
docker build -q -t %s "$dir" >/dev/null 2>"$dir/build.log" </dev/null || { echo "error=docker build failed: $(tail -n 1 "$dir/build.log")"; exit 0; }
echo "id=$(docker image inspect -f '{{.Id}}' %s 2>/dev/null </dev/null)"
echo "dir=$dir"
`, shellQuote(strings.TrimPrefix(strings.Split(tag, ":")[0], "lmice-fix/")), fixToday(), fixToday(), shellQuote(dockerfile), shellQuote(tag), shellQuote(tag))
	out, err := fixRun(d.m, this, script, 20*time.Minute)
	facts := parseLook(out)
	if err != nil || len(facts["error"]) > 0 || len(facts["id"]) == 0 {
		*tried = append(*tried, fmt.Sprintf("a layer: %v %s", err, strings.TrimSpace(out)))
		return "", "", ""
	}
	id := facts["id"][0][0]
	read, err := candidateRead(this, d.m, id, c.Name)
	if err != nil {
		*tried = append(*tried, "a layer: "+err.Error())
		return "", "", ""
	}
	k := candidateFixes(read, nil, st.pkgs)
	good, versions := k.takeable(false), k.versions
	if !good {
		*tried = append(*tried, "a layer: "+versions+" (its distribution has not published the fixed build)")
		fixRun(d.m, this, "docker rmi "+shellQuote(tag)+" >/dev/null 2>&1 </dev/null", time.Minute)
		return "", "", ""
	}
	return tag, id, versions + " (a layer of lmice's own, its Dockerfile in " + facts["dir"][0][0] + ")"
}

// fixResults says, per finding and place, what the machine holds now.
func fixResults(d *FixDevice, now DepsReport, readErr error) []FixResult {
	var after *DepsDevice
	for i := range now.Devices {
		if now.Devices[i].Device == d.Device {
			after = &now.Devices[i]
		}
	}
	var out []FixResult
	for _, st := range d.Steps {
		for _, p := range st.pkgs {
			place := cmp.Or(p.where, st.Place)
			r := FixResult{Finding: p.label(), Place: place}
			switch {
			case st.Action != "apply" && st.Action != "verify":
				r.Outcome, r.Detail = "not fixable here", cmp.Or(st.Why, "its fix is a person's command")
				if st.Command != "" {
					r.Detail += ": " + st.Command
				}
			case slices.Contains(st.open, p.label()):
				r.Outcome, r.Detail = "still there", "no build of its image has the fix yet; it stays a finding"
			case st.Outcome == "verified":
				r.Outcome, r.Detail = "not fixable here", "the switch is its owner's: "+st.Command
			case st.Outcome == "skipped":
				r.Outcome, r.Detail = "still there", st.Detail
			case st.Outcome != "done" && st.Outcome != "failed":
				r.Outcome, r.Detail = "still there", "not changed"
			case readErr != nil || after == nil || after.Status != "ok":
				r.Outcome, r.Detail = "still there", "the machine's packages could not be read again, so the fix is not confirmed"
				if readErr != nil {
					r.Detail += ": " + readErr.Error()
				}
			default:
				r.Outcome = "fixed"
				for _, f := range after.Findings {
					// A runtime: its install still raised there (a pin
					// still runs it).
					if p.Advisory == "" && f.Rule == "runtime" && f.Package == p.Name && f.Severity != "info" && slices.Contains(f.Where, place) {
						r.Outcome, r.Detail = "still there", strings.TrimPrefix(f.Title, d.Device+": ")
					}
					if f.Rule != "vulnerability" || f.Ecosystem != p.Eco || packageKey(p.Eco, f.Package) != packageKey(p.Eco, p.Name) || f.Container != p.Container || !aboutAdvisory(f, p.Advisory) {
						continue
					}
					// A runtime's old install is kept beside the new one:
					// there it is information, not still there.
					kept := strings.HasPrefix(place, "runtime: ") && f.Severity == "info"
					if p.Container != "" || slices.Contains(f.Where, place) && !kept {
						r.Outcome, r.Detail = "still there", fmt.Sprintf("%s %s is read there", f.Package, f.Version)
					}
				}
				// A runtime the account's PATH ran from the old install:
				// fixed only once what it runs is read as the new one.
				if st.rt != nil && st.rt.runs != "" && r.Outcome == "fixed" {
					switch runs := runtimeRunning(*after, st.rt.tool, st.rt.runs); {
					case runs == "":
						r.Outcome, r.Detail = "still there", fmt.Sprintf("what the account's PATH runs as %s (%s) could not be read again, so the fix is not confirmed", st.rt.tool, st.rt.runs)
					case runs != st.rt.to:
						r.Outcome, r.Detail = "still there", fmt.Sprintf("the account's PATH still runs %s %s (%s)", st.rt.tool, runs, st.rt.runs)
					}
				}
				if st.Outcome == "failed" && r.Outcome == "still there" {
					r.Detail += " (" + st.Detail + ")"
				}
				switch {
				case st.FollowUp != "" && r.Outcome == "fixed":
					r.Outcome, r.Detail = "fixed, follow-up", st.FollowUp
				case st.FollowUp != "":
					r.Detail += "; " + st.FollowUp
				}
			}
			out = append(out, r)
		}
	}
	return out
}

func textFix(r *FixReport) string {
	var b strings.Builder
	n := 0
	for _, d := range r.Devices {
		for _, st := range d.Steps {
			n += len(st.Findings)
		}
	}
	if r.Applied {
		fmt.Fprintf(&b, "lmice deps fix: applied (%s).\n", r.Rule)
	} else {
		fmt.Fprintf(&b, "lmice deps fix: the plan for %d finding(s); -y applies what says apply or verify (%s).\n", n, r.Rule)
	}
	for _, d := range r.Devices {
		fmt.Fprintf(&b, "\n%s", d.Device)
		if d.Status != "ok" {
			fmt.Fprintf(&b, ": not read (%s: %s)\n", d.Status, d.Detail)
			continue
		}
		if len(d.Steps) == 0 {
			b.WriteString(": nothing to fix\n")
			continue
		}
		b.WriteString("\n")
		for i, st := range d.Steps {
			fmt.Fprintf(&b, "  %d. [%s] %s\n", i+1, st.Action, st.What)
			for _, f := range st.Findings {
				fmt.Fprintf(&b, "     finding: %s\n", f)
			}
			for _, f := range st.Files {
				fmt.Fprintf(&b, "     file: %s %s, for %s\n       from %s\n       checked: SHA-512 %s and its signature (%s)\n", f.Name, f.Version, strings.Join(f.Runtimes, ", "), f.URL, f.SHA512, f.Check)
			}
			if st.Command != "" {
				fmt.Fprintf(&b, "     command: %s\n", st.Command)
			}
			if st.Why != "" {
				fmt.Fprintf(&b, "     why: %s\n", st.Why)
			}
			if st.Back != "" {
				fmt.Fprintf(&b, "     back: %s\n", st.Back)
			}
			textProcesses(&b, st.Processes)
			if st.Outcome != "" {
				fmt.Fprintf(&b, "     %s: %s\n", st.Outcome, st.Detail)
			}
			if st.FollowUp != "" {
				fmt.Fprintf(&b, "     follow-up: %s\n", st.FollowUp)
			}
			if st.Tweak != "" {
				fmt.Fprintf(&b, "     tweak: %s\n", st.Tweak)
			}
		}
		if len(d.Results) > 0 {
			b.WriteString("  read again:\n")
			for _, res := range d.Results {
				fmt.Fprintf(&b, "    %s in %s: %s", res.Finding, res.Place, res.Outcome)
				if res.Detail != "" {
					fmt.Fprintf(&b, " (%s)", res.Detail)
				}
				b.WriteString("\n")
			}
		}
	}
	return b.String()
}
