// Projects: one honest list of every project in the lmice family.
//
// `lmice projects` reads the built-in catalog (`projects.toml`: status core,
// alive, parked or retired, what replaced it, how lmice uses it) and
// checks every fleet device and server for each project's binaries and
// services. A retired project still installed or running somewhere is a
// leftover; `lmice projects tidy` turns its services off and moves its
// binaries into `~/.local/share/linuxmice/retired/<id>/`, so nothing is
// deleted.
package main

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/config"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
)

const (
	projectsSchema     = "linuxmice.projects.v1"
	projectsTidySchema = "linuxmice.projects.tidy.v1"
	probeTimeout       = 30 * time.Second
	tidyTimeout        = 60 * time.Second
	// projectsBinDirs are searched in addition to PATH.
	projectsBinDirs = "$HOME/.local/bin $HOME/.cargo/bin $HOME/go/bin /usr/local/bin /usr/bin"
)

//go:embed projects.toml
var projectsCatalogTOML string

// cmdProjects is `lmice projects` in the command table (main.go).
var cmdProjects = Command{
	Name:    "projects",
	About:   "Every project in the lmice family: core, alive, parked or retired, and where it is installed",
	Details: "One honest list of every project in the lmice family (lmice and micedale built in, an owner's others from projects/projects.toml in the fleet folder or [projects] in lmice.toml): its status (core, alive, parked or retired), what replaced it, how lmice uses it, and on which fleet devices its binaries and services are found. Each project stays a standalone repository that works without lmice.\n\nA retired project still installed somewhere is a leftover. `lmice projects tidy` turns its services off and moves its binaries into ~/.local/share/linuxmice/retired/; nothing is deleted.",
	Example: "lmice projects; lmice projects tidy; lmice projects --device server1",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Subcommand: tidy (turn off retired projects found on devices and move their binaries aside; nothing is deleted). Options: -d/--device DEVICE (repeatable), --config FILE, -n/--dry-run, -y/--yes, -o json\n",
	run:     runProjects,
}

// Project is one entry of the built-in or owner's projects catalog.
type Project struct {
	ID         string   `json:"id" toml:"id"`
	Name       string   `json:"name" toml:"name"`
	Repo       string   `json:"repo" toml:"repo"`
	Status     string   `json:"status" toml:"status"`
	Summary    string   `json:"summary" toml:"summary"`
	Binaries   []string `json:"binaries" toml:"binaries"`
	Units      []string `json:"units" toml:"units"`
	ReplacedBy string   `json:"replaced_by" toml:"replaced_by"`
	LinuxMice  string   `json:"linuxmice" toml:"linuxmice"`
	Note       string   `json:"note" toml:"note"`
}

// ProjectsReport is `lmice projects -o json` (linuxmice.projects.v1).
type ProjectsReport struct {
	SchemaVersion string         `json:"schema_version"`
	Devices       []DeviceProbe  `json:"devices"`
	Projects      []ProjectState `json:"projects"`
	Leftovers     int            `json:"leftovers"`
}

// DeviceProbe records whether one device or server answered the probe.
type DeviceProbe struct {
	Device string `json:"device"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// ProjectState is one project with where it was found and any attention lines.
type ProjectState struct {
	Project
	Found     []ProjectFound `json:"found"`
	Attention []string       `json:"attention"`
}

// ProjectFound is one device's binaries and live units for a project.
type ProjectFound struct {
	Device   string      `json:"device"`
	Binaries []string    `json:"binaries"`
	Units    []FoundUnit `json:"units"`
}

// FoundUnit is a systemd unit that is active, failed or enabled.
type FoundUnit struct {
	Unit    string `json:"unit"`
	Active  string `json:"active"`
	Enabled string `json:"enabled"`
}

func (u FoundUnit) live() bool {
	return u.Active == "active" || u.Active == "failed" || u.Enabled == "enabled"
}

func (f ProjectFound) present() bool {
	if len(f.Binaries) > 0 {
		return true
	}
	for _, u := range f.Units {
		if u.live() {
			return true
		}
	}
	return false
}

// ProjectsTidyReport is `lmice projects tidy -o json` (linuxmice.projects.tidy.v1).
type ProjectsTidyReport struct {
	SchemaVersion string               `json:"schema_version"`
	Executed      bool                 `json:"executed"`
	Actions       []ProjectsTidyAction `json:"actions"`
}

// ProjectsTidyAction is the plan or outcome for one retired project on one device.
type ProjectsTidyAction struct {
	Device  string   `json:"device"`
	Project string   `json:"project"`
	Plan    []string `json:"plan"`
	Success *bool    `json:"success"`
	Detail  string   `json:"detail"`
}

// projectsOwn reads the owner's custom projects catalog (a variable for tests).
var projectsOwn = func() (path, text string, ok bool, err error) {
	home := fleetHome()
	own := filepath.Join(home, ".config", "linuxmice", "fleet", "projects", "projects.toml")
	if os.Getenv("LMICE_FLEET") != "" {
		own = filepath.Join(os.Getenv("LMICE_FLEET"), "projects", "projects.toml")
	}
	raw, from, err := config.ReadPart(home, "projects", own)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, os.ErrNotExist) {
		return "", "", false, nil
	}
	if err != nil {
		return from, "", false, err
	}
	return from, string(raw), true, nil
}

// projectsExec runs a probe or tidy script on one device or server (a variable for tests).
var projectsExec = func(configPath, device, script string, timeout time.Duration) (ok bool, output, status, detail string) {
	this, machines, err := loadMachinesFrom(configPath)
	var m Machine
	if err != nil {
		if device != platform.DeviceName("") {
			return false, "", "offline", err.Error()
		}
		this = device
		m = Machine{ID: device}
	} else if found, ferr := findMachine(machines, device); ferr != nil {
		if device != this {
			return false, "", "offline", ferr.Error()
		}
		m = Machine{ID: device}
	} else {
		m = found
	}
	if m.ID != this && m.Offline != "" {
		return false, "", "offline", m.Offline
	}
	if m.Refused != "" {
		return false, "", "offline", m.Refused
	}
	if m.ID != this && len(m.SSH) == 0 {
		return false, "", "offline", "lmice fleet list gives no SSH command"
	}
	r := runOn(m, this, []string{"sh", "-s"}, script, timeout)
	if r.TimedOut {
		return false, "", "offline", fmt.Sprintf("timed out after %s", timeout)
	}
	if r.Err != nil {
		msg := strings.TrimSpace(r.Stderr)
		if msg == "" {
			msg = strings.TrimSpace(r.Stdout)
		}
		if msg == "" {
			msg = r.Err.Error()
		}
		// A non-zero exit from a completed tidy script is still a run result, not offline.
		if r.Code > 0 {
			return false, r.Stdout, "ok", msg
		}
		return false, "", "offline", msg
	}
	return true, r.Stdout, "ok", ""
}

// projectsDevices returns all fleet device and server IDs when none are named.
var projectsDevices = func(configPath string) ([]string, error) {
	_, machines, err := loadMachinesFrom(configPath)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(machines))
	for _, m := range machines {
		ids = append(ids, m.ID)
	}
	return ids, nil
}

func loadProjectsCatalog() ([]Project, error) {
	path, text, ok, err := projectsOwn()
	if err != nil {
		if path != "" {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return nil, err
	}
	return withOwnProjects(projectsCatalogTOML, path, text, ok)
}

func parseProjectsTOML(text string) ([]Project, error) {
	doc, err := toml.Parse(text)
	if err != nil {
		return nil, err
	}
	var cat struct {
		Project []Project `toml:"project"`
	}
	if _, err := toml.Decode(doc, &cat); err != nil {
		return nil, err
	}
	for i := range cat.Project {
		if cat.Project[i].Binaries == nil {
			cat.Project[i].Binaries = []string{}
		}
		if cat.Project[i].Units == nil {
			cat.Project[i].Units = []string{}
		}
	}
	return cat.Project, nil
}

func withOwnProjects(builtIn, ownPath, ownText string, hasOwn bool) ([]Project, error) {
	projects, err := parseProjectsTOML(builtIn)
	if err != nil {
		return nil, fmt.Errorf("built-in projects catalog: %w", err)
	}
	if !hasOwn {
		return projects, nil
	}
	theirs, err := parseProjectsTOML(ownText)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ownPath, err)
	}
	for _, p := range theirs {
		if err := plainProject(p); err != nil {
			return nil, fmt.Errorf("%s: %w", ownPath, err)
		}
	}
	kept := make([]Project, 0, len(projects)+len(theirs))
	for _, p := range projects {
		replaced := false
		for _, own := range theirs {
			if own.ID == p.ID {
				replaced = true
				break
			}
		}
		if !replaced {
			kept = append(kept, p)
		}
	}
	kept = append(kept, theirs...)
	return kept, nil
}

func isPlainProjectName(value, extra string) bool {
	if value == "" || value[0] == '-' || value[0] == '.' {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
			b == '-' || b == '_' || b == '.' || strings.IndexByte(extra, b) >= 0
		if !ok {
			return false
		}
	}
	return true
}

func plainProject(p Project) error {
	if !isPlainProjectName(p.ID, "") {
		return fmt.Errorf("project %q: the id is not a plain name", p.ID)
	}
	for _, bin := range p.Binaries {
		if !isPlainProjectName(bin, "") {
			return fmt.Errorf("project %s: binary %q is not a plain name", p.ID, bin)
		}
	}
	for _, unit := range p.Units {
		var named string
		var ok bool
		if named, ok = strings.CutPrefix(unit, "user:"); !ok {
			named, ok = strings.CutPrefix(unit, "system:")
		}
		if !ok || !isPlainProjectName(named, "@") {
			return fmt.Errorf("project %s: unit %q is not user:NAME or system:NAME", p.ID, unit)
		}
	}
	return nil
}

func collectProjects(configPath string, devices []string) (ProjectsReport, error) {
	catalog, err := loadProjectsCatalog()
	if err != nil {
		return ProjectsReport{}, err
	}
	if len(devices) == 0 {
		devices, err = projectsDevices(configPath)
		if err != nil {
			return ProjectsReport{}, err
		}
	}
	script := projectsProbeScript(catalog)
	type probeResult struct {
		device string
		ok     bool
		output string
		status string
		detail string
	}
	probes := make([]probeResult, len(devices))
	var wg sync.WaitGroup
	for i, device := range devices {
		wg.Add(1)
		go func(idx int, dev string) {
			defer wg.Done()
			ok, output, status, detail := projectsExec(configPath, dev, script, probeTimeout)
			probes[idx] = probeResult{device: dev, ok: ok, output: output, status: status, detail: detail}
		}(i, device)
	}
	wg.Wait()

	report := ProjectsReport{
		SchemaVersion: projectsSchema,
		Devices:       make([]DeviceProbe, 0, len(probes)),
		Projects:      make([]ProjectState, 0, len(catalog)),
	}
	indexByID := make(map[string]int, len(catalog))
	for i, p := range catalog {
		if p.Binaries == nil {
			p.Binaries = []string{}
		}
		if p.Units == nil {
			p.Units = []string{}
		}
		report.Projects = append(report.Projects, ProjectState{
			Project:   p,
			Found:     []ProjectFound{},
			Attention: []string{},
		})
		indexByID[p.ID] = i
	}
	for _, probe := range probes {
		if probe.ok {
			report.Devices = append(report.Devices, DeviceProbe{Device: probe.device, Status: "ok", Detail: ""})
			for _, f := range parseProjectsProbe(probe.device, probe.output, report.Projects) {
				if idx, ok := indexByID[f.id]; ok {
					report.Projects[idx].Found = append(report.Projects[idx].Found, f.found)
				}
			}
		} else {
			st := probe.status
			if st == "" {
				st = "offline"
			}
			report.Devices = append(report.Devices, DeviceProbe{Device: probe.device, Status: st, Detail: probe.detail})
		}
	}
	for i := range report.Projects {
		judgeProject(&report.Projects[i])
		if report.Projects[i].Status == "retired" {
			for _, f := range report.Projects[i].Found {
				if f.present() {
					report.Leftovers++
					break
				}
			}
		}
	}
	return report, nil
}

func projectsProbeScript(catalog []Project) string {
	var b strings.Builder
	b.WriteString("export XDG_RUNTIME_DIR=\"${XDG_RUNTIME_DIR:-/run/user/$(id -u)}\"\n")
	b.WriteString("search=\"$PATH:" + strings.ReplaceAll(projectsBinDirs, " ", ":") + "\"\n")
	b.WriteString(`find_bin() { for dir in $search; do if [ -x "$dir/$2" ] && [ ! -d "$dir/$2" ]; then echo "bin $1 $dir/$2"; return; fi; done; }
unit() { command -v systemctl >/dev/null 2>&1 || return 0; if [ "$2" = user ]; then a=$(systemctl --user is-active "$3" 2>/dev/null); e=$(systemctl --user is-enabled "$3" 2>/dev/null); else a=$(systemctl is-active "$3" 2>/dev/null); e=$(systemctl is-enabled "$3" 2>/dev/null); fi; echo "unit $1 $2:$3 ${a:-unknown} ${e:-absent}"; }
IFS=:
set -f
`)
	for _, p := range catalog {
		for _, bin := range p.Binaries {
			fmt.Fprintf(&b, "find_bin %s %s\n", shellQuote(p.ID), shellQuote(bin))
		}
		for _, unit := range p.Units {
			scope, name, ok := strings.Cut(unit, ":")
			if !ok {
				scope, name = "user", unit
			}
			fmt.Fprintf(&b, "unit %s %s %s\n", shellQuote(p.ID), shellQuote(scope), shellQuote(name))
		}
	}
	b.WriteString("true\n")
	return b.String()
}

type parsedProjectFound struct {
	id    string
	found ProjectFound
}

func parseProjectsProbe(device, output string, projects []ProjectState) []parsedProjectFound {
	known := make(map[string]bool, len(projects))
	for _, p := range projects {
		known[p.ID] = true
	}
	var out []parsedProjectFound
	index := map[string]int{}
	for _, line := range strings.Split(output, "\n") {
		words := strings.Fields(line)
		if len(words) < 3 {
			continue
		}
		kind, id := words[0], words[1]
		if (kind != "bin" && kind != "unit") || !known[id] {
			continue
		}
		idx, ok := index[id]
		if !ok {
			idx = len(out)
			index[id] = idx
			out = append(out, parsedProjectFound{
				id: id,
				found: ProjectFound{
					Device:   device,
					Binaries: []string{},
					Units:    []FoundUnit{},
				},
			})
		}
		switch {
		case kind == "bin" && len(words) == 3:
			out[idx].found.Binaries = append(out[idx].found.Binaries, words[2])
		case kind == "unit" && len(words) == 5:
			u := FoundUnit{Unit: words[2], Active: words[3], Enabled: words[4]}
			if u.live() {
				out[idx].found.Units = append(out[idx].found.Units, u)
			}
		}
	}
	kept := make([]parsedProjectFound, 0, len(out))
	for _, item := range out {
		if item.found.present() {
			kept = append(kept, item)
		}
	}
	return kept
}

func judgeProject(state *ProjectState) {
	for _, f := range state.Found {
		var running []string
		for _, u := range f.Units {
			if u.Active == "active" {
				running = append(running, u.Unit)
			}
		}
		switch state.Status {
		case "retired":
			state.Attention = append(state.Attention, fmt.Sprintf(
				"retired but still on %s: %s; `lmice projects tidy` turns it off and moves it aside",
				f.Device, describeProjectFound(f),
			))
		case "parked":
			if len(running) > 0 {
				state.Attention = append(state.Attention, fmt.Sprintf(
					"parked but running on %s: %s", f.Device, strings.Join(running, ", "),
				))
			}
		}
	}
	if state.Status == "core" || state.Status == "alive" {
		for _, f := range state.Found {
			for _, u := range f.Units {
				if u.Active == "failed" {
					state.Attention = append(state.Attention, fmt.Sprintf("%s failed on %s", u.Unit, f.Device))
				}
			}
		}
	}
}

func describeProjectFound(f ProjectFound) string {
	parts := append([]string{}, f.Binaries...)
	for _, u := range f.Units {
		parts = append(parts, fmt.Sprintf("%s (%s, %s)", u.Unit, u.Active, u.Enabled))
	}
	return strings.Join(parts, ", ")
}

func tidyProjects(configPath string, devices []string, execute bool) (ProjectsTidyReport, error) {
	report, err := collectProjects(configPath, devices)
	if err != nil {
		return ProjectsTidyReport{}, err
	}
	actions := []ProjectsTidyAction{}
	for _, state := range report.Projects {
		if state.Status != "retired" {
			continue
		}
		for _, f := range state.Found {
			if !f.present() {
				continue
			}
			plan, script := projectTidyScript(state.ID, f)
			action := ProjectsTidyAction{
				Device:  f.Device,
				Project: state.ID,
				Plan:    plan,
			}
			if execute {
				ok, output, status, detail := projectsExec(configPath, f.Device, script, tidyTimeout)
				success := ok
				action.Success = &success
				if status == "ok" {
					action.Detail = strings.TrimSpace(output)
				} else {
					action.Detail = detail
				}
			}
			actions = append(actions, action)
		}
	}
	return ProjectsTidyReport{
		SchemaVersion: projectsTidySchema,
		Executed:      execute,
		Actions:       actions,
	}, nil
}

func projectTidyScript(id string, f ProjectFound) (plan []string, script string) {
	var b strings.Builder
	b.WriteString("set -u\n")
	b.WriteString("export XDG_RUNTIME_DIR=\"${XDG_RUNTIME_DIR:-/run/user/$(id -u)}\"\n")
	fmt.Fprintf(&b, "aside=\"$HOME/.local/share/linuxmice/retired/\"%s\n", shellQuote(id))
	b.WriteString("status=0\n")
	for _, u := range f.Units {
		scope, name, ok := strings.Cut(u.Unit, ":")
		if !ok {
			scope, name = "user", u.Unit
		}
		plan = append(plan, "turn off "+u.Unit)
		systemctl := "systemctl --user"
		if scope == "system" {
			systemctl = "sudo -n systemctl"
		}
		fmt.Fprintf(&b, "%s disable --now %s >/dev/null 2>&1 && echo \"turned off %s\" || { echo \"could not turn off %s\"; status=1; }\n",
			systemctl, shellQuote(name), u.Unit, u.Unit)
	}
	for _, bin := range f.Binaries {
		plan = append(plan, fmt.Sprintf("move %s to ~/.local/share/linuxmice/retired/%s/", bin, id))
		quoted := shellQuote(bin)
		fmt.Fprintf(&b, "case %s in \"$HOME\"/*) mkdir -p \"$aside\" && mv -f %s \"$aside/\" && echo \"moved %s\" || { echo \"could not move %s\"; status=1; } ;; *) echo \"left %s (outside your home; remove it with the system package manager)\" ;; esac\n",
			quoted, quoted, bin, bin, bin)
	}
	b.WriteString("exit $status\n")
	return plan, b.String()
}

func textProjects(report ProjectsReport) string {
	var lines []string
	for _, status := range []string{"core", "alive", "parked", "retired"} {
		var group []ProjectState
		for _, p := range report.Projects {
			if p.Status == status {
				group = append(group, p)
			}
		}
		if len(group) == 0 {
			continue
		}
		lines = append(lines, strings.ToUpper(status)+":")
		for _, p := range group {
			devices := make([]string, 0, len(p.Found))
			for _, f := range p.Found {
				devices = append(devices, f.Device)
			}
			suffix := ""
			if len(devices) > 0 {
				suffix = " [on " + strings.Join(devices, ", ") + "]"
			}
			lines = append(lines, fmt.Sprintf("  %-16s %s%s", p.ID, p.Summary, suffix))
			if p.ReplacedBy != "" {
				lines = append(lines, fmt.Sprintf("  %-16s replaced by %s", "", p.ReplacedBy))
			}
			for _, att := range p.Attention {
				lines = append(lines, fmt.Sprintf("  %-16s ! %s", "", att))
			}
		}
	}
	for _, d := range report.Devices {
		if d.Status != "ok" {
			lines = append(lines, fmt.Sprintf("not checked: %s (%s: %s)", d.Device, d.Status, d.Detail))
		}
	}
	if report.Leftovers > 0 {
		lines = append(lines, fmt.Sprintf("%d retired project(s) still installed; `lmice projects tidy` moves them aside", report.Leftovers))
	}
	return strings.Join(lines, "\n")
}

func textProjectsTidy(report ProjectsTidyReport) string {
	if len(report.Actions) == 0 {
		return "No retired project is installed anywhere; nothing to tidy."
	}
	var lines []string
	for _, a := range report.Actions {
		state := "would tidy"
		if a.Success != nil {
			if *a.Success {
				state = "tidied"
			} else {
				state = "FAILED to tidy"
			}
		}
		lines = append(lines, fmt.Sprintf("%s %s on %s:", state, a.Project, a.Device))
		if a.Success == nil {
			for _, step := range a.Plan {
				lines = append(lines, "  "+step)
			}
		} else if a.Detail != "" {
			for _, line := range strings.Split(a.Detail, "\n") {
				lines = append(lines, "  "+line)
			}
		}
	}
	return strings.Join(lines, "\n")
}

func emitProjects(opts cli.Options, out io.Writer, report ProjectsReport) error {
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err := fmt.Fprintln(out, textProjects(report))
	return err
}

func emitProjectsTidy(opts cli.Options, out io.Writer, report ProjectsTidyReport) error {
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err := fmt.Fprintln(out, textProjectsTidy(report))
	return err
}

func runProjects(opts cli.Options, out io.Writer) (retErr error) {
	tidy := false
	if len(opts.Rest) > 0 {
		if len(opts.Rest) == 1 && opts.Rest[0] == "tidy" {
			tidy = true
		} else {
			return cli.UsageError("lmice projects [tidy] [-d DEVICE]... [--config FILE] [-n|-y] [-o json]")
		}
	}
	if !tidy {
		report, err := collectProjects(opts.Config, opts.Devices)
		if err != nil {
			return err
		}
		return emitProjects(opts, out, report)
	}
	plan, err := tidyProjects(opts.Config, opts.Devices, false)
	if err != nil {
		return err
	}
	if len(plan.Actions) == 0 || !opts.Yes || opts.DryRun {
		if err := emitProjectsTidy(opts, out, plan); err != nil {
			return err
		}
	}
	if len(plan.Actions) == 0 {
		return nil
	}
	question := "Turn these off and move them aside?"
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("projects.tidy", question, retErr) }()
	done, err := tidyProjects(opts.Config, opts.Devices, true)
	if err != nil {
		return err
	}
	failed := slices.ContainsFunc(done.Actions, func(a ProjectsTidyAction) bool {
		return a.Success != nil && !*a.Success
	})
	if err := emitProjectsTidy(opts, out, done); err != nil {
		return err
	}
	if failed {
		return cli.Answered{Err: errors.New("some leftovers could not be tidied; see above")}
	}
	return nil
}
