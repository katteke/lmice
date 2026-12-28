// lmice apply: this machine made to match lmice.toml, as nixos-rebuild switch
// makes NixOS match its configuration (docs/research/2026-11-30-one-settings-
// file.md, step 4). It owns no change of its own: for each part lmice.toml
// holds, it asks the command that already applies that part on this machine
// for its plan (lmice setup apply for [setup], lmice agents setup for
// [skills]), shows them as one plan, and approved runs each of those
// commands with its own checks, as they run alone. Like them it only adds and
// changes, never removing what lmice.toml never named. A part read where it
// is used (the vault's settings, the modules, Attention's) has nothing on
// the machine to make match; a part no command applies here yet is named so.
//
// Each approved run that changed something is a generation:
// ~/.local/state/linuxmice/generations/N.toml (the lmice.toml it applied,
// byte for byte) and N.json (when, the file's SHA-256, what each part
// changed, the exit). --list lists them; --rollback [N] puts generation N's
// lmice.toml back (the current one kept as .bak-DATE) and applies it, saying
// what applying an older file cannot undo.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/config"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
)

const (
	applySchema       = "linuxmice.apply.v1"
	applyListSchema   = "linuxmice.apply.generations.v1"
	generationSchema  = "linuxmice.apply.generation.v1"
	applyUsage        = "lmice apply [-n | -y] [-o json]: this machine made to match lmice.toml; lmice apply --list; lmice apply --rollback [N] [-n | -y]"
	applyDriftFix     = "lmice apply -n shows what differs; lmice apply -y makes this machine match lmice.toml"
	applyStatusChange = "change"
)

// ApplyStep is one part of lmice.toml and what applying it does here.
type ApplyStep struct {
	Part string `json:"part"`
	// Command is the command that applies it, "" when none does here.
	Command string `json:"command,omitempty"`
	// Status: ok (this machine matches it), change (Changes would be made),
	// read (read where it is used: nothing on the machine to make match),
	// not-applied (no command applies it here yet: Why), error (its plan
	// could not be read: Why); after the run also applied or failed.
	Status  string   `json:"status"`
	Changes []string `json:"changes,omitempty"`
	Why     string   `json:"why,omitempty"`
	// Output is what the command said while it ran.
	Output string `json:"output,omitempty"`
}

// ApplyRollback is what --rollback puts back.
type ApplyRollback struct {
	To int `json:"to"`
	// Differs are the parts generation To's lmice.toml has otherwise than
	// the current one.
	Differs []string `json:"differs"`
	// Stays is what the generations after To changed, which applying its
	// older file does not undo (apply never removes).
	Stays []string `json:"stays"`
	// Kept is where the lmice.toml it replaced was kept.
	Kept string `json:"kept,omitempty"`
}

// ApplyReport is lmice apply's plan and, approved, what it did.
type ApplyReport struct {
	Schema string      `json:"schema_version"`
	Device string      `json:"device"`
	File   string      `json:"file"`
	Exists bool        `json:"exists"`
	SHA256 string      `json:"sha256,omitempty"`
	Steps  []ApplyStep `json:"steps"`
	// Outside are the parts read from their own file, not lmice.toml: not
	// applied (lmice config import -y moves them in).
	Outside    []string       `json:"outside,omitempty"`
	Executed   bool           `json:"executed"`
	Generation int            `json:"generation,omitempty"`
	Rollback   *ApplyRollback `json:"rollback,omitempty"`
	Detail     string         `json:"detail"`
}

// Generation is N.json beside N.toml.
type Generation struct {
	Schema     string      `json:"schema_version"`
	N          int         `json:"generation"`
	Time       string      `json:"time"`
	Device     string      `json:"device"`
	SHA256     string      `json:"sha256"`
	RollbackOf int         `json:"rollback_of,omitempty"`
	Parts      []ApplyStep `json:"parts"`
	Exit       int         `json:"exit"`
}

// applier is a command that applies one part of lmice.toml on this machine:
// its plan (what it would change, nothing when this machine matches) and
// its run, approved.
type applier struct {
	command string
	plan    func() ([]string, error)
	run     func(out io.Writer) error
}

// applyAppliers are the commands that apply a part here, by part (a
// variable: tests give stand-ins). lmice.exe's own today; on Linux and a Mac
// these parts are applied by commands that do not read lmice.toml yet
// (applyNotApplied says which).
var applyAppliers = func() map[string]applier {
	if !platform.NativeWindows {
		return nil
	}
	return map[string]applier{"setup": setupApplier, "skills": agentsApplier}
}

// applyRead are the parts lmice's commands read where they use them, each
// time: lmice.toml's value is in effect once it is written, so nothing on
// the machine is there to make match.
var applyRead = []string{"attention", "data", "fleet", "github", "guide", "hardware", "integrations", "malware", "modules", "page", "private", "reach", "tools", "vault"}

// applyNotApplied says why a part has no applier here.
func applyNotApplied(part string) string {
	switch {
	case part == "setup" && !platform.NativeWindows:
		return "not applied yet here: lmice setup apply adds it, from setup.toml rather than lmice.toml"
	case part == "skills" && !platform.NativeWindows:
		return "not applied yet here: the skills integration links them (lmice skills install --all)"
	case part == "device":
		return "not applied yet: no command applies a device's entry from lmice.toml; on Linux the Rust part's lmice fleet apply -d DEVICE applies the fleet file's entry"
	}
	return "not applied yet: lmice apply has no command for this part; its own command applies it as before"
}

var setupApplier = applier{
	command: "lmice setup apply",
	plan: func() ([]string, error) {
		var buf bytes.Buffer
		if err := setupLook(cli.Options{JSON: true}, &buf); err != nil {
			return nil, err
		}
		var gap SetupGap
		if err := json.Unmarshal(buf.Bytes(), &gap); err != nil {
			return nil, err
		}
		var changes []string
		for _, r := range gap.Repos {
			changes = append(changes, "clone checkout "+r)
		}
		for _, f := range gap.Files {
			changes = append(changes, "put back file ~/"+f)
		}
		for _, p := range gap.Packages {
			changes = append(changes, "install program "+p+" (winget)")
		}
		return changes, nil
	},
	run: func(out io.Writer) error { return setupApply(cli.Options{Yes: true}, out) },
}

var agentsApplier = applier{
	command: "lmice agents setup",
	plan: func() ([]string, error) {
		env, err := readAgentsEnv()
		if err != nil {
			return nil, err
		}
		p := agentsSetupPlan(env)
		if p.Git == "" {
			return nil, fmt.Errorf("Git for Windows is not on this PC: %s, then lmice apply again", gitInstallLine)
		}
		var changes []string
		for _, s := range p.Steps {
			if s.Status == "add" || s.Status == "change" {
				changes = append(changes, strings.TrimSpace(fmt.Sprintf("%s %s %s: %s", s.Status, s.Kind, s.Name, s.Path)))
			}
		}
		return changes, nil
	},
	run: func(out io.Writer) error {
		return runAgentsSetup(cli.Options{Yes: true, Rest: []string{"setup"}}, out)
	},
}

// cmdApply is `lmice apply` in the command table (main.go): its help and how it runs.
var cmdApply = Command{
	Name:    "apply",
	About:   "This machine made to match lmice.toml, as nixos-rebuild switch makes NixOS match its configuration: for each part lmice.toml holds, the command that already applies it here is asked for its plan ([setup]: lmice setup apply, [skills]: lmice agents setup, on lmice.exe), the plans shown as one, and approved each command runs with its own checks, adding and changing, never removing what lmice.toml does not name; a part read where it is used (the vault's, the modules, Attention's) has nothing to make match, and a part no command applies here yet is named so. Each approved run that changed something is a generation in ~/.local/state/linuxmice/generations (N.toml, the file it applied byte for byte; N.json, when, its SHA-256, what each part changed, the exit); --list lists them, --rollback [N] puts generation N's lmice.toml back (the current one kept as .bak-DATE; without N the one before the generation lmice.toml is now) and applies it, naming what an older file cannot undo (an installed program stays). Attention names a machine that differs from lmice.toml (docs/research/2026-11-30-one-settings-file.md, step 4)",
	Example: "lmice apply -n; lmice apply -y; lmice apply -o json; lmice apply --list; lmice apply --rollback -n; lmice apply --rollback 3 -y",
	Changes: true,
	Data:    dataSettings,
	words:   true,
	options: "Options: --list; --rollback [N]; -o json, -n, -y (on this machine; -d names only this machine, as no command it runs reaches another yet)\n",
	run:     runApply,
	Systems: []string{"windows", "mac"},
}

func runApply(opts cli.Options, out io.Writer) error {
	this := platform.DeviceName("")
	if opts.Fleet {
		return cli.UsageError("lmice apply makes the machine it runs on match lmice.toml: run it on each machine (no --fleet)")
	}
	for _, d := range opts.Devices {
		if d != this {
			return cli.UsageError(fmt.Sprintf("lmice apply -d %s: no command lmice apply runs reaches another device yet (lmice setup apply and lmice agents setup run on the PC itself); run lmice apply on %s", d, d))
		}
	}
	home := fleetfile.Home()
	switch {
	case len(opts.Rest) == 0:
		return applyRun(opts, out, home, this, nil)
	case len(opts.Rest) == 1 && opts.Rest[0] == "--list":
		return applyList(opts, out, home)
	case opts.Rest[0] == "--rollback" && len(opts.Rest) <= 2:
		n := 0
		if len(opts.Rest) == 2 {
			v, err := strconv.Atoi(opts.Rest[1])
			if err != nil || v < 1 {
				return cli.UsageError("lmice apply --rollback [N]: N is a generation's number (lmice apply --list)")
			}
			n = v
		}
		return applyRollback(opts, out, home, this, n)
	}
	return cli.UsageError(applyUsage)
}

// applyPlan reads lmice.toml through the loader and asks each part's
// applier for its plan. raw is lmice.toml as read, nil when there is none.
func applyPlan(home, this string) (ApplyReport, []byte, error) {
	r := ApplyReport{Schema: applySchema, Device: this, File: config.Path(home), Steps: []ApplyStep{}}
	raw, err := os.ReadFile(r.File)
	if errors.Is(err, os.ErrNotExist) {
		r.Detail = "no lmice.toml here, so nothing to apply: lmice config import -y writes one from the files that hold the settings today"
		return r, nil, nil
	}
	if err != nil {
		return r, nil, err
	}
	r.Exists, r.SHA256 = true, sha256Hex(string(raw))
	v, err := config.Load(home, fleetfile.Dir())
	if err != nil {
		return r, raw, err
	}
	appliers := applyAppliers()
	for _, p := range v.Parts {
		if p.Source != v.File {
			r.Outside = append(r.Outside, p.Name+" ("+p.Source+")")
			continue
		}
		s := ApplyStep{Part: p.Name}
		a, ok := appliers[p.Name]
		switch {
		case ok:
			s.Command = a.command
			changes, err := a.plan()
			switch {
			case err != nil:
				s.Status, s.Why = "error", err.Error()
			case len(changes) == 0:
				s.Status = "ok"
			default:
				s.Status, s.Changes = applyStatusChange, changes
			}
		case slices.Contains(applyRead, p.Name):
			s.Status, s.Why = "read", "read where it is used: nothing on the machine to make match"
		default:
			s.Status, s.Why = "not-applied", applyNotApplied(p.Name)
		}
		r.Steps = append(r.Steps, s)
	}
	return r, raw, nil
}

// applyCounts are the steps with changes and those whose plan failed.
func applyCounts(r ApplyReport) (todo []string, errs []string) {
	for _, s := range r.Steps {
		switch s.Status {
		case applyStatusChange:
			todo = append(todo, fmt.Sprintf("%s: %s (%s)", s.Part, strings.Join(s.Changes, ", "), s.Command))
		case "error", "failed":
			errs = append(errs, s.Part+": "+s.Why)
		}
	}
	return todo, errs
}

// applyRun is lmice apply: the plan, and approved, each command run and a
// generation written. rb is set for --rollback, whose file is back already.
func applyRun(opts cli.Options, out io.Writer, home, this string, rb *ApplyRollback) (err error) {
	r, raw, err := applyPlan(home, this)
	if err != nil {
		return err
	}
	r.Rollback = rb
	todo, errs := applyCounts(r)
	switch {
	case !r.Exists:
	case len(todo) == 0 && len(errs) == 0:
		r.Detail = this + " matches lmice.toml for every part lmice apply covers: nothing to apply"
	case len(todo) == 0:
		r.Detail = fmt.Sprintf("nothing to apply; %d part(s) could not be read", len(errs))
	default:
		r.Detail = fmt.Sprintf("%d part(s) to apply", len(todo))
	}
	var written int
	if rb != nil && r.Exists && len(todo) == 0 {
		// The file put back is the change: it is a generation of its own.
		exit := 0
		if len(errs) > 0 {
			exit = 1
		}
		written, err = writeGeneration(home, raw, r, rb.To, exit)
		if err != nil {
			return err
		}
		r.Generation = written
	}
	if len(todo) == 0 {
		if opts.JSON {
			if err := cli.WriteJSON(out, r); err != nil {
				return err
			}
		} else {
			io.WriteString(out, applyText(r))
		}
		if len(errs) > 0 {
			return cli.Answered{Err: fmt.Errorf("not all of lmice.toml could be planned: %s", strings.Join(errs, "; "))}
		}
		return nil
	}
	if !opts.JSON {
		io.WriteString(out, applyText(r))
	} else if !opts.Yes {
		if err := cli.WriteJSON(out, r); err != nil {
			return err
		}
	}
	question := fmt.Sprintf("Make %s match lmice.toml: %s? Each runs with its own checks, adding and changing, never removing what lmice.toml does not name", this, strings.Join(todo, "; "))
	if err := cli.Approve(opts, question); err != nil {
		if errors.Is(err, cli.ErrPlanned) && len(errs) > 0 {
			return cli.Answered{Err: fmt.Errorf("not all of lmice.toml could be planned: %s", strings.Join(errs, "; "))}
		}
		if opts.JSON && !errors.Is(err, cli.ErrPlanned) {
			return cli.Answered{Err: err}
		}
		return err
	}
	if why := heldNow(this); why != "" {
		r.Detail = "held: " + why + "; nothing changed"
		if opts.JSON {
			return cli.WriteJSON(out, r)
		}
		fmt.Fprintf(out, "held: %s; nothing changed.\n", why)
		return nil
	}
	defer func() { changes.RecordApproved("apply", question, err) }()
	r.Executed = true
	appliers := applyAppliers()
	failed := 0
	for i := range r.Steps {
		s := &r.Steps[i]
		if s.Status != applyStatusChange {
			continue
		}
		var buf bytes.Buffer
		runErr := appliers[s.Part].run(&buf)
		s.Output = strings.TrimSpace(buf.String())
		if runErr != nil && !errors.Is(runErr, cli.ErrPlanned) {
			s.Status, s.Why = "failed", runErr.Error()
			failed++
			continue
		}
		s.Status = "applied"
	}
	exit := 0
	if failed+len(errs) > 0 {
		exit = 1
	}
	rollbackOf := 0
	if rb != nil {
		rollbackOf = rb.To
	}
	if r.Generation, err = writeGeneration(home, raw, r, rollbackOf, exit); err != nil {
		return err
	}
	r.Detail = fmt.Sprintf("generation %d: %d part(s) applied, %d failed", r.Generation, len(todo)-failed, failed)
	if opts.JSON {
		if err := cli.WriteJSON(out, r); err != nil {
			return err
		}
	} else {
		io.WriteString(out, "\nDone:\n"+applyStepsText(r.Steps, true)+r.Detail+"\n")
	}
	if exit != 0 {
		_, errs = applyCounts(r)
		return cli.Answered{Err: fmt.Errorf("not all applied: %s", strings.Join(errs, "; "))}
	}
	return nil
}

// applyText is the plan as text.
func applyText(r ApplyReport) string {
	var b strings.Builder
	if !r.Exists {
		fmt.Fprintf(&b, "lmice apply on %s: %s (%s)\n", r.Device, r.Detail, r.File)
		return b.String()
	}
	fmt.Fprintf(&b, "lmice apply on %s: %s (sha256 %s)\n", r.Device, r.File, r.SHA256[:12])
	if rb := r.Rollback; rb != nil {
		fmt.Fprintf(&b, "  rollback to generation %d (parts that differ: %s)\n", rb.To, listOrNone(rb.Differs))
	}
	b.WriteString(applyStepsText(r.Steps, false))
	if len(r.Outside) > 0 {
		fmt.Fprintf(&b, "  not in lmice.toml, so not applied: %s (lmice config import -y moves them in)\n", strings.Join(r.Outside, ", "))
	}
	if r.Generation > 0 {
		fmt.Fprintf(&b, "  generation %d written\n", r.Generation)
	}
	b.WriteString(r.Detail + "\n")
	return b.String()
}

func applyStepsText(steps []ApplyStep, done bool) string {
	var b strings.Builder
	for _, s := range steps {
		if done && s.Status != "applied" && s.Status != "failed" {
			continue
		}
		if s.Command == "" {
			// No command applies it: its why on the line itself.
			fmt.Fprintf(&b, "  %-12s %-12s %s\n", s.Part, s.Status, s.Why)
			continue
		}
		fmt.Fprintf(&b, "  %-12s %-12s %s\n", s.Part, s.Status, s.Command)
		for _, c := range s.Changes {
			fmt.Fprintf(&b, "      %s\n", c)
		}
		if s.Why != "" {
			fmt.Fprintf(&b, "      %s\n", s.Why)
		}
		if done && s.Output != "" {
			for _, line := range strings.Split(s.Output, "\n") {
				fmt.Fprintf(&b, "      | %s\n", line)
			}
		}
	}
	return b.String()
}

func listOrNone(list []string) string {
	if len(list) == 0 {
		return "none"
	}
	return strings.Join(list, ", ")
}

// generationsDir is where the generations are kept: lmice's state.
func generationsDir(home string) string {
	return filepath.Join(home, ".local", "state", "linuxmice", "generations")
}

// readGenerations are the generations kept, oldest first.
func readGenerations(home string) ([]Generation, error) {
	files, _ := filepath.Glob(filepath.Join(generationsDir(home), "*.json"))
	var gens []Generation
	for _, f := range files {
		if _, err := strconv.Atoi(strings.TrimSuffix(filepath.Base(f), ".json")); err != nil {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var g Generation
		if err := json.Unmarshal(raw, &g); err != nil {
			return nil, fmt.Errorf("%s: %v", f, err)
		}
		gens = append(gens, g)
	}
	sort.Slice(gens, func(i, j int) bool { return gens[i].N < gens[j].N })
	return gens, nil
}

// writeGeneration keeps raw as the next N.toml and its record as N.json
// (the record last: a generation is whole once its record is there).
func writeGeneration(home string, raw []byte, r ApplyReport, rollbackOf, exit int) (int, error) {
	gens, err := readGenerations(home)
	if err != nil {
		return 0, err
	}
	n := 1
	if len(gens) > 0 {
		n = gens[len(gens)-1].N + 1
	}
	dir := generationsDir(home)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, err
	}
	if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(n)+".toml"), raw, 0o600); err != nil {
		return 0, err
	}
	g := Generation{Schema: generationSchema, N: n, Time: time.Now().Format(time.RFC3339), Device: r.Device, SHA256: sha256Hex(string(raw)), RollbackOf: rollbackOf, Parts: []ApplyStep{}, Exit: exit}
	for _, s := range r.Steps {
		if s.Status == "applied" || s.Status == "failed" || s.Status == "error" {
			g.Parts = append(g.Parts, s)
		}
	}
	data, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return 0, err
	}
	if err := writeFileAtomic(filepath.Join(dir, strconv.Itoa(n)+".json"), append(data, '\n')); err != nil {
		return 0, err
	}
	return n, nil
}

// ApplyList is lmice apply --list.
type ApplyList struct {
	Schema string `json:"schema_version"`
	Dir    string `json:"dir"`
	// Current is the newest generation lmice.toml is now, 0 for none.
	Current     int          `json:"current"`
	Generations []Generation `json:"generations"`
}

// currentGeneration is the newest generation whose file is sha's.
func currentGeneration(gens []Generation, sha string) int {
	for i := len(gens) - 1; i >= 0; i-- {
		if sha != "" && gens[i].SHA256 == sha {
			return gens[i].N
		}
	}
	return 0
}

func applyList(opts cli.Options, out io.Writer, home string) error {
	gens, err := readGenerations(home)
	if err != nil {
		return err
	}
	l := ApplyList{Schema: applyListSchema, Dir: generationsDir(home), Generations: gens}
	if l.Generations == nil {
		l.Generations = []Generation{}
	}
	if raw, err := os.ReadFile(config.Path(home)); err == nil {
		l.Current = currentGeneration(gens, sha256Hex(string(raw)))
	}
	if opts.JSON {
		return cli.WriteJSON(out, l)
	}
	var b strings.Builder
	if len(gens) == 0 {
		fmt.Fprintf(&b, "No generations yet (%s): lmice apply -y writes one each time it changes something.\n", l.Dir)
		io.WriteString(out, b.String())
		return nil
	}
	fmt.Fprintf(&b, "Generations of lmice.toml (%s):\n", l.Dir)
	for _, g := range gens {
		var parts []string
		for _, p := range g.Parts {
			parts = append(parts, fmt.Sprintf("%s %s (%d)", p.Part, p.Status, len(p.Changes)))
		}
		what := strings.Join(parts, ", ")
		if g.RollbackOf > 0 {
			what = strings.TrimSuffix(fmt.Sprintf("rollback to %d; %s", g.RollbackOf, what), "; ")
		}
		mark := ""
		if g.N == l.Current {
			mark = "  <- lmice.toml now"
		}
		when := g.Time
		if t, err := time.Parse(time.RFC3339, g.Time); err == nil {
			when = t.Format("2006-01-02 15:04")
		}
		fmt.Fprintf(&b, "  %3d  %s  %s  exit %d  %s%s\n", g.N, when, g.SHA256[:min(12, len(g.SHA256))], g.Exit, what, mark)
	}
	if l.Current == 0 {
		b.WriteString("lmice.toml now is none of them (changed since, or never applied).\n")
	}
	b.WriteString("Back to one: lmice apply --rollback N -n\n")
	io.WriteString(out, b.String())
	return nil
}

// differingParts are the top-level tables of two lmice.toml texts that
// differ.
func differingParts(a, b []byte) []string {
	da, errA := toml.Parse(string(a))
	db, errB := toml.Parse(string(b))
	if errA != nil || errB != nil {
		return []string{"all (a file does not read as TOML)"}
	}
	var out []string
	for k := range da {
		if !reflect.DeepEqual(da[k], db[k]) {
			out = append(out, k)
		}
	}
	for k := range db {
		if _, ok := da[k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// applyRollback puts generation n's lmice.toml back and applies it (n 0:
// the generation before the one lmice.toml is now, else the newest).
func applyRollback(opts cli.Options, out io.Writer, home, this string, n int) (err error) {
	gens, err := readGenerations(home)
	if err != nil {
		return err
	}
	if len(gens) == 0 {
		return fmt.Errorf("no generations to go back to yet (%s): lmice apply -y writes one each time it changes something", generationsDir(home))
	}
	path := config.Path(home)
	current, readErr := os.ReadFile(path)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return readErr
	}
	at := -1
	if n > 0 {
		at = slices.IndexFunc(gens, func(g Generation) bool { return g.N == n })
		if at < 0 {
			return cli.UsageError(fmt.Sprintf("there is no generation %d: lmice apply --list lists them", n))
		}
	} else {
		at = len(gens) - 1
		if cur := currentGeneration(gens, sha256Hex(string(current))); readErr == nil && cur > 0 {
			i := slices.IndexFunc(gens, func(g Generation) bool { return g.N == cur })
			if i == 0 {
				return fmt.Errorf("lmice.toml is generation %d, the first: there is none before it", cur)
			}
			at = i - 1
		}
	}
	target := gens[at]
	raw, err := os.ReadFile(filepath.Join(generationsDir(home), strconv.Itoa(target.N)+".toml"))
	if err != nil {
		return fmt.Errorf("generation %d's file: %v", target.N, err)
	}
	if sha256Hex(string(raw)) != target.SHA256 {
		return fmt.Errorf("generation %d's file is not the one it applied (its SHA-256 differs from its record): not put back", target.N)
	}
	if readErr == nil && bytes.Equal(raw, current) {
		fmt.Fprintf(os.Stderr, "lmice.toml is generation %d's already: applying it as it is\n", target.N)
		return applyRun(opts, out, home, this, nil)
	}
	rb := &ApplyRollback{To: target.N, Differs: differingParts(current, raw), Stays: []string{}}
	for _, g := range gens[at+1:] {
		for _, p := range g.Parts {
			if p.Status != "applied" {
				continue
			}
			for _, c := range p.Changes {
				rb.Stays = append(rb.Stays, fmt.Sprintf("generation %d %s: %s", g.N, p.Part, c))
			}
		}
	}
	if readErr != nil {
		rb.Differs = []string{"all (there is no lmice.toml now)"}
	}
	stays := "nothing a later generation added"
	if len(rb.Stays) > 0 {
		stays = strings.Join(rb.Stays, "; ")
	}
	question := fmt.Sprintf("Put generation %d's lmice.toml back in %s (the current one kept as lmice.toml.bak-DATE; parts that differ: %s), then apply it with its own plan? Applying an older file removes nothing, so this stays: %s", target.N, path, listOrNone(rb.Differs), stays)
	if !opts.Yes {
		r := ApplyReport{Schema: applySchema, Device: this, File: path, Exists: readErr == nil, Steps: []ApplyStep{}, Rollback: rb,
			Detail: fmt.Sprintf("rollback to generation %d: its lmice.toml is put back, then planned and applied as lmice apply does", target.N)}
		if readErr == nil {
			r.SHA256 = sha256Hex(string(current))
		}
		if opts.JSON {
			if err := cli.WriteJSON(out, r); err != nil {
				return err
			}
		} else {
			fmt.Fprintf(out, "lmice apply --rollback on %s: generation %d (%s)\n  parts that differ: %s\n  stays (apply never removes): %s\n", this, target.N, target.Time, listOrNone(rb.Differs), stays)
		}
	}
	if err := cli.Approve(opts, question); err != nil {
		if opts.JSON && !errors.Is(err, cli.ErrPlanned) {
			return cli.Answered{Err: err}
		}
		return err
	}
	if why := heldNow(this); why != "" {
		fmt.Fprintf(out, "held: %s; nothing changed.\n", why)
		return nil
	}
	defer func() { changes.RecordApproved("apply.rollback", question, err) }()
	if rb.Kept, err = config.Replace(path, raw, time.Now()); err != nil {
		return err
	}
	return applyRun(opts, out, home, this, rb)
}
