package main

// A fleet's name, changed everywhere lmice keeps it (ADR 0144).
//
//	lmice fleet standalone --name NEW [--reached OLD] [-n|-y] [-o json]
//
// On a machine whose fleet file is there already, --name NEW renames this
// machine's own fleet: its [fleet] name (lmice.toml's too), and every place
// that names the fleet by its old name. --reached OLD says the fleet this
// machine reaches one way as OLD is that same fleet (its head renamed to NEW,
// or about to be): its record here takes NEW too, so the two are one fleet,
// this machine its member (fleetword.go: an own fleet and a reached one of the
// same name are one), its data kept here and its head never logging in to it.
//
// The command shape: fleet standalone --name already names this machine's own
// fleet, and a head's fleet is made by it (server setup --head runs fleet
// standalone --gui), so extending it gives one way to name a fleet, on a head
// and on a controller alike, rather than a second command for the same job.
//
// What carries the name:
//   - the fleet file's [fleet] name (lmice.toml's [fleet] with it; the fleet
//     folder commits it);
//   - a reached fleet's reach list (reach/OLD.toml becomes reach/NEW.toml, the
//     old kept as .bak-DATE; the first list, reach.toml or lmice.toml's
//     [reach], keeps its place), its key folder reach/OLD/ moved to reach/NEW/
//     (the pinned host keys are by device, HostKeyAlias, so they keep
//     working), and the head's pulled backups, ~/Backups/lmice-head-OLD moved
//     to lmice-head-NEW;
//   - lmice's own Task Scheduler tasks that name the fleet (--in OLD, or OLD as
//     the first word: the head backup pull, the link), each definition before
//     kept as a .bak-DATE file schtasks /Create /XML takes back;
//   - the agents' lmice MCP entries that name it (Claude Code's ~/.claude.json,
//     Claude Desktop's config), the file before kept as .bak-DATE;
//   - on a head (the whole lmice), its install site, rebuilt so its reach.txt
//     and reach lines name the fleet NEW.
//
// A fleet's colour, when its fleet file sets none, is made from its name, so
// it changes with it. Every step reads first, so a run again does only what is
// left, and nothing at all once done. The moves, tasks and MCP entries go
// first and the records that carry the name (the reach list, then the fleet
// file) last, so a run that stopped partway still reads the old name and the
// same command finishes it. A link that runs is started again at the end.
//
// Refused: a name another fleet this machine reaches already has, unless
// --reached says that fleet is this one; --reached OLD naming no fleet this
// machine reaches (once renamed, a run again finds it under NEW); a reach
// list, key folder or backup folder of NEW already there beside OLD's (two
// fleets would be NEW): each says which.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/config"
	"linuxmice/lmicego/internal/fileops"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/vault"
)

const fleetNameSchema = "linuxmice.fleet.name.v1"

// FleetNameReport is `lmice fleet standalone --name NEW` on a fleet that has
// a fleet file.
type FleetNameReport struct {
	Schema string `json:"schema_version"`
	// Name is the fleet's name now (or after the plan), Was its name before.
	Name string `json:"name"`
	Was  string `json:"was"`
	// Reached is the reached fleet's name before, when --reached named one.
	Reached string `json:"reached,omitempty"`
	// OneFleet: this machine's own fleet and a fleet it reaches are one.
	OneFleet bool     `json:"one_fleet"`
	Plan     []string `json:"plan"`
	Done     []string `json:"done"`
	Notes    []string `json:"notes"`
	Detail   string   `json:"detail"`
}

// nameStep is one change of a rename: what it does, said first, and doing it.
type nameStep struct {
	what string
	do   func() error
}

// fleetNameRun renames this machine's own fleet (its fleet file is there)
// to newName and, with --reached, the fleet it reaches as reachedOld.
func fleetNameRun(opts cli.Options, out io.Writer, s standalone, newName, reachedOld string) (err error) {
	file, err := fleetFileIn(s.folder)
	if err != nil {
		return err
	}
	raw, err := readFleetFile(file)
	if err != nil {
		return err
	}
	was := fleetNameIn(string(raw))
	if was == "" {
		was = platform.DeviceName("")
	}
	reached, err := allReachFleets()
	if err != nil {
		return err
	}
	var listed []reachFleet
	for _, f := range reached {
		if f.File != "" {
			listed = append(listed, f)
		}
	}
	named := func(word string) *reachFleet {
		for i := range listed {
			if strings.EqualFold(listed[i].selector(), word) {
				return &listed[i]
			}
		}
		return nil
	}
	var target *reachFleet
	if reachedOld != "" {
		target = named(reachedOld)
		if target == nil {
			target = named(newName)
		}
		if target == nil {
			return cli.UsageError(fmt.Sprintf("--reached %s: this machine reaches no fleet of that name (%s)", reachedOld, reachedNames(listed)))
		}
	}
	if joined := named(was); joined != nil && target == nil && was == newName {
		// One fleet already, under this name: nothing to say again.
		target = joined
	}
	if joined := named(was); joined != nil && was != newName && (target == nil || joined.File != target.File) {
		return cli.UsageError(fmt.Sprintf("--name %s: this machine's own fleet %s is one fleet with the fleet it reaches as %s (%s); renamed alone, it would be two: lmice fleet standalone --name %s --reached %s -y renames both", newName, was, joined.selector(), joined.File, newName, joined.selector()))
	}
	if other := named(newName); other != nil && (target == nil || other.File != target.File) {
		if target == nil {
			return cli.UsageError(fmt.Sprintf("--name %s: this machine reaches a fleet of that name already (%s). This machine's own fleet takes it only as one fleet with that one, its member (its data stays here; what needs a controller runs on %s): lmice fleet standalone --name %s --reached %s -y says so", newName, other.File, other.Devices[0].Name, newName, newName))
		}
		return cli.UsageError(fmt.Sprintf("--reached %s --name %s: this machine reaches a fleet called %s already (%s), so there would be two of that name; keep one of them (lmice fleet standalone --name %s --reached %s -y, if that one is this fleet)", reachedOld, newName, newName, other.File, newName, newName))
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	now := time.Now()
	r := FleetNameReport{Schema: fleetNameSchema, Name: newName, Was: was, Plan: []string{}, Done: []string{}, Notes: []string{}}
	// The order makes a run that stopped partway one a run again finishes:
	// the moves, tasks and MCP entries first, each planned only while it is
	// left to do; the records that carry the name (the reach list, then the
	// fleet file) last, so a run again still reads the old name from them
	// and finds what is left under it.
	var moves, records []nameStep
	olds := []string{}
	if was != newName {
		olds = append(olds, was)
	}
	if target != nil {
		r.Reached = target.selector()
		if target.selector() != newName {
			m, rec, err := reachedRenameSteps(home, *target, newName, now)
			if err != nil {
				return err
			}
			moves, records = m, rec
			if !slices.Contains(olds, target.selector()) {
				olds = append(olds, target.selector())
			}
		}
	}
	if was != newName {
		text := withFleetName(string(raw), newName)
		where := file + settingsAlso(home, "fleet")
		if only, _ := fleetPlaceOnly(file); only {
			// The fleet's tables are lmice.toml's alone (the fleet file was
			// moved aside): no file of that name is written.
			where = "[fleet] of " + config.Path(home)
		}
		records = append(records, nameStep{fmt.Sprintf("name this machine's own fleet %s in %s (was %s)", newName, where, was), func() error {
			if err := writeFleetFile(file, []byte(text), 0o644); err != nil {
				return err
			}
			commitTweaks(s.folder, file, "lmice fleet standalone --name "+newName+" (was "+was+")")
			return nil
		}})
	}
	steps := moves
	if len(olds) > 0 {
		carry, notes := nameCarrySteps(home, olds, newName, now, oneFleetAfter(target, newName))
		steps = append(steps, carry...)
		r.Notes = append(r.Notes, notes...)
		if note := vaultNameNote(was, newName); note != "" && was != newName {
			r.Notes = append(r.Notes, note)
		}
	}
	steps = append(steps, records...)
	if step, ok := fleetNameSiteStep(home, opts, newName, len(olds) > 0); ok {
		steps = append(steps, step)
	}
	if step, ok := linkRestartStep(olds, newName, len(steps) > 0); ok {
		steps = append(steps, step)
	}
	r.OneFleet = target != nil
	for _, st := range steps {
		r.Plan = append(r.Plan, st.what)
	}
	if len(steps) == 0 {
		r.Detail = fmt.Sprintf("this machine's own fleet is called %s already%s; nothing to change", newName, map[bool]string{true: ", one fleet with the fleet it reaches of that name", false: ""}[r.OneFleet])
		return fleetNameDone(opts, out, r)
	}
	question := "Rename the fleet " + newName + ": " + strings.Join(r.Plan, "; ") + "?"
	if err := cli.Approve(opts, question); err != nil {
		if errors.Is(err, cli.ErrPlanned) && opts.JSON {
			cli.PendingPlan = nil
			r.Detail = "planned, nothing changed (-y does it)"
			_ = fleetNameDone(opts, out, r)
		}
		return err
	}
	defer func() { changes.RecordApproved("fleet.name", question, err) }()
	for _, st := range steps {
		if err := st.do(); err != nil {
			for _, d := range r.Done {
				fmt.Fprintln(os.Stderr, "done before it stopped: "+d)
			}
			return fmt.Errorf("%s: %w (the same command, run again once that is fixed, does what is left)", st.what, err)
		}
		r.Done = append(r.Done, st.what)
	}
	r.Detail = fmt.Sprintf("this machine's own fleet is called %s", newName)
	if r.OneFleet {
		r.Detail += fmt.Sprintf(", one fleet with the fleet it reaches through %s (this machine its member: its data stays here, and no command needs the fleet's name any more)", target.Devices[0].Name)
	}
	return fleetNameDone(opts, out, r)
}

// oneFleetAfter: the rename leaves this machine one fleet (its own and the
// reached one target names called newName, every other one counted as it
// is), so an MCP entry needs no fleet word (agentssetup.go mcpEntryArgs).
func oneFleetAfter(target *reachFleet, newName string) bool {
	fleets, err := machineFleets()
	if err != nil {
		return false
	}
	names := map[string]bool{}
	for _, f := range fleets {
		n := f.Name
		if f.own() || target != nil && f.Reach != nil && f.Reach.File == target.File {
			n = newName
		}
		names[strings.ToLower(n)] = true
	}
	return len(names) == 1
}

// reachedNames: "acme (reach.toml), work (reach/work.toml)", or "none".
func reachedNames(fleets []reachFleet) string {
	var names []string
	for _, f := range fleets {
		names = append(names, f.selector()+" ("+f.File+")")
	}
	if len(names) == 0 {
		return "it reaches none"
	}
	return "it reaches " + strings.Join(names, ", ")
}

func fleetNameDone(opts cli.Options, out io.Writer, r FleetNameReport) error {
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	for _, d := range r.Done {
		fmt.Fprintln(out, "  "+d)
	}
	fmt.Fprintln(out, r.Detail+".")
	for _, n := range r.Notes {
		fmt.Fprintln(out, n)
	}
	if len(r.Done) > 0 && !platform.NativeWindows && !platform.GoOnly() {
		fmt.Fprintf(out, "Each machine that reaches this fleet one way takes the new name with lmice fleet standalone --name %s --reached %s -y (with a fleet of its own), or its reach line again.\n", r.Name, r.Was)
	}
	return nil
}

// reachedRenameSteps carry a reached fleet's record here from its name to
// newName: the moves (its key folder and its pulled backups, each planned
// only while the old folder is there) and the record (its reach list),
// which the caller does after everything else, so a run that stopped
// partway still finds the fleet under its old name.
func reachedRenameSteps(home string, f reachFleet, newName string, now time.Time) (moves, record []nameStep, err error) {
	old := f.selector()
	firstList, _, _ := reachFiles(home)
	if sameFolder(f.File, firstList) || f.File == firstList {
		raw, err := settingsFile("reach", firstList)
		if err != nil {
			return nil, nil, err
		}
		text := withFleetKey(string(raw), "name", newName)
		_, statErr := os.Stat(firstList)
		record = append(record, nameStep{fmt.Sprintf("name the fleet this machine reaches as %s %s in its reach list %s%s (the list before kept as .bak-DATE)", old, newName, firstList, settingsAlso(home, "reach")), func() error {
			if statErr == nil {
				if err := reachSiteWrite(firstList, text); err != nil {
					return err
				}
			}
			return settingsFileWritten("reach", firstList, []byte(text))
		}})
	} else {
		newList, newKey, _ := reachFleetFiles(home, newName)
		if !strings.EqualFold(old, newName) && pathExists(newList) {
			return nil, nil, fmt.Errorf("%s is there already: two reach lists would name the fleet %s; keep one (move the one that is not this fleet's aside), then run this again", newList, newName)
		}
		raw, err := os.ReadFile(f.File)
		if err != nil {
			return nil, nil, err
		}
		text := withFleetKey(string(raw), "name", newName)
		from := f.File
		if strings.EqualFold(old, newName) {
			// Only its case: the same file, written in place.
			record = append(record, nameStep{fmt.Sprintf("name the fleet this machine reaches as %s %s in its reach list %s (the list before kept as .bak-DATE)", old, newName, from), func() error {
				return reachSiteWrite(from, text)
			}})
		} else {
			record = append(record, nameStep{fmt.Sprintf("name the fleet this machine reaches as %s %s: its reach list becomes %s (%s kept as .bak-DATE)", old, newName, newList, from), func() error {
				// The old list aside first, the new one after: a failure
				// puts the old one back, so there is never a list of each
				// name and a run again finds the fleet under its old name.
				bak, err := keepAside(from, now)
				if err != nil {
					return err
				}
				if err := writeFileAtomic(newList, []byte(text)); err != nil {
					if back := os.Rename(bak, from); back != nil {
						return fmt.Errorf("%v (and putting %s back: %v)", err, from, back)
					}
					return err
				}
				return nil
			}})
		}
		oldState, newState := filepath.Dir(f.Key), filepath.Dir(newKey)
		if fileops.IsDir(oldState) && !sameFolder(oldState, newState) {
			if pathExists(newState) && !strings.EqualFold(old, newName) {
				return nil, nil, fmt.Errorf("%s is there already beside %s: two key folders for the fleet %s; keep one, then run this again", newState, oldState, newName)
			}
			moves = append(moves, nameStep{fmt.Sprintf("move its key and pinned host keys %s to %s (pinned by device, so they keep working)", oldState, newState), func() error {
				return os.Rename(oldState, newState)
			}})
		}
	}
	oldBackups, newBackups := pulledDir(home, old), pulledDir(home, newName)
	if fileops.IsDir(oldBackups) && !sameFolder(oldBackups, newBackups) {
		if pathExists(newBackups) && !strings.EqualFold(old, newName) {
			return nil, nil, fmt.Errorf("both %s and %s are there: the head's copies would be in two folders; move the copies of one into the other, then run this again", oldBackups, newBackups)
		}
		moves = append(moves, nameStep{fmt.Sprintf("move its head's pulled backups %s to %s", oldBackups, newBackups), func() error {
			return os.Rename(oldBackups, newBackups)
		}})
	}
	return moves, record, nil
}

// nameCarrySteps carry the name to what runs lmice with a fleet's name in
// it: lmice's own tasks (Windows) that name it (the head backup pull, the
// link; a machine's own jobs, attention notify, setup save and tools update,
// run in its own fleet with no word and are left as they are unless one was
// given a word by hand) and the agents' MCP entries, plain "mcp" once
// oneFleet (the machine is left with one fleet). A task whose definition
// schtasks does not give whole is left as it is, with a note.
func nameCarrySteps(home string, olds []string, newName string, now time.Time, oneFleet bool) (steps []nameStep, notes []string) {
	for _, name := range fleetNamedTasks() {
		xml := taskDefinition(name)
		after, before, def, ok := taskArgsRenamed(xml, olds, newName)
		if !ok {
			continue
		}
		task := name
		if !taskTextWhole(xml) {
			notes = append(notes, fmt.Sprintf("The task %s runs lmice %s, but its definition has a letter schtasks' output may not carry whole (outside plain ASCII, or a ? it may stand for one), so lmice leaves it rather than register it mangled: change --in or the first word to %s in Task Scheduler, or register the task again with the command that made it.", task, before, newName))
			continue
		}
		bak := filepath.Join(home, ".local", "state", "linuxmice", "tasks", taskBase(name)+".xml.bak-"+now.Format("20060102-150405"))
		steps = append(steps, nameStep{fmt.Sprintf("the task %s runs lmice %s (was %s; its definition before kept as %s, which schtasks /Create /TN \"%s\" /XML FILE /F takes back)", task, after, before, bak, task), func() error {
			if err := os.MkdirAll(filepath.Dir(bak), 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(bak, taskFile(xml), 0o600); err != nil {
				return err
			}
			return taskAdd(task, def, false)
		}})
	}
	codePath, desktopPaths, codexPath := mcpAgentFiles(home)
	date := now.Format("2006-01-02")
	// An entry that names the new name already (this machine's own fleet
	// renamed first, the reached one now) loses its word too once the
	// machine is left with one fleet.
	mcpOlds := olds
	if oneFleet {
		mcpOlds = append(append([]string{}, olds...), newName)
	}
	type mcpFile struct{ name, path string }
	files := []mcpFile{{"Claude Code", codePath}}
	for _, path := range desktopPaths {
		files = append(files, mcpFile{"Claude Desktop", path})
	}
	for _, m := range files {
		raw, err := os.ReadFile(m.path)
		if err != nil {
			continue
		}
		_, before, after, ok := mcpArgsRenamed(raw, mcpOlds, newName, oneFleet)
		if !ok {
			continue
		}
		path := m.path
		steps = append(steps, nameStep{fmt.Sprintf("%s's lmice MCP entry (%s) runs lmice %s (was %s; the file before kept as .bak-%s)", m.name, path, after, before, date), func() error {
			return mcpFileRenamed(path, mcpOlds, newName, oneFleet, date)
		}})
	}
	if raw, err := os.ReadFile(codexPath); err == nil {
		if _, before, after, ok := codexMCPArgsRenamed(raw, mcpOlds, newName, oneFleet); ok {
			path := codexPath
			steps = append(steps, nameStep{fmt.Sprintf("Codex's lmice MCP entry (%s) runs lmice %s (was %s; the file before kept as .bak-%s)", path, after, before, date), func() error {
				return codexMCPFileRenamed(path, mcpOlds, newName, oneFleet, date)
			}})
		}
	}
	return steps, notes
}

// mcpFileRenamed renames the fleet word in an MCP settings file read as it
// is now (Claude Code writes ~/.claude.json all the time, so not the copy
// read for the plan), the file before kept as .bak-DATE, the new one put in
// its place whole (a file beside it, renamed over it). Nothing left to
// rename is no error.
func mcpFileRenamed(path string, olds []string, newName string, oneFleet bool, date string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	data, _, _, ok := mcpArgsRenamed(raw, olds, newName, oneFleet)
	if !ok {
		return nil
	}
	if _, err := copyAside(path, raw, date); err != nil {
		return err
	}
	return writeFileAtomic(path, data)
}

// codexMCPFileRenamed renames the fleet word in Codex's config.toml read as
// it is now, keeping .bak-DATE and writing atomically.
func codexMCPFileRenamed(path string, olds []string, newName string, oneFleet bool, date string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	data, _, _, ok := codexMCPArgsRenamed(raw, olds, newName, oneFleet)
	if !ok {
		return nil
	}
	if _, err := copyAside(path, raw, date); err != nil {
		return err
	}
	return writeFileAtomic(path, data)
}

// codexMCPArgsRenamed renames the fleet word in [mcp_servers.lmice]'s args
// array inside Codex's config.toml (single-line or multi-line), preserving all
// other lines and comments.
func codexMCPArgsRenamed(raw []byte, olds []string, newName string, plain bool) ([]byte, string, string, bool) {
	servers, _ := tomlTable(string(raw))["mcp_servers"].(map[string]any)
	entry, _ := servers["lmice"].(map[string]any)
	list, _ := entry["args"].([]any)
	if len(list) == 0 {
		return nil, "", "", false
	}
	words := make([]string, 0, len(list))
	for _, a := range list {
		s, isString := a.(string)
		if !isString {
			return nil, "", "", false
		}
		words = append(words, s)
	}
	renamed, changed := argsRenamed(words, olds, newName)
	if !changed {
		return nil, "", "", false
	}
	if plain {
		renamed = withoutFleetWord(renamed, newName)
	}
	text := string(raw)
	eol := "\n"
	if strings.Contains(text, "\r\n") {
		eol = "\r\n"
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	inLmice := false
	start, end := -1, -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(stripComment(line))
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			inLmice = trimmed == "[mcp_servers.lmice]"
			continue
		}
		if !inLmice {
			continue
		}
		key, rest, ok := strings.Cut(trimmed, "=")
		if !ok || strings.TrimSpace(key) != "args" {
			continue
		}
		val := strings.TrimSpace(rest)
		if !strings.HasPrefix(val, "[") {
			return nil, "", "", false
		}
		start = i
		for j := i; j < len(lines); j++ {
			part := strings.TrimSpace(stripComment(lines[j]))
			if j == i {
				_, part, _ = strings.Cut(part, "=")
				part = strings.TrimSpace(part)
			}
			if strings.Contains(part, "]") {
				end = j
				break
			}
		}
		break
	}
	if start < 0 || end < 0 {
		return nil, "", "", false
	}
	quoted := make([]string, len(renamed))
	for i, w := range renamed {
		b, err := json.Marshal(w)
		if err != nil {
			return nil, "", "", false
		}
		quoted[i] = string(b)
	}
	indent := lines[start][:len(lines[start])-len(strings.TrimLeft(lines[start], " \t"))]
	replacement := indent + "args = [" + strings.Join(quoted, ", ") + "]"
	outLines := append(append([]string{}, lines[:start]...), replacement)
	outLines = append(outLines, lines[end+1:]...)
	out := []byte(strings.Join(outLines, eol))
	if string(out) == text {
		return nil, "", "", false
	}
	return out, strings.Join(words, " "), strings.Join(renamed, " "), true
}

// linkRestartStep: when the link task names the fleet (by one of olds or by
// newName) and a link runs while the rename changes something (renaming),
// that link still holds the name and key it was started with (the task's
// own process ends once it has started it), so it is stopped and the task
// started again, after every record carries the new name. A link stopped
// and not started again (schtasks /Run failed) is marked beside its state,
// so a run again starts it, even with nothing else left to do.
func linkRestartStep(olds []string, newName string, renaming bool) (nameStep, bool) {
	mark := filepath.Join(fleetStateDir(), "link-restart-pending")
	if _, _, _, ok := taskArgsRenamed(taskDefinition(linkTaskName), append([]string{newName}, olds...), newName); !ok {
		return nameStep{}, false
	}
	if !pathExists(mark) && !(renaming && linkRuns()) {
		return nameStep{}, false
	}
	return nameStep{fmt.Sprintf("start the link again (the task %s), so the link that runs uses the name %s", linkTaskName, newName), func() error {
		if _, _, _, ok := taskArgsRenamed(taskDefinition(linkTaskName), []string{newName}, newName); !ok {
			return nil // the task was left as it was (a note says why)
		}
		if err := os.MkdirAll(filepath.Dir(mark), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(mark, []byte(newName+"\n"), 0o600); err != nil {
			return err
		}
		linkStopRunning()
		if err := taskStart(linkTaskName); err != nil {
			return err
		}
		return os.Remove(mark)
	}}, true
}

// linkRuns: a link runs on this PC (it reported in the last 3 minutes);
// linkStopRunning stops it. Variables: a test stops no process.
var (
	linkRuns        = linkRunsHere
	linkStopRunning = linkStop
)

// fleetNamedTasks are lmice's own tasks whose command line may name a fleet.
var fleetNamedTasks = func() []string {
	return []string{pullTaskName, linkTaskName, attentionTaskName, toolsUpdateTaskName, setupJob.Name}
}

// taskBase is a task's name without its folder.
func taskBase(name string) string {
	return name[strings.LastIndex(name, `\`)+1:]
}

// argsRenamed is a command line with each of olds as its fleet word (its
// first word, or after --in) made newName; ok when one was.
func argsRenamed(words, olds []string, newName string) ([]string, bool) {
	out := append([]string{}, words...)
	is := func(w string) bool {
		for _, o := range olds {
			if strings.EqualFold(w, o) {
				return true
			}
		}
		return false
	}
	changed := false
	for i, w := range out {
		switch {
		case i == 0 && is(w):
			out[i], changed = newName, true
		case w == "--in" && i+1 < len(out) && is(out[i+1]):
			out[i+1], changed = newName, true
		case strings.HasPrefix(w, "--in=") && is(w[len("--in="):]):
			out[i], changed = "--in="+newName, true
		}
	}
	return out, changed
}

// taskArgsRenamed is a task's definition with its <Arguments> renamed:
// the arguments after and before, the new definition, and whether any.
func taskArgsRenamed(xml string, olds []string, newName string) (after, before, def string, ok bool) {
	start := strings.Index(xml, "<Arguments>")
	end := strings.Index(xml, "</Arguments>")
	if start < 0 || end < start {
		return "", "", "", false
	}
	before = xml[start+len("<Arguments>") : end]
	words, changed := argsRenamed(strings.Fields(before), olds, newName)
	if !changed {
		return "", "", "", false
	}
	after = strings.Join(words, " ")
	return after, before, xml[:start+len("<Arguments>")] + after + xml[end:], true
}

// withoutFleetWord is a command line with the fleet word name taken out (its
// first word, or --in NAME).
func withoutFleetWord(words []string, name string) []string {
	var out []string
	for i := 0; i < len(words); i++ {
		switch w := words[i]; {
		case i == 0 && w == name, w == "--in="+name:
		case w == "--in" && i+1 < len(words) && words[i+1] == name:
			i++
		default:
			out = append(out, w)
		}
	}
	return out
}

// mcpArgsRenamed is an MCP settings file with lmice's entry's arguments
// renamed (every other key kept, as agents setup writes it); plain, on a
// machine left with one fleet, takes the fleet word out, as agents setup
// writes the entry there (mcpEntryArgs: plain "mcp").
func mcpArgsRenamed(raw []byte, olds []string, newName string, plain bool) (data []byte, before, after string, ok bool) {
	var top struct {
		Servers map[string]map[string]any `json:"mcpServers"`
	}
	if json.Unmarshal(raw, &top) != nil {
		return nil, "", "", false
	}
	entry, found := top.Servers["lmice"]
	if !found {
		return nil, "", "", false
	}
	list, _ := entry["args"].([]any)
	var words []string
	for _, a := range list {
		s, isString := a.(string)
		if !isString {
			return nil, "", "", false
		}
		words = append(words, s)
	}
	renamed, changed := argsRenamed(words, olds, newName)
	if !changed {
		return nil, "", "", false
	}
	if plain {
		renamed = withoutFleetWord(renamed, newName)
	}
	entry["args"] = renamed
	encoded, err := json.Marshal(entry)
	if err != nil {
		return nil, "", "", false
	}
	data, same, err := withMCPServer(raw, encoded)
	if err != nil || same {
		return nil, "", "", false
	}
	return data, strings.Join(words, " "), strings.Join(renamed, " "), true
}

// fleetNameSite rebuilds the install site (a variable: a test reaches no
// release registry).
var fleetNameSite = func(opts cli.Options) error {
	o := opts
	o.JSON = false
	return installerBuild(o, nil, io.Discard)
}

// fleetNameSiteStep: on the whole lmice (a head, a release host), the
// install site this machine serves, when its reach.txt names another fleet
// (one that names none, only while renaming). Planned after the fleet file,
// whose name the build reads, and on a run again that finds it left.
func fleetNameSiteStep(home string, opts cli.Options, newName string, renaming bool) (nameStep, bool) {
	if platform.NativeWindows || platform.GoOnly() {
		return nameStep{}, false
	}
	dir := defaultSiteDir(home)
	raw, err := os.ReadFile(filepath.Join(dir, "reach.txt"))
	if err != nil {
		return nameStep{}, false
	}
	if site := parseReachSite(string(raw), "").Fleet; site == newName || site == "" && !renaming {
		return nameStep{}, false
	}
	return nameStep{fmt.Sprintf("rebuild the install site %s, so its reach.txt and reach lines name the fleet %s (lmice tools installer build -y)", dir, newName), func() error {
		if err := fleetNameSite(opts); err != nil {
			return fmt.Errorf("the fleet is called %s now, but the install site still names the old one until lmice tools installer build -y runs: %w", newName, err)
		}
		return nil
	}}, true
}

// vaultNameNote: a vault named after the fleet keeps its name.
func vaultNameNote(was, newName string) string {
	c, err := vault.ReadConfig()
	if err != nil || !slices.Contains(c.Vaults, was) {
		return ""
	}
	return fmt.Sprintf("The vault %s keeps its name (lmice never renames a vault or moves its secrets); it stays the agents' vault.", was)
}

// reachSiteRenamed is the fleet this machine reaches already that the site
// names by another name: the same first device, with the host key the site
// gives it pinned here. Its head was renamed, so its record here takes the
// new name rather than a second list and key beside it.
func reachSiteRenamed(d reachSiteData) (reachFleet, bool) {
	if d.Fleet == "" || len(d.Devices) == 0 {
		return reachFleet{}, false
	}
	fleets, err := allReachFleets()
	if err != nil {
		return reachFleet{}, false
	}
	for _, f := range fleets {
		if f.File != "" && strings.EqualFold(f.selector(), d.Fleet) {
			return reachFleet{}, false
		}
	}
	head := d.Devices[0]
	for _, f := range fleets {
		if f.File == "" || f.selector() == d.Fleet || !strings.EqualFold(f.Devices[0].Name, head.Name) {
			continue
		}
		known, err := os.ReadFile(f.Known)
		if err != nil {
			// A rename here that stopped after the key folder moved: its
			// pinned host keys are under the new name already.
			home, herr := os.UserHomeDir()
			if herr != nil {
				continue
			}
			_, _, moved := reachFleetFiles(home, d.Fleet)
			if known, err = os.ReadFile(moved); err != nil {
				continue
			}
		}
		for _, line := range strings.Split(string(known), "\n") {
			if strings.Join(strings.Fields(line), " ") == head.Name+" "+head.HostKey {
				return f, true
			}
		}
	}
	return reachFleet{}, false
}
