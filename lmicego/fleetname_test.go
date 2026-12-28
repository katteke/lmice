package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/vault"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// nameBox is a controller PC (newCompanies) whose lmice tasks and agents'
// MCP entries name its fleets: Task Scheduler is a map, never Windows'.
type nameBox struct {
	*companies
	tasks map[string]string
	added []string
	// fail makes registering that task fail; started are the tasks started
	// (taskAdd's run or taskStart); linkUp says a link runs, stopped counts
	// the times it was stopped.
	fail    string
	started []string
	linkUp  bool
	stopped int
}

func taskWithArgs(args string) string {
	return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Actions Context="Author">
    <Exec>
      <Command>C:\lmice\lmice.exe</Command>
      <Arguments>` + args + `</Arguments>
    </Exec>
  </Actions>
</Task>
`
}

func newNameBox(t *testing.T, fleets ...string) *nameBox {
	t.Helper()
	b := &nameBox{companies: newCompanies(t, fleets...), tasks: map[string]string{}}
	t.Setenv("APPDATA", filepath.Join(b.home, "AppData", "Roaming"))
	oldDef, oldAdd, oldStart, oldRuns, oldStop := taskDefinition, taskAdd, taskStart, linkRuns, linkStopRunning
	t.Cleanup(func() {
		taskDefinition, taskAdd, taskStart, linkRuns, linkStopRunning = oldDef, oldAdd, oldStart, oldRuns, oldStop
	})
	taskDefinition = func(name string) string { return b.tasks[name] }
	taskAdd = func(name, xml string, run bool) error {
		if name == b.fail {
			return errors.New("refused by the test")
		}
		b.tasks[name] = xml
		b.added = append(b.added, name)
		if run {
			b.started = append(b.started, name)
		}
		return nil
	}
	taskStart = func(name string) error { b.started = append(b.started, name); return nil }
	linkRuns = func() bool { return b.linkUp }
	linkStopRunning = func() { b.stopped++ }
	return b
}

func (b *nameBox) name(t *testing.T, args ...string) (FleetNameReport, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(append([]string{"fleet", "standalone", "-o", "json"}, args...), &out)
	var r FleetNameReport
	if out.Len() > 0 {
		if jerr := json.Unmarshal(out.Bytes(), &r); jerr != nil {
			t.Fatalf("%v: %s", jerr, out.String())
		}
	}
	return r, err
}

func writeTestFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func fleetsHere(t *testing.T) []machineFleet {
	t.Helper()
	fleets, err := machineFleets()
	if err != nil {
		t.Fatal(err)
	}
	return fleets
}

// The head renamed first, then one run on the controller: the reached
// record and its own fleet take the new name together, and they are one
// fleet; the tasks, the MCP entry and the pulled backups follow; -n changes
// nothing, a run again changes nothing.
func TestFleetNameMakesOneFleetOfOwnAndReached(t *testing.T) {
	b := newNameBox(t, "own", "acmefleet")
	b.tasks[pullTaskName] = taskWithArgs("server backup pull --in acmefleet --yes")
	b.tasks[linkTaskName] = taskWithArgs("link run --in acmefleet")
	b.tasks[attentionTaskName] = taskWithArgs("attention notify --in .")
	claude := filepath.Join(b.home, ".claude.json")
	writeTestFile(t, claude, `{"projects": {"x": 1}, "mcpServers": {"lmice": {"type": "stdio", "command": "C:\\lmice\\lmice.exe", "args": ["workfleet", "mcp"], "env": {}}, "other": {"command": "x"}}}`)
	backups := pulledDir(b.home, "acmefleet")
	writeTestFile(t, filepath.Join(backups, "head-2026-12-01.tar.gz.age"), "age")
	if len(fleetsHere(t)) != 2 {
		t.Fatal("two fleets to start with")
	}

	plan, err := b.name(t, "--name", "acme", "--reached", "acmefleet", "-n")
	if !errors.Is(err, cli.ErrPlanned) || len(plan.Plan) != 6 || len(plan.Done) != 0 || !plan.OneFleet {
		t.Fatalf("plan: %+v %v", plan, err)
	}
	if len(b.added) != 0 || len(fleetsHere(t)) != 2 {
		t.Fatalf("-n changed something: %v", b.added)
	}

	r, err := b.name(t, "--name", "acme", "--reached", "acmefleet", "-y")
	if err != nil || r.Was != "workfleet" || r.Reached != "acmefleet" || len(r.Done) != 6 {
		t.Fatalf("%+v %v", r, err)
	}
	fleets := fleetsHere(t)
	if len(fleets) != 1 || fleets[0].Name != "acme" || fleets[0].Kind != "member" || fleets[0].Via != "kctl" {
		t.Fatalf("one member fleet: %+v", fleets)
	}
	list, _, _ := reachFiles(b.home)
	if raw, _ := os.ReadFile(list); !strings.Contains(string(raw), `name = "acme"`) || !strings.Contains(string(raw), `ssh = "ops@100.64.0.1"`) {
		t.Fatalf("reach list:\n%s", raw)
	}
	if baks, _ := filepath.Glob(list + ".bak-*"); len(baks) != 1 {
		t.Fatalf("the list before was not kept: %v", baks)
	}
	// The first list's key stays where it was: nothing to move.
	if _, err := os.Stat(b.files["acmefleet-key"]); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(pulledDir(b.home, "acme"), "head-2026-12-01.tar.gz.age")); err != nil || pathExists(backups) {
		t.Fatalf("backups not moved: %v", err)
	}
	if !strings.Contains(b.tasks[pullTaskName], "<Arguments>server backup pull --in acme --yes</Arguments>") || !strings.Contains(b.tasks[linkTaskName], "<Arguments>link run --in acme</Arguments>") {
		t.Fatalf("tasks: %v", b.tasks)
	}
	if slices.Contains(b.added, attentionTaskName) {
		t.Fatal("a task that names no fleet was rewritten")
	}
	if baks, _ := filepath.Glob(filepath.Join(b.home, ".local", "state", "linuxmice", "tasks", "*.xml.bak-*")); len(baks) != 2 {
		t.Fatalf("the tasks' definitions before were not kept: %v", baks)
	}
	raw, _ := os.ReadFile(claude)
	var top struct {
		Projects map[string]int `json:"projects"`
		Servers  map[string]struct {
			Args []string `json:"args"`
		} `json:"mcpServers"`
	}
	if json.Unmarshal(raw, &top) != nil || strings.Join(top.Servers["lmice"].Args, " ") != "mcp" || top.Projects["x"] != 1 || len(top.Servers) != 2 {
		t.Fatalf(".claude.json:\n%s", raw)
	}
	if baks, _ := filepath.Glob(claude + ".bak-*"); len(baks) != 1 {
		t.Fatalf(".claude.json before not kept: %v", baks)
	}
	own, _ := os.ReadFile(b.files["own"])
	if !strings.Contains(string(own), `name = "acme"`) || !strings.Contains(string(own), `data = "local"`) {
		t.Fatalf("own fleet file:\n%s", own)
	}

	// A run again: nothing to change, the old name found under the new one.
	b.added = nil
	again, err := b.name(t, "--name", "acme", "--reached", "acmefleet", "-y")
	if err != nil || len(again.Plan) != 0 || len(again.Done) != 0 || len(b.added) != 0 || !again.OneFleet {
		t.Fatalf("a run again: %+v %v %v", again, err, b.added)
	}
	if again, err := b.name(t, "--name", "acme", "-y"); err != nil || len(again.Plan) != 0 || !again.OneFleet {
		t.Fatalf("a run again without --reached: %+v %v", again, err)
	}
	// And no fleet word is needed: health runs here.
	b.ranHere(t, "health")
}

// The other order: this machine's own fleet first (its head not renamed
// yet, two fleets still), then the reached record once the head is.
func TestFleetNameInTheOtherOrder(t *testing.T) {
	b := newNameBox(t, "own", "acmefleet")
	b.tasks[setupJob.Name] = taskWithArgs("workfleet setup save --yes")
	claude := filepath.Join(b.home, ".claude.json")
	writeTestFile(t, claude, `{"mcpServers": {"lmice": {"command": "lmice.exe", "args": ["workfleet", "mcp"]}}}`)
	r, err := b.name(t, "--name", "acme", "-y")
	if err != nil || r.OneFleet || len(r.Done) != 3 {
		t.Fatalf("%+v %v", r, err)
	}
	if !strings.Contains(b.tasks[setupJob.Name], "<Arguments>acme setup save --yes</Arguments>") {
		t.Fatalf("task: %s", b.tasks[setupJob.Name])
	}
	if fleets := fleetsHere(t); len(fleets) != 2 || fleets[0].Name != "acme" || fleets[1].Name != "acmefleet" {
		t.Fatalf("%+v", fleets)
	}
	// Two fleets still: the entry keeps naming its fleet, by the new name.
	if raw, _ := os.ReadFile(claude); !strings.Contains(string(raw), `"acme",`) {
		t.Fatalf(".claude.json:\n%s", raw)
	}
	r, err = b.name(t, "--name", "acme", "--reached", "acmefleet", "-y")
	if err != nil || !r.OneFleet || len(r.Done) != 2 {
		t.Fatalf("%+v %v", r, err)
	}
	if fleets := fleetsHere(t); len(fleets) != 1 || fleets[0].Kind != "member" {
		t.Fatalf("%+v", fleets)
	}
	// One fleet now: the entry that named it by its new name runs plain
	// mcp, as lmice agents setup writes it on a machine of one fleet.
	if raw, _ := os.ReadFile(claude); !strings.Contains(string(raw), `"mcp"`) || strings.Contains(string(raw), `"acme"`) {
		t.Fatalf(".claude.json:\n%s", raw)
	}
	if again, err := b.name(t, "--name", "acme", "--reached", "acme", "-y"); err != nil || len(again.Plan) != 0 {
		t.Fatalf("a run again: %+v %v", again, err)
	}
}

// A fleet whose tables are lmice.toml's alone (its fleet file moved aside,
// as lmice config import leaves a PC's): the plan names [fleet] of
// lmice.toml, and no fleet file comes back in the fleet folder.
func TestFleetNameInLmiceTomlAlone(t *testing.T) {
	b := newNameBox(t, "own", "acmefleet")
	folder := filepath.Dir(b.files["own"])
	raw, err := os.ReadFile(b.files["own"])
	if err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(b.home, ".config", "linuxmice", "lmice.toml")
	writeTestFile(t, settings, string(raw))
	if err := os.Rename(b.files["own"], b.files["own"]+".bak-2026-11-30"); err != nil {
		t.Fatal(err)
	}
	if fleets := fleetsHere(t); len(fleets) != 2 || fleets[0].Name != "workfleet" {
		t.Fatalf("the own fleet from lmice.toml: %+v", fleets)
	}
	r, err := b.name(t, "--name", "acme", "-y")
	if err != nil || len(r.Done) == 0 {
		t.Fatalf("%+v %v", r, err)
	}
	last := r.Done[len(r.Done)-1]
	if !strings.Contains(last, "[fleet] of "+settings) || strings.Contains(last, "workfleet.toml") {
		t.Fatalf("the step names a file that is not written: %s", last)
	}
	if files, _ := fleetFilesIn(folder); len(files) != 0 {
		t.Fatalf("a fleet file came back: %v", files)
	}
	if text, _ := os.ReadFile(settings); !strings.Contains(string(text), `name = "acme"`) {
		t.Fatalf("lmice.toml:\n%s", text)
	}
}

// A reached fleet of a list of its own (reach/NAME.toml): the list takes the
// new name, the old one kept aside, and its key folder moves with it, so the
// key and the pinned host keys still serve it.
func TestFleetNameMovesANamedReachListAndItsKeys(t *testing.T) {
	b := newNameBox(t, "own", "workfleet")
	if fleets := fleetsHere(t); len(fleets) != 1 || fleets[0].Kind != "member" {
		t.Fatalf("a member to start with: %+v", fleets)
	}
	// Renamed alone, it would leave two fleets: refused.
	if _, err := b.name(t, "--name", "acme", "-y"); cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "--reached workfleet") {
		t.Fatalf("renaming a member alone: %v", err)
	}
	r, err := b.name(t, "--name", "acme", "--reached", "workfleet", "-y")
	if err != nil || !r.OneFleet {
		t.Fatalf("%+v %v", r, err)
	}
	list, key, known := reachFleetFiles(b.home, "acme")
	if raw, _ := os.ReadFile(list); !strings.Contains(string(raw), `name = "acme"`) || !strings.Contains(string(raw), "company-vps") {
		t.Fatalf("%s:\n%s", list, raw)
	}
	if k, _ := os.ReadFile(key); string(k) != "PRIVATE" {
		t.Fatal("the key did not move with its list")
	}
	if k, _ := os.ReadFile(known); string(k) != "company-vps ssh-ed25519 AAAA\n" {
		t.Fatal("the pinned host keys did not move with the list")
	}
	oldList, _, _ := reachFleetFiles(b.home, "workfleet")
	if pathExists(oldList) {
		t.Fatal("the old list is still read")
	}
	if baks, _ := filepath.Glob(oldList + ".bak-*"); len(baks) != 1 {
		t.Fatalf("the old list was not kept: %v", baks)
	}
	fleets := fleetsHere(t)
	if len(fleets) != 1 || fleets[0].Name != "acme" || fleets[0].Kind != "member" || fleets[0].Reach.Key != key {
		t.Fatalf("%+v", fleets)
	}
}

// What would leave two fleets of one name, or names nothing, is refused
// with what to run; nothing is changed.
func TestFleetNameRefusesTwoFleetsOfOneName(t *testing.T) {
	b := newNameBox(t, "own", "acmefleet")
	// The name of a fleet this machine reaches, without saying it is this one.
	if _, err := b.name(t, "--name", "acmefleet", "-y"); cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "--reached acmefleet") {
		t.Fatalf("a reached fleet's name: %v", err)
	}
	// Saying so joins them, with no record to rename.
	if r, err := b.name(t, "--name", "acmefleet", "--reached", "acmefleet", "-n"); !errors.Is(err, cli.ErrPlanned) || len(r.Plan) != 1 || !r.OneFleet {
		t.Fatalf("joining under the reached fleet's name: %+v %v", r, err)
	}
	if _, err := b.name(t, "--name", "acme", "--reached", "nosuch", "-y"); cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "acmefleet") {
		t.Fatalf("--reached naming no fleet: %v", err)
	}
	if _, err := b.name(t, "--reached", "acmefleet", "-y"); cli.ExitCode(err) != 2 {
		t.Fatalf("--reached without --name: %v", err)
	}
	if _, err := b.name(t, "--name", "acme", "--gui", "-y"); cli.ExitCode(err) != 2 {
		t.Fatalf("a rename with another option: %v", err)
	}
	// A second reach list beside the reached fleet would name it twice.
	l, _, _ := reachFleetFiles(b.home, "acme")
	writeTestFile(t, l, "[fleet]\nname = \"acme\"\n\n[[device]]\nname = \"other\"\nssh = \"x@100.64.0.9\"\n")
	if _, err := b.name(t, "--name", "acme", "--reached", "acmefleet", "-y"); cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "two of that name") {
		t.Fatalf("two lists of one name: %v", err)
	}
	os.Remove(l)
	// Backups in both folders.
	writeTestFile(t, filepath.Join(pulledDir(b.home, "acmefleet"), "head-2026-12-01.tar.gz.age"), "age")
	writeTestFile(t, filepath.Join(pulledDir(b.home, "acme"), "head-2026-12-02.tar.gz.age"), "age")
	if _, err := b.name(t, "--name", "acme", "--reached", "acmefleet", "-y"); err == nil || !strings.Contains(err.Error(), "two folders") {
		t.Fatalf("two backup folders: %v", err)
	}
	if own, _ := os.ReadFile(b.files["own"]); !strings.Contains(string(own), `name = "workfleet"`) {
		t.Fatalf("a refusal changed the fleet file:\n%s", own)
	}
}

// A PC that only reaches a fleet has no own fleet to name: --reached is
// refused there (its reach line again takes the new name).
func TestFleetNameReachedNeedsAFleetOfItsOwn(t *testing.T) {
	b := newNameBox(t, "acmefleet")
	if _, err := b.name(t, "--name", "acme", "--reached", "acmefleet", "-y"); cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "reach line") {
		t.Fatalf("%v", err)
	}
}

// On a head (the whole lmice): the fleet file's name, and its install site
// rebuilt so reach.txt names the new name; a run again does nothing.
func TestFleetNameOnAHeadRebuildsItsInstallSite(t *testing.T) {
	b := newStandaloneBox(t)
	goOnlyAs(t, "linux")
	file := filepath.Join(b.folder, b.device+".toml")
	writeTestFile(t, file, "[fleet]\nname = \"vpshost\"\ngui_device = \""+b.device+"\"\n\n[[device]]\nname = \""+b.device+"\"\n")
	site := filepath.Join(defaultSiteDir(b.home), "reach.txt")
	writeTestFile(t, site, "fleet vpshost\ncontroller vpshost\nvpshost lmice@10.78.0.1 ssh-ed25519 AAAA\n")
	built := 0
	old := fleetNameSite
	t.Cleanup(func() { fleetNameSite = old })
	fleetNameSite = func(cli.Options) error {
		built++
		return os.WriteFile(site, []byte("fleet acme\ncontroller vpshost\nvpshost lmice@10.78.0.1 ssh-ed25519 AAAA\n"), 0o644)
	}
	var out bytes.Buffer
	if err := run([]string{"fleet", "standalone", "--name", "acme", "-y"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	raw, _ := os.ReadFile(file)
	if !strings.Contains(string(raw), `name = "acme"`) || strings.Contains(string(raw), `data = "local"`) || built != 1 {
		t.Fatalf("fleet file (built %d):\n%s", built, raw)
	}
	if !strings.Contains(out.String(), "--reached vpshost") {
		t.Fatalf("the controllers' line not said:\n%s", out.String())
	}
	out.Reset()
	if err := run([]string{"fleet", "standalone", "--name", "acme", "-y"}, &out); err != nil || built != 1 || !strings.Contains(out.String(), "nothing to change") {
		t.Fatalf("a run again: %v %d\n%s", err, built, out.String())
	}
}

// The agents' vault, named after the fleet when it was set up, stays that
// vault once the fleet is renamed (one fleet or two).
func TestFleetNameKeepsTheAgentsVault(t *testing.T) {
	b := newNameBox(t, "own", "acmefleet")
	writeTestFile(t, vault.ConfigPath(), "vaults = [\"personal\", \"workfleet\", \"work\"]\n")
	if vault.Org() != "workfleet" {
		t.Fatal(vault.Org())
	}
	r, err := b.name(t, "--name", "acme", "--reached", "acmefleet", "-y")
	if err != nil || len(r.Notes) != 1 || !strings.Contains(r.Notes[0], "workfleet") {
		t.Fatalf("%+v %v", r, err)
	}
	if vault.Org() != "workfleet" {
		t.Fatalf("the agents' vault moved to %s", vault.Org())
	}
}

func TestArgsRenamedTakesOnlyTheFleetWord(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"server backup pull --in old --yes", "server backup pull --in new --yes"},
		{"old mcp", "new mcp"},
		{"link run --in=OLD", "link run --in=new"},
		{"attention notify --in .", ""},
		{"tools update old --yes", ""},
	} {
		got, ok := argsRenamed(strings.Fields(c.in), []string{"old"}, "new")
		if (c.want == "") == ok || ok && strings.Join(got, " ") != c.want {
			t.Fatalf("%q: %q %v", c.in, got, ok)
		}
	}
	if strings.Join(withoutFleetWord([]string{"new", "mcp"}, "new"), " ") != "mcp" || strings.Join(withoutFleetWord([]string{"mcp", "--in", "new"}, "new"), " ") != "mcp" {
		t.Fatal("withoutFleetWord")
	}
	if taskText(taskFile("<Task>ä</Task>")) != "<Task>ä</Task>" || taskText([]byte("<Task/>")) != "<Task/>" {
		t.Fatal("taskText")
	}
	codexMulti := "[mcp_servers.lmice]\ncommand = 'C:\\\\lmice\\\\lmice.exe'\nargs = [\n    \"old\",\n    \"mcp\",\n]\n\n[features]\nmemories = true\n"
	got, before, after, ok := codexMCPArgsRenamed([]byte(codexMulti), []string{"old"}, "new", false)
	if !ok || before != "old mcp" || after != "new mcp" || !strings.Contains(string(got), `args = ["new", "mcp"]`) || !strings.Contains(string(got), "memories = true") {
		t.Fatalf("codex rename: ok=%v before=%q after=%q\n%s", ok, before, after, got)
	}
	plainGot, _, plainAfter, plainOK := codexMCPArgsRenamed(got, []string{"new"}, "new", true)
	if !plainOK || plainAfter != "mcp" || !strings.Contains(string(plainGot), `args = ["mcp"]`) {
		t.Fatalf("codex plain: ok=%v after=%q\n%s", plainOK, plainAfter, plainGot)
	}
}

// A run that stopped partway (here registering the link task failed) left
// the records that carry the name as they were, so the same command run
// again finds what is left under the old name and finishes it; a third run
// has nothing to do.
func TestFleetNameRunAgainFinishesAHalfDoneRename(t *testing.T) {
	b := newNameBox(t, "own", "workfleet")
	b.tasks[pullTaskName] = taskWithArgs("server backup pull --in workfleet --yes")
	b.tasks[linkTaskName] = taskWithArgs("link run --in workfleet")
	claude := filepath.Join(b.home, ".claude.json")
	writeTestFile(t, claude, `{"mcpServers": {"lmice": {"command": "lmice.exe", "args": ["workfleet", "mcp"]}}}`)
	writeTestFile(t, filepath.Join(pulledDir(b.home, "workfleet"), "head-2026-12-01.tar.gz.age"), "age")
	b.fail = linkTaskName
	if _, err := b.name(t, "--name", "acme", "--reached", "workfleet", "-y"); err == nil || !strings.Contains(err.Error(), "run again") {
		t.Fatalf("the first run should stop at the link task: %v", err)
	}
	if own, _ := os.ReadFile(b.files["own"]); !strings.Contains(string(own), `name = "workfleet"`) {
		t.Fatalf("the fleet file was renamed before the rest:\n%s", own)
	}
	if oldList, _, _ := reachFleetFiles(b.home, "workfleet"); !pathExists(oldList) {
		t.Fatal("the reach list was renamed before the rest")
	}
	if !strings.Contains(b.tasks[pullTaskName], "--in acme") || pathExists(pulledDir(b.home, "workfleet")) {
		t.Fatal("the steps before the failure were not done")
	}

	b.fail = ""
	r, err := b.name(t, "--name", "acme", "--reached", "workfleet", "-y")
	if err != nil || !r.OneFleet {
		t.Fatalf("a run again: %+v %v", r, err)
	}
	for _, d := range r.Done {
		if strings.Contains(d, pullTaskName) || strings.Contains(d, "pulled backups") || strings.Contains(d, "key and pinned") {
			t.Fatalf("done again: %s", d)
		}
	}
	if !strings.Contains(b.tasks[linkTaskName], "<Arguments>link run --in acme</Arguments>") {
		t.Fatalf("link task: %s", b.tasks[linkTaskName])
	}
	if raw, _ := os.ReadFile(claude); !strings.Contains(string(raw), `"mcp"`) || strings.Contains(string(raw), "workfleet") {
		t.Fatalf(".claude.json:\n%s", raw)
	}
	list, key, _ := reachFleetFiles(b.home, "acme")
	if k, _ := os.ReadFile(key); string(k) != "PRIVATE" || !pathExists(list) {
		t.Fatal("the key or the list is not under the new name")
	}
	if fleets := fleetsHere(t); len(fleets) != 1 || fleets[0].Name != "acme" || fleets[0].Kind != "member" {
		t.Fatalf("%+v", fleets)
	}
	if again, err := b.name(t, "--name", "acme", "--reached", "workfleet", "-y"); err != nil || len(again.Plan) != 0 {
		t.Fatalf("a third run: %+v %v", again, err)
	}
}

// A link that runs holds the name it was started with: it is stopped and
// its task started again, after the records carry the new name; with no
// link running the task is only registered.
func TestFleetNameStartsTheRunningLinkAgain(t *testing.T) {
	b := newNameBox(t, "own", "acmefleet")
	b.tasks[linkTaskName] = taskWithArgs("link run --in acmefleet")
	b.linkUp = true
	r, err := b.name(t, "--name", "acme", "--reached", "acmefleet", "-y")
	if err != nil || b.stopped != 1 || strings.Join(b.started, ",") != linkTaskName {
		t.Fatalf("%+v %v stopped %d started %v", r, err, b.stopped, b.started)
	}
	if last := r.Done[len(r.Done)-1]; !strings.Contains(last, "start the link again") {
		t.Fatalf("the restart is not last: %v", r.Done)
	}
	b.started, b.stopped = nil, 0
	if again, err := b.name(t, "--name", "acme", "--reached", "acmefleet", "-y"); err != nil || len(again.Plan) != 0 || b.stopped != 0 {
		t.Fatalf("a run again restarted the link: %+v %v", again, err)
	}
}

// The link stopped but not started again (schtasks /Run failed): a run
// again, with nothing else left, starts it; the one after does nothing.
func TestFleetNameStartsTheLinkAStoppedRunLeftOff(t *testing.T) {
	b := newNameBox(t, "own", "acmefleet")
	b.tasks[linkTaskName] = taskWithArgs("link run --in acmefleet")
	b.linkUp = true
	taskStart = func(string) error { b.linkUp = false; return errors.New("refused by the test") }
	if _, err := b.name(t, "--name", "acme", "--reached", "acmefleet", "-y"); err == nil || b.stopped != 1 {
		t.Fatalf("the start should fail: %v", err)
	}
	taskStart = func(name string) error { b.started = append(b.started, name); return nil }
	r, err := b.name(t, "--name", "acme", "--reached", "acmefleet", "-y")
	if err != nil || len(r.Done) != 1 || strings.Join(b.started, ",") != linkTaskName {
		t.Fatalf("%+v %v %v", r, err, b.started)
	}
	if again, err := b.name(t, "--name", "acme", "--reached", "acmefleet", "-y"); err != nil || len(again.Plan) != 0 {
		t.Fatalf("a third run: %+v %v", again, err)
	}
}

func TestFleetNameLeavesAQuietLinkAlone(t *testing.T) {
	b := newNameBox(t, "own", "acmefleet")
	b.tasks[linkTaskName] = taskWithArgs("link run --in acmefleet")
	if _, err := b.name(t, "--name", "acme", "--reached", "acmefleet", "-y"); err != nil || len(b.started) != 0 || b.stopped != 0 {
		t.Fatalf("no link ran, yet: %v %v %d", err, b.started, b.stopped)
	}
}

// The MCP file is read again when it is written (Claude Code writes it all
// the time) and replaced whole, the one before kept; nothing left to rename
// leaves it alone.
func TestMCPFileRenamedReadsItAgain(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".claude.json")
	writeTestFile(t, path, `{"numStartups": 7, "mcpServers": {"lmice": {"command": "lmice.exe", "args": ["old", "mcp"]}}}`)
	if err := mcpFileRenamed(path, []string{"old"}, "new", false, "2026-12-07"); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), `"new"`) || !strings.Contains(string(raw), `"numStartups": 7`) {
		t.Fatalf("%s", raw)
	}
	if err := mcpFileRenamed(path, []string{"old"}, "new", false, "2026-12-07"); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 || !pathExists(path+".bak-2026-12-07") {
		t.Fatalf("one .bak and nothing else beside it: %v", entries)
	}
}

// A task definition schtasks may not have given whole (a letter outside
// ASCII, or a ? standing for one) is left as it is, with a note.
func TestFleetNameLeavesATaskItCannotReadWhole(t *testing.T) {
	if !taskTextWhole(taskWithArgs("link run --in old")) {
		t.Fatal("a plain definition")
	}
	for _, bad := range []string{"C:\\Users\\Jane\u00e9\\lmice.exe", `C:\Users\Jane?\lmice.exe`, "a\x00b"} {
		if taskTextWhole(taskWithArgs(bad)) {
			t.Fatalf("%q read as whole", bad)
		}
	}
	b := newNameBox(t, "own", "acmefleet")
	b.tasks[pullTaskName] = strings.Replace(taskWithArgs("server backup pull --in acmefleet --yes"), `C:\lmice`, "C:\\Users\\Jane\u00e9", 1)
	r, err := b.name(t, "--name", "acme", "--reached", "acmefleet", "-y")
	if err != nil || slices.Contains(b.added, pullTaskName) || len(r.Notes) != 1 || !strings.Contains(r.Notes[0], "leaves it") {
		t.Fatalf("%+v %v %v", r, err, b.added)
	}
}

// A rename reaches the entry the Store app of Claude Desktop starts, in its
// own data folder, not only the old file in %APPDATA%.
func TestFleetNameRenamesTheStoreAppsEntry(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the Store app's folder is Windows'")
	}
	b := newNameBox(t, "own", "acmefleet")
	t.Setenv("APPDATA", filepath.Join(b.home, "AppData", "Roaming"))
	store := filepath.Join(b.home, "AppData", "Local", "Claude-Data", "claude_abc123", "claude_desktop_config.json")
	old := filepath.Join(b.home, "AppData", "Roaming", "Claude", "claude_desktop_config.json")
	for _, file := range []string{store, old} {
		writeTestFile(t, file, `{"mcpServers": {"lmice": {"command": "lmice.exe", "args": ["workfleet", "mcp"]}}}`)
	}
	if r, err := b.name(t, "--name", "acme", "--reached", "acmefleet", "-y"); err != nil {
		t.Fatalf("%+v %v", r, err)
	}
	for _, file := range []string{store, old} {
		raw, _ := os.ReadFile(file)
		if strings.Contains(string(raw), "workfleet") || !strings.Contains(string(raw), `"mcp"`) {
			t.Fatalf("%s:\n%s", file, raw)
		}
	}
}
