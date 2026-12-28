package main

import (
	"encoding/json"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const acmefleetList = `[fleet]
name = "acmefleet"
color = "#2563eb"
gui = "https://ctl.example:7346"

[[device]]
name = "kctl"
ssh = "ops@100.64.0.1"

[[device]]
name = "knode"
ssh = "mac@100.64.0.2"
`

const windowsHealthAnswer = "os=Windows\r\nkernel=10.0.26100\r\narch=amd64\r\ncores=8\r\nuptime_seconds=3600\r\nmemory=16000000|8000000\r\ndisk=C:|500000000|250000000\r\nencryption=on|C: BitLocker\r\ncpu_percent=3\r\n"

// companies is a Windows PC with the fleets a test names: "own" its own
// fleet workfleet (its fleet folder, its data kept on it), "acmefleet" reached
// through reach.toml, "workfleet" reached through reach/workfleet.toml.
// PowerShell is a stand-in that answers health; ssh is recorded, never run.
type companies struct {
	home, psLog string
	calls       [][]string
	files       map[string]string
}

func newCompanies(t *testing.T, fleets ...string) *companies {
	t.Helper()
	home, log := asWindows(t, windowsHealthAnswer)
	t.Setenv("USERPROFILE", home)
	t.Setenv("LMICE_REACHED", "")
	t.Setenv("LMICE_LINK", "")
	c := &companies{home: home, psLog: log, files: map[string]string{}}
	write := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	this := platform.DeviceName("")
	for _, f := range fleets {
		switch f {
		case "own":
			s := newStandalone(home)
			c.files["own"] = filepath.Join(s.folder, "workfleet.toml")
			write(c.files["own"], "[fleet]\nname = \"workfleet\"\n\n[[device]]\nname = \""+this+"\"\ndata = \"local\"\n")
			write(s.markPath(), markText)
		case "acmefleet":
			list, key, known := reachFiles(home)
			write(list, acmefleetList)
			write(key, "PRIVATE")
			write(known, "kctl ssh-ed25519 AAAA\n")
			c.files["acmefleet-key"], c.files["acmefleet-known"] = key, known
		case "workfleet":
			list, key, known := reachFleetFiles(home, "workfleet")
			write(list, workfleetList)
			write(key, "PRIVATE")
			write(known, "company-vps ssh-ed25519 AAAA\n")
			c.files["workfleet-key"], c.files["workfleet-known"] = key, known
		}
	}
	stubReach(t)
	reachExec = func(args []string) (int, error) { c.calls = append(c.calls, args); return 0, nil }
	return c
}

// ranHere: the command ran on this machine (PowerShell asked), and nothing
// went to any fleet.
func (c *companies) ranHere(t *testing.T, args ...string) {
	t.Helper()
	_ = os.Remove(c.psLog)
	c.calls = nil
	if err := run(args, &strings.Builder{}); err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	if _, err := os.Stat(c.psLog); err != nil || len(c.calls) != 0 {
		t.Fatalf("%v did not run here alone: powershell %v, ssh %v", args, err, c.calls)
	}
}

// ranOn: the command went to one fleet's controller with that fleet's key
// and pinned host keys only, and never touched another fleet's.
func (c *companies) ranOn(t *testing.T, fleet, target string, args ...string) []string {
	t.Helper()
	_ = os.Remove(c.psLog)
	c.calls = nil
	if err := run(args, &strings.Builder{}); err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	if len(c.calls) != 1 {
		t.Fatalf("%v: %d ssh calls", args, len(c.calls))
	}
	if _, err := os.Stat(c.psLog); err == nil {
		t.Fatalf("%v also read this machine", args)
	}
	got := c.calls[0]
	line := strings.Join(got, " ")
	if got[len(got)-2] != target || !slices.Contains(got, c.files[fleet+"-key"]) || !mentionsPath(line, c.files[fleet+"-known"]) {
		t.Fatalf("%v went to %s with %v", args, got[len(got)-2], got)
	}
	for name, path := range c.files {
		if !strings.HasPrefix(name, fleet+"-") && mentionsPath(line, path) {
			t.Fatalf("%v used another fleet's %s (%s)", args, name, path)
		}
	}
	if strings.Contains(got[len(got)-1], "'"+fleet+"'") {
		t.Fatalf("%v: the fleet word went along: %s", args, got[len(got)-1])
	}
	return got
}

// mentionsPath: line names path, as written or with forward slashes (ssh's
// options on Windows take C:/Users/...).
func mentionsPath(line, path string) bool {
	return strings.Contains(line, path) || strings.Contains(line, filepath.ToSlash(path))
}

// refused: exit 2, nothing ran anywhere, and the message says why.
func (c *companies) refused(t *testing.T, says string, args ...string) {
	t.Helper()
	_ = os.Remove(c.psLog)
	c.calls = nil
	err := run(args, &strings.Builder{})
	var usage cli.UsageError
	if !errors.As(err, &usage) || !strings.Contains(err.Error(), says) {
		t.Fatalf("%v: %v (want exit 2 saying %q)", args, err, says)
	}
	if _, perr := os.Stat(c.psLog); perr == nil || len(c.calls) != 0 {
		t.Fatalf("%v was refused but ran: powershell read, ssh %v", args, c.calls)
	}
}

// A two-fleet device's shape (there an agent must type either
// `lmice acmefleet COMMAND` or `lmice workfleet COMMAND`): its own fleet
// workfleet and Acmefleet reached one way.
func TestEveryCommandNamesItsCompany(t *testing.T) {
	c := newCompanies(t, "own", "acmefleet")
	this := platform.DeviceName("")

	// Without the word: refused, the names to choose from.
	for _, args := range [][]string{{"health"}, {"attention"}, {"services", "-d", "kctl"}, {"health", "-d", this}, {"tweaks", "-o", "json"}} {
		c.refused(t, "lmice workfleet COMMAND", args...)
	}
	// About lmice itself: no word needed.
	for _, args := range [][]string{{"version"}, {"commands"}, {"help"}, {"guide"}, {"fleet", "standalone", "-o", "json"}} {
		if err := run(args, &strings.Builder{}); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}

	// workfleet, this machine's own: here, and only here.
	c.ranHere(t, "workfleet", "health", "-o", "json")
	c.ranHere(t, "health", "--in", "workfleet", "-o", "json")
	c.ranHere(t, "workfleet", "health", "-d", this, "-o", "json")
	// One that needs a controller is refused, never sent to Acmefleet.
	// (Its own Attention runs here: TestOwnFleetAttentionRunsHere.)
	c.refused(t, "never sent to another fleet", "workfleet", "fleet", "exec", "kctl", "--", "true")
	c.refused(t, "not a device of the fleet workfleet", "workfleet", "services", "-d", "kctl")
	c.refused(t, "this machine's own fleet", "workfleet", "link", "on", "-y")

	// acmefleet, reached: its controller, its key, every command.
	c.ranOn(t, "acmefleet", "ops@100.64.0.1", "acmefleet", "health")
	c.ranOn(t, "acmefleet", "ops@100.64.0.1", "acmefleet", "attention")
	c.ranOn(t, "acmefleet", "ops@100.64.0.1", "acmefleet", "services", "-d", "knode")
	c.ranOn(t, "acmefleet", "ops@100.64.0.1", "attention", "--in", "acmefleet")
	c.refused(t, "belongs to the fleet workfleet", "acmefleet", "health", "-d", this)
	c.refused(t, "not a device of the fleet acmefleet", "acmefleet", "health", "-d", "company-vps")
	c.refused(t, "names the fleet acmefleet and --in names workfleet", "acmefleet", "health", "--in", "workfleet")

	// Data never crosses from a fleet whose data stays here.
	_ = os.Remove(c.psLog)
	c.calls = nil
	for _, args := range [][]string{{"acmefleet", "vault", "add", "x"}, {"acmefleet", "vault", "import", "f.csv"}, {"acmefleet", "fleet", "send", "a", "b", "-d", "kctl"}, {"acmefleet", "fleet", "fetch", "a", "b", "-d", "kctl"}} {
		if err := run(args, &strings.Builder{}); err == nil {
			t.Fatalf("%v crossed", args)
		}
	}
	if len(c.calls) != 0 {
		t.Fatalf("data crossed: %v", c.calls)
	}
	for _, args := range [][]string{{"workfleet", "fleet", "send", "a", "b"}, {"workfleet", "vault", "add", "x"}} {
		if err := run(args, &strings.Builder{}); err == nil || len(c.calls) != 0 {
			t.Fatalf("%v: %v %v", args, err, c.calls)
		}
	}
}

// Two reached fleets and none of its own: each command goes to its own
// fleet's controller, with that fleet's key, and nowhere without the word.
func TestTwoReachedFleetsNeverMix(t *testing.T) {
	c := newCompanies(t, "acmefleet", "workfleet")
	c.ranOn(t, "workfleet", "alex@100.64.0.9", "workfleet", "health", "-d", "company-db")
	c.ranOn(t, "workfleet", "alex@100.64.0.9", "workfleet", "attention")
	c.ranOn(t, "acmefleet", "ops@100.64.0.1", "acmefleet", "attention")
	c.refused(t, "--in NAME", "attention")
	c.refused(t, "--in NAME", "health", "-d", "company-db")
	c.refused(t, "not a device of the fleet acmefleet", "acmefleet", "health", "-d", "company-db")
	// This machine's own reads, with no own fleet to name: here.
	c.ranHere(t, "health", "-o", "json")
}

// The keyboard's commands in a reached fleet reach that fleet's devices
// only: desktop and open with its key, the link with its controller.
func TestAtTheKeyboardAFleetsDevicesOnly(t *testing.T) {
	c := newCompanies(t, "own", "acmefleet", "workfleet")
	reachTTY = func() bool { return true }
	c.ranOn(t, "acmefleet", "ops@100.64.0.1", "acmefleet", "open")
	c.ranOn(t, "workfleet", "alex@100.64.0.9", "workfleet", "open", "company-vps")
	if err := run([]string{"workfleet", "open", "kctl"}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "not a device this machine reaches") {
		t.Fatalf("open crossed fleets: %v", err)
	}
	// The link's own command line names its fleet, so its logon task and
	// restart reach that fleet's controller alone.
	if _, _, _, err := fleetWord([]string{"acmefleet", "link", "on"}, "acmefleet", cli.Options{Rest: []string{"on"}}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(linkRunArgs(), " "); got != "link run --in acmefleet" {
		t.Fatalf("link task: %s", got)
	}
	chosenFleet, fleetScope.scoped, fleetScope.fleet = nil, false, nil
	if got := strings.Join(linkRunArgs(), " "); got != "link run" {
		t.Fatalf("one fleet's link task: %s", got)
	}
}

// One fleet: nothing asked, as before; the word is taken there too.
func TestOneCompanyChangesNothing(t *testing.T) {
	c := newCompanies(t, "acmefleet")
	c.ranHere(t, "health", "-o", "json")
	c.ranOn(t, "acmefleet", "ops@100.64.0.1", "attention")
	c.ranOn(t, "acmefleet", "ops@100.64.0.1", "acmefleet", "health")
}

// A link's questions are answered for this machine, without a word.
func TestTheLinkAnswersForThisMachine(t *testing.T) {
	c := newCompanies(t, "own", "acmefleet")
	t.Setenv("LMICE_REACHED", "1")
	c.ranHere(t, "health", "-o", "json")
	if err := run([]string{"attention"}, &strings.Builder{}); err == nil || len(c.calls) != 0 {
		t.Fatalf("a passed-on command went on: %v %v", err, c.calls)
	}
}

func TestAFleetsNameIsNoCommand(t *testing.T) {
	c := newCompanies(t, "acmefleet")
	list, _, _ := reachFleetFiles(c.home, "health")
	_ = os.MkdirAll(filepath.Dir(list), 0o700)
	_ = os.WriteFile(list, []byte(strings.Replace(workfleetList, "workfleet", "health", 1)), 0o600)
	if err := run([]string{"acmefleet", "attention"}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "also an lmice command") {
		t.Fatalf("%v", err)
	}
	_ = os.Remove(list)
	// This machine's own fleet: no command's name, and none of a fleet it
	// reaches (acmefleet).
	for _, bad := range []string{"health", "a b", "acmefleet"} {
		if err := run([]string{"fleet", "standalone", "--local", "--name", bad, "-n"}, &strings.Builder{}); cli.ExitCode(err) != 2 {
			t.Fatalf("--name %q: %v", bad, err)
		}
	}
}

func TestAFleetHasAColourOfItsOwn(t *testing.T) {
	if fleetColor("acmefleet", "#2563EB") != "#2563eb" || fleetColor("x", "blue") != fleetColor("x", "") || fleetColor("acmefleet", "") == fleetColor("workfleet", "") {
		t.Fatal("colours")
	}
	if !fleetColorPattern.MatchString(fleetColor("anything", "")) {
		t.Fatal(fleetColor("anything", ""))
	}
	chosenFleet = &machineFleet{Name: "acmefleet", Color: "#2563eb"}
	defer func() { chosenFleet = nil }()
	if got := fleetTag(nil); got != "[acmefleet] " {
		t.Fatalf("%q", got)
	}
}

func TestTheOwnFleetIsNamed(t *testing.T) {
	text := "[fleet]\nname = \"ci5\"\n\n[[device]]\nname = \"ci5\"\n"
	if got := fleetNameIn(withFleetName(text, "workfleet")); got != "workfleet" || !strings.Contains(withFleetName(text, "workfleet"), "[[device]]\nname = \"ci5\"") {
		t.Fatal(withFleetName(text, "workfleet"))
	}
	if got := fleetNameIn(withFleetName("[[device]]\nname = \"ci5\"\n", "workfleet")); got != "workfleet" {
		t.Fatal(got)
	}
	if got := withFleetName("[fleet]\nreach = \"a\"\n\n[[device]]\nname = \"x\"\n", "l"); fleetNameIn(got) != "l" || strings.Count(got, "[fleet]") != 1 {
		t.Fatal(got)
	}
}

// Which fleet, never hidden: lmice gui lists each in its colour, and the
// switcher opens each fleet's own GUI in a window of its own.
func TestTheSwitcherShowsEachFleetInItsColour(t *testing.T) {
	newCompanies(t, "own", "acmefleet", "workfleet")
	var out strings.Builder
	if err := run([]string{"gui", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var r GuiReport
	// The own fleet workfleet and the reach list workfleet are one fleet
	// (this machine's, through its controller): workfleet and acmefleet.
	if err := json.Unmarshal([]byte(out.String()), &r); err != nil || !r.Several || len(r.Fleets) != 2 {
		t.Fatalf("%v %+v", err, r)
	}
	byName := map[string]machineFleet{}
	for _, f := range r.Fleets {
		byName[f.Name] = f
	}
	if k := byName["acmefleet"]; k.Kind != "reached" || k.Color != "#2563eb" || k.GUI != "https://ctl.example:7346" {
		t.Fatalf("acmefleet: %+v", k)
	}
	if l := byName["workfleet"]; l.Kind != "member" || !fleetColorPattern.MatchString(l.Color) {
		t.Fatalf("workfleet: %+v", l)
	}
	page := guiPage("box", append(r.Fleets, machineFleet{Name: "solo", Label: "Solo <b>", Color: "#123456", Kind: "own"}))
	for _, want := range []string{`style="background:#2563eb"`, `<a href="https://ctl.example:7346" target="_blank" rel="noopener noreferrer">Open</a>`, "no GUI here yet: lmice solo COMMAND", "Solo &lt;b&gt;"} {
		if !strings.Contains(page, want) {
			t.Fatalf("the page lacks %q:\n%s", want, page)
		}
	}
	h := guiHandler(page)
	for host, code := range map[string]int{"127.0.0.1:1234": 200, "localhost:1234": 404, "evil.example:1234": 404} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/", nil)
		req.Host = host
		h.ServeHTTP(w, req)
		if w.Code != code || code == 200 && w.Header().Get("X-Frame-Options") != "DENY" {
			t.Fatalf("%s: %d", host, w.Code)
		}
	}
}

// A fleet's colour is kept in its file here, asked first, and the file
// still reads.
func TestAFleetsColourIsKeptInItsFile(t *testing.T) {
	c := newCompanies(t, "own", "acmefleet")
	list, _, _ := reachFiles(c.home)
	before, _ := os.ReadFile(list)
	if err := run([]string{"gui", "color", "acmefleet", "#FF0000", "--label", "Acmefleet B.V.", "-n"}, &strings.Builder{}); cli.ExitCode(err) != 0 {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(list); string(after) != string(before) {
		t.Fatal("-n changed it")
	}
	if err := run([]string{"gui", "color", "acmefleet", "#FF0000", "--label", "Acmefleet B.V.", "-y"}, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	fleets, err := machineFleets()
	if err != nil {
		t.Fatal(err)
	}
	if k := findFleet(fleets, "acmefleet"); k == nil || k.Color != "#ff0000" || k.Label != "Acmefleet B.V." || k.GUI != "https://ctl.example:7346" || len(k.Reach.Devices) != 2 {
		t.Fatalf("%+v", k)
	}
	if err := run([]string{"gui", "color", "workfleet", "#00aa00", "-y"}, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(c.files["own"]); parseFleetTable(string(raw))["color"] != "#00aa00" || fleetNameIn(string(raw)) != "workfleet" {
		t.Fatalf("%s", raw)
	}
	for _, args := range [][]string{{"gui", "color", "nowhere", "#00aa00", "-y"}, {"gui", "color", "acmefleet", "blue", "-y"}, {"gui", "color", "acmefleet", "#00aa00", "--label", "a\"b", "-y"}, {"gui", "nonsense"}} {
		if err := run(args, &strings.Builder{}); cli.ExitCode(err) != 2 {
			t.Fatalf("%v: %v", args, err)
		}
	}
}

// The machine's own name still names its only fleet after a rename, so an
// entry written before (`lmice PC mcp`) works; with two fleets it does not.
func TestTheMachinesNameNamesItsOnlyFleet(t *testing.T) {
	this := platform.DeviceName("")
	read := func(args ...string) (string, cli.Options, error) {
		t.Helper()
		chosenFleet, fleetScope.scoped, fleetScope.fleet = nil, false, nil
		t.Cleanup(func() { chosenFleet, fleetScope.scoped, fleetScope.fleet, fleetWordOut = nil, false, nil, "" })
		name, opts, err := parseCommandLine(args)
		if err != nil {
			t.Fatal(err)
		}
		_, name, opts, err = fleetWord(args, name, opts)
		return name, opts, err
	}
	newCompanies(t, "own")
	if name, opts, err := read(this, "mcp"); err != nil || name != "mcp" || len(opts.Rest) != 0 || chosenFleet == nil || chosenFleet.Name != "workfleet" {
		t.Fatalf("one fleet: %q %v %v, fleet %+v", name, opts.Rest, err, chosenFleet)
	}
	if name, _, _ := read("elsewhere", "mcp"); name != "elsewhere" || chosenFleet != nil {
		t.Fatalf("another word was taken: %q, fleet %+v", name, chosenFleet)
	}
	newCompanies(t, "own", "acmefleet")
	if _, _, err := read(this, "mcp"); err == nil || !strings.Contains(err.Error(), fleetsKeptApart) {
		t.Fatalf("two fleets: %v", err)
	}
}
