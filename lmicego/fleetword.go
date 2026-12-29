package main

// The fleet word: one machine, several organizations, never mixed. On a
// machine with two fleets, a person or an agent must name the fleet of every
// command (`lmice acmefleet COMMAND` or `lmice workfleet COMMAND`), so a
// command meant for one can never reach the other.
//
// A machine's fleets are its own (the fleet folder `lmice fleet standalone`
// makes, or the fleet a Mac is a member of) and the ones it reaches one way
// (reachfleets.go). With one fleet nothing changes. With more than one,
// every command names its fleet first, `lmice NAME COMMAND ...` (or `--in
// NAME`, the same), and a command without it is refused, exit 2, with the
// names to choose from: nothing is guessed. Once named, the command lives in
// that fleet alone:
//   - the own fleet's (a fleet of this machine alone) run here, and one that
//     needs a controller is refused: it is never sent to another fleet;
//   - a member's own fleet (a Mac in a fleet) runs as lmice always ran there;
//   - a reached fleet's run with its controller's whole lmice, except the
//     few that work at this machine's keyboard (desktop, open, link, gui),
//     which reach that fleet's devices only;
//   - -d must name a device of that fleet;
//   - every reach list, key and pinned host key lmice opens is that fleet's
//     (fleetScope narrows reachFleets to it), so no key or record of one
//     fleet ever serves the other.
// Approval questions and errors start with the fleet's name, in its colour
// on a terminal that reads it (colourOn); the GUI shows the same name and
// colour (gui.go, micedale). Every lmice command lmice prints then names
// the fleet too (fleetnamed.go).

import (
	"cmp"
	"fmt"
	"hash/fnv"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"math"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// machineFleet is one fleet this machine has, by the word that names it.
type machineFleet struct {
	Name  string `json:"name"`
	Label string `json:"label"`
	Color string `json:"color"`
	// Kind: "own" (this machine alone: its commands run here), "member"
	// (this machine's fleet, run through its controller as lmice always
	// ran on it), or "reached" (one way, with its controller's lmice).
	Kind string `json:"kind"`
	// GUI is the fleet's GUI address (a reached fleet's [fleet] gui, which
	// its reach line writes), "" when none is known.
	GUI  string `json:"gui"`
	File string `json:"file"`
	// Via is the device its commands run on first ("" for its own).
	Via   string      `json:"via,omitempty"`
	Reach *reachFleet `json:"-"`
}

func (f machineFleet) own() bool { return f.Kind != "reached" }

var (
	// chosenFleet is the fleet this command named (run sets it), nil when
	// it named none on a machine of one fleet.
	chosenFleet *machineFleet
	// fleetScope narrows every reach list lmice reads to the chosen
	// fleet's (scoped), or to none for an own fleet of this machine alone.
	fleetScope struct {
		scoped bool
		fleet  *reachFleet
	}
	fleetColorPattern = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
)

// commandWords are lmice's commands (the whole lmice's and lmice-go's): a
// fleet may not be called by one, or `lmice NAME` would mean two things.
var commandWords = strings.Fields("help fleet workspace leave back open sync agents tools setup attention org changes servers browsers files guard flows checkouts identity signin schedules remove github net tailnet lan handover harden cve windows desktop display https vault tests backups upkeep projects guide mcp modules selfhost integrations app version commands probe gui")

// goCommandWords are lmice-go's command names (filled at start: the command
// table's functions call isCommandWord, so it may not read the table itself).
var goCommandWords []string

func init() {
	for _, c := range commands {
		goCommandWords = append(goCommandWords, c.Name)
	}
}

// platform.FleetHere (OwnFleetName, the vault's organisation) is this
// machine's first fleet as machineFleets reads it.
func init() {
	platform.FleetHere = func() (string, string) {
		fleets, err := machineFleets()
		if err != nil || len(fleets) == 0 {
			return "", ""
		}
		return fleets[0].Name, fleets[0].Kind
	}
}

func isCommandWord(word string) bool {
	w := strings.ToLower(word)
	return slices.Contains(commandWords, w) || slices.Contains(goCommandWords, w)
}

// machineFleets are this machine's fleets: its own first (the fleet folder),
// then each reach list. A reach list of the own fleet's name is the own
// fleet's controller (a member); the fleet file's own reach list (a Mac in
// a fleet) makes the own fleet a member too.
func machineFleets() ([]machineFleet, error) {
	reached, err := allReachFleets()
	if err != nil {
		return nil, err
	}
	var out []machineFleet
	// The fleet folder's file (on Linux the one lmice reads, `lmice fleet
	// file`; on Windows and macOS lmice fleet standalone's or a member's).
	if path, err := fleetFilePath(); err == nil {
		raw, _ := readFleetFile(path)
		settings := parseFleetTable(string(raw))
		name := settings["name"]
		if name == "" {
			name = platform.DeviceName("")
		}
		out = append(out, machineFleet{Name: name, Label: settings["label"], Color: settings["color"], GUI: settings["gui"], File: path, Kind: "own"})
	}
	if !platform.GoOnly() {
		// The whole lmice (Linux) runs its fleet itself and reaches no
		// other one way: its fleet is its own.
		reached = nil
	}
	for i := range reached {
		r := reached[i]
		word := r.selector()
		settings := map[string]string{}
		if r.File != "" {
			raw, _ := os.ReadFile(r.File)
			settings = parseFleetTable(string(raw))
		}
		if len(out) > 0 && out[0].Kind == "own" && (r.File == "" || strings.EqualFold(out[0].Name, word)) {
			// This machine's own fleet, run through its controller.
			out[0].Kind, out[0].Reach, out[0].Via = "member", &r, r.Devices[0].Name
			if out[0].GUI == "" {
				out[0].GUI = settings["gui"]
			}
			continue
		}
		if r.File == "" {
			continue
		}
		out = append(out, machineFleet{Name: word, Label: settings["label"], Color: settings["color"], GUI: settings["gui"], File: r.File, Kind: "reached", Reach: &r, Via: r.Devices[0].Name})
	}
	for i := range out {
		if isCommandWord(out[i].Name) {
			return nil, fmt.Errorf("a fleet of this machine is called %q (%s), which is also an lmice command: rename it (its reach line, or lmice fleet standalone --name NAME -y for this machine's own)", out[i].Name, out[i].File)
		}
		if out[i].Label == "" {
			out[i].Label = out[i].Name
		}
		out[i].Color = fleetColor(out[i].Name, out[i].Color)
	}
	return out, nil
}

// findFleet is the fleet a word names, nil for none.
func findFleet(fleets []machineFleet, word string) *machineFleet {
	for i := range fleets {
		if strings.EqualFold(fleets[i].Name, word) {
			return &fleets[i]
		}
	}
	return nil
}

// deviceWord is this machine's only fleet when word is this machine's own
// name: a fleet of its own is called that until it gets another name, so a
// command line written before (an agent's MCP entry, a script) goes on
// working once the fleet is renamed or joins its controller's. With a second
// fleet here the word says too little, and it is refused as before.
func deviceWord(fleets []machineFleet, word string) *machineFleet {
	if len(fleets) == 1 && fleets[0].own() && strings.EqualFold(word, platform.DeviceName("")) && !isCommandWord(word) {
		return &fleets[0]
	}
	return nil
}

// fleetsKeptApart is in the refusal of a command without its fleet word
// (fleetWord): lmice mcp check (mcpcheck.go) knows that refusal by it.
const fleetsKeptApart = "fleets, kept apart"

// fleetFree are the commands a machine of several fleets runs without a
// fleet word: about lmice itself or this machine's choice of fleets.
func fleetFree(name string, opts cli.Options) bool {
	if wantsCommandHelp(name, opts.Rest) {
		return true
	}
	switch name {
	case "mcp":
		// The check of the agents' lmice MCP entries (mcpcheck.go): about
		// this machine's agents, whichever fleet they serve.
		return len(opts.Rest) > 0 && opts.Rest[0] == "check"
	case "", "help", "--help", "-h", "version", "--version", "commands", "probe", "guide", "gui", "micedale":
		return name != "guide" || !opts.Fleet
	case "fleet":
		// fleet standalone, and a PC adding a fleet it reaches (reachsite.go).
		return len(opts.Rest) > 0 && (opts.Rest[0] == "standalone" || reachSiteWords(opts))
	case "tools":
		// Read-only release publish metadata (`lmice tools publish --info`)
		// resolves cleanly on multi-fleet PCs without requiring a fleet word.
		return len(opts.Rest) > 1 && opts.Rest[0] == "publish" && slices.Contains(opts.Rest[1:], "--info")
	case "uninstall":
		// lmice off this machine, every fleet's with it (each kept aside).
		return onlyThis(opts.Devices)
	case "server":
		// The administrator's step of an approved server join, which the
		// join starts through Windows' prompt (serverjoin.go): it does what
		// its request file says, on this PC alone.
		// The Local System run of the join's store step (serverjoinstore.go)
		// is started the same way, by a task the administrator's step made.
		return platform.NativeWindows && len(opts.Rest) > 1 && opts.Rest[0] == "join" && (opts.Rest[1] == "--elevated" || opts.Rest[1] == "--system-store")
	case "harden":
		// The administrator's step of an approved harden fix or undo
		// public-inbound (hardenpublic.go), started through Windows' prompt.
		return platform.NativeWindows && len(opts.Rest) > 0 && opts.Rest[0] == publicInboundElevated
	case "vault":
		// The window a generated passphrase is shown in (vault's and keys
		// protect's): lmice starts it itself, with a pipe handle, and it
		// shows only what that pipe carries (passphrasereveal_windows.go).
		return platform.NativeWindows && len(opts.Rest) > 1 && opts.Rest[0] == "passphrase" && opts.Rest[1] == "--show-once"
	}
	return false
}

// ownJob: the command line of one of this PC's own Task Scheduler jobs
// (schedulejobs.go, setupwindows.go, cleanwinemergency.go): Attention's run,
// the setup save, the 5-minute disk check and
// lmice.exe's own update. Their tasks name no fleet: a task made while the
// machine had one fleet stays as it was when a second one is added, and
// Task Scheduler did not show that lmice refused it (conhost --headless, the
// tasks' launcher before lmicew.exe, ends with 0 whatever lmice.exe ended
// with). So on a machine of several
// fleets they run in its own fleet, as `lmice OWN COMMAND` would.
func ownJob(name string, opts cli.Options) bool {
	if !platform.NativeWindows || opts.Fleet || len(opts.Devices) > 0 || len(opts.Rest) == 0 || opts.In != "" {
		return false
	}
	switch name {
	case "attention":
		return opts.Rest[0] == "notify"
	case "setup":
		return opts.Rest[0] == "save"
	case "tools":
		return opts.Rest[0] == "update"
	case "clean":
		// The 5-minute disk check (cleanwinemergency.go): only its own
		// line, --emergency --auto, never a clean typed by a person.
		return slices.Contains(opts.Rest, "--emergency") && slices.Contains(opts.Rest, "--auto")
	}
	return false
}

// ownHere: a command the fleet's controller would answer on a fleet device,
// which this PC answers itself, about itself, when no controller is asked:
// its own Attention (attentionlocal.go), lmice.exe's own tools
// (windowstools.go) and its checkouts (checkouts.go). In a fleet of this
// machine alone it runs here, as it does on a machine of one fleet.
func ownHere(name string, opts cli.Options) bool {
	if !platform.NativeWindows || opts.Fleet || !onlyThis(opts.Devices) {
		return false
	}
	switch name {
	case "attention":
		return true
	case "tools":
		return windowsReleaseWork(name, opts)
	case "checkouts":
		return onGoOnly(name, opts) == nil
	}
	return false
}

// fleetHere are the commands that work at this machine's keyboard even in
// a reached fleet: they reach that fleet's devices themselves.
func fleetHere(name string, opts cli.Options) bool {
	if wantsCommandHelp(name, opts.Rest) {
		return true
	}
	switch name {
	case "", "help", "--help", "-h", "version", "--version", "commands", "probe", "desktop", "open", "link", "gui":
		return true
	case "guide":
		return !opts.Fleet
	case "uninstall":
		return onlyThis(opts.Devices)
	case "server":
		return headPull(opts) || serverJoinHere(opts)
	case "tools":
		return len(opts.Rest) > 1 && opts.Rest[0] == "publish" && slices.Contains(opts.Rest[1:], "--info")
	}
	return false
}

// serverJoinHere: lmice server join on a Windows PC, which joins the
// server's WireGuard network from this PC itself (serverjoin.go), in
// whichever fleet the server is; never sent to that fleet's lmice.
func serverJoinHere(opts cli.Options) bool {
	return platform.NativeWindows && len(opts.Rest) > 0 && opts.Rest[0] == "join"
}

// fleetWord reads the fleet a command names (its first word, or --in),
// takes the word out of the command line, refuses a command that names
// none on a machine of several fleets, and narrows what lmice reads to that
// fleet. It returns the command line without the word.
func fleetWord(args []string, name string, opts cli.Options) ([]string, string, cli.Options, error) {
	fleets, err := machineFleets()
	if err != nil {
		return args, name, opts, err
	}
	if len(fleets) == 0 {
		return args, name, opts, nil
	}
	var chosen *machineFleet
	if f := cmp.Or(findFleet(fleets, name), deviceWord(fleets, name)); f != nil {
		args = append(append([]string{}, args[:opts.NameAt]...), args[opts.NameAt+1:]...)
		// As main parsed it: a fleet exec's or windows run's own words stay theirs.
		if name, opts, err = cli.ParseExecAware(args); err != nil {
			return args, name, opts, err
		}
		chosen = f
	}
	if opts.In != "" {
		if f := findFleet(fleets, opts.In); f != nil {
			if chosen != nil && chosen != f {
				return args, name, opts, cli.UsageError(fmt.Sprintf("the command names the fleet %s and --in names %s: name one", chosen.Name, f.Name))
			}
			chosen = f
		} else if len(fleets) > 1 || fleets[0].Kind == "own" {
			return args, name, opts, cli.UsageError(fmt.Sprintf("--in %s: this machine has no fleet of that name; %s", opts.In, fleetChoices(fleets)))
		}
	}
	if chosen == nil && ownJob(name, opts) {
		// This machine's own scheduled job runs in its own fleet, or, on a
		// machine of reached fleets only, in none of them.
		if !fleets[0].own() {
			fleetScope.scoped, fleetScope.fleet = true, nil
			return args, name, opts, nil
		}
		chosen = &fleets[0]
	}
	if chosen == nil {
		// With no fleet of its own, this machine's own reads (health, space,
		// ...: here, about this machine) belong to no fleet, so they need no
		// word; with one, they are that fleet's and are named like the rest.
		thisOnly := !fleets[0].own() && slices.Contains(localCommands(), name) && name != "desktop" && name != "open" && name != "link" && !reachWanted(name, opts)
		if len(fleets) > 1 && !fleetFree(name, opts) && !thisOnly && os.Getenv(reachedVar) == "" {
			return args, name, opts, cli.UsageError(fmt.Sprintf("this machine has %d %s: name the fleet first in every command (or with --in NAME), %s", len(fleets), fleetsKeptApart, fleetChoices(fleets)))
		}
		return args, name, opts, nil
	}
	this := platform.DeviceName("")
	for _, d := range opts.Devices {
		switch {
		case chosen.Reach != nil && chosen.Reach.names(d):
		case strings.EqualFold(d, this) && chosen.own():
		case strings.EqualFold(d, this) && fleets[0].own():
			return args, name, opts, cli.UsageError(fmt.Sprintf("-d %s is this machine, which belongs to the fleet %s, not %s: lmice %s %s", d, fleets[0].Name, chosen.Name, fleets[0].Name, name))
		case strings.EqualFold(d, this):
			// A machine of reached fleets only: its controller may read it
			// through its link.
		default:
			return args, name, opts, cli.UsageError(fmt.Sprintf("-d %s is not a device of the fleet %s (%s)", d, chosen.Name, fleetDevicesText(*chosen, this)))
		}
	}
	chosenFleet = chosen
	fleetScope.scoped, fleetScope.fleet = true, chosen.Reach
	if len(fleets) > 1 {
		// What lmice prints names this fleet in its commands (fleetnamed.go).
		fleetWordOut = chosen.Name
	}
	return args, name, opts, nil
}

// fleetChoices: "lmice acmefleet COMMAND (reached through server) or lmice
// workfleet COMMAND (this machine's own)".
func fleetChoices(fleets []machineFleet) string {
	parts := make([]string, len(fleets))
	for i, f := range fleets {
		parts[i] = "lmice " + f.Name + " COMMAND (" + fleetKindText(f) + ")"
	}
	return strings.Join(parts, " or ")
}

func fleetKindText(f machineFleet) string {
	switch f.Kind {
	case "own":
		return "this machine's own; its commands run here"
	case "member":
		return "this machine's fleet, through " + f.Via
	}
	return "reached one way, through " + f.Via
}

// fleetDevicesText names a fleet's devices, for a refused -d.
func fleetDevicesText(f machineFleet, this string) string {
	var names []string
	if f.own() {
		names = append(names, this)
	}
	if f.Reach != nil {
		for _, d := range f.Reach.Devices {
			names = append(names, d.Name)
		}
		names = append(names, f.Reach.Members...)
	}
	if len(names) == 0 {
		return "none"
	}
	return "its devices: " + strings.Join(names, ", ")
}

// fleetStrictRefusal: an own fleet of this machine alone has no controller,
// so a command that needs one is refused here, never sent to another fleet.
func fleetStrictRefusal(f machineFleet, name string) error {
	return cli.UsageError(fmt.Sprintf("lmice %s %s needs a controller, and the fleet %s is this machine alone (no reach list of its own yet), so it is refused here; it is never sent to another fleet of this machine. Here: %s", f.Name, name, f.Name, strings.Join(localCommands(), ", ")))
}

// fleetColor is the colour a fleet is shown in: its own (#RRGGBB), else
// one made from its name, the same everywhere (dark enough for white text).
func fleetColor(name, set string) string {
	if fleetColorPattern.MatchString(set) {
		return strings.ToLower(set)
	}
	h := fnv.New32a()
	h.Write([]byte(strings.ToLower(name)))
	hue := float64(h.Sum32() % 360)
	return hslHex(hue, 0.55, 0.36)
}

func hslHex(h, s, l float64) string {
	c := (1 - math.Abs(2*l-1)) * s
	x := c * (1 - math.Abs(math.Mod(h/60, 2)-1))
	m := l - c/2
	var r, g, b float64
	switch {
	case h < 60:
		r, g = c, x
	case h < 120:
		r, g = x, c
	case h < 180:
		g, b = c, x
	case h < 240:
		g, b = x, c
	case h < 300:
		r, b = x, c
	default:
		r, b = c, x
	}
	to8 := func(v float64) int { return int(math.Round((v + m) * 255)) }
	return fmt.Sprintf("#%02x%02x%02x", to8(r), to8(g), to8(b))
}

// fleetTag is "[acmefleet] " before a question or an error of a chosen fleet,
// in its colour where the stream takes it (colourOn); "" with no fleet
// chosen.
func fleetTag(stream *os.File) string {
	if chosenFleet == nil {
		return ""
	}
	tag := "[" + chosenFleet.Name + "]"
	if colourOn(stream) {
		c := chosenFleet.Color
		r, _ := strconv.ParseUint(c[1:3], 16, 8)
		g, _ := strconv.ParseUint(c[3:5], 16, 8)
		b, _ := strconv.ParseUint(c[5:7], 16, 8)
		tag = fmt.Sprintf("\x1b[1;97;48;2;%d;%d;%dm %s \x1b[0m", r, g, b, chosenFleet.Name)
	}
	return tag + " "
}

// colourOn: lmice writes colour on stream. Only a terminal that reads
// escape sequences gets it (an old Windows console that refused them would
// show raw codes, console_windows.go), and none under NO_COLOR or
// LMICE_PLAIN, as with the install line (install.ps1).
func colourOn(stream *os.File) bool {
	term := cli.Terminal(stream)
	return colourWanted(os.Getenv("NO_COLOR"), os.Getenv("LMICE_PLAIN"), term, term && ansiConsole(stream))
}

// colourWanted is colourOn's decision: colour not turned off, a terminal,
// and one that reads escape sequences.
func colourWanted(noColour, plain string, term, ansi bool) bool {
	return noColour == "" && plain == "" && term && ansi
}

// fleetGuide is what the guide of a machine of several fleets says first.
func fleetGuide() (rule string, fleets []machineFleet) {
	fleets, _ = machineFleets()
	if len(fleets) < 2 {
		return "", fleets
	}
	names := make([]string, len(fleets))
	for i, f := range fleets {
		names[i] = f.Name
	}
	return fmt.Sprintf("This machine has %d fleets, kept strictly apart (%s): name the fleet first in every command, %s; a command without it is refused (exit 2), a command of one fleet never runs in, reads or is sent to another, and -d names a device of that fleet only", len(fleets), strings.Join(names, ", "), fleetChoices(fleets)), fleets
}
