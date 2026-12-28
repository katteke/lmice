// lmice inventory: what is installed and running on each device, and how
// two devices compare (ADR 0069). A read-only probe lists, per category:
//
//   - packages: what the person installed (apt-mark manual minus the
//     installer's set, pacman -Qe, Homebrew formulae on request), with
//     versions;
//   - apps: Flatpak, Snap, Homebrew casks, /Applications on a Mac, a
//     Windows PC's packaged apps (MSIX, the Store's and others') with
//     their publisher;
//   - services: enabled system and user services and timers (launchd
//     agents on a Mac);
//   - containers: Docker containers and their images;
//   - programs: programs in ~/.local/bin (LinuxMice tools and others), mise's
//     shims (the programs mise installed) and,
//     on Linux, the ones put in /usr/local/bin and /usr/local/sbin after the
//     machine was made (by full path);
//   - repos: checkouts in the checkouts' folder (paths.go);
//   - runtimes: every node, bun, deno, python, php, go, rustc, java, ruby
//     and dotnet with its version (ADR 0092): the one each name runs on PATH
//     (plain name), every other copy in the usual places (nvm, mise, ~/.bun,
//     Homebrew, /usr, agent bundles under ~/.local/share, as `name @where`)
//     and inside running containers (`name @container:NAME`); every Chromium
//     build a tool downloaded for itself (Playwright, Puppeteer, Playwright's
//     images) as `chromium @where`, but not a Playwright build no installed
//     Playwright lists (lmice clean removes those); every Electron app, which
//     carries its own Chromium, as `electron @APPFOLDER`. `lmice inventory
//     runtimes --fleet` is the one-command check when an advisory names a
//     runtime, and what lmice eol judges.
//
// `compare A B` gives, per category and overall, how alike the two are
// (shared over everything either has) and how much of A's B has, with what
// only one has and where the versions differ. A program one lists is there
// on the other when a login shell finds it there by name (~/.cargo/bin,
// ~/go/bin, a system package's /usr/bin: OnPath). Runtimes are compared as a
// rebuild brings them back: a version manager's copies (nvm's, mise's) as
// one item per runtime with their versions, whichever manager holds them;
// a copy another tool keeps for itself is left out of the count, named
// with why (comparableRuntimes).
//
// Moved from Rust (ADR 0104) with the same text and the same JSON
// (linuxmice.inventory.v1). Each machine is read by a probe on it:
//
//   - this device: the probe in Go, in this process (Linux;
//     inventory_probe_linux.go);
//
//   - another Linux or macOS device or a server: one SSH call that runs
//     `lmice-go probe inventory` there, and the shell probe
//     (inventory-probe.sh, the one lmice sent before) where lmice-go is
//     missing, older than the probe, or has no Go probe for that system yet
//     (macOS and WSL);
//
//   - a plain Windows PC: inventory.ps1 in PowerShell over its own SSH.
//
//     lmice inventory [-d D]... [--fleet] [-o json]
//     lmice inventory compare A B [-o json]
//     lmice inventory unknown D [-o json]
//     lmice inventory carried D [-o json]
//     lmice inventory runtimes [-d D]... [--fleet] [-o json]
package main

import (
	_ "embed"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/probe"
	"maps"
	"math"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed inventory-probe.sh
var inventoryShellProbe string

//go:embed inventory.ps1
var inventoryWindowsProbe string

const (
	inventorySchema = "linuxmice.inventory.v1"
	// inventoryTimeout bounds one machine's answer, as lmice's did.
	inventoryTimeout = 60 * time.Second
	// inventoryProbeLimit stops the Go probe's own calls first, so one that
	// hangs still leaves an answer within inventoryTimeout.
	inventoryProbeLimit = 45 * time.Second
)

// inventoryCategories are the categories, in the order the text and the
// comparison show them.
var inventoryCategories = []string{"packages", "apps", "services", "containers", "programs", "repos", "runtimes"}

const inventoryOptions = `Per device: the packages the person installed (with versions), apps
(Flatpak, Snap, Homebrew casks, /Applications), enabled services and timers,
Docker containers, programs in ~/.local/bin and mise's shims and those put in /usr/local by
hand, code checkouts (in the fleet file's checkout_root, ~/Documents/github unless set), and runtimes. A Windows PC lists
its installed programs, packaged apps (MSIX, the Store's and others', with their
publisher), services that are not Windows' own, git
checkouts and runtimes.

Options:
  compare A B          how alike two devices are per category and overall, how
                       much of A's B has, what only one has and which versions
                       differ (an unreachable one is an error); read as a move
                       from A to B, which carries A's job, not its workbench
                       (ADR 0139, 0142). What only A has is lmice's miss (what
                       the job is and lmice reinstalls: packages, Flatpaks,
                       services, declared compose projects, kept and lmice's
                       own programs, and the runtimes, global tools and
                       programs a captured unit runs or the release host's
                       builds use, and mise when it installs one of them), by
                       hand (A's by_hand list, a carried download with no
                       checkable source), after sign-in (a
                       carried checkout cloned from its remote: one the entry
                       names, a unit or compose file uses, or a release
                       checkout), not carried (workbench: languages, runtimes,
                       global tools, programs from their own installers, apps,
                       checkouts nothing needs; listed, never a failure; the
                       entry's carry list brings one anyway), not a miss
                       (kernel and firmware packages, declared timers and
                       lmice's own settings a drill leaves off; not counted)
                       or unknown (carried, and no way back); the move passes
                       with no lmice miss and no unknown
  unknown D            what D's job needs that is in none of those groups: each
                       one to add to by_hand or to get a recipe for before D is
                       wiped (lmice fleet capture shows them), then the
                       workbench a move leaves
  carried D            which of D's setup file's mise, languages, runtimes,
                       checkouts and downloaded programs a move brings and
                       which it leaves (fleet rebuild installs only the
                       first); read from the fleet folder, D need not be up
  runtimes             only the runtimes (node, bun, deno, python, php, go,
                       rustc, java, ruby, dotnet, downloaded Chromium builds,
                       Electron apps) with their versions: the one on PATH,
                       every other copy (nvm, mise, Homebrew, /usr, agent
                       bundles) and the ones in running containers
  -d, --device D       a fleet device or server instead of this one (repeatable)
      --fleet          every fleet device (with runtimes: and every server)
  -o json              JSON: linuxmice.inventory.v1
      --config FILE    another fleet inventory file than this device's own
`

// InventoryReport is one machine's inventory. The field order is the JSON's.
type InventoryReport struct {
	Schema string `json:"schema_version"`
	Device string `json:"device"`
	// Status: ok, offline or error.
	Status string `json:"status"`
	Detail string `json:"detail"`
	// System is the package family: debian (dpkg: Debian, Ubuntu, Mint),
	// arch, macos or windows.
	System string `json:"system"`
	// OS is the distribution by name (Ubuntu 24.04.3 LTS); empty from an
	// older probe.
	OS string `json:"os"`
	// PackagesTotal is every installed package, the person's and the
	// system's.
	PackagesTotal uint64 `json:"packages_total"`
	// Items: category, then item, then its version ("" when unknown).
	Items map[string]map[string]string `json:"items"`
	// Packaged: a Windows PC's apps that are packaged (MSIX, the Store's
	// and others'), each by its package name in Items["apps"], with its
	// publisher.
	Packaged map[string]string `json:"packaged,omitempty"`
	// OnPath are the names of the programs a login shell finds there
	// (onPathFolders), listed or not: a compare counts a program the
	// other device lists as there when this one has it on PATH. Left out
	// of the JSON: it is the system's few thousand.
	OnPath map[string]bool `json:"-"`
}

type FleetInventory struct {
	Schema  string            `json:"schema_version"`
	Devices []InventoryReport `json:"devices"`
}

// CategoryDiff is one category of a comparison.
type CategoryDiff struct {
	Category string `json:"category"`
	ACount   int    `json:"a_count"`
	BCount   int    `json:"b_count"`
	Both     int    `json:"both"`
	// AlikePct: shared over everything either has, in percent.
	AlikePct int `json:"alike_pct"`
	// BHasOfAPct: how much of A's B also has, in percent.
	BHasOfAPct int      `json:"b_has_of_a_pct"`
	OnlyA      []string `json:"only_a"`
	OnlyB      []string `json:"only_b"`
	// VersionsDiffer: item, A's version, B's version.
	VersionsDiffer [][3]string `json:"versions_differ"`
	// LeftOut: what either side has that is not counted, each "NAME: why"
	// (a runtime another tool keeps for itself).
	LeftOut []string `json:"left_out,omitempty"`
	// What only A has, by who brings it back on a move (ADR 0139 and
	// 0142, inventorymove.go): lmice (a miss is lmice's bug), by hand,
	// after sign-in (a checkout of a remote that may need the new machine
	// signed in), workbench (not carried by choice, never a failure),
	// unknown (carried and in no group: it fails the move); NotAMiss
	// counts A's items in LeftOut. Present is Both.
	LmiceMiss   []string `json:"lmice_miss"`
	ByHand      []string `json:"by_hand"`
	AfterSignIn []string `json:"after_sign_in"`
	Workbench   []string `json:"workbench"`
	Unknown     []string `json:"unknown"`
	NotAMiss    int      `json:"not_a_miss"`
}

// MoveVerdict is a comparison read as a move from A to B (ADR 0139, 0142):
// it passes with no lmice miss and no unknown; the workbench never fails
// it.
type MoveVerdict struct {
	Passes      bool   `json:"passes"`
	LmiceMisses int    `json:"lmice_misses"`
	ByHand      int    `json:"by_hand"`
	AfterSignIn int    `json:"after_sign_in"`
	Workbench   int    `json:"workbench"`
	NotAMiss    int    `json:"not_a_miss"`
	Unknown     int    `json:"unknown"`
	Detail      string `json:"detail"`
}

type InventoryComparison struct {
	Schema     string         `json:"schema_version"`
	A          string         `json:"a"`
	B          string         `json:"b"`
	AlikePct   int            `json:"alike_pct"`
	BHasOfAPct int            `json:"b_has_of_a_pct"`
	AHasOfBPct int            `json:"a_has_of_b_pct"`
	Categories []CategoryDiff `json:"categories"`
	Detail     string         `json:"detail"`
	Move       MoveVerdict    `json:"move"`
}

// cmdInventory is `lmice inventory` in the command table (main.go): its help and how it runs.
var cmdInventory = Command{
	Name:       "inventory",
	About:      "What is installed and running on each device: the packages the person installed, apps, enabled services, containers, programs, code checkouts and runtimes with their versions (containers included); `compare A B` says how alike two devices are and what only one has, read as a move from A to B, which carries A's job and not its workbench (lmice's misses, by hand, after sign-in, not carried (workbench), unknown, and whether it passes), `unknown D` what D's job needs that no move would bring back and the workbench a move leaves, `carried D` which of D's setup file's languages, runtimes, checkouts and downloaded programs a rebuild installs, `runtimes` lists only the runtimes",
	Example:    "lmice inventory --device D; lmice inventory --fleet; lmice inventory compare A B; lmice inventory unknown D; lmice inventory carried D; lmice inventory runtimes --fleet",
	Data:       dataMachine,
	words:      true,
	options:    inventoryOptions,
	run:        runInventory,
	Systems:    []string{"windows", "mac"},
	Controller: true,
}

func runInventory(opts cli.Options, out io.Writer) error {
	verb, a, b, err := inventoryArgs(opts.Rest)
	if err != nil {
		return err
	}
	switch verb {
	case "compare":
		c, err := compareInventory(opts, a, b)
		if err != nil {
			return err
		}
		if opts.JSON {
			return cli.WriteJSON(out, c)
		}
		_, err = fmt.Fprintln(out, textInventoryComparison(c))
		return err
	case "unknown":
		return runInventoryUnknown(opts, a, out)
	case "carried":
		return runInventoryCarried(opts, a, out)
	case "runtimes":
		r, err := inventoryRuntimes(opts)
		if err != nil {
			return err
		}
		if opts.JSON {
			return cli.WriteJSON(out, r)
		}
		_, err = fmt.Fprintln(out, textRuntimes(r))
		return err
	}
	this, targets, err := reportTargets(opts, false)
	if err != nil {
		return err
	}
	reports := eachMachine(targets, func(m Machine) InventoryReport { return readInventory(m, this) })
	if opts.Fleet || len(opts.Devices) > 1 {
		fleet := FleetInventory{Schema: inventorySchema, Devices: reports}
		if opts.JSON {
			return cli.WriteJSON(out, fleet)
		}
		_, err = fmt.Fprintln(out, textFleetInventory(fleet))
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, reports[0])
	}
	_, err = fmt.Fprintln(out, textInventory(reports[0]))
	return err
}

// inventoryArgs reads what follows `inventory`: nothing, `compare A B` or
// `runtimes`, as lmice's clap took them.
func inventoryArgs(rest []string) (verb, a, b string, err error) {
	switch {
	case len(rest) == 0:
		return "", "", "", nil
	case rest[0] == "compare" && len(rest) == 3 && cli.PlainName(rest[1]) && cli.PlainName(rest[2]):
		return "compare", rest[1], rest[2], nil
	case rest[0] == "compare":
		return "", "", "", cli.UsageError("lmice inventory compare takes two device names: lmice inventory compare A B")
	case rest[0] == "unknown" && len(rest) == 2 && cli.PlainName(rest[1]):
		return "unknown", rest[1], "", nil
	case rest[0] == "unknown":
		return "", "", "", cli.UsageError("lmice inventory unknown takes one device name: lmice inventory unknown D")
	case rest[0] == "carried" && len(rest) == 2 && cli.PlainName(rest[1]):
		return "carried", rest[1], "", nil
	case rest[0] == "carried":
		return "", "", "", cli.UsageError("lmice inventory carried takes one device name: lmice inventory carried D")
	case rest[0] == "runtimes" && len(rest) == 1:
		return "runtimes", "", "", nil
	case rest[0] == "runtimes":
		return "", "", "", cli.UsageError(fmt.Sprintf("lmice inventory runtimes: unexpected %q (lmice inventory --help)", rest[1]))
	}
	return "", "", "", cli.UsageError(fmt.Sprintf("lmice inventory: unexpected %q (lmice inventory --help)", rest[0]))
}

// inventoryProbe is how inventory reads a machine.
func inventoryProbe() reportProbe {
	return reportProbe{
		local:   func() ([]string, error) { return inventoryFacts(inventoryProbeLimit) },
		shell:   inventoryShellProbe,
		remote:  inventoryRemoteScript(),
		windows: inventoryWindowsProbe,
		timeout: inventoryTimeout,
	}
}

// inventoryRemoteScript runs the machine's own lmice-go probe and falls back
// to the shell probe where there is no lmice-go, or one older than the
// probe (a roll reaches devices one by one), or no Go probe for its system.
// Both print the same facts.
func inventoryRemoteScript() string {
	return goProbeScript("inventory", inventoryShellProbe)
}

// readInventory is one machine's inventory, or why there is none. A
// device whose data stays on it (ADR 0120) is read without its
// repositories: the probe there leaves them out, and what still came (an
// older probe, a Windows PC) is dropped here before anything shows it.
func readInventory(m Machine, this string) InventoryReport {
	p := inventoryProbe()
	withhold := withholdsWork(m, this)
	p.shell, p.remote = checkoutsLine()+p.shell, checkoutsLine()+p.remote
	if withhold {
		p.shell = workWithheld + p.shell
		p.remote = workWithheld + p.remote
	}
	answer, status, detail := reportAnswer(m, this, p)
	if status != "" {
		return InventoryReport{Schema: inventorySchema, Device: m.ID, Status: status, Detail: detail, Items: map[string]map[string]string{}}
	}
	r := parseInventory(m.ID, answer)
	if withhold {
		r.Items["repos"] = map[string]string{}
		r.Detail = inventoryCounts(r) + "; its repositories are left out: its data stays on it (data = \"local\")"
	}
	return r
}

// parseInventory reads the facts a probe printed: system=, os=, total= and
// CATEGORY=NAME|VERSION, one a line. Other lines are skipped, and so is a
// name over 200 bytes.
func parseInventory(device, output string) InventoryReport {
	r := InventoryReport{Schema: inventorySchema, Device: device, Status: "ok", Items: map[string]map[string]string{}}
	for _, c := range inventoryCategories {
		r.Items[c] = map[string]string{}
	}
	for _, kv := range probe.Lines(output) {
		key, value := kv.Key, kv.Value
		switch {
		case key == "system":
			r.System = strings.TrimSpace(value)
		case key == "os":
			r.OS = strings.TrimSpace(value)
		case key == "total":
			r.PackagesTotal, _ = parseUint(strings.TrimSpace(value))
		case key == "onpath":
			if r.OnPath == nil {
				r.OnPath = map[string]bool{}
			}
			r.OnPath[strings.TrimSpace(value)] = true
		case key == "packaged":
			name, publisher, _ := strings.Cut(value, "|")
			if name = strings.TrimSpace(name); name != "" && len(name) <= 200 {
				if r.Packaged == nil {
					r.Packaged = map[string]string{}
				}
				r.Packaged[name] = strings.TrimSpace(publisher)
			}
		case r.Items[key] != nil:
			name, version, _ := strings.Cut(value, "|")
			if name = strings.TrimSpace(name); name != "" && len(name) <= 200 {
				r.Items[key][name] = strings.TrimSpace(version)
			}
		}
	}
	r.Detail = inventoryCounts(r)
	return r
}

// inventoryCounts is the detail line: how many of each category.
func inventoryCounts(r InventoryReport) string {
	counts := make([]string, len(inventoryCategories))
	for i, c := range inventoryCategories {
		counts[i] = fmt.Sprintf("%d %s", len(r.Items[c]), c)
	}
	return strings.Join(counts, ", ")
}

// inventoryRuntimes is `inventory runtimes`: only the runtimes, for this
// device, the ones -d names, or with --fleet every device and server.
func inventoryRuntimes(opts cli.Options) (FleetInventory, error) {
	this, targets, err := reportTargets(opts, true)
	if err != nil {
		return FleetInventory{}, err
	}
	reports := eachMachine(targets, func(m Machine) InventoryReport { return readInventory(m, this) })
	for i := range reports {
		r := &reports[i]
		runtimes, ok := r.Items["runtimes"]
		r.Items = map[string]map[string]string{}
		if ok {
			r.Items["runtimes"] = runtimes
		}
		if r.Status == "ok" {
			r.Detail = fmt.Sprintf("%d runtime(s)", len(runtimes))
		}
	}
	return FleetInventory{Schema: inventorySchema, Devices: reports}, nil
}

// compareInventory reads both machines at once and compares them; one that
// cannot be read is an error.
func compareInventory(opts cli.Options, a, b string) (InventoryComparison, error) {
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return InventoryComparison{}, err
	}
	var pair [2]Machine
	for i, name := range []string{a, b} {
		found, err := machinesFor(this, machines, cli.Options{Devices: []string{name}})
		if err != nil {
			return InventoryComparison{}, err
		}
		pair[i] = found[0]
	}
	reports := eachMachine(pair[:], func(m Machine) InventoryReport { return readInventory(m, this) })
	for _, r := range reports {
		if r.Status != "ok" {
			return InventoryComparison{}, fmt.Errorf("%s: %s (%s)", r.Device, r.Status, r.Detail)
		}
	}
	return compareInventoriesFor(reports[0], reports[1], loadMoveContext(a)), nil
}

// inventoryPercent is part of whole in percent, rounded; 100 of nothing.
func inventoryPercent(part, whole int) int {
	if whole == 0 {
		return 100
	}
	return int(math.Round(float64(part) / float64(whole) * 100))
}

func diffCategory(category string, a, b map[string]string) CategoryDiff {
	d := CategoryDiff{Category: category, ACount: len(a), BCount: len(b), OnlyA: []string{}, OnlyB: []string{}, VersionsDiffer: [][3]string{}}
	for _, name := range sortedKeys(a) {
		other, shared := b[name]
		if !shared {
			d.OnlyA = append(d.OnlyA, name)
		} else if version := a[name]; version != "" && other != "" && version != other {
			d.VersionsDiffer = append(d.VersionsDiffer, [3]string{name, version, other})
		}
	}
	for _, name := range sortedKeys(b) {
		if _, shared := a[name]; !shared {
			d.OnlyB = append(d.OnlyB, name)
		}
	}
	d.Both = len(a) - len(d.OnlyA)
	d.AlikePct = inventoryPercent(d.Both, len(a)+len(b)-d.Both)
	d.BHasOfAPct = inventoryPercent(d.Both, len(a))
	return d
}

// runtimeKeptBy says why a runtime copy is not counted when two devices
// are compared, "" when it is: a copy another tool downloaded or bundled
// for itself comes back with that tool, and one lmice moved aside is in
// no use.
func runtimeKeptBy(name string) string {
	_, where, ok := strings.Cut(name, " @")
	switch {
	case !ok, strings.HasPrefix(where, "container:"):
		return ""
	case strings.HasPrefix(name, "chromium @"):
		return "a browser build a tool downloaded for itself (Playwright, Puppeteer); its own install step downloads it again"
	case strings.HasPrefix(where, "~/.local/share/linuxmice/retired/"):
		return "in a folder lmice moved aside (retired), not in use"
	case strings.HasPrefix(where, "~/.local/share/mise/"):
		return ""
	case strings.HasPrefix(where, "~/.local/share/"), strings.HasPrefix(where, "~/.local/opt/"):
		return "bundled with a program (an agent CLI's own runtime); it comes back with that program"
	}
	return ""
}

// runtimeManaged is the item a version manager's copy is compared as
// (NAME from a version manager), "" for any other copy: nvm's and mise's
// copies of one runtime are one item with their versions, since a rebuild
// installs the runtime with the device's own manager at the versions it
// declares, not each folder.
func runtimeManaged(name string) string {
	runtime, where, ok := strings.Cut(name, " @")
	if !ok {
		return ""
	}
	for _, prefix := range []string{"~/.nvm/versions/" + runtime + "/", "~/.local/share/mise/installs/"} {
		if strings.HasPrefix(where, prefix) {
			return runtime + " (version manager)"
		}
	}
	return ""
}

// comparableRuntimes is a device's runtimes as compared: managed copies
// folded into one item each (their versions, sorted and comma separated),
// copies kept by another tool left out, each named with why.
func comparableRuntimes(items map[string]string) (map[string]string, []string) {
	out := map[string]string{}
	versions := map[string][]string{}
	var left []string
	for _, name := range sortedKeys(items) {
		if why := runtimeKeptBy(name); why != "" {
			left = append(left, name+": "+why)
			continue
		}
		if managed := runtimeManaged(name); managed != "" {
			if v := items[name]; v != "" && !slices.Contains(versions[managed], v) {
				versions[managed] = append(versions[managed], v)
			}
			out[managed] = ""
			continue
		}
		out[name] = items[name]
	}
	for name, v := range versions {
		sort.Strings(v)
		out[name] = strings.Join(v, ", ")
	}
	return out, left
}

// compareInventories compares a and b knowing nothing of how a's items
// come back (no fleet file entry, no capture).
func compareInventories(a, b InventoryReport) InventoryComparison {
	return compareInventoriesFor(a, b, moveContext{})
}

// compareInventoriesFor compares a and b, and reads it as a move from a to
// b with what ctx knows of a; judgeMove counts the totals.
func compareInventoriesFor(a, b InventoryReport, ctx moveContext) InventoryComparison {
	c := InventoryComparison{Schema: inventorySchema, A: a.Device, B: b.Device}
	for _, category := range inventoryCategories {
		aItems, bItems := a.Items[category], b.Items[category]
		var leftOut []string
		if category == "runtimes" {
			var aLeft, bLeft []string
			aItems, aLeft = comparableRuntimes(aItems)
			bItems, bLeft = comparableRuntimes(bItems)
			for _, l := range aLeft {
				leftOut = append(leftOut, a.Device+": "+l)
			}
			for _, l := range bLeft {
				leftOut = append(leftOut, b.Device+": "+l)
			}
		}
		if category == "programs" {
			bItems = foundOnPath(aItems, bItems, b.OnPath)
			aItems = foundOnPath(bItems, aItems, a.OnPath)
		}
		d := diffCategory(category, aItems, bItems)
		d.LeftOut = leftOut
		c.Categories = append(c.Categories, d)
	}
	judgeMove(&c, a, ctx)
	return c
}

// foundOnPath is items with each program of other's it lacks but has on
// its login PATH (onPath) added: a program a system package or rustup
// provides there is present, not a miss. A program named by its full path
// counts only there.
func foundOnPath(other, items map[string]string, onPath map[string]bool) map[string]string {
	out := map[string]string{}
	maps.Copy(out, items)
	for name := range other {
		if _, there := items[name]; !there && !strings.Contains(name, "/") && onPath[name] {
			out[name] = ""
		}
	}
	return out
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// sample is up to count names, then how many more.
func sample(names []string, count int) string {
	if len(names) <= count {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s (+%d more)", strings.Join(names[:count], ", "), len(names)-count)
}

func textInventory(r InventoryReport) string {
	if r.Status != "ok" {
		return fmt.Sprintf("%s: %s - %s", r.Device, r.Status, r.Detail)
	}
	system := r.OS
	if system == "" {
		system = r.System
	}
	lines := []string{fmt.Sprintf("%s (%s, %d packages in all): %s", r.Device, system, r.PackagesTotal, r.Detail)}
	for _, category := range inventoryCategories {
		var names []string
		for _, name := range sortedKeys(r.Items[category]) {
			// A runtime without its version says nothing.
			if version := r.Items[category][name]; category == "runtimes" && version != "" {
				name += " " + version
			}
			// A packaged app with its publisher.
			if publisher, ok := r.Packaged[name]; ok && category == "apps" && publisher != "" {
				name += " (" + publisher + ")"
			}
			names = append(names, name)
		}
		if len(names) > 0 {
			lines = append(lines, fmt.Sprintf("  %-11s %s", category, sample(names, 12)))
		}
	}
	return strings.Join(lines, "\n")
}

func textFleetInventory(f FleetInventory) string {
	texts := make([]string, len(f.Devices))
	for i, r := range f.Devices {
		texts[i] = textInventory(r)
	}
	return strings.Join(texts, "\n\n")
}

func textRuntimes(f FleetInventory) string {
	var lines []string
	for _, r := range f.Devices {
		if r.Status != "ok" {
			lines = append(lines, fmt.Sprintf("%s: %s - %s", r.Device, r.Status, r.Detail))
			continue
		}
		lines = append(lines, fmt.Sprintf("%s (%s)", r.Device, r.Detail))
		runtimes := r.Items["runtimes"]
		if len(runtimes) == 0 {
			lines = append(lines, "  none found")
		}
		for _, name := range sortedKeys(runtimes) {
			lines = append(lines, fmt.Sprintf("  %-52s %s", name, runtimes[name]))
		}
	}
	return strings.Join(lines, "\n")
}

func textInventoryComparison(c InventoryComparison) string {
	lines := []string{c.Detail, fmt.Sprintf("  %-11s %5s %5s %5s %6s %7s %6s %5s %8s %9s %7s %7s", "", c.A, c.B, "both", "alike", "b has a", "lmice", "hand", "sign-in", "workbench", "no miss", "unknown")}
	for _, d := range c.Categories {
		lines = append(lines, fmt.Sprintf("  %-11s %5d %5d %5d %5d%% %6d%% %6d %5d %8d %9d %7d %7d", d.Category, d.ACount, d.BCount, d.Both, d.AlikePct, d.BHasOfAPct, len(d.LmiceMiss), len(d.ByHand), len(d.AfterSignIn), len(d.Workbench), d.NotAMiss, len(d.Unknown)))
	}
	for _, d := range c.Categories {
		if len(d.OnlyA) > 0 {
			lines = append(lines, fmt.Sprintf("  only on %s (%s): %s", c.A, d.Category, sample(d.OnlyA, 15)))
		}
		if len(d.OnlyB) > 0 {
			lines = append(lines, fmt.Sprintf("  only on %s (%s): %s", c.B, d.Category, sample(d.OnlyB, 15)))
		}
		if len(d.VersionsDiffer) > 0 {
			var shown []string
			for i, v := range d.VersionsDiffer {
				if i == 8 {
					break
				}
				shown = append(shown, fmt.Sprintf("%s %s vs %s", v[0], v[1], v[2]))
			}
			lines = append(lines, fmt.Sprintf("  other versions (%s, %d): %s", d.Category, len(d.VersionsDiffer), strings.Join(shown, ", ")))
		}
		if len(d.LeftOut) > 0 {
			lines = append(lines, fmt.Sprintf("  not counted (%s, %d): %s", d.Category, len(d.LeftOut), sample(d.LeftOut, 4)))
		}
	}
	// The move's groups in full: each name is a bug to fix, a line for the
	// by_hand list or a sign-in to do, and one left out would be lost.
	for _, d := range c.Categories {
		for _, group := range []struct {
			what  string
			names []string
		}{{"lmice's miss", d.LmiceMiss}, {"unknown", d.Unknown}, {"by hand", d.ByHand}, {"after sign-in", d.AfterSignIn}, {"not carried (workbench)", d.Workbench}} {
			if len(group.names) > 0 {
				lines = append(lines, fmt.Sprintf("  %s (%s, %d): %s", group.what, d.Category, len(group.names), strings.Join(group.names, ", ")))
			}
		}
	}
	lines = append(lines, "  move: "+c.Move.Detail)
	return strings.Join(lines, "\n")
}

// parallelMap is fn of every item, at most workers at a time, in the
// items' order.
func parallelMap[T, R any](items []T, workers int, fn func(T) R) []R {
	results := make([]R, len(items))
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(workers, len(items)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				results[i] = fn(items[i])
			}
		}()
	}
	for i := range items {
		next <- i
	}
	close(next)
	wg.Wait()
	return results
}
