package main

// What a move carries (ADR 0139, amended by ADR 0142): a move carries the
// device's job, not its workbench. Every item the old device has falls into
// a group, and `inventory compare OLD NEW` names the group of each one the
// new device lacks:
//
//   - lmice: carried and reinstalled by lmice (packages from a package
//     manager, Flatpaks, services (declared ones, and the units packages
//     enable, since a capture declares those put there by hand), compose
//     projects the entry declares, programs the capture kept, lmice's own
//     tools, and what the job needs: a runtime, global tool or downloaded
//     program a unit runs, the release host's build toolchains, and mise
//     when it installs a carried language or runtime); a miss is a bug in
//     lmice;
//   - by hand: on the old device's by_hand list in the fleet file, or a
//     carried program with no checkable source;
//   - after sign-in: a carried checkout lmice clones from its recorded
//     remote; a private one comes back only once the new machine is signed
//     in to its host, since keys and passwords are never copied;
//   - workbench: not carried, by choice: languages and runtimes, global
//     tools, programs from their own installers, apps other than Flatpaks,
//     and checkouts no unit, compose file or release build needs and the
//     entry does not name. Listed, never a failure; the entry's carry list
//     brings one anyway;
//   - not a miss: a kernel, firmware or hardware-bound package, a declared
//     timer or lmice's own setting (a drill turns on none), a service a
//     drill leaves off; left out of the counts as the runtimes another
//     tool keeps are (LeftOut);
//   - unknown: carried, and lmice knows no way to bring it back (a unit
//     runs a program nothing installs, a container no entry declares). An
//     unknown fails the move.
//
// The move passes with no lmice miss and no unknown. `inventory unknown D`
// names D's unknowns among everything it has, which fleet capture shows,
// so the by_hand list is complete before the old machine is wiped.

import (
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/toml"
)

// moveContext is what is known of how the old device's items come back:
// its fleet file entry and what its capture saved in the fleet folder.
type moveContext struct {
	device fleetfile.Device
	// entry: the device has an entry in the fleet file.
	entry bool
	// releaseHost: the fleet's release_host is this device; its release
	// checkouts are the fleet's checkouts ([fleet] checkouts).
	releaseHost      bool
	releaseCheckouts []string
	// checkoutRoot: where the inventory finds checkouts (the fleet's
	// checkout_root, ~/Documents/github unless set).
	checkoutRoot string
	// downloaded: setup's [downloaded] entries by name and by bin, true
	// when it names a release file and its checksum.
	downloaded map[string]bool
	// setup: the setup file's languages, runtimes, repos and downloaded
	// programs (bin), which `inventory carried` sorts for a rebuild.
	setup setupFileForMove
	// repos: setup's [repos], folder to clone URL.
	repos map[string]string
	// released: setup's tools whose recipe has a release build, which the
	// setup step installs from the install site.
	released map[string]bool
	// globalBins: the links in ~/.local/bin of its global tools, to the
	// tool's name.
	globalBins map[string]string
	// scriptBins: those of a global tool that needs its own install
	// script, which a move never runs (deps globals apply leaves it out
	// while npm's ignore-scripts is on: by hand).
	scriptBins map[string]bool
	// globals: the device's global tools (deps globals); installers: the
	// runtimes and programs that install a carried one (uv, pipx, cargo
	// and Rust, bun, node), which a move then carries too.
	globals    []GlobalTool
	installers map[string]bool
	// kept: programs whose file the capture kept (~/.local/bin/NAME as
	// NAME, /usr/local/... by path).
	kept map[string]bool
	// needs: the paths the device's captured units (Exec*=,
	// WorkingDirectory=) and declared compose files name, home as ~;
	// runs: the programs those units start, by base name.
	needs []string
	runs  map[string]bool
}

// setupFileForMove is the part of a setup file (lmice setup save) a move's
// verdict reads.
type setupFileForMove struct {
	// Tools: the lmice tools installed there, which the setup step
	// installs again (a release where the recipe has one).
	Tools      []string          `toml:"tools"`
	Languages  []string          `toml:"languages"`
	Runtimes   []string          `toml:"runtimes"`
	Repos      map[string]string `toml:"repos"`
	Downloaded map[string]struct {
		URL    string `toml:"url"`
		SHA256 string `toml:"sha256"`
		Bin    string `toml:"bin"`
	} `toml:"downloaded"`
}

// loadMoveContext reads device's fleet file entry, its setup file, global
// tools, kept programs and unit files from the fleet folder. What is
// missing is simply not known: its items fall to unknown or workbench.
func loadMoveContext(device string) moveContext {
	ctx := moveContext{downloaded: map[string]bool{}, released: map[string]bool{}, repos: map[string]string{}, globalBins: map[string]string{}, scriptBins: map[string]bool{}, kept: map[string]bool{}, runs: map[string]bool{}, checkoutRoot: "~/Documents/github"}
	if l, err := loadFleetFile(); err == nil {
		if root := l.File.Fleet.CheckoutRoot; root != "" {
			ctx.checkoutRoot = strings.TrimSuffix(root, "/")
		}
		for _, d := range l.File.Device {
			if d.Name == device {
				ctx.device, ctx.entry = d, true
			}
		}
		if f := l.File.Fleet; f.ReleaseHost == device {
			ctx.releaseHost = true
			for _, name := range strings.Split(f.Checkouts, ",") {
				if name = strings.TrimSpace(name); name != "" {
					ctx.releaseCheckouts = append(ctx.releaseCheckouts, name)
				}
			}
		}
	}
	dir := filepath.Join(fleetfile.Dir(), "devices", device)
	if raw, err := os.ReadFile(filepath.Join(dir, "linuxmice", "setup.toml")); err == nil {
		if doc, err := toml.Parse(string(raw)); err == nil {
			var setup setupFileForMove
			if _, err := toml.Decode(doc, &setup); err == nil {
				ctx.setup = setup
				if setup.Repos != nil {
					ctx.repos = setup.Repos
				}
				for _, name := range setup.Tools {
					if r, err := findToolRecipe(name); err == nil && r.Release != "" {
						ctx.released[name] = true
					}
				}
				for name, d := range setup.Downloaded {
					checkable := d.URL != "" && d.SHA256 != ""
					ctx.downloaded[name] = checkable
					if d.Bin != "" {
						ctx.downloaded[d.Bin] = checkable
					}
				}
			}
		}
	}
	if tools, err := readGlobalsFile(globalsFile(device)); err == nil {
		ctx.globals = tools
		for _, g := range tools {
			for _, bin := range g.Bins {
				link, _, _ := strings.Cut(bin, "=")
				ctx.globalBins[link] = g.Name
				ctx.scriptBins[link] = g.InstallScript
			}
		}
		// A tool with no recorded links is its program of its own name.
		for _, g := range tools {
			for _, p := range g.programs() {
				if ctx.globalBins[p] == "" {
					ctx.globalBins[p] = g.Name
				}
			}
		}
	}
	for _, folder := range []string{"files/home/.local/bin", "files/root/usr/local/bin", "files/root/usr/local/sbin"} {
		entries, _ := os.ReadDir(filepath.Join(dir, folder))
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if after, ok := strings.CutPrefix(folder, "files/root"); ok {
				ctx.kept[after+"/"+e.Name()] = true
			} else {
				ctx.kept[e.Name()] = true
			}
		}
	}
	// The units the capture kept, the ones a rebuild puts back and turns
	// on: what they run and where is the job's.
	filepath.WalkDir(filepath.Join(dir, "files"), func(p string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() || !strings.Contains(filepath.ToSlash(p), "/systemd/") {
			return nil
		}
		if raw, err := os.ReadFile(p); err == nil {
			ctx.readUnit(string(raw))
		}
		return nil
	})
	for _, entry := range ctx.device.Compose {
		if _, files, ok := strings.Cut(entry, ":"); ok {
			for _, f := range strings.Split(files, ",") {
				ctx.needs = append(ctx.needs, ctx.homeAsTilde(f))
			}
		}
	}
	// Last: whether a global tool is carried reads the units' needs.
	installers := map[string]bool{}
	for _, g := range ctx.globals {
		if ctx.carriedTool(g) {
			for _, name := range toolInstallers[g.Kind] {
				installers[name] = true
			}
		}
	}
	ctx.installers = installers
	return ctx
}

// toolInstallers are the runtimes and programs, as the inventory names
// them, that install a global tool of each kind (deps globals apply).
var toolInstallers = map[string][]string{
	"npm":   {"node", "npm"},
	"bun":   {"bun"},
	"uv":    {"uv"},
	"pipx":  {"pipx"},
	"cargo": {"cargo", "rustc"},
}

// carriedTool: a move carries the global tool (ADR 0142): carry names the
// tool, or one of its programs is carried (a unit runs it, carry names it).
func (ctx moveContext) carriedTool(g GlobalTool) bool {
	if slices.Contains(ctx.device.Carry, g.Name) {
		return true
	}
	for _, p := range g.programs() {
		if ctx.carried("programs", p) {
			return true
		}
	}
	return false
}

// homeAsTilde writes a path the way the inventory writes one: the home
// (systemd's %h, or the entry's home) as ~.
func (ctx moveContext) homeAsTilde(p string) string {
	p = strings.Trim(p, `'"`)
	if rest, ok := strings.CutPrefix(p, "%h"); ok {
		return "~" + rest
	}
	if home := strings.TrimSuffix(ctx.device.Home, "/"); home != "" && (p == home || strings.HasPrefix(p, home+"/")) {
		return "~" + strings.TrimPrefix(p, home)
	}
	return p
}

// unitKeys are the settings of a unit whose paths the job needs.
var unitKeys = []string{"ExecStart", "ExecStartPre", "ExecStartPost", "ExecStop", "ExecStopPost", "ExecReload", "ExecCondition", "WorkingDirectory"}

// readUnit adds what one unit file (or drop-in) runs and where: every
// path in its Exec*= and WorkingDirectory= lines, and each program it
// starts (the first word, or env's program).
func (ctx *moveContext) readUnit(text string) {
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || !slices.Contains(unitKeys, key) {
			continue
		}
		words := strings.Fields(strings.TrimLeft(value, "-@:+!|"))
		first := true
		for _, w := range words {
			if _, after, ok := strings.Cut(w, "="); ok && !strings.HasPrefix(w, "/") {
				w = after
			}
			w = strings.Trim(w, `'"();&|`)
			if strings.HasPrefix(w, "/") || strings.HasPrefix(w, "~/") || strings.HasPrefix(w, "%h") {
				ctx.needs = append(ctx.needs, ctx.homeAsTilde(w))
			}
			if key == "WorkingDirectory" || !first || w == "" {
				continue
			}
			if base := path.Base(w); base != "env" {
				ctx.runs[base] = true
				first = false
			}
		}
	}
}

// rustupPrograms are the programs rustup's Rust installs (its proxies in
// ~/.cargo/bin). A cargo-NAME built or installed by hand is no part of
// Rust: it is a global tool (cargo install) or the workbench.
const rustupPrograms = `cargo|cargo-clippy|cargo-fmt|cargo-miri|clippy-driver|rls|rust-analyzer|rust-gdb|rust-gdbgui|rust-lldb|rustc|rustdoc|rustfmt|rustup`

// releaseToolchains are the programs and runtimes the release host's
// release builds use (releasepublish.go: go, cargo with rustup's Rust).
var releaseToolchains = regexp.MustCompile(`^(go|gofmt|` + rustupPrograms + `)$`)

// runtimeBase is a runtime item's program (`node` of `node @~/x`,
// `node (version manager)` and `node`), and where it is (`~/x`), "" when
// the inventory gives no place.
func runtimeBase(name string) (base, where string) {
	base, where, _ = strings.Cut(name, " @")
	base, _, _ = strings.Cut(base, " (")
	return base, where
}

// languageRuntime is a setup language's or mise runtime's program as the
// inventory names its runtime.
func languageRuntime(name string) string {
	switch name {
	case "rust":
		return "rustc"
	case "python":
		return "python3"
	}
	return name
}

// under: one of the paths the job needs is p or lies in it.
func (ctx moveContext) under(p string) bool {
	p = strings.TrimSuffix(p, "/")
	for _, n := range ctx.needs {
		if n == p || strings.HasPrefix(n, p+"/") {
			return true
		}
	}
	return false
}

// carriedRuntime: the job needs runtime base (a unit runs it or a program
// in its folders, it is a release build's toolchain), or carry names it.
func (ctx moveContext) carriedRuntime(base string) bool {
	if ctx.runs[base] || ctx.installers[base] || slices.Contains(ctx.device.Carry, base) || ctx.releaseHost && releaseToolchains.MatchString(base) {
		return true
	}
	for _, folder := range []string{"~/.local/share/mise/installs/" + base, "~/.nvm/versions/" + base, "~/.local/share/mise/shims/" + base} {
		if ctx.under(folder) {
			return true
		}
	}
	return false
}

// setupRuntimeCarried: the setup file's language or mise runtime (go, uv)
// is the job's (a unit runs it, it installs a carried global tool, the
// release builds use it) or carry names it.
func (ctx moveContext) setupRuntimeCarried(name string) bool {
	return slices.Contains(ctx.device.Carry, name) || ctx.carriedRuntime(languageRuntime(name))
}

// carriesMise: a move carries mise itself when it carries one of the setup
// file's languages or runtimes, which mise installs and makes the default
// (ADR 0142), or carry names it. The setup step installs it from a
// checked source before them.
func (ctx moveContext) carriesMise() bool {
	if slices.Contains(ctx.device.Carry, "mise") {
		return true
	}
	for _, l := range ctx.setup.Languages {
		if ctx.setupRuntimeCarried(l) {
			return true
		}
	}
	for _, rt := range ctx.setup.Runtimes {
		name, _, _ := strings.Cut(rt, "@")
		if slices.Contains(ctx.device.Carry, rt) || ctx.setupRuntimeCarried(name) {
			return true
		}
	}
	return false
}

// setupDownloadsMise: the setup file brings mise as a downloaded program
// of its own ([downloaded.NAME] with bin = "mise", or a package file
// [downloaded.mise]), which then stands for it (setuplinux.go's usesMise).
func (ctx moveContext) setupDownloadsMise() bool {
	for name, d := range ctx.setup.Downloaded {
		if d.Bin == "mise" || name == "mise" {
			return true
		}
	}
	return false
}

// carried: the item is the device's job, as ADR 0142 counts it. Packages,
// Flatpaks, services and containers are judged by their own rules
// (moveGroup); this answers for programs, checkouts and runtimes, which
// are the workbench unless the job needs them or carry names them.
func (ctx moveContext) carried(category, name string) bool {
	if slices.Contains(ctx.device.Carry, name) {
		return true
	}
	switch category {
	case "programs":
		if strings.HasPrefix(name, "/") {
			return ctx.under(name)
		}
		if tool := ctx.globalBins[name]; tool != "" && slices.Contains(ctx.device.Carry, tool) {
			return true
		}
		if name == "mise" && ctx.carriesMise() {
			return true
		}
		return ctx.installers[name] || ctx.under("~/.local/bin/"+name) || ctx.under("~/.local/share/mise/shims/"+name) || ctx.releaseHost && releaseToolchains.MatchString(name)
	case "repos":
		if ctx.releaseHost && slices.Contains(ctx.releaseCheckouts, name) {
			return true
		}
		for _, c := range ctx.device.Checkouts {
			if _, p, ok := fleetfile.CheckoutEntry(c); ok && filepath.Base(p) == name {
				return true
			}
		}
		return ctx.under(ctx.checkoutRoot + "/" + name)
	case "runtimes":
		base, where := runtimeBase(name)
		if where != "" && !strings.HasPrefix(where, "container:") {
			return ctx.under(where) || ctx.carriedRuntime(base) && !strings.HasPrefix(where, "~/.local/share/") && !strings.HasPrefix(where, "~/.local/opt/")
		}
		return ctx.carriedRuntime(base)
	case "apps":
		return false
	}
	return false
}

// kernelPackage: a package bound to the machine's kernel, firmware or
// hardware, which the new machine's own install brings for its hardware.
func kernelPackage(name string) bool {
	return name == "linux" || strings.HasPrefix(name, "linux-") || strings.HasPrefix(name, "firmware-") ||
		strings.HasSuffix(name, "-firmware") || strings.HasSuffix(name, "-microcode")
}

// ownSettingUnits are lmice's own settings and the boot unit each makes
// (fleetfile.rs's OWN_SETTINGS).
var ownSettingUnits = map[string]string{"harden": "lmice-harden.service", "virtual-display": "lmice-virtual-display.service"}

// serviceUnit is a services item's kind (system, user) and unit.
func serviceUnit(item string) (kind, unit string) {
	kind, unit, _ = strings.Cut(item, ":")
	return kind, unit
}

// declaredUnit: the device's entry turns the unit on (system_services,
// services; a user service may be written without .service), or its own
// schedules make it (lmice-NAME.timer).
func (ctx moveContext) declaredUnit(item string) bool {
	kind, unit := serviceUnit(item)
	d := ctx.device
	switch kind {
	case "system":
		return slices.Contains(d.SystemServices, unit)
	case "user":
		for _, s := range d.Services {
			if s == unit || s+".service" == unit {
				return true
			}
		}
		for _, s := range d.Schedules {
			if unit == "lmice-"+s+".timer" {
				return true
			}
		}
	}
	return false
}

// notAMiss says why an item the old device has and the new one lacks is no
// miss, "" when it may be one.
func (ctx moveContext) notAMiss(category, name string) string {
	switch category {
	case "packages":
		if kernelPackage(name) {
			return "kernel, firmware or hardware-bound: the new machine's own install brings what its hardware needs"
		}
		if name == "git" {
			return "lmice needs it and has it on every machine it set up; there it can come as another package's dependency, which is not listed as installed on purpose"
		}
	case "services":
		kind, unit := serviceUnit(name)
		for _, setting := range ctx.device.Settings {
			if kind == "system" && ownSettingUnits[setting] == unit {
				return "lmice's own setting " + setting + ", turned on by its own command; a drill turns on none"
			}
		}
		if strings.HasSuffix(unit, ".timer") && ctx.declaredUnit(name) {
			return "a declared timer: a drill turns on no timers, a rebuild does"
		}
		if slices.Contains(ctx.device.NotInDrill, unit) || slices.Contains(ctx.device.NotInDrill, strings.TrimSuffix(unit, ".service")) {
			return "left off in a drill (not_in_drill)"
		}
	}
	return ""
}

// runtimeProgram: a program a runtime brings (Python's, Node's, Rust's,
// Go's, Bun's, uv's), which comes back with its runtime.
var runtimeProgram = regexp.MustCompile(`^((python|pip|pydoc|idle|2to3)[0-9.]*(-[0-9.]+)?(-config)?|node|npm|npx|corepack|` + rustupPrograms + `|go|gofmt|bun|bunx|deno|uv|uvx)$`)

// The groups of an item the old device has that is not a miss.
const (
	groupLmice       = "lmice"
	groupByHand      = "by hand"
	groupAfterSignIn = "after sign-in"
	groupWorkbench   = "workbench"
	groupUnknown     = "unknown"
)

// moveGroup is the group of an item the old device has that is not a miss.
func (ctx moveContext) moveGroup(category, name, version string) string {
	if slices.Contains(ctx.device.ByHand, name) {
		return groupByHand
	}
	downloaded := func() string {
		checkable, ok := ctx.downloaded[name]
		switch {
		case !ok:
			return ""
		case checkable:
			return groupLmice
		}
		return groupByHand
	}
	switch category {
	case "packages":
		if g := downloaded(); g != "" {
			return g
		}
		// A package manager records it.
		return groupLmice
	case "apps":
		if strings.HasPrefix(name, "flatpak:") {
			return groupLmice
		}
		return groupWorkbench
	case "services":
		// A declared unit is turned on by a rebuild; any other enabled one
		// is a package's own, enabled by its install, since a capture
		// declares the units whose files were put there by hand.
		return groupLmice
	case "containers":
		// A compose project names its containers PROJECT-SERVICE-N, or as
		// its file says (container_name), often the project's own name.
		for _, entry := range ctx.device.Compose {
			if project, _, ok := strings.Cut(entry, ":"); ok && (name == project || strings.HasPrefix(name, project+"-")) {
				return groupLmice
			}
		}
	case "programs":
		// lmice's own and what the entry's files keep are always carried:
		// a version is the commit of a tool lmice installed (lmice tools),
		// lmice-NAME comes with lmice's own install, and a tool of the
		// setup file with a release build comes from the install site.
		if version != "" || strings.HasPrefix(name, "lmice-") || ctx.kept[name] || slices.Contains(ctx.device.Tools, name) || ctx.released[name] {
			return groupLmice
		}
		if !ctx.carried(category, name) {
			return groupWorkbench
		}
		if g := downloaded(); g != "" {
			return g
		}
		if ctx.scriptBins[name] {
			return groupByHand
		}
		// mise: the setup step installs it from the system's package or
		// mise's signed apt repository, before the versions it installs.
		if ctx.globalBins[name] != "" || runtimeProgram.MatchString(name) || name == "mise" {
			return groupLmice
		}
	case "repos":
		if !ctx.carried(category, name) {
			return groupWorkbench
		}
		if ctx.repos[name] != "" {
			return groupAfterSignIn
		}
		for _, c := range ctx.device.Checkouts {
			if _, p, ok := fleetfile.CheckoutEntry(c); ok && filepath.Base(p) == name {
				return groupAfterSignIn
			}
		}
	case "runtimes":
		if !ctx.carried(category, name) {
			return groupWorkbench
		}
		// The one on PATH, a version manager's, the system's, one inside a
		// container or an app's under /opt (its package's) come back with
		// what brought them; one unpacked by hand elsewhere does not.
		_, where, copied := strings.Cut(name, " @")
		if !copied || strings.HasSuffix(name, " (version manager)") || where == "/usr" || strings.HasPrefix(where, "container:") || strings.HasPrefix(where, "/opt/") {
			return groupLmice
		}
	}
	return groupUnknown
}

// judgeMove sorts what only the old device (A) has: what is no miss leaves
// the counts (LeftOut, as A's), the rest goes to its group. The verdict
// sums every category.
func judgeMove(c *InventoryComparison, a InventoryReport, ctx moveContext) {
	v := &c.Move
	aTotal, bTotal, both := 0, 0, 0
	for i := range c.Categories {
		d := &c.Categories[i]
		d.LmiceMiss, d.ByHand, d.AfterSignIn, d.Workbench, d.Unknown = []string{}, []string{}, []string{}, []string{}, []string{}
		for _, l := range d.LeftOut {
			if strings.HasPrefix(l, c.A+": ") {
				d.NotAMiss++
			}
		}
		var still []string
		for _, name := range d.OnlyA {
			if why := ctx.notAMiss(d.Category, name); why != "" {
				d.LeftOut = append(d.LeftOut, c.A+": "+name+": "+why)
				d.NotAMiss++
				d.ACount--
				continue
			}
			still = append(still, name)
			switch ctx.moveGroup(d.Category, name, a.Items[d.Category][name]) {
			case groupLmice:
				d.LmiceMiss = append(d.LmiceMiss, name)
			case groupByHand:
				d.ByHand = append(d.ByHand, name)
			case groupAfterSignIn:
				d.AfterSignIn = append(d.AfterSignIn, name)
			case groupWorkbench:
				d.Workbench = append(d.Workbench, name)
			default:
				d.Unknown = append(d.Unknown, name)
			}
		}
		if still == nil {
			still = []string{}
		}
		d.OnlyA = still
		d.AlikePct = inventoryPercent(d.Both, d.ACount+d.BCount-d.Both)
		d.BHasOfAPct = inventoryPercent(d.Both, d.ACount)
		aTotal, bTotal, both = aTotal+d.ACount, bTotal+d.BCount, both+d.Both
		v.LmiceMisses += len(d.LmiceMiss)
		v.ByHand += len(d.ByHand)
		v.AfterSignIn += len(d.AfterSignIn)
		v.Workbench += len(d.Workbench)
		v.Unknown += len(d.Unknown)
		v.NotAMiss += d.NotAMiss
	}
	c.AlikePct = inventoryPercent(both, aTotal+bTotal-both)
	c.BHasOfAPct = inventoryPercent(both, aTotal)
	c.AHasOfBPct = inventoryPercent(both, bTotal)
	c.Detail = fmt.Sprintf("%s and %s are %d%% alike; %s has %d%% of what %s has, %s has %d%% of %s's", c.A, c.B, c.AlikePct, c.B, c.BHasOfAPct, c.A, c.A, c.AHasOfBPct, c.B)
	v.Passes = v.LmiceMisses == 0 && v.Unknown == 0
	verdict := "passes"
	if !v.Passes {
		verdict = fmt.Sprintf("fails: %d lmice miss(es), %d unknown", v.LmiceMisses, v.Unknown)
	}
	v.Detail = fmt.Sprintf("the move from %s to %s %s; %d by hand, %d after sign-in, %d not carried (workbench), %d not a miss. Secrets and keys are entered or made again on the new machine, never copied or compared", c.A, c.B, verdict, v.ByHand, v.AfterSignIn, v.Workbench, v.NotAMiss)
	if !ctx.entry {
		v.Detail += fmt.Sprintf("; %s has no entry in the fleet file, so no by_hand or carry list or declared services were read", c.A)
	}
}

// UnknownReport is `inventory unknown D`: what D has that falls in none of
// a move's groups, and what a move leaves by choice (the workbench).
type UnknownReport struct {
	Schema string `json:"schema_version"`
	Device string `json:"device"`
	// Unknown: category, then its unknown items.
	Unknown map[string][]string `json:"unknown"`
	Count   int                 `json:"count"`
	// Workbench: category, then the items a move does not carry (ADR
	// 0142); never a failure.
	Workbench      map[string][]string `json:"workbench"`
	WorkbenchCount int                 `json:"workbench_count"`
	Detail         string              `json:"detail"`
}

// unknownItems sorts everything r has and keeps what is in no group, and
// apart the workbench.
func unknownItems(r InventoryReport, ctx moveContext) UnknownReport {
	u := UnknownReport{Schema: inventorySchema, Device: r.Device, Unknown: map[string][]string{}, Workbench: map[string][]string{}}
	for _, category := range inventoryCategories {
		items := r.Items[category]
		if category == "runtimes" {
			items, _ = comparableRuntimes(items)
		}
		for _, name := range sortedKeys(items) {
			if ctx.notAMiss(category, name) != "" {
				continue
			}
			switch ctx.moveGroup(category, name, items[name]) {
			case groupUnknown:
				u.Unknown[category] = append(u.Unknown[category], name)
				u.Count++
			case groupWorkbench:
				u.Workbench[category] = append(u.Workbench[category], name)
				u.WorkbenchCount++
			}
		}
	}
	if u.Count == 0 {
		u.Detail = fmt.Sprintf("everything %s carries is reinstalled by lmice, by hand or after sign-in", r.Device)
	} else {
		u.Detail = fmt.Sprintf("%d item(s) %s's job needs that lmice does not reinstall and its by_hand list does not name: add each to by_hand in its fleet file entry, or ask for a recipe, before the machine is wiped", u.Count, r.Device)
	}
	u.Detail += fmt.Sprintf("; %d not carried (workbench: languages, runtimes, global tools, programs from their own installers, apps, checkouts nothing needs), which a move never installs unless the entry's carry list names one", u.WorkbenchCount)
	if !ctx.entry {
		u.Detail += fmt.Sprintf("; %s has no entry in the fleet file", r.Device)
	}
	return u
}

func textUnknown(u UnknownReport) string {
	lines := []string{u.Detail}
	for _, category := range inventoryCategories {
		if names := u.Unknown[category]; len(names) > 0 {
			lines = append(lines, fmt.Sprintf("  %-11s %s", category, strings.Join(names, ", ")))
		}
	}
	if u.WorkbenchCount > 0 {
		lines = append(lines, "not carried (workbench):")
		for _, category := range inventoryCategories {
			if names := u.Workbench[category]; len(names) > 0 {
				lines = append(lines, fmt.Sprintf("  %-11s %s", category, strings.Join(names, ", ")))
			}
		}
	}
	return strings.Join(lines, "\n")
}

// runInventoryUnknown is `inventory unknown D`.
func runInventoryUnknown(opts cli.Options, device string, out io.Writer) error {
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	found, err := machinesFor(this, machines, cli.Options{Devices: []string{device}})
	if err != nil {
		return err
	}
	r := readInventory(found[0], this)
	if r.Status != "ok" {
		return fmt.Errorf("%s: %s (%s)", r.Device, r.Status, r.Detail)
	}
	u := unknownItems(r, loadMoveContext(device))
	if opts.JSON {
		return cli.WriteJSON(out, u)
	}
	_, err = fmt.Fprintln(out, textUnknown(u))
	return err
}

// SetupItemRef is one item of a setup file, as setup's report names it
// (kind: language, runtime, default, repo, program).
type SetupItemRef struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// CarriedReport is `inventory carried D`: which of the workbench parts of
// D's setup file a move brings (the job needs them, or carry names them)
// and which it leaves out. A rebuild's setup step installs none of the
// latter. Read from the fleet folder alone: D need not be up.
type CarriedReport struct {
	Schema    string         `json:"schema_version"`
	Device    string         `json:"device"`
	Carry     []string       `json:"carry"`
	Carried   []SetupItemRef `json:"carried"`
	Workbench []SetupItemRef `json:"workbench"`
	Detail    string         `json:"detail"`
}

// carriedSetup sorts the setup file's languages, runtimes (and the mise
// defaults they make), repos and downloaded programs.
func carriedSetup(device string, ctx moveContext) CarriedReport {
	r := CarriedReport{Schema: inventorySchema, Device: device, Carry: ctx.device.Carry, Carried: []SetupItemRef{}, Workbench: []SetupItemRef{}}
	if r.Carry == nil {
		r.Carry = []string{}
	}
	add := func(kind, name string, carried bool) {
		if carried {
			r.Carried = append(r.Carried, SetupItemRef{kind, name})
		} else {
			r.Workbench = append(r.Workbench, SetupItemRef{kind, name})
		}
	}
	// mise first: the setup step installs it before what it installs.
	if (len(ctx.setup.Languages) > 0 || len(ctx.setup.Runtimes) > 0) && !ctx.setupDownloadsMise() {
		add("program", "mise", ctx.carriesMise())
	}
	for _, l := range ctx.setup.Languages {
		add("language", l, ctx.setupRuntimeCarried(l))
	}
	defaults := map[string]bool{}
	for _, rt := range ctx.setup.Runtimes {
		name, _, _ := strings.Cut(rt, "@")
		carried := slices.Contains(ctx.device.Carry, rt) || ctx.setupRuntimeCarried(name)
		add("runtime", rt, carried)
		defaults[name] = defaults[name] || carried
	}
	for _, name := range sortedBoolKeys(defaults) {
		add("default", name, defaults[name])
	}
	for _, dir := range sortedKeys(ctx.setup.Repos) {
		add("repo", dir, ctx.carried("repos", dir))
	}
	var programs []string
	for name, d := range ctx.setup.Downloaded {
		if d.Bin != "" {
			programs = append(programs, name)
		}
	}
	slices.Sort(programs)
	for _, name := range programs {
		bin := ctx.setup.Downloaded[name].Bin
		add("program", name, slices.Contains(ctx.device.Carry, name) || ctx.carried("programs", bin))
	}
	r.Detail = fmt.Sprintf("a move to %s's role installs %d of its setup's languages, runtimes, checkouts and downloaded programs (its job's, or named in carry) and leaves %d (the workbench, ADR 0142)", device, len(r.Carried), len(r.Workbench))
	return r
}

func sortedBoolKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func textCarried(r CarriedReport) string {
	lines := []string{r.Detail}
	for _, group := range []struct {
		what  string
		items []SetupItemRef
	}{{"carried", r.Carried}, {"not carried (workbench)", r.Workbench}} {
		var names []string
		for _, it := range group.items {
			names = append(names, it.Kind+" "+it.Name)
		}
		if len(names) > 0 {
			lines = append(lines, fmt.Sprintf("  %s: %s", group.what, strings.Join(names, ", ")))
		}
	}
	return strings.Join(lines, "\n")
}

// runInventoryCarried is `inventory carried D`.
func runInventoryCarried(opts cli.Options, device string, out io.Writer) error {
	r := carriedSetup(device, loadMoveContext(device))
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	_, err := fmt.Fprintln(out, textCarried(r))
	return err
}
