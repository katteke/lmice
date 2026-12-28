package main

// lmice deps globals: the tools an account installed globally (npm, bun,
// uv tool, pipx, cargo install), by name and version, the list `lmice deps`
// already reads for their packages. A rebuild brings them back: fleet
// capture saves the list into the fleet folder (devices/D/globals.toml,
// --save), and fleet rebuild installs on the new machine what it lacks
// (apply --as D), each at the version the device had, with the new
// machine's own npm, bun, uv, pipx or cargo. Nothing is removed or
// upgraded. An agent's sign-in, which a tool keeps in its own folder, never
// comes with it.

import (
	"cmp"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/probe"
	"linuxmice/lmicego/internal/toml"
)

//go:embed deps-globals.sh
var depsGlobalsProbe string

const depsGlobalsSchema = "linuxmice.deps.globals.v1"

// GlobalTool is one tool installed globally.
type GlobalTool struct {
	// Kind: npm, bun, uv, pipx or cargo.
	Kind    string `json:"kind" toml:"kind"`
	Name    string `json:"name" toml:"name"`
	Version string `json:"version,omitempty" toml:"version"`
	// Prefix: an npm --prefix install's folder, home-relative.
	Prefix string `json:"prefix,omitempty" toml:"prefix"`
	// Bins: the links in ~/.local/bin that lead to it, each LINK, or
	// LINK=BIN when the link is not named as the tool's own BIN (renamed
	// to make room for a wrapper of that name); for cargo, the programs
	// its record names in ~/.cargo/bin.
	Bins []string `json:"bins,omitempty" toml:"bins"`
	// InstallScript: the npm package has its own preinstall, install or
	// postinstall script (one that fetches or copies its program into
	// place). A list saved before this was read lacks it.
	InstallScript bool `json:"install_script,omitempty" toml:"install_script"`
	// State, after apply's check: ok, missing, unavailable (no npm, bun ...
	// there), by-hand (it needs its own install script and npm's
	// ignore-scripts is on there: left out, Detail the command to install
	// it yourself), workbench (a move does not carry it, ADR 0142: never
	// checked or installed); after the change also added or failed.
	State  string `json:"state,omitempty" toml:"-"`
	Detail string `json:"detail,omitempty" toml:"-"`
}

// GlobalsReport is `lmice deps globals`' answer.
type GlobalsReport struct {
	SchemaVersion string `json:"schema_version"`
	Device        string `json:"device"`
	// Source: the device whose list apply follows.
	Source string `json:"source,omitempty"`
	// Saved: the fleet folder's file the list was saved to or read from.
	Saved string       `json:"saved,omitempty"`
	Tools []GlobalTool `json:"tools"`
}

var (
	globalNPMName   = regexp.MustCompile(`^(@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*$`)
	globalPlainName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	globalVersion   = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]*$`)
	globalPrefix    = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`)
	globalBin       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(=[A-Za-z0-9][A-Za-z0-9._-]*)?$`)
)

// valid: every word goes into a shell later, so each is checked here, as it
// is read from the device and from the file.
func (g GlobalTool) valid() bool {
	name := globalPlainName
	switch g.Kind {
	case "npm", "bun":
		name = globalNPMName
	case "uv", "pipx", "cargo":
	default:
		return false
	}
	if !name.MatchString(g.Name) || (g.Version != "" && !globalVersion.MatchString(g.Version)) {
		return false
	}
	if g.Prefix != "" && (g.Kind != "npm" || !globalPrefix.MatchString(g.Prefix) || strings.Contains("/"+g.Prefix+"/", "/../") || strings.Contains("/"+g.Prefix+"/", "/./")) {
		return false
	}
	for _, b := range g.Bins {
		if !globalBin.MatchString(b) {
			return false
		}
	}
	return true
}

// parseGlobals reads the probe's tool= lines: each tool once (the first
// Node's copy when several Nodes hold it), what does not check out left
// out.
func parseGlobals(raw string) []GlobalTool {
	tools := []GlobalTool{}
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "tool=")
		if !ok {
			continue
		}
		f := strings.Split(rest, "|")
		if len(f) != 6 {
			continue
		}
		g := GlobalTool{Kind: f[0], Name: f[1], Version: f[2], Prefix: f[3], InstallScript: f[0] == "npm" && f[5] == "install-script"}
		for _, b := range strings.Split(f[4], ",") {
			if b != "" {
				g.Bins = append(g.Bins, b)
			}
		}
		key := g.Kind + " " + g.Prefix + " " + g.Name
		if !g.valid() || seen[key] {
			continue
		}
		seen[key] = true
		tools = append(tools, g)
	}
	return tools
}

// globalsFile is a device's saved list in the fleet folder.
func globalsFile(device string) string {
	return filepath.Join(fleetfile.Dir(), "devices", device, "globals.toml")
}

// globalsText is the saved list as TOML.
func globalsText(device string, tools []GlobalTool, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# The tools %s's account installed globally, read by lmice deps globals\n# --save on %s. lmice fleet rebuild installs what a new machine lacks, at\n# these versions (lmice deps globals apply -d NEW --as %s).\n", device, now.Format("2006-01-02"), device)
	for _, g := range tools {
		fmt.Fprintf(&b, "\n[[tool]]\nkind = %q\nname = %q\n", g.Kind, g.Name)
		if g.Version != "" {
			fmt.Fprintf(&b, "version = %q\n", g.Version)
		}
		if g.Prefix != "" {
			fmt.Fprintf(&b, "prefix = %q\n", g.Prefix)
		}
		if len(g.Bins) > 0 {
			quoted := make([]string, len(g.Bins))
			for i, bin := range g.Bins {
				quoted[i] = fmt.Sprintf("%q", bin)
			}
			fmt.Fprintf(&b, "bins = [%s]\n", strings.Join(quoted, ", "))
		}
		if g.InstallScript {
			b.WriteString("install_script = true\n")
		}
	}
	return b.String()
}

// readGlobalsFile reads a saved list; an entry that does not check out is
// an error, never run.
func readGlobalsFile(path string) ([]GlobalTool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	doc, err := toml.Parse(string(raw))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var file struct {
		Tool []GlobalTool `toml:"tool"`
	}
	if _, err := toml.Decode(doc, &file); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, g := range file.Tool {
		if !g.valid() {
			return nil, fmt.Errorf("%s: the %s tool %q is not a name, version, prefix and bins lmice takes", path, g.Kind, g.Name)
		}
	}
	return file.Tool, nil
}

// globalCheck is the shell that says whether the tool is there
// (ok=KEY), or what is missing to install it (none=KEY|why).
func (g GlobalTool) check() string {
	key := g.key()
	var present, tool string
	switch g.Kind {
	case "npm":
		tool = "npm"
		if g.Prefix != "" {
			present = fmt.Sprintf(`[ -f "$HOME"/%s/lib/node_modules/%s/package.json ]`, shellQuote(g.Prefix), shellQuote(g.Name))
		} else {
			present = fmt.Sprintf(`command -v npm >/dev/null 2>&1 && [ -f "$(npm root -g 2>/dev/null)"/%s/package.json ]`, shellQuote(g.Name))
		}
	case "bun":
		tool = "bun"
		present = fmt.Sprintf(`[ -f "$HOME"/.bun/install/global/node_modules/%s/package.json ]`, shellQuote(g.Name))
	case "uv":
		tool = "uv"
		present = fmt.Sprintf(`[ -d "$HOME"/.local/share/uv/tools/%s ]`, shellQuote(g.Name))
	case "pipx":
		tool = "pipx"
		present = fmt.Sprintf(`[ -d "$HOME"/.local/share/pipx/venvs/%[1]s ] || [ -d "$HOME"/.local/pipx/venvs/%[1]s ]`, shellQuote(g.Name))
	case "cargo":
		tool = "cargo"
		present = fmt.Sprintf(`grep -q %s "$HOME"/.cargo/.crates.toml 2>/dev/null`, shellQuote(`^"`+g.Name+` `))
	}
	// A move never runs a tool's own install script and installs nothing
	// half working: with npm's ignore-scripts on there, a tool that needs
	// its script is left out (by-hand).
	byHand := ""
	if g.Kind == "npm" && g.InstallScript {
		byHand = fmt.Sprintf(`elif command -v npm >/dev/null 2>&1 && [ "$(npm config get ignore-scripts 2>/dev/null)" = true ]; then echo %s; `, shellQuote("byhand="+key))
	}
	return fmt.Sprintf("if %s; then echo %s; %selif command -v %s >/dev/null 2>&1; then echo %s; else echo %s; fi\n",
		present, shellQuote("ok="+key), byHand, tool, shellQuote("missing="+key), shellQuote("none="+key+"|no "+tool+" here"))
}

// byHand is a by-hand tool's detail: the one normal command that installs
// it with its own install script, for a person who trusts it.
func (g GlobalTool) byHand() string {
	cmd := "npm install --global"
	if g.Prefix != "" {
		cmd += " --prefix ~/" + g.Prefix
	}
	cmd += " " + g.Name
	if g.Version != "" {
		cmd += "@" + g.Version
	}
	return "needs its own install script, which a move never runs (npm's ignore-scripts is on); to install it yourself: " + cmd + " --ignore-scripts=false"
}

// install is the shell that installs the tool at its version and puts
// back its links in ~/.local/bin (a link already there stays).
func (g GlobalTool) install() string {
	at := func(sep string) string {
		if g.Version == "" {
			return shellQuote(g.Name)
		}
		return shellQuote(g.Name + sep + g.Version)
	}
	var cmd, binDir, script string
	switch g.Kind {
	case "npm":
		root, rebuild := `"$(npm root -g)"`, "npm rebuild --global "+shellQuote(g.Name)+" --ignore-scripts=false"
		if g.Prefix != "" {
			cmd = fmt.Sprintf(`npm install --global --prefix "$HOME"/%s %s`, shellQuote(g.Prefix), at("@"))
			binDir = `"$HOME"/` + shellQuote(g.Prefix) + `/bin`
			root = `"$HOME"/` + shellQuote(g.Prefix) + `/lib/node_modules`
			rebuild = "npm rebuild --global --prefix ~/" + g.Prefix + " " + shellQuote(g.Name) + " --ignore-scripts=false"
		} else {
			cmd = "npm install --global " + at("@") + " && { command -v mise >/dev/null 2>&1 && mise reshim >/dev/null 2>&1 || true; }"
			binDir = `"$(npm prefix -g)"/bin`
		}
		// With npm's ignore-scripts on (lmice deps harden), a tool whose own
		// install script makes its program (a native binary copied into
		// place) is there but does not run: said as failed, with the
		// command that runs that one script, never run unasked. A list
		// saved with install_script leaves such a tool out before this
		// (by-hand); this catches a list saved before that was read.
		script = fmt.Sprintf(`[ "$(npm config get ignore-scripts 2>/dev/null)" = true ] && grep -Eq '"(pre|post)?install"[[:space:]]*:' %s/%s/package.json 2>/dev/null`, root, shellQuote(g.Name))
		script = fmt.Sprintf("elif %s; then echo failed=%s\"|installed, but its own install script did not run (npm's ignore-scripts is on); once trusted: %s\"; ", script, shellQuote(g.key()), rebuild)
	case "bun":
		cmd = "bun add --global " + at("@")
	case "uv":
		cmd = "uv tool install " + at("==")
	case "pipx":
		cmd = "pipx install " + at("==")
	case "cargo":
		cmd = "cargo install --locked " + shellQuote(g.Name)
		if g.Version != "" {
			cmd += " --version " + shellQuote(g.Version)
		}
	}
	links := ""
	for _, b := range g.Bins {
		if binDir == "" {
			break
		}
		link, bin, renamed := strings.Cut(b, "=")
		if !renamed {
			bin = link
		}
		links += fmt.Sprintf(` && { [ -e "$HOME"/.local/bin/%[1]s ] || [ -L "$HOME"/.local/bin/%[1]s ] || { mkdir -p "$HOME"/.local/bin && ln -s %[2]s/%[3]s "$HOME"/.local/bin/%[1]s; }; }`, shellQuote(link), binDir, shellQuote(bin))
	}
	key := shellQuote(g.key())
	return fmt.Sprintf("if ! o=$( { { %s; }%s; } 2>&1 </dev/null); then echo failed=%s\"|$(printf '%%s' \"$o\" | tail -n 1)\"; %selse echo added=%s; fi\n", cmd, links, key, script, key)
}

// programs are the tool's programs as the inventory names them: its
// links, or for a uv, pipx, cargo or bun tool with none recorded (a list
// saved before they were read, or links kept elsewhere) its own name.
func (g GlobalTool) programs() []string {
	var out []string
	for _, b := range g.Bins {
		link, _, _ := strings.Cut(b, "=")
		out = append(out, link)
	}
	if len(out) == 0 && g.Kind != "npm" && globalPlainName.MatchString(g.Name) {
		out = []string{g.Name}
	}
	return out
}

// key names the tool in the shell's answers.
func (g GlobalTool) key() string {
	if g.Prefix != "" {
		return g.Kind + ":" + g.Prefix + ":" + g.Name
	}
	return g.Kind + ":" + g.Name
}

// globalsPath is the PATH the checks and installs run with: mise's shims
// for its runtimes first, then cargo's and bun's folders, then the
// account's ~/.local/bin (uv, pipx). A wrapper there copied from the old
// machine (an npm that runs a Node version manager's npm) comes after the
// runtime the new machine has.
const globalsPath = `PATH="$HOME/.local/share/mise/shims:$HOME/.cargo/bin:$HOME/.bun/bin:$HOME/.local/bin:$PATH"` + "\n"

// globalsAnswers reads KEY=VALUE lines into the tools' states.
func globalsAnswers(tools []GlobalTool, raw string, states map[string]string) {
	byKey := map[string]*GlobalTool{}
	for i := range tools {
		byKey[tools[i].key()] = &tools[i]
	}
	for _, kv := range probe.TrimmedLines(raw) {
		word, rest := kv.Key, kv.Value
		state, known := states[word]
		if !known {
			continue
		}
		key, detail, _ := strings.Cut(rest, "|")
		if g := byKey[key]; g != nil {
			g.State, g.Detail = state, detail
		}
	}
}

// globalsWorkbench marks the tools a move does not carry (ADR 0142): a
// global tool is the workbench unless a unit of the device runs one of its
// links or the entry's carry list names the tool or a link. A move
// installs none of them.
func globalsWorkbench(tools []GlobalTool, ctx moveContext) {
	for i := range tools {
		g := &tools[i]
		if !ctx.carriedTool(*g) {
			g.State, g.Detail = "workbench", fmt.Sprintf("not carried by a move (no service needs it); carry = [%q] in the entry brings it", g.Name)
		}
	}
}

// globalsChecked reads the check's answers; a by-hand tool gets the
// command to install it yourself.
func globalsChecked(tools []GlobalTool, raw string) {
	globalsAnswers(tools, raw, map[string]string{"ok": "ok", "missing": "missing", "none": "unavailable", "byhand": "by-hand"})
	for i := range tools {
		if tools[i].State == "by-hand" {
			tools[i].Detail = tools[i].byHand()
		}
	}
}

func runDepsGlobals(opts cli.Options, args []string, out io.Writer) error {
	usage := "lmice deps globals [-d D] [--save] [-o json]; lmice deps globals apply -d NEW --as D [-n|-y] [-o json]"
	apply, save, as := false, false, ""
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "apply" && i == 0:
			apply = true
		case a == "--save":
			save = true
		case a == "--as" && i+1 < len(args):
			i++
			as = args[i]
		case strings.HasPrefix(a, "--as="):
			as = strings.TrimPrefix(a, "--as=")
		default:
			return cli.UsageError(fmt.Sprintf("lmice deps globals: unexpected %q (%s)", a, usage))
		}
	}
	if apply && (as == "" || save) || !apply && as != "" {
		return cli.UsageError("which device's list? " + usage)
	}
	if len(opts.Devices) > 1 || opts.Fleet {
		return cli.UsageError("one device at a time: " + usage)
	}
	this, m, err := oneMachine(opts)
	if err != nil {
		return err
	}
	if m.Windows {
		return fmt.Errorf("%s is a Windows PC: lmice deps globals reads Linux and macOS accounts", m.ID)
	}
	report := GlobalsReport{SchemaVersion: depsGlobalsSchema, Device: m.ID, Tools: []GlobalTool{}}
	if apply {
		err = applyGlobals(opts, this, m, as, &report)
	} else {
		err = readGlobals(opts, this, m, save, &report)
	}
	if err != nil && !errors.Is(err, cli.ErrPlanned) && !errors.Is(err, cli.ErrFound) {
		return err
	}
	if opts.JSON {
		if werr := cli.WriteJSON(out, report); werr != nil {
			return werr
		}
	} else {
		io.WriteString(out, textGlobals(report))
	}
	return err
}

// readGlobals reads the device's list and, with --save, keeps it in the
// fleet folder.
func readGlobals(opts cli.Options, this string, m Machine, save bool, report *GlobalsReport) error {
	raw, err := runProbe(m, this, depsGlobalsProbe, 60*time.Second)
	if err != nil && raw == "" {
		return err
	}
	report.Tools = parseGlobals(raw)
	if !save {
		return nil
	}
	path := globalsFile(m.ID)
	text := globalsText(m.ID, report.Tools, time.Now())
	if old, err := os.ReadFile(path); err == nil && sameAfterHeader(string(old), text) {
		report.Saved = path
		return nil
	}
	question := fmt.Sprintf("Save the %d tool(s) %s installed globally in %s?", len(report.Tools), m.ID, path)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("deps.globals.save", question, nil) }()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := writeAtomic(path, []byte(text)); err != nil {
		return err
	}
	report.Saved = path
	return nil
}

// sameAfterHeader: two saved lists that differ only in their date line.
func sameAfterHeader(a, b string) bool {
	cut := func(s string) string {
		if i := strings.Index(s, "\n[[tool]]"); i >= 0 {
			return s[i:]
		}
		return ""
	}
	return cut(a) == cut(b) && cut(a) != ""
}

// applyGlobals installs on m what the saved list of source has and m
// lacks.
func applyGlobals(opts cli.Options, this string, m Machine, source string, report *GlobalsReport) error {
	report.Source = source
	path := globalsFile(source)
	tools, err := readGlobalsFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s has no saved list of global tools (%s): lmice deps globals -d %s --save -y, or lmice fleet capture -d %s", source, path, source, source)
	}
	if err != nil {
		return err
	}
	report.Saved, report.Tools = path, tools
	globalsWorkbench(report.Tools, loadMoveContext(source))
	if len(tools) == 0 {
		return nil
	}
	var check strings.Builder
	check.WriteString(globalsPath)
	for _, g := range tools {
		if g.State != "workbench" {
			check.WriteString(g.check())
		}
	}
	raw, err := runProbe(m, this, check.String(), 60*time.Second)
	if err != nil && raw == "" {
		return err
	}
	globalsChecked(report.Tools, raw)
	var missing []string
	var script strings.Builder
	script.WriteString(globalsPath)
	for _, g := range report.Tools {
		if g.State == "missing" {
			missing = append(missing, g.key()+atVersion(g.Version))
			script.WriteString(g.install())
		}
	}
	if len(missing) == 0 {
		return nil
	}
	question := fmt.Sprintf("Install on %s the %d global tool(s) %s has and it lacks, each at that version: %s?", m.ID, len(missing), source, strings.Join(missing, ", "))
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	var failure error
	defer func() { changes.Record("deps.globals.apply", changes.Command(os.Args[1:]), question, m.ID, failure) }()
	r := runOn(m, this, []string{"sh", "-s"}, shellBlock(script.String()), 30*time.Minute)
	globalsAnswers(report.Tools, r.Stdout, map[string]string{"added": "added", "failed": "failed"})
	for i := range report.Tools {
		if report.Tools[i].State == "missing" {
			report.Tools[i].State, report.Tools[i].Detail = "failed", cmp.Or(firstLine(r.Stderr), "no answer")
		}
	}
	// A tool that failed is in the answer, with why: exit 4, the answer
	// whole (a caller reads each tool's state).
	for _, g := range report.Tools {
		if g.State == "failed" {
			failure = fmt.Errorf("%s: %s", g.key(), g.Detail)
			return cli.ErrFound
		}
	}
	return nil
}

func atVersion(v string) string {
	if v == "" {
		return ""
	}
	return " " + v
}

func textGlobals(r GlobalsReport) string {
	var b strings.Builder
	switch {
	case r.Source != "":
		fmt.Fprintf(&b, "%s's global tools (%s) on %s:\n", r.Source, r.Saved, r.Device)
	default:
		fmt.Fprintf(&b, "global tools on %s:\n", r.Device)
	}
	if len(r.Tools) == 0 {
		b.WriteString("  none\n")
	}
	for _, g := range r.Tools {
		line := "  " + g.key() + atVersion(g.Version)
		if len(g.Bins) > 0 {
			dir := "~/.local/bin"
			if g.Kind == "cargo" {
				dir = "~/.cargo/bin"
			}
			line += " (" + dir + ": " + strings.Join(g.Bins, ", ") + ")"
		}
		if g.State != "" {
			line += ": " + g.State
		}
		if g.Detail != "" {
			line += ", " + g.Detail
		}
		b.WriteString(line + "\n")
	}
	if r.Source == "" && r.Saved != "" {
		fmt.Fprintf(&b, "saved in %s\n", r.Saved)
	}
	return b.String()
}
