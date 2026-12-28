package main

// lmice tools roll NAME (ADR 0071): publish once (when the tool has
// release builds), then bring every device that has it to the new version:
// from the release where it covers the device, built from the device's
// checkout otherwise. -d (repeatable) limits it to those devices; a held
// device (lmice hold) is skipped either way. Every device of the fleet file
// has a line. The fleet's native Windows PCs take lmice.exe (and a tool
// with a Windows build) from the install site over their own SSH, after the
// devices (windowsroll.go).
//
// lmice reads every repository through the integration that answers its
// facts (ADR 0113, 0114): that tool goes to every device that has lmice,
// and lmice only where the tool answers it, so `roll lmice` first brings
// that tool up on a device where it cannot answer this lmice yet.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/toml"
)

const rollSchema = "linuxmice.tools.roll.v1"

// rollNeeds is what lmice itself asks integrations for: every repository's
// facts, how two commits relate, and moving work.
var rollNeeds = []string{"git.checkouts.facts", "git.relate", "git.carry.send", "git.carry.place", "git.carry.aside"}

// windowsPlan is a Windows PC's line in the plan.
const windowsPlan = "a native Windows PC: from the install site over its own SSH, checked there, beside lmice.exe (skipped when held or offline)"

// Rolled is one device's line in a roll.
type Rolled struct {
	Device string `json:"device"`
	// State: installed, built, skipped (held, or not reached), failed,
	// blocked (a Windows PC refused to start the new build), missing
	// (lmice is not installed there), outside (not part of this roll), or
	// planned (dry run or not approved).
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// RollReport is a roll, planned or done.
type RollReport struct {
	Schema    string   `json:"schema_version"`
	Tool      string   `json:"tool"`
	Published string   `json:"published"`
	Devices   []Rolled `json:"devices"`
	Status    string   `json:"status"`
	// Missed: the devices the roll was meant to update that do not run
	// the new version after it ("NAME (why)"); held ones are not counted.
	// lmice exits 4 when there is one.
	Missed []string `json:"missed"`
}

// rollProvider is the integration answering a capability: its component
// file's facts a roll needs.
type rollProvider struct {
	id, name, command, install, update, setup, off, tool string
	words                                                []string
}

// rollProviderOf is the first component file (in the bridge's order) whose
// [bridge.capabilities] or a [bridge.words.W] provides capability.
var rollProviderOf = func(capability string) (rollProvider, bool) {
	for _, file := range toolComponentFiles() {
		raw, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		doc, err := toml.Parse(string(raw))
		if err != nil {
			continue
		}
		bridge, ok := doc["bridge"].(map[string]any)
		if !ok {
			continue
		}
		var words []string
		found := false
		if caps, ok := bridge["capabilities"].(map[string]any); ok {
			if list, ok := caps[capability].([]any); ok {
				found, words = true, anyStrings(list)
			}
		}
		if ws, ok := bridge["words"].(map[string]any); ok && !found {
			for _, w := range ws {
				if t, ok := w.(map[string]any); ok && t["provides"] == capability {
					found = true
					if list, ok := t["run"].([]any); ok {
						words = anyStrings(list)
					}
					break
				}
			}
		}
		if !found {
			continue
		}
		str := func(t map[string]any, k string) string { s, _ := t[k].(string); return s }
		p := rollProvider{id: str(doc, "id"), name: str(doc, "display_name"), command: str(bridge, "command"), install: str(bridge, "install"), update: str(bridge, "update"), setup: str(bridge, "setup"), off: str(bridge, "off"), words: words}
		if p.id == "" {
			p.id = strings.TrimSuffix(filepath.Base(file), ".toml")
		}
		if tools, ok := bridge["tool"].([]any); ok && len(tools) > 0 {
			if t, ok := tools[0].(map[string]any); ok {
				p.tool = str(t, "name")
			}
		}
		return p, true
	}
	return rollProvider{}, false
}

func anyStrings(list []any) []string {
	out := []string{}
	for _, v := range list {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// rollFirst is what must answer this lmice before name goes to a device:
// for lmice, the tool behind each capability it needs.
func rollFirst(name string) [][2]string {
	if name != "lmice" {
		return nil
	}
	var first [][2]string
	for _, c := range rollNeeds {
		if p, ok := rollProviderOf(c); ok && p.tool != "" {
			first = append(first, [2]string{c, p.tool})
		}
	}
	return first
}

// bridgeAnswersScript asks a device whether its integration knows the
// words of a capability (lmice-bridge=ok), and says missing, disabled or
// old otherwise.
func bridgeAnswersScript(p rollProvider) string {
	c := p.command
	quoted := make([]string, len(p.words))
	for i, w := range p.words {
		quoted[i] = shellQuote(w)
	}
	return `if sed -n 's/^disabled *= *//p' "${XDG_CONFIG_HOME:-$HOME/.config}/linuxmice/integrations.toml" 2>/dev/null | grep -q '"` + p.id + `"'; then echo lmice-bridge=disabled; exit 127; fi
b=""
for f in "$(command -v ` + c + ` 2>/dev/null)" "$HOME/.local/bin/` + c + `" "$HOME/.cargo/bin/` + c + `" "$HOME/go/bin/` + c + `" /opt/homebrew/bin/` + c + ` /usr/local/bin/` + c + ` /usr/bin/` + c + `; do
  if [ -n "$f" ] && [ -x "$f" ]; then b=$f; break; fi
done
if [ -z "$b" ]; then echo lmice-bridge=missing; exit 127; fi
if "$b" ` + strings.Join(quoted, " ") + ` --help >/dev/null 2>&1; then echo lmice-bridge=ok; else echo lmice-bridge=old; fi
`
}

// bridgeAnswers: whether device can answer capability; the error is what
// is off there.
func bridgeAnswers(f *toolsFleet, device, capability string) error {
	p, ok := rollProviderOf(capability)
	if !ok {
		return fmt.Errorf("nothing provides %s", capability)
	}
	_, out, away := f.run(device, bridgeAnswersScript(p), time.Minute)
	if away != nil {
		return fmt.Errorf("%s", away.detail)
	}
	said := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		said[strings.TrimSpace(line)] = true
	}
	switch {
	case said["lmice-bridge=ok"]:
		return nil
	case said["lmice-bridge=missing"]:
		return fmt.Errorf("%s is off on %s: %s is not installed there; install it with %s", p.off, device, p.name, strings.ReplaceAll(p.install, "{device}", device))
	case said["lmice-bridge=disabled"]:
		return fmt.Errorf("%s is off on %s: the %s integration is turned off there (lmice integrations enable %s --device %s)", p.off, device, p.name, p.id, device)
	case said["lmice-bridge=old"]:
		return fmt.Errorf("%s is off on %s: its %s is too old for this; update it with %s", p.off, device, p.command, p.update)
	}
	return fmt.Errorf("%s gave no answer there", p.name)
}

// rollUnreached is why a device was not rolled to: its hold or offline
// reason when the tools probe said one, else "not reachable".
func rollUnreached(why string) string {
	first := ""
	for _, line := range strings.Split(why, "\n") {
		if strings.TrimSpace(line) != "" {
			first = strings.TrimSpace(line)
			break
		}
	}
	if strings.Contains(first, " is held until ") || strings.Contains(first, " is offline") {
		return first
	}
	return "not reachable"
}

// rollHolder is a device the roll updates, reachable or not.
type rollHolder struct{ device, status, why string }

// rollParts is where a roll of name stands with every device: the devices
// it updates (a held or unreachable one listed, never dropped) and a line
// for each of the others. A Windows PC the roll reaches is in pcs.
func rollParts(name string, forLmice bool, reports []ToolsReport, allPCs, pcs, only []string) ([]rollHolder, []Rolled) {
	var holders []rollHolder
	var outside []Rolled
	for _, r := range reports {
		if len(only) > 0 && !slices.Contains(only, r.Device) {
			continue
		}
		has := func(want string) bool {
			for _, t := range r.Tools {
				if t.Name == want && t.State != "not-installed" {
					return true
				}
			}
			return false
		}
		switch {
		case slices.Contains(allPCs, r.Device):
			if !slices.Contains(pcs, r.Device) {
				outside = append(outside, Rolled{r.Device, "outside", "a native Windows PC: a roll reaches one for a tool with a Windows build only, which " + name + " has not"})
			}
		case r.Status != "ok" || has(name) || forLmice && has("lmice"):
			// Held or not reached: whether it has the tool is not known,
			// so it is listed with why and catches up on the next roll.
			holders = append(holders, rollHolder{r.Device, r.Status, r.Detail})
		case name == "lmice":
			outside = append(outside, Rolled{r.Device, "missing", "lmice is not installed there: lmice tools install lmice -d " + r.Device + " -y"})
		default:
			outside = append(outside, Rolled{r.Device, "outside", name + " is not installed there"})
		}
	}
	return holders, outside
}

// rollMissed is the devices a finished roll was meant to update that do
// not run the new version: blocked, failed, missing or not reached; a held
// one, or the system package's, is not counted.
func rollMissed(devices []Rolled) []string {
	missed := []string{}
	for _, d := range devices {
		if why := missedWhy(d); why != "" {
			missed = append(missed, d.Device+" ("+why+")")
		}
	}
	return missed
}

// missedWhy is why a device's line in a finished roll left it without the
// new version (blocked, failed, lmice not installed, not reached), "" when
// it did not.
func missedWhy(d Rolled) string {
	switch {
	case d.State == "blocked":
		return "blocked"
	case d.State == "failed":
		return "failed"
	case d.State == "missing":
		return "lmice not installed"
	case d.State == "skipped" && (strings.Contains(d.Detail, " is held until ") || strings.Contains(d.Detail, "the system package's")):
		return ""
	case d.State == "skipped":
		return "not reached"
	}
	return ""
}

// windowsTargets is the PCs a roll updates: for a tool with release
// builds for Windows, every Windows PC, or those only names.
func windowsTargets(windows, release bool, pcs, only []string) []string {
	if !windows || !release {
		return nil
	}
	var out []string
	for _, pc := range pcs {
		if len(only) == 0 || slices.Contains(only, pc) {
			out = append(out, pc)
		}
	}
	return out
}

// windowsRows are windowsInstall's answer for the PCs as the roll's lines;
// a PC it does not name failed.
func windowsRows(answer []byte, pcs []string) []Rolled {
	var parsed struct {
		Devices []struct {
			Device string `json:"device"`
			State  string `json:"state"`
			Detail string `json:"detail"`
		} `json:"devices"`
	}
	_ = json.Unmarshal(answer, &parsed)
	var rows []Rolled
	for _, pc := range pcs {
		row := Rolled{pc, "failed", "lmice-go gave no answer for it"}
		for _, d := range parsed.Devices {
			if d.Device == pc && d.State != "" {
				row = Rolled{pc, d.State, d.Detail}
				if d.State == "current" || d.State == "installed" {
					// Already the release's: as installed, as for any device.
					row.State = "installed"
				}
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// checkoutHead is the commit a device's checkout of repo is at, short; ""
// when it cannot be read.
func checkoutHead(f *toolsFleet, device, repo string) string {
	path := strings.TrimPrefix(repo, "~/")
	for _, c := range path {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/._-", c)) {
			return ""
		}
	}
	ok, out, away := f.run(device, `git -C "$HOME/`+path+`" rev-parse --short=10 HEAD`, 30*time.Second)
	head := strings.TrimSpace(out)
	if away != nil || !ok || len(head) != 10 || !hexOnly(head) {
		return ""
	}
	return head
}

// rollSync brings a device's checkout level with this one's before it
// builds (fast-forwards only): Go's workspace sync.
var rollSync = func(device, repo string) {
	_, _ = wsSyncWorkspaces(SyncOptions{
		First:    device,
		Roots:    []string{repo},
		CodeOnly: true,
		Execute:  true,
	})
}

// rollWindows installs on the PCs from the install site (windowsInstall).
var rollWindows = func(opts cli.Options, name string, pcs []string) ([]byte, error) {
	var buf bytes.Buffer
	o := cli.Options{JSON: true, Yes: true, Devices: pcs, Config: opts.Config}
	err := windowsInstall(o, []string{name}, &buf)
	if err != nil && buf.Len() == 0 {
		return nil, err
	}
	return buf.Bytes(), nil
}

// rollDeviceStep is a roll's step for one reachable device (rollDevice);
// a variable, so a test reaches no device.
var rollDeviceStep = rollDevice

// rollReleased guards a roll's map of the tools published for it.
var rollReleased sync.Mutex

// ensureFirst, before lmice goes to a device: nothing when the tool there
// already answers capability; else the tool's newest release where
// releases cover the device (published once per roll), else a build from
// the device's checkout. It says what was done; an error is the device's
// line in the roll, lmice left as it is there, with the exact fix.
func ensureFirst(f *toolsFleet, device, capability, tool string, released map[string]*bool) (string, error) {
	if bridgeAnswers(f, device, capability) == nil {
		return "", nil
	}
	// Devices roll at once: the first that needs the tool publishes it,
	// the others wait for that answer.
	rollReleased.Lock()
	release := released[tool]
	if release == nil {
		ok := false
		if r, err := findToolRecipe(tool); err == nil && r.Release != "" {
			if p, err := publishTool(f, tool, true, "", ""); err == nil && p.Success != nil && *p.Success {
				ok = true
			}
		}
		release = &ok
		released[tool] = release
	}
	rollReleased.Unlock()
	installed := false
	if *release {
		if r, err := installTool(f, device, tool, "", true); err == nil && r.Success != nil && *r.Success {
			installed = true
		}
	}
	if !installed {
		// Its output is not needed: the probe below says whether it worked.
		_, _ = updateTool(f, device, tool, true)
	}
	err := bridgeAnswers(f, device, capability)
	switch {
	case err == nil && installed:
		return tool + " installed from its release first", nil
	case err == nil:
		return tool + " built from its checkout first", nil
	}
	setup := ""
	if p, ok := rollProviderOf(capability); ok {
		setup = p.setup
	}
	return "", fmt.Errorf("lmice not updated here: %v, and it could not be brought up; on %s, clone or update %s's checkout (%s), then lmice tools roll lmice -y", err, device, tool, setup)
}

// rollTool is lmice tools roll NAME.
func rollTool(opts cli.Options, f *toolsFleet, name string) (RollReport, error) {
	recipe, err := findToolRecipe(name)
	if err != nil {
		return RollReport{}, err
	}
	recipes, err := toolRecipes()
	if err != nil {
		return RollReport{}, err
	}
	fleet, err := toolsFleetReport(f, nil, recipes)
	if err != nil {
		return RollReport{}, err
	}
	only := opts.Devices
	first := rollFirst(name)
	forLmice := rollForLmice(name)
	var allPCs []string
	for _, m := range f.machines {
		if m.Windows && m.Kind != "server" {
			allPCs = append(allPCs, m.ID)
		}
	}
	pcs := windowsTargets(recipe.Windows, recipe.Release != "", allPCs, only)
	holders, outside := rollParts(name, forLmice, fleet.Devices, allPCs, pcs, only)
	// A held device is read (its tools above) and takes no roll.
	for i := range holders {
		if reason := heldNow(holders[i].device); reason != "" {
			holders[i].status, holders[i].why = "held", reason
		}
	}
	for _, d := range only {
		found := slices.Contains(pcs, d)
		for _, h := range holders {
			found = found || h.device == d
		}
		if !found {
			return RollReport{}, fmt.Errorf("%s has no %s to roll to (lmice tools --fleet lists where it is installed); nothing changed", d, name)
		}
	}
	toolState := func(device, want string) string {
		for _, r := range fleet.Devices {
			if r.Device == device {
				for _, t := range r.Tools {
					if t.Name == want {
						return t.State
					}
				}
			}
		}
		return "unknown"
	}
	var going, away []string
	for _, h := range holders {
		if h.status == "ok" {
			going = append(going, h.device)
		} else {
			away = append(away, h.device)
		}
	}
	going = append(going, pcs...)
	question := "Publish " + name + " and update it on " + strings.Join(going, ", ")
	if len(away) > 0 {
		question += " (not " + strings.Join(away, ", ") + ": held or not reachable)"
	}
	if len(first) > 0 {
		var tools []string
		for _, ft := range first {
			tools = append(tools, ft[1])
		}
		question += " (" + strings.Join(tools, ", ") + " first where it cannot answer this lmice yet)"
	}
	question += "?"
	// The plan, for -n and for a run nobody approved.
	planned := func(detail string) RollReport {
		builds := ""
		if recipe.Release == "" {
			builds = " (no release builds; each device builds it)"
		}
		r := RollReport{Schema: rollSchema, Tool: name, Published: "would publish " + name + builds + " and update it on every device below; " + detail, Status: "planned", Missed: []string{}, Devices: []Rolled{}}
		for _, h := range holders {
			d := "reachable"
			switch {
			case h.status != "ok":
				d = rollUnreached(h.why)
			case toolState(h.device, name) == "packaged":
				d = "skipped: the system package's, which its package manager updates"
			case len(first) > 0:
				var states []string
				for _, ft := range first {
					states = append(states, ft[1]+" "+toolState(h.device, ft[1]))
				}
				d = "reachable; " + strings.Join(states, ", ") + ": brought up first if it cannot answer this lmice"
			}
			r.Devices = append(r.Devices, Rolled{h.device, "planned", d})
		}
		for _, pc := range pcs {
			r.Devices = append(r.Devices, Rolled{pc, "planned", windowsPlan})
		}
		r.Devices = append(r.Devices, outside...)
		return r
	}
	if opts.DryRun {
		// -n is the plan alone, said as the plan (no question asked).
		return planned("dry run, nothing changed"), nil
	}
	switch err := toolsApprove(opts, question); {
	case err == cli.ErrPlanned:
		return planned("dry run, nothing changed"), nil
	case err == cli.ErrNeedsApproval || err == cli.ErrDeclined:
		return planned("not approved, nothing changed; pass --yes to run it"), err
	case err != nil:
		return RollReport{}, err
	}
	published := "no release builds; each device builds it"
	if recipe.Release != "" {
		p, err := publishTool(f, name, true, "", "")
		if err != nil {
			return RollReport{}, err
		}
		if p.Success == nil || !*p.Success {
			return RollReport{}, fmt.Errorf("publishing %s failed: %s", name, p.Detail)
		}
		published = versionOr(p.Version)
		if p.Version == nil {
			published = ""
		}
	}
	// Every device at once, the Windows PCs beside them: each streams its
	// own download and checks it, and the lines keep the fleet's order.
	rows := make([]Rolled, len(holders))
	released := map[string]*bool{}
	var wg sync.WaitGroup
	for i, h := range holders {
		switch {
		case h.status != "ok":
			rows[i] = Rolled{h.device, "skipped", rollUnreached(h.why)}
		case toolState(h.device, name) == "packaged":
			// Never a second copy into ~/.local/bin beside the package's.
			rows[i] = Rolled{h.device, "skipped", name + " there is the system package's, which its package manager updates"}
		default:
			wg.Add(1)
			go func(i int, device string) {
				defer wg.Done()
				rows[i] = rollDeviceStep(f, recipe, name, device, published, first, released)
			}(i, h.device)
		}
	}
	var windows []Rolled
	if len(pcs) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			answer, err := rollWindows(opts, name, pcs)
			if err != nil {
				for _, pc := range pcs {
					windows = append(windows, Rolled{pc, "failed", fmt.Sprintf("%v; a Windows PC takes lmice from the install site through this machine's lmice-go, so this machine needs this lmice first (lmice tools roll lmice -d %s)", err, f.this)})
				}
				return
			}
			windows = windowsRows(answer, pcs)
		}()
	}
	wg.Wait()
	devices := append(rows, windows...)
	devices = append(devices, outside...)
	status := "ok"
	for _, d := range devices {
		if d.State == "failed" || d.State == "blocked" {
			status = "failed"
		}
	}
	// The install site with the lmice the release host has now: its
	// scripts are built into lmice.
	host := releaseHostName()
	if name == "lmice" && recipe.Release != "" {
		for _, d := range devices {
			if d.Device == host && d.State == "installed" {
				switch state := siteRefreshState(f, host); state {
				case "none":
				case "refreshed":
					published += "; the install site on " + host + " offers it with its own install scripts"
				default:
					published += "; the install site on " + host + " still has the scripts before it: lmice fleet exec " + host + " -- lmice tools installer build -y"
				}
				break
			}
		}
	}
	// The devices it did not reach are remembered with the approval, and
	// the controller finishes the roll there once each is back
	// (rollspending.go).
	if err := rememberRoll(name, published, toolsQuestion, only, devices, time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, "warning: the devices this roll did not reach were not remembered:", err)
	}
	return RollReport{Schema: rollSchema, Tool: name, Published: published, Devices: devices, Status: status, Missed: rollMissed(devices)}, nil
}

// rollForLmice: name is the tool behind a capability lmice needs, so a
// roll of it reaches every device that has lmice.
func rollForLmice(name string) bool {
	for _, c := range rollNeeds {
		if p, ok := rollProviderOf(c); ok && p.tool == name {
			return true
		}
	}
	return false
}

// rollDevice brings one reachable device to the roll's version: the tools
// lmice needs first, then the release where it covers the device, else a
// build from the device's checkout. A roll and the finish of a pending one
// (rollspending.go) take this one path.
func rollDevice(f *toolsFleet, recipe toolRecipe, name, device, _ string, first [][2]string, released map[string]*bool) Rolled {
	var notes []string
	failed := ""
	for _, ft := range first {
		note, err := ensureFirst(f, device, ft[0], ft[1], released)
		if err != nil {
			failed = err.Error()
			break
		}
		if note != "" {
			notes = append(notes, note)
		}
	}
	if failed != "" {
		return Rolled{device, "failed", failed}
	}
	withFirst := func(detail string) string {
		if len(notes) == 0 {
			return detail
		}
		return detail + "; " + strings.Join(notes, "; ")
	}
	if recipe.Release != "" {
		report, err := installTool(f, device, name, "", true)
		if err == nil && report.Success != nil && *report.Success {
			return Rolled{device, "installed", withFirst(report.Version)}
		}
		// lmice on a Mac (and lmice.exe) is its Go part alone and comes
		// from its release only: a failed install is the device's
		// answer, never a build from its checkout.
		target := report.Target
		if err != nil {
			target, _ = deviceTarget(f, device)
		}
		if report.Success != nil || goOnlyTarget(name, target) {
			detail := report.Detail
			if err != nil {
				detail = err.Error()
			}
			return Rolled{device, "failed", withFirst(detail)}
		}
	}
	// A device without a release builds what its own checkout holds:
	// that checkout is brought level with this one first (fast-forwards
	// only), and the build counts only if it is this one's commit.
	wanted := checkoutHead(f, f.this, recipe.Repo)
	rollSync(device, recipe.Repo)
	state, detail := "failed", ""
	report, err := updateTool(f, device, name, true)
	switch {
	case err != nil:
		detail = err.Error()
	case report.Success != nil && *report.Success:
		built := checkoutHead(f, device, recipe.Repo)
		switch {
		case wanted != "" && built != "" && wanted != built:
			detail = fmt.Sprintf("built %s from its checkout, not this device's %s: its checkout did not fast-forward (lmice workspace sync %s --root %s --code-only -n says why), then roll again", built, wanted, device, recipe.Repo)
		case wanted != "" && built != "":
			state, detail = "built", wanted+" from its checkout"
		default:
			detail = "built from its checkout but could not verify the commit"
		}
	default:
		detail = "build failed"
		lines := strings.Split(report.Output, "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			if strings.TrimSpace(lines[i]) != "" {
				detail = lines[i]
				break
			}
		}
	}
	return Rolled{device, state, withFirst(detail)}
}

// releaseHostName is the device that publishes releases:
// LMICE_RELEASE_HOST, else the fleet file's release_host.
func releaseHostName() string {
	if h := strings.TrimSpace(os.Getenv("LMICE_RELEASE_HOST")); h != "" {
		return os.Getenv("LMICE_RELEASE_HOST")
	}
	return fleetSettings()["release_host"]
}

// textRoll is a roll's lines.
func textRoll(r RollReport) string {
	lines := []string{fmt.Sprintf("%s: %s (%s)", r.Tool, r.Status, r.Published)}
	for _, d := range r.Devices {
		lines = append(lines, fmt.Sprintf("  %-12s %-9s %s", d.Device, d.State, d.Detail))
	}
	if len(r.Missed) > 0 {
		lines = append(lines, "Not on the new "+r.Tool+" after this roll: "+strings.Join(r.Missed, ", "))
	}
	return strings.Join(lines, "\n")
}
