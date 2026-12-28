package main

// `lmice fleet move OLD NEW`: a Windows PC lmice managed through a WSL
// distribution on it (OLD, a Linux device of the fleet) is managed natively
// from now on, as the plain Windows device NEW that lmice.exe's join line
// and `lmice fleet join NEW --target USER@ADDRESS -y` added (WSL is too
// heavy to run lmice through; native Windows replaces it).
//
// It is a move lmice understands, not a new device beside an old one: what
// lmice kept about the PC's Windows under OLD goes to NEW, and OLD leaves the
// fleet with a line saying where it went. The plan first; with -y, in this
// order:
//
//  1. On NEW, the tasks in \LinuxMice\ that start wsl.exe (lmice's WSL
//     setup keeps its distribution running from boot and every 5 minutes)
//     are disabled and their distributions stopped (wsl-stop.ps1). Nothing
//     is unregistered: `wsl --unregister` deletes a distribution's disk,
//     the person's call.
//  2. OLD's own keys (the WSL distribution's fleet key, by its comment or
//     keys.toml's holder) come out of every machine lmice reaches, as lmice
//     ssh revoke does it (.bak-DATE kept): the PC no longer needs to reach
//     the fleet (a security audit's risk).
//  3. OLD's tweaks of its Windows (`--windows` items) are written as NEW's,
//     and the administrators confirmed for OLD's Windows (OLD/windows in
//     intrusion/admins.toml) as NEW's; OLD's own files stay as history.
//  4. The fleet file: OLD's `ssh` line is commented out with the date and
//     `moved_to = "NEW"` is added, so lmice no longer reaches it and says
//     where it went; this device's own list (fleet.toml) comments OLD's
//     entry out the same way (.bak-DATE kept). The change log keeps OLD's
//     history under its name: lmice changes --search OLD.
//
// A held device is never touched (lmice hold off -d D first, when nobody
// games); NEW must answer.

import (
	"cmp"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

//go:embed wsl-stop.ps1
var wslStopScript string

const moveSchema = "linuxmice.fleet.move.v1"

// MoveItem is one task or distribution on the PC, with its state.
type MoveItem struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

// MovePlan is what lmice fleet move would do, and with -y what it did.
type MovePlan struct {
	SchemaVersion string `json:"schema_version"`
	From          string `json:"from"`
	To            string `json:"to"`
	// The PC's WSL: the \LinuxMice\ tasks that start it, the distributions
	// they (and --distro) name, and every distribution running.
	Tasks   []MoveItem `json:"tasks"`
	Distros []MoveItem `json:"distros"`
	Running []string   `json:"running"`
	// OLD's keys on the fleet's machines, and the machines not read.
	Keys    []LostKey  `json:"keys"`
	Skipped []LostSkip `json:"skipped"`
	// The tweaks and administrators that become NEW's.
	Tweaks []string `json:"tweaks"`
	Admins []string `json:"admins"`
	// Where OLD leaves the fleet: the fleet file and this device's list.
	FleetFile   string   `json:"fleet_file"`
	ToSSH       string   `json:"to_ssh"`
	InFleetFile bool     `json:"in_fleet_file"`
	Inventory   string   `json:"inventory"`
	InInventory bool     `json:"in_inventory"`
	Left        []string `json:"left"`
	Changed     bool     `json:"changed"`
	Done        []string `json:"done,omitempty"`
	Failed      []string `json:"failed,omitempty"`
}

var moveDistroPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

const moveUsage = "lmice fleet move OLD NEW [--distro NAME]... [-y|-n] [-o json]"

// wslStopFor is wsl-stop.ps1 filled in: apply or only read, and the
// distributions named besides those lmice's tasks start (names checked by
// moveDistroPattern, so none starts with #). Its comment lines stay here:
// it goes as one command line, which cmd.exe cuts at 8191 characters.
func wslStopFor(apply bool, distros []string) string {
	var code []string
	for _, line := range strings.Split(wslStopScript, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			code = append(code, line)
		}
	}
	s := strings.Replace(strings.Join(code, "\n"), "@APPLY@", map[bool]string{true: "$true", false: "$false"}[apply], 1)
	return strings.Replace(s, "@DISTROS@", strings.Join(distros, "\n"), 1)
}

// parseWSLStop reads wsl-stop.ps1's lines.
func parseWSLStop(raw string, p *MovePlan) {
	p.Tasks, p.Distros, p.Running = []MoveItem{}, []MoveItem{}, []string{}
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r", ""), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		name, state, _ := strings.Cut(value, "|")
		switch key {
		case "task":
			p.Tasks = append(p.Tasks, MoveItem{name, state})
		case "distro":
			p.Distros = append(p.Distros, MoveItem{name, state})
		case "running":
			for _, d := range strings.Split(value, ",") {
				if d = strings.TrimSpace(d); d != "" {
					p.Running = append(p.Running, d)
				}
			}
		}
	}
}

func fleetMove(opts cli.Options, words []string, out io.Writer) (err error) {
	if platform.GoOnly() {
		return cli.UsageError("lmice fleet move runs on the fleet's controller, which manages both: there, " + moveUsage)
	}
	var names, distros []string
	for i := 0; i < len(words); i++ {
		switch w := words[i]; {
		case w == "--distro" && i+1 < len(words):
			i++
			if !moveDistroPattern.MatchString(words[i]) {
				return cli.UsageError(fmt.Sprintf("--distro %q is not a WSL distribution's name", words[i]))
			}
			distros = append(distros, words[i])
		case cli.PlainName(w):
			names = append(names, w)
		default:
			return cli.UsageError(fmt.Sprintf("unexpected %q: %s", w, moveUsage))
		}
	}
	if len(names) != 2 || opts.Fleet || len(opts.Devices) > 0 {
		return cli.UsageError("the WSL device and the Windows device it becomes: " + moveUsage)
	}
	oldName, newName := names[0], names[1]
	if strings.EqualFold(oldName, newName) {
		return cli.UsageError("OLD and NEW are the same device: " + moveUsage)
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	from, err := findMachine(machines, oldName)
	if err != nil {
		return err
	}
	to, err := findMachine(machines, newName)
	if err != nil {
		return cli.UsageError(fmt.Sprintf("%s is not a device of the fleet yet: on the PC, lmice.exe's join line (lmice tools installer shows it), then here lmice fleet join %s --target USER@ADDRESS -y; then %s", newName, newName, moveUsage))
	}
	switch {
	case from.ID == this:
		return cli.UsageError(fmt.Sprintf("%s is the device lmice runs on", from.ID))
	case from.Windows:
		return cli.UsageError(fmt.Sprintf("%s is a Windows device already, not a WSL device", from.ID))
	case from.Kind == "server":
		return cli.UsageError(fmt.Sprintf("%s is a server, not a WSL device", from.ID))
	case !to.Windows:
		return cli.UsageError(fmt.Sprintf("%s is not a plain Windows device (os = \"windows\" in the fleet file): lmice.exe's join line makes it one", to.ID))
	}
	for _, h := range loadHolds(time.Now()) {
		if h.Device == from.ID || h.Device == to.ID {
			return fmt.Errorf("%s is held until %s (%s): lmice leaves it alone; when nobody uses it, lmice hold off -d %s, then this again", h.Device, h.UntilLocal, cmp.Or(h.Why, "no reason given"), h.Device)
		}
	}
	if to.Refused != "" {
		return errors.New(to.Refused)
	}
	if to.leftAlone() != "" {
		return fmt.Errorf("%s: %s; the move reads its WSL first", to.ID, to.leftAlone())
	}
	plan := MovePlan{SchemaVersion: moveSchema, From: from.ID, To: to.ID, ToSSH: sshTarget(to), Keys: []LostKey{}, Skipped: []LostSkip{}, Tweaks: []string{}, Admins: []string{}}

	// 1. The PC's WSL, read.
	raw, _, err := scriptOn(to, this, "", wslStopFor(false, distros), 2*time.Minute)
	if err != nil {
		return fmt.Errorf("%s: its WSL could not be read: %v", to.ID, err)
	}
	parseWSLStop(raw, &plan)

	// 2. OLD's keys on the fleet's machines (not on OLD itself, nor NEW:
	// a Windows PC's keys are read by hand).
	keys, skipped, err := keysNamed(machines, this, from.ID, []string{strings.ToLower(from.ID)})
	if err != nil {
		return err
	}
	plan.Keys = append(plan.Keys, keys...)
	for _, s := range skipped {
		if s.Device != to.ID {
			plan.Skipped = append(plan.Skipped, s)
		}
	}

	// 3. Its Windows tweaks and administrators.
	fleetFile, ffErr := fleetFilePath()
	var oldTweaks, newTweaks []Tweak
	if ffErr == nil {
		if oldTweaks, err = loadTweaks(fleetFile, from.ID); err != nil {
			return err
		}
		if newTweaks, err = loadTweaks(fleetFile, to.ID); err != nil {
			return err
		}
		for _, t := range windowsPart(oldTweaks) {
			if !slices.ContainsFunc(newTweaks, func(n Tweak) bool { return n.Name == t.Name }) {
				plan.Tweaks = append(plan.Tweaks, t.Name)
			}
		}
	}
	adminsFile, admins, err := loadKnownAdmins()
	if err != nil {
		return err
	}
	for _, a := range movedAdmins(admins, from.ID, to.ID) {
		plan.Admins = append(plan.Admins, a.Account)
	}

	// 4. Where OLD leaves the fleet.
	if ffErr == nil {
		plan.FleetFile = fleetFile
		if text, err := readFleetFile(fleetFile); err == nil {
			_, plan.InFleetFile = moveInFleetFile(string(text), from.ID, to.ID, sshTarget(to), time.Now().Format("2006-01-02"))
		}
	}
	plan.Inventory = inventoryPath(opts.Config)
	if text, err := os.ReadFile(plan.Inventory); err == nil {
		_, plan.InInventory = moveInInventory(string(text), from.ID, to.ID, time.Now().Format("2006-01-02"))
	}
	plan.Left = moveLeft(plan)

	question := moveQuestion(plan)
	if opts.JSON && !opts.Yes {
		if err := cli.WriteJSON(out, plan); err != nil {
			return err
		}
	} else if !opts.JSON {
		io.WriteString(out, movePlanText(plan))
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("fleet.move", question, err) }()
	return moveApply(opts, &plan, this, machines, to, distros, oldTweaks, adminsFile, admins, out)
}

// windowsPart are a WSL device's tweaks of its Windows: each tweak's
// Windows items alone, under its name, what and why.
func windowsPart(tweaks []Tweak) []Tweak {
	var part []Tweak
	for _, t := range tweaks {
		if len(t.Windows) == 0 {
			continue
		}
		part = append(part, Tweak{Name: t.Name, What: t.What, Why: t.Why, Since: t.Since, Source: t.Source, Undo: t.Undo, Windows: append([]string(nil), t.Windows...)})
	}
	return part
}

// movedAdmins are the administrators confirmed for OLD's Windows that NEW
// does not have yet, as NEW's.
func movedAdmins(admins []KnownAdmin, oldName, newName string) []KnownAdmin {
	var moved []KnownAdmin
	for _, a := range admins {
		if !strings.EqualFold(a.Machine, oldName+"/windows") {
			continue
		}
		if slices.ContainsFunc(admins, func(b KnownAdmin) bool {
			return strings.EqualFold(b.Machine, newName) && strings.EqualFold(b.Account, a.Account)
		}) {
			continue
		}
		moved = append(moved, KnownAdmin{Machine: newName, Account: a.Account, Holder: a.Holder, Confirmed: a.Confirmed})
	}
	return moved
}

// inventoryPath is this device's own device list (lmice fleet add's).
func inventoryPath(config string) string {
	if config != "" {
		return config
	}
	return fleetConfigPath("")
}

// tomlBlocks are a file's tables: each [[header]]'s first line and the
// line after its last, comments and blank lines after its last key going
// with what follows.
func tomlBlocks(lines []string, header string) [][2]int {
	var blocks [][2]int
	start := -1
	closeAt := func(end int) {
		if start < 0 {
			return
		}
		for end > start+1 && (strings.TrimSpace(lines[end-1]) == "" || strings.HasPrefix(strings.TrimSpace(lines[end-1]), "#")) {
			end--
		}
		blocks = append(blocks, [2]int{start, end})
		start = -1
	}
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			closeAt(i)
			if trimmed == header {
				start = i
			}
		}
	}
	closeAt(len(lines))
	return blocks
}

// tomlValue is a key's string value in lines a..b, and its line.
func tomlValue(lines []string, a, b int, key string) (string, int) {
	for i := a + 1; i < b; i++ {
		k, v, ok := strings.Cut(stripComment(lines[i]), "=")
		if !ok || strings.TrimSpace(k) != key {
			continue
		}
		s, _, err := readString(strings.TrimSpace(v))
		if err != nil {
			return "", -1
		}
		return s, i
	}
	return "", -1
}

// moveInFleetFile comments OLD's ssh line out and says where it went; false
// when the file does not reach OLD (no such device, or no ssh line). Where
// the file has no entry for NEW (a join writes only this device's own
// list), one is added at its end: NEW's ssh, os = "windows" and OLD's role,
// so a PC people play on stays one.
func moveInFleetFile(text, oldName, newName, newSSH, date string) (string, bool) {
	lines := strings.Split(text, "\n")
	for _, b := range tomlBlocks(lines, "[[device]]") {
		if name, _ := tomlValue(lines, b[0], b[1], "name"); name != oldName {
			continue
		}
		_, sshAt := tomlValue(lines, b[0], b[1], "ssh")
		_, nameAt := tomlValue(lines, b[0], b[1], "name")
		if sshAt < 0 {
			return text, false
		}
		role, _ := tomlValue(lines, b[0], b[1], "role")
		lines[sshAt] = "# " + strings.TrimSpace(lines[sshAt]) + "  (moved to " + newName + " on " + date + ": lmice fleet move)"
		out := append(append(append([]string{}, lines[:nameAt+1]...), "moved_to = "+toml.Quote(newName)), lines[nameAt+1:]...)
		moved := strings.Join(out, "\n")
		if newSSH != "" {
			moved, _ = withFleetDevice(moved, newName, newSSH, true, "the PC "+oldName+" ran on, native Windows since "+date+" (lmice fleet move)", role)
		}
		return moved, true
	}
	return text, false
}

// withFleetDevice adds NAME to the fleet file's devices, at its end, where
// it has no entry yet: its ssh, os = "windows" for a plain Windows PC, and a
// does and role where given; false when NAME is there already. A join
// writes only this device's own list, and the fleet's other devices, its
// roles and holds read the fleet file (two PCs joined natively were once
// in no fleet file).
func withFleetDevice(text, name, ssh string, windows bool, does, role string) (string, bool) {
	lines := strings.Split(text, "\n")
	for _, b := range tomlBlocks(lines, "[[device]]") {
		if n, _ := tomlValue(lines, b[0], b[1], "name"); n == name {
			return text, false
		}
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	lines = append(lines, "", "[[device]]", "name = "+toml.Quote(name), "ssh = "+toml.Quote(ssh))
	if windows {
		lines = append(lines, `os = "windows"`)
	}
	if does != "" {
		lines = append(lines, "does = "+toml.Quote(does))
	}
	if role != "" {
		lines = append(lines, "role = "+toml.Quote(role))
	}
	return strings.Join(append(lines, ""), "\n"), true
}

// sshTarget is USER@ADDRESS from a machine's ssh command (after its --).
func sshTarget(m Machine) string {
	if n := len(m.SSH); n >= 2 && m.SSH[n-2] == "--" {
		return m.SSH[n-1]
	}
	return ""
}

// moveInInventory comments OLD's [[devices]] entry out of this device's own
// list, with a line saying where it went; false when the list has none.
func moveInInventory(text, oldName, newName, date string) (string, bool) {
	lines := strings.Split(text, "\n")
	for _, b := range tomlBlocks(lines, "[[devices]]") {
		if id, _ := tomlValue(lines, b[0], b[1], "id"); id != oldName {
			continue
		}
		block := []string{"# " + oldName + " moved to " + newName + " on " + date + " (lmice fleet move); its entry, as it was:"}
		for _, line := range lines[b[0]:b[1]] {
			block = append(block, "# "+line)
		}
		out := append(append(append([]string{}, lines[:b[0]]...), block...), lines[b[1]:]...)
		return strings.Join(out, "\n"), true
	}
	return text, false
}

// moveLeft is what stays as it is, said so.
func moveLeft(p MovePlan) []string {
	left := []string{
		fmt.Sprintf("%s's history: lmice changes --search %s", p.From, p.From),
		fmt.Sprintf("%s's own tweaks file (its Linux), as history", p.From),
		"the WSL distribution itself, stopped and kept: wsl --unregister NAME on the PC deletes its disk, your call",
		fmt.Sprintf("%s's tailnet node (the distribution's own Tailscale), offline while it is stopped: remove it in Tailscale's admin console once the distribution is unregistered", p.From),
		fmt.Sprintf("another controller's own device list (lmice fleet list there) may still name %s: lmice fleet move there too", p.From),
	}
	return left
}

func moveQuestion(p MovePlan) string {
	var does []string
	if n := len(p.Tasks); n > 0 {
		does = append(does, fmt.Sprintf("disable %d task(s) that start WSL on %s and stop their distribution(s)", n, p.To))
	}
	if n := len(p.Keys); n > 0 {
		does = append(does, fmt.Sprintf("take %s's %d key line(s) out of the fleet's machines", p.From, n))
	}
	if n := len(p.Tweaks) + len(p.Admins); n > 0 {
		does = append(does, fmt.Sprintf("write %d tweak(s) and %d administrator(s) of its Windows as %s's", len(p.Tweaks), len(p.Admins), p.To))
	}
	if p.InFleetFile || p.InInventory {
		does = append(does, fmt.Sprintf("take %s out of the fleet, saying it moved to %s", p.From, p.To))
	}
	if len(does) == 0 {
		return fmt.Sprintf("Nothing to do for moving %s to %s?", p.From, p.To)
	}
	return fmt.Sprintf("Move %s to the native %s: %s?", p.From, p.To, strings.Join(does, "; "))
}

func movePlanText(p MovePlan) string {
	var b strings.Builder
	fmt.Fprintf(&b, "lmice fleet move %s %s: the PC is managed natively as %s from now on, not through WSL\n", p.From, p.To, p.To)
	fmt.Fprintf(&b, "On %s, its WSL:\n", p.To)
	if len(p.Tasks) == 0 {
		fmt.Fprintf(&b, "  no task in \\LinuxMice\\ starts WSL there\n")
	}
	for _, t := range p.Tasks {
		fmt.Fprintf(&b, "  task \\LinuxMice\\%s (%s): disabled, so WSL no longer starts with Windows\n", t.Name, t.State)
	}
	for _, d := range p.Distros {
		fmt.Fprintf(&b, "  distribution %s (%s): stopped, kept\n", d.Name, d.State)
	}
	if len(p.Running) > 0 {
		fmt.Fprintf(&b, "  running now: %s\n", strings.Join(p.Running, ", "))
	}
	if len(p.Keys) == 0 {
		fmt.Fprintf(&b, "%s's keys: none found on the machines read\n", p.From)
	}
	for _, k := range p.Keys {
		fmt.Fprintf(&b, "  %s: %s (%s) out, as %s (%s)\n", k.Device, k.Fingerprint, cmp.Or(k.Comment, k.Holder), k.User, k.Why)
	}
	for _, s := range p.Skipped {
		fmt.Fprintf(&b, "  not read: %s: %s\n", s.Device, s.Why)
	}
	if len(p.Tweaks) > 0 {
		fmt.Fprintf(&b, "Tweaks of its Windows, written as %s's: %s\n", p.To, strings.Join(p.Tweaks, ", "))
	}
	if len(p.Admins) > 0 {
		fmt.Fprintf(&b, "Administrators of its Windows, confirmed as %s's: %s\n", p.To, strings.Join(p.Admins, ", "))
	}
	if p.InFleetFile {
		fmt.Fprintf(&b, "Fleet file %s: %s's ssh line commented out, moved_to = %q\n", p.FleetFile, p.From, p.To)
	}
	if p.InInventory {
		fmt.Fprintf(&b, "This device's list %s: %s's entry commented out (.bak-DATE kept)\n", p.Inventory, p.From)
	}
	b.WriteString("Stays as it is:\n")
	for _, l := range p.Left {
		fmt.Fprintf(&b, "  - %s\n", l)
	}
	return b.String()
}

func moveApply(opts cli.Options, p *MovePlan, this string, machines []Machine, to Machine, distros []string, oldTweaks []Tweak, adminsFile string, admins []KnownAdmin, out io.Writer) error {
	date := time.Now().Format("2006-01-02")
	fail := func(what string, err error) { p.Failed = append(p.Failed, what+": "+err.Error()) }

	// 1. Stop WSL on the PC.
	if len(p.Tasks) > 0 || len(p.Distros) > 0 {
		raw, _, err := scriptOn(to, this, "", wslStopFor(true, distros), 3*time.Minute)
		if err != nil {
			fail(p.To+"'s WSL", err)
		} else {
			parseWSLStop(raw, p)
			for _, t := range p.Tasks {
				switch t.State {
				case "denied":
					p.Failed = append(p.Failed, fmt.Sprintf("the task \\LinuxMice\\%s on %s is an administrator's to change: in an administrator PowerShell there, Disable-ScheduledTask -TaskPath '\\LinuxMice\\' -TaskName '%s'", t.Name, p.To, t.Name))
				case "disabled-now":
					p.Done = append(p.Done, fmt.Sprintf("task \\LinuxMice\\%s on %s disabled", t.Name, p.To))
				}
			}
			for _, d := range p.Distros {
				if d.State == "stopped-now" {
					p.Done = append(p.Done, fmt.Sprintf("distribution %s on %s stopped", d.Name, p.To))
				}
			}
		}
	}

	// 2. OLD's keys out.
	for i := range p.Keys {
		k := &p.Keys[i]
		target, err := findMachine(machines, k.Device)
		if err == nil {
			k.Removed, _, err = takeKeyOut(target, this, k.Fingerprint, cmp.Or(k.Holder, p.From+"'s"), k.User, keyTweakName(k.Comment, k.Fingerprint), p.From+" moved to "+p.To+": the PC no longer reaches the fleet", "lmice fleet move")
		}
		if err != nil {
			k.Error = err.Error()
			fail(k.Device+": "+k.Fingerprint, err)
			continue
		}
		p.Done = append(p.Done, fmt.Sprintf("%s: %s out (%s)", k.Device, k.Fingerprint, strings.Join(k.Removed, "; ")))
	}

	// 3. Tweaks and administrators of its Windows, as NEW's.
	if len(p.Tweaks) > 0 {
		if err := moveTweaks(p, oldTweaks); err != nil {
			fail("the tweaks", err)
		}
	}
	if len(p.Admins) > 0 {
		moved := movedAdmins(admins, p.From, p.To)
		if err := writeCommitted(adminsFile, renderKnownAdmins(append(admins, moved...)), 0o644, "fleet move: "+p.From+"'s Windows administrators are "+p.To+"'s"); err != nil {
			fail("the administrators", err)
		} else {
			p.Done = append(p.Done, fmt.Sprintf("administrators of %s: %s", p.To, strings.Join(p.Admins, ", ")))
		}
	}

	// 4. OLD out of the fleet, saying where it went.
	if p.InFleetFile {
		if raw, err := readFleetFile(p.FleetFile); err != nil {
			fail("the fleet file", err)
		} else if text, ok := moveInFleetFile(string(raw), p.From, p.To, p.ToSSH, date); ok {
			if err := writeCommitted(p.FleetFile, text, 0o644, "fleet move: "+p.From+" moved to "+p.To+" (native Windows)"); err != nil {
				fail("the fleet file", err)
			} else {
				p.Done = append(p.Done, fmt.Sprintf("the fleet file: %s moved to %s", p.From, p.To))
			}
		}
	}
	if p.InInventory {
		if raw, err := os.ReadFile(p.Inventory); err != nil {
			fail("this device's list", err)
		} else if text, ok := moveInInventory(string(raw), p.From, p.To, date); ok {
			bak := p.Inventory + ".bak-" + date
			if _, err := os.Stat(bak); os.IsNotExist(err) {
				if err := os.WriteFile(bak, raw, 0o600); err != nil {
					fail("this device's list", err)
				}
			}
			if err := os.WriteFile(p.Inventory, []byte(text), 0o600); err != nil {
				fail("this device's list", err)
			} else {
				p.Done = append(p.Done, fmt.Sprintf("this device's list: %s's entry commented out (%s kept)", p.From, filepath.Base(bak)))
			}
		}
	}
	if p.FleetFile != "" {
		if pushed := pushTweaks(filepath.Dir(p.FleetFile)); pushed == "failed" {
			p.Failed = append(p.Failed, "the fleet folder's push failed: committed here, push it later (git -C "+filepath.Dir(p.FleetFile)+" push)")
		}
	}
	// Its hardware, read and kept as the PC it is now; a read
	// that fails says so and fails nothing.
	p.Done = append(p.Done, keepHardwareOf(to, this))
	p.Changed = true
	if opts.JSON {
		if err := cli.WriteJSON(out, p); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(out, "\n%s is managed natively as %s now.\n", p.From, p.To)
		for _, d := range p.Done {
			fmt.Fprintf(out, "  %s\n", d)
		}
	}
	if len(p.Failed) > 0 {
		return fmt.Errorf("not all done: %s", strings.Join(p.Failed, "; "))
	}
	return nil
}

// moveTweaks writes OLD's Windows tweaks into NEW's tweaks file, its other
// tweaks left as they are, and commits it.
func moveTweaks(p *MovePlan, oldTweaks []Tweak) error {
	file := tweaksPath(p.FleetFile, p.To)
	unlock, err := lockFile(file)
	if err != nil {
		return err
	}
	defer unlock()
	raw, err := os.ReadFile(file)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	text := string(raw)
	for _, t := range windowsPart(oldTweaks) {
		if !slices.Contains(p.Tweaks, t.Name) {
			continue
		}
		if t.Source == "" {
			t.Source = "moved from " + p.From + " (lmice fleet move)"
		}
		if text, err = withTweak(text, p.To, t); err != nil {
			return err
		}
	}
	if err := writeCommitted(file, text, 0o644, "fleet move: "+p.From+"'s Windows tweaks are "+p.To+"'s"); err != nil {
		return err
	}
	p.Done = append(p.Done, fmt.Sprintf("tweaks of %s: %s", p.To, strings.Join(p.Tweaks, ", ")))
	return nil
}

// writeCommitted writes a file in the fleet folder and commits it there.
func writeCommitted(file, text string, mode os.FileMode, message string) error {
	// The fleet file's place alone: its settings are lmice.toml's (settings.go).
	if only, err := fleetPlaceOnly(file); err != nil || only {
		if err != nil {
			return err
		}
		return fleetWritten(file, []byte(text))
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(file, []byte(text), mode); err != nil {
		return err
	}
	commitTweaks(filepath.Dir(file), file, message)
	// The fleet file's settings go into lmice.toml too (settings.go).
	return fleetWritten(file, []byte(text))
}
