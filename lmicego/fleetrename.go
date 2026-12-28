package main

// `lmice fleet rename OLD NEW`: a device of the fleet gets another name, in
// every place that says what it is now, together: the fleet folder's records
// (the fleet file, keys.toml, hardware.toml, its tweaks file and every other
// record there; agents/ and intrusion/ are history and stay), this device's
// list (a .bak-DATE kept), the controller's kept hardware read, the machine
// itself (its computer name: Rename-Computer on Windows, which takes it at
// its next restart, hostnamectl or scutil elsewhere; and its tailnet name,
// tailscale set --hostname) and each reachable device's own list. History
// (lmice changes, the changelog, the open list) keeps the old name. Every
// step checks first, so a run again after a device was off does only what
// is left. A tweak on the device records it. Refuses the device it runs on:
// a controller's name is in its URLs and remotes. Searched before building:
// lmice guide and the command reference
// name fleet move (a WSL device that became its Windows) and fleet forget
// (out of the records); neither renames, and move changes the machine kind.
//
// A server (attention.toml's [[server]]) is renamed in this device's
// settings too (fleetrenameserver.go) and servers/OLD/ moves; its machine
// keeps its own name and its tailnet name, and no other device is asked,
// unless --machine asks for the machine's names. Every rename refuses a
// record whose SSH alias would point at a Host ~/.ssh/config does not have.

import (
	"cmp"
	_ "embed"
	"fmt"
	"io"
	"io/fs"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

//go:embed rename-windows.ps1
var renameWindowsScript string

//go:embed rename.sh
var renameShScript string

const renameSchema = "linuxmice.fleet.rename.v1"

const renameUsage = "lmice fleet rename OLD NEW [--why TEXT] [--machine] [-n|-y] [-o json]"

// renameNewName is a name every system takes: small letters, digits and
// hyphens, 15 at most (Windows' limit), a letter first, no hyphen last.
var renameNewName = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,13}[a-z0-9])?$`)

// RenameChange is one line of a record that names the device.
type RenameChange struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Was     string `json:"was"`
	Becomes string `json:"becomes"`
}

// RenameMove is a file or folder named after the device.
type RenameMove struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// RenamePage is a page of the fleet folder that names the device in its
// words: the rename leaves it to a person or an agent, who rewords the
// lines that say what the device is now and keeps the ones that are history.
type RenamePage struct {
	File  string `json:"file"`
	Lines []int  `json:"lines"`
}

// RenameMachine is the machine's own names, read before and set after.
type RenameMachine struct {
	Reached     bool   `json:"reached"`
	Windows     bool   `json:"windows"`
	Computer    string `json:"computer,omitempty"`
	Pending     string `json:"pending,omitempty"`
	Tailnet     string `json:"tailnet,omitempty"`
	Error       string `json:"error,omitempty"`
	ComputerNow string `json:"computer_now,omitempty"`
	TailnetNow  string `json:"tailnet_now,omitempty"`
}

// RenamePlan is what lmice fleet rename would do, and with -y what it did.
type RenamePlan struct {
	SchemaVersion string         `json:"schema_version"`
	From          string         `json:"from"`
	To            string         `json:"to"`
	Why           string         `json:"why,omitempty"`
	FleetFolder   string         `json:"fleet_folder,omitempty"`
	Changes       []RenameChange `json:"changes"`
	Moves         []RenameMove   `json:"moves"`
	Inventory     string         `json:"inventory"`
	InInventory   bool           `json:"in_inventory"`
	// KnownHosts is this device's file of the host keys the fleet pinned,
	// when a line of it names the device: ssh looks a key up by the name.
	KnownHosts string `json:"known_hosts,omitempty"`
	// Attention is this device's files of Attention's saved findings that
	// name the device (fleetrenameattention.go).
	Attention []string `json:"attention,omitempty"`
	// Settings is lmice.toml when it holds this fleet's tables and they
	// name the device: the apply renames them there too.
	Settings string `json:"settings,omitempty"`
	// Server: OLD is a server of attention.toml; ServerSettings are the
	// lines of this device's settings that name it (File a full path), and
	// MachineNames whether its own name and tailnet name change (--machine).
	Server         bool           `json:"server,omitempty"`
	ServerSettings []RenameChange `json:"server_settings,omitempty"`
	MachineNames   bool           `json:"machine_names,omitempty"`
	// Pages name the device in words; Reached says whether the machine
	// answered by its new name after the rename (-y only).
	Pages   []RenamePage  `json:"pages,omitempty"`
	Reached string        `json:"reached,omitempty"`
	Machine RenameMachine `json:"machine"`
	// Lists is each other device's own list, after: renamed, none, or why not.
	Lists   map[string]string `json:"lists,omitempty"`
	Left    []string          `json:"left"`
	Changed bool              `json:"changed"`
	Done    []string          `json:"done,omitempty"`
	Failed  []string          `json:"failed,omitempty"`
}

func fleetRename(opts cli.Options, words []string, out io.Writer) (err error) {
	var why string
	var names []string
	machineNames := false
	for i := 0; i < len(words); i++ {
		if words[i] == "--why" && i+1 < len(words) {
			why = strings.TrimSpace(words[i+1])
			i++
			continue
		}
		if words[i] == "--machine" {
			machineNames = true
			continue
		}
		names = append(names, words[i])
	}
	if len(names) != 2 || !cli.PlainName(names[0]) || opts.Fleet || len(opts.Devices) > 0 || strings.ContainsAny(why, "\n\r\x00") {
		return cli.UsageError("which device, and its new name? " + renameUsage)
	}
	from, to := names[0], names[1]
	if !renameNewName.MatchString(to) {
		return cli.UsageError(fmt.Sprintf("%q: a new name is small letters, digits and hyphens, a letter first, 15 at most (Windows' limit)", to))
	}
	this, machines, _ := loadMachinesFrom(opts.Config)
	this = platform.DeviceName(this)
	if strings.EqualFold(from, this) || strings.EqualFold(to, this) {
		return cli.UsageError(fmt.Sprintf("%s is the device lmice runs on, whose name is in its URLs and remotes: rename it from another controller", this))
	}
	machine := renameMachineOf(machines, from, to)
	if machineNames && (machine == nil || machine.Kind != "server") {
		return cli.UsageError("--machine is for a server: a device's own name and tailnet name always follow. " + renameUsage)
	}
	date := time.Now().Format("2006-01-02")
	plan, err := renameRead(opts, from, to, why, machines, this, date, machineNames)
	if err != nil {
		return err
	}
	if len(plan.Changes) == 0 && len(plan.Moves) == 0 && len(plan.ServerSettings) == 0 && !plan.InInventory && plan.KnownHosts == "" && plan.Settings == "" && machine == nil {
		return fmt.Errorf("nothing here names %s: not the fleet folder (%s) nor this device's list (%s)", from, cmp.Or(plan.FleetFolder, "none"), plan.Inventory)
	}
	question := renameQuestion(plan)
	if opts.JSON && !opts.Yes {
		if err := cli.WriteJSON(out, plan); err != nil {
			return err
		}
	} else if !opts.JSON {
		io.WriteString(out, renamePlanText(plan))
	}
	if question == "" {
		if !opts.JSON {
			fmt.Fprintf(out, "\nNothing left to do: %s is %s everywhere this device reaches.\n", from, to)
		}
		return nil
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("fleet.rename", question, err) }()
	return renameApply(opts, &plan, machine, machines, this, date, out)
}

// renameMachineOf is the machine under either name: the records may be
// renamed already (a run again, after the device was off).
func renameMachineOf(machines []Machine, from, to string) *Machine {
	for _, id := range []string{from, to} {
		for i := range machines {
			if machines[i].ID == id {
				return &machines[i]
			}
		}
	}
	return nil
}

// renameRead finds every line and file that names the device, and reads
// the machine's names.
func renameRead(opts cli.Options, from, to, why string, machines []Machine, this, date string, machineNames bool) (RenamePlan, error) {
	p := RenamePlan{SchemaVersion: renameSchema, From: from, To: to, Why: why, Changes: []RenameChange{}, Moves: []RenameMove{}}
	machine := renameMachineOf(machines, from, to)
	p.Server = machine != nil && machine.Kind == "server"
	p.MachineNames = !p.Server || machineNames
	// The same name twice: the records say it already, so only the
	// machine's own name and its tailnet name are left to match it.
	same := from == to
	if file, err := fleetFilePath(); err == nil && same {
		p.FleetFolder = filepath.Dir(file)
		if real, err := filepath.EvalSymlinks(p.FleetFolder); err == nil {
			p.FleetFolder = real
		}
	} else if err == nil {
		// The fleet folder is often a link (~/.config/linuxmice/fleet to a
		// checkout), which a walk does not enter: its real place.
		p.FleetFolder = filepath.Dir(file)
		if real, err := filepath.EvalSymlinks(p.FleetFolder); err == nil {
			p.FleetFolder = real
		}
		if raw, err := readFleetFile(file); err == nil && renameNamesDevice(string(raw), "[[device]]", "name", to) && renameNamesDevice(string(raw), "[[device]]", "name", from) {
			return p, fmt.Errorf("the fleet file names both %s and %s: %s is another device's name", from, to, to)
		}
		changes, err := renameRecords(p.FleetFolder, from, to)
		if err != nil {
			return p, err
		}
		// lmice.toml's fleet tables, when it holds this fleet: the apply
		// renames them there too, so the plan says so.
		if text, file, ok, err := fleetFromSettings(p.FleetFolder); err != nil {
			return p, err
		} else if ok && renameText(text, from, to) != text {
			p.Settings = file
		}
		p.Changes = changes
		if p.Pages, err = renamePages(p.FleetFolder, from); err != nil {
			return p, err
		}
		for _, rel := range []string{filepath.Join("tweaks", from+".toml"), filepath.Join("devices", from), filepath.Join("servers", from)} {
			if _, err := os.Lstat(filepath.Join(p.FleetFolder, rel)); err == nil {
				dest := filepath.Join(filepath.Dir(rel), strings.Replace(filepath.Base(rel), from, to, 1))
				if _, err := os.Lstat(filepath.Join(p.FleetFolder, dest)); err == nil {
					return p, fmt.Errorf("%s and %s are both in the fleet folder: merge them by hand first", rel, dest)
				}
				p.Moves = append(p.Moves, RenameMove{From: filepath.Join(p.FleetFolder, rel), To: filepath.Join(p.FleetFolder, dest)})
			}
		}
	}
	if !same {
		// A server's entry, and the org's names, in this device's settings.
		changes, err := renameServerSettings(fleetHome(), from, to)
		if err != nil {
			return p, err
		}
		p.ServerSettings = changes
		if err := renameSSHCheck(append(append([]RenameChange{}, p.Changes...), changes...), from, to, filepath.Join(fleetHome(), ".ssh", "config")); err != nil {
			return p, err
		}
	}
	p.Inventory = inventoryPath(opts.Config)
	if raw, err := os.ReadFile(p.Inventory); err == nil && !same {
		if renameNamesDevice(string(raw), "[[devices]]", "id", from) && renameNamesDevice(string(raw), "[[devices]]", "id", to) {
			return p, fmt.Errorf("this device's list (%s) names both %s and %s", p.Inventory, from, to)
		}
		p.InInventory = renameNamesDevice(string(raw), "[[devices]]", "id", from)
	}
	if kh := fleetKnownHosts(fleetKeyPath()); kh != "" && !same {
		if raw, err := os.ReadFile(kh); err == nil {
			if _, n := renameKnownHosts(string(raw), from, to); n > 0 {
				p.KnownHosts = kh
			}
		}
	}
	if !same {
		named, err := renameAttention(from, to, date, false)
		if err != nil {
			return p, err
		}
		p.Attention = named
	}
	for _, ext := range []string{".json", ".tried"} {
		if same {
			break
		}
		src := filepath.Join(hardwareKeptDir(), from+ext)
		if _, err := os.Stat(src); err == nil {
			dest := filepath.Join(hardwareKeptDir(), to+ext)
			if _, err := os.Stat(dest); err != nil {
				p.Moves = append(p.Moves, RenameMove{From: src, To: dest})
			}
		}
	}
	if m := machine; m != nil && p.MachineNames {
		p.Machine.Windows = m.Windows
		if raw, _, err := scriptOn(*m, this, renameScriptFor(false, true, false, from, to, date), renameScriptFor(false, true, true, from, to, date), time.Minute); err != nil {
			p.Machine.Error = err.Error()
		} else {
			p.Machine.Reached = true
			parseRenameMachine(raw, &p.Machine)
		}
	}
	p.Left = renameLeft(p)
	return p, nil
}

// renameNamesDevice: a [[header]] table of the text has key = "name".
func renameNamesDevice(text, header, key, name string) bool {
	lines := strings.Split(text, "\n")
	for _, b := range tomlBlocks(lines, header) {
		if v, _ := tomlValue(lines, b[0], b[1], key); v == name {
			return true
		}
	}
	return false
}

// renameRecords is every line of the fleet folder's records that names the
// device: its .toml files, apart from agents/ and intrusion/ (the open list
// and the lost record are history) and git's own folder.
func renameRecords(dir, from, to string) ([]RenameChange, error) {
	var changes []RenameChange
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		if d.IsDir() {
			if rel == ".git" || rel == "agents" || rel == "intrusion" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".toml") || !d.Type().IsRegular() {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		was := strings.Split(string(raw), "\n")
		for i, line := range strings.Split(renameText(string(raw), from, to), "\n") {
			if line != was[i] {
				changes = append(changes, RenameChange{File: rel, Line: i + 1, Was: was[i], Becomes: line})
			}
		}
		return nil
	})
	return changes, err
}

// renamePageHistory are the pages and folders that are history by their
// name: a changelog, kept sources, reports, decisions, research, archives.
var renamePageHistory = regexp.MustCompile(`(?i)(^|/)(agents|intrusion|sources|archive|reports|decisions|research|discussions)(/|$)|changelog`)

// renamePages finds the Markdown pages that name the device as a word,
// leaving out history (renamePageHistory).
func renamePages(dir, from string) ([]RenamePage, error) {
	var pages []RenamePage
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == ".git" || renamePageHistory.MatchString(rel) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".md") || !d.Type().IsRegular() || renamePageHistory.MatchString(rel) {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var lines []int
		for i, line := range strings.Split(string(raw), "\n") {
			if _, n := renameToken(line, from, from); n > 0 {
				lines = append(lines, i+1)
			}
		}
		if len(lines) > 0 {
			pages = append(pages, RenamePage{File: rel, Lines: lines})
		}
		return nil
	})
	return pages, err
}

// renamePagesText is the pages as one line each, the first few line numbers.
func renamePagesText(pages []RenamePage) []string {
	var out []string
	for _, pg := range pages {
		nums := make([]string, 0, 5)
		for i, n := range pg.Lines {
			if i == 5 {
				nums = append(nums, fmt.Sprintf("and %d more", len(pg.Lines)-5))
				break
			}
			nums = append(nums, fmt.Sprint(n))
		}
		out = append(out, fmt.Sprintf("%s: line %s", pg.File, strings.Join(nums, ", ")))
	}
	return out
}

// renameText is a record with the new name on every line, but for the
// tweaks that record a rename (computer-name) and a line that names the new
// name already beside the old (it tells of the rename itself: "renamed from
// OLD to NEW"): they name the old one on purpose, and keep it.
func renameText(text, from, to string) string {
	lines := strings.Split(text, "\n")
	keep := map[int]bool{}
	for _, b := range tomlBlocks(lines, "[[tweak]]") {
		if v, _ := tomlValue(lines, b[0], b[1], "name"); v == "computer-name" {
			for i := b[0]; i < b[1]; i++ {
				keep[i] = true
			}
		}
	}
	for i, line := range lines {
		if _, n := renameToken(line, to, to); n > 0 {
			continue
		}
		if !keep[i] {
			lines[i], _ = renameToken(line, from, to)
		}
	}
	return strings.Join(lines, "\n")
}

// renameToken puts NEW for each OLD in s that is a name of its own: not
// inside a longer word (a letter, digit or _ on either side, or a hyphen
// after it: renaming box leaves box-wsl), so reach-OLD and
// OLD.tailnet.ts.net are renamed too. In any case, as Windows writes a name
// in capitals (OLD\Administrator): in capitals it becomes NEW in capitals.
func renameToken(s, from, to string) (string, int) {
	lower := asciiLower(s)
	want := asciiLower(from)
	var b strings.Builder
	n, i := 0, 0
	for {
		j := strings.Index(lower[i:], want)
		if j < 0 {
			b.WriteString(s[i:])
			return b.String(), n
		}
		j += i
		end := j + len(want)
		if (j == 0 || !renameWordByte(s[j-1], false)) && (end == len(s) || !renameWordByte(s[end], true)) {
			b.WriteString(s[i:j])
			if found := s[j:end]; found != from && found == strings.ToUpper(found) {
				b.WriteString(strings.ToUpper(to))
			} else {
				b.WriteString(to)
			}
			n++
		} else {
			b.WriteString(s[i:end])
		}
		i = end
	}
}

// asciiLower lowers A to Z only, so every byte stays where it was.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func renameWordByte(c byte, after bool) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || after && c == '-'
}

// renameScriptFor is rename.sh or rename-windows.ps1 filled in. The
// PowerShell goes as one command line (cmd.exe cuts at 8191 characters), so
// its comment lines stay here, as wsl-stop.ps1's do. Names are cli.PlainName's
// and the new one renameNewName's: no quote reaches either script.
func renameScriptFor(apply, rename, windows bool, from, to, date string) string {
	script := renameShScript
	truth := map[bool]string{true: "1", false: "0"}
	if windows {
		var code []string
		for _, line := range strings.Split(renameWindowsScript, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "#") {
				code = append(code, line)
			}
		}
		script = strings.Join(code, "\n")
		truth = map[bool]string{true: "$true", false: "$false"}
	}
	return strings.NewReplacer("@APPLY@", truth[apply], "@RENAME@", truth[rename], "@OLD@", from, "@NEW@", to, "@DATE@", date).Replace(script)
}

// parseRenameMachine reads the scripts' key=value lines.
func parseRenameMachine(raw string, m *RenameMachine) (list string) {
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r", ""), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch key {
		case "computer":
			m.Computer = value
		case "pending":
			m.Pending = value
		case "tailnet":
			m.Tailnet = value
		case "computer-now":
			m.ComputerNow = value
		case "tailnet-now":
			m.TailnetNow = value
		case "list":
			list = value
		}
	}
	return list
}

// renameMachineDone: the machine has the new name already (Windows' at its
// next restart) and the tailnet too, or has no tailnet.
func renameMachineDone(m RenameMachine, to string) bool {
	computer := strings.EqualFold(m.Computer, to) || strings.EqualFold(m.Pending, to)
	return m.Reached && computer && (m.Tailnet == "" || strings.EqualFold(m.Tailnet, to))
}

func renameQuestion(p RenamePlan) string {
	if p.From == p.To {
		if p.Machine.Reached && !renameMachineDone(p.Machine, p.To) {
			return fmt.Sprintf("Name the machine %s as the fleet does: its own name and its tailnet name?", p.To)
		}
		return ""
	}
	var does []string
	if n := len(p.Changes); n > 0 {
		files := map[string]bool{}
		for _, c := range p.Changes {
			files[c.File] = true
		}
		does = append(does, fmt.Sprintf("%d line(s) in %d record file(s)", n, len(files)))
	}
	if n := len(p.Moves); n > 0 {
		does = append(does, fmt.Sprintf("%d file(s) named after it", n))
	}
	if n := len(p.ServerSettings); n > 0 {
		does = append(does, fmt.Sprintf("%d line(s) of this device's settings", n))
	}
	if p.InInventory {
		does = append(does, "this device's list")
	}
	if p.KnownHosts != "" {
		does = append(does, "this device's pinned host key")
	}
	if p.Machine.Reached && !renameMachineDone(p.Machine, p.To) {
		does = append(does, "the machine's own name and its tailnet name")
	}
	if len(does) == 0 && !p.Machine.Reached {
		return ""
	}
	// A run again, the records and the machine done: what is left is the
	// lists of devices that were off. No device lists a server.
	if p.Server {
		if len(does) == 0 {
			return ""
		}
	} else {
		does = append(does, "each reachable device's own list")
	}
	return fmt.Sprintf("Rename %s to %s: %s (history keeps the old name; nothing deleted)?", p.From, p.To, strings.Join(does, ", "))
}

func renamePlanText(p RenamePlan) string {
	var b strings.Builder
	same := p.From == p.To
	if same {
		fmt.Fprintf(&b, "lmice fleet rename %s %s: the records say %s already; the machine takes that name\n", p.From, p.To, p.To)
	} else {
		fmt.Fprintf(&b, "lmice fleet rename %s %s: the name changes wherever it says what the device is now; history keeps the old one\n", p.From, p.To)
	}
	byFile := map[string][]RenameChange{}
	var files []string
	for _, c := range p.Changes {
		if byFile[c.File] == nil {
			files = append(files, c.File)
		}
		byFile[c.File] = append(byFile[c.File], c)
	}
	sort.Strings(files)
	if len(files) > 0 {
		fmt.Fprintf(&b, "Records in %s (one commit, pushed):\n", p.FleetFolder)
	}
	for _, f := range files {
		fmt.Fprintf(&b, "  %s\n", f)
		for _, c := range byFile[f] {
			fmt.Fprintf(&b, "    %d: %s\n", c.Line, renameShort(c.Becomes))
		}
	}
	for _, m := range p.Moves {
		fmt.Fprintf(&b, "Moved: %s -> %s\n", m.From, filepath.Base(m.To))
	}
	if p.Settings != "" {
		fmt.Fprintf(&b, "lmice.toml %s: its fleet tables name %s (.bak-DATE kept)\n", p.Settings, p.To)
	}
	if len(p.ServerSettings) > 0 {
		b.WriteString("This device's settings (.bak-DATE kept):\n")
		for _, c := range p.ServerSettings {
			fmt.Fprintf(&b, "  %s:%d: %s\n", c.File, c.Line, renameShort(c.Becomes))
		}
	}
	if p.InInventory {
		fmt.Fprintf(&b, "This device's list %s: its entry renamed (.bak-DATE kept)\n", p.Inventory)
	}
	if p.KnownHosts != "" {
		fmt.Fprintf(&b, "This device's pinned host keys %s: its line renamed, the key kept (.bak-DATE kept)\n", p.KnownHosts)
	}
	for _, f := range p.Attention {
		fmt.Fprintf(&b, "Attention's saved findings %s: those about it move to the new name, their age kept (.bak-DATE kept)\n", f)
	}
	if len(p.Pages) > 0 {
		fmt.Fprintf(&b, "Pages that name %s in words, left to you (reword what says what it is now, keep what is history):\n", p.From)
		for _, line := range renamePagesText(p.Pages) {
			fmt.Fprintf(&b, "  %s\n", line)
		}
	}
	switch m := p.Machine; {
	case p.Server && !p.MachineNames:
		fmt.Fprintf(&b, "The machine: a server; its own name and its tailnet name stay (--machine renames them too)\n")
	case m.Error != "":
		fmt.Fprintf(&b, "The machine: not reached (%s); its names stay until a run again when it is on\n", m.Error)
	case m.Reached && renameMachineDone(m, p.To):
		fmt.Fprintf(&b, "The machine: named %s already\n", p.To)
	case m.Reached:
		computer := m.Computer
		if m.Pending != "" && !strings.EqualFold(m.Pending, m.Computer) {
			computer += " (" + m.Pending + " at its next restart)"
		}
		fmt.Fprintf(&b, "The machine: its name %s and its tailnet name %s become %s", computer, cmp.Or(m.Tailnet, "(no tailnet)"), p.To)
		if m.Windows {
			b.WriteString(" (Windows takes its name at its next restart; lmice restarts nothing)")
		}
		b.WriteString("\n")
	}
	if same {
		return b.String()
	}
	if !p.Server {
		b.WriteString("Each reachable device's own list: its entry renamed (.bak-DATE kept)\n")
	}
	b.WriteString("Stays as it is:\n")
	for _, l := range p.Left {
		fmt.Fprintf(&b, "  - %s\n", l)
	}
	return b.String()
}

// renameBase is a path's last part, a Windows path's too.
func renameBase(path string) string {
	return path[strings.LastIndexAny(path, `/\\`)+1:]
}

func renameShort(line string) string {
	line = strings.TrimSpace(line)
	if len(line) > 160 {
		return line[:157] + "..."
	}
	return line
}

func renameLeft(p RenamePlan) []string {
	left := []string{
		fmt.Sprintf("history: lmice changes, the changelog, the open list (agents/) and lost records (intrusion/) keep %s", p.From),
		fmt.Sprintf("a device that is off keeps %s in its own list: lmice fleet rename %s %s -y again when it is on does only what is left", p.From, p.From, p.To),
		fmt.Sprintf("SSH keys keep their comments (lmice-reach@%s): a key's comment is part of the key, and it still logs in", p.From),
	}
	if p.Server {
		left[1] = "no device lists a server: every device's own list stays as it is"
		left = append(left, fmt.Sprintf("a server's SSH aliases (~/.ssh/config) and its machine are yours: lmice names it %s, and reaches it through the alias its entry names", p.To))
		if !p.MachineNames {
			left = append(left, fmt.Sprintf("%s keeps its own name and its tailnet name: lmice fleet rename %s %s --machine -y renames them", p.To, p.To, p.To))
		}
	}
	return left
}

func renameApply(opts cli.Options, p *RenamePlan, machine *Machine, machines []Machine, this, date string, out io.Writer) error {
	fail := func(what string, err error) { p.Failed = append(p.Failed, what+": "+err.Error()) }
	if p.FleetFolder != "" && (len(p.Changes) > 0 || len(p.Moves) > 0) {
		if err := renameFleetFolder(p); err != nil {
			fail("the fleet folder", err)
		}
	}
	if len(p.ServerSettings) > 0 {
		done, err := renameSettingsApply(p.ServerSettings, date)
		p.Done = append(p.Done, done...)
		if err != nil {
			fail("this device's settings", err)
		}
	}
	for _, m := range p.Moves {
		if p.FleetFolder != "" && strings.HasPrefix(m.From, p.FleetFolder+string(filepath.Separator)) {
			continue
		}
		if err := os.Rename(m.From, m.To); err != nil {
			fail("the kept hardware read", err)
		} else {
			p.Done = append(p.Done, fmt.Sprintf("%s is %s", filepath.Base(m.From), filepath.Base(m.To)))
		}
	}
	if p.InInventory {
		if raw, err := os.ReadFile(p.Inventory); err != nil {
			fail("this device's list", err)
		} else {
			text := renameInInventory(string(raw), p.From, p.To)
			if bak, err := copyAside(p.Inventory, raw, date); err != nil {
				fail("this device's list", err)
			} else if err := os.WriteFile(p.Inventory, []byte(text), 0o600); err != nil {
				fail("this device's list", err)
			} else {
				p.Done = append(p.Done, fmt.Sprintf("this device's list: %s is %s (%s kept)", p.From, p.To, filepath.Base(bak)))
			}
		}
	}
	if p.KnownHosts != "" {
		if raw, err := os.ReadFile(p.KnownHosts); err != nil {
			fail("the pinned host keys", err)
		} else if text, n := renameKnownHosts(string(raw), p.From, p.To); n > 0 {
			if bak, err := copyAside(p.KnownHosts, raw, date); err != nil {
				fail("the pinned host keys", err)
			} else if err := os.WriteFile(p.KnownHosts, []byte(text), 0o600); err != nil {
				fail("the pinned host keys", err)
			} else {
				p.Done = append(p.Done, fmt.Sprintf("this device's pinned host key: %s is %s (%s kept)", p.From, p.To, filepath.Base(bak)))
			}
		}
	}
	if len(p.Attention) > 0 {
		if named, err := renameAttention(p.From, p.To, date, true); err != nil {
			fail("Attention's saved findings", err)
		} else if len(named) > 0 {
			p.Done = append(p.Done, fmt.Sprintf("Attention's saved findings: %s is %s (.bak-%s kept)", p.From, p.To, date))
		}
	}
	p.Lists = map[string]string{}
	machineDone := false
	for _, m := range machines {
		renamed := machine != nil && m.ID == machine.ID
		if m.ID == this {
			continue
		}
		if p.Server {
			// No device lists a server; its machine only when asked.
			if !renamed || !p.MachineNames {
				continue
			}
		} else if m.Kind == "server" {
			continue
		}
		if p.From == p.To && !renamed {
			// No other device's list changes: the name stays.
			continue
		}
		if m.Offline != "" {
			p.Lists[m.ID] = "offline: " + m.Offline
			if renamed {
				p.Failed = append(p.Failed, fmt.Sprintf("%s is offline: its names stay until lmice fleet rename %s %s -y again", m.ID, p.From, p.To))
			}
			continue
		}
		raw, _, err := scriptOn(m, this, renameScriptFor(true, renamed, false, p.From, p.To, date), renameScriptFor(true, renamed, true, p.From, p.To, date), 2*time.Minute)
		if err != nil {
			p.Lists[m.ID] = "not reached: " + err.Error()
			if renamed {
				fail("the machine", err)
			}
			continue
		}
		var got RenameMachine
		list := parseRenameMachine(raw, &got)
		p.Lists[m.ID] = cmp.Or(list, "no answer")
		if !renamed {
			continue
		}
		p.Machine.ComputerNow, p.Machine.TailnetNow = got.ComputerNow, got.TailnetNow
		for _, part := range []struct{ what, now string }{{"its computer name", got.ComputerNow}, {"its tailnet name", got.TailnetNow}} {
			switch {
			case part.now == p.To:
				p.Done = append(p.Done, fmt.Sprintf("%s: %s", part.what, p.To))
				machineDone = true
			case strings.HasPrefix(part.now, "denied|"):
				p.Failed = append(p.Failed, fmt.Sprintf("%s was refused; yours: %s", part.what, strings.TrimPrefix(part.now, "denied|")))
			}
		}
		if machine.Windows && got.ComputerNow == p.To && !strings.EqualFold(got.Computer, p.To) {
			p.Left = append(p.Left, fmt.Sprintf("%s takes its new name at its next restart, when it suits you: until then Windows and lmice.exe there still say %s", p.To, cmp.Or(got.Computer, p.From)))
		}
	}
	for id, state := range p.Lists {
		if strings.HasPrefix(state, "renamed|") {
			p.Done = append(p.Done, fmt.Sprintf("%s's own list: %s is %s (%s kept)", id, p.From, p.To, renameBase(strings.TrimPrefix(state, "renamed|"))))
		}
	}
	if machineDone && p.FleetFolder != "" {
		if err := renameTweak(p, date); err != nil {
			fail("its tweak", err)
		}
	}
	// The proof: the machine answers by its new name, through the lists and
	// pinned keys just renamed (a key left under the old name fails here).
	if machine != nil {
		if _, again, err := loadMachinesFrom(opts.Config); err == nil {
			for _, m := range again {
				if m.ID != p.To || m.Offline != "" {
					continue
				}
				if _, _, err := scriptOn(m, this, "echo reached", "'reached'", time.Minute); err != nil {
					p.Reached = "no: " + err.Error()
					p.Failed = append(p.Failed, fmt.Sprintf("%s does not answer by its new name (%s): lmice fleet rename %s %s -y again does what is left", p.To, err, p.From, p.To))
				} else {
					p.Reached = "yes"
					p.Done = append(p.Done, fmt.Sprintf("%s answers by its new name", p.To))
				}
			}
		}
	}
	if p.FleetFolder != "" && len(p.Done) > 0 {
		if pushed := pushTweaks(p.FleetFolder); pushed == "failed" {
			p.Failed = append(p.Failed, "the fleet folder's push failed: committed here, push it later (git -C "+p.FleetFolder+" push)")
		}
	}
	sort.Strings(p.Done)
	p.Changed = len(p.Done) > 0
	if opts.JSON {
		if err := cli.WriteJSON(out, p); err != nil {
			return err
		}
	} else {
		if p.From == p.To {
			fmt.Fprintf(out, "\n%s's machine:\n", p.To)
		} else {
			fmt.Fprintf(out, "\n%s is %s.\n", p.From, p.To)
		}
		for _, d := range p.Done {
			fmt.Fprintf(out, "  %s\n", d)
		}
		for _, l := range p.Left[3:] {
			fmt.Fprintf(out, "  %s\n", l)
		}
		if len(p.Pages) > 0 {
			fmt.Fprintf(out, "Pages that still name %s in words, yours to reword where they say what it is now:\n", p.From)
			for _, line := range renamePagesText(p.Pages) {
				fmt.Fprintf(out, "  %s\n", line)
			}
		}
	}
	if len(p.Failed) > 0 {
		return fmt.Errorf("not all done: %s", strings.Join(p.Failed, "; "))
	}
	return nil
}

// renameKnownHosts renames the device in the host names that start each
// known_hosts line (comma separated, "[name]:port" too); the key stays.
func renameKnownHosts(text, from, to string) (string, int) {
	n := 0
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		hosts, rest, ok := strings.Cut(line, " ")
		if !ok || strings.HasPrefix(hosts, "#") || strings.HasPrefix(hosts, "|") {
			continue
		}
		names := strings.Split(hosts, ",")
		changed := false
		for j, h := range names {
			switch {
			case h == from:
				names[j], changed = to, true
			case strings.HasPrefix(h, "["+from+"]:"):
				names[j], changed = "["+to+"]:"+strings.TrimPrefix(h, "["+from+"]:"), true
			}
		}
		if changed {
			lines[i] = strings.Join(names, ",") + " " + rest
			n++
		}
	}
	return strings.Join(lines, "\n"), n
}

// renameInInventory renames the [[devices]] entry's id line, nothing else.
func renameInInventory(text, from, to string) string {
	lines := strings.Split(text, "\n")
	for _, b := range tomlBlocks(lines, "[[devices]]") {
		if v, i := tomlValue(lines, b[0], b[1], "id"); v == from && i >= 0 {
			lines[i] = strings.Replace(lines[i], `"`+from+`"`, `"`+to+`"`, 1)
		}
	}
	return strings.Join(lines, "\n")
}

// renameFleetFolder moves the files named after the device (git mv, so
// their history follows), writes every record with the new name and commits
// it all at once.
func renameFleetFolder(p *RenamePlan) error {
	dir := p.FleetFolder
	unlock, err := lockFile(filepath.Join(dir, ".lmice-rename"))
	if err != nil {
		return err
	}
	defer unlock()
	git := func(args ...string) error {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Stdout = io.Discard
		var errOut strings.Builder
		cmd.Stderr = &errOut
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("git %s: %v %s", args[0], err, strings.TrimSpace(errOut.String()))
		}
		return nil
	}
	isGit := git("rev-parse", "--git-dir") == nil
	var touched, written []string
	moved := map[string]string{}
	for _, m := range p.Moves {
		if !strings.HasPrefix(m.From, dir+string(filepath.Separator)) {
			continue
		}
		from, _ := filepath.Rel(dir, m.From)
		to, _ := filepath.Rel(dir, m.To)
		if isGit {
			if err := git("mv", "--", from, to); err != nil {
				return err
			}
		} else if err := os.Rename(m.From, m.To); err != nil {
			return err
		}
		moved[from] = to
		touched = append(touched, from, to)
		p.Done = append(p.Done, fmt.Sprintf("%s is %s", from, to))
	}
	files := map[string]bool{}
	for _, c := range p.Changes {
		files[c.File] = true
	}
	for rel := range files {
		now := rel
		for from, to := range moved {
			if rel == from || strings.HasPrefix(rel, from+string(filepath.Separator)) {
				now = to + strings.TrimPrefix(rel, from)
			}
		}
		path := filepath.Join(dir, now)
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(renameText(string(raw), p.From, p.To)), info.Mode().Perm()); err != nil {
			return err
		}
		touched, written = append(touched, now), append(written, now)
	}
	// lmice.toml's [fleet] and [[device]] when it holds this fleet (settings.go).
	if text, from, ok, err := fleetFromSettings(dir); err != nil {
		return err
	} else if ok {
		if renamed := renameText(text, p.From, p.To); renamed != text {
			fleetFile, err := fleetfile.Place(dir)
			if err != nil {
				return err
			}
			if err := fleetWritten(fleetFile, []byte(renamed)); err != nil {
				return err
			}
			p.Done = append(p.Done, "renamed in "+from)
		}
	}
	if len(files) > 0 {
		p.Done = append(p.Done, fmt.Sprintf("the fleet folder: %d line(s) in %d record file(s) name %s", len(p.Changes), len(files), p.To))
	}
	if !isGit {
		return nil
	}
	// git mv staged the moves; the records written are added.
	if len(written) > 0 {
		if err := git(append([]string{"add", "--"}, written...)...); err != nil {
			return err
		}
	}
	return git(append([]string{"commit", "-q", "-m", "fleet rename: " + p.From + " is " + p.To, "--"}, touched...)...)
}

// renameTweak records the new name on the device: what changed on the
// machine, the reason only when one was given (never guessed).
func renameTweak(p *RenamePlan, date string) error {
	file := filepath.Join(p.FleetFolder, "tweaks", p.To+".toml")
	unlock, err := lockFile(file)
	if err != nil {
		return err
	}
	defer unlock()
	raw, err := os.ReadFile(file)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	how := "hostnamectl (scutil on a Mac)"
	if p.Machine.Windows {
		how = "Rename-Computer, taken at its next restart"
	}
	was, undo := p.From, fmt.Sprintf("lmice fleet rename %s %s -y", p.To, p.From)
	if p.From == p.To {
		// The fleet's name stayed; the machine had a name of its own.
		was = cmp.Or(p.Machine.Computer, "another name")
		undo = fmt.Sprintf("on the machine: its old name back (%s) and tailscale set --hostname=%s", was, cmp.Or(p.Machine.Tailnet, strings.ToLower(was)))
	}
	t := Tweak{
		Name:   "computer-name",
		What:   fmt.Sprintf("the computer is named %s, was %s: its own name (%s) and its tailnet name (tailscale set --hostname)", p.To, was, how),
		Why:    p.Why,
		Since:  date,
		Source: "lmice fleet rename",
		Undo:   undo,
	}
	text, err := withTweak(string(raw), p.To, t)
	if err != nil {
		return err
	}
	if err := writeCommitted(file, text, 0o644, "fleet rename: "+p.To+"'s tweak computer-name"); err != nil {
		return err
	}
	p.Done = append(p.Done, fmt.Sprintf("tweak computer-name on %s", p.To))
	return nil
}
