// lmice config: lmice's settings as one view, lmice.toml first and each part
// it does not hold yet from the file that holds it today, with where every
// part came from (docs/research/2026-11-30-one-settings-file.md, step 1).
// It reads; nothing changes. lmice config import (step 2) writes lmice.toml
// from those files, which stay where they are.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/config"
	"linuxmice/lmicego/internal/fleetfile"
)

// cmdConfig is `lmice config` in the command table (main.go): its help and how it runs.
var cmdConfig = Command{
	Name:    "config",
	About:   "lmice's settings as one view, under a header that says where they live and how they are kept (the settings folder, whether it is a git repository, and whether the nightly export includes it: read from the export's own program, which [backups_usb] script names or else the system unit whose program writes [backups_usb] pattern; -o json: folder): lmice.toml first, and each part it does not hold yet from the file that holds it today (attention.toml, the fleet file, owner-words.txt and the rest), with where every part came from and the files left over beside lmice.toml; one part's settings with its name; a secret's value is never shown, and the private words only counted. lmice config import writes lmice.toml from those files, their comments carried beside their settings and no secret in it, the files themselves left in place, and checks that the settings read again are the same. lmice's commands read each part the same way (lmice.toml's part, else its own file), and a command that writes one writes its own file and lmice.toml's part with it; lmice config get PART -o json gives one part to a reader not moved yet; lmice config move moves the fleet folder out of itself (docs/research/2026-11-30-one-settings-file.md)",
	Details: "`config move`: lmice config move takes the fleet folder (~/.config/linuxmice/fleet, often a git checkout of a fleet repository) out of itself: the fleet file, owner-words.txt, hardware.toml, net.toml and projects/projects.toml become parts of lmice.toml; what lmice writes about the fleet (keys.toml, tweaks/, devices/, deps/, intrusion/, the push check's word counts) goes to its state (~/.local/state/linuxmice/fleet-records); files of their own format (components/, repos.toml, privacy/) beside lmice.toml; the rest is notes: notes.md beside lmice.toml, everything else under ~/.config/linuxmice/notes/ (a report read-only); the old folder is kept aside as fleet.bak-DATE (a link alone, its checkout untouched), nothing deleted, and the settings read again from the new places must be the same. After it, lmice config names every file that still points at the old folder (the coding agents' rules files and skill links, settings files under ~/.config) with where that place is now. `config notes -d D`: the notes folder is plain files, no repository to clone, so this is how the notes coding agents start from (notes.md, notes/agents/, notes/skills/; reports and the rest stay) reach another Linux or macOS device of the fleet: copied one way from this device, a file there that differs kept as .bak-DATE first, what is only there left, nothing deleted, readable by its owner alone; lmice skills install --all --replace --device D then links the instructions and skills there.",
	Example: "lmice config; lmice config attention; lmice config -o json; lmice config get attention -o json; lmice config import -n; lmice config import -y; lmice config move -n; lmice config move -y; lmice config notes -d D -n; lmice config notes -d D -y",
	Changes: true,
	Data:    dataSettings,
	words:   true,
	options: "Options: [PART]; get PART (one part's settings as lmice's commands read them, for a reader not moved to lmice.toml yet); import (lmice.toml written from those files, which stay; one there before kept as .bak-DATE; the settings read again must be the same); move (the fleet folder into lmice.toml, lmice's state and notes, the folder kept aside); -o json, -n, -y; notes -d D (the notes agents start from, notes.md, notes/agents/ and notes/skills/, copied from this device onto D, Linux or macOS; a differing file there kept as .bak-DATE, nothing deleted; then lmice skills install --all --replace --device D links them)\n",
	run:     runConfig,
	Systems: []string{"windows", "mac"},
}

func runConfig(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 0 && opts.Rest[0] == "notes" {
		if len(opts.Rest) > 1 {
			return cli.UsageError("lmice config notes -d DEVICE [-n | -y]: this controller's notes for agents copied onto another device")
		}
		return configNotes(opts, out)
	}
	if opts.Fleet || len(opts.Devices) > 0 {
		return cli.UsageError("lmice config reads this machine's own settings: no -d or --fleet")
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "import" {
		if len(opts.Rest) > 1 {
			return cli.UsageError("lmice config import [-n | -y] [-o json]: lmice.toml written from the files that hold its parts today")
		}
		return configImport(opts, out)
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "move" {
		if len(opts.Rest) > 1 {
			return cli.UsageError("lmice config move [-n | -y] [-o json]: the fleet folder (~/.config/linuxmice/fleet) moved into lmice.toml, lmice's state and notes beside it, the folder kept aside")
		}
		return configMove(opts, out)
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "write-fleet" {
		if len(opts.Rest) != 2 {
			return cli.UsageError("lmice config write-fleet FILE: the fleet file's new text in FILE written into lmice.toml's [fleet], [[device]], [guide] and [[page]] (for lmice's Rust part, whose fleet file writers write lmice.toml through it)")
		}
		return configWriteFleet(opts.Rest[1])
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "get" {
		if len(opts.Rest) != 2 {
			return cli.UsageError("lmice config get PART [-o json]: one part's settings as lmice's commands read them (lmice.toml's part, else its own file), for a reader that has not moved to lmice.toml yet")
		}
		return configGet(opts.Rest[1], opts, out)
	}
	if len(opts.Rest) > 1 {
		return cli.UsageError("lmice config [PART] [-o json]: every part and where it comes from, or one part's settings; lmice config get PART -o json; lmice config import -n | -y")
	}
	v, err := config.Load(fleetfile.Home(), fleetfile.Dir())
	if err != nil {
		return err
	}
	readers, moved := config.MovedReaders(fleetfile.Home())
	v.Readers = readers
	if len(opts.Rest) == 1 {
		name := opts.Rest[0]
		for _, p := range v.Parts {
			if p.Name == name {
				if opts.JSON {
					return cli.WriteJSON(out, p)
				}
				return writePart(out, p)
			}
		}
		known := strings.Join(config.Known(), ", ")
		for _, k := range config.Known() {
			if k == name {
				return fmt.Errorf("%s holds no settings here: neither lmice.toml nor its own file has it", name)
			}
		}
		return cli.UsageError(fmt.Sprintf("%s is no part of lmice's settings (the parts: %s)", name, known))
	}
	folder := readConfigFolder(v, fleetfile.Home())
	if opts.JSON {
		return cli.WriteJSON(out, struct {
			config.View
			Folder configFolder `json:"folder"`
		}{v, folder})
	}
	writeConfigFolder(out, folder)
	if v.Exists {
		fmt.Fprintf(out, "lmice.toml: %s\n", v.File)
	} else {
		fmt.Fprintf(out, "lmice.toml: not there yet (%s); every part below comes from the file that holds it today\n", v.File)
	}
	width := 4
	for _, p := range v.Parts {
		if len(p.Name) > width {
			width = len(p.Name)
		}
	}
	leftOver := 0
	for _, p := range v.Parts {
		what := fmt.Sprintf("%d setting(s)", p.Count)
		if p.Name == "private" {
			what = fmt.Sprintf("%d word(s), never shown", p.Count)
		}
		fmt.Fprintf(out, "  %-*s  %-24s %s\n", width, p.Name, what, p.Source)
		for _, f := range p.AlsoIn {
			fmt.Fprintf(out, "  %-*s  %-24s %s (left over: lmice.toml holds this part)\n", width, "", "", f)
			leftOver++
		}
	}
	if len(v.Parts) == 0 {
		fmt.Fprintln(out, "  no settings here yet")
	}
	if leftOver > 0 {
		fmt.Fprintf(out, "%d file(s) left over beside lmice.toml: lmice's Go commands read lmice.toml for that part and write both; the file stays for the readers not moved yet (the Rust part's) until they do\n", leftOver)
	}
	if len(readers) > 0 {
		fmt.Fprintf(out, "Still naming the fleet folder lmice config move left aside (%s, now %s): point each at the new place\n", moved.Folder, moved.Aside)
		for _, r := range readers {
			now := ""
			if r.Now != "" {
				now = ", now " + r.Now
			}
			fmt.Fprintf(out, "  %s: %s%s\n", r.File, r.Names, now)
		}
	}
	fmt.Fprintln(out, "One part's settings: lmice config PART (a secret's value is never shown)")
	return nil
}

// configWriteFleet puts a fleet file's new text (in file) into lmice.toml,
// for a writer in lmice's Rust part once lmice.toml holds the fleet: only
// the fleet's tables change, the file before kept as .bak-DATE, the result
// read back (config.WriteFleet). A lmice.toml without the fleet is refused:
// the fleet file is then the writer's to write.
func configWriteFleet(file string) error {
	home := fleetfile.Home()
	if !config.HasPart(home, "fleet") {
		return fmt.Errorf("%s holds no [fleet]: write the fleet file itself", config.Path(home))
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	_, err = config.WriteFleet(home, string(raw), time.Now())
	return err
}

// writePart prints one part's settings as KEY = VALUE lines, sorted, nested
// tables by their dotted names.
func writePart(out io.Writer, p config.Part) error {
	fmt.Fprintf(out, "[%s] from %s\n", p.Name, p.Source)
	if p.Name == "private" {
		fmt.Fprintf(out, "  %d word(s); they are never shown\n", p.Count)
		return nil
	}
	var lines []string
	var walk func(prefix string, val any)
	walk = func(prefix string, val any) {
		switch t := val.(type) {
		case map[string]any:
			for k, v := range t {
				key := k
				if prefix != "" {
					key = prefix + "." + k
				}
				walk(key, v)
			}
		default:
			raw, _ := json.Marshal(val)
			lines = append(lines, fmt.Sprintf("  %s = %s", prefix, raw))
		}
	}
	switch t := p.Values.(type) {
	case []any:
		for i, v := range t {
			walk(fmt.Sprintf("%d", i+1), v)
		}
	default:
		walk("", t)
	}
	sort.Strings(lines)
	for _, l := range lines {
		fmt.Fprintln(out, l)
	}
	return nil
}

// ConfigGetSchema is the schema of `lmice config get PART -o json`.
const ConfigGetSchema = "linuxmice.config.get.v1"

// configGet is one part's settings as lmice's commands read them, for a
// reader that has not moved to lmice.toml yet (the Rust part's): the values
// of lmice.toml's part when it holds it, else of the part's own file, a
// secret's value hidden; the private words are never given.
func configGet(name string, opts cli.Options, out io.Writer) error {
	if name == "private" {
		return cli.UsageError("the private words are never shown: lmice's push check and public export read them from lmice.toml themselves")
	}
	v, err := config.Load(fleetfile.Home(), fleetfile.Dir())
	if err != nil {
		return err
	}
	for _, p := range v.Parts {
		if p.Name != name {
			continue
		}
		if opts.JSON {
			return cli.WriteJSON(out, struct {
				Schema string `json:"schema_version"`
				Name   string `json:"name"`
				Source string `json:"source"`
				Values any    `json:"values"`
			}{ConfigGetSchema, p.Name, p.Source, p.Values})
		}
		return writePart(out, p)
	}
	for _, k := range config.Known() {
		if k == name {
			return fmt.Errorf("%s holds no settings here: neither lmice.toml nor its own file has it", name)
		}
	}
	return cli.UsageError(fmt.Sprintf("%s is no part of lmice's settings (the parts: %s)", name, strings.Join(config.Known(), ", ")))
}
