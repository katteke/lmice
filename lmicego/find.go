package main

// lmice find: where something lives in the fleet, by name. Every
// self-hosted service with its device, how it runs, its address and ports,
// and every device and server with what it is for (a search for a
// self-hosted password server found nothing in the GUI, which searched the
// open page only; so every hosted service, read generically, never a
// hardcoded list).
//
// Nothing is listed here: the services are what each device's integrations
// declare (the fleet file's runs = ["ID"], whose components/ID.toml answers
// services.status, read the way lmice services --fleet reads them,
// servicesdeclared.go) and the fleet file's own services; the machines are
// lmice fleet list's. A new service shows up once its integration reports
// it. Only the devices that declare something are asked, all at once.
// lmice's own features are the tasks of lmice guide (guideBuiltLines and
// the fleet file's [guide] tasks): a search for "vpn" finds the VPN, its
// command and what it does (typing vpn in the GUI's search once found
// nothing).
//
//	lmice find [WORDS...] [-o json]   without words: everything
//
// Every word must appear in what is known of a result (its name, id,
// device, how it runs, its address and ports, what a device is for, a
// feature's task and command), case ignored. The GUI's search asks once without words and matches the same
// way as you type.

import (
	"cmp"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"regexp"
	"sort"
	"strings"
	"sync"
)

const findSchema = "linuxmice.find.v1"

// FindReport is `lmice find`'s answer.
type FindReport struct {
	Schema  string      `json:"schema_version"`
	Words   []string    `json:"words"`
	Results []FoundItem `json:"results"`
	// Notes say what could not be read (a device offline, an integration
	// that did not answer), so a missing result is not taken for absence.
	Notes  []string `json:"notes"`
	Detail string   `json:"detail"`
}

// FoundItem is one service, feature, device or server.
type FoundItem struct {
	// Kind: service, feature (one of lmice's own, a task of lmice guide:
	// its command path as ID and Name, what it does as Does, its commands
	// as Command), device or server.
	Kind   string `json:"kind"`
	ID     string `json:"id"`
	Name   string `json:"name"`
	Device string `json:"device"`
	// A service's: how it runs (the integration's kind: compose, systemd,
	// user-systemd, port; user-unit for the fleet file's own), its state
	// as the integration reports it, its address and ports, and the
	// integration that runs it.
	How      string   `json:"how,omitempty"`
	State    string   `json:"state,omitempty"`
	URL      string   `json:"url,omitempty"`
	Ports    []string `json:"ports,omitempty"`
	From     string   `json:"from,omitempty"`
	FromName string   `json:"from_name,omitempty"`
	// A machine's: what it is for, and why it is not reached now.
	Does    string `json:"does,omitempty"`
	Offline string `json:"offline,omitempty"`
	// Command is the lmice command that shows it whole.
	Command string `json:"command"`
}

// cmdFind is `lmice find` in the command table (main.go): its help and how it runs.
var cmdFind = Command{
	Name:    "find",
	About:   "Where something lives in the fleet, by name: every self-hosted service with its device, how it runs, its address to open and its ports (what each device's integrations report through services.status, and the fleet file's own services), every feature of lmice with its command and what it does (the tasks of lmice guide), and every device and server with what it is for; every word given must match, case ignored; without words, everything (the GUI's search reads that once and matches as you type)",
	Example: "lmice find WORD; lmice find WORD WORD -o json; lmice find -o json",
	Data:    dataMachine,
	words:   true,
	options: "Options: WORDS (each must match a name, device, how it runs, address, port, what a device is for or a feature's task and command), -o json\n",
	// run: runFind, set in init (it reads the guide, which reads this table).
	Systems:    []string{"windows"},
	Controller: true,
}

func runFind(opts cli.Options, out io.Writer) error {
	for _, w := range opts.Rest {
		if strings.HasPrefix(w, "-") {
			return cli.UsageError(fmt.Sprintf("lmice find takes words to look for, not %q (lmice help find)", w))
		}
	}
	if len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("lmice find always looks at the whole fleet; give it words instead (lmice find WORD)")
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	words := findWords(opts.Rest)
	decls, declErr := fleetDeclarations()
	r := findIndex(machines, decls, readDeclarations(this, machines, decls))
	lines := guideBuiltLines()
	if l, err := loadFleetFile(); err == nil {
		for _, t := range l.File.Guide.Tasks {
			lines = append(lines, guideLine{task: t.Task, command: t.Command})
		}
	}
	r.Results = append(r.Results, findFeatures(lines, attentionModulesHere())...)
	if declErr != nil {
		r.Notes = append([]string{"the fleet file was not read, so no service is listed: " + firstLine(declErr.Error())}, r.Notes...)
	}
	r.Results = matchFound(r.Results, words)
	r.Words = words
	r.Detail = findDetail(r)
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	_, err = io.WriteString(out, textFind(r))
	return err
}

// findWords are the words looked for, lower case; "a b" given as one
// argument is two words.
func findWords(rest []string) []string {
	words := []string{}
	return append(words, strings.Fields(strings.ToLower(strings.Join(rest, " ")))...)
}

// declarationRead is what one device's declared script printed.
type declarationRead struct {
	output string
	err    error
}

// readDeclarations asks every device that declares services for their
// status, all at once; only the integrations' status, not the checks.
func readDeclarations(this string, machines []Machine, decls map[string]declared) map[string]declarationRead {
	out := map[string]declarationRead{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, m := range machines {
		d := decls[m.ID]
		if m.Windows || len(d.Runs) == 0 {
			continue
		}
		script := declaredScript(declared{Runs: d.Runs})
		if script == "" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			output, err := declaredRun(m, this, script)
			mu.Lock()
			out[m.ID] = declarationRead{output, err}
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

// findIndex is every service and machine known, in the fleet's order.
func findIndex(machines []Machine, decls map[string]declared, reads map[string]declarationRead) FindReport {
	r := FindReport{Schema: findSchema, Results: []FoundItem{}, Notes: []string{}}
	for _, m := range machines {
		d := decls[m.ID]
		for _, id := range d.Unknown {
			r.Notes = append(r.Notes, fmt.Sprintf("%s: the fleet file says it runs %s, but no component file answers %s", m.ID, id, servicesStatus))
		}
		seen := map[string]bool{}
		if read, asked := reads[m.ID]; asked {
			if read.err != nil {
				r.Notes = append(r.Notes, fmt.Sprintf("%s's services were not read: %s", m.ID, firstLine(read.err.Error())))
			} else {
				dr := parseDeclared(read.output, d)
				for _, note := range dr.notes {
					r.Notes = append(r.Notes, m.ID+": "+note)
				}
				for _, a := range d.Runs {
					for _, row := range dr.rows[a.File] {
						if row.ID == "" || seen[row.ID] {
							continue
						}
						seen[row.ID] = true
						r.Results = append(r.Results, FoundItem{
							Kind: "service", ID: row.ID, Name: cmp.Or(row.Name, row.ID), Device: m.ID,
							How: row.Kind, State: row.State, URL: webAddress(row.URL), Ports: row.Ports,
							From: a.File, FromName: cmp.Or(a.Name, a.File),
							Command: "lmice selfhost -d " + m.ID,
						})
					}
				}
			}
		}
		// The fleet file's own services (user units a rebuild turns on),
		// where no integration already reported them.
		for _, unit := range d.Services {
			id := strings.TrimSuffix(unit, ".service")
			if !cli.PlainName(id) || seen[id] {
				continue
			}
			seen[id] = true
			r.Results = append(r.Results, FoundItem{
				Kind: "service", ID: id, Name: id, Device: m.ID, How: "user-unit",
				From: fromFleetFile, FromName: "the fleet file",
				Command: "lmice services -d " + m.ID,
			})
		}
	}
	for _, m := range machines {
		kind := "device"
		if m.Kind == "server" {
			kind = "server"
		}
		cmd := "lmice describe -d " + m.ID
		if m.Windows {
			cmd = "lmice windows --device " + m.ID
		}
		r.Results = append(r.Results, FoundItem{
			Kind: kind, ID: m.ID, Name: m.ID, Device: m.ID, Does: m.Does, Offline: m.Offline,
			Command: cmd,
		})
	}
	return r
}

// findFeatures are lmice's own features, one per task of `lmice guide`
// (its tasks written here, the commands they do not place, the fleet
// file's own), so a search for "vpn" or "backups" finds the feature, its
// command and what it does. A feature's id is its command path ("power
// recover"); a path given by two tasks is listed once, the first. A task
// whose module is off here is left out, as the guide leaves it out.
func findFeatures(lines []guideLine, mods attentionModules) []FoundItem {
	out := []FoundItem{}
	seen := map[string]bool{}
	for _, l := range lines {
		path := featurePath(l.command)
		if path == "" || seen[path] || !mods.lineOn(l.command) {
			continue
		}
		seen[path] = true
		out = append(out, FoundItem{Kind: "feature", ID: path, Name: path, Does: l.task, Command: l.command})
	}
	return out
}

// featurePath is the command path of a task's first lmice command: the
// one or two words after "lmice" that are a command and its verb, not a
// flag or a placeholder ("lmice power recover --fleet" is "power
// recover", "lmice describe --device D" is "describe").
func featurePath(command string) string {
	words := strings.Fields(command)
	for i, w := range words {
		if w != "lmice" {
			continue
		}
		var path []string
		for _, next := range words[i+1:] {
			word := strings.TrimRight(next, ";,")
			if len(path) == 2 || !featureWord.MatchString(word) {
				break
			}
			path = append(path, word)
			if word != next {
				break
			}
		}
		if len(path) > 0 {
			return strings.Join(path, " ")
		}
	}
	return ""
}

// featureWord is a word of a command path: small letters and hyphens.
var featureWord = regexp.MustCompile(`^[a-z][a-z-]*$`)

// webAddress is an address a browser can open: http or https only.
func webAddress(u string) string {
	if strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://") {
		return u
	}
	return ""
}

// findText is everything a word may match in a result. A port matches by
// its number and protocol ("8449/tcp"), not by who reaches it, so "back"
// does not find every service on loopback.
func findText(f FoundItem) string {
	words := []string{f.Kind, f.ID, f.Name, f.Device, f.How, f.State, f.URL, f.FromName, f.Does}
	if f.Kind == "feature" {
		// A feature's command is part of what it is; a machine's
		// (lmice describe -d D) would make every device match "describe".
		words = append(words, f.Command)
	}
	for _, p := range f.Ports {
		if fields := strings.Fields(p); len(fields) > 0 {
			words = append(words, fields[0])
		}
	}
	return strings.ToLower(strings.Join(words, " "))
}

// matchFound keeps the results every word appears in, best first: a name
// that is the word, then one that starts with it, then one that holds it,
// then a match elsewhere; services, then features, then machines.
func matchFound(items []FoundItem, words []string) []FoundItem {
	if len(words) == 0 {
		return items
	}
	type scored struct {
		item  FoundItem
		score int
	}
	var kept []scored
	for _, f := range items {
		text := findText(f)
		all := true
		for _, w := range words {
			if !strings.Contains(text, w) {
				all = false
				break
			}
		}
		if !all {
			continue
		}
		name, first := strings.ToLower(f.Name), words[0]
		score := 3
		switch {
		case name == first || strings.ToLower(f.ID) == first:
			score = 0
		case strings.HasPrefix(name, first) || strings.HasPrefix(strings.ToLower(f.ID), first):
			score = 1
		case strings.Contains(name, first):
			score = 2
		}
		kept = append(kept, scored{f, score})
	}
	sort.SliceStable(kept, func(i, j int) bool {
		if kept[i].score != kept[j].score {
			return kept[i].score < kept[j].score
		}
		return findKindRank(kept[i].item.Kind) < findKindRank(kept[j].item.Kind)
	})
	out := make([]FoundItem, 0, len(kept))
	for _, k := range kept {
		out = append(out, k.item)
	}
	return out
}

// findKindRank orders equal matches: services, then features, then
// machines.
func findKindRank(kind string) int {
	switch kind {
	case "service":
		return 0
	case "feature":
		return 1
	}
	return 2
}

func findDetail(r FindReport) string {
	services, features, machines := 0, 0, 0
	for _, f := range r.Results {
		switch f.Kind {
		case "service":
			services++
		case "feature":
			features++
		default:
			machines++
		}
	}
	what := fmt.Sprintf("%d service(s), %d feature(s), %d device(s) and server(s)", services, features, machines)
	if len(r.Words) > 0 {
		if services+features+machines == 0 {
			what = fmt.Sprintf("nothing matches %q", strings.Join(r.Words, " "))
		} else {
			what = fmt.Sprintf("%q: %s", strings.Join(r.Words, " "), what)
		}
	}
	if len(r.Notes) > 0 {
		what += fmt.Sprintf("; %d note(s) on what was not read", len(r.Notes))
	}
	return what
}

func textFind(r FindReport) string {
	var b strings.Builder
	b.WriteString(r.Detail + "\n")
	for _, f := range r.Results {
		switch f.Kind {
		case "service":
			fmt.Fprintf(&b, "\n%s  service on %s (%s", f.Name, f.Device, cmp.Or(f.How, "service"))
			if f.State != "" {
				b.WriteString(", " + f.State)
			}
			b.WriteString(")\n")
			if f.URL != "" {
				b.WriteString("  open: " + f.URL + "\n")
			}
			if len(f.Ports) > 0 {
				b.WriteString("  ports: " + strings.Join(f.Ports, ", ") + "\n")
			}
			fmt.Fprintf(&b, "  from %s; %s\n", f.FromName, f.Command)
		case "feature":
			fmt.Fprintf(&b, "\n%s  feature\n  %s\n  %s\n", f.Name, f.Does, f.Command)
		default:
			fmt.Fprintf(&b, "\n%s  %s\n", f.Name, f.Kind)
			if f.Does != "" {
				b.WriteString("  " + f.Does + "\n")
			}
			if f.Offline != "" {
				b.WriteString("  now: " + f.Offline + "\n")
			}
			b.WriteString("  " + f.Command + "\n")
		}
	}
	for _, n := range r.Notes {
		b.WriteString("\nnote: " + n)
	}
	if len(r.Notes) > 0 {
		b.WriteString("\n")
	}
	return b.String()
}
