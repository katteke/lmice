package main

// lmice space data: a device's data that no rebuild brings back, and its
// backup before a wipe. lmice fleet capture, lmice fleet rebuild and lmice
// apply put a device's configuration back; what a person or a program made
// on it (conversation histories, browser profiles, folders outside git,
// commits on no remote, Docker volumes, an integration's state) only a copy
// brings back.
//
// It extends lmice space rather than standing beside it: space already
// reads each device's home folder over its SSH and owns the one list of
// what is rebuildable. Data is what is left once that list is taken out:
//
//   - every path space lists (build output, tool caches, superseded
//     releases, lmice's retired copies), read with space's own probe;
//   - reinstalledPlaces (space.go): toolchains, package stores, game
//     libraries and cache folders, which a tool or lmice setup installs
//     again and clean never removes;
//   - a git repository whose every commit is on a remote, with nothing
//     uncommitted, no stash, and no file it ignores that is not rebuildable
//     (space's rebuildableIgnored judges that, as for an agent worktree);
//   - lmice's retired folder (old program copies and handover copies);
//   - whatever a handover names (handover.toml, lmice handover, ADR 0097):
//     its paths, and any place or Docker volume whose name holds one of its
//     markers. That data leaves the fleet only through its handover, so a
//     backup never takes it;
//   - a Docker volume whose name ends in cache;
//   - ~/.ssh: the device's own keys, which a rebuilt device makes again.
//
// Everything else counts as data, whatever its name: lmice keeps what it
// cannot prove rebuildable. The integrations' state folders (a component's
// [bridge] state) and the Docker volumes are data read as root (sudo -n).
//
//	lmice space data [-d D]... [--fleet] [-o json]
//	lmice space data save [-d D] [-y|-n] [-o json]
//
// save packs the data into this machine's backup folder,
// ~/Backups/device-data/DEVICE/: one tar.gz of the home folder's places
// and, where the device lets lmice read as root, one of the state folders
// and volumes, each streamed from the device over its SSH into age,
// encrypted to the backup key's recipient (vault.toml's backup_recipient,
// the key lmice backups verify opens), never written in the clear, then
// checked as an age file and given a .sha256. Nothing on the device
// changes.

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
	"linuxmice/lmicego/internal/vault"
)

//go:embed devicedata-probe.sh
var dataProbeShell string

const (
	dataSchema      = "linuxmice.space.data.v1"
	dataFleetSchema = "linuxmice.space.data.fleet.v1"
	dataSaveSchema  = "linuxmice.space.data.save.v1"
	// dataTimeout: the probe measures every place of the home folder.
	dataTimeout = 15 * time.Minute
	// dataSaveTimeout: one archive of the whole data, over the network.
	dataSaveTimeout = 12 * time.Hour
	// dataBackupDir is home-relative, beside the other backups.
	dataBackupDir = "Backups/device-data"
)

// Verdicts: what a place is.
const (
	dataIsData        = "data"
	dataIsRebuildable = "rebuildable"
	dataIsOnRemote    = "on-remote"
	dataIsEmployer    = "handover"
	dataIsLmice       = "lmice"
)

// dataSplitBase are home-relative folders measured child by child: where
// programs keep their settings and data side by side.
var dataSplitBase = []string{".config", ".local", ".local/share", ".local/state", "Library", "Library/Application Support"}

// DataPlace is one place of a device.
type DataPlace struct {
	// Path is home-relative, absolute for a state folder, the volume's
	// name for a Docker volume.
	Path string `json:"path"`
	// Kind: file, folder, repo, state or volume.
	Kind string `json:"kind"`
	// KiB is its size without what Excluded names.
	KiB uint64 `json:"kib"`
	// Verdict: data, rebuildable, on-remote, handover or lmice.
	Verdict string `json:"verdict"`
	Why     string `json:"why"`
	// Excluded are paths inside it a backup leaves out (home-relative):
	// rebuildable ones, and what a handover names.
	Excluded []string `json:"excluded,omitempty"`
	// Root: read as root (sudo -n) by a backup.
	Root bool      `json:"root,omitempty"`
	Repo *DataRepo `json:"repo,omitempty"`
	// Project and ComposeVolume: the compose project a Docker volume
	// belongs to and its key in the compose file (its labels), so a
	// restore makes it again as compose would.
	Project       string `json:"compose_project,omitempty"`
	ComposeVolume string `json:"compose_volume,omitempty"`
}

// DataCompose is one compose project on the device (docker compose ls -a):
// lmice fleet capture declares it and a rebuild brings it up from its
// compose file (in a repository or a kept file); its named volumes are
// data, in the backup.
type DataCompose struct {
	Name   string   `json:"name"`
	Status string   `json:"status"`
	Files  []string `json:"files"`
	// Volumes are its named volumes, by the compose project label.
	Volumes []string `json:"volumes,omitempty"`
}

// DataRepo is what a git repository holds that no remote has.
type DataRepo struct {
	Remotes int `json:"remotes"`
	// Ahead are its commits on no remote; every commit without a remote.
	Ahead   int `json:"ahead"`
	Stashes int `json:"stashes"`
	Changed int `json:"changed"`
	// Kept are the files it ignores that are not rebuildable (a .env, a
	// local database).
	Kept []string `json:"kept,omitempty"`
}

// DataReport is one device's data.
type DataReport struct {
	Schema string `json:"schema_version"`
	Device string `json:"device"`
	// Status: ok, offline, error, refused or "not for Windows".
	Status string `json:"status"`
	Detail string `json:"detail"`
	// DataKiB is what a backup takes; Totals is every verdict's size.
	DataKiB uint64            `json:"data_kib"`
	Totals  map[string]uint64 `json:"totals_kib"`
	// RootReadable: the device lets lmice read as root (sudo -n), so a
	// backup takes the places marked root.
	RootReadable bool        `json:"root_readable"`
	Places       []DataPlace `json:"places"`
	// Compose are the device's compose projects.
	Compose    []DataCompose `json:"compose,omitempty"`
	Notes      []string      `json:"notes,omitempty"`
	dockerRoot string
	homeDir    string
}

// dataHandover is what one handover names: paths (home-relative) and
// markers (lower case).
type dataHandover struct {
	Name    string
	Paths   []string
	Markers []string
}

// dataHandovers reads handover.toml (lmice handover's file); none when it
// is missing. A variable, so a test brings its own.
var dataHandovers = func() ([]dataHandover, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return nil, nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, "linuxmice", "handover.toml"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parseHandovers(string(raw))
}

// parseHandovers is each [[handover]]'s name, paths and markers.
func parseHandovers(text string) ([]dataHandover, error) {
	doc, err := toml.Parse(text)
	if err != nil {
		return nil, fmt.Errorf("handover.toml: %v", err)
	}
	list, _ := doc["handover"].([]any)
	var out []dataHandover
	for _, item := range list {
		t, ok := item.(map[string]any)
		if !ok {
			continue
		}
		h := dataHandover{}
		h.Name, _ = t["name"].(string)
		for _, p := range vault.TOMLStrings(t["paths"]) {
			if p = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(p, "~/"), "$HOME/"), "/"); p != "" && p != "~" {
				h.Paths = append(h.Paths, p)
			}
		}
		for _, m := range vault.TOMLStrings(t["markers"]) {
			if m = strings.ToLower(strings.TrimSpace(m)); m != "" {
				h.Markers = append(h.Markers, m)
			}
		}
		out = append(out, h)
	}
	return out, nil
}

// dataStates are the integrations' state folders (each component's
// [bridge] state), NAME|PATH, absolute ones only: a home-relative one is
// measured with the home folder.
var dataStates = func() []string {
	dir := componentsDir()
	if dir == "" {
		return nil
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.toml"))
	var out []string
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		doc, err := toml.Parse(string(raw))
		if err != nil {
			continue
		}
		bridge, _ := doc["bridge"].(map[string]any)
		state, _ := bridge["state"].(string)
		if strings.HasPrefix(state, "/") && !strings.ContainsAny(state, "\n|") {
			out = append(out, strings.TrimSuffix(filepath.Base(f), ".toml")+"|"+state)
		}
	}
	sort.Strings(out)
	return out
}

// dataSplit is every folder the probe measures child by child: the base
// ones, and the folders above each reinstalled place and each handover
// path, so those are places of their own.
func dataSplit(handovers []dataHandover) []string {
	set := map[string]bool{}
	for _, s := range dataSplitBase {
		set[s] = true
	}
	add := func(p string) {
		for i := strings.LastIndexByte(p, '/'); i > 0; i = strings.LastIndexByte(p, '/') {
			p = p[:i]
			set[p] = true
		}
	}
	for _, p := range reinstalledPlaces {
		add(p)
	}
	add(retiredRel)
	for _, h := range handovers {
		for _, p := range h.Paths {
			add(p)
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// dataProbe is the probe with its lists in front; system also asks sudo -n
// and Docker (the tests leave it out).
func dataProbe(handovers []dataHandover, states []string, system bool) string {
	on := ""
	if system {
		on = "1"
	}
	return "split=" + shellQuote(strings.Join(dataSplit(handovers), "\n")) + "\nstate=" + shellQuote(strings.Join(states, "\n")) + "\nsystem=" + on + "\n" + dataProbeShell
}

// within: path is under, or is, place (both home-relative).
func within(path, place string) bool {
	return path == place || strings.HasPrefix(path, place+"/")
}

// dataFacts is the probe's answer, read.
type dataFacts struct {
	places     []DataPlace
	ignored    map[string][]string
	sudo       bool
	dockerRoot string
	volumes    []DataPlace
	states     []DataPlace
	labels     map[string][2]string
	compose    []DataCompose
	homeDir    string
}

func parseDataFacts(answer string) dataFacts {
	f := dataFacts{ignored: map[string][]string{}, labels: map[string][2]string{}}
	num := func(s string) uint64 { n, _ := parseUint(strings.TrimSpace(s)); return n }
	count := func(s string) int { n, _ := strconv.Atoi(strings.TrimSpace(s)); return n }
	for _, line := range strings.Split(answer, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "file", "folder":
			if kib, path, ok := strings.Cut(value, "|"); ok && path != "" {
				f.places = append(f.places, DataPlace{Path: path, Kind: key, KiB: num(kib)})
			}
		case "repo":
			p := strings.SplitN(value, "|", 6)
			if len(p) == 6 && p[5] != "" {
				f.places = append(f.places, DataPlace{Path: p[5], Kind: "repo", KiB: num(p[0]), Repo: &DataRepo{Remotes: count(p[1]), Ahead: count(p[2]), Stashes: count(p[3]), Changed: count(p[4])}})
			}
		case "ignored":
			if repo, path, ok := strings.Cut(value, "|"); ok {
				f.ignored[repo] = append(f.ignored[repo], path)
			}
		case "volume":
			if size, name, ok := strings.Cut(value, "|"); ok && name != "" {
				f.volumes = append(f.volumes, DataPlace{Path: name, Kind: "volume", KiB: dockerKiB(size), Root: true})
			}
		case "state":
			p := strings.SplitN(value, "|", 3)
			if len(p) == 3 && strings.HasPrefix(p[2], "/") {
				f.states = append(f.states, DataPlace{Path: p[2], Kind: "state", KiB: num(p[0]), Root: true, Why: "the state of the integration " + p[1]})
			}
		case "volume_label":
			if p := strings.SplitN(value, "|", 3); len(p) == 3 && p[1] != "" {
				f.labels[p[0]] = [2]string{p[1], p[2]}
			}
		case "compose":
			var list []struct{ Name, Status, ConfigFiles string }
			if json.Unmarshal([]byte(value), &list) == nil {
				for _, c := range list {
					if c.Name == "" {
						continue
					}
					var files []string
					for _, file := range strings.Split(c.ConfigFiles, ",") {
						if file = strings.TrimSpace(file); file != "" {
							files = append(files, file)
						}
					}
					f.compose = append(f.compose, DataCompose{Name: c.Name, Status: c.Status, Files: files})
				}
			}
		case "sudo":
			f.sudo = value == "yes"
		case "docker_root":
			f.dockerRoot = value
		case "home_dir":
			f.homeDir = value
		}
	}
	return f
}

// dockerKiB reads Docker's size text (1.234GB, 15.54MB, 0B: decimal units).
func dockerKiB(text string) uint64 {
	text = strings.TrimSpace(text)
	i := strings.IndexFunc(text, func(r rune) bool { return (r < '0' || r > '9') && r != '.' })
	if i <= 0 {
		return 0
	}
	n, err := strconv.ParseFloat(text[:i], 64)
	if err != nil {
		return 0
	}
	scale := map[string]float64{"B": 1, "kB": 1e3, "KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12}[text[i:]]
	return uint64(n * scale / 1024)
}

// judgeData judges each place: the probe's facts, space's rebuildable
// entries and the handovers.
func judgeData(device, answer string, rebuildable []SpaceEntry, handovers []dataHandover) DataReport {
	f := parseDataFacts(answer)
	r := DataReport{Schema: dataSchema, Device: device, Status: "ok", Totals: map[string]uint64{}, RootReadable: f.sudo, Places: []DataPlace{}, dockerRoot: f.dockerRoot, homeDir: f.homeDir}
	employer := func(path string) string {
		lower := strings.ToLower(path)
		for _, h := range handovers {
			for _, p := range h.Paths {
				if within(path, p) {
					return h.Name
				}
			}
			for _, m := range h.Markers {
				if strings.Contains(lower, m) {
					return h.Name
				}
			}
		}
		return ""
	}
	for _, p := range f.places {
		switch {
		case within(p.Path, retiredRel):
			p.Verdict, p.Why = dataIsLmice, "lmice's retired copies (old programs, handover copies): never backed up"
		case employer(p.Path) != "":
			p.Verdict, p.Why = dataIsEmployer, "named by the handover "+employer(p.Path)+": it leaves only through that handover"
		case within(p.Path, ".ssh"):
			p.Verdict, p.Why = dataIsRebuildable, "the device's own SSH keys: a rebuilt device makes new ones and lmice fleet join lets them in; a copy is one more place a key could leak from"
		case reinstalled(p.Path) != "":
			p.Verdict, p.Why = dataIsRebuildable, "installed again by its tool or lmice setup ("+reinstalled(p.Path)+")"
		default:
			for _, e := range rebuildable {
				switch {
				case within(p.Path, e.Path):
					p.Verdict, p.Why = dataIsRebuildable, "rebuildable, as lmice space lists it ("+e.Kind+")"
				case within(e.Path, p.Path) && e.Path != p.Path:
					p.Excluded = append(p.Excluded, e.Path)
					p.KiB -= min(p.KiB, e.KiB)
				}
			}
			if p.Verdict != "" {
				break
			}
			for _, h := range handovers {
				for _, hp := range h.Paths {
					if within(hp, p.Path) && hp != p.Path {
						p.Excluded = append(p.Excluded, hp)
					}
				}
			}
			p.Verdict, p.Why = dataIsData, dataWhy(p)
			if p.Repo != nil {
				for _, path := range f.ignored[p.Path] {
					if !rebuildableIgnored(path) {
						p.Repo.Kept = append(p.Repo.Kept, path)
					}
				}
				if p.Repo.Remotes > 0 && p.Repo.Ahead == 0 && p.Repo.Stashes == 0 && p.Repo.Changed == 0 && len(p.Repo.Kept) == 0 {
					p.Verdict = dataIsOnRemote
				}
				p.Why = dataWhy(p)
			}
		}
		r.Places = append(r.Places, p)
	}
	for _, v := range f.volumes {
		v.Project, v.ComposeVolume = f.labels[v.Path][0], f.labels[v.Path][1]
		switch {
		case employer(v.Path) != "":
			v.Verdict, v.Why = dataIsEmployer, "a Docker volume named by the handover "+employer(v.Path)+": it leaves only through that handover"
		case strings.HasSuffix(strings.ToLower(v.Path), "cache"):
			v.Verdict, v.Why = dataIsRebuildable, "a Docker volume that is a cache"
		case v.Project != "":
			v.Verdict, v.Why = dataIsData, "a Docker volume of the compose project "+v.Project+", read as root"
		default:
			v.Verdict, v.Why = dataIsData, "a Docker volume, read as root"
		}
		r.Places = append(r.Places, v)
	}
	for _, c := range f.compose {
		for _, v := range f.volumes {
			if f.labels[v.Path][0] == c.Name {
				c.Volumes = append(c.Volumes, v.Path)
			}
		}
		r.Compose = append(r.Compose, c)
	}
	for _, s := range f.states {
		s.Verdict = dataIsData
		if h := employer(s.Path); h != "" {
			s.Verdict, s.Why = dataIsEmployer, "named by the handover "+h+": it leaves only through that handover"
		}
		r.Places = append(r.Places, s)
	}
	sort.SliceStable(r.Places, func(i, j int) bool { return r.Places[i].KiB > r.Places[j].KiB })
	for _, p := range r.Places {
		r.Totals[p.Verdict] += p.KiB
		if p.Verdict == dataIsData {
			r.DataKiB += p.KiB
		}
	}
	if !f.sudo {
		for _, p := range r.Places {
			if p.Root && p.Verdict == dataIsData {
				r.Notes = append(r.Notes, "lmice cannot read as root here (sudo -n asks for a password), so a backup leaves out the state folders and Docker volumes marked root")
				break
			}
		}
	}
	return r
}

// reinstalled names the reinstalled place path is in, or "".
func reinstalled(path string) string {
	for _, p := range reinstalledPlaces {
		if within(path, p) {
			return p
		}
	}
	return ""
}

// dataWhy says why a place is data, or why a repository is not.
func dataWhy(p DataPlace) string {
	if p.Repo == nil {
		if p.Kind == "state" || p.Kind == "volume" {
			return p.Why
		}
		return "not rebuildable"
	}
	g := p.Repo
	var parts []string
	switch {
	case g.Remotes == 0:
		parts = append(parts, fmt.Sprintf("no remote, %d commit(s)", g.Ahead))
	case g.Ahead > 0:
		parts = append(parts, fmt.Sprintf("%d commit(s) on no remote", g.Ahead))
	}
	if g.Stashes > 0 {
		parts = append(parts, fmt.Sprintf("%d stash(es)", g.Stashes))
	}
	if g.Changed > 0 {
		parts = append(parts, fmt.Sprintf("%d uncommitted change(s)", g.Changed))
	}
	if len(g.Kept) > 0 {
		shown := g.Kept
		if len(shown) > 3 {
			shown = shown[:3]
		}
		parts = append(parts, fmt.Sprintf("%d ignored file(s) not rebuildable: %s", len(g.Kept), strings.Join(shown, ", ")))
	}
	if len(parts) == 0 {
		return "every commit is on a remote, nothing uncommitted"
	}
	return "a git repository: " + strings.Join(parts, "; ")
}

// dataArgs reads `space data [save]`'s words.
func dataArgs(rest []string) (save bool, err error) {
	for _, w := range rest {
		switch {
		case w == "save" && !save:
			save = true
		default:
			return false, cli.UsageError(fmt.Sprintf("lmice space data: unexpected %q (lmice space data [save] [-d D] [-y|-n] [-o json]; lmice space data restore -d NEW --from D [--key-on H]; lmice space data pull [--from HOST])", w))
		}
	}
	return save, nil
}

// runSpaceData is `lmice space data [save|restore|pull]`.
func runSpaceData(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 1 {
		switch opts.Rest[1] {
		case "restore":
			return runSpaceDataRestore(opts, out, opts.Rest[2:])
		case "pull":
			return runSpaceDataPull(opts, out, opts.Rest[2:])
		}
	}
	save, err := dataArgs(opts.Rest[1:])
	if err != nil {
		return err
	}
	if save && (opts.Fleet || len(opts.Devices) > 1) {
		return cli.UsageError("lmice space data save backs up one device: -d D")
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	targets, err := machinesFor(this, machines, opts)
	if err != nil {
		return err
	}
	handovers, err := dataHandovers()
	if err != nil {
		return err
	}
	states := dataStates()
	reports := make([]DataReport, len(targets))
	var wg sync.WaitGroup
	for i, m := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			reports[i] = readData(m, this, handovers, states)
		}()
	}
	wg.Wait()
	if save {
		return saveData(opts, out, targets[0], this, reports[0])
	}
	if opts.Fleet || len(reports) > 1 {
		if opts.JSON {
			return cli.WriteJSON(out, map[string]any{"schema_version": dataFleetSchema, "devices": reports})
		}
		texts := make([]string, len(reports))
		for i, r := range reports {
			texts[i] = textData(r)
		}
		_, err = fmt.Fprintln(out, strings.Join(texts, "\n"))
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, reports[0])
	}
	_, err = fmt.Fprintln(out, textData(reports[0]))
	return err
}

// readData reads one machine: space's rebuildable entries and the data
// probe, side by side, both over its SSH (here, in this process and sh).
func readData(m Machine, this string, handovers []dataHandover, states []string) DataReport {
	empty := func(status, detail string) DataReport {
		return DataReport{Schema: dataSchema, Device: m.ID, Status: status, Detail: detail, Totals: map[string]uint64{}, Places: []DataPlace{}}
	}
	switch {
	case m.Refused != "":
		return empty("refused", m.Refused)
	case m.Windows:
		return empty("not for Windows", notForWindows(m.ID))
	case m.ID != this && m.leftAlone() != "":
		return empty("offline", m.leftAlone())
	}
	var space SpaceReport
	var run ran
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); space = readSpace(m, this, false, 0) }()
	go func() {
		defer wg.Done()
		run = runOn(m, this, []string{"sh", "-s"}, shellBlock(dataProbe(handovers, states, true)), dataTimeout)
	}()
	wg.Wait()
	answer, status, detail := answerOn(m, this, run)
	if status != "" {
		return empty(status, detail)
	}
	if run.TimedOut {
		return empty("error", fmt.Sprintf("the probe stopped at its time limit (%s)", dataTimeout))
	}
	r := judgeData(m.ID, answer, append(space.Entries, installerImages(space.DiskImages)...), handovers)
	if space.Status != "ok" && space.Status != "full" {
		r.Notes = append(r.Notes, "lmice space did not answer ("+space.Status+": "+firstLine(space.Detail)+"), so build output under ~/Documents counts as data")
	}
	if run.Truncated {
		r.Notes = append(r.Notes, "the probe printed more than lmice reads, so places are missing")
	}
	return r
}

// textData is a device's data as text.
func textData(r DataReport) string {
	if r.Status != "ok" {
		return fmt.Sprintf("%s: %s - %s", r.Device, r.Status, r.Detail)
	}
	var data []DataPlace
	for _, p := range r.Places {
		if p.Verdict == dataIsData {
			data = append(data, p)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s of data no rebuild brings back, in %d place(s); lmice space data save -d %s -n packs it\n", r.Device, humanKiB(r.DataKiB), len(data), r.Device)
	shown := 0
	var rest uint64
	for _, p := range data {
		if shown >= 40 || p.KiB < 1024 && shown >= 10 {
			rest += p.KiB
			continue
		}
		shown++
		fmt.Fprintf(&b, "  %10s  %s%s\n", humanKiB(p.KiB), dataShown(p), dataNote(p))
	}
	if n := len(data) - shown; n > 0 {
		fmt.Fprintf(&b, "  %10s  … %d smaller place(s)\n", humanKiB(rest), n)
	}
	b.WriteString("  left out:\n")
	for _, v := range []struct{ verdict, what string }{
		{dataIsRebuildable, "rebuildable (build output, caches, tool installs)"},
		{dataIsOnRemote, "git repositories whose every commit is on a remote, nothing uncommitted"},
		{dataIsEmployer, "named by a handover, which alone takes it off the device"},
		{dataIsLmice, "lmice's retired copies"},
	} {
		var names []string
		n := 0
		for _, p := range r.Places {
			if p.Verdict == v.verdict {
				n++
				if v.verdict == dataIsEmployer {
					names = append(names, dataShown(p))
				}
			}
		}
		if n == 0 {
			continue
		}
		line := fmt.Sprintf("  %10s  %s, %d place(s)", humanKiB(r.Totals[v.verdict]), v.what, n)
		if len(names) > 0 {
			line += ": " + strings.Join(names, ", ")
		}
		b.WriteString(line + "\n")
	}
	for _, c := range r.Compose {
		line := fmt.Sprintf("  compose project %s (%s): %s", c.Name, c.Status, strings.Join(c.Files, ", "))
		if len(c.Volumes) > 0 {
			line += "; its volumes " + strings.Join(c.Volumes, ", ") + " are data"
		}
		b.WriteString(line + "; lmice fleet capture declares it, a rebuild brings it up\n")
	}
	for _, n := range r.Notes {
		b.WriteString("  note: " + n + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// dataShown is a place as the text names it.
func dataShown(p DataPlace) string {
	switch p.Kind {
	case "volume":
		return "Docker volume " + p.Path
	case "state":
		return p.Path
	}
	return "~/" + p.Path
}

// dataNote is a data place's reason, where it says more than its kind.
func dataNote(p DataPlace) string {
	var parts []string
	if p.Repo != nil || p.Root {
		parts = append(parts, p.Why)
	}
	if len(p.Excluded) > 0 {
		parts = append(parts, fmt.Sprintf("%d rebuildable or handover path(s) inside left out", len(p.Excluded)))
	}
	if len(parts) == 0 {
		return ""
	}
	return "  (" + strings.Join(parts, "; ") + ")"
}

// DataSaved is what save wrote.
type DataSaved struct {
	Schema string `json:"schema_version"`
	Device string `json:"device"`
	Folder string `json:"folder"`
	// Places is how many were packed, DataKiB their size before
	// compression.
	Places  int         `json:"places"`
	DataKiB uint64      `json:"data_kib"`
	Files   []DataFile  `json:"files"`
	Left    []DataPlace `json:"left_out,omitempty"`
	Notes   []string    `json:"notes,omitempty"`
}

// DataFile is one encrypted archive.
type DataFile struct {
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
	// Warning: tar's own, when files changed while it read them.
	Warning string `json:"warning,omitempty"`
}

// dataPlan is what save packs: the home folder's places and their
// exclusions, and the places read as root; homeList and rootList are each
// archive's list of places (dataPlacesFile), which a restore reads.
type dataPlan struct {
	home, homeExcluded, root []string
	homeList, rootList       []string
	kib                      uint64
	places                   int
	left                     []DataPlace
}

// dataPlacesFile is the first member of every archive: its places, one a
// line, "path<TAB>REL" or "volume<TAB>REL<TAB>NAME<TAB>PROJECT<TAB>KEY" (a
// Docker volume's data, made again by its name and compose labels), so a
// restore moves aside exactly what each place replaces.
const dataPlacesFile = ".lmice-places"

func planData(r DataReport) dataPlan {
	var p dataPlan
	for _, place := range r.Places {
		if place.Verdict != dataIsData {
			continue
		}
		switch {
		case place.Kind == "volume" && r.RootReadable && r.dockerRoot != "":
			rel := strings.TrimPrefix(r.dockerRoot, "/") + "/volumes/" + place.Path + "/_data"
			p.root = append(p.root, rel)
			p.rootList = append(p.rootList, strings.Join([]string{"volume", rel, place.Path, place.Project, place.ComposeVolume}, "\t"))
		case place.Root && r.RootReadable && place.Kind == "state":
			p.root = append(p.root, strings.TrimPrefix(place.Path, "/"))
			p.rootList = append(p.rootList, "path\t"+strings.TrimPrefix(place.Path, "/"))
		case place.Root:
			p.left = append(p.left, place)
			continue
		default:
			p.home = append(p.home, place.Path)
			p.homeList = append(p.homeList, "path\t"+place.Path)
			p.homeExcluded = append(p.homeExcluded, place.Excluded...)
		}
		p.kib += place.KiB
		p.places++
	}
	// The compose projects, last: once their volumes are back, a restore
	// brings up the ones that have no containers on the new machine, from
	// their compose files (a path in the home folder as ~/).
	if len(p.root) > 0 {
		for _, c := range r.Compose {
			files := make([]string, 0, len(c.Files))
			for _, f := range c.Files {
				if r.homeDir != "" && strings.HasPrefix(f, r.homeDir+"/") {
					f = "~/" + strings.TrimPrefix(f, r.homeDir+"/")
				}
				files = append(files, f)
			}
			if len(files) > 0 && !strings.ContainsAny(strings.Join(files, ""), "\t\n ") {
				p.rootList = append(p.rootList, "compose\t"+c.Name+"\t"+strings.Join(files, ","))
			}
		}
	}
	return p
}

// dataTarScript is the device's side of one archive: tar of the list of
// places (dataPlacesFile, from a folder of its own) and then the paths
// from DIR, compressed, on standard output; root runs it with sudo -n.
// tar's exit code is the script's.
func dataTarScript(dir string, paths, excluded, list []string, root bool) string {
	var b strings.Builder
	b.WriteString("cd " + dir + " || exit 2\nl=$(mktemp -d 2>/dev/null || mktemp -d -t lmice) || exit 2\nprintf '%s\\n'")
	for _, line := range list {
		b.WriteString(" " + shellQuote(line))
	}
	b.WriteString(" > \"$l/" + dataPlacesFile + "\"\n")
	if root {
		b.WriteString("sudo -n ")
	}
	b.WriteString("tar -czf -")
	for _, e := range excluded {
		b.WriteString(" --exclude=" + shellQuote(e))
	}
	b.WriteString(" -C \"$l\" " + dataPlacesFile + " -C " + dir + " --")
	for _, p := range paths {
		b.WriteString(" " + shellQuote(p))
	}
	return b.String() + "\nc=$?\nrm -rf \"$l\"\nexit $c\n"
}

// dataStream runs script on m (sh -s) and streams its standard output
// into w; a variable the tests replace.
var dataStream = func(m Machine, this, script string, w io.Writer) (int, string, error) {
	var cmd *exec.Cmd
	if m.ID == this {
		cmd = exec.Command("sh", "-s")
	} else {
		if len(m.SSH) == 0 {
			return -1, "", errors.New("lmice fleet list gives no SSH command")
		}
		cmd = exec.Command(m.SSH[0], append(append([]string{}, m.SSH[1:]...), "sh", "-s")...)
	}
	cmd.Stdin = strings.NewReader(script)
	cmd.Stdout = w
	var stderr limitedBuffer
	stderr.limit = 64 << 10
	cmd.Stderr = &stderr
	cmd.WaitDelay = 5 * time.Second
	timer := time.AfterFunc(dataSaveTimeout, func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	})
	defer timer.Stop()
	var err error
	if m.ID == this {
		err = cmd.Run()
	} else {
		err = runSSHClient(cmd)
	}
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	return code, stderr.String(), err
}

// dataRecipient is the backup key's recipient (vault.toml's
// backup_recipient); a variable the tests replace.
var dataRecipient = func() (string, error) {
	c, err := vault.ReadConfig()
	if err != nil {
		return "", err
	}
	return c.BackupRecipient, nil
}

// saveData backs one device's data up into this machine's backup folder.
func saveData(opts cli.Options, out io.Writer, m Machine, this string, r DataReport) (err error) {
	if r.Status != "ok" {
		return fmt.Errorf("%s: %s - %s", r.Device, r.Status, r.Detail)
	}
	plan := planData(r)
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	folder := filepath.Join(home, dataBackupDir, m.ID)
	recipient, err := dataRecipient()
	if err != nil {
		return fmt.Errorf("no recipient to encrypt to: %v", err)
	}
	if !strings.HasPrefix(recipient, "age1") || strings.ContainsAny(recipient, " \n'\"") {
		return errors.New("vault.toml names no backup_recipient (the backup key's age recipient, age1...): the backup is never written in the clear")
	}
	age, err := exec.LookPath("age")
	if err != nil {
		return errors.New("age is not installed on this machine: the backup is encrypted with it")
	}
	if plan.places == 0 {
		return writeDataSaved(opts, out, DataSaved{Schema: dataSaveSchema, Device: m.ID, Folder: folder, Files: []DataFile{}, Notes: []string{"no data to back up"}})
	}
	question := fmt.Sprintf("Back up %d place(s) of %s's data, %s before compression, into ~/%s/%s, encrypted to the backup key's recipient? Nothing on %s changes.", plan.places, m.ID, humanKiB(plan.kib), dataBackupDir, m.ID, m.ID)
	if !opts.JSON {
		fmt.Fprintln(out, textData(r))
		for _, p := range plan.left {
			fmt.Fprintf(out, "  not packed: %s (%s): lmice cannot read it as root on %s\n", dataShown(p), humanKiB(p.KiB), m.ID)
		}
	}
	if free, ferr := freeBytes(home); ferr == nil && uint64(free)/1024 < plan.kib {
		return fmt.Errorf("this machine has %s free, under the %s to back up (before compression): make room, or run it on a machine with more", humanKiB(uint64(free)/1024), humanKiB(plan.kib))
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() {
		changes.Record("space data save", changes.Command(os.Args[1:]), question, platform.DeviceName(this), err)
	}()
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return err
	}
	stamp := time.Now().UTC().Format("20060102-150405")
	saved := DataSaved{Schema: dataSaveSchema, Device: m.ID, Folder: folder, Places: plan.places, DataKiB: plan.kib, Files: []DataFile{}, Left: plan.left}
	parts := []struct {
		name, dir           string
		paths, except, list []string
		root                bool
	}{
		{"home", `"$HOME"`, plan.home, plan.homeExcluded, plan.homeList, false},
		{"root", "/", plan.root, nil, plan.rootList, true},
	}
	for _, part := range parts {
		if len(part.paths) == 0 {
			continue
		}
		file, err := dataArchive(m, this, age, recipient, filepath.Join(folder, m.ID+"-"+stamp+"-"+part.name+".tar.gz.age"), dataTarScript(part.dir, part.paths, part.except, part.list, part.root))
		if err != nil {
			return err
		}
		saved.Files = append(saved.Files, file)
	}
	return writeDataSaved(opts, out, saved)
}

// dataArchive streams one archive from the device through age into path
// (path.partial until it is checked), then writes path.sha256.
func dataArchive(m Machine, this, age, recipient, path, script string) (DataFile, error) {
	partial := path + ".partial"
	enc := exec.Command(age, "-r", recipient, "-o", partial)
	in, err := enc.StdinPipe()
	if err != nil {
		return DataFile{}, err
	}
	var encErr limitedBuffer
	encErr.limit = 16 << 10
	enc.Stderr = &encErr
	if err := enc.Start(); err != nil {
		return DataFile{}, err
	}
	code, stderr, runErr := dataStream(m, this, script, in)
	in.Close()
	waitErr := enc.Wait()
	file := DataFile{Path: path}
	switch {
	case waitErr != nil:
		os.Remove(partial)
		return file, fmt.Errorf("age failed: %v %s", waitErr, firstLine(encErr.String()))
	case code == 1:
		// GNU tar: some files changed while it read them; the rest is whole.
		file.Warning = "tar: " + firstLine(stderr)
	case code != 0:
		os.Remove(partial)
		return file, fmt.Errorf("tar on %s failed (exit %d): %v %s", m.ID, code, runErr, firstLine(stderr))
	}
	head := make([]byte, 22)
	fh, err := os.Open(partial)
	if err != nil {
		return file, err
	}
	_, _ = io.ReadFull(fh, head)
	fh.Close()
	if string(head) != "age-encryption.org/v1\n" {
		os.Remove(partial)
		return file, errors.New("what age wrote is not an age file")
	}
	sum, err := dataFileSHA256(partial)
	if err != nil {
		return file, err
	}
	if err := os.Rename(partial, path); err != nil {
		return file, err
	}
	if err := os.WriteFile(path+".sha256", []byte(sum+"  "+filepath.Base(path)+"\n"), 0o600); err != nil {
		return file, err
	}
	st, err := os.Stat(path)
	if err != nil {
		return file, err
	}
	file.Bytes, file.SHA256 = st.Size(), sum
	return file, nil
}

// dataFileSHA256 is a file's SHA-256, read in pieces.
func dataFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeDataSaved(opts cli.Options, out io.Writer, s DataSaved) error {
	if opts.JSON {
		return cli.WriteJSON(out, s)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %d place(s), %s before compression, backed up into %s\n", s.Device, s.Places, humanKiB(s.DataKiB), s.Folder)
	for _, f := range s.Files {
		fmt.Fprintf(&b, "  %10s  %s  sha256 %s\n", humanBytes(f.Bytes), filepath.Base(f.Path), f.SHA256)
		if f.Warning != "" {
			fmt.Fprintf(&b, "              %s\n", f.Warning)
		}
	}
	for _, n := range s.Notes {
		fmt.Fprintf(&b, "  %s\n", n)
	}
	fmt.Fprintf(&b, "  restore on the new machine, from where the backup key is: lmice space data restore -d NEW --from %s -n (what is there is kept as .pre-restore-DATE)", s.Device)
	_, err := fmt.Fprintln(out, b.String())
	return err
}
