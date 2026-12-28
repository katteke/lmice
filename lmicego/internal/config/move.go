package config

// The fleet folder's move (docs/research/2026-11-30-one-settings-file.md,
// "Leaving the fleet repository", steps 2 and 4): every file of the old
// fleet folder (~/.config/linuxmice/fleet, often a git checkout) gets one
// place outside it, and the folder itself is moved aside, never deleted.
//
//   - what a person states becomes a part of lmice.toml: the fleet file's
//     tables, owner-words.txt as [private] words, hardware.toml as
//     [hardware], net.toml as [net], projects/projects.toml as [projects];
//   - what lmice writes itself goes to the records folder in its state
//     (fleetfile.RecordsDir): keys.toml, tweaks/, devices/, deps/,
//     intrusion/, and the push check's word counts;
//   - a file of its own format a person or its own tool writes goes beside
//     lmice.toml (fleetfile.OwnFile): components/, repos.toml, privacy/;
//   - the rest is notes: notes.md beside lmice.toml (its relative links
//     made to point into notes/), everything else under
//     ~/.config/linuxmice/notes/ at the same path; a file under a reports/
//     folder is history and copied read-only.
//
// This file plans and classifies; lmice config move copies, writes
// lmice.toml through the import, checks and moves the folder aside.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"linuxmice/lmicego/internal/fleetfile"
)

// MoveSchema is the schema of `lmice config move -o json`.
const MoveSchema = "linuxmice.config.move.v1"

// MovedSchema is the schema of the move's record in lmice's state.
const MovedSchema = "linuxmice.config.moved.v1"

// The kinds of a step.
const (
	MoveTable  = "table"  // a part of lmice.toml
	MoveRecord = "record" // lmice's own record, in the records folder
	MoveOwn    = "own"    // a file of its own format, beside lmice.toml
	MoveNotes  = "notes"  // notes: notes.md or under notes/
	MoveKept   = "kept"   // stays in the old folder (git's own files, backups)
)

// recordEntries are the fleet folder's entries lmice writes itself.
var recordEntries = []string{"keys.toml", "tweaks", "devices", "deps", "intrusion"}

// ownEntries are the fleet folder's files of their own format.
var ownEntries = []string{"components", "repos.toml", "privacy"}

// MoveStep is one entry of the old fleet folder and where it goes.
type MoveStep struct {
	// From is the entry's path in the old fleet folder, with /.
	From string `json:"from"`
	Kind string `json:"kind"`
	// To is where it goes: a file or folder, or lmice.toml's part.
	To string `json:"to"`
	// Files is how many files it holds (a folder).
	Files int    `json:"files"`
	Why   string `json:"why,omitempty"`
}

// MoveReader is a file outside the old fleet folder that still names it.
type MoveReader struct {
	File string `json:"file"`
	// Names is the old place it names.
	Names string `json:"names"`
	// Now is where that is after the move ("" when the folder itself).
	Now string `json:"now,omitempty"`
}

// Move is the move's plan, and after -y what it did.
type Move struct {
	Schema string `json:"schema_version"`
	// Folder is the old fleet folder; Real where it really is (a link's
	// target).
	Folder string `json:"folder"`
	Real   string `json:"real"`
	// Aside is where the old folder goes (a link moved aside leaves its
	// target as it is).
	Aside     string `json:"aside"`
	Records   string `json:"records"`
	Notes     string `json:"notes"`
	NotesFile string `json:"notes_file"`
	// Import is lmice.toml's part of the move.
	Import  Import       `json:"import"`
	Steps   []MoveStep   `json:"steps"`
	Readers []MoveReader `json:"readers,omitempty"`
	// Remotes are the old folder's repository URLs (Moved.Remotes).
	Remotes []string `json:"remotes,omitempty"`
	// Nothing says why there is nothing to move ("" when there is).
	Nothing string `json:"nothing,omitempty"`
	Done    bool   `json:"done"`
	// Copies are the files copied, Kept the files there before kept aside
	// (after -y).
	Copies int      `json:"copies"`
	Kept   []string `json:"kept,omitempty"`
}

// Moved is the record a move leaves in lmice's state (MovedPath): where the
// folder was and went, read by lmice config to name what still points there.
type Moved struct {
	Schema string `json:"schema_version"`
	Date   string `json:"date"`
	Folder string `json:"folder"`
	Real   string `json:"real"`
	Aside  string `json:"aside"`
	// Remotes are the URLs of the old folder's git repository, which a
	// setting may still name (a controller's checkouts).
	Remotes []string `json:"remotes,omitempty"`
}

// gitRemotes are the url = lines of a checkout's .git/config.
func gitRemotes(folder string) []string {
	raw, err := os.ReadFile(filepath.Join(folder, ".git", "config"))
	if err != nil {
		return nil
	}
	var urls []string
	for _, line := range strings.Split(string(raw), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && strings.TrimSpace(key) == "url" {
			if u := strings.TrimSpace(value); u != "" && !slices.Contains(urls, u) {
				urls = append(urls, u)
			}
		}
	}
	return urls
}

// MovedPath is the move's record: ~/.local/state/linuxmice/fleet-moved.json
// (XDG_STATE_HOME as fleetfile.RecordsDir reads it).
func MovedPath(home string) string {
	return filepath.Join(filepath.Dir(fleetfile.RecordsDir(home)), "fleet-moved.json")
}

// CountsPath is the push check's word counts in lmice's state, where
// owner-words.txt's lines go (cmd/owner-words reads them there).
func CountsPath(home string) string {
	return filepath.Join(filepath.Dir(fleetfile.RecordsDir(home)), "owner-words-counts.txt")
}

// NotesDir is the notes folder beside lmice.toml; NotesFile its notes.md.
func NotesDir(home string) string {
	return filepath.Join(home, ".config", "linuxmice", "notes")
}

// NotesFile is notes.md beside lmice.toml.
func NotesFile(home string) string {
	return filepath.Join(home, ".config", "linuxmice", "notes.md")
}

// Destination is where rel, a path in the old fleet folder (with /), goes
// and its kind; fleetFile is the fleet file's name (NAME.toml). Tables name
// lmice.toml's part.
func Destination(home, rel, fleetFile string) (string, string) {
	top, _, _ := strings.Cut(rel, "/")
	settings := Path(home)
	switch {
	case rel == fleetFile:
		return settings + " [fleet], [[device]], [guide], [[page]]", MoveTable
	case rel == "owner-words.txt":
		return settings + " [private] words; the counts to " + CountsPath(home), MoveTable
	case rel == FolderHardware:
		return settings + " [hardware]", MoveTable
	}
	for _, p := range folderParts {
		if rel == p.Rel {
			return settings + " [" + p.Name + "]", MoveTable
		}
	}
	if slices.Contains(recordEntries, top) {
		return filepath.Join(fleetfile.RecordsDir(home), filepath.FromSlash(rel)), MoveRecord
	}
	if slices.Contains(ownEntries, top) {
		return filepath.Join(home, ".config", "linuxmice", filepath.FromSlash(rel)), MoveOwn
	}
	if rel == "notes.md" {
		return NotesFile(home), MoveNotes
	}
	return filepath.Join(NotesDir(home), filepath.FromSlash(rel)), MoveNotes
}

// keptName: an entry that stays in the old folder: git's own files and the
// copies kept before an edit (NAME.bak-DATE, NAME.previous).
func keptName(name string) bool {
	return name == ".git" || name == ".gitignore" || name == ".gitattributes" || name == ".DS_Store" ||
		strings.Contains(name, ".bak") || strings.HasSuffix(name, ".previous")
}

// MoveFiles are the files under the old fleet folder that are copied (not
// tables, not kept), each with /: what lmice config move copies.
func MoveFiles(folder, fleetFile string) ([]string, error) {
	// A link to a checkout is walked where it leads.
	if real, err := filepath.EvalSymlinks(folder); err == nil {
		folder = real
	}
	var files []string
	err := filepath.WalkDir(folder, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == folder {
			return nil
		}
		if keptName(d.Name()) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(folder, p)
		rel = filepath.ToSlash(rel)
		if _, kind := Destination("", rel, fleetFile); kind == MoveTable {
			return nil
		}
		files = append(files, rel)
		return nil
	})
	sort.Strings(files)
	return files, err
}

// PlanMove plans moving home's old fleet folder: lmice.toml's parts through
// the import (no folder kept back for being a git checkout), and every other
// file's place. Nothing when the folder is not there.
func PlanMove(home, date string) (Move, error) {
	old := fleetfile.OldDir(home)
	m := Move{Schema: MoveSchema, Folder: old, Records: fleetfile.RecordsDir(home), Notes: NotesDir(home), NotesFile: NotesFile(home)}
	if _, err := os.Stat(old); err != nil {
		m.Nothing = "no fleet folder at " + old
		if fleetfile.SettingsHoldFleet(home) {
			m.Nothing += ": lmice.toml holds the fleet, and lmice keeps its records in " + m.Records
		}
		return m, nil
	}
	real, err := filepath.EvalSymlinks(old)
	if err != nil {
		return m, err
	}
	m.Real = real
	m.Aside = asideName(old, date)
	fleetFile := ""
	if path, err := fleetfile.Path(old); err == nil {
		fleetFile = filepath.Base(path)
	}
	// [hardware] has one place: the fleet folder's list joins lmice.toml only
	// where this machine has no list of its own.
	if fileExists(filepath.Join(old, FolderHardware)) && (HasPart(home, "hardware") || fileExists(FilePath(home, "hardware"))) {
		return m, fmt.Errorf("%s and this machine's own [hardware] (lmice.toml or %s) are both there: put the fleet folder's models and machines into lmice.toml's [hardware] first (the same [[model]] and [[owned]] tables), then move it aside, and run this again", filepath.Join(old, FolderHardware), FilePath(home, "hardware"))
	}
	if m.Import, err = planImport(home, old, date, true); err != nil {
		return m, err
	}
	// The steps, one per entry at the folder's top.
	entries, err := os.ReadDir(old)
	if err != nil {
		return m, err
	}
	files, err := MoveFiles(old, fleetFile)
	if err != nil {
		return m, err
	}
	for _, e := range entries {
		name := e.Name()
		step := MoveStep{From: name}
		if keptName(name) {
			step.Kind, step.To, step.Why = MoveKept, old, "git's own file or a copy kept before an edit: it stays in the old folder"
			m.Steps = append(m.Steps, step)
			continue
		}
		step.To, step.Kind = Destination(home, name, fleetFile)
		if e.IsDir() {
			for _, f := range files {
				if strings.HasPrefix(f, name+"/") {
					step.Files++
				}
			}
			// A folder holding a table (projects/) says so too.
			for _, p := range folderParts {
				if strings.HasPrefix(p.Rel, name+"/") && fileExists(filepath.Join(old, filepath.FromSlash(p.Rel))) {
					step.Why = p.Rel + " is lmice.toml's [" + p.Name + "]; the rest goes to " + step.To
				}
			}
		} else if step.Kind != MoveTable {
			step.Files = 1
		}
		m.Steps = append(m.Steps, step)
	}
	m.Remotes = gitRemotes(real)
	m.Readers = Readers(home, Moved{Folder: old, Real: real, Remotes: m.Remotes})
	return m, nil
}

// asideName is folder.bak-DATE, with -2, -3 ... when that is taken.
func asideName(folder, date string) string {
	base := folder + ".bak-" + date
	for n := 1; ; n++ {
		name := base
		if n > 1 {
			name = fmt.Sprintf("%s-%d", base, n)
		}
		if _, err := os.Lstat(name); errors.Is(err, fs.ErrNotExist) {
			return name
		}
	}
}

var mdLink = regexp.MustCompile(`\]\(([^)\s]+)\)`)
var mdRef = regexp.MustCompile(`(?m)^(\[[^\]]+\]:[ \t]+)(\S+)`)

// NotesText is notes.md's text beside lmice.toml: its relative links point
// into notes/, where the files they name went.
func NotesText(text string) string {
	fix := func(target string) string {
		if target == "" || strings.HasPrefix(target, "#") || strings.HasPrefix(target, "/") || strings.HasPrefix(target, "~") || strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
			return target
		}
		return "notes/" + strings.TrimPrefix(target, "./")
	}
	text = mdLink.ReplaceAllStringFunc(text, func(s string) string {
		return "](" + fix(s[2:len(s)-1]) + ")"
	})
	return mdRef.ReplaceAllStringFunc(text, func(s string) string {
		parts := mdRef.FindStringSubmatch(s)
		return parts[1] + fix(parts[2])
	})
}

// agentFiles are the coding agents' rules files, often a link to a fleet
// folder's page; agentSkills the folders their skills are linked into.
var agentFiles = []string{".claude/CLAUDE.md", ".codex/AGENTS.md", ".config/opencode/AGENTS.md", ".pi/agent/AGENTS.md"}
var agentSkills = []string{".claude/skills", ".codex/skills", ".config/opencode/skills", ".pi/agent/skills", ".agents/skills"}

// Readers are the files that still name the old fleet folder (its place or
// where it really is): the coding agents' rules files and skill links, the
// links in ~/.config/linuxmice, and every settings file ~/.config/*/*.toml
// that is not private to its owner (a file that holds a secret is kept
// 0600 and never read here), each with where the place it names is now.
func Readers(home string, moved Moved) []MoveReader {
	var roots []string
	for _, r := range []string{moved.Real, moved.Folder} {
		if r != "" && !slices.Contains(roots, r) {
			roots = append(roots, r)
		}
	}
	fleetFile := ""
	if path, err := fleetfile.Path(orAside(moved)); err == nil {
		fleetFile = filepath.Base(path)
	}
	// under is the place under a root that p names, "" when none.
	under := func(p string) (string, bool) {
		for _, r := range roots {
			if p == r {
				return "", true
			}
			if rest, ok := strings.CutPrefix(p, r+string(filepath.Separator)); ok {
				return filepath.ToSlash(rest), true
			}
		}
		return "", false
	}
	var out []MoveReader
	seen := map[string]bool{}
	add := func(file, names string) {
		rel, _ := under(names)
		now := ""
		if rel != "" {
			now, _ = Destination(home, rel, fleetFile)
		}
		out = append(out, MoveReader{File: file, Names: names, Now: now})
	}
	link := func(p string) {
		info, err := os.Lstat(p)
		if err != nil || info.Mode()&fs.ModeSymlink == 0 {
			return
		}
		target, err := os.Readlink(p)
		if err != nil {
			return
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(p), target)
		}
		if _, ok := under(filepath.Clean(target)); ok {
			add(p, filepath.Clean(target))
		}
	}
	text := func(p string) {
		info, err := os.Lstat(p)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 256<<10 || info.Mode().Perm()&0o044 == 0 {
			return
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return
		}
		for _, r := range roots {
			forms := []string{r}
			if rest, ok := strings.CutPrefix(r, home+string(filepath.Separator)); ok {
				forms = append(forms, "~/"+filepath.ToSlash(rest))
			}
			for _, f := range forms {
				for at := 0; at < len(raw); {
					i := strings.Index(string(raw[at:]), f)
					if i < 0 {
						break
					}
					i += at
					end := i + len(f)
					at = end
					// The place itself or a path under it, not a longer name.
					if end < len(raw) && !strings.ContainsRune("/ \t\r\n\"',]}`)", rune(raw[end])) {
						continue
					}
					for end < len(raw) && !strings.ContainsRune(" \t\r\n\"',]}`)", rune(raw[end])) {
						end++
					}
					named := r + string(raw[i+len(f):end])
					if !seen[p+"\x00"+named] {
						seen[p+"\x00"+named] = true
						add(p, named)
					}
				}
			}
		}
		for _, u := range moved.Remotes {
			if strings.Contains(string(raw), u) && !seen[p+"\x00"+u] {
				seen[p+"\x00"+u] = true
				out = append(out, MoveReader{File: p, Names: u, Now: "nothing: the old folder's repository, archived once nothing reads it"})
			}
		}
	}
	for _, f := range agentFiles {
		p := filepath.Join(home, filepath.FromSlash(f))
		link(p)
		if info, err := os.Lstat(p); err == nil && info.Mode().IsRegular() {
			text(p)
		}
	}
	for _, d := range agentSkills {
		entries, _ := os.ReadDir(filepath.Join(home, filepath.FromSlash(d)))
		for _, e := range entries {
			link(filepath.Join(home, filepath.FromSlash(d), e.Name()))
		}
	}
	own := filepath.Join(home, ".config", "linuxmice")
	if entries, err := os.ReadDir(own); err == nil {
		for _, e := range entries {
			p := filepath.Join(own, e.Name())
			if p == moved.Folder || p == moved.Aside {
				continue
			}
			link(p)
		}
	}
	tomls, _ := filepath.Glob(filepath.Join(home, ".config", "*", "*.toml"))
	sort.Strings(tomls)
	for _, p := range tomls {
		text(p)
	}
	return out
}

// MovedReaders are the readers still naming the fleet folder a move left
// aside (its record, MovedPath), and where the folder went; none before a
// move.
func MovedReaders(home string) ([]MoveReader, Moved) {
	var m Moved
	raw, err := os.ReadFile(MovedPath(home))
	if err != nil || json.Unmarshal(raw, &m) != nil || m.Folder == "" {
		return nil, Moved{}
	}
	return Readers(home, m), m
}

// orAside is the old folder where it is now: aside after the move.
func orAside(m Moved) string {
	if m.Aside != "" {
		if _, err := os.Stat(m.Aside); err == nil {
			return m.Aside
		}
	}
	return m.Folder
}
