package main

// The exclude list of `lmice conversations pack`: projects never packed and
// never copied, in either direction (data that must stay on one device).
// It follows the conversation copy's own
// rules (the integration in components/), rule for rule,
// because that copy on the other device of a pair passes its list to this
// pack (`--exclude TEXT`, once per entry), reads the report this pack prints and copies nothing from
// a side whose report does not say it applied every entry:
//
//   - the list is each `--exclude TEXT` it is given (the copy keeps the
//     settings; this pack reads none);
//   - an entry is a part of a project's path; one with no letter or digit
//     is refused (`/` alone would leave out every project);
//   - a project's path is compared the way Claude Code spells it in a folder
//     name, which cannot tell `/`, `.`, `_` and `-` apart, and without regard
//     to case: an entry leaves out at least the projects it names;
//   - a Claude project is its folder under ~/.claude/projects, a Codex
//     session the folder it ran in (`cwd`; a session that names none is
//     copied); their lines in the history files (Claude's by project,
//     Codex's by session id) are left out of the slim copy;
//   - a copy made before the entry was added stays where it is, is not
//     packed again, and `excluded_paths` names it so the copy leaves it.

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// ExcludedEntry is one entry of the list and what it leaves out here (0 for
// an entry that names nothing here, which is worth a look).
type ExcludedEntry struct {
	Match    string `json:"match"`
	Projects int    `json:"projects"`
	Sessions int    `json:"sessions"`
}

// historyFiles have a line per prompt or session of every project.
var historyFiles = map[string]bool{
	"claude/history.jsonl":      true,
	"codex/history.jsonl":       true,
	"codex/session_index.jsonl": true,
}

const packUsage = "usage: lmice conversations pack [-o json] [--exclude TEXT]... (this Mac's history into its slim copy; the copy on the other device of its pair runs it)"

// excludeText says whether text can be an entry: a part of a path with an
// ASCII letter or digit in it.
func excludeText(text string) bool {
	return strings.IndexFunc(text, func(r rune) bool {
		return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
	}) >= 0
}

func excludeRefused(text string) string {
	return fmt.Sprintf(`exclude "%s" names no project: give a part of its path with a letter or digit, such as "/Documents/acme"`, text)
}

// packExclude reads the pack's own words after `pack`: --exclude TEXT, as
// often as wanted.
func packExclude(words []string) ([]string, error) {
	var exclude []string
	for i := 0; i < len(words); i++ {
		if words[i] != "--exclude" {
			return nil, cli.UsageError(packUsage)
		}
		if i+1 >= len(words) {
			return nil, cli.UsageError("--exclude needs a value")
		}
		i++
		if !excludeText(words[i]) {
			return nil, cli.UsageError(excludeRefused(words[i]))
		}
		exclude = append(exclude, words[i])
	}
	return exclude, nil
}

// unique keeps the first of each, in order.
func unique(list []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, s := range list {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// claudeName spells a path the way Claude Code names a project's folder:
// every character other than an ASCII letter or digit becomes `-`, one per
// UTF-16 code unit (as JavaScript and Dart count them).
func claudeName(path string) string {
	var b strings.Builder
	for _, r := range path {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9':
			b.WriteRune(r)
		case r >= 0x10000:
			b.WriteString("--")
		default:
			b.WriteByte('-')
		}
	}
	return b.String()
}

// leftOut is what the list leaves out: the Claude project folders and Codex
// sessions of every project whose path contains an entry, found in this
// device's history and in its slim copy, and their lines in the history
// files.
type leftOut struct {
	exclude []string
	spelled []string
	// paths are left out of the copy, relative to the slim folder: a
	// Claude project as claude/projects/NAME/, a Codex session as the name
	// of its copy.
	paths map[string]bool
	// codexIDs are the Codex sessions left out, by id in lower case: their
	// history lines go too.
	codexIDs map[string]bool
	projects map[string]map[string]bool
	sessions map[string]map[string]bool
}

func newLeftOut(exclude []string) *leftOut {
	l := &leftOut{
		exclude:  exclude,
		paths:    map[string]bool{},
		codexIDs: map[string]bool{},
		projects: map[string]map[string]bool{},
		sessions: map[string]map[string]bool{},
	}
	for _, text := range exclude {
		l.spelled = append(l.spelled, strings.ToLower(claudeName(text)))
	}
	return l
}

// matchOf is the entry that leaves out the project at path (a path, or a
// Claude project folder's name): the first that matches.
func (l *leftOut) matchOf(path string) (string, bool) {
	spelled := strings.ToLower(claudeName(path))
	for i, part := range l.spelled {
		if strings.Contains(spelled, part) {
			return l.exclude[i], true
		}
	}
	return "", false
}

// leavesOut says whether the copy named relative (inside the slim folder)
// is left out.
func (l *leftOut) leavesOut(relative string) bool {
	if l.paths[relative] {
		return true
	}
	parts := strings.Split(relative, "/")
	return len(parts) > 3 && parts[0] == "claude" && parts[1] == "projects" && l.paths["claude/projects/"+parts[2]+"/"]
}

// dropsLine says whether a history line belongs to a project left out:
// Claude's history names its project, Codex's its session (`session_id`,
// in the index `id`). A line that is not UTF-8 or not one JSON object stays.
func (l *leftOut) dropsLine(line *io.SectionReader) bool {
	raw, err := io.ReadAll(line)
	if err != nil || !utf8.Valid(raw) {
		return false
	}
	var record map[string]json.RawMessage
	if json.Unmarshal(raw, &record) != nil {
		return false
	}
	text := func(key string) (string, bool) {
		v := record[key]
		var s string
		if len(v) == 0 || v[0] != '"' || json.Unmarshal(v, &s) != nil {
			return "", false
		}
		return s, true
	}
	if project, ok := text("project"); ok {
		if _, hit := l.matchOf(project); hit {
			return true
		}
	}
	for _, key := range []string{"session_id", "id"} {
		if id, ok := text(key); ok && l.codexIDs[strings.ToLower(id)] {
			return true
		}
	}
	return false
}

func (l *leftOut) add(into map[string]map[string]bool, match, name string) {
	if into[match] == nil {
		into[match] = map[string]bool{}
	}
	into[match][name] = true
}

// entries: per entry, how many projects and sessions it leaves out.
func (l *leftOut) entries() []ExcludedEntry {
	out := []ExcludedEntry{}
	for _, text := range l.exclude {
		out = append(out, ExcludedEntry{Match: text, Projects: len(l.projects[text]), Sessions: len(l.sessions[text])})
	}
	return out
}

func (l *leftOut) sortedPaths() []string {
	out := []string{}
	for p := range l.paths {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// filesBelow is every regular file below root (or root itself), in slash
// form relative to root ("" for root); links are not followed and an
// unreadable folder is skipped.
func filesBelow(root string) []string {
	var out []string
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		rest, err := filepath.Rel(root, path)
		if err == nil {
			out = append(out, filepath.ToSlash(rest))
		}
		return nil
	})
	return out
}

// folders are the folders directly in dir, links not counted.
func folders(dir string) []string {
	entries, _ := os.ReadDir(dir)
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out
}

var sessionID = regexp.MustCompile(`([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\.jsonl(\.gz)?$`)

// keptAside matches a copy lmice kept aside when its file shrank
// (packFile's keepOld): NAME.bak-STAMP, NAME its copy's name.
var keptAside = regexp.MustCompile(`^(.+\.gz)\.bak-[0-9]{8}-[0-9]{6}(-[0-9]+)?$`)

// findLeftOut is what exclude leaves out of the history under home and of
// its slim copy in folder.
func findLeftOut(home, folder string, exclude []string) *leftOut {
	left := newLeftOut(exclude)
	if len(exclude) == 0 {
		return left
	}
	// Claude: the project folder's name is its path.
	names := map[string]bool{}
	for _, dir := range []string{filepath.Join(home, ".claude", "projects"), filepath.Join(folder, "claude", "projects")} {
		for _, name := range folders(dir) {
			names[name] = true
		}
	}
	for name := range names {
		match, ok := left.matchOf(name)
		if !ok {
			continue
		}
		left.paths["claude/projects/"+name+"/"] = true
		left.add(left.projects, match, name)
		for _, base := range []string{filepath.Join(home, ".claude", "projects", name), filepath.Join(folder, "claude", "projects", name)} {
			for _, rest := range filesBelow(base) {
				if strings.HasSuffix(rest, ".jsonl") || strings.HasSuffix(rest, ".jsonl.gz") {
					left.add(left.sessions, match, name+"/"+strings.TrimSuffix(rest, ".gz"))
				}
			}
		}
	}
	// Codex: each session names the folder it ran in; a copy whose session
	// is gone here is read for it.
	codex := func(relative, path string) {
		cwd := sessionCwd(path)
		match, ok := left.matchOf(cwd)
		if cwd == "" || !ok {
			return
		}
		left.paths[relative+".gz"] = true
		left.add(left.projects, match, claudeName(cwd))
		left.add(left.sessions, match, relative)
		if id := sessionID.FindStringSubmatch(path); id != nil {
			left.codexIDs[strings.ToLower(id[1])] = true
		}
	}
	var kept [][2]string
	for _, from := range []string{"sessions", "archived_sessions"} {
		seen := map[string]bool{}
		base := filepath.Join(home, ".codex", from)
		for _, rest := range filesBelow(base) {
			// A session compressed already is read too (through gzip);
			// its copy has its own name.
			if !strings.HasSuffix(rest, ".jsonl") && !strings.HasSuffix(rest, ".jsonl.gz") {
				continue
			}
			relative := "codex/" + from + "/" + strings.TrimSuffix(rest, ".gz")
			seen[relative] = true
			codex(relative, filepath.Join(base, filepath.FromSlash(rest)))
		}
		copies := filepath.Join(folder, "codex", from)
		for _, rest := range filesBelow(copies) {
			if m := keptAside.FindStringSubmatch(rest); m != nil {
				kept = append(kept, [2]string{"codex/" + from + "/" + m[1], "codex/" + from + "/" + rest})
				continue
			}
			if !strings.HasSuffix(rest, ".jsonl.gz") {
				continue
			}
			relative := "codex/" + from + "/" + strings.TrimSuffix(rest, ".gz")
			if !seen[relative] {
				codex(relative, filepath.Join(copies, filepath.FromSlash(rest)))
			}
		}
	}
	// lmice's own: a copy kept aside when its file shrank holds what its
	// file held. One of a session left out stays with it; one of a history
	// file may hold lines from before the list, so it stays too.
	for _, k := range kept {
		if left.paths[k[0]] {
			left.paths[k[1]] = true
		}
	}
	for name := range historyFiles {
		dir := filepath.Dir(filepath.Join(folder, filepath.FromSlash(name)))
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if m := keptAside.FindStringSubmatch(e.Name()); m != nil && e.Type().IsRegular() && m[1] == filepath.Base(name)+".gz" {
				left.paths[filepath.ToSlash(filepath.Join(filepath.Dir(name), e.Name()))] = true
			}
		}
	}
	return left
}

// cwdKeys are how a Codex session names its folder, and the byte that ends
// the name: a record's "cwd":"…", and in sessions older than that,
// <cwd>…</cwd> in the environment it was told about. Either sits inside a
// JSON string.
var cwdKeys = []struct {
	key []byte
	end byte
}{
	{[]byte(`"cwd":"`), '"'},
	{[]byte("<cwd>"), '<'},
}

// sessionCwd is the folder a Codex session ran in: the first one its
// records name, read from the start of the file (through gzip for a .gz
// copy), "" when it names none. Unreadable or broken: what was found so far
// counts.
func sessionCwd(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		z, err := gzip.NewReader(f)
		if err != nil {
			return ""
		}
		r = z
	}
	chunk := make([]byte, 64<<10)
	var rest []byte
	for {
		n, err := r.Read(chunk)
		if n > 0 {
			buf := append(rest, chunk[:n]...)
			cwd, keep, found := findCwd(buf)
			if found {
				return cwd
			}
			rest = append([]byte(nil), keep...)
		}
		if err != nil {
			return ""
		}
	}
}

// findCwd looks for the first folder name in buf: the name ("" when it does
// not decode), or what to keep for the next read when the name is not
// whole yet (from its key on) or no key was found (what could be the start
// of a key cut by the read's end).
func findCwd(buf []byte) (cwd string, keep []byte, found bool) {
	at, start := -1, 0
	var end byte
	for _, k := range cwdKeys {
		if i := bytes.Index(buf, k.key); i >= 0 && (at < 0 || i < at) {
			at, start, end = i, i+len(k.key), k.end
		}
	}
	if at < 0 {
		if cut := len(buf) - 6; cut > 0 {
			return "", buf[cut:], false
		}
		return "", buf, false
	}
	for i := start; i < len(buf); i++ {
		if buf[i] == '\\' {
			i++ // an escaped character
			continue
		}
		if buf[i] != end {
			continue
		}
		escaped := buf[start:i]
		var name string
		if !utf8.Valid(escaped) || json.Unmarshal([]byte(`"`+string(escaped)+`"`), &name) != nil {
			return "", nil, true
		}
		return name, nil, true
	}
	// The name goes on in the next read.
	return "", buf[at:], false
}
