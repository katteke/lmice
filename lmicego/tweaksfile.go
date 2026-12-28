package main

// The tweaks file (ADR 0112): tweaks/NAME.toml in the fleet folder.
// A small, strict subset of TOML, read and written here with the standard
// library only (ADR 0098): comment lines, [[tweak]] tables, and keys whose
// value is a "string" or an array of strings, on one line or spread over
// several lines. Anything else is refused with its line number, so a file a
// person edits can never be half understood.

import (
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/toml"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Tweak is one named change from a stock install on one machine.
type Tweak struct {
	Name   string `json:"name"`
	What   string `json:"what"`
	Why    string `json:"why"`
	Since  string `json:"since,omitempty"`
	Source string `json:"source,omitempty"`
	// Undo says how to take the tweak back.
	Undo     string   `json:"undo,omitempty"`
	Paths    []string `json:"paths,omitempty"`
	Units    []string `json:"units,omitempty"`
	Packages []string `json:"packages,omitempty"`
	Kernel   []string `json:"kernel,omitempty"`
	Shell    []string `json:"shell,omitempty"`
	// Windows: KIND:PATTERN items read on Windows (ADR 0122):
	// service:RustDesk, task:\LinuxMice\*, policy:HKLM\SOFTWARE\Policies\X\*.
	Windows []string `json:"windows,omitempty"`
	// Mac: KIND:ITEM settings read on a Mac: pmset:disablesleep (a pmset
	// setting off its default), profile:DOMAIN (a configuration profile's).
	Mac []string `json:"mac,omitempty"`
	// Before and After: KIND:TARGET=VALUE lines, the exact value found
	// before a change and the value set (lmice debloat, ADR 0131), so its
	// undo puts back what was there and a read sees what went back. A tweak
	// written by hand has neither.
	Before []string `json:"before,omitempty"`
	After  []string `json:"after,omitempty"`
}

var tweakStrings = []string{"name", "what", "why", "since", "source", "undo"}
var tweakLists = []string{"paths", "units", "packages", "kernel", "shell", "windows", "mac", "before", "after"}

func (t *Tweak) str(key string) *string {
	switch key {
	case "name":
		return &t.Name
	case "what":
		return &t.What
	case "why":
		return &t.Why
	case "since":
		return &t.Since
	case "source":
		return &t.Source
	case "undo":
		return &t.Undo
	}
	return nil
}

func (t *Tweak) list(key string) *[]string {
	switch key {
	case "paths":
		return &t.Paths
	case "units":
		return &t.Units
	case "packages":
		return &t.Packages
	case "kernel":
		return &t.Kernel
	case "shell":
		return &t.Shell
	case "windows":
		return &t.Windows
	case "mac":
		return &t.Mac
	case "before":
		return &t.Before
	case "after":
		return &t.After
	}
	return nil
}

// parseTweaks reads a tweaks file.
func parseTweaks(text string) ([]Tweak, error) {
	tweaks, _, err := parseTweakSpans(text)
	return tweaks, err
}

// span is where one [[tweak]] is in the file: its first line and the line
// after its last (0-based), so `note` can rewrite only that tweak and keep
// everything a person wrote around it.
type span struct{ start, end int }

func parseTweakSpans(text string) ([]Tweak, []span, error) {
	var tweaks []Tweak
	var spans []span
	var given map[string]bool
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		n := i + 1
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
			continue
		case line == "[[tweak]]":
			if len(spans) > 0 {
				spans[len(spans)-1].end = i
			}
			tweaks = append(tweaks, Tweak{})
			spans = append(spans, span{start: i, end: len(lines)})
			given = map[string]bool{}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, nil, fmt.Errorf("line %d: want KEY = VALUE or [[tweak]], got %q", n, line)
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if len(tweaks) == 0 {
			return nil, nil, fmt.Errorf("line %d: %s before the first [[tweak]]", n, key)
		}
		if given[key] {
			return nil, nil, fmt.Errorf("line %d: %s is given twice in one tweak", n, key)
		}
		given[key] = true
		t := &tweaks[len(tweaks)-1]
		switch {
		case t.str(key) != nil:
			s, rest, err := readString(value)
			if err != nil || strings.TrimSpace(rest) != "" && !strings.HasPrefix(strings.TrimSpace(rest), "#") {
				return nil, nil, fmt.Errorf("line %d: %s wants one \"string\"", n, key)
			}
			*t.str(key) = s
		case t.list(key) != nil:
			// An array may continue over the following lines.
			for strings.Count(value, "[")-strings.Count(value, "]") > 0 && i+1 < len(lines) {
				i++
				value += " " + strings.TrimSpace(stripComment(lines[i]))
			}
			items, err := readList(value)
			if err != nil {
				return nil, nil, fmt.Errorf("line %d: %s: %v", n, key, err)
			}
			for _, item := range items {
				check := checkItem
				switch key {
				case "windows":
					check = checkWindowsItem
				case "mac":
					check = checkMacItem
				case "before", "after":
					check = checkStateItem
				}
				if err := check(item); err != nil {
					return nil, nil, fmt.Errorf("line %d: %s: %v", n, key, err)
				}
			}
			*t.list(key) = items
		default:
			return nil, nil, fmt.Errorf("line %d: unknown key %q (keys: %s, %s)", n, key, strings.Join(tweakStrings, ", "), strings.Join(tweakLists, ", "))
		}
	}
	seen := map[string]bool{}
	for _, t := range tweaks {
		if !cli.PlainName(t.Name) {
			return nil, nil, fmt.Errorf("a tweak needs a plain name (letters, digits, - . _), got %q", t.Name)
		}
		if seen[t.Name] {
			return nil, nil, fmt.Errorf("tweak %q is there twice", t.Name)
		}
		seen[t.Name] = true
	}
	return tweaks, spans, nil
}

// checkItem refuses an item that would explain everything: an empty one,
// or / (every path is under it).
// checkMacItem: a mac item is KIND:ITEM, KIND one of macKinds, ITEM a
// plain word that names something (* allowed).
func checkMacItem(item string) error {
	kind, name, ok := strings.Cut(item, ":")
	if !ok || !slices.Contains(macKinds, kind) || !safeItem.MatchString(name) || strings.HasPrefix(name, "!") {
		return fmt.Errorf("%q: a mac item is KIND:ITEM, KIND one of %s (pmset:disablesleep, profile:com.apple.screensaver)", item, strings.Join(macKinds, ", "))
	}
	if strings.Trim(name, "*") == "" {
		return fmt.Errorf("%q would cover every %s; name what the tweak changed", item, kind)
	}
	return nil
}

func checkItem(item string) error {
	switch strings.TrimPrefix(item, "!") {
	case "", "/", "~", "~/", "*", "/*":
		return fmt.Errorf("%q would cover everything; name what the tweak changed", item)
	}
	return nil
}

// stripComment drops a # comment that is outside a string.
func stripComment(line string) string {
	in := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\\':
			if in {
				i++
			}
		case '"':
			in = !in
		case '#':
			if !in {
				return line[:i]
			}
		}
	}
	return line
}

// readStringTables reads the strict string-only table files used by these lists.
func readStringTables[T any](text, table, article string, field func(*T, int, string, string) error) ([]T, error) {
	header := "[[" + table + "]]"
	var records []T
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		n := i + 1
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
			continue
		case line == header:
			records = append(records, *new(T))
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok || len(records) == 0 {
			return nil, fmt.Errorf("line %d: want %s or KEY = \"VALUE\" in %s %s, got %q", n, header, article, header, line)
		}
		name = strings.TrimSpace(name)
		s, rest, err := readString(strings.TrimSpace(value))
		if err != nil || strings.TrimSpace(stripComment(rest)) != "" {
			return nil, fmt.Errorf("line %d: %s wants one \"string\"", n, name)
		}
		if err := field(&records[len(records)-1], n, name, s); err != nil {
			return nil, err
		}
	}
	return records, nil
}

// readString reads one "string" at the start of s; the rest follows it.
// Only TOML's escapes are taken (\b \t \n \f \r \" \\ \uXXXX \UXXXXXXXX),
// so a file this reads is one any TOML reader reads the same way.
func readString(s string) (string, string, error) {
	if !strings.HasPrefix(s, `"`) {
		return "", s, fmt.Errorf("not a string")
	}
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if i+1 >= len(s) || !strings.ContainsRune(`btnfr"\uU`, rune(s[i+1])) {
				return "", s, fmt.Errorf("an escape TOML does not have")
			}
			i++
		case '"':
			v, err := strconv.Unquote(s[:i+1])
			return v, s[i+1:], err
		}
	}
	return "", s, fmt.Errorf("a string without its closing quote")
}

func readList(s string) ([]string, error) {
	s = strings.TrimSpace(stripComment(s))
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil, fmt.Errorf("want [\"a\", \"b\"]")
	}
	s = strings.TrimSpace(s[1 : len(s)-1])
	var out []string
	for s != "" {
		v, rest, err := readString(s)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		s = strings.TrimSpace(rest)
		if strings.HasPrefix(s, ",") {
			s = strings.TrimSpace(s[1:])
		} else if s != "" {
			return nil, fmt.Errorf("want a comma between items")
		}
	}
	return out, nil
}

// tweaksHeader starts every tweaks file LinuxMice writes.
const tweaksHeader = `# What was changed on %s beyond a stock install, and why (lmice tweaks, ADR 0112).
# One [[tweak]] per change: name, what, why ("" when nobody knows: never
# guessed), since, source (where the reason is known from), undo (how to
# take it back), and its items:
# paths (files or folders; * in the last part; !PATH for one removed on
# purpose), units, packages, kernel (arguments on the kernel command line)
# and shell (the names of aliases, exports and functions a user's start
# files add). A rebuild puts back only what the fleet file's files list
# holds; lmice tweaks says what it would come back without.
`

// renderTweak is one [[tweak]] table, with the comment lines a person put
// in it kept right after its header.
func renderTweak(t Tweak, comments []string) string {
	var b strings.Builder
	b.WriteString("[[tweak]]\n")
	for _, c := range comments {
		b.WriteString(c + "\n")
	}
	for _, key := range tweakStrings {
		if v := *t.str(key); v != "" || key == "name" || key == "what" || key == "why" {
			fmt.Fprintf(&b, "%s = %s\n", key, toml.Quote(v))
		}
	}
	for _, key := range tweakLists {
		items := *t.list(key)
		if len(items) == 0 {
			continue
		}
		quoted := make([]string, len(items))
		for i, item := range items {
			quoted[i] = toml.Quote(item)
		}
		one := key + " = [" + strings.Join(quoted, ", ") + "]"
		if len(one) <= 100 {
			b.WriteString(one + "\n")
			continue
		}
		b.WriteString(key + " = [\n")
		for _, q := range quoted {
			b.WriteString("  " + q + ",\n")
		}
		b.WriteString("]\n")
	}
	return b.String()
}

// writeTweaks renders a whole new file: the header, then each tweak in name
// order.
func writeTweaks(machine string, tweaks []Tweak) string {
	sorted := append([]Tweak(nil), tweaks...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	var b strings.Builder
	fmt.Fprintf(&b, tweaksHeader, machine)
	for _, t := range sorted {
		b.WriteString("\n" + renderTweak(t, nil))
	}
	return b.String()
}

// withTweak is the file's text with one tweak written: in its own place
// when it is there (the comment lines in it kept, notes added after them),
// else added at the end. Everything else in the file stays as it was.
func withTweak(text, machine string, t Tweak, notes ...string) (string, error) {
	if strings.TrimSpace(text) == "" {
		return writeTweaks(machine, []Tweak{t}), nil
	}
	tweaks, spans, err := parseTweakSpans(text)
	if err != nil {
		return "", err
	}
	lines := strings.Split(text, "\n")
	for i, old := range tweaks {
		if old.Name != t.Name {
			continue
		}
		var comments []string
		last := spans[i].end
		for j := spans[i].start + 1; j < spans[i].end; j++ {
			if c := strings.TrimSpace(lines[j]); strings.HasPrefix(c, "#") {
				comments = append(comments, c)
			}
		}
		// Blank lines and comments after the table's last key belong to what
		// follows, not to this tweak.
		for last > spans[i].start+1 && (strings.TrimSpace(lines[last-1]) == "" || strings.HasPrefix(strings.TrimSpace(lines[last-1]), "#")) {
			if strings.HasPrefix(strings.TrimSpace(lines[last-1]), "#") {
				comments = comments[:len(comments)-1]
			}
			last--
		}
		comments = append(comments, notes...)
		block := strings.Split(strings.TrimSuffix(renderTweak(t, comments), "\n"), "\n")
		out := append(append(append([]string{}, lines[:spans[i].start]...), block...), lines[last:]...)
		return strings.Join(out, "\n"), nil
	}
	return strings.TrimRight(text, "\n") + "\n\n" + renderTweak(t, nil), nil
}

// tweaksPath is the machine's tweaks file in the fleet folder: tweaks/NAME.toml,
// apart from devices/NAME/, which lmice fleet capture rewrites from scratch.
func tweaksPath(fleetFile, machine string) string {
	return filepath.Join(filepath.Dir(fleetFile), "tweaks", machine+".toml")
}

// loadTweaks reads a machine's tweaks; no file means none yet.
func loadTweaks(fleetFile, machine string) ([]Tweak, error) {
	raw, err := os.ReadFile(tweaksPath(fleetFile, machine))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	tweaks, err := parseTweaks(string(raw))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", tweaksPath(fleetFile, machine), err)
	}
	return tweaks, nil
}
