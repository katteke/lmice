package config

// The readers and writers of one part (docs/research/2026-11-30-one-settings-
// file.md, step 3). A command that read NAME.toml reads ReadPart instead: the
// same text it read before when lmice.toml lacks the part, and lmice.toml's
// part as the text of a file of its own when it holds it, so the command's
// own parsing stays as it was. A command that wrote NAME.toml still writes it
// (the readers not moved yet, the Rust part's among them, and the copies a
// backup takes read it), and then WritePart, which puts the same text into
// lmice.toml when lmice.toml is there: an edit of that part only, every other
// line kept as it was, the file before kept as .bak-DATE, the result read
// back with the strict reader.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/toml"
)

// FilePath is the file that held part name before lmice.toml:
// ~/.config/linuxmice/NAME.toml (backups_usb is backups-usb.toml).
func FilePath(home, name string) string {
	for _, f := range fileParts {
		if PartName(f) == name {
			return filepath.Join(home, ".config", "linuxmice", f+".toml")
		}
	}
	return filepath.Join(home, ".config", "linuxmice", name+".toml")
}

// ReadPart is part name's settings as the text of a file of its own, and
// where it came from: lmice.toml's part when lmice.toml holds it (its tables
// taken out from under the part's name, its comments kept), else the part's
// own file own as it is ("": FilePath's). An error wrapping fs.ErrNotExist
// when neither has it. A secret lmice.toml leaves out (the import names
// where it stays) is taken from the part's own file.
func ReadPart(home, name, own string) ([]byte, string, error) {
	file := own
	if file == "" {
		file = FilePath(home, name)
	}
	path := Path(home)
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return readOwn(file)
	}
	if err != nil {
		return nil, "", err
	}
	doc, err := parseSettings(path, string(raw))
	if err != nil {
		return nil, "", err
	}
	val, ok := doc[name]
	if !ok {
		return readOwn(file)
	}
	table, ok := val.(map[string]any)
	if !ok {
		return nil, "", fmt.Errorf("%s: %s is no table", path, name)
	}
	text := partText(string(raw), []string{name}, name, table)
	// A secret its own file holds and lmice.toml left out.
	if own, err := os.ReadFile(file); err == nil {
		if ownDoc, err := toml.Parse(string(own)); err == nil {
			if merged, added := withSecrets(table, ownDoc); added {
				var b strings.Builder
				if err := encodeTable(&b, nil, merged); err != nil {
					return nil, "", fmt.Errorf("%s: %w", path, err)
				}
				text = b.String()
			}
		}
	}
	return []byte(text), path, nil
}

func readOwn(file string) ([]byte, string, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, file, err
	}
	return raw, file, nil
}

// parseSettings is lmice.toml read strictly: TOML, and no table that is no
// part.
func parseSettings(path, text string) (map[string]any, error) {
	doc, err := toml.Parse(text)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	known := map[string]bool{}
	for _, n := range Known() {
		known[n] = true
	}
	var unknown []string
	for k := range doc {
		if !known[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("%s: %s is no part of lmice's settings (the parts: %s)", path, strings.Join(unknown, ", "), strings.Join(Known(), ", "))
	}
	return doc, nil
}

// HasPart says whether lmice.toml in home holds part name.
func HasPart(home, name string) bool {
	raw, err := os.ReadFile(Path(home))
	if err != nil {
		return false
	}
	doc, err := toml.Parse(string(raw))
	if err != nil {
		return false
	}
	_, ok := doc[name]
	return ok
}

// WritePart puts text, part name's settings as the text of its own file,
// into lmice.toml in home when lmice.toml is there; written says whether it
// changed it (false when it is not there, or holds this text's values
// already with nothing else to change). The part's tables in lmice.toml are
// replaced by text's, carried under the part's name with its comments, at
// the place the first of them stood (at the end when lmice.toml lacks the
// part); every other line stays as it was. A secret in text is left out with
// a comment saying where it stays. The result is read back with the strict
// reader: the part as text gives it, every other part as before, or nothing
// is written. The file before is kept as lmice.toml.bak-DATE.
func WritePart(home, name, text string, now time.Time) (written bool, err error) {
	return writeParts(home, []string{name}, name, text, now)
}

// writeParts replaces the parts names (prefix "" for the fleet's tables at
// the top level) with text.
func writeParts(home string, names []string, prefix, text string, now time.Time) (bool, error) {
	path := Path(home)
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	before, err := parseSettings(path, string(raw))
	if err != nil {
		return false, err
	}
	// The fleet's tables are rewritten only where lmice.toml holds them: kept
	// out of it (a machine whose fleet file git shares), a command's write
	// to the fleet file must not bring them in. Other parts are added.
	if _, ok := before["fleet"]; prefix == "" && !ok {
		return false, nil
	}
	newDoc, err := toml.Parse(text)
	if err != nil {
		return false, fmt.Errorf("%s's new settings are not TOML (%w); lmice.toml not changed", strings.Join(names, ", "), err)
	}
	want := map[string]any{}
	if prefix != "" {
		want[prefix] = newDoc
	} else {
		for _, n := range names {
			if v, ok := newDoc[n]; ok {
				want[n] = v
			}
		}
	}
	source := FilePath(home, prefix)
	if prefix == "" {
		source = "the fleet file"
	}
	carried, _, err := carry(text, prefix, want, source)
	if err != nil {
		return false, err
	}
	// carry's first line says where it came from: an import's note, not a rewrite's.
	if _, rest, ok := strings.Cut(carried, "\n"); ok && strings.HasPrefix(carried, "# From ") && !strings.Contains(carried[:len(carried)-len(rest)], "Written from its values") {
		carried = rest
	}
	out := replaceParts(string(raw), names, carried)
	after, err := parseSettings(path, out)
	if err != nil {
		return false, fmt.Errorf("lmice.toml with %s's new settings would not read back (%v); not changed", strings.Join(names, ", "), err)
	}
	clean, _ := withoutSecrets(want)
	in := map[string]bool{}
	for _, n := range names {
		in[n] = true
		if !same(after[n], clean.(map[string]any)[n]) {
			return false, fmt.Errorf("lmice.toml with %s's new settings reads back otherwise; not changed", n)
		}
	}
	for k, v := range before {
		if !in[k] && !same(after[k], v) {
			return false, fmt.Errorf("writing %s would change lmice.toml's [%s]; not changed", strings.Join(names, ", "), k)
		}
	}
	for k := range after {
		if _, ok := before[k]; !ok && !in[k] {
			return false, fmt.Errorf("writing %s would add [%s] to lmice.toml; not changed", strings.Join(names, ", "), k)
		}
	}
	if out == string(raw) {
		return false, nil
	}
	if _, err := keepAndWrite(path, raw, []byte(out), now); err != nil {
		return false, err
	}
	return true, nil
}

// Replace puts data in place of the file at path, its old bytes kept as
// path.bak-DATE when it was there (lmice apply --rollback puts a
// generation's lmice.toml back with it). It returns the kept copy's path,
// "" when there was no file.
func Replace(path string, data []byte, now time.Time) (string, error) {
	old, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return "", err
		}
		return "", writeBeside(path, data, 0o600)
	}
	if err != nil {
		return "", err
	}
	return keepAndWrite(path, old, data, now)
}

// maxSettingsBackups is how many newest path.bak-* files keepAndWrite keeps
// beside lmice.toml so repeated writes do not accumulate unbounded backups.
const maxSettingsBackups = 5

// keepAndWrite keeps path's old bytes as path.bak-DATE (-1, -2... when that
// is taken), writes data in its place through a file beside it with the old
// file's permissions, and prunes older backups beyond maxSettingsBackups.
// It returns the kept copy's path.
func keepAndWrite(path string, old, data []byte, now time.Time) (string, error) {
	mode := fs.FileMode(0o600)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	bak := path + ".bak-" + now.Format("2006-01-02")
	for n := 1; ; n++ {
		if _, err := os.Lstat(bak); errors.Is(err, fs.ErrNotExist) {
			break
		}
		bak = fmt.Sprintf("%s.bak-%s-%d", path, now.Format("2006-01-02"), n)
	}
	if err := os.WriteFile(bak, old, mode); err != nil {
		return "", fmt.Errorf("keeping %s: %w", bak, err)
	}
	if err := writeBeside(path, data, mode); err != nil {
		return bak, err
	}
	pruneBackups(path, maxSettingsBackups)
	return bak, nil
}

// pruneBackups removes older regular path.bak-* files beyond keep newest.
func pruneBackups(path string, keep int) {
	if keep < 1 {
		return
	}
	dir := filepath.Dir(path)
	prefix := filepath.Base(path) + ".bak-"
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type backup struct {
		path string
		mod  time.Time
	}
	items := make([]backup, 0, len(entries))
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), prefix) || !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		items = append(items, backup{path: filepath.Join(dir, e.Name()), mod: info.ModTime()})
	}
	if len(items) <= keep {
		return
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].mod.Equal(items[j].mod) {
			return items[i].mod.After(items[j].mod)
		}
		return items[i].path > items[j].path
	})
	for _, old := range items[keep:] {
		_ = os.Remove(old.path)
	}
}

// writeBeside writes data to path through a file beside it.
func writeBeside(path string, data []byte, mode fs.FileMode) error {
	tmp := fmt.Sprintf("%s.%d.part", path, os.Getpid())
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// block is one table of lmice.toml's text: its header (with the comment
// lines right above it, no blank line between) and the lines up to the next.
type block struct {
	first string // the header's first key; "" for the lines before any header
	array bool
	rest  string // the header's key after the first, "" for [first] itself
	head  int    // the header's line within lines; -1 for none
	lines []string
}

// blocks splits text into its tables.
func blocks(text string) []block {
	text = strings.ReplaceAll(strings.TrimPrefix(text, string(rune(0xFEFF))), "\r\n", "\n")
	out := []block{{head: -1}}
	var st scanState
	for _, line := range strings.Split(text, "\n") {
		if !st.open() {
			trim := strings.TrimSpace(line)
			if strings.HasPrefix(trim, "[") {
				if first, rest, array, ok := headerKey(trim); ok {
					prev := &out[len(out)-1]
					// The comment lines right above the header go with it.
					cut := len(prev.lines)
					for cut > 0 && strings.HasPrefix(strings.TrimSpace(prev.lines[cut-1]), "#") {
						cut--
					}
					lead := append([]string{}, prev.lines[cut:]...)
					prev.lines = prev.lines[:cut]
					out = append(out, block{first: first, rest: rest, array: array, head: len(lead), lines: append(lead, line)})
					continue
				}
			}
		}
		st.scan(line)
		out[len(out)-1].lines = append(out[len(out)-1].lines, line)
	}
	return out
}

// headerKey is a table header's first key and the rest of its key.
func headerKey(line string) (first, rest string, array, ok bool) {
	open, close := "[", "]"
	if strings.HasPrefix(line, "[[") {
		open, close, array = "[[", "]]", true
	}
	body := line[len(open):]
	var keys []string
	var cur strings.Builder
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case c == '"' || c == '\'':
			j := i + 1
			for ; j < len(body) && body[j] != c; j++ {
				if c == '"' && body[j] == '\\' {
					j++
				}
			}
			if j >= len(body) {
				return "", "", false, false
			}
			cur.WriteString(body[i : j+1])
			i = j
		case c == '.':
			keys = append(keys, strings.TrimSpace(cur.String()))
			cur.Reset()
		case strings.HasPrefix(body[i:], close):
			keys = append(keys, strings.TrimSpace(cur.String()))
			for k, key := range keys {
				if strings.HasPrefix(key, `"`) || strings.HasPrefix(key, `'`) {
					keys[k] = key[1 : len(key)-1]
				}
			}
			if len(keys) == 0 || keys[0] == "" {
				return "", "", false, false
			}
			return keys[0], dottedKey(keys[1:]), array, true
		default:
			cur.WriteByte(c)
		}
	}
	return "", "", false, false
}

// partText is the parts names' tables of lmice.toml's text as a file of
// their own: under prefix, [prefix]'s lines first at the top, [prefix.x] as
// [x]; with prefix "" the tables as they are. When that does not read back
// as want, want written plainly (without the comments).
func partText(text string, names []string, prefix string, want map[string]any) string {
	in := map[string]bool{}
	for _, n := range names {
		in[n] = true
	}
	var top, rest []string
	for _, b := range blocks(text) {
		if b.head < 0 || !in[b.first] {
			continue
		}
		lines := trimBlank(b.lines)
		switch {
		case prefix == "":
			rest = append(rest, lines...)
			rest = append(rest, "")
		case b.rest == "" && !b.array:
			// [prefix] itself: its keys at the top, the header dropped.
			top = append(top, lines[:b.head]...)
			top = append(top, lines[b.head+1:]...)
		default:
			h := "[" + b.rest + "]"
			if b.array {
				h = "[[" + b.rest + "]]"
			}
			if b.rest == "" {
				h = ""
			}
			rest = append(rest, lines[:b.head]...)
			rest = append(rest, h+trailing(lines[b.head]))
			rest = append(rest, lines[b.head+1:]...)
			rest = append(rest, "")
		}
	}
	out := strings.Join(top, "\n")
	if len(top) > 0 {
		out += "\n\n"
	}
	out += strings.Join(rest, "\n")
	out = strings.TrimRight(out, "\n") + "\n"
	if doc, err := toml.Parse(out); err == nil && same(any(doc), any(want)) {
		return out
	}
	var b strings.Builder
	if err := encodeTable(&b, nil, want); err != nil {
		return out
	}
	return b.String()
}

// trailing is a header line's comment after the header, " # ..." or "".
func trailing(line string) string {
	trim := strings.TrimSpace(line)
	close := "]"
	if strings.HasPrefix(trim, "[[") {
		close = "]]"
	}
	var quote byte
	for i := 0; i < len(trim); i++ {
		c := trim[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case strings.HasPrefix(trim[i:], close) && (close == "]" || i > 0):
			if j := strings.Index(trim[i+len(close):], "#"); j >= 0 {
				return " " + trim[i+len(close)+j:]
			}
			return ""
		}
	}
	return ""
}

func trimBlank(lines []string) []string {
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// replaceParts is text with the parts names' tables (and the comment lines
// right above each) taken out and carried put where the first of them stood,
// or at the end.
func replaceParts(text string, names []string, carried string) string {
	in := map[string]bool{}
	for _, n := range names {
		in[n] = true
	}
	carriedLines := strings.Split(strings.TrimRight(carried, "\n"), "\n")
	var out []string
	placed := false
	for _, b := range blocks(text) {
		if b.head >= 0 && in[b.first] {
			if !placed {
				out = append(out, carriedLines...)
				out = append(out, "")
				placed = true
			}
			continue
		}
		out = append(out, b.lines...)
	}
	if !placed {
		out = trimBlank(out)
		out = append(out, "")
		out = append(out, carriedLines...)
	}
	result := strings.Join(trimBlank(collapseBlank(out)), "\n") + "\n"
	return result
}

// collapseBlank leaves at most one blank line in a row.
func collapseBlank(lines []string) []string {
	var out []string
	var st scanState
	for _, l := range lines {
		blank := strings.TrimSpace(l) == ""
		if blank && !st.open() && len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
			continue
		}
		st.scan(l)
		out = append(out, l)
	}
	return out
}

// withSecrets is table with every secret own holds (a key naming one, not a
// vault: reference) that table lacks put in, and whether any was.
func withSecrets(table, own map[string]any) (map[string]any, bool) {
	added := false
	var walk func(dst, src map[string]any) map[string]any
	walk = func(dst, src map[string]any) map[string]any {
		out := make(map[string]any, len(dst))
		for k, v := range dst {
			out[k] = v
		}
		for k, v := range src {
			have, ok := out[k]
			switch {
			case !ok && isSecret(k):
				if s, isStr := v.(string); !isStr || !VaultName(s) {
					out[k] = v
					added = true
				}
			case ok:
				if d, dOK := have.(map[string]any); dOK {
					if s, sOK := v.(map[string]any); sOK {
						out[k] = walk(d, s)
					}
				}
			}
		}
		return out
	}
	return walk(table, own), added
}

// FleetText is the fleet's tables as the text of a fleet file: lmice.toml's
// [fleet], [[device]], [guide] and [[page]] when it holds [fleet] (their
// comments kept), else the fleet file in fleetDir as it is; and where it
// came from. An error when neither has them.
func FleetText(home, fleetDir string) ([]byte, string, error) {
	path := Path(home)
	raw, err := os.ReadFile(path)
	if err == nil {
		doc, err := parseSettings(path, string(raw))
		if err != nil {
			return nil, "", err
		}
		if _, ok := doc["fleet"]; ok {
			want := map[string]any{}
			for _, n := range fleetParts {
				if v, ok := doc[n]; ok {
					want[n] = v
				}
			}
			return []byte(partText(string(raw), fleetParts, "", want)), path, nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, "", err
	}
	file, err := fleetfile.Path(fleetDir)
	if err != nil {
		return nil, "", err
	}
	return readOwn(file)
}

// WriteFleet puts a fleet file's new text into lmice.toml when lmice.toml is
// there and holds the fleet's tables already, and the text has a [fleet]
// table (lmice.toml is read for the fleet's tables only with one), as
// WritePart does for a part. A lmice.toml without them is left so: the
// fleet file stays where git shares it.
func WriteFleet(home, text string, now time.Time) (bool, error) {
	doc, err := toml.Parse(text)
	if err != nil {
		return false, fmt.Errorf("the fleet file's new text is not TOML (%w); lmice.toml not changed", err)
	}
	if _, ok := doc["fleet"]; !ok {
		return false, nil
	}
	return writeParts(home, fleetParts, "", text, now)
}

// Words are the words that must never leave this fleet: lmice.toml's
// [private] words when it holds [private], else owner-words.txt's in
// fleetDir (without their counts); and where they came from ("" for none).
func Words(home, fleetDir string) ([]string, string, error) {
	path := Path(home)
	raw, err := os.ReadFile(path)
	if err == nil {
		doc, err := parseSettings(path, string(raw))
		if err != nil {
			return nil, "", err
		}
		if _, ok := doc["private"]; ok {
			words, err := PrivateWords(string(raw))
			return words, path, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, "", err
	}
	file := filepath.Join(fleetDir, "owner-words.txt")
	own, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	return OwnerWords(string(own)), file, nil
}
