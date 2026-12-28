package config

// The import (docs/research/2026-11-30-one-settings-file.md, step 2): the
// text of lmice.toml made from the files that hold each part today. It only
// plans and makes the text; lmice config import writes it, keeps the file
// before as .bak-DATE and checks the view is the same after.
//
// Each file's own text is carried over, its tables under the part's name, so
// its comments stay beside their settings (the why of a setting is a #
// comment in lmice.toml). The carried text is read back with the strict
// reader and must give the file's values; where it does not (a multi-line
// secret, say), the part is written plainly from its values instead, without
// its comments. A secret is never written: a value whose key names one is
// left out with a comment saying where it stays; a vault: reference stays.

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/toml"
)

// ImportSchema is the schema of `lmice config import -o json`.
const ImportSchema = "linuxmice.config.import.v1"

// ImportPart is one part the import brings into lmice.toml.
type ImportPart struct {
	Name string `json:"name"`
	// From is the file it comes from, which stays where it is.
	From string `json:"from"`
	// Count is how many settings it holds (for private, how many words).
	Count int `json:"count"`
	// Comments is how many comment lines come with it.
	Comments int `json:"comments"`
	// LeftOut are the keys of secrets left out (their names, never a value).
	LeftOut []string `json:"left_out,omitempty"`
	// Plain: its text could not be carried, so it is written from its
	// values, without its comments.
	Plain bool `json:"plain,omitempty"`
}

// Import is the import's plan, and after -y what it did.
type Import struct {
	Schema string `json:"schema_version"`
	File   string `json:"file"`
	Exists bool   `json:"exists"`
	// Kept are the parts lmice.toml holds already, kept as they are.
	Kept []string `json:"kept,omitempty"`
	// Parts are what it adds.
	Parts []ImportPart `json:"parts"`
	// Skipped are parts it leaves where they are, each with why.
	Skipped []string `json:"skipped,omitempty"`
	// Backup is the file before, kept (after -y).
	Backup  string `json:"backup,omitempty"`
	Written bool   `json:"written"`
	// Text is lmice.toml as it will be: never in the JSON (it holds the
	// private words).
	Text string `json:"-"`
}

// PlanImport makes the import's plan and lmice.toml's new text from home and
// the fleet folder; date (2006-01-02) goes into the comment that says where
// the added parts came from.
func PlanImport(home, fleetDir, date string) (Import, error) {
	return planImport(home, fleetDir, date, false)
}

// planImport is PlanImport; moving (lmice config move) takes the fleet
// folder's files too, a git checkout or not: its fleet file, owner-words.txt,
// hardware.toml and the files of folderParts.
func planImport(home, fleetDir, date string, moving bool) (Import, error) {
	v, err := Load(home, fleetDir)
	if err != nil {
		return Import{}, err
	}
	im := Import{Schema: ImportSchema, File: v.File, Exists: v.Exists}
	sources := map[string]bool{}
	for _, p := range v.Parts {
		if p.Source == v.File {
			im.Kept = append(im.Kept, p.Name)
		} else {
			sources[p.Source] = true
		}
	}
	var texts []string
	// wants: each part's values as its own file gives them, to check the text by.
	wants := map[string]any{}
	var words []string

	// A fleet folder that is a git checkout is shared with the fleet's other
	// machines: its fleet file and owner-words.txt stay there, so a pull
	// still reaches this machine (a copy in lmice.toml would be read first
	// and go stale).
	shared := false
	if st, err := os.Stat(filepath.Join(fleetDir, ".git")); err == nil && st != nil && !moving {
		shared = true
	}
	sharedWhy := ": the fleet folder is a git checkout, shared with the fleet's other machines; it stays there so a pull still reaches this machine"

	// The fleet file's tables, at the top level.
	if fleetFile, _ := fleetfile.Path(fleetDir); fleetFile != "" && sources[fleetFile] && shared {
		im.Skipped = append(im.Skipped, fleetFile+sharedWhy)
	} else if fleetFile != "" && sources[fleetFile] {
		raw, err := os.ReadFile(fleetFile)
		if err != nil {
			return im, err
		}
		doc, err := toml.Parse(string(raw))
		if err != nil {
			return im, fmt.Errorf("%s: %w", fleetFile, err)
		}
		if _, ok := doc["fleet"]; !ok {
			im.Skipped = append(im.Skipped, fleetFile+": it has no [fleet] table, and lmice.toml is read for the fleet's tables only with one")
		} else {
			want := map[string]any{}
			for _, n := range fleetParts {
				if val, ok := doc[n]; ok {
					want[n] = val
				}
			}
			text, ip, err := carry(string(raw), "", want, fleetFile)
			if err != nil {
				return im, err
			}
			for _, n := range fleetParts {
				if _, ok := want[n]; ok {
					wants[n] = want[n]
					part := ip
					part.Name, part.Count = n, count(want[n])
					if n != "fleet" {
						// The comments and secrets are counted once, on [fleet].
						part.Comments, part.LeftOut = 0, nil
					}
					im.Parts = append(im.Parts, part)
				}
			}
			texts = append(texts, text)
		}
	}

	// Each settings file as [NAME].
	dir := filepath.Join(home, ".config", "linuxmice")
	for _, f := range fileParts {
		file := filepath.Join(dir, f+".toml")
		if !sources[file] {
			continue
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			return im, err
		}
		doc, err := toml.Parse(string(raw))
		if err != nil {
			return im, fmt.Errorf("%s: %w", file, err)
		}
		name := PartName(f)
		text, ip, err := carry(string(raw), name, map[string]any{name: doc}, file)
		if err != nil {
			return im, err
		}
		ip.Name, ip.Count = name, count(doc)
		wants[name] = doc
		im.Parts = append(im.Parts, ip)
		texts = append(texts, text)
	}

	// The fleet folder's own files a person writes, when it moves.
	if moving {
		folderFiles := []struct{ name, file string }{{"hardware", filepath.Join(fleetDir, FolderHardware)}}
		for _, fp := range folderParts {
			folderFiles = append(folderFiles, struct{ name, file string }{fp.Name, filepath.Join(fleetDir, filepath.FromSlash(fp.Rel))})
		}
		for _, ff := range folderFiles {
			if !sources[ff.file] {
				continue
			}
			raw, err := os.ReadFile(ff.file)
			if err != nil {
				return im, err
			}
			doc, err := toml.Parse(string(raw))
			if err != nil {
				return im, fmt.Errorf("%s: %w", ff.file, err)
			}
			text, ip, err := carry(string(raw), ff.name, map[string]any{ff.name: doc}, ff.file)
			if err != nil {
				return im, err
			}
			ip.Name, ip.Count = ff.name, count(doc)
			wants[ff.name] = doc
			im.Parts = append(im.Parts, ip)
			texts = append(texts, text)
		}
	}

	// owner-words.txt as [private] words, without the counts.
	wordsFile := filepath.Join(fleetDir, "owner-words.txt")
	if sources[wordsFile] && shared {
		im.Skipped = append(im.Skipped, wordsFile+sharedWhy)
	} else if sources[wordsFile] {
		raw, err := os.ReadFile(wordsFile)
		if err != nil {
			return im, err
		}
		text, ip := privateText(string(raw), wordsFile)
		words = OwnerWords(string(raw))
		im.Parts = append(im.Parts, ip)
		texts = append(texts, text)
	}

	if len(im.Parts) == 0 {
		return im, nil
	}
	var b strings.Builder
	if v.Exists {
		old, err := os.ReadFile(v.File)
		if err != nil {
			return im, err
		}
		b.WriteString(strings.TrimRight(string(old), "\r\n \t"))
		b.WriteString("\n\n")
	} else {
		b.WriteString("# lmice.toml: everything stated about this fleet and its machines, in one file.\n")
		b.WriteString("# The why of a setting is a # comment beside it. lmice's own state and the\n")
		b.WriteString("# secrets are never in it (a secret is named here as \"vault:VAULT/NAME\").\n\n")
	}
	fmt.Fprintf(&b, "# %s: added by lmice config import from the files each part names; those\n", date)
	b.WriteString("# files stay where they are until lmice reads this file for their part.\n")
	for _, t := range texts {
		b.WriteString("\n")
		b.WriteString(strings.TrimRight(t, "\r\n \t"))
		b.WriteString("\n")
	}
	im.Text = b.String()

	// The whole text read back: every part it adds as its file gives it.
	doc, err := toml.Parse(im.Text)
	if err != nil {
		return im, fmt.Errorf("the import made a lmice.toml the strict reader refuses (%w); nothing written", err)
	}
	for _, p := range im.Parts {
		if p.Name == "private" {
			got, err := PrivateWords(im.Text)
			if err != nil || !same(toAny(got), toAny(words)) {
				return im, fmt.Errorf("the import made a lmice.toml whose [private] words are not %s's; nothing written", p.From)
			}
			continue
		}
		want, _ := withoutSecrets(wants[p.Name])
		if !same(doc[p.Name], want) {
			return im, fmt.Errorf("the import made a lmice.toml whose [%s] is not %s's; nothing written", p.Name, p.From)
		}
	}
	return im, nil
}

func toAny(list []string) []any {
	out := make([]any, len(list))
	for i, s := range list {
		out[i] = s
	}
	return out
}

// carry is a TOML file's text with its tables under prefix ("" keeps them at
// the top level), its secrets left out as comments; when that text does not
// read back as want (prefix's table, secrets left out), the values are
// written plainly instead.
func carry(text, prefix string, want map[string]any, file string) (string, ImportPart, error) {
	ip := ImportPart{From: file}
	clean, left := withoutSecrets(want)
	ip.LeftOut = left
	head := fmt.Sprintf("# From %s.", file)
	if out, comments, err := carryText(text, prefix, file); err == nil {
		if doc, err := toml.Parse(out); err == nil && same(doc, clean) {
			ip.Comments = comments
			return head + "\n" + out, ip, nil
		}
	}
	ip.Plain = true
	var b strings.Builder
	b.WriteString(head + " Written from its values: its own text could not be carried, so its comments are in that file.\n")
	for _, k := range left {
		fmt.Fprintf(&b, "# %s: a secret, left out: it stays in %s; lmice.toml names a secret only as \"vault:VAULT/NAME\".\n", k, file)
	}
	tables := clean.(map[string]any)
	if prefix != "" {
		fmt.Fprintf(&b, "[%s]\n", tomlKey(prefix))
		if err := encodeTable(&b, []string{prefix}, tables[prefix].(map[string]any)); err != nil {
			return "", ip, fmt.Errorf("%s: %w", file, err)
		}
	} else if err := encodeTable(&b, nil, tables); err != nil {
		return "", ip, fmt.Errorf("%s: %w", file, err)
	}
	return b.String(), ip, nil
}

// carryText moves a file's tables under prefix, line by line: its keys
// before any table go under [prefix], [x] becomes [prefix.x] and [[x]]
// [[prefix.x]]; a line inside a multi-line string or array is copied as it
// is. A secret's line becomes a comment saying where it stays; one whose
// value runs over more lines is refused (the caller writes plainly).
func carryText(text, prefix, file string) (string, int, error) {
	var b strings.Builder
	if prefix != "" {
		fmt.Fprintf(&b, "[%s]\n", tomlKey(prefix))
	}
	comments := 0
	var st scanState
	for _, line := range strings.Split(strings.ReplaceAll(strings.TrimPrefix(text, string(rune(0xFEFF))), "\r\n", "\n"), "\n") {
		if st.open() {
			if st.scan(line) {
				comments++
			}
			b.WriteString(line + "\n")
			continue
		}
		trim := strings.TrimSpace(line)
		switch {
		case trim == "":
			b.WriteString("\n")
			continue
		case strings.HasPrefix(trim, "#"):
			comments++
			b.WriteString(line + "\n")
			continue
		case strings.HasPrefix(trim, "["):
			if prefix == "" {
				b.WriteString(line + "\n")
				continue
			}
			h, err := prefixHeader(trim, prefix)
			if err != nil {
				return "", 0, err
			}
			b.WriteString(h + "\n")
			continue
		}
		key, value, ok := splitKey(trim)
		if !ok {
			return "", 0, fmt.Errorf("a line that is no key = value: %q", trim)
		}
		if isSecret(key) && !isVaultRef(value) {
			st.scan(line)
			if st.open() {
				return "", 0, errors.New("a secret over more lines")
			}
			fmt.Fprintf(&b, "# %s: a secret, left out: it stays in %s; lmice.toml names a secret only as \"vault:VAULT/NAME\".\n", key, file)
			continue
		}
		if st.scan(line) {
			comments++
		}
		b.WriteString(line + "\n")
	}
	if st.open() {
		return "", 0, errors.New("a string or array without its end")
	}
	return b.String(), comments, nil
}

// prefixHeader is [x] or [[x]] (with whatever follows, a comment) as
// [prefix.x] or [[prefix.x]].
func prefixHeader(line, prefix string) (string, error) {
	open, close := "[", "]"
	if strings.HasPrefix(line, "[[") {
		open, close = "[[", "]]"
	}
	rest := line[len(open):]
	end := -1
	var quote byte
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		switch {
		case quote != 0:
			if c == '\\' && quote == '"' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case strings.HasPrefix(rest[i:], close):
			end = i
		}
		if end >= 0 {
			break
		}
	}
	if end < 0 {
		return "", fmt.Errorf("a table header without its end: %q", line)
	}
	return open + tomlKey(prefix) + "." + strings.TrimSpace(rest[:end]) + close + rest[end+len(close):], nil
}

// splitKey is a key = value line's key (its last dotted part, unquoted)
// and the value's text.
func splitKey(line string) (string, string, bool) {
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			if c == '\\' && quote == '"' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '=':
			key := strings.TrimSpace(line[:i])
			if j := strings.LastIndex(key, "."); j >= 0 && !strings.ContainsAny(key, `"'`) {
				key = key[j+1:]
			}
			return strings.Trim(strings.TrimSpace(key), `"'`), strings.TrimSpace(line[i+1:]), true
		}
	}
	return "", "", false
}

func isVaultRef(value string) bool {
	value = strings.TrimSpace(value)
	if len(value) < 2 || (value[0] != '"' && value[0] != '\'') {
		return false
	}
	end := strings.IndexByte(value[1:], value[0])
	if end < 0 {
		return false
	}
	return VaultName(value[1 : 1+end])
}

// vaultSecret is a vault secret's name, VAULT/NAME (forgejo_repo_token =
// "biz/forgejo-repo-create"): two plain words, which no token, password or
// key is.
var vaultSecret = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// VaultName says whether a secret's value names where it is instead of
// being it: "vault:VAULT/NAME", or VAULT/NAME as the fleet file names a
// vault secret. Such a value is a setting like any other: carried, shown.
func VaultName(s string) bool {
	return strings.HasPrefix(s, "vault:") || vaultSecret.MatchString(s)
}

// scanState follows a value over lines: an open multi-line string, and how
// deep in arrays and inline tables.
type scanState struct {
	multi string // `"""` or `'''` while one is open
	depth int
}

func (s *scanState) open() bool { return s.multi != "" || s.depth > 0 }

// scan reads one line, from the state the line before left; true when it
// ends in a comment.
func (s *scanState) scan(line string) bool {
	for i := 0; i < len(line); i++ {
		if s.multi != "" {
			if s.multi == `"""` && line[i] == '\\' {
				i++
				continue
			}
			if strings.HasPrefix(line[i:], s.multi) {
				i += 2
				s.multi = ""
			}
			continue
		}
		switch c := line[i]; {
		case c == '#':
			return true
		case strings.HasPrefix(line[i:], `"""`), strings.HasPrefix(line[i:], `'''`):
			s.multi = line[i : i+3]
			i += 2
		case c == '"' || c == '\'':
			for i++; i < len(line) && line[i] != c; i++ {
				if c == '"' && line[i] == '\\' {
					i++
				}
			}
		case c == '[' || c == '{':
			s.depth++
		case c == ']' || c == '}':
			s.depth--
		}
	}
	return false
}

// privateText is [private] words from an owner-words.txt: the words, each
// comment line in its place; the counts stay in that file.
func privateText(text, file string) (string, ImportPart) {
	ip := ImportPart{Name: "private", From: file}
	var b strings.Builder
	fmt.Fprintf(&b, "# From %s: the words lmice's push check and public export refuse; their\n", file)
	b.WriteString("# counts are the release check's own record and stay in that file.\n")
	b.WriteString("[private]\nwords = [\n")
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		switch {
		case line == "":
		case strings.HasPrefix(line, "#"):
			if strings.IndexFunc(line, func(r rune) bool { return r < 0x20 && r != '\t' || r == 0x7f }) < 0 {
				b.WriteString("  " + line + "\n")
				ip.Comments++
			}
		default:
			if w := OwnerWords(line); len(w) == 1 {
				b.WriteString("  " + tomlString(w[0]) + ",\n")
				ip.Count++
			}
		}
	}
	b.WriteString("]\n")
	return b.String(), ip
}

// PrivateWords are lmice.toml's [private] words, read from its text.
func PrivateWords(text string) ([]string, error) {
	doc, err := toml.Parse(text)
	if err != nil {
		return nil, err
	}
	t, _ := doc["private"].(map[string]any)
	list, _ := t["words"].([]any)
	var words []string
	for _, w := range list {
		s, ok := w.(string)
		if !ok {
			return nil, fmt.Errorf("[private] words holds %v, which is no word", w)
		}
		words = append(words, s)
	}
	return words, nil
}

// withoutSecrets is val with every secret (by its key's name) taken out, a
// vault: reference kept, and the dotted names of those taken out.
func withoutSecrets(val any) (any, []string) {
	var left []string
	var walk func(prefix string, val any) any
	walk = func(prefix string, val any) any {
		switch t := val.(type) {
		case map[string]any:
			out := make(map[string]any, len(t))
			for k, v := range t {
				name := k
				if prefix != "" {
					name = prefix + "." + k
				}
				if isSecret(k) {
					if s, ok := v.(string); !ok || !VaultName(s) {
						left = append(left, name)
						continue
					}
				}
				out[k] = walk(name, v)
			}
			return out
		case []any:
			out := make([]any, len(t))
			for i, v := range t {
				out[i] = walk(fmt.Sprintf("%s[%d]", prefix, i+1), v)
			}
			return out
		}
		return val
	}
	out := walk("", val)
	sort.Strings(left)
	return out, left
}

// same compares two read values, NaN equal to NaN.
func same(a, b any) bool {
	fa, okA := a.(float64)
	fb, okB := b.(float64)
	if okA && okB && math.IsNaN(fa) && math.IsNaN(fb) {
		return true
	}
	switch ta := a.(type) {
	case map[string]any:
		tb, ok := b.(map[string]any)
		if !ok || len(ta) != len(tb) {
			return false
		}
		for k, v := range ta {
			w, ok := tb[k]
			if !ok || !same(v, w) {
				return false
			}
		}
		return true
	case []any:
		tb, ok := b.([]any)
		if !ok || len(ta) != len(tb) {
			return false
		}
		for i := range ta {
			if !same(ta[i], tb[i]) {
				return false
			}
		}
		return true
	}
	return reflect.DeepEqual(a, b)
}

// Differences are the parts whose values differ between the view before the
// import and after it: the same parts, the same values with the secrets the
// import leaves out taken out of before's (they read "(hidden)"), the same
// count of private words.
func Differences(before, after View) []string {
	got := map[string]Part{}
	for _, p := range after.Parts {
		got[p.Name] = p
	}
	var diff []string
	for _, p := range before.Parts {
		a, ok := got[p.Name]
		delete(got, p.Name)
		switch {
		case !ok:
			diff = append(diff, p.Name+" is gone")
		case p.Name == "private":
			if p.Count != a.Count {
				diff = append(diff, fmt.Sprintf("private: %d word(s) before, %d after", p.Count, a.Count))
			}
		default:
			want, _ := withoutSecrets(p.Values)
			if !same(want, a.Values) {
				diff = append(diff, p.Name+"'s values differ")
			}
		}
	}
	for name := range got {
		diff = append(diff, name+" is new")
	}
	sort.Strings(diff)
	return diff
}

// encodeTable writes a table's values as TOML under its header path: its
// plain values first, then each sub-table and array of tables.
func encodeTable(b *strings.Builder, path []string, t map[string]any) error {
	keys := make([]string, 0, len(t))
	for k := range t {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var tables, arrays []string
	for _, k := range keys {
		switch v := t[k].(type) {
		case map[string]any:
			tables = append(tables, k)
			continue
		case []any:
			if allTables(v) {
				arrays = append(arrays, k)
				continue
			}
		}
		s, err := tomlValue(t[k])
		if err != nil {
			return fmt.Errorf("%s: %w", strings.Join(append(path, k), "."), err)
		}
		fmt.Fprintf(b, "%s = %s\n", tomlKey(k), s)
	}
	for _, k := range tables {
		sub := append(append([]string{}, path...), k)
		fmt.Fprintf(b, "\n[%s]\n", dottedKey(sub))
		if err := encodeTable(b, sub, t[k].(map[string]any)); err != nil {
			return err
		}
	}
	for _, k := range arrays {
		sub := append(append([]string{}, path...), k)
		for _, item := range t[k].([]any) {
			fmt.Fprintf(b, "\n[[%s]]\n", dottedKey(sub))
			if err := encodeTable(b, sub, item.(map[string]any)); err != nil {
				return err
			}
		}
	}
	return nil
}

func allTables(list []any) bool {
	if len(list) == 0 {
		return false
	}
	for _, v := range list {
		if _, ok := v.(map[string]any); !ok {
			return false
		}
	}
	return true
}

// tomlValue is one value on one line: a table inline.
func tomlValue(v any) (string, error) {
	switch t := v.(type) {
	case string:
		return tomlString(t), nil
	case bool:
		return strconv.FormatBool(t), nil
	case int64:
		return strconv.FormatInt(t, 10), nil
	case float64:
		switch {
		case math.IsNaN(t):
			return "nan", nil
		case math.IsInf(t, 1):
			return "inf", nil
		case math.IsInf(t, -1):
			return "-inf", nil
		}
		s := strconv.FormatFloat(t, 'g', -1, 64)
		if !strings.ContainsAny(s, ".eEn") {
			s += ".0"
		}
		return s, nil
	case []any:
		parts := make([]string, len(t))
		for i, item := range t {
			s, err := tomlValue(item)
			if err != nil {
				return "", err
			}
			parts[i] = s
		}
		return "[" + strings.Join(parts, ", ") + "]", nil
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			s, err := tomlValue(t[k])
			if err != nil {
				return "", err
			}
			parts[i] = tomlKey(k) + " = " + s
		}
		if len(parts) == 0 {
			return "{}", nil
		}
		return "{ " + strings.Join(parts, ", ") + " }", nil
	}
	return "", fmt.Errorf("a value of a kind TOML has no form for here: %T", v)
}

// tomlString is s as a TOML basic string.
func tomlString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\u%04X`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// tomlKey is a key bare where TOML allows, else quoted.
func tomlKey(k string) string {
	if k == "" {
		return `""`
	}
	for _, c := range []byte(k) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return tomlString(k)
		}
	}
	return k
}

func dottedKey(path []string) string {
	parts := make([]string, len(path))
	for i, p := range path {
		parts[i] = tomlKey(p)
	}
	return strings.Join(parts, ".")
}

// PrivateExcept are [private] except's phrases: exact phrases that hold a
// private word without being it (a file name such as setup.ann beside the
// word Ann). The word check does not count a word inside one of them; the
// word anywhere else still counts.
func PrivateExcept(text string) ([]string, error) {
	doc, err := toml.Parse(text)
	if err != nil {
		return nil, err
	}
	t, _ := doc["private"].(map[string]any)
	list, _ := t["except"].([]any)
	var phrases []string
	for _, p := range list {
		s, ok := p.(string)
		if !ok || strings.TrimSpace(s) == "" {
			return nil, fmt.Errorf("[private] except holds %v, which is no phrase", p)
		}
		phrases = append(phrases, s)
	}
	return phrases, nil
}

// Excepts are lmice.toml's [private] except phrases in home; none without
// lmice.toml.
func Excepts(home string) ([]string, error) {
	raw, err := os.ReadFile(Path(home))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return PrivateExcept(string(raw))
}
