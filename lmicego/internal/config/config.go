// Package config is lmice's one view of its settings: lmice.toml first, and
// for each part it does not hold yet, the file that held that part before
// (docs/research/2026-11-30-one-settings-file.md, step 1). lmice config import
// (step 2) writes lmice.toml from those files, and a command that writes a part
// puts it there too (part.go, step 3).
//
// lmice.toml is everything a person states about a fleet and its machines.
// Each of its top-level tables is one part, named as the file it replaces
// (attention.toml is [attention], backups-usb.toml [backups_usb]); the fleet
// file's own tables ([fleet], [[device]], [guide], [[page]]) stand at its top
// level, and the fleet folder's owner-words.txt is [private] words. What
// lmice writes itself (tweaks, the change log, state) and secrets are never
// in it.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/toml"
)

// Schema is the schema of `lmice config -o json`.
const Schema = "linuxmice.config.v1"

// Part is one part of the settings and where it was read from.
type Part struct {
	Name string `json:"name"`
	// Source is the file it was read from: lmice.toml or the file it replaces.
	Source string `json:"source"`
	// Values are its settings as read, a secret's value hidden (Hidden).
	Values any `json:"values,omitempty"`
	// Count is how many settings it holds (for [private], how many words,
	// which are never shown).
	Count int `json:"count"`
	// AlsoIn are older files that hold the same part, not read because
	// lmice.toml holds it: left over, to be moved aside.
	AlsoIn []string `json:"also_in,omitempty"`
}

// View is lmice's settings as one view.
type View struct {
	Schema string `json:"schema_version"`
	// File is lmice.toml's place; Exists whether it is there.
	File   string `json:"file"`
	Exists bool   `json:"exists"`
	Parts  []Part `json:"parts"`
	// Readers are files that still name the fleet folder lmice config move
	// left aside, each with where that place is now (lmice config fills it).
	Readers []MoveReader `json:"old_folder_readers,omitempty"`
}

// fileParts are today's settings files under ~/.config/linuxmice, each the
// part of lmice.toml named after it (measured on lmice's main of 2026-11-30:
// the TOML files lmice's Go and Rust parts read there; fleets since
// 2026-12-07, the fleets a machine keeps apart on purpose, severalfleets.go).
var fileParts = []string{
	"attention", "backups", "backups-usb", "browsers", "clean", "data", "fleets", "github", "guard", "handover",
	"hardware", "https", "integrations", "lan", "malware", "modules", "org", "reach", "rescue",
	"router", "setup", "skills", "sync", "tests", "tools", "vault",
}

// fleetParts are the fleet file's own tables, at lmice.toml's top level.
var fleetParts = []string{"fleet", "device", "guide", "page"}

// folderParts are the fleet folder's own files a person writes, each a part
// of lmice.toml once lmice config move has moved the fleet folder: the
// part's name and the file's place in the fleet folder. The fleet folder's
// hardware.toml (the fleet's machines and models) is the [hardware] part,
// the same list as ~/.config/linuxmice/hardware.toml (FolderHardware).
var folderParts = []struct{ Name, Rel string }{
	{"net", "net.toml"},
	{"projects", "projects/projects.toml"},
}

// FolderHardware is the fleet folder's hardware list, [hardware] in
// lmice.toml once moved.
const FolderHardware = "hardware.toml"

// FolderPart is the file in the fleet folder that holds part name before
// lmice config move ("" for a part that is not the fleet folder's).
func FolderPart(fleetDir, name string) string {
	for _, p := range folderParts {
		if p.Name == name {
			return filepath.Join(fleetDir, filepath.FromSlash(p.Rel))
		}
	}
	return ""
}

// PartName is a settings file's part in lmice.toml: its name without .toml,
// a dash an underscore.
func PartName(file string) string {
	return strings.ReplaceAll(strings.TrimSuffix(file, ".toml"), "-", "_")
}

// Path is lmice.toml in home.
func Path(home string) string {
	return filepath.Join(home, ".config", "linuxmice", "lmice.toml")
}

// Known are every part lmice.toml may hold, sorted.
func Known() []string {
	var names []string
	for _, f := range fileParts {
		names = append(names, PartName(f))
	}
	names = append(names, fleetParts...)
	for _, p := range folderParts {
		names = append(names, p.Name)
	}
	names = append(names, "private")
	sort.Strings(names)
	return names
}

// Load reads lmice.toml in home and, for each part it lacks, the file that
// held it before: ~/.config/linuxmice/NAME.toml, the fleet file in fleetDir
// for the fleet's tables, fleetDir/owner-words.txt for [private]. A part in
// neither is left out. lmice.toml with a table no part is, or one that is not
// TOML, is an error naming it: never read loosely.
func Load(home, fleetDir string) (View, error) {
	v := View{Schema: Schema, File: Path(home)}
	own := map[string]any{}
	if raw, err := os.ReadFile(v.File); err == nil {
		v.Exists = true
		doc, err := toml.Parse(string(raw))
		if err != nil {
			return v, fmt.Errorf("%s: %w", v.File, err)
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
			return v, fmt.Errorf("%s: %s is no part of lmice's settings (the parts: %s)", v.File, strings.Join(unknown, ", "), strings.Join(Known(), ", "))
		}
		own = doc
	} else if !errors.Is(err, fs.ErrNotExist) {
		return v, err
	}
	dir := filepath.Join(home, ".config", "linuxmice")

	// The fleet's tables: from lmice.toml when it has [fleet], else the fleet file.
	fleetFile, _ := fleetfile.Path(fleetDir)
	if _, ok := own["fleet"]; ok {
		for _, n := range fleetParts {
			if val, ok := own[n]; ok {
				p := part(n, v.File, val)
				if fleetFile != "" {
					p.AlsoIn = []string{fleetFile}
				}
				v.Parts = append(v.Parts, p)
			}
		}
	} else if fleetFile != "" {
		raw, err := os.ReadFile(fleetFile)
		if err != nil {
			return v, err
		}
		doc, err := toml.Parse(string(raw))
		if err != nil {
			return v, fmt.Errorf("%s: %w", fleetFile, err)
		}
		for _, n := range fleetParts {
			if val, ok := doc[n]; ok {
				v.Parts = append(v.Parts, part(n, fleetFile, val))
			}
		}
	}

	// The fleet folder's own files a person writes.
	for _, fp := range folderParts {
		file := filepath.Join(fleetDir, filepath.FromSlash(fp.Rel))
		_, statErr := os.Stat(file)
		if val, ok := own[fp.Name]; ok {
			p := part(fp.Name, v.File, val)
			if statErr == nil {
				p.AlsoIn = []string{file}
			}
			v.Parts = append(v.Parts, p)
			continue
		}
		if statErr != nil {
			continue
		}
		doc, err := readTOML(file)
		if err != nil {
			return v, err
		}
		v.Parts = append(v.Parts, part(fp.Name, file, doc))
	}

	// Each settings file's part.
	for _, f := range fileParts {
		name, file := PartName(f), filepath.Join(dir, f+".toml")
		_, statErr := os.Stat(file)
		if name == "hardware" && statErr != nil {
			// The fleet folder's hardware list, where this machine has none of
			// its own: the same list's place before lmice config move.
			if alt := filepath.Join(fleetDir, FolderHardware); fileExists(alt) {
				file, statErr = alt, nil
			}
		}
		if val, ok := own[name]; ok {
			p := part(name, v.File, val)
			if statErr == nil {
				p.AlsoIn = []string{file}
			}
			v.Parts = append(v.Parts, p)
			continue
		}
		if statErr != nil {
			continue
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			return v, err
		}
		doc, err := toml.Parse(string(raw))
		if err != nil {
			return v, fmt.Errorf("%s: %w", file, err)
		}
		v.Parts = append(v.Parts, part(name, file, doc))
	}

	// [private] words: never shown, only counted.
	words := filepath.Join(fleetDir, "owner-words.txt")
	_, wordsErr := os.Stat(words)
	if val, ok := own["private"]; ok {
		p := Part{Name: "private", Source: v.File, Count: privateCount(val)}
		if wordsErr == nil {
			p.AlsoIn = []string{words}
		}
		v.Parts = append(v.Parts, p)
	} else if wordsErr == nil {
		raw, err := os.ReadFile(words)
		if err != nil {
			return v, err
		}
		v.Parts = append(v.Parts, Part{Name: "private", Source: words, Count: len(OwnerWords(string(raw)))})
	}
	sort.SliceStable(v.Parts, func(i, j int) bool { return v.Parts[i].Name < v.Parts[j].Name })
	return v, nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func readTOML(file string) (map[string]any, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	doc, err := toml.Parse(string(raw))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return doc, nil
}

// OwnerWords are the words of an owner-words.txt (`WORD = COUNT` or `WORD`
// a line, # a comment line): what lmice.toml holds as [private] words. The
// counts are the release check's state, not settings.
func OwnerWords(text string) []string {
	var words []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if i := strings.LastIndex(line, "="); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line != "" {
			words = append(words, line)
		}
	}
	return words
}

func privateCount(val any) int {
	if t, ok := val.(map[string]any); ok {
		if w, ok := t["words"].([]any); ok {
			return len(w)
		}
	}
	return 0
}

// part is one part with its values, a secret's value hidden.
func part(name, source string, val any) Part {
	val = Hidden(val)
	return Part{Name: name, Source: source, Values: val, Count: count(val)}
}

func count(val any) int {
	switch t := val.(type) {
	case map[string]any:
		return len(t)
	case []any:
		return len(t)
	}
	return 1
}

// secretKey is a setting whose value is a secret by its name: settings files
// should hold none (lmice's vault does), but one that does is never shown.
var secretKey = regexp.MustCompile(`(?i)(token|secret|password|passphrase|private_?key)`)

// pathKey is a key that names where something is (forgejo_token_file), not
// the secret itself: its value is a path, shown and carried like any setting.
var pathKey = regexp.MustCompile(`(?i)_(file|path|dir)$`)

// isSecret is a key whose value is a secret by its name.
func isSecret(key string) bool { return secretKey.MatchString(key) && !pathKey.MatchString(key) }

// Hidden is val with every secret's value (by its key's name) replaced.
func Hidden(val any) any {
	switch t := val.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, v := range t {
			if isSecret(k) {
				if s, ok := v.(string); ok && VaultName(s) {
					out[k] = s
				} else {
					out[k] = "(hidden)"
				}
				continue
			}
			out[k] = Hidden(v)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, v := range t {
			out[i] = Hidden(v)
		}
		return out
	}
	return val
}
