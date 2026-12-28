package main

// lmice fleet rename for a server (attention.toml's [[server]]) and the SSH
// aliases a record names. A server is not in the fleet file: its entry is
// in this device's settings, attention.toml's [[server]] (lmice.toml's
// [[attention.server]] when lmice.toml holds it), and org.toml's devices and
// exceptions name it too. Its machine is production: its own name and its
// tailnet name stay unless --machine asks (fleetrename.go). A record often
// names a machine by an SSH alias (ssh = "box", from = "box:/path"): a
// rename that puts a name there that ~/.ssh/config has no Host for would
// break the reach, so the plan refuses until that Host exists.

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// renameSettingsTables are the tables of this device's settings files that
// name a device or server by one key: the file's base name, its table
// header and the key.
var renameSettingsTables = []struct{ file, header, key string }{
	{"attention.toml", "[[server]]", "name"},
	{"org.toml", "[[device]]", "name"},
	{"org.toml", "[[exception]]", "device"},
	{"lmice.toml", "[[attention.server]]", "name"},
	{"lmice.toml", "[[org.device]]", "name"},
	{"lmice.toml", "[[org.exception]]", "device"},
}

// renameServerSettings is every line of this device's settings
// (~/.config/linuxmice: attention.toml, org.toml, lmice.toml) whose table
// names the machine from: the key's line only, the rest of the file as it
// is. File is the file's full path. A table that names to already, beside
// one that names from, is another machine's name.
func renameServerSettings(home, from, to string) ([]RenameChange, error) {
	var changes []RenameChange
	for _, t := range renameSettingsTables {
		path := filepath.Join(home, ".config", "linuxmice", t.file)
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		lines := strings.Split(string(raw), "\n")
		named := map[string]bool{}
		var found []int
		for _, b := range tomlBlocks(lines, t.header) {
			v, i := tomlValue(lines, b[0], b[1], t.key)
			named[v] = true
			if v == from && i >= 0 {
				found = append(found, i)
			}
		}
		if len(found) > 0 && named[to] && t.key == "name" {
			return nil, fmt.Errorf("%s names both %s and %s: %s is another machine's name", path, from, to, to)
		}
		for _, i := range found {
			changes = append(changes, RenameChange{File: path, Line: i + 1, Was: lines[i], Becomes: strings.Replace(lines[i], `"`+from+`"`, `"`+to+`"`, 1)})
		}
	}
	return changes, nil
}

// renameSettingsApply writes the settings lines of changes, each file once
// with a .bak-DATE beside it.
func renameSettingsApply(changes []RenameChange, date string) ([]string, error) {
	byFile := map[string][]RenameChange{}
	var files []string
	for _, c := range changes {
		if byFile[c.File] == nil {
			files = append(files, c.File)
		}
		byFile[c.File] = append(byFile[c.File], c)
	}
	sort.Strings(files)
	var done []string
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			return done, err
		}
		info, err := os.Stat(file)
		if err != nil {
			return done, err
		}
		lines := strings.Split(string(raw), "\n")
		n := 0
		for _, c := range byFile[file] {
			if c.Line-1 < len(lines) && lines[c.Line-1] == c.Was {
				lines[c.Line-1] = c.Becomes
				n++
			}
		}
		if n == 0 {
			continue
		}
		bak, err := copyAside(file, raw, date)
		if err != nil {
			return done, err
		}
		if err := os.WriteFile(file, []byte(strings.Join(lines, "\n")), info.Mode().Perm()); err != nil {
			return done, err
		}
		done = append(done, fmt.Sprintf("%s: %d line(s) renamed (%s kept)", file, n, filepath.Base(bak)))
	}
	return done, nil
}

// renameSSHCheck refuses a rename that would put a name in a record where
// the old one is an SSH alias (a Host of ~/.ssh/config) and the new one is
// not: the record would point at nothing. The error names each alias to add.
func renameSSHCheck(changes []RenameChange, from, to, sshConfig string) error {
	aliases := sshAliases(sshConfig, 0)
	if len(aliases) == 0 {
		return nil
	}
	missing := map[string][]string{}
	for _, c := range changes {
		for _, word := range renameWords(c.Was) {
			now, n := renameToken(word, from, to)
			if n == 0 || now == word || !aliases[word] || aliases[now] {
				continue
			}
			where := fmt.Sprintf("%s:%d", c.File, c.Line)
			missing[now] = append(missing[now], word+" in "+where)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	var names []string
	for name := range missing {
		names = append(names, name)
	}
	sort.Strings(names)
	var parts []string
	for _, name := range names {
		where := missing[name]
		if len(where) > 3 {
			where = append(where[:3:3], fmt.Sprintf("and %d more", len(missing[name])-3))
		}
		parts = append(parts, fmt.Sprintf("Host %s (for %s)", name, strings.Join(where, ", ")))
	}
	return fmt.Errorf("a record names an SSH alias the rename would point at nothing: add to %s first, beside the old ones: %s", sshConfig, strings.Join(parts, "; "))
}

// renameWords are the runs of a line that could be a host name: letters,
// digits, dots, hyphens and underscores.
func renameWords(line string) []string {
	return strings.FieldsFunc(line, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_')
	})
}

// sshAliases are the plain Host names of an ssh_config file and the files it
// includes (patterns with * ? or ! are no alias).
func sshAliases(path string, depth int) map[string]bool {
	out := map[string]bool{}
	raw, err := os.ReadFile(path)
	if err != nil || depth > 4 {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, rest, _ := strings.Cut(strings.Replace(line, "=", " ", 1), " ")
		words := strings.Fields(rest)
		switch strings.ToLower(key) {
		case "host":
			for _, w := range words {
				if !strings.ContainsAny(w, "*?!") {
					out[w] = true
				}
			}
		case "include":
			for _, w := range words {
				if strings.HasPrefix(w, "~/") {
					w = filepath.Join(fleetHome(), w[2:])
				} else if !filepath.IsAbs(w) {
					w = filepath.Join(filepath.Dir(path), w)
				}
				matches, _ := filepath.Glob(w)
				for _, m := range matches {
					for a := range sshAliases(m, depth+1) {
						out[a] = true
					}
				}
			}
		}
	}
	return out
}
