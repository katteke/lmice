package sshkeys

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

// IdentityHosts reads ~/.ssh/config (plain: no Include, no Match, no
// token expansion) and maps each key file's full path to the Host patterns
// of the blocks that name it with IdentityFile. A relative IdentityFile is
// taken from dir, as ssh does; ~ is the home folder.
func IdentityHosts(configPath, dir, home string) map[string][]string {
	out := map[string][]string{}
	f, err := os.Open(configPath)
	if err != nil {
		return out
	}
	defer f.Close()
	var hosts []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := splitDirective(line)
		if !ok {
			continue
		}
		switch strings.ToLower(key) {
		case "host":
			hosts = strings.Fields(value)
		case "match":
			hosts = nil
		case "identityfile":
			path := identityPath(unquote(value), dir, home)
			for _, h := range hosts {
				out[path] = append(out[path], h)
			}
		}
	}
	return out
}

// splitDirective splits "Keyword value" or "Keyword=value".
func splitDirective(line string) (key, value string, ok bool) {
	i := strings.IndexAny(line, " \t=")
	if i < 0 {
		return "", "", false
	}
	key = line[:i]
	value = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line[i:]), "="))
	return key, value, value != ""
}

func unquote(v string) string { return strings.Trim(v, `"`) }

// identityPath is the file an IdentityFile names, as an absolute path.
func identityPath(v, dir, home string) string {
	switch {
	case v == "~":
		v = home
	case strings.HasPrefix(v, "~/"), strings.HasPrefix(v, `~\`):
		v = filepath.Join(home, v[2:])
	case !filepath.IsAbs(v):
		v = filepath.Join(dir, v)
	}
	return filepath.Clean(v)
}

// hostsOf is the Host patterns that name the key file at path.
func hostsOf(hosts map[string][]string, path string) []string {
	list := hosts[filepath.Clean(path)]
	if list == nil {
		return []string{}
	}
	return list
}
