package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// An adapter's egress.toml is entries for the fleet folder's
// privacy/egress.toml, which the privacy integration reads (components/,
// since it left lmice; its own parser is the authority): each
// entry is a [[allow]] or [[deny]] with a host and why, a denied host is one
// name a hosts file can block, and no entry allows every host.
func TestAdaptersEgressListsAreEgressEntries(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "adapters", "*", "egress.toml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no adapters/*/egress.toml: %v", err)
	}
	name := regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	value := regexp.MustCompile(`^(\w+) = "(.*)"$`)
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		type entry struct {
			deny            bool
			host, why, line string
		}
		var entries []entry
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			switch {
			case line == "" || strings.HasPrefix(line, "#"):
			case line == "[[allow]]" || line == "[[deny]]":
				entries = append(entries, entry{deny: line == "[[deny]]", line: line})
			case len(entries) == 0:
				t.Fatalf("%s: %q before any [[allow]] or [[deny]]", file, line)
			default:
				m := value.FindStringSubmatch(line)
				if m == nil {
					t.Fatalf("%s: %q is not KEY = \"VALUE\"", file, line)
				}
				switch e := &entries[len(entries)-1]; m[1] {
				case "host":
					e.host = m[2]
				case "why":
					e.why = m[2]
				case "program", "by", "since":
				default:
					t.Errorf("%s: unknown key %q", file, m[1])
				}
			}
		}
		if len(entries) == 0 {
			t.Fatalf("%s: no entries", file)
		}
		for _, e := range entries {
			if e.host == "" || e.why == "" {
				t.Errorf("%s: an entry without host or why: %+v", file, e)
			}
			if e.deny && !name.MatchString(e.host) {
				t.Errorf("%s: deny %q is not a name a hosts file can block", file, e.host)
			}
			if e.host == "*" {
				t.Errorf("%s: %q allows every host", file, e.host)
			}
		}
	}
}
