package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// egressNamedOnly are hosts lmice's Go code names in a URL without
// reaching them: links it shows a person, a format's namespace, a comment.
var egressNamedOnly = map[string]string{
	"login.tailscale.com":   "Tailscale's admin console, a link lmice lost shows",
	"www.clamav.net":        "ClamAV's signature pages, a link in a malware finding",
	"www.apple.com":         "the property list DTD, a namespace",
	"schemas.microsoft.com": "Task Scheduler's XML namespace",
	"www.w3.org":            "the SVG XML namespace in inline data-URI CSS backgrounds",
	"toml.io":               "the TOML specification, a comment",
	"ntfy.sh":               "a comment: lmice notifies through the fleet's own ntfy server",
	"www.eff.org":           "the source and licence of the built-in passphrase wordlist, a comment",
	"opencode.ai":           "OpenCode's settings schema, a $schema line in the box's generated settings",
	"claude.ai":             "optional install script line inside the generated WSL setup kit (setupkit.go), run only if the user opts in",
	"pkgs.tailscale.com":    "Tailscale package repository in the generated WSL join kit (setupkit.go), run only on the target laptop",
	"lmice.net":             "lmice's public install site, named in a comment (controller.go; only reached on machines installed from there)",
}

// egressSampleHost: a made-up host for examples and tests (RFC 2606
// names, the tailnet's, and the ones lmice's own examples use).
func egressSampleHost(host string) bool {
	for _, suffix := range []string{".example", ".test", ".invalid", ".internal", ".localhost", "ts.net"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return strings.Contains(host, "example") || strings.Contains(host, "evil")
}

// Every outside host lmice's Go code (lmicego and micedale, tests left
// out) names in a URL is in lmicego/egress.toml or a link it only shows,
// so a lookup added to lmice comes with its entry for the egress list.
func TestEgressOwnListsEveryHostTheCodeReaches(t *testing.T) {
	own, err := egressAllows(lmiceEgressFile)
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, e := range own {
		listed[e.Host] = true
	}
	url := regexp.MustCompile(`https?://([a-z0-9][a-z0-9.-]*\.[a-z]{2,})`)
	for _, root := range []string{".", filepath.Join("..", "micedale")} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if path != root && (d.Name() == "testdata" || d.Name() == "node_modules" || strings.HasPrefix(d.Name(), ".")) {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, m := range url.FindAllStringSubmatch(string(raw), -1) {
				host := m[1]
				if egressSampleHost(host) || listed[host] || egressNamedOnly[host] != "" {
					continue
				}
				t.Errorf("%s names https://%s: add it to lmicego/egress.toml (a host lmice reaches) or to egressNamedOnly (a link it only shows)", path, host)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// lmice's own entries are entries for the fleet's list: a name with why
// and by, never "*", each host and program once.
func TestEgressOwnEntriesAreWellFormed(t *testing.T) {
	own, err := egressAllows(lmiceEgressFile)
	if err != nil || len(own) == 0 {
		t.Fatalf("lmicego/egress.toml: %d entries, %v", len(own), err)
	}
	name := regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	seen := map[string]bool{}
	for _, e := range own {
		if !name.MatchString(e.Host) {
			t.Errorf("%q is not one host name", e.Host)
		}
		if e.Why == "" {
			t.Errorf("%s has no why", e.Host)
		}
		if seen[e.Host+"|"+e.Program] {
			t.Errorf("%s (%s) twice", e.Host, e.Program)
		}
		seen[e.Host+"|"+e.Program] = true
	}
	if n := strings.Count(lmiceEgressFile, "[[allow]]"); n != len(own) || !strings.Contains(lmiceEgressFile, `by = "lmice"`) || strings.Count(lmiceEgressFile, `by = "lmice"`) != n {
		t.Errorf("every [[allow]] has a host and by = \"lmice\" (%d entries, %d read)", n, len(own))
	}
}

func TestEgressCovers(t *testing.T) {
	own := egressEntry{Host: "api.example.org", Program: "lmice-attention.service"}
	any := egressEntry{Host: "api.example.org"}
	for _, c := range []struct {
		allow egressEntry
		own   egressEntry
		want  bool
	}{
		{egressEntry{Host: "api.example.org"}, any, true},
		{egressEntry{Host: "api.example.org"}, own, true},
		{egressEntry{Host: "api.example.org", Program: "other"}, own, false},
		{egressEntry{Host: "api.example.org", Program: "lmice-attention.service"}, own, true},
		// A program's entry does not cover a host for every program.
		{egressEntry{Host: "api.example.org", Program: "lmice-attention.service"}, any, false},
		{egressEntry{Host: "*.example.org"}, any, true},
		{egressEntry{Host: "*.example.org"}, egressEntry{Host: "example.org.evil.test"}, false},
		{egressEntry{Host: "*", Program: "lmice-attention.service"}, own, true},
		{egressEntry{Host: "*", Program: "lmice-attention.service"}, any, false},
		{egressEntry{Host: "other.example.org"}, any, false},
	} {
		if got := egressCovers(c.allow, c.own); got != c.want {
			t.Errorf("egressCovers(%+v, %+v) = %v, want %v", c.allow, c.own, got, c.want)
		}
	}
}

func TestAttentionEgressOwn(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	fleet := filepath.Join(home, "fleet")
	t.Setenv("LMICE_FLEET", fleet)

	// No list here: no item, no source.
	if items, sources := attentionEgressOwn(); len(items) != 0 || len(sources) != 0 {
		t.Fatalf("without a list: %v %v", items, sources)
	}

	own, err := egressAllows(lmiceEgressFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(fleet, "privacy"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Every own entry but the first two is on the list; the second's host
	// is there for another program only.
	var b strings.Builder
	b.WriteString("[[deny]]\nhost = \"tracker.example.com\"\nwhy = \"a report\"\n\n")
	b.WriteString("[[allow]]\nhost = \"" + own[1].Host + "\"\nprogram = \"something-else\"\nwhy = \"x\"\n\n")
	for _, e := range own[2:] {
		b.WriteString("[[allow]]\nhost = \"" + e.Host + "\"\n")
		if e.Program != "" {
			b.WriteString("program = \"" + e.Program + "\"\n")
		}
		b.WriteString("why = \"x\"\n\n")
	}
	if err := os.WriteFile(filepath.Join(fleet, "privacy", "egress.toml"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	items, sources := attentionEgressOwn()
	if len(items) != 1 || len(sources) != 1 || sources[0].Status != "ok" {
		t.Fatalf("items %v, sources %v", items, sources)
	}
	it := items[0]
	if !strings.HasPrefix(it.ID, "lmice:") || !strings.HasSuffix(it.ID, ":egress-own") || it.Severity != "warn" {
		t.Errorf("id %q severity %q", it.ID, it.Severity)
	}
	if !strings.Contains(it.Title, ": 2 outside host(s)") {
		t.Errorf("title %q", it.Title)
	}
	for _, e := range own[:2] {
		if !strings.Contains(it.Detail, e.Host) || !strings.Contains(it.Fix, "lmice egress allow "+e.Host+" --why ") {
			t.Errorf("%s missing from %q / %q", e.Host, it.Detail, it.Fix)
		}
	}
	if strings.Contains(it.Detail, own[2].Host+",") {
		t.Errorf("a listed host is named: %q", it.Detail)
	}

	// The whole list: nothing to say.
	for _, e := range own[:2] {
		b.WriteString("[[allow]]\nhost = \"" + e.Host + "\"\nwhy = \"x\"\n\n")
	}
	if err := os.WriteFile(filepath.Join(fleet, "privacy", "egress.toml"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if items, sources := attentionEgressOwn(); len(items) != 0 || len(sources) != 1 {
		t.Errorf("all listed: %v %v", items, sources)
	}

	// A list that does not parse is the source's error, not an item.
	if err := os.WriteFile(filepath.Join(fleet, "privacy", "egress.toml"), []byte("[[allow]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if items, sources := attentionEgressOwn(); len(items) != 0 || len(sources) != 1 || sources[0].Status != "error" {
		t.Errorf("unreadable: %v %v", items, sources)
	}
}

// The fix line quotes the why and the program for sh.
func TestEgressAllowLine(t *testing.T) {
	got := egressAllowLine(egressEntry{Host: "api.example.org", Program: "a b.service", Why: "lmice's check"})
	want := `lmice egress allow api.example.org --program 'a b.service' --why 'lmice'\''s check' -y`
	if got != want {
		t.Errorf("got %s\nwant %s", got, want)
	}
}
