package gui

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

// The Attention page draws lmice attention's own entries (its JSON's
// groups: many of one kind on a device are one entry with its members'
// ids, lmicego/attentiongroups.go) as a to-do and notification list, and groups
// nothing itself. The drawing is plain JavaScript in fleet.html between
// two markers; node runs it on a made-up report. Where node is missing the
// test says so and skips.
func runAttentionTiers(t *testing.T, report map[string]any) map[string][]attEntry {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed here: the Attention page was not checked")
	}
	begin := strings.Index(fleetHTML, "// attention-groups:begin")
	end := strings.Index(fleetHTML, "// attention-groups:end")
	if begin < 0 || end < begin {
		t.Fatal("fleet.html: the attention-groups markers are missing")
	}
	given, _ := json.Marshal(report)
	script := fleetHTML[begin:end] + "\nconst t = attentionTiers(" + string(given) + ");\n" +
		"const out = {}; for (const [k, v] of Object.entries(t)) out[k] = v.map((e) => ({ key: e.key, title: e.title, n: e.items.length, group: e.group, devices: e.devices, command: e.command, page: e.page, kind: e.kind, age: attAge(e, 1000 + 3 * 86400 + 5) }));\n" +
		"console.log(JSON.stringify(out));\n"
	run := exec.Command(node, "--input-type=commonjs")
	run.Stdin = strings.NewReader(script)
	raw, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, raw)
	}
	var got map[string][]attEntry
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("node's answer: %v\n%s", err, raw)
	}
	return got
}

type attEntry struct {
	Key, Title, Command, Page, Kind, Age string
	N                                    int
	Group                                bool
	Devices                              []string
}

func TestAttentionDrawsLmicesGroupsAsATodoList(t *testing.T) {
	items := []map[string]any{
		{"id": "hygiene:alpha:/home/u/code/one:dishes", "severity": "warn", "subject": "alpha:/home/u/code/one", "title": "alpha: one: 2 file(s) changed and not committed", "fix": "commit them", "since": 1000},
		{"id": "hygiene:alpha:/home/u/code/two:dishes", "severity": "warn", "subject": "alpha:/home/u/code/two", "title": "alpha: two: 1 commit(s) on no remote", "fix": "push"},
		{"id": "deps:beta:critical:npm:x", "severity": "critical", "subject": "beta", "title": "beta: npm x 1.0.0 in the JavaScript project site (GHSA-1, critical): fixed in 1.0.1", "fix": "raise it", "since": 2000, "off": 1794700800},
		{"id": "tailnet:alpha:version", "severity": "info", "subject": "alpha", "title": "Tailscale 1.0 while the fleet's newest is 1.1"},
		{"id": "tailnet:beta:version", "severity": "info", "subject": "beta", "title": "Tailscale 1.0 while the fleet's newest is 1.1"},
		{"id": "vault:personal:vault-key-plain", "severity": "info", "subject": "personal", "title": "Protect the personal vault", "fix": "Vault page", "kind": "reminder", "action": map[string]any{"kind": "open", "id": "vault", "label": "Open the Vault page"}},
	}
	groups := []map[string]any{
		{"id": "deps:beta:critical:npm:x", "kind": "deps", "severity": "critical", "rank": "security", "title": "beta: npm x 1.0.0 in the JavaScript project site (GHSA-1, critical): fixed in 1.0.1", "fix": "raise it", "command": "lmice deps -d beta", "page": "devices", "devices": []string{"beta"}, "since": 2000, "off": 1794700800, "members": []string{"deps:beta:critical:npm:x"}},
		{"id": "vault:personal:vault-key-plain", "kind": "vault", "severity": "info", "rank": "security", "reminder": true, "title": "Protect the personal vault", "fix": "Vault page", "devices": []string{}, "members": []string{"vault:personal:vault-key-plain"}},
		{"id": "group:hygiene:alpha", "kind": "hygiene", "severity": "warn", "rank": "other", "title": "alpha: 2 git checkouts need a commit, push or pull: one, two", "fix": "lmice guard scan -d alpha lists each with its fix", "command": "lmice guard scan -d alpha", "page": "repos", "devices": []string{"alpha"}, "since": 1000, "members": []string{"hygiene:alpha:/home/u/code/one:dishes", "hygiene:alpha:/home/u/code/two:dishes"}},
		{"id": "group:tailnet/version:fleet", "kind": "tailnet", "severity": "info", "rank": "other", "title": "2 devices run an older Tailscale: alpha, beta", "command": "lmice tailnet", "page": "tailnet", "devices": []string{"alpha", "beta"}, "members": []string{"tailnet:alpha:version", "tailnet:beta:version"}},
	}
	got := runAttentionTiers(t, map[string]any{"items": items, "groups": groups})
	one := func(tier string) attEntry {
		if len(got[tier]) != 1 {
			t.Fatalf("%s: %+v", tier, got[tier])
		}
		return got[tier][0]
	}
	// A critical package keeps its ecosystem's case, its age and that its
	// device is off.
	if e := one("now"); e.Title != "npm x 1.0.0 in the JavaScript project site (GHSA-1, critical): fixed in 1.0.1" || e.Command != "lmice deps -d beta" || e.Age != "open 2 days · device off since 2026-11-15" {
		t.Errorf("now: %+v", e)
	}
	if e := one("todo"); e.Title != "Protect the personal vault" || len(e.Devices) != 0 {
		t.Errorf("todo: %+v", e)
	}
	// A group on one device: its title without the device (shown beside
	// it), its members found by id.
	if e := one("look"); e.Key != "group:hygiene:alpha" || e.Title != "2 git checkouts need a commit, push or pull: one, two" || e.N != 2 || !e.Group || e.Command != "lmice guard scan -d alpha" || e.Page != "repos" || e.Age != "open 3 days" {
		t.Errorf("look: %+v", e)
	}
	// A fleet entry keeps its title and its devices.
	if e := one("later"); e.Title != "2 devices run an older Tailscale: alpha, beta" || e.N != 2 || len(e.Devices) != 2 {
		t.Errorf("later: %+v", e)
	}
}

// An older lmice without groups: each item is an entry of its own.
func TestAttentionWithoutGroupsShowsEachItem(t *testing.T) {
	got := runAttentionTiers(t, map[string]any{"items": []map[string]any{
		{"id": "eol:alpha/node 18:end-of-life", "severity": "warn", "subject": "alpha/node 18", "title": "alpha: node 18 is past its end of life", "fix": "update it"},
		{"id": "eol:beta/go 1.22:end-of-life", "severity": "warn", "subject": "beta/go 1.22", "title": "beta: go 1.22 is past its end of life", "fix": "update it"},
	}})
	if len(got["look"]) != 2 || got["look"][0].Title != "Node 18 is past its end of life" || got["look"][1].Devices[0] != "beta" {
		t.Errorf("look: %+v", got["look"])
	}
}
