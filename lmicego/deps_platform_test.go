package main

import (
	"strings"
	"testing"
	"time"
)

// An advisory about Windows alone (cross-spawn's batch-file injection) is
// information on Linux and macOS and keeps its rating on a Windows PC; a
// package with one more advisory of its own keeps that one's rating.
func TestDepsWindowsOnlyAdvisory(t *testing.T) {
	upTo := func(fixed string) []osvRange {
		return []osvRange{{Type: "SEMVER", Events: []map[string]string{{"introduced": "0"}, {"fixed": fixed}}}}
	}
	advisories := map[string]map[string][]advisory{"npm": {
		"spawner": {{ID: "GHSA-win", Severity: "CRITICAL", Summary: "spawner: Command injection on Windows when spawning batch files", Ranges: upTo("7.1.0")}},
		"mixed": {
			{ID: "GHSA-mw", Severity: "CRITICAL", Summary: "mixed: path traversal on Windows", Ranges: upTo("2.0.0")},
			{ID: "GHSA-mx", Severity: "MODERATE", Summary: "mixed: denial of service", Ranges: upTo("2.0.0")},
		},
	}}
	raw := strings.Join([]string{"user=alex", "source=npm|/home/alex/app/package-lock.json", "p=spawner|7.0.6", "p=mixed|1.0.0", "done=ok"}, "\n")
	judge := func(windows bool) map[string]DepsFinding {
		d := parseDeps("box", raw)
		d.windows = windows
		now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
		judgeDeps(&d, advisories, &depsSeen{Devices: map[string]string{}, Versions: map[string]string{}}, nil, now)
		out := map[string]DepsFinding{}
		for _, f := range d.Findings {
			if f.Rule == "vulnerability" {
				out[f.Package] = f
			}
		}
		return out
	}
	unix := judge(false)
	if f := unix["spawner"]; f.Severity != "info" || !strings.Contains(f.Detail, "Only on Windows") || f.Fixed != "7.1.0" {
		t.Errorf("on Linux or macOS: %+v", f)
	}
	if f := unix["mixed"]; f.Severity != "warn" || strings.Contains(f.Detail, "Only on Windows") {
		t.Errorf("a package with an advisory for every system keeps that one's rating: %+v", f)
	}
	win := judge(true)
	if f := win["spawner"]; f.Severity != "critical" || strings.Contains(f.Detail, "Only on Windows") {
		t.Errorf("on Windows: %+v", f)
	}
	if f := win["mixed"]; f.Severity != "critical" {
		t.Errorf("on Windows: %+v", f)
	}
	for summary, want := range map[string]bool{
		"Command injection on Windows when spawning batch files": true,
		"Windows-only path handling flaw":                        true,
		"Path traversal on Windows and Linux":                    false,
		"Prototype pollution in merge":                           false,
		"Windows installer bundles an old OpenSSL":               false,
	} {
		if got := windowsOnlySummary(summary); got != want {
			t.Errorf("%q: %v, want %v", summary, got, want)
		}
	}
}

// A project inside a copy kept when it was replaced (NAME.bak-DATE) is
// unused without a mark: its findings are listed, not raised.
func TestDepsKeptCopyIsUnused(t *testing.T) {
	for path, want := range map[string]string{
		"/home/alex/code/game.bak-2026-11-18/frontend/package-lock.json": "/home/alex/code/game.bak-2026-11-18",
		"/srv/app.pre-restore-20261101/package-lock.json":                "/srv/app.pre-restore-20261101",
		"/srv/app.bak-2026-11-18-1/package-lock.json":                    "/srv/app.bak-2026-11-18-1",
		"/home/alex/code/game/frontend/package-lock.json":                "",
		"/home/alex/code/bakery-2026-11-18/package-lock.json":            "",
		"/home/alex/code/package-lock.json.bak-2026-11-18":               "",
	} {
		m := keptCopy(path)
		got := ""
		if m != nil {
			got = m.Path
		}
		if got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
	raw := strings.Join([]string{"user=alex", "source=npm|/home/alex/code/game.bak-2026-11-18/frontend/package-lock.json", "p=spawner|7.0.6", "done=ok"}, "\n")
	d := parseDeps("box", raw)
	advisories := map[string]map[string][]advisory{"npm": {"spawner": {{ID: "GHSA-x", Severity: "CRITICAL", Summary: "spawner: prototype pollution", Ranges: []osvRange{{Type: "SEMVER", Events: []map[string]string{{"introduced": "0"}, {"fixed": "7.1.0"}}}}}}}}
	judgeDeps(&d, advisories, &depsSeen{Devices: map[string]string{}, Versions: map[string]string{}}, nil, time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC))
	if len(d.Findings) != 1 || d.Findings[0].Severity != "info" || !strings.Contains(d.Findings[0].Unused, "kept when it was replaced") {
		t.Errorf("%+v", d.Findings)
	}
}
