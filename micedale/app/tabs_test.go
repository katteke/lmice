package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseComponentTabs(t *testing.T) {
	tomlDoc := `
schema_version = "linuxmice.component.v1"
id = "acme.console"
display_name = "Acme Console"

[bridge]
command = "acme"
module = "workspace"

[[bridge.tool]]
name = "acme"
update = '''
multi-line
[bridge.app_tab]
id = "ignored-inside-multiline"
'''

[bridge.app_tab]
id = "console"
title = "Console"
default_url = "http://127.0.0.1:7900/"
health_path = "/healthz"
env_url = "ACME_CONSOLE_URL"
config_file = "acme/app.json"
config_key = "url"
`
	specs := parseComponentTabs(tomlDoc)
	if len(specs) != 1 {
		t.Fatalf("got %d specs, want 1: %+v", len(specs), specs)
	}
	s := specs[0]
	if s.ComponentID != "acme.console" || s.Module != "workspace" || s.ID != "console" || s.Title != "Console" ||
		s.DefaultURL != "http://127.0.0.1:7900/" || s.HealthPath != "/healthz" || s.EnvURL != "ACME_CONSOLE_URL" ||
		s.ConfigFile != "acme/app.json" || s.ConfigKey != "url" {
		t.Fatalf("unexpected spec: %+v", s)
	}
}

func TestDiscoverTabsFromComponents(t *testing.T) {
	dir := t.TempDir()
	compDir := filepath.Join(dir, "components")
	cfgHome := filepath.Join(dir, "config")
	if err := os.MkdirAll(compDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(cfgHome, "alpha"), 0o755); err != nil {
		t.Fatal(err)
	}

	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Alpha resolves from its component config_file.
	write(filepath.Join(cfgHome, "alpha", "app.json"), `{"url":"https://alpha.example:8443/"}`)
	write(filepath.Join(compDir, "alpha.toml"), `
id = "example.alpha"
display_name = "Alpha"
[bridge]
[bridge.app_tab]
id = "alpha"
title = "Alpha UI"
default_url = "http://127.0.0.1:7101/"
health_path = "/health"
config_file = "alpha/app.json"
`)

	// Beta resolves from local health probe.
	write(filepath.Join(compDir, "beta.toml"), `
id = "example.beta"
display_name = "Beta"
[bridge]
[bridge.app_tab]
id = "beta"
default_url = "http://127.0.0.1:7102/"
health_path = "/api/health"
`)

	// Gamma has an unreachable local server and no config: must be omitted.
	write(filepath.Join(compDir, "gamma.toml"), `
id = "example.gamma"
display_name = "Gamma"
[bridge]
[bridge.app_tab]
id = "gamma"
default_url = "http://127.0.0.1:7103/"
health_path = "/api/health"
`)

	// Delta is in a module switched off in modules.toml: must be omitted.
	write(filepath.Join(compDir, "delta.toml"), `
id = "example.delta"
display_name = "Delta"
[bridge]
module = "disabledmod"
[bridge.app_tab]
id = "delta"
env_url = "DELTA_APP_URL"
`)

	// Traversal attempts in config_file must be refused.
	write(filepath.Join(dir, "secret.json"), `{"url":"https://evil.example/"}`)
	write(filepath.Join(compDir, "traversal.toml"), `
id = "example.traversal"
display_name = "Traversal"
[bridge]
[bridge.app_tab]
id = "traversal"
config_file = "../secret.json"
`)

	modulesPath := filepath.Join(dir, "modules.toml")
	write(modulesPath, "off = [\"disabledmod\"]\n")

	tabs := DiscoverTabs(context.Background(), "http://127.0.0.1:7347/fleet", AppConfig{}, TabDiscoverOptions{
		ComponentDirs: []string{compDir},
		ModulesPath:   modulesPath,
		ConfigHome:    cfgHome,
		GOOS:          "linux",
		Getenv: func(k string) string {
			if k == "DELTA_APP_URL" {
				return "https://delta.example/"
			}
			return ""
		},
		HealthChecker: func(_ context.Context, probeURL string) bool {
			return probeURL == "http://127.0.0.1:7102/api/health"
		},
	})

	if len(tabs) != 3 {
		t.Fatalf("got %d tabs, want 3: %+v", len(tabs), tabs)
	}
	if tabs[0].ID != "linuxmice" || tabs[0].URL != "http://127.0.0.1:7347/fleet" {
		t.Fatalf("tab[0] = %+v", tabs[0])
	}
	if tabs[1].ID != "alpha" || tabs[1].Title != "Alpha UI" || tabs[1].URL != "https://alpha.example:8443/" || tabs[1].Source != "component-config" {
		t.Fatalf("tab[1] = %+v", tabs[1])
	}
	if tabs[2].ID != "beta" || tabs[2].Title != "Beta" || tabs[2].URL != "http://127.0.0.1:7102/" || tabs[2].Source != "local" {
		t.Fatalf("tab[2] = %+v", tabs[2])
	}

	// Disabling a tab via app.json suppresses it even when reachable.
	disabled := false
	tabs2 := DiscoverTabs(context.Background(), "http://127.0.0.1:7347/fleet", AppConfig{
		Tabs: map[string]TabOverride{
			"alpha": {Enabled: &disabled},
			"gamma": {URL: "https://gamma.example/", Title: "Custom Gamma"},
		},
	}, TabDiscoverOptions{
		ComponentDirs: []string{compDir},
		ModulesPath:   modulesPath,
		ConfigHome:    cfgHome,
		GOOS:          "linux",
		HealthChecker: func(context.Context, string) bool { return false },
	})
	if len(tabs2) != 2 || tabs2[1].ID != "gamma" || tabs2[1].Title != "Custom Gamma" || tabs2[1].Source != "config" {
		t.Fatalf("overrides tabs = %+v", tabs2)
	}
}

func TestTabBarScript(t *testing.T) {
	if js := TabBarScript([]AppTab{{ID: "linuxmice", Title: "LinuxMice", URL: "http://127.0.0.1:7347/fleet"}}); js != "" {
		t.Fatalf("expected empty script for single tab, got %d bytes", len(js))
	}
	js := TabBarScript([]AppTab{
		{ID: "linuxmice", Title: "LinuxMice", URL: "http://127.0.0.1:7347/fleet"},
		{ID: "tool", Title: "Tool <script>", URL: "https://tool.example:8080/"},
	})
	if js == "" {
		t.Fatal("expected non-empty script for 2 tabs")
	}
	if strings.Contains(js, "<script>") {
		t.Fatalf("script did not escape HTML angle brackets in JSON payload")
	}
	if !strings.Contains(js, "lmice-app-tabbar") || !strings.Contains(js, "textContent") {
		t.Fatalf("script missing expected DOM guard or safe textContent")
	}
	if !strings.Contains(js, "--lmice-tabbar-h") || !strings.Contains(js, "lmice-app-setup") {
		t.Fatalf("script missing --lmice-tabbar-h offset or setup-page suppression")
	}
}
