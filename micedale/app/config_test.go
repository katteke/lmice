package main

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestValidateURL(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"https://box.example:7347", "https://box.example:7347/"},
		{"http://127.0.0.1:7347/fleet", "http://127.0.0.1:7347/fleet"},
		{"  HTTPS://Box.Example/gui  ", "https://Box.Example/gui"},
	}
	for _, tc := range valid {
		got, err := ValidateURL(tc.in)
		if err != nil {
			t.Fatalf("ValidateURL(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ValidateURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"   ",
		"javascript:alert(1)",
		"file:///etc/passwd",
		"ftp://box.example/",
		"https://",
		"https://user:pass@box.example:7347/",
		"://missing-scheme",
	}
	for _, raw := range invalid {
		if got, err := ValidateURL(raw); err == nil {
			t.Fatalf("ValidateURL(%q) = %q, want error", raw, got)
		}
	}
}

func TestResolveConfigPath(t *testing.T) {
	if got := ResolveConfigPath("/custom/app.json", "/xdg", "/home/u", "/cfg", "linux"); got != "/custom/app.json" {
		t.Fatalf("explicit path = %q", got)
	}
	if got := ResolveConfigPath("", "/xdg", "/home/u", "/cfg", "linux"); got != filepath.Join("/xdg", "linuxmice", "app.json") {
		t.Fatalf("xdg path = %q", got)
	}
	if got := ResolveConfigPath("", "", "/home/u", "/cfg", "darwin"); got != filepath.Join("/home/u", ".config", "linuxmice", "app.json") {
		t.Fatalf("darwin path = %q", got)
	}
	winDir := t.TempDir()
	if got := ResolveConfigPath("", "", "/home/u", winDir, "windows"); got != filepath.Join(winDir, "linuxmice", "app.json") {
		t.Fatalf("windows path = %q", got)
	}
}

func TestSaveAndLoadAppConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "linuxmice", "app.json")
	disabled := false
	in := AppConfig{
		URL:    "https://box.example:7347",
		Width:  1440,
		Height: 900,
		Tabs: map[string]TabOverride{
			"demo": {URL: "https://demo.example:8080", Title: "Demo", Enabled: &disabled},
		},
	}
	if err := SaveAppConfig(path, in); err != nil {
		t.Fatalf("SaveAppConfig: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 0600", info.Mode().Perm())
	}
	got, found, err := LoadAppConfig(path)
	if err != nil || !found {
		t.Fatalf("LoadAppConfig: found=%v err=%v", found, err)
	}
	if got.URL != "https://box.example:7347/" || got.Width != 1440 || got.Height != 900 {
		t.Fatalf("got = %+v", got)
	}
	if got.Tabs["demo"].URL != "https://demo.example:8080/" || got.Tabs["demo"].Enabled == nil || *got.Tabs["demo"].Enabled {
		t.Fatalf("tabs = %+v", got.Tabs)
	}

	// Clearing URL preserves width, height, and tab overrides for local mode.
	got.URL = ""
	if err := SaveAppConfig(path, got); err != nil {
		t.Fatalf("SaveAppConfig clear URL: %v", err)
	}
	cleared, _, err := LoadAppConfig(path)
	if err != nil || cleared.URL != "" || cleared.Width != 1440 {
		t.Fatalf("cleared = %+v err=%v", cleared, err)
	}
}

func TestResolveTargetPriority(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "app.json")
	if err := SaveAppConfig(cfgPath, AppConfig{URL: "https://saved.example:7347/", Width: 1400, Height: 920}); err != nil {
		t.Fatal(err)
	}

	// Flag beats env, config, and local.
	res, _, err := ResolveTarget(context.Background(), TargetOptions{
		FlagURL:    "https://flag.example:7347",
		EnvURL:     "https://env.example:7347",
		ConfigPath: cfgPath,
		ListenAddr: "127.0.0.1:7347",
		RunningGUI: func(context.Context, string, *http.Client) string { return "http://127.0.0.1:7347" },
	})
	if err != nil || res.Source != "flag" || res.URL != "https://flag.example:7347/" || res.Width != 1400 {
		t.Fatalf("flag priority = %+v err=%v", res, err)
	}

	// Env beats config.
	res, _, err = ResolveTarget(context.Background(), TargetOptions{
		EnvURL:     "https://env.example:7347",
		ConfigPath: cfgPath,
		ListenAddr: "127.0.0.1:7347",
	})
	if err != nil || res.Source != "env" || res.URL != "https://env.example:7347/" {
		t.Fatalf("env priority = %+v err=%v", res, err)
	}

	// Config beats local probe.
	res, _, err = ResolveTarget(context.Background(), TargetOptions{
		ConfigPath: cfgPath,
		ListenAddr: "127.0.0.1:7347",
		RunningGUI: func(context.Context, string, *http.Client) string { return "http://127.0.0.1:7347" },
	})
	if err != nil || res.Source != "config" || res.URL != "https://saved.example:7347/" {
		t.Fatalf("config priority = %+v err=%v", res, err)
	}

	// Without saved URL, running local micedale wins.
	emptyCfg := filepath.Join(dir, "missing.json")
	res, _, err = ResolveTarget(context.Background(), TargetOptions{
		ConfigPath: emptyCfg,
		ListenAddr: "127.0.0.1:7347",
		RunningGUI: func(context.Context, string, *http.Client) string { return "http://127.0.0.1:7347" },
	})
	if err != nil || res.Source != "local" || res.URL != "http://127.0.0.1:7347/fleet" || res.NeedsLocal {
		t.Fatalf("local priority = %+v err=%v", res, err)
	}

	// Without running local micedale, falls back to embedded local server.
	res, _, err = ResolveTarget(context.Background(), TargetOptions{
		ConfigPath: emptyCfg,
		ListenAddr: "127.0.0.1:7347",
		RunningGUI: func(context.Context, string, *http.Client) string { return "" },
	})
	if err != nil || res.Source != "embedded" || !res.NeedsLocal || res.NeedsSetup {
		t.Fatalf("embedded fallback = %+v err=%v", res, err)
	}

	// With --no-local-server and nothing running, opens setup page.
	res, _, err = ResolveTarget(context.Background(), TargetOptions{
		ConfigPath:    emptyCfg,
		ListenAddr:    "127.0.0.1:7347",
		NoLocalServer: true,
		RunningGUI:    func(context.Context, string, *http.Client) string { return "" },
	})
	if err != nil || res.Source != "setup" || !res.NeedsSetup || res.NeedsLocal {
		t.Fatalf("no-local setup = %+v err=%v", res, err)
	}

	// Invalid flag URL is refused.
	if _, _, err := ResolveTarget(context.Background(), TargetOptions{FlagURL: "javascript:alert(1)"}); err == nil {
		t.Fatalf("expected error for invalid --url")
	}

	// Corrupt app.json still allows --setup and --url recovery.
	corruptCfg := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corruptCfg, []byte("{not valid json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ResolveTarget(context.Background(), TargetOptions{ConfigPath: corruptCfg}); err == nil {
		t.Fatalf("expected error for corrupt app.json without --setup/--url")
	}
	res, _, err = ResolveTarget(context.Background(), TargetOptions{ConfigPath: corruptCfg, ForceSetup: true})
	if err != nil || !res.NeedsSetup || res.Source != "setup" {
		t.Fatalf("corrupt --setup = %+v err=%v", res, err)
	}
	res, _, err = ResolveTarget(context.Background(), TargetOptions{ConfigPath: corruptCfg, FlagURL: "https://rescue.example:7347"})
	if err != nil || res.Source != "flag" || res.URL != "https://rescue.example:7347/" {
		t.Fatalf("corrupt --url = %+v err=%v", res, err)
	}
}
