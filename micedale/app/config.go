package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"linuxmice/micedale/internal/gui"
)

const (
	defaultWidth    = 1280
	defaultHeight   = 860
	minWindowWidth  = 420
	minWindowHeight = 560
)

// TabOverride configures or disables one optional integration tab in app.json.
type TabOverride struct {
	URL     string `json:"url,omitempty"`
	Title   string `json:"title,omitempty"`
	Enabled *bool  `json:"enabled,omitempty"`
}

// AppConfig holds persisted desktop client settings in app.json.
type AppConfig struct {
	URL    string                 `json:"url,omitempty"`
	Width  int                    `json:"width,omitempty"`
	Height int                    `json:"height,omitempty"`
	Tabs   map[string]TabOverride `json:"tabs,omitempty"`
}

// TargetOptions describes inputs to lmice-app target resolution.
type TargetOptions struct {
	FlagURL       string
	EnvURL        string
	ConfigPath    string
	ListenAddr    string
	ForceSetup    bool
	NoLocalServer bool
	RunningGUI    func(ctx context.Context, listen string, client *http.Client) string
}

// TargetResult reports the resolved primary micedale target and discovered tabs.
type TargetResult struct {
	URL        string   `json:"url"`
	Source     string   `json:"source"`
	ConfigPath string   `json:"config_path"`
	LocalURL   string   `json:"local_url,omitempty"`
	Width      int      `json:"width"`
	Height     int      `json:"height"`
	NeedsSetup bool     `json:"needs_setup"`
	NeedsLocal bool     `json:"needs_local"`
	Tabs       []AppTab `json:"tabs,omitempty"`
}

// ValidateURL enforces an explicit http or https URL with a host and no userinfo.
func ValidateURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("URL is empty")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("unsupported URL scheme %q (must be http or https)", parsed.Scheme)
	}
	if parsed.Host == "" || parsed.Hostname() == "" {
		return "", errors.New("URL must include a hostname")
	}
	if parsed.User != nil {
		return "", errors.New("URL must not embed credentials")
	}
	parsed.Scheme = scheme
	if parsed.Path == "" {
		parsed.Path = "/"
	}
	return parsed.String(), nil
}

// ResolveConfigPath picks the app.json config path for the current platform.
func ResolveConfigPath(explicit, xdgConfigHome, homeDir, userConfigDir, goos string) string {
	if p := strings.TrimSpace(explicit); p != "" {
		return p
	}
	if goos == "windows" {
		if userConfigDir != "" {
			winPath := filepath.Join(userConfigDir, "linuxmice", "app.json")
			if _, err := os.Stat(winPath); err == nil {
				return winPath
			}
			if homeDir != "" {
				unixFallback := filepath.Join(homeDir, ".config", "linuxmice", "app.json")
				if _, err := os.Stat(unixFallback); err == nil {
					return unixFallback
				}
			}
			return winPath
		}
	}
	if xdgConfigHome != "" {
		return filepath.Join(xdgConfigHome, "linuxmice", "app.json")
	}
	if homeDir != "" {
		return filepath.Join(homeDir, ".config", "linuxmice", "app.json")
	}
	if userConfigDir != "" {
		return filepath.Join(userConfigDir, "linuxmice", "app.json")
	}
	return "app.json"
}

// LoadAppConfig reads app.json if present. Missing files return (AppConfig{}, false, nil).
func LoadAppConfig(path string) (AppConfig, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return AppConfig{}, false, nil
		}
		return AppConfig{}, false, err
	}
	var cfg AppConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return AppConfig{}, false, fmt.Errorf("parse %s: %w", path, err)
	}
	if strings.TrimSpace(cfg.URL) != "" {
		clean, err := ValidateURL(cfg.URL)
		if err != nil {
			return AppConfig{}, false, fmt.Errorf("config %s: %w", path, err)
		}
		cfg.URL = clean
	}
	for id, tab := range cfg.Tabs {
		if strings.TrimSpace(tab.URL) == "" {
			continue
		}
		clean, err := ValidateURL(tab.URL)
		if err != nil {
			return AppConfig{}, false, fmt.Errorf("config %s tab %q: %w", path, id, err)
		}
		tab.URL = clean
		cfg.Tabs[id] = tab
	}
	return cfg, true, nil
}

// SaveAppConfig validates and writes app.json atomically with 0600 permissions.
// An empty URL is allowed and selects local micedale mode.
func SaveAppConfig(path string, cfg AppConfig) error {
	if strings.TrimSpace(cfg.URL) != "" {
		clean, err := ValidateURL(cfg.URL)
		if err != nil {
			return err
		}
		cfg.URL = clean
	} else {
		cfg.URL = ""
	}
	for id, tab := range cfg.Tabs {
		if strings.TrimSpace(tab.URL) == "" {
			continue
		}
		clean, err := ValidateURL(tab.URL)
		if err != nil {
			return fmt.Errorf("tab %q: %w", id, err)
		}
		tab.URL = clean
		cfg.Tabs[id] = tab
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".app-*.json.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ResolveTarget selects the primary micedale URL by priority:
// flag > env > app.json > running local micedale > embedded local micedale (or setup).
func ResolveTarget(ctx context.Context, opts TargetOptions) (TargetResult, AppConfig, error) {
	res := TargetResult{
		ConfigPath: opts.ConfigPath,
		Width:      defaultWidth,
		Height:     defaultHeight,
	}
	if addr, ok := gui.LoopbackAddress(opts.ListenAddr); ok {
		res.LocalURL = "http://" + addr + "/fleet"
	}

	var saved AppConfig
	if opts.ConfigPath != "" {
		cfg, found, err := LoadAppConfig(opts.ConfigPath)
		if err != nil {
			// Allow --setup or --url to rescue a corrupt app.json instead of
			// locking the user out of recovery.
			if !opts.ForceSetup && strings.TrimSpace(opts.FlagURL) == "" {
				return res, AppConfig{}, err
			}
		} else if found {
			saved = cfg
			if cfg.Width >= minWindowWidth {
				res.Width = cfg.Width
			}
			if cfg.Height >= minWindowHeight {
				res.Height = cfg.Height
			}
		}
	}

	if opts.ForceSetup {
		res.URL = saved.URL
		res.Source = "setup"
		res.NeedsSetup = true
		return res, saved, nil
	}

	if strings.TrimSpace(opts.FlagURL) != "" {
		clean, err := ValidateURL(opts.FlagURL)
		if err != nil {
			return res, saved, fmt.Errorf("--url: %w", err)
		}
		res.URL = clean
		res.Source = "flag"
		return res, saved, nil
	}

	if strings.TrimSpace(opts.EnvURL) != "" {
		clean, err := ValidateURL(opts.EnvURL)
		if err != nil {
			return res, saved, fmt.Errorf("LMICE_APP_URL: %w", err)
		}
		res.URL = clean
		res.Source = "env"
		return res, saved, nil
	}

	if saved.URL != "" {
		res.URL = saved.URL
		res.Source = "config"
		return res, saved, nil
	}

	probe := opts.RunningGUI
	if probe == nil {
		probe = gui.RunningGUI
	}
	if base := probe(ctx, opts.ListenAddr, nil); base != "" {
		res.URL = base + "/fleet"
		res.Source = "local"
		return res, saved, nil
	}

	if opts.NoLocalServer {
		res.Source = "setup"
		res.NeedsSetup = true
		return res, saved, nil
	}

	res.Source = "embedded"
	res.NeedsLocal = true
	return res, saved, nil
}
