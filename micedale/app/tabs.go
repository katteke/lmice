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
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	primaryTabID    = "linuxmice"
	primaryTabTitle = "LinuxMice"
	tabProbeTimeout = 400 * time.Millisecond
)

// AppTab is one top-level tab shown in lmice-app.
type AppTab struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	URL       string `json:"url"`
	Source    string `json:"source"`
	Component string `json:"component,omitempty"`
	Module    string `json:"module,omitempty"`
}

// ComponentTabSpec is an optional integration tab declared under
// [bridge.app_tab] (or [[bridge.app_tab]]) in a components/*.toml file.
type ComponentTabSpec struct {
	ComponentID string
	Module      string
	ID          string
	Title       string
	DefaultURL  string
	HealthPath  string
	EnvURL      string
	ConfigFile  string
	ConfigKey   string
}

// TabDiscoverOptions supplies filesystem, environment, and HTTP seams for tests.
type TabDiscoverOptions struct {
	ComponentDirs []string
	ModulesPath   string
	ConfigHome    string
	HomeDir       string
	UserConfigDir string
	GOOS          string
	Getenv        func(string) string
	HealthChecker func(ctx context.Context, probeURL string) bool
}

// DefaultComponentDirs returns the directories searched for components/*.toml
// in precedence order (earlier files win on matching filename).
func DefaultComponentDirs(explicitDir, envDir, homeDir, exePath string) []string {
	if d := strings.TrimSpace(explicitDir); d != "" {
		return []string{d}
	}
	if d := strings.TrimSpace(envDir); d != "" {
		return []string{d}
	}
	var dirs []string
	add := func(p string) {
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		for _, existing := range dirs {
			if existing == clean {
				return
			}
		}
		dirs = append(dirs, clean)
	}
	if homeDir != "" {
		add(filepath.Join(homeDir, ".config", "linuxmice", "components"))
	}
	if exePath != "" {
		exeDir := filepath.Dir(exePath)
		add(filepath.Join(exeDir, "..", "share", "linuxmice", "components"))
		add(filepath.Join(exeDir, "..", "Resources", "components"))
	}
	if homeDir != "" {
		add(filepath.Join(homeDir, ".local", "share", "linuxmice", "components"))
	}
	add("/usr/share/linuxmice/components")
	return dirs
}

// DiscoverTabs builds the ordered list of tabs: LinuxMice first, followed by
// every enabled, reachable or configured optional integration tab declared in
// components/*.toml.
func DiscoverTabs(ctx context.Context, primaryURL string, cfg AppConfig, opts TabDiscoverOptions) []AppTab {
	tabs := []AppTab{{
		ID:     primaryTabID,
		Title:  primaryTabTitle,
		URL:    primaryURL,
		Source: "primary",
	}}

	specs := loadComponentTabSpecs(opts.ComponentDirs)
	if len(specs) == 0 {
		return tabs
	}
	mods := readModulesState(opts.ModulesPath)
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	checker := opts.HealthChecker
	if checker == nil {
		checker = defaultTabHealthCheck
	}
	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}

	type resolved struct {
		tab AppTab
		ok  bool
	}
	results := make([]resolved, len(specs))
	var wg sync.WaitGroup
	for i, spec := range specs {
		if spec.ID == "" || spec.ID == primaryTabID {
			continue
		}
		override := cfg.Tabs[spec.ID]
		if override.Enabled != nil && !*override.Enabled {
			continue
		}
		if !mods.enabled(spec.Module) {
			continue
		}

		title := spec.Title
		if t := strings.TrimSpace(override.Title); t != "" {
			title = t
		}
		if title == "" {
			title = spec.ID
		}

		if u := strings.TrimSpace(override.URL); u != "" {
			if clean, err := ValidateURL(u); err == nil {
				results[i] = resolved{ok: true, tab: AppTab{
					ID:        spec.ID,
					Title:     title,
					URL:       clean,
					Source:    "config",
					Component: spec.ComponentID,
					Module:    spec.Module,
				}}
			}
			continue
		}

		if spec.EnvURL != "" {
			if raw := strings.TrimSpace(getenv(spec.EnvURL)); raw != "" {
				if clean, err := ValidateURL(raw); err == nil {
					results[i] = resolved{ok: true, tab: AppTab{
						ID:        spec.ID,
						Title:     title,
						URL:       clean,
						Source:    "env",
						Component: spec.ComponentID,
						Module:    spec.Module,
					}}
					continue
				}
			}
		}

		if spec.ConfigFile != "" {
			if raw, ok := readComponentConfigURL(spec.ConfigFile, spec.ConfigKey, opts.ConfigHome, opts.HomeDir, opts.UserConfigDir, goos); ok {
				if clean, err := ValidateURL(raw); err == nil {
					results[i] = resolved{ok: true, tab: AppTab{
						ID:        spec.ID,
						Title:     title,
						URL:       clean,
						Source:    "component-config",
						Component: spec.ComponentID,
						Module:    spec.Module,
					}}
					continue
				}
			}
		}

		if spec.DefaultURL == "" {
			continue
		}
		cleanDefault, err := ValidateURL(spec.DefaultURL)
		if err != nil {
			continue
		}
		probeURL := joinProbeURL(cleanDefault, spec.HealthPath)
		wg.Add(1)
		go func(idx int, s ComponentTabSpec, tabTitle, targetURL, probe string) {
			defer wg.Done()
			if checker(ctx, probe) {
				results[idx] = resolved{ok: true, tab: AppTab{
					ID:        s.ID,
					Title:     tabTitle,
					URL:       targetURL,
					Source:    "local",
					Component: s.ComponentID,
					Module:    s.Module,
				}}
			}
		}(i, spec, title, cleanDefault, probeURL)
	}
	wg.Wait()

	for _, r := range results {
		if r.ok {
			tabs = append(tabs, r.tab)
		}
	}
	return tabs
}

// FindTab returns the tab matching id (case-insensitive) and its index.
func FindTab(tabs []AppTab, id string) (AppTab, int, bool) {
	want := strings.ToLower(strings.TrimSpace(id))
	for i, tab := range tabs {
		if strings.ToLower(tab.ID) == want {
			return tab, i, true
		}
	}
	return AppTab{}, -1, false
}

func joinProbeURL(baseURL, healthPath string) string {
	u, err := url.Parse(baseURL)
	if err != nil {
		return baseURL
	}
	hp := strings.TrimSpace(healthPath)
	if hp != "" {
		if !strings.HasPrefix(hp, "/") {
			hp = "/" + hp
		}
		u.Path = strings.TrimRight(u.Path, "/") + hp
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func defaultTabHealthCheck(ctx context.Context, probeURL string) bool {
	reqCtx, cancel := context.WithTimeout(ctx, tabProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, probeURL, nil)
	if err != nil {
		return false
	}
	client := &http.Client{Timeout: tabProbeTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 400
}

// readComponentConfigURL reads a string key (default "url") from a relative
// JSON file under the platform config directory. Path traversal is refused.
func readComponentConfigURL(relFile, key, xdgConfigHome, homeDir, userConfigDir, goos string) (string, bool) {
	rel := strings.TrimSpace(relFile)
	if rel == "" || filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, `\`) {
		return "", false
	}
	cleanRel := filepath.Clean(filepath.FromSlash(rel))
	if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
		return "", false
	}
	if strings.TrimSpace(key) == "" {
		key = "url"
	}

	var candidates []string
	if goos == "windows" {
		if userConfigDir != "" {
			candidates = append(candidates, filepath.Join(userConfigDir, cleanRel))
		}
		if homeDir != "" {
			candidates = append(candidates, filepath.Join(homeDir, ".config", cleanRel))
		}
	} else {
		if xdgConfigHome != "" {
			candidates = append(candidates, filepath.Join(xdgConfigHome, cleanRel))
		} else if homeDir != "" {
			candidates = append(candidates, filepath.Join(homeDir, ".config", cleanRel))
		}
		if userConfigDir != "" {
			p := filepath.Join(userConfigDir, cleanRel)
			if len(candidates) == 0 || candidates[len(candidates)-1] != p {
				candidates = append(candidates, p)
			}
		}
	}

	for _, path := range candidates {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var raw map[string]any
		if err := json.Unmarshal(data, &raw); err != nil {
			continue
		}
		if v, ok := raw[key].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

func loadComponentTabSpecs(dirs []string) []ComponentTabSpec {
	seenFiles := map[string]bool{}
	var specs []ComponentTabSpec
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".toml") || seenFiles[name] {
				continue
			}
			seenFiles[name] = true
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				continue
			}
			specs = append(specs, parseComponentTabs(string(raw))...)
		}
	}
	sort.Slice(specs, func(i, j int) bool {
		if specs[i].ID != specs[j].ID {
			return specs[i].ID < specs[j].ID
		}
		return specs[i].ComponentID < specs[j].ComponentID
	})
	// Deduplicate by tab ID, keeping the first match.
	out := specs[:0]
	seenID := map[string]bool{}
	for _, s := range specs {
		if s.ID == "" || seenID[s.ID] {
			continue
		}
		seenID[s.ID] = true
		out = append(out, s)
	}
	return out
}

// parseComponentTabs reads top-level id/display_name, [bridge] module, and
// [bridge.app_tab] / [[bridge.app_tab]] declarations from a component TOML file.
func parseComponentTabs(text string) []ComponentTabSpec {
	var (
		compID      string
		displayName string
		module      = "integrations"
		section     = ""
		tabs        []ComponentTabSpec
		cur         *ComponentTabSpec
		inTriple    string
	)

	finish := func() {
		if cur == nil {
			return
		}
		if cur.ID == "" && compID != "" {
			if dot := strings.LastIndex(compID, "."); dot >= 0 && dot+1 < len(compID) {
				cur.ID = compID[dot+1:]
			} else {
				cur.ID = compID
			}
		}
		if cur.Title == "" {
			cur.Title = displayName
		}
		if cur.ConfigKey == "" {
			cur.ConfigKey = "url"
		}
		tabs = append(tabs, *cur)
		cur = nil
	}

	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if inTriple != "" {
			if strings.Contains(line, inTriple) {
				inTriple = ""
			}
			continue
		}
		line = stripTOMLComment(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]]") {
			finish()
			section = strings.TrimSpace(line[2 : len(line)-2])
			if section == "bridge.app_tab" {
				cur = &ComponentTabSpec{}
			}
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			finish()
			section = strings.TrimSpace(line[1 : len(line)-1])
			if section == "bridge.app_tab" {
				cur = &ComponentTabSpec{}
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if strings.HasPrefix(v, "'''") && !strings.HasSuffix(v[3:], "'''") {
			inTriple = "'''"
			continue
		}
		if strings.HasPrefix(v, `"""`) && !strings.HasSuffix(v[3:], `"""`) {
			inTriple = `"""`
			continue
		}
		str, isStr := unquoteTOMLString(v)
		if !isStr {
			continue
		}
		switch section {
		case "":
			switch k {
			case "id":
				compID = str
			case "display_name":
				displayName = str
			}
		case "bridge":
			if k == "module" && str != "" {
				module = str
			}
		case "bridge.app_tab":
			if cur == nil {
				continue
			}
			switch k {
			case "id":
				cur.ID = strings.TrimSpace(str)
			case "title":
				cur.Title = strings.TrimSpace(str)
			case "default_url":
				cur.DefaultURL = strings.TrimSpace(str)
			case "health_path":
				cur.HealthPath = strings.TrimSpace(str)
			case "env_url":
				cur.EnvURL = strings.TrimSpace(str)
			case "config_file":
				cur.ConfigFile = strings.TrimSpace(str)
			case "config_key":
				cur.ConfigKey = strings.TrimSpace(str)
			}
		}
	}
	finish()

	for i := range tabs {
		tabs[i].ComponentID = compID
		tabs[i].Module = module
		if tabs[i].Title == "" {
			tabs[i].Title = displayName
		}
	}
	return tabs
}

func stripTOMLComment(line string) string {
	var inSingle, inDouble, escaped bool
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '#':
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

func unquoteTOMLString(v string) (string, bool) {
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		s, err := strconv.Unquote(v)
		if err != nil {
			return "", false
		}
		return s, true
	}
	if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
		return v[1 : len(v)-1], true
	}
	return "", false
}

type modulesState struct {
	startOff bool
	off      map[string]bool
	on       map[string]bool
}

func (m modulesState) enabled(module string) bool {
	if module == "" {
		module = "integrations"
	}
	if m.off[module] {
		return false
	}
	if m.on[module] {
		return true
	}
	return !m.startOff
}

// readModulesState reads ~/.config/linuxmice/modules.toml matching lmice's
// module rules: missing file defaults to enabled; explicit off wins.
func readModulesState(path string) modulesState {
	st := modulesState{
		off: map[string]bool{},
		on:  map[string]bool{},
	}
	if strings.TrimSpace(path) == "" {
		return st
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return st
		}
		return st
	}
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := stripTOMLComment(strings.TrimSpace(rawLine))
		if line == "" || strings.HasPrefix(line, "[") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "default":
			if s, ok := unquoteTOMLString(v); ok && strings.EqualFold(strings.TrimSpace(s), "off") {
				st.startOff = true
			}
		case "off":
			for _, item := range parseTOMLStringList(v) {
				st.off[item] = true
			}
		case "on":
			for _, item := range parseTOMLStringList(v) {
				st.on[item] = true
			}
		}
	}
	return st
}

func parseTOMLStringList(v string) []string {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, "[") || !strings.HasSuffix(v, "]") {
		return nil
	}
	inner := strings.TrimSpace(v[1 : len(v)-1])
	if inner == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(inner, ",") {
		if s, ok := unquoteTOMLString(strings.TrimSpace(part)); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

// TabBarScript returns a self-contained Shadow-DOM tab strip script injected on
// every page navigation when at least two tabs are active. Navigation uses
// plain browser links with zero privileged IPC back to Go.
func TabBarScript(tabs []AppTab) string {
	if len(tabs) <= 1 {
		return ""
	}
	type jsTab struct {
		ID    string `json:"id"`
		Title string `json:"title"`
		URL   string `json:"url"`
	}
	payload := make([]jsTab, len(tabs))
	for i, t := range tabs {
		payload[i] = jsTab{ID: t.ID, Title: t.Title, URL: t.URL}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return ""
	}
	return fmt.Sprintf(`(function(){
  try {
    var tabs = %s;
    if (!Array.isArray(tabs) || tabs.length < 2) return;
    if (document.querySelector('meta[name="lmice-app-setup"]') || window.location.pathname === '/setup') return;
    if (document.getElementById('lmice-app-tabbar')) return;
    var host = document.createElement('div');
    host.id = 'lmice-app-tabbar';
    host.style.cssText = 'position:fixed;top:0;left:0;right:0;height:34px;z-index:2147483647;display:block;';
    var shadow = host.attachShadow ? host.attachShadow({mode:'open'}) : host;
    var style = document.createElement('style');
    style.textContent = ':host{all:initial;display:block;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;}' +
      '.bar{box-sizing:border-box;height:34px;display:flex;align-items:center;gap:4px;padding:0 10px;background:#11141a;border-bottom:1px solid #262c38;overflow-x:auto;}' +
      'a.tab{display:inline-flex;align-items:center;gap:6px;height:24px;padding:0 10px;border-radius:6px;color:#9aa4b5;text-decoration:none;font-size:12px;font-weight:500;white-space:nowrap;border:1px solid transparent;}' +
      'a.tab:hover{background:#1c212c;color:#e6ebf5;}' +
      'a.tab.active{background:#222836;color:#ffffff;border-color:#3b465c;}' +
      '.key{font-size:10px;opacity:0.65;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;}';
    var bar = document.createElement('nav');
    bar.className = 'bar';
    bar.setAttribute('aria-label', 'LinuxMice tabs');
    var here = window.location.href;
    var hereOrigin = window.location.origin;
    var bestIdx = -1, bestLen = -1;
    for (var i = 0; i < tabs.length; i++) {
      try {
        var u = new URL(tabs[i].url);
        if (u.origin === hereOrigin && here.indexOf(u.origin) === 0) {
          var pref = u.origin + (u.pathname || '/');
          if (here.indexOf(pref) === 0 && pref.length > bestLen) {
            bestLen = pref.length;
            bestIdx = i;
          } else if (bestIdx < 0) {
            bestIdx = i;
            bestLen = 0;
          }
        }
      } catch (e) {}
    }
    for (var j = 0; j < tabs.length; j++) {
      var a = document.createElement('a');
      a.className = 'tab' + (j === bestIdx ? ' active' : '');
      a.href = tabs[j].url;
      if (j === bestIdx) a.setAttribute('aria-current', 'page');
      var label = document.createElement('span');
      label.textContent = tabs[j].title;
      a.appendChild(label);
      if (j < 9) {
        var key = document.createElement('span');
        key.className = 'key';
        key.textContent = String(j + 1);
        a.appendChild(key);
      }
      bar.appendChild(a);
    }
    shadow.appendChild(style);
    shadow.appendChild(bar);
    var root = document.documentElement;
    if (root) {
      root.appendChild(host);
      var currentPad = parseFloat(window.getComputedStyle(root).paddingTop) || 0;
      if (currentPad < 34) root.style.paddingTop = '34px';
      root.style.setProperty('--lmice-tabbar-h', '34px');
    }
  } catch (e) {}
})();`, string(raw))
}
