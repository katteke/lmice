// lmice browsers (ADR 0087): the browsers on each device, their profiles
// and the extensions in each profile, and adding your own extensions
// (LinuxMice Passwords, those of browsers.toml) to the profiles you pick
// (browsersadd.go). Its report is linuxmice.browsers.v1, as the Rust
// lmice's browsers.rs gave it until lmice-go took it over on Linux.
//
// A device's browsers are read from their own files: each Chromium
// browser's Local State (its profiles) and each profile's Preferences and
// Secure Preferences (its extensions, where each came from, whether it is
// on), each extension's manifest.json (its name and version, _locales for a
// __MSG_ name), and Firefox's and LibreWolf's profiles.ini and
// extensions.json. Nothing is changed and nothing stays running. Another
// Linux or macOS device answers with its own `lmice browsers --local`, a
// Windows PC with a PowerShell reader (browsers-windows.ps1); lmice.exe
// reads its own PC alone and adds nothing (stage, add and update are the
// controller's).
package main

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"maps"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const browsersSchema = "linuxmice.browsers.v1"

// browsersTimeout is how long one device's read or step may take.
const browsersTimeout = 60 * time.Second

// BrowsersReport is lmice browsers' answer.
type BrowsersReport struct {
	SchemaVersion string             `json:"schema_version"`
	ObservedAt    int64              `json:"observed_at_unix_seconds"`
	Catalog       []CatalogExtension `json:"catalog"`
	Devices       []DeviceBrowsers   `json:"devices"`
}

// CatalogExtension is one extension of yours, as its source says now.
type CatalogExtension struct {
	Name string `json:"name"`
	// Title is the name the extension gives itself.
	Title   string `json:"title"`
	Version string `json:"version"`
	Source  string `json:"source"`
	// Status is "ok", or why it cannot be staged from here.
	Status string `json:"status"`
	// Hash is the content hash of what would be staged.
	Hash     string `json:"hash"`
	Chromium bool   `json:"chromium"`
	// GeckoID is Firefox's id for it (browser_specific_settings.gecko.id).
	GeckoID string `json:"gecko_id"`
}

// DeviceBrowsers is one machine's browsers. OS: linux, macos or windows;
// Status: ok, offline, error or old-lmice.
type DeviceBrowsers struct {
	Device   string    `json:"device"`
	OS       string    `json:"os"`
	Status   string    `json:"status"`
	Detail   string    `json:"detail"`
	Browsers []Browser `json:"browsers"`
	Staged   []Staged  `json:"staged"`
}

// Browser is one installed browser with profiles. Variant is how it was
// installed: deb, flatpak, snap, mac or windows.
type Browser struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Engine   string    `json:"engine"`
	Variant  string    `json:"variant"`
	DataDir  string    `json:"data_dir"`
	Profiles []Profile `json:"profiles"`
}

// Profile is one browser profile: its id (Default, Profile 1; Firefox's
// folder name) and the name you gave it.
type Profile struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Path string `json:"path"`
	// DeveloperMode: Chromium's Developer mode is on (Load unpacked needs it).
	DeveloperMode bool        `json:"developer_mode"`
	Extensions    []Extension `json:"extensions"`
	// Catalog is each of your extensions' state in this profile, filled
	// in by the device that holds the catalog (judgeBrowsers).
	Catalog []CatalogState `json:"catalog"`
}

// Extension is one extension in a profile. Kind: store, unpacked,
// temporary, policy, external or profile (Firefox's own folder); Path the
// folder an unpacked or temporary one loads from.
type Extension struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Enabled bool   `json:"enabled"`
	Kind    string `json:"kind"`
	Path    string `json:"path"`
	GeckoID string `json:"gecko_id"`
}

// Staged is a copy lmice staged on a device (its .linuxmice-stage.json).
type Staged struct {
	Extension string `json:"extension"`
	Version   string `json:"version"`
	Hash      string `json:"hash"`
	Path      string `json:"path"`
	StagedAt  int64  `json:"staged_at_unix_seconds"`
}

// CatalogState is one of your extensions in a profile: installed (from
// lmice's copy, current), outdated (lmice's copy is older than the
// source), elsewhere (loaded from another folder, such as a checkout),
// disabled, missing, or unsupported (this browser can't take it).
type CatalogState struct {
	Extension string `json:"extension"`
	State     string `json:"state"`
	Version   string `json:"version"`
	Detail    string `json:"detail"`
}

// cmdBrowsers is `lmice browsers` in the command table (main.go): its help and how it runs.
var cmdBrowsers = Command{
	Name:    "browsers",
	About:   "Browsers, their profiles and extensions on each device (Brave, Brave Origin, Chrome, Chromium, Edge, Vivaldi, Firefox, LibreWolf; Linux, macOS and Windows), and whether your own extensions are in each profile; add, stage and update put yours in the profiles you pick. On lmice.exe: this PC's browsers alone, every extension marked that is not from a store; read only",
	Details: "Your extensions are LinuxMice Passwords plus [[extension]] name/source entries in ~/.config/linuxmice/browsers.toml.\n\n`add EXT --profile NAME` (repeatable, or --all-profiles) copies the extension to a fixed folder on the device (~/.local/share/linuxmice/extensions/EXT, %LOCALAPPDATA%\\LinuxMice\\extensions\\EXT on Windows) and opens each profile's extensions page on the device's screen: Chromium browsers take an extension from outside their store only from a person, so you press Load unpacked and pick that folder once. LibreWolf needs no click: the extension is packed into the profile, which is set to keep extensions Mozilla didn't sign (yours are never sent to Mozilla; Mozilla's own Firefox only loads them for a session). `update` refreshes the copies when their source changed; the browsers load them from the same folder. `stage` only copies. LinuxMice Passwords types your passwords into pages, so only you put it on a device (a terminal, or the GUI's Browsers page), never an agent, and update never refreshes it.",
	Example: "lmice browsers; lmice browsers --fleet; lmice browsers add myextension --device laptop --profile Work --profile Personal; lmice browsers add linuxmice-passwords --browser librewolf --all-profiles; lmice browsers update --fleet",
	Changes: true,
	Data:    dataSettings,
	words:   true,
	options: "Options: -d DEVICE (repeatable for reading and update), --fleet, add EXT [--browser B] [--profile P]... [--all-profiles] [--no-open], stage EXT, update, -n, -y, -o json; on lmice.exe -o json (this PC alone)\n",
	run:     runBrowsers,
	Systems: []string{"windows", "mac"},
}

func runBrowsers(opts cli.Options, out io.Writer) error {
	if platform.NativeWindows {
		return runBrowsersPC(opts, out)
	}
	rest := opts.Rest
	local := slices.Contains(rest, "--local")
	rest = slices.DeleteFunc(slices.Clone(rest), func(w string) bool { return w == "--local" })
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		return runBrowsersChange(opts, rest, out)
	}
	if len(rest) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice browsers: unexpected %q (add, stage, update; -d DEVICE, --fleet)", rest[0]))
	}
	if local {
		d := browsersLocal()
		if opts.JSON {
			return cli.WriteJSON(out, d)
		}
		_, err := io.WriteString(out, "\n")
		return err
	}
	report, err := browsersStatus(opts, opts.Devices, opts.Fleet)
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err = io.WriteString(out, browsersStatusText(report)+"\n")
	return err
}

// runBrowsersPC is lmice.exe's lmice browsers: this PC alone.
func runBrowsersPC(opts cli.Options, out io.Writer) error {
	if opts.Fleet || len(opts.Devices) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice browsers on %s reads this PC alone", platform.GoOnlyName()))
	}
	if len(opts.Rest) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice browsers %s (adding your own extensions) is the Linux lmice's; %s lists this PC's browsers", opts.Rest[0], platform.GoOnlyName()))
	}
	report := BrowsersReport{SchemaVersion: browsersSchema, ObservedAt: time.Now().Unix(), Catalog: []CatalogExtension{}, Devices: []DeviceBrowsers{readBrowsersHere()}}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err := io.WriteString(out, browsersPCText(report))
	return err
}

// browsersThisDevice is this device's name, as the Rust lmice's
// device_name read it (a variable: tests name it).
var browsersThisDevice = func() string { return platform.DeviceName("") }

// knownBrowser is a browser lmice reads: its data folders below the home
// folder on Linux (with how each was installed), on a Mac, and below
// LOCALAPPDATA (Chromium) or APPDATA (Firefox) on Windows.
type knownBrowser struct {
	id, name, engine string
	linux            [][2]string
	mac, windows     string
}

var knownBrowsers = []knownBrowser{
	{"brave", "Brave", "chromium", [][2]string{{".config/BraveSoftware/Brave-Browser", "deb"}, {".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser", "flatpak"}, {"snap/brave/current/.config/BraveSoftware/Brave-Browser", "snap"}}, "Library/Application Support/BraveSoftware/Brave-Browser", "BraveSoftware/Brave-Browser/User Data"},
	{"brave-origin", "Brave Origin", "chromium", [][2]string{{".config/BraveSoftware/Brave-Origin", "deb"}}, "Library/Application Support/BraveSoftware/Brave-Origin", "BraveSoftware/Brave-Origin/User Data"},
	{"chrome", "Google Chrome", "chromium", [][2]string{{".config/google-chrome", "deb"}, {".var/app/com.google.Chrome/config/google-chrome", "flatpak"}}, "Library/Application Support/Google/Chrome", "Google/Chrome/User Data"},
	{"chromium", "Chromium", "chromium", [][2]string{{".config/chromium", "deb"}, {".var/app/org.chromium.Chromium/config/chromium", "flatpak"}, {"snap/chromium/common/chromium", "snap"}}, "Library/Application Support/Chromium", "Chromium/User Data"},
	{"edge", "Microsoft Edge", "chromium", [][2]string{{".config/microsoft-edge", "deb"}}, "Library/Application Support/Microsoft Edge", "Microsoft/Edge/User Data"},
	{"vivaldi", "Vivaldi", "chromium", [][2]string{{".config/vivaldi", "deb"}}, "Library/Application Support/Vivaldi", "Vivaldi/User Data"},
	{"firefox", "Firefox", "firefox", [][2]string{{".config/mozilla/firefox", "deb"}, {".mozilla/firefox", "deb"}, {".var/app/org.mozilla.firefox/.mozilla/firefox", "flatpak"}, {"snap/firefox/common/.mozilla/firefox", "snap"}}, "Library/Application Support/Firefox", "Mozilla/Firefox"},
	{"librewolf", "LibreWolf", "firefox", [][2]string{{".config/librewolf/librewolf", "deb"}, {".librewolf", "deb"}, {".var/app/io.gitlab.librewolf-community/.librewolf", "flatpak"}}, "Library/Application Support/librewolf", "librewolf"},
}

func browsersHome() string {
	home, _ := os.UserHomeDir()
	return home
}

// browsersLocal is this device's browsers (Linux or macOS), read from their
// files: `lmice browsers --local`, which a controller asks for.
func browsersLocal() DeviceBrowsers {
	home, mac := browsersHome(), runtime.GOOS == "darwin"
	d := DeviceBrowsers{Device: browsersThisDevice(), OS: "linux", Status: "ok", Browsers: []Browser{}, Staged: browsersLocalStaged(home)}
	if mac {
		d.OS = "macos"
	}
	for _, k := range knownBrowsers {
		places := k.linux
		if mac {
			places = [][2]string{{k.mac, "mac"}}
		}
		for _, p := range places {
			if br, ok := readBrowser(k, filepath.Join(home, p[0]), p[1]); ok {
				d.Browsers = append(d.Browsers, br)
			}
		}
	}
	return d
}

// readBrowsersHere is lmice.exe's PC's browsers, from its profile's AppData.
func readBrowsersHere() DeviceBrowsers {
	d := DeviceBrowsers{Device: platform.DeviceName(""), OS: "windows", Status: "ok", Browsers: []Browser{}, Staged: []Staged{}}
	local, roaming := os.Getenv("LOCALAPPDATA"), os.Getenv("APPDATA")
	if local == "" || roaming == "" {
		d.Status, d.Detail = "error", "LOCALAPPDATA or APPDATA is not set, so the browsers' folders are not known"
		return d
	}
	for _, k := range knownBrowsers {
		base := local
		if k.engine == "firefox" {
			base = roaming
		}
		// Folders written with /, which filepath.Join turns into \ on
		// Windows (and the tests, on Linux, find as written).
		if br, ok := readBrowser(k, filepath.Join(base, k.windows), "windows"); ok {
			d.Browsers = append(d.Browsers, br)
		}
	}
	return d
}

// readBrowser is one browser in its data folder, when it has profiles.
func readBrowser(k knownBrowser, dir, variant string) (Browser, bool) {
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return Browser{}, false
	}
	var profiles []Profile
	if k.engine == "chromium" {
		profiles = chromiumProfiles(dir)
	} else {
		profiles = firefoxProfiles(dir)
	}
	if len(profiles) == 0 {
		return Browser{}, false
	}
	return Browser{ID: k.id, Name: k.name, Engine: k.engine, Variant: variant, DataDir: dir, Profiles: profiles}, true
}

// readJSONFile is a JSON file as maps, nil when it is missing or unreadable.
func readJSONFile(path string) map[string]any {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var v map[string]any
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	return v
}

// dig walks nested maps by key; nil when a step is missing.
func dig(v any, keys ...string) any {
	for _, k := range keys {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// strOr is v when it is a string, else def (a missing key, as serde's
// as_str().unwrap_or read it).
func strOr(v any, def string) string {
	if s, ok := v.(string); ok {
		return s
	}
	return def
}

// chromiumKinds is Chromium's extension location
// (extensions::mojom::ManifestLocation), as lmice names it; 0 is invalid,
// 5 and 10 the browser's own parts.
var chromiumKinds = map[int]string{1: "store", 2: "external", 3: "external", 4: "unpacked", 6: "external", 7: "policy", 8: "temporary", 9: "policy"}

// chromiumProfiles reads one Chromium browser: its profiles from Local
// State, each profile's extensions from its two preference files.
func chromiumProfiles(dir string) []Profile {
	cache, ok := dig(readJSONFile(filepath.Join(dir, "Local State")), "profile", "info_cache").(map[string]any)
	if !ok {
		return nil
	}
	profiles := []Profile{}
	for _, pid := range slices.Sorted(maps.Keys(cache)) {
		pdir := filepath.Join(dir, pid)
		p := Profile{ID: pid, Name: strOr(dig(cache[pid], "name"), pid), Path: pdir, Extensions: []Extension{}, Catalog: []CatalogState{}}
		seen := map[string]Extension{}
		for _, file := range []string{"Secure Preferences", "Preferences"} {
			prefs := readJSONFile(filepath.Join(pdir, file))
			if prefs == nil {
				continue
			}
			if dig(prefs, "extensions", "ui", "developer_mode") == true {
				p.DeveloperMode = true
			}
			settings, _ := dig(prefs, "extensions", "settings").(map[string]any)
			for _, eid := range slices.Sorted(maps.Keys(settings)) {
				if _, ok := seen[eid]; ok {
					continue
				}
				s := settings[eid]
				loc, isNumber := dig(s, "location").(float64)
				kind := chromiumKinds[int(loc)]
				if !isNumber || kind == "" || loc != float64(int(loc)) {
					continue
				}
				raw := str(dig(s, "path"))
				loose := kind == "unpacked" || kind == "temporary"
				folder := raw
				if !loose {
					folder = newestVersionDir(filepath.Join(pdir, "Extensions", eid))
					if folder == "" {
						folder = filepath.Join(pdir, "Extensions", raw)
					}
				}
				m, ok := readManifest(folder)
				if !ok {
					m = manifestInfo{name: strOr(dig(s, "manifest", "name"), eid), version: str(dig(s, "manifest", "version"))}
				}
				e := Extension{ID: eid, Name: m.name, Version: m.version, Enabled: !chromiumDisabled(s), Kind: kind}
				if loose {
					e.Path = raw
				}
				seen[eid] = e
			}
		}
		for _, eid := range slices.Sorted(maps.Keys(seen)) {
			p.Extensions = append(p.Extensions, seen[eid])
		}
		slices.SortStableFunc(p.Extensions, func(a, b Extension) int { return strings.Compare(a.Name, b.Name) })
		profiles = append(profiles, p)
	}
	slices.SortStableFunc(profiles, func(a, b Profile) int {
		na, ia := profileOrder(a.ID)
		nb, ib := profileOrder(b.ID)
		return cmp.Or(cmp.Compare(na, nb), strings.Compare(ia, ib))
	})
	return profiles
}

// profileOrder puts Default first, then Profile 1, Profile 2, ... in
// number order, then the rest by name.
func profileOrder(id string) (uint64, string) {
	if id == "Default" {
		return 0, ""
	}
	n, err := strconv.ParseUint(id[strings.LastIndex(id, " ")+1:], 10, 64)
	if err != nil {
		n = math.MaxUint64
	}
	if n < math.MaxUint64 {
		n++
	}
	return n, id
}

// chromiumDisabled: disable reasons, or state 0 where there are none.
func chromiumDisabled(s any) bool {
	switch r := dig(s, "disable_reasons").(type) {
	case float64:
		return r != 0
	case []any:
		return len(r) > 0
	}
	st, ok := dig(s, "state").(float64)
	return ok && st == 0
}

// newestVersionDir is the extension folder's newest version folder
// (1.10.0_0 after 1.2.0_0), "" when there is none.
func newestVersionDir(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	best, bestKey := "", []uint64(nil)
	for _, e := range entries {
		var key []uint64
		for _, part := range strings.Split(strings.ReplaceAll(e.Name(), "_", "."), ".") {
			n, _ := strconv.ParseUint(part, 10, 64)
			key = append(key, n)
		}
		if best == "" || slices.Compare(key, bestKey) > 0 {
			best, bestKey = e.Name(), key
		}
	}
	if best == "" {
		return ""
	}
	return filepath.Join(dir, best)
}

// manifestInfo is what an extension's manifest.json says about it.
type manifestInfo struct{ name, version, geckoID string }

// readManifest reads an extension folder's manifest: a __MSG_key__ name
// from its default locale's messages; false without a readable one.
func readManifest(dir string) (manifestInfo, bool) {
	if dir == "" {
		return manifestInfo{}, false
	}
	m := readJSONFile(filepath.Join(dir, "manifest.json"))
	if m == nil {
		return manifestInfo{}, false
	}
	name := str(m["name"])
	if rest, ok := strings.CutPrefix(name, "__MSG_"); ok {
		if key, ok := strings.CutSuffix(rest, "__"); ok {
			loc := strOr(m["default_locale"], "en")
			messages := readJSONFile(filepath.Join(dir, "_locales", loc, "messages.json"))
			for _, k := range slices.Sorted(maps.Keys(messages)) {
				if strings.EqualFold(k, key) {
					if t, ok := dig(messages[k], "message").(string); ok {
						name = t
					}
					break
				}
			}
		}
	}
	gecko, ok := dig(m, "browser_specific_settings", "gecko", "id").(string)
	if !ok {
		gecko = str(dig(m, "applications", "gecko", "id"))
	}
	return manifestInfo{name, str(m["version"]), gecko}, true
}

// firefoxProfileList is profiles.ini's [ProfileN] sections: name, path and
// whether the path is relative to the browser's folder.
type firefoxProfileEntry struct {
	name, path string
	relative   bool
}

func firefoxProfileList(text string) []firefoxProfileEntry {
	var out []firefoxProfileEntry
	var cur *firefoxProfileEntry
	flush := func() {
		if cur != nil && cur.path != "" {
			out = append(out, *cur)
		}
		cur = nil
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			flush()
			if strings.HasPrefix(line, "[Profile") {
				cur = &firefoxProfileEntry{relative: true}
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if cur == nil || !ok {
			continue
		}
		switch v = strings.TrimSpace(v); strings.TrimSpace(k) {
		case "Name":
			cur.name = v
		case "Path":
			cur.path = v
		case "IsRelative":
			cur.relative = v != "0"
		}
	}
	flush()
	return out
}

// firefoxKinds is Firefox's add-on location, as lmice names it.
var firefoxKinds = map[string]string{"app-profile": "profile", "app-temporary": "temporary", "app-system-share": "external", "app-system-local": "external", "app-system-user": "external"}

// firefoxProfiles reads one Firefox-family browser: its profiles from
// profiles.ini, each profile's extensions from extensions.json.
func firefoxProfiles(dir string) []Profile {
	raw, err := os.ReadFile(filepath.Join(dir, "profiles.ini"))
	if err != nil {
		return nil
	}
	profiles := []Profile{}
	for _, fp := range firefoxProfileList(string(raw)) {
		pdir := fp.path
		if fp.relative {
			pdir = filepath.Join(dir, filepath.FromSlash(fp.path))
		}
		if info, err := os.Stat(pdir); err != nil || !info.IsDir() {
			continue
		}
		p := Profile{ID: fp.path[strings.LastIndex(fp.path, "/")+1:], Name: cmp.Or(fp.name, fp.path), Path: pdir, Extensions: firefoxExtensions(pdir), Catalog: []CatalogState{}}
		profiles = append(profiles, p)
	}
	return profiles
}

func firefoxExtensions(pdir string) []Extension {
	out := []Extension{}
	addons, _ := dig(readJSONFile(filepath.Join(pdir, "extensions.json")), "addons").([]any)
	for _, a := range addons {
		if dig(a, "type") != "extension" {
			continue
		}
		kind := firefoxKinds[str(dig(a, "location"))]
		if kind == "" {
			continue
		}
		id := str(dig(a, "id"))
		active, _ := dig(a, "active").(bool)
		e := Extension{ID: id, Name: strOr(dig(a, "defaultLocale", "name"), id), Version: str(dig(a, "version")), Enabled: active, Kind: kind, GeckoID: id}
		if kind == "temporary" {
			e.Path = str(dig(a, "path"))
		}
		out = append(out, e)
	}
	slices.SortStableFunc(out, func(a, b Extension) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// browsersLocalStaged is the copies staged on this device.
func browsersLocalStaged(home string) []Staged {
	root := filepath.Join(home, filepath.FromSlash(browsersStageDir))
	out := []Staged{}
	entries, _ := os.ReadDir(root)
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(root, e.Name(), browsersStageFile))
		if err != nil {
			continue
		}
		var s Staged
		if json.Unmarshal(raw, &s) != nil {
			continue
		}
		s.Path = filepath.Join(root, e.Name())
		out = append(out, s)
	}
	slices.SortStableFunc(out, func(a, b Staged) int { return strings.Compare(a.Extension, b.Extension) })
	return out
}

// ------------------------------------------------------- reading a device

// browsersRemoteLocal runs the device's own lmice (Linux, macOS), wherever
// it was installed.
const browsersRemoteLocal = `for l in "$HOME/.local/bin/lmice" "$(command -v lmice 2>/dev/null)" /opt/homebrew/bin/lmice /usr/local/bin/lmice; do
  [ -n "$l" ] && [ -x "$l" ] && exec "$l" browsers --local --format json
done
echo "error=lmice is not installed here"
`

// browsersWindowsProbe is the same reading on a Windows PC, as JSON in
// DeviceBrowsers' shape on a json= line.
//
//go:embed browsers-windows.ps1
var browsersWindowsProbe string

// browsersFleet is the fleet's machines, read once and only when a device
// other than this one is asked for.
type browsersFleet struct {
	config   string
	once     sync.Once
	this     string
	machines []Machine
	err      error
}

// browsersMachines is the fleet's machines (a variable: tests name theirs).
var browsersMachines = loadMachinesFrom

func (f *browsersFleet) load() (string, []Machine, error) {
	f.once.Do(func() { f.this, f.machines, f.err = browsersMachines(f.config) })
	return f.this, f.machines, f.err
}

// machine is the device named, a Machine for this one.
func (f *browsersFleet) machine(device string) (Machine, string, error) {
	if device == browsersThisDevice() {
		return Machine{ID: device}, device, nil
	}
	this, machines, err := f.load()
	if err != nil {
		return Machine{}, "", err
	}
	m, err := findMachine(machines, device)
	return m, this, err
}

// browsersScriptOn runs a script on another device (a variable: tests
// stand in for the devices).
var browsersScriptOn = scriptOn

func browsersFailed(device, status, detail string) DeviceBrowsers {
	return DeviceBrowsers{Device: device, Status: status, Detail: detail, Browsers: []Browser{}, Staged: []Staged{}}
}

// withoutDevice is an error's text without the "DEVICE: " scriptOn puts
// in front.
func withoutDevice(err error, device string) string {
	return strings.TrimPrefix(err.Error(), device+": ")
}

// readDeviceBrowsers reads one device: this one from its files, another
// Linux or macOS device with its own lmice, a Windows PC with PowerShell.
func readDeviceBrowsers(f *browsersFleet, device string) DeviceBrowsers {
	if device == browsersThisDevice() {
		return browsersLocal()
	}
	m, this, err := f.machine(device)
	if err != nil {
		return browsersFailed(device, "offline", err.Error())
	}
	output, _, err := browsersScriptOn(m, this, browsersRemoteLocal, browsersWindowsProbe, browsersTimeout)
	if err != nil {
		return browsersFailed(device, "offline", withoutDevice(err, device))
	}
	var d DeviceBrowsers
	if m.Windows {
		answer := ""
		for _, line := range rustLines(output) {
			if v, ok := strings.CutPrefix(line, "json="); ok {
				answer = v
				break
			}
		}
		if answer == "" {
			return browsersFailed(device, "error", browsersFirstLine(output))
		}
		if err := json.Unmarshal([]byte(answer), &d); err != nil {
			return browsersFailed(device, "error", "unreadable answer: "+err.Error())
		}
	} else {
		start := strings.Index(output, "{")
		if start < 0 {
			start = len(output)
		}
		if json.Unmarshal([]byte(strings.TrimSpace(output[start:])), &d) != nil {
			if strings.Contains(output, "unrecognized subcommand") || strings.Contains(output, "browsers") {
				return browsersFailed(device, "old-lmice", "its lmice doesn't know browsers yet: lmice tools install lmice --device "+device)
			}
			return browsersFailed(device, "error", browsersFirstLine(output))
		}
	}
	d.Device = device
	return browsersFilled(d)
}

// browsersFilled is a device's answer with every list a list, as serde's
// defaults gave it (PowerShell leaves some out).
func browsersFilled(d DeviceBrowsers) DeviceBrowsers {
	d.Browsers = emptyIfNil(d.Browsers)
	d.Staged = emptyIfNil(d.Staged)
	for i := range d.Browsers {
		b := &d.Browsers[i]
		b.Profiles = emptyIfNil(b.Profiles)
		for j := range b.Profiles {
			p := &b.Profiles[j]
			p.Extensions = emptyIfNil(p.Extensions)
			p.Catalog = emptyIfNil(p.Catalog)
		}
	}
	return d
}

// emptyIfNil is list, an empty one for none (JSON [], not null).
func emptyIfNil[T any](list []T) []T {
	if list == nil {
		return []T{}
	}
	return list
}

// browsersFirstLine is the first line that says something, at most 300
// characters.
func browsersFirstLine(text string) string {
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			r := []rune(line)
			return string(r[:min(len(r), 300)])
		}
	}
	return "no answer"
}

// browsersDevices is the devices asked for: every fleet device with
// --fleet, the ones named, else this one.
func browsersDevices(f *browsersFleet, devices []string, fleet bool) ([]string, error) {
	if fleet {
		_, machines, err := f.load()
		if err != nil {
			return nil, err
		}
		var names []string
		for _, m := range machines {
			if m.Kind != "server" {
				names = append(names, m.ID)
			}
		}
		return names, nil
	}
	if len(devices) == 0 {
		return []string{browsersThisDevice()}, nil
	}
	return devices, nil
}

// browsersStatus is lmice browsers: the devices asked for, read at once,
// with your extensions' state in each profile.
func browsersStatus(opts cli.Options, devices []string, fleet bool) (BrowsersReport, error) {
	catalog, err := loadBrowsersCatalog()
	if err != nil {
		return BrowsersReport{}, err
	}
	f := &browsersFleet{config: opts.Config}
	list, err := browsersDevices(f, devices, fleet)
	if err != nil {
		return BrowsersReport{}, err
	}
	if slices.ContainsFunc(list, func(name string) bool { return name != browsersThisDevice() }) {
		// The fleet read once, before the devices are read at once.
		f.load()
	}
	read := make([]DeviceBrowsers, len(list))
	var wg sync.WaitGroup
	for i, name := range list {
		wg.Add(1)
		go func() {
			defer wg.Done()
			read[i] = readDeviceBrowsers(f, name)
		}()
	}
	wg.Wait()
	for i := range read {
		judgeBrowsers(&read[i], catalog)
	}
	return BrowsersReport{SchemaVersion: browsersSchema, ObservedAt: time.Now().Unix(), Catalog: catalog, Devices: read}, nil
}

// ---------------------------------------------------------------- text

func browsersStatusText(r BrowsersReport) string {
	var b strings.Builder
	b.WriteString("Your extensions:\n")
	for _, c := range r.Catalog {
		if c.Status == "ok" {
			fmt.Fprintf(&b, "  %-22s %s %s (from %s)\n", c.Name, c.Title, c.Version, c.Source)
		} else {
			fmt.Fprintf(&b, "  %-22s %s\n", c.Name, c.Status)
		}
	}
	for _, d := range r.Devices {
		fmt.Fprintf(&b, "\n%s", d.Device)
		if d.Status != "ok" {
			fmt.Fprintf(&b, ": %s (%s)\n", d.Status, d.Detail)
			continue
		}
		b.WriteString("\n")
		if len(d.Browsers) == 0 {
			b.WriteString("  no browsers with profiles\n")
		}
		for _, br := range d.Browsers {
			fmt.Fprintf(&b, "  %s (%s)\n", br.Name, br.Variant)
			for _, p := range br.Profiles {
				mine := make([]string, len(p.Catalog))
				for i, c := range p.Catalog {
					mine[i] = c.Extension + " " + c.State
				}
				fmt.Fprintf(&b, "    \"%s\" (%s): %d extensions; %s\n", p.Name, p.ID, len(p.Extensions), strings.Join(mine, ", "))
			}
		}
		for _, s := range d.Staged {
			fmt.Fprintf(&b, "  staged: %s %s in %s\n", s.Extension, s.Version, s.Path)
		}
	}
	return b.String()
}

// browsersPCText is lmice.exe's report for a person: each browser and
// profile, its extensions one per line, those not from a store marked: an
// extension loaded from a folder or put there by another program is the
// one to know about on a work PC.
func browsersPCText(r BrowsersReport) string {
	var b strings.Builder
	for _, d := range r.Devices {
		fmt.Fprintf(&b, "%s", d.Device)
		if d.Status != "ok" {
			fmt.Fprintf(&b, ": %s (%s)\n", d.Status, d.Detail)
			continue
		}
		b.WriteString("\n")
		if len(d.Browsers) == 0 {
			b.WriteString("  no browsers with profiles\n")
		}
		for _, br := range d.Browsers {
			fmt.Fprintf(&b, "  %s (%s)\n", br.Name, br.Variant)
			for _, p := range br.Profiles {
				dev := ""
				if p.DeveloperMode {
					dev = "; Developer mode on"
				}
				fmt.Fprintf(&b, "    %q (%s): %d extension(s)%s\n", p.Name, p.ID, len(p.Extensions), dev)
				for _, e := range p.Extensions {
					notes := []string{}
					if e.Kind != "store" && e.Kind != "profile" {
						notes = append(notes, "not from a store: "+e.Kind)
					}
					if !e.Enabled {
						notes = append(notes, "off")
					}
					if e.Path != "" {
						notes = append(notes, "from "+e.Path)
					}
					note := ""
					if len(notes) > 0 {
						note = " (" + strings.Join(notes, ", ") + ")"
					}
					fmt.Fprintf(&b, "      %s %s%s\n", e.Name, e.Version, note)
				}
			}
		}
	}
	return b.String()
}
