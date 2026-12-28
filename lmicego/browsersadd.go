// lmice browsers add, stage and update: your own extensions (a catalog:
// LinuxMice Passwords is built in, others come from
// ~/.config/linuxmice/browsers.toml on the device lmice runs on) put into
// the profiles you pick (ADR 0087).
//
//	[[extension]]
//	name = "level-meter"
//	source = "~/src/level-meter"
//
// stage copies an extension to a fixed folder on a device
// (~/.local/share/linuxmice/extensions/NAME, on Windows
// %LOCALAPPDATA%\LinuxMice\extensions\NAME), leaving out .git, keys and
// build output; the copy goes over the device's SSH as a tar on standard
// input. add stages it and puts it in the profiles you pick: Chromium
// browsers (Brave, Chrome, Edge, Vivaldi) only take an extension from
// outside their store from a person, so lmice opens that profile's
// extensions page on the device's screen and names the folder to choose
// with Load unpacked, once per profile. LibreWolf takes the extension packed
// into the profile, with no click, once the profile is set to keep
// extensions Mozilla didn't sign; Mozilla's own Firefox won't keep them,
// and yours are never sent to Mozilla to sign. update refreshes staged
// copies whose source changed, and the browsers pick them up from the same
// folder.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/toml"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

const (
	browsersAddSchema   = "linuxmice.browsers.add.v1"
	browsersStageSchema = "linuxmice.browsers.stage.v1"
	// browsersStageFile is written into each staged copy: what it is and
	// where it came from.
	browsersStageFile = ".linuxmice-stage.json"
	// browsersStageDir is where staged copies live, below the home folder
	// (Linux and macOS); browsersStageDirWindows the same below a Windows
	// user's profile folder.
	browsersStageDir        = ".local/share/linuxmice/extensions"
	browsersStageDirWindows = "AppData/Local/LinuxMice/extensions"
	// browsersPasswords is the extension that types the owner's passwords
	// (ADR 0086).
	browsersPasswords = "linuxmice-passwords"
	// browsersPasswordsPlaceholder is what its source carries until it is
	// staged: a reserved name that never resolves, so an unstaged copy
	// reaches nothing.
	browsersPasswordsPlaceholder = "https://lmice-gui.invalid:7346"
	// browsersUserJSMark marks lmice's lines in a profile's user.js.
	browsersUserJSMark = "LinuxMice (lmice browsers)"
)

// StageReport is lmice browsers stage's answer, and one line of update's.
// Result: staged, current (nothing to do), planned, kept, skipped or
// failed.
type StageReport struct {
	SchemaVersion string `json:"schema_version"`
	Device        string `json:"device"`
	Extension     string `json:"extension"`
	Version       string `json:"version"`
	Path          string `json:"path"`
	Result        string `json:"result"`
	Detail        string `json:"detail"`
}

// AddReport is lmice browsers add's answer.
type AddReport struct {
	SchemaVersion string      `json:"schema_version"`
	Device        string      `json:"device"`
	Extension     string      `json:"extension"`
	Executed      bool        `json:"executed"`
	Stage         StageReport `json:"stage"`
	Profiles      []AddStep   `json:"profiles"`
}

// AddStep is one profile of add. Result: already, opened (waiting for you
// to choose the folder), installed (Firefox: restart it), needs-you (open
// it yourself), planned or failed; Next is what is left for you to do.
type AddStep struct {
	Browser     string   `json:"browser"`
	Profile     string   `json:"profile"`
	ProfileName string   `json:"profile_name"`
	Result      string   `json:"result"`
	Detail      string   `json:"detail"`
	Next        []string `json:"next"`
}

// UpdateReport is lmice browsers update's answer.
type UpdateReport struct {
	SchemaVersion string        `json:"schema_version"`
	Executed      bool          `json:"executed"`
	Results       []StageReport `json:"results"`
}

// ---------------------------------------------------------------- catalog

func browsersCatalogPath() string {
	return filepath.Join(browsersHome(), ".config", "linuxmice", "browsers.toml")
}

// browsersExpand is a ~/ path in the home folder.
func browsersExpand(path string) string {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		return filepath.Join(browsersHome(), rest)
	}
	return path
}

type browsersEntry struct {
	Name   string `toml:"name"`
	Source string `toml:"source"`
}

// browsersCatalogEntries is LinuxMice Passwords from the LinuxMice
// checkout, then browsers.toml's [[extension]] entries (one of the same
// name replaces it).
func browsersCatalogEntries() ([]browsersEntry, error) {
	entries := []browsersEntry{{browsersPasswords, checkoutsSetting() + "/linuxmice/extensions/linuxmice-passwords"}}
	path := browsersCatalogPath()
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return entries, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %v", path, err)
	}
	doc, err := toml.Parse(string(raw))
	if err != nil {
		return nil, fmt.Errorf("read %s: %v", path, err)
	}
	var file struct {
		Extension []browsersEntry `toml:"extension"`
	}
	if _, err := toml.Decode(doc, &file); err != nil {
		return nil, fmt.Errorf("read %s: %v", path, err)
	}
	for _, e := range file.Extension {
		if !browsersValidName(e.Name) {
			return nil, bareError{fmt.Errorf("%s: %q is not an extension name (lowercase letters, digits and -)", path, e.Name)}
		}
		if e.Source == "" {
			return nil, bareError{fmt.Errorf("read %s: %s has no source", path, e.Name)}
		}
		entries = slices.DeleteFunc(entries, func(o browsersEntry) bool { return o.Name == e.Name })
		entries = append(entries, e)
	}
	return entries, nil
}

func browsersValidName(name string) bool {
	return name != "" && len(name) <= 48 && name[0] >= 'a' && name[0] <= 'z' &&
		strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-") == ""
}

// browsersSkipped: files that never go into a staged copy (version
// control, keys, secrets, packed builds and dependencies).
func browsersSkipped(name string) bool {
	switch {
	case name == ".git", name == ".github", name == "node_modules", name == ".DS_Store", name == browsersStageFile,
		strings.HasPrefix(name, "._"), strings.HasPrefix(name, ".env"):
		return true
	}
	for _, ext := range []string{".pem", ".key", ".crx", ".xpi", ".zip"} {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

// browsersStageFiles is every file to stage, relative to dir (with /),
// sorted as paths sort: component by component.
func browsersStageFiles(dir string) ([]string, error) {
	var out []string
	var walk func(rel string) error
	walk = func(rel string) error {
		at := filepath.Join(dir, filepath.FromSlash(rel))
		entries, err := os.ReadDir(at)
		if err != nil {
			return fmt.Errorf("read %s: %v", at, err)
		}
		for _, e := range entries {
			if browsersSkipped(e.Name()) {
				continue
			}
			name := strings.TrimPrefix(rel+"/"+e.Name(), "/")
			switch {
			case e.Type().IsDir():
				if err := walk(name); err != nil {
					return err
				}
			case e.Type().IsRegular():
				out = append(out, name)
			}
		}
		return nil
	}
	if err := walk(""); err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b string) int { return slices.Compare(strings.Split(a, "/"), strings.Split(b, "/")) })
	if len(out) > 2000 {
		return nil, fmt.Errorf("%s has %d files; that is not an extension", dir, len(out))
	}
	return out, nil
}

// browsersHash is the content hash of the files: each name and content,
// the first 8 bytes of their SHA-256 in hex (the hash staged copies carry).
func browsersHash(dir string, files []string) (string, error) {
	h := sha256.New()
	for _, f := range files {
		raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f)))
		if err != nil {
			return "", err
		}
		h.Write([]byte(f))
		h.Write([]byte{0})
		h.Write(raw)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)[:8]), nil
}

// loadBrowsersCatalog is your extensions, each as its source says now.
func loadBrowsersCatalog() ([]CatalogExtension, error) {
	entries, err := browsersCatalogEntries()
	if err != nil {
		return nil, err
	}
	catalog := []CatalogExtension{}
	for _, e := range entries {
		dir := browsersExpand(e.Source)
		item := CatalogExtension{Name: e.Name, Source: e.Source}
		m, ok := readManifest(dir)
		if !ok {
			item.Status = fmt.Sprintf("no manifest.json in %s on %s", e.Source, browsersThisDevice())
			catalog = append(catalog, item)
			continue
		}
		item.Title, item.Version, item.GeckoID, item.Chromium = m.name, m.version, m.geckoID, true
		files, err := browsersStageFiles(dir)
		if err == nil {
			item.Hash, err = browsersHash(dir, files)
		}
		item.Status = "ok"
		if err != nil {
			item.Hash, item.Status = "", err.Error()
		}
		catalog = append(catalog, item)
	}
	return catalog, nil
}

func findBrowsersCatalog(catalog []CatalogExtension, name string) (CatalogExtension, error) {
	names := make([]string, len(catalog))
	for i, c := range catalog {
		names[i] = c.Name
		if c.Name != name {
			continue
		}
		if c.Status != "ok" {
			return c, bareError{fmt.Errorf("%s: %s", name, c.Status)}
		}
		return c, nil
	}
	return CatalogExtension{}, bareError{fmt.Errorf("no extension named %s; yours: %s (add more in %s)", name, strings.Join(names, ", "), browsersCatalogPath())}
}

// ---------------------------------------------------------------- judging

// judgeBrowsers fills in each profile's catalog states.
func judgeBrowsers(d *DeviceBrowsers, catalog []CatalogExtension) {
	for i := range d.Browsers {
		b := &d.Browsers[i]
		for j := range b.Profiles {
			p := &b.Profiles[j]
			p.Catalog = make([]CatalogState, len(catalog))
			for k, item := range catalog {
				p.Catalog[k] = judgeBrowserExtension(item, b.Engine, *p, d.Staged)
			}
		}
	}
}

// browsersSamePath: the same folder, whatever its separators, case or last slash.
func browsersSamePath(a, b string) bool {
	norm := func(p string) string {
		return strings.ToLower(strings.TrimRight(strings.ReplaceAll(p, `\`, "/"), "/"))
	}
	return a != "" && norm(a) == norm(b)
}

func judgeBrowserExtension(item CatalogExtension, engine string, p Profile, staged []Staged) CatalogState {
	state := CatalogState{Extension: item.Name}
	var stage *Staged
	if i := slices.IndexFunc(staged, func(s Staged) bool { return s.Extension == item.Name }); i >= 0 {
		stage = &staged[i]
	}
	fromStage := func(e Extension) bool { return stage != nil && browsersSamePath(e.Path, stage.Path) }
	i := -1
	if engine == "firefox" {
		if item.GeckoID == "" {
			state.State, state.Detail = "unsupported", "it has no Firefox id in its manifest"
			return state
		}
		i = slices.IndexFunc(p.Extensions, func(e Extension) bool { return e.GeckoID == item.GeckoID })
	} else {
		i = slices.IndexFunc(p.Extensions, fromStage)
		if i < 0 {
			i = slices.IndexFunc(p.Extensions, func(e Extension) bool { return item.Title != "" && e.Name == item.Title })
		}
	}
	if i < 0 {
		state.State = "missing"
		return state
	}
	found := p.Extensions[i]
	state.Version = found.Version
	switch {
	case !found.Enabled:
		state.State = "disabled"
	case engine == "firefox":
		if found.Kind == "temporary" {
			state.Detail = "loaded for this session only (about:debugging)"
		}
		state.State = "outdated"
		if found.Version == item.Version {
			state.State = "installed"
		}
	case fromStage(found):
		state.State = "installed"
		if stage.Hash != item.Hash {
			state.State, state.Detail = "outdated", "lmice's copy is older than the source: lmice browsers update"
		}
	default:
		state.State, state.Detail = "elsewhere", "loaded from "+found.Path
		if found.Path == "" {
			state.Detail = "a " + found.Kind + " copy"
		}
	}
	return state
}

// ----------------------------------------------------------------- a device

// browsersRun runs argv on a device (here when it is this one), with stdin,
// and gives what it printed, stdout then stderr, and whether it ended with
// 0; the error says why it could not run there (a variable: tests stand
// in for the devices).
var browsersRun = func(m Machine, this string, argv []string, stdin string) (string, bool, error) {
	stdout, stderr, r, err := commandOn(m, this, argv, stdin, browsersTimeout)
	return stdout + stderr, r.clean(), err
}

// browsersSh runs a sh script on a Linux or macOS device, data on its stdin.
func browsersSh(m Machine, this, script, data string) (string, bool, error) {
	argv := []string{"sh", "-c", script}
	if m.ID != this {
		argv[2] = shellQuote(script)
	}
	return browsersRun(m, this, argv, data)
}

// browsersPS runs a PowerShell script on a Windows PC.
func browsersPS(m Machine, this, script string) (string, bool, error) {
	argv, stdin := windowsCommandOn(m, this, script)
	return browsersRun(m, this, argv, stdin)
}

// ----------------------------------------------------------------- staging

// browsersGUIAddress is the GUI's address on the tailnet
// (https://NAME:7346, from tailscale status), "" without one (a variable:
// tests name one).
var browsersGUIAddress = func() string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	raw, _ := exec.CommandContext(ctx, "tailscale", "status", "--json").Output()
	var status struct {
		Self struct{ DNSName string }
	}
	if json.Unmarshal(raw, &status) != nil || status.Self.DNSName == "" {
		return ""
	}
	return "https://" + strings.TrimSuffix(status.Self.DNSName, ".") + ":7346"
}

// withGUIAddress writes the GUI's address into a staged copy of the
// passwords extension: its code's default and its manifest's connect-src,
// the one address it may reach. Only https://NAME[:PORT] is written.
func withGUIAddress(files map[string][]byte, address string) error {
	rest, ok := strings.CutPrefix(address, "https://")
	host, port, _ := strings.Cut(rest, ":")
	ok = ok && host != "" && !strings.HasPrefix(host, ".") && !strings.HasPrefix(host, "-") &&
		strings.Trim(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") == "" &&
		len(port) <= 5 && strings.Trim(port, "0123456789") == ""
	if !ok {
		return fmt.Errorf("the GUI's address %q is not https://NAME[:PORT]: nothing staged", address)
	}
	for _, file := range []string{"api.js", "manifest.json"} {
		text, there := files[file]
		if !there {
			return fmt.Errorf("read %s: no such file", file)
		}
		if !bytes.Contains(text, []byte(browsersPasswordsPlaceholder)) {
			return fmt.Errorf("%s has no %s to write the GUI's address into", file, browsersPasswordsPlaceholder)
		}
		files[file] = bytes.ReplaceAll(text, []byte(browsersPasswordsPlaceholder), []byte(address))
	}
	return nil
}

// browsersCopy is what a staged copy of item holds, as a tar: its files,
// the passwords extension with the GUI's address, and the stage record.
func browsersCopy(item CatalogExtension) (string, error) {
	source := browsersExpand(item.Source)
	names, err := browsersStageFiles(source)
	if err != nil {
		return "", err
	}
	files, modes := map[string][]byte{}, map[string]fs.FileMode{}
	for _, name := range names {
		path := filepath.Join(source, filepath.FromSlash(name))
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("copy %s: %v", path, err)
		}
		files[name] = raw
		if info, err := os.Stat(path); err == nil {
			modes[name] = info.Mode().Perm()
		}
	}
	if item.Name == browsersPasswords {
		address := browsersGUIAddress()
		if address == "" {
			return "", errors.New("LinuxMice Passwords reaches the GUI over HTTPS at its tailnet name, and this device has none (tailscale status names no DNSName): stage it from the device whose GUI holds the vault")
		}
		if err := withGUIAddress(files, address); err != nil {
			return "", err
		}
	}
	record, _ := json.Marshal(map[string]any{"extension": item.Name, "version": item.Version, "hash": item.Hash,
		"source": browsersThisDevice() + ":" + item.Source, "staged_at_unix_seconds": time.Now().Unix()})
	files[browsersStageFile], modes[browsersStageFile] = record, 0o644
	names = append(names, browsersStageFile)
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, name := range names {
		mode := modes[name]
		if mode == 0 {
			mode = 0o644
		}
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: int64(mode), Size: int64(len(files[name])), ModTime: time.Now(), Typeflag: tar.TypeReg}); err != nil {
			return "", err
		}
		if _, err := w.Write(files[name]); err != nil {
			return "", err
		}
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return b.String(), nil
}

// browsersStageScript unpacks the copy on stdin into the stage folder,
// keeping the one before in .previous.
func browsersStageScript(name, incoming string) string {
	return `set -e
root="$HOME/` + browsersStageDir + `"; mkdir -p "$root/.previous" "$root/` + incoming + `"
tar -xf - -C "$root/` + incoming + `"
if [ -e "$root/` + name + `" ]; then rm -rf "$root/.previous/` + name + `"; mv "$root/` + name + `" "$root/.previous/` + name + `"; fi
mv "$root/` + incoming + `" "$root/` + name + `"
echo "path=$root/` + name + `"`
}

// browsersSwapWindows is the same on a Windows PC, after the copy was
// unpacked into its incoming folder.
func browsersSwapWindows(name, incoming string) string {
	return `$ErrorActionPreference = 'Stop'
$root = "$env:LOCALAPPDATA\LinuxMice\extensions"; $prev = Join-Path $root '.previous'
New-Item -ItemType Directory -Force $prev | Out-Null
$target = Join-Path $root '` + name + `'; $old = Join-Path $prev '` + name + `'
if (Test-Path $target) { if (Test-Path $old) { Remove-Item -Recurse -Force $old }; Move-Item $target $old }
Move-Item (Join-Path $root '` + incoming + `') $target
'path=' + $target`
}

// pathLine is the value of the output's path= line.
func pathLine(output string) (string, bool) {
	for _, line := range rustLines(output) {
		if v, ok := strings.CutPrefix(line, "path="); ok {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

// browsersPutCopy puts the copy on the device and gives its folder there.
func browsersPutCopy(m Machine, this string, item CatalogExtension) (string, error) {
	copy, err := browsersCopy(item)
	if err != nil {
		return "", err
	}
	incoming := fmt.Sprintf(".incoming-%s-%d", item.Name, time.Now().Unix())
	if !m.Windows {
		output, ok, err := browsersSh(m, this, browsersStageScript(item.Name, incoming), copy)
		if err != nil {
			return "", err
		}
		path, found := pathLine(output)
		if !ok || !found {
			return "", errors.New(browsersFirstLine(output))
		}
		return path, nil
	}
	// Windows' own tar (System32's bsdtar) unpacks it, in the folder
	// below the profile folder an SSH session starts in.
	if _, _, err := browsersPS(m, this, `New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\LinuxMice\extensions\`+incoming+`" | Out-Null; 'ok'`); err != nil {
		return "", err
	}
	output, ok, err := browsersRun(m, this, []string{"tar", "-xf", "-", "-C", browsersStageDirWindows + "/" + incoming}, copy)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("copy to %s failed: %s", m.ID, browsersFirstLine(output))
	}
	output, _, err = browsersPS(m, this, browsersSwapWindows(item.Name, incoming))
	if err != nil {
		return "", err
	}
	path, found := pathLine(output)
	if !found {
		return "", errors.New(browsersFirstLine(output))
	}
	return path, nil
}

// browsersStageOn puts the current copy of item on the device, unless it
// is there already.
func browsersStageOn(f *browsersFleet, device string, item CatalogExtension, current *Staged, execute bool) StageReport {
	m, this, lookup := f.machine(device)
	r := StageReport{SchemaVersion: browsersStageSchema, Device: device, Extension: item.Name, Version: item.Version, Path: "~/" + browsersStageDir + "/" + item.Name}
	if m.Windows {
		r.Path = `%LOCALAPPDATA%\LinuxMice\extensions\` + item.Name
	}
	if current != nil {
		r.Path = current.Path
	}
	switch {
	case current != nil && current.Hash == item.Hash:
		r.Result, r.Detail = "current", fmt.Sprintf("%s %s is staged already", item.Name, item.Version)
		return r
	case !execute:
		r.Result, r.Detail = "planned", fmt.Sprintf("would copy %s %s from %s", item.Name, item.Version, item.Source)
		return r
	}
	at, err := "", lookup
	if err == nil {
		at, err = browsersPutCopy(m, this, item)
	}
	if err != nil {
		r.Result, r.Detail = "failed", err.Error()
		return r
	}
	r.Result, r.Path, r.Detail = "staged", at, fmt.Sprintf("%s %s copied", item.Name, item.Version)
	return r
}

// browsersAskedByPerson: a person asked, at a terminal or on the GUI's
// page, not an agent's shell or a program (a variable: tests say which).
var browsersAskedByPerson = func() bool {
	for _, e := range cli.AgentEnv {
		if _, ok := os.LookupEnv(e.Name); ok && e.Name != "LMICE_VIA" {
			return false
		}
	}
	return guiProven() || cli.Terminal(os.Stdin)
}

// guiProven: micedale started this command, LMICE_VIA=gui and
// LMICE_GUI_PROOF equal to the proof micedale wrote at its start into a
// file only this account may read (the Rust lmice's gui_proven). Any
// process of the same account can read that file too, so while agents run
// as the owner's own account this is advisory; it is a boundary once they
// run in an account of their own.
func guiProven() bool {
	given := os.Getenv("LMICE_GUI_PROOF")
	if os.Getenv("LMICE_VIA") != "gui" || given == "" {
		return false
	}
	state := os.Getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(state) {
		state = filepath.Join(browsersHome(), ".local", "state")
	}
	path := filepath.Join(state, "linuxmice", "gui-proof")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) || !ownedHere(info) {
		return false
	}
	raw, err := os.ReadFile(path)
	want := strings.TrimSpace(string(raw))
	return err == nil && len(want) >= 32 && subtle.ConstantTimeCompare([]byte(want), []byte(given)) == 1
}

// browsersPasswordsByAPerson: LinuxMice Passwords goes onto a device only
// when a person puts it there, never on an agent's word or by update: its
// source is a folder agents write, so an agent's edit would otherwise
// reach every login page at the next refresh (finding 7 of a security
// audit; ADR 0107 phase 5 has it come from a release a person approves).
func browsersPasswordsByAPerson(name string) error {
	if name == browsersPasswords && !browsersAskedByPerson() {
		return bareError{fmt.Errorf("LinuxMice Passwords types your passwords into pages, so only you put it on a device (a terminal, or the GUI's Browsers page), never an agent: lmice browsers stage %s -d DEVICE", browsersPasswords)}
	}
	return nil
}

// browsersReadForChange reads the device a change is for; one not read is
// the change's error.
func browsersReadForChange(f *browsersFleet, device string) (DeviceBrowsers, error) {
	d := readDeviceBrowsers(f, device)
	if d.Status != "ok" {
		return d, bareError{fmt.Errorf("%s: %s (%s)", device, d.Status, d.Detail)}
	}
	return d, nil
}

// browsersStage is lmice browsers stage EXT: copy it to the device's
// fixed folder.
func browsersStage(f *browsersFleet, name, device string, execute bool) (StageReport, error) {
	if err := browsersPasswordsByAPerson(name); err != nil {
		return StageReport{}, err
	}
	catalog, err := loadBrowsersCatalog()
	if err != nil {
		return StageReport{}, err
	}
	item, err := findBrowsersCatalog(catalog, name)
	if err != nil {
		return StageReport{}, err
	}
	current, err := browsersReadForChange(f, device)
	if err != nil {
		return StageReport{}, err
	}
	var staged *Staged
	if i := slices.IndexFunc(current.Staged, func(s Staged) bool { return s.Extension == name }); i >= 0 {
		staged = &current.Staged[i]
	}
	return browsersStageOn(f, device, item, staged, execute), nil
}

// browsersUpdate is lmice browsers update: refresh every staged copy whose
// source changed.
func browsersUpdate(opts cli.Options, execute bool) (UpdateReport, error) {
	report, err := browsersStatus(opts, opts.Devices, opts.Fleet)
	if err != nil {
		return UpdateReport{}, err
	}
	f := &browsersFleet{config: opts.Config}
	results := []StageReport{}
	for _, d := range report.Devices {
		if d.Status != "ok" {
			continue
		}
		for _, staged := range d.Staged {
			i := slices.IndexFunc(report.Catalog, func(c CatalogExtension) bool { return c.Name == staged.Extension && c.Status == "ok" })
			if i < 0 {
				continue
			}
			item := report.Catalog[i]
			// Never refreshed on its own (finding 7): a person stages it.
			if item.Name == browsersPasswords {
				if item.Hash != staged.Hash {
					results = append(results, StageReport{browsersStageSchema, d.Device, item.Name, item.Version, staged.Path, "kept",
						fmt.Sprintf("LinuxMice Passwords %s stays as it is (%s is in the source): update does not refresh it, you do, after looking at what changed: lmice browsers stage %s -d %s -y", staged.Version, item.Version, browsersPasswords, d.Device)})
				}
				continue
			}
			results = append(results, browsersStageOn(f, d.Device, item, &staged, execute))
		}
		results = append(results, browsersPackedUpdates(f, d, report.Catalog, execute)...)
	}
	return UpdateReport{browsersStageSchema, execute, results}, nil
}

// browsersPackedUpdates are the packed copies in a device's Firefox-family
// browsers that the view calls outdated, each with what update does with
// it: in LibreWolf a newer version replaces it. Every copy the view calls
// outdated gets a line, so update never says all is current while one is
// not.
func browsersPackedUpdates(f *browsersFleet, d DeviceBrowsers, catalog []CatalogExtension, execute bool) []StageReport {
	var results []StageReport
	for _, b := range d.Browsers {
		if b.Engine != "firefox" {
			continue
		}
		for _, p := range b.Profiles {
			for _, state := range p.Catalog {
				if state.State != "outdated" {
					continue
				}
				i := slices.IndexFunc(catalog, func(c CatalogExtension) bool { return c.Name == state.Extension && c.Status == "ok" })
				if i < 0 {
					continue
				}
				item := catalog[i]
				r := StageReport{SchemaVersion: browsersStageSchema, Device: d.Device, Extension: item.Name, Version: item.Version, Path: p.Path}
				place := fmt.Sprintf("%s \"%s\"", b.Name, p.Name)
				switch {
				case item.Name == browsersPasswords:
					// Never refreshed on its own, as its staged copy;
					// but named, so update does not call every copy
					// current while the view says this one is outdated.
					r.Result, r.Detail = "kept", fmt.Sprintf("LinuxMice Passwords %s in %s stays as it is (%s is in the source): update does not refresh it; you replace it, after looking at what changed", state.Version, place, item.Version)
				case !keepsUnsigned(b.ID):
					r.Result, r.Detail = "kept", fmt.Sprintf("%s %s in %s stays as it is (%s is in the source): %s loads only copies Mozilla signed, so lmice does not replace it", item.Name, state.Version, place, item.Version, b.Name)
				case !execute:
					r.Result, r.Detail = "planned", fmt.Sprintf("would replace %s with %s in %s", state.Version, item.Version, place)
				default:
					if err := firefoxDrop(f, d.Device, d.OS, p, item); err != nil {
						r.Result, r.Detail = "failed", place+": "+err.Error()
					} else {
						r.Result, r.Detail = "staged", fmt.Sprintf("%s replaced %s in %s; it loads at the next start", item.Version, state.Version, place)
					}
				}
				results = append(results, r)
			}
		}
	}
	return results
}

// ------------------------------------------------------------------ adding

// extensionsPage is the page a Chromium browser lists its extensions on.
func extensionsPage(browser string) string {
	switch browser {
	case "brave", "brave-origin":
		return "brave://extensions/"
	case "edge":
		return "edge://extensions/"
	case "vivaldi":
		return "vivaldi://extensions/"
	}
	return "chrome://extensions/"
}

// openOnScreen opens the browser in one profile at url on the device's
// screen; the error says why it could not.
func openOnScreen(m Machine, this, system string, b Browser, p Profile, url string) error {
	chromium := b.Engine == "chromium"
	if system == "windows" {
		exe := map[string]string{"brave": "brave.exe", "brave-origin": "brave.exe", "chrome": "chrome.exe", "chromium": "chrome.exe", "edge": "msedge.exe", "vivaldi": "vivaldi.exe", "librewolf": "librewolf.exe"}[b.ID]
		if exe == "" {
			exe = "firefox.exe"
		}
		arguments := fmt.Sprintf(`-P "%s" %s`, p.Name, url)
		if chromium {
			arguments = fmt.Sprintf(`--profile-directory="%s" %s`, p.ID, url)
		}
		// Anything started over SSH runs in Windows' invisible session 0,
		// so a one-off task starts it on the signed-in person's desktop.
		script := `$ErrorActionPreference = 'Stop'
$exe = $null
foreach ($k in 'HKCU:', 'HKLM:') { $p = (Get-ItemProperty "$k\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\` + exe + `" -ErrorAction SilentlyContinue).'(default)'; if ($p -and -not $exe) { $exe = $p } }
if (-not $exe) { 'error=could not find ` + exe + `'; exit 0 }
$user = (Get-CimInstance Win32_ComputerSystem).UserName
if (-not $user) { 'error=nobody is signed in on its screen'; exit 0 }
$action = New-ScheduledTaskAction -Execute $exe -Argument ` + psQuoted(arguments) + `
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskPath '\LinuxMice\' -TaskName 'Open browser' -Action $action -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskPath '\LinuxMice\' -TaskName 'Open browser'
Start-Sleep -Seconds 2
Unregister-ScheduledTask -TaskPath '\LinuxMice\' -TaskName 'Open browser' -Confirm:$false
'opened=1'`
		output, _, err := browsersPS(m, this, script)
		return openedOrWhy(output, err)
	}
	profileArg := "-P"
	if chromium {
		profileArg = "--profile-directory=" + p.ID
	}
	var script string
	if system == "macos" {
		app := map[string]string{"brave": "Brave Browser", "brave-origin": "Brave Origin", "chrome": "Google Chrome", "chromium": "Chromium", "edge": "Microsoft Edge", "vivaldi": "Vivaldi", "librewolf": "LibreWolf"}[b.ID]
		if app == "" {
			app = "Firefox"
		}
		script = fmt.Sprintf("open -na %s --args -P %s %s", shellQuote(app), shellQuote(p.Name), shellQuote(url))
		if chromium {
			script = fmt.Sprintf("open -na %s --args %s %s", shellQuote(app), shellQuote(profileArg), shellQuote(url))
		}
	} else {
		command := map[string]string{"brave": "flatpak run com.brave.Browser", "chrome": "flatpak run com.google.Chrome", "chromium": "flatpak run org.chromium.Chromium", "firefox": "flatpak run org.mozilla.firefox", "librewolf": "flatpak run io.gitlab.librewolf-community"}[b.ID]
		if b.Variant != "flatpak" || command == "" {
			names := map[string]string{"brave": "brave-browser brave", "brave-origin": "brave-origin brave-origin-stable", "chrome": "google-chrome google-chrome-stable", "chromium": "chromium chromium-browser", "edge": "microsoft-edge microsoft-edge-stable", "vivaldi": "vivaldi vivaldi-stable", "librewolf": "librewolf"}[b.ID]
			if names == "" {
				names = "firefox"
			}
			command = `"$(for b in ` + names + `; do command -v "$b" && break; done)"`
		}
		tail := fmt.Sprintf("-P %s %s", shellQuote(p.Name), shellQuote(url))
		if chromium {
			tail = shellQuote(profileArg) + " " + shellQuote(url)
		}
		script = `export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
export DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}"
if [ -z "${WAYLAND_DISPLAY:-}" ]; then for s in "$XDG_RUNTIME_DIR"/wayland-[0-9]; do [ -S "$s" ] && export WAYLAND_DISPLAY="${s##*/}" && break; done; fi
if [ -z "${DISPLAY:-}" ]; then for s in /tmp/.X11-unix/X*; do [ -S "$s" ] && export DISPLAY=":${s##*/X}" && break; done; fi
[ -z "${XAUTHORITY:-}" ] && [ -f "$HOME/.Xauthority" ] && export XAUTHORITY="$HOME/.Xauthority"
if [ -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then echo "error=no screen is in use"; exit 3; fi
nohup ` + command + ` ` + tail + ` >/dev/null 2>&1 &
echo opened=1`
	}
	output, _, err := browsersSh(m, this, script, "")
	return openedOrWhy(output, err)
}

// openedOrWhy: the script said opened=1, else its error= line or first line.
func openedOrWhy(output string, err error) error {
	if err != nil {
		return err
	}
	if strings.Contains(output, "opened=1") {
		return nil
	}
	for _, line := range rustLines(output) {
		if why, ok := strings.CutPrefix(line, "error="); ok {
			return errors.New(browsersFirstLine(why))
		}
	}
	return errors.New(browsersFirstLine(output))
}

// keepsUnsigned: the Firefox-family browsers that keep an extension
// Mozilla didn't sign once xpinstall.signatures.required is off. Mozilla's
// own Firefox (as Linux distributions ship it) ignores that setting; your
// extensions stay private, so they are never sent to Mozilla for signing
// (ADR 0087).
func keepsUnsigned(browser string) bool {
	return browser == "librewolf"
}

// browsersXPI packs the files into an .xpi: a zip, stored without
// compression, which is all an .xpi needs.
func browsersXPI(dir string, files []string) ([]byte, error) {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, name := range files {
		raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil {
			return nil, fmt.Errorf("read %s: %v", name, err)
		}
		// As the Rust lmice's zip() wrote it: stored, UTF-8 names (0x800),
		// dated 1980-01-01 (DOS date 0x21, time 0) with no extra field, and
		// the CRC and sizes in the local header, so no data descriptor.
		f, err := w.CreateRaw(&zip.FileHeader{
			Name: name, Method: zip.Store, Flags: 0x800, CreatorVersion: 20, ReaderVersion: 20,
			ModifiedDate: 0x21, ModifiedTime: 0,
			CRC32: crc32.ChecksumIEEE(raw), CompressedSize64: uint64(len(raw)), UncompressedSize64: uint64(len(raw)),
		})
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(raw); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// firefoxDropScript lets a profile keep the extension and writes the
// package on stdin to target: the profile's user.js gets lmice's two lines
// (backed up first, added once), the .xpi lmice put there before moves to
// ~/.local/share/linuxmice/extensions/.previous-xpi/PROFILE/.
func firefoxDropScript(profile, target, id string) string {
	return `set -e
p=` + shellQuote(profile) + `; f="$p/user.js"
if ! grep -qs '` + browsersUserJSMark + `' "$f"; then
  [ -f "$f" ] && cp -p "$f" "$f.bak-$(date +%F)"
  printf '%s\n' '' '// ` + browsersUserJSMark + `: keep your own extensions without Mozilla signing them, and without asking.' 'user_pref("xpinstall.signatures.required", false);' 'user_pref("extensions.autoDisableScopes", 14);' >> "$f"
fi
mkdir -p "$p/extensions"
t=` + shellQuote(target) + `
if [ -e "$t" ]; then k="$HOME/.local/share/linuxmice/extensions/.previous-xpi/"` + shellQuote(id) + `; mkdir -p "$k"; mv -f "$t" "$k/"; fi
cat > "$t"
echo ready=1`
}

// firefoxDrop packs the extension into a profile and lets that profile
// keep it.
func firefoxDrop(f *browsersFleet, device, system string, p Profile, item CatalogExtension) error {
	if item.GeckoID == "" || strings.Trim(item.GeckoID, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@._-{}") != "" {
		return fmt.Errorf("%q is not a Firefox id lmice will use as a file name", item.GeckoID)
	}
	if system == "windows" {
		return errors.New("adding to LibreWolf on Windows isn't done yet")
	}
	source := browsersExpand(item.Source)
	files, err := browsersStageFiles(source)
	if err != nil {
		return err
	}
	xpi, err := browsersXPI(source, files)
	if err != nil {
		return err
	}
	m, this, err := f.machine(device)
	if err != nil {
		return err
	}
	output, _, err := browsersSh(m, this, firefoxDropScript(p.Path, p.Path+"/extensions/"+item.GeckoID+".xpi", p.ID), string(xpi))
	if err != nil {
		return err
	}
	if !strings.Contains(output, "ready=1") {
		return errors.New(browsersFirstLine(output))
	}
	return nil
}

// browsersAddArgs are lmice browsers add's own words.
type browsersAddArgs struct {
	extension, browser string
	profiles           []string
	all, noOpen        bool
}

// browsersAdd is lmice browsers add EXT: stage it on the device and put it
// in the profiles picked (by id or by the name you gave them).
func browsersAdd(f *browsersFleet, a browsersAddArgs, device string, execute bool) (AddReport, error) {
	name := a.extension
	if err := browsersPasswordsByAPerson(name); err != nil {
		return AddReport{}, err
	}
	catalog, err := loadBrowsersCatalog()
	if err != nil {
		return AddReport{}, err
	}
	item, err := findBrowsersCatalog(catalog, name)
	if err != nil {
		return AddReport{}, err
	}
	current, err := browsersReadForChange(f, device)
	if err != nil {
		return AddReport{}, err
	}
	judgeBrowsers(&current, catalog)
	type pick struct {
		b Browser
		p Profile
	}
	var candidates []pick
	var ids []string
	for _, b := range current.Browsers {
		ids = append(ids, b.ID)
		if a.browser != "" && b.ID != a.browser {
			continue
		}
		for _, p := range b.Profiles {
			candidates = append(candidates, pick{b, p})
		}
	}
	if len(candidates) == 0 {
		return AddReport{}, bareError{fmt.Errorf("%s has no %s profiles; its browsers: %s", device, cmp.Or(a.browser, "browser"), strings.Join(ids, ", "))}
	}
	picked := candidates
	if !a.all {
		if len(a.profiles) == 0 {
			listed := make([]string, len(candidates))
			for i, c := range candidates {
				listed[i] = fmt.Sprintf("%s \"%s\" (%s)", c.b.ID, c.p.Name, c.p.ID)
			}
			return AddReport{}, bareError{fmt.Errorf("pick profiles with --profile (repeatable) or --all-profiles; on %s: %s", device, strings.Join(listed, ", "))}
		}
		picked = nil
		for _, wanted := range a.profiles {
			var matches []pick
			for _, c := range candidates {
				if c.p.ID == wanted || strings.EqualFold(c.p.Name, wanted) {
					matches = append(matches, c)
				}
			}
			switch len(matches) {
			case 0:
				return AddReport{}, bareError{fmt.Errorf("no profile %q on %s", wanted, device)}
			case 1:
				picked = append(picked, matches[0])
			default:
				return AddReport{}, bareError{fmt.Errorf("%q names profiles in more than one browser; add --browser", wanted)}
			}
		}
	}
	var staged *Staged
	if i := slices.IndexFunc(current.Staged, func(s Staged) bool { return s.Extension == name }); i >= 0 {
		staged = &current.Staged[i]
	}
	stage := StageReport{SchemaVersion: browsersStageSchema, Device: device, Extension: name, Version: item.Version, Result: "skipped", Detail: "Firefox-family browsers take a packed copy, not a folder"}
	if slices.ContainsFunc(picked, func(c pick) bool { return c.b.Engine == "chromium" }) {
		stage = browsersStageOn(f, device, item, staged, execute)
	}
	folder := stage.Path
	steps := []AddStep{}
	for _, c := range picked {
		b, p := c.b, c.p
		var state CatalogState
		if i := slices.IndexFunc(p.Catalog, func(s CatalogState) bool { return s.Extension == name }); i >= 0 {
			state = p.Catalog[i]
		}
		step := AddStep{Browser: b.ID, Profile: p.ID, ProfileName: p.Name, Next: []string{}}
		switch {
		case state.State == "unsupported":
			step.Result, step.Detail = "failed", fmt.Sprintf("%s can't take %s: %s", b.Name, name, state.Detail)
		case state.State == "installed" || state.State == "outdated" || state.State == "elsewhere" && b.Engine == "chromium":
			step.Result = "already"
			step.Detail = fmt.Sprintf("%s %s is in %s \"%s\"", name, state.Version, b.Name, p.Name)
			if state.Detail != "" {
				step.Detail += " (" + state.Detail + ")"
			}
		case b.Engine == "firefox":
			browsersAddFirefox(f, &step, b, p, item, device, current.OS, execute)
		default:
			browsersAddChromium(f, &step, b, p, item, device, current.OS, folder, stage, execute, !a.noOpen)
		}
		steps = append(steps, step)
	}
	return AddReport{browsersAddSchema, device, name, execute, stage, steps}, nil
}

// browsersAddFirefox is add's step for a Firefox-family profile: LibreWolf
// takes the packed copy, Mozilla's Firefox only a session's.
func browsersAddFirefox(f *browsersFleet, step *AddStep, b Browser, p Profile, item CatalogExtension, device, system string, execute bool) {
	name := item.Name
	switch {
	case !keepsUnsigned(b.ID):
		step.Result = "needs-you"
		step.Detail = fmt.Sprintf("Mozilla's %s keeps only extensions Mozilla signed, and yours stay private", b.Name)
		step.Next = []string{
			fmt.Sprintf("use LibreWolf for it: lmice browsers add %s --device %s --browser librewolf --all-profiles", name, device),
			"for this session only: about:debugging → This Firefox → Load Temporary Add-on → its manifest.json",
		}
	case !execute:
		step.Result = "planned"
		step.Detail = fmt.Sprintf("would pack %s %s into the profile and let it keep extensions Mozilla didn't sign", name, item.Version)
	default:
		if err := firefoxDrop(f, device, system, p, item); err != nil {
			step.Result, step.Detail = "failed", err.Error()
			return
		}
		step.Result = "installed"
		step.Detail = fmt.Sprintf("%s %s is in the profile; it keeps extensions you didn't have Mozilla sign", name, item.Version)
		step.Next = []string{fmt.Sprintf("%s loads it at its next start (restart it if \"%s\" is open now)", b.Name, p.Name)}
	}
}

// browsersAddChromium is add's step for a Chromium profile: its
// extensions page opened on the device's screen, for you to load the
// staged folder.
func browsersAddChromium(f *browsersFleet, step *AddStep, b Browser, p Profile, item CatalogExtension, device, system, folder string, stage StageReport, execute, open bool) {
	page := extensionsPage(b.ID)
	var next []string
	if !p.DeveloperMode {
		next = append(next, "turn on Developer mode (top right of the extensions page)")
	}
	next = append(next, "press Load unpacked and choose "+folder,
		fmt.Sprintf("check: lmice browsers --device %s shows %s as installed in \"%s\"", device, item.Name, p.Name))
	openYourself := fmt.Sprintf("open %s \"%s\" and go to %s", b.Name, p.Name, page)
	switch {
	case stage.Result == "failed":
		step.Result, step.Detail = "failed", "staging failed: "+stage.Detail
	case !execute:
		step.Result, step.Detail = "planned", fmt.Sprintf("would open %s in %s \"%s\"", page, b.Name, p.Name)
	case !open:
		step.Result = "needs-you"
		next = append([]string{openYourself}, next...)
	default:
		m, this, err := f.machine(device)
		if err == nil {
			err = openOnScreen(m, this, system, b, p, page)
		}
		if err != nil {
			step.Result, step.Detail = "needs-you", fmt.Sprintf("could not open it on %s's screen (%s)", device, err)
			next = append([]string{openYourself}, next...)
		} else {
			step.Result, step.Detail = "opened", fmt.Sprintf("%s \"%s\" is open at %s on %s's screen", b.Name, p.Name, page, device)
		}
	}
	step.Next = next
}

// ------------------------------------------------------------ command line

// runBrowsersChange is lmice browsers add, stage and update: asked first
// (-n shows the plan), recorded in the change log.
func runBrowsersChange(opts cli.Options, rest []string, out io.Writer) (err error) {
	verb, words := rest[0], rest[1:]
	var a browsersAddArgs
	for i := 0; i < len(words); i++ {
		// --flag=value is --flag value, as clap took both.
		w, inline, hasInline := strings.Cut(words[i], "=")
		if !strings.HasPrefix(w, "--") {
			w, inline, hasInline = words[i], "", false
		}
		value := func() (string, error) {
			if hasInline {
				return inline, nil
			}
			if i+1 >= len(words) {
				return "", cli.UsageError(w + " needs a value")
			}
			i++
			return words[i], nil
		}
		switch {
		case verb == "add" && w == "--browser":
			if a.browser, err = value(); err != nil {
				return err
			}
		case verb == "add" && w == "--profile":
			p, err := value()
			if err != nil {
				return err
			}
			a.profiles = append(a.profiles, p)
		case verb == "add" && w == "--all-profiles" && !hasInline:
			a.all = true
		case verb == "add" && w == "--no-open" && !hasInline:
			a.noOpen = true
		case verb != "update" && a.extension == "" && !strings.HasPrefix(w, "-"):
			a.extension = w
		default:
			return cli.UsageError(fmt.Sprintf("lmice browsers %s: unexpected %q", verb, words[i]))
		}
	}
	this := browsersThisDevice()
	device, where := this, "this device"
	if n := len(opts.Devices); n > 0 {
		device, where = opts.Devices[n-1], opts.Devices[n-1]
	}
	var question string
	switch verb {
	case "add":
		question = fmt.Sprintf("Put %s in the picked profiles on %s?", a.extension, where)
	case "stage":
		question = fmt.Sprintf("Copy %s to %s?", a.extension, where)
	case "update":
		question = "Refresh the staged extensions that changed?"
	default:
		return cli.UsageError(fmt.Sprintf("lmice browsers %s: no such subcommand (add, stage, update)", verb))
	}
	if verb != "update" && a.extension == "" {
		return cli.UsageError(fmt.Sprintf("lmice browsers %s EXTENSION: linuxmice-passwords, or the name of an [[extension]] in browsers.toml", verb))
	}
	// Asked first, as the Rust lmice asked; without a yes the plan is
	// shown and nothing changes.
	execute, unanswered := false, error(nil)
	if !opts.DryRun {
		switch asked := cli.Approve(opts, question); {
		case asked == nil:
			execute = true
			// err is the named return: how the change ended, not the yes.
			defer func() { changes.RecordApproved("browsers."+verb, question, err) }()
		case errors.Is(asked, cli.ErrNeedsApproval), errors.Is(asked, cli.ErrDeclined):
			unanswered = cli.Answered{Err: asked}
		default:
			return asked
		}
	}
	f := &browsersFleet{config: opts.Config}
	var report any
	var text string
	switch verb {
	case "add":
		r, err := browsersAdd(f, a, device, execute)
		if err != nil {
			return err
		}
		report, text = r, browsersAddText(r)
	case "stage":
		r, err := browsersStage(f, a.extension, device, execute)
		if err != nil {
			return err
		}
		report, text = r, browsersStageText(r)
	case "update":
		r, err := browsersUpdate(opts, execute)
		if err != nil {
			return err
		}
		report, text = r, browsersUpdateText(r)
	}
	if opts.JSON {
		err = cli.WriteJSON(out, report)
	} else {
		_, err = io.WriteString(out, text+"\n")
	}
	if err != nil {
		return err
	}
	return unanswered
}

// ---------------------------------------------------------------- text

func browsersStageText(r StageReport) string {
	return fmt.Sprintf("%s on %s: %s (%s) %s\n", r.Extension, r.Device, r.Result, r.Detail, r.Path)
}

func browsersUpdateText(r UpdateReport) string {
	if len(r.Results) == 0 {
		return "Every copy of your extensions is current.\n"
	}
	var b strings.Builder
	for _, s := range r.Results {
		b.WriteString(browsersStageText(s))
	}
	return b.String()
}

func browsersAddText(r AddReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s on %s: %s (%s)\n", r.Extension, r.Device, r.Stage.Result, r.Stage.Detail)
	for _, s := range r.Profiles {
		fmt.Fprintf(&b, "  %s \"%s\": %s. %s\n", s.Browser, s.ProfileName, s.Result, s.Detail)
		for _, line := range s.Next {
			fmt.Fprintf(&b, "    - %s\n", line)
		}
	}
	return b.String()
}
