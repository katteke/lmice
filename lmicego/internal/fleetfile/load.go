package fleetfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"linuxmice/lmicego/internal/toml"
)

// Companions are the files next to the fleet file that belong to other
// parts: the hardware list (ADR 0067), LinuxMice's own network (ADR 0073),
// the git integration's repository rules (ADR 0113) and the SSH keys known
// as the fleet's (fingerprints only).
var Companions = []string{"hardware.toml", "net.toml", "repos.toml", "keys.toml"}

// Home is the home folder as lmice reads it: HOME, else the profile (plain
// PowerShell on Windows sets no HOME).
func Home() string {
	if home := os.Getenv("HOME"); home != "" {
		return home
	}
	home, _ := os.UserHomeDir()
	return home
}

// Dir is the fleet folder: LMICE_FLEET; else ~/.config/linuxmice/fleet
// while it is there (OldDir); else, once lmice.toml holds the fleet's tables
// (lmice config move), the records folder in lmice's state (RecordsDir),
// where lmice keeps what it writes about the fleet (tweaks, pinned keys,
// captures) beside the fleet file's place; else ~/.config/linuxmice/fleet,
// to be made.
func Dir() string {
	if dir := os.Getenv("LMICE_FLEET"); dir != "" {
		return dir
	}
	home := Home()
	old := OldDir(home)
	if _, err := os.Stat(old); err == nil {
		return old
	}
	if SettingsHoldFleet(home) {
		return RecordsDir(home)
	}
	return old
}

// OldDir is the fleet folder before lmice config move: home's
// ~/.config/linuxmice/fleet, often a git checkout.
func OldDir(home string) string {
	return filepath.Join(home, ".config", "linuxmice", "fleet")
}

// RecordsDir is the fleet's records folder once lmice.toml holds the fleet:
// $XDG_STATE_HOME/linuxmice/fleet-records (when absolute), else
// ~/.local/state/linuxmice/fleet-records. What lmice writes about the fleet
// is kept there, never edited by hand: tweaks/, keys.toml, devices/, deps/,
// intrusion/.
func RecordsDir(home string) string {
	state := os.Getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(state) {
		state = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(state, "linuxmice", "fleet-records")
}

// HomeFolder says whether dir is home's own fleet folder: the old one or
// the records folder (a folder named elsewhere, a test's, is read alone).
func HomeFolder(home, dir string) bool {
	return sameFile(dir, OldDir(home)) || sameFile(dir, RecordsDir(home))
}

// OwnFile is a file of its own format that a person (or the tool it
// belongs to) writes for the fleet, rel as it was under the fleet folder
// (components/ID.toml, repos.toml, privacy/egress.toml): in the fleet folder
// while that is the old one or one LMICE_FLEET names, else beside lmice.toml
// in ~/.config/linuxmice, where lmice config move puts it.
func OwnFile(rel string) string {
	dir := Dir()
	if sameFile(dir, RecordsDir(Home())) {
		return filepath.Join(Home(), ".config", "linuxmice", filepath.FromSlash(rel))
	}
	return filepath.Join(dir, filepath.FromSlash(rel))
}

func sameFile(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(ia, ib)
}

// SettingsHoldFleet: home's lmice.toml has a [fleet] table.
func SettingsHoldFleet(home string) bool {
	raw, err := os.ReadFile(filepath.Join(home, ".config", "linuxmice", "lmice.toml"))
	if err != nil {
		return false
	}
	doc, err := toml.Parse(string(raw))
	if err != nil {
		return false
	}
	_, ok := doc["fleet"].(map[string]any)
	return ok
}

// Files are the NAME.toml files at the top of a fleet folder (the
// companions left out), sorted, however many there are.
func Files(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var found []string
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() && strings.HasSuffix(name, ".toml") && !slices.Contains(Companions, name) {
			found = append(found, filepath.Join(dir, name))
		}
	}
	sort.Strings(found)
	return found, nil
}

// Path is the fleet file: the one NAME.toml at the top of the fleet folder.
func Path(dir string) (string, error) {
	found, err := Files(dir)
	if err != nil {
		var pathErr *fs.PathError
		if errors.As(err, &pathErr) {
			err = pathErr.Err
		}
		return "", fmt.Errorf("no fleet folder at %s: %w", dir, err)
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return "", fmt.Errorf("%s has no fleet file (NAME.toml)", dir)
	}
	return "", fmt.Errorf("%s has more than one .toml at the top; keep one fleet file", dir)
}

// Place is the fleet file in dir (Path) or, where dir holds no NAME.toml
// and lmice.toml holds the fleet's tables for dir (SettingsPlace), the place
// it would have. lmice finds the fleet folder's own files (tweaks, keys,
// components) beside it, and reads it through Settings.
func Place(dir string) (string, error) {
	path, err := Path(dir)
	if err == nil {
		return path, nil
	}
	if place, ok, serr := SettingsPlace(dir); serr != nil || ok {
		return place, serr
	}
	return "", err
}

// SettingsPlace is the fleet file's place when dir holds no fleet file (or
// is not there) and lmice.toml holds the fleet's tables for dir: dir's
// NAME.toml, NAME lmice.toml's [fleet] name (a fleet of one is named after
// its machine, as lmice fleet standalone names its file). Nothing is
// there; ok false when dir holds a fleet file or lmice.toml has no fleet.
func SettingsPlace(dir string) (string, bool, error) {
	if Settings == nil {
		return "", false, nil
	}
	if found, err := Files(dir); err == nil && len(found) > 0 || err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	text, from, ok, err := Settings(dir)
	if err != nil || !ok {
		return "", false, err
	}
	file, _, err := Decode(text)
	if err != nil {
		return "", false, fmt.Errorf("%s: %w", from, err)
	}
	if !Plain(file.Fleet.Name) {
		return "", false, fmt.Errorf("%s: [fleet] name %q is not a plain word, so the fleet folder's files have no place to be found by", from, file.Fleet.Name)
	}
	return filepath.Join(dir, file.Fleet.Name+".toml"), true, nil
}

// Loaded is the fleet file as Load read it.
type Loaded struct {
	File File
	// Path is the fleet file in the fleet folder.
	Path string
	// Unknown are the settings this lmice has no place for (Decode).
	Unknown []string
	// Fallback says why the fleet file itself could not be read, when the
	// last copy that could was used instead; "" when it was read.
	Fallback string
	// From is lmice.toml when its [fleet] and [[device]] were read in the
	// fleet file's place (Settings), else "".
	From string
}

// Settings, when set, gives the fleet's tables for the fleet folder dir from
// lmice.toml: their text as a fleet file's and lmice.toml's place, ok false
// when lmice.toml does not hold them (lmice's main sets it; this package
// cannot read lmice.toml itself, its reader reads this package).
var Settings func(dir string) (text, from string, ok bool, err error)

// Load reads the fleet file in dir. When it cannot be read (missing, a
// typo, a value no rule allows), the last copy that could be read is used
// and Fallback says so, so a device never silently drops out of the fleet;
// with no such copy, the error is the file's own. Each good read is kept as
// that copy (the Rust lmice's reader keeps and reads the same one).
func Load(dir string, integrations Integrations) (Loaded, error) {
	path, pathErr := Place(dir)
	text, from, err := readText(dir, path, pathErr)
	if err == nil {
		file, unknown, perr := Parse(text, integrations)
		if perr == nil {
			saveLastGood(dir, text)
			return Loaded{File: file, Path: path, Unknown: unknown, From: from}, nil
		}
		where := path
		if from != "" {
			where = from
		}
		err = fmt.Errorf("%s: %w", where, perr)
	}
	text, saved, ok := lastGood(dir)
	if !ok {
		return Loaded{}, err
	}
	file, unknown, cerr := Parse(text, integrations)
	if cerr != nil {
		return Loaded{}, cerr
	}
	why := fmt.Sprintf("the fleet file can't be read (%v); using the last copy that could be, from %s", err, saved)
	return Loaded{File: file, Path: path, Unknown: unknown, Fallback: why}, nil
}

// readText is the fleet's tables as a fleet file's text: lmice.toml's
// (Settings) when it holds them, with its place, else the fleet file's.
func readText(dir, path string, pathErr error) (text, from string, err error) {
	if Settings != nil {
		text, from, ok, err := Settings(dir)
		if err != nil || ok {
			return text, from, err
		}
	}
	if pathErr != nil {
		return "", "", pathErr
	}
	raw, err := os.ReadFile(path)
	return string(raw), "", err
}

// lastGoodPath is where the last good copy is kept:
// $XDG_STATE_HOME/linuxmice/fleet-file.last-good.toml (when absolute),
// else ~/.local/state/linuxmice/...; "" without a home.
func lastGoodPath() string {
	state := os.Getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(state) {
		home := Home()
		if home == "" {
			return ""
		}
		state = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(state, "linuxmice", "fleet-file.last-good.toml")
}

// lastGoodHeader is the first line of the copy: the fleet folder it came
// from. A copy is only used for that same folder, never for another one (a
// test's, or a second fleet).
func lastGoodHeader(dir string) string {
	return "# lmice: last good copy of the fleet file in " + dir + "\n"
}

func saveLastGood(dir, text string) {
	path := lastGoodPath()
	if path == "" {
		return
	}
	text = lastGoodHeader(dir) + text
	if saved, err := os.ReadFile(path); err == nil && string(saved) == text {
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	_ = os.WriteFile(path, []byte(text), 0o644)
}

// lastGood is the copy's text for dir and how old it is.
func lastGood(dir string) (text, saved string, ok bool) {
	path := lastGoodPath()
	if path == "" {
		return "", "", false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", "", false
	}
	text, ok = strings.CutPrefix(string(raw), lastGoodHeader(dir))
	if !ok {
		return "", "", false
	}
	saved = "earlier"
	if info, err := os.Stat(path); err == nil {
		switch minutes := int(time.Since(info.ModTime()).Minutes()); {
		case minutes < 0:
		case minutes <= 1:
			saved = "a minute ago"
		case minutes < 120:
			saved = fmt.Sprintf("%d minutes ago", minutes)
		default:
			saved = fmt.Sprintf("%d hours ago", minutes/60)
		}
	}
	return text, saved, true
}
