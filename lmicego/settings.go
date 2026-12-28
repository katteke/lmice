// lmice's commands and lmice.toml (docs/research/2026-11-30-one-settings-
// file.md, step 3): a command reads a part of its settings through the one
// loader, lmice.toml's part when lmice.toml holds it, else the file that held
// it before; a command that writes a part writes its own file as before
// (what has not moved to lmice.toml yet reads it: the Rust part, the copies
// a backup takes) and puts the same settings into lmice.toml when lmice.toml
// is there, so neither goes stale.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"linuxmice/lmicego/internal/config"
	"linuxmice/lmicego/internal/fleetfile"
)

func init() {
	fleetfile.Settings = fleetFromSettings
	fleetfile.ReadSettings = settingsFile
}

// settingsAlso is a plan's words for lmice.toml when it is there: ", and
// [NAME] in lmice.toml (PATH)", else "".
func settingsAlso(home, name string) string {
	path := config.Path(home)
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	return fmt.Sprintf(", and [%s] in %s", name, path)
}

// fleetFromSettings gives fleetfile.Load the fleet's tables from lmice.toml, for
// the fleet folders of lmice.toml's own home only, the old one or the records
// folder (fleetfile.HomeFolder; a fleet folder named elsewhere, a test's say,
// is read as it is).
func fleetFromSettings(dir string) (string, string, bool, error) {
	home := fleetfile.Home()
	if !fleetfile.HomeFolder(home, dir) || !config.HasPart(home, "fleet") {
		return "", "", false, nil
	}
	text, from, err := config.FleetText(home, dir)
	if err != nil {
		return "", "", false, err
	}
	return string(text), from, from == config.Path(home), nil
}

// fleetWritten puts the fleet file's new text into lmice.toml when file is
// the fleet file of the fleet lmice.toml holds (fleetFromSettings); any
// other file is left to its writer.
func fleetWritten(file string, text []byte) error {
	home := fleetfile.Home()
	dir := filepath.Dir(file)
	if !fleetfile.HomeFolder(home, dir) {
		return nil
	}
	if path, err := fleetfile.Place(dir); err != nil || !sameFolder(path, file) {
		return nil
	}
	if _, err := config.WriteFleet(home, string(text), time.Now()); err != nil {
		return fmt.Errorf("the fleet file written, but not lmice.toml's [fleet] and [[device]]: %w", err)
	}
	return nil
}

// readFleetFile is the fleet file file's text as lmice reads it: lmice.toml's
// fleet when it holds the fleet of file's folder, else file's own.
func readFleetFile(file string) ([]byte, error) {
	if text, _, ok, err := fleetFromSettings(filepath.Dir(file)); err != nil || ok {
		return []byte(text), err
	}
	return os.ReadFile(file)
}

// writeFleetFile writes the fleet file file and lmice.toml's fleet with it;
// lmice.toml's alone when file is only the place of a fleet lmice.toml holds
// (fleetfile.SettingsPlace), so a fleet file moved aside does not come back.
func writeFleetFile(file string, text []byte, mode os.FileMode) error {
	if only, err := fleetPlaceOnly(file); err != nil || only {
		if err != nil {
			return err
		}
		return fleetWritten(file, text)
	}
	if err := os.WriteFile(file, text, mode); err != nil {
		return err
	}
	return fleetWritten(file, text)
}

// fleetPlaceOnly: file is only the place of the fleet lmice.toml holds
// (fleetfile.SettingsPlace), no fleet file there to write.
func fleetPlaceOnly(file string) (bool, error) {
	place, ok, err := fleetfile.SettingsPlace(filepath.Dir(file))
	return ok && sameFolder(place, file), err
}

// sameFolder: a and b name the same folder (or file).
func sameFolder(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(ia, ib)
}

// settingsFile is part name's settings for a reader that knows its own
// file own: lmice.toml's part when own is in a home's .config/linuxmice and
// that home's lmice.toml holds it, else own's text (a file named elsewhere,
// by a test's variable or XDG_CONFIG_HOME, is read as it is).
func settingsFile(name, own string) ([]byte, error) {
	if home, ok := settingsHomeOf(own); ok {
		return config.PartText(home, name, own)
	}
	return os.ReadFile(own)
}

// settingsFileWritten is settingsWritten for the home own is in, nothing
// for a file named elsewhere.
func settingsFileWritten(name, own string, text []byte) error {
	if home, ok := settingsHomeOf(own); ok {
		return config.PartWritten(home, name, text)
	}
	return nil
}

// settingsHomeOf is the home whose .config/linuxmice holds own.
func settingsHomeOf(own string) (string, bool) {
	dir := filepath.Dir(own)
	if filepath.Base(dir) != "linuxmice" || filepath.Base(filepath.Dir(dir)) != ".config" {
		return "", false
	}
	return filepath.Dir(filepath.Dir(dir)), true
}
