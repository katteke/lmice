package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/config"
	"linuxmice/lmicego/internal/fleetfile"
)

// settingsBothWays reads a part once from a home with only its own file
// (rel, under the home) and once from a home with only lmice.toml holding
// it, and wants the same value both times, and a third time from a home
// with neither, which must differ (the reader really reads the part).
func settingsBothWays(t *testing.T, rel, own, lmiceToml string, read func(home string) any) {
	t.Helper()
	var first any
	for _, which := range []string{"own", "lmice.toml", "none"} {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		t.Setenv("XDG_CONFIG_HOME", "")
		t.Setenv("LMICE_FLEET", "")
		switch which {
		case "own":
			testWrite(t, filepath.Join(home, filepath.FromSlash(rel)), own)
		case "lmice.toml":
			testWrite(t, filepath.Join(home, ".config", "linuxmice", "lmice.toml"), lmiceToml)
		}
		got := read(home)
		if text, ok := got.(string); ok {
			// The same text whichever home it was read in.
			got = strings.ReplaceAll(text, home, "HOME")
		}
		switch which {
		case "own":
			first = got
		case "lmice.toml":
			if !reflect.DeepEqual(got, first) {
				t.Fatalf("%s: from its own file %#v, from lmice.toml %#v", rel, first, got)
			}
		case "none":
			if reflect.DeepEqual(got, first) {
				t.Fatalf("%s: the same %#v with neither file: the test reads nothing", rel, got)
			}
		}
	}
}

func testWrite(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func lmiceTomlOf(home string) string {
	return filepath.Join(home, ".config", "linuxmice", "lmice.toml")
}

// [data]: the data mark from data.toml alone and from lmice.toml alone.
func TestSettingsDataMark(t *testing.T) {
	t.Setenv("LINUXMICE_DATA_CONFIG", "")
	settingsBothWays(t, ".config/linuxmice/data.toml", markText, "[data]\n# stays here\ndata = \"local\"\n", func(home string) any {
		return []bool{dataMarkedHere(), newStandalone(home).marked()}
	})
}

// The data mark written goes into lmice.toml too when it is there, and only
// its [data] changes.
func TestSettingsDataMarkWritten(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	testWrite(t, lmiceTomlOf(home), "# mine\n[skills]\ncollections = [] # none yet\n")
	if err := config.PartWritten(home, "data", []byte(markText)); err != nil {
		t.Fatal(err)
	}
	got := readFile(t, lmiceTomlOf(home))
	if !strings.Contains(got, "collections = [] # none yet") || !strings.Contains(got, "[data]\n# LinuxMice: the data of this device stays on it") || !strings.Contains(got, `data = "local"`) {
		t.Fatalf("%s", got)
	}
	if !strings.Contains(settingsAlso(home, "data"), "lmice.toml") {
		t.Fatal(settingsAlso(home, "data"))
	}
}

// [fleet] and [[device]]: the fleet file alone and lmice.toml alone give the
// same fleet to every reader, fleetfile.Load's and the text readers'.
func TestSettingsFleet(t *testing.T) {
	fleet := "# The fleet.\n[fleet]\nname = \"office\"\n\n[[device]]\nname = \"laptop\"\ndoes = \"the IT laptop\"\ndata = \"local\" # stays here\n"
	settingsBothWays(t, ".config/linuxmice/fleet/office.toml", fleet, "[fleet]\nname = \"office\"\n\n[[device]]\nname = \"laptop\"\ndoes = \"the IT laptop\"\ndata = \"local\"\n", func(home string) any {
		testWrite(t, filepath.Join(home, ".config", "linuxmice", "fleet", "keys.toml"), "")
		l, err := loadFleetFile()
		if err != nil {
			return err.Error()
		}
		var names []string
		for _, d := range l.File.Device {
			names = append(names, d.Name+"|"+d.Does+"|"+d.Data)
		}
		return []string{l.File.Fleet.Name, strings.Join(names, ","), fmt.Sprint(len(fleetDecodeOrNil(listFleetFile())))}
	})
}

func fleetDecodeOrNil(text string) []fleetfile.Device {
	d, _ := fleetDecode(text)
	return d
}

// A fleet file written by a command goes into lmice.toml's fleet too, every
// other part as it was; one in another folder does not.
func TestSettingsFleetWritten(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("LMICE_FLEET", "")
	file := filepath.Join(home, ".config", "linuxmice", "fleet", "office.toml")
	testWrite(t, file, "[fleet]\nname = \"office\"\n")
	testWrite(t, lmiceTomlOf(home), "[fleet]\nname = \"office\"\n\n[skills]\ncollections = [] # mine\n")
	text := "[fleet]\nname = \"office\"\n\n[[device]]\nname = \"server\" # the new one\n"
	if err := writeCommitted(file, text, 0o644, "a test"); err != nil {
		t.Fatal(err)
	}
	got := readFile(t, lmiceTomlOf(home))
	if !strings.Contains(got, "name = \"server\" # the new one") || !strings.Contains(got, "collections = [] # mine") {
		t.Fatalf("%s", got)
	}
	l, err := loadFleetFile()
	if err != nil || len(l.File.Device) != 1 || l.From != lmiceTomlOf(home) {
		t.Fatalf("%+v %v", l, err)
	}
	other := filepath.Join(t.TempDir(), "other.toml")
	if err := writeCommitted(other, "[fleet]\nname = \"x\"\n", 0o644, "a test"); err != nil {
		t.Fatal(err)
	}
	if readFile(t, lmiceTomlOf(home)) != got {
		t.Fatal("another folder's fleet file went into lmice.toml")
	}
}

// [skills]: skills.toml alone and lmice.toml alone.
func TestSettingsSkills(t *testing.T) {
	settingsBothWays(t, ".config/linuxmice/skills.toml", "# The skills.\ncollections = [\"~/skills\"]\ninstructions = \"~/rules/AGENTS.md\"\n", "[skills]\ncollections = [\"~/skills\"] # the house's\ninstructions = \"~/rules/AGENTS.md\"\n", func(home string) any {
		raw, _ := config.PartText(home, "skills", filepath.Join(home, ".config", "linuxmice", "skills.toml"))
		c, i := skillsSettings(string(raw))
		return fmt.Sprint(c, i)
	})
}

// The fleet folder's own lookups, from the fleet file alone and from a fleet
// folder with no NAME.toml but lmice.toml holding [fleet]: the same fleet
// file's place, the same tweaks beside it, the same devices to reach and the
// same `lmice fleet file`.
func TestSettingsFleetFolderLookups(t *testing.T) {
	fleet := "[fleet]\nname = \"office\"\nreach = \"server\"\n\n[[device]]\nname = \"laptop\"\n\n[[device]]\nname = \"server\"\nssh = \"admin@192.0.2.10\"\n"
	settingsBothWays(t, ".config/linuxmice/fleet/office.toml", fleet, fleet, func(home string) any {
		dir := filepath.Join(home, ".config", "linuxmice", "fleet")
		testWrite(t, filepath.Join(dir, "tweaks", "laptop.toml"), "[[tweak]]\nname = \"ssh\"\nwhat = \"x\"\nwhy = \"\"\n")
		var got []string
		place := func() (string, error) { return fleetfile.Place(dir) }
		for _, find := range []func() (string, error){nativeFleetFile, folderFleetFile, fleetFilePath, place} {
			p, err := find()
			got = append(got, p+" "+fmt.Sprint(err))
		}
		file, _ := fleetFilePath()
		tweaks, err := loadTweaks(file, "laptop")
		got = append(got, fmt.Sprint(len(tweaks), err), fmt.Sprint(fleetReachOwn()))
		var out strings.Builder
		err = runFleetFile(cli.Options{JSON: true}, nil, &out)
		escaped, _ := json.Marshal(home)
		// The view names where it read the fleet (lmice.toml or the fleet
		// file): that one line differs on purpose (fleetfile's
		// TestTheViewNamesLmiceTomlAsItsSource); the rest is the same.
		view := regexp.MustCompile(`(?m)^\s*"fleet_file": .*$`).ReplaceAllString(out.String(), `"fleet_file": SOURCE,`)
		got = append(got, strings.ReplaceAll(view, strings.Trim(string(escaped), `"`), "HOME")+fmt.Sprint(err))
		return strings.Join(got, "\n")
	})
}

// A fleet file's place is only a place: a command writing the fleet there
// writes lmice.toml's fleet alone and never brings the file back; a folder
// with a fleet file of its own keeps it, and two refuse as before.
func TestSettingsFleetPlaceWritten(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("LMICE_FLEET", "")
	dir := filepath.Join(home, ".config", "linuxmice", "fleet")
	testWrite(t, filepath.Join(dir, "tweaks", "laptop.toml"), "")
	testWrite(t, lmiceTomlOf(home), "[fleet]\nname = \"office\"\n\n[skills]\ncollections = [] # mine\n")
	file, err := fleetFileIn(dir)
	if err != nil || file != filepath.Join(dir, "office.toml") {
		t.Fatalf("%q %v", file, err)
	}
	text := "[fleet]\nname = \"office\"\n\n[[device]]\nname = \"server\" # the new one\n"
	if err := writeCommitted(file, text, 0o644, "a test"); err != nil {
		t.Fatal(err)
	}
	if err := writeFleetFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("the fleet file came back: %v", err)
	}
	if got := readFile(t, lmiceTomlOf(home)); !strings.Contains(got, "name = \"server\" # the new one") || !strings.Contains(got, "collections = [] # mine") {
		t.Fatalf("%s", got)
	}
	// A fleet file of its own is the fleet file, whatever it is named.
	testWrite(t, filepath.Join(dir, "other.toml"), "[fleet]\nname = \"other\"\n")
	if file, err := fleetfile.Place(dir); err != nil || filepath.Base(file) != "other.toml" {
		t.Fatalf("%q %v", file, err)
	}
	testWrite(t, filepath.Join(dir, "third.toml"), "[fleet]\nname = \"third\"\n")
	if _, err := fleetfile.Place(dir); err == nil {
		t.Fatal("two fleet files and no refusal")
	}
	if _, err := fleetFileIn(dir); err == nil {
		t.Fatal("two fleet files and no refusal")
	}
}

// lmice.toml's [fleet] name that is no plain word gives no place.
func TestSettingsFleetPlaceName(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("LMICE_FLEET", "")
	testWrite(t, lmiceTomlOf(home), "[fleet]\nname = \"../up\"\n")
	if _, err := fleetfile.Place(filepath.Join(home, ".config", "linuxmice", "fleet")); err == nil || !strings.Contains(err.Error(), "plain word") {
		t.Fatal(err)
	}
}
