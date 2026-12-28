package main

// Fleets a PC reaches one way, by name: a work laptop, say, reaching its
// owner's own devices through one controller and the company's through a
// controller of its own, each kept apart.
//
// Each fleet is one list: ~/.config/linuxmice/reach/NAME.toml, its key and
// pinned host keys in ~/.local/state/linuxmice/reach/NAME/, so no key or
// record of one fleet serves another. The first reach line wrote
// ~/.config/linuxmice/reach.toml with its key in .../linuxmice/fleet/; that
// file stays one fleet as it is. A fleet's state stays on its controller:
// a command runs with that fleet's whole lmice there, so this PC holds no
// fleet's records but its own.
//
//	[fleet]
//	name = "acmefleet"
//	members = "web-vps, tv-pc"         # its other devices, for -d (optional)
//
//	[[device]]                          # where lmice runs, first that answers
//	name = "server"
//	ssh = "alex@100.64.0.1"
//
// A command goes to the fleet that names its device (-d), or to the one
// --in NAME names; with one fleet, to that one. A device two fleets name, or
// a command for no device while several are reached, is refused with the
// names to choose from: nothing is guessed across fleets.

import (
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// reachFleet is one fleet this machine reaches: its name ("" for a first
// reach.toml that named none), the devices lmice runs on there in order,
// its other devices, and this machine's key and pinned host keys for it.
type reachFleet struct {
	Name       string
	Devices    []reachDevice
	Members    []string
	Key, Known string
	File       string
}

// label is the fleet's name as a person reads it.
func (f reachFleet) label() string {
	if f.Name == "" {
		return "the fleet of " + f.Devices[0].Name
	}
	return f.Name
}

// selector is the word --in takes for it: its name, or for a first
// reach.toml that named none, its first device's.
func (f reachFleet) selector() string {
	if f.Name == "" {
		return f.Devices[0].Name
	}
	return f.Name
}

// names says whether the fleet has a device of this name.
func (f reachFleet) names(device string) bool {
	for _, d := range f.Devices {
		if strings.EqualFold(d.Name, device) {
			return true
		}
	}
	for _, m := range f.Members {
		if strings.EqualFold(m, device) {
			return true
		}
	}
	return false
}

// parseReachFleet reads one reach list: an optional [fleet] table (name,
// members) before its [[device]] blocks (name and ssh).
func parseReachFleet(text string) (name string, members []string, devices []reachDevice, err error) {
	section := ""
	for n, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(stripComment(raw))
		switch {
		case line == "":
			continue
		case line == "[fleet]":
			if section != "" {
				return "", nil, nil, fmt.Errorf("line %d: [fleet] comes first, once", n+1)
			}
			section = "fleet"
			continue
		case line == "[[device]]":
			section = "device"
			devices = append(devices, reachDevice{})
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		v, rest, verr := readString(strings.TrimSpace(value))
		key = strings.TrimSpace(key)
		if !ok || verr != nil || strings.TrimSpace(rest) != "" || section == "" {
			return "", nil, nil, fmt.Errorf("line %d: %q is not name = \"...\" or ssh = \"...\" in a [[device]], nor name or members in [fleet]", n+1, line)
		}
		switch {
		case section == "fleet" && key == "name":
			if !cli.PlainName(v) {
				return "", nil, nil, fmt.Errorf("line %d: the fleet's name %q is not a plain word", n+1, v)
			}
			name = v
		case section == "fleet" && key == "members":
			members = splitNames(v)
		case section == "fleet" && (key == "label" || key == "color" || key == "gui"):
			// How the fleet is shown (fleetword.go, gui.go): read there.
		case section == "device" && key == "name":
			devices[len(devices)-1].Name = v
		case section == "device" && key == "ssh":
			devices[len(devices)-1].SSH = v
		default:
			return "", nil, nil, fmt.Errorf("line %d: %q: [fleet] has name, members, label, color and gui, a [[device]] name and ssh", n+1, line)
		}
	}
	for _, d := range devices {
		if !cli.PlainName(d.Name) || !reachTargetPattern.MatchString(d.SSH) {
			return "", nil, nil, fmt.Errorf("device %q (ssh %q): a plain name and user@host", d.Name, d.SSH)
		}
	}
	return name, members, devices, nil
}

// reachFleetFiles are a named fleet's list, key and pinned host keys.
func reachFleetFiles(home, name string) (list, key, known string) {
	state := filepath.Join(home, ".local", "state", "linuxmice", "reach", name)
	return filepath.Join(home, ".config", "linuxmice", "reach", name+".toml"), filepath.Join(state, "id_ed25519"), filepath.Join(state, "known_hosts")
}

// reachFleets are the fleets this command may reach: all of
// allReachFleets, or, once the command named its fleet (fleetword.go), that
// fleet's alone (none for a fleet of this machine alone), so no reach list,
// key or pinned host key of another fleet is ever opened.
func reachFleets() ([]reachFleet, error) {
	if fleetScope.scoped {
		if fleetScope.fleet == nil {
			return nil, nil
		}
		return []reachFleet{*fleetScope.fleet}, nil
	}
	return allReachFleets()
}

// allReachFleets are the fleets this machine reaches: the first reach.toml,
// then reach/NAME.toml in name order; on a Go-only device in a fleet
// without either, its own fleet file's reach list. None without any.
func allReachFleets() ([]reachFleet, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, nil
	}
	var out []reachFleet
	list, key, known := reachFiles(home)
	if raw, err := settingsFile("reach", list); err == nil {
		name, members, devices, err := parseReachFleet(string(raw))
		if err != nil {
			return nil, fmt.Errorf("%s: %w (the reach line, irm https://CONTROLLER:7346/reach | iex, writes it anew)", list, err)
		}
		if len(devices) > 0 {
			out = append(out, reachFleet{name, devices, members, key, known, list})
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	dir := filepath.Join(home, ".config", "linuxmice", "reach")
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".toml") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)
	for _, file := range files {
		base := strings.TrimSuffix(file, ".toml")
		path, key, known := reachFleetFiles(home, base)
		if !cli.PlainName(base) {
			return nil, fmt.Errorf("%s: a reach list is named after its fleet, a plain word", path)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		name, members, devices, err := parseReachFleet(string(raw))
		if err != nil {
			return nil, fmt.Errorf("%s: %w (that fleet's reach line writes it anew)", path, err)
		}
		if name == "" {
			name = base
		}
		if !strings.EqualFold(name, base) {
			return nil, fmt.Errorf("%s names the fleet %q: a reach list is named after its fleet", path, name)
		}
		if len(devices) > 0 {
			out = append(out, reachFleet{name, devices, members, key, known, path})
		}
	}
	seen := map[string]string{}
	for _, f := range out {
		if f.Name == "" {
			continue
		}
		if other, ok := seen[strings.ToLower(f.Name)]; ok {
			return nil, fmt.Errorf("two reach lists name the fleet %s (%s, %s): keep one", f.Name, other, f.File)
		}
		seen[strings.ToLower(f.Name)] = f.File
	}
	if len(out) == 0 {
		if own := fleetReachOwn(); len(own) > 0 {
			out = append(out, reachFleet{Name: fleetSettings()["name"], Devices: own, Key: key, Known: known})
		}
	}
	return controllersFirst(out, key, known), nil
}

// chooseReachFleet is the fleet a command goes to: the one --in names, the
// only one, or the one that names every device asked (-d); anything else is
// refused with the names to choose from.
func chooseReachFleet(fleets []reachFleet, opts cli.Options) (reachFleet, error) {
	labels := make([]string, len(fleets))
	for i, f := range fleets {
		names := make([]string, len(f.Devices))
		for j, d := range f.Devices {
			names[j] = d.Name
		}
		labels[i] = f.label() + " (--in " + f.selector() + ": " + strings.Join(names, ", ") + ")"
	}
	if opts.In != "" {
		for _, f := range fleets {
			if strings.EqualFold(f.selector(), opts.In) {
				return f, nil
			}
		}
		return reachFleet{}, cli.UsageError(fmt.Sprintf("--in %s: this PC reaches no fleet of that name; it reaches %s", opts.In, strings.Join(labels, "; ")))
	}
	if len(fleets) == 1 {
		return fleets[0], nil
	}
	this := platform.DeviceName("")
	var asked []string
	for _, d := range opts.Devices {
		if !strings.EqualFold(d, this) {
			asked = append(asked, d)
		}
	}
	if len(asked) == 0 {
		return reachFleet{}, cli.UsageError(fmt.Sprintf("this PC reaches %d fleets, %s: say which with --in NAME (lmice CMD --in NAME)", len(fleets), strings.Join(labels, "; ")))
	}
	var found []reachFleet
	for _, f := range fleets {
		all := true
		for _, d := range asked {
			all = all && f.names(d)
		}
		if all {
			found = append(found, f)
		}
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return reachFleet{}, cli.UsageError(fmt.Sprintf("no fleet this PC reaches names %s in one list (%s): add --in NAME, or name devices of one fleet", strings.Join(asked, ", "), strings.Join(labels, "; ")))
	}
	return reachFleet{}, cli.UsageError(fmt.Sprintf("%s is in more than one fleet this PC reaches (%s): add --in NAME", strings.Join(asked, ", "), strings.Join(labels, "; ")))
}

// reachFleetOf is the reached fleet with a device lmice runs on of this
// name (lmice desktop D), and whether there is one.
func reachFleetOf(device string) (reachFleet, bool) {
	fleets, _ := reachFleets()
	for _, f := range fleets {
		for _, d := range f.Devices {
			if strings.EqualFold(d.Name, device) {
				return f, true
			}
		}
	}
	return reachFleet{}, false
}
