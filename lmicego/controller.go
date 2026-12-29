package main

// A member PC as a second controller of its fleet (ADR 0122's fourth
// addendum: a person is as capable from a Windows PC as from the fleet's
// controller, and not locked out when the controller is down).
//
// Until then a Go-only lmice (lmice.exe, lmice on macOS) in a fleet ran
// every command for another device with the whole lmice of a fleet device
// (reach.go): with that device off, nothing for any other device ran. A
// machine the fleet file names in [fleet] controllers runs lmice's read
// commands for every device itself instead:
//
//	[fleet]
//	controllers = "desktop-pc"
//
// with the fleet's own device list read here (fleetlist.go), its own key
// (made on it by the reach line, with a passphrase Windows' ssh-agent holds)
// and the host keys the fleet pinned, both where the fleet key is on Linux
// (~/.local/state/linuxmice/fleet/). The controller sets it up with one
// command, `lmice fleet reach PC --controller -y` (reach.go): the PC's key
// on every device, from its address only, a copy of the fleet file, the
// fleet's tweaks, its device list and pinned host keys on the PC, and the
// PC named in [fleet] controllers. Nothing else changes: the fleet's other
// devices still do not reach each other, and a command lmice.exe does not
// have still runs with a fleet device's whole lmice, as before.

import (
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// controllerCopyMark starts the fleet file a controller wrote onto a member
// PC (lmice fleet reach --controller): a copy of the fleet's own, which the
// controller's next run rewrites.
const controllerCopyMark = "# lmice: a copy of the fleet file of "

// controllerFromSettings in the copy's first line: the controller's fleet is
// its lmice.toml's (lmice config move), shared by fleet reach --controller
// alone, so no checkout of a fleet repository on the PC is read instead.
const controllerFromSettings = "from lmice.toml"

// fleetFileIsCopy: this machine's fleet file is a controller's copy.
func fleetFileIsCopy() bool {
	path, err := folderFleetFile()
	if err != nil {
		return false
	}
	raw, err := os.ReadFile(path)
	return err == nil && strings.HasPrefix(string(raw), controllerCopyMark)
}

// installSite is the GUI address the install line recorded beside
// lmice.exe (gui.txt in a folder of lmiceInstallDirs), "" when none.
func installSite() string {
	for _, dir := range lmiceInstallDirs() {
		raw, _ := os.ReadFile(filepath.Join(dir, "gui.txt"))
		site := strings.TrimSpace(string(raw))
		if strings.HasPrefix(site, "https://") && siteBasePattern.MatchString(site+"/install") {
			return site
		}
	}
	return ""
}

// installBase is the install site's base URL the install line recorded beside
// lmice.exe (install-base.txt in a folder of lmiceInstallDirs), "" when none.
// Unlike gui.txt, solo installs (such as https://lmice.net) record this too
// so `lmice tools update` knows where to fetch updates without opening a GUI.
func installBase() string {
	for _, dir := range lmiceInstallDirs() {
		raw, _ := os.ReadFile(filepath.Join(dir, "install-base.txt"))
		base := strings.TrimRight(strings.TrimSpace(string(raw)), "/")
		if strings.HasPrefix(base, "https://") && siteBasePattern.MatchString(base) {
			return base
		}
	}
	return ""
}

// reachSite is the site whose /reach line a PC runs: the fleet file's gui,
// else the one the install line recorded, else a placeholder.
func reachSite() string {
	site := "https://CONTROLLER:7346"
	if s := installSite(); s != "" {
		site = s
	}
	if path, err := nativeFleetFile(); err == nil {
		if raw, err := readFleetFile(path); err == nil {
			if gui := parseFleetTable(string(raw))["gui"]; strings.HasPrefix(gui, "https://") {
				site = gui
			}
		}
	}
	return site
}

// goController: this Go-only machine is a controller of its fleet (the
// fleet file in its fleet folder names it in [fleet] controllers).
func goController() bool {
	if !platform.GoOnly() {
		return false
	}
	path, err := nativeFleetFile()
	if err != nil {
		return false
	}
	raw, err := readFleetFile(path)
	if err != nil {
		return false
	}
	return namesController(string(raw), platform.DeviceName(""))
}

// namesController: the fleet file's [fleet] controllers names device.
func namesController(fleetFile, device string) bool {
	for _, n := range splitNames(parseFleetTable(fleetFile)["controllers"]) {
		if strings.EqualFold(n, device) {
			return true
		}
	}
	return false
}

// withThisMachine is the list with this machine in it as itself (its own
// system, read here), however the device list names it.
func withThisMachine(this string, machines []Machine) []Machine {
	_, own, _ := nativeFleet()
	for i, m := range machines {
		if strings.EqualFold(m.ID, this) {
			machines[i].ID = this
			machines[i].Windows = platform.NativeWindows
			if machines[i].Does == "" {
				machines[i].Does = own[0].Does
			}
			return machines
		}
	}
	return append(own, machines...)
}

// controllerCommands are the commands a Go-only controller runs for other
// devices itself: the read commands that reach a machine through the
// fleet's SSH (runOn), and fleet list, status, exec and file.
// They are the commands marked Controller (main.go's init).
var controllerCommands []string

// controllerHere: this command, asked of a Go-only controller, runs here
// (reachWanted asks it before passing a command on).
func controllerHere(name string, opts cli.Options) bool {
	if !slices.Contains(controllerCommands, name) || !slices.Contains(localCommands(), name) || !goController() {
		return false
	}
	if name == "fleet" {
		return len(opts.Rest) > 0 && slices.Contains([]string{"list", "status", "exec", "file"}, opts.Rest[0])
	}
	// inventory compare and hardware compare read through the fleet's
	// whole lmice, as before.
	return len(opts.Rest) == 0 || opts.Rest[0] != "compare"
}

// notControllerRefusal says, on a Go-only machine that is no controller and
// reaches no fleet, why a command for another device or the fleet does not
// run, and the next step: "" when it may run (this machine alone).
func notControllerRefusal(name string, opts cli.Options) string {
	if !platform.GoOnly() || goController() || !slices.Contains(controllerCommands, name) {
		return ""
	}
	if !forOthers(name, opts) {
		return ""
	}
	this := platform.DeviceName("")
	site := reachSite()
	if !platform.NativeWindows {
		return fmt.Sprintf("%s reads only itself: it is no controller of a fleet (no [fleet] controllers naming it in its fleet file), and it reaches no fleet; a Mac is made a controller by hand for now (its key on each device, [fleet] controllers in the fleet file)", this)
	}
	return fmt.Sprintf("%s reads only itself: it is no controller of a fleet yet (no [fleet] controllers naming it in a fleet file here), and it reaches no fleet. To manage the fleet's devices from here with this PC's own key, run the reach line once, in PowerShell: irm %s/reach | iex (it makes the key, asks a passphrase, and hands the key to the controller), then on the controller: lmice fleet reach %s --controller -y", this, site, strings.ToLower(this))
}

// forOthers: the command reaches another device than this one (-d, --fleet,
// fleet status or exec).
func forOthers(name string, opts cli.Options) bool {
	if name == "fleet" {
		return len(opts.Rest) > 0 && slices.Contains([]string{"status", "exec"}, opts.Rest[0])
	}
	return opts.Fleet || !onlyThis(opts.Devices)
}

// controllerKeyRefusal: on a controller PC without its own key, a command
// for another device is refused before it starts, with the next step
// (requireFleetKey), never tried device by device.
func controllerKeyRefusal(name string, opts cli.Options) error {
	if !goController() || !controllerHere(name, opts) || !forOthers(name, opts) {
		return nil
	}
	return requireFleetKey(fleetKeyPath())
}

// controllerReach are, on a controller PC, the fleet's other controllers
// whose whole lmice runs what lmice.exe does not have, in this order: the
// controller whose fleet file this is a copy of, the device that shows the
// GUI ([fleet] gui_device), then the other names in [fleet] controllers.
// Each is a Linux or macOS device of the device list reached directly
// (user@host): a Windows controller has no whole lmice to ask.
func controllerReach() []reachDevice {
	if !goController() {
		return nil
	}
	path, err := nativeFleetFile()
	if err != nil {
		return nil
	}
	raw, err := readFleetFile(path)
	if err != nil {
		return nil
	}
	this := platform.DeviceName("")
	settings := parseFleetTable(string(raw))
	names := append([]string{copiedFrom(), settings["gui_device"]}, splitNames(settings["controllers"])...)
	list, err := readOwnList(fleetConfigPath(""), this)
	if err != nil {
		return nil
	}
	var out []reachDevice
	for _, n := range names {
		if !cli.PlainName(n) || strings.EqualFold(n, this) {
			continue
		}
		for _, d := range list {
			if strings.EqualFold(d.ID, n) && !d.Windows && d.Via == "" && reachTargetPattern.MatchString(d.Target) && !hasReachDevice(out, d.ID) {
				out = append(out, reachDevice{d.ID, d.Target})
			}
		}
	}
	return out
}

// hasReachDevice: the list has a device of this name.
func hasReachDevice(list []reachDevice, name string) bool {
	for _, d := range list {
		if strings.EqualFold(d.Name, name) {
			return true
		}
	}
	return false
}

// controllersFirst puts, on a controller PC, its fleet's other controllers
// (controllerReach) before the devices of the reach list kept with this
// PC's own fleet key (the reach line's reach.toml, or the fleet file's
// [fleet] reach): a command lmice.exe does not have runs with the first
// controller that answers, then as before. Another fleet's list (a key of
// its own) is left as it is.
func controllersFirst(fleets []reachFleet, key, known string) []reachFleet {
	first := controllerReach()
	if len(first) == 0 {
		return fleets
	}
	ownName := fleetSettings()["name"]
	for i, f := range fleets {
		if f.Key != key && (ownName == "" || !strings.EqualFold(f.Name, ownName)) {
			continue
		}
		if f.Key != key {
			if _, err := os.Stat(f.Key); err == nil {
				// Keep the existing named reach entry with its own key instead
				// of duplicating the fleet or probing controller devices with
				// the wrong key.
				return fleets
			}
			fleets[i].Key, fleets[i].Known = key, known
		}
		devices := append([]reachDevice{}, first...)
		for _, d := range f.Devices {
			if !hasReachDevice(devices, d.Name) {
				devices = append(devices, d)
			}
		}
		fleets[i].Devices = devices
		return fleets
	}
	return append(fleets, reachFleet{Name: ownName, Devices: first, Key: key, Known: known})
}

// controllerStillHere is what a controller PC runs itself when no other
// controller answers: its read commands for every device, with its own key.
func controllerStillHere() string {
	return "lmice health, power, tweaks, intrusion, space, services, ports, inventory, hardware, describe, deps, events, eol and find, each with -d D or --fleet; lmice fleet list, status, exec D -- CMD and file"
}

// reachWhy is why a Go-only lmice passes this command on (reachRun says it
// on stderr, with the device that runs it).
func reachWhy(name string, opts cli.Options) string {
	word := name
	if len(opts.Rest) > 0 {
		word += " " + opts.Rest[0]
	}
	switch {
	case name == "guide":
		return "fleet guide"
	case !slices.Contains(localCommands(), name):
		return "fleet command: " + name
	case len(opts.Rest) > 0 && opts.Rest[0] == "compare":
		return "fleet compare: " + word
	case name == "fleet":
		return "fleet command: " + word
	}
	return "remote target"
}

// controllerHoldRefusal: on a controller PC, a change passed on (-y) for a
// device held here or on the controller (controllerholds.go) is refused
// before it goes, as the device that runs it knows only its own holds; a
// read goes, except to a device held until hold off.
func controllerHoldRefusal(opts cli.Options) error {
	if !goController() {
		return nil
	}
	for _, d := range opts.Devices {
		if strings.EqualFold(d, platform.DeviceName("")) {
			continue
		}
		why := heldAway(d)
		if why == "" && opts.Yes {
			why = controllerHeld(d)
		}
		if why != "" {
			return fmt.Errorf("%s is held, so it takes no change: %s", d, why)
		}
	}
	return nil
}
