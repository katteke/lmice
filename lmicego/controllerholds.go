package main

// Holds on a controller PC (controller.go). `lmice hold` keeps its holds on
// the machine that sets them (hold.go): the fleet's controller. A PC that
// reaches the devices itself must leave the same devices alone, a hold set
// after the PC got its key included (a PC held while someone plays, another
// left alone for good).
//
// So the PC reads the controller's holds itself, once per command that
// reaches another device, over the same SSH as everything else, and keeps
// what it read as holds-controller.json beside its own holds.json; fleet
// reach --controller writes the first copy. When the controller does not
// answer (it is off: the case this is for), the last copy stands, so a
// device held then stays held: it fails closed. Holds the PC sets itself
// (lmice hold on the PC) are its own file and count as well.
//
// Pulled, not pushed: a push from `lmice hold` misses a PC that is off, and
// that PC would then reach a held device the moment it is on again.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/platform"
)

// controllerHoldsPath is the copy of the controller's holds on a controller
// PC, beside its own holds file.
func controllerHoldsPath() string {
	return filepath.Join(filepath.Dir(holdsPath()), "holds-controller.json")
}

// controllerHolds are the copy's holds still running at now, each saying
// where it is ended.
func controllerHolds(now time.Time) []Hold {
	raw, err := os.ReadFile(controllerHoldsPath())
	if err != nil {
		return nil
	}
	var file holdsFile
	if json.Unmarshal(raw, &file) != nil {
		return nil
	}
	from := copiedFrom()
	var out []Hold
	for _, h := range file.Holds {
		if h.Until > now.Unix() {
			if from != "" {
				h.Why = strings.TrimPrefix(strings.Join([]string{h.Why, "held on " + from + ": lmice hold off -d " + h.Device + " there ends it"}, "; "), "; ")
			}
			out = append(out, h)
		}
	}
	return out
}

// copiedFrom is the controller whose fleet file this machine holds a copy
// of (the copy's first line names it), "" when it is no copy.
func copiedFrom() string {
	path, err := folderFleetFile()
	if err != nil {
		return ""
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	first, _, _ := strings.Cut(string(raw), "\n")
	rest, ok := strings.CutPrefix(first, controllerCopyMark)
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, " ")
	if !validDeviceID(name) {
		return ""
	}
	return name
}

// controllerHoldsScript prints the controller's holds file, or `none` when
// it has none (no hold was ever set: no hold).
const controllerHoldsScript = `f="${XDG_STATE_HOME:-$HOME/.local/state}/linuxmice/holds.json"; if [ -f "$f" ]; then cat "$f"; else echo none; fi`

// refreshControllerHolds reads the controller's holds into the copy, once
// per run; an unanswered or unreadable read leaves the last copy as it was.
var refreshControllerHolds = sync.OnceFunc(pullControllerHolds)

// pullControllerHolds is one read of the controller's holds into the copy.
func pullControllerHolds() {
	if !goController() {
		return
	}
	from := copiedFrom()
	if from == "" {
		return
	}
	devices, err := readOwnList(fleetConfigPath(""), platform.DeviceName(""))
	if err != nil {
		return
	}
	var d fleetDevice
	for _, x := range devices {
		if strings.EqualFold(x.ID, from) {
			d = x
		}
	}
	if d.ID == "" || d.Windows || requireFleetKey(fleetKeyPath()) != nil {
		return
	}
	argv := append(fleetSSH(fleetKeyPath(), d), controllerHoldsScript)
	stdout, _, code, err := fleetRun(argv, nil, 10*time.Second)
	if err != nil || code != 0 {
		return
	}
	text := strings.TrimSpace(stdout)
	if text == "none" {
		text = fmt.Sprintf(`{"schema_version": %q, "holds": []}`, holdsSchema)
	}
	var file holdsFile
	if json.Unmarshal([]byte(text), &file) != nil || file.SchemaVersion != holdsSchema {
		return
	}
	path := controllerHoldsPath()
	if os.MkdirAll(filepath.Dir(path), 0o700) != nil {
		return
	}
	temporary := fmt.Sprintf("%s.%d.part", path, os.Getpid())
	if os.WriteFile(temporary, []byte(text+"\n"), 0o600) == nil {
		os.Rename(temporary, path)
	}
}

// controllerHeld is why a controller PC leaves device alone now (a hold of
// the controller's or its own), "" when it may reach it. It reads the
// controller's holds first.
func controllerHeld(device string) string {
	for _, h := range activeHolds(time.Now()) {
		if strings.EqualFold(h.Device, device) {
			return holdReason(h)
		}
	}
	return ""
}

// activeHolds are the holds a device is left alone for here: this
// machine's own, and on a controller PC the controller's too (read from it
// first, its last copy when it does not answer). lmice hold lists and
// writes this machine's own alone (loadHolds).
func activeHolds(now time.Time) []Hold {
	holds := loadHolds(now)
	if goController() {
		refreshControllerHolds()
		holds = append(holds, controllerHolds(now)...)
	}
	return holds
}
