package main

// The fleet folder from its checkout on a controller PC (ADR 0122's
// addendum). The controller's `lmice fleet reach PC --controller -y`
// writes a copy of the fleet file onto the PC (reachcontroller.go), rewritten
// only when the controller runs it again. Once `lmice agents setup` has
// cloned the fleet folder's own repository there (one of [fleet]
// checkouts), lmice.exe reads the fleet file from that checkout, so keeping
// the PC's fleet file in step is a git pull. The copy stays the fallback and
// still says which controller wrote it (copiedFrom, the holds).
//
// A copy made from a controller's lmice.toml (lmice config move) takes no
// checkout: the fleet's repository is no longer where it changes.
//
// The checkout is taken only when its fleet file is the same fleet's (its
// [fleet] name) and names this PC a controller as the copy does: a checkout
// pulled before the controller named the PC would otherwise take the PC's
// controller role away.

import (
	"os"
	"path/filepath"
	"strings"

	"linuxmice/lmicego/internal/platform"
)

// fleetCheckoutFile is the fleet file of the fleet folder's checkout under
// checkout_root, for the controller's copy at copyPath; "" when the copy is
// no controller's copy or no checkout of it is here.
func fleetCheckoutFile(copyPath string) string {
	raw, err := os.ReadFile(copyPath)
	if err != nil || !strings.HasPrefix(string(raw), controllerCopyMark) {
		return ""
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	text := string(raw)
	if first, _, _ := strings.Cut(text, "\n"); strings.Contains(first, controllerFromSettings) {
		return ""
	}
	name, this := fleetNameIn(text), platform.DeviceName("")
	root := checkoutsRootIn(text, home)
	if name == "" || root == "" {
		return ""
	}
	for _, n := range splitNames(parseFleetTable(text)["checkouts"]) {
		file, err := fleetFileIn(filepath.Join(root, n))
		if err != nil {
			continue
		}
		got, err := os.ReadFile(file)
		if err != nil || strings.HasPrefix(string(got), controllerCopyMark) {
			continue
		}
		if fleetNameIn(string(got)) == name && namesController(string(got), this) == namesController(text, this) {
			return file
		}
	}
	return ""
}
