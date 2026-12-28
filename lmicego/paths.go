package main

// Where the code checkouts are on every device: the fleet file's
// checkout_root (ADR 0106 milestone 3; lmice's Rust side reads the same
// setting, crates/lmice/src/features/fleetfile.rs), else ~/Documents/github.
// A probe a controller sends gets it as LMICE_CHECKOUTS in front of its
// script, as it gets LMICE_DATA; the probe on the device falls back to the
// default, so a probe asked by an older controller reads where it always did.

import (
	"os"
	"path/filepath"
	"strings"
)

// defaultCheckouts is the checkouts' folder when the fleet file names none.
const defaultCheckouts = "~/Documents/github"

// defaultInbox is where `lmice inbox` puts Taildrop files when the fleet
// file's inbox_folder names none.
const defaultInbox = "~/Documents/Inbox"

// checkoutsSetting is the fleet file's checkout_root on this machine, when
// it is a ~/... or /... folder.
func checkoutsSetting() string {
	return folderSetting("checkout_root", defaultCheckouts)
}

// folderSetting is the fleet file's [fleet] KEY on this machine when it is a
// ~/... or /... folder, else def.
func folderSetting(key, def string) string {
	return configuredFolder(fleetSettings()[key], def)
}

func configuredFolder(root, def string) string {
	if !(strings.HasPrefix(root, "~/") || strings.HasPrefix(root, "/")) || strings.Contains(root, "..") || !ssoPathPattern.MatchString(root) {
		return def
	}
	return strings.TrimSuffix(root, "/")
}

// inHome is a ~/... folder in home; a /... folder stays as it is.
func inHome(home, folder string) string {
	if rest, ok := strings.CutPrefix(folder, "~/"); ok {
		return filepath.Join(home, rest)
	}
	return folder
}

// checkoutsLine is what a probe gets in front of its script: the folder,
// home-relative where it is, for the device's own home.
func checkoutsLine() string {
	root := checkoutsSetting()
	value := shellQuote(root)
	if rest, ok := strings.CutPrefix(root, "~/"); ok {
		value = `"$HOME"/` + shellQuote(rest)
	}
	return "LMICE_CHECKOUTS=" + value + "; export LMICE_CHECKOUTS\n"
}

// checkoutsFolder is the folder on this machine, for a probe running here:
// LMICE_CHECKOUTS as its controller gave it, else this machine's own fleet
// file's setting, else the default, in home.
func checkoutsFolder(home string) string {
	if dir := os.Getenv("LMICE_CHECKOUTS"); filepath.IsAbs(dir) {
		return dir
	}
	return inHome(home, checkoutsSetting())
}
