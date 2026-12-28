package main

// What a controller PC must not be without (controller.go): a Windows
// sign-in password and an encrypted system drive. Windows' ssh-agent keeps
// a key it was given in the registry of the user who added it, under DPAPI,
// across restarts: the key's own
// passphrase is asked once, and from then on the Windows sign-in is all
// that protects it. On a PC whose account needs no password, anyone at the
// keyboard holds the key to every device of the fleet; on an unencrypted
// drive, anyone who takes the disk out.
//
// Both are read by the health probe (health-probe.ps1) and judged here, for
// `lmice health` on a controller PC and for `lmice fleet reach PC
// --controller`, which warns in its plan and its result. A warning, never a
// refusal: the owner decides.

import (
	"cmp"
	"fmt"
	"strings"
)

// controllerRisks are the findings a PC with this health report has as a
// controller of its fleet, whether or not it is one yet.
func controllerRisks(r HealthReport) []Finding {
	var out []Finding
	if r.NoPasswordAccount != "" {
		out = append(out, Finding{Severity: "warn", Code: "controller-no-password", Detail: fmt.Sprintf("the Windows account %s may sign in without a password, and Windows' ssh-agent keeps this PC's key to every device of the fleet across restarts, protected only by that sign-in: anyone at the keyboard holds it. Set a password: Settings, Accounts, Sign-in options, Password", r.NoPasswordAccount)})
	}
	if unencrypted(r.Encryption) {
		out = append(out, Finding{Severity: "warn", Code: "controller-unencrypted", Detail: fmt.Sprintf("the system drive is not encrypted (%s), so whoever takes the disk out reads this PC's key to every device of the fleet. Turn BitLocker on, its recovery key kept first (in the vault)", cmp.Or(r.EncryptionDetail, r.Encryption))})
	}
	// The owner may have chosen it: a tweak of the device with the choice's
	// name and a reason (lmice tweaks note NAME -d D --why ...) makes the
	// finding information, its risk still said, so a decided point does
	// not stand as a warning for good (ADR 0112: every change has a name
	// and a reason).
	for i, f := range out {
		name := controllerChoices[f.Code]
		if why := ownerChoice(r.Device, name); why != "" {
			out[i].Severity = "info"
			out[i].Detail = fmt.Sprintf("the owner's choice (tweak %s: %s): %s", name, why, f.Detail)
		}
	}
	return out
}

// controllerChoices are the tweak names that record the owner choosing a
// controller risk.
var controllerChoices = map[string]string{
	"controller-no-password": "no-sign-in-password",
	"controller-unencrypted": "no-disk-encryption",
}

// ownerChoice is the reason of the device's tweak NAME, "" when there is
// none or it has no reason. A variable, so a test reaches no fleet folder.
var ownerChoice = func(device, name string) string {
	path, err := fleetFilePath()
	if err != nil || device == "" || name == "" {
		return ""
	}
	tweaks, err := loadTweaks(path, device)
	if err != nil {
		return ""
	}
	for _, t := range tweaks {
		if t.Name == name {
			return strings.TrimSpace(t.Why)
		}
	}
	return ""
}

// unencrypted: the drive's encryption state protects nothing.
func unencrypted(state string) bool {
	switch state {
	case "off", "suspended", "waiting", "decrypting":
		return true
	}
	return false
}

// fleetFileText is the fleet file's text, "" when there is none.
func fleetFileText() string {
	path, err := fleetFilePath()
	if err != nil {
		return ""
	}
	raw, err := readFleetFile(path)
	if err != nil {
		return ""
	}
	return string(raw)
}

// controllerCheck reads a PC about to be made a controller (its health
// probe, over its SSH) and says what weighs against it: each finding's text,
// none when it reads well or does not answer (the reach then says so itself).
func controllerCheck(pc Machine, this string) []string {
	r := readHealth(pc, this)
	var out []string
	for _, f := range controllerRisks(r) {
		out = append(out, f.Detail)
	}
	return out
}
