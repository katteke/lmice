package main

// Windows Defender detections a person explained, as lmice intrusion
// judges them. Defender keeps a detection it dealt with in its history, so
// intrusion raised it every day of its window (7 days) after it was
// understood (the agents' own dev-tools script, stopped as
// Trojan:Win32/ClickFix.PM!MTB on 2026-11-21, came back daily as
// "Windows Defender stopped 1 threat(s)", as if it kept happening). `lmice intrusion known --threat NAME -d D --detected
// TIME --why TEXT` records one detection, kept in intrusion/threats.toml in
// the fleet folder beside admins.toml, committed and pushed as it is. Only
// that detection: the same threat detected at another time is new and
// raised, and a detection Defender did not stop, or one that ran, is
// always raised (defender-threat), recorded or not.

import (
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/toml"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// KnownThreat is one Defender detection a person explained.
type KnownThreat struct {
	// Machine: the device, or DEVICE/windows for a WSL device's Windows.
	Machine string `json:"machine"`
	// Name and Detected: as lmice intrusion lists the detection (Defender's
	// name, and when it was first detected, YYYY-MM-DD HH:MM).
	Name      string `json:"name"`
	Detected  string `json:"detected"`
	Why       string `json:"why"`
	Confirmed string `json:"confirmed,omitempty"`
}

// threatsFilePath is intrusion/threats.toml in the fleet folder.
func threatsFilePath() (string, error) {
	fleetFile, err := fleetFilePath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(fleetFile), "intrusion", "threats.toml"), nil
}

// loadKnownThreats reads the explained detections; no fleet folder or no
// file is none.
func loadKnownThreats() ([]KnownThreat, error) {
	file, err := threatsFilePath()
	if err != nil {
		return nil, nil
	}
	raw, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	threats, err := parseKnownThreats(string(raw))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return threats, nil
}

// parseKnownThreats reads [[threat]] tables of "string" values (the tweaks
// file's strict subset of TOML).
func parseKnownThreats(text string) ([]KnownThreat, error) {
	threats, err := readStringTables(text, "threat", "a", func(t *KnownThreat, n int, name, s string) error {
		switch name {
		case "machine":
			t.Machine = s
		case "name":
			t.Name = s
		case "detected":
			t.Detected = s
		case "why":
			t.Why = s
		case "confirmed":
			t.Confirmed = s
		default:
			return fmt.Errorf("line %d: unknown key %q (machine, name, detected, why, confirmed)", n, name)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	for _, t := range threats {
		if !adminMachine.MatchString(t.Machine) {
			return nil, fmt.Errorf("%q is not a machine (DEVICE, or DEVICE/windows)", t.Machine)
		}
		if t.Name == "" || t.Why == "" {
			return nil, fmt.Errorf("a [[threat]] on %s without its name or why", t.Machine)
		}
		if _, err := time.Parse("2006-01-02 15:04", t.Detected); err != nil {
			return nil, fmt.Errorf("%q is not a detection time (YYYY-MM-DD HH:MM, as lmice intrusion lists it)", t.Detected)
		}
	}
	return threats, nil
}

const threatsHeader = `# Windows Defender detections a person explained (lmice intrusion known
# --threat). lmice intrusion does not raise a detection Defender stopped
# when it is here: the same machine, Defender's name and the time it was
# first detected. The same threat detected again is raised; one Defender
# did not stop, or one that ran, is always raised. machine: the device, or
# DEVICE/windows for the Windows a WSL device runs on.
`

func renderKnownThreats(threats []KnownThreat) string {
	var b strings.Builder
	b.WriteString(threatsHeader)
	for _, t := range threats {
		fmt.Fprintf(&b, "\n[[threat]]\nmachine = %s\nname = %s\ndetected = %s\nwhy = %s\n", toml.Quote(t.Machine), toml.Quote(t.Name), toml.Quote(t.Detected), toml.Quote(t.Why))
		if t.Confirmed != "" {
			fmt.Fprintf(&b, "confirmed = %s\n", toml.Quote(t.Confirmed))
		}
	}
	return b.String()
}

// markKnownThreats sets Known on each detection a person explained, before
// the devices are judged.
func markKnownThreats(devices []IntrusionDevice, known []KnownThreat) {
	for i := range devices {
		for j := range devices[i].Threats {
			t := &devices[i].Threats[j]
			for _, k := range known {
				if k.Machine == devices[i].Device && k.Name == t.Name && k.Detected == t.Detected {
					t.Known = k.Why
				}
			}
		}
	}
}

// confirmThreat records why one Defender detection happened, committed and
// pushed in the fleet folder as admins.toml is.
func confirmThreat(opts cli.Options, args []string, out io.Writer) (err error) {
	usage := "lmice intrusion known --threat NAME -d D --detected 'YYYY-MM-DD HH:MM' --why TEXT [--windows] -y (as lmice intrusion lists the detection)"
	t := KnownThreat{Confirmed: time.Now().Format("2006-01-02")}
	windows := false
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--threat" && i+1 < len(args):
			i++
			t.Name = strings.TrimSpace(args[i])
		case args[i] == "--detected" && i+1 < len(args):
			i++
			t.Detected = strings.TrimSpace(args[i])
		case args[i] == "--why" && i+1 < len(args):
			i++
			t.Why = strings.TrimSpace(args[i])
		case args[i] == "--windows":
			windows = true
		default:
			return cli.UsageError(fmt.Sprintf("unexpected %q: %s", args[i], usage))
		}
	}
	if t.Name == "" || strings.ContainsAny(t.Name, "\x00\r\n") || len(t.Name) > 200 {
		return cli.UsageError("which detection? Defender's name for it, as lmice intrusion lists it: " + usage)
	}
	if _, err := time.Parse("2006-01-02 15:04", t.Detected); err != nil {
		return cli.UsageError("when was it detected? --detected as lmice intrusion lists it (YYYY-MM-DD HH:MM; -o json, threats, detected): " + usage)
	}
	if t.Why == "" || strings.ContainsAny(t.Why, "\x00\r\n") || len(t.Why) > 300 {
		return cli.UsageError("--why says what it was and why it is no threat, in one line: " + usage)
	}
	if len(opts.Devices) != 1 {
		return cli.UsageError("which machine? one -d D: " + usage)
	}
	t.Machine = opts.Devices[0]
	if _, machines, err := loadMachinesFrom(opts.Config); err == nil {
		if _, err := findMachine(machines, t.Machine); err != nil {
			return cli.UsageError(err.Error())
		}
	}
	if windows {
		t.Machine += "/windows"
	}
	file, err := threatsFilePath()
	if err != nil {
		return err
	}
	unlock, err := lockFile(file)
	if err != nil {
		return err
	}
	defer unlock()
	raw, err := os.ReadFile(file)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	threats, err := parseKnownThreats(string(raw))
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	var kept []KnownThreat
	for _, old := range threats {
		if old.Machine == t.Machine && old.Name == t.Name && old.Detected == t.Detected {
			if old.Why == t.Why {
				if opts.JSON {
					return cli.WriteJSON(out, map[string]any{"threat": old, "file": file, "changed": false})
				}
				fmt.Fprintf(out, "%s on %s at %s is already explained (%s); nothing to change\n", t.Name, t.Machine, t.Detected, old.Why)
				return nil
			}
			continue
		}
		kept = append(kept, old)
	}
	question := fmt.Sprintf("Record Defender's detection %s on %s at %s as explained (%s), in %s? lmice intrusion then no longer raises that one detection; the same threat detected again, or one Defender did not stop, is still raised.", t.Name, t.Machine, t.Detected, t.Why, file)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("intrusion.threat", question, err) }()
	text := renderKnownThreats(append(kept, t))
	if _, err := parseKnownThreats(text); err != nil {
		return fmt.Errorf("intrusion/threats.toml would not read back (%v); nothing written", err)
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		return err
	}
	dir := filepath.Dir(filepath.Dir(file))
	committed := commitTweaks(dir, file, fmt.Sprintf("intrusion: Defender's %s on %s at %s recorded as explained (lmice intrusion known --threat)", t.Name, t.Machine, t.Detected))
	push := ""
	if committed {
		push = pushTweaks(dir)
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"threat": t, "file": file, "committed": committed, "pushed": push == "pushed", "changed": true})
	}
	fmt.Fprintf(out, "%s on %s at %s recorded as explained (%s) in %s", t.Name, t.Machine, t.Detected, t.Why, file)
	switch {
	case push == "pushed":
		fmt.Fprint(out, ", committed and pushed")
	case push == "failed":
		fmt.Fprint(out, " and committed; the push failed, so it is on this machine only (git push in the fleet folder)")
	case committed:
		fmt.Fprint(out, " and committed")
	}
	fmt.Fprintln(out)
	return nil
}
