// lmice power: each device's power profile (power-profiles-daemon, the
// desktop's own setting) and `lmice power set PROFILE` to change it:
// power-saver keeps a machine cool and quiet and makes long jobs slower,
// performance the opposite. The profile comes from health's probe (in this
// program since health moved to Go); a change runs through `lmice fleet
// exec`, so it is asked for and logged like any other. A Windows PC
// (powerwindows.go) and a Mac (powermac.go) answer with what closing the
// lid does and when they sleep, and take `lid` and `sleep` to change it.
package main

import (
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// The profiles power-profiles-daemon knows; a machine offers some of them.
var powerProfiles = []string{"power-saver", "balanced", "performance"}

type powerRow struct {
	Device    string   `json:"device"`
	Status    string   `json:"status"`
	Profile   string   `json:"profile,omitempty"`
	Available []string `json:"available,omitempty"`
	Detail    string   `json:"detail,omitempty"`
	// Windows: a Windows PC's lid and sleep settings (powerwindows.go).
	Windows *windowsPower `json:"windows,omitempty"`
	// Mac: a Mac's pmset settings (powermac.go).
	Mac      *MacPower     `json:"mac,omitempty"`
	Cinnamon *cinnamonIdle `json:"cinnamon,omitempty"`
}

// cmdPower is `lmice power` in the command table (main.go): its help and how it runs.
var cmdPower = Command{
	Name:       "power",
	About:      "Each device's power profile (power-saver: cool, quiet, slower; balanced; performance), and changing it; on a Windows PC what closing the lid does, when it sleeps, when the screen goes off and when it locks itself, which of these a policy fixes, and `lid` and `sleep` to change the first two for when it is plugged in (a laptop that stays on, lid closed); on a Mac the same from pmset, with what keeps it awake now, `lid` there being macOS's one switch for plugged in and on battery, and `lowpower` its Low Power Mode per power source, each change recorded as a tweak; on Linux, `recover`: whether a machine comes back by itself after a kernel freeze (the lockup panic), a full hang (a hardware watchdog systemd resets) a power cut (the BIOS's After Power Loss, written from Linux where the firmware allows it) and a USB network adapter whose firmware hangs (reset on its USB port by a root timer every minute, at most 3 times an hour; see below), with what a person sets where lmice cannot, exit 4 when a part is off; `recover on` turns the missing parts on, `recover on PART` one of them, each recorded as a tweak with its way back, and a part whose step worked though it is not on yet recorded with what it still needs; a full hang where no watchdog device appears is taken back at once, not left half set; `recover off freeze|hang|adapter` turns that part off again (its settings file moved aside as .bak-DATE, its tweak retired)",
	Details:    "screen [MINUTES|never] changes only the plugged-in display timeout (default 5 minutes) on Windows, macOS or Cinnamon. A Mac also accepts screen --battery (default 3 minutes). On Cinnamon, sleep sets the separate AC idle timeout and lock MINUTES enables the session lock on all power sources. The Cinnamon desktop must be running. On a standalone Windows desktop, lock screen enables locking when the display powers down after restart, with a one-day inactivity fallback.\n\nThe adapter part: a USB network adapter whose firmware hangs keeps its interface up and connected while nothing passes. lmice-netreset, run as root by lmice-netreset.timer every minute, resets it on its USB port, unbinding and binding its USB device as unplugging it would, when its gateway does not answer through it on 2 checks in a row, or on 1 right after the kernel logged a firmware hang for it, or on a second firmware hang within 15 minutes while its gateway still answers (the kernel's words are data, lmicego/adapter-hang.txt), or when NetworkManager fails to connect it 3 times in 20 minutes; at most once every 10 minutes and 3 times an hour, each reset followed by a check that its gateway answers again within 90 s. It never touches another interface, NetworkManager or the machine. Attention records each reset in the change log (no push: a repair is no danger); lmice events counts the kernel's hang lines and the resets; -o json gives each adapter's last check, whether it looks hung, and its resets. recover off adapter stops the timer and keeps it from starting at boot (its files stay, its tweak is retired); the part then reads declined, and recover on alone leaves it off.",
	Example:    "lmice power --fleet; lmice power screen -d D -n; lmice power set power-saver --device D; lmice power lid stay-on; lmice power sleep never; lmice power lowpower on --battery -d MAC; lmice power recover --fleet; lmice power recover on -d D -n; lmice power recover on adapter -d D -y; lmice power recover off adapter -d D -y; lmice power recover off hang -d D -n",
	Changes:    true,
	Data:       dataMachine,
	words:      true,
	options:    "Options: -d D (that device), --fleet (every device), -o json; set power-saver|balanced|performance [--why TEXT]; lid stay-on|sleep|ac-only; sleep never|MINUTES; screen [MINUTES|never] [--battery on a Mac]; lock MINUTES (Cinnamon) | lock screen (Windows desktop); lowpower on|off [--battery|--always]; recover [-d D]... [--fleet]; recover on [freeze|hang|power-cut|adapter] -d D [--why TEXT] -n|-y; recover off freeze|hang|adapter -d D [--why TEXT] -n|-y\n",
	run:        runPower,
	Systems:    []string{"windows", "mac"},
	Controller: true,
}

func runPower(opts cli.Options, out io.Writer) error {
	switch {
	case len(opts.Rest) == 0:
		return showPower(opts, out)
	case opts.Rest[0] == "set" && len(opts.Rest) >= 2:
		words, why, err := macPowerArgs(opts.Rest[1:])
		if err != nil {
			return err
		}
		if len(words) == 1 {
			return setPower(opts, words[0], why, out)
		}
	case opts.Rest[0] == "screen":
		words := opts.Rest
		if len(words) > 1 && words[1] == "--battery" {
			words = slices.Concat([]string{"screen", "3"}, words[1:])
		}
		if len(words) == 1 || words[1] == "--why" {
			words = slices.Concat([]string{"screen", "5"}, words[1:])
		}
		return setWindowsPower(opts, words, out)
	case opts.Rest[0] == "lock":
		return setIdleLock(opts, out)
	case opts.Rest[0] == "lid" || opts.Rest[0] == "sleep":
		return setWindowsPower(opts, opts.Rest, out)
	case opts.Rest[0] == "lowpower":
		return setMacLowPower(opts, opts.Rest, out)
	case opts.Rest[0] == "recover":
		return runPowerRecover(opts, opts.Rest, out)
	}
	return errors.New("usage: lmice power [--device D]... [--fleet] | lmice power set " + strings.Join(powerProfiles, "|") + " [--device D] [--why TEXT] | lmice power screen [MINUTES|never] | on Cinnamon: lmice power lock MINUTES | on a Windows PC or a Mac: lmice power lid stay-on|sleep, lmice power sleep never|MINUTES (a Mac: [--why TEXT], recorded as a tweak) | on a Mac: lmice power lowpower on|off [--battery|--always] | on Linux: lmice power recover [on [PART] -d D | off freeze|hang|adapter -d D])")
}

func setIdleLock(opts cli.Options, out io.Writer) error {
	if opts.Fleet || len(opts.Devices) > 1 || len(opts.Rest) != 2 || opts.Rest[1] == "never" {
		return errors.New("usage: lmice power lock MINUTES (Cinnamon) or lock screen (Windows desktop) -d D")
	}
	this, m, err := oneMachine(opts)
	if err != nil {
		return err
	}
	if m.Windows {
		if opts.Rest[1] != "screen" {
			return errors.New("on a Windows desktop use lmice power lock screen")
		}
		return setWindowsDisplayLock(opts, m, this, out)
	}
	return setLinuxIdle(opts, m, this, opts.Rest, "lock an unattended desktop", out)
}

func showPower(opts cli.Options, out io.Writer) error {
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	targets, err := machinesFor(this, machines, opts)
	if err != nil {
		return err
	}
	// A Windows PC answers with its lid and sleep settings (powerwindows.go),
	// every other machine with its profile, from health's probe.
	rows := make([]powerRow, len(targets))
	var others []string
	for i, m := range targets {
		if !m.Windows {
			others = append(others, m.ID)
			continue
		}
		rows[i] = powerRow{Device: m.ID, Status: "ok"}
		if m.ID != this && m.leftAlone() != "" {
			rows[i].Status, rows[i].Detail = "offline", "offline: "+m.leftAlone()
		} else if p, err := readWindowsPower(m, this); err != nil {
			rows[i].Status, rows[i].Detail = "error", "error: "+err.Error()
		} else {
			rows[i].Windows = &p
		}
	}
	if len(others) > 0 {
		reports, err := healthReports(cli.Options{Devices: others, Config: opts.Config})
		if err != nil {
			return err
		}
		profiles := powerRows(reports)
		for i, m := range targets {
			if !m.Windows {
				rows[i], profiles = profiles[0], profiles[1:]
				switch rows[i].Status {
				case "ok", "warn", "critical":
					if rows[i].Mac == nil && m.Kind != "server" {
						rows[i].Cinnamon, _ = readCinnamonIdle(m, this, "")
					}
				}
			}
		}
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"schema_version": "lmice.power.v1", "devices": rows})
	}
	for _, row := range rows {
		switch {
		case row.Windows != nil:
			fmt.Fprintln(out, textWindowsPower(row.Device, *row.Windows))
		case row.Mac != nil:
			fmt.Fprintln(out, textMacPower(row.Device, *row.Mac))
		case row.Profile != "":
			others := slices.DeleteFunc(slices.Clone(row.Available), func(p string) bool { return p == row.Profile })
			fmt.Fprintf(out, "%-14s %s", row.Device, row.Profile)
			if len(others) > 0 {
				fmt.Fprintf(out, "   (lmice power set %s --device %s)", strings.Join(others, "|"), row.Device)
			}
			fmt.Fprintln(out)
		default:
			fmt.Fprintf(out, "%-14s %s\n", row.Device, row.Detail)
		}
		if p := row.Cinnamon; p != nil {
			fmt.Fprintf(out, "               Cinnamon on AC: screen off %s, idle sleep timeout %s, session lock %s\n", idle(p.Screen), idle(p.Sleep), p.lockText())
		}
	}
	return nil
}

// powerRows turns health reports into one row per device.
func powerRows(reports []HealthReport) []powerRow {
	rows := make([]powerRow, 0, len(reports))
	for _, r := range reports {
		row := powerRow{Device: r.Device, Status: r.Status}
		switch {
		case r.Power != nil:
			row.Profile, row.Available = r.Power.Profile, r.Power.Available
		case r.MacPower != nil:
			row.Mac = r.MacPower
		case r.Status == "offline" || r.Status == "error" || r.Status == "locked":
			row.Detail = r.Status + ": " + r.Detail
		default:
			row.Detail = "no power profiles here (power-profiles-daemon is not installed)"
		}
		rows = append(rows, row)
	}
	return rows
}

func setPower(opts cli.Options, profile, why string, out io.Writer) (err error) {
	if !slices.Contains(powerProfiles, profile) {
		return fmt.Errorf("%q is not a power profile: %s", profile, strings.Join(powerProfiles, ", "))
	}
	if len(opts.Devices) > 1 || opts.Fleet {
		return errors.New("lmice power set changes one device: --device D")
	}
	// The device's own name, for fleet exec and the log.
	reports, err := healthReports(opts)
	if err != nil {
		return err
	}
	report := reports[0]
	if report.Power == nil {
		return fmt.Errorf("%s: %s", report.Device, powerRows(reports)[0].Detail)
	}
	if !slices.Contains(report.Power.Available, profile) {
		return fmt.Errorf("%s offers %s, not %s", report.Device, strings.Join(report.Power.Available, ", "), profile)
	}
	if report.Power.Profile == profile {
		fmt.Fprintf(out, "%s: already %s\n", report.Device, profile)
		return nil
	}
	question := fmt.Sprintf("Set %s's power profile from %s to %s?", report.Device, report.Power.Profile, profile)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("power.set", question, err) }()
	// From a desktop session the daemon allows it; over SSH only root may.
	// Over the fleet's own SSH, as the probes, not through `lmice fleet
	// exec`: that is off for a device whose data stays on it (ADR 0120), and
	// this change is recorded here (changes.RecordApproved).
	script := "powerprofilesctl set " + profile + " 2>/dev/null || sudo -n powerprofilesctl set " + profile + "; powerprofilesctl get"
	this, m, err := oneMachine(cli.Options{Devices: []string{report.Device}, Config: opts.Config})
	if err != nil {
		return err
	}
	output, r, err := scriptOn(m, this, script, "", 60*time.Second)
	now := lastLine(output)
	if err != nil || now != profile {
		return fmt.Errorf("%s: the profile did not change (now %q): %v %s", report.Device, now, err, strings.TrimSpace(r.Stderr))
	}
	// A change from a stock install has a name and a reason (ADR 0112), as
	// lid and sleep on a Windows PC or a Mac: the tweak power-profile, with
	// the way back.
	t := Tweak{Name: "power-profile", What: fmt.Sprintf("power profile %s (lmice power set %s); before: %s", now, now, report.Power.Profile),
		Why: why, Since: backupDate(), Undo: fmt.Sprintf("lmice power set %s -d %s -y", report.Power.Profile, m.ID)}
	saved := saveTweak(m.ID, t, "lmice power", true)
	if opts.JSON {
		return cli.WriteJSON(out, map[string]string{"device": report.Device, "profile": now, "was": report.Power.Profile, "tweak": t.Name, "recorded": saved})
	}
	fmt.Fprintf(out, "%s: power profile %s (was %s); it stays after restarts; tweak %s %s\n", report.Device, now, report.Power.Profile, t.Name, saved)
	return nil
}

// lmiceJSON runs a read-only lmice command and returns its JSON.
func lmiceJSON(args ...string) ([]byte, error) {
	if platform.GoOnly() {
		// lmice.exe, or lmice on macOS, would find itself as "lmice".
		return nil, errNoRust
	}
	cmd := exec.Command(lmiceBinary(), append(args, "--format", "json")...)
	cmd.Stderr = io.Discard
	raw, err := cmd.Output()
	if len(raw) == 0 && err != nil {
		return nil, fmt.Errorf("lmice %s: %w", strings.Join(args, " "), err)
	}
	return raw, nil
}

// lastLine is the last non-empty line, ignoring the header and audit lines
// older lmice versions added to fleet exec's output (it runs like ssh since
// ADR 0111).
func lastLine(text string) string {
	last := ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.Contains(line, "[success]") && !strings.HasPrefix(line, "audit:") {
			last = line
		}
	}
	return last
}
