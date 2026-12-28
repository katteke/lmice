package main

// CLI dispatch for `lmice fleet capture|schedule|diff|apply|restore|rebuild`.

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/platform"
)

// fleetCmdMessage is the one-line JSON shape for `lmice fleet schedule` and
// `lmice fleet restore`, matching Rust's app::say (`linuxmice.message.v1`).
type fleetCmdMessage struct {
	SchemaVersion string `json:"schema_version"`
	Detail        string `json:"detail"`
}

func emitFleetFileMessage(opts cli.Options, out io.Writer, line string) error {
	if opts.JSON {
		return cli.WriteJSON(out, fleetCmdMessage{SchemaVersion: "linuxmice.message.v1", Detail: line})
	}
	_, err := fmt.Fprintln(out, line)
	return err
}

// fleetDeviceNeeded enforces `-d DEVICE` (refusing the retired positional
// device form and old confirm/preview words, ADR 0111).
func fleetDeviceNeeded(flagDev, posWord, form string) (string, error) {
	if posWord == "confirm" || posWord == "preview" {
		want := "-n"
		if posWord == "confirm" {
			want = "-y"
		}
		return "", cli.UsageError(fmt.Sprintf("`%s` is not a device: did you mean %s? (ADR 0111)", posWord, want))
	}
	if posWord != "" {
		return "", cli.UsageError(fmt.Sprintf("the device goes after -d: `%s` (the older form with the device as a word was taken out, ADR 0111)",
			strings.Replace(form, "-d D", "-d "+posWord, 1)))
	}
	if flagDev == "" {
		return "", cli.UsageError("name the device: " + form)
	}
	return flagDev, nil
}

// fleetRestoreDataBoundary refuses `lmice fleet restore` when any named device
// (target, --as role, or this device) keeps its data local (ADR 0120).
func fleetRestoreDataBoundary(target, roleOf string) error {
	this := platform.DeviceName("")
	check := func(dev string) error {
		if dev == "" || !fleetDeviceStays(dev) {
			return nil
		}
		source := "in the fleet file"
		if dev == this && dataMarkedHere() {
			fileMarks := false
			if l, err := loadFleetFile(); err == nil {
				for _, d := range l.File.Device {
					if d.Name == dev && d.Data == fleetfile.DataLocal {
						fileMarks = true
						break
					}
				}
			}
			if !fileMarks {
				source = "in this device's ~/.config/linuxmice/data.toml"
			}
		}
		return fmt.Errorf(`%s keeps its data on it (data = "local" %s): `+"`lmice fleet restore`"+` copies data between devices, so it does not run with %s at either end. Nothing was read or copied. lmice still manages %s: lmice health -d %s, lmice inventory -d %s, lmice services -d %s, lmice tweaks -d %s`,
			dev, source, dev, dev, dev, dev, dev, dev)
	}
	for _, dev := range []string{target, roleOf, this} {
		if err := check(dev); err != nil {
			return err
		}
	}
	return nil
}

func runFleetCapture(opts cli.Options, words []string, out io.Writer) error {
	if opts.Fleet {
		return cli.UsageError("lmice fleet capture captures every device by default (or -d DEVICE...); no --fleet")
	}
	commit := false
	for _, w := range words {
		switch w {
		case "--commit":
			commit = true
		default:
			return cli.UsageError(fmt.Sprintf("lmice fleet capture: unexpected %q (lmice fleet capture [-d DEVICE]... [--commit])", w))
		}
	}
	if opts.DryRun {
		plan, err := fleetCapturePlan(opts.Devices, commit)
		if err != nil {
			return err
		}
		return cli.Approve(opts, plan)
	}
	report, err := fleetCaptureAndRecord(opts.Devices, commit)
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err = fmt.Fprintln(out, textFleetCapture(report))
	return err
}

func runFleetSchedule(opts cli.Options, words []string, out io.Writer) error {
	if len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("lmice fleet schedule runs on this device only: no -d or --fleet")
	}
	if len(words) != 1 || (words[0] != "on" && words[0] != "off") {
		return cli.UsageError("lmice fleet schedule on|off [-n | -y]")
	}
	on := words[0] == "on"
	scheduled := fleetScheduled()
	if !on && scheduled != nil && !*scheduled {
		return emitFleetFileMessage(opts, out, "nightly capture is off already; nothing to do")
	}
	var question string
	if on {
		already := ""
		if scheduled != nil && *scheduled {
			already = " (it is on already: its units are written again, and the same text changes nothing)"
		}
		question = fmt.Sprintf("Capture and commit the fleet every night on this device%s?", already)
	} else {
		question = "Stop the nightly fleet capture on this device?"
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	res, err := fleetSchedule(on)
	changes.RecordApproved("fleet.schedule", question, err)
	if err != nil {
		return err
	}
	return emitFleetFileMessage(opts, out, res)
}

func runFleetDiff(opts cli.Options, words []string, out io.Writer) error {
	if opts.Fleet {
		return cli.UsageError("lmice fleet diff checks every device by default (or -d DEVICE...); no --fleet")
	}
	if len(words) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice fleet diff: unexpected %q (lmice fleet diff [-d DEVICE]... [-o json])", words[0]))
	}
	report, err := fleetDiff(opts.Devices)
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err = fmt.Fprintln(out, textFleetDiff(report))
	return err
}

func runFleetApply(opts cli.Options, words []string, out io.Writer) error {
	if opts.Fleet {
		return cli.UsageError("lmice fleet apply takes one device (-d DEVICE)")
	}
	roleOf := ""
	drill := false
	for i := 0; i < len(words); i++ {
		switch {
		case words[i] == "--as" && i+1 < len(words):
			i++
			roleOf = words[i]
		case strings.HasPrefix(words[i], "--as="):
			roleOf = strings.TrimPrefix(words[i], "--as=")
		case words[i] == "--drill":
			drill = true
		default:
			return cli.UsageError(fmt.Sprintf("lmice fleet apply: unexpected %q (lmice fleet apply -d DEVICE [--as DEVICE] [--drill] [-n | -y])", words[i]))
		}
	}
	if len(opts.Devices) != 1 {
		return cli.UsageError("name one device: lmice fleet apply -d DEVICE [--as DEVICE] [--drill]")
	}
	report, err := fleetApply(opts, opts.Devices[0], roleOf, drill)
	if err != nil {
		return err
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, report); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintln(out, textFleetRun(report)); err != nil {
			return err
		}
	}
	if report.Status != "ok" {
		return cli.RemoteExit{Code: 1}
	}
	return nil
}

func runFleetRestore(opts cli.Options, words []string, out io.Writer) error {
	if opts.Fleet {
		return cli.UsageError("lmice fleet restore takes one device (-d DEVICE)")
	}
	roleOf := ""
	drill := false
	script := false
	posTarget := ""
	for i := 0; i < len(words); i++ {
		switch {
		case words[i] == "--as" && i+1 < len(words):
			i++
			roleOf = words[i]
		case strings.HasPrefix(words[i], "--as="):
			roleOf = strings.TrimPrefix(words[i], "--as=")
		case words[i] == "--drill":
			drill = true
		case words[i] == "--script":
			script = true
		case !strings.HasPrefix(words[i], "-") && posTarget == "":
			posTarget = words[i]
		default:
			return cli.UsageError(fmt.Sprintf("lmice fleet restore: unexpected %q (lmice fleet restore -d DEVICE --as DEVICE [--drill] [--script])", words[i]))
		}
	}
	if roleOf == "" {
		return cli.UsageError("lmice fleet restore needs --as DEVICE: lmice fleet restore -d D --as D2")
	}
	flagDev := ""
	if len(opts.Devices) > 1 {
		return cli.UsageError("lmice fleet restore takes one device (-d DEVICE)")
	}
	if len(opts.Devices) == 1 {
		flagDev = opts.Devices[0]
	}
	if err := fleetRestoreDataBoundary(flagDev, roleOf); err != nil {
		return err
	}
	if script {
		text, err := fleetRestoreScriptFor(roleOf, drill)
		if err != nil {
			return err
		}
		_, err = io.WriteString(out, text)
		return err
	}
	target, err := fleetDeviceNeeded(flagDev, posTarget, "lmice fleet restore -d D --as D2")
	if err != nil {
		return err
	}
	if err := fleetRestoreDataBoundary(target, roleOf); err != nil {
		return err
	}
	res, err := fleetRestore(opts, target, roleOf, drill)
	if err != nil {
		return err
	}
	return emitFleetFileMessage(opts, out, res)
}

func runFleetRebuild(opts cli.Options, words []string, out io.Writer) error {
	if opts.Fleet {
		return cli.UsageError("lmice fleet rebuild takes one device (-d DEVICE)")
	}
	roleOf := ""
	drill := false
	keep := false
	posTarget := ""
	for i := 0; i < len(words); i++ {
		switch {
		case words[i] == "--as" && i+1 < len(words):
			i++
			roleOf = words[i]
		case strings.HasPrefix(words[i], "--as="):
			roleOf = strings.TrimPrefix(words[i], "--as=")
		case words[i] == "--drill":
			drill = true
		case words[i] == "--keep":
			keep = true
		case !strings.HasPrefix(words[i], "-") && posTarget == "":
			posTarget = words[i]
		default:
			return cli.UsageError(fmt.Sprintf("lmice fleet rebuild: unexpected %q (lmice fleet rebuild -d DEVICE --as DEVICE [--drill [--keep]])", words[i]))
		}
	}
	if roleOf == "" {
		return cli.UsageError("lmice fleet rebuild needs --as DEVICE: lmice fleet rebuild -d D --as D2")
	}
	if keep && !drill {
		return cli.UsageError("--keep goes with --drill: lmice fleet rebuild -d D --as D2 --drill --keep")
	}
	flagDev := ""
	if len(opts.Devices) > 1 {
		return cli.UsageError("lmice fleet rebuild takes one device (-d DEVICE)")
	}
	if len(opts.Devices) == 1 {
		flagDev = opts.Devices[0]
	}
	target, err := fleetDeviceNeeded(flagDev, posTarget, "lmice fleet rebuild -d D --as D2")
	if err != nil {
		return err
	}
	report, err := fleetRebuild(opts, target, roleOf, drill, keep)
	if err != nil {
		return err
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, report); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintln(out, textFleetRun(report)); err != nil {
			return err
		}
	}
	if report.Status != "ok" {
		return cli.RemoteExit{Code: 1}
	}
	return nil
}

// fleetRestoreDataCheckError is exported for tests verifying error wrapping.
var _ = errors.New
