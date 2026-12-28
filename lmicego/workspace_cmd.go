package main

// `lmice workspace` CLI dispatch, flag parsing, data boundary checks,
// approvals, change logging, and text presentation.

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"unicode"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

var cmdWorkspace = Command{
	Name:    "workspace",
	About:   "Work across devices: map, diff, retire, carry, switch and sync",
	Details: "Compare and move repositories and folders across enrolled fleet devices without deleting anything.\n\nSubcommands:\n  manifest   Emit the exact local continuity manifest for an endpoint\n  retire     Check whether a device can be shut down without losing work\n  carry      Move everything that exists only on a device onto its successor\n  map        Show which repositories and folders exist on which devices and how they relate\n  diff       Show what differs between two devices' copies of one repository or folder\n  switch     Move today's work to another device and continue there\n  sync       Keep two devices level in both directions",
	Example: "lmice workspace map; lmice workspace diff me/project --between laptop server1; lmice workspace retire -d server2 --to server1",
	Changes: true,
	Data:    dataShows,
	words:   true,
	options: "Subcommands:\n" +
		"  manifest [--root PATH]... [--details] [--fast]\n" +
		"  retire -d DEVICE --to DEVICE [--root ~/PATH]... [--skip ~/PATH]... [--config FILE] [--details] [--no-services]\n" +
		"  carry -d DEVICE --to DEVICE [--root ~/PATH]... [--skip ~/PATH]... [--config FILE] [--replace-older] [-y|-n]\n" +
		"  map [-d DEVICE]... [--root ~/PATH]... [--config FILE]\n" +
		"  diff LOCATION --between A B [--patch] [--root ~/PATH]... [--config FILE]\n" +
		"  switch TO [--from DEVICE] [--root ~/PATH]... [--config FILE] [-y|-n]\n" +
		"  sync A [B] [--root ~/PATH]... [--skip ~/PATH]... [--config FILE] [--carry-wip] [--code-only] [-y|-n]\n" +
		"Shared options: -o/--format json, -y/--yes (approve a change), -n/--dry-run (show the plan, change nothing)\n",
	run: runWorkspace,
}

// runWorkspace handles `lmice workspace <subcommand> ...`.
func runWorkspace(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) == 0 {
		return cli.UsageError("lmice workspace needs a subcommand: manifest, retire, carry, map, diff, switch or sync (`lmice help workspace` lists them)")
	}
	sub := opts.Rest[0]
	rest := opts.Rest[1:]
	switch sub {
	case "manifest":
		return runWorkspaceManifest(opts, rest, out)
	case "retire":
		return runWorkspaceRetire(opts, rest, out)
	case "carry":
		return runWorkspaceCarry(opts, rest, out)
	case "map":
		return runWorkspaceMap(opts, rest, out)
	case "diff":
		return runWorkspaceDiff(opts, rest, out)
	case "switch":
		return runWorkspaceSwitch(opts, rest, out)
	case "sync":
		return runWorkspaceSync(opts, rest, out)
	default:
		return cli.UsageError(fmt.Sprintf("unknown workspace subcommand %q: manifest, retire, carry, map, diff, switch or sync", sub))
	}
}

func wsCheckLocalShowsBoundary(config, cmdName string) error {
	if !overSSH() {
		return nil
	}
	if dataMarkedHere() {
		return errors.New(dataRefusal(dataShows, cmdName, platform.DeviceName(""), true))
	}
	this, machines, err := loadMachinesFrom(config)
	if err != nil {
		return nil
	}
	for _, m := range machines {
		if m.ID == this && m.Data == dataLocal {
			return errors.New(dataRefusal(dataShows, cmdName, m.ID, true))
		}
	}
	return nil
}

func wsCheckDevicesBoundary(config, data, cmdName string, devices ...string) error {
	for _, d := range devices {
		if d == "" {
			continue
		}
		if err := checkTargetDataBoundary(config, data, cmdName, d); err != nil {
			return err
		}
	}
	return nil
}

// wsDeviceNeeded enforces ADR 0111: -d/--device is required, and a bare
// positional device is rejected with a hint pointing to -d.
func wsDeviceNeeded(devices []string, positional, form string) (string, error) {
	if len(devices) > 1 {
		return "", cli.UsageError(fmt.Sprintf("take at most one -d/--device: `%s`", form))
	}
	if len(devices) == 1 && positional != "" {
		return "", cli.UsageError(fmt.Sprintf("device named twice; use `%s`", strings.ReplaceAll(form, "-d D", "-d "+devices[0])))
	}
	if len(devices) == 1 {
		return devices[0], nil
	}
	if positional != "" {
		return "", cli.UsageError(fmt.Sprintf("the device goes after -d: `%s` (the older form with the device as a word was taken out, ADR 0111)", strings.ReplaceAll(form, "-d D", "-d "+positional)))
	}
	return "", cli.UsageError(fmt.Sprintf("missing -d/--device: `%s`", form))
}

func runWorkspaceManifest(opts cli.Options, rest []string, out io.Writer) error {
	if opts.Fleet || len(opts.Devices) > 0 {
		return cli.UsageError("lmice workspace manifest runs on this device only")
	}
	var roots []string
	var details, fast bool
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		switch {
		case arg == "--details":
			details = true
		case arg == "--fast":
			fast = true
		case arg == "--root":
			if i+1 >= len(rest) {
				return cli.UsageError("--root needs a path")
			}
			i++
			roots = append(roots, rest[i])
		case strings.HasPrefix(arg, "--root="):
			roots = append(roots, strings.TrimPrefix(arg, "--root="))
		default:
			return cli.UsageError(fmt.Sprintf("lmice workspace manifest: unexpected %q", arg))
		}
	}
	if err := wsCheckLocalShowsBoundary(opts.Config, "workspace manifest"); err != nil {
		return err
	}
	manifest, err := wsCollectManifest(roots, details, fast)
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, manifest)
	}
	_, err = fmt.Fprintln(out, formatWorkspaceManifest(&manifest))
	return err
}

func runWorkspaceRetire(opts cli.Options, rest []string, out io.Writer) error {
	if opts.Fleet {
		return cli.UsageError("lmice workspace retire takes -d DEVICE --to DEVICE")
	}
	var successor, positional string
	var roots, skip []string
	var details, noServices bool
	cfg := opts.Config
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		switch {
		case arg == "--to":
			if i+1 >= len(rest) {
				return cli.UsageError("--to needs a device")
			}
			i++
			successor = rest[i]
		case strings.HasPrefix(arg, "--to="):
			successor = strings.TrimPrefix(arg, "--to=")
		case arg == "--root":
			if i+1 >= len(rest) {
				return cli.UsageError("--root needs a path")
			}
			i++
			roots = append(roots, rest[i])
		case strings.HasPrefix(arg, "--root="):
			roots = append(roots, strings.TrimPrefix(arg, "--root="))
		case arg == "--skip":
			if i+1 >= len(rest) {
				return cli.UsageError("--skip needs a path")
			}
			i++
			skip = append(skip, rest[i])
		case strings.HasPrefix(arg, "--skip="):
			skip = append(skip, strings.TrimPrefix(arg, "--skip="))
		case arg == "--config":
			if i+1 >= len(rest) {
				return cli.UsageError("--config needs a path")
			}
			i++
			cfg = rest[i]
		case strings.HasPrefix(arg, "--config="):
			cfg = strings.TrimPrefix(arg, "--config=")
		case arg == "--details":
			details = true
		case arg == "--no-services":
			noServices = true
		case strings.HasPrefix(arg, "-"):
			return cli.UsageError(fmt.Sprintf("lmice workspace retire: unknown option %q", arg))
		default:
			if positional != "" {
				return cli.UsageError(fmt.Sprintf("lmice workspace retire: unexpected %q", arg))
			}
			positional = arg
		}
	}
	device, err := wsDeviceNeeded(opts.Devices, positional, "lmice workspace retire -d D --to D2")
	if err != nil {
		return err
	}
	if successor == "" {
		return cli.UsageError("lmice workspace retire needs --to DEVICE")
	}
	if err := wsCheckDevicesBoundary(cfg, dataShows, "workspace retire", device, successor); err != nil {
		return err
	}
	report, err := wsRetireReadiness(RetireOptions{
		Config:    cfg,
		Device:    device,
		Successor: successor,
		Roots:     roots,
		Details:   details,
		Services:  !noServices,
		Skip:      skip,
	})
	if err != nil {
		return err
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, report); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintln(out, formatWorkspaceRetire(&report)); err != nil {
			return err
		}
	}
	if !report.Ready {
		return cli.ErrFound
	}
	return nil
}

func runWorkspaceCarry(opts cli.Options, rest []string, out io.Writer) (err error) {
	if opts.Fleet {
		return cli.UsageError("lmice workspace carry takes -d DEVICE --to DEVICE")
	}
	var successor, positional string
	var roots, skip []string
	var replaceOlder bool
	cfg := opts.Config
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		switch {
		case arg == "--to":
			if i+1 >= len(rest) {
				return cli.UsageError("--to needs a device")
			}
			i++
			successor = rest[i]
		case strings.HasPrefix(arg, "--to="):
			successor = strings.TrimPrefix(arg, "--to=")
		case arg == "--root":
			if i+1 >= len(rest) {
				return cli.UsageError("--root needs a path")
			}
			i++
			roots = append(roots, rest[i])
		case strings.HasPrefix(arg, "--root="):
			roots = append(roots, strings.TrimPrefix(arg, "--root="))
		case arg == "--skip":
			if i+1 >= len(rest) {
				return cli.UsageError("--skip needs a path")
			}
			i++
			skip = append(skip, rest[i])
		case strings.HasPrefix(arg, "--skip="):
			skip = append(skip, strings.TrimPrefix(arg, "--skip="))
		case arg == "--config":
			if i+1 >= len(rest) {
				return cli.UsageError("--config needs a path")
			}
			i++
			cfg = rest[i]
		case strings.HasPrefix(arg, "--config="):
			cfg = strings.TrimPrefix(arg, "--config=")
		case arg == "--replace-older":
			replaceOlder = true
		case strings.HasPrefix(arg, "-"):
			return cli.UsageError(fmt.Sprintf("lmice workspace carry: unknown option %q", arg))
		default:
			if positional != "" {
				return cli.UsageError(fmt.Sprintf("lmice workspace carry: unexpected %q", arg))
			}
			positional = arg
		}
	}
	device, err := wsDeviceNeeded(opts.Devices, positional, "lmice workspace carry -d D --to D2")
	if err != nil {
		return err
	}
	if successor == "" {
		return cli.UsageError("lmice workspace carry needs --to DEVICE")
	}
	if err := wsCheckDevicesBoundary(cfg, dataMoves, "workspace carry", device, successor); err != nil {
		return err
	}
	question := fmt.Sprintf("Carry what exists only on %s onto %s? Nothing is deleted.", device, successor)
	aerr := cli.Approve(opts, question)
	if errors.Is(aerr, cli.ErrDeclined) {
		return errors.New("nothing changed")
	}
	execute := aerr == nil
	if errors.Is(aerr, cli.ErrPlanned) {
		cli.PendingPlan = nil
	}
	if execute {
		defer func() { changes.RecordApproved("workspace.carry", question, err) }()
	}
	report, err := wsCarryWorkspace(CarryOptions{
		Config:       cfg,
		Device:       device,
		Successor:    successor,
		Roots:        roots,
		Skip:         skip,
		ReplaceOlder: replaceOlder,
		Execute:      execute,
	})
	if err != nil {
		return err
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, report); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintln(out, formatWorkspaceCarry(&report)); err != nil {
			return err
		}
	}
	if !execute {
		if errors.Is(aerr, cli.ErrNeedsApproval) {
			return cli.Answered{Err: cli.ErrNeedsApproval}
		}
		return cli.ErrPlanned
	}
	if report.ReadyAfter != nil && !*report.ReadyAfter {
		return cli.ErrFound
	}
	return nil
}

func runWorkspaceMap(opts cli.Options, rest []string, out io.Writer) error {
	var roots []string
	cfg := opts.Config
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		switch {
		case arg == "--root":
			if i+1 >= len(rest) {
				return cli.UsageError("--root needs a path")
			}
			i++
			roots = append(roots, rest[i])
		case strings.HasPrefix(arg, "--root="):
			roots = append(roots, strings.TrimPrefix(arg, "--root="))
		case arg == "--config":
			if i+1 >= len(rest) {
				return cli.UsageError("--config needs a path")
			}
			i++
			cfg = rest[i]
		case strings.HasPrefix(arg, "--config="):
			cfg = strings.TrimPrefix(arg, "--config=")
		default:
			return cli.UsageError(fmt.Sprintf("lmice workspace map: unexpected %q", arg))
		}
	}
	devices := slices.Clone(opts.Devices)
	if len(devices) > 0 {
		if err := wsCheckDevicesBoundary(cfg, dataShows, "workspace map", devices...); err != nil {
			return err
		}
	} else {
		if err := wsCheckLocalShowsBoundary(cfg, "workspace map"); err != nil {
			return err
		}
	}
	wm, err := wsWorkspaceMap(MapOptions{
		Config:  cfg,
		Devices: devices,
		Roots:   roots,
	})
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, wm)
	}
	_, err = fmt.Fprintln(out, formatWorkspaceMap(&wm))
	return err
}

func runWorkspaceDiff(opts cli.Options, rest []string, out io.Writer) error {
	if opts.Fleet || len(opts.Devices) > 0 {
		return cli.UsageError("lmice workspace diff uses --between A B instead of -d/--device")
	}
	var location string
	var between, roots []string
	var patch bool
	cfg := opts.Config
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		switch {
		case arg == "--between":
			if i+2 >= len(rest) {
				return cli.UsageError("--between takes exactly two devices")
			}
			between = append(between, rest[i+1], rest[i+2])
			i += 2
		case arg == "--patch":
			patch = true
		case arg == "--root":
			if i+1 >= len(rest) {
				return cli.UsageError("--root needs a path")
			}
			i++
			roots = append(roots, rest[i])
		case strings.HasPrefix(arg, "--root="):
			roots = append(roots, strings.TrimPrefix(arg, "--root="))
		case arg == "--config":
			if i+1 >= len(rest) {
				return cli.UsageError("--config needs a path")
			}
			i++
			cfg = rest[i]
		case strings.HasPrefix(arg, "--config="):
			cfg = strings.TrimPrefix(arg, "--config=")
		case strings.HasPrefix(arg, "-"):
			return cli.UsageError(fmt.Sprintf("lmice workspace diff: unknown option %q", arg))
		default:
			if location != "" {
				return cli.UsageError(fmt.Sprintf("lmice workspace diff: unexpected %q", arg))
			}
			location = arg
		}
	}
	if location == "" {
		return cli.UsageError("lmice workspace diff needs LOCATION --between A B")
	}
	if len(between) != 2 {
		return cli.UsageError("--between takes exactly two devices")
	}
	if err := wsCheckDevicesBoundary(cfg, dataShows, "workspace diff", between...); err != nil {
		return err
	}
	diff, err := wsLocationDiff(LocationDiffOptions{
		Config:   cfg,
		Location: location,
		Between:  between,
		Patch:    patch,
		Roots:    roots,
	})
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, diff)
	}
	_, err = fmt.Fprintln(out, formatWorkspaceLocationDiff(&diff))
	return err
}

func runWorkspaceSwitch(opts cli.Options, rest []string, out io.Writer) (err error) {
	if opts.Fleet || len(opts.Devices) > 0 {
		return cli.UsageError("lmice workspace switch takes TO [--from DEVICE]")
	}
	var to, from string
	var roots []string
	cfg := opts.Config
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		switch {
		case arg == "--from":
			if i+1 >= len(rest) {
				return cli.UsageError("--from needs a device")
			}
			i++
			from = rest[i]
		case strings.HasPrefix(arg, "--from="):
			from = strings.TrimPrefix(arg, "--from=")
		case arg == "--root":
			if i+1 >= len(rest) {
				return cli.UsageError("--root needs a path")
			}
			i++
			roots = append(roots, rest[i])
		case strings.HasPrefix(arg, "--root="):
			roots = append(roots, strings.TrimPrefix(arg, "--root="))
		case arg == "--config":
			if i+1 >= len(rest) {
				return cli.UsageError("--config needs a path")
			}
			i++
			cfg = rest[i]
		case strings.HasPrefix(arg, "--config="):
			cfg = strings.TrimPrefix(arg, "--config=")
		case strings.HasPrefix(arg, "-"):
			return cli.UsageError(fmt.Sprintf("lmice workspace switch: unknown option %q", arg))
		default:
			if to != "" {
				return cli.UsageError(fmt.Sprintf("lmice workspace switch: unexpected %q", arg))
			}
			to = arg
		}
	}
	if to == "" {
		return cli.UsageError("lmice workspace switch needs TO")
	}
	if err := wsCheckDevicesBoundary(cfg, dataMoves, "workspace switch", from, to); err != nil {
		return err
	}
	question := fmt.Sprintf("Move today's work to %s? Nothing is deleted.", to)
	aerr := cli.Approve(opts, question)
	if errors.Is(aerr, cli.ErrDeclined) {
		return errors.New("nothing changed")
	}
	execute := aerr == nil
	if errors.Is(aerr, cli.ErrPlanned) {
		cli.PendingPlan = nil
	}
	if execute {
		defer func() { changes.RecordApproved("workspace.switch", question, err) }()
	}
	report, err := wsSwitchWorkspace(SwitchOptions{
		Config:  cfg,
		To:      to,
		From:    from,
		Roots:   roots,
		Execute: execute,
	})
	if err != nil {
		return err
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, report); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintln(out, formatWorkspaceSwitch(&report)); err != nil {
			return err
		}
	}
	if !execute {
		if errors.Is(aerr, cli.ErrNeedsApproval) {
			return cli.Answered{Err: cli.ErrNeedsApproval}
		}
		return cli.ErrPlanned
	}
	return nil
}

func runWorkspaceSync(opts cli.Options, rest []string, out io.Writer) (err error) {
	if opts.Fleet || len(opts.Devices) > 0 {
		return cli.UsageError("lmice workspace sync takes A [B]")
	}
	var first, second string
	var roots, skip []string
	var carryWip, codeOnly bool
	cfg := opts.Config
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		switch {
		case arg == "--root":
			if i+1 >= len(rest) {
				return cli.UsageError("--root needs a path")
			}
			i++
			roots = append(roots, rest[i])
		case strings.HasPrefix(arg, "--root="):
			roots = append(roots, strings.TrimPrefix(arg, "--root="))
		case arg == "--skip":
			if i+1 >= len(rest) {
				return cli.UsageError("--skip needs a path")
			}
			i++
			skip = append(skip, rest[i])
		case strings.HasPrefix(arg, "--skip="):
			skip = append(skip, strings.TrimPrefix(arg, "--skip="))
		case arg == "--config":
			if i+1 >= len(rest) {
				return cli.UsageError("--config needs a path")
			}
			i++
			cfg = rest[i]
		case strings.HasPrefix(arg, "--config="):
			cfg = strings.TrimPrefix(arg, "--config=")
		case arg == "--carry-wip":
			carryWip = true
		case arg == "--code-only":
			codeOnly = true
		case strings.HasPrefix(arg, "-"):
			return cli.UsageError(fmt.Sprintf("lmice workspace sync: unknown option %q", arg))
		default:
			if first == "" {
				first = arg
			} else if second == "" {
				second = arg
			} else {
				return cli.UsageError(fmt.Sprintf("lmice workspace sync: unexpected %q", arg))
			}
		}
	}
	if first == "" {
		return cli.UsageError("lmice workspace sync needs A [B]")
	}
	if err := wsCheckDevicesBoundary(cfg, dataMoves, "workspace sync", first, second); err != nil {
		return err
	}
	peerLabel := second
	if peerLabel == "" {
		peerLabel = "its pair"
	}
	codeOnlySuffix := ""
	if codeOnly {
		codeOnlySuffix = " (commits only: fast-forwards, no files)"
	}
	question := fmt.Sprintf("Sync %s and %s both ways%s? Nothing is deleted.", first, peerLabel, codeOnlySuffix)
	aerr := cli.Approve(opts, question)
	if errors.Is(aerr, cli.ErrDeclined) {
		return errors.New("nothing changed")
	}
	execute := aerr == nil
	if errors.Is(aerr, cli.ErrPlanned) {
		cli.PendingPlan = nil
	}
	if execute {
		defer func() { changes.RecordApproved("workspace.sync", question, err) }()
	}
	report, err := wsSyncWorkspaces(SyncOptions{
		Config:   cfg,
		First:    first,
		Second:   second,
		Roots:    roots,
		Skip:     skip,
		CarryWip: carryWip,
		CodeOnly: codeOnly,
		Execute:  execute,
	})
	if err != nil {
		return err
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, report); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintln(out, formatWorkspaceSync(&report)); err != nil {
			return err
		}
	}
	if !execute {
		if errors.Is(aerr, cli.ErrNeedsApproval) {
			return cli.Answered{Err: cli.ErrNeedsApproval}
		}
		return cli.ErrPlanned
	}
	if report.InSync != nil && !*report.InSync {
		return cli.ErrFound
	}
	return nil
}

// --- Text Presentation (matching crates/lmice/src/interfaces/presentation/workspace.rs) ---

func formatWorkspaceManifest(m *WorkspaceManifest) string {
	roots := "none"
	if len(m.Roots) > 0 {
		parts := make([]string, len(m.Roots))
		for i, r := range m.Roots {
			parts[i] = fmt.Sprintf("%s (%s)", r.ID, r.Kind)
		}
		roots = strings.Join(parts, ", ")
	}
	warnings := "none"
	if len(m.Warnings) > 0 {
		warnings = strings.Join(m.Warnings, "; ")
	}
	pkgMgr := "unavailable"
	if m.PackageManager != nil {
		pkgMgr = *m.PackageManager
	}
	return fmt.Sprintf(
		"lmice workspace manifest: %s\nDevice: %s\nRoots: %s\nEntries: %d (%d files, %d directories)\nBytes: %d\nRepositories: %d\nPackage manager: %s\nDeclared packages: %d\nInstalled packages: %d\nComplete: %t\nWarnings: %s",
		m.SchemaVersion,
		m.Device,
		roots,
		m.EntryCount,
		m.FileCount,
		m.DirectoryCount,
		m.ByteCount,
		m.RepositoryCount,
		pkgMgr,
		m.DeclaredPackageCount,
		m.InstalledPackageCount,
		m.Complete,
		warnings,
	)
}

func formatWorkspaceRetire(r *RetireReport) string {
	counts := &r.Counts
	verdict := fmt.Sprintf("NOT READY - %d blocker(s) would be lost if %s were shut down", counts.Blockers, r.Device)
	if r.Ready {
		verdict = fmt.Sprintf("READY - nothing exists only on %s", r.Device)
	}
	lines := []string{
		fmt.Sprintf("lmice retirement check: %s -> %s", r.Device, r.Successor),
		fmt.Sprintf("Verdict: %s", verdict),
		fmt.Sprintf("Roots: %s", strings.Join(r.Roots, ", ")),
		fmt.Sprintf("Checked: %d repositories, %d files; %d files (%d bytes) only on %s, %d newer there, %d older there",
			counts.RepositoriesChecked, counts.FilesChecked, counts.FilesOnlyOnDevice, counts.BytesOnlyOnDevice,
			r.Device, counts.FilesNewerOnDevice, counts.FilesOlderOnDevice),
	}
	for _, sev := range []string{"blocker", "warning", "info"} {
		var list []RetireFinding
		for _, f := range r.Findings {
			if f.Severity == sev {
				list = append(list, f)
			}
		}
		if len(list) == 0 {
			continue
		}
		lines = append(lines, "", fmt.Sprintf("%ss (%d):", wsCapitalize(sev), len(list)))
		for _, f := range list {
			lines = append(lines, fmt.Sprintf("  [%s] %s: %s", f.Code, f.Location, f.Detail))
			if f.Suggestion != nil {
				lines = append(lines, fmt.Sprintf("      -> %s", *f.Suggestion))
			}
		}
	}
	for _, pair := range []struct {
		label    string
		warnings []string
	}{
		{r.Device, r.DeviceWarnings},
		{r.Successor, r.SuccessorWarnings},
	} {
		if len(pair.warnings) > 0 {
			lines = append(lines, "", fmt.Sprintf("Scan warnings on %s:", pair.label))
			for _, w := range pair.warnings {
				lines = append(lines, "  "+w)
			}
		}
	}
	return strings.Join(lines, "\n")
}

func formatWorkspaceCarry(r *CarryReport) string {
	mode := "plan only; add -y to carry"
	if r.Executed {
		mode = "operation " + r.Operation
	}
	lines := []string{
		fmt.Sprintf("lmice carry: %s -> %s (%s)", r.Device, r.Successor, mode),
		fmt.Sprintf("Blockers before: %d; steps: %d", r.BlockersBefore, len(r.Steps)),
	}
	if len(r.Steps) > 0 {
		lines = append(lines, "")
	}
	for _, step := range r.Steps {
		lines = append(lines, fmt.Sprintf("  [%s] %s %s: %s", step.Status, step.Action, step.Location, step.Detail))
		if step.Status == "failed" && step.Output != "" {
			outLines := strings.Split(strings.TrimRight(step.Output, "\n"), "\n")
			if len(outLines) > 8 {
				outLines = outLines[len(outLines)-8:]
			}
			for _, l := range outLines {
				lines = append(lines, "      "+l)
			}
		}
	}
	if len(r.NeedsAttention) > 0 {
		lines = append(lines, "", "Needs a person (carry cannot fix these):")
		for _, item := range r.NeedsAttention {
			lines = append(lines, "  "+item)
		}
	}
	if r.ReadyAfter != nil && r.BlockersAfter != nil {
		lines = append(lines, "")
		if *r.ReadyAfter {
			lines = append(lines, fmt.Sprintf("Verdict: READY - %s can be shut down", r.Device))
		} else {
			lines = append(lines, fmt.Sprintf("Verdict: NOT READY - %d blocker(s) remain; run `lmice workspace retire -d %s --to %s --details`",
				*r.BlockersAfter, r.Device, r.Successor))
		}
	}
	return strings.Join(lines, "\n")
}

const (
	wsMapNameWidth = 30
	wsMapCellWidth = 20
)

func formatWorkspaceMap(m *WorkspaceMap) string {
	lines := []string{
		fmt.Sprintf("lmice workspace map: %s", strings.Join(m.Roots, ", ")),
		"",
		"Devices:",
	}
	deviceWidth := 0
	for _, d := range m.Devices {
		if len(d.Device) > deviceWidth {
			deviceWidth = len(d.Device)
		}
	}
	for _, d := range m.Devices {
		status := d.Status
		if d.Local {
			status += " (this device)"
		}
		var facts string
		if d.Collected {
			facts = fmt.Sprintf("%d repos, %d files, %s", d.Repositories, d.Files, wsHumanBytes(d.Bytes))
			if !d.Complete {
				facts += fmt.Sprintf("; incomplete scan (%d warnings)", len(d.Warnings))
			}
			if d.Detail != "" {
				facts += "; " + d.Detail
			}
		} else {
			facts = d.Detail
		}
		lines = append(lines, fmt.Sprintf("  %-*s  %-20s %s", deviceWidth, d.Device, status, facts))
	}
	var columns []string
	for _, d := range m.Devices {
		if d.Collected {
			columns = append(columns, d.Device)
		}
	}
	if len(columns) == 0 {
		lines = append(lines, "", "No device could be collected.")
		return strings.Join(lines, "\n")
	}
	used := wsMapNameWidth + 2 + len(columns)*(wsMapCellWidth+2)
	verdictWidth := 36
	if 120 > used && 120-used > verdictWidth {
		verdictWidth = 120 - used
	}
	row := func(name string, cells []string, verdict string) string {
		var b strings.Builder
		fmt.Fprintf(&b, "  %-*s", wsMapNameWidth-2, wsFit(name, wsMapNameWidth-2))
		for _, c := range cells {
			fmt.Fprintf(&b, "  %-*s", wsMapCellWidth, wsFit(c, wsMapCellWidth))
		}
		b.WriteString("  ")
		b.WriteString(wsFit(verdict, verdictWidth))
		return strings.TrimRight(b.String(), " ")
	}
	header := row("", columns, "verdict")

	lines = append(lines, "", fmt.Sprintf("Repositories: %s", wsVerdictSummary(m.Counts.Repositories, m.Counts.RepositoryVerdicts)))
	lines = append(lines, header)
	for _, g := range m.Repositories {
		cells := make([]string, len(columns))
		for i, dev := range columns {
			cell := "-"
			for j := range g.Checkouts {
				co := &g.Checkouts[j]
				if co.Device != dev {
					continue
				}
				branch := "(detached)"
				if co.Branch != nil {
					branch = *co.Branch
				}
				headShort := "(none)"
				if co.HeadShort != nil {
					headShort = *co.HeadShort
				}
				cell = fmt.Sprintf("%s %s", wsFit(branch, 10), headShort)
				for _, mark := range []struct {
					m string
					n uint64
				}{
					{"*", co.DirtyEntries},
					{"s", co.StashEntries},
					{"+", co.LocalOnlyCommits},
					{"^", co.UpstreamAhead},
					{"v", co.UpstreamBehind},
				} {
					if mark.n > 0 {
						cell += fmt.Sprintf(" %s%d", mark.m, mark.n)
					}
				}
				break
			}
			cells[i] = cell
		}
		v := g.Verdict
		var text string
		switch v.Code {
		case "behind":
			text = "behind: " + strings.Join(v.Trailing, ", ")
		case "dirty":
			text = "dirty: " + strings.Join(v.DirtyOn, ", ")
		case "unknown":
			text = "unknown: " + v.Detail
		default:
			text = v.Code
		}
		if v.Code != "dirty" && v.Code != "unknown" && len(v.DirtyOn) > 0 {
			text += "; dirty on " + strings.Join(v.DirtyOn, ", ")
		}
		name := g.Name
		if strings.HasPrefix(name, "~") {
			name = wsFitTail(name, wsMapNameWidth-2)
		}
		lines = append(lines, row(name, cells, text))
	}

	lines = append(lines, "", fmt.Sprintf("Folders: %s", wsVerdictSummary(m.Counts.Folders, m.Counts.FolderVerdicts)))
	lines = append(lines, header)
	for _, f := range m.Folders {
		cells := make([]string, len(columns))
		for i, dev := range columns {
			cell := "-"
			for j := range f.Devices {
				side := &f.Devices[j]
				if side.Device != dev || !side.Present {
					continue
				}
				if f.IsRepository {
					cell = "repo"
				} else {
					cell = fmt.Sprintf("%df %s", side.Files, wsHumanBytes(side.Bytes))
					if side.Repositories > 0 {
						cell += fmt.Sprintf(" %dr", side.Repositories)
					}
				}
				break
			}
			cells[i] = cell
		}
		text := f.Verdict.Code
		if text == "differs" {
			text = "differs: " + f.Verdict.Detail
		}
		lines = append(lines, row(wsFitTail(f.Path, wsMapNameWidth-2), cells, text))
	}
	lines = append(lines, "",
		"Legend: BRANCH HEAD, *N uncommitted entries, sN stashes, +N local-only commits,\n"+
			"^N/vN ahead/behind upstream; Nf files outside checkouts, Nr checkouts; - absent.\n"+
			"Details per device: --format json; one location: lmice workspace diff PATH --between A B",
	)
	return strings.Join(lines, "\n")
}

func formatWorkspaceLocationDiff(d *LocationDiff) string {
	lines := []string{
		fmt.Sprintf("lmice diff: %s (%s) between %s", d.Location, d.Kind, strings.Join(d.Devices, " and ")),
	}
	if repo := d.Repository; repo != nil {
		if repo.Identity != nil {
			lines = append(lines, "Repository: "+*repo.Identity)
		}
		sides := repo.Sides
		width := 12
		for _, s := range sides {
			pLen := 1
			if s.Path != nil {
				pLen = len(*s.Path)
			}
			w := max(pLen, len(s.Device))
			if w > width {
				width = w
			}
		}
		if width > 48 {
			width = 48
		}
		row := func(label string, values []string) string {
			var b strings.Builder
			fmt.Fprintf(&b, "  %-12s", label)
			for _, v := range values {
				fmt.Fprintf(&b, "  %-*s", width, wsFitTail(v, width))
			}
			return strings.TrimRight(b.String(), " ")
		}
		each := func(fn func(*RepositorySide) string) []string {
			vals := make([]string, len(sides))
			for i := range sides {
				if sides[i].Present {
					vals[i] = fn(&sides[i])
				} else {
					vals[i] = "-"
				}
			}
			return vals
		}
		devNames := make([]string, len(sides))
		for i, s := range sides {
			devNames[i] = s.Device
		}
		lines = append(lines, "",
			row("", devNames),
			row("path", each(func(s *RepositorySide) string {
				if s.Path != nil {
					return *s.Path
				}
				return ""
			})),
			row("branch", each(func(s *RepositorySide) string {
				if s.Branch != nil {
					return *s.Branch
				}
				return "(detached)"
			})),
			row("head", each(func(s *RepositorySide) string {
				if s.Head == nil {
					return "(none)"
				}
				h := *s.Head
				if len(h) > 10 {
					h = h[:10]
				}
				return h
			})),
			row("upstream", each(func(s *RepositorySide) string {
				if s.Upstream == nil {
					return "(none)"
				}
				return fmt.Sprintf("%s +%d/-%d", *s.Upstream, s.UpstreamAhead, s.UpstreamBehind)
			})),
			row("uncommitted", each(func(s *RepositorySide) string {
				if s.DirtyEntries == 0 {
					return "clean"
				}
				return fmt.Sprintf("%d entries (%d untracked)", s.DirtyEntries, s.UntrackedEntries)
			})),
			row("stashes", each(func(s *RepositorySide) string {
				return fmt.Sprintf("%d", s.StashEntries)
			})),
			"",
			fmt.Sprintf("Relation: %s - %s", d.Relation.Code, d.Relation.Detail),
		)
		for _, s := range sides {
			if s.Present && s.ProbeError != nil {
				lines = append(lines, fmt.Sprintf("  %s could not be inspected: %s", s.Device, *s.ProbeError))
			}
		}
		if repo.CommitsBasis != "none" {
			for _, s := range sides {
				if !s.Present {
					continue
				}
				countStr := fmt.Sprintf("%d+", len(s.CommitsOnlyHere))
				if s.CommitsOnlyHereCount != nil {
					countStr = fmt.Sprintf("%d", *s.CommitsOnlyHereCount)
				}
				lines = append(lines, "")
				if repo.CommitsBasis == "ancestry" {
					lines = append(lines, fmt.Sprintf("Commits only on %s (%s):", s.Device, countStr))
				} else {
					lines = append(lines, fmt.Sprintf("Commits on %s missing from its upstream (%s):", s.Device, countStr))
				}
				shown := min(50, len(s.CommitsOnlyHere))
				for i := 0; i < shown; i++ {
					c := s.CommitsOnlyHere[i]
					id := c.ID
					if len(id) > 10 {
						id = id[:10]
					}
					lines = append(lines, fmt.Sprintf("  %s %s", id, c.Subject))
				}
				if len(s.CommitsOnlyHere) == 0 {
					lines = append(lines, "  (none)")
				}
				if len(s.CommitsOnlyHere) > 50 {
					lines = append(lines, fmt.Sprintf("  ... %d more (--format json lists up to 500)", len(s.CommitsOnlyHere)-50))
				}
			}
		}
		for _, s := range sides {
			if !s.Present {
				continue
			}
			if len(s.DirtyFiles) > 0 {
				plus := ""
				if s.DirtyFilesTruncated {
					plus = "+"
				}
				lines = append(lines, "", fmt.Sprintf("Uncommitted on %s (%d%s):", s.Device, len(s.DirtyFiles), plus))
				shown := min(100, len(s.DirtyFiles))
				for i := 0; i < shown; i++ {
					lines = append(lines, fmt.Sprintf("  %s %s", s.DirtyFiles[i].Status, s.DirtyFiles[i].Path))
				}
				if len(s.DirtyFiles) > 100 {
					lines = append(lines, fmt.Sprintf("  ... %d more (see --format json)", len(s.DirtyFiles)-100))
				}
			}
			if len(s.Stashes) > 0 {
				lines = append(lines, "", fmt.Sprintf("Stashes on %s (%d):", s.Device, len(s.Stashes)))
				for _, st := range s.Stashes {
					lines = append(lines, "  "+st)
				}
			}
		}
		for _, s := range sides {
			if !s.Present || s.Patch == nil {
				continue
			}
			trunc := ""
			if s.PatchTruncated {
				trunc = ", truncated at 200 KB"
			}
			lines = append(lines, "", fmt.Sprintf("Patch on %s (%s%s):", s.Device, wsHumanBytes(uint64(len(*s.Patch))), trunc))
			if len(s.PatchWithheld) > 0 {
				lines = append(lines, "  withheld (secrets or local data): "+strings.Join(s.PatchWithheld, ", "))
			}
			if strings.TrimSpace(*s.Patch) == "" {
				lines = append(lines, "  (no uncommitted changes to show)")
			} else {
				lines = append(lines, strings.TrimRightFunc(*s.Patch, unicode.IsSpace))
			}
		}
	}
	if folder := d.Folder; folder != nil {
		lines = append(lines, fmt.Sprintf("Relation: %s - %s", d.Relation.Code, d.Relation.Detail), "")
		for _, s := range folder.Sides {
			desc := "absent"
			if s.Present {
				desc = fmt.Sprintf("%d files, %s", s.Files, wsHumanBytes(s.Bytes))
				if len(s.Repositories) > 0 {
					desc += fmt.Sprintf("; %d Git checkouts not compared here", len(s.Repositories))
				}
			}
			lines = append(lines, fmt.Sprintf("  %-12s %s", s.Device, desc))
		}
		for _, s := range folder.Sides {
			if s.OnlyHereCount == 0 {
				continue
			}
			lines = append(lines, "", fmt.Sprintf("Only on %s (%d):", s.Device, s.OnlyHereCount))
			shown := min(100, len(s.OnlyHere))
			for i := 0; i < shown; i++ {
				lines = append(lines, fmt.Sprintf("  %s  (%s)", s.OnlyHere[i].Path, wsHumanBytes(s.OnlyHere[i].Size)))
			}
			if s.OnlyHereCount > 100 {
				lines = append(lines, fmt.Sprintf("  ... %d more (--format json lists up to 500)", s.OnlyHereCount-100))
			}
		}
		if folder.DifferingCount > 0 {
			lines = append(lines, "", fmt.Sprintf("Differ (%d):", folder.DifferingCount))
			shown := min(100, len(folder.Differing))
			for i := 0; i < shown; i++ {
				f := folder.Differing[i]
				sizes := make([]string, len(f.Copies))
				for j, c := range f.Copies {
					sizes[j] = wsHumanBytes(c.Size)
				}
				when := "same time"
				if f.NewerOn != nil {
					when = "newer on " + *f.NewerOn
				}
				lines = append(lines, fmt.Sprintf("  %s  (%s; %s)", f.Path, strings.Join(sizes, " vs "), when))
			}
			if folder.DifferingCount > 100 {
				lines = append(lines, fmt.Sprintf("  ... %d more (--format json lists up to 500)", folder.DifferingCount-100))
			}
		}
	}
	return strings.Join(lines, "\n")
}

func formatWorkspaceSync(r *SyncReport) string {
	a, b := r.Devices[0], r.Devices[1]
	mode := "plan only; add -y to sync"
	if r.Executed {
		mode = "executed"
	}
	baseText := "none yet (first sync: newest copy wins)"
	if r.Baseline.Found {
		baseText = "found"
	}
	lines := []string{
		fmt.Sprintf("lmice sync: %s <-> %s (%s)", a, b, mode),
		fmt.Sprintf("Roots: %s; baseline: %s", strings.Join(r.Roots, ", "), baseText),
	}
	for _, dir := range r.Directions {
		prov := ""
		if dir.Provisional {
			prov = " (re-planned after the first direction runs)"
		}
		lines = append(lines, "", fmt.Sprintf("%s -> %s: %d step(s)%s", dir.From, dir.To, len(dir.Steps), prov))
		for _, step := range dir.Steps {
			lines = append(lines, fmt.Sprintf("  [%s] %s %s: %s", step.Status, step.Action, step.Location, step.Detail))
			if step.Status == "failed" && step.Output != "" {
				outLines := strings.Split(strings.TrimRight(step.Output, "\n"), "\n")
				if len(outLines) > 8 {
					outLines = outLines[len(outLines)-8:]
				}
				for _, l := range outLines {
					lines = append(lines, "      "+l)
				}
			}
		}
	}
	if len(r.NeedsAttention) > 0 {
		lines = append(lines, "", "Needs a person (sync leaves these alone):")
		for _, item := range r.NeedsAttention {
			lines = append(lines, fmt.Sprintf("  %s %s (%s): %s", item.Kind, item.Location, item.Device, item.Detail))
		}
	}
	if r.InSync != nil {
		lines = append(lines, "")
		if *r.InSync {
			lines = append(lines, fmt.Sprintf("Verdict: IN SYNC - %s and %s hold the same work", a, b))
		} else {
			var rem uint64
			if r.RemainingSteps != nil {
				rem = *r.RemainingSteps
			}
			lines = append(lines, fmt.Sprintf("Verdict: NOT IN SYNC - %d step(s) left, %d item(s) need a person", rem, len(r.NeedsAttention)))
		}
	}
	lines = append(lines, "")
	for _, note := range r.Notes {
		lines = append(lines, fmt.Sprintf("Note: %s.", note))
	}
	return strings.Join(lines, "\n")
}

func formatWorkspaceSwitch(r *SwitchReport) string {
	planNote := " (plan only; add -y to switch)"
	if r.Executed {
		planNote = ""
	}
	lines := []string{
		fmt.Sprintf("lmice switch: %s -> %s%s", r.From, r.To, planNote),
		"",
		formatWorkspaceSync(&r.Sync),
	}
	if len(r.Moved) > 0 {
		lines = append(lines, "", fmt.Sprintf("Work that continues on %s:", r.To))
		for _, item := range r.Moved {
			lines = append(lines, fmt.Sprintf("  %s: %s", item.Location, item.Detail))
		}
	}
	if len(r.Stays) > 0 {
		lines = append(lines, "", fmt.Sprintf("Uncommitted work on %s:", r.From))
		for _, item := range r.Stays {
			lines = append(lines, fmt.Sprintf("  %s: %s", item.Location, item.Detail))
		}
	}
	if r.UnchangedOnBoth > 0 {
		lines = append(lines, "", fmt.Sprintf("%d checkout(s) with uncommitted changes are already identical on both devices and stay as they are.", r.UnchangedOnBoth))
	}
	lines = append(lines, "", fmt.Sprintf("Continue on %s:", r.To))
	for _, line := range r.ContinueWith {
		lines = append(lines, "  "+line)
	}
	return strings.Join(lines, "\n")
}

func wsVerdictSummary(total uint64, verdicts map[string]uint64) string {
	parts := []string{fmt.Sprintf("%d", total)}
	keys := make([]string, 0, len(verdicts))
	for k := range verdicts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%d %s", verdicts[k], k))
	}
	return strings.Join(parts, ", ")
}

func wsFitTail(v string, width int) string {
	runes := []rune(v)
	if len(runes) <= width {
		return v
	}
	keep := max(0, width-3)
	return "..." + string(runes[len(runes)-keep:])
}

func wsFit(v string, width int) string {
	runes := []rune(v)
	if len(runes) <= width {
		return v
	}
	keep := max(0, width-1)
	return string(runes[:keep]) + "~"
}

func wsCapitalize(v string) string {
	runes := []rune(v)
	if len(runes) == 0 {
		return ""
	}
	runes[0] = unicode.ToUpper(runes[0])
	return string(runes)
}
