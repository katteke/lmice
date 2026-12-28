package main

// `lmice fleet send` and `lmice fleet fetch`, plus the fleet SCP helpers
// shared with `lmice fleet join` (fleetjoin.go).
//
// Copies never overwrite an existing destination (file or folder), copy
// folders recursively without needing -r, and enforce the ADR 0120 data
// boundary (refusing copies off or on a data = "local" device, while allowing
// copies *onto* a data = "local" device from another device after showing the
// exact file plan and getting approval).

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

// fleetCopyResult is the outcome of a single fleet SCP push or pull.
type fleetCopyResult struct {
	Action      string `json:"action"`
	Device      string `json:"device"`
	Target      string `json:"target"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Recursive   bool   `json:"recursive"`
	Executed    bool   `json:"executed"`
	Success     *bool  `json:"success"`
	ExitCode    *int   `json:"exit_code"`
	Stderr      string `json:"stderr"`
}

// fleetMessage is the linuxmice.message.v1 one-line JSON answer.
type fleetMessage struct {
	SchemaVersion string `json:"schema_version"`
	Detail        string `json:"detail"`
}

// fleetCopyRun is the SCP runner (a variable: tests never run real scp).
var fleetCopyRun = func(argv []string, stdin io.Reader, timeout time.Duration) (string, string, int, error) {
	return fleetRun(argv, stdin, timeout)
}

func validateFleetCopyPath(path, label string) error {
	if path == "" {
		return fmt.Errorf("invalid %s: %q", label, path)
	}
	for _, r := range path {
		if unicode.IsControl(r) {
			return fmt.Errorf("invalid %s: %q", label, path)
		}
	}
	return nil
}

func localSCPPath(path string) (string, error) {
	if err := validateFleetCopyPath(path, "local copy path"); err != nil {
		return "", err
	}
	if !filepath.IsAbs(path) && strings.Contains(path, ":") {
		return "./" + path, nil
	}
	return path, nil
}

// fleetPush copies a local file or folder to a fleet device or server over SCP.
func fleetPush(configOverride, device, localPath, remotePath string, recursive, execute bool) (fleetCopyResult, error) {
	if err := validateFleetCopyPath(remotePath, "remote destination"); err != nil {
		return fleetCopyResult{}, err
	}
	source, err := localSCPPath(localPath)
	if err != nil {
		return fleetCopyResult{}, err
	}
	inv, err := goFleetList(configOverride)
	if err != nil {
		return fleetCopyResult{}, err
	}
	if s, ok := serverOf(inv, device); ok {
		if _, _, isDev := deviceOf(inv, device); !isDev {
			alias := s.SSH[len(s.SSH)-1]
			return copyWithServerSCP(inv.AliasSSH, device, alias, "fleet.push", source, alias+":"+remotePath, recursive, execute)
		}
	}
	if err := requireFleetKey(inv.KeyPath); err != nil {
		return fleetCopyResult{}, err
	}
	d, _, ok := deviceOf(inv, device)
	if !ok {
		return fleetCopyResult{}, fmt.Errorf("unknown fleet device: %s", device)
	}
	return copyWithFleetSCP(inv.KeyPath, d, "fleet.push", source, d.Target+":"+remotePath, recursive, execute)
}

// fleetPull copies a file or folder from a fleet device or server over SCP.
func fleetPull(configOverride, device, remotePath, localPath string, recursive, execute bool) (fleetCopyResult, error) {
	if err := validateFleetCopyPath(remotePath, "remote source"); err != nil {
		return fleetCopyResult{}, err
	}
	destination, err := localSCPPath(localPath)
	if err != nil {
		return fleetCopyResult{}, err
	}
	inv, err := goFleetList(configOverride)
	if err != nil {
		return fleetCopyResult{}, err
	}
	if s, ok := serverOf(inv, device); ok {
		if _, _, isDev := deviceOf(inv, device); !isDev {
			alias := s.SSH[len(s.SSH)-1]
			return copyWithServerSCP(inv.AliasSSH, device, alias, "fleet.pull", alias+":"+remotePath, destination, recursive, execute)
		}
	}
	if err := requireFleetKey(inv.KeyPath); err != nil {
		return fleetCopyResult{}, err
	}
	d, _, ok := deviceOf(inv, device)
	if !ok {
		return fleetCopyResult{}, fmt.Errorf("unknown fleet device: %s", device)
	}
	return copyWithFleetSCP(inv.KeyPath, d, "fleet.pull", d.Target+":"+remotePath, destination, recursive, execute)
}

func copyWithFleetSCP(keyPath string, d fleetDevice, action, source, destination string, recursive, execute bool) (fleetCopyResult, error) {
	result := fleetCopyResult{
		Action:      action,
		Device:      d.ID,
		Target:      d.Target,
		Source:      source,
		Destination: destination,
		Recursive:   recursive,
		Executed:    execute,
	}
	if !execute {
		return result, nil
	}
	argv := append([]string(nil), fleetSSHForms(keyPath, d)["scp"]...)
	if recursive {
		argv = append(argv, "-r")
	}
	argv = append(argv, "--", source, destination)
	_, stderr, code, err := fleetCopyRun(argv, nil, 30*time.Minute)
	if err != nil && code < 0 {
		return fleetCopyResult{}, fmt.Errorf("start SCP operation for %s: %w", d.ID, err)
	}
	ok := err == nil && code == 0
	var exitCode *int
	if code >= 0 {
		c := code
		exitCode = &c
	}
	result.Success = &ok
	result.ExitCode = exitCode
	result.Stderr = quietSSH(stderr)
	return result, nil
}

func copyWithServerSCP(aliasSSH []string, name, alias, action, source, destination string, recursive, execute bool) (fleetCopyResult, error) {
	result := fleetCopyResult{
		Action:      action,
		Device:      name,
		Target:      alias,
		Source:      source,
		Destination: destination,
		Recursive:   recursive,
		Executed:    execute,
	}
	if !execute {
		return result, nil
	}
	scpArgs, err := filesServerSCPArgs(aliasSSH, recursive)
	if err != nil {
		return fleetCopyResult{}, err
	}
	argv := append([]string{scpBinary()}, scpArgs...)
	argv = append(argv, "--", source, destination)
	_, stderr, code, err := fleetCopyRun(argv, nil, 30*time.Minute)
	if err != nil && code < 0 {
		return fleetCopyResult{}, fmt.Errorf("start SCP operation for %s: %w", name, err)
	}
	ok := err == nil && code == 0
	var exitCode *int
	if code >= 0 {
		c := code
		exitCode = &c
	}
	result.Success = &ok
	result.ExitCode = exitCode
	result.Stderr = quietSSH(stderr)
	return result, nil
}

// deviceNeeded enforces `-d D` and refuses the removed positional device word
// (ADR 0111 phase 3) with the exact replacement command.
func deviceNeeded(flagDevice, oldWord, form string) (string, error) {
	if oldWord == "confirm" || oldWord == "preview" {
		want := "-n"
		if oldWord == "confirm" {
			want = "-y"
		}
		return "", cli.UsageError(fmt.Sprintf("`%s` is not a device: did you mean %s? (ADR 0111)", oldWord, want))
	}
	if oldWord != "" {
		return "", cli.UsageError(fmt.Sprintf("the device goes after -d: `%s` (the older form with the device as a word was taken out on 2026-12-06, ADR 0111)",
			strings.Replace(form, "-d D", "-d "+oldWord, 1)))
	}
	if flagDevice == "" {
		return "", cli.UsageError("name the device: " + form)
	}
	return flagDevice, nil
}

// fleetDataSource says where a local device's mark comes from.
func fleetDataSource(this, device string) string {
	if !fleetFileMarksLocal(device) && device == this {
		return "in this device's ~/.config/linuxmice/data.toml"
	}
	return "in the fleet file"
}

// fleetDataRefusal formats the ADR 0120 refusal for fleet send, fetch and exec.
func fleetDataRefusal(data, command, this, device string, askedOverSSH bool) string {
	subject := "`lmice " + command + "`"
	var what string
	switch {
	case command == "fleet exec":
		what = fmt.Sprintf("%s runs any command there and brings its output back, which stays off for a device whose data stays on it until it is verified safe and secure; at %s's own keyboard it runs", subject, device)
	case data == dataMoves:
		what = fmt.Sprintf("%s copies data between devices, so it does not run with %s at either end", subject, device)
	case askedOverSSH:
		what = fmt.Sprintf("%s shows its files, repositories or screen and was asked over SSH, so its answer would leave it; at %s's own keyboard it answers", subject, device)
	default:
		what = fmt.Sprintf("%s would show its files, repositories or screen on another device", subject)
	}
	return fmt.Sprintf("%s keeps its data on it (data = \"local\" %s): %s. Nothing was read or copied. lmice still manages %s: lmice health -d %s, lmice inventory -d %s, lmice services -d %s, lmice tweaks -d %s",
		device, fleetDataSource(this, device), what, device, device, device, device, device)
}

// localSize summarizes a local file or directory for the fleet send dry-run
// line, matching Rust's app::local_size.
func localSize(path string) string {
	var files, total uint64
	isDir := false
	if info, err := os.Lstat(path); err == nil {
		isDir = info.IsDir()
	}
	var walk func(p string)
	walk = func(p string) {
		info, err := os.Lstat(p)
		if err != nil {
			return
		}
		if info.IsDir() {
			entries, err := os.ReadDir(p)
			if err != nil {
				return
			}
			for _, e := range entries {
				walk(filepath.Join(p, e.Name()))
			}
			return
		}
		files++
		total += uint64(info.Size())
	}
	walk(path)
	size := filesHuman(total)
	if isDir {
		return fmt.Sprintf("a folder of %d file(s), %s", files, size)
	}
	return size
}

// localCopyPlan builds a FilesCopyPlan (linuxmice.copy.plan.v1) for a local
// file or folder being sent onto a data = "local" device (ADR 0120).
func localCopyPlan(fromDevice, localPath, toDevice, toPath string) (FilesCopyPlan, error) {
	info, err := os.Stat(localPath)
	if err != nil {
		return FilesCopyPlan{}, fmt.Errorf("%s: %s is not there", fromDevice, localPath)
	}
	abs, err := filepath.Abs(localPath)
	if err != nil {
		abs = localPath
	}
	entries := []FilesPlanEntry{}
	folder := info.IsDir()
	if folder {
		// Recursive scp follows links. Walk the selected directory itself,
		// and refuse links inside it that WalkDir would silently omit.
		root, err := filepath.EvalSymlinks(localPath)
		if err != nil {
			return FilesCopyPlan{}, err
		}
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("cannot safely plan recursive copy through symbolic link %s", p)
			}
			if d.IsDir() {
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			if !fi.Mode().IsRegular() {
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			entries = append(entries, FilesPlanEntry{
				Path:  filepath.ToSlash(rel),
				Bytes: uint64(fi.Size()),
			})
			return nil
		})
		if err != nil {
			return FilesCopyPlan{}, err
		}
	} else if info.Mode().IsRegular() {
		entries = append(entries, FilesPlanEntry{
			Path:  filepath.Base(abs),
			Bytes: uint64(info.Size()),
		})
	} else {
		return FilesCopyPlan{}, fmt.Errorf("%s: %s is not there", fromDevice, localPath)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	var total uint64
	for _, f := range entries {
		total += f.Bytes
	}
	kib := (total + 1023) / 1024
	return FilesCopyPlan{
		SchemaVersion: copyPlanSchema,
		FromDevice:    fromDevice,
		FromPath:      abs,
		Folder:        folder,
		ToDevice:      toDevice,
		ToPath:        toPath,
		Files:         entries,
		Count:         len(entries),
		TotalBytes:    total,
		Detail: fmt.Sprintf(
			"%d file(s), %s, from %s:%s onto %s:%s; %s keeps its data on it, so nothing comes back from it",
			len(entries), filesHumanKiB(kib), fromDevice, localPath, toDevice, toPath, toDevice,
		),
	}, nil
}

func emitFleetMessage(opts cli.Options, out io.Writer, line string) error {
	if opts.JSON {
		return cli.WriteJSON(out, fleetMessage{
			SchemaVersion: "linuxmice.message.v1",
			Detail:        line,
		})
	}
	_, err := fmt.Fprintln(out, line)
	return err
}

// runFleetSend is `lmice fleet send LOCAL PATH -d DEVICE [-n|-y] [-o json]`.
func runFleetSend(opts cli.Options, words []string, out io.Writer) (retErr error) {
	usage := "lmice fleet send LOCAL PATH -d D"
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("name one device: " + usage)
	}
	if len(words) < 2 || len(words) > 3 {
		return cli.UsageError(usage)
	}
	localPath := words[0]
	remoteArg := words[1]
	oldWord := ""
	if len(words) == 3 {
		oldWord, remoteArg = words[1], words[2]
	}
	flagDev := ""
	if len(opts.Devices) == 1 {
		flagDev = opts.Devices[0]
	}
	device, err := deviceNeeded(flagDev, oldWord, usage)
	if err != nil {
		return err
	}

	// Data boundary check (ADR 0120) runs before anything touches disk or SSH.
	this := platform.DeviceName("")
	localDevs := localDataDevices(this)
	if localDevs[this] {
		return errors.New(fleetDataRefusal(dataMoves, "fleet send", this, this, false))
	}
	ontoLocal := localDevs[device]

	if _, err := os.Stat(localPath); err != nil {
		return fmt.Errorf("%s does not exist", localPath)
	}

	if ontoLocal {
		plan, err := localCopyPlan(this, localPath, device, remoteArg)
		if err != nil {
			return err
		}
		if !opts.Yes || opts.DryRun {
			if opts.JSON {
				if err := cli.WriteJSON(out, plan); err != nil {
					return err
				}
			} else {
				if _, err := fmt.Fprintln(out, textFilesCopyPlan(plan)); err != nil {
					return err
				}
			}
		}
		question := filesCopyQuestion(plan)
		switch err := cli.Approve(opts, question); {
		case err == nil:
		case errors.Is(err, cli.ErrPlanned):
			return nil
		default:
			return cli.Answered{Err: err}
		}
		defer func() { changes.RecordApproved("fleet.send", question, retErr) }()
	} else {
		question := fmt.Sprintf("Copy %s (%s) to %s:%s? A name that is taken there is refused, never overwritten.",
			localPath, localSize(localPath), device, remoteArg)
		if opts.DryRun {
			// Logged command with its own plan under -n.
			return cli.Approve(opts, question)
		}
		defer func() { changes.RecordApproved("fleet.send", question, retErr) }()
	}

	remote := strings.TrimPrefix(remoteArg, "~/")
	inv, err := goFleetList(opts.Config)
	if err != nil {
		return err
	}
	isServer := false
	if _, ok := serverOf(inv, device); ok {
		if _, _, isDev := deviceOf(inv, device); !isDev {
			isServer = true
		}
	}
	var stdout, stderr string
	var probeErr error
	if isServer {
		s, _ := serverOf(inv, device)
		script := fmt.Sprintf("sh -c 'cd && test -e \"$1\" && echo exists || { mkdir -p \"$(dirname \"$1\")\"; echo free; }' sh %s", shellQuote(remote))
		stdout, stderr, _, probeErr = fleetAccessRun(append(append([]string{}, s.SSH...), "sh", "-s"), strings.NewReader(serverBlock(script)), 30*time.Second)
	} else {
		if err := requireFleetKey(inv.KeyPath); err != nil {
			return err
		}
		d, m, ok := deviceOf(inv, device)
		if !ok {
			return fmt.Errorf("unknown fleet device: %s", device)
		}
		if why := away(d.ID, d.Target, tailnetOffline()); why != "" {
			return fmt.Errorf("%s: %s", device, why)
		}
		if d.Windows {
			if strings.ContainsAny(remote, "'\n`") {
				return fmt.Errorf("%s: quotes and backticks are not allowed in a Windows path", remoteArg)
			}
			check := fmt.Sprintf("$p = Join-Path $HOME '%s'\nif (Test-Path -LiteralPath $p) { 'exists' } else { New-Item -ItemType Directory -Force (Split-Path $p) | Out-Null; 'free' }", remote)
			rArgv := powershellArgv()
			rIn := powershellStdin(powershellPrelude + check)
			stdout, stderr, _, probeErr = fleetAccessRun(append(append([]string{}, m.SSH...), rArgv...), strings.NewReader(rIn), 30*time.Second)
			stdout = strings.ReplaceAll(stdout, "\r\n", "\n")
			stderr = strings.ReplaceAll(plainCLIXML(stderr), "\r\n", "\n")
		} else {
			line := fmt.Sprintf("sh -c 'cd && test -e \"$1\" && echo exists || { mkdir -p \"$(dirname \"$1\")\"; echo free; }' sh %s", shellQuote(remote))
			argv := append(append([]string{}, m.SSH...), line)
			if d.ID == inv.ThisDevice {
				argv = []string{"sh", "-c", line}
			}
			stdout, stderr, _, probeErr = fleetAccessRun(argv, nil, 30*time.Second)
		}
	}
	if probeErr != nil {
		return fmt.Errorf("%s: %w", device, probeErr)
	}
	switch strings.TrimSpace(stdout) {
	case "exists":
		return fmt.Errorf("%s:%s already exists; nothing was overwritten. Send it under a name that is free: lmice fleet send %s NEWPATH -d %s",
			device, remoteArg, localPath, device)
	case "free":
	default:
		return fmt.Errorf("%s: %s", device, strings.TrimSpace(quietSSH(stderr)))
	}

	result, err := fleetPush(opts.Config, device, localPath, remote, true, true)
	if err != nil {
		return err
	}
	if result.Success == nil || !*result.Success {
		return fmt.Errorf("copy to %s failed: %s. See what arrived with: lmice fleet exec %s -- ls %s",
			device, strings.TrimSpace(result.Stderr), device, remote)
	}
	return emitFleetMessage(opts, out, fmt.Sprintf("copied %s to %s:%s", localPath, device, remoteArg))
}

// runFleetFetch is `lmice fleet fetch PATH LOCAL -d DEVICE [-n|-y] [-o json]`.
func runFleetFetch(opts cli.Options, words []string, out io.Writer) (retErr error) {
	usage := "lmice fleet fetch PATH LOCAL -d D"
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("name one device: " + usage)
	}
	if len(words) < 2 || len(words) > 3 {
		return cli.UsageError(usage)
	}
	remoteArg := words[0]
	localPath := words[1]
	oldWord := ""
	if len(words) == 3 {
		oldWord, remoteArg, localPath = words[0], words[1], words[2]
	}
	flagDev := ""
	if len(opts.Devices) == 1 {
		flagDev = opts.Devices[0]
	}
	device, err := deviceNeeded(flagDev, oldWord, usage)
	if err != nil {
		return err
	}

	// Data boundary check (ADR 0120) refuses any fetch involving a local device.
	this := platform.DeviceName("")
	localDevs := localDataDevices(this)
	if localDevs[device] {
		return errors.New(fleetDataRefusal(dataMoves, "fleet fetch", this, device, false))
	}
	if localDevs[this] {
		return errors.New(fleetDataRefusal(dataMoves, "fleet fetch", this, this, false))
	}

	if _, err := os.Stat(localPath); err == nil {
		return fmt.Errorf("%s already exists; nothing was overwritten. Fetch it under a name that is free: lmice fleet fetch %s NEWPATH -d %s",
			localPath, remoteArg, device)
	}

	question := fmt.Sprintf("Copy %s:%s to %s (free here; a folder comes whole)?", device, remoteArg, localPath)
	if opts.DryRun {
		return cli.Approve(opts, question)
	}
	defer func() { changes.RecordApproved("fleet.fetch", question, retErr) }()

	remote := strings.TrimPrefix(remoteArg, "~/")
	result, err := fleetPull(opts.Config, device, remote, localPath, true, true)
	if err != nil {
		return err
	}
	if result.Success == nil || !*result.Success {
		return fmt.Errorf("copy from %s failed: %s. Check that it is there with: lmice fleet exec %s -- ls %s",
			device, strings.TrimSpace(result.Stderr), device, remote)
	}
	return emitFleetMessage(opts, out, fmt.Sprintf("copied %s:%s to %s", device, remoteArg, localPath))
}
