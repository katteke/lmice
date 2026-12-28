package main

// Everyday words: `lmice leave`, `lmice back`, `lmice open` and `lmice sync`.
//
// They wrap `workspace switch` and `workspace sync` (workspace_sync.go)
// for the device this one is paired with in ~/.config/linuxmice/sync.toml, so
// the daily routine needs no device names or flags. Changes ask once on a
// terminal (or take -y); without a terminal they print what would happen and
// exit 3 (ADR 0111). `lmice open` opens a terminal on the paired device over
// the fleet's pinned SSH in a slot of the terminal integration (or tmux).

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
)

const localDeviceEnv = "LINUXMICE_DEVICE_ID"

// Replaced by tests so they never reach SSH, the Rust binary, or a real TTY.
var (
	everydayLocalDeviceFunc = localFleetDevice
	everydayIsTerminal      = func() bool {
		return cli.Terminal(os.Stdin) && cli.Terminal(os.Stdout)
	}
	everydayOfferFunc      = everydayOffer
	everydayWorkspaceRun   = everydayRunWorkspace
	everydayInteractiveSSH = fleetInteractiveSSHArgv
	everydaySSHExecFunc    = everydayExecSSH
)

var cmdLeave = Command{
	Name:    "leave",
	About:   "End of the day: move today's work to your paired device",
	Details: "End of the day: move today's work to the device this one is paired with in ~/.config/linuxmice/sync.toml (or the one -d names), then offer to open a terminal there.\n\nSyncs the shared folders and moves uncommitted Git work; this device's copy of each moved checkout is saved under refs/lmice/switched/ (git stash apply restores it). Nothing is deleted. Asks once; `lmice leave -y` skips the question.\n\nSame as: lmice workspace switch PEER -y",
	Example: "lmice leave; lmice leave -y; lmice leave -d server1 -n",
	Changes: true,
	Data:    dataMoves,
	words:   true,
	options: "Options: -d/--device DEVICE (default: the paired one), --config FILE, -o json, -y (approve without asking), -n (show the plan, change nothing)\n",
	run:     runLeave,
}

var cmdBack = Command{
	Name:    "back",
	About:   "Next morning: bring your work back from the paired device",
	Details: "Next morning: bring your work back from the device this one is paired with (or the one -d names). Asks once; `lmice back -y` skips the question.\n\nSame as: lmice workspace switch THIS --from PEER -y",
	Example: "lmice back; lmice back -y; lmice back -d server1 -n",
	Changes: true,
	Data:    dataMoves,
	words:   true,
	options: "Options: -d/--device DEVICE (default: the paired one), --config FILE, -o json, -y (approve without asking), -n (show the plan, change nothing)\n",
	run:     runBack,
}

var cmdSync = Command{
	Name:    "sync",
	About:   "Keep this device and its pair level, both ways",
	Details: "Keep this device and the device it is paired with (or the one -d names) level, both ways: only folders both devices have under ~/Documents, newest copy wins, older copies archived, nothing deleted. Asks once on a terminal; `lmice sync -y` skips the question. Without a terminal it prints the plan.\n\nSame as: lmice workspace sync THIS PEER -y",
	Example: "lmice sync; lmice sync -n; lmice sync -d server1 -y",
	Changes: true,
	Data:    dataMoves,
	words:   true,
	options: "Options: -d/--device DEVICE (default: the paired one), --config FILE, -o json, -y (approve without asking), -n (show the plan, change nothing)\n",
	run:     runSync,
}

func syncSettingsPath() (string, error) {
	if path := os.Getenv("LINUXMICE_SYNC_CONFIG"); path != "" {
		return path, nil
	}
	root := absEnv("XDG_CONFIG_HOME")
	if root == "" {
		home := fleetHome()
		if home == "" {
			return "", errors.New("HOME is not set")
		}
		root = filepath.Join(home, ".config")
	}
	return filepath.Join(root, "linuxmice", "sync.toml"), nil
}

// pairedDevices returns the devices paired with device in sync.toml, in file order.
func pairedDevices(device string) ([]string, error) {
	path, err := syncSettingsPath()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return parseSyncPairs(string(raw), device, path)
}

func parseSyncPairs(text, device, path string) ([]string, error) {
	doc, err := toml.Parse(text)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	var cfg struct {
		Pair []struct {
			Devices []string `toml:"devices"`
		} `toml:"pair"`
	}
	if _, err := toml.Decode(doc, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	var peers []string
	seen := map[string]bool{}
	for _, pair := range cfg.Pair {
		if len(pair.Devices) != 2 {
			return nil, fmt.Errorf("parse %s: pair.devices must list two devices", path)
		}
		other := ""
		switch {
		case pair.Devices[0] == device:
			other = pair.Devices[1]
		case pair.Devices[1] == device:
			other = pair.Devices[0]
		default:
			continue
		}
		if !seen[other] {
			seen[other] = true
			peers = append(peers, other)
		}
	}
	return peers, nil
}

// localFleetDevice is this device's ID in the fleet inventory:
// LINUXMICE_DEVICE_ID, else the inventory entry matching this host's name.
func localFleetDevice(config string) (string, error) {
	if id := os.Getenv(localDeviceEnv); id != "" {
		return id, nil
	}
	this := platform.DeviceName("")
	if loadedThis, machines, err := loadMachinesFrom(config); err == nil {
		for _, m := range machines {
			if m.Kind == "device" && (m.ID == loadedThis || m.ID == this) {
				return m.ID, nil
			}
		}
		if loadedThis != "" {
			return loadedThis, nil
		}
	}
	if this != "" {
		return this, nil
	}
	return "", fmt.Errorf("this device is not in the fleet inventory under its host name; name both devices (`lmice workspace sync A B`) or set %s", localDeviceEnv)
}

func everydayPeer(config, named, data, cmdName string) (local, peer string, err error) {
	local, err = everydayLocalDeviceFunc(config)
	if err != nil {
		return "", "", err
	}
	if named != "" {
		if err := checkTargetDataBoundary(config, data, cmdName, named); err != nil {
			return "", "", err
		}
		return local, named, nil
	}
	peers, err := pairedDevices(local)
	if err != nil {
		return "", "", err
	}
	switch len(peers) {
	case 1:
		if err := checkTargetDataBoundary(config, data, cmdName, peers[0]); err != nil {
			return "", "", err
		}
		return local, peers[0], nil
	case 0:
		return "", "", fmt.Errorf("%s is not paired with another device yet; name one (for example `lmice leave -d server1`) or add a [[pair]] with devices = [%q, \"OTHER\"] to ~/.config/linuxmice/sync.toml", local, local)
	default:
		return "", "", fmt.Errorf("%s is paired with several devices (%s); name the one you mean", local, strings.Join(peers, ", "))
	}
}

func everydayDeviceOrWord(opts cli.Options, cmdName, data, form string) (string, error) {
	if opts.Fleet || len(opts.Devices) > 1 {
		return "", cli.UsageError(fmt.Sprintf("lmice %s takes at most one -d/--device", cmdName))
	}
	if len(opts.Rest) > 1 {
		return "", cli.UsageError(fmt.Sprintf("lmice %s: unexpected %q", cmdName, opts.Rest[1]))
	}
	if len(opts.Rest) == 1 {
		word := opts.Rest[0]
		if err := checkTargetDataBoundary(opts.Config, data, cmdName, word); err != nil {
			return "", err
		}
		return "", cli.UsageError(fmt.Sprintf("the device goes after -d: `%s` (the older form with the device as a word was taken out, ADR 0111)",
			strings.ReplaceAll(form, "-d D", "-d "+word)))
	}
	if len(opts.Devices) == 1 {
		return opts.Devices[0], nil
	}
	return "", nil
}

func everydayOffer(question string) bool {
	if !cli.Terminal(os.Stdin) || !cli.Terminal(os.Stderr) {
		return false
	}
	fmt.Fprintf(os.Stderr, "%s [y/N] ", cli.FleetNamed(question))
	answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes", "j", "ja":
		return true
	}
	return false
}

func everydayRunWorkspace(opts cli.Options, execute bool, subArgs []string, out io.Writer) (int, error) {
	wsOpts := cli.Options{
		JSON:   opts.JSON,
		Yes:    execute,
		DryRun: !execute,
		Config: opts.Config,
		Rest:   subArgs,
	}
	err := runWorkspace(wsOpts, out)
	if err == nil || errors.Is(err, cli.ErrPlanned) {
		return 0, nil
	}
	if errors.Is(err, cli.ErrFound) {
		return 4, nil
	}
	return cli.ExitCode(err), err
}

func everydayExecSSH(argv []string) (int, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return 1, fmt.Errorf("start ssh: %w", err)
	}
	return 0, nil
}

func runLeave(opts cli.Options, out io.Writer) (err error) {
	named, err := everydayDeviceOrWord(opts, "leave", dataMoves, "lmice leave -d D")
	if err != nil {
		return err
	}
	local, peer, err := everydayPeer(opts.Config, named, dataMoves, "leave")
	if err != nil {
		return err
	}
	question := fmt.Sprintf("Move today's work from %s to %s? Nothing is deleted.", local, peer)
	aerr := cli.Approve(opts, question)
	if errors.Is(aerr, cli.ErrDeclined) {
		return errors.New("nothing moved")
	}
	execute := aerr == nil
	if errors.Is(aerr, cli.ErrPlanned) {
		cli.PendingPlan = nil
	}
	if execute {
		fmt.Fprintf(os.Stderr, "Moving work between %s and %s (a minute or two)…\n", local, peer)
		defer func() { changes.RecordApproved("leave", question, err) }()
	} else {
		fmt.Fprintf(os.Stderr, "Planning between %s and %s (a minute or two)…\n", local, peer)
	}
	code, rerr := everydayWorkspaceRun(opts, execute, []string{"switch", peer, "--from", local}, out)
	if rerr != nil {
		return rerr
	}
	if code != 0 {
		return cli.RemoteExit{Code: code}
	}
	if !execute {
		if errors.Is(aerr, cli.ErrNeedsApproval) {
			fmt.Fprintln(os.Stderr, "Run `lmice leave -y` to move it.")
			return cli.Answered{Err: cli.ErrNeedsApproval}
		}
		return cli.ErrPlanned
	}
	if !opts.JSON && everydayOfferFunc(fmt.Sprintf("Open a terminal on %s now?", peer)) {
		return openLinuxPeer(opts.Config, peer, "a")
	}
	return nil
}

func runBack(opts cli.Options, out io.Writer) (err error) {
	named, err := everydayDeviceOrWord(opts, "back", dataMoves, "lmice back -d D")
	if err != nil {
		return err
	}
	local, peer, err := everydayPeer(opts.Config, named, dataMoves, "back")
	if err != nil {
		return err
	}
	question := fmt.Sprintf("Bring your work from %s back to %s? Nothing is deleted.", peer, local)
	aerr := cli.Approve(opts, question)
	if errors.Is(aerr, cli.ErrDeclined) {
		return errors.New("nothing moved")
	}
	execute := aerr == nil
	if errors.Is(aerr, cli.ErrPlanned) {
		cli.PendingPlan = nil
	}
	if execute {
		fmt.Fprintf(os.Stderr, "Moving work between %s and %s (a minute or two)…\n", peer, local)
		defer func() { changes.RecordApproved("back", question, err) }()
	} else {
		fmt.Fprintf(os.Stderr, "Planning between %s and %s (a minute or two)…\n", peer, local)
	}
	code, rerr := everydayWorkspaceRun(opts, execute, []string{"switch", local, "--from", peer}, out)
	if rerr != nil {
		return rerr
	}
	if code != 0 {
		return cli.RemoteExit{Code: code}
	}
	if !execute {
		if errors.Is(aerr, cli.ErrNeedsApproval) {
			return cli.Answered{Err: cli.ErrNeedsApproval}
		}
		return cli.ErrPlanned
	}
	return nil
}

func runSync(opts cli.Options, out io.Writer) (err error) {
	named, err := everydayDeviceOrWord(opts, "sync", dataMoves, "lmice sync -d D")
	if err != nil {
		return err
	}
	local, peer, err := everydayPeer(opts.Config, named, dataMoves, "sync")
	if err != nil {
		return err
	}
	question := fmt.Sprintf("Sync %s and %s now? Nothing is deleted.", local, peer)
	aerr := cli.Approve(opts, question)
	if errors.Is(aerr, cli.ErrDeclined) {
		return errors.New("nothing synced")
	}
	execute := aerr == nil
	if errors.Is(aerr, cli.ErrPlanned) {
		cli.PendingPlan = nil
	}
	if execute {
		fmt.Fprintf(os.Stderr, "Syncing %s and %s (a minute or two)…\n", local, peer)
		defer func() { changes.RecordApproved("sync", question, err) }()
	} else {
		fmt.Fprintf(os.Stderr, "Planning a sync between %s and %s (a minute or two)…\n", local, peer)
	}
	code, rerr := everydayWorkspaceRun(opts, execute, []string{"sync", local, peer}, out)
	if rerr != nil {
		return rerr
	}
	if !execute {
		if code != 0 && code != 4 {
			return cli.RemoteExit{Code: code}
		}
		if errors.Is(aerr, cli.ErrNeedsApproval) {
			return cli.Answered{Err: cli.ErrNeedsApproval}
		}
		return cli.ErrPlanned
	}
	if code != 0 {
		return cli.RemoteExit{Code: code}
	}
	return nil
}

// runOpenLinux is `lmice open` on Linux (the whole lmice, matching
// crates/lmice/src/features/everyday.rs).
func runOpenLinux(opts cli.Options, out io.Writer) error {
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("lmice open takes at most one -d/--device")
	}
	if len(opts.Rest) > 2 {
		return cli.UsageError(fmt.Sprintf("lmice open: unexpected %q", opts.Rest[2]))
	}
	var first, second string
	if len(opts.Rest) >= 1 {
		first = opts.Rest[0]
	}
	if len(opts.Rest) >= 2 {
		second = opts.Rest[1]
	}
	// `lmice open b` picks a lane; `lmice open b -d D` a device too, and so
	// does the older `lmice open D b`. A view (terminal.slots, display.shells)
	// stands where a lane does.
	var deviceWord, lane string
	if first != "" && second == "" && (len(first) == 1 || openView(first)) {
		lane = first
	} else {
		deviceWord = first
		lane = second
		if lane == "" {
			lane = "a"
		}
	}
	if deviceWord != "" {
		if err := checkTargetDataBoundary(opts.Config, dataShows, "open", deviceWord); err != nil {
			return err
		}
		return cli.UsageError(fmt.Sprintf("the device goes after -d: `lmice open %s -d %s` (the older form with the device as a word was taken out, ADR 0111)", lane, deviceWord))
	}
	named := ""
	if len(opts.Devices) == 1 {
		named = opts.Devices[0]
		if err := checkTargetDataBoundary(opts.Config, dataShows, "open", named); err != nil {
			return err
		}
	}
	if opts.DryRun {
		parts := []string{"lmice", "open"}
		if lane != "a" || first != "" {
			parts = append(parts, lane)
		}
		if named != "" {
			parts = append(parts, "-d", named)
		}
		wouldRun := strings.Join(parts, " ")
		if opts.JSON {
			return cli.WriteJSON(out, map[string]any{
				"dry_run":   true,
				"executed":  false,
				"would_run": wouldRun,
			})
		}
		fmt.Fprintln(os.Stderr, "dry run, would run:", wouldRun)
		return nil
	}
	if !everydayIsTerminal() {
		return errors.New("lmice open needs a terminal here (it opens one on the device); from a script or an agent, lmice fleet exec D -- COMMAND runs a command there")
	}
	_, peer, err := everydayPeer(opts.Config, named, dataShows, "open")
	if err != nil {
		return err
	}
	return openLinuxPeer(opts.Config, peer, lane)
}

func openLinuxPeer(config, peer, lane string) (err error) {
	isLane := openLane(lane)
	if !isLane && !openView(lane) {
		return fmt.Errorf("pick a terminal a through j, or %s in its place", strings.Join(openViews, " or "))
	}
	remote, err := openRemote(lane)
	if err != nil {
		return err
	}
	argv, err := everydayInteractiveSSH(config, peer, remote)
	if err != nil {
		return err
	}
	if isLane {
		fmt.Fprintf(os.Stderr, "Opening terminal %s on %s; detach with Ctrl-b d, it keeps running.\n", lane, peer)
	} else {
		fmt.Fprintf(os.Stderr, "Opening %s on %s.\n", lane, peer)
	}
	defer func() { changes.RecordApproved("open", "open terminal on "+peer, err) }()
	code, err := everydaySSHExecFunc(argv)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("ssh to %s ended with exit status %d", peer, code)
	}
	return nil
}
