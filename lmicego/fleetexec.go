package main

// lmice fleet status and lmice fleet exec, in Go for every system
// (fleetlist.go): the Rust lmice hands both over, as it does fleet reach,
// with the same output and exit codes it had. fleet exec runs like ssh (ADR
// 0111): no question, the command's stdout and stderr kept apart, its exit
// code passed through, and every run in the change log (lmice changes).

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

// requireFleetKey: this device's fleet key is there (and owner-only on
// Linux and macOS), as lmice requires before it reaches another device.
func requireFleetKey(key string) error {
	info, err := os.Lstat(key)
	if err != nil {
		if platform.GoOnly() {
			return fmt.Errorf("this machine has no key of its own to reach the fleet with (%s): run its reach line once (irm %s/reach | iex on a PC), then on the controller: lmice fleet reach %s --controller -y", key, reachSite(), platform.DeviceName(""))
		}
		return fmt.Errorf("fleet private key is missing: %s; the first `lmice fleet join NAME --target USER@HOST` makes it", key)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("fleet private key must be a regular file, not a symlink: %s", key)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("fleet private key must be owner-only (mode 0600): %s", key)
	}
	return nil
}

// statusLine is one device's or server's line of lmice fleet status.
type statusLine struct {
	ID         string `json:"id"`
	Target     string `json:"target"`
	State      string `json:"state"`
	DurationMS int64  `json:"duration_ms"`
	Detail     string `json:"detail"`
	Windows    bool   `json:"windows,omitempty"`
	Data       string `json:"data,omitempty"`
	// Held is why the device takes no change now (lmice hold); it is still
	// probed.
	Held string `json:"held,omitempty"`
	// Off: Tailscale says the device is off, or it is held away. That is
	// the owner's choice, not a failure: it does not make the exit 1.
	Off bool `json:"off,omitempty"`
}

type statusResult struct {
	Action  string       `json:"action"`
	Devices []statusLine `json:"devices"`
	Servers []statusLine `json:"servers"`
}

// fleetRun runs argv (a fleet SSH command and its remote command) with
// stdin (none when nil), within timeout when it is not zero: its stdout,
// stderr, exit code (-1 when it was stopped or never started), and the
// error that kept it from starting or finishing. A variable: a test never
// reaches a device.
var fleetRun = func(argv []string, stdin io.Reader, timeout time.Duration) (string, string, int, error) {
	ctx := context.Background()
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = stdin
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := runSSHClient(cmd)
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	if ctx.Err() == context.DeadlineExceeded {
		err = context.DeadlineExceeded
	} else if errors.As(err, new(*exec.ExitError)) {
		err = nil
	}
	return stdout.String(), stderr.String(), code, err
}

// deviceOf is the list's entry for a device name.
func deviceOf(inv fleetInventory, id string) (fleetDevice, listMachine, bool) {
	for _, d := range inv.Devices {
		if d.ID == id {
			for _, m := range inv.Machines {
				if m.Kind == "device" && m.ID == id {
					return d, m, true
				}
			}
		}
	}
	return fleetDevice{}, listMachine{}, false
}

// serverOf is the list's server of this name.
func serverOf(inv fleetInventory, id string) (listMachine, bool) {
	for _, m := range inv.Machines {
		if m.Kind == "server" && m.ID == id {
			return m, true
		}
	}
	return listMachine{}, false
}

// runFleetStatus is `lmice fleet status [-d D | D] [--config PATH]`: does
// non-interactive SSH reach every device and server, or the one named.
func runFleetStatus(opts cli.Options, words []string, out io.Writer) error {
	usage := "lmice fleet status [-d D] [--config PATH] [-o json]"
	device := ""
	switch {
	case len(words) > 1:
		return cli.UsageError(fmt.Sprintf("unexpected %q: %s", words[1], usage))
	case len(words) == 1 && strings.HasPrefix(words[0], "-"):
		return cli.UsageError(fmt.Sprintf("unexpected %q: %s", words[0], usage))
	case len(words) == 1:
		// The older form, the device as a word, was taken out on
		// 2026-12-06 (ADR 0111 phase 3).
		return cli.UsageError(fmt.Sprintf("the device goes after -d: `lmice fleet status -d %s` (the older form with the device as a word was taken out on 2026-12-06, ADR 0111)", words[0]))
	}
	switch {
	case len(opts.Devices) > 1:
		return cli.UsageError("name one device: " + usage)
	case len(opts.Devices) == 1:
		device = opts.Devices[0]
	}
	inv, err := goFleetList(opts.Config)
	if err != nil {
		return err
	}
	var devices []fleetDevice
	var servers []listMachine
	if s, ok := serverOf(inv, device); ok && device != "" {
		if _, _, isDevice := deviceOf(inv, device); !isDevice {
			servers = []listMachine{s}
		}
	}
	if servers == nil {
		switch device {
		case "", "all":
			devices = inv.Devices
			for _, m := range inv.Machines {
				if m.Kind == "server" {
					servers = append(servers, m)
				}
			}
		default:
			d, _, ok := deviceOf(inv, device)
			if !ok {
				return fmt.Errorf("unknown fleet device: %s", device)
			}
			devices = []fleetDevice{d}
		}
	}
	for _, d := range devices {
		if d.ID != inv.ThisDevice {
			if err := requireFleetKey(inv.KeyPath); err != nil {
				return err
			}
			break
		}
	}
	peers := tailnetOffline()
	result := statusResult{Action: "fleet.status", Devices: make([]statusLine, len(devices)), Servers: make([]statusLine, len(servers))}
	var wg sync.WaitGroup
	for i, d := range devices {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, m, _ := deviceOf(inv, d.ID)
			result.Devices[i] = probeDevice(d, m, inv.ThisDevice, peers)
			result.Devices[i].Data = m.Data
		}()
	}
	for i, s := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result.Servers[i] = probeServer(s)
		}()
	}
	wg.Wait()
	var failed []string
	for _, l := range append(append([]statusLine{}, result.Devices...), result.Servers...) {
		if l.State != "online" && l.State != "locked" && !l.Off {
			failed = append(failed, l.ID)
		}
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, result); err != nil {
			return err
		}
	} else {
		var lines []string
		for _, l := range append(append([]statusLine{}, result.Devices...), result.Servers...) {
			lines = append(lines, fmt.Sprintf("%s [%s] %d ms - %s", l.ID, l.State, l.DurationMS, l.Detail))
		}
		fmt.Fprintln(out, strings.Join(lines, "\n"))
	}
	if len(failed) > 0 {
		// A device that is off is not counted; one that should answer
		// and did not is.
		return cli.Answered{Err: fmt.Errorf("not answering though not off: %s", strings.Join(failed, ", "))}
	}
	return nil
}

// probeDevice asks a device for nothing over the fleet's SSH.
func probeDevice(d fleetDevice, m listMachine, this string, peers map[string]string) statusLine {
	started := time.Now()
	line := statusLine{ID: d.ID, Target: d.Target, Windows: d.Windows}
	if d.ID != this {
		line.Held = heldNow(d.ID)
	}
	done := func(state, detail string) statusLine {
		line.State, line.Detail, line.DurationMS = state, detail, time.Since(started).Milliseconds()
		return line
	}
	if d.ID == this {
		return done("online", "this device (no SSH needed)")
	}
	if why := away(d.ID, d.Target, peers); why != "" {
		line.Off = true
		return done("unreachable", why)
	}
	var remote []string
	reader := len(m.SSH) > 0 && strings.HasPrefix(m.SSH[len(m.SSH)-1], readerAccount+"@")
	switch {
	case d.Windows:
		remote = []string{"exit 0"}
	case reader:
		remote = []string{readerVerb, "version"}
	default:
		remote = []string{"true"}
	}
	stdout, stderr, code, err := fleetRun(append(append([]string{}, m.SSH...), remote...), nil, 0)
	switch {
	case err != nil && code < 0:
		return done("unreachable", err.Error())
	case d.Windows && code == 0 && strings.TrimSpace(stdout) == "locked":
		return done("locked", "lmice access is locked; unlock it: lmice windows ssh on --device "+d.ID)
	case code == 0 && reader:
		return done("online", "lmice-reader answered")
	case code == 0:
		return done("online", "non-interactive SSH succeeded")
	}
	return done("unreachable", strings.TrimSpace(quietSSH(stderr)))
}

// probeServer asks a server for a word over its SSH alias.
func probeServer(s listMachine) statusLine {
	started := time.Now()
	alias := s.SSH[len(s.SSH)-1]
	line := statusLine{ID: s.ID, Target: alias}
	stdout, stderr, code, err := fleetRun(append(append([]string{}, s.SSH...), "sh", "-s"), strings.NewReader(serverBlock("echo linuxmice-ok")), 20*time.Second)
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		line.State, line.Detail = "unreachable", s.ID+": timed out"
	case err != nil:
		line.State, line.Detail = "unreachable", err.Error()
	case code == 0 && strings.Contains(stdout, "linuxmice-ok"):
		line.State, line.Detail = "online", "a server (attention.toml): SSH through its alias "+alias+" succeeded"
	default:
		first := "no answer"
		if lines := rustLines(stderr); len(lines) > 0 {
			first = lines[0]
		}
		line.State, line.Detail = "unreachable", first
	}
	line.DurationMS = time.Since(started).Milliseconds()
	return line
}

// serverBlock is a script as a server's `sh -s` gets it (lmice's servers).
func serverBlock(script string) string {
	return "{\n" + script + "\n} </dev/null\n"
}

// execResult is lmice fleet exec's -o json.
type execResult struct {
	Action   string   `json:"action"`
	Device   string   `json:"device"`
	Target   string   `json:"target"`
	Command  []string `json:"command"`
	Executed bool     `json:"executed"`
	Success  *bool    `json:"success"`
	ExitCode *int     `json:"exit_code"`
	Stdout   string   `json:"stdout"`
	Stderr   string   `json:"stderr"`
	// Withheld counts the secrets withheld from stdout and stderr
	// (redact.go).
	Withheld int `json:"withheld,omitempty"`
}

// execStdinForwarded: fleet exec passes its stdin on when it is a pipe or a
// file, as ssh does; a terminal's is not (a variable for tests).
var execStdinForwarded = func() bool { return !cli.Terminal(os.Stdin) }

// execInputLimit is the most stdin fleet exec hands a Windows PC's command.
const execInputLimit = 1 << 20

// windowsExecCommand is fleet exec's command for a Windows PC. A command
// with a ClickFix shape (clickfix.go) is refused: an agent's own one-off
// script was stopped as Trojan:Win32/ClickFix.PM!MTB on 2026-11-21 for one.
// The PC's PowerShell reads its script from stdin (powershellStdin), so a
// command beyond ASCII is refused here, before anything is sent, and stdin passed
// on reaches the command as PowerShell's $input, the way it did beside
// -EncodedCommand: read whole (at most execInputLimit), and only when the
// command names $input, so a pipe that never closes (an agent's) blocks
// nothing.
func windowsExecCommand(command string, forward bool, in io.Reader) (string, error) {
	if shapes := clickFixShapesOf(command); len(shapes) > 0 {
		return "", cli.UsageError(fmt.Sprintf("the command holds %s, a shape Microsoft Defender's ClickFix detection looks for (it stopped one such script of ours as Trojan:Win32/ClickFix): give the script as the text it is, lmice fleet exec PC -- 'SCRIPT' (it goes on PowerShell's stdin, never encoded), or as a file: lmice fleet send FILE.ps1 FILE.ps1 -d PC, then lmice fleet exec PC -- 'powershell -NoProfile -ExecutionPolicy Bypass -File $env:USERPROFILE\\FILE.ps1'", strings.Join(shapes, ", ")))
	}
	for _, r := range command {
		if r > 127 {
			return "", cli.UsageError(fmt.Sprintf("the command holds %q (U+%04X): a Windows PC reads lmice's PowerShell from stdin in its console's code page, so a character beyond ASCII is spelled from its code point, [char]0x%04X", r, r, r))
		}
	}
	if !forward || !strings.Contains(strings.ToLower(command), "$input") {
		return command, nil
	}
	raw, err := io.ReadAll(io.LimitReader(in, execInputLimit+1))
	if err != nil {
		return "", err
	}
	if len(raw) > execInputLimit {
		return "", cli.UsageError(fmt.Sprintf("stdin is over %d bytes: a Windows PC's command gets it inside its script; send a file with lmice fleet send instead", execInputLimit))
	}
	text := strings.TrimSuffix(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	var lines []string
	if len(raw) > 0 {
		for _, line := range strings.Split(text, "\n") {
			lines = append(lines, psQuoted(line))
		}
	}
	return "@(" + strings.Join(lines, ", ") + ") | & {\n" + command + "\n}", nil
}

// execLine is the shell line a command's words become, as ssh makes it:
// one word is a line of its own (`-- 'a && b'` runs both), several are
// each quoted (`-- ls 'my dir'`). Every route to a device uses it.
func execLine(words []string) string {
	if len(words) == 1 {
		return words[0]
	}
	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = shellQuote(w)
	}
	return strings.Join(quoted, " ")
}

// runFleetExec is `lmice fleet exec D [--config PATH] -- COMMAND...`.
func runFleetExec(opts cli.Options, words []string, out io.Writer) (err error) {
	usage := "lmice fleet exec DEVICE [--config PATH] [-o json] [-n] -- COMMAND..."
	device := ""
	if len(opts.Devices) > 1 {
		return cli.UsageError("name one device: " + usage)
	}
	if len(opts.Devices) == 1 {
		device = opts.Devices[0]
	}
	if len(words) > 0 && words[0] != "--" && device == "" {
		device, words = words[0], words[1:]
	}
	if len(words) > 0 && words[0] == "--" {
		words = words[1:]
	}
	if device == "" {
		return cli.UsageError("which device? " + usage)
	}
	if old := device; old == "confirm" || old == "preview" {
		return cli.UsageError(fmt.Sprintf("`%s` is not a device", old))
	}
	if len(words) == 0 {
		return cli.UsageError("fleet exec requires a command after --: " + usage)
	}
	switch words[0] {
	case "confirm":
		return cli.UsageError("`confirm` is not a command to run: fleet exec asks nothing (it runs like ssh, logged), so give the command after --")
	case "preview":
		return cli.UsageError("`preview` is not a command to run: did you mean -n?")
	}
	execute := !opts.DryRun
	// Data boundary (ADR 0120): checked before -n dry-run and before requiring
	// the fleet key, so a local device refuses even under -n (and on a device
	// whose own data.toml marks it local over SSH).
	this := platform.DeviceName("")
	localDevs := localDataDevices(this)
	if localDevs[device] && !(device == this && !overSSH()) {
		return errors.New(fleetDataRefusal(dataShows, "fleet exec", this, device, device == this))
	}
	if localDevs[this] && overSSH() {
		return errors.New(fleetDataRefusal(dataShows, "fleet exec", this, this, true))
	}
	result := execResult{Action: "fleet.exec", Device: device, Command: words, Executed: execute}
	if !execute {
		// Logged command under -n: show what would run and exit 0 without
		// touching the fleet key or device inventory.
		return finishExec(opts, out, result, words)
	}
	inv, err := goFleetList(opts.Config)
	if err != nil {
		return err
	}
	forward := execStdinForwarded()
	var argv []string
	var stdin io.Reader
	var timeout time.Duration
	windows := false
	if s, ok := serverOf(inv, device); ok {
		// A server from attention.toml, over its SSH alias.
		result.Target = s.SSH[len(s.SSH)-1]
		script := execLine(words)
		if forward {
			argv, stdin = append(append([]string{}, s.SSH...), script), os.Stdin
		} else {
			argv, stdin, timeout = append(append([]string{}, s.SSH...), "sh", "-s"), strings.NewReader(serverBlock(script)), 600*time.Second
		}
	} else {
		if err := requireFleetKey(inv.KeyPath); err != nil {
			return err
		}
		d, m, ok := deviceOf(inv, device)
		if !ok {
			return fmt.Errorf("unknown fleet device: %s", device)
		}
		if m.Data == dataLocal && !(d.ID == inv.ThisDevice && !overSSH()) {
			return errors.New(fleetDataRefusal(dataShows, "fleet exec", inv.ThisDevice, d.ID, d.ID == inv.ThisDevice))
		}
		result.Device, result.Target = d.ID, d.Target
		if why := away(d.ID, d.Target, tailnetOffline()); why != "" {
			// Not tried: 255, what SSH itself returns.
			f, c := false, 255
			result.Success, result.ExitCode, result.Stderr = &f, &c, why
			return finishExec(opts, out, result, words)
		}
		// A timed hold: it runs (fleet exec is like ssh; the caller
		// decides what it runs), with one line so it is kept light.
		if why := heldNow(d.ID); why != "" && d.ID != inv.ThisDevice {
			fmt.Fprintln(os.Stderr, "note: "+why+"; keep what runs there light (a read, not a change)")
		}
		windows = d.Windows
		if windows {
			command, err := windowsExecCommand(strings.Join(words, " "), forward, os.Stdin)
			if err != nil {
				return err
			}
			// Like ssh: the command runs at normal priority, whether
			// it reads or changes (the caller knows, lmice does not).
			remote, input := powershellArgv(), powershellStdin(powershellPrelude+command)
			argv = append(append([]string{}, m.SSH...), remote...)
			stdin = strings.NewReader(input)
		} else {
			line := `PATH="$HOME/.local/bin:$PATH"; export PATH; ` + execLine(words)
			argv = append(append([]string{}, m.SSH...), line)
			if d.ID == inv.ThisDevice {
				// This machine itself runs it here, as every other
				// command reads it (runOnce): never over SSH to itself,
				// whose own host key no known_hosts of the fleet pins
				// (a fleet's head, reached from a PC, is its own device).
				argv = []string{"sh", "-c", line}
			}
			if forward {
				stdin = os.Stdin
			}
		}
	}
	stdout, stderr, code, runErr := fleetRun(argv, stdin, timeout)
	switch {
	case errors.Is(runErr, context.DeadlineExceeded):
		stdout, stderr, code = "", device+": timed out", 255
	case runErr != nil && code < 0:
		stdout, stderr, code = "", runErr.Error(), 255
	}
	if windows {
		stdout, stderr = strings.ReplaceAll(stdout, "\r\n", "\n"), strings.ReplaceAll(plainCLIXML(stderr), "\r\n", "\n")
	}
	ok := code == 0
	result.Success, result.ExitCode, result.Stdout, result.Stderr = &ok, &code, stdout, stderr
	return finishExec(opts, out, result, words)
}

// finishExec shows how a fleet exec ended and records a run: its output as
// the command printed it (or -o json), and its exit code as lmice's (255
// when it could not be reached).
//
// A secret in the output (a private key's text) is withheld before it is
// shown, whatever the command was (redact.go), with one line on stderr.
func finishExec(opts cli.Options, out io.Writer, result execResult, words []string) error {
	var a, b int
	result.Stdout, a = withholdSecrets(result.Stdout)
	result.Stderr, b = withholdSecrets(result.Stderr)
	result.Withheld = a + b
	switch {
	case !result.Executed:
		// As lmice says a dry run of any command.
		would := wouldRun(os.Args[1:])
		if opts.JSON {
			return cli.WriteJSON(out, map[string]any{"dry_run": true, "executed": false, "would_run": would})
		}
		fmt.Fprintln(os.Stderr, "dry run, would run: "+would)
	case opts.JSON:
		if err := cli.WriteJSON(out, result); err != nil {
			return err
		}
	default:
		io.WriteString(out, result.Stdout)
		io.WriteString(os.Stderr, result.Stderr)
	}
	noteWithheld(os.Stderr, result.Withheld)
	if !result.Executed {
		return nil
	}
	// The command line too (cut at 300 characters), so the change log says
	// what ran; secrets never go on a command line here.
	line := []rune(strings.NewReplacer("\n", " ", "\r", " ").Replace(strings.Join(words, " ")))
	if len(line) > 300 {
		line = line[:300]
	}
	exit := "signal"
	if result.ExitCode != nil {
		exit = fmt.Sprint(*result.ExitCode)
	}
	var failure error
	if result.Success == nil || !*result.Success {
		failure = fmt.Errorf("exit %s", exit)
	}
	recordExec(result.Device, string(line), words[0], exit, failure)
	if failure == nil {
		return nil
	}
	code := 255
	if result.ExitCode != nil && *result.ExitCode > 0 {
		code = *result.ExitCode
	}
	return cli.RemoteExit{Code: code}
}

// wouldRun is the command line as a dry run shows it: lmice and its words,
// -n and -y left out before --.
func wouldRun(args []string) string {
	shown := []string{"lmice"}
	for i, a := range args {
		if a == "--" {
			shown = append(shown, args[i:]...)
			break
		}
		if a != "-n" && a != "--dry-run" && a != "-y" && a != "--yes" {
			shown = append(shown, a)
		}
	}
	return strings.Join(shown, " ")
}

// recordExec writes a fleet exec into the change log, as lmice did: its
// device as the record's target, the command, the program and its exit code.
func recordExec(device, command, program, exit string, failure error) {
	if err := changes.AppendRecord(changes.Path(), "fleet.exec", device, map[string]string{"command": command, "program": program, "exit_code": exit}, failure, time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, "warning: the run was not written to the change log:", err)
	}
}
