package main

// `lmice open` where lmice is its Go part alone: lmice.exe on a PC that
// reaches the fleet one way (reach.go), and lmice on macOS. A backup way
// in: if RustDesk fails, or a hack or malware disables it, a laptop is not
// left helpless.
//
// The same terminal as the whole lmice's `lmice open` on Linux
// (crates/lmice/src/features/everyday.rs): one SSH login with this
// machine's own key and the host key it pinned, a terminal on both ends,
// in a slot of the device's terminal integration (or tmux) so the session keeps
// running when the window closes. No RustDesk, no browser, nothing
// listening here: only ssh and the device's sshd.

import (
	"bufio"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"slices"
	"strings"
	"time"
)

// openSlot is the capability of a terminal integration's slot.
const openSlot = "terminal.slot"

// openViews are the capabilities lmice open shows in place of one slot: a
// program that runs in a terminal on the device and shows more than one
// shell (every slot in a sidebar, every device's shell). The integration
// answering one is data in components/ (ADR 0114); its words follow its
// command, nothing added. The same list as crates/lmice's OPEN_VIEWS.
var openViews = []string{"terminal.slots", "display.shells"}

// openView says whether a word is one of openViews.
func openView(word string) bool {
	return slices.Contains(openViews, word)
}

// openRemote is what the device runs: the slot of the integration that
// answers terminal.slot in this build's components (ADR 0114), else a
// tmux session of that name (the same line as crates/lmice's `lmice open`).
// For a view (openViews) it is the integration answering that view; a
// device without it says so and opens terminal a instead.
func openRemote(lane string) (string, error) {
	path := `PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"; export PATH; `
	home, _ := os.UserHomeDir()
	if !openView(lane) {
		return path + openSlotLine(home, lane), nil
	}
	a, ok := bridgeFor(componentsDir(), lane, disabledIntegrations(home))
	if !ok {
		return "", cli.UsageError(fmt.Sprintf("no integration in this lmice answers %s (lmice integrations lists them)", lane))
	}
	run := a.Command
	for _, w := range a.Words {
		run += " " + shellQuote(w)
	}
	return path + `if command -v ` + a.Command + ` >/dev/null; then exec ` + run + `; ` +
		`else echo "$(hostname) has no ` + a.Command + ` (` + lane + `): terminal a instead" >&2; ` + openSlotLine(home, "a") + `; fi`, nil
}

// openSlotLine is the shell line that opens a slot: the terminal
// integration's, else a tmux session of that name.
func openSlotLine(home, lane string) string {
	tmux := `command -v tmux >/dev/null; then exec tmux new -A -s ` + lane
	a, ok := bridgeFor(componentsDir(), openSlot, disabledIntegrations(home))
	if !ok {
		return `if ` + tmux + `; else echo "$(hostname) has no tmux; install it there" >&2; exit 1; fi`
	}
	words := make([]string, 0, len(a.Words))
	for _, w := range a.Words {
		words = append(words, shellQuote(w))
	}
	return `if command -v ` + a.Command + ` >/dev/null; then exec ` + a.Command + ` ` + strings.Join(words, " ") + ` ` + lane + `; ` +
		`elif ` + tmux + `; ` +
		`else echo "$(hostname) has neither ` + a.Command + ` nor tmux; install tmux there" >&2; exit 1; fi`
}

// openLane says whether a word is a lane, a to j.
func openLane(word string) bool {
	return len(word) == 1 && word[0] >= 'a' && word[0] <= 'j'
}

// openArgs: the device ("" for this PC's first), the lane (a) or a view
// (openViews), and whether --start-entry asks for a Start menu entry.
func openArgs(opts cli.Options) (device, lane string, entry bool, err error) {
	usage := "lmice open [DEVICE] [LANE a-j | " + strings.Join(openViews, " | ") + "] [--start-entry], or lmice open --terminal-menu"
	lane = "a"
	names := append([]string{}, opts.Devices...)
	lanes := 0
	for _, a := range opts.Rest {
		switch {
		case a == "--start-entry":
			entry = true
		case openLane(a), openView(a):
			lane = a
			lanes++
		case cli.PlainName(a):
			names = append(names, a)
		default:
			return "", "", false, cli.UsageError(fmt.Sprintf("unexpected %q: %s", a, usage))
		}
	}
	if opts.Fleet || len(names) > 1 || lanes > 1 {
		return "", "", false, cli.UsageError("one device and one lane: " + usage)
	}
	if len(names) == 1 {
		device = names[0]
	}
	return device, lane, entry, nil
}

// cmdOpen is `lmice open` in the command table (main.go): its help and how it runs.
var cmdOpen = Command{
	// lmice.exe's and lmice on macOS's; on Linux `lmice open` is the
	// whole lmice's (crates/lmice, everyday.rs), so the guide does not
	// list it twice.
	Name:    "open",
	About:   "A terminal on a fleet device from lmice.exe on a PC that reaches the fleet (lmice fleet reach) or lmice on a Mac, without RustDesk or a browser: one SSH login with this machine's own key and pinned host keys, a terminal on both ends, in a slot of the device's terminal integration (or tmux), so it keeps running when the window closes; detach with Ctrl-b d. In place of a slot, terminal.slots shows every slot in a sidebar and display.shells every device's shell (the integrations that answer them). On a PC the device defaults to the first one its reach list names (the fleet's controller), and --start-entry adds a Start menu entry (lmice.exe with these words) that opens it in one click. On Linux the whole lmice runs lmice open",
	Example: "lmice open; lmice open server1; lmice open server1 b; lmice open -d server2 c; lmice open terminal.slots; lmice open display.shells --start-entry -y; lmice open --terminal-menu -y",
	Data:    dataShows,
	words:   true,
	options: "Options: DEVICE or -d DEVICE (one of the devices this machine reaches; on a PC the first of its reach list when left out), LANE a to j (default a), or terminal.slots or display.shells in its place, --start-entry (on a Windows PC: a Start menu entry for it, named after the view's integration or lmice terminal LANE, with \"on DEVICE\", the device it opens on (a view's \"here\" is that device), so it never reads as a program of the PC itself; asks first, -y approves), or --terminal-menu alone (on a Windows PC: every device it reaches in Windows Terminal's menu, each a tab running lmice open DEVICE terminal.slots, through Terminal's own fragment file; Terminal's first tab stays the PC's own shell; asks first, -y approves)\n",
	run:     runOpen,
	Systems: []string{"windows", "mac"},
}

func runOpen(opts cli.Options, out io.Writer) (err error) {
	if !platform.GoOnly() {
		return runOpenLinux(opts, out)
	}
	if slices.Contains(opts.Rest, "--terminal-menu") {
		if len(opts.Rest) > 1 || len(opts.Devices) > 0 || opts.Fleet {
			return cli.UsageError("lmice open --terminal-menu takes no device or lane: it adds every device this PC reaches")
		}
		return openTerminalMenu(opts, out)
	}
	name, lane, entry, err := openArgs(opts)
	if err != nil {
		return err
	}
	if entry {
		return openStartEntry(opts, name, lane, out)
	}
	// Started from a Start menu entry the window is lmice's own and closes
	// when lmice ends: a failure waits for Enter, so it can be read.
	if ownConsole() {
		defer func() {
			if err != nil {
				fmt.Fprintf(os.Stderr, "lmice open: %v\nPress Enter to close this window.\n", err)
				bufio.NewReader(os.Stdin).ReadString('\n')
			}
		}()
	}
	remote, err := openRemote(lane)
	if err != nil {
		return err
	}
	this := platform.DeviceName("")
	if os.Getenv(reachedVar) != "" || !reachTTY() {
		return fmt.Errorf("lmice open is a terminal for the person at this machine's keyboard, and %s on %s has no terminal here: run it in a terminal window", platform.GoOnlyName(), this)
	}
	if name == "" {
		devices, err := desktopDevices(this)
		if err != nil {
			return err
		}
		if len(devices) == 0 || !platform.NativeWindows {
			return cli.UsageError("name the device: lmice open DEVICE [LANE]")
		}
		// A PC's first reach device is the fleet's controller (the
		// install line writes it first).
		name = devices[0].Name
	}
	d, err := desktopDevice(name, this)
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	_, key, known := reachFiles(home)
	if f, ok := reachFleetOf(d.Name); ok {
		key, known = f.Key, f.Known
	}
	if _, err := os.Stat(key); err != nil {
		if platform.NativeWindows {
			return fmt.Errorf("this PC has no key to reach %s with (%s): run the install line's reach ending again", d.Name, key)
		}
		return fmt.Errorf("this machine has no fleet key to reach %s with (%s)", d.Name, key)
	}
	if openView(lane) {
		fmt.Fprintf(os.Stderr, "Opening %s on %s.\n", lane, d.Name)
	} else {
		fmt.Fprintf(os.Stderr, "Opening terminal %s on %s; detach with Ctrl-b d, it keeps running.\n", lane, d.Name)
	}
	code, err := reachExec(reachSSHArgs(key, known, d, true, remote))
	if err != nil {
		return err
	}
	if code != 0 {
		if code == 255 {
			fmt.Fprintf(out, "ssh could not open a session on %s (exit 255): is it on, and does this PC's key line there allow a terminal? `lmice health -d %s` from here says whether it answers.\n", d.Name, d.Name)
		}
		return cli.RemoteExit{Code: code}
	}
	return nil
}

// openEntryRun runs the Start entry's script in this PC's own Windows
// PowerShell and returns what it printed (a variable: a test replaces it).
var openEntryRun = func(script string) (string, error) {
	here := Machine{ID: platform.DeviceName(""), Windows: true}
	argv, stdin := windowsCommandOn(here, here.ID, script)
	r := runOn(here, here.ID, argv, stdin, time.Minute)
	if !r.Started {
		return "", r.Err
	}
	if r.Code != 0 {
		return "", fmt.Errorf("Windows PowerShell ended with %d: %s", r.Code, strings.TrimSpace(r.Stdout+r.Stderr))
	}
	return r.Stdout, nil
}

// openEntryTitle is the Start entry's name: a view's integration's
// display_name (its command when the name has more than letters, digits,
// spaces and -_.), else "lmice terminal LANE"; "on DEVICE" when one is
// named.
func openEntryTitle(device, lane string) (string, error) {
	title := "lmice terminal " + lane
	if openView(lane) {
		home, _ := os.UserHomeDir()
		a, ok := bridgeFor(componentsDir(), lane, disabledIntegrations(home))
		if !ok {
			return "", cli.UsageError(fmt.Sprintf("no integration in this lmice answers %s (lmice integrations lists them)", lane))
		}
		title = a.Command
		if plainTitle(a.Name) {
			title = a.Name
		}
	}
	if device != "" {
		title += " on " + device
	}
	return title, nil
}

// plainTitle says whether a name can be a Start entry's file name as it is.
func plainTitle(s string) bool {
	if strings.TrimSpace(s) != s || s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r == ' ' || r == '-' || r == '_' || r == '.' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

// openStartEntry writes a Start menu entry for this lmice open: a shortcut
// to lmice.exe itself with the words open [DEVICE] LANE, so a click (or
// its name typed after the Windows key) opens one terminal window with that
// view or slot. lmice.exe, a signed program, never a script (a desktop
// shortcut to a script was once quarantined as Trojan.Loader). It
// names the device it opens on, the reach list's first when none is given:
// a view's "here" is that device, never the PC. An entry of
// that name that starts something else is kept aside as .bak-DATE first;
// one that starts the same is left as it is. Shortcuts are made through
// Windows' own WScript.Shell, as install.ps1 makes lmice.lnk; Constrained
// Language Mode refuses it and the error says so.
func openStartEntry(opts cli.Options, device, lane string, out io.Writer) (err error) {
	if !platform.NativeWindows {
		return cli.UsageError("a Start menu entry is for lmice.exe on a Windows PC; run lmice open --start-entry there")
	}
	if device == "" {
		// Whatever it shows runs on a device, never on the PC: the entry
		// names that device (the reach list's first, which a click would
		// pick), in its words and its title, so it never reads as a program
		// of the PC itself.
		devices, err := desktopDevices(platform.DeviceName(""))
		if err != nil {
			return err
		}
		if len(devices) == 0 {
			return cli.UsageError("name the device: lmice open DEVICE " + lane + " --start-entry")
		}
		device = devices[0].Name
	}
	if device != "" {
		d, err := desktopDevice(device, platform.DeviceName(""))
		if err != nil {
			return err
		}
		device = d.Name
	}
	title, err := openEntryTitle(device, lane)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	words := "open"
	if device != "" {
		words += " " + device
	}
	words += " " + lane
	question := fmt.Sprintf("Add the Start menu entry %q, which opens a terminal window running lmice %s (lmice.exe itself, %s)? An entry of that name that starts something else is kept aside as .bak-DATE.", title, words, exe)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("open.start-entry", question, err) }()
	script := `$link = Join-Path ([Environment]::GetFolderPath('Programs')) ` + psQuoted(title+".lnk") + `
$exe = ` + psQuoted(exe) + `
$words = ` + psQuoted(words) + `
$shell = New-Object -ComObject WScript.Shell
if (Test-Path -LiteralPath $link) {
  $old = $shell.CreateShortcut($link)
  if ($old.TargetPath -eq $exe -and $old.Arguments -eq $words) { "same=$link"; return }
  $aside = "$link.bak-$(Get-Date -Format yyyy-MM-dd)"
  $n = 1
  while (Test-Path -LiteralPath $aside) { $n++; $aside = "$link.bak-$(Get-Date -Format yyyy-MM-dd)-$n" }
  Move-Item -LiteralPath $link -Destination $aside -ErrorAction Stop
  "aside=$aside"
}
$s = $shell.CreateShortcut($link)
$s.TargetPath = $exe
$s.Arguments = $words
$s.WorkingDirectory = $env:USERPROFILE
$s.IconLocation = "$exe,0"
$s.Description = "lmice $words"
$s.Save()
$r = $shell.CreateShortcut($link)
"made=$link|$($r.TargetPath)|$($r.Arguments)"
`
	said, err := openEntryRun(script)
	if err != nil {
		return fmt.Errorf("no Start menu entry: %v", err)
	}
	for _, line := range strings.Split(said, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "aside="):
			fmt.Fprintf(out, "The entry that was there is kept as %s.\n", strings.TrimPrefix(line, "aside="))
		case strings.HasPrefix(line, "same="):
			fmt.Fprintf(out, "The Start menu entry %q is there already and runs lmice %s.\n", title, words)
			return nil
		case strings.HasPrefix(line, "made="):
			parts := strings.SplitN(strings.TrimPrefix(line, "made="), "|", 3)
			if len(parts) != 3 || !strings.EqualFold(parts[1], exe) || parts[2] != words {
				return fmt.Errorf("the Start menu entry reads back as %q, not lmice.exe %s", line, words)
			}
			fmt.Fprintf(out, "Start menu entry %q: press the Windows key, type its name and press Enter, or click it; it runs %s %s (%s).\n", title, exe, words, parts[0])
			return nil
		}
	}
	return fmt.Errorf("the Start menu entry was not read back: %s", strings.TrimSpace(said))
}
