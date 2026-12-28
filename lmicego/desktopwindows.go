package main

// `lmice desktop -d D` from a Linux controller (desktop.go): handles Linux,
// macOS and plain Windows devices of the fleet (os = "windows" in the
// fleet file).
//
// For a Linux or macOS device, one SSH login checks its home, viewer and
// data mark; a second forwards a free loopback port here to the viewer's
// private Unix socket there and runs the viewer's words. For a Windows
// device, the desktop viewer listens on a loopback port lmice names
// (`--listen 127.0.0.1:PORT`), since OpenSSH for Windows forwards no Unix
// sockets; it shows the signed-in desktop for as long as the session lasts.
// So one login over the fleet's SSH (lmice fleet list's command, pinned
// host key) asks the PC in PowerShell where the viewer is and which shell
// its sshd runs; a second forwards a free loopback port here to the
// viewer's port there and runs the viewer's words; the session itself is
// desktopRun's, as for a Linux or Mac device.

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"regexp"
	"strings"
)

// desktopWindowsPort is where lmice has the viewer listen on a Windows
// device.
const desktopWindowsPort = 47800

// desktopWindowsProbe asks the PC for the viewer (command, a plain name) in
// %LOCALAPPDATA%\COMMAND, where its own install puts it, else on the
// user's PATH (lmice's install line puts a product beside lmice.exe), and
// the shell its sshd runs commands with (cmd.exe unless DefaultShell names
// another).
func desktopWindowsProbe(command string) string {
	return `$v = Join-Path $env:LOCALAPPDATA '` + command + `\` + command + `.exe'
if (-not (Test-Path -LiteralPath $v)) { $c = Get-Command '` + command + `.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; if ($c) { $v = $c.Source } }
"path=$v"
if (Test-Path -LiteralPath $v) { "viewer=yes" }
"shell=$((Get-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -ErrorAction SilentlyContinue).DefaultShell)"`
}

// A Windows path to an .exe that nothing in cmd.exe or PowerShell reads as
// more than a path inside quotes.
var desktopWindowsPath = regexp.MustCompile(`^[A-Za-z]:\\[^"\r\n%^&|<>` + "`" + `$]*\.exe$`)

// A word of the viewer's that means the same to cmd.exe and PowerShell.
var desktopWindowsWord = regexp.MustCompile(`^-{0,2}[A-Za-z0-9][A-Za-z0-9._=-]*$`)

// desktopFromLinux: `lmice desktop -d D [--display :0]` from a Linux
// controller, for any fleet device (Linux, macOS or Windows).
func desktopFromLinux(opts cli.Options, out io.Writer) error {
	name, display, err := desktopArgs(opts)
	if err != nil {
		return err
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	m, err := findMachine(machines, name)
	if err != nil {
		return err
	}
	if m.Refused != "" {
		return errors.New(m.Refused)
	}
	if why := boundary(dataShows, "desktop", m, this, overSSH()); why != "" {
		return errors.New(why)
	}
	if opts.DryRun {
		would := "lmice desktop -d " + m.ID
		if display != ":0" {
			would += " --display " + display
		}
		if opts.Config != "" {
			would += " --config " + opts.Config
		}
		if opts.JSON {
			return cli.WriteJSON(out, map[string]any{"dry_run": true, "executed": false, "would_run": would})
		}
		fmt.Fprintf(out, "dry run, would run: %s\n", would)
		return nil
	}
	switch {
	case m.ID == this:
		return fmt.Errorf("%s is this machine: its own screen is in front of you", m.ID)
	case m.leftAlone() != "":
		return fmt.Errorf("%s: %s", m.ID, m.leftAlone())
	case len(m.SSH) < 2:
		return fmt.Errorf("%s: lmice fleet list gives no SSH command", m.ID)
	}
	viewer, err := desktopViewer()
	if err != nil {
		return err
	}
	if m.Windows {
		return desktopWindowsSession(m, viewer, opts, out)
	}
	return desktopUnixSession(m, this, viewer, display, opts, out)
}

// desktopWindowsDevice: `lmice desktop -d D` for a plain Windows device,
// from a Linux controller.
func desktopWindowsDevice(opts cli.Options, out io.Writer) error {
	return desktopFromLinux(opts, out)
}

func desktopWindowsSession(m Machine, viewer bridgeAnswer, opts cli.Options, out io.Writer) error {
	argv, stdin := windowsCommand(desktopWindowsProbe(viewer.Command))
	stdout, stderr, err := desktopAsk(append(append([]string{}, m.SSH[1:]...), argv...), stdin)
	answer := lineValues(stdout)
	if err != nil || answer["path"] == "" {
		return fmt.Errorf("%s did not answer over SSH (%s)", m.ID, cmp.Or(lastLine(stderr), "no answer"))
	}
	if answer["viewer"] != "yes" {
		return fmt.Errorf("%s has no %s for Windows (looked in %s and on its PATH): %s", m.ID, cmp.Or(viewer.Name, viewer.Command), answer["path"], cmp.Or(viewer.InstallWindows, "its component file names no install for Windows"))
	}
	remote, err := desktopWindowsRemote(answer["path"], answer["shell"], viewer.Words)
	if err != nil {
		return fmt.Errorf("%s: %w", m.ID, err)
	}
	tunnel, err := freeLoopbackPort()
	if err != nil {
		return err
	}
	return desktopRun(m.ID, tunnel, desktopWindowsArgs(m.SSH, tunnel, remote), opts, out)
}

func desktopUnixSession(m Machine, this string, viewer bridgeAnswer, display string, opts cli.Options, out io.Writer) error {
	argv := []string{"sh", "-c", desktopProbeScript(viewer.Command)}
	stdout, stderr, err := desktopAsk(append(append([]string{}, m.SSH[1:]...), argv...), "")
	answer := lineValues(stdout)
	home := answer["home"]
	if err != nil || !strings.HasPrefix(home, "/") || strings.ContainsAny(home, "'\"\\\r\n") {
		return fmt.Errorf("%s did not answer over SSH (%s)", m.ID, cmp.Or(lastLine(stderr), "no answer"))
	}
	if answer["data"] == "local" {
		return errors.New(dataRefusal(dataShows, "desktop", m.ID, m.ID == this && overSSH()))
	}
	if answer["viewer"] != "yes" {
		return fmt.Errorf("%s has no %s in ~/.local/bin/%s (it shows Linux desktops on X11 and a Mac's screen): %s", m.ID, cmp.Or(viewer.Name, viewer.Command), viewer.Command, strings.ReplaceAll(viewer.Install, "{device}", m.ID))
	}
	socket := home + "/.local/state/linuxmice/desktop/viewer.sock"
	tunnel, err := freeLoopbackPort()
	if err != nil {
		return err
	}
	words := make([]string, 0, len(viewer.Words))
	for _, w := range viewer.Words {
		words = append(words, shellQuote(w))
	}
	remote := fmt.Sprintf(`exec "$HOME/.local/bin/%s" %s --socket %s --display %s`, viewer.Command, strings.Join(words, " "), shellQuote(socket), shellQuote(display))
	return desktopRun(m.ID, tunnel, desktopForwardArgs(m.SSH, tunnel, socket, remote), opts, out)
}

// desktopWindowsRemote is the session's command as the device's SSH shell
// reads it: the viewer's path quoted for cmd.exe or for PowerShell, then
// its words, which must be plain (letters, digits, - . _ =).
func desktopWindowsRemote(viewer, shell string, words []string) (string, error) {
	if !desktopWindowsPath.MatchString(viewer) {
		return "", fmt.Errorf("the viewer's path %q has characters lmice does not pass to a Windows shell", viewer)
	}
	for _, w := range words {
		if !desktopWindowsWord.MatchString(w) {
			return "", fmt.Errorf("the viewer's word %q has characters lmice does not pass to a Windows shell", w)
		}
	}
	serve := fmt.Sprintf(" %s --listen 127.0.0.1:%d", strings.Join(words, " "), desktopWindowsPort)
	switch base := strings.ToLower(shell[strings.LastIndexAny(shell, `\/`)+1:]); base {
	case "", "cmd", "cmd.exe":
		return `"` + viewer + `"` + serve, nil
	case "powershell", "powershell.exe", "pwsh", "pwsh.exe":
		return "& " + psQuoted(viewer) + serve, nil
	}
	return "", fmt.Errorf("its SSH shell is %s; lmice desktop runs the viewer through cmd or PowerShell", shell)
}

// desktopWindowsArgs are ssh's arguments for the session (the program
// left out): lmice's own SSH command for the device, after the forward.
// ssh takes the first value it is given for an option, so the forward's
// ClearAllForwardings=no outranks the =yes in lmice's command, which keeps
// every other use of it free of forwards.
func desktopForwardArgs(ssh []string, tunnel int, target, remote string) []string {
	args := []string{"-o", "ClearAllForwardings=no", "-o", "ExitOnForwardFailure=yes",
		"-L", fmt.Sprintf("127.0.0.1:%d:%s", tunnel, target)}
	return append(append(args, ssh[1:]...), remote)
}

func desktopWindowsArgs(ssh []string, tunnel int, remote string) []string {
	return desktopForwardArgs(ssh, tunnel, fmt.Sprintf("127.0.0.1:%d", desktopWindowsPort), remote)
}
