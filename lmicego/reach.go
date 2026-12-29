package main

// One way from a PC to the fleet (all of lmice from a laptop, but nothing
// from lmice to the laptop): ADR 0106's controller-only
// trust, on a Windows PC.
//
// On the PC, the reach line (irm SITE/reach | iex) installs
// lmice.exe, makes the PC's own key with Windows' own ssh-keygen (no
// administrator), writes reach.toml (the fleet devices it runs lmice on, in
// order) and their host keys as the fleet pinned them, and prints one
// command for the fleet:
//
//	lmice fleet reach PC --key 'ssh-ed25519 ...' --from ADDRESS -y
//
// which lets that key in on those devices, from that address only, with no
// agent or X11 forwarding (from="...",restrict,port-forwarding,pty: the
// port forwarding is lmice desktop's tunnel, desktop.go), and records whose
// it is. Then
// every lmice command lmice.exe does not run on the PC itself (one it does
// not have, one with -d for another machine or --fleet, the fleet's
// commands) runs with the whole lmice of the first of those devices that
// answers, as if typed there: lmice attention, lmice health --fleet, lmice
// fleet exec D -- CMD, lmice guide --fleet.
//
// Nothing lets the fleet in to the PC: no SSH server on it, no fleet key
// for it, no entry in the fleet file. The key comes out again with lmice ssh
// revoke FINGERPRINT -d D -y on each device.
//
// A Mac in the fleet runs lmice the same way since ADR 0122's addendum:
// its lmice is this Go program alone, and what it does not run
// on the Mac itself runs with the whole lmice of the first device of the
// fleet file's [fleet] reach that answers (the Mac left out), with the
// Mac's own fleet key and the host keys it pinned; no reach.toml needed.
//
// Never more than one hop, and never a command that works on this
// machine's own files elsewhere: a Go-only lmice given a command another
// machine passed on (LMICE_REACHED in its command line), or asked over SSH
// without a terminal (a fleet device's lmice asking this one), runs nothing
// elsewhere, and the commands in hereOnly are refused instead of answered
// about another machine. A person in an SSH session, with a terminal, is
// served as at the keyboard.

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/vault"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// reachDevice is one fleet device a PC runs lmice on.
type reachDevice struct{ Name, SSH string }

var (
	// A user@host ssh takes as its destination and nothing else (no
	// leading dash, no option, no shell character).
	reachTargetPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9.:_-]+$`)
	// The public key line the install line prints: an ed25519 key alone.
	reachKeyPattern = regexp.MustCompile(`^ssh-ed25519 (AAAAC3NzaC1lZDI1NTE5[A-Za-z0-9+/]{48})( [A-Za-z0-9 +/=@._-]{0,100})?$`)
)

// reachedVar marks a command another machine passed on (remoteLmice sets
// it): a Go-only lmice that gets one passes nothing on again.
const reachedVar = "LMICE_REACHED"

// reachConnectTimeout is how long ssh tries a device before the next one.
const reachConnectTimeout = 5 * time.Second

// reachFiles are the PC's reach list, its own key and the pinned host keys.
func reachFiles(home string) (list, key, known string) {
	state := filepath.Join(home, ".local", "state", "linuxmice", "fleet")
	return filepath.Join(home, ".config", "linuxmice", "reach.toml"), filepath.Join(state, "id_ed25519"), filepath.Join(state, "known_hosts")
}

// parseReach reads a reach list's [[device]] blocks (reachfleets.go reads
// its [fleet] table too).
func parseReach(text string) ([]reachDevice, error) {
	_, _, devices, err := parseReachFleet(text)
	return devices, err
}

// reachList is every device this machine runs lmice on, fleet by fleet
// (reachFleets): the reach lists of a PC outside the fleets, else, on a
// Go-only device in a fleet, its fleet file's; none without either.
func reachList() ([]reachDevice, error) {
	fleets, err := reachFleets()
	var out []reachDevice
	for _, f := range fleets {
		out = append(out, f.Devices...)
	}
	return out, err
}

// fleetReachOwn is a Go-only fleet device's reach list, from the fleet file in
// its fleet folder (none when it has none).
func fleetReachOwn() []reachDevice {
	path, err := nativeFleetFile()
	if err != nil {
		return nil
	}
	raw, err := readFleetFile(path)
	if err != nil {
		return nil
	}
	return fleetReachList(string(raw), platform.DeviceName(""))
}

// fleetReachList: the fleet file's [fleet] reach in order, else its
// release_host, with this device left out, each with its [[device]] ssh
// where lmice reaches it directly (user@host: no via, not Windows).
func fleetReachList(text, this string) []reachDevice {
	settings := parseFleetTable(text)
	names := splitNames(settings["reach"])
	if len(names) == 0 && cli.PlainName(settings["release_host"]) {
		names = []string{settings["release_host"]}
	}
	targets := fleetDeviceTargets(text)
	var out []reachDevice
	for _, n := range names {
		if target, ok := targets[n]; ok && !strings.EqualFold(n, this) {
			out = append(out, reachDevice{n, target})
		}
	}
	return out
}

// splitNames: "server, laptop" as plain names.
func splitNames(text string) []string {
	var out []string
	for _, n := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' }) {
		if cli.PlainName(n) {
			out = append(out, n)
		}
	}
	return out
}

// fleetDeviceTargets: each [[device]]'s ssh by name, where lmice reaches it
// directly (user@host; no via, not Windows).
func fleetDeviceTargets(text string) map[string]string {
	out := map[string]string{}
	devices, _ := fleetDecode(text)
	for _, d := range devices {
		if d.Via == "" && d.OS != "windows" && cli.PlainName(d.Name) && reachTargetPattern.MatchString(d.SSH) {
			out[d.Name] = d.SSH
		}
	}
	return out
}

// hereOnly are the whole lmice's commands (or command and first word) that
// work on the machine they run on: its repositories and working folder,
// its paths, its pair, its browser and screen. Run with another device's
// lmice they would read or change that device's instead, so a Go-only
// lmice refuses them rather than pass them on. On a Mac, `guard push` (the
// pre-push hook) and `backups verify` run here (main.go).
// lmice desktop shows another device's screen here and lmice open gives a
// terminal there, so both run here (desktop.go, open.go) and are not in
// this list.
var hereOnly = []string{"guard", "sync", "leave", "back", "signin", "workspace manifest", "fleet send", "fleet fetch"}

// reachRefused says why a command this lmice does not run here may not run
// with a fleet device's lmice either; "" when it may.
func reachRefused(name string, opts cli.Options) string {
	this := platform.DeviceName("")
	word := name
	if len(opts.Rest) > 0 {
		word += " " + opts.Rest[0]
	}
	switch {
	case os.Getenv(reachedVar) != "":
		// Passed on to this machine by another one: one hop at most.
		return fmt.Sprintf("lmice %s is not in %s on %s, and it was passed on to this machine by another one, so it is not passed on again (one hop at most): run it with a fleet device's whole lmice", name, platform.GoOnlyName(), this)
	case overSSH() && !reachTTY():
		// A fleet device's lmice asking this one's (no terminal): it
		// answers for this machine or not at all, never with another's.
		return fmt.Sprintf("lmice %s is not in %s on %s, and asked over SSH without a terminal (another machine's lmice asking this one) it answers for this machine or not at all: run it with a fleet device's whole lmice", name, platform.GoOnlyName(), this)
	case !(name == "guard" && len(opts.Devices) > 0 && !onlyThis(opts.Devices)) && (slices.Contains(hereOnly, name) || slices.Contains(hereOnly, word)):
		return fmt.Sprintf("lmice %s works on the machine it runs on, and %s on %s does not have it yet; another device's lmice would answer for itself instead, so it is not passed on", word, platform.GoOnlyName(), this)
	case slices.Contains(dataIn, word) && keepsDataHere():
		// A PC whose data stays on it (ADR 0120) never types a secret or a
		// password export into another fleet's vault: on a work laptop
		// that would put company data on the person's own devices, which
		// an employment contract can forbid.
		return fmt.Sprintf("lmice %s would put what you type here into the vault of the fleet this PC reaches, and %s keeps its data on it (data = \"local\"), so it is not passed on; a secret of this PC belongs in its own organisation's vault", word, this)
	}
	return ""
}

// dataIn are the commands that carry what is typed on this machine into the
// reached fleet's records: a secret, a password manager's export.
var dataIn = []string{"vault add", "vault import"}

// The vault encrypts nothing to the backup key on such a machine, and its
// push reaches devices and servers as lmice fleet does.
func init() {
	vault.ShellOn = vaultShellOn
	// A vault find reads the fleet's devices as lmice tools does (none
	// when the fleet cannot be read, as fleet_access.rs's load_inventory
	// left it) in the fleet file's checkouts' folder.
	vault.FleetDevices = func() []string {
		names, _ := newToolsFleet("").devices()
		return names
	}
	vault.RunOn = func(device, script string, timeout time.Duration) (string, error) {
		// The fleet's key first, as the Rust part's fleet SSH asked.
		if device != platform.DeviceName("") {
			if err := requireFleetKey(fleetKeyPath()); err != nil {
				return "", err
			}
		}
		_, output, unreached := newToolsFleet("").run(device, script, timeout)
		if unreached != nil {
			return "", errors.New(unreached.detail)
		}
		return output, nil
	}
	vault.CheckoutRoot = checkoutsSetting
}

// vaultShellOn is the command that runs script with sh on device for a
// vault push (transport.rs's shell_on): here itself, else over the fleet's
// SSH, else for a server from attention.toml over its own SSH alias; the
// fleet's own error when neither reaches it.
func vaultShellOn(device, script string) (*exec.Cmd, error) {
	if device == platform.DeviceName("") {
		return exec.Command("sh", "-c", script), nil
	}
	inv, err := goFleetList("")
	if err != nil {
		return nil, err
	}
	remote := "sh -c " + vault.ShellPath(script)
	failure := requireFleetKey(inv.KeyPath)
	if failure == nil {
		if _, m, ok := deviceOf(inv, device); ok && len(m.SSH) > 0 {
			return exec.Command(m.SSH[0], append(append([]string{}, m.SSH[1:]...), remote)...), nil
		}
		failure = fmt.Errorf("unknown fleet device: %s", device)
	}
	if s, ok := serverOf(inv, device); ok && len(s.SSH) > 0 {
		return exec.Command(s.SSH[0], append(append([]string{}, s.SSH[1:]...), remote)...), nil
	}
	return nil, failure
}

// keepsDataHere: this machine keeps its data on it (`fleet standalone --local`).
func keepsDataHere() bool {
	home, err := os.UserHomeDir()
	return err == nil && newStandalone(home).marked()
}

// reachWanted: the commands a Go-only lmice does not run here itself, on a
// machine that reaches a fleet: one it does not have, one for another
// machine (-d) or for the fleet (--fleet), the fleet's own (all but
// standalone), and the fleet's guide (guide --fleet on a PC; a Mac's guide
// is the fleet's).
func reachWanted(name string, opts cli.Options) bool {
	if wantsCommandHelp(name, opts.Rest) {
		return false
	}
	if controllerHere(name, opts) {
		// A controller of its fleet runs it here, with its own key
		// (controller.go), whichever device is up.
		return false
	}
	switch name {
	case "", "help", "--help", "-h", "version", "--version", "commands", "probe", "micedale":
		return false
	case "guide":
		return opts.Fleet || platform.NativeMac
	case "desktop", "open":
		// The browser and the screen it shows, or the terminal, are this
		// machine's, whichever device they reach (-d D too): desktop.go and
		// open.go reach the device themselves.
		return false
	case "fleet":
		// A PC reaching a fleet over its install site does it here
		// (reachsite.go).
		if reachSiteWords(opts) {
			return false
		}
		return len(opts.Rest) == 0 || opts.Rest[0] != "standalone"
	case "server":
		// The head's backup is pulled by this machine itself
		// (serverbackup.go): it reaches the head on its own.
		if headPull(opts) || serverJoinHere(opts) {
			return false
		}
	case "backups":
		// On a Mac the backup check runs where the key is (main.go), and
		// the USB copy, about a drive on this machine, is not passed on
		// (it runs on Linux only, so lmice here says so).
		if platform.NativeMac && len(opts.Rest) > 0 && (opts.Rest[0] == "usb" || opts.Rest[0] == "verify") {
			return false
		}
	case "net":
		// A Mac's side of the Linux lmice's net join (netmember.go) is
		// this Mac's own keys and tunnel: it runs here, as root.
		if platform.NativeMac && len(opts.Rest) > 0 && opts.Rest[0] == "member" {
			return false
		}
	case "attention":
		// This PC's own Attention task and its run (schedulejobs.go,
		// attentionnotify.go) are this PC's: sent on, they would switch a
		// fleet device's timer. lmice attention itself is the fleet's.
		if platform.NativeWindows && len(opts.Rest) > 0 && (opts.Rest[0] == "schedule" || opts.Rest[0] == "notify") {
			return false
		}
	case "tools", "github":
		// lmice.exe's own tools and a fleet's releases built, signed and
		// copied here (windowsReleaseWork); -d or --fleet is refused
		// there, never sent on.
		if windowsReleaseWork(name, opts) && len(opts.Rest) > 0 {
			return false
		}
		// A Mac's signing identity is its own (macsigning.go): made and
		// trusted where its keychain and its screen are.
		if platform.NativeMac && len(opts.Rest) > 0 && opts.Rest[0] == "signing" {
			for _, d := range opts.Devices {
				if !strings.EqualFold(d, platform.DeviceName("")) {
					return true
				}
			}
			return false
		}
	case "vault":
		// A PC's own vault answers on the PC (internal/vault): once it has one,
		// and its init where its data stays on it; until then the fleet's,
		// as before (a data-local PC sends it nothing to keep).
		if platform.NativeWindows && (vault.Here() || keepsDataHere() && len(opts.Rest) > 0 && opts.Rest[0] == "init") {
			return false
		}
	case "agents":
		// A Windows PC's coding agents are set up on the PC itself
		// (agentssetup.go).
		if platform.NativeWindows && len(opts.Rest) > 0 && opts.Rest[0] == "setup" {
			return false
		}
	case "guard":
		// On a Mac or a Windows PC the push check runs where the repository
		// is (guardpush.go).
		if platform.NativeWindows && len(opts.Rest) > 0 && opts.Rest[0] == "push" {
			return false
		}
		if platform.NativeMac && len(opts.Rest) > 0 && (opts.Rest[0] == "push" || opts.Rest[0] == "actions") {
			// Its workflow check too (actionslock.go): this Mac's
			// repositories, or -d D's through their own lmice-go.
			return false
		}
	case "conversations":
		// On a Mac its own history's pack runs here (conversations.go):
		// the copy on the other device of its pair asks for it over SSH.
		if platform.NativeMac && len(opts.Rest) > 0 && opts.Rest[0] == "pack" && !opts.Fleet && onlyThis(opts.Devices) {
			return false
		}
	case "checkouts":
		// A Windows PC's own checkouts look, update, schedule and origin
		// (checkouts.go), and a PC's or Mac's hygiene scan (hygiene.go), run
		// here when no other device or --fleet is named; otherwise the fleet's
		// controller answers.
		if !opts.Fleet && onlyThis(opts.Devices) {
			if platform.NativeWindows && (len(opts.Rest) == 0 || slices.Contains([]string{"schedule", "cached", "update", "origin"}, opts.Rest[0])) {
				return false
			}
			if len(opts.Rest) > 0 && opts.Rest[0] == "hygiene" {
				return false
			}
		}
	}
	// inventory compare A B, hardware compare A B: devices by name, not -d.
	if !slices.Contains(localCommands(), name) || opts.Fleet || len(opts.Rest) > 0 && opts.Rest[0] == "compare" {
		return true
	}
	return !onlyThis(opts.Devices)
}

// onlyThis: the devices asked are none, or this machine.
// headPull: lmice server backup pull, which the owner's machine runs itself.
func headPull(opts cli.Options) bool {
	return len(opts.Rest) > 1 && opts.Rest[0] == "backup" && opts.Rest[1] == "pull"
}

func onlyThis(devices []string) bool {
	this := platform.DeviceName("")
	for _, d := range devices {
		if !strings.EqualFold(d, this) {
			return false
		}
	}
	return true
}

// reachExec runs ssh with these arguments on this terminal and returns its
// exit code (a variable: a test never reaches a device).
var reachExec = func(args []string) (int, error) {
	ssh, err := sshProgram()
	if err != nil {
		return 0, err
	}
	cmd := exec.Command(ssh, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err = runSSHClient(cmd)
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), nil
	}
	return 0, err
}

// sshProgram is the system's own OpenSSH client (Windows' ssh.exe on a PC,
// found in System32\OpenSSH when PATH lacks it, as the reach line finds it).
func sshProgram() (string, error) {
	if platform.NativeWindows {
		return reachSiteProgram("ssh")
	}
	ssh, err := exec.LookPath("ssh")
	if err != nil {
		return "", errors.New("the OpenSSH client (ssh) is not on this machine's PATH")
	}
	return ssh, nil
}

// reachProbe asks a device for nothing (ssh ... true) and returns ssh's
// exit code, 0 when it answered and let this PC in, and what ssh said on
// its error output (a variable: a test never reaches a device).
var reachProbe = func(args []string) (int, string) {
	ssh, err := sshProgram()
	if err != nil {
		return 255, ""
	}
	var said bytes.Buffer
	cmd := exec.Command(ssh, args...)
	cmd.Stderr = &said
	err = runSSHClient(cmd)
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), said.String()
	}
	if err != nil {
		return 255, said.String()
	}
	return 0, ""
}

// reachHostKey is what to do when ssh refused device d for its host key
// (said is ssh's error output): the server has a key other than the one
// this machine pinned (rebuilt or reinstalled, or someone in between), or
// none is pinned for it. nil when ssh said nothing of the kind.
// reachFleetSite returns the fleet's GUI address from f.File when present,
// falling back to reachSite().
func reachFleetSite(f reachFleet) string {
	if f.File != "" {
		if raw, err := os.ReadFile(f.File); err == nil {
			if gui := parseFleetTable(string(raw))["gui"]; strings.HasPrefix(gui, "https://") {
				return gui
			}
		}
	}
	return reachSite()
}

func reachHostKey(f reachFleet, d reachDevice, said string) error {
	changed := strings.Contains(said, "REMOTE HOST IDENTIFICATION HAS CHANGED")
	if !changed && !strings.Contains(said, "Host key verification failed") {
		return nil
	}
	what := fmt.Sprintf("%s's SSH host key is not the one this machine pinned for it (%s)", d.Name, f.Known)
	if !changed {
		what = fmt.Sprintf("no SSH host key is pinned for %s in %s", d.Name, f.Known)
	}
	if platform.NativeWindows {
		site := reachFleetSite(f)
		return fmt.Errorf("%s: if %s was rebuilt or reinstalled, run the reach line again, which pins its new key from the fleet's site: irm %s/reach | iex (in PowerShell). If nobody rebuilt it, do not: something may be between this PC and it", what, d.Name, site)
	}
	host := d.SSH[strings.LastIndex(d.SSH, "@")+1:]
	return fmt.Errorf("%s: if %s was rebuilt or reinstalled, read its new key's fingerprint on it (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub), compare it with ssh-keyscan -t ed25519 %s | ssh-keygen -lf -, and when they match: ssh-keygen -R %s -f %s, then ssh-keyscan -t ed25519 %s | sed 's/^[^ ]*/%s/' >> %s. If nobody rebuilt it, do not: something may be between this machine and it", what, d.Name, host, d.Name, f.Known, host, d.Name, f.Known)
}

// reachTTY: a terminal on both ends, so the fleet's lmice can ask (a change
// without -y) and show its colours.
var reachTTY = func() bool { return cli.Terminal(os.Stdin) && cli.Terminal(os.Stdout) }

// firstAnswer probes in order, never running the requested command. A
// later answer wins over an earlier failure. If none answers, return the
// first host key error, or nil for the caller's own offline message.
func (f reachFleet) firstAnswer(probe func([]string) (int, string), progress io.Writer) (*reachDevice, error) {
	var hostKey error
	for i, d := range f.Devices {
		code, said := probe(reachSSHArgs(f.Key, f.Known, d, false, "true"))
		if code == 0 {
			return &f.Devices[i], nil
		}
		if hostKey == nil {
			hostKey = reachHostKey(f, d, said)
		}
		if i+1 < len(f.Devices) {
			fmt.Fprintf(progress, "lmice: %s did not answer or let this PC in; trying %s\n", d.Name, f.Devices[i+1].Name)
		}
	}
	return nil, hostKey
}

func (f reachFleet) deviceNames() string {
	names := make([]string, len(f.Devices))
	for i, d := range f.Devices {
		names[i] = d.Name
	}
	return strings.Join(names, ", ")
}

// reachRun runs the command line once, with the whole lmice of the first
// device that answers: each is asked for nothing first, and the command
// goes to the first that answers, its exit code passed back whatever it
// is. The command's own 255 (lmice fleet exec to a device that is off, a
// connection the command itself cut) is never taken for a device that did
// not answer, so nothing runs twice. One line on stderr says which device
// runs it and why (stdout, -o json's too, is the device's alone).
func reachRun(f reachFleet, args []string, why string) error {
	if err := forwardable(args); err != nil {
		return err
	}
	devices, key, known := f.Devices, f.Key, f.Known
	if _, err := os.Stat(key); err != nil {
		if !platform.NativeWindows {
			return fmt.Errorf("this machine has no fleet key to reach %s with (%s)", devices[0].Name, key)
		}
		return fmt.Errorf("this PC has no key to reach the fleet with (%s): run the reach line again: irm %s/reach | iex", key, reachFleetSite(f))
	}
	remote := remoteLmice(args)
	tty := reachTTY()
	d, err := f.firstAnswer(reachProbe, os.Stderr)
	if err != nil {
		return err
	}
	if d != nil {
		fmt.Fprintf(os.Stderr, "lmice: via %s (%s)\n", d.Name, why)
		code, err := reachExec(reachSSHArgs(key, known, *d, tty, remote))
		if err != nil {
			return err
		}
		if code != 0 {
			return cli.RemoteExit{Code: code}
		}
		return nil
	}
	if goController() {
		// A controller PC still reads every device itself (controller.go).
		return fmt.Errorf("none of %s answered or let this PC in over SSH, so this command, which %s does not run itself, did not run (is this PC on the fleet's network, and does Windows' ssh-agent hold its key?). What this PC still runs itself, for every device with its own key: %s", f.deviceNames(), platform.GoOnlyName(), controllerStillHere())
	}
	if !platform.NativeWindows {
		return fmt.Errorf("none of %s answered or let this machine in over SSH with its fleet key (%s): is this machine on the fleet's network (Tailscale signed in, or the fleet's WireGuard tunnel up), and is that key in their authorized_keys?", f.deviceNames(), key)
	}
	return fmt.Errorf("none of %s answered or let this PC in over SSH: is this PC on the fleet's network (Tailscale signed in, or the fleet's WireGuard tunnel up), and was this PC let in (lmice fleet reach on one of them, as the install line printed)? If this PC's key has a passphrase, Windows' ssh-agent must hold it: Start-Service ssh-agent, then ssh-add %s", f.deviceNames(), key)
}

// forwardable refuses a word with a control character (a line break, an
// escape) before it goes to a device: each word reaches the device's shell
// in single quotes, which would keep it, but no lmice command takes one, and
// a pasted line break is a mistake to stop here.
func forwardable(args []string) error {
	for i, a := range args {
		for _, r := range a {
			if r < 0x20 && r != '\t' || r == 0x7f {
				return cli.UsageError(fmt.Sprintf("word %d of the command (%q) holds a control character (%U), so it is not passed on to the fleet: type it again without it", i+1, a, r))
			}
		}
	}
	return nil
}

// remoteLmice is the command line the fleet device runs: its own lmice
// with these words, each in single quotes for its shell, marked as passed
// on (reachedVar), so a Go-only lmice there passes nothing on again.
func remoteLmice(args []string) string {
	words := make([]string, len(args))
	for i, a := range args {
		words[i] = shellQuote(a)
	}
	return `PATH="$HOME/.local/bin:$PATH"; export PATH; ` + reachedVar + `=1; export ` + reachedVar + `; exec lmice ` + strings.Join(words, " ")
}

// reachSSHArgs is the fleet's SSH policy (crates/lmice's ssh options) for
// the system's own ssh (Windows' ssh.exe, macOS's ssh): no config file,
// this machine's key alone, the device's host key as the fleet pinned it,
// no forwarding; a terminal only when there is one to ask on.
func reachSSHArgs(key, known string, d reachDevice, tty bool, remote string) []string {
	return append(reachSSHOptions(key, known, d, tty), remote)
}

// reachSSHOptions are reachSSHArgs up to the remote command (which ends
// with "--" and the device's user@host).
func reachSSHOptions(key, known string, d reachDevice, tty bool) []string {
	args := append(reachSSHBase(key, known, d), "-o", "ClearAllForwardings=yes")
	if tty {
		args = append(args, "-t")
	} else {
		args = append(args, "-T")
	}
	return append(args, "--", d.SSH)
}

// reachSSHBase is that policy without a word on port forwarding: no config
// file, this machine's key alone, the device's host key as the fleet pinned
// it, no agent or X11 forwarding, no local command. reachSSHOptions clears
// every port forwarding; lmice desktop asks for its one tunnel (desktop.go).
func reachSSHBase(key, known string, d reachDevice) []string {
	return []string{"-F", "none", "-i", key,
		"-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
		// In double quotes and with forward slashes: a profile folder with
		// a space in its name stays one value.
		"-o", `UserKnownHostsFile="` + filepath.ToSlash(known) + `"`, "-o", "GlobalKnownHostsFile=none", "-o", "HostKeyAlias=" + d.Name,
		"-o", fmt.Sprintf("ConnectTimeout=%d", int(reachConnectTimeout.Seconds())), "-o", "ConnectionAttempts=1",
		"-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=2",
		"-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "PermitLocalCommand=no"}
}

// fleetMachine is a fleet device a Go-only device in that fleet reaches
// itself (for a command it runs here, such as backups verify): through the
// fleet file's ssh, with this machine's fleet key and pinned host keys.
func fleetMachine(name string) (Machine, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Machine{}, err
	}
	path, err := nativeFleetFile()
	if err != nil {
		return Machine{}, err
	}
	raw, err := readFleetFile(path)
	if err != nil {
		return Machine{}, err
	}
	target, ok := fleetDeviceTargets(string(raw))[name]
	if !ok {
		return Machine{}, fmt.Errorf("%s: the fleet file (%s) gives no user@host for it", name, path)
	}
	_, key, known := reachFiles(home)
	return Machine{ID: name, Kind: "device", SSH: append([]string{"ssh"}, reachSSHOptions(key, known, reachDevice{name, target}, false)...)}, nil
}

// reachArgs are the words to run on the fleet: as typed, without --in NAME
// (this PC's choice of fleet, reachfleets.go), and the fleet's guide is its
// plain `lmice guide`.
func reachArgs(name string, args []string) []string {
	out := []string{}
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--in":
			i++
		case strings.HasPrefix(a, "--in="):
		case name == "guide" && a == "--fleet":
		default:
			out = append(out, a)
		}
	}
	return out
}

// reachNames are the devices a reaching PC runs lmice on, in order: -d as
// given, else the fleet file's [fleet] reach ("server, laptop"), else
// this device.
func reachNames(devices []string, this string) []string {
	if len(devices) > 0 {
		return devices
	}
	out := splitNames(fleetSettings()["reach"])
	if len(out) == 0 {
		return []string{this}
	}
	return out
}

// fleetStateDir is where this machine's fleet key and pinned host keys
// are (beside LINUXMICE_FLEET_KEY when set, as lmice reads it).
func fleetStateDir() string {
	if path := os.Getenv("LINUXMICE_FLEET_KEY"); path != "" {
		return filepath.Dir(path)
	}
	state := os.Getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(state) {
		home, _ := os.UserHomeDir()
		state = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(state, "linuxmice", "fleet")
}

// thisHostKey is this machine's own ed25519 host key (public), for the one
// device the fleet never pinned because it does not reach itself.
var thisHostKey = func() string {
	raw, _ := os.ReadFile("/etc/ssh/ssh_host_ed25519_key.pub")
	f := strings.Fields(string(raw))
	if len(f) >= 2 && f[0] == "ssh-ed25519" {
		return f[0] + " " + f[1]
	}
	return ""
}

// reachLines are what install.ps1 carries for the reach ending, one device
// per line: name, user@host, host key type and key, in the order a PC tries
// them. A device without a pinned host key or a plain target is left out,
// and says why in skipped. The machine that builds the site is reached at
// the site's own host (base's) when lmice knows it only as localhost: a
// fleet of one, such as a company head, names itself USER@localhost.
func reachLines(this, base string, machines []Machine) (lines, skipped []string) {
	pinned := map[string]string{}
	if raw, err := os.ReadFile(filepath.Join(fleetStateDir(), "known_hosts")); err == nil {
		for _, l := range strings.Split(string(raw), "\n") {
			f := strings.Fields(l)
			if len(f) >= 3 && f[1] == "ssh-ed25519" {
				pinned[f[0]] = f[1] + " " + f[2]
			}
		}
	}
	for _, name := range reachNames(nil, this) {
		m, err := findMachine(machines, name)
		if err != nil || m.Windows || len(m.SSH) == 0 {
			skipped = append(skipped, name+" (not a Linux or macOS fleet device lmice reaches)")
			continue
		}
		target := m.SSH[len(m.SSH)-1]
		if name == this {
			target = reachSelfTarget(target, base)
		}
		host := pinned[name]
		if host == "" && name == this {
			host = thisHostKey()
		}
		switch {
		case !reachTargetPattern.MatchString(target):
			skipped = append(skipped, name+" (reached through "+target+", not user@host)")
		case host == "" || !strings.HasPrefix(host, "ssh-ed25519 ") || strings.ContainsAny(host, "'\r\n"):
			skipped = append(skipped, name+" (no ed25519 host key pinned for it)")
		default:
			lines = append(lines, name+" "+target+" "+host)
		}
	}
	return lines, skipped
}

// reachKeyFile is where fleet reach puts a PC's key on a device whose sshd
// reads the account's keys from root's file (a fleet's head, lmice server
// setup --head), and already, that file when the key is in it; both "" for
// the account's own authorized_keys, or when the search did not answer.
func reachKeyFile(at keyFind) (root, already string) {
	if at.err != "" {
		return "", ""
	}
	if root = at.rootFile(); root != "" {
		if files := at.authorized(); len(files) > 0 {
			already = files[0]
		}
	}
	return root, already
}

// reachSelfTarget is target with a loopback host (localhost, 127.0.0.1,
// ::1) replaced by base's host, where a PC reaches the site; target as it is
// otherwise.
func reachSelfTarget(target, base string) string {
	user, host, ok := strings.Cut(target, "@")
	if !ok || (host != "localhost" && host != "127.0.0.1" && host != "::1") {
		return target
	}
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" || u.Hostname() == host {
		return target
	}
	return user + "@" + u.Hostname()
}

// reachRequestFile is a PC's key as its install line handed it to
// micedale (POST /install/reach): micedale took it only from an address of
// the fleet's networks (the tailnet, or its WireGuard hub's member there)
// whose machine has the PC's name.
type reachRequestFile struct{ Name, Key, From, Machine, At string }

// reachRequest reads the key PC handed in, where micedale keeps it.
func reachRequest(pc string) (reachRequestFile, error) {
	state := strings.TrimSpace(os.Getenv("XDG_STATE_HOME"))
	if state == "" {
		home, _ := os.UserHomeDir()
		state = filepath.Join(home, ".local", "state")
	}
	path := filepath.Join(state, "linuxmice", "reach-requests", pc+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return reachRequestFile{}, cli.UsageError(fmt.Sprintf("%s handed in no key here (%s): run its reach line again (irm https://CONTROLLER:7346/reach | iex on the PC), or give --key and --from as it printed them", pc, path))
	}
	var req reachRequestFile
	if err := json.Unmarshal(raw, &req); err != nil || !strings.EqualFold(req.Name, pc) {
		return reachRequestFile{}, fmt.Errorf("%s: not a key %s handed in", path, pc)
	}
	return req, nil
}

// reachAutoAddress is the address of the fleet's networks reach_auto pins
// for pc ("pc1@100.64.0.30", "pc1@10.78.0.5"); "" when pc is not there, or
// named without such an address.
func reachAutoAddress(entries []string, pc string, nets []netip.Prefix) string {
	for _, e := range entries {
		name, addr, ok := strings.Cut(e, "@")
		if ip := net.ParseIP(addr); ok && cli.PlainName(name) && strings.EqualFold(name, pc) && ip != nil && fleetAddress(nets, ip) {
			return ip.String()
		}
	}
	return ""
}

// reachEntry is the authorized_keys line for a reaching PC: its key, from
// its address only, with a terminal and port forwarding (lmice desktop's
// tunnel to the device's desktop viewer) and nothing else
// restrict takes away (agent and X11 forwarding, ~/.ssh/rc). The key has a
// shell there, so a forward reaches nothing the shell does not; OpenSSH
// can narrow forwarding per key for TCP only (permitopen, permitlisten),
// and in OpenSSH 9.6 a permitopen also refuses every Unix-socket forward,
// the viewer's included (measured, ADR 0122's addendum).
func reachEntry(ip net.IP, blob, pc string) string {
	return fmt.Sprintf(`from="%s",restrict,port-forwarding,pty ssh-ed25519 %s lmice-reach@%s`, ip.String(), blob, pc)
}

// reachEntryBefore is the line fleet reach wrote until 2026-11-12, without
// port forwarding: the same key from the same address in this form is
// renewed in place (reachCheckScript), not refused.
func reachEntryBefore(ip net.IP, blob, pc string) string {
	return fmt.Sprintf(`from="%s",restrict,pty ssh-ed25519 %s lmice-reach@%s`, ip.String(), blob, pc)
}

// tailnetAddress: one address of Tailscale's ranges, where only a device
// that holds its node key sends from (100.64.0.0/10, fd7a:115c:a1e0::/48).
func tailnetAddress(ip net.IP) bool {
	return fleetAddress([]netip.Prefix{tailnetPrefix}, ip)
}

// fleetAddress: one address of the fleet's own networks (fleetnetworks.go):
// the tailnet's, where only a device that holds its node key sends from, or
// a WireGuard network of the fleet's, where the hub takes from each member
// its own address only.
func fleetAddress(nets []netip.Prefix, ip net.IP) bool {
	_, ok := fleetNetworkOf(nets, ip)
	return ok
}

// ed25519Blob: the base64 of an ed25519 public key as SSH writes it, the
// type name and 32 bytes, so no dead line goes into authorized_keys.
func ed25519Blob(b64 string) bool {
	b, err := base64.StdEncoding.DecodeString(b64)
	return err == nil && len(b) == 51 && string(b[:15]) == "\x00\x00\x00\x0bssh-ed25519" && string(b[15:19]) == "\x00\x00\x00\x20"
}

// reachCheckScript runs before sshAddScript (FP, LINE, OLD, D, DEV and
// COMMENT set above it): the line fleet reach wrote before (OLD, the same
// key from the same address without port forwarding) is renewed in place,
// the old file kept as .bak-DATE; the same key in any other line (another
// address or other options), or another key of this PC, stops it, so no
// old or wider line stays in beside the new one; the person revokes it
// first.
const reachCheckScript = `LC_ALL=C; export LC_ALL
f="$HOME/.ssh/authorized_keys"
R=
if [ -f "$f" ]; then
  command -v ssh-keygen >/dev/null 2>&1 || { echo "error=ssh-keygen is not installed here"; exit 1; }
  K=$(mktemp) || { echo "error=no temporary file"; exit 1; }
  while IFS= read -r l || [ -n "$l" ]; do
    case "$l" in '' | '#'*) continue ;; esac
    printf '%s\n' "$l" >"$K"
    p=$(ssh-keygen -lf "$K" 2>/dev/null | awk '{ print $2 }')
    if [ "$p" = "$FP" ] && [ "$l" = "$OLD" ]; then
      R=1; continue
    fi
    if [ "$p" = "$FP" ] && [ "$l" != "$LINE" ]; then
      rm -f "$K"; echo "error=this key is in $f already, with another address or other options: lmice ssh revoke $FP -d $DEV -y first, then fleet reach again"; exit 1
    fi
    case "$l" in *"$COMMENT")
      if [ -n "$p" ] && [ "$p" != "$FP" ]; then
        rm -f "$K"; echo "error=another key of this PC ($p) may log in here: lmice ssh revoke $p -d $DEV -y first, then fleet reach again"; exit 1
      fi ;;
    esac
  done <"$f"
  rm -f "$K"
fi
if [ -n "$R" ]; then
  T=$(mktemp) || { echo "error=no temporary file"; exit 1; }
  w=
  while IFS= read -r l || [ -n "$l" ]; do
    if [ "$l" = "$OLD" ] || [ "$l" = "$LINE" ]; then
      [ -n "$w" ] || printf '%s\n' "$LINE"; w=1
    else
      printf '%s\n' "$l"
    fi
  done <"$f" >"$T"
  b="$f.bak-$D"; [ -e "$b" ] && b="$f.bak-$D-$(date +%H%M%S)"
  cp -p "$f" "$b" || { rm -f "$T"; echo "error=could not keep the old file as $b, so nothing was changed"; exit 1; }
  cat "$T" >"$f" || { rm -f "$T"; echo "error=could not write $f (the old one is $b)"; exit 1; }
  rm -f "$T"
  ssh-keygen -lf "$f" 2>/dev/null | awk -v fp="$FP" '$2 == fp { found = 1 } END { exit !found }' || { echo "error=the key is not readable in $f after renewing its line (the old file is $b)"; exit 1; }
  echo "renewed=$f|$b"; exit 0
fi
`

// fleetReach: `lmice fleet reach PC --key LINE --from ADDRESS [-d D]...
// [-y|-n]`, on a fleet device: lets the PC's own key in on the devices it
// runs lmice on, from its address only and with port forwarding alone
// (reachEntry), and records whose the key is.
func fleetReach(opts cli.Options, words []string, out io.Writer) (err error) {
	a := &reachAsk{opts: opts}
	if err = a.parseWords(words); err != nil {
		return err
	}
	if err = a.checkAuto(); err != nil {
		return err
	}
	if err = a.handedKey(); err != nil {
		return err
	}
	if err = a.readKey(); err != nil {
		return err
	}
	if err = a.askQuestion(); err != nil {
		return err
	}
	if err = cli.Approve(a.opts, a.question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("fleet.reach", a.question, err) }()
	if err = a.makePendingKey(); err != nil {
		return err
	}
	a.installAll()
	if err = a.storeKey(); err != nil {
		return err
	}
	if err = a.printResult(out); err != nil {
		return err
	}
	if a.failed > 0 {
		return cli.Answered{Err: fmt.Errorf("%d of %d devices did not let the key in", a.failed, len(a.targets))}
	}
	return nil
}

// fleetReachUsage is the usage line of lmice fleet reach.
const fleetReachUsage = "lmice fleet reach PC [--key 'ssh-ed25519 AAAA...' --from ADDRESS | --auto] [-d D]... [--controller] -y (the PC's install line hands its key in; --auto, for a PC the fleet file's reach_auto names, is what micedale runs then; --controller, for a Windows PC of the fleet, puts its key on every device and makes it a second controller)"

// reachAsk is one lmice fleet reach: what the PC asked for, the key it
// hands in or is given, and what each device did with it.
type reachAsk struct {
	opts       cli.Options
	pc         string
	line, from string
	auto       bool
	controller bool
	nets       []netip.Prefix
	pinned     string
	handed     string
	onPC       *pcKeyPending
	key        []string
	fp, entry  string
	ip         net.IP
	pending    bool
	this       string
	machines   []Machine
	targets    []Machine
	results    []reachResult
	pcMachine  Machine
	warnings   []string
	holder     string
	date       string
	question   string
	failed     int
	file       string
	committed  bool
	push       string
}

// parseWords reads the PC and its flags.
func (a *reachAsk) parseWords(words []string) error {
	if len(words) == 0 || !cli.PlainName(words[0]) {
		return cli.UsageError("which PC? " + fleetReachUsage)
	}
	a.pc = strings.ToLower(words[0])
	for i := 1; i < len(words); i++ {
		switch {
		case words[i] == "--key" && i+1 < len(words):
			i++
			a.line = strings.TrimSpace(words[i])
		case words[i] == "--from" && i+1 < len(words):
			i++
			a.from = words[i]
		case words[i] == "--auto":
			a.auto = true
		case words[i] == "--controller":
			a.controller = true
		default:
			return cli.UsageError(fmt.Sprintf("unexpected %q: %s", words[i], fleetReachUsage))
		}
	}
	return nil
}

// checkAuto refuses what needs a person, and for --auto, pins the address the
// PC may come in from.
func (a *reachAsk) checkAuto() error {
	// The fleet's networks (the tailnet unless the fleet file's [fleet]
	// networks names others): the only addresses a PC is let in from.
	nets, err := fleetNetworks()
	if err != nil {
		return err
	}
	a.nets = nets
	if a.auto && a.controller {
		return cli.UsageError("--auto and --controller: a controller is made by a person, never on its own: lmice fleet reach " + a.pc + " --controller -y")
	}
	if a.auto {
		// micedale runs this the moment a PC hands its key in: only for a
		// PC the fleet file names together with its address on the fleet's
		// networks (NAME@ADDRESS: a machine picks its own name, Tailscale or
		// the fleet's WireGuard hub gives the address),
		// only with the key it handed in from that address, and without
		// asking (the owner's word is the fleet file).
		// A Windows PC of the fleet is let in as a second controller, and
		// that is a person's step (micedale names it to the PC's line).
		if _, machines, err := loadMachines(); err == nil {
			if m, err := findMachine(machines, a.pc); err == nil && m.Windows {
				return fmt.Errorf("%s is a Windows PC of the fleet, so its key makes it a second controller, which a person does: lmice fleet reach %s --controller -y: %w", a.pc, a.pc, cli.ErrNeedsApproval)
			}
		}
		a.pinned = reachAutoAddress(strings.FieldsFunc(fleetSettings()["reach_auto"], func(r rune) bool { return r == ',' || r == ' ' }), a.pc, nets)
		if a.line != "" || a.from != "" || a.pinned == "" {
			return fmt.Errorf("%s is not in the fleet file's [fleet] reach_auto as %s@ITS-ADDRESS (on %s), so its key waits for a person: lmice fleet reach %s -y: %w", a.pc, a.pc, networksText(nets), a.pc, cli.ErrNeedsApproval)
		}
		a.opts.Yes = true
	}
	return nil
}

// handedKey takes the key the PC handed in, or, for a Windows PC of the fleet
// that handed in none, reads or makes it over the PC's SSH (reachkey.go).
func (a *reachAsk) handedKey() error {
	// onPC: a Windows PC of the fleet that handed in no key, whose key this
	// controller reads, or makes, over the PC's SSH (reachkey.go).
	if a.line != "" || a.from != "" {
		return nil
	}
	req, err := reachRequest(a.pc)
	switch {
	case err != nil && a.controller:
		p, err := controllerKeyFromPC(a.pc, a.nets, err)
		if err != nil {
			return err
		}
		a.onPC, a.from, a.handed = &p, p.from, p.said
		if p.line != "" {
			a.line = pcKeyLine(p.line, a.pc)
		}
	case err != nil:
		return err
	default:
		if a.auto && req.From != a.pinned {
			return fmt.Errorf("%s handed its key in from %s, not from %s, the address reach_auto pins, so it waits for a person: lmice fleet reach %s -y: %w", a.pc, req.From, a.pinned, a.pc, cli.ErrNeedsApproval)
		}
		a.line, a.from = req.Key, req.From
		a.handed = fmt.Sprintf(" (the key it handed in from the machine %s at %s)", req.Machine, req.At)
	}
	return nil
}

// takeKey reads a.line as the PC's one ssh-ed25519 key.
func (a *reachAsk) takeKey() error {
	a.key = reachKeyPattern.FindStringSubmatch(a.line)
	if a.key == nil || !ed25519Blob(a.key[1]) {
		return cli.UsageError("--key: the PC's public key line, one ssh-ed25519 key: " + fleetReachUsage)
	}
	a.fp, _ = keyFingerprint(a.line)
	return nil
}

// readKey reads the key now, unless it is made on the PC after the approval,
// and checks the address it comes from.
func (a *reachAsk) readKey() error {
	// The key is known now, or (made on the PC once approved) after the
	// approval below.
	a.pending = a.onPC != nil && a.line == ""
	if !a.pending {
		if err := a.takeKey(); err != nil {
			return err
		}
	}
	ip := net.ParseIP(a.from)
	if ip == nil || !fleetAddress(a.nets, ip) {
		return cli.UsageError("--from: the PC's own address on " + networksText(a.nets) + " (the fleet file's [fleet] networks), as the install line printed it: " + fleetReachUsage)
	}
	a.ip = ip
	if a.opts.Fleet {
		return cli.UsageError("--fleet: the devices are the fleet file's [fleet] reach, or -d D for each: " + fleetReachUsage)
	}
	if !a.pending {
		a.entry = reachEntry(ip, a.key[1], a.pc)
	}
	return nil
}

// askQuestion works out the devices the key goes onto, and the question the
// approval asks.
func (a *reachAsk) askQuestion() error {
	// What the plan names the key by: its fingerprint, or, made on the PC
	// once approved, that.
	keyText := a.fp
	if a.pending {
		keyText = "a new key of its own"
	}
	this, machines, err := loadMachines()
	if err != nil {
		return err
	}
	a.this, a.machines = this, machines
	if a.controller {
		// A controller PC is a Windows PC of the fleet (phase 1: lmice.exe;
		// a Mac is made one by hand), its key on every device.
		m, err := findMachine(machines, a.pc)
		switch {
		case err != nil:
			return cli.UsageError(a.pc + " is not a fleet device: --controller makes a Windows PC of the fleet a second controller (lmice fleet join adds it first)")
		case !m.Windows:
			return cli.UsageError(a.pc + " is not a Windows PC: --controller is for lmice.exe; a Mac is made a controller by hand for now")
		case len(a.opts.Devices) > 0:
			return cli.UsageError("-d with --controller: the key goes onto every device of the fleet")
		}
		a.pcMachine = m
		a.targets, a.results = controllerTargets(machines, a.pc, this)
	}
	for _, name := range reachNames(a.opts.Devices, this) {
		if a.controller {
			break
		}
		m, err := findMachine(machines, name)
		if err != nil {
			return err
		}
		switch {
		case m.Refused != "":
			return fmt.Errorf("%s: %s", m.ID, m.Refused)
		case m.Windows:
			return fmt.Errorf("%s is a Windows PC: a reaching PC runs the Linux or macOS lmice", m.ID)
		case strings.EqualFold(m.ID, a.pc):
			return cli.UsageError(a.pc + " is a fleet device: fleet reach is for a PC outside the fleet")
		}
		a.targets = append(a.targets, m)
	}
	names := make([]string, len(a.targets))
	for i, m := range a.targets {
		names[i] = m.ID
	}
	holder := a.pc + ", reaches the fleet one way (lmice fleet reach)"
	date := backupDate()
	if a.controller {
		holder = a.pc + ", a second controller of the fleet (lmice fleet reach --controller)"
	}
	a.holder, a.date = holder, date
	question := fmt.Sprintf("Let %s reach the fleet one way: its key %s%s may log in on %s, from %s only, with port forwarding for lmice desktop and no agent or X11 forwarding (from=\"%s\",restrict,port-forwarding,pty; an older line without port forwarding is renewed in place), each authorized_keys kept as .bak-%s, and the key recorded in keys.toml as %q?", a.pc, a.fp, a.handed, strings.Join(names, ", "), a.ip, a.ip, date, holder)
	if a.controller {
		skipped := ""
		for _, r := range a.results {
			skipped += "; " + r.Device + " skipped (" + r.Detail + ")"
		}
		question = fmt.Sprintf("Make %s a second controller of the fleet: its key %s%s may log in on %s, from %s only, with port forwarding and no agent or X11 forwarding (from=\"%s\",restrict,port-forwarding,pty; on a Windows PC in administrators_authorized_keys and lmice's record there), each key file kept as .bak-%s%s; the key recorded in keys.toml as %q; %s named in the fleet file's [fleet] controllers; and onto %s a copy of the fleet file, keys.toml, the tweaks, this device's device list, the host keys it pinned and those of the fleet file's ssh:// sources it trusts (files there kept as .bak-%s)?", a.pc, keyText, a.handed, strings.Join(names, ", "), a.ip, a.ip, date, skipped, holder, a.pc, a.pc, date)
		// What weighs against it, read on the PC first (controllercheck.go):
		// said, never refused.
		a.warnings = controllerCheck(a.pcMachine, this)
		for _, w := range a.warnings {
			question = "Warning, " + a.pc + ": " + w + ".\n" + question
			a.results = append(a.results, reachResult{a.pc, "warning", w})
		}
	}
	a.question = question
	return nil
}

// makePendingKey makes the key on the PC, once approved, when the PC was to
// make its own.
func (a *reachAsk) makePendingKey() error {
	if !a.pending {
		return nil
	}
	made, err := a.onPC.makeKey()
	if err != nil {
		return err
	}
	a.line = pcKeyLine(made, a.pc)
	if err := a.takeKey(); err != nil {
		return fmt.Errorf("%s: the key made there is not one ssh-ed25519 key (%s): %w", a.pc, made, err)
	}
	a.entry = reachEntry(a.ip, a.key[1], a.pc)
	return nil
}

// installAll lets the key in on every device, each its own line in results.
func (a *reachAsk) installAll() {
	failed := 0
	for _, m := range a.targets {
		if m.Windows {
			if a.installWindows(m) {
				failed++
			}
		} else if a.installPosix(m) {
			failed++
		}
	}
	a.failed = failed
}

// installWindows lets the key in on a Windows device, and says whether it
// failed.
func (a *reachAsk) installWindows(m Machine) bool {
	type result = reachResult
	this, pc, fp, entry, ip, key, date := a.this, a.pc, a.fp, a.entry, a.ip, a.key, a.date
	output, _, err := scriptOn(m, this, "", reachWindowsScript(entry, key[1], date), 30*time.Second)
	answer := lineValues(output)
	switch {
	case err != nil:
		a.results = append(a.results, result{m.ID, "failed", err.Error()})
	case answer["error"] != "":
		a.results = append(a.results, result{m.ID, "failed", answer["error"]})
	case answer["already"] != "":
		a.results = append(a.results, result{m.ID, "already", "may already log in (" + answer["already"] + ")"})
		return false
	case answer["added"] != "":
		file, backup, _ := strings.Cut(answer["added"], "|")
		what := fmt.Sprintf("the key %s of %s may log in from %s only (lmice fleet reach --controller: %s is a second controller of the fleet)", fp, pc, ip, pc)
		recorded := recordTweak(m.ID, Tweak{Name: "reach-" + pc, What: what, Why: "so " + pc + " runs lmice's fleet commands here with its own key (lmice fleet reach --controller)", Since: date, Paths: []string{file}})
		detail := file
		if backup != "" {
			detail += ", the old file kept as " + backup
		}
		a.results = append(a.results, result{m.ID, "added", detail + "; tweak reach-" + pc + " " + recorded})
		return false
	default:
		a.results = append(a.results, result{m.ID, "failed", "the key was not confirmed added: " + cmp.Or(lastLine(output), "no answer")})
	}
	return true
}

// installPosix lets the key in on a Linux or macOS device, and says whether it
// failed.
func (a *reachAsk) installPosix(m Machine) bool {
	type result = reachResult
	this, pc, fp, entry, ip, key, date := a.this, a.pc, a.fp, a.entry, a.ip, a.key, a.date
	script := fmt.Sprintf("FP=%s\nLINE=%s\nOLD=%s\nD=%s\nDEV=%s\nCOMMENT=%s\n%s%s", shellQuote(fp), shellQuote(entry), shellQuote(reachEntryBefore(ip, key[1], pc)), date, shellQuote(m.ID), shellQuote(" lmice-reach@"+pc), reachCheckScript, sshAddScript)
	// A fleet's head reads every account's keys from root's file (lmice
	// server setup --head): the key goes there, as root, as lmice ssh
	// allow does; a key there already is enough (the runbook's reach key).
	at, keyFile := findKey(m, this, fp), "~/.ssh/authorized_keys"
	root, already := reachKeyFile(at)
	if already != "" {
		a.results = append(a.results, result{m.ID, "already", "may already log in (" + already + ", root's file sshd reads)"})
		return false
	}
	if root != "" {
		script, keyFile = fmt.Sprintf("FP=%s\nLINE=%s\nD=%s\nF=%s\n%s", shellQuote(fp), shellQuote(entry), date, shellQuote(root), sshRootAddScript), root
	}
	output, _, err := scriptOn(m, this, script, "", 30*time.Second)
	answer := lineValues(output)
	state, done := "added", answer["added"]
	if answer["renewed"] != "" {
		state, done = "renewed", answer["renewed"]
	}
	switch {
	case err != nil && output == "":
		a.results = append(a.results, result{m.ID, "failed", err.Error()})
	case answer["noroot"] != "":
		a.results = append(a.results, result{m.ID, "root", rootStepRefused(m.ID, at.user, root, answer["noroot"], rootKeyLines(root, entry, date)).Error()})
	case answer["error"] != "":
		a.results = append(a.results, result{m.ID, "failed", answer["error"]})
	case err != nil:
		a.results = append(a.results, result{m.ID, "failed", err.Error()})
	case answer["already"] != "":
		a.results = append(a.results, result{m.ID, "already", "may already log in (" + answer["already"] + "); a new address needs lmice ssh revoke " + fp + " -d " + m.ID + " -y first"})
		return false
	case done != "":
		file, backup, _ := strings.Cut(done, "|")
		what := fmt.Sprintf("the key %s of %s may log in from %s only, with port forwarding for lmice desktop and no agent or X11 forwarding (lmice fleet reach: the PC reaches the fleet one way)", fp, pc, ip)
		recorded := recordTweak(m.ID, Tweak{Name: "reach-" + pc, What: what, Why: "so " + pc + " runs lmice's fleet commands here and shows this device's desktop (lmice fleet reach, lmice desktop)", Since: date, Paths: []string{keyFile}})
		detail := file
		if state == "renewed" {
			detail = "its older line renewed with port forwarding in " + file
		}
		if backup != "" {
			detail += ", the old file kept as " + backup
		}
		a.results = append(a.results, result{m.ID, state, detail + "; tweak reach-" + pc + " " + recorded})
		return false
	default:
		a.results = append(a.results, result{m.ID, "failed", "the key was not confirmed added: " + cmp.Or(lastLine(output), "no answer")})
	}
	return true
}

// storeKey records the key in keys.toml, once a device lets it in (else a key
// no device took was recorded); a controller's copy follows the record.
func (a *reachAsk) storeKey() error {
	// keys.toml records the key only once a device lets it in (else a key
	// no device took was recorded).
	if a.failed < len(a.targets) {
		var err error
		if a.file, a.committed, a.push, err = storeKnownKey(KnownKey{Fingerprint: a.fp, Holder: a.holder, Confirmed: a.date}); err != nil {
			return fmt.Errorf("keys.toml: %w; the key was let in on %d of %d devices but is not recorded: lmice fleet reach %s -y again records it", err, len(a.targets)-a.failed, len(a.targets), a.pc)
		}
		if a.controller {
			// After keys.toml, so the copy carries the key's record.
			r := makeController(a.pcMachine, a.this, a.date)
			a.results = append(a.results, r)
			if r.State == "failed" {
				a.failed++
			}
		}
	}
	return nil
}

// printResult says what each device did, as JSON or as lines.
func (a *reachAsk) printResult(out io.Writer) error {
	pc, fp, ip, holder, results := a.pc, a.fp, a.ip, a.holder, a.results
	file, committed, push, warnings := a.file, a.committed, a.push, a.warnings
	if a.opts.JSON {
		if err := cli.WriteJSON(out, map[string]any{"pc": pc, "fingerprint": fp, "from": ip.String(), "devices": results, "warnings": append([]string{}, warnings...), "keys_file": file, "committed": committed, "pushed": push == "pushed"}); err != nil {
			return err
		}
	} else {
		if a.controller {
			fmt.Fprintf(out, "%s, a second controller of the fleet, with %s from %s only:\n", pc, fp, ip)
		} else {
			fmt.Fprintf(out, "%s reaches the fleet one way with %s, from %s only:\n", pc, fp, ip)
		}
		for _, r := range results {
			fmt.Fprintf(out, "  %-14s %-8s %s\n", r.Device, r.State, r.Detail)
		}
		if file == "" {
			// A root step done by the owner's own lines records nothing:
			// this again does (without it Attention raised the key as
			// nobody's, critical).
			fmt.Fprintf(out, "Not recorded in keys.toml: no device let it in. Once the lines above ran: lmice fleet reach %s -y again records it (\"already\"); until then lmice intrusion calls it a key nobody said whose.\n", pc)
		} else {
			fmt.Fprintf(out, "Recorded in %s as %q. On %s: lmice health --fleet. Out again: lmice ssh revoke %s -d D -y on each.\n", file, holder, pc, fp)
		}
	}
	return nil
}
