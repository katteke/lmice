// lmice windows ssh [on|off|status] (ADR 0084): turn on a Windows PC's own
// SSH server (tailnet only, keys only, the fleet keys), through a WSL
// device's interop where lmice cannot reach the PC yet; and lock a PC with
// its own SSH and unlock it again, by hand.
//
// Locked, the PC's SSH still listens, but every fleet key in
// administrators_authorized_keys is forced to one command, door.ps1
// (windows-door.ps1), which only answers `linuxmice-door status` and
// `linuxmice-door open`. Opening puts the full key list back (kept
// admin-only in C:\ProgramData\LinuxMice\door) until someone locks it
// again; nothing locks or opens on its own. Everything the door is asked is
// logged in door\door.log, with the asking address. A fleet key can still
// ask the door to open; locking turns standing admin access into a
// deliberate, logged step.
package main

import (
	"cmp"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// windowsDoorScript answers a locked PC's SSH, whatever was asked.
//
//go:embed windows-door.ps1
var windowsDoorScript string

// windowsDoorLockScript locks: it keeps the full key list aside and forces
// every key to the door.
//
//go:embed windows-door-lock.ps1
var windowsDoorLockScript string

const windowsDoorTimeout = 120 * time.Second

// windowsDoorInstall installs the door's scripts, writable only by
// Administrators and SYSTEM (a user who could edit door.ps1 could open the
// PC). Each is written as the plain text it is (a here-string), never
// decoded from Base64 (a shape Defender's ClickFix detection looks for).
func windowsDoorInstall() string {
	file := func(name, text string) string {
		return "Set-Content -Path (Join-Path $dir '" + name + "') -Encoding ascii -Value @'\n" + strings.TrimRight(text, "\n") + "\n'@\n"
	}
	return "$ErrorActionPreference = 'Stop'\n$dir = Join-Path $env:ProgramData 'LinuxMice\\door'\nNew-Item -ItemType Directory -Force $dir | Out-Null\nicacls $dir /inheritance:r /grant 'Administrators:(OI)(CI)F' /grant 'SYSTEM:(OI)(CI)F' | Out-Null\nRemove-Item (Join-Path $dir 'schedule-lock.ps1') -ErrorAction SilentlyContinue\nUnregister-ScheduledTask -TaskPath '\\LinuxMice\\' -TaskName 'Lock SSH' -Confirm:$false -ErrorAction SilentlyContinue\n" +
		file("door.ps1", windowsDoorScript) + file("lock.ps1", windowsDoorLockScript)
}

// windowsDoorStatusScript reads an unlocked PC's SSH server and the door's
// last lines.
const windowsDoorStatusScript = "$s = Get-Service sshd -ErrorAction SilentlyContinue\n\"sshd=$($s.Status), starts $($s.StartType)\"\nGet-Content (Join-Path $env:ProgramData 'LinuxMice\\door\\door.log') -Tail 5 -ErrorAction SilentlyContinue | ForEach-Object { \"log=$_\" }"

// raw sends one command line to a PC's SSH as it is, no PowerShell around
// it: the door answers it on a locked PC. Whether it ended well, and its
// output.
func (f *windowsReach) raw(device, line string) (bool, string, error) {
	m, this, ok := f.machine(device)
	if !ok {
		return false, "", f.unknown(device)
	}
	r := windowsRunOn(m, this, []string{line}, "", windowsDoorTimeout)
	stdout, stderr, r, err := ranOutput(m, this, r)
	if err != nil {
		return false, "", err
	}
	return r.clean() && r.Code == 0, stdout + stderr, nil
}

func (f *windowsReach) requirePlain(device string) error {
	if !f.plainWindows(device) {
		return fmt.Errorf("%s is not a plain Windows device; locking is for those: first `lmice windows ssh --device %s`, then `lmice fleet join`", device, device)
	}
	return nil
}

// locked is the door's answer when the PC is locked, "" when it is not.
func (f *windowsReach) locked(device string) (string, error) {
	_, output, err := f.raw(device, "linuxmice-door status")
	if err != nil || !strings.Contains(output, "state=locked") {
		return "", err
	}
	return output, nil
}

// doorLog is the door's log lines in an answer, each indented.
func doorLog(output string) []string {
	var log []string
	for _, line := range rustLines(output) {
		if l, ok := strings.CutPrefix(line, "log="); ok {
			log = append(log, "  "+l)
		}
	}
	return log
}

// doorOn is lmice windows ssh on for a PC with its own SSH: unlocks a
// locked PC, or (when it is open) brings its SSH to standard (tighten).
// It stays open until someone locks it.
func (f *windowsReach) doorOn(device string, tighten func() (string, error)) (string, error) {
	if err := f.requirePlain(device); err != nil {
		return "", err
	}
	locked, err := f.locked(device)
	if err != nil {
		return "", err
	}
	install := windowsDoorInstall() + "'installed'"
	if locked != "" {
		// `open 0` is what every door version understands (an early one
		// wanted a number); afterwards the door's scripts are brought up
		// to date, so an older door is replaced.
		_, output, err := f.raw(device, "linuxmice-door open 0")
		if err != nil {
			return "", err
		}
		if !strings.HasPrefix(strings.TrimLeft(output, " \t\r\n"), "opened") {
			return "", fmt.Errorf("%s: %s", device, strings.TrimSpace(output))
		}
		if _, _, err := f.native(device, install, windowsDoorTimeout); err != nil {
			return "", err
		}
		return fmt.Sprintf("%s: unlocked, until you lock it (lmice windows ssh off --device %s)", device, device), nil
	}
	tightened, err := tighten()
	if err != nil {
		return "", err
	}
	_, output, err := f.native(device, install, windowsDoorTimeout)
	if err != nil {
		return "", err
	}
	if !strings.Contains(output, "installed") {
		return "", fmt.Errorf("%s: the lock could not be set up: %s", device, strings.TrimSpace(output))
	}
	return fmt.Sprintf("%s; unlocked (lock it with lmice windows ssh off --device %s)", tightened, device), nil
}

// doorOff is lmice windows ssh off: locks it now.
func (f *windowsReach) doorOff(device string) (string, error) {
	if err := f.requirePlain(device); err != nil {
		return "", err
	}
	locked, err := f.locked(device)
	if err != nil {
		return "", err
	}
	if locked != "" {
		return device + ": already locked", nil
	}
	_, output, err := f.native(device, windowsDoorInstall()+"& (Join-Path $dir 'lock.ps1')", windowsDoorTimeout)
	if err != nil {
		return "", err
	}
	if lines := rustLines(strings.TrimSpace(output)); len(lines) == 0 || lines[len(lines)-1] != "locked" {
		return "", fmt.Errorf("%s: locking failed: %s", device, strings.TrimSpace(output))
	}
	return fmt.Sprintf("%s: locked. Its SSH only answers `lmice windows ssh on --device %s` now (logged on the PC)", device, device), nil
}

// doorStatus is lmice windows ssh status.
func (f *windowsReach) doorStatus(device string) (string, error) {
	if err := f.requirePlain(device); err != nil {
		return "", err
	}
	locked, err := f.locked(device)
	if err != nil {
		return "", err
	}
	if locked != "" {
		text := fmt.Sprintf("%s: locked (unlock it: lmice windows ssh on --device %s)", device, device)
		if log := doorLog(locked); len(log) > 0 {
			text += "\n  recent:\n" + strings.Join(log, "\n")
		}
		return text, nil
	}
	_, output, err := f.native(device, windowsDoorStatusScript, windowsDoorTimeout)
	if err != nil {
		return "", err
	}
	sshd := "sshd unknown"
	for _, line := range rustLines(output) {
		if v, ok := strings.CutPrefix(line, "sshd="); ok {
			sshd = v
			break
		}
	}
	text := fmt.Sprintf("%s: unlocked (%s), until you lock it", device, sshd)
	if log := doorLog(output); len(log) > 0 {
		text += "\n  recent:\n" + strings.Join(log, "\n")
	}
	return text, nil
}

// ---------------------------------------------------------------- ssh on

// windowsSSHSteps' placeholders, filled here as install.ps1's ending fills
// them: the fleet keys and the fleet's networks.
const (
	windowsKeysMark     = "@KEYS@"
	windowsNetworksMark = "@NETWORKS@"
)

// What ssh on reads and waits with; a test stands in for each.
var (
	windowsOwnKey = func() string {
		raw, _ := os.ReadFile(filepath.Join(fleetHome(), ".local/state/linuxmice/fleet/id_ed25519.pub"))
		return string(raw)
	}
	windowsFleetSettings = fleetSettings
	windowsSleep         = time.Sleep
	windowsNow           = time.Now
	windowsAskWait       = 600 * time.Second
)

// windowsPlainKey is a public key as LinuxMice writes it: one ed25519
// line, nothing a PowerShell string could break on.
func windowsPlainKey(key string) (string, bool) {
	key = strings.TrimSpace(key)
	if !strings.HasPrefix(key, "ssh-ed25519 ") || len(key) >= 200 {
		return "", false
	}
	for _, c := range key {
		if !(c < 128 && (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune(" +/=@._-", c))) {
			return "", false
		}
	}
	return key, true
}

// windowsScope is the fleet's networks as the SSH steps take them: each
// private IPv4 network of [fleet] networks quoted, else the tailnet's.
func windowsScope(networks string) string {
	var nets []string
	for _, w := range strings.FieldsFunc(networks, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		if _, err := parseFleetNetworks(w); err == nil {
			nets = append(nets, "'"+w+"'")
		}
	}
	if len(nets) == 0 {
		return "'100.64.0.0/10'"
	}
	return strings.Join(nets, ", ")
}

// windowsOnScreen is PowerShell that asks for administrator rights on the
// screen of whoever is signed in, to run elevated (a script without blank
// lines or here-strings, as windows-ssh.ps1). Commands that come in over
// SSH or through WSL's boot task run in Windows' invisible session 0, where
// a prompt has no screen and waits for nobody (seen on a laptop); a one-off
// task for the signed-in person runs on their desktop instead, and is
// removed again. Both scripts are written as the plain text they are and
// run with -File: no Base64, no -Command nested in a command line (the
// shapes Defender's ClickFix detection looks for).
func windowsOnScreen(elevated string) string {
	// Its blank lines left out: inside the here-string, stdin would drop them.
	var kept []string
	for _, line := range rustLines(elevated) {
		if strings.TrimSpace(line) != "" {
			kept = append(kept, line)
		}
	}
	return strings.Join([]string{
		"$u = (Get-CimInstance Win32_ComputerSystem).UserName",
		"if (-not $u) { 'nobody-signed-in'; exit 0 }",
		"$dir = Join-Path $env:ProgramData 'LinuxMice'",
		"New-Item -ItemType Directory -Force $dir | Out-Null",
		"Remove-Item (Join-Path $dir 'ssh-setup.txt') -ErrorAction SilentlyContinue",
		"$file = Join-Path $dir 'let-linuxmice-in.ps1'",
		"Set-Content -Path $file -Encoding ascii -Value @'",
		strings.Join(kept, "\n"),
		"'@",
		"$ask = Join-Path $dir 'let-linuxmice-in-ask.ps1'",
		"Set-Content -Path $ask -Encoding ascii -Value \"Start-Process powershell -Verb RunAs -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','`\"$file`\"'\"",
		"$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument \"-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `\"$ask`\"\"",
		"$who = New-ScheduledTaskPrincipal -UserId $u -LogonType Interactive",
		"Register-ScheduledTask -TaskName 'Let LinuxMice in' -TaskPath '\\LinuxMice\\' -Action $action -Principal $who -Force | Out-Null",
		"Start-ScheduledTask -TaskPath '\\LinuxMice\\' -TaskName 'Let LinuxMice in'",
		"Start-Sleep -Seconds 3",
		"Unregister-ScheduledTask -TaskPath '\\LinuxMice\\' -TaskName 'Let LinuxMice in' -Confirm:$false",
		"'asked'",
	}, "\n")
}

// sshOn turns on a PC's own SSH server: on a PC with its own SSH the same
// steps bring it up to standard, as its administrator; through a WSL device
// the person at the PC allows it, and this waits for that.
func (f *windowsReach) sshOn(device string) (string, error) {
	// This device's fleet key and the GUI device's, so both can manage it.
	var keys []string
	if key, ok := windowsPlainKey(windowsOwnKey()); ok {
		keys = append(keys, key)
	}
	settings := windowsFleetSettings()
	gui := settings["gui_device"]
	if gui == "" {
		gui = settings["release_host"]
	}
	if gui != "" && gui != windowsThisDevice() {
		// A read, which a hold lets through: the key is read whatever this
		// run approved (only a device that is offline or held until hold
		// off is not reached). One that cannot be read stops the change:
		// never fewer keys authorized without a word.
		approved := cli.ChangeApproved
		cli.ChangeApproved = false
		ok, answer, err := f.shell(gui, `cat "$HOME/.local/state/linuxmice/fleet/id_ed25519.pub"`, time.Minute)
		cli.ChangeApproved = approved
		key, plain := windowsPlainKey(answer)
		switch {
		case err != nil:
			return "", fmt.Errorf("%s: the fleet key of %s (the GUI device) could not be read, so it would not be authorized; nothing was changed: %v", device, gui, err)
		case !ok || !plain:
			return "", fmt.Errorf("%s: the fleet key of %s (the GUI device) could not be read, so it would not be authorized; nothing was changed: %s", device, gui, cmp.Or(strings.TrimSpace(answer), "no key"))
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return "", errors.New("no fleet key to authorize (~/.local/state/linuxmice/fleet/id_ed25519.pub)")
	}
	quoted := make([]string, len(keys))
	for i, k := range keys {
		quoted[i] = "'" + k + "'"
	}
	script := strings.NewReplacer(windowsKeysMark, strings.Join(quoted, ", "), windowsNetworksMark, windowsScope(settings["networks"])).Replace(windowsSSHSteps)
	done := func(user string) string {
		return fmt.Sprintf("%s: Windows' SSH server is on (from the fleet's networks only, keys only) with %d fleet key(s); its Windows user is %s", device, len(keys), user)
	}
	if f.plainWindows(device) {
		// Already plain Windows, reached as an administrator: no prompt;
		// the same script brings its SSH up to the same standard.
		_, output, err := f.native(device, script+"\nGet-Content (Join-Path $env:ProgramData 'LinuxMice\\ssh-setup.txt')", windowsAskWait)
		if err != nil {
			return "", err
		}
		lines := rustLines(strings.TrimSpace(output))
		state := ""
		if len(lines) > 0 {
			state = strings.TrimSpace(lines[len(lines)-1])
		}
		if user, ok := strings.CutPrefix(state, "ok="); ok {
			return done(user), nil
		}
		return "", fmt.Errorf("%s: %s", device, strings.TrimPrefix(state, "error="))
	}
	code, output, err := f.run(device, windowsOnScreen(script))
	if err != nil {
		return "", err
	}
	if strings.Contains(output, "nobody-signed-in") {
		return "", fmt.Errorf("%s: nobody is signed in on its screen, so nobody can allow it; sign in there and run this again", device)
	}
	if code != 0 || !strings.Contains(output, "asked") {
		return "", fmt.Errorf("%s: Windows did not ask for administrator rights: %s", device, strings.TrimSpace(output))
	}
	fmt.Fprintf(os.Stderr, "On %s's screen, Windows asks to allow PowerShell to make changes: click Yes. Waiting up to 10 minutes...\n", device)
	// Real time, each look included, as the Rust lmice's Instant measured it.
	for started := windowsNow(); windowsNow().Sub(started) < windowsAskWait; {
		windowsSleep(5 * time.Second)
		_, state, err := f.run(device, "Get-Content (Join-Path $env:ProgramData 'LinuxMice\\ssh-setup.txt') -ErrorAction SilentlyContinue")
		if err != nil {
			return "", err
		}
		state = strings.TrimSpace(state)
		if user, ok := strings.CutPrefix(state, "ok="); ok {
			return fmt.Sprintf("%s. Add it as plain Windows: lmice fleet add NAME=%s@ITS-WINDOWS-TAILNET-ADDRESS", done(user), user), nil
		}
		if why, ok := strings.CutPrefix(state, "error="); ok {
			return "", fmt.Errorf("%s: %s", device, why)
		}
	}
	return "", fmt.Errorf("%s: nobody allowed it within 10 minutes (or Windows refused); nothing was changed", device)
}

// windowsSSHCommand is lmice windows ssh [on|off|status]: on and off ask
// and are recorded.
func windowsSSHCommand(f *windowsReach, opts cli.Options, device string, words []string, out io.Writer) (err error) {
	action := "on"
	if len(words) > 0 {
		action = words[0]
	}
	if action != "on" && action != "off" && action != "status" || len(words) > 1 {
		return cli.UsageError(fmt.Sprintf("lmice windows ssh: invalid value %q (on, off, status)", strings.Join(words, " ")))
	}
	var text string
	switch action {
	case "status":
		if text, err = f.doorStatus(device); err != nil {
			return err
		}
		return sayLine(opts, out, text)
	case "off":
		question := fmt.Sprintf("Turn Windows' own SSH server off on %s?", device)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		defer func() { changes.RecordApproved("windows.ssh", question, err) }()
		text, err = f.doorOff(device)
	default:
		question := fmt.Sprintf("Turn on Windows' own SSH server on %s, so lmice manages it directly?", device)
		plain := f.plainWindows(device)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		defer func() { changes.RecordApproved("windows.ssh", question, err) }()
		if plain {
			text, err = f.doorOn(device, func() (string, error) { return f.sshOn(device) })
		} else {
			text, err = f.sshOn(device)
		}
	}
	if err != nil {
		return err
	}
	return sayLine(opts, out, text)
}
