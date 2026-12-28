//go:build !windows

package lmiceroot

import (
	"fmt"
	"regexp"
	"strings"
)

// protectedUnits are services a restart is never routine for: restarting
// them logs people out, cuts every session or restarts systemd's own parts.
// They go through the phone's approval (ADR 0108 phase 2) instead.
var protectedUnits = []string{
	"dbus", "dbus-broker", "display-manager", "gdm", "gdm3", "lightdm", "sddm",
	"emergency", "rescue", "debug-shell",
}

// protectedPrefixes are the same for families of units: systemd's own, each
// account's manager and runtime folder, the login terminals.
var protectedPrefixes = []string{"systemd-", "user@", "user-runtime-dir@", "getty@", "serial-getty@", "container-getty@", "autovt@"}

// unitName checks a system unit's name for restart: a service (".service"
// is added to a bare name) or a timer, in systemd's own characters, never an
// option, never a protected one.
func unitName(name string) (string, error) {
	if len(name) == 0 || len(name) > 200 || !isAlnum(name[0]) {
		return "", refuse("a unit name starts with a letter or digit: %q", name)
	}
	for i := 0; i < len(name); i++ {
		if b := name[i]; !isAlnum(b) && !strings.ContainsRune(":_.@-\\", rune(b)) {
			return "", refuse("%q is not a unit name", name)
		}
	}
	if strings.Contains(name, "..") {
		return "", refuse("%q is not a unit name", name)
	}
	base, suffix, dotted := cutLast(name, ".")
	if !dotted {
		base, suffix, name = name, "service", name+".service"
	}
	if suffix != "service" && suffix != "timer" {
		return "", refuse("restart takes a service or a timer, not a .%s", suffix)
	}
	stem := strings.SplitN(base, "@", 2)[0]
	for _, unit := range protectedUnits {
		if base == unit || stem == unit {
			return "", refuse("%s is not restarted through lmice-root (it would log people out or cut every session)", name)
		}
	}
	for _, prefix := range protectedPrefixes {
		if strings.HasPrefix(base, prefix) || strings.HasPrefix(base+"@", prefix) {
			return "", refuse("%s is not restarted through lmice-root (systemd's own, a login terminal or an account's session)", name)
		}
	}
	return name, nil
}

func cutLast(s, sep string) (string, string, bool) {
	if i := strings.LastIndex(s, sep); i >= 0 {
		return s[:i], s[i+len(sep):], true
	}
	return s, "", false
}

// runRestart restarts a system service or timer that is loaded and running
// (or failed): what was meant to run runs again. One that is stopped stays
// stopped, so a restart can never start what nobody started.
func runRestart(c *call, args []string) error {
	if len(args) != 1 {
		return refuse("restart takes one unit name")
	}
	unit, err := unitName(args[0])
	if err != nil {
		return err
	}
	c.words = append(c.words, unit)
	out, err := c.output("systemctl", "show", "--property=LoadState,ActiveState", "--", unit)
	if err != nil {
		return fmt.Errorf("systemctl show %s: %w", unit, err)
	}
	state := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			state[k] = v
		}
	}
	if state["LoadState"] != "loaded" {
		return refuse("no system unit %s here (%s)", unit, orDash(state["LoadState"]))
	}
	switch state["ActiveState"] {
	case "active", "activating", "reloading", "failed":
	default:
		return refuse("%s is %s: lmice-root restarts what runs or failed, never starts what was stopped", unit, orDash(state["ActiveState"]))
	}
	if err := c.run("systemctl", "restart", "--", unit); err != nil {
		return fmt.Errorf("systemctl restart %s: %w", unit, err)
	}
	c.say("restarted", unit)
	return nil
}

// updateWord is one package version updates installs: a Debian package
// name, =, a Debian version (no shell or option character can pass).
var updateWord = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*=[0-9A-Za-z][0-9A-Za-z.+~:-]*$`)

// UpdateUnit is the transient unit updates run in, the one `lmice servers
// update` waits for.
const UpdateUnit = "lmice-update"

// runUpdates starts the pending package updates, detached in a transient
// unit so a connection dropping (a Tailscale upgrade) cannot stop them half
// way: apt-get update, then upgrade with changed config files kept and the
// new packages a fix needs installed (a kernel fix is a new package; plain
// upgrade holds it back), never removing one. Only
// the system's configured sources are used. Given NAME=VERSION words (what
// lmice servers update's plan says is due, deps updates), only those
// versions of installed packages, from apt's lists as they are (no apt-get
// update: a release published since the plan is not taken), with the new
// packages they need.
func runUpdates(c *call, args []string) error {
	for _, a := range args {
		if !updateWord.MatchString(a) {
			return refuse("updates takes NAME=VERSION of a package, not %q", a)
		}
	}
	apt := program("apt-get")
	pacman := program("pacman")
	switch {
	case apt == "" && pacman == "":
		return fmt.Errorf("updates is for apt systems (Debian, Ubuntu, Linux Mint) and Arch's pacman; neither is here")
	case apt == "" && program("omarchy") != "":
		// Omarchy stops a plain pacman -Syu: its own update takes a
		// snapshot and runs its migrations, as the person who uses it.
		return fmt.Errorf("updates on Omarchy run its own command as its user: omarchy update -y (lmice servers update runs it)")
	}
	if out, _ := c.output("systemctl", "is-active", UpdateUnit+".service"); strings.TrimSpace(out) == "active" || strings.TrimSpace(out) == "activating" {
		c.say("running", UpdateUnit)
		return nil
	}
	// A finished run's failed unit would block the name.
	if cmd, err := c.command("systemctl", "reset-failed", UpdateUnit+".service"); err == nil {
		cmd.Stdout, cmd.Stderr = nil, nil
		_ = cmd.Run()
	}
	if len(args) > 0 && apt == "" {
		return refuse("updates NAME=VERSION is for apt systems; pacman updates the whole system at once")
	}
	sh := program("sh")
	if sh == "" {
		return fmt.Errorf("sh is not here")
	}
	if len(args) > 0 {
		argv := append([]string{"--unit", UpdateUnit, "--collect", "--setenv=DEBIAN_FRONTEND=noninteractive", "--", apt, "-y", "-q", "-o", "Dpkg::Options::=--force-confold", "install", "--only-upgrade"}, args...)
		cmd, err := c.command("systemd-run", argv...)
		if err != nil {
			return err
		}
		cmd.Stdout = nil
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("systemd-run %s: %w", UpdateUnit, err)
		}
		c.say("started", UpdateUnit)
		return nil
	}
	script := apt + " update -q && " + apt + " -y -q -o Dpkg::Options::=--force-confold --with-new-pkgs upgrade"
	if apt == "" {
		// Arch: the lists and the whole system at once, never the lists
		// alone (a partial upgrade); pacman keeps changed backup files and
		// writes the package's new one beside it as .pacnew.
		script = pacman + " -Syu --noconfirm"
	}
	cmd, err := c.command("systemd-run", "--unit", UpdateUnit, "--collect", "--setenv=DEBIAN_FRONTEND=noninteractive", "--", sh, "-c", script)
	if err != nil {
		return err
	}
	cmd.Stdout = nil
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("systemd-run %s: %w", UpdateUnit, err)
	}
	c.say("started", UpdateUnit)
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
