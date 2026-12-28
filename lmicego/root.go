// lmice root: where lmice-root is installed, and installing it (ADR 0108
// phase 1). lmice-root is the one program LinuxMice's own code runs as root
// for its routine steps; this command only reads where it is and puts it in
// place, through one sudoers line that names it.
//
//	lmice root [-d D]... [--fleet] [-o json]
//	lmice root install [-d D] [--for ACCOUNT]... [-y|-n] [-o json]
//
// Installing needs root on the machine once (sudo -n there): it is a person's
// step, not an agent's.
package main

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/lmiceroot"
)

const rootOptions = `Options:
  -d/--device D   the machine (repeatable; without it this one), --fleet every one
  --for ACCOUNT   install: also let ACCOUNT run lmice-root (repeatable; the
                  machine's own lmice account always can)
  --probe         install: lmice-probe.service instead: lmice's
                  root reads taken every 15 minutes in systemd's sandbox, read
                  without sudo; no sudoers line
  -y              install: do it (root steps through sudo -n there)
  -n              install: show what it would do and the commands, change nothing
  -o json         the report as JSON
`

// RootState is one machine's lmice-root.
type RootState struct {
	Device string `json:"device"`
	// State: ok, outdated, not allowed, not installed, not Linux, offline.
	State string `json:"state"`
	// Account is the one LinuxMice reaches the machine as.
	Account string `json:"account,omitempty"`
	// Installed is the version at lmiceroot.Path, "" when there is none.
	Installed string `json:"installed,omitempty"`
	// Reachable: the account may run it (its sudoers line names it).
	Reachable bool `json:"reachable"`
	// Bundled is the copy LinuxMice brought with lmice-go, and its version:
	// what install puts in place.
	Bundled        string `json:"bundled,omitempty"`
	BundledVersion string `json:"bundled_version,omitempty"`
	// Changes counts the changes in lmice-root's own log there.
	Changes int `json:"changes"`
	// Probe is lmice-probe.service (ADR 0123 part a): "on" with Taken, when
	// its snapshot of lmice's root reads was taken (Unix seconds), or "off".
	Probe string `json:"probe"`
	Taken int64  `json:"probe_taken,omitempty"`
	// Group is the account's group, which may read the snapshot.
	Group  string `json:"group,omitempty"`
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

// RootReport is `lmice root`.
type RootReport struct {
	Schema   string      `json:"schema_version"`
	Path     string      `json:"path"`
	Machines []RootState `json:"machines"`
}

// rootProbe reads, as the machine's account, what install needs to know.
const rootProbe = `r=` + lmiceroot.Path + `
echo "os=$(uname -s)"
echo "account=$(id -un)"
echo "group=$(id -gn)"
if [ -r /etc/linuxmice/head ]; then
	h=$(tr -d '\r\n ' </etc/linuxmice/head)
	[ -n "$h" ] && hg=$(id -gn "$h" 2>/dev/null) && [ -n "$hg" ] && echo "head_group=$hg"
fi
[ -r /var/lib/lmice-probe/taken ] && echo "probe_taken=$(cat /var/lib/lmice-probe/taken)"
systemctl is-enabled lmice-probe.timer >/dev/null 2>&1 && echo probe_timer=yes
if [ -x "$r" ]; then
	echo "installed=$("$r" version 2>/dev/null | sed -n 's/^lmice-root //p')"
	if sudo -n "$r" check >/dev/null 2>&1; then echo reachable=yes; fi
fi
g="$HOME/.local/bin/lmice-go"; [ -x "$g" ] || g=$(command -v lmice-go 2>/dev/null) || g=
b=
if [ -n "$g" ]; then
	b="$(dirname "$(readlink -f "$g")")/../libexec/lmice-root"
	[ -f "$b" ] && b="$(cd "$(dirname "$b")" && pwd -P)/lmice-root" || b=
fi
if [ -z "$b" ] && [ -x "$r" ] && dpkg-query -S "$r" >/dev/null 2>&1; then b=$r; fi
if [ -n "$b" ]; then
	echo "bundled=$b"
	echo "bundled_version=$("$b" version 2>/dev/null | sed -n 's/^lmice-root //p')"
fi
[ -f /var/log/linuxmice/root.jsonl ] && echo "changes=$(grep -c . /var/log/linuxmice/root.jsonl)"
true
`

// cmdRoot is `lmice root` in the command table (main.go): its help and how it runs.
var cmdRoot = Command{
	Name:    "root",
	About:   "Where lmice-root is installed (the helper for lmice's routine root steps; kept and not installed, as root use moves to systemd units and polkit: not installed is the state to be in); `install` would put it on a machine with one sudoers line (needs root there: a person's step)",
	Example: "lmice root --fleet; lmice root -d D; lmice root install -d D -n",
	Changes: true,
	// It reads and sets how the machine runs, never its work (ADR 0120).
	Data:    dataMachine,
	words:   true,
	options: rootOptions,
	run:     runRoot,
}

func runRoot(opts cli.Options, out io.Writer) error {
	rest := opts.Rest
	if len(rest) > 0 && rest[0] == "install" {
		return rootInstall(opts, rest[1:], out)
	}
	if len(rest) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice root: unexpected %q (lmice root, or lmice root install)", rest[0]))
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	targets, err := machinesFor(this, machines, opts)
	if err != nil {
		return err
	}
	report := RootReport{Schema: "linuxmice.root.v1", Path: lmiceroot.Path, Machines: make([]RootState, len(targets))}
	done := make(chan struct{}, len(targets))
	for i, m := range targets {
		go func() {
			report.Machines[i] = readRoot(m, this)
			done <- struct{}{}
		}()
	}
	for range targets {
		<-done
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	for _, m := range report.Machines {
		fmt.Fprintf(out, "%-14s %-14s %s\n", m.Device, m.State, m.Detail)
		if m.Fix != "" {
			fmt.Fprintf(out, "%-14s %-14s fix: %s\n", "", "", m.Fix)
		}
	}
	return nil
}

// readRoot reads one machine's lmice-root.
func readRoot(m Machine, this string) RootState {
	s := RootState{Device: m.ID}
	if m.Windows {
		s.State, s.Detail = "not Linux", "a Windows PC: lmice-root is for Linux (Windows' own way comes with the work-laptop plan)"
		return s
	}
	raw, err := runProbe(m, this, rootProbe, 30*time.Second)
	if err != nil {
		s.State, s.Detail = "offline", err.Error()
		return s
	}
	return judgeRoot(m.ID, raw)
}

// judgeRoot is a machine's state from what rootProbe printed.
func judgeRoot(device, raw string) RootState {
	field := func(key string) string {
		for _, line := range strings.Split(raw, "\n") {
			if v, ok := strings.CutPrefix(line, key+"="); ok {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	s := RootState{Device: device, Account: field("account"), Installed: field("installed"), Reachable: field("reachable") == "yes", Bundled: field("bundled"), BundledVersion: field("bundled_version")}
	fmt.Sscan(field("changes"), &s.Changes)
	fmt.Sscan(field("probe_taken"), &s.Taken)
	s.Group, s.Probe = cmp.Or(field("head_group"), field("group")), "off"
	if field("probe_timer") == "yes" {
		s.Probe = "on"
	}
	install := "lmice root install -d " + device + " -y (needs root there once: a person's step)"
	switch {
	case field("os") != "Linux":
		s.State, s.Detail = "not Linux", "lmice-root is for Linux; on "+cmp.Or(field("os"), "this system")+" lmice's root steps stay as they are"
	case !strings.Contains("\n"+raw, "\ninstalled="):
		// ADR 0123: lmice-root is kept and not installed, so this is the
		// state to be in, with nothing to fix.
		s.State = "not installed"
		s.Detail = "lmice's root steps go through sudo -n here, as before; lmice-root stays uninstalled (root use moves to systemd units and polkit; lmice rootuse counts what still goes through sudo)"
	case !s.Reachable:
		s.State = "not allowed"
		s.Detail = "lmice-root " + cmp.Or(s.Installed, "(version unknown)") + " is there, but " + cmp.Or(s.Account, "this account") + " may not run it (no line in /etc/sudoers.d/linuxmice-root)"
		s.Fix = install
	case s.BundledVersion != "" && s.BundledVersion != s.Installed:
		s.State = "outdated"
		s.Detail = "lmice-root " + s.Installed + " answers; lmice brought " + s.BundledVersion
		s.Fix = install
	default:
		s.State = "ok"
		s.Detail = fmt.Sprintf("lmice-root %s answers for %s; %d change(s) in its log", s.Installed, cmp.Or(s.Account, "this account"), s.Changes)
	}
	switch {
	case s.State == "not Linux":
	case s.Probe == "on" && s.Taken > 0:
		s.Detail += fmt.Sprintf("; the probe service took lmice's root reads %s ago (read without sudo)", time.Since(time.Unix(s.Taken, 0)).Round(time.Minute))
	case s.Probe == "on":
		s.Detail += "; the probe service is on but has no snapshot this account can read (journalctl -u lmice-probe)"
	default:
		s.Detail += "; the probe service is not installed, so lmice's root reads go through sudo: lmice root install -d " + device + " --probe -y (needs root there once: a person's step)"
	}
	return s
}

// rootInstall is `lmice root install`: lmice-root in place on one machine,
// the sudoers line that lets its account (and --for ACCOUNT) run it, the log
// folder. It runs lmiceroot/install.sh as root there through sudo -n, after
// the one question.
func rootInstall(opts cli.Options, args []string, out io.Writer) (err error) {
	var extra []string
	probe := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--probe":
			probe = true
		case "--for":
			if i+1 >= len(args) || !rootAccount(args[i+1]) {
				return cli.UsageError("--for takes an account name (lowercase letters, digits, _ and -)")
			}
			extra = append(extra, args[i+1])
			i++
		default:
			return cli.UsageError(fmt.Sprintf("lmice root install: unexpected %q", args[i]))
		}
	}
	if len(opts.Devices) > 1 || opts.Fleet {
		return cli.UsageError("lmice root install puts it on one machine at a time: -d D")
	}
	this, m, err := oneMachine(opts)
	if err != nil {
		return err
	}
	s := readRoot(m, this)
	switch {
	case s.State == "offline" || s.State == "not Linux":
		return fmt.Errorf("%s: %s", m.ID, s.Detail)
	case s.Bundled == "":
		return fmt.Errorf("%s has no lmice-root beside its lmice-go: lmice tools roll lmice first", m.ID)
	case !rootAccount(s.Account):
		return fmt.Errorf("%s: its account %q is not a plain account name", m.ID, s.Account)
	}
	if probe {
		return probeInstall(opts, m, this, s, out)
	}
	accounts := []string{s.Account}
	for _, a := range extra {
		if !slices.Contains(accounts, a) {
			accounts = append(accounts, a)
		}
	}
	question := fmt.Sprintf("Install lmice-root %s on %s for %s: %s (root's, from %s), the sudoers line /etc/sudoers.d/linuxmice-root and the log folder /var/log/linuxmice, as root through sudo -n there?",
		cmp.Or(s.BundledVersion, "(its version)"), m.ID, strings.Join(accounts, ", "), lmiceroot.Path, s.Bundled)
	if opts.DryRun {
		fmt.Fprintf(out, "%s: would run lmiceroot/install.sh as root: sh install.sh %s %s\n", m.ID, s.Bundled, strings.Join(accounts, " "))
		fmt.Fprintf(out, "  then %s may run %s as root without a password, and nothing else through that line\n", strings.Join(accounts, ", "), lmiceroot.Path)
		fmt.Fprintf(out, "  a person runs it: lmice root install -d %s -y\n", m.ID)
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("root.install", question, err) }()
	script := "sudo -n sh -c " + shellQuote(lmiceroot.InstallScript) + " sh " + shellQuote(s.Bundled)
	for _, a := range accounts {
		script += " " + shellQuote(a)
	}
	script += "\n"
	text, r, err := scriptOn(m, this, script, "", 2*time.Minute)
	if err != nil {
		return err
	}
	for _, line := range strings.Split(text, "\n") {
		if why, ok := strings.CutPrefix(line, "error="); ok {
			return fmt.Errorf("%s: %s", m.ID, why)
		}
	}
	if !r.clean() {
		last := rustLines(strings.TrimSpace(text))
		if len(last) == 0 {
			return fmt.Errorf("%s: the install did not finish (sudo -n there needs passwordless sudo)", m.ID)
		}
		return fmt.Errorf("%s: %s", m.ID, last[len(last)-1])
	}
	after := readRoot(m, this)
	if opts.JSON {
		return cli.WriteJSON(out, after)
	}
	fmt.Fprintf(out, "%s: %s\n", m.ID, after.Detail)
	for _, line := range strings.Split(text, "\n") {
		if v, ok := strings.CutPrefix(line, "sha256="); ok {
			fmt.Fprintf(out, "%s: %s sha256 %s\n", m.ID, lmiceroot.Path, v)
		}
	}
	if after.State != "ok" {
		return fmt.Errorf("%s: lmice-root is %s after the install", m.ID, after.State)
	}
	return nil
}

// probeInstall is `lmice root install --probe` (ADR 0123 part a):
// lmice-probe.service on one machine, its snapshot readable by the
// account's group, through probe-install.sh as root there. No sudoers line.
func probeInstall(opts cli.Options, m Machine, this string, s RootState, out io.Writer) (err error) {
	if !rootAccount(s.Group) {
		return fmt.Errorf("%s: its account's group %q is not a plain group name", m.ID, s.Group)
	}
	question := fmt.Sprintf("Install lmice-probe.service on %s: /usr/libexec/linuxmice/lmice-probe (root's, from %s), its unit and 15-minute timer in /etc/systemd/system, its snapshot of lmice's root reads in /var/lib/lmice-probe readable by the group %s, lmice-disk-wear.service with its daily timer (each disk's SMART, read into the same folder) and lmice-netns.service with its 15-minute timer (each container's multipath TCP, entering its network namespace in a sandbox of its own), as root through sudo -n there? It writes no sudoers line.", m.ID, s.Bundled, s.Group)
	if opts.DryRun {
		fmt.Fprintf(out, "%s: would run lmiceroot/probe-install.sh as root: sh probe-install.sh %s %s\n", m.ID, s.Bundled, s.Group)
		fmt.Fprintf(out, "  then lmice's root reads (what listens, the firewall, the memory slots) come from /var/lib/lmice-probe, taken every 15 minutes in systemd's sandbox, instead of sudo\n")
		fmt.Fprintf(out, "  a person runs it: lmice root install -d %s --probe -y\n", m.ID)
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("root.install.probe", question, err) }()
	script := "sudo -n sh -c " + shellQuote(lmiceroot.ProbeInstallScript) + " sh " + shellQuote(s.Bundled) + " " + shellQuote(s.Group) + "\n"
	text, r, err := scriptOn(m, this, script, "", 3*time.Minute)
	if err != nil {
		return err
	}
	for _, line := range strings.Split(text, "\n") {
		if why, ok := strings.CutPrefix(line, "error="); ok {
			return fmt.Errorf("%s: %s", m.ID, why)
		}
	}
	if !r.clean() {
		return fmt.Errorf("%s: the install did not finish (sudo -n there needs passwordless sudo): %s", m.ID, strings.TrimSpace(text))
	}
	for _, line := range strings.Split(text, "\n") {
		for _, key := range []string{"installed=", "sha256=", "not_taken=", "file="} {
			if v, ok := strings.CutPrefix(line, key); ok {
				fmt.Fprintf(out, "%s: %s %s\n", m.ID, strings.TrimSuffix(key, "="), v)
			}
		}
	}
	after := readRoot(m, this)
	fmt.Fprintf(out, "%s: %s\n", m.ID, after.Detail)
	if after.Probe != "on" || after.Taken == 0 {
		return fmt.Errorf("%s: the probe service is %s after the install", m.ID, after.Probe)
	}
	return nil
}

// rootAccount: an account name install.sh takes.
func rootAccount(name string) bool {
	if name == "" || len(name) > 32 || name[0] == '-' {
		return false
	}
	for _, r := range name {
		if !(r == '_' || r == '-' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

// probeInstallScript is probe-install.sh, for lmice server setup's head
// step too (serverhead.go installs the probe service for the head's group).
func probeInstallScript() string { return lmiceroot.ProbeInstallScript }
