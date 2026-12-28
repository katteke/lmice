//go:build !windows

// Package lmiceroot is lmice-root (ADR 0108 phase 1): the only program
// LinuxMice's own code runs as root for its routine steps, through one
// sudoers line that allows exactly this binary at Path. It has a fixed list
// of verbs; every argument is checked before any program sees it; it runs
// programs by their full path with a fixed environment, never a shell with
// the caller's words; and every verb that changes something is recorded in
// LinuxMice's change log (`lmice changes`) in a file only root can write.
// Anything not on the list stays outside it (phase 2: one tap on the phone).
//
// The threat model, verb by verb, is in ADR 0108 ("Phase 1 as built"): the
// caller is an account the sudoers line names (LinuxMice's services, later
// the agents' account); the worst a verb can do is said there.
//
// The callers' side is here too: lmice-go asks through Run and the shell
// probes through caller.sh, both falling back to `sudo -n` with the same
// command where lmice-root is not installed.
package lmiceroot

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Version is set at build time.
var Version = "dev"

// verb is one of lmice-root's verbs.
type verb struct {
	name  string
	usage string
	about string
	// change: it changes the machine, so it is recorded in the change log.
	change bool
	// reads are its sub-verbs that only read (harden status): not changes.
	reads []string
	run   func(c *call, args []string) error
}

// call is one run of lmice-root: where it writes, who asked.
type call struct {
	ctx    context.Context
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	// caller is the account sudo ran it for (SUDO_USER), "root" without sudo.
	caller string
	// words are the verb and its arguments as the log shows them; every
	// one was checked before it was kept.
	words []string
}

// verbs is every verb lmice-root has; nothing else runs.
var verbs []verb

func init() { verbs = verbList }

var verbList = []verb{
	{name: "check", usage: "check", about: "says that lmice-root answers as root here, its version and its verbs", run: runCheck},
	{name: "version", usage: "version", about: "its version (needs no root)", run: runVersion},
	{name: "facts", usage: "facts", about: "the root-only half of lmice describe: users' keys (counted, comments only), sudo rules (counted), sshd and Tailscale SSH settings, the firewall, what listens, containers, changed config files and files no package owns (names and dates), crontab owners, the names in shell start files and users' own scripts", run: runFacts},
	{name: "listeners", usage: "listeners [--mptcp]", about: "what listens, with the processes (ss -H -ltnup; --mptcp: ss -H -Mlnp)", run: runRead},
	{name: "firewall", usage: "firewall ufw|ufw-rules|ufw-added|nft-tables|nft-ruleset|nft-table FAMILY NAME|iptables [CHAIN]|iptables-nat|ip6tables [CHAIN]|ip6tables-nat", about: "the firewall, read: ufw status verbose, ufw status, ufw show added, nft list tables, nft list ruleset, nft list table, iptables -S, iptables -t nat -S, ip6tables -t nat -S", run: runRead},
	{name: "memory-slots", usage: "memory-slots", about: "the memory slots (dmidecode -t memory)", run: runRead},
	{name: "sshd-config", usage: "sshd-config", about: "the SSH server's effective settings (sshd -T, which loads the host keys to check them and prints none)", run: runRead},
	{name: "snapshot", usage: "snapshot", about: "takes every fixed read (what listens, the firewall, the memory slots, the SSH server's settings) and the CPU package's energy counter into " + "/var/lib/lmice-probe" + " for lmice-probe.service; lmice's callers read it there instead of calling sudo", run: runSnapshot},
	{name: "netns", usage: "netns", about: "each network namespace's multipath TCP setting and listeners (a container's: nsenter -t PID -n sysctl -n net.mptcp.enabled and ss -H -Mln) into /var/lib/lmice-probe/netns for lmice-netns.service; lmice harden reads it there", run: runNetns},
	{name: "disk-wear", usage: "disk-wear", about: "every disk's wear (smartctl -j -a, a disk in standby not woken) into /var/lib/lmice-probe/disk-wear for lmice-disk-wear.service; lmice health and lmice hardware read it there", run: runDiskWear},
	{name: "login-surface", usage: "login-surface show|record", about: "the login surface as hashes (sudoers, root's key files in /etc/ssh/authorized_keys, sshd -T, ufw's SSH rules): show prints them; record writes them to /etc/linuxmice/login-surface, the record lmice intrusion compares the probe's snapshot with on a fleet's head (a change of lmice's or the owner's, made as root)", change: true, reads: []string{"show"}, run: runLoginSurface},
	{name: "cpu-watts", usage: "cpu-watts", about: "the CPU package's average power over two seconds (Intel RAPL), one number", run: runCPUWatts},
	{name: "harden", usage: "harden status|apply [--keep-mptcp] [--keep-sctp] [--until-reboot]|off", about: "lmice harden: status reads it; apply drops TCP packets with IPv4 options and incoming IPv6 fragments, turns multipath TCP off and keeps SCTP from loading, now and at boot; off takes them back, its files kept as .bak-DATE", change: true, reads: []string{"status"}, run: runHarden},
	{name: "https", usage: "https apply < BUNDLE", about: "lmice https apply: installs nginx when missing, the device's certificate and the fleet CA's into /etc/lmice/tls, nginx sites made here from a checked list (never configuration text from the caller), the ports on lmice0 in ufw, and its own earlier rules (comment lmice-https) for ports no site has any more deleted; reads a tar on stdin", change: true, run: runHTTPS},
	{name: "hosts", usage: "hosts block HOST...|off|status", about: "lmice egress block: names an app reports to with no setting to stop it reach nothing from this machine (0.0.0.0 and :: in one marked section of /etc/hosts, the rest of the file untouched, the old file kept as hosts.bak-DATE); off takes the section out; status lists it", change: true, reads: []string{"status"}, run: runHosts},
	{name: "restart", usage: "restart UNIT", about: "restarts a system service or timer that is running or failed (never one that was stopped, a target or systemd's own)", change: true, run: runRestart},
	{name: "updates", usage: "updates [NAME=VERSION...]", about: "installs the pending package updates, or only the named versions (from apt's lists as they are, no apt-get update) (apt-get update and upgrade, changed config files kept, new packages a fix needs such as a kernel installed, nothing removed; on Arch pacman -Syu, changed config files kept, the new ones beside them as .pacnew), detached as the unit lmice-update", change: true, run: runUpdates},
	{name: "wsl-interop", usage: "wsl-interop", about: "on WSL only: registers WSL's handler for Windows programs again when another distribution's systemd dropped it", change: true, run: runWSLInterop},
}

// usageError is a command line lmice-root refuses: exit 2.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func refuse(format string, args ...any) error { return usageError{fmt.Sprintf(format, args...)} }

// Main is lmice-root: it runs one verb and returns the exit code (0 done, 1
// failed, 2 refused, or the code of the program a read ran).
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	c := &call{ctx: ctx, stdin: stdin, stdout: stdout, stderr: stderr, caller: caller()}
	err := dispatch(c, args)
	if err != nil && len(args) > 0 && (args[0] == "harden" || args[0] == "https" || args[0] == "hosts") {
		// Their callers read key=value lines, error= among them, as the
		// shell fallback prints them.
		fmt.Fprintf(stdout, "error=%s\n", strings.ReplaceAll(err.Error(), "\n", " "))
	}
	var exit *exec.ExitError
	var usage usageError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &usage):
		fmt.Fprintln(stderr, "lmice-root:", err)
		return 2
	case errors.As(err, &exit):
		// A read's program failed; it said why on stderr itself.
		if code := exit.ExitCode(); code > 0 {
			return code
		}
		return 1
	}
	fmt.Fprintln(stderr, "lmice-root:", err)
	return 1
}

func dispatch(c *call, args []string) error {
	if len(args) == 0 {
		return refuse("which verb? %s", names())
	}
	for _, v := range verbs {
		if v.name != args[0] {
			continue
		}
		if v.name != "version" && v.name != "check" && !isRoot() {
			return fmt.Errorf("lmice-root runs as root, through sudo: sudo -n %s %s", Path, v.name)
		}
		c.words = []string{v.name}
		if !v.change || len(args) > 1 && slices.Contains(v.reads, args[1]) {
			return v.run(c, args[1:])
		}
		// A change is recorded, also when it fails or is refused part way.
		log, err := openLog()
		if err != nil {
			return fmt.Errorf("the change log cannot be written, so nothing was changed: %w", err)
		}
		defer log.Close()
		runErr := v.run(c, args[1:])
		var usage usageError
		if errors.As(runErr, &usage) {
			// Refused before anything was done: not a change.
			return runErr
		}
		if err := log.record(c, runErr); err != nil {
			fmt.Fprintln(c.stderr, "lmice-root: warning: the change was not written to the change log:", err)
		}
		return runErr
	}
	return refuse("no verb %q; lmice-root has: %s", args[0], names())
}

func names() string {
	var list []string
	for _, v := range verbs {
		list = append(list, v.name)
	}
	return strings.Join(list, ", ")
}

func runVersion(c *call, args []string) error {
	if len(args) > 0 {
		return refuse("version takes no arguments")
	}
	fmt.Fprintln(c.stdout, "lmice-root", Version)
	return nil
}

func runCheck(c *call, args []string) error {
	if len(args) > 0 {
		return refuse("check takes no arguments")
	}
	if !isRoot() {
		return fmt.Errorf("not root here: run it as sudo -n %s check", Path)
	}
	fmt.Fprintln(c.stdout, "lmice-root", Version)
	for _, v := range verbs {
		fmt.Fprintf(c.stdout, "  %-14s %s\n", v.usage, v.about)
	}
	return nil
}

// caller is the account sudo ran lmice-root for: SUDO_USER as sudo set
// it, kept only when it is a plain account name, else "root". It only names
// who asked in the change log; it decides nothing.
func caller() string {
	if name := os.Getenv("SUDO_USER"); accountName(name) {
		return name
	}
	return "root"
}

// accountName: a plain Unix account name (what useradd takes by default).
func accountName(name string) bool {
	if name == "" || len(name) > 32 || !(name[0] == '_' || name[0] >= 'a' && name[0] <= 'z') {
		return false
	}
	for _, r := range name {
		if !(r == '_' || r == '-' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

// programDirs are where a program is looked for: root's own PATH on Debian
// (/usr/local first, where the owner puts a newer program by hand, such as
// age 1.3 for a post-quantum recipient), never the caller's PATH.
var programDirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// isRoot and trustedUID are what tests replace: this process is root, and
// the one owner besides root a program may have (none: 0).
var (
	isRoot            = func() bool { return os.Geteuid() == 0 }
	trustedUID uint32 = 0
)

// program is the full path of a system program: in programDirs, a regular
// executable file owned by root that only root can change. "" when there is
// none.
func program(name string) string {
	for _, dir := range programDirs {
		path := dir + "/" + name
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&0o111 == 0 || info.Mode()&0o022 != 0 {
			continue
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && (st.Uid == 0 || st.Uid == trustedUID) {
			return path
		}
	}
	return ""
}

// env is the whole environment a program gets: none of the caller's.
func env(extra ...string) []string {
	return append([]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "HOME=/root"}, extra...)
}

// command is a program found by program(), with the fixed environment, in
// /, with no stdin, its output to lmice-root's own.
func (c *call) command(name string, args ...string) (*exec.Cmd, error) {
	path := program(name)
	if path == "" {
		return nil, fmt.Errorf("%s is not installed here", name)
	}
	cmd := exec.CommandContext(c.ctx, path, args...)
	cmd.Env = env()
	cmd.Dir = "/"
	cmd.Stdout, cmd.Stderr = c.stdout, c.stderr
	cmd.WaitDelay = 5 * time.Second
	return cmd, nil
}

// run runs a program to its end, its output passed through.
func (c *call) run(name string, args ...string) error {
	cmd, err := c.command(name, args...)
	if err != nil {
		return err
	}
	return cmd.Run()
}

// output is what a program printed on stdout, its stderr dropped.
func (c *call) output(name string, args ...string) (string, error) {
	cmd, err := c.command(name, args...)
	if err != nil {
		return "", err
	}
	cmd.Stdout, cmd.Stderr = nil, nil
	out, err := cmd.Output()
	return string(out), err
}

// say prints one key=value line, the form the callers' scripts read.
func (c *call) say(key, value string) { fmt.Fprintf(c.stdout, "%s=%s\n", key, value) }
