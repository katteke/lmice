package main

// `lmice rootuse`: which commands sudo ran as root on a machine over the
// last days, counted from sudo's own lines in the journal (ADR 0123's first
// phase: measure before anything changes). Read-only, as the account
// LinuxMice logs in with, no root.
//
// For each command: whether it came from a terminal (a person typing) or
// without one (a service, a timer, an agent, a probe), the program, whether
// it reads or changes, the unit it ran from and the accounts. Only program
// names leave a machine, never a command line: its arguments and working
// folder can hold secrets. To tell a read from a change for the programs
// that do both (iptables -S or -A, systemctl status or restart, docker ps
// or run), the probe compares the arguments with a fixed list of words and
// sends only the words from that list; this file judges them. A wrapper
// (env, nsenter, timeout ...) is judged by the program it ran, when that is
// a program the list knows.
//
// No Attention item: the counts are the measurement each later phase of
// ADR 0123 is decided on, not something a person has to act on today.

import (
	"cmp"
	_ "embed"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/probe"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed rootuse-probe.sh
var rootuseProbe string

const rootuseSchema = "linuxmice.rootuse.v1"

// The kinds of a root command.
const (
	kindRead    = "read"
	kindChange  = "change"
	kindRuns    = "runs"
	kindUnknown = "unknown"
)

// wordRule: the first rule with one of its words among a command's words
// decides its kind.
type wordRule struct {
	kind  string
	words string
}

// programRule says how a program's commands are judged: by its rules in
// order, else otherwise.
type programRule struct {
	programs  string
	rules     []wordRule
	otherwise string
}

// rootPrograms is the list the probe and the judging share. Programs not in
// it are "unknown": the report names them and a person judges.
var rootPrograms = []programRule{
	{programs: "head tail cat tac less more grep egrep fgrep zgrep rg zcat bzcat xzcat ls stat test [ readlink realpath wc du df file id getent groups whoami which sha256sum sha1sum sha512sum md5sum b2sum cksum cmp diff cut sort uniq tr jq od xxd hexdump strings base64 lsof ss netstat dmidecode lshw lsblk blkid lspci lsusb lsmod modinfo dmesg uname true false echo printf sleep date ps pgrep free uptime getcap getfacl lsattr namei sensors apt-cache dpkg-query iptables-save ip6tables-save iptables-legacy-save ip6tables-legacy-save iptables-nft-save ip6tables-nft-save", otherwise: kindRead},
	{programs: "install mv cp rm mkdir rmdir chmod chown chgrp ln touch truncate tee dd rsync mount umount modprobe rmmod insmod kill pkill killall reboot shutdown poweroff halt useradd usermod userdel adduser deluser groupadd groupmod groupdel gpasswd passwd chpasswd chsh chfn setcap setfacl chattr wg-quick update-grub update-initramfs grub-install iptables-restore ip6tables-restore netplan pip pip3 pipx npm sudoedit growpart resize2fs mkswap", otherwise: kindChange},
	{programs: "sh bash dash zsh fish ksh awk gawk mawk perl python python3 ruby node bun deno php su sudo runuser pkexec doas systemd-run script expect make env nsenter timeout nice ionice stdbuf nohup setsid xargs flock chroot unshare setpriv chrt taskset watch time", otherwise: kindRuns},
	{programs: "iptables ip6tables iptables-legacy ip6tables-legacy iptables-nft ip6tables-nft ebtables arptables", rules: []wordRule{
		{kindChange, "-A -I -D -R -F -N -X -P -Z -E --append --insert --delete --replace --flush --new-chain --delete-chain --policy --zero --rename-chain"},
		{kindRead, "-S -L -C --list --list-rules --check"},
	}, otherwise: kindUnknown},
	{programs: "nft", rules: []wordRule{
		{kindRead, "-c --check"},
		{kindChange, "-f --file add insert delete flush create replace reset destroy rename import"},
		{kindRead, "list monitor describe"},
	}, otherwise: kindUnknown},
	{programs: "ufw", rules: []wordRule{{kindRead, "status show version list info --dry-run"}}, otherwise: kindChange},
	{programs: "systemctl", rules: []wordRule{{kindRead, "status show cat list-units list-unit-files list-timers list-sockets list-dependencies list-jobs list-machines list-paths list-automounts is-active is-enabled is-failed is-system-running get-default show-environment"}}, otherwise: kindChange},
	{programs: "journalctl", rules: []wordRule{{kindChange, "--vacuum-size --vacuum-time --vacuum-files --rotate --flush --sync --relinquish-var --setup-keys --update-catalog"}}, otherwise: kindRead},
	{programs: "docker podman", rules: []wordRule{
		{kindRuns, "exec"},
		{kindChange, "run create start stop restart kill rm rmi pull push build prune up down update cp commit tag load import pause unpause rename login logout"},
		{kindRead, "ps images inspect logs version info stats top port events history diff search ls list df config show du"},
	}, otherwise: kindUnknown},
	{programs: "tailscale", rules: []wordRule{
		{kindRead, "status ip version netcheck whois ping metrics licenses list log query"},
		{kindUnknown, "debug"},
	}, otherwise: kindChange},
	{programs: "nginx", rules: []wordRule{{kindChange, "-s"}, {kindRead, "-t -T -v -V"}}, otherwise: kindChange},
	{programs: "apt apt-get aptitude", rules: []wordRule{{kindRead, "-s --simulate --dry-run --just-print --no-act list show search policy depends rdepends changelog showsrc"}}, otherwise: kindChange},
	{programs: "apt-mark", rules: []wordRule{{kindRead, "showmanual showauto showhold"}}, otherwise: kindChange},
	{programs: "dpkg", rules: []wordRule{{kindRead, "-l -L -s -S -p -C -V --list --listfiles --status --search --print-avail --get-selections --verify --audit --print-architecture --compare-versions"}}, otherwise: kindChange},
	// Arch's pacman: its operation letters come joined (-Syu, -Qkk), so the
	// usual joins are words of their own; Omarchy's update is a change.
	{programs: "pacman", rules: []wordRule{
		{kindChange, "-S -Sy -Syu -Syyu -Su -Suu -Sw -Sc -Scc -Sdd -R -Rs -Rns -Rn -Rdd -U -D --sync --remove --upgrade --database --asdeps --asexplicit"},
		{kindRead, "-Q -Qi -Qii -Ql -Qlq -Qo -Qqo -Qe -Qqe -Qm -Qqm -Qk -Qkk -Qq -Qu -Qqu -Qs -Qdt -Qdtq -Ss -Si -Sii -Sl -Sg -T -V -h --query --deptest --version --help"},
	}, otherwise: kindChange},
	{programs: "checkupdates", otherwise: kindRead},
	{programs: "omarchy omarchy-update", otherwise: kindChange},
	{programs: "sysctl", rules: []wordRule{{kindChange, "-w --write -p --load --system ="}}, otherwise: kindRead},
	{programs: "ip", rules: []wordRule{{kindRuns, "exec"}, {kindChange, "add del delete set flush change replace append prepend attach detach"}}, otherwise: kindRead},
	{programs: "wg", rules: []wordRule{{kindChange, "set setconf addconf syncconf"}}, otherwise: kindRead},
	{programs: "sed", rules: []wordRule{{kindChange, "-i --in-place"}}, otherwise: kindRead},
	{programs: "tar", rules: []wordRule{
		{kindChange, "-x --extract --get -r --append -u --update --delete -A --concatenate"},
		{kindRead, "-c --create -t --list -d --diff --compare"},
	}, otherwise: kindUnknown},
	{programs: "find", rules: []wordRule{{kindChange, "-delete -fprint -fprintf -fls"}, {kindRuns, "-exec -execdir -ok -okdir"}}, otherwise: kindRead},
	{programs: "crontab", rules: []wordRule{{kindRead, "-l"}}, otherwise: kindChange},
	{programs: "hostnamectl timedatectl resolvectl loginctl networkctl localectl", rules: []wordRule{{kindRead, "status show list list-sessions list-users list-seats show-session show-user show-seat query statistics timesync-status show-timesync"}}, otherwise: kindChange},
	{programs: "visudo", rules: []wordRule{{kindRead, "-c --check"}}, otherwise: kindChange},
	{programs: "fdisk sfdisk parted", rules: []wordRule{{kindRead, "-l --list"}}, otherwise: kindChange},
	{programs: "smartctl", rules: []wordRule{{kindChange, "-s -t -X --smart --test --abort"}}, otherwise: kindRead},
	{programs: "swapon", rules: []wordRule{{kindRead, "--show --summary"}}, otherwise: kindChange},
	{programs: "update-alternatives", rules: []wordRule{{kindRead, "--display --query --list --get-selections"}}, otherwise: kindChange},
	{programs: "sshd", rules: []wordRule{{kindRead, "-T -t -G"}}, otherwise: kindUnknown},
	{programs: "powerprofilesctl", rules: []wordRule{{kindRead, "get list version"}}, otherwise: kindChange},
	{programs: "snap flatpak", rules: []wordRule{{kindRead, "list info version find connections services changes search remotes history"}}, otherwise: kindChange},
	// lmice-root (ADR 0108 phase 1, kept and not installed since ADR 0123).
	{programs: "lmice-root", rules: []wordRule{
		{kindChange, "apply off restart updates wsl-interop"},
		{kindRead, "check version facts listeners firewall memory-slots sshd-config cpu-watts status"},
	}, otherwise: kindUnknown},
}

// rootWrappers run another program; they are judged by it when the probe
// found one it knows.
const rootWrappers = "env nsenter timeout nice ionice stdbuf nohup setsid xargs flock chroot unshare setpriv chrt taskset watch time"

var rootRules = func() map[string]*programRule {
	m := map[string]*programRule{}
	for i := range rootPrograms {
		for _, p := range strings.Fields(rootPrograms[i].programs) {
			m[p] = &rootPrograms[i]
		}
	}
	// sudo -l and sudo -v, as the probe names sudo's own list and validate.
	m["sudo -l"], m["sudo -v"] = &rootPrograms[0], &rootPrograms[0]
	return m
}()

// rootKind judges one command from its program, the program a wrapper ran
// and the listed words among its arguments.
func rootKind(program, inner string, words []string) string {
	if inner != "" && slices.Contains(strings.Fields(rootWrappers), program) {
		return rootKind(inner, "", words)
	}
	rule := rootRules[program]
	if rule == nil {
		return kindUnknown
	}
	for _, r := range rule.rules {
		for _, w := range strings.Fields(r.words) {
			if slices.Contains(words, w) {
				return r.kind
			}
		}
	}
	return rule.otherwise
}

// rootProbeHeader gives the probe the lists it compares with: program names
// it may name as a wrapper's program, and the words it may send.
func rootProbeHeader(days int) string {
	var programs []string
	words := map[string]bool{}
	for _, r := range rootPrograms {
		programs = append(programs, strings.Fields(r.programs)...)
		for _, w := range r.rules {
			for _, word := range strings.Fields(w.words) {
				words[word] = true
			}
		}
	}
	list := make([]string, 0, len(words))
	for w := range words {
		list = append(list, w)
	}
	sort.Strings(list)
	sort.Strings(programs)
	return fmt.Sprintf("DAYS=%d\nPROGRAMS='%s'\nWRAPPERS='%s'\nWORDS='%s'\n", days, strings.Join(programs, " "), rootWrappers, strings.Join(list, " "))
}

// RootCounts are counts of root commands, for a machine, a program or a unit.
type RootCounts struct {
	Commands   int `json:"commands"`
	Terminal   int `json:"terminal"`
	NoTerminal int `json:"no_terminal"`
	Read       int `json:"read"`
	Change     int `json:"change"`
	Runs       int `json:"runs"`
	Unknown    int `json:"unknown"`
}

func (c *RootCounts) add(kind string, tty bool, n int) {
	c.Commands += n
	if tty {
		c.Terminal += n
	} else {
		c.NoTerminal += n
	}
	switch kind {
	case kindRead:
		c.Read += n
	case kindChange:
		c.Change += n
	case kindRuns:
		c.Runs += n
	default:
		c.Unknown += n
	}
}

// RootProgram is one program's root commands; Inner is the program a
// wrapper ran.
type RootProgram struct {
	Program string `json:"program"`
	Inner   string `json:"inner,omitempty"`
	RootCounts
	Last string `json:"last"`
	last int64
}

// RootUnit is the root commands run from one unit (unit names with their
// numbers as N and their ids as *). LinuxMice marks LinuxMice's own.
type RootUnit struct {
	Unit      string `json:"unit"`
	LinuxMice bool   `json:"linuxmice"`
	RootCounts
}

// RootRefused is the commands sudo refused, per program, unit, account and
// reason.
type RootRefused struct {
	Program  string `json:"program"`
	Unit     string `json:"unit"`
	By       string `json:"by"`
	Reason   string `json:"reason"`
	Terminal bool   `json:"terminal"`
	Count    int    `json:"count"`
	Last     string `json:"last"`
}

// NameCount is a name and how often.
type NameCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// RootUseDevice is one machine's answer.
type RootUseDevice struct {
	Device string `json:"device"`
	// Status: ok, unread (the journal is not readable here), unsupported,
	// unreachable, refused, error.
	Status  string `json:"status"`
	Detail  string `json:"detail,omitempty"`
	Fix     string `json:"fix,omitempty"`
	User    string `json:"user,omitempty"`
	Journal string `json:"journal,omitempty"`
	RootCounts
	PerDay   float64       `json:"per_day"`
	Programs []RootProgram `json:"programs"`
	Units    []RootUnit    `json:"units"`
	By       []NameCount   `json:"by"`
	As       []NameCount   `json:"as"`
	Refused  []RootRefused `json:"refused"`
	Unread   int           `json:"unread,omitempty"`
}

// RootUseReport is the answer of `lmice rootuse`.
type RootUseReport struct {
	SchemaVersion string          `json:"schema_version"`
	Days          int             `json:"days"`
	Devices       []RootUseDevice `json:"devices"`
}

const rootuseOptions = "Options: -d/--device D (repeatable; this device without it), --fleet (every device and server), --days N (the last N days, 1 to 90; 7), -o json\n"

// cmdRootuse is `lmice rootuse` in the command table (main.go): its help and how it runs.
var cmdRootuse = Command{
	Name:    "rootuse",
	About:   "Which commands sudo ran as root on each Linux device and server over the last days, read-only from sudo's own lines in the journal: from a terminal or without one, per program, whether each reads or changes, the unit it ran from and the accounts; only program names leave a machine, never a command line (the measurement for moving root use off sudo)",
	Example: "lmice rootuse -d D; lmice rootuse --fleet --days 14; lmice rootuse -d D -o json",
	Data:    dataMachine,
	words:   true,
	options: rootuseOptions,
	run:     runRootUse,
}

func runRootUse(opts cli.Options, out io.Writer) error {
	days, err := rootuseDays(opts.Rest)
	if err != nil {
		return err
	}
	this, targets, err := reportTargets(opts, true)
	if err != nil {
		return err
	}
	report := RootUseReport{SchemaVersion: rootuseSchema, Days: days}
	report.Devices = eachMachine(targets, func(m Machine) RootUseDevice { return readRootUse(m, this, days) })
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err = io.WriteString(out, textRootUse(report))
	return err
}

func rootuseDays(rest []string) (int, error) {
	days := 7
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		switch {
		case arg == "--days" && i+1 < len(rest):
			i++
			arg = "--days=" + rest[i]
			fallthrough
		case strings.HasPrefix(arg, "--days="):
			n, err := strconv.Atoi(strings.TrimPrefix(arg, "--days="))
			if err != nil || n < 1 || n > 90 {
				return 0, cli.UsageError("--days is a whole number from 1 to 90")
			}
			days = n
		default:
			return 0, cli.UsageError(fmt.Sprintf("lmice rootuse: unexpected %q (usage: lmice rootuse [-d D]... [--fleet] [--days N] [-o json])", arg))
		}
	}
	return days, nil
}

func readRootUse(m Machine, this string, days int) RootUseDevice {
	empty := RootUseDevice{Device: m.ID, Programs: []RootProgram{}, Units: []RootUnit{}, By: []NameCount{}, As: []NameCount{}, Refused: []RootRefused{}}
	switch {
	case m.Refused != "":
		empty.Status, empty.Detail = "refused", m.Refused
		return empty
	case m.Windows:
		empty.Status, empty.Detail = "unsupported", "a Windows PC has no sudo; its administrator steps are in Windows' own event log, not read yet"
		return empty
	}
	raw, err := runProbe(m, this, rootProbeHeader(days)+rootuseProbe, 120*time.Second)
	if err != nil && raw == "" {
		empty.Status, empty.Detail = "unreachable", err.Error()
		return empty
	}
	return parseRootUse(m.ID, raw, days)
}

// parseRootUse turns the probe's lines into one machine's counts.
func parseRootUse(device, raw string, days int) RootUseDevice {
	d := RootUseDevice{Device: device, Status: "ok", Programs: []RootProgram{}, Units: []RootUnit{}, By: []NameCount{}, As: []NameCount{}, Refused: []RootRefused{}}
	programs := map[string]*RootProgram{}
	units := map[string]*RootUnit{}
	by, as := map[string]int{}, map[string]int{}
	done := false
	for _, kv := range probe.TrimmedLines(raw) {
		name, value := kv.Key, kv.Value
		f := kv.Fields
		switch name {
		case "unsupported":
			d.Status, d.Detail = "unsupported", value
			return d
		case "user":
			d.User = value
		case "journal":
			d.Journal = value
		case "unread":
			d.Unread, _ = strconv.Atoi(value)
		case "ran":
			if len(f) != 9 {
				continue
			}
			n, err := strconv.Atoi(f[7])
			if err != nil || n < 1 {
				continue
			}
			last, _ := strconv.ParseInt(f[8], 10, 64)
			tty := f[3] == "1"
			kind := rootKind(f[0], f[1], strings.Fields(f[2]))
			d.add(kind, tty, n)
			key := f[0] + "|" + f[1]
			p := programs[key]
			if p == nil {
				p = &RootProgram{Program: f[0], Inner: f[1]}
				programs[key] = p
			}
			p.add(kind, tty, n)
			p.last = max(p.last, last)
			u := units[f[4]]
			if u == nil {
				u = &RootUnit{Unit: f[4], LinuxMice: linuxmiceUnit(f[4])}
				units[f[4]] = u
			}
			u.add(kind, tty, n)
			by[f[5]] += n
			as[f[6]] += n
		case "refused":
			if len(f) != 7 {
				continue
			}
			n, err := strconv.Atoi(f[5])
			if err != nil || n < 1 {
				continue
			}
			last, _ := strconv.ParseInt(f[6], 10, 64)
			d.Refused = append(d.Refused, RootRefused{Program: f[0], Terminal: f[1] == "1", Unit: f[2], By: f[3], Reason: f[4], Count: n, Last: stamp(last)})
		case "done":
			done = value == "ok"
		}
	}
	if !done {
		d.Status, d.Detail = "error", "the probe did not answer to the end, so these counts may be short"
	}
	switch d.Journal {
	case "no-access":
		d.Status = "unread"
		d.Detail = cmp.Or(d.User, "this account") + " cannot read the system journal, so no sudo line is seen"
		d.Fix = fmt.Sprintf("lmice fleet exec %s -- sudo usermod -aG systemd-journal %s (from its next login; a person's step)", device, cmp.Or(d.User, "USER"))
	case "none":
		d.Status, d.Detail = "unread", "journald does not run here, so sudo's lines are not kept where this reads"
	}
	if days > 0 {
		d.PerDay = float64(int(float64(d.Commands)/float64(days)*10+0.5)) / 10
	}
	for _, p := range programs {
		p.Last = stamp(p.last)
		d.Programs = append(d.Programs, *p)
	}
	sort.Slice(d.Programs, func(i, j int) bool {
		a, b := d.Programs[i], d.Programs[j]
		if a.Commands != b.Commands {
			return a.Commands > b.Commands
		}
		return a.Program+a.Inner < b.Program+b.Inner
	})
	for _, u := range units {
		d.Units = append(d.Units, *u)
	}
	sort.Slice(d.Units, func(i, j int) bool {
		if d.Units[i].Commands != d.Units[j].Commands {
			return d.Units[i].Commands > d.Units[j].Commands
		}
		return d.Units[i].Unit < d.Units[j].Unit
	})
	sort.Slice(d.Refused, func(i, j int) bool { return d.Refused[i].Count > d.Refused[j].Count })
	d.By, d.As = nameCounts(by), nameCounts(as)
	return d
}

// linuxmiceUnit: a unit LinuxMice installs (lmice-*, micedale).
func linuxmiceUnit(unit string) bool {
	return strings.HasPrefix(unit, "lmice-") || strings.HasPrefix(unit, "lmice.") || strings.HasPrefix(unit, "linuxmice") || strings.HasPrefix(unit, "micedale")
}

func nameCounts(m map[string]int) []NameCount {
	list := make([]NameCount, 0, len(m))
	for name, n := range m {
		list = append(list, NameCount{name, n})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Count != list[j].Count {
			return list[i].Count > list[j].Count
		}
		return list[i].Name < list[j].Name
	})
	return list
}

func (p RootProgram) name() string {
	if p.Inner != "" {
		return p.Program + " > " + p.Inner
	}
	return p.Program
}

func textRootUse(r RootUseReport) string {
	var b strings.Builder
	for i, d := range r.Devices {
		if i > 0 {
			b.WriteString("\n")
		}
		if d.Status != "ok" {
			fmt.Fprintf(&b, "%s: %s: %s\n", d.Device, d.Status, d.Detail)
			if d.Fix != "" {
				fmt.Fprintf(&b, "  fix: %s\n", d.Fix)
			}
			continue
		}
		fmt.Fprintf(&b, "%s: %d root commands through sudo in %d days (%.1f a day): %d from a terminal, %d without one\n", d.Device, d.Commands, r.Days, d.PerDay, d.Terminal, d.NoTerminal)
		if d.Commands == 0 {
			continue
		}
		fmt.Fprintf(&b, "  reads %d, changes %d, runs another program or a script %d, not judged %d\n", d.Read, d.Change, d.Runs, d.Unknown)
		fmt.Fprintf(&b, "  %-28s %8s %8s %7s %7s %6s %7s  %s\n", "program", "commands", "no tty", "read", "change", "runs", "unknown", "last")
		for _, p := range d.Programs {
			fmt.Fprintf(&b, "  %-28s %8d %8d %7d %7d %6d %7d  %s\n", p.name(), p.Commands, p.NoTerminal, p.Read, p.Change, p.Runs, p.Unknown, p.Last)
		}
		fmt.Fprintf(&b, "  %-44s %8s %8s %7s %7s %6s %7s\n", "ran from (lmice's own units marked *)", "commands", "no tty", "read", "change", "runs", "unknown")
		for _, u := range d.Units {
			name := u.Unit
			if u.LinuxMice {
				name += " *"
			}
			fmt.Fprintf(&b, "  %-44s %8d %8d %7d %7d %6d %7d\n", name, u.Commands, u.NoTerminal, u.Read, u.Change, u.Runs, u.Unknown)
		}
		fmt.Fprintf(&b, "  by: %s; as: %s\n", joinCounts(d.By), joinCounts(d.As))
		for _, x := range d.Refused {
			tty := "without a terminal"
			if x.Terminal {
				tty = "from a terminal"
			}
			fmt.Fprintf(&b, "  refused %d: %s by %s %s from %s (%s), last %s\n", x.Count, x.Program, x.By, tty, x.Unit, x.Reason, x.Last)
		}
		if d.Unread > 0 {
			fmt.Fprintf(&b, "  %d sudo line(s) not in plain text, not counted\n", d.Unread)
		}
	}
	b.WriteString("Only program names leave a machine, never a command line. A unit marked * is lmice's own; on a machine lmice reaches over SSH its probes run in a login session (session-N.scope).\n")
	return b.String()
}

func joinCounts(list []NameCount) string {
	parts := make([]string, 0, len(list))
	for _, c := range list {
		parts = append(parts, fmt.Sprintf("%s %d", c.Name, c.Count))
	}
	return cmp.Or(strings.Join(parts, ", "), "none")
}
