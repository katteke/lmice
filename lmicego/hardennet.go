// lmice harden on Linux: four network hardenings for a Linux device or
// server (ADR 0101). `lmice harden` only reads; `apply` and `off` change.
//
//   - IPv4 options dropped for TCP. An nft table lmice_harden drops incoming
//     TCP packets whose IPv4 header carries options, in prerouting at
//     priority -300 (before connection tracking, so traffic routed to
//     containers is covered too). Ordinary TCP never carries IPv4 options;
//     attacks on the kernel's handshake code do (CVE-2026-98432). A oneshot
//     unit, lmice-harden.service, loads it at every boot.
//   - IPv6 fragments dropped. A second table, ip6 lmice_harden6, drops every
//     incoming packet with an IPv6 Fragment header, on every interface but
//     loopback, in prerouting at priority -450: before nf_defrag_ipv6 (-400)
//     reassembles it for connection tracking, where CVE-2026-139281 lets a
//     sender make conntrack record one transport tuple while another is
//     delivered. The same file and unit load it.
//   - Multipath TCP off (net.mptcp.enabled = 0 in
//     /etc/sysctl.d/90-lmice-harden.conf) unless --keep-mptcp: Go programs
//     open MPTCP listeners by default since Go 1.24, which made that CVE
//     reachable. Listeners opened before keep MPTCP until their service
//     restarts; the report names them.
//   - SCTP never loads (install sctp /bin/false in
//     /etc/modprobe.d/lmice-harden.conf) unless --keep-sctp: any program, one
//     in a container too, loads the module by opening an SCTP socket, and a
//     flaw in it took nginx2root from the nginx worker to root (ADR 0101's
//     addendum). A module loaded before stays until it is unloaded; apply
//     unloads it when nothing uses it.
//
// The root half is lmice-root's `harden status|apply|off` where it is
// installed (ADR 0108), else the same through sudo -n; the files are
// lmiceroot's (hardenfiles.go) either way. Nothing else on the host is
// touched, and off takes them back (its files are kept as .bak-DATE).
// lmice.exe reads a Windows PC's security settings instead
// (hardenwindows.go).
package main

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/lmiceroot"
)

const hardenSchema = "linuxmice.harden.v1"

// hardenTimeout is how long one device's read or change may take.
const hardenTimeout = 60 * time.Second

// HardenListener is a multipath TCP listener still open ("container NAME"
// for one in a container's own network namespace).
type HardenListener struct {
	Address string `json:"address"`
	Process string `json:"process"`
}

// DeviceHarden is one device's network hardening.
type DeviceHarden struct {
	Device string `json:"device"`
	// Status: ok, offline, not Linux, no sudo.
	Status string `json:"status"`
	Kernel string `json:"kernel"`
	// IPv4OptionsDropped: on, off, no-nft, unknown.
	IPv4OptionsDropped string `json:"ipv4_options_dropped"`
	// Dropped are the packets the rule dropped since it was loaded.
	Dropped uint64 `json:"dropped"`
	// IPv6FragmentsDropped: incoming IPv6 fragments dropped before
	// connection tracking (CVE-2026-139281): on, off, no-nft, unknown.
	IPv6FragmentsDropped string `json:"ipv6_fragments_dropped"`
	FragmentsDropped     uint64 `json:"fragments_dropped"`
	// AtBoot: the boot unit loads it again after a restart.
	AtBoot bool `json:"at_boot"`
	// MPTCP: on, off or absent (a kernel without multipath TCP).
	MPTCP          string           `json:"mptcp"`
	MPTCPListeners []HardenListener `json:"mptcp_listeners"`
	// ContainersWithMPTCP are running containers whose network namespace
	// still has multipath TCP on.
	ContainersWithMPTCP []string `json:"containers_with_mptcp"`
	// SCTP: blocked, loadable (any program may load it), loaded, builtin
	// (cannot be blocked) or absent.
	SCTP string `json:"sctp"`
	// Hardened: all in place (SCTP built into the kernel is named, not
	// counted: nothing here can block it).
	Hardened bool   `json:"hardened"`
	Detail   string `json:"detail"`
}

// HardenReport is lmice harden's answer on Linux.
type HardenReport struct {
	SchemaVersion string         `json:"schema_version"`
	Devices       []DeviceHarden `json:"devices"`
}

// hardenThroughRoot is a script that runs `lmice-root ARGS` where it is
// installed and this account may run it, else fallback, the shell that
// does the same through sudo -n.
func hardenThroughRoot(args, fallback string) string {
	return lmiceroot.CallerScript + "if [ \"$lmr\" = helper ]; then $lmr_run " + args + "; exit $?; fi\n" + fallback
}

// hardenProbe is the read for a report: lmice-probe.service's snapshot
// where it is fresh, nothing asked of sudo first.
func hardenProbe() string {
	return lmiceroot.SnapshotReadOnly + lmiceroot.CallerScript + lmiceroot.HardenProbe
}

// hardenProbeLive is the read after a change: live, through sudo -n (the
// snapshots are as old as the change).
func hardenProbeLive() string {
	return lmiceroot.CallerScript + lmiceroot.HardenProbe
}

// hardenContainersOff turns multipath TCP off in the running containers
// too, for sockets they open from now on (a container made later starts
// with it on again; the IPv4 options rule covers it either way).
const hardenContainersOff = `if command -v docker >/dev/null 2>&1 && command -v nsenter >/dev/null 2>&1; then
  for c in $(sudo -n docker ps -q 2>/dev/null); do
    pid=$(sudo -n docker inspect -f '{{.State.Pid}}' "$c" 2>/dev/null)
    [ -n "$pid" ] && [ "$pid" != 0 ] && sudo -n nsenter -t "$pid" -n sysctl -q -w net.mptcp.enabled=0 2>/dev/null || true
  done
fi
`

// printfText is text for a printf '...' format: each line end as \n.
func printfText(text string) string { return strings.ReplaceAll(text, "\n", `\n`) }

// hardenApplyScript is apply through sudo -n: the rules (and multipath TCP
// off, SCTP blocked) now, and at every boot unless untilReboot, in which
// case nothing is written outside /run.
func hardenApplyScript(keepMPTCP, keepSCTP, untilReboot bool) string {
	mptcpNow := "[ -e /proc/sys/net/mptcp/enabled ] && sudo -n sysctl -q -w net.mptcp.enabled=0\n"
	var mptcp string
	switch {
	case keepMPTCP:
		mptcp = "echo 'mptcp=kept (--keep-mptcp)'\n"
	case untilReboot:
		mptcp = mptcpNow + hardenContainersOff
	default:
		mptcp = "if [ -e /proc/sys/net/mptcp/enabled ]; then\n  printf '" + printfText(lmiceroot.HardenSysctlText) + "' | sudo -n tee /etc/sysctl.d/90-lmice-harden.conf >/dev/null\nfi\n" + mptcpNow + hardenContainersOff
	}
	sctp := "echo 'sctp=kept (--keep-sctp)'\n"
	if !keepSCTP {
		// kmod reads /run/modprobe.d too, so until-reboot needs nothing in /etc.
		dir := "/etc/modprobe.d"
		if untilReboot {
			dir = "/run/modprobe.d"
		}
		sctp = "sudo -n mkdir -p " + dir + "\nprintf '" + printfText(lmiceroot.HardenModprobeText) + "' | sudo -n tee " + dir + "/lmice-harden.conf >/dev/null\n[ -d /sys/module/sctp ] && sudo -n modprobe -r sctp 2>/dev/null || true\n"
	}
	file, persist := "/run/lmice-harden.nft", ""
	if !untilReboot {
		file = "/etc/linuxmice/harden.nft"
		unit := lmiceroot.HardenUnitText("%s")
		persist = "u=/etc/systemd/system/lmice-harden.service\nprintf '" + printfText(unit) + "'" + strings.Repeat(` "$nft"`, strings.Count(unit, "%s")) + " > \"$tmp\"\naside \"$u\" \"$tmp\"\nsudo -n tee \"$u\" < \"$tmp\" >/dev/null\nsudo -n systemctl daemon-reload\nsudo -n systemctl enable lmice-harden.service >/dev/null 2>&1\n"
	}
	return `set -eu
export LC_ALL=C PATH="$PATH:/usr/sbin:/sbin"
[ "$(uname -s)" = Linux ] || { echo "error=lmice harden is for Linux"; exit 3; }
sudo -n true 2>/dev/null || { echo "error=needs passwordless sudo on $(hostname)"; exit 3; }
nft=$(command -v nft) || { echo "error=nft is missing on $(hostname): sudo apt install nftables (Arch: sudo pacman -S nftables), then run this again"; exit 3; }
d=$(date +%Y%m%d)
tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
# aside FILE NEW: FILE kept as FILE.bak-DATE (-2, -3, ... when that is
# taken) before NEW replaces it with different text.
aside() {
  sudo -n test -f "$1" || return 0
  ! sudo -n cmp -s "$1" "$2" || return 0
  b="$1.bak-$d"; n=2
  while sudo -n test -e "$b"; do b="$1.bak-$d-$n"; n=$((n + 1)); done
  sudo -n cp -p "$1" "$b"
}
sudo -n mkdir -p "$(dirname ` + file + `)"
sudo -n tee ` + file + `.new >/dev/null <<'NFT'
` + lmiceroot.HardenRules + `NFT
sudo -n "$nft" -c -f ` + file + `.new
aside ` + file + ` ` + file + `.new
sudo -n mv -f ` + file + `.new ` + file + `
` + persist + `sudo -n "$nft" -f ` + file + `
` + mptcp + sctp + `echo "applied=yes"
`
}

// hardenOffScript is off through sudo -n.
const hardenOffScript = `set -eu
export LC_ALL=C PATH="$PATH:/usr/sbin:/sbin"
sudo -n true 2>/dev/null || { echo "error=needs passwordless sudo on $(hostname)"; exit 3; }
d=$(date +%Y%m%d)
sudo -n systemctl disable --now lmice-harden.service >/dev/null 2>&1 || true
sudo -n nft delete table ip lmice_harden 2>/dev/null || true
sudo -n nft delete table ip6 lmice_harden6 2>/dev/null || true
for f in /etc/systemd/system/lmice-harden.service /etc/linuxmice/harden.nft /etc/sysctl.d/90-lmice-harden.conf /etc/modprobe.d/lmice-harden.conf /run/modprobe.d/lmice-harden.conf; do
  [ -e "$f" ] || continue
  # A copy apply kept the same day is never overwritten.
  b="$f.bak-$d"; n=2
  while sudo -n test -e "$b"; do b="$f.bak-$d-$n"; n=$((n + 1)); done
  sudo -n mv "$f" "$b"
done
sudo -n systemctl daemon-reload
[ -e /proc/sys/net/mptcp/enabled ] && sudo -n sysctl -q -w net.mptcp.enabled=1
echo "off=yes"
`

// parseHarden reads the probe's answer.
func parseHarden(device, text string) DeviceHarden {
	lines := strings.Split(text, "\n")
	field := func(key string) string {
		for _, line := range lines {
			if v, ok := strings.CutPrefix(line, key+"="); ok {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	r := DeviceHarden{Device: device, Kernel: field("kernel"), MPTCPListeners: []HardenListener{}, ContainersWithMPTCP: []string{}}
	if field("os") != "Linux" {
		r.Status, r.Detail = "not Linux", "lmice harden is for Linux devices and servers"
		return r
	}
	r.IPv4OptionsDropped = field("options")
	r.Dropped, _ = strconv.ParseUint(field("dropped"), 10, 64)
	// Without nft, or unread, the fragments rule is what the options rule is.
	switch fragments := field("fragments"); {
	case r.IPv4OptionsDropped == "no-nft":
		r.IPv6FragmentsDropped = "no-nft"
	case fragments == "on" || fragments == "off":
		r.IPv6FragmentsDropped = fragments
	default:
		r.IPv6FragmentsDropped = "unknown"
	}
	r.FragmentsDropped, _ = strconv.ParseUint(field("fragments_dropped"), 10, 64)
	r.AtBoot = field("boot") == "enabled"
	switch field("mptcp") {
	case "0":
		r.MPTCP = "off"
	case "1":
		r.MPTCP = "on"
	default:
		r.MPTCP = "absent"
	}
	for _, line := range lines {
		if v, ok := strings.CutPrefix(line, "listener="); ok {
			if address, process, ok := strings.Cut(v, "|"); ok {
				r.MPTCPListeners = append(r.MPTCPListeners, HardenListener{address, process})
			}
		}
		if v, ok := strings.CutPrefix(line, "container="); ok {
			if name, state, ok := strings.Cut(v, "|"); ok && state == "1" {
				r.ContainersWithMPTCP = append(r.ContainersWithMPTCP, name)
			}
		}
	}
	r.SCTP = cmp.Or(field("sctp"), "unknown")
	r.Hardened = r.IPv4OptionsDropped == "on" && r.IPv6FragmentsDropped == "on" && r.MPTCP != "on" && r.SCTP != "loadable" && r.SCTP != "loaded"
	r.Status = "no sudo"
	if field("sudo") == "yes" {
		r.Status = "ok"
	}
	var parts []string
	switch r.IPv4OptionsDropped {
	case "on":
		boot := ""
		if !r.AtBoot {
			boot = "; not loaded at boot"
		}
		parts = append(parts, fmt.Sprintf("TCP with IPv4 options dropped (%d so far%s)", r.Dropped, boot))
	case "off":
		parts = append(parts, "TCP with IPv4 options NOT dropped")
	case "no-nft":
		parts = append(parts, "nft missing: sudo apt install nftables (Arch: sudo pacman -S nftables)")
	default:
		parts = append(parts, "IPv4 options rule unknown (needs passwordless sudo to read)")
	}
	switch r.IPv6FragmentsDropped {
	case "on":
		parts = append(parts, fmt.Sprintf("IPv6 fragments dropped (%d so far)", r.FragmentsDropped))
	case "off":
		parts = append(parts, "IPv6 fragments NOT dropped (CVE-2026-139281)")
		// no-nft and unknown are said by the options rule's part.
	}
	parts = append(parts, map[string]string{"on": "multipath TCP on", "off": "multipath TCP off", "absent": "no multipath TCP in this kernel"}[r.MPTCP])
	sctp, ok := map[string]string{
		"blocked":  "SCTP blocked",
		"loadable": "SCTP NOT blocked (any program can load it)",
		"loaded":   "SCTP loaded (blocking keeps it from loading again; unloaded when nothing uses it)",
		"builtin":  "SCTP built into this kernel (cannot be blocked; a fixed kernel can)",
		"absent":   "no SCTP in this kernel",
	}[r.SCTP]
	if !ok {
		sctp = "SCTP unknown"
	}
	parts = append(parts, sctp)
	if len(r.MPTCPListeners) > 0 {
		var names []string
		for _, l := range r.MPTCPListeners {
			names = append(names, l.Process)
		}
		sort.Strings(names)
		names = slices.Compact(names)
		keep := ""
		if r.MPTCP == "off" {
			keep = ": they keep it until their service restarts"
		}
		parts = append(parts, fmt.Sprintf("%d multipath listener(s) (%s)%s", len(r.MPTCPListeners), strings.Join(names, ", "), keep))
	}
	if len(r.ContainersWithMPTCP) > 0 {
		covers := ""
		if r.IPv4OptionsDropped == "on" {
			covers = ": the IPv4 options rule covers them"
		}
		parts = append(parts, fmt.Sprintf("multipath TCP on inside %d container(s) (%s)%s", len(r.ContainersWithMPTCP), strings.Join(r.ContainersWithMPTCP, ", "), covers))
	}
	r.Detail = strings.Join(parts, "; ")
	return r
}

// hardenOn runs a script on a server from attention.toml (over its SSH
// alias, which fails on a script that fails) or on a fleet device (here,
// or over the fleet's SSH): what it printed, or why it was not reached.
func hardenOn(fleet *toolsFleet, device, script string) (string, error) {
	if device != fleet.this && fleet.load() == nil {
		for _, m := range fleet.machines {
			if m.ID == device && m.Kind == "server" {
				text, status, why := serverAnswer(m, runOn(m, fleet.this, []string{"sh", "-s"}, shellBlock(script), hardenTimeout))
				if status != "" {
					return "", fmt.Errorf("%s", why)
				}
				return text, nil
			}
		}
		if !changesKnown(fleet.machines, device) {
			return "", fmt.Errorf("%s: unknown fleet device: %s", device, device)
		}
	}
	_, text, miss := fleet.run(device, script, hardenTimeout)
	if miss != nil {
		return "", fmt.Errorf("%s: %s", device, miss.detail)
	}
	return text, nil
}

// deviceHarden reads one device (live after a change).
func deviceHarden(fleet *toolsFleet, device string, live bool) DeviceHarden {
	script := hardenProbe()
	if live {
		script = hardenProbeLive()
	}
	text, err := hardenOn(fleet, device, script)
	if err != nil {
		return DeviceHarden{Device: device, Status: "offline", Detail: err.Error(), MPTCPListeners: []HardenListener{}, ContainersWithMPTCP: []string{}}
	}
	return parseHarden(device, text)
}

// hardenDevices are the devices a read names: every Linux device and
// server with --fleet, else the ones named, else this one.
func hardenDevices(fleet *toolsFleet, opts cli.Options) ([]string, error) {
	if !opts.Fleet {
		if len(opts.Devices) == 0 {
			return []string{fleet.this}, nil
		}
		return opts.Devices, nil
	}
	if err := fleet.load(); err != nil {
		return nil, err
	}
	var devices, servers []string
	for _, m := range fleet.machines {
		switch {
		case m.Kind == "server":
			servers = append(servers, m.ID)
		case !m.Windows:
			devices = append(devices, m.ID)
		}
	}
	return append(devices, servers...), nil
}

// hardenFleet is lmice harden on Linux: a read, or apply or off on one
// device.
func hardenFleet(opts cli.Options, out io.Writer) (err error) {
	usage := "(usage: lmice harden [-d DEVICE]... [--fleet] | lmice harden apply [-d DEVICE] [--keep-mptcp] [--keep-sctp] [--until-reboot] | lmice harden off [-d DEVICE])"
	fleet := newToolsFleet(opts.Config)
	if len(opts.Rest) == 0 {
		names, err := hardenDevices(fleet, opts)
		if err != nil {
			return err
		}
		report := HardenReport{SchemaVersion: hardenSchema, Devices: make([]DeviceHarden, len(names))}
		var wg sync.WaitGroup
		for i, name := range names {
			wg.Add(1)
			go func() {
				defer wg.Done()
				report.Devices[i] = deviceHarden(fleet, name, false)
			}()
		}
		wg.Wait()
		if opts.JSON {
			return cli.WriteJSON(out, report)
		}
		_, err = fmt.Fprintln(out, hardenText(report))
		return err
	}
	verb, flags := opts.Rest[0], opts.Rest[1:]
	if verb != "apply" && verb != "off" {
		return cli.UsageError(fmt.Sprintf("lmice harden: unexpected %q %s", verb, usage))
	}
	if opts.Fleet {
		return cli.UsageError(fmt.Sprintf("lmice harden %s changes one device (-d DEVICE), not --fleet %s", verb, usage))
	}
	keep := map[string]bool{}
	for _, flag := range flags {
		if verb == "off" || !slices.Contains([]string{"--keep-mptcp", "--keep-sctp", "--until-reboot"}, flag) {
			return cli.UsageError(fmt.Sprintf("lmice harden %s: unexpected %q %s", verb, flag, usage))
		}
		keep[flag] = true
	}
	device := fleet.this
	if len(opts.Devices) > 0 {
		device = opts.Devices[len(opts.Devices)-1]
	}
	question := fmt.Sprintf("Take the network hardening back on %s?", device)
	script := hardenThroughRoot("harden off", hardenOffScript)
	done := "off=yes"
	if verb == "apply" {
		what := ""
		if !keep["--keep-mptcp"] {
			what += ", turn multipath TCP off"
		}
		if !keep["--keep-sctp"] {
			what += ", keep SCTP from loading"
		}
		question = fmt.Sprintf("Drop TCP packets with IPv4 options and incoming IPv6 fragments (all but loopback's, before connection tracking)%s on %s?", what, device)
		args := "harden apply"
		for _, flag := range []string{"--keep-mptcp", "--keep-sctp", "--until-reboot"} {
			if keep[flag] {
				args += " " + flag
			}
		}
		script = hardenThroughRoot(args, hardenApplyScript(keep["--keep-mptcp"], keep["--keep-sctp"], keep["--until-reboot"]))
		done = "applied=yes"
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("harden."+verb, question, err) }()
	text, err := hardenOn(fleet, device, script)
	if err != nil {
		return err
	}
	// Its lines as Rust's lines() read them: no empty one after the last.
	var lines []string
	if text != "" {
		lines = strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	}
	for _, line := range lines {
		if why, ok := strings.CutPrefix(line, "error="); ok {
			return fmt.Errorf("%s: %s", device, why)
		}
	}
	if !slices.Contains(lines, done) {
		last := "no answer"
		if len(lines) > 0 {
			last = strings.TrimSpace(lines[len(lines)-1])
		}
		return fmt.Errorf("%s: %s", device, last)
	}
	report := deviceHarden(fleet, device, true)
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err = fmt.Fprintln(out, hardenDeviceText(report))
	return err
}

// hardenDeviceText is one device's line.
func hardenDeviceText(r DeviceHarden) string {
	mark := r.Status
	switch {
	case r.Status == "ok" && r.Hardened:
		mark = "hardened"
	case r.Status == "ok" && r.IPv4OptionsDropped == "on":
		mark = "partly"
	case r.Status == "ok" || r.Status == "no sudo":
		mark = "OPEN"
	}
	return fmt.Sprintf("%-14s %-9s %s", r.Device, mark, r.Detail)
}

// hardenText is a read as text: a line each, and how to apply where one is
// open.
func hardenText(r HardenReport) string {
	var lines []string
	open := false
	for _, d := range r.Devices {
		lines = append(lines, hardenDeviceText(d))
		open = open || d.Status == "ok" && !d.Hardened
	}
	if open {
		lines = append(lines, "apply with: lmice harden apply --device D (asks first; --keep-mptcp keeps multipath TCP, --keep-sctp SCTP)")
	}
	return strings.Join(lines, "\n")
}

var cmdHarden = Command{
	Name:    "harden",
	About:   "The network hardening of Linux devices and servers (ADR 0101), read for this device, the ones named or the whole fleet with the servers in attention.toml: incoming TCP packets with IPv4 options dropped and incoming IPv6 fragments dropped before connection tracking (nft tables, loaded again at every boot; CVE-2026-98432, CVE-2026-139281), multipath TCP off and its listeners still open, SCTP kept from loading; apply puts them in place (asks first; passwordless sudo or lmice-root; --keep-mptcp, --keep-sctp, --until-reboot writes nothing that lasts), off takes them back (files kept as .bak-DATE). On lmice.exe: Windows' security settings an attacker counts on, on this PC (SMB 1.0, LLMNR and NetBIOS, Remote Desktop, UAC, Secure Boot, memory integrity and Credential Guard, LSA protection, WDigest, Smart App Control, Defender's tamper protection, the Guest account, PowerShell 2.0, Windows Script Host, the firewall), each with why it matters and what changes it; read only",
	Example: "lmice harden --fleet; lmice harden apply; lmice harden apply -d vps1; lmice harden off -d server1; lmice harden -o json; lmice harden fix public-inbound -n; lmice harden fix public-inbound -y; lmice harden undo public-inbound -y",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Options: -d DEVICE (a fleet device or a server from attention.toml; repeatable for reading), --fleet (every Linux device and server), apply [--keep-mptcp] [--keep-sctp] [--until-reboot], off, -n, -y, -o json; on lmice.exe this PC alone (exit 4 when a setting is weak): fix public-inbound takes the Public profile off each local inbound allow rule that lets a program in on Public networks (Private instead; Domain and Private for Any), with an administrator's prompt, and undo public-inbound puts each rule's profiles back as recorded (-n shows the plan of either; without a terminal and without -y it stops, exit 3)\n",
	run:     runHarden,
	Systems: []string{"windows"},
}

// runHarden is lmice harden: lmice.exe's own PC (hardenwindows.go), the
// network hardening of Linux devices and servers here.
func runHarden(opts cli.Options, out io.Writer) error {
	if platform.GoOnly() {
		return runHardenWindows(opts, out)
	}
	return hardenFleet(opts, out)
}
