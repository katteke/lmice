//go:build linux

package main

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// healthFacts reads this Linux machine as health-probe.sh does and returns
// the same facts in the same order: files under /proc and /sys are read
// here; df, ps, systemctl, apt, tailscale and powerprofilesctl answer for
// themselves. WSL is the shell probe's still (boot loggers through reg.exe).
func healthFacts(limit time.Duration) ([]string, error) {
	release, _ := readText("/proc/sys/kernel/osrelease")
	if strings.Contains(release, "Microsoft") || strings.Contains(release, "microsoft") {
		return nil, noGoProbe{"health", "WSL"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	env := probeEnv()
	fact := func(key string, fields ...string) string { return key + "=" + strings.Join(fields, "|") }

	var uts syscall.Utsname
	_ = syscall.Uname(&uts)
	early := []string{
		fact("kernel", utsText(uts.Release[:])),
		fact("arch", utsText(uts.Machine[:])),
		fact("cores", strconv.Itoa(onlineCPUs())),
	}
	loadavg, _ := readText("/proc/loadavg")
	load := append(strings.Fields(loadavg), "", "", "")
	early = append(early, fact("load", load[0], load[1], load[2]))
	uptime, _ := readText("/proc/uptime")
	up := append(strings.Fields(uptime), "")[0]
	if i := strings.LastIndex(up, "."); i >= 0 {
		up = up[:i]
	}
	early = append(early, fact("uptime_seconds", up))

	// The CPU busy over half a second, with nothing of the probe running.
	busy1, total1, ok1 := cpuTimes()
	time.Sleep(500 * time.Millisecond)
	busy2, total2, ok2 := cpuTimes()
	if ok1 && ok2 && total2 > total1 {
		early = append(early, fact("cpu_percent", strconv.FormatInt((busy2-busy1)*100/(total2-total1), 10)))
	}
	early = append(early, memoryFacts()...)
	early = append(early, sensorFacts()...)
	early = append(early, diskFacts(ctx, env)...)
	// ps alone, so it never lists the probe's other commands as busy.
	early = append(early, processFacts(ctx, env)...)

	// The rest at once: each answers for itself and ps has had its turn.
	// The boot readers too, though their facts come last, as the shell
	// probe has them.
	boot := make(chan []string, 1)
	go func() { boot <- bootFacts(ctx, env) }()
	has := func(program string) bool {
		_, err := exec.LookPath(program)
		return err == nil
	}
	late := together(
		func() []string { return lmiceFacts(ctx, env) },
		linkFacts,
		func() []string {
			route, _ := readText("/proc/net/route")
			route6, _ := readText("/proc/net/ipv6_route")
			if hasDefaultRoute(route, route6) {
				return nil
			}
			service := ""
			for _, unit := range []string{"NetworkManager", "systemd-networkd"} {
				if has("systemctl") && strings.TrimSpace(commandOutput(ctx, env, "systemctl", "is-active", unit)) == "active" {
					service = unit
					break
				}
			}
			return []string{fact("no_default_route", service)}
		},
		func() []string {
			if !has("systemctl") {
				return nil
			}
			return []string{fact("failed_units", joinedFirstFields(commandOutput(ctx, env, "systemctl", "--failed", "--plain", "--no-legend"), 0))}
		},
		func() []string {
			if !has("systemctl") {
				return nil
			}
			runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
			if runtimeDir == "" {
				runtimeDir = "/run/user/" + strconv.Itoa(os.Getuid())
			}
			return []string{fact("failed_user_units", joinedFirstFields(commandOutput(ctx, probeEnv("XDG_RUNTIME_DIR="+runtimeDir), "systemctl", "--user", "--failed", "--plain", "--no-legend"), 0))}
		},
		// Whether the clock is kept right (health-probe.sh's clock_sync).
		func() []string {
			release, _ := readText("/proc/sys/kernel/osrelease")
			if !has("timedatectl") || strings.Contains(strings.ToLower(release), "microsoft") {
				return nil
			}
			synced := strings.TrimSpace(commandOutput(ctx, env, "timedatectl", "show", "-p", "NTPSynchronized", "--value"))
			if synced == "" {
				return nil
			}
			return []string{fact("clock_sync", synced+"|"+strings.TrimSpace(commandOutput(ctx, env, "timedatectl", "show", "-p", "NTP", "--value")))}
		},
		rebootFacts,
		func() []string {
			if !has("pacman") {
				return nil
			}
			return archRebootFacts(ctx, env, "/usr/lib/modules", release)
		},
		func() []string { return siteFirewallFacts(ctx) },
		// Packages that never update by themselves: held in apt, or
		// excluded from unattended-upgrades.
		func() []string {
			if !has("apt-mark") {
				// An Arch family system: what pacman.conf never upgrades.
				if raw, err := os.ReadFile(pacmanConf); err == nil && has("pacman") {
					return []string{fact("held_packages", joinedFirstFields(strings.Join(pacmanIgnored(string(raw)), "\n"), 50))}
				}
				return nil
			}
			return []string{fact("held_packages", joinedFirstFields(commandOutput(ctx, env, "apt-mark", "showhold"), 50))}
		},
		func() []string {
			if !has("pacman") {
				return nil
			}
			return foreignFacts(ctx, env)
		},
		func() []string {
			if !has("apt-mark") {
				return nil
			}
			excluded := updateExcluded(commandOutput(ctx, env, "apt-config", "dump", "Unattended-Upgrade::Package-Blacklist"))
			// Which of them has a newer version waiting, from apt's lists
			// as they are (nothing is downloaded).
			waiting := heldWaiting(commandOutput(ctx, env, "apt-mark", "showhold"), excluded,
				commandOutput(ctx, env, "apt", "list", "--upgradable"))
			return []string{fact("update_excluded", excluded), fact("held_waiting", waiting)}
		},
		func() []string {
			if !has("tailscale") {
				return nil
			}
			return tailnetLockFacts(commandOutput(ctx, env, "tailscale", "lock", "status"))
		},
		func() []string {
			if !has("powerprofilesctl") {
				return nil
			}
			return powerFacts(ctx, env)
		},
		func() []string {
			if !has("findmnt") || !has("lsblk") {
				return nil
			}
			source := strings.TrimSpace(commandOutput(ctx, env, "findmnt", "-no", "SOURCE", "/"))
			return encryptionFacts(source, commandOutput(ctx, env, "findmnt", "-no", "FSTYPE", "/"), commandOutput(ctx, env, "lsblk", "-nso", "TYPE", strings.SplitN(source, "[", 2)[0]))
		},
	)
	// The shell probe's order: os, lmice, then the rest as read.
	facts := []string{fact("os", "Linux")}
	var lmice, rest []string
	for _, f := range late {
		if strings.HasPrefix(f, "lmice=") || strings.HasPrefix(f, "lmice_committed=") {
			lmice = append(lmice, f)
		} else {
			rest = append(rest, f)
		}
	}
	facts = append(append(append(facts, lmice...), early...), rest...)
	// The upkeep readers last, as the shell probe has them.
	facts = append(facts, upkeepFacts(os.Getenv("HOME"))...)
	facts = append(facts, <-boot...)
	facts = append(facts, diskWearFacts()...)
	// The pending apt updates and where each comes from: the shell probe's
	// own lines (aptpending.sh), one reader for both.
	if _, err := exec.LookPath("apt-cache"); err == nil {
		for _, line := range strings.Split(commandOutput(ctx, env, "sh", "-c", aptPendingProbe), "\n") {
			if strings.HasPrefix(line, "apt_") {
				facts = append(facts, line)
			}
		}
	}
	facts = append(facts, physicalFacts(ctx)...)
	return facts, nil
}

// siteFirewallFacts: on a company site (siteHere), whether its firewall is
// still loaded, from root's reads (the probe service's snapshot for
// lmice-reader, sudo -n for its admin): site=IFACE, then
// site_firewall_missing=WHAT for each part that is not there, and
// site_firewall_unread=WHY for what could not be read. Nothing elsewhere.
func siteFirewallFacts(ctx context.Context) []string {
	mark, ok := siteHere()
	if !ok {
		return nil
	}
	facts := []string{"site=" + mark.Private}
	s := newPortsScan(ctx, os.Getenv("PATH")+":/usr/sbin:/sbin")
	filter := strings.TrimSpace(s.root("firewall", "iptables"))
	if filter == "" {
		return append(facts, "site_firewall_unread=iptables gave nothing: no fresh snapshot of root's reads (lmice-probe.service) and no sudo here")
	}
	nat := strings.TrimSpace(s.root("firewall", "iptables-nat"))
	for _, m := range siteFirewallMissing(mark, filter, nat) {
		facts = append(facts, "site_firewall_missing="+m)
	}
	if nat == "" {
		facts = append(facts, "site_firewall_unread=its nat table (the masquerade): the snapshot of root's reads is older than this lmice")
	}
	return facts
}

// utsText is a uname field: bytes up to the first NUL (int8 or uint8 by
// architecture).
func utsText[T int8 | uint8](field []T) string {
	var b strings.Builder
	for _, c := range field {
		if c == 0 {
			break
		}
		b.WriteByte(byte(c))
	}
	return b.String()
}

// onlineCPUs counts /sys/devices/system/cpu/online ("0-3,6"), as getconf
// _NPROCESSORS_ONLN does.
func onlineCPUs() int {
	text, ok := readText("/sys/devices/system/cpu/online")
	if !ok {
		return runtime.NumCPU()
	}
	n := 0
	for _, part := range strings.Split(strings.TrimSpace(text), ",") {
		first, last, isRange := strings.Cut(part, "-")
		a, errA := strconv.Atoi(first)
		b, errB := a, error(nil)
		if isRange {
			b, errB = strconv.Atoi(last)
		}
		if errA != nil || errB != nil || b < a {
			return runtime.NumCPU()
		}
		n += b - a + 1
	}
	return n
}

// cpuTimes is /proc/stat's first line: busy (user, nice, system, irq,
// softirq, steal) and total (busy, idle, iowait).
func cpuTimes() (busy, total int64, ok bool) {
	text, read := readText("/proc/stat")
	if !read {
		return 0, 0, false
	}
	line, _, _ := strings.Cut(text, "\n")
	fields := strings.Fields(line)
	if len(fields) < 9 {
		return 0, 0, false
	}
	var v [8]int64
	for i := range v {
		n, err := strconv.ParseInt(fields[i+1], 10, 64)
		if err != nil {
			return 0, 0, false
		}
		v[i] = n
	}
	user, nice, system, idle, iowait, irq, softirq, steal := v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]
	busy = user + nice + system + irq + softirq + steal
	return busy, busy + idle + iowait, true
}

func memoryFacts() []string {
	text, _ := readText("/proc/meminfo")
	kib := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		if fields := strings.Fields(line); len(fields) >= 2 {
			kib[fields[0]] = fields[1]
		}
	}
	return []string{
		"memory=" + kib["MemTotal:"] + "|" + kib["MemAvailable:"],
		"swap=" + kib["SwapTotal:"] + "|" + kib["SwapFree:"],
	}
}

// readable is the shell's [ -r PATH ].
func readable(path string) bool {
	return syscall.Access(path, 4) == nil
}

// sensorFacts: every hwmon temperature and fan, applesmc's fans when hwmon
// has none (a Mac running Linux), and the batteries.
func sensorFacts() []string {
	var facts []string
	fans := false
	hwmons, _ := filepath.Glob("/sys/class/hwmon/hwmon*")
	for _, h := range hwmons {
		if info, err := os.Stat(h); err != nil || !info.IsDir() {
			continue
		}
		name, _ := readText(h + "/name")
		temps, _ := filepath.Glob(h + "/temp*_input")
		for _, t := range temps {
			if !readable(t) {
				continue
			}
			base := strings.TrimSuffix(t, "_input")
			label, ok := readText(base + "_label")
			if !ok {
				label = filepath.Base(base)
			}
			high, ok := readText(base + "_max")
			if !ok {
				high, _ = readText(base + "_crit")
			}
			value, _ := readText(t)
			facts = append(facts, "temp="+name+" "+label+"|"+value+"|"+high)
		}
		inputs, _ := filepath.Glob(h + "/fan*_input")
		for _, f := range inputs {
			if !readable(f) {
				continue
			}
			base := strings.TrimSuffix(f, "_input")
			fans = true
			value, _ := readText(f)
			top, _ := readText(base + "_max")
			facts = append(facts, "fan="+name+" "+filepath.Base(base)+"|"+value+"|"+top)
		}
	}
	if !fans {
		inputs, _ := filepath.Glob("/sys/devices/platform/applesmc.768/fan*_input")
		for _, f := range inputs {
			if !readable(f) {
				continue
			}
			base := strings.TrimSuffix(f, "_input")
			value, _ := readText(f)
			top, _ := readText(base + "_max")
			facts = append(facts, "fan=applesmc "+filepath.Base(base)+"|"+value+"|"+top)
		}
	}
	batteries, _ := filepath.Glob("/sys/class/power_supply/BAT*")
	for _, p := range batteries {
		if !readable(p + "/capacity") {
			continue
		}
		capacity, _ := readText(p + "/capacity")
		state, _ := readText(p + "/status")
		facts = append(facts, "battery="+capacity+"|"+state)
	}
	return facts
}

// diskFacts: df's real filesystems, not loop devices (snaps), /boot or
// /snap. df is asked, not statfs. -l: local file systems only, so a network
// share mounted here (an office PC's, on a company site) is never asked and
// never stalls it.
func diskFacts(ctx context.Context, env []string) []string {
	mounts, _ := os.ReadFile("/proc/mounts")
	return diskLines(commandOutput(ctx, env, "df", "-kPl"), string(mounts))
}

// readOnlyMedia are file system types that are full by design: an install
// medium (iso9660, udf) or a read-only image (squashfs, erofs).
var readOnlyMedia = map[string]bool{"iso9660": true, "udf": true, "squashfs": true, "erofs": true}

// diskLines reads df -kPl's output: a device mounted at several places (the
// subvolumes of one btrfs file system) counts once, at its first mount, and
// read-only media (the type /proc/mounts gives the mount) never.
func diskLines(df, mounts string) []string {
	types := map[string]string{}
	for _, line := range strings.Split(mounts, "\n") {
		if f := strings.Fields(line); len(f) >= 3 {
			types[strings.ReplaceAll(f[1], `\040`, " ")] = f[2]
		}
	}
	var facts []string
	seen := map[string]bool{}
	lines := strings.Split(df, "\n")
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) < 6 || !strings.HasPrefix(f[0], "/dev/") || strings.HasPrefix(f[0], "/dev/loop") || strings.HasPrefix(f[5], "/boot") || strings.HasPrefix(f[5], "/snap") {
			continue
		}
		mount := strings.Join(f[5:], " ")
		if seen[f[0]] || readOnlyMedia[types[mount]] {
			continue
		}
		seen[f[0]] = true
		facts = append(facts, "disk="+mount+"|"+f[1]+"|"+f[3])
	}
	return facts
}

// processFacts: the twelve busiest processes, by CPU.
func processFacts(ctx context.Context, env []string) []string {
	return busiestFacts(commandOutput(ctx, env, "ps", "-eo", "ppid=,pcpu=,rss=,comm=", "--sort=-pcpu"), os.Getpid())
}

// busiestFacts is the twelve busiest processes from ps's ppid, pcpu, rss
// and comm, without the ones this process started: the SSH clients of a
// `--fleet` run read this device while they work, and are not what keeps
// it busy.
func busiestFacts(out string, self int) []string {
	var facts []string
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] == strconv.Itoa(self) {
			continue
		}
		// The command is the rest of the line: comm can hold spaces.
		command := ""
		if len(f) > 3 {
			command = strings.Join(f[3:], " ")
		}
		f = append(f, "", "", "")
		facts = append(facts, "process="+f[1]+"|"+f[2]+"|"+command)
		if len(facts) == 12 {
			break
		}
	}
	return facts
}

// lmiceFacts: the lmice build installed for this user, and when its commit
// was made: the one in ~/.local/bin, where LinuxMice installs it, else the
// one on PATH (the package's /usr/bin/lmice), as the shell probe finds it.
func lmiceFacts(ctx context.Context, env []string) []string {
	lmice := os.Getenv("HOME") + "/.local/bin/lmice"
	if info, err := os.Stat(lmice); err != nil || info.Mode()&0o111 == 0 {
		if path, err := exec.LookPath("lmice"); err == nil {
			lmice = path
		}
	}
	out := strings.TrimSuffix(commandOutput(ctx, env, lmice, "--version"), "\n")
	if out == "" {
		return nil
	}
	var facts []string
	for i, line := range strings.Split(out, "\n") {
		f := append(strings.Fields(line), "", "")
		if i == 0 {
			facts = append(facts, "lmice="+f[1])
		}
		if strings.HasPrefix(line, "committed ") {
			facts = append(facts, "lmice_committed="+f[1])
		}
	}
	return facts
}

// linkFacts: wired or wireless cards with a link but no IPv4, a lost DHCP
// lease or an address conflict, which breaks services bound to it.
func linkFacts() []string {
	var facts []string
	cards, _ := filepath.Glob("/sys/class/net/*")
	for _, card := range cards {
		if _, err := os.Stat(card + "/device"); err != nil {
			continue
		}
		if carrier, _ := readText(card + "/carrier"); carrier != "1" {
			continue
		}
		name := filepath.Base(card)
		if !hasIPv4(name) {
			facts = append(facts, "link_no_address="+name)
		}
	}
	return facts
}

func hasIPv4(name string) bool {
	card, err := net.InterfaceByName(name)
	if err != nil {
		return false
	}
	addrs, err := card.Addrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		if ip, ok := addr.(*net.IPNet); ok && ip.IP.To4() != nil {
			return true
		}
	}
	return false
}

// rebootFacts: Debian, Ubuntu and Mint leave /var/run/reboot-required
// when an update needs a reboot; its age says since when.
func rebootFacts() []string {
	const flag = "/var/run/reboot-required"
	info, err := os.Stat(flag)
	if err != nil {
		return nil
	}
	waiting := time.Now().Unix() - info.ModTime().Unix()
	// The packages that asked for it: sort -u | head -n 20, first words.
	var lines []string
	if raw, err := os.ReadFile(flag + ".pkgs"); err == nil && len(raw) > 0 {
		lines = strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	}
	sort.Strings(lines)
	unique := lines[:0]
	for i, line := range lines {
		if i == 0 || line != lines[i-1] {
			unique = append(unique, line)
		}
	}
	return []string{
		"reboot_required=" + strconv.FormatInt(waiting, 10) + "|" + info.ModTime().Format("2006-01-02"),
		"reboot_packages=" + joinedFirstFields(strings.Join(unique, "\n"), 20),
	}
}

// archRebootFacts: on an Arch family system a reboot is due when the
// running kernel's modules are gone (archRebootDue), or Omarchy's update
// left its marker in this account's home; the same facts as rebootFacts.
func archRebootFacts(ctx context.Context, env []string, modDir, release string) []string {
	kernel, since, due := archRebootDue(modDir, strings.TrimSpace(release))
	packages := ""
	if due {
		packages = joinedFirstFields(commandOutput(ctx, env, "pacman", "-Qqo", filepath.Join(modDir, kernel, "modules.builtin")), 20)
	} else if home, err := os.UserHomeDir(); err == nil {
		if info, err := os.Stat(filepath.Join(home, omarchyRebootMarker)); err == nil {
			since, due = info.ModTime(), true
		}
	}
	if !due {
		return nil
	}
	return []string{
		"reboot_required=" + strconv.FormatInt(time.Now().Unix()-since.Unix(), 10) + "|" + since.Format("2006-01-02"),
		"reboot_packages=" + packages,
	}
}

// updateExcluded: what unattended-upgrades is told to skip, from
// apt-config's dump of its blacklist.
func updateExcluded(dump string) string {
	var names []string
	for _, line := range strings.Split(dump, "\n") {
		if !strings.HasPrefix(line, "Unattended-Upgrade::Package-Blacklist:: ") {
			continue
		}
		if parts := strings.Split(line, `"`); len(parts) > 1 && parts[1] != "" {
			names = append(names, parts[1])
		}
	}
	return strings.Join(names, "|")
}

// heldWaiting: the held packages (apt-mark showhold, one per line) and the
// excluded ones (NAME|NAME) that apt list --upgradable names
// (NAME/SUITE VERSION ...), each once, as NAME|NAME.
func heldWaiting(held, excluded, upgradable string) string {
	up := map[string]bool{}
	for _, line := range strings.Split(upgradable, "\n") {
		if name, _, ok := strings.Cut(line, "/"); ok && name != "" && !strings.Contains(name, " ") {
			up[name] = true
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, name := range append(strings.Fields(held), strings.Split(excluded, "|")...) {
		if name != "" && up[name] && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return strings.Join(out, "|")
}

// encryptionFacts: whether / sits on an encrypted volume, from findmnt's
// source and type of / and lsblk's types from it down to the disk (a
// crypt among them is LUKS, under LVM or not).
func encryptionFacts(source, fstype, types string) []string {
	source = strings.SplitN(source, "[", 2)[0]
	switch {
	case source == "":
		return nil
	case strings.TrimSpace(fstype) == "zfs":
		return []string{"encryption=unknown|/ on ZFS (its own encryption is not read)"}
	}
	for _, t := range strings.Fields(types) {
		if t == "crypt" {
			return []string{"encryption=on|/ on an encrypted volume (LUKS)"}
		}
	}
	return []string{"encryption=off|/ on " + source + ", not encrypted"}
}

// tailnetLockFacts reads the first line of `tailscale lock status`.
func tailnetLockFacts(status string) []string {
	first, _, _ := strings.Cut(status, "\n")
	switch first = strings.ToLower(first); {
	case strings.Contains(first, "not enabled"):
		return []string{"tailnet_lock=off"}
	case strings.Contains(first, "is enabled"):
		return []string{"tailnet_lock=on"}
	}
	return nil
}

var powerProfileLine = regexp.MustCompile(`^[* ] *([a-z-]*):$`)

// powerFacts: the power profile (power-profiles-daemon) and the ones this
// machine offers.
func powerFacts(ctx context.Context, env []string) []string {
	var profile, list string
	together(
		func() []string {
			profile = strings.TrimRight(commandOutput(ctx, env, "powerprofilesctl", "get"), "\n")
			return nil
		},
		func() []string { list = commandOutput(ctx, env, "powerprofilesctl", "list"); return nil },
	)
	if profile == "" {
		return nil
	}
	var offered []string
	for _, line := range strings.Split(strings.TrimSuffix(list, "\n"), "\n") {
		if m := powerProfileLine.FindStringSubmatch(line); m != nil {
			offered = append(offered, m[1])
		}
	}
	return []string{"power=" + profile + "|" + strings.Join(offered, ",")}
}

// foreignFacts are the packages pacman knows from no repository, as
// health-probe.sh prints them: foreign_package=NAME|VERSION|EXPLICIT|REPO,
// the first 50. pacman's own databases only; nothing is downloaded.
func foreignFacts(ctx context.Context, env []string) []string {
	explicit := map[string]bool{}
	for _, name := range strings.Fields(commandOutput(ctx, env, "pacman", "-Qqem")) {
		explicit[name] = true
	}
	var facts []string
	for _, line := range strings.Split(commandOutput(ctx, env, "pacman", "-Qm"), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || len(facts) == 50 {
			continue
		}
		x := "0"
		if explicit[f[0]] {
			x = "1"
		}
		facts = append(facts, "foreign_package="+f[0]+"|"+f[1]+"|"+x+"|"+pacmanRepository(commandOutput(ctx, env, "pacman", "-Si", "--", f[0])))
	}
	return facts
}

// pacmanRepository is the first Repository field of `pacman -Si`'s answer.
func pacmanRepository(info string) string {
	for _, line := range strings.Split(info, "\n") {
		if key, value, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(key) == "Repository" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
