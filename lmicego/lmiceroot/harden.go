//go:build !windows

package lmiceroot

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The files harden writes: the rules (or a copy in /run until the next
// boot), the unit that loads them at boot, multipath TCP off at boot, SCTP
// kept from loading (kmod reads /run/modprobe.d too, for until-reboot).
var (
	hardenFile        = "/etc/linuxmice/harden.nft"
	hardenRunFile     = "/run/lmice-harden.nft"
	hardenUnit        = "/etc/systemd/system/lmice-harden.service"
	hardenSysctl      = "/etc/sysctl.d/90-lmice-harden.conf"
	mptcpKnob         = "/proc/sys/net/mptcp/enabled"
	hardenModprobe    = "/etc/modprobe.d/lmice-harden.conf"
	hardenRunModprobe = "/run/modprobe.d/lmice-harden.conf"
	sctpLoaded        = "/sys/module/sctp"
)

func runHarden(c *call, args []string) error {
	if len(args) == 0 {
		return refuse("harden status, harden apply [--keep-mptcp] [--keep-sctp] [--until-reboot] or harden off")
	}
	what, flags := args[0], args[1:]
	switch what {
	case "status":
		if len(flags) > 0 {
			return refuse("harden status takes no arguments")
		}
		return hardenStatus(c)
	case "apply":
		keep, keepSCTP, untilReboot := false, false, false
		for _, flag := range flags {
			switch flag {
			case "--keep-mptcp":
				keep = true
			case "--keep-sctp":
				keepSCTP = true
			case "--until-reboot":
				untilReboot = true
			default:
				return refuse("harden apply takes --keep-mptcp, --keep-sctp and --until-reboot, not %q", flag)
			}
		}
		c.words = append(c.words, args...)
		return hardenApply(c, keep, keepSCTP, untilReboot)
	case "off":
		if len(flags) > 0 {
			return refuse("harden off takes no arguments")
		}
		c.words = append(c.words, "off")
		return hardenOff(c)
	}
	return refuse("harden %q: status, apply or off", what)
}

// hardenStatus prints what the harden probe read as root: whether each
// rule (IPv4 options, IPv6 fragments) is loaded and what it dropped, the multipath TCP listeners, and each
// running container's own multipath TCP and listeners.
func hardenStatus(c *call) error {
	switch {
	case program("nft") == "":
		c.say("options", "no-nft")
	default:
		if out, err := c.output("nft", "list", "table", "ip", "lmice_harden"); err == nil {
			c.say("options", "on")
			c.say("dropped", firstCounter(out))
		} else {
			c.say("options", "off")
		}
		if out, err := c.output("nft", "list", "table", "ip6", "lmice_harden6"); err == nil {
			c.say("fragments", "on")
			c.say("fragments_dropped", firstCounter(out))
		} else {
			c.say("fragments", "off")
		}
	}
	if out, err := c.output("ss", "-H", "-Mlnp"); err == nil {
		for _, line := range lines(out) {
			if f := strings.Fields(line); len(f) >= 4 {
				c.say("listener", f[3]+"|"+processName(f[len(f)-1]))
			}
		}
	}
	for _, ctr := range runningContainers(c) {
		value := "absent"
		if out, err := c.output("nsenter", "-t", strconv.Itoa(ctr.pid), "-n", "sysctl", "-n", "net.mptcp.enabled"); err == nil && strings.TrimSpace(out) != "" {
			value = strings.TrimSpace(out)
		}
		c.say("container", ctr.name+"|"+value)
		if out, err := c.output("nsenter", "-t", strconv.Itoa(ctr.pid), "-n", "ss", "-H", "-Mln"); err == nil {
			for _, line := range lines(out) {
				if f := strings.Fields(line); len(f) >= 4 {
					c.say("listener", f[3]+"|container "+ctr.name)
				}
			}
		}
	}
	return nil
}

// firstCounter is the packets of the first counter in nft's listing, the
// shell probe's sed 's/.*counter packets \([0-9]*\).*/\1/p' | head -n1.
func firstCounter(listing string) string {
	for _, line := range lines(listing) {
		if _, after, ok := strings.Cut(line, "counter packets "); ok {
			n := 0
			for n < len(after) && after[n] >= '0' && after[n] <= '9' {
				n++
			}
			return after[:n]
		}
	}
	return ""
}

// processName is ss's users:(("NAME",pid=...)) as NAME, the shell probe's
// two subs.
func processName(field string) string {
	p := strings.TrimPrefix(field, `users:(("`)
	if i := strings.IndexByte(p, '"'); i >= 0 {
		p = p[:i]
	}
	return p
}

type container struct {
	name string
	pid  int
}

// runningContainers are Docker's running containers with their first
// process, from root's docker; none where there is no docker or nsenter.
func runningContainers(c *call) []container {
	if program("docker") == "" || program("nsenter") == "" {
		return nil
	}
	ids, err := c.output("docker", "ps", "-q")
	if err != nil {
		return nil
	}
	var list []container
	for _, id := range lines(ids) {
		if !plainWord(id, 64) {
			continue
		}
		out, err := c.output("docker", "inspect", "-f", "{{.State.Pid}} {{.Name}}", id)
		pidText, name, ok := strings.Cut(strings.TrimSpace(out), " ")
		pid, perr := strconv.Atoi(pidText)
		if err != nil || !ok || perr != nil || pid <= 0 {
			continue
		}
		list = append(list, container{name: strings.TrimPrefix(name, "/"), pid: pid})
	}
	return list
}

func lines(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) != "" {
			out = append(out, line)
		}
	}
	return out
}

// hardenApply puts the rules in place now and, unless untilReboot, at every
// boot (a replaced rules file or unit that differs kept as .bak-DATE); multipath TCP off now and at boot unless keep, in the running
// containers too; SCTP kept from loading unless keepSCTP, and unloaded when
// it is loaded and nothing uses it. As the shell fallback does it, step by
// step.
func hardenApply(c *call, keep, keepSCTP, untilReboot bool) error {
	nft := program("nft")
	if nft == "" {
		host, _ := os.Hostname()
		return fmt.Errorf("nft is missing on %s: sudo apt install nftables (Arch: sudo pacman -S nftables), then run this again", host)
	}
	file := hardenFile
	if untilReboot {
		file = hardenRunFile
	}
	if err := writeFile(file+".new", HardenRules, 0o644); err != nil {
		return err
	}
	if err := c.run("nft", "-c", "-f", file+".new"); err != nil {
		os.Remove(file + ".new")
		return fmt.Errorf("nft refused the rules: %w", err)
	}
	if err := keepAside(file, HardenRules); err != nil {
		os.Remove(file + ".new")
		return err
	}
	if err := os.Rename(file+".new", file); err != nil {
		return err
	}
	if !untilReboot {
		if err := keepAside(hardenUnit, HardenUnitText(nft)); err != nil {
			return err
		}
		if err := writeFile(hardenUnit, HardenUnitText(nft), 0o644); err != nil {
			return err
		}
		if err := c.quiet("systemctl", "daemon-reload"); err != nil {
			return err
		}
		if err := c.quiet("systemctl", "enable", "lmice-harden.service"); err != nil {
			return err
		}
	}
	if err := c.run("nft", "-f", file); err != nil {
		return fmt.Errorf("nft -f %s: %w", file, err)
	}
	switch {
	case keep:
		c.say("mptcp", "kept (--keep-mptcp)")
	case exists(mptcpKnob):
		if !untilReboot {
			if err := writeFile(hardenSysctl, HardenSysctlText, 0o644); err != nil {
				return err
			}
		}
		if err := os.WriteFile(mptcpKnob, []byte("0\n"), 0o644); err != nil {
			return fmt.Errorf("multipath TCP off: %w", err)
		}
		for _, ctr := range runningContainers(c) {
			// A container that is gone by now is no failure.
			_ = c.quiet("nsenter", "-t", strconv.Itoa(ctr.pid), "-n", "sysctl", "-q", "-w", "net.mptcp.enabled=0")
		}
	}
	if keepSCTP {
		c.say("sctp", "kept (--keep-sctp)")
	} else {
		file := hardenModprobe
		if untilReboot {
			file = hardenRunModprobe
		}
		if err := writeFile(file, HardenModprobeText, 0o644); err != nil {
			return err
		}
		if exists(sctpLoaded) {
			// In use, modprobe refuses; status then says it is loaded.
			_ = c.quiet("modprobe", "-r", "sctp")
		}
	}
	c.say("applied", "yes")
	return nil
}

// hardenOff takes them back; its files are kept as .bak-DATE (or -2, -3,
// ... when apply kept one that day).
func hardenOff(c *call) error {
	_ = c.quiet("systemctl", "disable", "--now", "lmice-harden.service")
	if program("nft") != "" {
		_ = c.quiet("nft", "delete", "table", "ip", "lmice_harden")
		_ = c.quiet("nft", "delete", "table", "ip6", "lmice_harden6")
	}
	for _, f := range []string{hardenUnit, hardenFile, hardenSysctl, hardenModprobe, hardenRunModprobe} {
		if exists(f) {
			if err := os.Rename(f, bakName(f)); err != nil {
				return err
			}
		}
	}
	if err := c.quiet("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if exists(mptcpKnob) {
		if err := os.WriteFile(mptcpKnob, []byte("1\n"), 0o644); err != nil {
			return fmt.Errorf("multipath TCP on again: %w", err)
		}
	}
	c.say("off", "yes")
	return nil
}

// quiet runs a program with its output dropped, as the shell's >/dev/null.
func (c *call) quiet(name string, args ...string) error {
	cmd, err := c.command(name, args...)
	if err != nil {
		return err
	}
	cmd.Stdout, cmd.Stderr = nil, nil
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

// keepAside copies a file that is about to be replaced by different text
// to FILE.bak-DATE (-2, -3, ... when that is taken), as server-setup.sh's
// aside does; the same text again keeps nothing, so applying twice leaves
// one copy.
func keepAside(path, text string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	old, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if string(old) == text {
		return nil
	}
	return writeFile(bakName(path), string(old), info.Mode().Perm())
}

// bakName is the first of PATH.bak-DATE, PATH.bak-DATE-2, -3, ... that is
// not taken, so a copy kept earlier the same day is never overwritten.
func bakName(path string) string {
	day := time.Now().Format("20060102")
	bak := path + ".bak-" + day
	for n := 2; exists(bak); n++ {
		bak = path + ".bak-" + day + "-" + strconv.Itoa(n)
	}
	return bak
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// writeFile writes a file whole and then moves it into place, root's, with
// mode; its folder is made when missing. A symbolic link where the file goes
// is replaced, never followed.
func writeFile(path, text string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(text); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
