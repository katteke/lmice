// lmice-go probe NAME: a read-only probe, run on a machine by the lmice
// that reads it (ADR 0104, Decision 3). `lmice-go probe health -o json` is
// health's: what health-probe.sh reads, read in Go, without a shell, awk or
// cat per sensor. `lmice-go probe space [--disk] -o json` is space's and
// clean's: what space-probe.sh measures (--disk: the disk and the home
// folder too, which lmice space asks for and clean does not). `lmice-go
// probe services` is services': the facts services-probe.sh prints, which
// lmice services reads as they are, `lmice-go probe ports` is ports': the
// facts ports-probe.sh prints, and `lmice-go probe inventory` is
// inventory's: the facts inventory-probe.sh prints. lmice hardware has no
// Go probe: its two-second sample of the CPU's power draw is its time, and
// the rest is lscpu, lsblk, lspci and dmidecode, which a Go probe would only
// wrap. It is plumbing, not a command for people, so `lmice-go commands`
// does not list it.
package main

import (
	"context"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// noGoProbe: the probe has no Go version for this system yet, so the shell
// probe answers there (macOS and WSL until one has run on them).
type noGoProbe struct{ probe, system string }

func (e noGoProbe) Error() string {
	return "the " + e.probe + " probe is not in Go on " + e.system + " yet: the shell probe answers there"
}

// kernelIsWSL: the Linux kernel running here is WSL's, by its release
// (as the shell probes' grep -qi microsoft /proc/sys/kernel/osrelease). A
// test that runs a Go probe on a home of its own sets it (testOnLinux).
var kernelIsWSL = func() bool {
	release, _ := readText("/proc/sys/kernel/osrelease")
	return strings.Contains(strings.ToLower(release), "microsoft")
}

func runProbes(opts cli.Options, out io.Writer) error {
	var facts []string
	var err error
	var answer func() any
	if len(opts.Rest) == 2 && opts.Rest[0] == "heat-now" {
		// lmice heat --now from another device: this machine's own reading,
		// as JSON (heatnow.go).
		secs, err := strconv.Atoi(opts.Rest[1])
		if err != nil || secs < 1 || secs > 60 {
			return cli.UsageError("usage: lmice-go probe heat-now SECONDS (1 to 60)")
		}
		return cli.WriteJSON(out, heatNowLinux(secs))
	}
	if len(opts.Rest) == 4 && opts.Rest[0] == "in-main" {
		// clean.sh's re-check before a worktree or branch goes: exit 0
		// when TIP's changes are in MAIN in the repository at DIR (inmain.go).
		if !inMain(context.Background(), opts.Rest[1], opts.Rest[2], opts.Rest[3]) {
			return cli.CommandExit{Code: 1, Msg: opts.Rest[2] + "'s changes are not in " + opts.Rest[3]}
		}
		return nil
	}
	if len(opts.Rest) == 2 && opts.Rest[0] == "org-security-updates" {
		// fleetfile.rs's rebuild step asks whether org.toml holds DEVICE to
		// security-updates, keeping org.toml and its script in one owner (org.go).
		return cli.WriteJSON(out, map[string]string{"script": orgSecurityUpdatesFor(opts.Rest[1])})
	}
	if len(opts.Rest) >= 1 && opts.Rest[0] == guardAttentionProbeCmd {
		// attention.rs asks for the fleet's guard scans and hook state (guard.go).
		return runGuardAttentionProbe(opts, out)
	}
	switch strings.Join(opts.Rest, " ") {
	case "health":
		if platform.NativeWindows {
			// lmice.exe's read of its own PC for lmice health
			// (healthwindows_read.go), below normal priority.
			readPriority()
			facts, err = healthWindowsFacts()
		} else {
			facts, err = healthFacts(healthProbeLimit)
		}
		answer = func() any { return parseHealth(strings.Join(facts, "\n")) }
	case "space", "space --disk":
		facts, err = spaceFacts(len(opts.Rest) == 2, spaceProbeLimit)
		answer = func() any {
			return parseSpace("", strings.Join(facts, "\n"), defaultMinAgeDays, uint64(time.Now().Unix()))
		}
	case "services":
		if platform.NativeWindows {
			// lmice.exe's read of its own PC for lmice services
			// (serviceswindows_read.go), below normal priority.
			readPriority()
			facts, err = servicesWindowsFacts()
		} else {
			facts, err = servicesFacts(servicesProbeLimit)
		}
		answer = func() any { return parseServices("", strings.Join(facts, "\n")) }
	case "ports":
		facts, err = portsFacts(portsProbeLimit)
		answer = func() any { return parsePorts("", strings.Join(facts, "\n")) }
	case "inventory":
		facts, err = inventoryFacts(inventoryProbeLimit)
		answer = func() any { return parseInventory("", strings.Join(facts, "\n")) }
	case "space-home":
		// lmice.exe's walk of its own PC's profile for lmice space
		// (spacehome_windows.go), below normal priority; space-windows.ps1
		// reads the rest.
		if !platform.NativeWindows {
			return cli.UsageError("lmice probe space-home is lmice.exe's, on a Windows PC")
		}
		readPriority()
		facts, err = spaceHomeFacts()
		answer = func() any { return facts }
	case "deps":
		// lmice.exe's read of its own PC for lmice deps (depswindows_read.go);
		// Linux and macOS are read by deps-probe.sh.
		if !platform.NativeWindows {
			return cli.UsageError("lmice probe deps is lmice.exe's, on a Windows PC: lmice deps reads Linux and macOS with deps-probe.sh")
		}
		readPriority()
		facts = depsWindowsFacts()
		answer = func() any { return parseDeps("", strings.Join(facts, "\n")) }
	default:
		return cli.UsageError("usage: lmice-go probe health|space [--disk]|space-home|services|ports|inventory|deps [-o json]|heat-now SECONDS|in-main DIR TIP MAIN (what lmice health, space, services, ports, inventory, deps on a Windows PC, heat --now and clean's re-check run on a machine)")
	}
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, answer())
	}
	_, err = io.WriteString(out, strings.Join(facts, "\n")+"\n")
	return err
}

// probeEnv is the environment of the probe's commands: C's number format
// (a Dutch locale writes ps's 3.5 as 3,5) and C's sort order, as the shell
// probe's `export LC_ALL=C`.
func probeEnv(extra ...string) []string {
	return append(append(os.Environ(), "LC_ALL=C"), extra...)
}

// commandOutput is what a command printed on stdout, whatever its exit (as
// the shell probe's $(...)); empty when it could not run.
func commandOutput(ctx context.Context, env []string, name string, args ...string) string {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = env
	// A stopped sudo can leave its child holding the pipe open: give up on
	// it soon after the time limit instead of waiting for the child.
	cmd.WaitDelay = time.Second
	out, _ := cmd.Output()
	return string(out)
}

// readText is a file's text without its trailing newlines (as $(cat F)),
// and whether it could be read.
func readText(path string) (string, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return strings.TrimRight(string(raw), "\n"), true
}

// together runs the parts at once and returns their facts in their order.
func together(parts ...func() []string) []string {
	results := make([][]string, len(parts))
	var wg sync.WaitGroup
	for i, part := range parts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = part()
		}()
	}
	wg.Wait()
	var facts []string
	for _, r := range results {
		facts = append(facts, r...)
	}
	return facts
}

// joinedFirstFields is the first word of each line joined by | (the shell
// probe's awk '{printf "%s%s", s, $1; s="|"}'), at most limit lines (0: all).
func joinedFirstFields(text string, limit int) string {
	text = strings.TrimSuffix(text, "\n")
	if text == "" {
		return ""
	}
	lines := strings.Split(text, "\n")
	if limit > 0 && len(lines) > limit {
		lines = lines[:limit]
	}
	words := make([]string, len(lines))
	for i, line := range lines {
		if fields := strings.Fields(line); len(fields) > 0 {
			words[i] = fields[0]
		}
	}
	return strings.Join(words, "|")
}

// hasDefaultRoute says whether Linux's tables (/proc/net/route and
// /proc/net/ipv6_route) hold a default route: IPv4's destination and mask
// 0, or IPv6's ::/0 on a device other than lo (where the kernel keeps its
// unreachable ones). As health-probe.sh reads them.
func hasDefaultRoute(route, route6 string) bool {
	for i, line := range strings.Split(route, "\n") {
		f := strings.Fields(line)
		if i > 0 && len(f) >= 8 && f[1] == "00000000" && f[7] == "00000000" {
			return true
		}
	}
	for _, line := range strings.Split(route6, "\n") {
		f := strings.Fields(line)
		if len(f) >= 10 && strings.Trim(f[0], "0") == "" && f[1] == "00" && f[9] != "lo" {
			return true
		}
	}
	return false
}
