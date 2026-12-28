// Reaching a machine read-only (ADR 0104's foundation, ADR 0105).
//
// Every machine LinuxMice reaches, fleet devices and the servers in
// attention.toml alike, comes from `lmice fleet list --format json` with the
// exact SSH command the Rust lmice uses (fleet key, pinned host key, jump
// host, or a server's SSH alias). Go appends `sh -s` and sends its own fixed
// probe script on stdin, so there is one SSH policy and no second copy of it.
// A probe only reads. A change runs only after approve said yes and is in
// the change log: clean's removal, a service restart and a power profile
// over this same reach, each recorded by itself (changelog.go), never
// through `lmice fleet exec`, which is off for a device whose data stays on
// it (ADR 0120).
package main

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Machine is one entry of `lmice fleet list --format json` "machines".
type Machine struct {
	ID      string   `json:"id"`
	Kind    string   `json:"kind"`
	Windows bool     `json:"windows"`
	Does    string   `json:"does"`
	SSH     []string `json:"ssh"`
	Owners  []Owner  `json:"owners"`
	// Offline says why it is not tried now (Tailscale has not seen it for
	// an hour): the answer comes at once, not after SSH's eight seconds.
	Offline string `json:"offline"`
	// Held says why it takes no change now (lmice hold): reads still reach
	// it, a step after the run's approval does not (leftAlone, runOn).
	Held string `json:"held,omitempty"`
	// Data is "local" where the fleet file keeps the device's data on it
	// (ADR 0120).
	Data string `json:"data"`
	// Role is the fleet file's `role`: "gaming" for a machine people play
	// on (no DNS filter or exit node may reach it), "" otherwise.
	Role string `json:"role,omitempty"`
	// Refused says why the running command may not read it (the data
	// boundary): nothing is run on it.
	Refused string `json:"-"`
}

// Owner is a project that owns part of a machine (attention.toml
// [[server.owner]]): items whose name or path starts with a prefix.
type Owner struct {
	Project string   `json:"project"`
	Prefix  []string `json:"prefix"`
	Docs    string   `json:"docs"`
}

type fleetList struct {
	ThisDevice string    `json:"this_device"`
	Machines   []Machine `json:"machines"`
}

// loadMachines is every machine and this device's name, as lmice fleet
// list gives them (fleetlist.go).
func loadMachines() (string, []Machine, error) {
	return loadMachinesFrom("")
}

// loadMachinesFrom is loadMachines from another fleet inventory file than
// this device's own (--config).
func loadMachinesFrom(config string) (string, []Machine, error) {
	if platform.GoOnly() && !goController() {
		// The Go part alone (lmice.exe, lmice on macOS) that is no
		// controller of its fleet: this machine is the fleet (native.go).
		if config != "" {
			return "", nil, cli.UsageError("--config is the whole lmice's; lmice here (its Go part alone) reads this machine only")
		}
		return nativeFleet()
	}
	// The fleet's list read here (fleetlist.go), on Linux too: until
	// 2026-11-29 lmice-go asked `lmice fleet list`, which the Rust lmice
	// handed straight back to fleetlist.go.
	this, machines, err := fleetListMachines(config)
	if err != nil {
		return "", nil, err
	}
	if platform.GoOnly() {
		// A Go-only controller (controller.go), with this machine in it
		// as itself.
		machines = withThisMachine(this, machines)
	}
	return this, machines, nil
}

// findMachine picks one machine by name; the error lists the names there are.
func findMachine(machines []Machine, name string) (Machine, error) {
	names := make([]string, 0, len(machines))
	for _, m := range machines {
		if m.ID == name {
			return m, nil
		}
		names = append(names, m.ID)
	}
	sort.Strings(names)
	return Machine{}, fmt.Errorf("no machine called %q; lmice knows: %s", name, strings.Join(names, ", "))
}

// probeLimit caps what one probe may print; a probe that hits it is cut short.
const probeLimit = 2 << 20

// runProbe runs a read-only sh script on the machine: here directly, else
// over the SSH command lmice uses. It returns what the script printed.
func runProbe(m Machine, thisDevice, script string, timeout time.Duration) (string, error) {
	if m.ID != thisDevice {
		if m.leftAlone() != "" {
			return "", fmt.Errorf("%s: %s", m.ID, m.leftAlone())
		}
		if len(m.SSH) == 0 {
			return "", fmt.Errorf("%s: lmice fleet list gives no SSH command", m.ID)
		}
	}
	r := runOn(m, thisDevice, []string{"sh", "-s"}, shellBlock(script), timeout)
	if r.TimedOut {
		return r.Stdout, fmt.Errorf("%s: no answer within %s", m.ID, timeout)
	}
	if r.Err != nil && r.Stdout == "" {
		detail := strings.TrimSpace(r.Stderr)
		if detail == "" {
			detail = r.Err.Error()
		}
		return "", fmt.Errorf("%s: %s", m.ID, firstLine(detail))
	}
	return r.Stdout, nil
}

// shellBlock is a script as `sh -s` gets it on stdin: one { } block whose
// stdin is /dev/null. The shell reads all of it before it runs anything, so
// no command in it can swallow the rest of the script, which comes over the
// same stdin. A command in describe's probe did, which went unseen until
// something followed the probe (lmice tweaks' checks).
func shellBlock(script string) string {
	return "{\n" + script + "\ntrue\n} </dev/null\n"
}

// lmiceGoOn runs words (each quoted here) with the device's own lmice-go
// and hands back how that ended. lmice-go is exec'd: shellBlock closes its
// block with `true`, which would turn its failure there into a success
// here (a schedule, a test push or a watch set that failed printed nothing
// and exited 0, logged as done).
func lmiceGoOn(m Machine, this string, words []string, timeout time.Duration) ran {
	return runOn(m, this, []string{"sh", "-s"}, shellBlock(lmiceGoScript(words)), timeout)
}

// lmiceGoScript is lmiceGoOn's script.
func lmiceGoScript(words []string) string {
	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = shellWord(w)
	}
	return `g="$HOME/.local/bin/lmice-go"
[ -x "$g" ] || g=$(command -v lmice-go 2>/dev/null) || { echo "no lmice-go here: lmice tools roll lmice" >&2; exit 1; }
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
exec "$g" ` + strings.Join(quoted, " ")
}

// lmiceGoFailed is a device's lmice-go run that did not end with 0, as
// this command's error: the device's own first line of why.
func lmiceGoFailed(m Machine, r ran) error {
	detail := strings.TrimPrefix(firstLine(r.Stderr), "error: ")
	if detail == "" && r.Err != nil {
		detail = r.Err.Error()
	}
	if detail == "" {
		detail = fmt.Sprintf("its lmice-go ended with exit code %d", r.Code)
	}
	return fmt.Errorf("%s: %s", m.ID, detail)
}

// goProbeScript is a report's script for another machine: the machine's
// own lmice-go answers `lmice-go probe ARGS`, and the shell probe where
// there is none, or one older than the probe (a roll reaches devices one by
// one), or no Go probe for its system. lmice-go is looked for in
// ~/.local/bin, where LinuxMice installs it (a non-interactive SSH shell
// often has no ~/.local/bin on its PATH), then on the machine's PATH
// (/usr/bin from the package), in the same SSH round as the probe.
func goProbeScript(args, shellProbe string) string {
	return `g="$HOME/.local/bin/lmice-go"
[ -x "$g" ] || g=$(command -v lmice-go 2>/dev/null) || g=
if [ -x "$g" ] && out=$("$g" probe ` + args + ` 2>/dev/null); then
  printf '%s\n' "$out"
else
` + shellProbe + `fi`
}

// ran is how one command on a machine ended.
type ran struct {
	Stdout, Stderr string
	// Started: it ran, and Err is how it failed if it did; without it, Err
	// says why it could not start.
	Started bool
	// Code is its exit code: 255 when SSH could not reach the machine, -1
	// when it was stopped or never started.
	Code     int
	TimedOut bool
	// Truncated: it printed more than probeLimit (or 64 KiB on stderr),
	// and the rest was dropped.
	Truncated bool
	Err       error
}

// runOnAway is why runOn takes no step on m, "" when it may: an offline
// device is not tried; a held device takes no step once the run's change
// is approved, whichever command asks and whether or not it checked; one
// held until hold off, none at all. On a controller PC the controller's
// holds count too (controllerholds.go). This device and a server are
// never away.
func runOnAway(m Machine, thisDevice string) string {
	if m.ID == thisDevice || m.Kind == "server" {
		return ""
	}
	why := cmp.Or(m.Offline, heldAway(m.ID))
	if why == "" && cli.ChangeApproved {
		why = cmp.Or(m.Held, heldNow(m.ID))
	}
	return why
}

// runOn runs a command on a machine: here when it is this device, else
// after the SSH command lmice uses (fleet key, pinned host key, jump host,
// or a server's alias), with stdin (none when empty), within timeout and
// probeLimit. A caller may check first whether a machine is offline, in
// its own words; one that does not gets the same answer at once: a device
// Tailscale has not seen for an hour (Machine.Offline) is not tried, so no
// read waits SSH's eight seconds for it.
func runOn(m Machine, thisDevice string, argv []string, stdin string, timeout time.Duration) ran {
	if m.Refused != "" {
		return ran{Code: -1, Err: errors.New(m.Refused)}
	}
	if why := runOnAway(m, thisDevice); why != "" {
		return ran{Code: -1, Err: errors.New(why)}
	}
	// In an Attention run, a Windows PC SSH could not connect to is not
	// tried again by each reader, each waiting SSH's ConnectTimeout
	// (batch.go): before the batch's answer, and after it for a reader that
	// waited for it.
	if r, ok := unreachedInRun(m, thisDevice); ok {
		return r
	}
	if r, ok := batchedAnswer(m, thisDevice, argv, stdin); ok {
		// Read already, in this Attention run's one session (batch.go).
		return r
	}
	if r, ok := unreachedInRun(m, thisDevice); ok {
		return r
	}
	if m.ID != thisDevice && !m.Windows && readerSite(m) {
		// A site read through its read-only account: the read's name,
		// never a script (sitereader.go).
		var err error
		if argv, stdin, err = readerRequest(m, argv, stdin); err != nil {
			return ran{Code: -1, Err: err}
		}
	}
	if m.ID != thisDevice && len(m.SSH) == 0 {
		return ran{Code: -1, Err: errors.New("lmice fleet list gives no SSH command")}
	}
	r := runOnce(m, thisDevice, argv, stdin, timeout)
	if m.ID != thisDevice && sshNeverConnected(r) {
		// One dropped connection is not a device that is off: sshd drops
		// new ones while many are starting (MaxStartups), and Wi-Fi
		// blinks. The command never ran there, so it is tried once more.
		time.Sleep(sshRetryWait)
		r = runOnce(m, thisDevice, argv, stdin, timeout)
	}
	return r
}

// sshRetryWait is how long runOn waits before its second try (a variable:
// tests wait for nothing).
var sshRetryWait = 2 * time.Second

// sshNeverConnected: SSH ended with 255 before the remote command started
// (nothing on stdout, and SSH's own words for a connection that closed or
// was refused before the session). A session that ended midway says
// "Connection to HOST closed by remote host", which is not retried: its
// command may have run.
func sshNeverConnected(r ran) bool {
	if r.Code != 255 || r.Stdout != "" || r.TimedOut {
		return false
	}
	for _, said := range []string{"kex_exchange_identification", "Connection closed by ", "Connection refused", "banner exchange"} {
		if strings.Contains(r.Stderr, said) {
			return true
		}
	}
	return false
}

// runOnce is one run of runOn's command, here or over the device's SSH.
func runOnce(m Machine, thisDevice string, argv []string, stdin string, timeout time.Duration) ran {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	shared := ""
	if m.ID != thisDevice {
		shared = sshShared(m, thisDevice)
	}
	var cmd *exec.Cmd
	switch {
	case m.ID == thisDevice:
		cmd = exec.CommandContext(ctx, argv[0], argv[1:]...)
	default:
		ssh := m.SSH
		if shared != "" {
			// Over this Attention run's one connection (sshshare.go).
			ssh = sshShareClientArgv(ssh, shared)
		}
		cmd = exec.CommandContext(ctx, ssh[0], append(append([]string{}, ssh[1:]...), argv...)...)
	}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	// What SSH started could hold the pipes open after it was stopped.
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr limitedBuffer
	stdout.limit, stderr.limit = probeLimit, 64<<10
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	var err error
	if m.ID == thisDevice {
		err = cmd.Run()
	} else {
		err = runSSHClient(cmd)
	}
	r := ran{Stdout: stdout.String(), Stderr: stderr.String(), Started: cmd.Process != nil, Code: -1, Err: err, TimedOut: ctx.Err() == context.DeadlineExceeded, Truncated: stdout.cut || stderr.cut}
	if m.Windows {
		r.Stderr = plainCLIXML(r.Stderr)
	}
	if shared != "" {
		r.Stderr = sshShareQuiet(r.Stderr)
	}
	if cmd.ProcessState != nil {
		r.Code = cmd.ProcessState.ExitCode()
	}
	return r
}

// firstLine is the first line of a message, cut at 160 characters.
func firstLine(text string) string {
	text = strings.TrimSpace(text)
	if i := strings.IndexByte(text, '\n'); i >= 0 {
		text = text[:i]
	}
	if len(text) > 160 {
		text = text[:160] + "…"
	}
	return text
}

// limitedBuffer keeps the first limit bytes written to it. The buffer is a
// field, not embedded: an embedded bytes.Buffer's ReadFrom is what io.Copy
// (and so exec.Cmd) calls, which skipped Write and kept everything
// (found when a test printed 3 MB and got all of it).
type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
	// cut: something past the limit was dropped.
	cut bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.limit - b.buf.Len(); room < len(p) {
		if room > 0 {
			b.buf.Write(p[:room])
		}
		b.cut = true
		return len(p), nil
	}
	return b.buf.Write(p)
}

func (b *limitedBuffer) String() string { return b.buf.String() }

// sshDropped is what lmice says for an SSH run that ended with 255 and
// no message.
const sshDropped = "the SSH connection ended without a message (exit 255); the device or the network may have dropped it, try again"

// oneMachine is the machine -d names, or this device (lmice services and
// ports read one at a time).
func oneMachine(opts cli.Options) (string, Machine, error) {
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return "", Machine{}, err
	}
	targets, err := machinesFor(this, machines, opts)
	if err != nil {
		return "", Machine{}, err
	}
	return this, targets[0], nil
}

// wholeAnswer is a probe's answer from the machine (sh, or ps on a
// Windows PC), whole. An answer cut short by the time or size limit is an
// error: lmice showed what had come so far as if it were all.
func wholeAnswer(m Machine, this, sh, ps string, timeout time.Duration) (string, error) {
	output, r, err := scriptOn(m, this, sh, ps, timeout)
	if err == nil && (r.TimedOut || r.Truncated) {
		lines := rustLines(output)
		return "", fmt.Errorf("%s: %s", m.ID, lines[len(lines)-1])
	}
	return output, err
}

// scriptOn runs a script on the machine as lmice's everyday operations
// did (services, ports): sh here and on a Linux or macOS device or server,
// the PowerShell twin on a Windows PC, within timeout. It returns what it
// printed, stdout then stderr (with a line when the time or size limit cut
// it short), and how the run ended; the error says why the machine could
// not be reached.
func scriptOn(m Machine, this, sh, ps string, timeout time.Duration) (string, ran, error) {
	if m.ID != this && m.Kind != "server" && m.leftAlone() != "" {
		return "", ran{}, fmt.Errorf("%s: %s", m.ID, m.leftAlone())
	}
	argv, stdin := []string{"sh", "-s"}, shellBlock(sh)
	if m.Windows {
		argv, stdin = windowsCommandOn(m, this, ps)
	}
	stdout, stderr, r, err := commandOn(m, this, argv, stdin, timeout)
	if err != nil {
		return "", r, err
	}
	return stdout + stderr, r, nil
}

// commandOn is scriptOn for a command line of the caller's own: stdout and
// stderr apart, with the same limits, notes and refusals.
func commandOn(m Machine, this string, argv []string, stdin string, timeout time.Duration) (string, string, ran, error) {
	return ranOutput(m, this, runOn(m, this, argv, stdin, timeout))
}

// ranOutput judges a run on m as scriptOn does: stdout and stderr apart (a
// PC's line ends made \n), SSH's own noise out, a note where the time or
// size limit cut it short, and an error for a machine that could not be
// reached or is locked. A lmice.exe-first read on a PC (exefirst.go) is
// judged by it too.
func ranOutput(m Machine, this string, r ran) (string, string, ran, error) {
	if !r.Started {
		return "", "", r, fmt.Errorf("%s: %v", m.ID, r.Err)
	}
	stdout, stderr := r.Stdout, r.Stderr
	if m.Windows {
		stdout, stderr = strings.ReplaceAll(stdout, "\r\n", "\n"), strings.ReplaceAll(stderr, "\r\n", "\n")
	}
	if m.ID != this {
		stderr = quietSSH(stderr)
	}
	if r.TimedOut {
		stderr += "\nlmice stopped the remote command after its time limit."
	}
	if r.Truncated {
		stderr += "\nlmice truncated remote command output at its safety limit."
	}
	if m.Windows && strings.HasPrefix(strings.TrimLeftFunc(stdout, unicode.IsSpace), "locked:") {
		return "", "", r, fmt.Errorf("%s is locked (lmice access off); unlock it: lmice windows ssh on --device %s", m.ID, m.ID)
	}
	if m.ID != this && r.Code == 255 {
		detail := strings.TrimSpace(stderr)
		if detail == "" {
			detail = sshDropped
		}
		return "", "", r, fmt.Errorf("%s: %s", m.ID, detail)
	}
	return stdout, stderr, r, nil
}

// clean: the run ended with exit 0, within its time and size limits.
func (r ran) clean() bool { return r.Err == nil && !r.TimedOut && !r.Truncated }

// rustLines splits text into lines as lmice's Rust side read them: at \n,
// with a \r before it dropped too, and no empty line after a final \n.
func rustLines(text string) []string {
	if text == "" {
		return nil
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	last := len(lines) - 1
	for i := range lines {
		// A final line without \n keeps its \r, as Rust's lines() does.
		if i < last || strings.HasSuffix(text, "\n") {
			lines[i] = strings.TrimSuffix(lines[i], "\r")
		}
	}
	return lines
}

// reportProbe is how a command whose report names each machine's state
// (inventory, hardware) reads a machine, as lmice's Rust side did for them.
type reportProbe struct {
	// local is the Go probe for this device; without one, or where it says
	// noGoProbe, the shell probe answers here.
	local func() ([]string, error)
	// shell is the shell probe for this device, remote the script for
	// another Linux or macOS machine, windows the PowerShell for a Windows PC.
	shell, remote, windows string
	timeout                time.Duration
}

// reportAnswer runs the probe that fits the machine. It returns the probe's
// answer, or a status and why: offline when the machine could not be
// reached (a Windows PC that is locked too, as lmice said), error when the
// probe could not run here or its answer was cut short by its time or size
// limit (lmice read what had come so far as if it were all).
func reportAnswer(m Machine, this string, p reportProbe) (answer, status, detail string) {
	switch {
	case m.Refused != "":
		return "", "refused", m.Refused
	case m.Windows:
		if m.leftAlone() != "" {
			return "", "offline", m.ID + ": " + m.leftAlone()
		}
		argv, stdin := windowsCommandOn(m, this, p.windows)
		return windowsReport(m, runOn(m, this, argv, stdin, p.timeout))
	case m.Kind == "server":
		return serverReport(m, runOn(m, this, []string{"sh", "-s"}, shellBlock(p.remote), p.timeout))
	case m.ID == this:
		if p.local != nil {
			facts, err := p.local()
			if err == nil {
				return strings.Join(facts, "\n") + "\n", "", ""
			}
			if !errors.As(err, new(noGoProbe)) {
				return "", "error", err.Error()
			}
		}
		r := runOn(m, this, []string{"sh", "-s"}, shellBlock(p.shell), p.timeout)
		if !r.Started {
			return "", "error", r.Err.Error()
		}
		if note := cutShort(r); note != "" {
			return "", "error", note
		}
		return r.Stdout, "", ""
	case m.leftAlone() != "":
		return "", "offline", m.leftAlone()
	}
	return deviceReport(runOn(m, this, []string{"sh", "-s"}, shellBlock(p.remote), p.timeout))
}

// cutShort is lmice's line for an answer its time or size limit cut short,
// or "".
func cutShort(r ran) string {
	switch {
	case r.TimedOut:
		return "lmice stopped the remote command after its time limit."
	case r.Truncated:
		return "lmice truncated remote command output at its safety limit."
	}
	return ""
}

// deviceReport judges a fleet device's run as lmice's fleet exec did for
// these reports: 255 (SSH could not reach it) or no answer at all is
// offline, with the first line SSH said.
func deviceReport(r ran) (string, string, string) {
	if !r.Started {
		return "", "offline", r.Err.Error()
	}
	note := cutShort(r)
	if r.Code == 255 || note == "" && strings.TrimSpace(r.Stdout) == "" {
		first := "no answer"
		if lines := rustLines(quietSSH(r.Stderr)); len(lines) > 0 {
			first = lines[0]
		}
		return "", "offline", first
	}
	if note != "" {
		return "", "error", note
	}
	return r.Stdout, "", ""
}

// serverReport judges a server's run over its SSH alias as lmice did: any
// failure is offline, with everything it printed; the answer is stdout
// then stderr.
func serverReport(m Machine, r ran) (string, string, string) {
	switch {
	case !r.Started:
		return "", "offline", r.Err.Error()
	case r.TimedOut:
		return "", "offline", m.ID + ": timed out"
	case r.Truncated:
		return "", "error", cutShort(r)
	case r.Err != nil:
		return "", "offline", strings.TrimSpace(r.Stdout + r.Stderr)
	}
	return r.Stdout + r.Stderr, "", ""
}

// windowsReport judges a Windows PC's PowerShell run as lmice did: locked
// (LinuxMice access off, ADR 0084) and 255 are offline; the answer is
// stdout then stderr.
func windowsReport(m Machine, r ran) (string, string, string) {
	if !r.Started {
		return "", "offline", m.ID + ": " + r.Err.Error()
	}
	stdout := strings.ReplaceAll(r.Stdout, "\r\n", "\n")
	stderr := quietSSH(strings.ReplaceAll(r.Stderr, "\r\n", "\n"))
	if strings.HasPrefix(strings.TrimLeftFunc(stdout, unicode.IsSpace), "locked:") {
		return "", "offline", fmt.Sprintf("%s is locked (lmice access off); unlock it: lmice windows ssh on --device %s", m.ID, m.ID)
	}
	if r.Code == 255 {
		return "", "offline", m.ID + ": " + strings.TrimSpace(stderr)
	}
	if note := cutShort(r); note != "" {
		return "", "error", note
	}
	return stdout + stderr, "", ""
}

// reportTargets are the machines a report reads: this device without -d,
// the ones -d names, and with --fleet every fleet device (and the servers
// when servers is set) whatever -d says, as lmice read them.
func reportTargets(opts cli.Options, servers bool) (string, []Machine, error) {
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return "", nil, err
	}
	if !opts.Fleet {
		targets, err := machinesFor(this, machines, opts)
		return this, targets, err
	}
	var targets []Machine
	for _, m := range machines {
		if servers || m.Kind != "server" {
			targets = append(targets, m)
		}
	}
	return this, targets, nil
}

// eachMachine runs read for every machine at once and returns the answers
// in the machines' order.
func eachMachine[T any](machines []Machine, read func(Machine) T) []T {
	answers := make([]T, len(machines))
	var wg sync.WaitGroup
	for i, m := range machines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			answers[i] = read(m)
		}()
	}
	wg.Wait()
	return answers
}
