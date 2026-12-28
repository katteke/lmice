package main

// The fleet file's checkouts kept pulled on a device by itself, fast-forward
// only, never over local changes or local commits (extends lmice checkouts,
// ADR 0075). `lmice checkouts`
// itself (the look and `update`) is the Rust lmice's (crates/lmice/src/
// features/checkouts.rs); it hands `schedule` and `pull` to here.
//
//	lmice checkouts schedule on|off [-d D] [-y|-n]
//	lmice checkouts pull          what the job runs: this device's entries
//
// Linux: the job helper's (jobs.go) lmice-checkouts.timer, hourly with a
// random delay, caught up after the machine was off, running `lmice-go
// checkouts pull`: the integration that answers git.checkouts.update
// (lmice integrations names it) fast-forwards what is safely behind, never over local changes
// or local commits. A Windows PC: a Task Scheduler task, lmice-checkouts,
// for its signed-in user, at sign-in after 2 minutes (the network and
// Tailscale first) and every hour while signed in, running that
// integration's own Windows build in the user's own session through
// `conhost.exe --headless` (no window, and not the SSH session where git's
// fetch through Windows' ssh.exe hangs, see sshpipe_windows.go). The PC's
// paths are
// the controller's fleet file's, written into the task when it is switched
// on; switching on again rewrites it. Off stops it and keeps what it wrote.

import (
	"cmp"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

const (
	checkoutsUsage   = "lmice checkouts schedule on|off [-d D] [-y|-n]; lmice checkouts pull (what the job runs); " + checkoutsEditUsage + "; " + originUsage
	checkoutsUpdate  = "git.checkouts.update"
	checkoutsTask    = "lmice-checkouts"
	checkoutsAgent   = "com.linuxmice.checkouts"
	checkoutsTimeout = 2 * time.Minute
)

// cmdCheckouts is `lmice checkouts` in the command table (main.go): its help and how it runs.
var cmdCheckouts = Command{
	Name:    "checkouts",
	About:   "The fleet file's checkouts kept pulled on a device by itself, fast-forward only (never over local changes or local commits): a Linux device's hourly user timer, a Mac's hourly launchd agent (com.linuxmice.checkouts), a Windows PC's task at its user's sign-in and every hour in that user's own session; and where they push and pull (origin): GitHub for a repository that is on GitHub, the old Forgejo address kept as the remote forgejo, the Forgejo copy of GitHub while GitHub is down and back again, nothing made on the copy dropped (ADR 0140); the look and update are lmice checkouts' own (the Rust lmice); hygiene (where lmice is its Go part alone) is every checkout against its repository's rule as the git integration's scan last kept said it (work left lying around, a remote the rule forbids, personal data that reached a remote, fetches refused), which Attention reads; hygiene scan asks the integration again (minutes the first time) and keeps its answer; add and remove change a device's checkouts in the fleet file, so nobody edits it by hand",
	Example: "lmice checkouts add myrepo -d laptop -n; lmice checkouts add myrepo -d laptop -y; lmice checkouts add ~/src/app -d laptop -y; lmice checkouts remove myrepo -d laptop -y; lmice checkouts schedule on -n; lmice checkouts schedule on -d PC -y; lmice checkouts schedule off -d D -y; lmice checkouts origin; lmice checkouts origin github -n; lmice checkouts origin github --fleet -n; lmice checkouts origin mirror ~/src/app -y; lmice checkouts origin github -d D -y; lmice checkouts hygiene; lmice checkouts hygiene scan -o json",
	Changes: true,
	// It pulls checkouts on the device itself; nothing leaves it.
	Data:    dataSettings,
	words:   true,
	options: "Options: schedule on|off [-d D]: the device's job (Linux: lmice-checkouts.timer, hourly; macOS: launchd agent com.linuxmice.checkouts, hourly and at login, its paths the fleet file's when switched on; a Windows PC: the task lmice-checkouts, at sign-in after 2 minutes and every hour, its paths the fleet file's when switched on), -y, -n; pull: this device's checkouts now (what the Linux job runs)\nadd|remove REPO -d D: D's checkouts = [...] in the fleet file gains or loses one entry, nothing else in the file changes; REPO is ~/path or windows:~/path, or a name: the path the fleet's other checkouts give a folder of that name, else a repository of [setup.repos] in checkout_root (~/Documents/github unless set); refused for a device or repository the fleet file does not know, an entry D lists already (add) or does not list (remove); -n prints the line before and after, -y writes it (where lmice.toml holds the fleet, the file before kept as lmice.toml.bak-DATE), records it in lmice changes and names the next step, lmice checkouts update -d D; -o json\norigin: where each checkout points (github, mirror, forgejo, other), read without the network, and old where its origin is an archived working repository (Forgejo's API, with lmice github mirror's token, on the controller); origin github: a checkout on the Forgejo working organization whose repository is on GitHub gets GitHub as origin, the old address kept as the remote forgejo with its branches (refused while a Forgejo branch the checkout follows has commits GitHub lacks; other Forgejo-only branches and local commits are named and kept); a checkout on the Forgejo copy goes back to GitHub after the copy's new commits are pushed there (fast-forward, through the push check; a branch both moved is refused and stays on the copy); origin mirror (GitHub down, or no GitHub sign-in): a checkout on GitHub points at its copy in the mirror organization, GitHub's address kept as the remote github; one on the working organization too where the copy exists, the old address kept as the remote forgejo (refused while a branch it follows has commits the copy lacks). PATH...: these checkouts of this device, else the fleet file's; -d D (repeatable), --fleet: each device by its own lmice-go (not a Windows PC: run it there); -n: the plan (it fetches to compare; no remote or setting changes), -y; -o json. Settings: github.toml's owners, [forgejo] work and org, and ssh (GitHub's SSH target, default git@github.com), or --owner NAME (repeatable), --work ORG, --org ORG, --github-ssh TARGET\n",
	run:     runCheckouts,
}

func runCheckouts(opts cli.Options, out io.Writer) error {
	rest := opts.Rest
	switch {
	case len(rest) == 2 && rest[0] == "schedule" && (rest[1] == "on" || rest[1] == "off"):
		return checkoutsSchedule(opts, out, rest[1] == "on")
	case platform.NativeWindows && len(rest) == 0 && !opts.Fleet && onlyThis(opts.Devices):
		// The look on lmice.exe, for this PC (checkoutslook.go).
		return checkoutsLook(opts, out, checkoutsRead)
	case platform.NativeWindows && len(rest) == 1 && rest[0] == "cached" && !opts.Fleet && onlyThis(opts.Devices):
		// The same as of the last fetch, nothing fetched (Attention's).
		return checkoutsLook(opts, out, checkoutsCached)
	case platform.NativeWindows && len(rest) == 1 && rest[0] == "update" && !opts.Fleet && onlyThis(opts.Devices):
		return checkoutsLook(opts, out, checkoutsUpdate)
	case !platform.NativeWindows && len(rest) == 0:
		return runCheckoutsFleet(opts, out, false)
	case !platform.NativeWindows && len(rest) == 1 && rest[0] == "update":
		return runCheckoutsFleet(opts, out, true)
	case len(rest) >= 1 && rest[0] == "hygiene" && (len(rest) == 1 || len(rest) == 2 && rest[1] == "scan") && !opts.Fleet && onlyThis(opts.Devices):
		// Every checkout against its rule, as the git integration's scan
		// last kept said (hygiene.go); scan asks it again first.
		return runCheckoutsHygiene(opts, out, len(rest) == 2)
	case len(rest) >= 1 && rest[0] == "origin":
		return runCheckoutsOrigin(opts, out, rest[1:])
	case len(rest) >= 1 && (rest[0] == "add" || rest[0] == "remove"):
		// A device's checkouts in the fleet file (checkoutsedit.go).
		return runCheckoutsEdit(opts, out, rest[0], rest[1:])
	case len(rest) == 1 && rest[0] == "pull":
		if opts.Fleet || len(opts.Devices) > 0 {
			return cli.UsageError("lmice checkouts pull pulls this device's checkouts; its job runs it there: " + checkoutsUsage)
		}
		return checkoutsPull(out)
	}
	return cli.UsageError(fmt.Sprintf("lmice checkouts: unexpected %q (the look and update are lmice's own: lmice checkouts [cached|update] [-d D]; lmice checkouts hygiene [scan]; %s)", strings.Join(rest, " "), checkoutsUsage))
}

// checkoutPath is a fleet file entry this job pulls: `~/path` with only
// plain path characters, as the Rust lmice's parse_entry reads it; a
// `windows:` entry (a WSL device's Windows side) is not this device's own.
func checkoutPath(entry string) (string, bool) {
	rest, ok := strings.CutPrefix(entry, "~/")
	if !ok || rest == "" {
		return "", false
	}
	for _, part := range strings.Split(rest, "/") {
		if part == "" || part == ".." {
			return "", false
		}
	}
	for _, c := range rest {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-_./ ", c)) {
			return "", false
		}
	}
	return entry, true
}

// fleetCheckouts is the fleet file's `checkouts = [...]` of one device
// (on one line or several), each checked by checkoutPath; err names an
// entry it refuses.
func fleetCheckouts(text, device string) ([]string, error) {
	devices, err := fleetDecode(text)
	if err != nil {
		return nil, fmt.Errorf("the fleet file: %w", err)
	}
	for _, d := range devices {
		if d.Name != device {
			continue
		}
		var paths []string
		for _, e := range d.Checkouts {
			p, ok := checkoutPath(e)
			if !ok {
				return nil, fmt.Errorf("%s's checkout %q: this job pulls ~/path entries with plain path characters (windows:~/path is a WSL device's Windows side)", device, e)
			}
			paths = append(paths, p)
		}
		return paths, nil
	}
	return nil, nil
}

// checkoutsOf is the fleet file's checkouts for device, refusing none.
func checkoutsOf(device string) ([]string, error) {
	text := listFleetFile()
	if text == "" {
		return nil, errors.New("no fleet file here (~/.config/linuxmice/fleet): the checkouts are listed there")
	}
	paths, err := fleetCheckouts(text, device)
	if err == nil && len(paths) == 0 {
		err = fmt.Errorf("the fleet file lists no checkouts for %s (checkouts = [\"~/path\"] in its [[device]])", device)
	}
	return paths, err
}

// checkoutsSchedule switches the job on one device: a Windows PC's task
// from here (this PC or over its SSH), a Mac's launchd agent from here
// (this Mac or over its SSH), a Linux device's timer as every lmice-go job
// (scheduleCommand).
func checkoutsSchedule(opts cli.Options, out io.Writer, on bool) error {
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("lmice checkouts schedule switches one device at a time: -d D")
	}
	if len(opts.Devices) == 0 && runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		return scheduleCommand(opts, out, "checkouts", on, checkoutsJob)
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	m := Machine{ID: this, Windows: runtime.GOOS == "windows"}
	if len(opts.Devices) == 1 && opts.Devices[0] != this {
		if m, err = findMachine(machines, opts.Devices[0]); err != nil {
			return err
		}
	}
	switch {
	case m.Windows:
		return checkoutsTaskSwitch(opts, out, m, this, on)
	case machineIsMac(m, this):
		return checkoutsMacSwitch(opts, out, m, this, on)
	default:
		return scheduleCommand(opts, out, "checkouts", on, checkoutsJob)
	}
}

// machineIsMac reports whether m is a macOS device: this host when running on
// darwin, or a fleet file entry whose os is "macos"/"darwin" or whose home is
// under /Users/ (macOS's home directory root).
func machineIsMac(m Machine, this string) bool {
	if m.ID == this {
		return runtime.GOOS == "darwin"
	}
	devices, _ := fleetDecode(listFleetFile())
	for _, f := range devices {
		if f.Name == m.ID {
			return strings.EqualFold(f.OS, "macos") || strings.EqualFold(f.OS, "darwin") || strings.HasPrefix(f.Home, "/Users/")
		}
	}
	return false
}

// checkoutsJob is the Linux job: `lmice-go checkouts pull` every hour.
func checkoutsJob(home string) (job, error) {
	paths, err := checkoutsOf(platform.DeviceName(""))
	if err != nil {
		return job{}, err
	}
	return job{
		Name:     "checkouts",
		Does:     "pull the fleet file's checkouts on this device, fast-forward only (lmice checkouts pull)",
		When:     "pull the fleet file's checkouts every hour (lmice checkouts schedule)",
		Args:     []string{"checkouts", "pull"},
		Calendar: "hourly",
		Spread:   10 * time.Minute,
		Service:  "NoNewPrivileges=yes\nTimeoutStartSec=15min\n",
		Ask:      fmt.Sprintf("Pull the fleet file's %d checkout(s) on this device every hour, as this account (fast-forward only: never over local changes or local commits)? Writes lmice-checkouts.service and lmice-checkouts.timer.", len(paths)),
	}, nil
}

// checkoutsPull fast-forwards this device's checkouts through the
// integration that answers git.checkouts.update, its own output shown.
func checkoutsPull(out io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	paths, err := checkoutsOf(platform.DeviceName(""))
	if err != nil {
		return err
	}
	a, ok := bridgeFor(componentsDir(), checkoutsUpdate, disabledIntegrations(home))
	if !ok {
		return fmt.Errorf("nothing answers %s here (git management is off or not installed): lmice integrations names what does", checkoutsUpdate)
	}
	program := findProgram(home, a.Command)
	if program == "" {
		return fmt.Errorf("%s is not installed here: %s", a.Command, cmp.Or(a.Install, "lmice tools roll "+a.Command))
	}
	cmd := exec.Command(program, append(append([]string{}, a.Words...), paths...)...)
	cmd.Stdout, cmd.Stderr = out, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %v", a.Command, strings.Join(a.Words, " "), err)
	}
	return nil
}

// findProgram is a command on PATH, else beside the lmice running now, else
// in the folders lmice installs to (a timer's PATH is short).
func findProgram(home, name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	// Beside the lmice running now first, as integrationProgram looks: a
	// Windows PC's install site puts a product's programs beside lmice.exe.
	dirs := []string{}
	if dir := besideLmice(); dir != "" {
		dirs = append(dirs, dir)
	}
	for _, dir := range []string{".local/bin", "go/bin", ".cargo/bin"} {
		dirs = append(dirs, filepath.Join(home, dir))
	}
	for _, dir := range dirs {
		p := filepath.Join(dir, name)
		if runtime.GOOS == "windows" {
			// Windows keeps no execute bit: a program is its .exe.
			if info, err := os.Stat(p + ".exe"); err == nil && !info.IsDir() {
				return p + ".exe"
			}
			continue
		}
		if info, err := os.Stat(p); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

// checkoutsTaskSwitch registers (or turns off) a Windows PC's task, after
// the one question, and records it.
func checkoutsTaskSwitch(opts cli.Options, out io.Writer, m Machine, this string, on bool) (err error) {
	if m.ID != this && m.leftAlone() != "" {
		return fmt.Errorf("%s: %s", m.ID, m.leftAlone())
	}
	if m.Refused != "" {
		return errors.New(m.Refused)
	}
	a, ok := bridgeFor(componentsDir(), checkoutsUpdate, nil)
	if !ok {
		return fmt.Errorf("nothing answers %s in this lmice's integrations", checkoutsUpdate)
	}
	var question, script string
	if on {
		paths, err := checkoutsOf(m.ID)
		if err != nil {
			return err
		}
		script = checkoutsTaskFor(true, a.Command, a.Words, paths)
		question = fmt.Sprintf("Pull %s's %d checkout(s) when its user signs in (after 2 minutes) and every hour while signed in, in that user's own session (%s %s, fast-forward only)? Registers the task %s there; switching on again rewrites it.", m.ID, len(paths), a.Command, strings.Join(a.Words, " "), checkoutsTask)
	} else {
		script = checkoutsTaskFor(false, a.Command, nil, nil)
		question = fmt.Sprintf("Turn the task %s off on %s? It stays registered, disabled.", checkoutsTask, m.ID)
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	state := map[bool]string{true: "on", false: "off"}[on]
	defer func() {
		changes.Record("checkouts.schedule."+state, changes.Command(os.Args[1:]), question, m.ID, err)
	}()
	output, _, err := scriptOn(m, this, "", script, checkoutsTimeout)
	if err != nil {
		return err
	}
	return checkoutsTaskAnswer(out, m.ID, a, on, output)
}

// checkoutsTaskAnswer reads the task script's one line.
func checkoutsTaskAnswer(out io.Writer, device string, a bridgeAnswer, on bool, output string) error {
	for _, line := range strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "missing":
			return fmt.Errorf("%s has no %s: %s", device, a.Command, strings.ReplaceAll(cmp.Or(a.InstallWindows, a.Install), "{device}", device))
		case line == "absent":
			fmt.Fprintf(out, "checkouts off: %s has no task %s\n", device, checkoutsTask)
			return nil
		case strings.HasPrefix(line, "error="):
			return fmt.Errorf("%s: %s", device, strings.TrimPrefix(line, "error="))
		case strings.HasPrefix(line, "ok="):
			if on {
				fmt.Fprintf(out, "checkouts on: %s pulls its checkouts at sign-in and every hour (task %s, %s)\n", device, checkoutsTask, strings.TrimPrefix(line, "ok="))
			} else {
				fmt.Fprintf(out, "checkouts off: task %s on %s is disabled (lmice checkouts schedule on -d %s turns it on again)\n", checkoutsTask, device, device)
			}
			return nil
		}
	}
	return fmt.Errorf("%s: no answer lmice can read: %s", device, firstLine(output))
}

//go:embed checkouts-task.ps1
var checkoutsTaskPs1 string

// checkoutsTaskFor is checkouts-task.ps1 filled in: on or off, the git
// integration's command (a plain name: bridgeIn checks it) and, for on, the
// task's XML (checkoutsTaskXML). Its comment lines stay here, as
// reach-key.ps1's do.
func checkoutsTaskFor(on bool, command string, words, paths []string) string {
	var code []string
	for _, line := range strings.Split(checkoutsTaskPs1, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			code = append(code, line)
		}
	}
	s := strings.Replace(strings.Join(code, "\n"), "@ON@", map[bool]string{true: "$true", false: "$false"}[on], 1)
	s = strings.Replace(s, "@COMMAND@", command, 1)
	// Off never reads the XML; the here-string still holds a line, as one
	// with a blank line in it cannot go on stdin (powershellStdin).
	xml := "off"
	if on {
		xml = strings.TrimSuffix(checkoutsTaskXML(words, paths), "\n")
	}
	return strings.Replace(s, "@XML@", xml, 1)
}

// checkoutsTaskXML is the task, with __USER__, __CONHOST__ and __PROGRAM__
// filled in on the PC (escaped there). The words and paths are plain
// (checkoutPath; a component's words are plain names), so none needs
// escaping in XML; each path goes in quotes, as it may hold a space.
func checkoutsTaskXML(words, paths []string) string {
	args := `--headless "__PROGRAM__"`
	for _, w := range words {
		args += " " + w
	}
	for _, p := range paths {
		args += ` "` + p + `"`
	}
	return taskXML(schedTask{
		About:      "lmice checkouts: pulls the git checkouts the fleet file lists for this PC at sign-in and every hour, fast-forward only (never over local changes or local commits). lmice checkouts schedule off -d PC turns it off.",
		User:       "__USER__",
		Start:      "__START__",
		Every:      "PT1H",
		LogonFirst: true,
		LogonDelay: "PT2M",
		Limit:      "PT30M",
		Command:    "__CONHOST__",
		Args:       args,
	})
}

// checkoutsAgentPlist is the macOS LaunchAgent that pulls this device's
// checkouts every hour and at login, invoking the integration binary directly
// (no /bin/sh wrapper, so macOS TCC attributes ~/Documents access to the
// signed binary rather than com.apple.sh) and writing output to
// ~/Library/Logs/lmice-checkouts.log. program and home are absolute paths
// (or placeholders substituted by checkoutsAgentScript on the Mac).
func checkoutsAgentPlist(program, home string, words, paths []string) string {
	home = strings.TrimRight(home, "/")
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + checkoutsAgent + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + xmlEscape(program) + `</string>
`)
	for _, w := range words {
		b.WriteString("\t\t<string>" + xmlEscape(w) + "</string>\n")
	}
	for _, p := range paths {
		expanded := p
		if rest, ok := strings.CutPrefix(p, "~/"); ok {
			expanded = home + "/" + rest
		}
		b.WriteString("\t\t<string>" + xmlEscape(expanded) + "</string>\n")
	}
	b.WriteString(`	</array>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>` + xmlEscape(home+"/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin") + `</string>
	</dict>
	<key>StandardOutPath</key>
	<string>` + xmlEscape(home+"/Library/Logs/lmice-checkouts.log") + `</string>
	<key>StandardErrorPath</key>
	<string>` + xmlEscape(home+"/Library/Logs/lmice-checkouts.log") + `</string>
	<key>StartInterval</key>
	<integer>3600</integer>
	<key>RunAtLoad</key>
	<true/>
	<key>ProcessType</key>
	<string>Background</string>
	<key>LowPriorityIO</key>
	<true/>
	<key>Nice</key>
	<integer>10</integer>
</dict>
</plist>
`)
	return b.String()
}

// checkoutsAgentScript installs/enables or disables the macOS LaunchAgent.
// Overwriting a differing plist keeps a .bak-DATE copy first; off disables
// and unloads it while keeping the file, matching toolsschedule.go.
func checkoutsAgentScript(on bool, command string, words, paths []string, date string) string {
	path := "$HOME/Library/LaunchAgents/" + checkoutsAgent + ".plist"
	if !on {
		return `[ "$(uname -s)" = Darwin ] || { echo "error=notmac"; exit 0; }
command -v launchctl >/dev/null 2>&1 || { echo "error=no launchctl here"; exit 0; }
p="` + path + `"
if [ ! -f "$p" ]; then echo "absent"; exit 0; fi
u=$(id -u)
launchctl bootout "gui/$u/` + checkoutsAgent + `" 2>/dev/null || true
launchctl disable "gui/$u/` + checkoutsAgent + `" 2>/dev/null || true
echo "off"
`
	}
	return `[ "$(uname -s)" = Darwin ] || { echo "error=notmac"; exit 0; }
command -v launchctl >/dev/null 2>&1 || { echo "error=no launchctl here"; exit 0; }
PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:$PATH"; export PATH
p_cmd=$(command -v ` + command + ` 2>/dev/null)
[ -n "$p_cmd" ] || for c in "$HOME/.local/bin/` + command + `" "$HOME/go/bin/` + command + `" "$HOME/.cargo/bin/` + command + `"; do [ -x "$c" ] && p_cmd="$c" && break; done
[ -n "$p_cmd" ] || { echo "missing"; exit 0; }
if [ -L "$p_cmd" ]; then
  t=$(readlink "$p_cmd" 2>/dev/null || true)
  case "$t" in
    /*/.local/opt/*) [ -x "$t" ] && p_cmd="$t" ;;
    ../*) d=$(dirname "$p_cmd"); r="$(cd "$d/$(dirname "$t")" 2>/dev/null && pwd)/$(basename "$t")"; case "$r" in */.local/opt/*) [ -x "$r" ] && p_cmd="$r" ;; esac ;;
  esac
fi
p_esc=$(printf '%s' "$p_cmd" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g')
h_esc=$(printf '%s' "${HOME%/}" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g')
mkdir -p "$HOME/Library/LaunchAgents" "$HOME/Library/Logs"
p="` + path + `"
LMICE_PROG="$p_esc" LMICE_HOME="$h_esc" awk '
  function repl(s, old, new,   i, out, n) {
    out = ""; n = length(old)
    while ((i = index(s, old)) > 0) {
      out = out substr(s, 1, i-1) new
      s = substr(s, i+n)
    }
    return out s
  }
  BEGIN { prog = ENVIRON["LMICE_PROG"]; home = ENVIRON["LMICE_HOME"] }
  {
    if (index($0, "__PROGRAM__") > 0) print repl($0, "__PROGRAM__", prog)
    else print repl($0, "__HOME__", home)
  }' <<'PLIST' > "$p.new"
` + checkoutsAgentPlist("__PROGRAM__", "__HOME__", words, paths) + `PLIST
changed=0
if cmp -s "$p.new" "$p"; then
  rm -f "$p.new"
else
  if [ -e "$p" ]; then b="$p.bak-` + date + `"; [ -e "$b" ] && b="$b-$(date +%H%M%S)"; cp -p "$p" "$b" || { rm -f "$p.new"; echo "error=no backup kept, plist not written"; exit 0; }; fi
  mv -f "$p.new" "$p"
  changed=1
fi
u=$(id -u)
if [ "$changed" = 0 ] && ! launchctl print-disabled "gui/$u" 2>/dev/null | grep -Eq '"` + checkoutsAgent + `" => (true|disabled)' && launchctl print "gui/$u/` + checkoutsAgent + `" >/dev/null 2>&1; then
  echo "current"
  exit 0
fi
launchctl bootout "gui/$u/` + checkoutsAgent + `" 2>/dev/null || true
launchctl enable "gui/$u/` + checkoutsAgent + `" 2>/dev/null || true
if launchctl bootstrap "gui/$u" "$p" 2>/dev/null; then
  echo "loaded"
else
  echo "saved"
fi
`
}

// checkoutsMacSwitch installs (or turns off) a Mac's LaunchAgent after the
// one question, and records it in lmice changes.
func checkoutsMacSwitch(opts cli.Options, out io.Writer, m Machine, this string, on bool) (err error) {
	if m.ID != this && m.leftAlone() != "" {
		return fmt.Errorf("%s: %s", m.ID, m.leftAlone())
	}
	if m.Refused != "" {
		return errors.New(m.Refused)
	}
	a, ok := bridgeFor(componentsDir(), checkoutsUpdate, nil)
	if !ok {
		return fmt.Errorf("nothing answers %s in this lmice's integrations", checkoutsUpdate)
	}
	var question, script string
	if on {
		paths, err := checkoutsOf(m.ID)
		if err != nil {
			return err
		}
		script = checkoutsAgentScript(true, a.Command, a.Words, paths, time.Now().Format("2006-01-02"))
		question = fmt.Sprintf("Pull %s's %d checkout(s) at login and every hour (%s %s, fast-forward only)? Writes ~/Library/LaunchAgents/%s.plist (keeping a .bak-DATE if it differs) and logs to ~/Library/Logs/lmice-checkouts.log.", m.ID, len(paths), a.Command, strings.Join(a.Words, " "), checkoutsAgent)
	} else {
		script = checkoutsAgentScript(false, a.Command, nil, nil, "")
		question = fmt.Sprintf("Turn the launchd agent %s off on %s? It stays in ~/Library/LaunchAgents, disabled.", checkoutsAgent, m.ID)
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	state := map[bool]string{true: "on", false: "off"}[on]
	defer func() {
		changes.Record("checkouts.schedule."+state, changes.Command(os.Args[1:]), question, m.ID, err)
	}()
	output, _, err := scriptOn(m, this, script, "", checkoutsTimeout)
	if err != nil {
		return err
	}
	return checkoutsMacAnswer(out, m.ID, a, on, output)
}

func checkoutsMacAnswer(out io.Writer, device string, a bridgeAnswer, on bool, output string) error {
	for _, line := range strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "missing":
			return fmt.Errorf("%s has no %s: %s", device, a.Command, strings.ReplaceAll(cmp.Or(a.Install, "lmice tools roll "+a.Command), "{device}", device))
		case line == "absent":
			fmt.Fprintf(out, "checkouts off: %s has no launchd agent %s\n", device, checkoutsAgent)
			return nil
		case line == "current":
			fmt.Fprintf(out, "checkouts on: %s's launchd agent %s is current\n", device, checkoutsAgent)
			return nil
		case line == "loaded":
			fmt.Fprintf(out, "checkouts on: %s pulls its checkouts at login and every hour (launchd: %s, ~/Library/Logs/lmice-checkouts.log)\n", device, checkoutsAgent)
			return nil
		case line == "saved":
			fmt.Fprintf(out, "checkouts on: %s's launchd agent %s is saved (nobody is signed in there now, so it loads at the next login)\n", device, checkoutsAgent)
			return nil
		case line == "off":
			fmt.Fprintf(out, "checkouts off: launchd agent %s on %s is disabled (lmice checkouts schedule on -d %s turns it on again)\n", checkoutsAgent, device, device)
			return nil
		case strings.HasPrefix(line, "error="):
			return fmt.Errorf("%s: %s", device, strings.TrimPrefix(line, "error="))
		}
	}
	return fmt.Errorf("%s: no answer lmice can read: %s", device, firstLine(output))
}
