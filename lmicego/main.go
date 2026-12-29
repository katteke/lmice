// lmice: LinuxMice, written in Go (ADR 0102, ADR 0132), on Linux, macOS and
// Windows, standard library first with minimal audited crypto/OS dependencies.
//
// `lmice-go` is kept as a symlink to `lmice` for fleet probes and timers.
// On Windows and macOS lmice runs as a standalone client (platform.GoOnly)
// and forwards fleet commands to a Linux controller when reached.
//
//	lmice-go commands [--format json]   the commands this program has
//	lmice-go describe --device D [--part NAME[,NAME]] [--format json]
//	lmice-go eol [--device D]... [--fleet] [--format json]
//	lmice-go events [--device D]... [--fleet] [--hours N] [--format json]
//	lmice-go health [-d D]... [--fleet] [-o json]
//	lmice-go hold [-d D]... [--for 4h | --until 23:30] [--why TEXT] [-y|-n]; hold off -d D; hold
//	lmice-go intrusion [-d D]... [--fleet] [--days N] [-o json]
//	lmice-go intrusion known SHA256:... --holder TEXT [--anywhere] [-y|-n]
//	lmice-go intrusion known --admin ACCOUNT -d D [--windows] --holder TEXT [-y|-n]
//	lmice-go intrusion known --threat NAME -d D --detected 'YYYY-MM-DD HH:MM' --why TEXT [--windows] [-y|-n]
//	lmice-go ssh [-d D]... [--fleet] [--days N] [-o json]
//	lmice-go ssh allow|revoke SHA256:... -d D [--why TEXT] [-y|-n] (revoke [--user NAME]); ssh keys-only -d D [--why TEXT] [-y|-n]
//	lmice-go server [-d D]... [--fleet] [--private IFACE] [-o json]; server setup [-d D] [--admin NAME] [--root-login no|forced-commands-only] [--step NAME]... [--private IFACE] [--why TEXT] [-y|-n]
//	lmice-go drill [-d D]... [--fleet] [-o json]; drill end -d D [-y|-n]; drill keep -d D [--why TEXT] [-y|-n]
//	lmice-go drill begin -d D --as DEVICE [-y]   run by lmice fleet rebuild --drill
//	lmice-go deps [-d D]... [--fleet] [--refresh] [--advisory ID] [-o json]
//	lmice-go deps fix [-d D]... [--fleet] [--advisory ID | --runtime TOOL] [--all] [--major] [--move-aside] [-n|-y] [-o json]   (depsfix.go)
//	lmice-go probe health [-o json]   run on a machine by lmice health
//	lmice-go probe space [--disk] [-o json]   run on a machine by space and clean
//	lmice-go power [--device D]... [--fleet] [--format json]
//	lmice-go space [-d D]... [--fleet] [--older-than DAYS] [-o json]
//	lmice-go space check --need GB [--path P] [-o json]   exit 4 when less is free (spacetrend.go)
//	lmice-go space trend [-o json]   Attention's disk trend on a Windows PC (spacetrend.go)
//	lmice-go space worktrees [-o json]   agent worktrees and their uncommitted work, for Attention (attentionworktrees.go)
//	lmice-go clean [-d D] [--kind K]... [--older-than DAYS] [-y|-n] [-o json]
//	lmice-go clean --emergency [--auto] [-d D] [-y|-n] [-o json]
//	lmice-go clean schedule on|off [-d D] [-y|-n]   the 5-minute disk check (jobs.go)
//	lmice-go services [-d D] [-o json]
//	lmice-go services logs NAME [-d D] [--lines N] [-o json]
//	lmice-go services restart NAME [-d D] [-y|-n]
//	lmice-go probe services   run on a machine by lmice services
//	lmice-go find [WORDS...] [-o json]   where a service, device or server lives (find.go)
//	lmice-go signins [-o json]; signins scan --program NAME [--unit FILE] PATH... [-o json]   sign-in files a third-party build may not name (signins.go)
//	lmice-go signins decoys DIR -y; signins trace --program NAME --home DIR [--own DIR]... [--unit FILE] LOG   what a traced run touched (signins_trace.go)
//	lmice-go ports [-d D] [-o json]
//	lmice-go probe ports   run on a machine by lmice ports
//	lmice-go inventory [-d D]... [--fleet] [-o json]
//	lmice-go inventory compare A B [-o json]
//	lmice-go inventory runtimes [-d D]... [--fleet] [-o json]
//	lmice-go probe inventory   run on a machine by lmice inventory
//	lmice-go hardware [-d D]... [--fleet] [-o json]
//	lmice-go hardware compare [--price EURO] [-d D]... [-o json]
//	lmice-go power set power-saver|balanced|performance [-d D] [-y|-n]
//	lmice-go tweaks [-d D]... [--fleet] [-o json]
//	lmice-go tweaks note NAME -d D --what TEXT --why TEXT --path P ... [-y]
//	lmice-go tweaks note NAME -d D --drop-path P [-y]   (one path retired, kept as a dated comment)
//	lmice-go debloat [-d D | --fleet] [-o json]; debloat apply ITEM...|--level essential|extra -d D [-n|-y]; debloat undo ITEM...|--all -d D [-n|-y]   (debloat.go)
//	lmice-go router [-d D] [-o json]
//	lmice-go router history [--since 24h] [-o json]
//	lmice-go router watch on|off [-y|-n]
//	lmice-go router sample [-o json]   run by the router watch's timer
//	lmice-go router leases -o json   a reader for lmice lan (lan.toml)
//	lmice-go router wifi split [--name5 NAME] [-y|-n]; router wifi revert [--state FILE] [-y|-n]
//	lmice-go root [-d D]... [--fleet] [-o json]
//	lmice-go root install [-d D] [--for ACCOUNT]... [-y|-n]
//	lmice-go malware [-o json]; malware run [-o json]; malware schedule on|off [-y|-n]
//	lmice-go rootuse [-d D]... [--fleet] [--days N] [-o json]
//	lmice-go sso [-o json]; sso switch APP [--source DIR] [-y|-n]; sso rollback APP [-y|-n]
//	lmice-go tools installer [-d D] [-o json]; tools installer build [--base URL] [--dir DIR] [-y|-n]
//	lmice-go fleet standalone [-o json]; fleet standalone [--local] [--name NAME [--reached OLD]] [--gui] [--releases] [--runs ID]... [--repo OWNER/NAME] [-y|-n]
//	lmice-go fleet code [--os linux|macos|windows] [--minutes N] [-o json] [-y|-n]; fleet asked [let-in NAME | refuse NAME] [-y|-n]   (joincode.go)
//	lmice-go fleet forget NAME [--host-key] [-n|-y] [-o json]   (fleetforget.go)
//	lmice-go fleet rename OLD NEW [--why TEXT] [--machine] [-n|-y] [-o json]   (fleetrename.go)
//	lmice-go ios [-d MAC] [-o json]; ios push|build|install NAME [-d MAC] [...] [-y|-n]; ios setup   (ios.go)
//	lmice-go pages [-o json]; pages fetch [NAME] [--due] [-y|-n]; pages schedule on|off [-d D] [-y|-n]   (pages.go)
//	lmice-go guide [-o json]   lmice.exe's guide on Windows (native.go)
//	lmice conversations pack [-o json] [--exclude TEXT]...   on a Mac: its history's slim copy (conversations.go, conversations_exclude.go)
//
// On Windows this program is lmice.exe, on its own (native.go): this PC as
// a fleet of one, read with PowerShell, and only the commands it has there.
//
// The grammar and exit codes are lmice's (ADR 0111): -d/--device, --fleet,
// -o json, -y approves a change, -n shows its plan; exit 0 done, 1 failed,
// 2 usage error, 3 needs approval, 4 a look found something (after its
// whole answer), and with -o json an error is {"error": {...}} on stdout.
package main

import (
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/vault"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// A release carries its version and Unix commit time. Health and Attention
// use the timestamp to compare installed builds.
var (
	Version   = "dev"
	Committed = ""
)

// userAgent names this program to a public service it asks: lmice/VERSION,
// nothing about who runs it.
func userAgent() string {
	return "lmice/" + Version
}

// Command is one command this program serves as `lmice NAME`.
type Command struct {
	Name  string `json:"name"`
	About string `json:"about"`
	// Details is the rest of its help, in paragraphs, after About's one
	// line: `lmice help NAME` prints both, lists only About.
	Details string `json:"details,omitempty"`
	Example string `json:"example"`
	// Changes says whether it can change anything; what changes asks
	// through approve, the same question as lmice's (ADR 0111).
	Changes bool `json:"changes"`
	// Module is the LinuxMice module it belongs to, "core" for none: filled
	// in from the one table of modules (modules.go), never written here.
	Module string `json:"module"`
	// Data is what it does with a device's data (ADR 0120): machine,
	// settings, shows or moves, as lmice's DATA table; a test fails when a
	// command has none.
	Data string `json:"data"`
	// Words says whether it takes words after its name (`power set X`).
	words bool
	// ownMachine: lmice.exe's (and lmice on macOS's) own command for the
	// machine it runs on, where the Linux lmice has a command of its own or
	// none; the list the Linux lmice's guide reads leaves it out.
	ownMachine bool
	// Systems are where the Go-only lmice runs it on the machine itself:
	// "windows" (lmice.exe), "mac" (lmice on macOS); windowsCommands and
	// macCommands are read from it (native.go).
	Systems []string `json:"-"`
	// Controller: a Go-only controller runs it for other devices itself
	// (controllerCommands, controller.go).
	Controller bool `json:"-"`
	// options are its help's lines for the options it reads itself, each
	// described (ADR 0111); without them the help names the shared ones.
	options string
	run     func(opts cli.Options, out io.Writer) error
}

var commands = []Command{
	cmdPrivate,
	cmdDescribe,
	cmdEol,
	cmdEvents,
	cmdBatch,
	cmdHandover,
	cmdHandoverSystem,
	cmdHold,
	cmdLost,
	cmdIntrusion,
	cmdSsh,
	cmdServer,
	cmdServers,
	cmdTailnet,
	cmdFlows,
	cmdSteps,
	cmdDrill,
	cmdDeps,
	cmdHealth,
	cmdLink,
	cmdWatch,
	cmdStandby,
	cmdPower,
	cmdVpn,
	cmdDebloat,
	cmdTweaks,
	cmdChanges,
	cmdBrowsers,
	cmdWindows,
	cmdConfig,
	cmdApply,
	cmdSetup,
	cmdUpkeep,
	cmdHarden,
	cmdAppdata,
	cmdProcesses,
	cmdSandbox,
	cmdKeys,
	cmdIntegrations,
	cmdSchedules,
	cmdSpace,
	cmdClean,
	cmdServices,
	cmdFind,
	cmdSelfhost,
	cmdSignins,
	cmdPorts,
	cmdInventory,
	cmdHardware,
	cmdRoot,
	cmdVault,
	cmdSecrets,
	cmdMalware,
	cmdHeat,
	cmdCheckouts,
	cmdPages,
	cmdRootuse,
	cmdInbox,
	cmdAgents,
	cmdBackups,
	cmdGithub,
	cmdGuard,
	cmdIdentity,
	cmdApp,
	cmdRescue,
	cmdOrg,
	cmdForgejo,
	cmdSso,
	cmdTools,
	cmdRoll,
	cmdAttention,
	cmdFleet,
	cmdIos,
	cmdNet,
	cmdDesktop,
	cmdDisplay,
	cmdLan,
	cmdHttps,
	cmdCve,
	cmdRemove,
	cmdProjects,
	cmdFiles,
	cmdWorkspace,
	cmdLeave,
	cmdBack,
	cmdOpen,
	cmdSync,
	cmdMcp,
	cmdGui,
	cmdSignin,
	cmdTests,
	cmdUninstall,
	cmdGuide,
	cmdModules,
}

// cmdChanges is `lmice changes` in the command table: its help and how it runs.
func init() {
	for i := range commands {
		switch commands[i].Name {
		case "guide":
			commands[i].run = runLinuxGuide
		case "find":
			commands[i].run = runFind
		}
		commands[i].Module = "core"
		if m := lmiceModuleOf(commands[i].Name); m != nil {
			commands[i].Module = m.ID
		}
		// The lists of command words read from the table (a variable's
		// initializer would loop back to the table through the run
		// functions that read them).
		c := commands[i]
		if slices.Contains(c.Systems, "windows") {
			windowsCommands = append(windowsCommands, c.Name)
		}
		if slices.Contains(c.Systems, "mac") {
			macCommands = append(macCommands, c.Name)
		}
		if c.Controller {
			controllerCommands = append(controllerCommands, c.Name)
		}
	}
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "site-read" {
		// sshd's forced command for a site's read-only account
		// (sitereader.go): nothing else of lmice runs first.
		os.Exit(runSiteRead(os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) >= 2 && os.Args[1] == boxInsideWord {
		// Inside lmice agents box (agentsbox.go): the relay's port, then
		// the tool; nothing else of lmice runs there.
		os.Exit(runBoxInside(os.Args[2:], os.Stderr))
	}
	// Windows' own programs before Git Bash's on PATH (winpath.go).
	useWindowsOwnPath()
	restore := utf8Console()
	// Colour where the console reads it (fleetword.go's colourOn), its
	// mode put back when lmice ends.
	colourBack := colourConsole()
	if clicked(os.Args[1:]) {
		// Started from the Start menu or Explorer: the GUI (click.go).
		_ = runClicked(os.Stdout)
		restore()
		colourBack()
		return
	}
	var err error
	args := os.Args[1:]
	if !platform.GoOnly() {
		args, err = frontDoor(args)
	}
	if err == nil {
		err = run(args, os.Stdout)
	}
	restore()
	code := cli.ExitCode(err)
	// A scheduled job's end, which Task Scheduler cannot see (jobrecord.go).
	recordJobRun(os.Args[1:], code, err, time.Now())
	// A command's own exit code passed on (vault run, sandbox run) is not
	// lmice's: its 3 is no question left unanswered.
	own := errors.As(err, new(cli.CommandExit))
	if err != nil && err != cli.ErrPlanned && err != cli.ErrFound && !errors.As(err, new(cli.RemoteExit)) {
		var said vault.Bare
		bare := errors.As(err, &said)
		// A vault command's JSON already on stdout: its error is said on
		// stderr, as the Rust part's main.rs did.
		jsonOut := wantsJSON(os.Args[1:]) && !said.JSONSaid
		if jsonOut && bare {
			// As the Rust part said it (cli.rs's json_error).
			fmt.Fprintln(os.Stdout, vault.BareJSONHint(code, fleetNamed(err.Error()), vault.BareHint(code, err.Error())))
		} else if jsonOut && !errors.As(err, new(cli.Answered)) {
			// The same shape as lmice's: {"error": {code, exit, message, hint}}.
			var h any
			if text := hint(code); text != "" && !own {
				h = text
			}
			label := map[int]string{1: "failed", 2: "usage", 3: "needs-approval", 4: "found"}[code]
			if own {
				label = "command"
			}
			cli.WriteJSON(os.Stdout, map[string]any{"error": map[string]any{
				"code": label, "exit": code,
				"message": fleetNamed(err.Error()), "hint": h,
			}})
		} else if code == 3 && !own && (!bare || vault.BareHint(code, err.Error()) != "") {
			// The question already said what needs approval.
			fmt.Fprintln(os.Stderr, fleetTag(os.Stderr)+"not done:", hint(code))
		} else if errors.As(err, new(bareError)) || errors.As(err, new(vault.Bare)) {
			// Said as it is, as the Rust part said it (modules.go).
			fmt.Fprintln(os.Stderr, fleetTag(os.Stderr)+fleetNamed(err.Error()))
		} else {
			// A command in it names the fleet, as one typed here must
			// (fleetnamed.go).
			fmt.Fprintln(os.Stderr, fleetTag(os.Stderr)+"error:", fleetNamed(err.Error()))
		}
	}
	colourBack()
	os.Exit(code)
}

func hint(code int) string {
	if code == 3 {
		return "add -y to do it, or run it in a terminal to be asked"
	}
	return ""
}

func wantsJSON(args []string) bool {
	for i, arg := range args {
		if arg == "--" {
			return false
		}
		if arg == "--json" || arg == "--format=json" || arg == "-ojson" || arg == "-o=json" || (arg == "-o" || arg == "--format") && i+1 < len(args) && args[i+1] == "json" {
			return true
		}
	}
	return false
}

// seenWriter is stdout as run hands it to a command: whether anything was
// written to it.
type seenWriter struct {
	w    io.Writer
	seen bool
}

func (s *seenWriter) Write(p []byte) (int, error) {
	s.seen = s.seen || len(p) > 0
	return s.w.Write(p)
}

func run(args []string, out io.Writer) error {
	// A plan under -n -o json is JSON too: approve keeps it, and it is
	// written here when the command printed nothing on stdout itself (its
	// own plan document is the answer when it has one).
	cli.PendingPlan = nil
	// On a machine of several fleets, the fleet word in each lmice command
	// the command prints (fleetnamed.go).
	named := &fleetNamedWriter{w: out}
	seen := &seenWriter{w: named}
	err := runCommand(args, seen)
	if plan := cli.PendingPlan; plan != nil && !seen.seen && (err == nil || errors.Is(err, cli.ErrPlanned)) {
		cli.PendingPlan = nil
		if werr := cli.WriteJSON(seen, plan); werr != nil {
			return werr
		}
	}
	if werr := named.flush(); werr != nil && err == nil {
		return werr
	}
	return err
}

// runCommand answers one command line (run, before its plan).
func runCommand(args []string, out io.Writer) error {
	if !platform.GoOnly() {
		if handled, err := bridgeCommand(args, out); handled {
			return err
		}
	}
	name, opts, err := parseCommandLine(args)
	if err != nil {
		return err
	}
	chosenFleet, fleetScope.scoped, fleetScope.fleet = nil, false, nil
	fleetWordOut, fleetNamedOut = "", false
	cli.ChangeApproved = false
	args, name, opts, err = fleetWordStep(args, name, opts)
	if err != nil {
		return err
	}
	if handled, err := reachForward(name, args, opts); handled {
		return err
	}
	if handled, err := macOwnCommand(name, opts, out); handled {
		return err
	}
	if handled, err := agentsCommand(name, opts, out); handled {
		return err
	}
	if handled, err := windowsOwnCommand(name, opts, out); handled {
		return err
	}
	if handled, err := localCommand(name, opts, out); handled {
		return err
	}
	if handled, err := builtinCommand(name, opts, out); handled {
		return err
	}
	return dispatchCommand(name, args, opts, out)
}

// parseCommandLine reads the command line: its name and options, with lmice's
// own words for a program flag and for `lmice help CMD`.
func parseCommandLine(args []string) (string, cli.Options, error) {
	name, opts, err := cli.ParseExecAware(args)
	if err != nil {
		return "", cli.Options{}, err
	}
	if name == "" && len(opts.Rest) == 1 && opts.Rest[0] == "--version" {
		// parse keeps flags for the command; this one is the program's.
		name, opts.Rest = "version", nil
	}
	if name == "help" && len(opts.Rest) > 0 {
		// lmice help CMD [SUB] is CMD's (or SUB's) own help, as lmice's.
		name, opts.Rest = opts.Rest[0], append(slices.Clone(opts.Rest[1:]), "--help")
	}
	return name, opts, nil
}

// fleetWordStep takes a fleet word off the front of the command line, on a machine
// of several fleets (fleetword.go).
func fleetWordStep(args []string, name string, opts cli.Options) ([]string, string, cli.Options, error) {
	var err error
	if platform.GoOnly() {
		// A machine of several fleets names one in every command, and the
		// command then lives in that fleet alone (fleetword.go).
		if args, name, opts, err = fleetWord(args, name, opts); err != nil {
			return args, name, opts, err
		}
		if name == "help" && len(opts.Rest) > 0 {
			// lmice FLEET help CMD: CMD's own help, as without the word.
			name, opts.Rest = opts.Rest[0], append(slices.Clone(opts.Rest[1:]), "--help")
		}
		if f := chosenFleet; f != nil && f.Kind == "own" && reachWanted(name, opts) && !fleetHere(name, opts) && !ownHere(name, opts) {
			return args, name, opts, fleetStrictRefusal(*f, name)
		}
		if f := chosenFleet; f != nil && f.Kind == "own" && name == "link" {
			return args, name, opts, cli.UsageError(fmt.Sprintf("the link is how a fleet this machine reaches reads it, and %s is this machine's own fleet (no controller to link to): lmice NAME link with the fleet it links to", f.Name))
		}
		// Its output names the fleet in each lmice command it prints, unless
		// that output is not lmice's own words (fleetnamed.go).
		fleetNamedOut = fleetWordOut != "" && !fleetRawOutput(name, opts)
	}
	return args, name, opts, nil
}

// reachForward runs a command with a fleet device's own lmice when it is forwarded
// to a fleet this machine reaches (reach.go); not handled means it runs here.
func reachForward(name string, args []string, opts cli.Options) (bool, error) {
	// Once a fleet is named it decides: its own runs here, a member's as
	// lmice always ran there, a reached fleet's with its controller's lmice
	// (all but the commands that work at this keyboard).
	forward := reachWanted(name, opts) || opts.In != "" && !fleetHere(name, opts)
	if f := chosenFleet; f != nil {
		forward = f.Kind == "member" && reachWanted(name, opts) || f.Kind == "reached" && !fleetHere(name, opts)
	}
	if platform.GoOnly() && forward {
		// A PC that reaches a fleet one way, or a Mac in a fleet, runs this
		// with a fleet device's whole lmice (reach.go), in the fleet that
		// names its device or the one --in names (reachfleets.go); without
		// a reach list it stays a fleet of one.
		fleets, err := reachFleets()
		if err != nil {
			return true, err
		}
		if len(fleets) > 0 {
			if why := reachRefused(name, opts); why != "" {
				return true, errors.New(why)
			}
			if err := controllerHoldRefusal(opts); err != nil {
				return true, err
			}
			f, err := chooseReachFleet(fleets, opts)
			if err != nil {
				return true, err
			}
			if chosenFleet != nil && cli.Terminal(os.Stderr) {
				// At a keyboard, never hidden which fleet answers.
				fmt.Fprintf(os.Stderr, "%slmice %s, with the fleet's own lmice\n", fleetTag(os.Stderr), strings.Join(reachArgs(name, args), " "))
			}
			return true, reachRun(f, reachArgs(name, args), reachWhy(name, opts))
		}
		if opts.In != "" {
			return true, cli.UsageError(fmt.Sprintf("--in %s: this machine reaches no fleet (the reach line, irm https://CONTROLLER:7346/reach | iex, adds one)", opts.In))
		}
	}
	return false, nil
}

// macOwnCommand runs the commands a Mac runs for itself.
func macOwnCommand(name string, opts cli.Options, out io.Writer) (bool, error) {
	if platform.NativeMac {
		// A Mac's own: the pre-push check, the backup check and the pack of
		// its conversation history run here.
		switch {
		case name == "guard" && len(opts.Rest) > 0 && opts.Rest[0] == "push":
			return true, guardPush(opts, out)
		case name == "backups" && len(opts.Rest) > 0 && opts.Rest[0] == "verify":
			return true, backupsVerify(opts, out)
		case name == "conversations" && len(opts.Rest) > 0 && opts.Rest[0] == "pack":
			// The integration that keeps conversation history has no
			// command line on a Mac to pack with (conversations.go).
			return true, runConversationsPack(opts, out)
		}
	}
	return false, nil
}

// agentsCommand runs the commands of this machine's agents box and account, and the
// help of the agents setup.
func agentsCommand(name string, opts cli.Options, out io.Writer) (bool, error) {
	if name == "agents" && len(opts.Rest) > 0 && opts.Rest[0] == "outsider" {
		return true, runOutsider(opts, os.Stdin, out)
	}
	if agentsVoiceAsked(name, opts.Rest) {
		return true, runAgentsVoice(opts, os.Stdin, out)
	}
	if agentsChatAsked(name, opts.Rest) {
		return true, runAgentsChat(opts, os.Stdin, out)
	}
	if agentsBoxAsked(name, opts.Rest) {
		// This machine's own box for an untrusted model (agentsbox.go).
		return true, runAgentsBox(opts, out)
	}
	if agentsAccountAsked(name, opts.Rest) {
		// The agents' own account (agentsaccount.go).
		return true, runAgentsAccount(opts, out)
	}
	if agentsSetupAsked(name, opts.Rest) && cli.WantsHelp(opts.Rest[1:], true) {
		// Its help on every system, though it runs on a Windows PC.
		_, err := io.WriteString(out, agentsSetupHelp)
		return true, err
	}
	return false, nil
}

// windowsOwnCommand runs the commands a Windows PC runs for itself.
func windowsOwnCommand(name string, opts cli.Options, out io.Writer) (bool, error) {
	if platform.NativeWindows && len(opts.Rest) > 0 {
		// A Windows PC's own: the pre-push check of its checkouts
		// (guardpush.go) and its coding agents' setup (agentssetup.go).
		switch {
		case name == "guard" && opts.Rest[0] == "push":
			return true, guardPush(opts, out)
		case agentsSetupAsked(name, opts.Rest):
			return true, runAgentsSetup(opts, out)
		}
	}
	return false, nil
}

// localCommand runs the commands this machine answers for itself: guard actions
// on a Mac, Attention and the vault of a PC.
func localCommand(name string, opts cli.Options, out io.Writer) (bool, error) {
	if platform.NativeMac && name == "guard" && len(opts.Rest) > 0 && opts.Rest[0] == "actions" {
		return true, runGuardActions(opts, out)
	}
	if help := attentionHelp(opts.Rest); name == "attention" && help != "" && cli.WantsHelp(opts.Rest, true) {
		_, err := io.WriteString(out, help)
		return true, err
	}
	if platform.GoOnly() && name == "attention" {
		// This machine's own Attention (attentionlocal.go) and its logbook
		// (attentionlog.go); a fleet device's lmice has the whole one.
		if len(opts.Rest) > 0 && opts.Rest[0] == "log" {
			return true, runAttention(opts, out)
		}
		if len(opts.Rest) > 0 && opts.Rest[0] == "schedule" {
			return true, switchTaskJob(opts, attentionJob, opts.Rest[1:], out)
		}
		if len(opts.Rest) > 0 && opts.Rest[0] == "notify" {
			return true, runAttentionNotify(opts, out)
		}
		return true, runAttentionLocal(opts, out)
	}
	if platform.NativeWindows && name == "vault" {
		// This PC's own vault (internal/vault); a PC of a fleet without one of
		// its own asks the fleet's (reach.go).
		return true, vault.Run(opts, os.Stdin, out)
	}
	if !platform.GoOnly() && name == "vault" && !cli.WantsHelp(opts.Rest, true) {
		// The Linux vault (internal/vault/runlinux.go); --help goes through
		// dispatchCommand's cmdVault so help stays uniform with every command.
		return true, vault.RunLinux(opts, os.Stdin, out)
	}
	return false, nil
}

// builtinCommand runs the commands lmice answers itself (guide, help, version,
// commands and probe); not handled means a command of the list runs.
func builtinCommand(name string, opts cli.Options, out io.Writer) (bool, error) {
	switch name {
	case "guide":
		// lmice.exe and lmice on macOS have guides of their own; on Linux
		// it is the command below (guide.go).
		if platform.GoOnly() {
			return true, runGuide(opts, out)
		}
	case "", "help", "--help", "-h":
		if platform.GoOnly() {
			return true, runGuide(opts, out)
		}
		if filepath.Base(frontDoorName()) != "lmice-go" {
			// lmice's own help (helptext.go).
			return true, runHelp(name == "" && len(opts.Rest) > 0, out)
		}
		fmt.Fprintln(out, "lmice-go: lmice commands written in Go; run them as `lmice NAME`.")
		for _, c := range commands {
			fmt.Fprintf(out, "  lmice %-8s %s\n", c.Name, c.About)
		}
		return true, nil
	case "version", "--version":
		// Installers read the first line. Health also reads the commit time.
		if platform.GoOnly() || filepath.Base(frontDoorName()) != "lmice-go" {
			fmt.Fprintln(out, "lmice", Version)
			if Committed != "" {
				fmt.Fprintln(out, "committed", Committed)
			}
			return true, nil
		}
		fmt.Fprintln(out, "lmice-go", Version)
		return true, nil
	case "commands":
		have := commands
		if !platform.GoOnly() {
			have = nil
			for _, c := range commands {
				if !c.ownMachine {
					have = append(have, c)
				}
			}
		} else {
			have = nil
			for _, c := range commands {
				if slices.Contains(localCommands(), c.Name) {
					have = append(have, c)
				}
			}
		}
		if opts.JSON {
			return true, cli.WriteJSON(out, have)
		}
		for _, c := range have {
			fmt.Fprintf(out, "%s\t%s\t%s\n", c.Name, c.Example, c.About)
		}
		return true, nil
	case "probe":
		// Plumbing lmice runs on a machine, not listed as a command.
		return true, runProbes(opts, out)
	case "micedale":
		return true, cli.UsageError("unknown command \"micedale\": did you mean `lmice gui open`? (`lmice guide` lists them)")
	}
	return false, nil
}

// commandWordsMap caches each built-in command's words flag via init() so
// wantsCommandHelp avoids a package-level initialization cycle with commands.
var commandWordsMap map[string]bool

func init() {
	commandWordsMap = make(map[string]bool, len(commands))
	for _, c := range commands {
		commandWordsMap[c.Name] = c.words
	}
}

// wantsCommandHelp reports whether args ask for a known command's built-in
// help page (compiled in, so it needs no fleet word, controller, or SSH hop).
func wantsCommandHelp(name string, rest []string) bool {
	words, ok := commandWordsMap[name]
	return ok && cli.WantsHelp(rest, words)
}

// dispatchCommand runs a command of the list, or says it is unknown.
func dispatchCommand(name string, args []string, opts cli.Options, out io.Writer) error {
	for _, c := range commands {
		if c.Name == name && cli.WantsHelp(opts.Rest, c.words) {
			options := c.options
			if options == "" {
				options = "Options: -d/--device D (repeatable), --fleet, -o json, -y (approve a change), -n (show its plan, change nothing)\n"
			}
			if sub := helpSub(opts.Rest); sub != "" && c.words {
				// A subcommand's own part of the page (helpsub.go).
				page, ok := subHelpPage(c, sub, options)
				if !ok {
					return cli.UsageError(fmt.Sprintf("lmice %s has no %q: lmice help %s lists what it has", name, sub, name))
				}
				_, err := io.WriteString(out, page)
				return err
			}
			about := c.About
			if c.Details != "" {
				about += "\n\n" + c.Details
			}
			fmt.Fprintf(out, "lmice %s: %s\n\nExamples:\n  %s\n\n%s%s", c.Name, about, strings.ReplaceAll(c.Example, "; ", "\n  "), options, helpExitCodes)
			return nil
		}
	}
	if name == "micedale" {
		return cli.UsageError("unknown command \"micedale\": did you mean `lmice gui open`? (`lmice guide` lists them)")
	}
	if err := onGoOnly(name, opts); err != nil {
		return err
	}
	if why := notControllerRefusal(name, opts); why != "" {
		return errors.New(why)
	}
	if err := controllerKeyRefusal(name, opts); err != nil {
		return err
	}
	for _, c := range commands {
		if c.Name == name {
			if len(opts.Rest) > 0 && !c.words {
				return cli.UsageError(fmt.Sprintf("lmice %s: unexpected %q", name, opts.Rest[0]))
			}
			guarded := c
			guarded.Data = commandData(c, opts.Rest)
			guarded.Name = commandSubject(c, opts.Rest)
			running, runningName = guarded.Data, guarded.Name
			if err := moveGuard(guarded); err != nil {
				return err
			}
			// A PC linked to this device answers through its link.
			if pc, err := linkedTarget(name, opts); err != nil || pc != "" {
				if err != nil {
					return err
				}
				return linkAsk(pc, linkArgs(args, pc), out)
			}
			return c.run(opts, out)
		}
	}
	return cli.UsageError(fmt.Sprintf("unknown command %q: `lmice guide` lists them", name))
}
