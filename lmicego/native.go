package main

// lmice on Windows, native (ADR 0122's addendum): WSL is heavy
// on Windows, so lmice runs there natively.
//
// lmice.exe is this program on its own, built for windows-x86_64: there is
// no Rust lmice beside it, so what lmice-go asks the Rust side elsewhere
// (the fleet list, the fleet file) it answers here, for this PC as a fleet
// of one, and the commands it has on Windows read the PC with Windows' own
// PowerShell (powershell.exe, each reader handed over on its stdin as
// plain text, never through nested quoting or -EncodedCommand): health,
// power, tweaks, intrusion, space, services, ports, inventory and hardware, plus `fleet standalone` (its
// settings in a private GitHub repository), a guide of its own, and
// `desktop` (a fleet device's screen in the PC's browser, desktop.go).
//
// Its settings live where they do on Linux, inside the user's profile:
// %USERPROFILE%\.config\linuxmice (the fleet folder `lmice fleet
// standalone` makes is ...\fleet) and %USERPROFILE%\.local\state\linuxmice.
// Joined to a fleet, the controller reaches the PC over Windows' own
// OpenSSH server and reads it with the same PowerShell readers.
//
// Not on Windows yet: recurring jobs (Task Scheduler, lean rule 8), rolls
// from a controller (`lmice tools roll lmice -d PC`), and every command
// that needs Linux; each says so instead of trying. A PC that reaches a
// fleet one way (reach.go) runs those with the fleet's whole lmice.
//
// lmice on macOS is the same: this program alone, built for darwin-arm64
// on the release host (ADR 0122's addendum: the Go build first, as a Mac
// with little memory needs lmice to take as little RAM as possible). It reads
// the Mac itself with the same probe
// scripts the fleet reads it with (macCommands), checks a push here
// (guardpush.go), proves the backups open with the key a Mac may hold alone
// (backupsverify.go) and packs its conversation history for the nightly
// copy (conversations.go); every other command runs with the whole lmice
// of a fleet device (reach.go), never over more than one hop.

import (
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// windowsCommands are the commands lmice.exe has: those whose Systems
// name windows, in the command table's order (main.go's init).
var windowsCommands []string

// macCommands are the commands lmice on macOS runs on the Mac itself: the
// readers whose probe scripts read a Mac (the fleet reads it with the same
// ones), `fleet standalone`, and `ios` (its Xcode, ios.go). backups (usb,
// verify) and guard push are answered here too, in main.go.
// They are those whose Systems name mac (main.go's init).
var macCommands []string

// localCommands are the commands the Go-only lmice runs here.
func localCommands() []string {
	if platform.NativeWindows {
		return windowsCommands
	}
	return macCommands
}

// errNoRust: lmice here is the Go part alone; there is no Rust lmice to ask
// (and asking `lmice` would start this program again).
var errNoRust = errors.New("lmice here is its Go part alone (lmice.exe on Windows, lmice on macOS); this needs a fleet device's whole lmice (lmice guide lists what runs here)")

// nativeFleet is this machine as a fleet of one: a Windows PC or a Mac read
// here, with the data mark `lmice fleet standalone --local` writes (ADR
// 0120).
func nativeFleet() (string, []Machine, error) {
	this := platform.DeviceName("")
	m := Machine{ID: this, Kind: "device", Windows: platform.NativeWindows, Does: "this Windows PC (lmice.exe)"}
	if !platform.NativeWindows {
		m.Does = "this Mac (lmice, its Go part alone)"
	}
	if home, err := os.UserHomeDir(); err == nil && newStandalone(home).marked() || os.Getenv(linkVar) != "" {
		// A run its link asked for keeps its data here too (link.go).
		m.Data = dataLocal
	}
	m.Refused = boundary(running, runningName, m, this, overSSH())
	return this, []Machine{m}, nil
}

// nativeFleetFile is the fleet file of `lmice fleet standalone`, the one
// NAME.toml in the fleet folder; on a controller PC with the fleet folder's
// checkout, that checkout's (fleetcheckout.go).
func nativeFleetFile() (string, error) {
	file, err := folderFleetFile()
	if err != nil {
		return "", err
	}
	if checkout := fleetCheckoutFile(file); checkout != "" {
		return checkout, nil
	}
	return file, nil
}

// folderFleetFile is the one NAME.toml in the fleet folder itself.
func folderFleetFile() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	s := newStandalone(home)
	file, err := fleetFileIn(s.folder)
	if err != nil {
		return "", fleetFolderError(s.folder, err)
	}
	return file, nil
}

// noFleetFolder is a fleet folder not made yet. It is os.ErrNotExist to
// errors.Is, so a reader (lmice tweaks) can go on without one.
type noFleetFolder struct{ folder string }

func (e noFleetFolder) Error() string {
	return fmt.Sprintf("no fleet folder on this machine yet (%s): tweaks are kept in it; make it with: lmice fleet standalone --local -y", e.folder)
}

func (noFleetFolder) Unwrap() error { return os.ErrNotExist }

// fleetFolderError says why the fleet folder could not be read. Only a
// folder that is not there is offered `fleet standalone`: a Mac's macOS
// refusing lmice its Documents folder (where the fleet folder's link points)
// was reported as "no fleet folder" with that advice, which would have made
// a second, empty fleet.
func fleetFolderError(folder string, err error) error {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return noFleetFolder{folder}
	case errors.Is(err, os.ErrPermission) && platform.NativeMac:
		return fmt.Errorf("macOS has not let lmice read the fleet folder %s: allow lmice when the Mac asks, or switch it on in System Settings, Privacy & Security, Files and Folders", folder)
	case errors.Is(err, os.ErrPermission):
		return fmt.Errorf("the fleet folder %s can't be read by this account: %v", folder, err)
	}
	return fmt.Errorf("the fleet folder %s: %v", folder, err)
}

// onGoOnly refuses, where lmice is its Go part alone, a command it does not
// have here (and which no fleet ran for it: reach.go).
func onGoOnly(name string, opts cli.Options) error {
	if !platform.GoOnly() || slices.Contains(localCommands(), name) {
		return nil
	}
	// A Mac's signing identity is made and trusted on the Mac itself
	// (macsigning.go); the rest of lmice tools is the fleet's.
	if platform.NativeMac && name == "tools" && len(opts.Rest) > 0 && opts.Rest[0] == "signing" {
		return nil
	}
	if windowsReleaseWork(name, opts) {
		return nil
	}
	// A PC's own checkouts task (checkouts.go); the look is the
	// controller's lmice.
	if platform.NativeWindows && name == "checkouts" && (len(opts.Rest) == 0 || slices.Contains([]string{"schedule", "cached", "update", "origin"}, opts.Rest[0])) {
		return nil
	}
	// The git integration's scan, Attention's hygiene source (hygiene.go),
	// on a PC and on a Mac.
	if name == "checkouts" && len(opts.Rest) > 0 && opts.Rest[0] == "hygiene" {
		return nil
	}
	// The owner's pull of a fleet head's backup (serverbackup.go).
	if name == "server" && headPull(opts) {
		return nil
	}
	// A PC joining a server's own WireGuard network (serverjoin.go).
	if platform.NativeWindows && name == "server" && len(opts.Rest) > 0 && opts.Rest[0] == "join" {
		return nil
	}
	return cli.UsageError(fmt.Sprintf("lmice %s is not in %s yet; here: %s (lmice guide)", name, platform.GoOnlyName(), strings.Join(localCommands(), ", ")))
}

// windowsReleaseWork: lmice.exe's own tools on the PC, run there and never
// sent to a fleet it reaches: it updates itself (windowsupdate.go), checks a
// build's signature (minisign.go), shows its own tools (windowstools.go),
// builds and signs a fleet's own releases (releasepublish.go) and copies
// them to the fleet's GitHub releases repository (githubreleasecopy.go).
func windowsReleaseWork(name string, opts cli.Options) bool {
	if !platform.NativeWindows {
		return false
	}
	switch name {
	case "tools":
		if len(opts.Rest) == 0 {
			return !opts.Fleet && onlyThis(opts.Devices)
		}
		switch opts.Rest[0] {
		case "update":
			if opts.Fleet || !onlyThis(opts.Devices) {
				return false
			}
			return len(opts.Rest) == 1 || opts.Rest[1] == "lmice" || opts.Rest[1] == "schedule" || strings.HasPrefix(opts.Rest[1], "--")
		case "verify", "release-key", "publish":
			return true
		}
		return false
	case "github":
		return len(opts.Rest) > 0 && opts.Rest[0] == "push" && slices.Contains(opts.Rest, "--releases")
	}
	return false
}

// GuideTask is one line of `lmice guide` on Windows.
type GuideTask struct {
	Task    string `json:"task"`
	Command string `json:"command"`
	Changes bool   `json:"changes"`
}

// Guide is `lmice guide` on Windows.
type Guide struct {
	Schema   string      `json:"schema_version"`
	Device   string      `json:"device"`
	Version  string      `json:"version"`
	Tasks    []GuideTask `json:"tasks"`
	Rules    []string    `json:"rules"`
	Settings string      `json:"settings"`
	Later    []string    `json:"not_yet"`
	// Fleets are a machine's several fleets, each named in every command
	// (fleetword.go); none listed with one.
	Fleets []machineFleet `json:"fleets,omitempty"`
}

// guideInFleets puts the fleet word in a guide's commands on a machine of
// several fleets: this machine's own commands get its own fleet's name
// (FLEET without one), every other command FLEET, the fleet of the reader's
// choice; a command that names its fleet already is left as it is.
func guideInFleets(command string, fleets []machineFleet) string {
	own := "FLEET"
	if fleets[0].own() {
		own = fleets[0].Name
	}
	parts := strings.Split(command, "lmice ")
	for i := 1; i < len(parts); i++ {
		word, _, _ := strings.Cut(parts[i], " ")
		switch {
		case findFleet(fleets, word) != nil:
		case slices.Contains(localCommands(), word) && word != "desktop" && word != "open" && word != "link" || word == "fleet" && strings.HasPrefix(parts[i], "fleet standalone"):
			parts[i] = own + " " + parts[i]
		default:
			parts[i] = "FLEET " + parts[i]
		}
	}
	return strings.Join(parts, "lmice ")
}

func windowsGuide() (g Guide) {
	home, _ := os.UserHomeDir()
	this := platform.DeviceName("")
	rules := []string{}
	if newStandalone(home).marked() {
		// For an agent working here: the boundary first (ADR 0120).
		rules = append(rules, "This PC keeps its data on it (data = \"local\"): never copy its files, their names or their contents to another device, a repository or a service; only what `lmice tweaks note` records goes to its own settings folder (and to that folder's backup repository, when it has one), and an app's committed code, with the folder its build made (WITH=PATH), only to a Mac for lmice ios when the person asked for that build (the Code to MAC line)")
	}
	defer func() { g.Rules = append(rules, g.Rules...) }()
	if goController() {
		// A second controller of its fleet (controller.go): the read
		// commands for every device run here, with this PC's own key.
		defer func() {
			g.Tasks = append([]GuideTask{
				{"This PC is a controller of its fleet: the fleet's devices read from here with this PC's own key, also when the other controller is off", "lmice fleet status; lmice fleet list; lmice health -d D; lmice health --fleet", false},
				{"One device read whole, its services, its changes from a stock install, its packages' known flaws, its events", "lmice describe -d D; lmice services -d D; lmice tweaks -d D; lmice deps -d D; lmice events -d D; lmice hardware --fleet", false},
				{"A command on a fleet device (runs like ssh, logged in this PC's change log)", "lmice fleet exec D -- CMD", false},
				{"Claude Code here (a terminal or Claude Desktop's Code tab) as on the controller: the fleet's checkouts, git's push check, the house rules, the skills and lmice's MCP server; needs Git for Windows", "lmice agents setup -n; lmice agents setup -y", true},
			}, g.Tasks...)
		}()
	}
	if fleets, _ := reachFleets(); len(fleets) > 0 {
		// One way to a fleet or several (reach.go, reachfleets.go): the
		// rest of lmice runs there.
		devices, _ := reachList()
		names := make([]string, len(devices))
		for i, d := range devices {
			names[i] = d.Name
		}
		defer func() {
			if len(fleets) > 1 {
				// Several fleets: each is its own world, named in every
				// command (fleetword.go).
				for _, f := range fleets {
					own := make([]string, len(f.Devices))
					for i, d := range f.Devices {
						own[i] = d.Name
					}
					g.Tasks = append(g.Tasks, GuideTask{"The fleet " + f.label() + ", reached one way with a key of its own: every command of it starts with its name; it runs with the whole lmice of the first of " + strings.Join(own, ", ") + " that answers, and its records stay there", "lmice " + f.selector() + " health --fleet; lmice " + f.selector() + " attention; lmice " + f.selector() + " guide --fleet", false})
				}
			}
			if len(fleets) == 1 {
				g.Tasks = append(g.Tasks,
					GuideTask{"Everything else lmice does, on the fleet: this PC reaches it one way (nothing reaches this PC); each runs with the whole lmice of the first of " + strings.Join(names, ", ") + " that answers", "lmice attention; lmice health --fleet; lmice fleet exec D -- CMD; lmice services -d D", false},
					GuideTask{"The fleet's own guide: every task and command it has", "lmice guide --fleet", false})
			}
			g.Tasks = append(g.Tasks,
				GuideTask{"A fleet device's screen in your browser, copy and paste both ways (Linux with an X11 desktop, or a Mac, and the desktop viewer); close the tab to end it", "lmice desktop " + names[0], false},
				GuideTask{"The fleet head's nightly backup into Backups in this profile, encrypted to your own age key and checked; the head cannot delete what this PC holds (7 newest and one a month for a year); schedule on: every day and after each logon, as a Task Scheduler task", "lmice server backup pull -y; lmice server backup pull schedule on -y", true},
				GuideTask{"This PC on a server's own WireGuard network as an admin member, in one step Windows' prompt (UAC) approves: its key made in WireGuard's own store and a preshared key sent to the server on standard input, neither shown; the tunnel a Windows service, its handshake checked, every inbound connection on it blocked by Windows Firewall", "lmice server join USER@HOST --identity FILE -n; lmice server join USER@HOST --identity FILE -y", true},
				GuideTask{"A preshared key (WireGuard's post-quantum layer) for the tunnel this PC has already, one that joined without one: in one step Windows' prompt (UAC) approves, the tunnel's file written again in WireGuard's own store with its own key kept, the key sent to the server on standard input (a window for the sudo password when the server asks one), neither shown; the tunnel restarted and its handshake checked, its old file put back when the server takes no key", "lmice server join --psk USER@HOST -n; lmice server join --psk USER@HOST -y", true},
				GuideTask{"An iOS app on the iPhone, built and signed by a Mac you reach with its Xcode, in its signed-in session (no password): push the code with that Mac's git line below, then build it, with --install to put it on the paired iPhone (on the Mac's cable or network), or --link for an iPhone anywhere on Tailscale (an install link to open on the phone, tailnet only, closed after 20 minutes or one download); --bundle-id ID for a development copy beside the store app; lmice ios -d MAC first says what is ready and what blocks (exit 4, with the fix)", "lmice ios -d MAC; lmice ios build NAME -d MAC --install -y; lmice ios build NAME -d MAC --link -y; lmice ios install NAME -d MAC -y", true})
			// The same key straight to each device, for a shell or files
			// (an agent in WSL runs these as ssh.exe and scp.exe, so
			// Windows' own OpenSSH reads the key where Windows keeps it).
			for _, d := range devices {
				key, known := "", ""
				if f, ok := reachFleetOf(d.Name); ok {
					key, known = f.Key, f.Known
				}
				opts := fmt.Sprintf(`-F none -i "%s" -o IdentitiesOnly=yes -o UserKnownHostsFile="%s" -o HostKeyAlias=%s`, filepath.ToSlash(key), filepath.ToSlash(known), d.Name)
				g.Tasks = append(g.Tasks, GuideTask{"A shell or a command on " + d.Name + " straight, with this PC's key (in WSL too, as ssh.exe)", "ssh.exe " + opts + " " + d.SSH + " [COMMAND]", false})
				// A PC whose data stays on it is not shown how to copy files
				// off it: its own first rule forbids that.
				if !keepsDataHere() {
					g.Tasks = append(g.Tasks, GuideTask{"Files to " + d.Name + " straight (in WSL too, as scp.exe)", "scp.exe " + opts + " -r FOLDER " + d.SSH + ":PATH", false})
				}
				g.Tasks = append(g.Tasks,
					GuideTask{"Code to " + d.Name + " for lmice ios there, if it is a Mac with Xcode: this checkout's committed HEAD as the app NAME, nothing uncommitted or ignored, except with WITH=PATH first the folder PATH its build made (a web part; in WSL, in the checkout; its copy there follows what you push)", iosPushLine(opts, d.SSH), true})
			}
			g.Later = []string{"recurring jobs (Task Scheduler)", "run the install line again to update lmice.exe"}
		}()
	}
	return Guide{
		Schema:  "linuxmice.guide.windows.v1",
		Device:  this,
		Version: Version,
		Tasks: []GuideTask{
			{"What needs you on this PC now, each with the command that fixes it: health, signs of a break-in, flawed packages, runtimes past end of life, changes nobody explained, debloat items that went back, a change log edited afterwards, the event log's last day (exit 4 when one is warn or critical)", "lmice attention", false},
			{"What happened on this PC in the last day, from Windows' event log: unexpected stops, blue screens, programs and services that died, disk errors, heat, low memory, failed updates (counts only, never a message)", "lmice events; lmice events --hours 168", false},
			{"How this PC is doing (CPU, memory, disks, Defender, BitLocker, a pending restart)", "lmice health", false},
			{"What uses the CPU now and what each process is: its file, its maker, who signed it, its app package, the services in it and what started it, Windows' own processes of SYSTEM too (no administrator needed)", "lmice processes; lmice processes NAME", false},
			{"Windows at a glance: its version, the updates Windows Update has waiting and the last one installed, what starts at sign-in", "lmice windows", false},
			{"What closing the lid does, when it sleeps and locks, and which of these a policy fixes", "lmice power", false},
			{"A laptop that stays on with its lid closed, plugged in (lock it first: Windows+L); and back", "lmice power lid stay-on; lmice power sleep never; lmice power lid sleep; lmice power sleep MINUTES", true},
			{"Bloat out of Windows, each change recorded with its value before and reversible: the catalogue and each item's state; the plan; apply; undo (an administrator's PowerShell)", "lmice debloat; lmice debloat apply --level essential -n; lmice debloat apply ITEM... -y; lmice debloat undo ITEM... -y", true},
			{"Every change from a stock Windows, Intune's shown as Intune's, and which a tweak explains", "lmice tweaks", false},
			{"lmice's recurring jobs here (Task Scheduler): Attention every 30 minutes with a notification for a new critical item, and lmice.exe's own daily update; on, off, last run", "lmice schedules; lmice attention schedule on -y; lmice tools update schedule on -y", true},
			{"lmice.exe's own update: its newest release, or built here from a checkout of lmice (that checkout kept, so later updates build from it too)", "lmice tools; lmice tools update -y; lmice tools update --from-source FOLDER -y; lmice tools update --from-release -y", true},
			{"Reach a fleet from this PC over its install site, no script downloaded: the address and the authority's SHA-256 its lmice tools installer build printed; this PC's own key made here, the host keys pinned, the key handed to the controller", "lmice fleet reach https://CONTROLLER:7346 --ca SHA256 -n; lmice fleet reach https://CONTROLLER:7346 --ca SHA256 -y", true},
			{"A fleet's own releases, built and signed here: its release key (the secret into the vault, never shown), then lmice for Linux and Windows and micedale for Linux, signed with it, and install lines that trust it alone (Linux's Rust part built for musl here, no Linux machine needed)", "lmice tools release-key VAULT/NAME -y; lmice tools publish lmice --key VAULT/NAME -y", true},
			{"Those releases to the fleet's private GitHub releases repository (the fleet file's github_releases), only what it lacks, the folder's install.sh with them", "lmice github push --releases -n; lmice github push --releases -y", true},
			{"Keep lmice's changes off this PC for a while (a talk, a game); while the microphone or camera is in use it holds by itself for runs without a terminal (the daily update, an agent's change)", "lmice hold; lmice hold -d " + this + " --for 2h --why 'a talk' -y; lmice hold off -d " + this + " -y", true},
			{"Every change lmice made on this PC, newest first, who started it, and whether its record chain is whole", "lmice changes; lmice changes --since 3d --search tweaks", false},
			{"Files a packaged app (a coding agent's desktop app, say) hid in its own copy of AppData, where no other program sees them, and copying them out (run in a PowerShell of your own)", "lmice appdata; lmice appdata copy APP Local\\NAME -y", true},
			{"Try a change in Windows Sandbox before it reaches this PC: a script in a fresh, throwaway Windows (no network, nothing of the PC shared but its folders), its results kept, its exit code lmice's; whether Sandbox is usable here and the last runs", "lmice sandbox; lmice sandbox run SCRIPT.ps1 --with FILE; lmice sandbox run SCRIPT.ps1 --as-user", false},
			{"This PC's own secrets (the age program encrypts them), used without being seen: a command gets one in its environment, or lmice makes a web request with it, and the output comes back without it; how agents may use each is yours, from a terminal", "lmice vault; lmice vault init -y; lmice vault add VAULT/NAME -y; lmice vault run --env VAR=VAULT/NAME -- COMMAND; lmice vault http VAULT/NAME URL; lmice vault uses VAULT/NAME run -y", true},
			{"Say what a change is for (kept in the fleet folder)", "lmice tweaks note NAME -d " + this + " --what TEXT --why TEXT --windows KIND:PATTERN -y", true},
			{"Signs of a break-in: Defender's detections, new administrators, logins, keys, start-up entries", "lmice intrusion", false},
			{"Windows' security settings an attacker counts on (SMB 1.0, LLMNR, Remote Desktop, UAC, Secure Boot, memory integrity, Credential Guard ...), each with why and what changes it", "lmice harden", false},
			{"The browsers here, their profiles and every extension, those not from a store marked", "lmice browsers", false},
			{"The git checkouts the fleet file lists for this PC: up to date, behind, ahead, changed (through the integration that does the git work); fast-forward the safe ones", "lmice checkouts; lmice checkouts update -y", true},
			{"What fills the disk: the drive, and every file and folder in your profile", "lmice space", false},
			{"Routine care in one go: health, lmice.exe rebuilt when its checkout moved on, old build output and caches removed, after one question", "lmice upkeep -n; lmice upkeep -y", true},
			{"This PC as one setup file (its programs, setting files, checkouts) with a small copy in the work OneDrive; what a PC lacks of it, and adding that", "lmice setup; lmice setup save -y; lmice setup apply -n; lmice setup schedule on -y", true},
			{"Remove rebuildable build output and tool caches unused for 14 days (Go's build cache, npm, pnpm, uv, pip, Playwright; node_modules and Rust targets in your checkouts), after the question", "lmice clean -n; lmice clean -y; lmice clean --older-than 0 -n", true},
			{"The services that are not Windows' own; one's logs; restart one", "lmice services; lmice services logs NAME; lmice services restart NAME", true},
			{"What listens, and who can reach it", "lmice ports", false},
			{"What is installed", "lmice inventory", false},
			{"What this PC is and what it can take", "lmice hardware", false},
			{"Keep this PC on its own, its settings in a git repository on it (needs git); a private GitHub backup besides with --repo OWNER/NAME (needs gh, signed in)", "lmice fleet standalone --local [--repo OWNER/NAME] -y", true},
			{"Add this PC to a fleet: run the install line again (it turns on Windows' SSH server, tailnet only, keys only), then on the fleet's controller", "lmice fleet join " + strings.ToLower(this) + " --target USER@ADDRESS -y", true},
		},
		Rules: []string{
			"A change says what it will do and asks: -y approves, -n shows the plan; without -y and without a terminal it stops with exit 3",
			"-o json for machine output, errors too",
			"Exit codes: 0 done, 1 failed, 2 usage, 3 needs approval, 4 found something",
			"lmice NAME --help shows one command with examples",
			"Every approved change is kept in %USERPROFILE%\\.local\\state\\linuxmice\\audit\\events.jsonl (lmice changes shows them)",
		},
		Settings: fmt.Sprintf("%s\\.config\\linuxmice (the fleet folder: ...\\fleet); state in %s\\.local\\state\\linuxmice", home, home),
		Later:    []string{"updates rolled from a controller (lmice tools roll lmice -d PC); run the install line again to update", "commands that need Linux"},
	}
}

// iosPushLine is git's push of a checkout's HEAD to a Mac's ~/Developer/
// lmice-ios/NAME.git (made when missing) with Windows' ssh.exe and this
// PC's key, for a shell in WSL (lmice ios, ios.go).
//
// With WITH=PATH set first, the folder PATH its build made (a web part, as
// built) goes along, even if git ignores it: a commit of HEAD's files plus
// that folder, made with an index of its own, so the checkout's branch,
// index and files stay as they are.
func iosPushLine(opts, target string) string {
	repo := "Developer/lmice-ios/NAME.git"
	return "ssh.exe " + opts + " " + target + " git init -q --bare " + repo +
		` && c=HEAD && if [ -n "${WITH:-}" ]; then i=$(mktemp -u) && GIT_INDEX_FILE=$i git read-tree HEAD && GIT_INDEX_FILE=$i git add -f -- "$WITH" && c=$(git commit-tree "$(GIT_INDEX_FILE=$i git write-tree)" -p HEAD -m "lmice ios: HEAD with $WITH as built") && rm -f "$i"; fi` +
		" && GIT_SSH_COMMAND='ssh.exe " + opts + "' git push --force " + target + ":" + repo + ` "$c:refs/heads/main"`
}

// macGuide is `lmice guide` on a Mac that reaches no fleet (one in a fleet
// shows the fleet's guide: reach.go).
func macGuide() Guide {
	this := platform.DeviceName("")
	home, _ := os.UserHomeDir()
	return Guide{
		Schema:  "linuxmice.guide.macos.v1",
		Device:  this,
		Version: Version,
		Tasks: []GuideTask{
			{"How this Mac is doing (memory, the data volume, battery, FileVault, the busiest programs)", "lmice health", false},
			{"What closing the lid does and when it sleeps", "lmice power", false},
			{"Every change from a stock macOS, and which a tweak explains", "lmice tweaks", false},
			{"Signs of a break-in: logins, keys, administrators, launch agents", "lmice intrusion", false},
			{"What fills the disk", "lmice space", false},
			{"The launchd services that are not Apple's own; one's logs; restart one", "lmice services; lmice services logs NAME; lmice services restart NAME", true},
			{"What listens, and who can reach it", "lmice ports", false},
			{"Its SSH server: who may log in, with what", "lmice ssh", false},
			{"What is installed; what this Mac is", "lmice inventory; lmice hardware", false},
			{"Everything about this Mac at once", "lmice describe", false},
			{"An iOS app built and signed with this Mac's Xcode (in its signed-in session) and installed on the paired iPhone; lmice ios says what is ready", "lmice ios; lmice ios push NAME --from DIR -y; lmice ios build NAME --install -y", true},
			{"Pack this Mac's Claude and Codex history into its slim copy, ~/Backups/conversations (the nightly copy on the other device of its pair runs it); projects whose path contains an exclude entry (--exclude TEXT, which the nightly copy passes) are left out", "lmice conversations pack; lmice conversations pack --exclude /Documents/acme", true},
			{"Keep this Mac on its own, its settings in a git repository on it (needs git); a private GitHub backup besides with --repo OWNER/NAME (needs gh, signed in)", "lmice fleet standalone --local [--repo OWNER/NAME] -y", true},
			{"Add this Mac to a fleet (Remote Login on, in System Settings, General, Sharing), then on the fleet's controller", "lmice fleet join " + strings.ToLower(this) + " --target USER@ADDRESS -y", true},
		},
		Rules: []string{
			"A change says what it will do and asks: -y approves, -n shows the plan; without -y and without a terminal it stops with exit 3",
			"-o json for machine output, errors too",
			"Exit codes: 0 done, 1 failed, 2 usage, 3 needs approval, 4 found something",
			"lmice NAME --help shows one command with examples",
			"Every approved change is kept in ~/Library/Application Support/LinuxMice/audit/events.jsonl (lmice changes shows them)",
		},
		Settings: home + "/.config/linuxmice (the fleet folder: .../fleet); state in " + home + "/.local/state/linuxmice",
		Later:    []string{"the commands of the whole lmice: on a Mac in a fleet they run with a fleet device's lmice"},
	}
}

func runGuide(opts cli.Options, out io.Writer) error {
	g, what, system := windowsGuide(), "lmice for Windows (lmice.exe %s) on %s: this PC, read with Windows' own PowerShell.\n\nTasks:\n", "Windows"
	if !platform.NativeWindows {
		g, what, system = macGuide(), "lmice on macOS (its Go part alone, %s) on %s: this Mac.\n\nTasks:\n", "macOS"
	}
	if rule, fleets := fleetGuide(); rule != "" {
		// Several fleets: said first, and in every command.
		for i := range g.Tasks {
			g.Tasks[i].Command = guideInFleets(g.Tasks[i].Command, fleets)
		}
		g.Rules = append([]string{rule}, g.Rules...)
		g.Fleets = fleets
	}
	if opts.JSON {
		return cli.WriteJSON(out, g)
	}
	var b strings.Builder
	fmt.Fprintf(&b, what, g.Version, g.Device)
	for _, t := range g.Tasks {
		mark := ""
		if t.Changes {
			mark = "   (changes)"
		}
		fmt.Fprintf(&b, "  %s\n      %s%s\n", t.Task, t.Command, mark)
	}
	b.WriteString("\nRules:\n")
	for _, r := range g.Rules {
		fmt.Fprintf(&b, "  %s\n", r)
	}
	fmt.Fprintf(&b, "\nSettings: %s\nNot on %s yet: %s\n", g.Settings, system, strings.Join(g.Later, "; "))
	_, err := io.WriteString(out, b.String())
	return err
}
