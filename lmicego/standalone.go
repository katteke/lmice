package main

// lmice fleet standalone: this machine as a fleet of its own (ADR 0122,
// points 2 and 8: a machine whose lmice manages it with its owner's settings
// while its data stays on it, such as a work laptop).
//
// A fresh install is already a fleet of one (ADR 0106). This gives it the
// fleet folder ADR 0068 describes (~/.config/linuxmice/fleet, a git
// repository with one fleet file naming this machine, where `lmice tweaks
// note` keeps its tweaks). --local adds `data = "local"` to its entry and
// the machine's own mark (ADR 0120), so its data stays on it.
//
// Without --repo the folder is a git repository on this machine alone, no
// remote and no key: a work machine's settings are its employer's and stay
// on it (a work contract can allow no company data on a person's own
// devices or personal GitHub).
// --repo OWNER/NAME adds a private GitHub repository as its backup, reached
// with a key made on this machine that may write that one repository only
// (a deploy key). OWNER is always named (a work machine's: the employer's
// organization): lmice never picks the signed-in account by itself. A
// GitHub copy is a backup that gets one push when a piece of work is
// finished, never one per change (a push to GitHub is deliberate and
// complete), so a tweak noted later is
// committed here and this command, run again, pushes what is new.
//
//	lmice fleet standalone [-o json]                        what is set up (read-only)
//	lmice fleet standalone --local -y                       the folder, on this machine alone
//	lmice fleet standalone --repo OWNER/NAME [--local] -y   with a private GitHub backup
//
// --repo needs gh, signed in to an account that may write OWNER (gh auth
// login, once, in the browser): gh makes the repository and registers the
// key. Every step checks first, so a second run changes nothing.

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/config"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
)

const standaloneSchema = "linuxmice.fleet.standalone.v1"

var (
	// Where the repository lives over SSH; a test points it at a folder.
	standaloneRemotePrefix = "git@github.com:"
	// The gh program; a test points it at a stand-in.
	standaloneGH    = "gh"
	repoNamePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
	ownerPattern    = regexp.MustCompile(`^[A-Za-z0-9-]{1,39}$`)
)

// StandaloneReport is `lmice fleet standalone`.
type StandaloneReport struct {
	Schema    string `json:"schema_version"`
	Device    string `json:"device"`
	Folder    string `json:"folder"`
	FleetFile string `json:"fleet_file,omitempty"`
	// Name is the fleet's name, the word its commands start with on a
	// machine of several fleets (fleetword.go).
	Name    string   `json:"name,omitempty"`
	Devices []string `json:"devices"`
	Remote  string   `json:"remote,omitempty"`
	Key     string   `json:"key"`
	KeyMade bool     `json:"key_made"`
	Local   bool     `json:"local"`
	// GUIDevice, ReleaseHost and Runs: what this machine does for the
	// others, from the fleet file ([fleet] gui_device and release_host, its
	// runs); Runnable: the integrations installed here that --runs takes
	// (their component answers services.status).
	GUIDevice string `json:"gui_device,omitempty"`
	// GitHubReleases: the fleet file's github_releases, where its releases
	// are read when it names no Forgejo.
	GitHubReleases string                  `json:"github_releases,omitempty"`
	ReleaseHost    string                  `json:"release_host,omitempty"`
	Runs           []string                `json:"runs"`
	Runnable       []standaloneIntegration `json:"runnable"`
	// GUIService: on this GUI device, micedale as this account's service:
	// "on", "off", or "absent" (micedale is not installed here).
	GUIService string   `json:"gui_service,omitempty"`
	Done       []string `json:"done"`
	Detail     string   `json:"detail"`
}

// cmdFleet is `lmice fleet` in the command table (main.go): its help and how it runs.
var cmdFleet = Command{
	Name:    "fleet",
	About:   "The fleet itself: devices (list, status, add, join), running and copying (exec, send, fetch), what the fleet file declares (file, capture, schedule, diff, apply, restore, rebuild), standalone, reach, move, forget, rename, code and asked.",
	Details: "`fleet add ID=SSH_TARGET`: add or update one device in this device's own fleet inventory without replacing the rest.\n\n`fleet join NAME --target USER@HOST`: make a new device ready to receive work (or be managed, when plain Windows, a read-only site, or data = \"local\"). Adds NAME to the fleet inventory, enrolls this device's key (the first SSH login may ask for the password once), reconciles the SSH mesh among every reachable device, checks platform, git, rsync and free space (--install-packages installs missing ones through sudo -n), installs a matching lmice in ~/.local/bin unless a working one is there (never a second copy beside /usr/bin/lmice), verifies the endpoint, reads hardware, and applies fleet defaults (sleep, screen, Windows debloat and virtual display).\n\n`fleet exec DEVICE -- COMMAND...`: run a command on a fleet device or a server from attention.toml, like ssh (stdout and stderr kept apart, exit code passed through, logged in lmice changes, secrets withheld from output; -n shows what would run).\n\n`fleet send LOCAL PATH -d DEVICE`: copy a file or folder to a fleet device or server over SSH (folders copied whole without -r; refuses when PATH already exists there so nothing is overwritten; copies onto a data = \"local\" device show their file plan and ask first).\n\n`fleet fetch PATH LOCAL -d DEVICE`: copy a file or folder from a fleet device or server over SSH (folders copied whole without -r; refuses when LOCAL already exists here).\n\n`fleet file`: what the fleet file (~/.config/linuxmice/fleet/NAME.toml, LMICE_FLEET for another folder) declares: every device, what it is for and what it runs, and the servers beside it (attention.toml's [[server]], not declared in it). It is read strictly: a value no rule allows, or TOML that is not, makes it unreadable, and then the last copy that could be read is shown, said on stderr and in -o json's fallback. A setting this lmice has no place for (a newer lmice wrote it, or a typo) is ignored, named on stderr and in -o json's unknown_settings.\n\n`fleet capture [-d DEVICE]... [--commit]`: copy what each device runs now into the fleet folder (secrets refused; .env files and files that are not text left out). First saves setup and global tools, declares tweak files/units/apt sources/compose projects/lmice schedules and settings in the fleet file, then fetches declared files into devices/DEVICE/.\n\n`fleet schedule on|off`: capture and commit the fleet every night on this device (~03:40 systemd user timer).\n\n`fleet diff [-d DEVICE]...`: where devices differ from the fleet file and captured files, and the files their tweaks name that it does not keep.\n\n`fleet apply -d DEVICE [--as DEVICE] [--drill]`: make a device match the fleet file (files, services, HTTPS, firewall, tailscale serve, compose, timers; --drill leaves out timers and lmice settings).\n\n`fleet restore -d DEVICE --as DEVICE [--drill] [--script]`: restore a device's newest nightly backup onto a device (run where the backup key is; --drill leaves out network keys, the vault and lmice state; --script prints the restore script that reads a backup tar on stdin and changes nothing).\n\n`fleet rebuild -d DEVICE --as DEVICE [--drill [--keep]]`: turn a machine into a fleet device from the fleet file and the nightly backup (pins host key on first contact, restores backup, installs files, tools, setup, global tools, security updates, services, firewall and checks; --drill proves the rebuild and tears it down afterwards unless --keep leaves it as a standby).\n\n`fleet standalone`: this machine as a fleet of its own. The fleet folder (~/.config/linuxmice/fleet, one fleet file naming this machine, where lmice tweaks note keeps its tweaks), a git repository on this machine alone; --local adds data = \"local\" and the machine's own mark, so its data stays on it; --repo OWNER/NAME adds a private GitHub repository as its backup (OWNER always named, a work machine's the employer's organization), made with gh when missing, with a key made here that may write that repository only (a deploy key), pushed when this runs again, never per tweak; every step checks first, so a second run changes nothing.\n\n`fleet reach PC`, on a fleet device: a PC outside the fleet reaches it one way: the PC's own key, made there by the reach line (irm SITE/reach | iex, SITE being the GUI that serves your install site, see lmice tools installer; or, on a PC whose lmice.exe is there already, lmice fleet reach https://SITE --ca SHA256 -y there, which downloads no script), may log in on the devices the fleet file's [fleet] reach names (this device when none; -d D to choose), from the PC's address only, with port forwarding for lmice desktop and no agent or X11 forwarding (from=\"...\",restrict,port-forwarding,pty; an older line without port forwarding is renewed in place), recorded in keys.toml; nothing lets the fleet in to the PC.\n\n`fleet move OLD NEW`, on the controller: a Windows PC managed through a WSL device (OLD) is managed natively as the plain Windows device NEW its join line added: on NEW the \\LinuxMice\\ tasks that start WSL are disabled and their distributions stopped (never unregistered), OLD's keys come out of the fleet's machines, OLD's tweaks and administrators of its Windows become NEW's, and OLD leaves the fleet file and this device's list with a line saying where it went (its history stays in lmice changes); held devices are left alone.\n\n`fleet forget NAME`: a device that is no longer the fleet's (a test machine, a drill's member, a PC wiped and given away) leaves its records, nothing deleted: its entry in the fleet file and this device's list, each key keys.toml credits to it and the host key this device pinned for it (the fleet's known_hosts), commented out with the date (the fleet folder commits them, the list and known_hosts keep a .bak-DATE); no machine changes, and what stays is named with its command (its keys in authorized_keys: lmice ssh revoke; its WireGuard membership: lmice server members remove; its tailnet node; reach_auto, a hand edit); a device out of lmice's hands is lmice lost's. --host-key forgets only the pinned host key, the device staying in the fleet: for a machine installed again under the same name (a rebuild drill's fresh VM), whose new key ssh refuses while the old one is pinned; the next rebuild or join pins the new one on first contact.\n\n`fleet rename OLD NEW`: a device gets another name everywhere that says what it is now, together: every record in the fleet folder (the fleet file, keys.toml, hardware.toml, tweaks/OLD.toml moved to tweaks/NEW.toml with git mv, devices/OLD/; agents/ and intrusion/ are history and stay), this device's list (.bak-DATE kept), the host keys it pinned for the device (ssh finds them by name; .bak-DATE kept), the kept hardware read, Attention's saved findings about it on this device (their age kept; .bak-DATE kept), the machine's own name (Rename-Computer on Windows, taken at its next restart, which lmice never starts; hostnamectl or scutil through sudo -n elsewhere, else the command is yours) and its tailnet name (tailscale set --hostname), and each reachable device's own list and pinned host keys (.bak-DATE kept); a tweak computer-name records it, its reason only from --why. Then it proves the rename: the machine answers by its new name, or the answer says it does not. Pages of the fleet folder that name the device in words (Markdown outside history: agents/, a changelog, sources, research, decisions, reports, archive) are listed with their lines, for a person or an agent to reword where they say what it is now. A new name is small letters, digits and hyphens, 15 at most (Windows' limit). Every step checks first, so a run again after a device was off does only what is left. `fleet rename D D` (the same name twice) gives the machine the fleet's name, its own name and its tailnet name, when they differ (a Windows PC still called DESKTOP-…); nothing else changes. A server (attention.toml's [[server]]) is renamed in this device's settings (its [[server]] entry, org.toml's device and exception, lmice.toml's [[attention.server]] and [[org.*]]; .bak-DATE kept) and the fleet folder's records, servers/OLD/ moved; its machine keeps its own name and its tailnet name, and no device is asked about its list, unless --machine asks for the machine's names. A record that names an SSH alias (ssh = \"OLD\", from = \"OLD:/path\") is renamed only when ~/.ssh/config has a Host for the new name: else the plan stops and names each Host to add beside the old. Refuses the device it runs on.\n\n`fleet standalone --name NEW` on a machine whose fleet file is there renames the fleet everywhere lmice keeps its name, in a run of its own: the fleet file's [fleet] name (lmice.toml's too; the fleet folder commits it), lmice's own tasks that name the fleet (--in OLD, or OLD first: the head backup pull, the link; each definition before kept as a .bak-DATE file that schtasks /Create /XML takes back), the agents' lmice MCP entries that name it (~/.claude.json, Claude Desktop's config; .bak-DATE kept; plain mcp once the machine has one fleet), and on a head its install site, rebuilt so its reach.txt and reach lines name NEW. --reached OLD says the fleet this machine reaches one way as OLD is this same fleet: its record here takes NEW too (its reach list, the old one kept as .bak-DATE; its key folder, whose pinned host keys keep working as they are by device; ~/Backups/lmice-head-OLD), and the two are one fleet, this machine its member: its data stays here and no command needs the fleet's name. Refused: a name a fleet this machine reaches has, unless --reached says that one is this one; an own fleet that is one with a reached one renamed alone; a reach list, key folder or backup folder of NEW beside OLD's. A run again changes nothing. A PC with no fleet of its own takes a head's new name from its reach line again, which finds the same head (its first device, with the host key pinned here) under the new name and carries its record, its key kept.\n\nStandalone's --gui, --releases and --runs ID (repeatable) make this machine the first device of a fleet to come: they write [fleet] gui_device and release_host as this machine and add each ID (an integration installed here whose component answers services.status; the read-only report lists them as runnable) to its runs; with one of them, --name no longer implies --local.\n\n`fleet code`, on the GUI's device: a join code that works once (15 minutes, --minutes 1 to 60) and the one line a new machine pastes (curl -fsSL https://GUI/install/join/CODE.sh | sh; irm https://GUI/install/join/CODE.ps1 | iex): it installs lmice and asks the GUI to join under its own name, from its tailnet address, which the GUI checks is that machine's; nothing is let in until a person does. `fleet asked` lists the machines waiting; `asked let-in NAME` runs lmice fleet join NAME --target USER@ADDRESS -y for one and moves its ask to join-requests/done/, `asked refuse NAME` moves it to join-requests/refused/",
	Example: "lmice fleet list; lmice fleet status; lmice fleet file; lmice fleet capture -d server1; lmice fleet capture --commit; lmice fleet schedule on; lmice fleet schedule off -y; lmice fleet diff; lmice fleet apply -d server1 -n; lmice fleet apply -d server2 --as server1 --drill -y; lmice fleet restore -d server2 --as server1 --drill; lmice fleet restore --as server1 --script; lmice fleet rebuild -d newbox --as server1; lmice fleet rebuild -d server2 --as server1 --drill; lmice fleet rebuild -d server2 --as server1 --drill --keep; lmice fleet add server3=user@server3.example.net -y; lmice fleet join newbox --target user@192.0.2.50 -y; lmice fleet exec server1 -- uptime; lmice fleet send ./notes.tgz ~/Documents/notes.tgz -d server1; lmice fleet fetch ~/Documents/notes.tgz ./notes.tgz -d server1; lmice fleet standalone; lmice fleet standalone --local -n; lmice fleet standalone --local -y; lmice fleet standalone --local --repo example-org/lmice-laptop -y; lmice fleet standalone --name home --gui --releases -y; lmice fleet standalone --name acme -n; lmice fleet standalone --name acme --reached vpshost -y; lmice fleet reach laptop --key 'ssh-ed25519 AAAA... lmice-reach@laptop' --from 100.64.0.7 -y; lmice fleet move laptop-wsl laptop -n; lmice fleet forget testbox -n; lmice fleet forget testbox -y -o json; lmice fleet forget drillvm --host-key -y; lmice fleet rename laptop1 desk -n; lmice fleet rename laptop1 desk --why 'its old name was a serial' -y; lmice fleet rename desk desk -n; lmice fleet rename vps web1 -n; lmice fleet code --os linux -y; lmice fleet asked; lmice fleet asked let-in server2 -y; lmice fleet asked refuse server2 -y",
	Changes: true,
	// Its settings go to its own private repository, never its data.
	Data:       dataSettings,
	words:      true,
	options:    "Options: -o json, --config PATH; add: ID=SSH_TARGET; join: NAME --target USER@HOST [--via DEVICE] [--install-packages]; exec: DEVICE -- COMMAND...; send: LOCAL PATH -d DEVICE; fetch: PATH LOCAL -d DEVICE; file: no options; capture: [-d DEVICE]... [--commit]; schedule: on|off; diff: [-d DEVICE]...; apply: -d DEVICE [--as DEVICE] [--drill]; restore: -d DEVICE --as DEVICE [--drill] [--script]; rebuild: -d DEVICE --as DEVICE [--drill [--keep]]; standalone: --repo NAME (the private repository on the gh account signed in here; made when missing), --local (its data stays on it), --name NAME, --reached OLD (with --name, on a fleet that is there), --gui, --releases, --runs ID..., --new (only on a machine with no fleet file yet); reach: PC --key LINE --from ADDRESS [-d D]...; move: OLD NEW [--distro NAME]...; code: --os linux|macos|windows, --minutes N; asked: [let-in NAME | refuse NAME]; -y, -n\n",
	run:        runFleet,
	Systems:    []string{"windows", "mac"},
	Controller: true,
}

func runFleet(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 0 && opts.Rest[0] == "reach" {
		if reachSiteWords(opts) {
			// The PC's own side: it reaches a fleet over its install
			// site (reachsite.go).
			return fleetReachSite(opts, opts.Rest[1:], out)
		}
		if platform.NativeWindows {
			return cli.UsageError("lmice fleet reach PC runs on a fleet device, which lets a PC in; this PC reaches a fleet with lmice fleet reach https://CONTROLLER:7346 --ca SHA256 -y (the address and SHA-256 its lmice tools installer build printed)")
		}
		return fleetReach(opts, opts.Rest[1:], out)
	}
	if len(opts.Rest) > 0 {
		// The device list, its SSH check, a command on one device and the
		// fleet file, for every system (fleetlist.go, fleetexec.go,
		// fleetfile.go).
		switch opts.Rest[0] {
		case "list":
			return runFleetList(opts, opts.Rest[1:], out)
		case "file":
			return runFleetFile(opts, opts.Rest[1:], out)
		case "status":
			return runFleetStatus(opts, opts.Rest[1:], out)
		case "exec":
			return runFleetExec(opts, opts.Rest[1:], out)
		case "add":
			return runFleetAdd(opts, opts.Rest[1:], out)
		case "send":
			return runFleetSend(opts, opts.Rest[1:], out)
		case "fetch":
			return runFleetFetch(opts, opts.Rest[1:], out)
		case "join":
			return runFleetJoin(opts, opts.Rest[1:], out)
		case "capture":
			return runFleetCapture(opts, opts.Rest[1:], out)
		case "schedule":
			return runFleetSchedule(opts, opts.Rest[1:], out)
		case "diff":
			return runFleetDiff(opts, opts.Rest[1:], out)
		case "apply":
			return runFleetApply(opts, opts.Rest[1:], out)
		case "restore":
			return runFleetRestore(opts, opts.Rest[1:], out)
		case "rebuild":
			return runFleetRebuild(opts, opts.Rest[1:], out)
		}
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "move" {
		return fleetMove(opts, opts.Rest[1:], out)
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "forget" {
		return fleetForget(opts, opts.Rest[1:], out)
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "rename" {
		return fleetRename(opts, opts.Rest[1:], out)
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "code" {
		return runFleetCode(opts, opts.Rest[1:], out)
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "asked" {
		return runFleetAsked(opts, opts.Rest[1:], out)
	}
	if len(opts.Rest) == 0 || opts.Rest[0] != "standalone" {
		if len(opts.Rest) == 0 {
			return cli.UsageError("lmice fleet needs a subcommand: list, status, file, add, join, exec, send, fetch, capture, schedule, diff, apply, restore, rebuild, standalone, reach, move, forget, rename, code or asked (`lmice help fleet` lists them)")
		}
		return cli.UsageError(fmt.Sprintf("unknown fleet subcommand %q: list, status, file, add, join, exec, send, fetch, capture, schedule, diff, apply, restore, rebuild, standalone, reach, move, forget, rename, code or asked (`lmice help fleet` lists them)", opts.Rest[0]))
	}
	repo, local, fleetName, fresh, reachedOld := "", false, "", false, ""
	var roles standaloneRoles
	words := opts.Rest[1:]
	for i := 0; i < len(words); i++ {
		switch {
		case words[i] == "--repo" && i+1 < len(words):
			i++
			repo = words[i]
		case words[i] == "--local":
			local = true
		case words[i] == "--name" && i+1 < len(words):
			i++
			fleetName = words[i]
		case words[i] == "--reached" && i+1 < len(words):
			// The fleet this machine reaches by that name is this one
			// (fleetname.go).
			i++
			reachedOld = words[i]
		case words[i] == "--new":
			// Only on a machine in no fleet yet (the GUI's Start a fleet).
			fresh = true
		case words[i] == "--gui":
			roles.gui = true
		case words[i] == "--releases":
			roles.releases = true
		case words[i] == "--runs" && i+1 < len(words):
			i++
			id := words[i]
			a, ok := componentNamed(componentsDir(), id)
			if !ok || len(a.Caps[servicesStatus]) == 0 {
				return cli.UsageError(fmt.Sprintf("--runs %q: an integration whose component file here (components/%s.toml) answers %s; lmice fleet standalone -o json lists them (runnable)", id, id, servicesStatus))
			}
			if !slices.Contains(roles.runs, id) {
				roles.runs = append(roles.runs, id)
			}
		default:
			return cli.UsageError(fmt.Sprintf("lmice fleet standalone: unexpected %q (lmice fleet standalone [--local] [--name NAME [--reached OLD]] [--gui] [--releases] [--runs ID]... [--new] [--repo OWNER/NAME] -y)", words[i]))
		}
	}
	if reachedOld != "" && fleetName == "" {
		return cli.UsageError("--reached OLD goes with --name NEW: lmice fleet standalone --name NEW --reached OLD -y (the fleet this machine reaches as OLD and its own fleet are one, called NEW)")
	}
	if fleetName != "" {
		// The word this fleet is named by (fleetword.go): a plain word, no
		// command's, and none of a fleet this machine reaches.
		if !cli.PlainName(fleetName) || isCommandWord(fleetName) {
			return cli.UsageError(fmt.Sprintf("--name %q: the fleet's name is the word every command of it starts with on a machine of several fleets, so a plain word that is no lmice command", fleetName))
		}
		if len(opts.Devices) > 0 || opts.Fleet {
			return cli.UsageError("lmice fleet standalone works on this machine only, at its own keyboard (its key is made here and never leaves it)")
		}
		if home, err := os.UserHomeDir(); err == nil {
			s := newStandalone(home)
			if file, err := fleetFileIn(s.folder); err == nil {
				// A fleet that is there already: --name renames it, everywhere
				// lmice keeps its name (fleetname.go), on its own.
				raw, _ := readFleetFile(file)
				renames := reachedOld != "" || fleetNameIn(string(raw)) != fleetName
				others := local || repo != "" || roles.any() || fresh
				switch {
				case renames && others:
					return cli.UsageError("--name on a fleet that is there renames it, in a run of its own: lmice fleet standalone --name " + fleetName + " -y, then the other options")
				case !others:
					return fleetNameRun(opts, out, s, fleetName, reachedOld)
				}
			} else if reachedOld != "" {
				return cli.UsageError(fmt.Sprintf("--reached: this machine has no fleet of its own yet (%v); a PC that only reaches a fleet takes its new name from its reach line again", err))
			}
		}
		if reached, err := allReachFleets(); err == nil {
			for _, f := range reached {
				if f.File != "" && strings.EqualFold(f.selector(), fleetName) {
					return cli.UsageError(fmt.Sprintf("--name %s: this machine already reaches a fleet of that name (%s); this machine's own fleet is kept apart from it, so it takes a name of its own", fleetName, f.File))
				}
			}
		}
		if !local && repo == "" && !roles.any() {
			// Naming it sets up what --local sets up: the folder on this
			// machine alone. A machine given a role for the others (the GUI,
			// releases, services: the first device of a fleet to come,
			// started from the GUI's Start a fleet) keeps its data shareable
			// unless --local says otherwise.
			local = true
		}
	}
	if len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("lmice fleet standalone works on this machine only, at its own keyboard (its key is made here and never leaves it)")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	s := newStandalone(home)
	s.name = fleetName
	s.roles = roles
	if fresh {
		// Only a missing folder, or one with no fleet file at all: one or
		// more fleet files (or a folder that cannot be read) refuse.
		files, err := fleetFilesIn(s.folder)
		switch {
		case err != nil && !errors.Is(err, os.ErrNotExist):
			return fmt.Errorf("--new: the fleet folder %s cannot be read (%v), so it is not known to hold no fleet", s.folder, err)
		case len(files) > 0:
			return fmt.Errorf("this machine has a fleet file already (%s): --new starts a fleet on a machine in no fleet yet; lmice fleet standalone without --new changes the one there", strings.Join(files, ", "))
		}
	}
	if repo == "" {
		if !local && !roles.any() && fleetName == "" {
			return standaloneDone(opts, out, s.report(nil, "read"))
		}
		return s.setUp(opts, out, "", local)
	}
	owner, name, ok := strings.Cut(repo, "/")
	if !ok {
		return cli.UsageError(fmt.Sprintf("--repo %q names no owner: --repo OWNER/NAME, the account or organization the repository belongs to (a work machine's: its employer's organization); lmice never picks the signed-in account by itself", repo))
	}
	if !ownerPattern.MatchString(owner) || strings.HasPrefix(owner, "-") || !repoNamePattern.MatchString(name) || strings.HasPrefix(name, ".") {
		return cli.UsageError(fmt.Sprintf("--repo %q: OWNER/NAME, an account or organization and a repository name (letters, digits, . _ -)", repo))
	}
	return s.setUp(opts, out, repo, local)
}

type standalone struct {
	home, device, folder, stateDir, key, known string
	// name is the fleet's name --name asks for ("" keeps it as it is; a
	// new folder is then named after the machine).
	name string
	// roles: what this machine does for the others, as asked.
	roles standaloneRoles
}

// standaloneRoles: --gui (gui_device), --releases (release_host) and
// --runs ID (the device's runs), what the first device of a fleet does for
// the ones that join it (the GUI's Start a fleet).
type standaloneRoles struct {
	gui, releases bool
	runs          []string
}

func (r standaloneRoles) any() bool { return r.gui || r.releases || len(r.runs) > 0 }

// rolesAsked says each role asked, in the words of the fleet file.
func (s standalone) rolesAsked() []string {
	var out []string
	if s.roles.gui {
		out = append(out, "gui_device = "+s.device+" (it shows the GUI to the others)")
	}
	if s.roles.releases {
		out = append(out, "release_host = "+s.device+" (it publishes releases for them)")
	}
	if len(s.roles.runs) > 0 {
		out = append(out, "runs "+strings.Join(s.roles.runs, ", ")+" (their services run here, and the fleet checks them)")
	}
	return out
}

// standaloneIntegration is an integration this machine could run for the
// fleet: installed here, its component answering services.status.
type standaloneIntegration struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// runnableHere are the integrations whose component answers
// services.status and whose command is installed here (and not turned off
// in lmice integrations).
func runnableHere(home string) []standaloneIntegration {
	out := []standaloneIntegration{}
	for _, a := range bridgesFor(componentsDir(), servicesStatus, disabledIntegrations(home)) {
		if _, err := exec.LookPath(a.Command); err == nil && cli.PlainName(a.File) {
			out = append(out, standaloneIntegration{ID: a.File, Name: cmp.Or(a.Name, a.File)})
		}
	}
	return out
}

// deviceRuns is the runs list of one [[device]] (a one-line array); ok is
// false when it is written in a form this reader does not take.
func deviceRuns(text, device string) (runs []string, ok bool) {
	inDevice, current := false, ""
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(stripComment(line))
		if strings.HasPrefix(trimmed, "[") && !strings.HasPrefix(trimmed, "[\"") {
			inDevice, current = trimmed == "[[device]]", ""
			continue
		}
		key, value, found := strings.Cut(trimmed, "=")
		if !inDevice || !found {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "name":
			current, _, _ = readString(value)
		case "runs":
			if current != device {
				continue
			}
			list, good := oneLineArray(value)
			return list, good
		}
	}
	return nil, true
}

// oneLineArray reads ["a", "b"] on one line.
func oneLineArray(value string) ([]string, bool) {
	rest, ok := strings.CutPrefix(value, "[")
	if !ok {
		return nil, false
	}
	var out []string
	for {
		rest = strings.TrimSpace(rest)
		if strings.HasPrefix(rest, "]") {
			return out, strings.TrimSpace(rest[1:]) == ""
		}
		v, after, err := readString(rest)
		if err != nil {
			return nil, false
		}
		out = append(out, v)
		rest = strings.TrimSpace(after)
		rest = strings.TrimPrefix(rest, ",")
	}
}

// withDeviceRuns writes the device's runs = [...] in place, or right after
// its name.
func withDeviceRuns(text, device string, runs []string) (string, error) {
	quoted := make([]string, len(runs))
	for i, r := range runs {
		quoted[i] = toml.Quote(r)
	}
	entry := "runs = [" + strings.Join(quoted, ", ") + "]"
	lines := strings.Split(text, "\n")
	inDevice, current, nameAt := false, "", -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(stripComment(line))
		if strings.HasPrefix(trimmed, "[") && !strings.HasPrefix(trimmed, "[\"") {
			inDevice, current = trimmed == "[[device]]", ""
			continue
		}
		key, value, found := strings.Cut(trimmed, "=")
		if !inDevice || !found {
			continue
		}
		switch strings.TrimSpace(key) {
		case "name":
			current, _, _ = readString(strings.TrimSpace(value))
			if current == device {
				nameAt = i
			}
		case "runs":
			if current == device {
				lines[i] = entry
				return strings.Join(lines, "\n"), nil
			}
		}
	}
	if nameAt < 0 {
		return "", fmt.Errorf("the fleet file has no [[device]] named %s", device)
	}
	out := append(append(append([]string{}, lines[:nameAt+1]...), entry), lines[nameAt+1:]...)
	return strings.Join(out, "\n"), nil
}

// roleChanges are what the roles asked would change in a fleet file's
// text: its new text and one line each.
func (s standalone) roleChanges(text string) (string, []string, error) {
	var what []string
	settings := parseFleetTable(text)
	if s.roles.gui && settings["gui_device"] != s.device {
		text = withFleetKey(text, "gui_device", s.device)
		what = append(what, "gui_device = "+s.device+" (it shows the GUI to the others)")
	}
	if s.roles.releases && settings["release_host"] != s.device {
		text = withFleetKey(text, "release_host", s.device)
		what = append(what, "release_host = "+s.device+" (it publishes releases for them)")
	}
	if len(s.roles.runs) > 0 {
		runs, ok := deviceRuns(text, s.device)
		if !ok {
			return text, nil, fmt.Errorf("the fleet file's runs for %s is not a one-line list (runs = [\"ID\"]): add %s there by hand", s.device, strings.Join(s.roles.runs, ", "))
		}
		var added []string
		for _, id := range s.roles.runs {
			if !slices.Contains(runs, id) {
				runs = append(runs, id)
				added = append(added, id)
			}
		}
		if len(added) > 0 {
			var err error
			if text, err = withDeviceRuns(text, s.device, runs); err != nil {
				return text, nil, err
			}
			what = append(what, "runs "+strings.Join(added, ", ")+" (their services run here, and the fleet checks them)")
		}
	}
	return text, what, nil
}

// fleetNameIn is the [fleet] name of a fleet file's text.
func fleetNameIn(text string) string { return parseFleetTable(text)["name"] }

// withFleetName sets the [fleet] table's name (gui.go's withFleetKey).
func withFleetName(text, name string) string { return withFleetKey(text, "name", name) }

func newStandalone(home string) standalone {
	folder := filepath.Join(home, ".config", "linuxmice", "fleet")
	if dir := os.Getenv("LMICE_FLEET"); dir != "" {
		folder = dir
	} else if home == fleetfile.Home() {
		// After lmice config move, the records folder (fleetfile.Dir).
		folder = fleetfile.Dir()
	}
	state := filepath.Join(home, ".local", "state", "linuxmice", "standalone")
	return standalone{home: home, device: platform.DeviceName(""), folder: folder, stateDir: state, key: filepath.Join(state, "id_ed25519"), known: filepath.Join(state, "known_hosts")}
}

// fleetFileIn is the one NAME.toml at the top of a fleet folder (the
// companions beside it excluded, as lmice reads it).
func fleetFileIn(folder string) (string, error) {
	found, err := fleetFilesIn(folder)
	if len(found) == 0 {
		// None there: lmice.toml's fleet for this folder, when it holds one.
		if place, ok, perr := fleetfile.SettingsPlace(folder); perr != nil || ok {
			return place, perr
		}
	}
	if err != nil {
		return "", err
	}
	if len(found) != 1 {
		return "", fmt.Errorf("%s holds %d fleet files; keep one", folder, len(found))
	}
	return found[0], nil
}

// fleetFilesIn are the NAME.toml files at the top of a fleet folder (the
// companions beside them excluded), however many there are.
func fleetFilesIn(folder string) ([]string, error) { return fleetfile.Files(folder) }

// fleetDevices are the [[device]] names of a fleet file and whether the
// one named device says data = "local" (none when it is not TOML).
func fleetDevices(text, device string) (names []string, local bool) {
	devices, _ := fleetDecode(text)
	for _, d := range devices {
		if d.Name == "" {
			continue
		}
		names = append(names, d.Name)
		if d.Name == device && d.Data == dataLocal {
			local = true
		}
	}
	return names, local
}

// standaloneFleetFile is the fleet file of one machine.
func standaloneFleetFile(device string, local bool) string {
	text := fmt.Sprintf(`# %s's fleet file: this machine is a fleet of its own, its
# settings in this git repository (lmice fleet standalone, ADR 0122).
# lmice tweaks note keeps its tweaks under tweaks/ and commits them here; a
# GitHub copy is a backup, pushed by lmice fleet standalone --repo again.
[fleet]
name = %s

[[device]]
name = %s
does = "This machine, standalone: lmice manages it with its own settings"
`, device, toml.Quote(device), toml.Quote(device))
	if local {
		text += "# Its data stays on it (ADR 0120): lmice copies or shows none of its files,\n# repositories, history or screen anywhere else.\ndata = \"local\"\n"
	}
	return text
}

// standaloneAgentFiles are the three files a fleet of its own keeps for the
// people and agents who work in it, under agents/ in its fleet folder: its
// own facts, its open list and its changelog. Each is written once, when
// missing, and never rewritten: what is in one is the fleet's.
var standaloneAgentFiles = []struct{ name, text string }{
	{"AGENTS.md", `# This fleet's own facts

What is this fleet's own, for anyone who works in it, person or agent: its
devices and what each is for, its people and their roles, and its decisions,
each with the owner's words and the date. The rules for how work is done come
from the instructions every agent here loads; this file holds the facts they
apply to. It stays in this fleet folder, with the fleet's settings.

## Devices

## People

## Decisions
`},
	{"OPEN.md", `# Open: what was asked and what was promised, not done yet

Read at the start of a session and before any answer that says "done"; that
answer names what is still open. One line per item:
date · what · next step and whose · the owner's words where they decide it.
A request, and every "I will", "next" or "later", goes in the same turn. An
item leaves when it is done and checked (then a line in CHANGELOG.md) or when
the owner drops it.

## Doing now

## Next

## Waiting on the owner
`},
	{"CHANGELOG.md", `# Changelog

One line per change made in this fleet, newest last:
date · what changed · the owner's words when it was asked for.
`},
}

// missingAgentFiles are the agents/ files the fleet folder lacks.
func (s standalone) missingAgentFiles() []string {
	var m []string
	for _, f := range standaloneAgentFiles {
		if _, err := os.Lstat(filepath.Join(s.folder, "agents", f.name)); errors.Is(err, os.ErrNotExist) {
			m = append(m, "agents/"+f.name)
		}
	}
	return m
}

// writeAgentFiles writes the agents/ files the fleet folder lacks, never
// over one there.
func (s standalone) writeAgentFiles() ([]string, error) {
	missing := s.missingAgentFiles()
	if len(missing) == 0 {
		return nil, nil
	}
	if err := os.MkdirAll(filepath.Join(s.folder, "agents"), 0o755); err != nil {
		return nil, err
	}
	for _, f := range standaloneAgentFiles {
		path := filepath.Join(s.folder, "agents", f.name)
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		_, err = file.WriteString(f.text)
		if cerr := file.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return nil, err
		}
	}
	return missing, nil
}

// withLocal adds data = "local" to the device's entry, right after its name.
func withLocal(text, device string) (string, error) {
	lines := strings.Split(text, "\n")
	inDevice := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(stripComment(line))
		if strings.HasPrefix(trimmed, "[") {
			inDevice = trimmed == "[[device]]"
			continue
		}
		key, value, ok := strings.Cut(trimmed, "=")
		if !inDevice || !ok || strings.TrimSpace(key) != "name" {
			continue
		}
		if v, _, err := readString(strings.TrimSpace(value)); err == nil && v == device {
			out := append(append(append([]string{}, lines[:i+1]...), `data = "local"`), lines[i+1:]...)
			return strings.Join(out, "\n"), nil
		}
	}
	return "", fmt.Errorf("the fleet file has no [[device]] named %s", device)
}

// markText is the machine's own mark, as lmice fleet apply writes it.
const markText = `# LinuxMice: the data of this device stays on it (ADR 0120). Written by the
# fleet controller (lmice fleet apply, join, skills install); removed only from
# there, by lmice fleet apply once the fleet file no longer says data = "local".
data = "local"
`

func (s standalone) markPath() string {
	config := os.Getenv("XDG_CONFIG_HOME")
	if !filepath.IsAbs(config) {
		config = filepath.Join(s.home, ".config")
	}
	return filepath.Join(config, "linuxmice", "data.toml")
}

func (s standalone) marked() bool {
	raw, err := config.PartText(s.home, "data", s.markPath())
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == `data = "local"` {
			return true
		}
	}
	return false
}

func (s standalone) git(args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", s.folder}, args...)...)
	got, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s: %s", args[0], firstLine(string(got)))
	}
	return strings.TrimSpace(string(got)), nil
}

func (s standalone) gh(args ...string) (string, error) {
	cmd := exec.Command(standaloneGH, args...)
	cmd.Stdin = nil
	got, err := cmd.Output()
	if err != nil {
		detail := ""
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			detail = firstLine(string(exit.Stderr))
		}
		return string(got), fmt.Errorf("gh %s: %s", strings.Join(args[:min(2, len(args))], " "), detail)
	}
	return string(got), nil
}

// sshCommand is git's core.sshCommand for the folder's pushes. Git for
// Windows runs it through its own sh, where a backslash escapes: the paths
// go with forward slashes, which ssh on Windows reads too (a no-op
// elsewhere).
func (s standalone) sshCommand() string {
	return fmt.Sprintf("ssh -i %s -o IdentitiesOnly=yes -o UserKnownHostsFile=%s -o StrictHostKeyChecking=yes", slashed(s.key), slashed(s.known))
}

// slashed is a path with forward slashes on Windows; elsewhere as it is.
func slashed(path string) string {
	return filepath.ToSlash(path)
}

func (s standalone) report(done []string, how string) StandaloneReport {
	r := StandaloneReport{Schema: standaloneSchema, Device: s.device, Folder: s.folder, Devices: []string{}, Key: s.key, Done: done, Runs: []string{}, Runnable: runnableHere(s.home)}
	if r.Done == nil {
		r.Done = []string{}
	}
	if _, err := os.Stat(s.key); err == nil {
		r.KeyMade = true
	}
	r.Local = s.marked()
	if file, err := fleetFileIn(s.folder); err == nil {
		r.FleetFile = file
		raw, _ := readFleetFile(file)
		r.Name = fleetNameIn(string(raw))
		names, local := fleetDevices(string(raw), s.device)
		r.Devices = names
		r.Local = r.Local && local
		settings := parseFleetTable(string(raw))
		r.GUIDevice, r.ReleaseHost = settings["gui_device"], settings["release_host"]
		if settings["forgejo_url"] == "" {
			r.GitHubReleases = settings["github_releases"]
		}
		if r.GUIDevice == s.device && !platform.NativeWindows {
			r.GUIService = s.guiState()
		}
		if runs, ok := deviceRuns(string(raw), s.device); ok && runs != nil {
			r.Runs = runs
		}
	}
	if remote, err := s.git("remote", "get-url", "origin"); err == nil {
		r.Remote = remote
	}
	switch {
	case how == "read" && r.FleetFile == "":
		r.Detail = fmt.Sprintf("%s is a fleet of one with no fleet folder yet; to keep its settings in a git repository on this machine alone, its data staying on it too: lmice fleet standalone --local -y (a private GitHub backup besides: add --repo OWNER/NAME, the account or organization it belongs to)", s.device)
	case len(r.Devices) > 1:
		r.Detail = fmt.Sprintf("%s belongs to a fleet of %d machines (%s), not a standalone one", s.device, len(r.Devices), r.FleetFile)
	case r.Remote == "":
		r.Detail = fmt.Sprintf("%s is a fleet of its own; its settings are in %s, on this machine only", s.device, s.folder)
	default:
		r.Detail = fmt.Sprintf("%s is a fleet of its own; its settings are in %s, backed up to %s (a backup, pushed when a piece of work is finished: this command with --repo again pushes what is new)", s.device, s.folder, r.Remote)
	}
	return r
}

func standaloneDone(opts cli.Options, out io.Writer, r StandaloneReport) error {
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	for _, step := range r.Done {
		fmt.Fprintln(out, "  "+step)
	}
	fmt.Fprintln(out, r.Detail+".")
	if r.Name != "" {
		fmt.Fprintf(out, "Its fleet is called %s: with another fleet on this machine, its commands are lmice %s COMMAND (lmice fleet standalone --name NAME -y renames it).\n", r.Name, r.Name)
	}
	if r.Local {
		fmt.Fprintln(out, "Its data stays on it (data = \"local\").")
	}
	var does []string
	if r.GUIDevice == r.Device {
		does = append(does, "shows the GUI to the others (gui_device)")
	}
	switch {
	case r.ReleaseHost == r.Device && r.GitHubReleases != "":
		does = append(does, "reads lmice's releases from GitHub "+r.GitHubReleases+" (release_host)")
	case r.ReleaseHost == r.Device:
		does = append(does, "publishes releases for them (release_host)")
	}
	if len(r.Runs) > 0 {
		does = append(does, "runs "+strings.Join(r.Runs, ", "))
	}
	if len(does) > 0 && len(r.Devices) <= 1 {
		fmt.Fprintf(out, "For the machines that join it, %s %s.\n", r.Device, strings.Join(does, "; "))
	}
	switch r.GUIService {
	case "on":
		fmt.Fprintln(out, "The GUI runs here as this account's service (micedale.service, at 127.0.0.1:7347, started at boot); lmice https add gui --port 7346 --to http://127.0.0.1:7347 -y serves it to the fleet's network.")
	case "absent":
		fmt.Fprintln(out, "The GUI program is not installed here: lmice tools install micedale -y, then lmice fleet standalone --gui -y starts it as this account's service.")
	}
	if r.FleetFile != "" && len(r.Devices) <= 1 && platform.NativeWindows {
		// lmice for Windows has no schedules, Attention or nightly record
		// (this line named them on a Windows PC, which refused them).
		fmt.Fprintln(out, "Next: lmice guide, what lmice for Windows does on this PC. Attention and a nightly record run on a Linux machine of the fleet, with the whole lmice.")
	} else if r.FleetFile != "" && len(r.Devices) <= 1 {
		fmt.Fprintln(out, "Next: lmice schedules on attention -y and lmice schedules on fleet -y, which keep checking it and record it nightly, with nobody logged in.")
		if r.GUIDevice == r.Device {
			fmt.Fprintln(out, "A new machine joins once this one serves an install site: lmice tools installer build --base https://THIS-MACHINE:7346/install -y, then lmice fleet code -y.")
		}
	}
	return nil
}

// ghUser is the signed-in account: its login, and its no-reply address for
// a commit on a machine whose git has no name.
func (s standalone) ghUser() (login, noreply string, err error) {
	if _, err := exec.LookPath(standaloneGH); err != nil {
		return "", "", errors.New("gh is missing: install it (Debian, Ubuntu: sudo apt install gh; Arch: sudo pacman -S github-cli; macOS: brew install gh; Windows: winget install --id GitHub.cli), sign in once with gh auth login, and run this again")
	}
	if _, err := s.gh("auth", "status"); err != nil {
		return "", "", errors.New("gh is not signed in: run gh auth login once (it opens the browser), then run this again")
	}
	raw, err := s.gh("api", "user")
	if err != nil {
		return "", "", err
	}
	var user struct {
		Login string `json:"login"`
		ID    int64  `json:"id"`
	}
	if json.Unmarshal([]byte(raw), &user) != nil || !ownerPattern.MatchString(user.Login) {
		return "", "", errors.New("gh api user named no account")
	}
	return user.Login, fmt.Sprintf("%d+%s@users.noreply.github.com", user.ID, user.Login), nil
}

func (s standalone) setUp(opts cli.Options, out io.Writer, full string, local bool) (err error) {
	tools := []string{"git", "ssh-keygen"}
	if full == "" {
		tools = tools[:1]
	}
	noGit := ""
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			if tool == "git" && opts.DryRun && !platform.NativeWindows {
				// -n still shows the plan, git named first in it (a new
				// server has none).
				noGit = "git, which the fleet folder is kept in (Debian, Ubuntu: sudo apt install git; Arch: sudo pacman -S git; the install line run as root with --admin installs it)"
				continue
			}
			if platform.NativeWindows {
				return fmt.Errorf("%s is missing here (Windows: %s)", tool, map[string]string{"git": "winget install --id Git.Git", "ssh-keygen": "Settings > System > Optional features > OpenSSH Client"}[tool])
			}
			return fmt.Errorf("%s is missing here (Debian, Ubuntu: sudo apt install %s; Arch: sudo pacman -S %s)", tool, map[string]string{"git": "git", "ssh-keygen": "openssh-client"}[tool], map[string]string{"git": "git", "ssh-keygen": "openssh"}[tool])
		}
	}
	if full != "" && strings.ContainsAny(slashed(s.stateDir), " '\"\\$`\n") {
		return fmt.Errorf("the home folder %s has a space or quote, which the SSH setting of its pushes cannot carry", s.home)
	}
	file, fileErr := fleetFileIn(s.folder)
	if fileErr == nil {
		raw, _ := readFleetFile(file)
		if names, _ := fleetDevices(string(raw), s.device); len(names) != 1 || names[0] != s.device {
			return fmt.Errorf("%s names %s, not this machine (%s) alone: lmice fleet standalone is for a machine that is a fleet of its own", file, strings.Join(names, ", "), s.device)
		}
	}
	// A folder on this machine alone commits under a name of its own, never
	// the machine's git identity (an employer's address on a work laptop).
	login, noreply, remote := "lmice", "lmice@"+strings.ToLower(s.device)+".invalid", ""
	where := "a git repository on this machine alone (no remote: its settings and change records stay here)"
	if full != "" {
		if login, noreply, err = s.ghUser(); err != nil {
			return err
		}
		remote = standaloneRemotePrefix + full + ".git"
		where = fmt.Sprintf("backed up to the private GitHub repository %s (made when missing), pushed with a key made here (%s) that may write that repository only", full, s.key)
	}
	question := fmt.Sprintf("Make %s a fleet of its own: its fleet folder %s (one fleet file naming it%s), %s%s?", s.device, s.folder, map[bool]string{true: `, data = "local"`, false: ""}[local], where, map[bool]string{true: ", and its data mark ~/.config/linuxmice/data.toml", false: ""}[local])
	if s.roles.any() {
		question = strings.TrimSuffix(question, "?") + ", " + s.device + " doing for the machines that join it what is asked (" + strings.Join(s.rolesAsked(), "; ") + ")?"
	}
	missing, err := s.missing(full, remote, local)
	if err != nil {
		return err
	}
	if noGit != "" {
		missing = append([]string{noGit}, missing...)
	}
	if len(missing) == 0 {
		return standaloneDone(opts, out, s.report(nil, "set"))
	}
	// What is missing goes before the question mark: a dry run says it too.
	if err := cli.Approve(opts, strings.TrimSuffix(question, "?")+"; missing: "+strings.Join(missing, "; ")+"?"); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("fleet.standalone", question, err) }()
	done, err := s.apply(full, remote, local, login, noreply)
	if err != nil {
		for _, step := range done {
			fmt.Fprintln(os.Stderr, "done before it stopped: "+step)
		}
		return err
	}
	return standaloneDone(opts, out, s.report(done, "set"))
}

// repoState is the repository on GitHub: absent, or private or not, empty
// or not.
func (s standalone) repoState(full string) (exists, private, empty bool, err error) {
	raw, err := s.gh("repo", "view", full, "--json", "isPrivate,isEmpty")
	if err != nil {
		if strings.Contains(err.Error(), "Could not resolve") || strings.Contains(err.Error(), "not found") {
			return false, false, false, nil
		}
		return false, false, false, err
	}
	var v struct {
		IsPrivate bool `json:"isPrivate"`
		IsEmpty   bool `json:"isEmpty"`
	}
	if json.Unmarshal([]byte(raw), &v) != nil {
		return false, false, false, fmt.Errorf("gh repo view %s: no answer", full)
	}
	return true, v.IsPrivate, v.IsEmpty, nil
}

func (s standalone) publicKey() string {
	raw, err := os.ReadFile(s.key + ".pub")
	if err != nil {
		return ""
	}
	f := strings.Fields(string(raw))
	if len(f) < 2 {
		return ""
	}
	return f[0] + " " + f[1]
}

func (s standalone) keyRegistered(full string) (bool, error) {
	pub := s.publicKey()
	if pub == "" {
		return false, nil
	}
	raw, err := s.gh("api", "repos/"+full+"/keys")
	if err != nil {
		return false, err
	}
	var keys []struct {
		Key      string `json:"key"`
		ReadOnly bool   `json:"read_only"`
	}
	if json.Unmarshal([]byte(raw), &keys) != nil {
		return false, fmt.Errorf("gh api repos/%s/keys: no answer", full)
	}
	for _, k := range keys {
		f := strings.Fields(k.Key)
		if len(f) >= 2 && f[0]+" "+f[1] == pub && !k.ReadOnly {
			return true, nil
		}
	}
	return false, nil
}

func (s standalone) githubHosts() (string, error) {
	raw, err := s.gh("api", "meta")
	if err != nil {
		return "", err
	}
	var meta struct {
		SSHKeys []string `json:"ssh_keys"`
	}
	if json.Unmarshal([]byte(raw), &meta) != nil || len(meta.SSHKeys) == 0 {
		return "", errors.New("gh api meta named no SSH host keys for github.com")
	}
	var b strings.Builder
	for _, k := range meta.SSHKeys {
		if f := strings.Fields(k); len(f) == 2 && (strings.HasPrefix(f[0], "ssh-") || strings.HasPrefix(f[0], "ecdsa-")) {
			b.WriteString("github.com " + f[0] + " " + f[1] + "\n")
		}
	}
	return b.String(), nil
}

// missing says what a setup would do; empty when nothing.
func (s standalone) missing(full, remote string, local bool) ([]string, error) {
	var m []string
	if full != "" {
		if _, err := os.Stat(s.key); err != nil {
			m = append(m, "a key made here")
		}
		exists, private, _, err := s.repoState(full)
		if err != nil {
			return nil, err
		}
		switch {
		case !exists:
			m = append(m, "the private repository "+full)
		case !private:
			return nil, fmt.Errorf("%s is public on GitHub; a machine's settings stay private, so name another repository or make this one private first", full)
		}
		if ok, err := s.keyRegistered(full); err != nil && exists {
			return nil, err
		} else if !ok {
			m = append(m, "the key as the repository's deploy key (write)")
		}
		hosts, err := s.githubHosts()
		if err != nil {
			return nil, err
		}
		if !sameFile(s.known, hosts) {
			m = append(m, "GitHub's SSH host keys")
		}
	}
	file, fileErr := fleetFileIn(s.folder)
	if fileErr != nil {
		m = append(m, "the fleet folder "+s.folder)
		m = append(m, s.rolesAsked()...)
		if _, what := s.releaseSource(""); what != "" {
			m = append(m, what)
		}
		if _, what := s.hubNetworks(""); what != "" {
			m = append(m, what)
		}
	} else {
		raw, _ := readFleetFile(file)
		if _, ok := fleetDevices(string(raw), s.device); local && !ok {
			m = append(m, `data = "local" in the fleet file`)
		}
		if s.name != "" && fleetNameIn(string(raw)) != s.name {
			m = append(m, "its name "+s.name+" in the fleet file")
		}
		_, roles, err := s.roleChanges(string(raw))
		if err != nil {
			return nil, err
		}
		m = append(m, roles...)
		if _, what := s.releaseSource(string(raw)); what != "" {
			m = append(m, what)
		}
		if _, what := s.hubNetworks(string(raw)); what != "" {
			m = append(m, what)
		}
	}
	if files := s.missingAgentFiles(); len(files) > 0 {
		m = append(m, "the agents' files "+strings.Join(files, ", "))
	}
	if local && !s.marked() {
		m = append(m, "the data mark")
	}
	if s.roles.gui && s.guiState() == "off" {
		m = append(m, guiServiceStep)
	}
	if fileErr == nil {
		if _, err := s.git("rev-parse", "--git-dir"); err != nil {
			m = append(m, "git in the fleet folder")
		}
		if full != "" {
			if got, _ := s.git("remote", "get-url", "origin"); got != remote {
				m = append(m, "the remote "+remote)
			}
			if got, _ := s.git("config", "core.sshCommand"); got != s.sshCommand() {
				m = append(m, "the key for its pushes")
			}
		}
		if status, _ := s.git("status", "--porcelain"); status != "" {
			m = append(m, "a commit of its changes")
		}
		if full != "" {
			if ahead, err := s.git("rev-list", "--count", "@{u}..HEAD"); err != nil || ahead != "0" {
				m = append(m, "a push")
			}
		}
	}
	return m, nil
}

func (s standalone) apply(full, remote string, local bool, login, noreply string) (done []string, err error) {
	empty := true
	if full != "" {
		if done, empty, err = s.applyRemote(full); err != nil {
			return done, err
		}
	}
	if _, err := fleetFileIn(s.folder); err != nil {
		step, err := s.makeFolder(remote, empty, local)
		if err != nil {
			return done, err
		}
		done = append(done, step)
	} else if _, err := s.git("rev-parse", "--git-dir"); err != nil {
		if _, err := s.git("init", "-q", "-b", "main"); err != nil {
			return done, err
		}
		done = append(done, "made "+s.folder+" a git repository")
	}
	if full != "" {
		if got, _ := s.git("remote", "get-url", "origin"); got != remote {
			if got == "" {
				_, err = s.git("remote", "add", "origin", remote)
			} else {
				_, err = s.git("remote", "set-url", "origin", remote)
			}
			if err != nil {
				return done, err
			}
			done = append(done, "set its remote to "+remote)
		}
		if got, _ := s.git("config", "core.sshCommand"); got != s.sshCommand() {
			if _, err := s.git("config", "core.sshCommand", s.sshCommand()); err != nil {
				return done, err
			}
			done = append(done, "set its pushes to use the key made here")
		}
	}
	return s.applyLocal(done, full, local, login, noreply)
}

// applyRemote makes the key, the private repository and its deploy key,
// and pins GitHub's host keys; empty says the repository holds nothing yet.
func (s standalone) applyRemote(full string) (done []string, empty bool, err error) {
	if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
		return done, false, err
	}
	if _, err := os.Stat(s.key); err != nil {
		if got, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "lmice fleet standalone "+s.device, "-f", s.key).CombinedOutput(); err != nil {
			return done, false, fmt.Errorf("ssh-keygen: %s", firstLine(string(got)))
		}
		done = append(done, "made a key here: "+s.key)
	}
	exists, _, empty, err := s.repoState(full)
	if err != nil {
		return done, false, err
	}
	if !exists {
		if _, err := s.gh("repo", "create", full, "--private", "--description", "lmice settings of "+s.device+" (lmice fleet standalone)"); err != nil {
			return done, false, err
		}
		done = append(done, "made the private repository "+full)
		empty = true
	}
	if ok, err := s.keyRegistered(full); err != nil {
		return done, false, err
	} else if !ok {
		if _, err := s.gh("api", "repos/"+full+"/keys", "-f", "title=lmice on "+s.device, "-f", "key="+s.publicKey(), "-F", "read_only=false"); err != nil {
			return done, false, err
		}
		done = append(done, "registered the key as "+full+"'s deploy key (it may write that repository only)")
	}
	hosts, err := s.githubHosts()
	if err != nil {
		return done, false, err
	}
	if !sameFile(s.known, hosts) {
		if err := os.WriteFile(s.known, []byte(hosts), 0o600); err != nil {
			return done, false, err
		}
		done = append(done, "wrote GitHub's SSH host keys (from gh api meta) to "+s.known)
	}
	return done, empty, nil
}

// applyLocal marks the data as local, commits the folder and, with a
// repository, pushes it.
func (s standalone) applyLocal(done []string, full string, local bool, login, noreply string) ([]string, error) {
	if s.name != "" {
		file, err := fleetFileIn(s.folder)
		if err != nil {
			return done, err
		}
		raw, _ := readFleetFile(file)
		if fleetNameIn(string(raw)) != s.name {
			if err := writeFleetFile(file, []byte(withFleetName(string(raw), s.name)), 0o644); err != nil {
				return done, err
			}
			done = append(done, "named the fleet "+s.name+" (lmice "+s.name+" COMMAND on a machine of several fleets)")
		}
	}
	if s.roles.any() {
		file, err := fleetFileIn(s.folder)
		if err != nil {
			return done, err
		}
		raw, _ := readFleetFile(file)
		text, what, err := s.roleChanges(string(raw))
		if err != nil {
			return done, err
		}
		if len(what) > 0 {
			if err := writeFleetFile(file, []byte(text), 0o644); err != nil {
				return done, err
			}
			done = append(done, "wrote in its fleet file: "+strings.Join(what, "; "))
		}
	}
	if file, err := fleetFileIn(s.folder); err == nil {
		raw, _ := readFleetFile(file)
		if text, what := s.releaseSource(string(raw)); what != "" {
			if err := writeFleetFile(file, []byte(text), 0o644); err != nil {
				return done, err
			}
			done = append(done, "wrote in its fleet file: "+what)
			raw = []byte(text)
		}
		if text, what := s.hubNetworks(string(raw)); what != "" {
			if err := writeFleetFile(file, []byte(text), 0o644); err != nil {
				return done, err
			}
			done = append(done, "wrote in its fleet file: "+what)
		}
	}
	if local {
		file, err := fleetFileIn(s.folder)
		if err != nil {
			return done, err
		}
		raw, _ := readFleetFile(file)
		if _, ok := fleetDevices(string(raw), s.device); !ok {
			text, err := withLocal(string(raw), s.device)
			if err != nil {
				return done, err
			}
			if err := writeFleetFile(file, []byte(text), 0o644); err != nil {
				return done, err
			}
			done = append(done, `added data = "local" to its entry`)
		}
		if !s.marked() {
			if err := writeSiteFile(s.markPath(), []byte(markText)); err != nil {
				return done, err
			}
			if err := os.Chmod(s.markPath(), 0o600); err != nil {
				return done, err
			}
			done = append(done, "wrote its data mark "+s.markPath()+settingsAlso(s.home, "data"))
			if err := config.PartWritten(s.home, "data", []byte(markText)); err != nil {
				return done, err
			}
		}
	}
	if files, err := s.writeAgentFiles(); err != nil {
		return done, err
	} else if len(files) > 0 {
		done = append(done, "started the agents' files "+strings.Join(files, ", ")+" (this fleet's facts, its open list, its changelog)")
	}
	if status, _ := s.git("status", "--porcelain"); status != "" {
		if _, err := s.git("add", "-A"); err != nil {
			return done, err
		}
		// The fleet folder always gets its own identity (the GitHub account's
		// no-reply address, or lmice's own on a folder without a repository):
		// the PC's own git identity, an employer's address on a work laptop,
		// never reaches this repository.
		for key, value := range map[string]string{"user.name": login, "user.email": noreply} {
			if _, err := s.git("config", key, value); err != nil {
				return done, err
			}
		}
		if _, err := s.git("commit", "-q", "-m", "lmice fleet standalone: "+s.device); err != nil {
			return done, err
		}
		done = append(done, "committed its fleet folder")
	}
	if s.roles.gui && s.guiState() == "off" {
		step, err := s.startGUI()
		if err != nil {
			return done, err
		}
		done = append(done, step)
	}
	if full == "" {
		return done, nil
	}
	if ahead, err := s.git("rev-list", "--count", "@{u}..HEAD"); err != nil || ahead != "0" {
		if _, err := s.git("push", "-q", "-u", "origin", "HEAD:main"); err != nil {
			return done, fmt.Errorf("%w (the repository may hold commits this folder lacks: git -C %s pull --rebase, then run this again)", err, s.folder)
		}
		if _, err := s.git("branch", "--set-upstream-to=origin/main"); err != nil {
			return done, err
		}
		done = append(done, "pushed it to "+full)
	}
	return done, nil
}

// makeFolder makes the fleet folder: the repository's when it holds one
// (a machine set up again), else a new one with this machine's fleet file.
func (s standalone) makeFolder(remote string, empty, local bool) (string, error) {
	if entries, err := os.ReadDir(s.folder); err == nil && len(entries) > 0 {
		return "", fmt.Errorf("%s exists and holds no fleet file; move it aside first", s.folder)
	}
	if err := os.MkdirAll(filepath.Dir(s.folder), 0o755); err != nil {
		return "", err
	}
	if !empty {
		work := s.folder + ".lmice-clone"
		_ = os.RemoveAll(work)
		cmd := exec.Command("git", "clone", "-q", "-b", "main", remote, work)
		cmd.Env = append(os.Environ(), "GIT_SSH_COMMAND="+s.sshCommand())
		if got, err := cmd.CombinedOutput(); err != nil {
			return "", fmt.Errorf("git clone %s: %s", remote, firstLine(string(got)))
		}
		file, err := fleetFileIn(work)
		if err == nil {
			raw, _ := os.ReadFile(file)
			if names, _ := fleetDevices(string(raw), s.device); len(names) != 1 || names[0] != s.device {
				err = fmt.Errorf("%s in %s names %s, not this machine (%s) alone; nothing was changed", filepath.Base(file), remote, strings.Join(names, ", "), s.device)
			}
		}
		if err != nil {
			_ = os.RemoveAll(work)
			return "", err
		}
		_ = os.Remove(s.folder)
		// Right after the clone Windows may still hold a file of it open.
		if err := renameSettled(work, s.folder); err != nil {
			return "", err
		}
		return "brought back its fleet folder from " + remote, nil
	}
	if err := os.MkdirAll(s.folder, 0o755); err != nil {
		return "", err
	}
	if _, err := s.git("init", "-q", "-b", "main"); err != nil {
		return "", err
	}
	path := filepath.Join(s.folder, s.device+".toml")
	if !cli.PlainName(s.device) {
		return "", fmt.Errorf("this machine's name %q is not a plain word a fleet file takes", s.device)
	}
	if err := os.WriteFile(path, []byte(standaloneFleetFile(s.device, local)), 0o644); err != nil {
		return "", err
	}
	return "made its fleet folder " + s.folder + " with " + filepath.Base(path), nil
}
