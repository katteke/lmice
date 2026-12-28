package main

// `lmice guide` on Linux (ADR 0132 step 4; it was the Rust part's
// guide.rs): one screen that tells a person or an AI agent how to run this
// fleet with LinuxMice, and the same text as the MCP server's instructions
// (ADR 0071). The devices and modules come from this device's own settings,
// so it is never out of date; the owner's own rules and tasks come from the
// fleet file's [guide] (ADR 0106), so the text built in names nobody's
// machines or company. A task whose module is off here is left out.
//
// Its tasks are the ones written here, then every command of this program
// (commands, main.go) that they do not already place, then the words
// integrations answer (bridge.go), then the owner's. Integration agent uses
// come from bridgeAgentUses, local-data devices from localDevices, and task
// risk marks from lineRisk (commandrisks.go). lmice.exe and lmice on macOS
// have guides of their own (native.go).

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
)

// Task and command. Whether it changes anything comes from the risk of its
// commands (the Rust part's RISKS, ADR 0111), so this list cannot disagree
// with the command.
var guideTasks = [][2]string{
	{"Everything about one machine, device or server (start here)", "lmice describe --device D"},
	{"What needs attention, everywhere", "lmice attention"},
	{"How every device is doing (disk, CPU, temperature)", "lmice health --fleet"},
	{"What runs on a device", "lmice services --device D"},
	{"What runs where, grouped by service, and a service running twice", "lmice services --fleet"},
	{"A service's recent logs", "lmice services logs NAME --device D"},
	{"Restart a service or container", "lmice services restart NAME --device D"},
	{"What listens where, and who can reach it", "lmice ports --device D"},
	{"What is installed on a device", "lmice inventory --device D"},
	{"How two devices differ", "lmice inventory compare A B"},
	{"What a move carries (the job) and leaves (the workbench), before a device is wiped", "lmice inventory unknown D; lmice inventory carried D"},
	{"Every runtime and its version, everywhere (when an advisory names node, bun, php, ...)", "lmice inventory runtimes --fleet"},
	{"Hardware, upgrades, electricity cost", "lmice hardware --fleet; lmice hardware compare"},
	{"Run any command on a device", "lmice fleet exec D -- COMMAND"},
	{"Ship the release host's commit everywhere: remotes merged, a clean tree, the repository's checks, the push check, push, publish once, install on every device", "lmice roll -n; lmice roll -y; lmice roll micedale -y"},
	{"Ship a new build of a tool everywhere (lmice roll's last step)", "lmice tools roll NAME"},
	{"Finish a roll on the devices it missed while they were off", "lmice tools roll --pending"},
	{"Which tools are outdated where", "lmice tools --fleet"},
	{"Install lmice on another machine in one line (curl for Linux, macOS, WSL; irm for Windows: lmice.exe natively, then it joins the fleet, stays on its own or reaches the fleet one way)", "lmice tools installer"},
	{"Add a new machine with one line: a code that works once, then let it in when it asks", "lmice fleet code -y; lmice fleet asked let-in NAME -y"},
	{"Keep a machine on its own, its settings in a private GitHub repository", "lmice fleet standalone --repo NAME"},
	{"Let a PC outside the fleet reach it one way (it runs lmice's fleet commands here; nothing reaches the PC): the command its install line prints", "lmice fleet reach PC --key LINE --from ADDRESS"},
	{"What every device is for and runs", "lmice fleet file"},
	{"Where devices drifted from the fleet file", "lmice fleet diff"},
	{"Record what devices run now (and push it)", "lmice fleet capture --commit"},
	{"Rebuild a device on a new machine", "lmice fleet rebuild --device NEW --as D"},
	{"Self-hosted services and their health", "lmice selfhost --device D"},
	{"HTTPS sites on the fleet's private domain", "lmice https --device D"},
	{"Backups and whether they can be read", "lmice backups; lmice backups verify"},
	{"A device's desktop in the browser, over SSH", "lmice desktop --device D"},
	{"Every push is checked before it leaves (personal data, where a repository may go, pull-request-only branches): each repository's rule sits in the git tool's rules file (lmice integrations names the tool); lmice guard shows the hook", "lmice guard; lmice guard check"},
	{"A virtual screen for remote desktop, no monitor", "lmice display virtual on --device D"},
	{"Who is on lmice's own network", "lmice net"},
	{"Who is on the Tailscale network and how each device has it set (SSH, Serve, Funnel, version, where its DNS goes)", "lmice tailnet"},
	{"Which device still runs a kernel below the version Ubuntu or Debian names as fixed for a CVE, and whether Debian has a fix Ubuntu has not", "lmice cve CVE-YYYY-NNNNN; lmice cve (the ones attention.toml watches)"},
	{"Network hardening per device and server: TCP with IPv4 options and IPv6 fragments dropped, multipath TCP off (the interim step while a kernel fix is out)", "lmice harden --fleet; lmice harden apply --device D"},
	{"Who is on the local network, what the router handed out, and where the two disagree (IP conflicts, ignored reservations, pool nearly full)", "lmice lan; lmice lan --device D"},
	{"Agent skills from one collection in every coding agent on every device (Claude Code, Codex, OpenCode, Pi, Cursor Agent, Antigravity), done by an integration (lmice skills --help names it)", "lmice skills --fleet; lmice skills install --all --device D"},
	{"Put a device on lmice's own network", "lmice net join --device D"},
	{"Whether a Linux machine comes back by itself after a kernel freeze, a full hang, a power cut or a USB network adapter that hangs; turn the missing parts on", "lmice power recover --fleet; lmice power recover on -d D -n"},
	{"A device on a full-tunnel VPN (WireGuard on Linux, the provider's app on Windows) that keeps the tailnet, the LAN, lmice's own network and forwarded ports: whether it works, set it up, take it off", "lmice vpn --fleet; lmice vpn on -d D --config PATH -n; lmice vpn off -d D"},
	{"How a Windows PC is doing", "lmice windows --device D"},
	{"Run PowerShell on a Windows PC (as text on its stdin)", "lmice windows run --device D -- SCRIPT"},
	{"Let lmice manage a Windows PC (its own SSH, no WSL)", "lmice windows ssh --device D; or Let LinuxMice in.cmd from lmice setup windows DIR --name N"},
	{"Secrets for sign-ins (use, logged)", "lmice vault"},
	{"Every change lmice made, and who; an older one by word or date", "lmice changes; lmice changes --search WORD --since 3d"},
	{"Browsers, profiles and extensions; add yours to a profile", "lmice browsers --fleet; lmice browsers add EXT --device D --profile NAME"},
	{"What moves between devices, how and why", "lmice flows"},
	{"Checkouts behind GitHub (also on Windows), read by the git integration on each device; update safely", "lmice checkouts; lmice checkouts update"},
	{"Which building blocks are on", "lmice modules"},
	{"Other tools lmice works with (components/ and a few built in): installed, on, healthy, what each does for an agent", "lmice integrations --fleet"},
	{"Use a password or token without seeing it", "lmice vault; lmice vault http VAULT/NAME URL; lmice vault code VAULT/NAME"},
	{"Run one lmice command as root on a device without seeing its sudo password (the owner stored it with --uses sudo)", "lmice vault sudo VAULT/NAME -d D -n -- lmice ARGS (the plan); then -y"},
	{"Keep a vault's key only encrypted with a passphrase (the owner's; what agents use moves to the agents' vault first)", "the GUI's Vault page, Protect; or lmice vault protect personal at a terminal"},
	{"Put the owner's personal file, folder or note out of every agent's reach (agents may add; only the owner opens, with the passphrase at a terminal)", "lmice private add PATH -y; lmice private add --text NAME -y < FILE; lmice private (what is there); the owner: lmice private verify, lmice private open"},
	{"Move logins from another password manager's export (Bitwarden, Chrome, Firefox, ...) into the vault", "lmice vault import FILE --from proton --dry-run"},
	{"Open the GUI signed in, or allow a browser (or LinuxMice Passwords) showing a code", "lmice signin; lmice signin CODE; lmice signin app --on DEVICE (a clickable app)"},
	{"Everything lmice runs on its own (timers); switch one", "lmice schedules --device D; lmice schedules on NAME; lmice schedules off NAME"},
	{"Routine care: update tools, clear old build output", "lmice upkeep --device D"},
	{"What fills a disk (and the build output lmice clean can remove)", "lmice space --device D"},
	{"Enough free space before heavy work (a full test run, a build, a VM test): exit 4 when not", "lmice space check --need 40"},
	{"A device's data no rebuild brings back, and its backup before a wipe", "lmice space data --device D; lmice space data save --device D -y"},
	{"Leftover git branches: remove the merged ones, list the ones not merged for 14+ days", "lmice clean --kind branch -n; lmice clean --kind branch -y"},
	{"Take a program off devices, reversibly", "lmice remove PROGRAM --device D"},
	{"What fills C: on a Windows laptop", "lmice windows space --device D"},
	{"Look into a folder on a device; bring a file or folder from one device to another", "lmice files --device D ~/PATH; lmice files copy D:PATH D2[:FOLDER]"},
	{"Copy a file or folder to or from a device (never overwrites)", "lmice fleet send LOCAL PATH --device D; lmice fleet fetch PATH LOCAL --device D"},
	{"Add a device that made its own key to lmice's network", "lmice net add NAME --key KEY"},
	{"Organization policies on every device; safe fixes", "lmice org; lmice org fix POLICY --device D"},
	{"Servers outside the fleet (a VPS): updates, reboot", "lmice servers; lmice servers update --device NAME"},
	{"Repositories' tests (nightly, or now)", "lmice tests; lmice tests run"},
	{"Where a secret is used; a new secret for a sign-in client", "lmice vault find VAULT/NAME --key KEY; lmice vault rotate-client CLIENT --key KEY"},
	{"Who can sign in; an authenticator app; recovery codes", "lmice identity"},
}

var guideRules = []string{
	"Before working on a machine, read `lmice describe --device D`: what it is for, its OS, who can log in, its firewall, what runs, what was changed from a stock install and by which project, and recent changes, read live from the machine (one call, 5 to 15 KB; `--part NAME` for one section). Read its text: it is the compact view; `-o json` names every field for scripts. Parts a project owns (the apps a project deploys on a server) are documented in that project; lmice manages the Linux underneath.",
	"Every command takes -o json (errors too: {\"error\": {code, message, hint}}); read that, not the text.",
	"Read-only commands are always safe. A command that changes something says what it will do and asks: -y approves, -n shows the plan and changes nothing. Without a terminal and without -y it changes nothing and exits 3. `fleet exec` runs like ssh (its own output and exit code) and is logged. Exit codes: 0 done, 1 failed, 2 usage error, 3 needs approval, 4 found something. `lmice help CMD` explains one command with examples.",
	"Every change is written to the change log (lmice changes) with who started it.",
	"Nothing is deleted: replaced files are kept as .bak-*, restored places as .pre-restore-*.",
	"Prefer these commands over ssh by hand: they know the devices, need no addresses and are logged.",
	"Passwords and tokens: never ask for, print or copy one.",
	// Left out where the vault module is off (lineOn), as every rule that
	// names a module's command.
	"Use a password or token without seeing it: `lmice vault` lists what exists (each vault is a separate profile, such as personal and work; use the one the task belongs to) and what agents may do with each; `lmice vault http VAULT/NAME URL` makes the web request for you, `lmice vault code VAULT/NAME` gives a one-time code, `lmice vault sudo VAULT/NAME -d D -- lmice ARGS` runs one lmice command as root on D with that account's password, agent desktops fill logins. If a use is refused, ask for it with `lmice vault uses VAULT/NAME LIST -y`, which waits for the person's Allow on the phone or the GUI, or tell the person; do not work around it.",
}

// linuxGuide is `lmice guide` on Linux.
type linuxGuide struct {
	Schema     string      `json:"schema_version"`
	Devices    [][2]string `json:"devices"`
	ModulesOff []string    `json:"modules_off"`
	// Tasks: task, command, whether it changes anything.
	Tasks [][3]any `json:"tasks"`
	// Integrations installed and on here that an agent can use: name, how.
	Integrations [][2]string `json:"integrations"`
	Rules        []string    `json:"rules"`
	// DataStays are the devices whose data stays on them (data = "local",
	// ADR 0120).
	DataStays []string `json:"data_stays,omitempty"`
	// risks are each task's risk, for the text's marks.
	risks []string
}

// dataRule is the rule for the devices whose data stays on them.
func dataRule(local []string) string {
	return "Data on " + strings.Join(local, ", ") + " stays there (data = \"local\"): never read, copy or show its files, repositories, conversations, backups or screen on another device (`lmice fleet exec` is off for it), and copy something onto it only with `lmice fleet send` or `lmice files copy`, whose plan of every file a person approves first. lmice refuses what would move its data and still manages the machine: health, inventory, services, ports, describe, tweaks, settings and tools."
}

// guideLine is one task while the guide is put together.
type guideLine struct {
	task, command string
	changes       bool
	risk          string
}

// buildLinuxGuide is the guide, with this device's devices, the fleet file's
// descriptions and lines, bridged integrations and data-boundary rules.
func buildLinuxGuide() (linuxGuide, error) {
	var owner fleetfile.Guide
	var described [][2]string
	if l, err := loadFleetFile(); err == nil {
		owner = l.File.Guide
		for _, d := range l.File.Device {
			described = append(described, [2]string{d.Name, d.Does})
		}
	}
	devices := [][2]string{}
	if inv, err := goFleetList(""); err == nil {
		for _, d := range inv.Devices {
			does := ""
			for _, f := range described {
				if f[0] == d.ID {
					does = f[1]
					break
				}
			}
			devices = append(devices, [2]string{d.ID, does})
		}
	}
	if len(devices) == 0 && len(described) > 0 {
		devices = described
	}
	// Servers outside the fleet (attention.toml): reached by name like the
	// devices, so an agent never has to guess one.
	servers, _ := fleetfile.Servers(fleetfile.Home())
	for _, s := range servers {
		does := s.Does
		if does == "" {
			does = "Server outside the fleet"
		}
		devices = append(devices, [2]string{s.Name, does + " (a server, attention.toml; reached by this name)"})
	}

	lines := guideBuiltLines()
	ownAt := len(lines)
	for _, t := range owner.Tasks {
		lines = append(lines, guideLine{task: t.Task, command: t.Command})
	}
	for i := range lines {
		lines[i].risk = lineRisk(lines[i].command)
		// A command written here says itself whether it changes anything.
		if i < len(guideTasks) || i >= ownAt {
			lines[i].changes = lines[i].risk != "read"
		}
	}
	// The words integrations answer (ADR 0114), except the ones the tasks
	// already place, before the owner's own.
	var words []guideLine
	for _, w := range bridgeWords() {
		taken := false
		for _, t := range guideTasks {
			if strings.HasPrefix(t[1], "lmice "+w.Name) {
				taken = true
				break
			}
		}
		if !taken {
			r := lineRisk(w.Word.Example)
			words = append(words, guideLine{task: w.Word.About, command: w.Word.Example, changes: r != "read", risk: r})
		}
	}
	lines = append(lines[:ownAt:ownAt], append(words, lines[ownAt:]...)...)

	dataStays := localDevices()
	mods := attentionModulesHere()
	g := linuxGuide{Schema: "linuxmice.guide.v1", Devices: devices, ModulesOff: mods.Off, Tasks: [][3]any{}, Integrations: [][2]string{}, Rules: []string{}, DataStays: dataStays}
	for _, l := range lines {
		if !mods.lineOn(l.command) {
			continue
		}
		g.Tasks = append(g.Tasks, [3]any{l.task, l.command, l.changes})
		g.risks = append(g.risks, l.risk)
	}
	// The rules built in that name a command of a module that is off here
	// are left out; the owner's own stay as they wrote them.
	for _, r := range guideRules {
		if mods.lineOn(r) {
			g.Rules = append(g.Rules, r)
		}
	}
	if len(dataStays) > 0 {
		g.Rules = append(g.Rules, dataRule(dataStays))
	}
	g.Rules = append(g.Rules, owner.Rules...)
	if mods.on("integrations") {
		g.Integrations = append(g.Integrations, bridgeAgentUses()...)
	}
	return g, nil
}

// guideModulesLine is one line about the modules that are off: on a fresh
// install every one is, which is said once instead of listing them all
// (ADR 0070's addendum).
func guideModulesLine(off []string) string {
	switch {
	case len(off) == 0:
		return ""
	case len(off) == len(lmiceModules):
		return "  - The core only here: every module is off until it is switched on (`lmice modules` lists them; `lmice modules on ID -n` shows what one brings)."
	}
	return "  - Modules off here: " + strings.Join(off, ", ") + " (lmice modules on ID)."
}

// guideBuiltLines are the tasks written here, then every command of this
// program they do not already place by its first example (describe goes
// first, health second), without the guide itself. lmice find reads them
// as the features a search finds.
func guideBuiltLines() []guideLine {
	placed := func(command string) bool {
		for _, t := range guideTasks {
			if t[1] == command {
				return true
			}
		}
		return false
	}
	var lines []guideLine
	for _, t := range guideTasks {
		lines = append(lines, guideLine{task: t[0], command: t[1]})
	}
	for _, c := range commands {
		first := strings.TrimSpace(strings.Split(c.Example, ";")[0])
		if c.ownMachine || c.Name == "guide" || placed(first) {
			continue
		}
		lines = append(lines, guideLine{task: c.About, command: c.Example, changes: c.Changes})
	}
	return lines
}

// textLinuxGuide is the guide as text: the rules first, since an agent's
// context may cut a long text short, then the devices and the tasks.
func textLinuxGuide(g linuxGuide) string {
	lines := []string{"lmice runs this fleet. Use it instead of ssh, systemctl, docker or journalctl by hand.", "", "Rules:"}
	for _, r := range g.Rules {
		lines = append(lines, "  - "+r)
	}
	if m := guideModulesLine(g.ModulesOff); m != "" {
		lines = append(lines, m)
	}
	lines = append(lines, "  - AI agents: `lmice mcp` serves all of this as MCP tools (claude mcp add -s user lmice -- lmice mcp).", "", "Devices:")
	for _, d := range g.Devices {
		stays := ""
		if slices.Contains(g.DataStays, d[0]) {
			stays = " (its data stays on it: data = \"local\")"
		}
		lines = append(lines, fmt.Sprintf("  %-12s %s%s", d[0], d[1], stays))
	}
	lines = append(lines, "", "Tasks:")
	for i, t := range g.Tasks {
		changes, _ := t[2].(bool)
		mark := ""
		switch g.risks[i] {
		case "logged":
			mark = "   (runs, logged)"
		case "change":
			mark = "   (changes)"
		case "destructive":
			mark = "   (cannot be undone)"
		default:
			if changes {
				mark = "   (changes)"
			}
		}
		lines = append(lines, fmt.Sprintf("  %-52s %s%s", t[0], t[1], mark))
	}
	if len(g.Integrations) > 0 {
		lines = append(lines, "", "Integrations on this device (the owner's own tools; use them when the task fits):")
		for _, i := range g.Integrations {
			lines = append(lines, fmt.Sprintf("  %-12s %s", i[0], i[1]))
		}
	}
	return strings.Join(lines, "\n")
}

// cmdGuide is `lmice guide` in the command table (main.go): its help and how it runs.
var cmdGuide = Command{
	Name:    "guide",
	About:   "How to run this fleet with lmice: devices, tasks and the command for each (start here, people and AI agents)",
	Example: "lmice guide; lmice guide -o json",
	Data:    dataMachine,
	options: "Options: -o json\n",
	// run: runLinuxGuide, set in init (the guide lists commands).
}

// runLinuxGuide is `lmice guide` on Linux.
func runLinuxGuide(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice guide: unexpected %q", opts.Rest[0]))
	}
	g, err := buildLinuxGuide()
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, g)
	}
	_, err = fmt.Fprintln(out, textLinuxGuide(g))
	return err
}
