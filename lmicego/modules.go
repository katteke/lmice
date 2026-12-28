package main

// lmice modules: LinuxMice as a small core plus modules you switch on or
// off per device, like building blocks (ADR 0070). This program owns the
// table of which command word belongs to which module, the settings file,
// `lmice modules` itself, and the pre-dispatch check (frontdoor.go) that
// refuses a command of a module that is off here.
//
// The core (devices, setup, tools, health, Attention, the change log, the
// fleet file) is always there. Every other part is a module: its commands,
// its Attention checks, its timers and its GUI pages come and go together.
// A module that is off refuses its commands with the way to turn it on,
// Attention skips it, its timer stops, and the GUI hides its pages. Nothing
// is uninstalled and no data is touched: turning it on again brings
// everything back. The choice lives in ~/.config/linuxmice/modules.toml
// (`off = ["vault", ...]`), which the fleet file can carry per device.
//
// A fresh install starts with the core only: every module is off until a
// person or an agent switches it on (ADR 0070's addendum), and its file
// says so (`default = "off"`). A device set up before that keeps what it
// had: with a modules file or a fleet file (no `default`), every module it
// did not switch off; with neither but a change in its change log from
// before that day, every module but the personal ones (ADR 0106).

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/toml"
)

const (
	modulesSchema     = "linuxmice.modules.v1"
	modulesPlanSchema = "linuxmice.modules.plan.v1"
)

// lmiceModule is one module.
type lmiceModule struct {
	ID, Name, About string
	// Commands are the top-level `lmice` words that belong to it, written
	// in Go or in Rust or answered by an integration.
	Commands []string
	// Timer is its user timer (lmice-TIMER.timer), stopped when it is
	// switched off; "" for none.
	Timer string
	// Needs are the modules it needs.
	Needs []string
	// Attention is what Attention checks while it is on ("" for nothing).
	Attention string
	// Pages are its GUI pages (micedale's tab, its name), hidden while it
	// is off.
	Pages [][2]string
	// Cost is what it costs to run, as measured, with the date ("" when
	// nothing was measured).
	Cost string
}

// coreCommands are always on.
var coreCommands = []string{
	"help",
	"fleet",
	"setup",
	"tools",
	"upkeep",
	"health",
	"events",
	// lmice intrusion (Go): signs of a break-in, on every machine (Linux, macOS, Windows).
	"intrusion",
	// lmice deps (Go): third-party packages against the advisory lists.
	"deps",
	// lmice hold (Go): a device left alone for a while (a game, a call).
	"hold",
	"attention",
	"changes",
	"modules",
	"services",
	"ports",
	"schedules",
	"flows",
	"browsers",
	"space",
	"clean",
	"files",
	"remove",
	"guide",
	"mcp",
	// lmice-root (ADR 0108): kept and not installed since ADR 0123.
	"root",
	// lmice rootuse (Go, ADR 0123): what sudo ran as root, counted.
	"rootuse",
	// lmice uninstall (Go): lmice off this machine, whatever is switched off.
	"uninstall",
}

// lmiceModules are the modules, in the order `lmice modules` lists them.
var lmiceModules = []lmiceModule{
	{
		ID:       "workspace",
		Name:     "Work across devices",
		About:    "Move today's work to the always-on device and back, keep devices in sync, projects, build-output cleanup (Git rules, push checks and checkouts delegate to an optional Git integration)",
		Commands: []string{"workspace", "checkouts", "leave", "back", "open", "sync", "projects"},
		Pages:    [][2]string{{"repos", "Repositories"}, {"folders", "Folders"}, {"move", "Sync & move"}, {"projects", "Projects"}, {"checkouts", "Checkouts"}},
	},
	{
		ID:        "agents",
		Name:      "AI agents",
		About:     "Machine-side setup and isolation for coding agents (Claude Code Remote Control, OS accounts, sandboxes); AI tools, skills and usage are managed by an optional AI integration",
		Commands:  []string{"agents", "conversations"},
		Attention: "an agent desktop that fails its isolation check, an agent browser with an older setup, conversation history not copied for three days",
		Pages:     [][2]string{{"agents", "Agents"}},
	},
	{
		ID:        "org",
		Name:      "Organization",
		About:     "People, devices and the policies every device meets (compliance)",
		Commands:  []string{"org"},
		Attention: "each device against the organization's policies",
		Pages:     [][2]string{{"org", "Organization"}},
	},
	{
		ID:        "inventory",
		Name:      "Device inventory",
		About:     "What is installed on each device, how two compare, hardware and upgrades",
		Commands:  []string{"inventory", "hardware", "eol"},
		Attention: "runtimes past their end of life, and changes on a device that nothing explains (tweaks)",
		Pages:     [][2]string{{"inventory", "Inventory"}, {"hardware", "Hardware"}, {"compare", "Compare"}},
	},
	{
		ID:        "servers",
		Name:      "Servers and self-hosting",
		About:     "Remote servers and deploys (a VPS), self-hosted services",
		Commands:  []string{"servers", "selfhost", "forgejo"},
		Attention: "the servers and deploys listed in attention.toml",
		Pages:     [][2]string{{"servers", "Servers"}, {"selfhost", "Self-hosting"}},
	},
	{
		ID:        "pages",
		Name:      "Pages",
		About:     "Pages a machine writes (a server's weekly report), declared in the fleet file ([[page]]), copied here once a day without root (at most 5 MiB each, the copy before kept) and shown in the GUI behind its sign-in, in a sandbox with no scripts",
		Commands:  []string{"pages"},
		Timer:     "pages",
		Attention: "a page older than its stale_days, a fetch that failed, a page with no copy yet, a [[page]] entry that cannot be used",
		Pages:     [][2]string{{"pages", "Pages"}},
		Cost:      "measured 2026-11-16: one copy of a 10 KB page from a server took 3.5 s, 0.6 s of CPU and 22 MB of memory at its peak, once a day; nothing runs in between",
	},
	{
		ID:        "backups",
		Name:      "Backups",
		About:     "Pull backups from servers, prove the encrypted ones can be read, copy your GitHub repositories",
		Commands:  []string{"backups", "github"},
		Timer:     "backups",
		Attention: "backups not pulled or not proven readable, the USB and GitHub copies, GitHub Actions not locked to a commit, and pushes against each repository's rules",
		Pages:     [][2]string{{"backups", "Backups"}, {"github", "GitHub copies"}},
	},
	{
		ID:        "tests",
		Name:      "Nightly tests",
		About:     "Run the repositories' tests every night and report failures",
		Commands:  []string{"tests"},
		Timer:     "tests",
		Attention: "the nightly tests that failed",
		Pages:     [][2]string{{"tests", "Tests"}},
	},
	{
		ID:        "https",
		Name:      "HTTPS without Tailscale",
		About:     "The fleet's own certificate authority, nginx sites, private names",
		Commands:  []string{"https"},
		Timer:     "https",
		Attention: "a certificate close to expiry, a site that stopped answering",
		Pages:     [][2]string{{"https", "HTTPS"}},
	},
	{
		ID:        "net",
		Name:      "Own network",
		About:     "lmice's own WireGuard network through a hub: members join without a Tailscale account or approval",
		Commands:  []string{"net"},
		Attention: "this device's link through the hub not shaking hands, the hub not answering",
		Pages:     [][2]string{{"net", "Network"}},
	},
	{
		ID:        "vpn",
		Name:      "VPN beside the tailnet",
		About:     "A device on a full-tunnel VPN that stays in the fleet: the internet through the VPN, the tailnet, the LAN, the fleet's other WireGuard links and forwarded ports their own way (lmice vpn)",
		Commands:  []string{"vpn"},
		Attention: "a device whose VPN and the fleet's ways do not work together, or whose kill switch holds the internet off",
		Pages:     [][2]string{{"vpn", "VPN"}},
	},
	{
		ID:        "tailnet",
		Name:      "Tailscale posture",
		About:     "Who is on the Tailscale network and how each device has Tailscale set: version, Tailscale SSH, Serve and Funnel, routes, Tailnet Lock, where its DNS goes; checked by Attention",
		Commands:  []string{"tailnet"},
		Attention: "Tailscale SSH or Funnel on, a device on an older Tailscale than the fleet's newest",
		Pages:     [][2]string{{"tailnet", "Tailscale"}},
	},
	{
		ID:        "cve",
		Name:      "Advisory check",
		About:     "Which device still runs a kernel below the version Ubuntu or Debian names as fixed for a CVE: fixed, restart, update, or waiting for a fix, and whether Debian has a fix Ubuntu has not; the CVEs listed in attention.toml are watched by Attention",
		Commands:  []string{"cve", "harden"},
		Attention: "the CVEs listed in attention.toml against each device's kernel (the distributions' trackers read again every 6 hours)",
		Pages:     [][2]string{{"cve", "Advisories"}},
	},
	{
		ID:        "lan",
		Name:      "Local network",
		About:     "Who is on the local network and whether the router agrees: the device's neighbour table after a sweep next to the router's DHCP pool, leases and reservations, every disagreement named with its why; Attention carries the warnings when lan = true in attention.toml",
		Commands:  []string{"lan"},
		Attention: "the local network against the router, only with lan = true in attention.toml",
		Pages:     [][2]string{{"lan", "LAN"}},
	},
	{
		ID:       "router",
		Name:     "Router and Wi-Fi",
		About:    "The home router, read-only, through the integration that answers lmice router (components/): its internet signal, Wi-Fi radios and settings, each station's band, access point and signal; a watch that keeps what changes and pings the router and the internet, its history, and Attention through the integration's health when a station is steered again and again, the internet drops or the home line spikes; on where that integration is set up",
		Commands: []string{"router"},
		Pages:    [][2]string{{"router", "Router"}},
	},
	{
		ID:        "malware",
		Name:      "Malware scan (trial)",
		About:     "Known malware in the folders where files arrive (downloads, the Taildrop inbox, a mail store): ClamAV's clamscan from the system's packages scans them once a day as the person, in a sandbox that sees only those folders, with no network; a match, a failed or missing run and old signatures are Attention items, and every run records what it cost; on where ~/.config/linuxmice/malware.toml lists the folders",
		Commands:  []string{"malware"},
		Timer:     "malware",
		Attention: "a match, a failed or missing scan, old signatures (read from the scan's own record; Attention never scans)",
		Pages:     [][2]string{},
		Cost:      "measured 2026-11-08 on a 4-core machine with 15 GB: a scan of 322 MB took 108 s and 106 s of CPU, with 1.1 GB of memory at its peak; the signature updater's first download peaked at 696 MB, then it idles at about 20 MB",
	},
	{
		ID:        "privacy",
		Name:      "Privacy",
		About:     "How private each device is, each item with its fix, through the integration that answers lmice privacy and lmice egress (components/): what leaves it for an outside host by program against the allow and deny lists in the fleet folder (privacy/egress.toml), the apps' reports, the coding agents' telemetry, Tailscale's client logs, encrypted DNS and package downloads; Attention carries the warnings from every device",
		Commands:  []string{"privacy", "egress"},
		Attention: "each device's privacy items, through the integration (each read samples a device's connections for a few seconds)",
		Pages:     [][2]string{},
	},
	{
		ID:        "skills",
		Name:      "Agent skills",
		About:     "One collection of agent skills (SKILL.md folders) linked into every coding agent on every device, and the quiz that checks what each agent knows, through the integration that answers them",
		Commands:  []string{"skills", "quiz"},
		Attention: "coding agents that do not read the shared instructions file",
		Pages:     [][2]string{{"skills", "Skills"}},
	},
	{
		ID:       "windows",
		Name:     "Windows under WSL",
		About:    "Windows laptops managed through their LinuxMice WSL distribution: Windows' state, GPU, memory, startup programs",
		Commands: []string{"windows"},
		Pages:    [][2]string{{"windows", "Windows"}},
	},
	{
		ID:       "display",
		Name:     "Remote desktop",
		About:    "Devices' desktops in the browser over SSH, and a virtual screen so it works without a monitor",
		Commands: []string{"display", "desktop"},
		Pages:    [][2]string{{"display", "Display"}},
	},
	{
		ID:        "vault",
		Name:      "Vault",
		About:     "Shared secrets for people and agents, TOTP codes, filling sign-ins; the sign-in service's accounts; the owner's private store, with owner-approved one-time sharing (lmice private)",
		Commands:  []string{"vault", "identity", "secrets", "private"},
		Attention: "the sign-in service's reminders, a vault key not yet protected by a passphrase, and on lmice.exe and a Mac what lmice secrets finds (a key or an export in a cloud folder critical)",
		Pages:     [][2]string{{"vault", "Vault"}, {"identity", "Sign-in"}},
	},
	{
		ID:       "ios",
		Name:     "iOS apps",
		About:    "An iOS app built, signed and installed on an iPhone by a Mac's Xcode, from code written on another device (lmice ios, Go)",
		Commands: []string{"ios"},
		Pages:    [][2]string{{"ios", "iOS apps"}},
	},
	{
		ID:       "apps",
		Name:     "Applications",
		About:    "Externally built applications installed from pinned, reviewed sources",
		Commands: []string{"app"},
		Pages:    [][2]string{{"apps", "Apps"}},
	},
	{
		ID:       "handover",
		Name:     "Handover",
		About:    "Data that leaves the fleet for a device outside it: packages, the receiver's receipt, then clear and purge",
		Commands: []string{"handover", "handover-system"},
		Pages:    [][2]string{{"handover", "Handover"}},
	},
	{
		ID:        "integrations",
		Name:      "Integrations",
		About:     "Optional tools of their own that lmice detects, installs and uses when they are on (the integrations in components/, and a few built in), used through their own commands",
		Commands:  []string{"integrations"},
		Attention: "an installed integration that fails its own health check (the router's among them)",
		Pages:     [][2]string{{"integrations", "Integrations"}},
	},
}

// modulesSetUpBy are the modules that are on only where they are set up, so
// a device without one says nothing about them: module, its settings file
// under the home folder. `lmice modules on ID` turns one on regardless;
// `off` wins.
var modulesSetUpBy = map[string]string{"malware": ".config/linuxmice/malware.toml"}

// modulesSetUpByIntegration are the modules an integration answers, set up
// where that integration's own settings are (its component file's config,
// ADR 0114), read from bridgeWords (bridge.go).
var modulesSetUpByIntegration = []string{"router"}

// personalModules stay off on a device used before 2026-11-16 without
// either file (ADR 0106).
var personalModules = []string{"agents", "integrations", "skills", "vault", "workspace"}

// coreOnlySince is 2026-11-16 00:00 UTC: a device first changed from this
// day on starts with the core only (ADR 0070's addendum).
const coreOnlySince = 1_794_787_200

// lmiceModuleOf is the module a top-level command belongs to; nil for the core.
func lmiceModuleOf(word string) *lmiceModule {
	for i := range lmiceModules {
		if slices.Contains(lmiceModules[i].Commands, word) {
			return &lmiceModules[i]
		}
	}
	return nil
}

// findModule is the module of this id, or the error that lists them.
func findModule(id string) (*lmiceModule, error) {
	ids := make([]string, len(lmiceModules))
	for i := range lmiceModules {
		if lmiceModules[i].ID == id {
			return &lmiceModules[i], nil
		}
		ids[i] = lmiceModules[i].ID
	}
	return nil, bareError{fmt.Errorf("no module %s; modules: %s", id, strings.Join(ids, ", "))}
}

// moduleSettings are modules.toml: whether a module nobody switched is off
// (`default = "off"`, a fresh install since 2026-11-16) and the modules
// switched off and on here.
type moduleSettings struct {
	startOff bool
	off, on  []string
}

// modulesPath is modules.toml: LINUXMICE_MODULES_CONFIG (tests point it
// elsewhere), else ~/.config/linuxmice/modules.toml.
func modulesPath() string {
	if path := os.Getenv("LINUXMICE_MODULES_CONFIG"); path != "" {
		return path
	}
	return filepath.Join(fleetHome(), ".config", "linuxmice", "modules.toml")
}

// geteuid is os.Geteuid, replaced in tests.
var geteuid = os.Geteuid

// lookupHome is the home folder of an account, replaced in tests.
var lookupHome = func(name string) (string, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return "", err
	}
	return u.HomeDir, nil
}

// moduleHome is the home whose files say what is on: the account sudo
// ran lmice for when it runs as root (lmice vault sudo, a purge's root
// step), so root follows the device's choice, not root's own empty home;
// else HOME.
func moduleHome() string {
	if name := os.Getenv("SUDO_USER"); name != "" && name != "root" && geteuid() == 0 {
		if home, err := lookupHome(name); err == nil && home != "" {
			return home
		}
	}
	return fleetHome()
}

// parseModuleSettings reads modules.toml strictly: default ("on" or
// "off"), off and on (lists of names) and nothing else; anything else is
// no settings, as the Rust part read it.
func parseModuleSettings(text string) (moduleSettings, bool) {
	var s moduleSettings
	doc, err := toml.Parse(text)
	if err != nil {
		return moduleSettings{}, false
	}
	names := func(v any) ([]string, bool) {
		list, ok := v.([]any)
		if !ok {
			return nil, false
		}
		out := []string{}
		for _, item := range list {
			name, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, name)
		}
		return out, true
	}
	for key, v := range doc {
		ok := true
		switch key {
		case "default":
			switch v {
			case "on":
			case "off":
				s.startOff = true
			default:
				ok = false
			}
		case "off":
			s.off, ok = names(v)
		case "on":
			s.on, ok = names(v)
		default:
			ok = false
		}
		if !ok {
			return moduleSettings{}, false
		}
	}
	return s, true
}

// readModuleSettings is this device's choice: modules.toml; without it, on
// a device used before 2026-11-16 without a fleet file either, what it had
// then.
func readModuleSettings() moduleSettings {
	if raw, err := settingsFile("modules", modulesPath()); err == nil {
		s, _ := parseModuleSettings(string(raw))
		return s
	}
	if noModuleFiles() && changedBefore(changes.Path(), coreOnlySince) {
		return usedBefore()
	}
	return moduleSettings{}
}

// noModuleFiles: no modules file and no fleet file here.
func noModuleFiles() bool {
	if _, err := settingsFile("modules", modulesPath()); err == nil {
		return false
	}
	_, err := os.Stat(fleetConfigPath(""))
	return errors.Is(err, os.ErrNotExist)
}

// freshInstall: neither file and no change before 2026-11-16, so LinuxMice
// was just installed. A device used before that without either file keeps
// what it had (usedBefore).
func freshInstall() bool {
	return noModuleFiles() && !changedBefore(changes.Path(), coreOnlySince)
}

// usedBefore is what a device used before 2026-11-16 had while it had
// neither file: every module on but the personal ones.
func usedBefore() moduleSettings {
	return moduleSettings{off: slices.Clone(personalModules)}
}

// freshModuleSettings is a fresh install's choice, written down: every
// module off until it is switched on.
func freshModuleSettings() moduleSettings {
	return moduleSettings{startOff: true}
}

// changedBefore: the change log's first record is older than since (Unix
// seconds); a missing or unreadable log is no change.
func changedBefore(log string, since uint64) bool {
	file, err := os.Open(log)
	if err != nil {
		return false
	}
	defer file.Close()
	first, err := bufio.NewReader(file).ReadString('\n')
	if err != nil && first == "" {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(first))
	dec.UseNumber()
	var record map[string]any
	if dec.Decode(&record) != nil {
		return false
	}
	n, ok := record["unix_seconds"].(json.Number)
	if !ok {
		return false
	}
	seconds, err := strconv.ParseUint(n.String(), 10, 64)
	return err == nil && seconds < since
}

// moduleSetUp says whether a module that needs setting up is set up here
// (others: yes).
func moduleSetUp(id string) bool {
	home := fleetHome()
	if slices.Contains(modulesSetUpByIntegration, id) {
		if home == "" {
			return false
		}
		for _, w := range bridgeWords() {
			if w.Name != id {
				continue
			}
			for _, file := range w.Product.Bridge.Config {
				if _, err := os.Stat(filepath.Join(home, file)); err == nil {
					return true
				}
			}
			return false
		}
		return false
	}
	file, ok := modulesSetUpBy[id]
	if !ok {
		return true
	}
	if home == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(home, file))
	return err == nil
}

// moduleOn: switched off stays off and switched on stays on. Otherwise:
// off on a fresh install and wherever the file says default = "off"; on
// where lmice was set up before 2026-11-16, unless it needs setting up and
// is not (setUp is asked only then).
func moduleOn(id string, s moduleSettings, fresh bool, setUp func(string) bool) bool {
	if slices.Contains(s.off, id) {
		return false
	}
	if slices.Contains(s.on, id) {
		return true
	}
	if !slices.ContainsFunc(lmiceModules, func(m lmiceModule) bool { return m.ID == id }) {
		return true
	}
	return !fresh && !s.startOff && setUp(id)
}

// startsOff: a module nobody switched is off here.
func startsOff(s moduleSettings, fresh bool) bool { return fresh || s.startOff }

// modulesHere is this device's choice, read once per call site.
type modulesHere struct {
	settings moduleSettings
	fresh    bool
}

func readModulesHere() modulesHere {
	return modulesHere{settings: readModuleSettings(), fresh: freshInstall()}
}

func (h modulesHere) on(id string) bool { return moduleOn(id, h.settings, h.fresh, moduleSetUp) }

// off are the modules that are off here.
func (h modulesHere) off() []string {
	out := []string{}
	for _, m := range lmiceModules {
		if !h.on(m.ID) {
			out = append(out, m.ID)
		}
	}
	return out
}

// bareError is an error said as it is, without lmice-go's "error:" before
// it: the module refusals, word for word as the Rust part said them.
type bareError struct{ error }

func (e bareError) Unwrap() error { return e.error }

// moduleRefusal refuses a command word whose module is off here, with the
// way to turn it on; nil for the core and a module that is on.
func moduleRefusal(word string) error {
	m := lmiceModuleOf(word)
	if m == nil {
		return nil
	}
	// Every file the choice is read from sits under HOME; as root through
	// sudo they are the account's, read with its HOME for this check only.
	if home, cur := moduleHome(), fleetHome(); home != cur {
		was, had := os.LookupEnv("HOME")
		os.Setenv("HOME", home)
		defer func() {
			if had {
				os.Setenv("HOME", was)
			} else {
				os.Unsetenv("HOME")
			}
		}()
	}
	here := readModulesHere()
	if here.on(m.ID) {
		return nil
	}
	// Where modules start on (set up before 2026-11-16), one that needs
	// setting up comes on once it is set up.
	if file, ok := modulesSetUpBy[m.ID]; ok && !startsOff(here.settings, here.fresh) && !moduleSetUp(m.ID) && !slices.Contains(here.settings.off, m.ID) {
		return bareError{fmt.Errorf("the %s module (%s) is off here until it is set up: write ~/%s (lmice-go %s --help shows its lines)", m.ID, m.Name, file, word)}
	}
	return bareError{fmt.Errorf("the %s module (%s) is off on this device; turn it on with: lmice modules on %s (-n first shows what it brings)", m.ID, m.Name, m.ID)}
}

// commandWord is the command a line names, as the module check reads it:
// the first word that is not an option, where only -o/--format (or a
// cluster of short options ending in o) takes a value before it, as the
// Rust part read it; "" when help is asked for (a module's help is always
// shown) or there is none.
func commandWord(args []string) string {
	word := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return word
		case a == "--help" || a == "-h":
			return ""
		case word != "":
		case a == "-o" || a == "--format" || len(a) > 2 && a[0] == '-' && a[1] != '-' && !strings.Contains(a, "=") && a[len(a)-1] == 'o':
			i++
		case strings.HasPrefix(a, "-"):
		default:
			word = a
		}
	}
	return word
}

// modulePage is one GUI page of a module.
type modulePage struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// moduleState is one module as `lmice modules` shows it.
type moduleState struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	About    string   `json:"about"`
	On       bool     `json:"on"`
	Commands []string `json:"commands"`
	Timer    *string  `json:"timer"`
	// Attention is what Attention checks while it is on ("" for nothing).
	Attention string `json:"attention"`
	// Pages are its GUI pages, hidden while it is off.
	Pages []modulePage `json:"pages"`
	// Runs is what runs on its own once it is on.
	Runs string `json:"runs"`
	// Cost is what it costs, as measured ("" when nothing was measured).
	Cost string `json:"cost"`
}

// modulesReport is `lmice modules`.
type modulesReport struct {
	Schema string   `json:"schema_version"`
	Core   []string `json:"core"`
	// Default: "off", a module nobody switched is off here (a fresh
	// install since 2026-11-16); "on", it is on (set up before).
	Default string        `json:"default"`
	Modules []moduleState `json:"modules"`
	Detail  string        `json:"detail"`
}

// modulePlan is what a module brings once it is on: `lmice modules on ID`
// shows it before it asks.
type modulePlan struct {
	Schema string `json:"schema_version"`
	moduleState
	Detail string `json:"detail"`
}

func newModuleState(m lmiceModule, on bool) moduleState {
	checks := ""
	if m.Attention != "" {
		checks = "its checks run inside each Attention run"
	}
	var runs string
	switch {
	case m.Timer != "":
		runs = fmt.Sprintf("its timer lmice-%s.timer, once started with lmice %s schedule on (switching the module on does not start it)", m.Timer, m.Timer)
		if checks != "" {
			runs += "; " + checks
		}
	case checks != "":
		runs = "no timer; " + checks + ", and its commands when they are called"
	default:
		runs = "nothing on its own: its commands run only when they are called"
	}
	s := moduleState{ID: m.ID, Name: m.Name, About: m.About, On: on, Commands: slices.Clone(m.Commands), Attention: m.Attention, Pages: []modulePage{}, Runs: runs, Cost: m.Cost}
	if m.Timer != "" {
		timer := m.Timer
		s.Timer = &timer
	}
	for _, p := range m.Pages {
		s.Pages = append(s.Pages, modulePage{ID: p[0], Name: p[1]})
	}
	return s
}

// listModules is `lmice modules`.
func listModules() modulesReport {
	here := readModulesHere()
	r := modulesReport{Schema: modulesSchema, Core: slices.Clone(coreCommands), Modules: []moduleState{}}
	count := 0
	for _, m := range lmiceModules {
		on := here.on(m.ID)
		if on {
			count++
		}
		r.Modules = append(r.Modules, newModuleState(m, on))
	}
	off := startsOff(here.settings, here.fresh)
	r.Default = "on"
	switch {
	case off && count == 0:
		r.Default = "off"
		r.Detail = "the core only: every module is off here until it is switched on (lmice modules on ID; -n first shows what it brings)"
	case off:
		r.Default = "off"
		r.Detail = fmt.Sprintf("core plus %d of %d modules on; the others are off until they are switched on (lmice modules on ID)", count, len(r.Modules))
	default:
		r.Detail = fmt.Sprintf("core plus %d of %d modules on", count, len(r.Modules))
	}
	return r
}

func textModules(r modulesReport) string {
	lines := []string{r.Detail, "  core       always on: " + strings.Join(r.Core, " ")}
	for _, m := range r.Modules {
		state := "off"
		if m.On {
			state = "on"
		}
		lines = append(lines, fmt.Sprintf("  %-4s %-13s %s (%s)", state, m.ID, m.About, strings.Join(m.Commands, " ")))
	}
	return strings.Join(lines, "\n")
}

// planModule is `lmice modules on ID` before it asks.
func planModule(id string) (modulePlan, error) {
	m, err := findModule(id)
	if err != nil {
		return modulePlan{}, err
	}
	on := readModulesHere().on(id)
	detail := id + " is off here; switched on, it brings"
	if on {
		detail = id + " is on here already; it brings"
	}
	return modulePlan{Schema: modulesPlanSchema, moduleState: newModuleState(*m, on), Detail: detail}, nil
}

func textModulePlan(p modulePlan) string {
	none := func(text string) string {
		if text == "" {
			return "none"
		}
		return text
	}
	commands := make([]string, len(p.Commands))
	for i, c := range p.Commands {
		commands[i] = "lmice " + c
	}
	pages := make([]string, len(p.Pages))
	for i, page := range p.Pages {
		pages[i] = page.Name
	}
	lines := []string{
		p.Detail + ":",
		"  commands   " + strings.Join(commands, ", "),
		"  Attention  " + none(p.Attention),
		"  GUI pages  " + none(strings.Join(pages, ", ")),
		"  runs       " + p.Runs,
	}
	if p.Cost != "" {
		lines = append(lines, "  cost       "+p.Cost)
	}
	return strings.Join(lines, "\n")
}

// moduleSettingsText is modules.toml as it is written.
func moduleSettingsText(s moduleSettings) string {
	quoted := func(list []string) string {
		q := make([]string, len(list))
		for i, item := range list {
			q[i] = strconv.Quote(item)
		}
		return "[" + strings.Join(q, ", ") + "]"
	}
	var b strings.Builder
	b.WriteString("# lmice modules on this device (lmice modules; ADR 0070). ")
	if s.startOff {
		b.WriteString("A module not in `on` is off until it is switched on.\n")
		b.WriteString("default = \"off\"\n")
	} else {
		b.WriteString("Set up before 2026-11-16: a module not in `off` is on.\n")
	}
	b.WriteString("off = " + quoted(s.off) + "\n")
	if len(s.on) > 0 {
		b.WriteString("on = " + quoted(s.on) + "\n")
	}
	return b.String()
}

// modulesFreshFile is the modules file a fresh install writes; the Rust
// part writes the same for a device that gets its first files from another
// one (`fleet join`'s mesh, FRESH_FILE in modules.rs; a test keeps the two
// the same).
func modulesFreshFile() string { return moduleSettingsText(freshModuleSettings()) }

func writeModuleSettings(s moduleSettings) error {
	path := modulesPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	text := []byte(moduleSettingsText(s))
	if err := os.WriteFile(path, text, 0o644); err != nil {
		return err
	}
	// lmice.toml's [modules] too, when it is there (settings.go).
	return settingsFileWritten("modules", path, text)
}

// settleModules is called by the Rust part before this device's first
// fleet file is written (`lmice-go modules settle`): where neither file
// exists it writes the choice down (on a fresh install every module off, on
// a device used before what it had), so it stays once the fleet exists. A
// device with a modules file, or with a fleet file of its own already, is
// left as it is.
func settleModules() error {
	if !noModuleFiles() {
		return nil
	}
	if freshInstall() {
		return writeModuleSettings(freshModuleSettings())
	}
	return writeModuleSettings(readModuleSettings())
}

// stopModuleTimer stops a module's user timer (a variable for tests).
var stopModuleTimer = func(unit string) {
	cmd := exec.Command("systemctl", "--user", "disable", "--now", unit)
	env := os.Environ()
	if os.Getenv("XDG_RUNTIME_DIR") == "" {
		env = append(env, fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", os.Getuid()))
	}
	cmd.Env = env
	_ = cmd.Run()
}

// switchModule is `lmice modules on|off ID` once approved.
func switchModule(id string, enable bool) (string, error) {
	m, err := findModule(id)
	if err != nil {
		return "", err
	}
	// A fresh install's choice is written down first, so switching one on
	// leaves the others off.
	current := readModuleSettings()
	if freshInstall() {
		current = freshModuleSettings()
	}
	isOn := func(id string) bool { return moduleOn(id, current, false, moduleSetUp) }
	if !enable {
		for _, other := range lmiceModules {
			if slices.Contains(other.Needs, id) && isOn(other.ID) {
				return "", bareError{fmt.Errorf("%s needs %s; turn %s off first", other.ID, id, other.ID)}
			}
		}
	} else {
		for _, need := range m.Needs {
			if !isOn(need) {
				return "", bareError{fmt.Errorf("%s needs %s; turn %s on first", id, need, need)}
			}
		}
	}
	drop := func(list []string) []string {
		return slices.DeleteFunc(slices.Clone(list), func(s string) bool { return s == id })
	}
	current.off, current.on = drop(current.off), drop(current.on)
	if enable {
		current.on = append(current.on, id)
		slices.Sort(current.on)
	} else {
		current.off = append(current.off, id)
		slices.Sort(current.off)
	}
	if current.off == nil {
		current.off = []string{}
	}
	if err := writeModuleSettings(current); err != nil {
		return "", err
	}
	note := ""
	if m.Timer != "" {
		unit := "lmice-" + m.Timer + ".timer"
		if enable {
			note = "; its timer starts with: lmice " + m.Timer + " schedule on"
		} else {
			stopModuleTimer(unit)
			note = "; its timer " + unit + " is stopped"
		}
	}
	if !enable {
		return m.ID + " is off: its commands, checks and pages are hidden, nothing was deleted" + note, nil
	}
	commands := make([]string, len(m.Commands))
	for i, c := range m.Commands {
		commands[i] = "lmice " + c
	}
	return m.ID + " is on: " + strings.Join(commands, ", ") + note, nil
}

// sayLine is a command's one-line answer: the line, or with -o json
// {"schema_version": "linuxmice.message.v1", "detail": LINE}, as the Rust
// part says one.
func sayLine(opts cli.Options, out io.Writer, line string) error {
	if opts.JSON {
		return cli.WriteJSON(out, struct {
			Schema string `json:"schema_version"`
			Detail string `json:"detail"`
		}{"linuxmice.message.v1", line})
	}
	_, err := fmt.Fprintln(out, line)
	return err
}

const modulesDetails = "The core (devices, setup, tools, health, Attention, the change log, the fleet file) is always on. Every other part is a module; switching one off hides its commands, Attention checks, timer and GUI pages on this device, and deletes nothing. A fresh install starts with the core only: every module is off until a person or an agent switches it on, and `modules on ID` first shows what it brings (its commands, Attention checks, pages, what runs on its own, a measured cost). A device set up before 2026-11-16 keeps the modules it had."

// cmdModules is `lmice modules` in the command table (main.go): its help and how it runs.
var cmdModules = Command{
	Name:    "modules",
	About:   "lmice's building blocks: a small core plus modules you switch on or off per device",
	Details: modulesDetails,
	Example: "lmice modules; lmice modules on vault -n; lmice modules on vault; lmice modules off vault",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Options: on ID (says what the module brings, then asks), off ID (nothing is deleted), -o json, -y (approve), -n (show the plan, change nothing)\n",
	run:     runModules,
}

// runModules is `lmice modules [on|off ID]`.
func runModules(opts cli.Options, out io.Writer) (err error) {
	rest := opts.Rest
	if len(rest) == 0 {
		r := listModules()
		if opts.JSON {
			return cli.WriteJSON(out, r)
		}
		_, err := fmt.Fprintln(out, textModules(r))
		return err
	}
	verb := rest[0]
	switch verb {
	case "settle":
		// Plumbing for the Rust part (settleModules), not listed.
		return settleModules()
	case "on", "off":
	default:
		return cli.UsageError(fmt.Sprintf("lmice modules: unknown %q (on ID, off ID; lmice modules --help)", verb))
	}
	if len(rest) != 2 {
		return cli.UsageError(fmt.Sprintf("lmice modules %s needs one module id, as lmice modules lists them", verb))
	}
	id := rest[1]
	question := fmt.Sprintf("Switch module %s off here? Nothing is deleted.", id)
	shown := false
	if verb == "on" {
		// What it brings first (its commands, Attention's checks, its
		// pages, what runs, a measured cost), then the question; -n stops
		// after it, as with every change.
		plan, err := planModule(id)
		if err != nil {
			return err
		}
		if !opts.Yes || opts.DryRun {
			if opts.JSON {
				err = cli.WriteJSON(out, plan)
			} else {
				_, err = fmt.Fprintln(out, textModulePlan(plan))
			}
			if err != nil {
				return err
			}
			shown = true
		}
		question = fmt.Sprintf("Switch module %s on here?", id)
	} else if _, err := findModule(id); err != nil {
		return err
	}
	if err := cli.Approve(opts, question); err != nil {
		if shown && opts.JSON && err != cli.ErrPlanned {
			// The plan is the one JSON document on stdout.
			return cli.Answered{Err: err}
		}
		return err
	}
	defer func() { changes.RecordApproved("modules."+verb, question, err) }()
	line, err := switchModule(id, verb == "on")
	if err != nil {
		return err
	}
	return sayLine(opts, out, line)
}

// attentionModulesHere is this device's modules as Attention and the guide
// read them: the modules off here and the module of each GUI page and
// command word.
func attentionModulesHere() attentionModules {
	mods := attentionModules{Off: readModulesHere().off(), Pages: map[string]string{}, Commands: map[string]string{}}
	for _, m := range lmiceModules {
		for _, c := range m.Commands {
			mods.Commands[c] = m.ID
		}
		for _, p := range m.Pages {
			mods.Pages[p[0]] = m.ID
		}
	}
	return mods
}
