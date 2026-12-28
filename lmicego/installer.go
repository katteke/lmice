package main

// lmice tools installer: lmice in one line on another machine.
//
//	curl -fsSL BASE/install.sh | sh     Linux (Debian, Ubuntu), WSL, macOS
//	irm BASE/install.ps1 | iex          Windows: lmice.exe, natively, then joins the fleet
//	$env:LMICE_STANDALONE = '1'; irm BASE/install.ps1 | iex
//	                                    Windows: lmice.exe, kept on its own
//	$env:LMICE_REACH = '1'; irm BASE/install.ps1 | iex
//	                                    Windows: lmice.exe, reaching the fleet
//	                                    one way (reach.go)
//
// `lmice tools installer build` writes the install site: a folder any web
// server can serve as it is, from the release registry `lmice tools publish`
// fills (ADR 0056, ADR 0060):
//
//	install.sh, install.ps1                  BASE written into them (and into
//	                                         install.ps1 the release key, this
//	                                         machine's name, windows-ssh.ps1 and
//	                                         the devices a reaching PC runs lmice
//	                                         on, with their pinned host keys)
//	fleet.pub                                this machine's public fleet key: a
//	                                         Windows PC's join ending lets it in
//	lmice/latest                             the newest version, then one target per line
//	lmice/VERSION/lmice-VERSION-TARGET.tar.gz, .sha256, .sha256.minisig
//	NAME/latest, NAME/VERSION/...            each product `build --with NAME,...`
//	                                         carries beside lmice, laid out the same
//	site.json                                what was built, for this command
//
// The products (separate products a person may add beside lmice or leave
// out): install.sh and install.ps1 carry their names, take --with
// NAME,... (install.ps1: $env:LMICE_WITH) and in a terminal ask once which
// to add, none by default; each one picked is downloaded for that machine's
// own system only and checked against the same release key as lmice.
//
// micedale serves the default folder at /install/ without signing in (the
// tailnet only, through Tailscale Serve), so BASE is micedale's address
// plus /install. The day releases are public (ADR 0109: nothing is
// published until it is approved), the same folder goes to the public home,
// built with that BASE: one setting. The scripts check every build against
// the release key built into them, so whoever serves the folder cannot make
// a machine install something else.
//
// `lmice tools installer` (read-only) prints the lines for the folder
// built here, or for the one on the machine -d names.

import (
	"cmp"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

//go:embed install.sh
var installSh string

//go:embed install.ps1
var installPs1 string

// uninstallPs1 takes lmice off a Windows PC again: Settings, Apps, lmice,
// Uninstall runs the copy install.ps1 puts beside lmice.exe, and
// `irm SITE/uninstall | iex` the site's (an install from before that entry).
//
//go:embed uninstall.ps1
var uninstallPs1 string

// windowsSSHSteps are the steps that turn on Windows' own SSH server for
// lmice: `lmice windows ssh` runs the same file (crates/lmice include_str!).
//
//go:embed windows-ssh.ps1
var windowsSSHSteps string

const (
	installerSchema = "linuxmice.tools.installer.v1"
	// basePlaceholder is where install.sh and install.ps1 take BASE.
	basePlaceholder = "@LMICE_BASE@"
	// siteTool is the tool the site offers: lmice with lmice-go.
	siteTool = "lmice"
)

var (
	// A base the scripts accept as it is: no quote, space or shell character.
	siteBasePattern    = regexp.MustCompile(`^(https?|file)://[A-Za-z0-9._~:/%+@=-]+$`)
	siteVersionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	siteTargetPattern  = regexp.MustCompile(`^[a-z0-9]+-[a-z0-9_]+$`)
	// A product's name: a package name of the registry, which is also a
	// folder of the site and a word the scripts take as it is.
	siteProductPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
)

// siteState is site.json: what `installer build` put in the folder.
type siteState struct {
	Base    string   `json:"base"`
	Version string   `json:"version"`
	Targets []string `json:"targets"`
	Built   string   `json:"built"`
	// Reach: the devices install.ps1's reach ending runs lmice on.
	Reach []string `json:"reach,omitempty"`
	// Products: what --with carries beside lmice, kept for the next build.
	Products []siteProduct `json:"products,omitempty"`
	// CASHA256: the SHA-256 of the fleet's own authority the site carries
	// as ca.crt (fleetca.go), which every line checks before trusting it.
	CASHA256 string `json:"ca_sha256,omitempty"`
}

// siteProduct is a product the site carries beside lmice: its newest
// release, in NAME/latest and NAME/VERSION/ as lmice's is.
type siteProduct struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Targets []string `json:"targets"`
}

// productNames are the products' names, in the site's order.
func productNames(products []siteProduct) []string {
	names := make([]string, len(products))
	for i, p := range products {
		names[i] = p.Name
	}
	return names
}

// InstallerReport is `lmice tools installer` and what `build` ends with.
type InstallerReport struct {
	Schema  string   `json:"schema_version"`
	Device  string   `json:"device"`
	Dir     string   `json:"dir"`
	Built   bool     `json:"built"`
	Base    string   `json:"base,omitempty"`
	Version string   `json:"version,omitempty"`
	Targets []string `json:"targets"`
	BuiltAt string   `json:"built_at,omitempty"`
	// Unix is the line for Linux, macOS and WSL; Windows the PowerShell one
	// (lmice.exe, then the join ending where the site has fleet.pub), and
	// WindowsStandalone the same kept on its own.
	Unix              string `json:"unix,omitempty"`
	Windows           string `json:"windows,omitempty"`
	WindowsStandalone string `json:"windows_standalone,omitempty"`
	// WindowsReach: the PC reaches this fleet one way (reach.go), through
	// the devices in Reach; only when the site names some.
	WindowsReach string   `json:"windows_reach,omitempty"`
	Reach        []string `json:"reach,omitempty"`
	// WindowsReachExe is the same reach done by a PC's lmice.exe that is
	// there already, no script downloaded (reachsite.go); only with the
	// fleet's authority and a site at its own address plus /install.
	WindowsReachExe string `json:"windows_reach_exe,omitempty"`
	// WindowsUninstall takes lmice off a PC again, for an install from
	// before its entry in Settings, Apps (uninstall.ps1); UnixUninstall off
	// a Linux machine or a Mac without lmice (uninstall.sh, the script
	// lmice uninstall runs).
	WindowsUninstall string `json:"windows_uninstall,omitempty"`
	UnixUninstall    string `json:"unix_uninstall,omitempty"`
	// Join: the site offers fleet.pub, so the Windows line joins this
	// machine's fleet.
	Join bool `json:"join"`
	// Products: what the lines offer beside lmice (build --with); the line
	// asks in a terminal, and UnixWith and WindowsWith name them all.
	Products    []siteProduct `json:"products"`
	UnixWith    string        `json:"unix_with,omitempty"`
	WindowsWith string        `json:"windows_with,omitempty"`
	// About says what the lines do, the same words the GUI and
	// docs/install.md show.
	About  string `json:"about,omitempty"`
	Detail string `json:"detail"`
	// Changed: build wrote something (false when the folder was current).
	Changed bool `json:"changed,omitempty"`
	// CASHA256: the site is served on a certificate of the fleet's own
	// authority, and the lines take it from ca.crt only when its SHA-256 is
	// this one (fleetca.go).
	CASHA256 string `json:"ca_sha256,omitempty"`
}

const installerOptions = "installer: -d D (read the folder on that machine; signing: a Mac); installer build: --base URL (the address the folder is served at, kept for the next build), --with NAME,... (products of the release registry the lines offer beside lmice, each its newest signed release; kept for the next build; --with none carries none), --dir DIR (default ~/.local/share/linuxmice/install), -y, -n\n"

// cmdTools is `lmice tools` in the command table (main.go): its help and how it runs.
var cmdTools = Command{
	// lmice tools (toolscmd.go, ADR 0132 step 5): the tools, their
	// releases and rolls; installer, signing, prune and verify beside.
	Name:    "tools",
	About:   "Self-built tools (lmice, micedale, the integrations' tools): installed, outdated, running, release or source; update, publish, roll, install and schedule them; the one-line install for another machine (installer), signing on a Mac (signing), and lmice or a product on a Windows PC of the fleet (install).",
	Details: toolsDetails + "\n\n`tools installer`: the lines to paste, curl -fsSL BASE/install.sh | sh on Linux, macOS and WSL, and irm BASE/install.ps1 | iex on Windows (lmice.exe natively, no WSL, then it joins this fleet: Windows' own SSH server after one administrator prompt, from the fleet's own networks only (the fleet file's [fleet] networks, the tailnet when it names none), keys only; with $env:LMICE_STANDALONE = '1' first it stays on its own), with the address they come from; each checks the build (its checksum, and its signature against lmice's release key: on Windows by the lmice.exe already there, else minisign.exe where it is on PATH, else the line's own PowerShell; never unchecked) and installs it without root or administrator; `installer build` writes the folder they come from (install.sh, install.ps1, fleet.pub with this machine's public fleet key, and the newest signed lmice from the release registry), which micedale serves at its own address plus /install; with --with NAME,... it also carries those products of the registry, which the lines offer beside lmice (asked once in a terminal, none by default; sh -s -- --with NAME or $env:LMICE_WITH picks without asking), each fetched only for that machine's system and checked with the same release key.\n\n`tools signing`, for a Mac: macOS remembers a permission (Documents, Screen Recording) per code signature and a Go build's own signature is that one build's, so it asked again after every update; this makes an identity of lmice's own on the Mac (its key never leaves it, in a keychain of its own), has macOS trust it for code signing after one password dialog on the Mac's screen, and signs the programs lmice installed there, and every release lmice installs there after it, so macOS asks once per program.\n\n`tools install lmice -d PC` (and lmice tools roll lmice, for every one): a native Windows PC of the fleet runs the install line's own script over its own SSH, which downloads the install site's build and checks it there (its checksum, its signature by the lmice.exe in use), then brings what a rerun of the line brings (PATH, the Settings entry, gui.txt, the Start entry) and nothing else; a held or offline PC is skipped, and a build Windows refuses to start (Smart App Control on Windows 11, or a policy) is kept aside there with the lmice.exe in use left as it was (blocked, exit 1), tried again at the next roll only; `tools install NAME -d PC` (and lmice tools roll NAME, for a tool whose release has a Windows build) puts a product the install site carries beside lmice.exe the same way, and every update brings the products already there to their newest",
	Example: "lmice tools; lmice tools status (the same look); lmice tools --fleet; lmice tools update micedale --device server2; lmice tools publish micedale -y; lmice tools publish lmice --out DIR --from-source CHECKOUT -y; lmice tools roll lmice -n; lmice tools roll lmice -y; lmice tools install lmice --update -y; lmice tools install --update -y; lmice tools install micedale --version 2026.11.01-abc1234 -d server2 -y; lmice tools schedule on; lmice tools schedule off -d laptop -y; lmice tools installer; lmice tools installer -o json; lmice tools install lmice -d PC -n; lmice tools install lmice -d PC -y; lmice tools install NAME -d PC -n; lmice tools installer -d server1; lmice tools installer build --base https://HOST:PORT/install -n; lmice tools installer build -y; lmice tools installer build --with NAME,NAME -n; lmice tools signing -d mac; lmice tools signing -d mac -y",
	Changes: true,
	// Release builds, the install site and its scripts, a Mac's signing
	// identity, the registry's older releases: no data of a device.
	Data:    dataSettings,
	words:   true,
	options: toolsOptions + installerOptions,
	run:     runTools,
}

// runTools is `lmice tools`: the tools themselves, their releases and rolls
// (toolscmd.go, ADR 0132 step 5), `installer`, `signing` (macsigning.go),
// `prune` (releaseprune.go) and `verify`; lmice.exe and lmice on macOS
// answer the parts that run there.
func runTools(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 0 && opts.Rest[0] == "verify" {
		return toolsVerify(opts, opts.Rest[1:], out)
	}
	if len(opts.Rest) == 1 && opts.Rest[0] == "status" {
		// `tools status` is the look's own name (the MCP's tools_status):
		// the same as `lmice tools`.
		opts.Rest = nil
	}
	if platform.NativeWindows {
		// lmice.exe: it updates itself (windowsupdate.go); the rest of
		// lmice tools runs on a fleet device.
		if len(opts.Rest) > 1 && opts.Rest[0] == "update" && opts.Rest[1] == "schedule" {
			// Its daily update as a Task Scheduler task (schedulejobs.go).
			return switchTaskJob(opts, toolsUpdateJob, opts.Rest[2:], out)
		}
		if len(opts.Rest) > 0 && opts.Rest[0] == "update" {
			return windowsSelfUpdate(opts, opts.Rest[1:], os.Stdin, out)
		}
		// A fleet's own releases, built and signed here (releasepublish.go).
		if len(opts.Rest) > 0 && opts.Rest[0] == "release-key" {
			return runReleaseKey(opts, opts.Rest[1:], out)
		}
		if len(opts.Rest) > 0 && opts.Rest[0] == "publish" {
			return runReleasePublish(opts, opts.Rest[1:], out)
		}
		if len(opts.Rest) == 0 && !opts.Fleet && len(opts.Devices) == 0 {
			// The look: this PC's own tools (windowstools.go).
			return windowsToolsStatus(opts, out)
		}
		return cli.UsageError("lmice tools on a Windows PC: `lmice tools` (this PC's own tools, installed and outdated), `lmice tools update` (lmice.exe takes its newest build, or with --from-source builds itself from a checkout of lmice) and `lmice tools verify FILE`, and a fleet's own releases: `lmice tools release-key VAULT/NAME` and `lmice tools publish lmice --key VAULT/NAME`; the rest of lmice tools runs on a fleet device")
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "signing" {
		return runSigning(opts, opts.Rest[1:], out)
	}
	if !platform.GoOnly() && (len(opts.Rest) == 0 || slices.Contains([]string{"update", "publish", "roll", "install", "schedule", "recipes"}, opts.Rest[0])) {
		// The whole lmice's tools (toolscmd.go, ADR 0132 step 5).
		return runToolsWhole(opts, out)
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "install" {
		// lmice on the fleet's Windows PCs (windowsroll.go), from the Go
		// part alone.
		return windowsInstall(opts, opts.Rest[1:], out)
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "prune" {
		// The registry's old releases (releaseprune.go).
		return runReleasePrune(opts, opts.Rest[1:], out)
	}
	if len(opts.Rest) == 0 || opts.Rest[0] != "installer" {
		return cli.UsageError("lmice tools here (its Go part alone): `tools installer`, `tools signing`, `tools install NAME -d PC` and `tools prune`; the rest runs on a fleet device (lmice help tools)")
	}
	words := opts.Rest[1:]
	if len(words) > 0 && words[0] == "build" {
		return installerBuild(opts, words[1:], out)
	}
	dir := ""
	for i := 0; i < len(words); i++ {
		switch {
		case words[i] == "--dir" && i+1 < len(words):
			i++
			dir = words[i]
		default:
			return cli.UsageError(fmt.Sprintf("lmice tools installer: unexpected %q (lmice tools installer [build] [--dir DIR])", words[i]))
		}
	}
	return installerShow(opts, dir, out)
}

func defaultSiteDir(home string) string {
	return filepath.Join(home, ".local", "share", "linuxmice", "install")
}

// siteDir is --dir (~/ allowed) or the default; it must end up absolute.
func siteDir(dir string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	switch {
	case dir == "":
		return defaultSiteDir(home), nil
	case dir == "~":
		return home, nil
	case strings.HasPrefix(dir, "~/"):
		dir = filepath.Join(home, dir[2:])
	}
	if !filepath.IsAbs(dir) || strings.ContainsAny(dir, "\x00\n") {
		return "", cli.UsageError(fmt.Sprintf("--dir %q: a folder, ~/... or absolute", dir))
	}
	return filepath.Clean(dir), nil
}

// installAbout says what the lines do.
const installAbout = "The first downloads the build for that machine, checks it against lmice's release key and its checksum, and installs it in the home folder, without root; run again, it updates or changes nothing. The Windows lines install lmice.exe natively (no WSL, no administrator) in %LOCALAPPDATA%\\lmice, on the user's PATH, after its checksum and its signature (by the lmice.exe already there on an update, else minisign.exe where it is on PATH, else the line's own PowerShell; in Constrained Language Mode without either nothing is installed), and run lmice health; then the first turns on Windows' own SSH server after one administrator prompt (from the fleet's own networks only: the fleet file's [fleet] networks, the tailnet's 100.64.0.0/10 when it names none; keys only, this fleet's key from fleet.pub) and prints the lmice fleet join command for this machine, the second keeps the PC on its own (lmice fleet standalone), and the third makes the PC reach this fleet one way: its own key, made there, and one lmice fleet reach command for this machine that lets it in on the reach devices from its address only; every lmice command it does not run on the PC itself then runs with the whole lmice of the first of those that answers, and nothing lets the fleet in to the PC."

// installLines are the lines for a base.
func installLines(base string) (unix, windows, standalone, reach string) {
	// One short line each, nothing to set first (a line typed by hand must
	// be one short command): micedale serves SITE/join, /reach
	// and /solo, SITE being BASE without its /install.
	site, short := strings.CutSuffix(base, "/install")
	line := func(name, file string) string {
		if short {
			return "irm " + site + "/" + name + " | iex"
		}
		return "irm " + base + "/" + file + " | iex"
	}
	return "curl -fsSL " + base + "/install.sh | sh", line("join", "install.ps1"), line("solo", "solo.ps1"), line("reach", "reach.ps1")
}

// withLines are the lines that add every product named beside lmice, as
// a person or a script picks them without a question.
func withLines(base string, names []string) (unix, windows string) {
	if len(names) == 0 {
		return "", ""
	}
	list := strings.Join(names, ",")
	_, join, _, _ := installLines(base)
	return "curl -fsSL " + base + "/install.sh | sh -s -- --with " + list, "$env:LMICE_WITH = '" + list + "'; " + join
}

// uninstallLine is the one line that takes lmice off a Windows PC
// the same script as Settings, Apps, lmice, Uninstall.
func uninstallLine(base string) string {
	if site, short := strings.CutSuffix(base, "/install"); short {
		return "irm " + site + "/uninstall | iex"
	}
	return "irm " + base + "/uninstall.ps1 | iex"
}

// unixUninstallLine takes lmice off a Linux machine or a Mac, as lmice
// uninstall -y does there.
func unixUninstallLine(base string) string {
	return "curl -fsSL " + base + "/uninstall.sh | sh"
}

// The placeholders install.ps1 takes besides its base.
const (
	keyPlaceholder        = "@LMICE_KEY@"
	controllerPlaceholder = "@LMICE_CONTROLLER@"
	stepsPlaceholder      = "@LMICE_SSH_STEPS@"
	reachPlaceholder      = "@LMICE_REACH@"
	endingPlaceholder     = "@LMICE_ENDING@"
	// productsPlaceholder, in both scripts: the products the site carries
	// beside lmice, their names separated by spaces.
	productsPlaceholder = "@LMICE_PRODUCTS@"
	// networksPlaceholder: the fleet's own networks (fleetnetworks.go),
	// separated by spaces; none written in is the tailnet's alone.
	networksPlaceholder = "@LMICE_NETWORKS@"
	// githubPlaceholder, in install.ps1: the GitHub releases repository
	// (OWNER/NAME) lmice tools update takes lmice.exe from; none on a site.
	githubPlaceholder = "@LMICE_GITHUB@"
)

// renderPowerShell is install.ps1 with its base, the release key, the name
// of the machine whose fleet it joins, the SSH steps, the reach lines
// (reachLines), the products it offers and the fleet's networks written in
// (one pass: nothing written in is read for placeholders again).
func renderPowerShell(base, controller string, reach, products []string, networks []netip.Prefix, ending ...string) string {
	end := ""
	if len(ending) > 0 {
		end = ending[0]
	}
	return renderPowerShellFrom(base, "", controller, reach, products, networks, end)
}

// renderPowerShellFrom is renderPowerShell with a GitHub releases
// repository (OWNER/NAME, or "" for the site at base) written in. The reach
// list's line goes with its newline, so an empty list leaves the here-string
// with no line rather than a blank one: a roll sends this script on
// PowerShell's stdin, whose reader drops a blank line inside a here-string,
// and powershellStdin refuses such a script (a roll once failed on a PC
// with "the install script gave no answer").
func renderPowerShellFrom(base, github, controller string, reach, products []string, networks []netip.Prefix, ending string) string {
	reachLines := ""
	if len(reach) > 0 {
		reachLines = strings.Join(reach, "\n") + "\n"
	}
	return strings.NewReplacer(basePlaceholder, base, githubPlaceholder, github, keyPlaceholder, releaseKey(), controllerPlaceholder, controller, stepsPlaceholder, strings.TrimRight(windowsSSHSteps, "\n"), reachPlaceholder+"\n", reachLines, endingPlaceholder, ending, productsPlaceholder, strings.Join(products, " "), networksPlaceholder, networksList(networks)).Replace(installPs1)
}

// reachData is the site's reach.txt: what reach.ps1 has written in (the
// controller's name, the fleet's networks and the reach lines), as data, for
// install.ps1 run from a clone of lmice as it is: a PC that reached the
// fleet once runs its own copy of the script after that and takes only data
// from the site (a security review's finding).
func reachData(controller string, reach []string, networks []netip.Prefix) string {
	lines := []string{"# lmice's reach list, read as data by install.ps1 run from a clone (LMICE_REACH=1 and LMICE_BASE)."}
	if controller != "" {
		lines = append(lines, "controller "+controller)
	}
	if n := networksList(networks); n != "" {
		lines = append(lines, "networks "+n)
	}
	return strings.Join(append(lines, reach...), "\n") + "\n"
}

// plainFleetKey is a public key the join ending takes as it is: one
// ssh-ed25519 line with nothing a PowerShell string could break on (the
// rule lmice windows ssh keeps, plain_key in crates/lmice).
func plainFleetKey(key string) bool {
	if !strings.HasPrefix(key, "ssh-ed25519 ") || len(key) >= 200 {
		return false
	}
	for _, r := range key {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(" +/=@._-", r)) {
			return false
		}
	}
	return true
}

// fleetKeyToMake is where this machine's fleet key is to be made for the
// install site: only for a fleet (its file names one) whose machine has no
// fleet key yet, never over half of one (lmice fleet join refuses that
// too); "" otherwise.
func fleetKeyToMake(pub string, settings map[string]string) string {
	if pub != "" || settings["name"] == "" {
		return ""
	}
	path := os.Getenv("LINUXMICE_FLEET_KEY")
	if path == "" {
		path = filepath.Join(fleetStateDir(), "id_ed25519")
	}
	for _, p := range []string{path, path + ".pub"} {
		if _, err := os.Lstat(p); err == nil {
			return ""
		}
	}
	return path
}

// newFleetKey makes this machine's fleet key at path as lmice fleet join
// does (crates/lmice fleet_access.rs, ensure_fleet_key): ed25519, no
// passphrase, its folder 0700, comment linuxmice-fleet@HOST; it returns
// the public line. A variable, so a test runs no ssh-keygen.
var newFleetKey = func(path string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	host, _ := os.Hostname()
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "linuxmice-fleet@"+cmp.Or(host, "device"), "-f", path).CombinedOutput(); err != nil {
		return "", fmt.Errorf("ssh-keygen could not make the fleet key %s: %s", path, firstLine(string(out)))
	}
	raw, err := os.ReadFile(path + ".pub")
	if err != nil {
		return "", err
	}
	key := strings.TrimSpace(string(raw))
	if !plainFleetKey(key) {
		return "", fmt.Errorf("%s.pub is no key lmice takes", path)
	}
	return key, nil
}

// fleetPublicKey is this machine's public fleet key (LINUXMICE_FLEET_KEY's
// .pub, else ~/.local/state/linuxmice/fleet/id_ed25519.pub), the key a
// Windows PC's join ending lets in; "" when there is none lmice takes. Only
// the public half is ever read. A variable, so a test never reads the real
// one.
var fleetPublicKey = func() string {
	path := os.Getenv("LINUXMICE_FLEET_KEY")
	if path != "" {
		path += ".pub"
	} else {
		state := os.Getenv("XDG_STATE_HOME")
		if !filepath.IsAbs(state) {
			home, err := os.UserHomeDir()
			if err != nil {
				return ""
			}
			state = filepath.Join(home, ".local", "state")
		}
		path = filepath.Join(state, "linuxmice", "fleet", "id_ed25519.pub")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if key := strings.TrimSpace(string(raw)); plainFleetKey(key) {
		return key
	}
	return ""
}

// renderInstaller is a script with its base and the products it offers
// written in (one pass).
func renderInstaller(script, base string, products ...string) string {
	return strings.NewReplacer(basePlaceholder, base, productsPlaceholder, strings.Join(products, " ")).Replace(script)
}

func readSite(dir string) (siteState, bool) {
	var s siteState
	raw, err := os.ReadFile(filepath.Join(dir, "site.json"))
	if err != nil || json.Unmarshal(raw, &s) != nil || !siteBasePattern.MatchString(s.Base) || !siteVersionPattern.MatchString(s.Version) {
		return siteState{}, false
	}
	// Only products whose name and version can name a folder.
	kept := s.Products[:0]
	for _, p := range s.Products {
		if siteProductPattern.MatchString(p.Name) && p.Name != siteTool && siteVersionPattern.MatchString(p.Version) {
			kept = append(kept, p)
		}
	}
	s.Products = kept
	// Only a SHA-256 goes into a line.
	s.CASHA256 = strings.ToLower(s.CASHA256)
	if _, err := hex.DecodeString(s.CASHA256); err != nil || len(s.CASHA256) != 64 {
		s.CASHA256 = ""
	}
	return s, true
}

func siteReport(dir, device string) InstallerReport {
	r := InstallerReport{Schema: installerSchema, Device: device, Dir: dir, Targets: []string{}, Products: []siteProduct{}}
	s, ok := readSite(dir)
	if !ok {
		r.Detail = fmt.Sprintf("no install site in %s yet: on the release host, lmice tools installer build --base URL -y (URL: the address that folder is served at; micedale serves it at its own address plus /install)", dir)
		return r
	}
	r.Built, r.Base, r.Version, r.Targets, r.BuiltAt = true, s.Base, s.Version, s.Targets, s.Built
	var reach string
	r.Unix, r.Windows, r.WindowsStandalone, reach = installLines(s.Base)
	r.WindowsUninstall, r.UnixUninstall = uninstallLine(s.Base), unixUninstallLine(s.Base)
	if len(s.Reach) > 0 {
		r.WindowsReach, r.Reach = reach, s.Reach
	}
	_, err := os.Stat(filepath.Join(dir, "fleet.pub"))
	r.Join = err == nil
	r.About = installAbout
	r.Detail = fmt.Sprintf("lmice %s for %s, served at %s", s.Version, strings.Join(s.Targets, ", "), s.Base)
	if len(s.Products) > 0 {
		r.Products = s.Products
		r.UnixWith, r.WindowsWith = withLines(s.Base, productNames(s.Products))
		r.Detail += ", with " + strings.Join(productNames(s.Products), ", ") + " offered beside it"
	}
	r.pinLines(s.Base, s.CASHA256)
	return r
}

func installerShow(opts cli.Options, dir string, out io.Writer) error {
	if len(opts.Devices) > 1 || opts.Fleet {
		return cli.UsageError("lmice tools installer reads one machine: -d D")
	}
	report, err := installerRead(opts, dir)
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err = io.WriteString(out, textInstaller(report))
	return err
}

// installerRead reads the folder here, or on the machine -d names through
// that machine's lmice-go.
func installerRead(opts cli.Options, dir string) (InstallerReport, error) {
	this, m := platform.DeviceName(""), Machine{}
	if len(opts.Devices) == 1 {
		var err error
		if this, m, err = oneMachine(opts); err != nil {
			return InstallerReport{}, err
		}
	}
	if m.ID == "" || m.ID == this {
		folder, err := siteDir(dir)
		if err != nil {
			return InstallerReport{}, err
		}
		return siteReport(folder, this), nil
	}
	if dir != "" && !siteDirWord(dir) {
		return InstallerReport{}, cli.UsageError(fmt.Sprintf("--dir %q: a plain path (~/... or absolute)", dir))
	}
	args := "tools installer -o json"
	if dir != "" {
		args += " --dir '" + dir + "'"
	}
	script := `g="$HOME/.local/bin/lmice-go"
[ -x "$g" ] || g=$(command -v lmice-go 2>/dev/null) || { echo '{"error":"no lmice-go there"}'; exit 0; }
"$g" ` + args
	answer, err := runProbe(m, this, script, 30*time.Second)
	if err != nil {
		return InstallerReport{}, err
	}
	var r InstallerReport
	if json.Unmarshal([]byte(strings.TrimSpace(answer)), &r) != nil || r.Schema != installerSchema {
		return InstallerReport{}, fmt.Errorf("%s: its lmice-go has no tools installer yet (lmice tools roll lmice), or answered: %s", m.ID, firstLine(answer))
	}
	return r, nil
}

// siteDirWord is a --dir that can go into a remote shell in single quotes.
func siteDirWord(dir string) bool {
	return (strings.HasPrefix(dir, "/") || strings.HasPrefix(dir, "~/")) && !strings.ContainsAny(dir, "'\\\x00\n")
}

// textInstaller is what the command prints; the GUI and docs/install.md
// show the same lines.
func textInstaller(r InstallerReport) string {
	if !r.Built {
		return r.Detail + "\n"
	}
	windows := "Windows, in PowerShell (lmice.exe, a fleet of one: the site has no fleet.pub to join with):"
	if r.Join {
		windows = "Windows, in PowerShell (lmice.exe, then it joins this fleet: one administrator prompt):"
	}
	return fmt.Sprintf(`lmice in one line, from %s (lmice %s, built for %s):

Linux, macOS and WSL, in a terminal:
  %s
%s
  %s
Windows, kept on its own (a work laptop):
  %s
%s%s%s
%s
`, r.Base, r.Version, strings.Join(r.Targets, ", "), r.Unix, windows, r.Windows, r.WindowsStandalone, reachText(r), uninstallText(r), productsText(r), installAbout) + authorityText(r)
}

// authorityText says what the lines do first on a site served on the
// fleet's own authority.
func authorityText(r InstallerReport) string {
	if r.CASHA256 == "" {
		return ""
	}
	return fmt.Sprintf("This site is served on a certificate of the fleet's own authority, which a new machine does not trust yet: each line first takes %s/%s and trusts it only when its SHA-256 is %s (nothing is installed otherwise), then fetches everything with TLS checked against it. On Windows, Windows asks once to add that authority to the account's own Trusted Root (no administrator); an organisation's policy can refuse that, and then its IT adds the same file.\n", r.Base, caSiteFile, r.CASHA256)
}

// productsText says what the lines offer beside lmice.
func productsText(r InstallerReport) string {
	if len(r.Products) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("Products the lines offer beside lmice (in a terminal they ask once which to add, none by default; each downloads only that machine's build, checked against lmice's release key):\n")
	for _, p := range r.Products {
		fmt.Fprintf(&b, "  %s %s, for %s\n", p.Name, p.Version, strings.Join(p.Targets, ", "))
	}
	fmt.Fprintf(&b, "Adding them without the question (leave out the ones not wanted):\n  %s\n  %s\n", r.UnixWith, r.WindowsWith)
	return b.String()
}

// reachText is the reach line, where the site names devices to reach.
func reachText(r InstallerReport) string {
	if r.WindowsReach == "" {
		return ""
	}
	text := fmt.Sprintf("Windows, reaching this fleet one way (a work laptop: it reaches the fleet through %s, nothing reaches it):\n  %s\n", strings.Join(r.Reach, ", "), r.WindowsReach)
	if r.WindowsReachExe != "" {
		text += fmt.Sprintf("The same on a PC whose lmice.exe is there already, no script downloaded:\n  %s\n", r.WindowsReachExe)
	}
	return text
}

// uninstallText is the lines that take lmice off a machine again (lmice
// uninstall -y does the same where lmice is).
func uninstallText(r InstallerReport) string {
	if r.WindowsUninstall == "" {
		return ""
	}
	return fmt.Sprintf("Taking lmice off a machine again (or lmice uninstall -y there; -n shows what it would do), your settings kept in one folder:\n  Linux and macOS: %s\n  Windows (also Settings, Apps, lmice, Uninstall): %s\n", r.UnixUninstall, r.WindowsUninstall)
}

// registry is where `lmice tools publish` puts releases: the fleet file's
// forgejo_url and forgejo_owner (LMICE_FORGEJO_URL and LMICE_FORGEJO_OWNER
// first, as lmice reads them), with the package token of the release host;
// in a fleet with no Forgejo, its GitHub releases repository
// (githubreleases.go).
type registry struct {
	url, owner, token string
	client            *http.Client
	// github is OWNER/NAME when the releases are a GitHub repository's (url
	// is then GitHub's API); assets maps its files to their API addresses.
	github string
	assets map[string]string
	// folder is a release folder on this machine (releaseFolder), the
	// copy to GitHub's source in a fleet with no Forgejo; read by
	// githubreleasecopy.go alone.
	folder string
}

func releaseRegistry(home string) (registry, error) {
	r := registry{url: strings.TrimRight(os.Getenv("LMICE_FORGEJO_URL"), "/"), owner: os.Getenv("LMICE_FORGEJO_OWNER"), client: &http.Client{Timeout: 10 * time.Minute}}
	github := os.Getenv("LMICE_GITHUB_RELEASES")
	if r.url == "" || r.owner == "" {
		settings := fleetSettings()
		if r.url == "" {
			r.url = strings.TrimRight(settings["forgejo_url"], "/")
		}
		if r.owner == "" {
			r.owner = settings["forgejo_owner"]
		}
		if github == "" {
			github = settings["github_releases"]
		}
	}
	if r.url == "" && r.owner == "" && github != "" {
		return githubRegistry(home, github)
	}
	if r.url == "" || r.owner == "" {
		return r, errors.New("releases need forgejo_url and forgejo_owner, or github_releases (OWNER/NAME), in the fleet file's [fleet] (or LMICE_FORGEJO_URL and LMICE_FORGEJO_OWNER, or LMICE_GITHUB_RELEASES), as lmice tools publish does")
	}
	if u, err := url.Parse(r.url); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || !cli.PlainName(r.owner) {
		return r, fmt.Errorf("forgejo_url %q or forgejo_owner %q is not usable", r.url, r.owner)
	}
	raw, err := os.ReadFile(filepath.Join(home, ".config", "linuxmice", "forgejo-token"))
	r.token = strings.TrimSpace(string(raw))
	if err != nil || r.token == "" {
		return r, errors.New("the release registry's token (~/.config/linuxmice/forgejo-token) is on the release host only: run this there (lmice fleet exec RELEASE_HOST -- lmice tools installer build -y)")
	}
	return r, nil
}

// namedReach is the reach list the install line carries: "fleet NAME"
// first when the fleet file names its fleet and there are devices.
func namedReach(name string, reach []string) []string {
	if !cli.PlainName(name) || len(reach) == 0 {
		return reach
	}
	return append([]string{"fleet " + name}, reach...)
}

// fleetLabelPattern is a label the reach line carries: plain words.
var fleetLabelPattern = regexp.MustCompile(`^[A-Za-z0-9 ._-]{1,40}$`)

// withLook adds how the fleet is shown, its colour and label from its
// fleet file's [fleet], after its name: the PC that reaches it shows the
// same (fleetword.go, gui.go). Nothing without a name or with a value the
// reach script would refuse.
func withLook(settings map[string]string, reach []string) []string {
	if len(reach) == 0 || !strings.HasPrefix(reach[0], "fleet ") {
		return reach
	}
	look := []string{reach[0]}
	if fleetColorPattern.MatchString(settings["color"]) {
		look = append(look, "color "+strings.ToLower(settings["color"]))
	}
	if fleetLabelPattern.MatchString(settings["label"]) {
		look = append(look, "label "+settings["label"])
	}
	return append(look, reach[1:]...)
}

// fleetSettings are the fleet file's [fleet] strings (key = "value").
func fleetSettings() map[string]string {
	out := map[string]string{}
	path, err := fleetFilePath()
	if err != nil {
		return out
	}
	raw, err := readFleetFile(path)
	if err != nil {
		return out
	}
	return parseFleetTable(string(raw))
}

func parseFleetTable(text string) map[string]string {
	out := map[string]string{}
	fleet, _ := tomlTable(text)["fleet"].(map[string]any)
	for k, v := range fleet {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}

func (r registry) get(path string) (*http.Response, error) {
	return r.getURL(r.url + path)
}

func (r registry) getURL(u string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	// The token goes in a header, never into a URL or a message (Go drops
	// it when a download is redirected to another host).
	r.authorize(req)
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the release registry: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		if r.github != "" && r.token == "" && (resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusUnauthorized) {
			return nil, fmt.Errorf("GitHub answered HTTP %d for %s without a token: a private releases repository needs one: ~/.config/linuxmice/github-releases-token (0600, read access to that repository's contents), or gh auth login", resp.StatusCode, r.github)
		}
		return nil, fmt.Errorf("the release registry answered HTTP %d for %s", resp.StatusCode, strings.TrimPrefix(u, r.url))
	}
	return resp, nil
}

func (r registry) getJSON(path string, v any) error {
	resp, err := r.get(path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(v)
}

type registryPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Created string `json:"created_at"`
}

// packages are the registry's generic packages whose name holds q (every
// one for ""): every page, as the search is by substring and a page holds
// 50 (releases.rs reads the same way).
func (r registry) packages(q string) ([]registryPackage, error) {
	if r.github != "" {
		return r.githubPackages()
	}
	var packages []registryPackage
	for page := 1; page <= 40; page++ {
		var got []registryPackage
		if err := r.getJSON(fmt.Sprintf("/api/v1/packages/%s?type=generic&q=%s&limit=50&page=%d", r.owner, url.QueryEscape(q), page), &got); err != nil {
			return nil, err
		}
		if len(got) == 0 {
			break
		}
		packages = append(packages, got...)
	}
	return packages, nil
}

// errNoRelease: the registry holds no release of the tool.
var errNoRelease = errors.New("no published release")

// newest is the tool's newest release, as lmice tools install picks it:
// the newest upload.
func (r registry) newest(tool string) (string, error) {
	packages, err := r.packages(tool)
	if err != nil {
		return "", err
	}
	sort.SliceStable(packages, func(i, j int) bool { return packages[i].Created > packages[j].Created })
	for _, p := range packages {
		if p.Name == tool {
			if !siteVersionPattern.MatchString(p.Version) {
				return "", fmt.Errorf("unexpected version %q in the registry", p.Version)
			}
			return p.Version, nil
		}
	}
	return "", fmt.Errorf("%s has %w: lmice tools publish %s", tool, errNoRelease, tool)
}

// held are the names the registry holds releases of, lmice left out: the
// products --with may name.
func (r registry) held() ([]string, error) {
	packages, err := r.packages("")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var names []string
	for _, p := range packages {
		if p.Name != siteTool && siteProductPattern.MatchString(p.Name) && !seen[p.Name] {
			seen[p.Name] = true
			names = append(names, p.Name)
		}
	}
	sort.Strings(names)
	return names, nil
}

// signedTargets are the targets a tool's version has whole in the registry.
func (r registry) signedTargets(tool, version string) ([]string, error) {
	var files []struct {
		Name string `json:"name"`
	}
	var names []string
	if r.github != "" {
		var err error
		if names, err = r.githubFiles(tool, version); err != nil {
			return nil, err
		}
	} else if err := r.getJSON(fmt.Sprintf("/api/v1/packages/%s/generic/%s/%s/files", r.owner, tool, version), &files); err != nil {
		return nil, err
	}
	for _, f := range files {
		names = append(names, f.Name)
	}
	targets := releaseTargets(tool, version, names)
	if len(targets) == 0 {
		return nil, fmt.Errorf("%s %s has no signed build (archive, .sha256 and .sha256.minisig): publish it again with lmice tools publish %s", tool, version, tool)
	}
	return targets, nil
}

// siteProducts are the products --with names (none: "none"), each at its
// newest signed release; a name the registry holds no release of is
// refused with the names it does hold.
func siteProducts(reg registry, names []string) ([]siteProduct, error) {
	products := []siteProduct{}
	for _, name := range names {
		version, err := reg.newest(name)
		if errors.Is(err, errNoRelease) {
			held, herr := reg.held()
			if herr != nil {
				return nil, herr
			}
			return nil, cli.UsageError(fmt.Sprintf("--with %s: the release registry holds no release of %s; it holds: %s (lmice tools publish NAME adds one)", name, name, strings.Join(held, ", ")))
		}
		if err != nil {
			return nil, err
		}
		targets, err := reg.signedTargets(name, version)
		if err != nil {
			return nil, err
		}
		products = append(products, siteProduct{Name: name, Version: version, Targets: targets})
	}
	return products, nil
}

// withNames reads --with: product names separated by commas, "none" for
// none, each checked before it names a folder or reaches a script.
func withNames(list string) ([]string, error) {
	names := []string{}
	if strings.TrimSpace(list) == "none" {
		return names, nil
	}
	seen := map[string]bool{}
	for _, name := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' }) {
		switch {
		case name == siteTool:
			return nil, cli.UsageError("--with: lmice is always on the site; name only the products to offer beside it")
		case !siteProductPattern.MatchString(name):
			return nil, cli.UsageError(fmt.Sprintf("--with %q: a product's name from the release registry (a-z, 0-9 and -), the names separated by commas, or none", name))
		case !seen[name]:
			seen[name] = true
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, cli.UsageError("--with NAME,NAME (products of the release registry) or --with none")
	}
	return names, nil
}

// releaseTargets are the targets a version has whole: the archive, its
// checksum and the checksum's signature.
func releaseTargets(tool, version string, files []string) []string {
	have := map[string]bool{}
	for _, f := range files {
		have[f] = true
	}
	prefix := tool + "-" + version + "-"
	var targets []string
	for _, f := range files {
		target, ok := strings.CutSuffix(strings.TrimPrefix(f, prefix), ".tar.gz")
		if !strings.HasPrefix(f, prefix) || !ok || !siteTargetPattern.MatchString(target) {
			continue
		}
		if have[f+".sha256"] && have[f+".sha256.minisig"] {
			targets = append(targets, target)
		}
	}
	sort.Strings(targets)
	return targets
}

// latestFile is lmice/latest: the version, then one target per line.
func latestFile(version string, targets []string) string {
	return version + "\n" + strings.Join(targets, "\n") + "\n"
}

// siteKey is the key the site build checks signatures against: the
// release key (a test signs with its own).
var siteKey = releaseKey

// releaseKey is the key install.sh checks builds against.
func releaseKey() string {
	for _, line := range strings.Split(installSh, "\n") {
		if v, ok := strings.CutPrefix(line, "LMICE_KEY='"); ok {
			return strings.TrimSuffix(v, "'")
		}
	}
	return ""
}

func installerBuild(opts cli.Options, words []string, out io.Writer) (err error) {
	base, dirWord := "", ""
	var with []string
	for i := 0; i < len(words); i++ {
		switch {
		case words[i] == "--base" && i+1 < len(words):
			i++
			base = strings.TrimRight(words[i], "/")
		case words[i] == "--dir" && i+1 < len(words):
			i++
			dirWord = words[i]
		case words[i] == "--with" && i+1 < len(words):
			i++
			if with, err = withNames(words[i]); err != nil {
				return err
			}
		default:
			return cli.UsageError(fmt.Sprintf("lmice tools installer build: unexpected %q (lmice tools installer build [--base URL] [--with NAME,...|none] [--dir DIR] -y)", words[i]))
		}
	}
	if len(opts.Devices) > 0 && opts.Devices[0] != platform.DeviceName("") {
		return cli.UsageError("lmice tools installer build runs on the release host itself: lmice fleet exec RELEASE_HOST -- lmice tools installer build -y")
	}
	dir, err := siteDir(dirWord)
	if err != nil {
		return err
	}
	old, built := readSite(dir)
	if base == "" {
		base = old.Base
	}
	if base == "" {
		return cli.UsageError("lmice tools installer build needs --base URL the first time: the address this folder is served at (micedale serves the default folder at its own address plus /install, e.g. https://HOST:PORT/install)")
	}
	if !siteBasePattern.MatchString(base) {
		return cli.UsageError(fmt.Sprintf("--base %q: an http(s) address without spaces or quotes", base))
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	reg, err := releaseRegistry(home)
	if err != nil {
		return err
	}
	version, err := reg.newest(siteTool)
	if err != nil {
		return err
	}
	targets, err := reg.signedTargets(siteTool, version)
	if err != nil {
		return err
	}
	// The products: those --with names, else those the site carried.
	if with == nil {
		with = productNames(old.Products)
	}
	products, err := siteProducts(reg, with)
	if err != nil {
		return err
	}
	offered := productNames(products)
	// The devices a reaching PC runs lmice on, with their pinned host keys.
	var reach, reachSkipped []string
	if this, machines, err := loadMachines(); err == nil {
		reach, reachSkipped = reachLines(this, base, machines)
	}
	reachNamed := make([]string, len(reach))
	for i, l := range reach {
		reachNamed[i] = strings.Fields(l)[0]
	}
	// From here on the list carries the fleet's name first, so a PC that
	// reaches several fleets keeps each by name (reachfleets.go); the reach
	// script was once given the list without it.
	settings := fleetSettings()
	reach = withLook(settings, namedReach(settings["name"], reach))
	// The fleet's own networks: the join and reach endings take a PC's
	// address there, and Windows' SSH server answers them only.
	nets, err := parseFleetNetworks(settings["networks"])
	if err != nil {
		return err
	}
	sh, ps := renderInstaller(installSh, base, offered...), renderPowerShell(base, platform.DeviceName(""), reach, offered, nets)
	// The same script with its ending written in, for the short lines.
	// The solo line names no device of this fleet and carries no reach list
	// or network: a PC that stays on its own is told nothing about the
	// fleet it came from (as when an organization's own fleet is started
	// with it).
	scripts := map[string]string{"install.ps1": ps, "solo.ps1": renderPowerShell(base, "", nil, offered, nil, "solo"), "uninstall.ps1": uninstallPs1, "uninstall.sh": uninstallSh}
	if len(reach) > 0 {
		scripts["reach.ps1"] = renderPowerShell(base, platform.DeviceName(""), reach, offered, nets, "reach")
		scripts["reach.txt"] = reachData(platform.DeviceName(""), reach, nets)
	}
	// The fleet's own authority, when the site is served on a certificate
	// it signed (fleetca.go): the lines check it before trusting it.
	caPEM, caSum := siteAuthority(home, base)
	if caSum != "" {
		scripts[caSiteFile] = string(caPEM)
	}
	sameScripts := true
	for name, text := range scripts {
		sameScripts = sameScripts && sameFile(filepath.Join(dir, name), text)
	}
	// The public half only; without a fleet key there is nothing to join.
	// A fleet that has none yet (a head before its first join, whose lines
	// said "a fleet of one" in a test run) gets it here,
	// where lmice fleet join would make it.
	pub := fleetPublicKey()
	makeKey := fleetKeyToMake(pub, settings)
	_, pubErr := os.Stat(filepath.Join(dir, "fleet.pub"))
	current := makeKey == "" && built && old.Base == base && old.Version == version && old.CASHA256 == caSum && strings.Join(old.Targets, " ") == strings.Join(targets, " ") && strings.Join(old.Reach, " ") == strings.Join(reachNamed, " ") &&
		sameFile(filepath.Join(dir, "install.sh"), sh) && sameScripts &&
		(pub == "" || sameFile(filepath.Join(dir, "fleet.pub"), pub+"\n")) &&
		sameFile(filepath.Join(dir, siteTool, "latest"), latestFile(version, targets)) && siteFilesThere(dir, siteTool, version, targets) &&
		sameProducts(dir, old.Products, products)
	report := InstallerReport{Schema: installerSchema, Device: platform.DeviceName(""), Dir: dir, Built: true, Base: base, Version: version, Targets: targets, Products: products}
	report.UnixWith, report.WindowsWith = withLines(base, offered)
	var reachLine string
	report.Unix, report.Windows, report.WindowsStandalone, reachLine = installLines(base)
	report.WindowsUninstall, report.UnixUninstall = uninstallLine(base), unixUninstallLine(base)
	if len(reach) > 0 {
		report.WindowsReach, report.Reach = reachLine, reachNamed
	}
	report.Join = pub != "" || makeKey != "" || pubErr == nil
	report.About = installAbout
	report.pinLines(base, caSum)
	beside := ""
	if len(products) > 0 {
		beside = ", with " + strings.Join(offered, ", ") + " beside it"
	}
	if current {
		report.BuiltAt, report.Detail = old.Built, fmt.Sprintf("the install site already offers %s %s%s at %s; nothing changed", siteTool, version, beside, base)
		return installerDone(opts, out, report)
	}
	joining := ""
	if pub != "" {
		joining = ", fleet.pub (this machine's public fleet key, which a Windows PC's install lets in)"
	}
	if makeKey != "" {
		joining = ", fleet.pub (the public half of this machine's fleet key, made now at " + makeKey + " as lmice fleet join makes it, which a Windows PC's install lets in)"
	}
	if len(reach) > 0 {
		joining += ", the reach ending through " + strings.Join(reachNamed, ", ")
	}
	if len(reachSkipped) > 0 {
		joining += " (left out of the reach: " + strings.Join(reachSkipped, "; ") + ")"
	}
	carried := ""
	for _, p := range products {
		carried += fmt.Sprintf(", %s %s for %s", p.Name, p.Version, strings.Join(p.Targets, ", "))
	}
	if carried != "" {
		carried = " and the products offered beside it" + carried
	}
	if caSum != "" {
		joining += ", ca.crt (the fleet's own authority, whose SHA-256 " + caSum + " every line checks before trusting it)"
	}
	question := fmt.Sprintf("Write the install site into %s: install.sh and install.ps1 for %s%s, and %s %s for %s%s from the release registry (signatures checked)?", dir, base, joining, siteTool, version, strings.Join(targets, ", "), carried)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("tools.installer.build", question, err) }()
	if makeKey != "" {
		if pub, err = newFleetKey(makeKey); err != nil {
			return err
		}
	}
	if err := fetchRelease(reg, dir, siteTool, version, targets); err != nil {
		return err
	}
	site := map[string]string{"install.sh": sh, filepath.Join(siteTool, "latest"): latestFile(version, targets)}
	for _, p := range products {
		if err := fetchRelease(reg, dir, p.Name, p.Version, p.Targets); err != nil {
			return err
		}
		site[filepath.Join(p.Name, "latest")] = latestFile(p.Version, p.Targets)
	}
	for name, text := range scripts {
		site[name] = text
	}
	if pub != "" {
		site["fleet.pub"] = pub + "\n"
	}
	for name, text := range site {
		if err := writeSiteFile(filepath.Join(dir, name), []byte(text)); err != nil {
			return err
		}
	}
	report.BuiltAt = time.Now().UTC().Format(time.RFC3339)
	state, _ := json.MarshalIndent(siteState{Base: base, Version: version, Targets: targets, Built: report.BuiltAt, Reach: reachNamed, Products: products, CASHA256: caSum}, "", "  ")
	if err := writeSiteFile(filepath.Join(dir, "site.json"), append(state, '\n')); err != nil {
		return err
	}
	keepVersions(filepath.Join(dir, siteTool), version, old.Version)
	for _, p := range products {
		keepVersions(filepath.Join(dir, p.Name), p.Version, productVersion(old.Products, p.Name))
	}
	report.Changed = true
	report.Detail = fmt.Sprintf("the install site offers %s %s for %s%s at %s", siteTool, version, strings.Join(targets, ", "), beside, base)
	return installerDone(opts, out, report)
}

func installerDone(opts cli.Options, out io.Writer, r InstallerReport) error {
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	fmt.Fprintln(out, r.Detail+".")
	_, err := io.WriteString(out, "\n"+textInstaller(r))
	return err
}

func sameFile(path, text string) bool {
	raw, err := os.ReadFile(path)
	return err == nil && string(raw) == text
}

func siteFilesThere(dir, tool, version string, targets []string) bool {
	for _, t := range targets {
		for _, part := range []string{"", ".sha256", ".sha256.minisig"} {
			if _, err := os.Stat(filepath.Join(dir, tool, version, fmt.Sprintf("%s-%s-%s.tar.gz%s", tool, version, t, part))); err != nil {
				return false
			}
		}
	}
	return true
}

// sameProducts: the site carries these products already, at these
// versions, whole.
func sameProducts(dir string, old, now []siteProduct) bool {
	if len(old) != len(now) {
		return false
	}
	for i, p := range now {
		o := old[i]
		if o.Name != p.Name || o.Version != p.Version || strings.Join(o.Targets, " ") != strings.Join(p.Targets, " ") ||
			!sameFile(filepath.Join(dir, p.Name, "latest"), latestFile(p.Version, p.Targets)) || !siteFilesThere(dir, p.Name, p.Version, p.Targets) {
			return false
		}
	}
	return true
}

// productVersion is the version the site carried of a product, "" for none.
func productVersion(products []siteProduct, name string) string {
	for _, p := range products {
		if p.Name == name {
			return p.Version
		}
	}
	return ""
}

// fetchRelease downloads a version's builds into DIR/TOOL/VERSION (a new
// folder, moved into place whole), checks each archive against its checksum
// and the checksum's signature against the release key (in-process,
// minisign.go: a build without a good signature is refused).
func fetchRelease(reg registry, dir, tool, version string, targets []string) error {
	final := filepath.Join(dir, tool, version)
	work := final + ".new"
	if err := os.RemoveAll(work); err != nil {
		return err
	}
	if err := os.MkdirAll(work, 0o755); err != nil {
		return err
	}
	defer os.RemoveAll(work)
	for _, t := range targets {
		file := fmt.Sprintf("%s-%s-%s.tar.gz", tool, version, t)
		for _, part := range []string{"", ".sha256", ".sha256.minisig"} {
			u, err := reg.fileURL(tool, version, file+part)
			if err != nil {
				return err
			}
			if err := download(reg, u, filepath.Join(work, file+part)); err != nil {
				return err
			}
		}
		if err := checkRelease(work, tool, file); err != nil {
			return err
		}
	}
	if err := os.RemoveAll(final); err != nil {
		return err
	}
	return renameSettled(work, final)
}

func download(reg registry, u, dest string) error {
	resp, err := reg.getURL(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		return fmt.Errorf("downloading %s: %w", filepath.Base(dest), err)
	}
	return f.Close()
}

// checkRelease: FILE matches the checksum FILE.sha256 names it with, and
// the checksum's signature is the release key's for exactly FILE.
func checkRelease(dir, tool, file string) error {
	sumText, err := os.ReadFile(filepath.Join(dir, file+".sha256"))
	if err != nil {
		return err
	}
	fields := strings.Fields(string(sumText))
	if len(fields) != 2 || fields[1] != file || len(fields[0]) != 64 {
		return fmt.Errorf("%s.sha256 does not name %s with a checksum", file, file)
	}
	f, err := os.Open(filepath.Join(dir, file))
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != fields[0] {
		return fmt.Errorf("%s does not match its checksum in the registry; nothing was changed", file)
	}
	signature, err := os.ReadFile(filepath.Join(dir, file+".sha256.minisig"))
	if err != nil || len(signature) == 0 {
		return fmt.Errorf("%s is not signed: publish it again with lmice tools publish %s", file, tool)
	}
	// Checked here, in-process, never skipped: no minisign program needed.
	if err := releaseSignatureCheck(siteKey(), file, sumText, string(signature)); err != nil {
		if strings.Contains(err.Error(), "is for") || strings.Contains(err.Error(), "names another file") {
			return fmt.Errorf("%s: its signature is for another file (%v); nothing was changed", file, err)
		}
		return fmt.Errorf("%s: its signature is not the release key's (%v); nothing was changed", file, err)
	}
	return nil
}

// writeSiteFile writes whole: a reader never sees half a file.
func writeSiteFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return renameRetrying(tmp, path)
}

// keepVersions leaves the version offered now and the one before it (an
// install that read lmice/latest a moment ago still finds its files); the
// rest are copies of what the registry keeps.
func keepVersions(dir, now, before string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || name == now || name == before || !siteVersionPattern.MatchString(name) {
			continue
		}
		_ = os.RemoveAll(filepath.Join(dir, name))
	}
}
