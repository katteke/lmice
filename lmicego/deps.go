package main

// `lmice deps`: the third-party packages on every device and server (Linux,
// macOS, Windows), read-only, against the advisory lists: a malicious
// package, a known vulnerability, a version published less than 14 days ago
// (the fleet's release-age rule: a hijacked release is mostly caught within
// days; a release that fixes a known vulnerability is taken at once), and
// the settings that hold npm, bun, pnpm and uv to that rule.
//
// What it reads on Linux and macOS (deps-probe.sh, as the account lmice
// logs in with, no root; a Windows PC: depswindows.go): the system's own
// packages (dpkg's or apk's, matched against OSV's list for that release),
// each running container from outside (deps_layers.go), and the lockfiles
// of the projects in the checkouts' folder (paths.go), /srv and
// /opt (Cargo.lock, go.mod, package-lock.json, bun.lock, pnpm-lock.yaml,
// uv.lock, pinned requirements files, pubspec.lock); what is installed for
// the account (Node's global packages, bun's and pnpm's global installs,
// pipx and uv tool environments, pip install --user, cargo install, the
// modules and Go of every Go program in ~/go/bin and ~/.local/bin); for a
// Rust workspace with a binary installed here, the crates cargo tree says
// are compiled into it (a lockfile also names every member's, platform's
// and test's crates: lmice's has 283, its binary 45). Only names,
// versions, paths and named settings leave a machine.
//
// Where it matches: on this machine, against OSV's dumps (osv.go). Which
// version is new: the versions a machine had at its first read are its
// starting point (as intrusion's keys); a version seen after that is
// looked up once at its registry for its publish date, and the dates are
// kept on this machine (deps-seen.json).

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/probe"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed deps-probe.sh
var depsProbe string

const depsSchema = "linuxmice.deps.v1"

// depsMinAge is the fleet's release-age rule, in days.
const depsMinAge = 14

// releaseHeldUntil is the fleet's release-age rule for one release whose
// publication day is published (YYYY-MM-DD, or a time that starts with
// it): "" when it may be taken now (urgent: it fixes a known
// vulnerability; or it is depsMinAge days old), the day it may be taken,
// or "unknown" when the day is not known. Every caller that holds a
// release back asks this (a runtime's patch, a server's apt update).
func releaseHeldUntil(published string, urgent bool, now time.Time) string {
	if urgent {
		return ""
	}
	if len(published) > 10 {
		published = published[:10]
	}
	t, err := time.Parse("2006-01-02", published)
	if err != nil {
		return "unknown"
	}
	if due := t.AddDate(0, 0, depsMinAge); now.Before(due) {
		return due.Format("2006-01-02")
	}
	return ""
}

type depsRule struct {
	Name     string `json:"name"`
	About    string `json:"about"`
	Severity string `json:"severity"`
}

var depsRules = []depsRule{
	{"malware", "a package an advisory list names as malicious (OpenSSF's malicious packages, GitHub's malware advisories)", "critical"},
	{"vulnerability", "a package version with a known vulnerability; critical when the advisory says critical, info when it is only in a lockfile of a workspace whose installed binaries do not compile it in; for a system's own package (the machine's or a container's) info while its distribution has published no fixed build; info on Linux and macOS when every advisory is about Windows alone", "warn"},
	{"notice", "an unmaintained or unsound crate (RustSec's informational advisories)", "info"},
	{"young", fmt.Sprintf("a version published less than %d days ago, seen after the machine's first read", depsMinAge), "warn"},
	{"setting", fmt.Sprintf("a package tool without its install-script or %d-day release-age setting", depsMinAge), "warn"},
	{"unread", "a layer of a machine that answered and could not be read (its system's packages, a container runtime, a container), so a blind spot never reads as clean; info for programs in a container whose system was read but whose own dependencies are not listed in them (a Rust or C program)", "warn"},
	{"runtime", "a language runtime mise or nvm installed that is behind its branch's newest patch or past its branch's end of life (endoflife.date); info for an install a newer patch of its branch stands beside and no pin names", "warn"},
	{"trust", "a trust store a program uses instead of the system's (a container's own, Node's built-in, certifi's) that trusts a root the system distrusts (/etc/ca-certificates.conf's ! lines, its package's blocklist); info for roots the system's store does not hold for other reasons, or expired ones", "warn"},
}

// DepsSource is one lockfile or global install a machine's packages were
// read from.
type DepsSource struct {
	Kind      string   `json:"kind"`
	Path      string   `json:"path"`
	Ecosystem string   `json:"ecosystem"`
	Packages  int      `json:"packages"`
	Built     []string `json:"built,omitempty"`
	// Container: the running container it was read in (its path is that
	// container's), empty for the machine itself.
	Container string `json:"container,omitempty"`
	pkgs      [][2]string
	built     map[string][]string
	// bins: a system package's binary packages, by NAME|VERSION.
	bins map[string][]string
}

// DepsSetting is one release-age or install-script setting.
type DepsSetting struct {
	Tool  string `json:"tool"`
	Key   string `json:"key"`
	Value string `json:"value,omitempty"`
	Want  string `json:"want"`
	OK    bool   `json:"ok"`
	fix   string
}

// DepsFinding is one package version and what is known against it, or one
// setting; every one at warn or above is in Attention's item for its
// machine.
type DepsFinding struct {
	Rule      string `json:"rule"`
	Severity  string `json:"severity"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Package   string `json:"package,omitempty"`
	Version   string `json:"version,omitempty"`
	Advisory  string `json:"advisory,omitempty"`
	// Advisories: every issue found for this package version (one id
	// each, the ecosystem's own first); Aliases: their other ids.
	Advisories []string `json:"advisories,omitempty"`
	Aliases    []string `json:"aliases,omitempty"`
	Fixed      string   `json:"fixed,omitempty"`
	Published  string   `json:"published,omitempty"`
	Where      []string `json:"where,omitempty"`
	Built      []string `json:"built,omitempty"`
	// Container and Image: the running container it is in, when it is in
	// one (its fix is a newer image).
	Container string `json:"container,omitempty"`
	Image     string `json:"image,omitempty"`
	// Unused: why every place it is in is marked unused; it is then
	// information only, a malicious package excepted.
	Unused string `json:"unused,omitempty"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Fix    string `json:"fix"`
	// FixCommand: the lmice deps fix line that moves it on, when deps fix
	// can do it on that machine (a global JavaScript tool, pip's user
	// packages, a container); empty when its fix is a person's command.
	FixCommand string `json:"fix_command,omitempty"`
	// bins: a system package's binary packages, for its upgrade line.
	bins []string
	// advs: each advisory's own fix for this version, and detailBase the
	// detail before its fixed-in part, for a runtime's fix by its branch.
	advs       []advFix
	detailBase string
}

// advFix is one advisory against a version: its id, the fixed version of
// the range that holds the version, and whether it is critical.
type advFix struct {
	id, fixed string
	critical  bool
}

// DepsDevice is one machine's answer.
type DepsDevice struct {
	Device string `json:"device"`
	// Status: ok, unsupported, offline (or held), unreachable, refused, error.
	Status    string        `json:"status"`
	Detail    string        `json:"detail,omitempty"`
	User      string        `json:"user,omitempty"`
	Tools     []string      `json:"tools,omitempty"`
	Settings  []DepsSetting `json:"settings,omitempty"`
	Sources   []DepsSource  `json:"sources"`
	Packages  int           `json:"packages"`
	FirstRead string        `json:"first_read,omitempty"`
	Unread    []string      `json:"unread,omitempty"`
	// Unused: the marks that cover something read here, as PATH (WHY).
	Unused []string `json:"unused,omitempty"`
	// OS: the system's release and its packages (deps_layers.go);
	// Runtimes and Containers: what runs in containers, and what of each
	// was read and what not.
	OS         *DepsOS         `json:"os,omitempty"`
	Runtimes   []DepsRuntime   `json:"container_runtimes,omitempty"`
	Containers []DepsContainer `json:"containers,omitempty"`
	// Languages and Pins: the language runtimes mise or nvm installed, and
	// the versions pinned (deps_runtimes.go); Trust: the trust stores
	// programs use instead of the system's (deps_trust.go).
	Languages []DepsLanguage `json:"language_runtimes,omitempty"`
	Pins      []DepsPin      `json:"runtime_pins,omitempty"`
	// Runs: what the account's PATH runs of a runtime mise installed, and
	// the links in ~/.local/bin into mise's installs (deps_runtimes.go).
	Runs     []DepsRun     `json:"runtime_runs,omitempty"`
	Trust    *DepsTrust    `json:"trust,omitempty"`
	Findings []DepsFinding `json:"findings"`
	// Probe and ProbeNote, a Windows PC's: which reader answered, go
	// (lmice.exe) or powershell, and why lmice.exe did not.
	Probe     string `json:"probe,omitempty"`
	ProbeNote string `json:"probe_note,omitempty"`
	home      string
	blind     []string
	// worktrees are the linked git worktrees among its projects, each
	// with its repository's main checkout (the probe's worktree=TOP|MAIN).
	worktrees [][2]string
	// windows: a Windows PC, where an advisory about Windows alone holds.
	windows bool
}

// DepsAdvisories is the state of one ecosystem's advisory list.
type DepsAdvisories struct {
	Ecosystem string `json:"ecosystem"`
	Entries   int    `json:"entries"`
	Synced    string `json:"synced,omitempty"`
	Checked   string `json:"checked,omitempty"`
	Error     string `json:"error,omitempty"`
	// Busy: another lmice run was refreshing it, so this one used the copy
	// as it was (none yet when Entries is 0).
	Busy bool `json:"busy,omitempty"`
}

// DepsReport is the answer of `lmice deps`.
type DepsReport struct {
	SchemaVersion string           `json:"schema_version"`
	MinAgeDays    int              `json:"min_age_days"`
	Advisories    []DepsAdvisories `json:"advisories"`
	Rules         []depsRule       `json:"rules"`
	Devices       []DepsDevice     `json:"devices"`
	// Undated: versions seen for the first time whose registry did not
	// answer within this run; they are asked again next run.
	Undated int `json:"undated,omitempty"`
	// Unused: the projects and tools a person said are not used
	// (deps/unused.toml in the fleet folder, lmice deps unused).
	UnusedFile  string       `json:"unused_file,omitempty"`
	Unused      []UnusedMark `json:"unused"`
	UnusedError string       `json:"unused_error,omitempty"`
	// Kept: GitHub repository advisories not in OSV's lists, judged beside
	// them (lmice deps --advisory LINK; deps_repoadvisory.go).
	Kept []DepsKept `json:"kept_advisories,omitempty"`
	// AdvisoryAlias: --advisory ID named an id no list here names, and
	// OSV's record of it gives this other name, which a list here does
	// name; the findings are about that one.
	AdvisoryAlias string `json:"advisory_alias,omitempty"`
	// AliasError: OSV could not be asked for the id's other names.
	AliasError string `json:"advisory_alias_error,omitempty"`
	// only: --advisory ID, the findings about it alone; asked: the id as
	// asked, when only is its alias.
	only, asked string
}

// cmdDeps is `lmice deps` in the command table (main.go): its help and how it runs.
var cmdDeps = Command{
	Name:       "deps",
	About:      "Third-party packages on every device and server against known flaws and malicious releases, read-only; `fix` moves on what it found.",
	Details:    "What it reads. On Linux and macOS: the lockfiles of the projects in the checkouts' folder (the fleet file's checkout_root, ~/Documents/github unless set), /srv and /opt, and what is installed globally (npm, bun, pnpm, pipx, uv tool, pip --user, cargo install, Go programs).\n\nOn Linux: the system's own packages (dpkg's or apk's, against its distribution release's advisories: Linux Mint as its Ubuntu, LMDE as its Debian) and every running container, read from outside with docker cp or podman's, never run in (its release's packages, its Go programs' modules and Go, its .NET runtimes, the runtimes its image declares; the fix is a newer image).\n\nOn a Windows PC: what is installed globally and its .NET runtimes (as NuGet's runtime packs).\n\nNot read: a layer of a device that answered and could not be read (a container runtime it may not ask, a container nothing of which could be read, a release with no advisory list) is a finding of its own (unread); what a device has and lmice does not read (Homebrew's formulae, a Windows PC's projects) listed as not read.\n\nWhat it finds, against OSV's advisory lists downloaded to this machine and matched here: a malicious package (critical), a known vulnerability (info when only in a lockfile, not compiled into what is installed), a version published less than 14 days ago unless it fixes a known vulnerability (a fix is taken at once), and npm's, bun's, pnpm's and uv's install-script and release-age settings.\n\nRuntimes: the language runtimes mise or nvm installed (Ruby, Python, Node, Go and the like) against their branch's newest patch and end of life (endoflife.date, asked once a day and kept, as lmice eol) and against OSV's lists where they name the runtime (Go's standard library, Bitnami's Node, Python, Ruby, PHP), with the versions the account's mise settings and the projects' pin files name; an install a newer patch of its branch stands beside and no pin names is kept, listed not raised (runtime).\n\nTrust stores: the trust stores programs use instead of the system's (each running container's own, the one built into each Node, certifi's cacert.pem where its where() names it) against the system's bundle: a root the system distrusts (/etc/ca-certificates.conf's ! lines, its ca-certificates package's blocklist) still trusted there is a finding, other roots the system does not hold and expired ones are info (trust).\n\nExit 4 when there is something to act on.\n\nOne advisory: --advisory ID keeps the findings about one advisory, by its id or an alias (CVE, GHSA, GO, PYSEC, DEBIAN-CVE ...), and says so when no list it reads names that id; such an id is first looked up in OSV's record of it (api.osv.dev, asked only then), and an alias there that a list or a kept advisory names stands for it (a CVE another numbering authority issued, absent from a kept GitHub advisory); --advisory LINK, a GitHub advisory's page on github.com/OWNER/REPO/security/advisories/, reads an advisory GitHub has not yet reviewed into its database (so not in OSV's lists) from the repository and keeps it, judged on every later run beside OSV's lists until OSV names the same id.\n\n`globals` lists the tools the account installed globally (npm, bun, uv tool, pipx, cargo install; an npm --prefix install that a link in ~/.local/bin leads to, with that link), by name and version; `--save` keeps the list in the fleet folder (devices/D/globals.toml, which fleet capture writes), and `globals apply -d NEW --as D` installs on NEW what D's saved list has, a move carries and NEW lacks, each at D's version with NEW's own npm, bun, uv, pipx or cargo, and puts back its links (fleet rebuild runs it after setup); a move carries a tool only when a unit D's capture kept runs one of its links or D's carry list in the fleet file names it or a link, and the rest is said as workbench, never checked or installed (ADR 0142); nothing is removed or upgraded, and a tool's sign-in, kept in its own folder, never comes with it. A move never runs a tool's own install script: an npm tool the saved list marks as needing one (install_script, read by --save) is left out while npm's ignore-scripts is on there, said as by-hand with the one command to install it yourself (npm install --global [--prefix ~/PREFIX] NAME@VERSION --ignore-scripts=false), and is no failure; a tool from a list saved before that, installed while its script did not run, is said as failed with the command that runs that script.\n\n`updates` lists a Debian, Ubuntu or Mint machine's pending apt updates (apt's lists as they are, nothing downloaded), each judged by the fleet's release-age rule: now when it is a security release (from a security pocket, the fixed version of a known vulnerability these findings name for its package, or a security-sensitive browser, mail or messaging client), held when it is a routine release younger than 14 days (from Ubuntu's archive, the day Launchpad's publishing history says it reached that pocket; elsewhere its package file's Last-Modified, falling back to its index's Release/InRelease date; asked once and kept; if a newer routine release is held, an earlier available version from the same source that already passed 14 days is taken so frequent releases never starve updates), when that day is unknown, or while Ubuntu still phases it out; with where each comes from and whether unattended-upgrades takes it by itself. lmice servers update installs what it says now\n\n`unused` marks a project or tool nobody uses (deps/unused.toml in the fleet folder: its findings are listed, not raised, a malicious package excepted; a mark on a repository covers its git worktrees too, wherever they lie), `used` takes that back.\n\n`fix` moves on what it found, critical by default (--all every known vulnerability with a fixed version and every runtime behind its newest patch, --advisory ID one advisory, --runtime TOOL the runtime of that name: the newest patch of the same branch installed through mise beside the old one, which stays, and a global pin that named the old version moved, the settings file kept as FILE.bak-DATE first; a branch change, a runtime nvm installed and a project's pin named as a person's or the project's step).\n\nPer place the smallest move that brings the fixed version, a global npm or pnpm tool installed again within its major version (NAME@^VERSION; once past the release-age setting when only a younger release has the fix, and the version before put back when that one has no fix either; a later major only with --major), pip's user package into the site of the Python that owns it when PyPI says the fixed release runs on it (else --move-aside, after every other package there imports without it), a container's newest official tag of the same major version read inside before it runs (else a one-package layer of lmice's own), switched by its lmice component and checked, switched back when it does not answer; a container the device's services integration runs (a compose service of its services.status, the fleet file's runs) switched in its compose file, the file kept as FILE.bak-DATE first, and started again only through the integration's own start verb, never plain docker compose (the integration brings the settings the file names, its env file never read by lmice), then checked that it runs the new image, healthy where the image has a health check, within two minutes, else the file put back and started again through the same verb; a compose file naming variables docker compose has no value for there is not started by docker compose (the verified image and the step instead); a container lmice does not run gets the verified image and the exact step, a major version only with --major, the system's packages, a tool lmice publishes and a project's lockfile the person's or project's own command; a Windows PC's .NET runtimes by Microsoft's installer of the same major.minor's newest patch, each file checked first, then each Windows service still running on a runtime folder it removed restarted and checked, any other such program named and never stopped (the plan names both; a 32-bit process is read by 32-bit PowerShell, and one not read is named with why).\n\n-n is the plan, -y applies it, keeps the old version to go back to, records each change as a tweak and in the change log, then reads the machine again and says per finding fixed, fixed with a follow-up (what a person still does, such as restarting the PC before its next shutdown; exit 4), still there, or not fixable here and why",
	Example:    "lmice deps --fleet; lmice deps -d D -o json; lmice deps --advisory CVE-YYYY-NNNNN --fleet; lmice deps --advisory https://github.com/OWNER/REPO/security/advisories/GHSA-xxxx-xxxx-xxxx --fleet; lmice deps --refresh; lmice deps unused ~/code/old-app --why 'NAME, DATE: \"not used\"' -y; lmice deps used ~/.local/bin/tool -d D -y; lmice deps fix --fleet -n; lmice deps fix -d D --advisory CVE-YYYY-NNNNN -y; lmice deps fix -d D --all -n -o json; lmice deps fix -d D --runtime ruby -n; lmice deps fix -d D --container NAME -n; lmice deps globals -d D; lmice deps globals -d D --save -y; lmice deps globals apply -d NEW --as D -n",
	Changes:    true,
	Data:       dataMachine,
	words:      true,
	options:    "Options: -d/--device D (repeatable), --fleet (every device and server), --refresh (bring the advisory lists up to date now; otherwise at most once a day), -o json; unused PATH: --why TEXT (who said it is unused, and when), -d D (that device only; every device without it), -y, -n; used PATH: -d D, -y, -n; fix: -d D (repeatable), --fleet, --advisory ID (that advisory's findings, any severity), --container NAME (that running container's findings with a fixed version, any severity: one container switched on its own), --all (every known vulnerability with a fixed version, not only critical), --major (a later major version of a container's image, its newest major tried first, or of a global npm or pnpm tool may be taken), --move-aside (a pip user package no fixed release of which runs on its Python moves out of the site), -n (the plan, nothing changed), -y, -o json\n",
	run:        runDeps,
	Systems:    []string{"windows"},
	Controller: true,
}

func runDeps(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 0 && (opts.Rest[0] == "unused" || opts.Rest[0] == "used") {
		return markUnused(opts, opts.Rest[1:], opts.Rest[0] == "used", out)
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "fix" {
		return runDepsFix(opts, opts.Rest[1:], out)
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "globals" {
		return runDepsGlobals(opts, opts.Rest[1:], out)
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "updates" {
		return runDepsUpdates(opts, opts.Rest[1:], out)
	}
	force, only, asked := false, "", false
	usage := "usage: lmice deps [-d D]... [--fleet] [--refresh] [--advisory ID|LINK] [-o json]; lmice deps fix [-d D]... [--fleet] [--advisory ID|LINK] [--all] [-n|-y]; lmice deps updates [-d D] [-o json]; lmice deps unused PATH [-d D] --why TEXT -y; lmice deps used PATH [-d D] -y"
	for i := 0; i < len(opts.Rest); i++ {
		arg := opts.Rest[i]
		switch {
		case arg == "--refresh":
			force = true
		case arg == "--advisory":
			asked = true
			if i+1 < len(opts.Rest) {
				i++
				only = opts.Rest[i]
			}
		case strings.HasPrefix(arg, "--advisory="):
			asked, only = true, strings.TrimPrefix(arg, "--advisory=")
		default:
			return cli.UsageError(fmt.Sprintf("lmice deps: unexpected %q (%s)", arg, usage))
		}
	}
	if asked {
		// A GitHub advisory's page is read and kept (deps_repoadvisory.go).
		id, isLink, err := keepRepoAdvisory(only, time.Now())
		if err != nil {
			return err
		}
		if isLink {
			only = id
		} else if !osvIDPattern.MatchString(only) {
			return cli.UsageError(fmt.Sprintf("lmice deps --advisory: which advisory? its id, such as CVE-YYYY-NNNNN, GHSA-xxxx-xxxx-xxxx, GO-2026-1234 or PYSEC-2026-1, or a GitHub advisory's page (%s)", usage))
		}
	}
	this, targets, err := reportTargets(opts, true)
	if err != nil {
		return err
	}
	report, err := collectDeps(this, targets, force, only, "")
	if err != nil {
		return err
	}
	if opts.JSON {
		err = cli.WriteJSON(out, report)
	} else {
		_, err = io.WriteString(out, textDeps(report))
	}
	if err != nil {
		return err
	}
	if depsFound(report) {
		return cli.ErrFound
	}
	return nil
}

// collectDeps reads the machines and judges what they hold: the answer of
// `lmice deps`, which `lmice deps fix` plans from and reads again after;
// container, when set, reads only that running container of each machine
// (deps fix --container).
func collectDeps(this string, targets []Machine, force bool, only, container string) (DepsReport, error) {
	now := time.Now()
	dir := osvDir()
	known := osvKnown(dir, now, only != "")
	var devices []DepsDevice
	var states map[string]osvState
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		states = refreshOSV(dir, known, force, now)
	}()
	devices = eachMachine(targets, func(m Machine) DepsDevice { return readDeps(m, this, container) })
	wg.Wait()
	// A distribution release or Bitnami that no run needed in the last 30
	// days is brought up to date now that the machines have named it.
	needed := osvNeeded(devices)
	held := osvHeld(devices)
	var extra []string
	for _, eco := range append(append([]string{}, held...), needed...) {
		if !slices.Contains(known, eco) {
			extra = append(extra, eco)
		}
	}
	if len(extra) > 0 {
		first := states
		states = refreshOSV(dir, extra, force, now)
		// What the first found busy stays said.
		for eco, st := range first {
			if cur := states[eco]; st.Busy && !cur.Busy {
				cur.Busy = true
				states[eco] = cur
			}
		}
	}
	markOSVUsed(dir, append(append([]string{}, needed...), held...), now)
	report := DepsReport{SchemaVersion: depsSchema, MinAgeDays: depsMinAge, Rules: depsRules, Unused: []UnusedMark{}, only: only}
	// A file that cannot be read marks nothing: everything is raised, and
	// that is said.
	if file, marks, err := loadUnused(); err != nil {
		report.UnusedFile, report.UnusedError = file, err.Error()
	} else {
		report.UnusedFile, report.Unused = file, append(report.Unused, marks...)
	}
	// The language lists read (a copy kept, or a package of it here) and
	// the releases needed.
	var lists []string
	for _, eco := range osvEcosystems {
		if slices.Contains(known, eco) || slices.Contains(held, eco) {
			lists = append(lists, eco)
		}
	}
	for _, eco := range append(lists, needed...) {
		st := states[eco]
		report.Advisories = append(report.Advisories, DepsAdvisories{Ecosystem: eco, Entries: st.Entries, Synced: st.Synced, Checked: st.Checked, Error: st.Error, Busy: st.Busy})
	}
	advisories, err := loadAdvisories(dir, wantedPackages(devices))
	if err != nil {
		return report, err
	}
	kept, err := loadKept()
	if err != nil {
		return report, err
	}
	var inOSV []string
	report.Kept, inOSV = mergeKept(advisories, kept)
	asked := only
	if only != "" && !keptHas(kept, only) && !osvNames(dir, only) {
		// No list here names it: OSV's record of it may give the name one
		// does (a CVE another authority issued, absent from a kept GitHub
		// advisory).
		alias, err := advisoryByAlias(only, dir, kept)
		if err != nil {
			report.AliasError = err.Error()
		} else if alias != "" {
			report.AdvisoryAlias, only, report.only, report.asked = alias, alias, alias, only
		}
	}
	if len(inOSV) > 0 {
		err := updateKept(func(list []keptAdvisory) []keptAdvisory {
			var out []keptAdvisory
			for _, k := range list {
				if !slices.Contains(inOSV, k.ID) {
					out = append(out, k)
				}
			}
			return out
		})
		if err != nil {
			return report, err
		}
	}
	// The registries are asked without holding the file; what is found is
	// written under its lock, onto what another run may have written.
	plan := planDates(loadDepsSeen(), devices)
	dates, left := askDates(plan.ask, 45*time.Second, registryDate)
	report.Undated = left
	unlock, err := lockFile(depsSeenPath())
	if err != nil {
		return report, err
	}
	seen := loadDepsSeen()
	applyDates(seen, plan, dates, now.Format("2006-01-02"))
	err = saveDepsSeen(seen)
	unlock()
	if err != nil {
		return report, err
	}
	// The runtimes' release lines, asked once per run and only when a
	// machine has a runtime to judge.
	var cat catalog
	cycles := func() catalog {
		if cat == nil {
			cat = depsCatalog()
		}
		return cat
	}
	windows := map[string]bool{}
	for _, m := range targets {
		windows[m.ID] = m.Windows
	}
	for i := range devices {
		if devices[i].Status == "ok" {
			devices[i].windows = windows[devices[i].Device]
			judgeDeps(&devices[i], advisories, seen, report.Unused, now)
			judgeTrust(&devices[i], now)
			judgeLanguages(&devices[i], cycles, now)
			if only != "" {
				onlyAdvisory(&devices[i], only)
			}
			fixCommands(&devices[i], windows[devices[i].Device])
		}
	}
	report.Devices = devices
	if only != "" && !anyAbout(devices, only) && !keptHas(kept, only) && !osvNames(dir, only) {
		err := unknownAdvisory(asked, report.Advisories)
		if report.AliasError != "" {
			err = fmt.Errorf("%w (%s)", err, report.AliasError)
		}
		return report, err
	}
	return report, nil
}

// anyAbout: a machine has a finding about the advisory.
func anyAbout(devices []DepsDevice, id string) bool {
	for _, d := range devices {
		for _, f := range d.Findings {
			if f.Rule != "unread" && aboutAdvisory(f, id) {
				return true
			}
		}
	}
	return false
}

func keptHas(kept []keptAdvisory, id string) bool {
	for _, k := range kept {
		if strings.EqualFold(k.ID, id) {
			return true
		}
	}
	return false
}

func depsFound(r DepsReport) bool {
	for _, d := range r.Devices {
		for _, f := range d.Findings {
			if f.Severity != "info" {
				return true
			}
		}
	}
	return false
}

// readDeps reads a machine; container, when set, only that running
// container of it (Linux and macOS).
func readDeps(m Machine, this, container string) DepsDevice {
	d := DepsDevice{Device: m.ID, Sources: []DepsSource{}, Findings: []DepsFinding{}}
	switch {
	case m.Refused != "":
		d.Status, d.Detail = "refused", m.Refused
		return d
	case m.Windows:
		return readDepsWindows(m, this)
	case m.ID != this && m.leftAlone() != "":
		// Offline or held: skipped, as health does; unreachable is a device
		// that should have answered (Attention asks again then).
		d.Status, d.Detail = "offline", m.ID+": "+m.leftAlone()
		return d
	}
	script := checkoutsLine() + depsProbe
	if container != "" {
		script = "DEPS_CONTAINER=" + shellQuote(container) + "; export DEPS_CONTAINER\n" + script
	}
	if withholdsWork(m, this) {
		script = workWithheld + script
	}
	raw, err := runProbe(m, this, script, 120*time.Second)
	if err != nil && raw == "" {
		d.Status, d.Detail = "unreachable", err.Error()
		return d
	}
	return parseDeps(m.ID, raw)
}

// depsEcosystem is the OSV ecosystem of a source kind.
var depsEcosystem = map[string]string{
	"cargo": "crates.io", "cargo-install": "crates.io",
	"gomod": "Go", "go-binary": "Go",
	"npm": "npm", "bun": "npm", "pnpm": "npm", "npm-global": "npm", "bun-global": "npm", "pnpm-global": "npm",
	"uv": "PyPI", "pip": "PyPI", "pipx": "PyPI", "uv-tool": "PyPI", "pip-user": "PyPI",
	"pub": "Pub",
	// The system's packages: the ecosystem of the release named by the
	// os= line before them.
	"dpkg": "-", "apk": "-",
	"dotnet": "Bitnami", "runtime-env": "Bitnami",
}

// parseDeps turns the probe's lines into a machine's sources and settings.
func parseDeps(device, raw string) DepsDevice {
	d := DepsDevice{Device: device, Status: "ok", Sources: []DepsSource{}, Findings: []DepsFinding{}}
	var cur *DepsSource
	done := false
	// ctr: the container the lines are about (-1: the machine itself);
	// runtime: the container runtime they were read with.
	ctr, runtime := -1, ""
	osNow := func() *DepsOS {
		if ctr >= 0 {
			return d.Containers[ctr].OS
		}
		return d.OS
	}
	for _, kv := range probe.Lines(raw) {
		name, value := kv.Key, strings.TrimRight(kv.Value, "\r")
		f := strings.Split(value, "|")
		switch name {
		case "unsupported":
			d.Status, d.Detail = "unsupported", value
			return d
		case "probe":
			d.Probe = value
		case "user":
			d.User = value
		case "home":
			d.home = value
		case "worktree":
			if len(f) == 2 && strings.HasPrefix(f[0], "/") && strings.HasPrefix(f[1], "/") {
				d.worktrees = append(d.worktrees, [2]string{strings.TrimRight(f[0], "/"), strings.TrimRight(f[1], "/")})
			}
		case "tool":
			d.Tools = append(d.Tools, value)
		case "setting":
			if len(f) == 3 {
				d.Settings = append(d.Settings, DepsSetting{Tool: f[0], Key: f[1], Value: f[2]})
			}
		case "os":
			if ctr >= 0 {
				d.Containers[ctr].OS = osFromLine(f)
			} else {
				d.OS = osFromLine(f)
			}
		case "runtime":
			runtime, cur = f[0], nil
			r := DepsRuntime{Name: f[0]}
			if len(f) >= 3 && f[1] == "error" {
				r.Error = strings.Join(f[2:], "|")
			} else if len(f) >= 2 {
				r.Running, _ = strconv.Atoi(f[1])
			}
			d.Runtimes = append(d.Runtimes, r)
		case "container":
			if len(f) < 2 || f[0] == "" {
				continue
			}
			d.Containers = append(d.Containers, DepsContainer{Name: f[0], Image: strings.Join(f[1:], "|"), Runtime: runtime})
			ctr, cur = len(d.Containers)-1, nil
		case "blind":
			if ctr >= 0 {
				d.Containers[ctr].blind = append(d.Containers[ctr].blind, value)
			} else {
				d.blind = append(d.blind, value)
			}
		case "program":
			if ctr >= 0 && len(f) >= 2 {
				d.Containers[ctr].programs = append(d.Containers[ctr].programs, [2]string{f[0], strings.Join(f[1:], "|")})
			}
		case "goinfo":
			if cur == nil || cur.Kind != "go-binary" || cur.Container == "" {
				continue
			}
			pkgs, err := goBuildInfo(value)
			cur.pkgs = append(cur.pkgs, pkgs...)
			if err != nil {
				d.Containers[ctr].programs = append(d.Containers[ctr].programs, [2]string{cur.Path, err.Error()})
			}
		case "source":
			eco := depsEcosystem[f[0]]
			if len(f) < 2 || eco == "" {
				cur = nil
				continue
			}
			if eco == "-" {
				// No release named, or none lmice reads: read and counted,
				// matched against nothing (said in layerCoverage).
				eco = ""
				if o := osNow(); o != nil {
					eco = o.Ecosystem
				}
			}
			s := DepsSource{Kind: f[0], Path: strings.Join(f[1:], "|"), Ecosystem: eco, built: map[string][]string{}, bins: map[string][]string{}}
			if ctr >= 0 {
				s.Container = d.Containers[ctr].Name
			}
			d.Sources = append(d.Sources, s)
			cur = &d.Sources[len(d.Sources)-1]
		case "p":
			if cur == nil || len(f) < 2 || f[0] == "" || f[1] == "" {
				continue
			}
			switch {
			case cur.Kind == "dpkg" || cur.Kind == "apk":
				// SOURCE|VERSION|BINARY: one source package per version,
				// with each binary package it was read from.
				key := f[0] + "|" + f[1]
				if _, seen := cur.bins[key]; !seen {
					cur.pkgs = append(cur.pkgs, [2]string{f[0], f[1]})
				}
				if len(f) == 3 && f[2] != "" && !slices.Contains(cur.bins[key], f[2]) {
					cur.bins[key] = append(cur.bins[key], f[2])
				} else if cur.bins[key] == nil {
					cur.bins[key] = []string{}
				}
			case cur.Ecosystem == "Bitnami":
				if n := bitnamiName[f[0]]; n != "" && len(f) == 2 {
					cur.pkgs = append(cur.pkgs, [2]string{n, f[1]})
				}
			case len(f) == 2:
				cur.pkgs = append(cur.pkgs, [2]string{f[0], f[1]})
			}
		case "built":
			if cur != nil && cur.Kind == "cargo" && len(f) == 3 {
				key := f[1] + "|" + f[2]
				if !slices.Contains(cur.built[key], f[0]) {
					cur.built[key] = append(cur.built[key], f[0])
				}
				if !slices.Contains(cur.Built, f[0]) {
					cur.Built = append(cur.Built, f[0])
				}
			}
		case "unread":
			d.Unread = append(d.Unread, value)
		case "rt", "pin", "active", "link", "owned":
			// Appending a source moves the slice: the last source= line's
			// p= lines end here.
			cur = nil
			if ctr < 0 {
				parseRuntimeLine(&d, name, f)
			}
		case "truststore", "trustcert", "trustuses", "trustunread", "distrust":
			parseTrustLine(&d, name, value, f)
		case "done":
			done = value == "ok"
		}
	}
	if !done {
		d.Status, d.Detail = "error", "the probe did not answer to the end, so what it did not reach is not known"
	}
	kernelPackages(&d)
	distinct := map[string]bool{}
	for i := range d.Sources {
		s := &d.Sources[i]
		s.Packages = len(s.pkgs)
		for _, p := range s.pkgs {
			distinct[s.Container+"|"+s.Ecosystem+"|"+p[0]+"|"+p[1]] = true
		}
	}
	d.Packages = len(distinct)
	layerCoverage(&d)
	return d
}

// wantedPackages is, per ecosystem, every package name read (as the index
// keys them).
func wantedPackages(devices []DepsDevice) map[string]map[string]bool {
	wanted := map[string]map[string]bool{}
	for _, d := range devices {
		for _, s := range d.Sources {
			if s.Ecosystem == "" {
				continue
			}
			if wanted[s.Ecosystem] == nil {
				wanted[s.Ecosystem] = map[string]bool{}
			}
			for _, p := range s.pkgs {
				wanted[s.Ecosystem][packageKey(s.Ecosystem, p[0])] = true
			}
		}
	}
	return wanted
}

// judgeDeps matches a machine's packages and settings. A package version
// whose every place is marked unused (marks) is information only, with
// why, unless it is malicious.
func judgeDeps(d *DepsDevice, advisories map[string]map[string][]advisory, seen *depsSeen, marks []UnusedMark, now time.Time) {
	hits, order := depsHits(d, marks)
	shareHits(hits)
	sort.Strings(order)
	for _, key := range order {
		h := hits[key]
		known := advisories[h.eco][packageKey(h.eco, h.name)]
		addAdvisoryFindings(d, h, known)
		addYoungFinding(d, h, known, seen, now)
	}
	finishDeps(d, hits, seen)
}

// depsHit is one package version on the machine, with every place it is in.
type depsHit struct {
	eco, name, version string
	where, built       []string
	// counts: compiled into or installed where it is in use; active:
	// in at least one place not marked unused; unused: why the others
	// are.
	counts, active bool
	unused         string
	// idle: the places marked unused; inUse: the others.
	idle, inUse []string
	// container, image: the running container it is in (one finding
	// per container: its fix is its image); bins: a system package's
	// binary packages; system: a system's own package, whose fix is
	// its distribution's build.
	container, image string
	bins             []string
	system           bool
}

// depsHits collects every package version once per container (and once on
// the machine itself), with every place it is in.
func depsHits(d *DepsDevice, marks []UnusedMark) (map[string]*depsHit, []string) {
	images := map[string]string{}
	for _, c := range d.Containers {
		images[c.Name] = c.Image
	}
	// Each package version once per container (and once on the machine
	// itself), with every place it is in.
	hits := map[string]*depsHit{}
	var order []string
	for _, s := range d.Sources {
		if s.Ecosystem == "" {
			continue
		}
		installed := s.Kind != "cargo" || len(s.Built) == 0
		where := s.Kind + ": " + s.Path
		// A mark names a path of the machine, not of a container.
		var mark *UnusedMark
		if s.Container == "" {
			mark = unusedIn(marks, d, s.Path)
		}
		if mark != nil {
			applied := fmt.Sprintf("%s (%s)", mark.Path, mark.Why)
			if !slices.Contains(d.Unused, applied) {
				d.Unused = append(d.Unused, applied)
			}
		}
		for _, p := range s.pkgs {
			key := s.Container + "\x00" + s.Ecosystem + "|" + p[0] + "|" + p[1]
			h := hits[key]
			if h == nil {
				h = &depsHit{eco: s.Ecosystem, name: p[0], version: p[1], container: s.Container, image: images[s.Container], system: s.Kind == "dpkg" || s.Kind == "apk"}
				hits[key] = h
				order = append(order, key)
			}
			for _, b := range s.bins[p[0]+"|"+p[1]] {
				if !slices.Contains(h.bins, b) {
					h.bins = append(h.bins, b)
				}
			}
			bins := s.built[p[0]+"|"+p[1]]
			for _, b := range bins {
				if !slices.Contains(h.built, b) {
					h.built = append(h.built, b)
				}
			}
			if mark != nil {
				if h.unused == "" {
					h.unused = mark.Why
				}
				if !slices.Contains(h.idle, where+" (unused)") {
					h.idle = append(h.idle, where+" (unused)")
				}
				continue
			}
			if !slices.Contains(h.where, where) {
				h.where = append(h.where, where)
			}
			h.active = true
			if installed || len(bins) > 0 {
				h.counts = true
			}
		}
	}
	return hits, order
}

// shareHits gives each place marked unused a say, and the places in use the fix.
func shareHits(hits map[string]*depsHit) {
	for _, h := range hits {
		h.inUse = h.where
		h.where = append(append([]string{}, h.where...), h.idle...)
		if len(h.inUse) == 0 {
			h.inUse = h.where
		}
	}
}

// quietFinding is information only, with who said so, when the package is unused everywhere.
func quietFinding(f *DepsFinding, h *depsHit) {
	if h.active || f.Rule == "malware" {
		return
	}
	f.Severity, f.Unused = "info", h.unused
	f.Detail += fmt.Sprintf(" Unused (%s).", h.unused)
}

// addAdvisoryFindings raises the advisory findings of one package version,
// one per rule.
func addAdvisoryFindings(d *DepsDevice, h *depsHit, known []advisory) {
	byRule := map[string][]advisoryGroup{}
	for _, g := range groupAdvisories(known, h.eco, h.version) {
		rule := "vulnerability"
		switch {
		case g.malware:
			rule = "malware"
		case g.info != "":
			rule = "notice"
		}
		byRule[rule] = append(byRule[rule], g)
	}
	what := fmt.Sprintf("%s %s %s", h.eco, h.name, h.version)
	if h.container != "" {
		what = fmt.Sprintf("in container %s (%s): %s", h.container, h.image, what)
	}
	in := listOf(h.where, 3, nil)
	if len(h.bins) > 0 {
		in += " (binary packages " + strings.Join(h.bins, ", ") + ")"
	}
	for _, rule := range []string{"malware", "vulnerability", "notice"} {
		groups := byRule[rule]
		if len(groups) == 0 {
			continue
		}
		depsRuleFinding(d, h, rule, groups, what, in)
	}
}

// depsRuleFinding raises the finding of one rule (malware, vulnerability or notice)
// for one package version, with every advisory of that rule.
func depsRuleFinding(d *DepsDevice, h *depsHit, rule string, groups []advisoryGroup, what, in string) {
	f := DepsFinding{Rule: rule, Ecosystem: h.eco, Package: h.name, Version: h.version, Where: h.where, Built: h.built, Container: h.container, Image: h.image, bins: h.bins}
	var ids, about []string
	critical, unfixed := false, 0
	// elsewhere: every advisory is about Windows alone and this
	// machine is not one.
	elsewhere := !d.windows
	for _, g := range groups {
		elsewhere = elsewhere && g.windowsOnly
		ids = append(ids, g.id)
		f.Aliases = append(f.Aliases, g.aliases...)
		about = append(about, g.id+": "+cmp.Or(g.summary, cmp.Or(g.info, "no summary")))
		critical = critical || (g.critical && (d.windows || !g.windowsOnly))
		f.advs = append(f.advs, advFix{g.id, g.fixed, g.critical})
		if g.fixed == "" {
			unfixed++
		} else if f.Fixed == "" || versionCompare(h.eco)(g.fixed, f.Fixed) > 0 {
			f.Fixed = g.fixed
		}
	}
	f.Advisory, f.Advisories = ids[0], ids
	summaries := listOf(about, 3, nil)
	switch rule {
	case "malware":
		f.Severity = "critical"
		f.Title = fmt.Sprintf("%s: malicious package %s (%s)", d.Device, what, strings.Join(ids, ", "))
		f.Detail = fmt.Sprintf("%s. In %s. An advisory list names it as malicious: a machine that installed, built or ran it is to be treated as taken over.", summaries, in)
		f.Fix = fmt.Sprintf("take it out of every place named (lockfile, node_modules, the global install) and do not run it again; if it was installed or run on %s: rotate the keys and secrets that machine holds from another machine, and look at it with lmice intrusion -d %s", d.Device, d.Device)
	case "notice":
		f.Severity = "info"
		f.Title = fmt.Sprintf("%s: %s is %s (%s)", d.Device, what, groups[0].info, strings.Join(ids, ", "))
		f.Detail = fmt.Sprintf("%s. In %s.", summaries, in)
		f.Fix = "replace it when its project offers something maintained; nothing is known to be exploitable"
	default:
		f.Severity = "warn"
		if critical {
			f.Severity = "critical"
		}
		count := "a known vulnerability"
		if len(ids) > 1 {
			count = fmt.Sprintf("%d known vulnerabilities", len(ids))
		}
		fixedIn := "no fixed version is named yet"
		switch {
		case f.Fixed != "" && unfixed > 0:
			fixedIn = fmt.Sprintf("%s fixes those that name a fix; %d name none yet", f.Fixed, unfixed)
		case f.Fixed != "":
			fixedIn = "fixed in " + f.Fixed
		}
		f.Title = fmt.Sprintf("%s: %s has %s (%s)", d.Device, what, count, listOf(ids, 4, nil))
		f.detailBase = fmt.Sprintf("%s. In %s", summaries, in)
		f.Detail = fmt.Sprintf("%s; %s.", f.detailBase, fixedIn)
		if len(h.built) > 0 {
			f.Detail += " Compiled into " + strings.Join(h.built, ", ") + "."
		}
		if h.active && !h.counts {
			f.Severity = "info"
			f.Detail += " Only in a lockfile: not compiled into what is installed from it."
		}
		// An advisory about Windows alone does not hold on Linux or
		// macOS: the same project on a Windows PC is judged there.
		if elsewhere && rule == "vulnerability" {
			f.Severity = "info"
			f.Detail += " Only on Windows, as its advisory says: not exploitable on this machine; a Windows PC with the same project has it at its own rating."
		}
		f.Fix = depsFix(h.eco, h.name, f.Fixed, h.inUse)
		// A system's own package is moved on by its distribution's
		// build: while none is published, there is nothing to take.
		if h.system && f.Fixed == "" {
			f.Severity = "info"
			f.Detail += " Its distribution has published no fixed build yet."
		}
		switch {
		case h.container != "":
			f.Fix = containerFix(h.container, h.image, h.name, f.Fixed)
		case h.system:
			f.Fix = systemFix(d.Device, h.eco, h.bins, f.Fixed)
		}
	}
	quietFinding(&f, h)
	sort.Strings(f.Aliases)
	d.Findings = append(d.Findings, f)
}

// addYoungFinding raises the young-release finding of one package version.
func addYoungFinding(d *DepsDevice, h *depsHit, known []advisory, seen *depsSeen, now time.Time) {
	// The release-age rule is for what a person installs from a
	// registry: a system's packages and a container's are their
	// distribution's and their image's.
	published := ""
	if h.container == "" && !h.system {
		published = seen.Versions[h.eco+"|"+h.name+"|"+h.version]
	}
	if published != "" && published != depsNoDate {
		if t, err := time.Parse(time.RFC3339, published); err == nil && now.Sub(t) < depsMinAge*24*time.Hour {
			days := int(now.Sub(t).Hours() / 24)
			f := DepsFinding{
				Rule: "young", Severity: "warn", Ecosystem: h.eco, Package: h.name, Version: h.version, Published: published, Where: h.where, Built: h.built,
				Title:  fmt.Sprintf("%s: %s %s %s was published %d day(s) ago", d.Device, h.eco, h.name, h.version, days),
				Detail: fmt.Sprintf("Published %s, younger than the fleet's %d days (a hijacked release is mostly found and pulled within days). In %s.", t.UTC().Format("2006-01-02 15:04 UTC"), depsMinAge, listOf(h.where, 3, nil)),
				Fix:    fmt.Sprintf("go back to the version before it until %s, unless this release fixes something you need now", t.Add(depsMinAge*24*time.Hour).Format("2006-01-02")),
			}
			// A release that is the fix of a known vulnerability is
			// taken at once (fixedBy): said, not raised.
			if id := fixedBy(known, h.eco, h.version); id != "" {
				f.Severity, f.Advisory = "info", id
				f.Detail += fmt.Sprintf(" It is the fixed version of %s, so it is taken at once, not held to the %d days.", id, depsMinAge)
				f.Fix = "nothing: keep it"
			}
			quietFinding(&f, h)
			d.Findings = append(d.Findings, f)
		}
	}
}

// finishDeps adds what is judged per machine: the npm in Node, the settings and the layers.
func finishDeps(d *DepsDevice, hits map[string]*depsHit, seen *depsSeen) {
	// The npm in Node's own folder, by its version: what Node's releases
	// allow for a flaw only there (depsnode.go).
	nodeNpm := ""
	for _, h := range hits {
		if h.eco == "npm" && h.name == "npm" && nodeOwnOnly(h.inUse) {
			nodeNpm = h.version
		}
	}
	waitOnNode(d, nodeNpm)
	judgeSettings(d)
	layerFindings(d)
	sort.SliceStable(d.Findings, func(i, j int) bool {
		return severityRank(d.Findings[i].Severity) > severityRank(d.Findings[j].Severity)
	})
	if day := seen.Devices[d.Device]; day != "" {
		d.FirstRead = day
	}
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 3
	case "warn":
		return 2
	}
	return 1
}

// depsFix is how a vulnerable package is moved on, per ecosystem and per
// kind of place it is in (a project's lockfile, a global install): to the
// fixed version now, as a release that fixes a known vulnerability is not
// held to the 14 days (the fleet's rule: a CVE is fixed at once).
func depsFix(eco, name, fixed string, where []string) string {
	to := "a version without it"
	if fixed != "" {
		to = fixed + " or later"
	}
	rule := fmt.Sprintf(", now (a release that fixes a known vulnerability is not held to the %d days)", depsMinAge)
	kinds := map[string]bool{}
	for _, w := range where {
		kind, path, _ := strings.Cut(w, ": ")
		// The npm Node's Windows installer puts beside node.exe is Node's:
		// only a newer Node replaces it (npm install -g npm lands in the
		// user's own folder, which the machine's PATH puts after Node's).
		if kind == "npm-global" && strings.HasSuffix(strings.ToLower(strings.TrimRight(path, `\/`)), `\nodejs\node_modules`) {
			kind = "node-own"
		}
		kinds[kind] = true
	}
	var fixes []string
	add := func(on bool, fix string) {
		if on {
			fixes = append(fixes, fix)
		}
	}
	switch eco {
	case "crates.io":
		add(kinds["cargo"], fmt.Sprintf("cargo update -p %s --precise VERSION in the workspace, to %s, and build again%s", name, to, rule))
		add(kinds["cargo-install"], fmt.Sprintf("cargo install %s again", name))
	case "Go":
		if name == "stdlib" {
			return fmt.Sprintf("build the program again with Go %s", to)
		}
		add(kinds["gomod"], fmt.Sprintf("go get %s@VERSION and go mod tidy in the module, to %s%s", name, to, rule))
		add(kinds["go-binary"], "build or go install the program again once its module has moved on")
	case "npm":
		add(kinds["npm"] || kinds["bun"] || kinds["pnpm"], fmt.Sprintf("raise %s to %s in package.json (or an override for a dependency of a dependency) and install again%s", name, to, rule))
		add(kinds["npm-global"] || kinds["bun-global"] || kinds["pnpm-global"], "install the global package that brings it again once it has moved on (npm install -g, bun add -g, pnpm add -g)")
		add(kinds["node-own"], "it is part of the npm that comes with Node (in Node's own folder): a Node release whose npm has moved on brings the fix (winget upgrade --id OpenJS.NodeJS.LTS, as an administrator; nodejs.org/dist/index.json names each release's npm); npm install -g npm would not reach that copy")
	case "PyPI":
		add(kinds["uv"] || kinds["pip"], fmt.Sprintf("pin %s to %s and install again%s", name, to, rule))
		add(kinds["pipx"] || kinds["uv-tool"], "pipx upgrade or uv tool upgrade the tool that brings it (or pin "+name+" to "+to+" in it)")
		add(kinds["pip-user"], fmt.Sprintf("pip install --user %s==VERSION, to %s%s", name, to, rule))
	case "NuGet":
		add(kinds["dotnet-runtime"], fmt.Sprintf("Microsoft's installer of the newest patch of the same major.minor, %s, as an administrator (it replaces the older patch)%s", to, rule))
	}
	if len(fixes) == 0 {
		return fmt.Sprintf("update %s to %s%s", name, to, rule)
	}
	return strings.Join(fixes, "; ")
}

// judgeSettings checks the install-script and release-age settings of the
// package tools found on the machine.
func judgeSettings(d *DepsDevice) {
	value := func(tool, key string) string {
		for _, s := range d.Settings {
			if s.Tool == tool && s.Key == key {
				return s.Value
			}
		}
		return ""
	}
	atLeast := func(v string, n int) bool {
		x, err := strconv.Atoi(v)
		return err == nil && x >= n
	}
	type want struct {
		tool, key, want, fix string
		ok                   func(string) bool
	}
	wants := []want{
		{"npm", "ignore-scripts", "true", "npm config set ignore-scripts true", func(v string) bool { return v == "true" }},
		{"npm", "min-release-age", strconv.Itoa(depsMinAge), fmt.Sprintf("npm config set min-release-age %d", depsMinAge), func(v string) bool { return atLeast(v, depsMinAge) }},
		{"bun", "minimumReleaseAge", strconv.Itoa(depsMinAge * 86400), fmt.Sprintf("minimumReleaseAge = %d under [install] in ~/.bunfig.toml (seconds)", depsMinAge*86400), func(v string) bool { return atLeast(v, depsMinAge*86400) }},
		{"pnpm", "minimumReleaseAge", strconv.Itoa(depsMinAge * 1440), fmt.Sprintf("pnpm config set minimum-release-age %d --global (minutes)", depsMinAge*1440), func(v string) bool { return atLeast(v, depsMinAge*1440) }},
		{"uv", "exclude-newer", fmt.Sprintf("%d days", depsMinAge), fmt.Sprintf("exclude-newer = \"%d days\" in ~/.config/uv/uv.toml", depsMinAge), uvAgeOK},
	}
	var settings []DepsSetting
	for _, w := range wants {
		if !slices.Contains(d.Tools, w.tool) {
			continue
		}
		v := value(w.tool, w.key)
		s := DepsSetting{Tool: w.tool, Key: w.key, Value: v, Want: w.want, OK: w.ok(v), fix: w.fix}
		settings = append(settings, s)
		if s.OK {
			continue
		}
		now := "is not set"
		if v != "" {
			now = "is " + v
		}
		d.Findings = append(d.Findings, DepsFinding{
			Rule: "setting", Severity: "warn",
			Title:  fmt.Sprintf("%s: %s's %s %s (want %s)", d.Device, w.tool, w.key, now, w.want),
			Detail: fmt.Sprintf("%s is installed for %s; without this it %s.", w.tool, cmp.Or(d.User, "this account"), settingRisk(w.key)),
			Fix:    w.fix + fmt.Sprintf(", on %s; then record it: lmice tweaks note NAME -d %s --what ... --why ... --path P -y", d.Device, d.Device),
		})
	}
	d.Settings = settings
}

func settingRisk(key string) string {
	if key == "ignore-scripts" {
		return "runs every package's install scripts, where most npm malware does its work"
	}
	return fmt.Sprintf("installs a release the minute it is published, before a hijacked one can be found (the fleet waits %d days)", depsMinAge)
}

// uvAgeOK: a relative exclude-newer of at least the rule's days, or a
// fixed date (which holds everything back, older than the rule).
func uvAgeOK(v string) bool {
	if v == "" {
		return false
	}
	f := strings.Fields(v)
	if len(f) == 2 {
		n, err := strconv.Atoi(f[0])
		if err != nil {
			return false
		}
		switch strings.TrimSuffix(f[1], "s") {
		case "day":
			return n >= depsMinAge
		case "week":
			return n*7 >= depsMinAge
		case "month", "year":
			return n >= 1
		}
		return false
	}
	_, err := time.Parse(time.RFC3339, v)
	if err != nil {
		_, err = time.Parse("2006-01-02", v)
	}
	return err == nil
}

// advisoryGroup is the advisories that name one issue (by id and alias),
// as one finding.
type advisoryGroup struct {
	id, summary, info, fixed string
	aliases                  []string
	malware, critical        bool
	// windowsOnly: its summary names Windows as the only platform it
	// holds on (windowsOnlySummary).
	windowsOnly bool
}

// groupAdvisories keeps the advisories that cover the version and merges
// those that name each other (RUSTSEC and its GHSA, a MAL and its GHSA).
func groupAdvisories(list []advisory, eco, version string) []advisoryGroup {
	type group struct {
		ids              map[string]bool
		members          []advisory
		fixed            string
		malware, critic  bool
		allInformational bool
	}
	var groups []*group
	seenID := map[string]bool{}
	for _, a := range list {
		hit, fixed := a.affects(eco, version)
		if !hit || seenID[a.ID] {
			continue
		}
		seenID[a.ID] = true
		names := append([]string{a.ID}, a.Aliases...)
		var into *group
		for _, g := range groups {
			for _, n := range names {
				if g.ids[n] {
					into = g
				}
			}
		}
		if into == nil {
			into = &group{ids: map[string]bool{}, allInformational: true}
			groups = append(groups, into)
		}
		for _, n := range names {
			into.ids[n] = true
		}
		into.members = append(into.members, a)
		if fixed != "" && (into.fixed == "" || versionCompare(eco)(fixed, into.fixed) > 0) {
			into.fixed = fixed
		}
		into.malware = into.malware || a.malware()
		into.critic = into.critic || a.Severity == "CRITICAL"
		into.allInformational = into.allInformational && a.Info != ""
	}
	var out []advisoryGroup
	for _, g := range groups {
		sort.SliceStable(g.members, func(i, j int) bool { return idRank(g.members[i].ID) < idRank(g.members[j].ID) })
		lead := g.members[0]
		ag := advisoryGroup{id: lead.ID, fixed: g.fixed, malware: g.malware, critical: g.critic}
		for _, m := range g.members {
			if ag.summary == "" {
				ag.summary = m.Summary
			}
			ag.windowsOnly = ag.windowsOnly || windowsOnlySummary(m.Summary)
			if g.allInformational && ag.info == "" {
				ag.info = m.Info
			}
		}
		for id := range g.ids {
			if id != lead.ID {
				ag.aliases = append(ag.aliases, id)
			}
		}
		sort.Strings(ag.aliases)
		out = append(out, ag)
	}
	// The critical ones first, then by id.
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].critical != out[j].critical {
			return out[i].critical
		}
		return out[i].id < out[j].id
	})
	return out
}

// windowsOnlyPhrase is a summary's way of naming Windows as where an
// issue holds ("Command injection on Windows when ...", "Windows-only"),
// and otherPlatform a summary that names another system beside it.
var (
	windowsOnlyPhrase = regexp.MustCompile(`(?i)\b(on|under|for) (microsoft )?windows\b|\bwindows[- ]only\b|\bonly on windows\b`)
	otherPlatform     = regexp.MustCompile(`(?i)\b(linux|macos|mac os|darwin|unix|posix|bsd|android|ios|solaris)\b`)
)

// windowsOnlySummary reports whether an advisory's summary says it holds
// on Windows alone. OSV's entries for npm, PyPI and Go name no platform
// of their own, so the summary is what says it.
func windowsOnlySummary(summary string) bool {
	return windowsOnlyPhrase.MatchString(summary) && !otherPlatform.MatchString(summary)
}

// idRank puts the id a finding is known by first: a malware entry, then
// the ecosystem's own database, then GitHub's, then the rest.
func idRank(id string) int {
	switch {
	case strings.HasPrefix(id, "MAL-"):
		return 0
	case strings.HasPrefix(id, "RUSTSEC-"), strings.HasPrefix(id, "GO-"), strings.HasPrefix(id, "PYSEC-"):
		return 1
	case strings.HasPrefix(id, "GHSA-"):
		return 2
	}
	return 3
}

// depsSeen is what this machine keeps between runs: the day each machine
// was first read, and per version (ECOSYSTEM|NAME|VERSION) its publish
// date, "" when it was there at a machine's first read (not asked), or
// depsNoDate when its registry has no date for it.
type depsSeen struct {
	Devices  map[string]string `json:"devices"`
	Versions map[string]string `json:"versions"`
}

const depsNoDate = "-"

// depsSeenPath is deps-seen.json beside intrusion's first reads;
// LINUXMICE_DEPS_SEEN stands in for it in tests.
func depsSeenPath() string {
	if path := os.Getenv("LINUXMICE_DEPS_SEEN"); path != "" {
		return path
	}
	return filepath.Join(filepath.Dir(holdsPath()), "deps-seen.json")
}

func loadDepsSeen() *depsSeen {
	seen := &depsSeen{}
	if raw, err := os.ReadFile(depsSeenPath()); err == nil {
		json.Unmarshal(raw, seen)
	}
	if seen.Devices == nil {
		seen.Devices = map[string]string{}
	}
	if seen.Versions == nil {
		seen.Versions = map[string]string{}
	}
	return seen
}

func saveDepsSeen(seen *depsSeen) error {
	raw, err := json.Marshal(seen)
	if err != nil {
		return err
	}
	return writeAtomic(depsSeenPath(), append(raw, '\n'))
}

// datePlan is what a run adds to depsSeen: the machines read for the first
// time with the versions they had (undated), and the versions to ask.
type datePlan struct {
	first    []string
	baseline []string
	ask      []string
}

// planDates: everything a machine has at its first read is its starting
// point; after that, every version not seen before is asked for its
// publish date (Go's stdlib is a Go release, not a module).
func planDates(seen *depsSeen, devices []DepsDevice) datePlan {
	var plan datePlan
	queued := map[string]bool{}
	for _, d := range devices {
		if d.Status != "ok" {
			continue
		}
		first := seen.Devices[d.Device] == ""
		if first {
			plan.first = append(plan.first, d.Device)
		}
		for _, s := range d.Sources {
			// A system's packages and a container's are not dated: the
			// release-age rule is for what is installed from a registry.
			if s.Container != "" || s.Ecosystem == "" || isDistro(s.Ecosystem) || s.Ecosystem == "Bitnami" {
				continue
			}
			for _, p := range s.pkgs {
				key := s.Ecosystem + "|" + p[0] + "|" + p[1]
				if _, known := seen.Versions[key]; known || queued[key] {
					continue
				}
				queued[key] = true
				if first {
					plan.baseline = append(plan.baseline, key)
				} else if !(s.Ecosystem == "Go" && p[0] == "stdlib") {
					plan.ask = append(plan.ask, key)
				}
			}
		}
	}
	sort.Strings(plan.ask)
	return plan
}

// applyDates writes a plan and the dates found into depsSeen; what another
// run wrote meanwhile stays.
func applyDates(seen *depsSeen, plan datePlan, dates map[string]string, today string) {
	for _, d := range plan.first {
		if seen.Devices[d] == "" {
			seen.Devices[d] = today
		}
	}
	for _, key := range plan.baseline {
		if _, known := seen.Versions[key]; !known {
			seen.Versions[key] = ""
		}
	}
	for key, date := range dates {
		seen.Versions[key] = date
	}
}

// askDates asks each version's registry for its publish date, within
// budget. It returns the dates found and how many could not be asked or
// answered in time.
func askDates(ask []string, budget time.Duration, date func(eco, name, version string) (string, error)) (map[string]string, int) {
	dates := map[string]string{}
	deadline := time.Now().Add(budget)
	var mu sync.Mutex
	left := 0
	// crates.io asks for one request a second; the others answer in
	// parallel.
	byRegistry := map[string][]string{}
	for _, key := range ask {
		if strings.Count(key, "|") < 2 {
			continue
		}
		eco, _, _ := strings.Cut(key, "|")
		byRegistry[eco] = append(byRegistry[eco], key)
	}
	var wg sync.WaitGroup
	for eco, keys := range byRegistry {
		workers, pause := 4, time.Duration(0)
		if eco == "crates.io" {
			workers, pause = 1, time.Second
		}
		work := make(chan string)
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for key := range work {
					if time.Now().After(deadline) {
						mu.Lock()
						left++
						mu.Unlock()
						continue
					}
					parts := strings.SplitN(key, "|", 3)
					published, err := date(parts[0], parts[1], parts[2])
					mu.Lock()
					if err != nil {
						left++
					} else {
						dates[key] = published
					}
					mu.Unlock()
					time.Sleep(pause)
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, key := range keys {
				work <- key
			}
			close(work)
		}()
	}
	wg.Wait()
	return dates, left
}

var (
	registryClient = &http.Client{Timeout: 20 * time.Second}
	// An npm package name and version as the registry's tarball path takes
	// them, unescaped.
	npmName    = regexp.MustCompile(`^(@[A-Za-z0-9~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*$`)
	npmVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9.+-]*$`)
)

// registryDate asks a package's registry when a version was published:
// crates.io's API, npm's tarball (its Last-Modified: the packument that
// names the time is up to 16 MB for one package), PyPI's JSON, Go's
// module proxy, pub.dev's API. depsNoDate when the registry has none.
func registryDate(eco, name, version string) (string, error) {
	switch eco {
	case "crates.io":
		var answer struct {
			Version struct {
				Created string `json:"created_at"`
			} `json:"version"`
		}
		return registryJSON("https://crates.io/api/v1/crates/"+url.PathEscape(name)+"/"+url.PathEscape(version), &answer, func() string { return answer.Version.Created })
	case "npm":
		if !npmName.MatchString(name) || !npmVersion.MatchString(version) {
			return depsNoDate, nil
		}
		base := name[strings.LastIndexByte(name, '/')+1:]
		request, err := http.NewRequest(http.MethodHead, "https://registry.npmjs.org/"+name+"/-/"+base+"-"+version+".tgz", nil)
		if err != nil {
			return depsNoDate, nil
		}
		request.Header.Set("User-Agent", userAgent())
		response, err := registryClient.Do(request)
		if err != nil {
			return "", err
		}
		response.Body.Close()
		if response.StatusCode == http.StatusNotFound {
			return depsNoDate, nil
		}
		t, err := http.ParseTime(response.Header.Get("Last-Modified"))
		if response.StatusCode != http.StatusOK || err != nil {
			return "", fmt.Errorf("npm %s %s: HTTP %d", name, version, response.StatusCode)
		}
		return t.UTC().Format(time.RFC3339), nil
	case "PyPI":
		var answer struct {
			URLs []struct {
				Uploaded string `json:"upload_time_iso_8601"`
			} `json:"urls"`
		}
		return registryJSON("https://pypi.org/pypi/"+url.PathEscape(name)+"/"+url.PathEscape(version)+"/json", &answer, func() string {
			first := ""
			for _, u := range answer.URLs {
				if first == "" || u.Uploaded < first {
					first = u.Uploaded
				}
			}
			return first
		})
	case "Go":
		var answer struct {
			Time string `json:"Time"`
		}
		return registryJSON("https://proxy.golang.org/"+goProxyEscape(name)+"/@v/"+goProxyEscape(version)+".info", &answer, func() string { return answer.Time })
	case "Pub":
		var answer struct {
			Published string `json:"published"`
		}
		return registryJSON("https://pub.dev/api/packages/"+url.PathEscape(name)+"/versions/"+url.PathEscape(version), &answer, func() string { return answer.Published })
	}
	return depsNoDate, nil
}

func registryJSON(address string, answer any, pick func() string) (string, error) {
	body, status, err := httpGet(registryClient, address, 8<<20)
	if err != nil {
		return "", err
	}
	if status == http.StatusNotFound || status == http.StatusGone {
		return depsNoDate, nil
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("%s: HTTP %d", address, status)
	}
	if err := json.Unmarshal(body, answer); err != nil {
		return "", err
	}
	t, err := time.Parse(time.RFC3339, pick())
	if err != nil {
		return depsNoDate, nil
	}
	return t.UTC().Format(time.RFC3339), nil
}

// goProxyEscape is a module path or version as the module proxy takes it:
// each capital letter as ! and the letter in lower case.
func goProxyEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}

func textDeps(r DepsReport) string {
	var b strings.Builder
	var lists []string
	for _, a := range r.Advisories {
		s := fmt.Sprintf("%s %d", a.Ecosystem, a.Entries)
		if a.Synced != "" {
			s += " as of " + shortStamp(a.Synced)
		}
		switch {
		case a.Busy && a.Entries == 0:
			s += " (another lmice run is downloading it now: the next run reads it)"
		case a.Busy:
			s += " (another lmice run is refreshing it now: this one used the copy as it was)"
		case a.Error != "":
			s += " (not refreshed: " + firstLine(a.Error) + ")"
		}
		lists = append(lists, s)
	}
	fmt.Fprintf(&b, "Third-party packages against the advisory lists (OSV, matched on this machine: %s); a version younger than %d days is flagged, unless it fixes a known vulnerability\n", strings.Join(lists, ", "), r.MinAgeDays)
	for _, k := range r.Kept {
		state := "not in OSV's lists yet, judged from this copy"
		if k.InOSV {
			state = "in OSV's lists now, judged from there; this copy is dropped"
		}
		fmt.Fprintf(&b, "Also judged: %s (%s), read from %s on %s: %s\n", k.ID, strings.Join(k.Packages, ", "), k.URL, shortStamp(k.Read), state)
	}
	if r.only != "" && r.AdvisoryAlias != "" {
		fmt.Fprintf(&b, "Only what is about %s, which OSV names as %s, and where lmice could not look\n", r.only, r.asked)
	} else if r.only != "" {
		fmt.Fprintf(&b, "Only what is about %s, and where lmice could not look\n", r.only)
	}
	for _, d := range r.Devices {
		if d.Status != "ok" {
			fmt.Fprintf(&b, "\n%s: %s - %s\n", d.Device, d.Status, d.Detail)
			continue
		}
		locks, globals := 0, 0
		for _, s := range d.Sources {
			if s.Container != "" || s.Kind == "dpkg" || s.Kind == "apk" {
				continue
			}
			if strings.Contains(s.Kind, "-") || s.Kind == "pipx" {
				globals++
			} else {
				locks++
			}
		}
		raised, unused, info := 0, 0, map[string]int{}
		for _, f := range d.Findings {
			switch {
			case f.Severity != "info":
				raised++
			case f.Unused != "":
				unused++
			case f.Rule == "vulnerability" && isDistro(f.Ecosystem):
				info["unfixed"]++
			case f.Rule == "vulnerability" && nodeOwnOnly(f.Where):
				info["node"]++
			case f.Rule == "young" && f.Advisory != "":
				info["fix"]++
			default:
				info[f.Rule]++
			}
		}
		system := ""
		if d.OS != nil {
			system = fmt.Sprintf(", the system's %d", d.OS.Packages)
		}
		if len(d.Containers) > 0 {
			system += fmt.Sprintf(", %d container(s)", len(d.Containers))
		}
		fmt.Fprintf(&b, "\n%s: %d package versions in %d lockfile(s) and %d global install(s)%s; ", d.Device, d.Packages, locks, globals, system)
		if raised == 0 {
			b.WriteString("nothing to act on\n")
		} else {
			fmt.Fprintf(&b, "%d finding(s) to act on\n", raised)
		}
		for _, f := range d.Findings {
			if f.Severity == "info" {
				continue
			}
			fmt.Fprintf(&b, " ! %-8s %-13s %s\n     %s\n     fix: %s\n", f.Severity, f.Rule, strings.TrimPrefix(f.Title, d.Device+": "), f.Detail, f.Fix)
			if f.FixCommand != "" {
				fmt.Fprintf(&b, "     lmice does it: %s (-n shows the plan)\n", f.FixCommand)
			}
		}
		if n := info["vulnerability"]; n > 0 {
			fmt.Fprintf(&b, "   in lockfiles only, not compiled into what is installed: %d known vulnerabilit(ies) (-o json lists them)\n", n)
		}
		if n := info["node"]; n > 0 {
			fmt.Fprintf(&b, "   in the npm that comes with Node, waiting on a Node release with a newer npm (lmice says when one ships): %d package(s) (-o json lists them)\n", n)
		}
		if n := info["notice"]; n > 0 {
			fmt.Fprintf(&b, "   unmaintained or unsound crates: %d (-o json lists them)\n", n)
		}
		if n := info["unfixed"]; n > 0 {
			fmt.Fprintf(&b, "   system packages (the machine's or a container's) whose distribution has no fixed build yet: %d (-o json lists them)\n", n)
		}
		if n := info["fix"]; n > 0 {
			fmt.Fprintf(&b, "   younger than %d days but the fix of a known vulnerability, so kept: %d (-o json lists them)\n", r.MinAgeDays, n)
		}
		if d.OS != nil {
			kernel := ""
			if len(d.OS.Kernel) > 0 {
				kernel = fmt.Sprintf("; the kernel's %d (%s) are lmice cve's, which judges the one running", len(d.OS.Kernel), listOf(d.OS.Kernel, 3, nil))
			}
			if d.OS.Ecosystem != "" {
				fmt.Fprintf(&b, "   system: %s, %d package(s) against %s%s\n", d.OS.Name, d.OS.Packages, d.OS.Ecosystem, kernel)
			} else {
				fmt.Fprintf(&b, "   system: %s, %d package(s), not matched: %s%s\n", d.OS.Name, d.OS.Packages, d.OS.Unread, kernel)
			}
		}
		for _, rt := range d.Runtimes {
			if rt.Error != "" {
				fmt.Fprintf(&b, "   containers (%s): not asked: %s\n", rt.Name, rt.Error)
			}
		}
		for _, c := range d.Containers {
			line := fmt.Sprintf("   container %s (%s): ", c.Name, c.Image)
			if len(c.Read) > 0 {
				line += "read " + strings.Join(c.Read, "; ")
			}
			if len(c.Unread) > 0 {
				if len(c.Read) > 0 {
					line += "; "
				}
				line += "not read: " + strings.Join(c.Unread, "; ")
			}
			b.WriteString(line + "\n")
		}
		b.WriteString(textLanguages(d))
		b.WriteString(textTrust(d))
		if unused > 0 {
			fmt.Fprintf(&b, "   in what is marked unused, listed and not raised: %d finding(s) (-o json lists them): %s\n", unused, strings.Join(d.Unused, "; "))
		}
		var settings []string
		for _, s := range d.Settings {
			v := s.Value
			if v == "" {
				v = "not set"
			}
			settings = append(settings, fmt.Sprintf("%s %s %s", s.Tool, s.Key, v))
		}
		if len(settings) > 0 {
			fmt.Fprintf(&b, "   settings: %s\n", strings.Join(settings, "; "))
		}
		if d.FirstRead != "" {
			fmt.Fprintf(&b, "   first read %s: the versions there then are its starting point; one seen later is checked for its age\n", d.FirstRead)
		}
		for _, u := range d.Unread {
			fmt.Fprintf(&b, "   not read: %s\n", u)
		}
	}
	if r.Undated > 0 {
		fmt.Fprintf(&b, "\n%d new version(s) not dated yet (their registry did not answer in time); asked again next run\n", r.Undated)
	}
	if r.UnusedError != "" {
		fmt.Fprintf(&b, "\nThe marks of what is unused could not be read, so nothing is taken as unused: %s\n", r.UnusedError)
	}
	return b.String()
}

// shortStamp is an RFC 3339 time as YYYY-MM-DD HH:MM UTC.
func shortStamp(s string) string {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC().Format("2006-01-02 15:04 UTC")
	}
	return s
}
