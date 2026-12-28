package main

// Upkeep readers in lmice health: what keeps a device current and safe,
// beside its load, memory and disks, read in the same probe (one SSH round
// trip, no root, no network) and judged with a fix line each, so Attention
// shows every one as an item with the command that puts it right.
//
// A device back from weeks offline should not have an old lmice that
// nobody mentions: this is lmice's job, not an agent's, so it is a reusable
// check. What an agent would check by hand is read here for every device:
//
//   - releases lmice installed that are older than the ones on the device
//     asking (the controller, which every roll reaches first): a device that
//     was off missed the rolls (tools-behind);
//   - lmice's own launchd jobs on a Mac whose last run failed or that have
//     run for hours, waiting on a dialog nobody answers (job-failed,
//     job-hung; on Linux a failed lmice timer is units-failed already);
//   - a Mac whose lmice programs are not signed with lmice's identity, so
//     macOS asks for their permissions again after every update and a job
//     that needs one hangs (programs-unsigned, ADR 0128);
//   - a macOS update of the running version left for two weeks or more
//     while macOS installs none by itself (os-updates);
//   - a laptop Mac with its firewall off (firewall-off);
//   - coding agents whose global instructions are a copy instead of a link
//     to the file the asking device's own agents link to: the shared
//     instructions (ADR 0103), which the agent-management integration links
//     where it runs, and which a Mac without it keeps as an old copy
//     (instructions-unlinked; Attention keeps the integration's own item
//     where it answers);
//   - memory by app (Quiet Impact's reading), named in memory pressure.
//
// Encryption, memory pressure, disks and pending reboots are health's own
// readings; stale backups and conversation copies are Attention's.

import (
	_ "embed"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed health-upkeep.sh
var healthUpkeepProbe string

const (
	// jobHungAfter: lmice's jobs take minutes; one running for hours waits
	// on something (a daily update once hung 7 h on a macOS permission
	// dialog).
	jobHungAfter = 2 * time.Hour
	// osUpdateGrace: the fleet's two weeks for a normal update.
	osUpdateGrace = 14 * 24 * time.Hour
)

// releaseVersion is how `lmice tools publish` names a version.
var releaseVersion = regexp.MustCompile(`^[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9a-f]+$`)

// agentFiles are the coding agents' global instructions files the probe
// reads, in its order (health-upkeep.sh), and agentNames their agents.
var agentFiles = []string{"~/.claude/CLAUDE.md", "~/.codex/AGENTS.md", "~/.config/opencode/AGENTS.md", "~/.pi/agent/AGENTS.md"}

var agentNames = map[string]string{
	"~/.claude/CLAUDE.md":          "Claude Code",
	"~/.codex/AGENTS.md":           "Codex",
	"~/.config/opencode/AGENTS.md": "OpenCode",
	"~/.pi/agent/AGENTS.md":        "Pi",
}

// Upkeep is embedded in HealthReport: every field is left out of the JSON
// when nothing was read.
type Upkeep struct {
	// Releases are the programs lmice installed from a release here
	// (~/.local/opt/NAME/VERSION), with their version.
	Releases []Release `json:"releases,omitempty"`
	// ReleasesBehind are those older than on ComparedWith, the device that
	// read this one (its own releases); empty when it read itself.
	ReleasesBehind []ReleaseBehind `json:"releases_behind,omitempty"`
	ComparedWith   string          `json:"compared_with,omitempty"`
	// RollsPending are the tools whose approved roll did not reach this
	// device and finishes once it is reachable (rollspending.go), as
	// ComparedWith keeps them.
	RollsPending []string `json:"rolls_pending,omitempty"`
	// FleetHead: read on a fleet's head itself, which never updates itself
	// (headupdates.go): ReleasesBehind are then against the release
	// registry's newest, ComparedWith names it.
	FleetHead bool `json:"fleet_head,omitempty"`
	// AgentFiles: each coding agent's global instructions, a link or a
	// file.
	AgentFiles []AgentFile `json:"agent_files,omitempty"`
	// SharedInstructions is the instructions file they should link to: the
	// one the reading device's own agents link to.
	SharedInstructions string `json:"shared_instructions,omitempty"`
	// Jobs are lmice's launchd jobs on a Mac.
	Jobs []LaunchJob `json:"jobs,omitempty"`
	// MacSigning: trusted, untrusted or none (lmice tools signing).
	MacSigning string `json:"mac_signing,omitempty"`
	// MacUpdates is macOS's own record of the updates it offers.
	MacUpdates *MacUpdates `json:"mac_updates,omitempty"`
	// Firewall: macOS's application firewall, on or off.
	Firewall string `json:"firewall,omitempty"`
	// AppMemory: the apps holding the most memory, helpers summed.
	AppMemory []AppMemory `json:"app_memory,omitempty"`
	offers    map[string]string
}

type Release struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type ReleaseBehind struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Newest  string `json:"newest"`
}

type AgentFile struct {
	Path string `json:"path"`
	// Kind: link or file.
	Kind   string `json:"kind"`
	Target string `json:"target,omitempty"`
	// Modified: a file's last change (Unix seconds).
	Modified uint64 `json:"modified,omitempty"`
}

type LaunchJob struct {
	Label          string `json:"label"`
	Running        bool   `json:"running"`
	RunningSeconds uint64 `json:"running_seconds,omitempty"`
	// LastExit: the last run's exit status as launchd keeps it ("" before
	// the first run ended).
	LastExit string `json:"last_exit"`
	Log      string `json:"log,omitempty"`
}

type MacUpdates struct {
	Version string      `json:"version"`
	Offered []MacUpdate `json:"offered"`
	// WaitingSince: the day macOS first offered an update of the running
	// major version newer than it, where one is offered now.
	WaitingSince string `json:"waiting_since,omitempty"`
	// Automatic: macOS installs its updates by itself.
	Automatic bool `json:"automatic"`
}

type MacUpdate struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Label is softwareupdate's name for it (Name-BUILD), for its
	// --install; empty for an update without a build (Safari).
	Label string `json:"label,omitempty"`
}

// title is its name with its version, once ("macOS 27.2.1", "Safari 27.2").
func (u MacUpdate) title() string {
	if strings.HasSuffix(u.Name, " "+u.Version) {
		return u.Name
	}
	return u.Name + " " + u.Version
}

type AppMemory struct {
	App       string `json:"app"`
	RSSKiB    uint64 `json:"rss_kib"`
	Processes uint64 `json:"processes"`
}

// parseUpkeep reads one upkeep fact; false for a key it does not know.
func parseUpkeep(r *HealthReport, key string, fields []string) bool {
	field := func(i int) string {
		if i < len(fields) {
			return fields[i]
		}
		return ""
	}
	number := func(i int) uint64 {
		n, _ := parseUint(field(i))
		return n
	}
	switch key {
	case "release":
		if releaseVersion.MatchString(field(1)) && cli.PlainName(field(0)) {
			r.Releases = append(r.Releases, Release{Name: field(0), Version: field(1)})
		}
	case "agent_file":
		f := AgentFile{Path: field(0), Kind: field(1)}
		if f.Kind == "link" {
			f.Target = field(2)
		} else {
			f.Modified = number(2)
		}
		if agentNames[f.Path] != "" && (f.Kind == "link" || f.Kind == "file") {
			r.AgentFiles = append(r.AgentFiles, f)
		}
	case "job":
		j := LaunchJob{Label: field(0), Running: field(1) != "-" && field(1) != "", LastExit: field(2), Log: field(4)}
		if j.LastExit == "-" {
			j.LastExit = ""
		}
		if j.Running {
			j.RunningSeconds = number(3)
		}
		if strings.HasPrefix(j.Label, "com.linuxmice.") {
			r.Jobs = append(r.Jobs, j)
		}
	case "mac_signing":
		r.MacSigning = field(0)
	case "mac_version":
		macUpdates(r).Version = field(0)
	case "mac_update":
		u := MacUpdate{Name: field(0), Version: field(1)}
		// MSU_UPDATE_25G342_patch_26.7.3_minor: its build is the third part.
		if parts := strings.Split(field(2), "_"); len(parts) > 2 && parts[0] == "MSU" {
			u.Label = u.Name + "-" + parts[2]
		}
		if u.Name != "" {
			macUpdates(r).Offered = append(macUpdates(r).Offered, u)
		}
	case "mac_update_offered":
		if r.offers == nil {
			r.offers = map[string]string{}
		}
		if day := field(1); day != "" && (r.offers[field(0)] == "" || day < r.offers[field(0)]) {
			r.offers[field(0)] = day
		}
	case "mac_update_auto":
		macUpdates(r).Automatic = field(0) == "1"
	case "firewall":
		r.Firewall = field(0)
	case "app_memory":
		if kib, ok := parseUint(field(0)); ok && field(2) != "" {
			r.AppMemory = append(r.AppMemory, AppMemory{App: field(2), RSSKiB: kib, Processes: number(1)})
		}
	default:
		return false
	}
	return true
}

func macUpdates(r *HealthReport) *MacUpdates {
	if r.MacUpdates == nil {
		r.MacUpdates = &MacUpdates{Offered: []MacUpdate{}}
	}
	return r.MacUpdates
}

// finishUpkeep works out, once every fact is read, since when an update of
// the running macOS version has waited.
func finishUpkeep(r *HealthReport) {
	u := r.MacUpdates
	if u == nil || u.Version == "" {
		return
	}
	major := func(v string) string { m, _, _ := strings.Cut(v, "."); return m }
	waiting := false
	for _, o := range u.Offered {
		if major(o.Version) == major(u.Version) && newerDotted(o.Version, u.Version) && o.Label != "" {
			waiting = true
		}
	}
	if !waiting {
		return
	}
	for version, day := range r.offers {
		if major(version) == major(u.Version) && newerDotted(version, u.Version) && (u.WaitingSince == "" || day < u.WaitingSince) {
			u.WaitingSince = day
		}
	}
}

// newerDotted: 26.7.3 is newer than 26.6.2.
func newerDotted(a, b string) bool {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < max(len(as), len(bs)); i++ {
		x, y := 0, 0
		if i < len(as) {
			x, _ = strconv.Atoi(as[i])
		}
		if i < len(bs) {
			y, _ = strconv.Atoi(bs[i])
		}
		if x != y {
			return x > y
		}
	}
	return false
}

// compareUpkeep judges another device against this one: its releases
// against this device's own (a roll reaches every device that answers,
// the controller first, so one that was off is behind), and the
// instructions file its agents should link to, as this device names it.
func compareUpkeep(r *HealthReport, this string, own []Release, instructions string) {
	newest := map[string]string{}
	for _, rel := range own {
		newest[rel.Name] = rel.Version
	}
	for _, rel := range r.Releases {
		// The date part orders them; two builds of one day are not
		// ordered, so neither is called older.
		if ref := newest[rel.Name]; releaseVersion.MatchString(ref) && releaseVersion.MatchString(rel.Version) && rel.Version[:10] < ref[:10] {
			r.ReleasesBehind = append(r.ReleasesBehind, ReleaseBehind{Name: rel.Name, Version: rel.Version, Newest: ref})
		}
	}
	r.ComparedWith = this
	r.SharedInstructions = instructions
}

// ownReleases are this device's releases, read as the probe reads them.
func ownReleases() []Release {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	return releasesIn(home)
}

func releasesIn(home string) []Release {
	links, _ := os.ReadDir(filepath.Join(home, ".local", "bin"))
	opt := filepath.Join(home, ".local", "opt") + string(filepath.Separator)
	seen := map[string]bool{}
	var out []Release
	for _, l := range links {
		if l.Type()&os.ModeSymlink == 0 {
			continue
		}
		target, err := os.Readlink(filepath.Join(home, ".local", "bin", l.Name()))
		if err != nil || !strings.HasPrefix(target, opt) {
			continue
		}
		parts := strings.Split(strings.TrimPrefix(target, opt), string(filepath.Separator))
		if len(parts) < 3 || seen[parts[0]] {
			continue
		}
		version := parts[1]
		if version == "current" {
			text, _ := readText(filepath.Join(opt, parts[0], "current", ".version"))
			version, _, _ = strings.Cut(strings.TrimSpace(text), "\n")
		}
		if version != "" {
			seen[parts[0]] = true
			out = append(out, Release{Name: parts[0], Version: version})
		}
	}
	// As the shell probe's sort: by the whole line.
	sort.Slice(out, func(i, j int) bool { return out[i].Name+"|"+out[i].Version < out[j].Name+"|"+out[j].Version })
	return out
}

// upkeepFacts are the facts health-upkeep.sh prints off a Mac, in its order,
// for the Go probe (health_probe_linux.go).
func upkeepFacts(home string) []string {
	var facts []string
	for _, rel := range releasesIn(home) {
		facts = append(facts, "release="+rel.Name+"|"+rel.Version)
	}
	for _, path := range agentFiles {
		file := filepath.Join(home, strings.TrimPrefix(path, "~/"))
		info, err := os.Lstat(file)
		switch {
		case err != nil:
		case info.Mode()&os.ModeSymlink != 0:
			target, _ := os.Readlink(file)
			if rest, ok := strings.CutPrefix(target, home+"/"); ok {
				target = "~/" + rest
			}
			facts = append(facts, "agent_file="+path+"|link|"+target)
		case info.Mode().IsRegular():
			facts = append(facts, "agent_file="+path+"|file|"+strconv.FormatInt(info.ModTime().Unix(), 10))
		}
	}
	return facts
}

// sharedInstructions is the file this device's own coding agents link
// their global instructions to, home-relative: the shared instructions
// (ADR 0103), as the agent-management integration links them; "" when they
// are not links or disagree, so nothing is judged against a guess.
func sharedInstructions() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return instructionsIn(home)
}

func instructionsIn(home string) string {
	shared := ""
	for _, fact := range upkeepFacts(home) {
		path, ok := strings.CutPrefix(fact, "agent_file=")
		if !ok {
			continue
		}
		fields := strings.Split(path, "|")
		if len(fields) != 3 || fields[1] != "link" || !strings.HasPrefix(fields[2], "~/") || shared != "" && fields[2] != shared {
			return ""
		}
		shared = fields[2]
	}
	return shared
}

// selfUpdateCatchUp is how long after a start a device may still run
// older releases: its update runs a few minutes after every start (systemd's
// OnBootSec with its random delay of up to 30 minutes; a Mac's job at
// login), so a device back after days off is behind for that long by design,
// not broken, and nothing about it is a warning yet.
const selfUpdateCatchUp = time.Hour

// catchingUp: the device started less than selfUpdateCatchUp ago.
func catchingUp(r HealthReport) bool {
	return r.UptimeSeconds != nil && time.Duration(*r.UptimeSeconds)*time.Second < selfUpdateCatchUp
}

// selfUpdateAgent is lmice's own daily update on a Mac (launchd).
const selfUpdateAgent = "com.linuxmice.lmice-tools"

// selfUpdateBehind: lmice here is older than the newest release, and that
// release is old enough that the daily update should have installed it,
// whatever stopped it. Critical: the device misses every fix after it.
func selfUpdateBehind(r HealthReport, now time.Time) (Finding, bool) {
	if catchingUp(r) {
		return Finding{}, false
	}
	for _, b := range r.ReleasesBehind {
		if b.Name != "lmice" || len(b.Newest) < 10 {
			continue
		}
		released, err := time.ParseInLocation("2006.01.02", b.Newest[:10], now.Location())
		if err != nil || now.Sub(released) < selfUpdateGrace {
			return Finding{}, false
		}
		d := r.Device
		return Finding{Severity: "critical", Code: "self-update-behind",
			Detail: fmt.Sprintf("lmice has not updated itself here: it runs %s while %s came out %d days ago, so its daily update does not work and this device misses every fix", b.Version, b.Newest, int(now.Sub(released).Hours())/24),
			Fix:    fmt.Sprintf("lmice tools install lmice -d %s -y now; why it stopped: lmice services logs lmice-tools -d %s (a Mac: lmice health -d %s names a hung job)", d, d, d)}, true
	}
	return Finding{}, false
}

// upkeepFindings judges the upkeep readings, each with its fix.
func upkeepFindings(r HealthReport, now time.Time) []Finding {
	var out []Finding
	add := func(code, detail, fix string) {
		out = append(out, Finding{Severity: "warn", Code: code, Detail: detail, Fix: fix})
	}
	// lmice's own jobs on a Mac, hung or failed: critical, as a failed lmice
	// job on Linux is (a Mac's backup pull once hung for two days).
	critical := func(code, detail, fix string) {
		out = append(out, Finding{Severity: "critical", Code: code, Detail: detail, Fix: fix})
	}
	d := r.Device
	if r.FleetHead {
		// A head updates on its owner's yes only: a newer release is said
		// with the line that installs it, never "its update does not work".
		if len(r.ReleasesBehind) > 0 {
			out = append(out, headBehindFinding(r))
		}
	} else if len(r.ReleasesBehind) > 0 {
		var names, fixes, pending []string
		for _, b := range r.ReleasesBehind {
			names = append(names, fmt.Sprintf("%s %s (%s)", b.Name, b.Version, b.Newest))
			if slices.Contains(r.RollsPending, b.Name) {
				pending = append(pending, b.Name)
				continue
			}
			fixes = append(fixes, fmt.Sprintf("lmice tools install %s -d %s -y", b.Name, d))
		}
		detail := fmt.Sprintf("older releases than on %s: %s; a device that was off missed the rolls", r.ComparedWith, strings.Join(names, ", "))
		if len(pending) > 0 {
			detail += fmt.Sprintf("; the approved roll of %s is pending here and %s finishes it once %s is reachable", strings.Join(pending, ", "), r.ComparedWith, d)
			fixes = append(fixes, fmt.Sprintf("none needed for %s (Attention's run finishes it; at once: lmice tools roll --pending -d %s -y)", strings.Join(pending, ", "), d))
		}
		if catchingUp(r) {
			out = append(out, Finding{Severity: "info", Code: "tools-behind", Detail: fmt.Sprintf("%s; it started %s ago and its own update installs them within the hour", detail, uptimeText(*r.UptimeSeconds)), Fix: strings.Join(fixes, "; ")})
		} else {
			add("tools-behind", detail, strings.Join(fixes, "; "))
		}
	}
	if f, ok := selfUpdateBehind(r, now); ok && !r.FleetHead {
		out = append(out, f)
	}
	var failed, hung, hungLabels, failedLogs []string
	for _, j := range r.Jobs {
		name := strings.TrimPrefix(j.Label, "com.linuxmice.")
		log := ""
		if j.Log != "" {
			log = ", its log ~/" + j.Log
		}
		// lmice's own daily update on a Mac, hung or failed: critical, as on
		// Linux (selfUpdateUnit), never one of the other jobs' warnings.
		if j.Label == selfUpdateAgent {
			why, first := "", ""
			switch {
			case j.Running && time.Duration(j.RunningSeconds)*time.Second >= jobHungAfter:
				why = fmt.Sprintf("has waited for %s, most often on a permission dialog nobody answered", uptimeText(j.RunningSeconds))
				first = fmt.Sprintf("answer the dialog on %s's screen, or end the job there: launchctl kickstart -k gui/$(id -u)/%s; ", d, j.Label)
			case !j.Running && j.LastExit != "" && j.LastExit != "0":
				why = "ended with " + j.LastExit + " last time"
				if j.Log != "" {
					first = fmt.Sprintf("read why: lmice fleet exec %s -- tail -n 40 ~/%s; ", d, j.Log)
				}
			}
			if why != "" {
				out = append(out, Finding{Severity: "critical", Code: "self-update-failed",
					Detail: "lmice cannot update itself here: its daily update " + why + log + ", so this device misses every release and fix until it runs again",
					Fix:    first + fmt.Sprintf("lmice tools signing -d %s -y keeps macOS's permissions across updates; lmice tools schedule on -d %s -y writes the job again", d, d)})
			}
			continue
		}
		switch {
		case j.Running && time.Duration(j.RunningSeconds)*time.Second >= jobHungAfter:
			hung = append(hung, fmt.Sprintf("%s has run for %s%s", name, uptimeText(j.RunningSeconds), log))
			hungLabels = append(hungLabels, j.Label)
		case !j.Running && j.LastExit != "" && j.LastExit != "0":
			failed = append(failed, fmt.Sprintf("%s ended with %s last time%s", name, j.LastExit, log))
			if j.Log != "" {
				failedLogs = append(failedLogs, "~/"+j.Log)
			}
		}
	}
	if len(hung) > 0 {
		critical("job-hung", strings.Join(hung, "; ")+": lmice's jobs take minutes, so it waits on something, on a Mac most often a permission dialog nobody answered",
			fmt.Sprintf("answer the dialog on %s's screen; to end the job there: launchctl kickstart -k gui/$(id -u)/%s; lmice tools signing -d %s -y keeps macOS's permissions across updates", d, hungLabels[0], d))
	}
	if len(failed) > 0 {
		fix := fmt.Sprintf("lmice schedules -d %s lists the jobs", d)
		if len(failedLogs) > 0 {
			fix = fmt.Sprintf("read why: lmice fleet exec %s -- tail -n 40 %s; ", d, failedLogs[0]) + fix
		}
		critical("job-failed", strings.Join(failed, "; "), fix)
	}
	// Critical: an unsigned program is a new program to macOS after every
	// update, so a job waits on its permission dialog again (once
	// the daily update and the backup pull hung for hours, the identity
	// never trusted while this said nothing).
	switch r.MacSigning {
	case "", "trusted":
	case "unsigned":
		critical("programs-unsigned", "lmice's code-signing identity is trusted, but lmice here is not signed with it (its signing step failed: ~/.config/linuxmice/macos-signing/sign.err), so macOS treats each update as a new program, asks for its permissions again, and a job that needs one waits on the dialog",
			fmt.Sprintf("lmice tools signing -d %s -y signs what is installed; then lmice tools roll lmice", d))
	default:
		why := "lmice's code-signing identity there is not trusted yet"
		if r.MacSigning == "none" {
			why = "lmice has no code-signing identity there"
		}
		critical("programs-unsigned", why+", so its programs are unsigned: macOS treats each update as a new program, asks for its permissions again, and a job that needs one waits on the dialog",
			fmt.Sprintf("lmice tools signing -d %s -y (one password dialog on %s's screen, then it signs every release)", d, d))
	}
	if u := r.MacUpdates; u != nil && u.WaitingSince != "" && !u.Automatic {
		since, err := time.Parse("2006-01-02", u.WaitingSince)
		if err == nil && now.Sub(since) >= osUpdateGrace {
			var same, other []string
			label := ""
			for _, o := range u.Offered {
				m, _, _ := strings.Cut(o.Version, ".")
				cur, _, _ := strings.Cut(u.Version, ".")
				if m == cur && o.Label != "" && newerDotted(o.Version, u.Version) {
					same = append(same, o.Name)
					if label == "" {
						label = o.Label
					}
				} else {
					other = append(other, o.title())
				}
			}
			also := ""
			if len(other) > 0 {
				also = "; also offered: " + strings.Join(other, ", ")
			}
			add("os-updates", fmt.Sprintf("%s waits while %s runs: updates of macOS %s have been offered since %s (%d days) and are installed by hand only here%s", strings.Join(same, ", "), u.Version, strings.SplitN(u.Version, ".", 2)[0], u.WaitingSince, int(now.Sub(since).Hours()/24), also),
				fmt.Sprintf("in a quiet moment on %s (it restarts): System Settings, General, Software Update; or in Terminal there: sudo softwareupdate --install '%s' --restart", d, label))
		}
	}
	if r.Firewall == "off" && (r.Battery != nil || r.Portable) {
		add("firewall-off", "macOS's firewall is off on a laptop that joins other networks", fmt.Sprintf("System Settings, Network, Firewall on %s; or in Terminal there: sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on", d))
	}
	if shared := r.SharedInstructions; shared != "" {
		var off []string
		for _, f := range r.AgentFiles {
			switch {
			case f.Kind == "link" && f.Target == shared:
				continue
			case f.Kind == "link":
				off = append(off, fmt.Sprintf("%s (%s links to %s)", agentNames[f.Path], f.Path, f.Target))
			default:
				day := ""
				if f.Modified > 0 {
					day = " of " + time.Unix(int64(f.Modified), 0).UTC().Format("2006-01-02")
				}
				off = append(off, fmt.Sprintf("%s (%s is a copy%s)", agentNames[f.Path], f.Path, day))
			}
		}
		if len(off) > 0 {
			add("instructions-unlinked", fmt.Sprintf("%s: not a link to %s, which %s's agents read, so a session there starts with other or older rules", strings.Join(off, ", "), shared, r.ComparedWith),
				fmt.Sprintf("lmice skills install --all --replace -d %s where agent management runs there; on a device without it (a Mac, so far), link each file to %s, the copy kept as .bak-DATE", d, shared))
		}
	}
	return out
}

// biggestApps names the apps holding the most memory, for a memory warning.
func biggestApps(apps []AppMemory) string {
	if len(apps) == 0 {
		return ""
	}
	var names []string
	for i, a := range apps {
		if i == 3 {
			break
		}
		names = append(names, fmt.Sprintf("%s %s in %d", a.App, humanKiB(a.RSSKiB), a.Processes))
	}
	return "; biggest: " + strings.Join(names, ", ")
}

// upkeepText is health's text for the upkeep readings: what is not already
// in a finding's line, and each fix.
func upkeepText(r HealthReport) []string {
	var lines []string
	if u := r.MacUpdates; u != nil && len(u.Offered) > 0 {
		var names []string
		for _, o := range u.Offered {
			names = append(names, o.title())
		}
		auto := "installed by hand"
		if u.Automatic {
			auto = "installed by macOS itself"
		}
		lines = append(lines, fmt.Sprintf("  updates  %s offered, %s", strings.Join(names, ", "), auto))
	}
	if len(r.AppMemory) > 0 {
		lines = append(lines, "  apps     "+strings.TrimPrefix(biggestApps(r.AppMemory), "; biggest: ")+" (memory, processes)")
	}
	for _, f := range r.Findings {
		if f.Fix != "" {
			lines = append(lines, fmt.Sprintf("  fix      %s: %s", f.Code, f.Fix))
		}
	}
	return lines
}
