package main

// `lmice intrusion`: the signs a break-in leaves, read on every device and
// server, Linux, macOS and Windows, read-only. Health, events and Attention
// say how a machine is doing; this asks the one question they do not: did
// someone get in?
//
// What it reads (intrusion-probe.sh on Linux and macOS, as the account
// LinuxMice logs in with, no root; in the same call lmice ssh's read of the
// SSH servers, whose findings are raised here too): logins that worked, with
// the key sshd names for each and where they came from; the keys that may
// log in; who may administer the machine; a second root account; a
// preloaded library; programs running from a temporary folder; coin miners;
// system programs that differ from their package; start-up files holding a
// reverse shell or a download piped into a shell; set-user-id programs no
// package installed. Windows (intrusionwindows.go) answers in the same lines
// and adds Windows Defender's findings. Only fingerprints, names, paths,
// addresses and counts leave a machine, never a key or a file's content.
//
// A key is known when a device of the fleet holds it (its own key, seen in
// this run) or a person confirmed whose it is in keys.toml in the fleet
// folder (`lmice intrusion known`): fingerprints and holders only, one list
// for the fleet, since a key is a person's or a device's wherever it is let
// in. Everything else that may log in is a finding until someone says whose
// it is. Administrators work the same way, per machine
// (intrusionadmins.go). Nothing is stored by a read but the keys and
// administrators each machine had when it was first read.

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/probe"
	"linuxmice/lmicego/internal/toml"
	"linuxmice/lmicego/lmiceroot"
)

//go:embed intrusion-probe.sh
var intrusionProbeText string

// intrusionProbe is intrusion-probe.sh after the pacman readers
// (lmiceroot/pacman.sh), which an Arch family system's checks use.
var intrusionProbe = lmiceroot.PacmanLib + intrusionProbeText

const intrusionSchema = "linuxmice.intrusion.v1"

// intrusionRule is one sign of a break-in, as the report and the GUI list
// them.
type intrusionRule struct {
	Name     string `json:"name"`
	About    string `json:"about"`
	Severity string `json:"severity"`
}

var intrusionRules = []intrusionRule{
	{"login-outside", "a login from an address outside the tailnet and the private networks, with a key not confirmed to log in from anywhere", "critical"},
	{"login-unknown-key", "a login from the tailnet or the home network with a key no device holds and nobody confirmed", "warn"},
	{"login-password", "a login by password (the fleet logs in with keys)", "warn"},
	{"key-new", "a key that may log in appeared since the keys were first read on that machine, and no device holds it and nobody confirmed it (keys there at the first read are listed, not raised)", "critical"},
	{"second-root", "an account besides root with user id 0", "critical"},
	{"preload", "/etc/ld.so.preload loads a library into every program (how a rootkit hides)", "critical"},
	{"changed-program", "a system program (ssh, sudo, ps, ls ...) differs from its package", "critical"},
	{"miner", "a process named as a known coin miner", "critical"},
	{"mining-pool", "an open connection to a coin-mining pool's port", "warn"},
	{"tmp-program", "a program running from /tmp, /var/tmp or /dev/shm", "warn"},
	{"startup-shell", "a start-up place (cron, a unit, a shell start file, the message of the day, autostart; a launch agent or daemon on macOS; a scheduled task, service or Run key on Windows) holding a reverse shell, a download run as a shell, decoded text run as a shell, a preload, or a program in a temporary folder (on macOS and Windows also Downloads and the shared folder)", "warn"},
	{"suid-unpackaged", "a set-user-id or set-group-id program no package installed", "warn"},
	{"admin-new", "an account that may administer the machine (sudo, admin, wheel or docker on Linux, admin on macOS, Administrators on Windows) appeared since its administrators were first read, and nobody recorded whose it is (those there at the first read are listed, not raised; a disabled account is listed, never raised)", "critical"},
	{"admin-builtin", "Windows' built-in Administrator (its SID ends in -500) is turned on, and nobody recorded why (lmice intrusion known --admin); off, as on a stock Windows, it is listed as disabled", "warn"},
	{"defender-threat", "Windows Defender detected a threat it did not remove, quarantine or block, or one that ran", "critical"},
	{"login-surface", "a fleet head's login surface (sudoers, root's key files, sshd's effective settings, the firewall's SSH rules) differs from the record lmice's own root steps or the owner last wrote as root: a change nobody made through lmice, which could lock the owner out", "critical"},
	{"login-surface-unread", "a fleet head's login surface has a record, but the probe service's snapshot of it is missing or over an hour old, so a change there would go unseen", "warn"},
	{"defender-caught", "Windows Defender detected a threat in the window and removed, quarantined or blocked it: how did it get there?", "warn"},
	{"startup-clickfix", "a scheduled task, Run key, Startup folder file, service or WMI subscription on Windows runs code in a shape Defender's ClickFix detection looks for (clickfix.go: encoded or Base64-decoded code, code run from a string, a hidden inline PowerShell, a download run, mshta or rundll32 with a web address, nested interpreters)", "warn"},
	{"env-loader", "an account's own environment in the registry (HKEY_USERS\\SID\\Environment or Volatile Environment) names Windows' folder again (SystemRoot, windir) or sets .NET's profiler (COR_*, CORECLR_*): every program the account starts gets it, a PowerShell run as administrator from it too, which then loads what it names before its first line", "critical"},
	{"env-dotnet", "an account's own environment in the registry sets another of .NET's settings (COMPlus_*, DOTNET_*), which .NET reads before a program's first line, a PowerShell run as administrator from that account among them", "warn"},
	{"startup-clickfix-new", "such a start-up place made in the last 7 days that neither lmice's change log nor a recorded tweak explains", "critical"},
}

// KnownKey is one key a person confirmed: whose it is, and whether it may
// log in from anywhere (GitHub Actions deploying, a phone on mobile data).
type KnownKey struct {
	Fingerprint string `json:"fingerprint"`
	Holder      string `json:"holder"`
	From        string `json:"from,omitempty"`
	Confirmed   string `json:"confirmed,omitempty"`
}

// SeenKey is one key that may log in on a machine, or that logged in.
type SeenKey struct {
	Fingerprint string   `json:"fingerprint"`
	Comment     string   `json:"comment,omitempty"`
	Type        string   `json:"type,omitempty"`
	Files       []string `json:"files,omitempty"`
	// Changed: when the newest file holding it was last written.
	Changed string `json:"changed,omitempty"`
	Logins  int    `json:"logins"`
	// Holder: who holds it, from keys.toml or "DEVICE's own key"; empty
	// when nobody knows.
	Holder   string `json:"holder,omitempty"`
	Anywhere bool   `json:"anywhere,omitempty"`
	// FirstSeen: when lmice intrusion first read it on this machine; New:
	// it appeared after that first read.
	FirstSeen string `json:"first_seen,omitempty"`
	New       bool   `json:"new,omitempty"`
}

// Login is the logins that worked for one user, from one address, with one
// method and key, in the window.
type Login struct {
	User    string `json:"user"`
	Source  string `json:"source"`
	Method  string `json:"method"`
	Key     string `json:"key,omitempty"`
	Count   int    `json:"count"`
	First   string `json:"first"`
	Last    string `json:"last"`
	Outside bool   `json:"outside"`
	// Network and Machine: for an address in one of the fleet's own
	// networks ([fleet] networks: the tailnet, a WireGuard network of the
	// fleet's), that network and the machine that holds the address now
	// (Tailscale's name; the hub's member), when it could be asked.
	Network string `json:"network,omitempty"`
	Machine string `json:"machine,omitempty"`
}

// IntrusionFinding is one sign, with what to do; every one is an Attention
// item.
type IntrusionFinding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix"`
	// Key is the fingerprint a login finding is about; the item for keys
	// nobody confirmed keeps one id per machine as keys are confirmed.
	Key string `json:"key,omitempty"`
}

// IntrusionDevice is one machine's answer.
type IntrusionDevice struct {
	// Device: the machine, or DEVICE/windows for the Windows a WSL device
	// runs on.
	Device string `json:"device"`
	// System: linux, macos or windows (once it answered).
	System string `json:"system,omitempty"`
	// Status: ok, unsupported, unreachable, refused, error.
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
	User   string `json:"user,omitempty"`
	// Journal: whether the log of logins was read: ok, no-access, none,
	// slow (a Mac's log show did not answer in time).
	Journal string    `json:"journal,omitempty"`
	Keys    []SeenKey `json:"keys"`
	Logins  []Login   `json:"logins"`
	// Admins: who may administer the machine: become root (sudo, admin,
	// wheel), as good as root (docker), a Mac's admin group, Windows'
	// Administrators.
	Admins []AdminAccount `json:"admins"`
	// Defender and Threats: Windows Defender's state and what it detected.
	Defender *DefenderState `json:"defender,omitempty"`
	Threats  []Threat       `json:"threats,omitempty"`

	// ClickFix: Windows start-up places in a ClickFix shape (clickfix.go).
	ClickFix []ClickFixStart `json:"clickfix,omitempty"`
	// Unread: what this account could not read, so nobody thinks it was.
	Unread   []string           `json:"unread,omitempty"`
	Findings []IntrusionFinding `json:"findings"`
	own      map[string]string
	facts    intrusionFacts
	// ssh: the SSH servers read in the same call (lmice ssh's part).
	ssh sshFacts
}

// IntrusionReport is the answer of `lmice intrusion`.
type IntrusionReport struct {
	SchemaVersion string            `json:"schema_version"`
	Days          int               `json:"days"`
	KnownFile     string            `json:"known_file"`
	Known         int               `json:"known"`
	Rules         []intrusionRule   `json:"rules"`
	Devices       []IntrusionDevice `json:"devices"`
}

// intrusionFacts is what the probe printed, before judging.
type intrusionFacts struct {
	uid0, preload, procs, miners, pools, pkgFiles, starts, suid []string
	pkg                                                         string
	// Windows: KEY|NAME|VALUE of an account's own environment that names
	// Windows' folder again or sets .NET's loader (intrusion-windows.ps1).
	envload []string
	// Windows: the Security log's Remote Desktop logons and Defender's
	// detections read (ok, no-access); the Administrators group not read.
	logons, threats string
	adminsUnread    bool
	// The login surface of a fleet's head (judgeSurface): the record and
	// the snapshot's lines (part: sha256) and their times; nowAt 0 when the
	// snapshot could not be read.
	surfaceRec, surfaceNow     map[string]string
	surfaceRecAt, surfaceNowAt int64
}

// cmdIntrusion is `lmice intrusion` in the command table (main.go): its help and how it runs.
var cmdIntrusion = Command{
	Name:       "intrusion",
	About:      "Signs of a break-in on every device and server, Linux, macOS and Windows (a Windows PC over its own SSH, a WSL device's Windows as DEVICE/windows), read-only: logins from the internet, by password or with a key nobody confirmed (Remote Desktop too where Windows lets the Security log be read), a key added since the first read that no device holds, an administrator added since the first read that nobody recorded, Windows Defender's detections, a second root account, a preloaded library, system programs that differ from their package, coin miners, programs running from /tmp, start-up places (cron, units, launch agents, scheduled tasks, services, Run keys) with a reverse shell, a download run as a shell or a program in a temporary folder or Downloads, set-user-id programs no package installed; exit 4 when there is a sign; `known` records whose a key is (keys.toml in the fleet folder) or, with --admin, whose an administrator is on one machine (intrusion/admins.toml), or, with --threat, why one Defender detection it stopped happened, so that detection is no longer raised (intrusion/threats.toml; the same threat detected again, or one Defender did not stop, is)",
	Example:    "lmice intrusion --fleet; lmice intrusion -d D --days 31; lmice intrusion known SHA256:... --holder 'my phone' -y; lmice intrusion known --admin helper -d pc1 --holder 'my backup account' -y; lmice intrusion known --threat 'Trojan:Win32/Example' -d pc1 --detected '2026-11-21 00:31' --why 'our own script, stopped by Defender' -y",
	Changes:    true,
	Data:       dataMachine,
	words:      true,
	options:    "Options: -d/--device D (repeatable), --fleet (every device and server), --days N (logins over the last N days, 1 to 31; 7), -o json; known: --holder TEXT (whose the key or account is), --anywhere (the key may log in from outside the tailnet and the home network), --admin ACCOUNT -d D (an administrator of that machine; --windows for the Windows a WSL device runs on), --threat NAME -d D --detected 'YYYY-MM-DD HH:MM' --why TEXT (one Defender detection, as lmice intrusion lists it), -y, -n\n",
	run:        runIntrusion,
	Systems:    []string{"windows", "mac"},
	Controller: true,
}

func runIntrusion(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 0 && opts.Rest[0] == "known" {
		return confirmKey(opts, opts.Rest[1:], out)
	}
	days, err := intrusionDays(opts.Rest)
	if err != nil {
		return err
	}
	this, targets, err := reportTargets(opts, true)
	if err != nil {
		return err
	}
	file, known, err := loadKnownKeys()
	if err != nil {
		return err
	}
	_, knownAdmins, err := loadKnownAdmins()
	if err != nil {
		return err
	}
	knownThreats, err := loadKnownThreats()
	if err != nil {
		return err
	}
	var devices []IntrusionDevice
	for _, read := range eachMachine(targets, func(m Machine) []IntrusionDevice { return readIntrusion(m, this, days) }) {
		devices = append(devices, read...)
	}
	markKnownThreats(devices, knownThreats)
	nameFleetLogins(devices)
	report := IntrusionReport{SchemaVersion: intrusionSchema, Days: days, KnownFile: file, Known: len(known), Rules: slices.Concat(intrusionRules, sshRules, lostRules)}
	unlock, err := lockFile(keysSeenPath())
	if err != nil {
		return err
	}
	seen := loadKeysSeen()
	report.Devices = judgeFleet(devices, ownKeysElsewhere(opts, this, targets), known, seen)
	for i := range report.Devices {
		if d := &report.Devices[i]; d.Status == "ok" {
			judgeAdmins(d, knownAdmins, seen[d.Device+adminsSeen])
		}
	}
	// The SSH servers' findings (lmice ssh's), so Attention raises them
	// through intrusion's items.
	tweaks := tweaksReader()
	for i := range report.Devices {
		d := &report.Devices[i]
		if d.Status == "ok" {
			d.Findings = append(d.Findings, judgeSSH(d.Device, withTweaks(d.ssh.servers, tweaks(d.Device)), passwordSources(d.Logins), d.Journal, days)...)
			judgeClickFixStarts(d, tweaks(d.Device))
		}
	}
	// The tailnet nodes of devices recorded as lost (lmice lost): this
	// device's findings, read from its own Tailscale.
	for i := range report.Devices {
		if d := &report.Devices[i]; d.Device == this && d.Status == "ok" {
			d.Findings = append(d.Findings, lostFindings()...)
		}
	}
	err = saveKeysSeen(rememberKeys(seen, report.Devices, time.Now().Format("2006-01-02")))
	unlock()
	if err != nil {
		return err
	}
	if opts.JSON {
		err = cli.WriteJSON(out, report)
	} else {
		_, err = io.WriteString(out, textIntrusion(report))
	}
	if err != nil {
		return err
	}
	// A sign found: exit 4 after the whole answer, as every look does.
	for _, d := range report.Devices {
		if len(d.Findings) > 0 {
			return cli.ErrFound
		}
	}
	return nil
}

func intrusionDays(rest []string) (int, error) {
	days := intrusionDefaultDays
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		switch {
		case arg == "--days" && i+1 < len(rest):
			i++
			arg = "--days=" + rest[i]
			fallthrough
		case strings.HasPrefix(arg, "--days="):
			n, err := strconv.Atoi(strings.TrimPrefix(arg, "--days="))
			if err != nil || n < 1 || n > 31 {
				return 0, cli.UsageError("--days is a whole number from 1 to 31")
			}
			days = n
		default:
			return 0, cli.UsageError(fmt.Sprintf("lmice intrusion: unexpected %q (usage: lmice intrusion [-d D]... [--fleet] [--days N] [-o json]; lmice intrusion known SHA256:... --holder TEXT [--anywhere] -y; lmice intrusion known --admin ACCOUNT -d D --holder TEXT -y)", arg))
		}
	}
	return days, nil
}

// readIntrusion reads one machine: a Windows PC is its Windows; any other
// its Linux or macOS with its SSH servers (lmice ssh's read, in the same
// call) and, on a WSL device, after them the Windows it runs on
// (DEVICE/windows).
func readIntrusion(m Machine, this string, days int) []IntrusionDevice {
	switch {
	case m.Refused != "":
		d := emptyIntrusion(m.ID)
		d.Status, d.Detail = "refused", m.Refused
		return []IntrusionDevice{d}
	case m.Windows:
		return []IntrusionDevice{readWindowsIntrusion(m, this, days)}
	}
	script := sshScript(fmt.Sprintf("DAYS=%d\n", days)+intrusionProbe, true) + wslPowerShell(intrusionWindowsMark, intrusionWindowsScript(days), wslIntrusionSeconds)
	raw, err := runProbe(m, this, script, 90*time.Second)
	if err != nil && raw == "" {
		d := emptyIntrusion(m.ID)
		d.Status, d.Detail = "unreachable", err.Error()
		return []IntrusionDevice{d}
	}
	return intrusionAnswer(m.ID, raw)
}

// intrusionAnswer reads a Linux or macOS machine's answer: its own part,
// and after the mark the Windows a WSL device runs on.
func intrusionAnswer(device, raw string) []IntrusionDevice {
	linux, windows, wsl := strings.Cut(raw, intrusionWindowsMark+"\n")
	d := parseIntrusion(device, linux)
	d.ssh = parseSSHFacts(device, linux)
	if !wsl {
		return []IntrusionDevice{d}
	}
	return []IntrusionDevice{d, wslWindowsIntrusion(device+"/windows", windows)}
}

// emptyIntrusion is a machine's answer before anything was read.
func emptyIntrusion(device string) IntrusionDevice {
	return IntrusionDevice{Device: device, Keys: []SeenKey{}, Logins: []Login{}, Admins: []AdminAccount{}, Findings: []IntrusionFinding{}}
}

// parseIntrusion turns the probe's lines into a machine's facts; judging
// waits until every machine answered (their own keys are known keys).
func parseIntrusion(device, raw string) IntrusionDevice {
	d := emptyIntrusion(device)
	d.Status, d.System, d.own = "ok", "linux", map[string]string{}
	keys := map[string]*SeenKey{}
	key := func(fp string) *SeenKey {
		if keys[fp] == nil {
			keys[fp] = &SeenKey{Fingerprint: fp}
		}
		return keys[fp]
	}
	done := false
	stopped := ""
	for _, kv := range probe.TrimmedLines(raw) {
		name, value := kv.Key, kv.Value
		f := kv.Fields
		switch name {
		case "unsupported":
			d.Status, d.Detail, d.System = "unsupported", value, ""
			return d
		case "os":
			d.System = value
		case "user":
			d.User = value
		case "journal":
			d.Journal = value
		case "login":
			if len(f) != 7 {
				continue
			}
			n, err := strconv.Atoi(f[4])
			first, _ := strconv.ParseInt(f[5], 10, 64)
			last, _ := strconv.ParseInt(f[6], 10, 64)
			if err != nil || n < 1 {
				continue
			}
			l := Login{Method: f[0], User: f[1], Source: f[2], Key: f[3], Count: n, First: stamp(first), Last: stamp(last), Outside: outsideAddress(f[2])}
			d.Logins = append(d.Logins, l)
			if l.Key != "" {
				key(l.Key).Logins += n
			}
		case "key":
			if len(f) != 5 || !strings.HasPrefix(f[1], "SHA256:") {
				continue
			}
			k := key(f[1])
			if k.Comment == "" {
				k.Comment = f[2]
			}
			k.Type = f[3]
			if m, err := strconv.ParseInt(f[4], 10, 64); err == nil {
				k.Changed = max(k.Changed, stamp(m))
			}
			if !slices.Contains(k.Files, f[0]) {
				k.Files = append(k.Files, f[0])
			}
		case "keys-unread-tool":
			d.Unread = append(d.Unread, "the keys that may log in: "+value)
		case "keys-unread":
			d.Unread = append(d.Unread, fmt.Sprintf("the keys in %s (%s cannot look in; logins as its account still show below, with their key)", value, cmp.Or(d.User, "this account")))
		case "own":
			if len(f) == 2 {
				d.own[f[0]] = f[1]
			}
		case "uid0":
			d.facts.uid0 = append(d.facts.uid0, value)
		case "admin":
			// Windows' reader adds its marks: admin=GROUP|NAME|MARKS.
			if (len(f) == 2 || len(f) == 3) && f[1] != "" {
				d.addAdmin(f[0], f[1])
				if len(f) == 3 {
					d.markAdmin(f[1], f[2])
				}
			}
		case "admins-unread":
			d.facts.adminsUnread = true
			d.Unread = append(d.Unread, "who is in the Administrators group: "+value)
		case "logons":
			d.facts.logons = value
		case "defender":
			if len(f) == 4 {
				days, _ := strconv.Atoi(f[3])
				d.Defender = &DefenderState{Mode: f[0], RealTime: f[1] == "True", Antivirus: f[2] == "True", SignatureDays: days}
			}
		case "defender-unread":
			d.Unread = append(d.Unread, fmt.Sprintf("Windows Defender's state (%s); another antivirus may be the one that runs", value))
		case "threats":
			d.facts.threats = value
		case "threat":
			if t, ok := parseThreat(f); ok {
				d.Threats = append(d.Threats, t)
			}
		case "preload":
			d.facts.preload = append(d.facts.preload, value)
		case "proc":
			d.facts.procs = append(d.facts.procs, value)
		case "miner":
			d.facts.miners = append(d.facts.miners, value)
		case "pool":
			d.facts.pools = append(d.facts.pools, value)
		case "pkg":
			d.facts.pkg = value
		case "pkgfile":
			d.facts.pkgFiles = append(d.facts.pkgFiles, value)
		case "start":
			d.facts.starts = append(d.facts.starts, value)
		case "suid":
			d.facts.suid = append(d.facts.suid, value)
		case "envload":
			d.facts.envload = append(d.facts.envload, value)
		case "surface_rec", "surface_now":
			part, sum, ok := strings.Cut(value, "|")
			if !ok {
				continue
			}
			m := &d.facts.surfaceRec
			if name == "surface_now" {
				m = &d.facts.surfaceNow
			}
			if *m == nil {
				*m = map[string]string{}
			}
			(*m)[part] = sum
		case "surface_rec_at":
			d.facts.surfaceRecAt, _ = strconv.ParseInt(value, 10, 64)
			if d.facts.surfaceRec == nil {
				d.facts.surfaceRec = map[string]string{}
			}
		case "surface_now_at":
			d.facts.surfaceNowAt, _ = strconv.ParseInt(value, 10, 64)
		case "done":
			done = value == "ok"
		case "error":
			// The Windows reader stops at Windows' folders it will not take
			// (error=folder|FOLDER|WHY), before it reads anything.
			if f := strings.SplitN(value, "|", 3); len(f) == 3 && f[0] == "folder" {
				stopped = cleanText(f[2])
			}
		}
	}
	if !done {
		d.Status, d.Detail = "error", "the probe did not answer to the end, so what it did not reach is not known"
		if stopped != "" {
			d.Detail = "the probe stopped before reading anything: " + stopped
		}
	}
	user := cmp.Or(d.User, "USER")
	switch {
	case d.System == "windows":
		d.Unread = append(d.Unread, windowsUnread(d.Journal, d.facts, user)...)
	case d.System == "macos" && d.Journal == "no-access":
		d.Unread = append(d.Unread, "the unified log (log show refused this account), so no login is seen")
	case d.System == "macos" && d.Journal == "none":
		d.Unread = append(d.Unread, "the unified log (no log command here), so no login is seen")
	case d.System == "macos" && d.Journal == "slow":
		d.Unread = append(d.Unread, fmt.Sprintf("the unified log: log show did not answer within 50 s, so no login is seen this time (a shorter window asks it for less: lmice intrusion -d %s --days 1)", device))
	case d.Journal == "no-access":
		d.Unread = append(d.Unread, fmt.Sprintf("the journal, so no login is seen: lmice fleet exec %s -- sudo usermod -aG systemd-journal %s (from its next login)", device, user))
	case d.Journal == "none":
		d.Unread = append(d.Unread, "the journal (journald does not run here), so no login is seen")
	}
	if d.facts.pkg == "none" {
		d.Unread = append(d.Unread, "the system programs against their packages (neither dpkg nor pacman here)")
	}
	for _, k := range keys {
		d.Keys = append(d.Keys, *k)
	}
	sort.Slice(d.Keys, func(i, j int) bool { return d.Keys[i].Fingerprint < d.Keys[j].Fingerprint })
	sort.Slice(d.Logins, func(i, j int) bool {
		a, b := d.Logins[i], d.Logins[j]
		if a.User != b.User {
			return a.User < b.User
		}
		return a.Count > b.Count
	})
	return d
}

// outsideAddress: an address outside loopback, the private and link-local
// networks and Tailscale's (100.64.0.0/10; its IPv6 range is private). The
// unspecified address is the machine's own sign-in: Windows logs 0.0.0.0
// (or -) as the source of a Remote Desktop logon that came from no network,
// such as Windows Sandbox's own.
func outsideAddress(s string) bool {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	a = a.Unmap()
	return !(a.IsUnspecified() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || netip.MustParsePrefix("100.64.0.0/10").Contains(a))
}

// nameFleetLogins marks each login from an address of the fleet's own
// networks with its network and the machine that holds the address now
// (networkMachine: Tailscale on the tailnet, this machine's hub on a
// WireGuard network of the fleet's), each address asked once; such a login
// is never from the internet.
func nameFleetLogins(devices []IntrusionDevice) {
	nets, err := fleetNetworksHere()
	if err != nil {
		return
	}
	names := map[string]string{}
	for i := range devices {
		for j := range devices[i].Logins {
			l := &devices[i].Logins[j]
			p, ok := fleetNetworkOf(nets, net.ParseIP(l.Source))
			if !ok {
				continue
			}
			name, asked := names[l.Source]
			if !asked {
				name, _ = networkMachine(nets, l.Source)
				names[l.Source] = name
			}
			l.Outside, l.Network, l.Machine = false, p.String(), name
		}
	}
}

// loginSource names where a login came from: its address, and for one of
// the fleet's own networks the machine and the network ("10.78.0.2
// (laptop, the fleet's WireGuard network)").
func loginSource(l Login) string {
	if l.Network == "" {
		return l.Source
	}
	network := "the fleet's WireGuard network"
	if l.Network == tailnetPrefix.String() {
		network = "the tailnet"
	}
	if l.Machine != "" {
		network = l.Machine + ", " + network
	}
	return l.Source + " (" + network + ")"
}

// ownKeysElsewhere asks the machines this run does not read for their own
// keys, so a key is as known with -d D as with --fleet.
func ownKeysElsewhere(opts cli.Options, this string, read []Machine) []IntrusionDevice {
	if opts.Fleet {
		return nil
	}
	_, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return nil
	}
	var others []Machine
	for _, m := range machines {
		if !m.Windows && m.Refused == "" && !slices.ContainsFunc(read, func(r Machine) bool { return r.ID == m.ID }) {
			others = append(others, m)
		}
	}
	return eachMachine(others, func(m Machine) IntrusionDevice {
		raw, _ := runProbe(m, this, "OWN_ONLY=1\n"+intrusionProbe, 30*time.Second)
		return parseIntrusion(m.ID, raw)
	})
}

// judgeFleet judges every machine against the known keys: those confirmed
// in keys.toml and every device's own keys seen in this run (also, with
// -d, of the devices not reported on), and against the keys each machine
// had when it was first read (seen).
func judgeFleet(devices, elsewhere []IntrusionDevice, known map[string]KnownKey, seen map[string]map[string]string) []IntrusionDevice {
	own := ownKeys(devices, elsewhere)
	for i := range devices {
		if devices[i].Status == "ok" {
			judgeIntrusion(&devices[i], known, own, seen[devices[i].Device])
		}
	}
	return devices
}

// add records a finding of one of intrusion's rules, with the rule's
// severity.
func (d *IntrusionDevice) add(rule, title, detail, fix, key string) {
	severity := ""
	for _, r := range intrusionRules {
		if r.Name == rule {
			severity = r.Severity
		}
	}
	d.Findings = append(d.Findings, IntrusionFinding{Rule: rule, Severity: severity, Title: d.Device + ": " + title, Detail: detail, Fix: fix, Key: key})
}

func judgeIntrusion(d *IntrusionDevice, known map[string]KnownKey, own map[string]string, seen map[string]string) {
	add := d.add
	holders := map[string]*SeenKey{}
	keyHolders(d.Keys, known, own)
	for i := range d.Keys {
		k := &d.Keys[i]
		if len(k.Files) > 0 && seen != nil {
			k.FirstSeen = seen[k.Fingerprint]
			k.New = k.FirstSeen == ""
		}
		holders[k.Fingerprint] = k
	}
	keyName := func(fp string) string {
		if k := holders[fp]; k != nil && k.Comment != "" {
			return fmt.Sprintf("%q (%s)", k.Comment, fp)
		}
		if fp == "" {
			return "no key"
		}
		return fp
	}
	confirm := func(fp string, anywhere bool) string {
		flag := ""
		if anywhere {
			flag = " --anywhere"
		}
		return fmt.Sprintf("whose is it? if it is yours: lmice intrusion known %s --holder 'WHOSE'%s -y", fp, flag)
	}

	// Logins, per user and key: from outside, with an unknown key, or by
	// password.
	type group struct {
		user, key, method   string
		count               int
		first, last         string
		sources, outsideSrc []string
		// outFirst, outLast: the logins from outside alone, so a login
		// over the fleet's own network since does not date them.
		outFirst, outLast string
	}
	var groups []*group
	byKey := map[string]*group{}
	for _, l := range d.Logins {
		id := l.User + "|" + l.Key + "|" + l.Method
		g := byKey[id]
		if g == nil {
			g = &group{user: l.User, key: l.Key, method: l.Method, first: l.First, last: l.Last}
			byKey[id] = g
			groups = append(groups, g)
		}
		g.count += l.Count
		g.first, g.last = minStamp(g.first, l.First), max(g.last, l.Last)
		src := fmt.Sprintf("%s %d", loginSource(l), l.Count)
		g.sources = append(g.sources, src)
		if l.Outside {
			g.outsideSrc = append(g.outsideSrc, src)
			g.outFirst, g.outLast = minStamp(g.outFirst, l.First), max(g.outLast, l.Last)
		}
	}
	for _, g := range groups {
		k := holders[g.key]
		holder, anywhere := "", false
		if k != nil {
			holder, anywhere = k.Holder, k.Anywhere
		}
		password := passwordMethod(g.method)
		with := "with the key " + keyName(g.key)
		if holder != "" {
			with += ", " + holder
		} else if g.key != "" {
			with += ", which no device holds and nobody confirmed"
		}
		remoteDesktop := g.method == "rdp"
		switch {
		case password:
			with = "by password"
		case remoteDesktop:
			with = "over Remote Desktop"
		}
		when := fmt.Sprintf(" First %s, last %s.", g.first, g.last)
		switch {
		case len(g.outsideSrc) > 0 && !anywhere:
			fix := fmt.Sprintf("if this was not you: take the key out of authorized_keys on %s and make a new one; ", d.Device)
			if password {
				fix = fmt.Sprintf("if this was not you: change %s's password and turn password logins off; ", g.user)
			} else if remoteDesktop {
				fix = fmt.Sprintf("if this was not you: change %s's password and turn Remote Desktop off (or let only the tailnet reach it); ", g.user)
			} else if holder != "" {
				fix += fmt.Sprintf("if it was meant (a deploy from GitHub Actions, a phone on mobile data): lmice intrusion known %s --holder '%s' --anywhere -y", g.key, holder)
			} else {
				fix += confirm(g.key, true)
			}
			add("login-outside", fmt.Sprintf("%s logged in from the internet %d time(s) %s", g.user, sum(g.outsideSrc), with),
				fmt.Sprintf("From %s: addresses outside the tailnet and the home network. First %s, last %s.", strings.Join(g.outsideSrc, ", "), g.outFirst, g.outLast), strings.TrimSuffix(fix, "; "), g.key)
		case password:
			add("login-password", fmt.Sprintf("%s logged in by password %d time(s)", g.user, g.count),
				fmt.Sprintf("From %s; the fleet logs in with keys.", strings.Join(g.sources, ", "))+when,
				fmt.Sprintf("if this was not you: change %s's password; then allow keys only (PasswordAuthentication no)", g.user), "")
		case holder == "" && g.key != "":
			add("login-unknown-key", fmt.Sprintf("%s logged in %d time(s) %s", g.user, g.count, with),
				fmt.Sprintf("From %s.", strings.Join(g.sources, ", "))+when, confirm(g.key, false)+"; if it is not: take it out of authorized_keys and look at what that account did (lmice changes, the journal)", g.key)
		}
	}
	// A key that appeared since the first read, that no device holds and
	// nobody confirmed (one that logged in is above): how a break-in keeps
	// its way back in. The keys a machine had at its first read are listed
	// for a look, not raised: nobody remembers every old key, and nagging
	// about them would bury the one that is new.
	var appeared []SeenKey
	for _, k := range d.Keys {
		if k.Holder == "" && k.Logins == 0 && k.New {
			appeared = append(appeared, k)
		}
	}
	if len(appeared) > 0 {
		var names, files []string
		for _, k := range appeared {
			names = append(names, keyName(k.Fingerprint))
			for _, f := range k.Files {
				if !slices.Contains(files, f) {
					files = append(files, f)
				}
			}
		}
		title := fmt.Sprintf("%d new keys may log in, and nobody said whose", len(appeared))
		fix := "for each that is yours: lmice intrusion known FINGERPRINT --holder 'WHOSE' -y (or the GUI's form); one that is not: move its line out of the file and look at how it got there (lmice changes, the journal)"
		if len(appeared) == 1 {
			title = "a new key may log in, and nobody said whose: " + names[0]
			fix = confirm(appeared[0].Fingerprint, false) + "; if it is not: move its line out of the file and look at how it got there (lmice changes, the journal)"
		}
		add("key-new", title,
			fmt.Sprintf("%s, in %s, added since the keys there were first read; no device of the fleet holds it.", strings.Join(names, ", "), strings.Join(files, ", ")),
			fix, "")
	}
	f := d.facts
	if len(f.uid0) > 0 {
		add("second-root", fmt.Sprintf("%s has user id 0, as root", strings.Join(f.uid0, ", ")),
			"An account with user id 0 is root under another name: a classic back door.",
			fmt.Sprintf("lmice fleet exec %s -- getent passwd %s; if nobody made it on purpose, the machine is not to be trusted: rebuild it", d.Device, f.uid0[0]), "")
	}
	for _, p := range f.preload {
		path, entries, _ := strings.Cut(p, "|")
		add("preload", fmt.Sprintf("%s loads %s into every program", path, cmp.Or(entries, "a library")),
			"A library in /etc/ld.so.preload runs inside every program, ps and ls included: how a rootkit hides.",
			fmt.Sprintf("lmice fleet exec %s -- cat /etc/ld.so.preload; if nobody put it there, the machine is not to be trusted: rebuild it", d.Device), "")
	}
	if len(f.pkgFiles) > 0 {
		add("changed-program", fmt.Sprintf("%d system program file(s) differ from their package", len(f.pkgFiles)),
			"Changed: "+listOf(f.pkgFiles, 6, func(s string) string { p, file, _ := strings.Cut(s, "|"); return file + " (" + p + ")" })+". A replaced ssh, sudo or ps is how a break-in hides; a person editing one by hand is the other reason.",
			fmt.Sprintf("lmice fleet exec %[1]s -- dpkg --verify %[2]s (on Arch: pacman -Qkk %[2]s); keep the machine as it is and look before reinstalling the package", d.Device, strings.SplitN(f.pkgFiles[0], "|", 2)[0]), "")
	}
	if len(f.miners) > 0 {
		add("miner", fmt.Sprintf("possible coin miner by process name: %s", listOf(f.miners, 4, minerName)),
			"A process name matches a known coin miner. Verify its executable and origin; a name alone does not prove mining or a break-in.",
			fmt.Sprintf("lmice fleet exec %s -- ps -fp %s; then find how it started (lmice tweaks -d %s, the journal)", d.Device, strings.SplitN(f.miners[0], "|", 2)[0], d.Device), "")
	}
	if len(f.pools) > 0 {
		add("mining-pool", fmt.Sprintf("open connection(s) to a mining pool's port: %s", listOf(f.pools, 4, nil)),
			"Ports coin miners use to reach their pool (3333, 4444, 5555, 7777, 14444 ...).",
			fmt.Sprintf("lmice ports -d %s; lmice fleet exec %s -- ss -tnp (as root to see the program)", d.Device, d.Device), "")
	}
	if len(f.procs) > 0 {
		add("tmp-program", fmt.Sprintf("%d program(s) run from a temporary folder", len(f.procs)),
			"Running: "+listOf(f.procs, 5, func(s string) string { p := strings.SplitN(s, "|", 3); return p[len(p)-1] + " (pid " + p[0] + ")" })+". Programs live in the system's folders; a break-in starts its own from /tmp, /var/tmp or /dev/shm.",
			fmt.Sprintf("lmice fleet exec %s -- ps -fp %s", d.Device, strings.SplitN(f.procs[0], "|", 2)[0]), "")
	}
	for _, s := range f.starts {
		file, what, _ := strings.Cut(s, "|")
		switch {
		case d.System == "windows":
			// WHERE is "scheduled task \PATH\NAME", "service NAME" or "Run key KEY\VALUE".
			add("startup-shell", fmt.Sprintf("%s runs %s", file, what),
				"Windows starts it again on its trigger, at boot or at sign-in.",
				"look at it on that PC (Task Scheduler, Services or the registry, as named) and at what it ran; if nobody made it, disable it there, then record or remove it (lmice tweaks)", "")
		case strings.HasSuffix(file, ".plist"):
			add("startup-shell", fmt.Sprintf("%s starts %s", file, what),
				"launchd starts it again at boot or at login.",
				fmt.Sprintf("lmice fleet exec %s -- plutil -p %s; if nobody put it there, unload it (launchctl bootout), move the file aside and look at what it ran", d.Device, file), "")
		default:
			add("startup-shell", fmt.Sprintf("%s holds %s", file, what),
				"A start-up file runs it again after every boot or login.",
				fmt.Sprintf("lmice fleet exec %s -- grep -n '' %s; if nobody put it there, move the line out and look at what it ran", d.Device, file), "")
		}
	}
	for _, e := range f.envload {
		judgeEnvLoad(d, e)
	}
	if len(f.suid) > 0 {
		add("suid-unpackaged", fmt.Sprintf("%d set-user-id program(s) no package installed", len(f.suid)),
			"Found: "+listOf(f.suid, 6, nil)+". Such a program runs with its owner's rights (root, mostly): a way back in.",
			fmt.Sprintf("lmice fleet exec %s -- ls -l %s", d.Device, f.suid[0]), "")
	}
	judgeThreats(d)
	judgeSurface(d, intrusionNow())
}

// intrusionNow is the time a run judges against (a variable for tests).
var intrusionNow = time.Now

// surfaceStale: a snapshot older than this is not trusted to show a change
// (the probe service takes it every 15 minutes).
const surfaceStale = time.Hour

// surfaceRecordCommand is how the owner records a change of their own: as
// root, in their own terminal on the head (lmice-root's login-surface verb,
// which lmice-root's change log records).
const surfaceRecordCommand = "sudo /usr/libexec/linuxmice/lmice-probe login-surface record"

// judgeSurface compares a head's login surface with its record: a part that
// differs is a change nobody made through lmice (lmice's own root steps
// record after each change, as root; the head account cannot write the
// record). Only where the record is there; not judged while the snapshot is
// older than the record.
func judgeSurface(d *IntrusionDevice, now time.Time) {
	f := d.facts
	if f.surfaceRec == nil {
		return
	}
	probe := fmt.Sprintf("in your own terminal on %s: systemctl status lmice-probe.timer lmice-probe.service; sudo systemctl start lmice-probe.service", d.Device)
	switch {
	case f.surfaceNowAt == 0:
		d.add("login-surface-unread", "the login surface is not read: the probe service's snapshot is missing or this account cannot read it",
			"/etc/linuxmice/login-surface records how lmice or the owner last left who may log in and become root here, and the probe service (lmice-probe.timer, every 15 minutes) reads how it is now. Without its snapshot a change goes unseen; a stopped probe can also be how someone hides one.", probe, "")
		return
	case now.Sub(time.Unix(f.surfaceNowAt, 0)) > surfaceStale:
		d.add("login-surface-unread", "the login surface was last read "+stamp(f.surfaceNowAt),
			"The probe service reads it every 15 minutes; an older snapshot cannot show a change made since. A stopped probe can also be how someone hides one.", probe, "")
		return
	case f.surfaceNowAt < f.surfaceRecAt:
		// Recorded after the last snapshot: the next one says.
		return
	}
	parts := map[string]bool{}
	for p := range f.surfaceRec {
		parts[p] = true
	}
	for p := range f.surfaceNow {
		parts[p] = true
	}
	names := make([]string, 0, len(parts))
	for p := range parts {
		names = append(names, p)
	}
	sort.Strings(names)
	var changed []string
	for _, p := range names {
		rec, now := f.surfaceRec[p], f.surfaceNow[p]
		if rec == now {
			continue
		}
		what := surfacePart(p)
		switch {
		case rec == "":
			what += " appeared"
		case now == "":
			what += " is gone"
		default:
			what += " changed"
		}
		changed = append(changed, what)
	}
	if len(changed) == 0 {
		return
	}
	d.add("login-surface", "who may log in or become root changed, and not through lmice: "+strings.Join(changed, "; "),
		fmt.Sprintf("Recorded %s, read %s. lmice's own root steps (lmice server setup, lmice ssh allow and revoke on root's key files, lmice ssh keys-only) record the surface as root after each change, and the head's account cannot write that record, so this change was made some other way: by the owner by hand, or by someone who has root here. It can lock the owner out.", stamp(f.surfaceRecAt), stamp(f.surfaceNowAt)),
		fmt.Sprintf("if you made it, look at it first (sudo visudo -c; sudo sshd -T; sudo ufw status; ls -l /etc/ssh/authorized_keys), then record it in your own terminal on %s: %s; if nobody did, treat it as a break-in: keep an SSH session open, take the change back as root, and if root is not yours any more, the provider's console and rescue system are the way in", d.Device, surfaceRecordCommand), "")
}

// surfacePart is a surface line's part as a person reads it.
func surfacePart(p string) string {
	switch {
	case p == "sudoers":
		return "sudoers (/etc/sudoers and /etc/sudoers.d)"
	case p == "sshd":
		return "sshd's effective settings (sshd -T)"
	case p == "ufw-ssh":
		return "the firewall's rules for SSH (ufw)"
	case strings.HasPrefix(p, "keys:"):
		u := strings.TrimPrefix(p, "keys:")
		return fmt.Sprintf("root's key file for %s (/etc/ssh/authorized_keys/%s)", u, u)
	}
	return p
}

func minStamp(a, b string) string {
	if a == "" || b != "" && b < a {
		return b
	}
	return a
}

// sum adds the counts at the end of "ADDRESS N" sources.
func sum(sources []string) int {
	total := 0
	for _, s := range sources {
		if i := strings.LastIndexByte(s, ' '); i >= 0 {
			n, _ := strconv.Atoi(s[i+1:])
			total += n
		}
	}
	return total
}

func minerName(s string) string {
	p := strings.SplitN(s, "|", 3)
	return p[len(p)-1] + " (pid " + p[0] + ")"
}

// listOf lists at most n items, shown by show, and says how many more.
func listOf(items []string, n int, show func(string) string) string {
	var out []string
	for i, s := range items {
		if i == n {
			out = append(out, fmt.Sprintf("and %d more (-o json lists them)", len(items)-n))
			break
		}
		if show != nil {
			s = show(s)
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

func textIntrusion(r IntrusionReport) string {
	var b strings.Builder
	where := "in " + r.KnownFile
	if r.KnownFile == "" {
		where = "(no fleet folder to keep keys.toml in)"
	}
	fmt.Fprintf(&b, "Signs of a break-in (logins over the last %d days; keys known: each device's own and the %d confirmed %s)\n", r.Days, r.Known, where)
	for _, d := range r.Devices {
		if d.Status != "ok" {
			fmt.Fprintf(&b, "\n%s: %s - %s\n", d.Device, d.Status, d.Detail)
			continue
		}
		if len(d.Findings) == 0 {
			fmt.Fprintf(&b, "\n%s: no sign of a break-in\n", d.Device)
		} else {
			fmt.Fprintf(&b, "\n%s: %d sign(s) to look at\n", d.Device, len(d.Findings))
		}
		for _, f := range d.Findings {
			fmt.Fprintf(&b, " ! %-8s %s\n     %s\n     fix: %s\n", f.Severity, strings.TrimPrefix(f.Title, d.Device+": "), f.Detail, f.Fix)
		}
		if len(d.Logins) > 0 {
			var parts []string
			for _, l := range d.Logins {
				who := "nobody confirmed"
				for _, k := range d.Keys {
					if k.Fingerprint == l.Key && k.Holder != "" {
						who = k.Holder
					}
				}
				switch l.Method {
				case "publickey":
				case "rdp":
					who = "Remote Desktop"
				default:
					who = l.Method
				}
				parts = append(parts, fmt.Sprintf("%s from %s %dx (%s)", l.User, loginSource(l), l.Count, who))
			}
			fmt.Fprintf(&b, "   logins: %s\n", strings.Join(parts, "; "))
		} else if d.Journal == "ok" {
			b.WriteString("   logins: none in the window\n")
		}
		mayLogin, unknown, since := 0, 0, ""
		for _, k := range d.Keys {
			if len(k.Files) > 0 {
				mayLogin++
				if k.Holder == "" {
					unknown++
				}
				if k.FirstSeen != "" && (since == "" || k.FirstSeen < since) {
					since = k.FirstSeen
				}
			}
		}
		fmt.Fprintf(&b, "   keys that may log in: %d (%d known", mayLogin, mayLogin-unknown)
		if unknown > 0 {
			fmt.Fprintf(&b, ", %d nobody confirmed; first read %s", unknown, cmp.Or(since, "today"))
		}
		b.WriteString(")\n")
		if len(d.Admins) > 0 {
			fmt.Fprintf(&b, "   may administer it: %s\n", adminsText(d.Admins))
		}
		if d.Defender != nil {
			fmt.Fprintf(&b, "   Windows Defender: %s\n", defenderText(*d.Defender, len(d.Threats)))
		}
		for _, u := range d.Unread {
			fmt.Fprintf(&b, "   not read: %s\n", u)
		}
	}
	return b.String()
}

// keysPath is keys.toml in the fleet folder, beside the fleet file.
func keysPath() (string, error) {
	fleetFile, err := fleetFilePath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(fleetFile), "keys.toml"), nil
}

// loadKnownKeys reads keys.toml; no file, or no fleet folder to keep one
// in (a fresh install), means nobody confirmed a key yet.
func loadKnownKeys() (string, map[string]KnownKey, error) {
	file, err := keysPath()
	if err != nil {
		return "", map[string]KnownKey{}, nil
	}
	raw, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		return file, map[string]KnownKey{}, nil
	}
	if err != nil {
		return file, nil, err
	}
	keys, err := parseKnownKeys(string(raw))
	if err != nil {
		return file, nil, fmt.Errorf("%s: %w", file, err)
	}
	known := map[string]KnownKey{}
	for _, k := range keys {
		known[k.Fingerprint] = k
	}
	return file, known, nil
}

// keysSeenPath keeps, per machine, each key that may log in and the day
// lmice intrusion first read it (fingerprints only), on the machine that
// runs the check: a key not in it is new. LINUXMICE_KEYS_SEEN stands in
// for it in tests.
func keysSeenPath() string {
	if path := os.Getenv("LINUXMICE_KEYS_SEEN"); path != "" {
		return path
	}
	return filepath.Join(filepath.Dir(holdsPath()), "intrusion-keys-seen.json")
}

func loadKeysSeen() map[string]map[string]string {
	seen := map[string]map[string]string{}
	if raw, err := os.ReadFile(keysSeenPath()); err == nil {
		json.Unmarshal(raw, &seen)
	}
	return seen
}

// rememberKeys adds every key read now to what was seen; a machine read
// for the first time gets all of its keys, so they are its starting point.
func rememberKeys(seen map[string]map[string]string, devices []IntrusionDevice, today string) map[string]map[string]string {
	for _, d := range devices {
		if d.Status != "ok" {
			continue
		}
		if seen[d.Device] == nil {
			seen[d.Device] = map[string]string{}
		}
		for _, k := range d.Keys {
			if len(k.Files) > 0 && seen[d.Device][k.Fingerprint] == "" {
				seen[d.Device][k.Fingerprint] = today
			}
		}
		// The administrators, kept under DEVICE#admins: their own first
		// read (a machine read before admins were judged starts afresh).
		admins := d.Device + adminsSeen
		if d.facts.adminsUnread {
			continue
		}
		if seen[admins] == nil {
			seen[admins] = map[string]string{}
		}
		for _, a := range d.Admins {
			// A disabled one is not remembered: turned on, it is new.
			if seen[admins][a.Account] == "" && !a.Disabled {
				seen[admins][a.Account] = today
			}
		}
	}
	return seen
}

func saveKeysSeen(seen map[string]map[string]string) error {
	path := keysSeenPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(seen, "", "  ")
	if err != nil {
		return err
	}
	temporary := fmt.Sprintf("%s.%d.part", path, os.Getpid())
	if err := os.WriteFile(temporary, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

var fingerprintPattern = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

// parseKnownKeys reads keys.toml: comment lines and [[key]] tables of
// "string" values (the tweaks file's strict subset of TOML).
func parseKnownKeys(text string) ([]KnownKey, error) {
	keys, err := readStringTables(text, "key", "a", func(k *KnownKey, n int, name, s string) error {
		switch name {
		case "fingerprint":
			k.Fingerprint = s
		case "holder":
			k.Holder = s
		case "from":
			k.From = s
		case "confirmed":
			k.Confirmed = s
		default:
			return fmt.Errorf("line %d: unknown key %q (fingerprint, holder, from, confirmed)", n, name)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	for _, k := range keys {
		if !fingerprintPattern.MatchString(k.Fingerprint) {
			return nil, fmt.Errorf("%q is not a key fingerprint (SHA256:... as ssh-keygen -l prints it)", k.Fingerprint)
		}
		if k.From != "" && k.From != "anywhere" {
			return nil, fmt.Errorf("%s: from is \"anywhere\" or left out, got %q", k.Fingerprint, k.From)
		}
	}
	return keys, nil
}

const keysHeader = `# The SSH keys that are ours (lmice intrusion known): whose each is, by
# fingerprint (never the key itself). lmice intrusion reports a key that may
# log in, or that logged in, when no device of the fleet holds it and it is
# not here. from = "anywhere": it may log in from outside the tailnet and
# the home network (a deploy from GitHub Actions, a phone on mobile data).
`

func renderKnownKey(k KnownKey) string {
	var b strings.Builder
	b.WriteString("[[key]]\n")
	fmt.Fprintf(&b, "fingerprint = %s\nholder = %s\n", toml.Quote(k.Fingerprint), toml.Quote(k.Holder))
	if k.From != "" {
		fmt.Fprintf(&b, "from = %s\n", toml.Quote(k.From))
	}
	if k.Confirmed != "" {
		fmt.Fprintf(&b, "confirmed = %s\n", toml.Quote(k.Confirmed))
	}
	return b.String()
}

// withKnownKey is keys.toml with one key written: its own [[key]] table
// replaced when it is there, else added at the end; every other line stays.
func withKnownKey(text string, k KnownKey) string {
	if strings.TrimSpace(text) == "" {
		return keysHeader + "\n" + renderKnownKey(k)
	}
	lines := strings.Split(text, "\n")
	start := -1
	for i, line := range lines {
		if strings.TrimSpace(line) == "[[key]]" {
			start = i
		}
		if start >= 0 && strings.Contains(line, toml.Quote(k.Fingerprint)) && strings.HasPrefix(strings.TrimSpace(line), "fingerprint") {
			end := len(lines)
			for j := start + 1; j < len(lines); j++ {
				if t := strings.TrimSpace(lines[j]); t == "[[key]]" || t == "" {
					end = j
					break
				}
			}
			block := strings.Split(strings.TrimSuffix(renderKnownKey(k), "\n"), "\n")
			return strings.Join(append(append(append([]string{}, lines[:start]...), block...), lines[end:]...), "\n")
		}
	}
	return strings.TrimRight(text, "\n") + "\n\n" + renderKnownKey(k)
}

// confirmKey records whose a key is in keys.toml, committed and pushed in
// the fleet folder as tweaks are.
func confirmKey(opts cli.Options, args []string, out io.Writer) (err error) {
	if slices.Contains(args, "--admin") {
		return confirmAdmin(opts, args, out)
	}
	if slices.Contains(args, "--threat") {
		return confirmThreat(opts, args, out)
	}
	usage := "lmice intrusion known SHA256:... --holder TEXT [--anywhere] -y (an administrator: lmice intrusion known --admin ACCOUNT -d D --holder TEXT -y)"
	if len(args) == 0 || !fingerprintPattern.MatchString(args[0]) {
		return cli.UsageError("which key? the fingerprint as lmice intrusion prints it: " + usage)
	}
	k := KnownKey{Fingerprint: args[0], Confirmed: time.Now().Format("2006-01-02")}
	for i := 1; i < len(args); i++ {
		switch {
		case args[i] == "--anywhere":
			k.From = "anywhere"
		case args[i] == "--holder" && i+1 < len(args):
			i++
			k.Holder = strings.TrimSpace(args[i])
		default:
			return cli.UsageError(fmt.Sprintf("unexpected %q: %s", args[i], usage))
		}
	}
	if k.Holder == "" || strings.ContainsAny(k.Holder, "\x00\r\n") || len(k.Holder) > 200 {
		return cli.UsageError("--holder says whose the key is, in one line (a person, a device, a service): " + usage)
	}
	file, err := keysPath()
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(file)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	keys, err := parseKnownKeys(string(raw))
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	for _, old := range keys {
		if old.Fingerprint == k.Fingerprint && old.Holder == k.Holder && old.From == k.From {
			if opts.JSON {
				return cli.WriteJSON(out, map[string]any{"key": old, "file": file, "changed": false})
			}
			fmt.Fprintf(out, "%s is already known (%s); nothing to change\n", k.Fingerprint, old.Holder)
			return nil
		}
	}
	where := "from the tailnet and the home network"
	if k.From == "anywhere" {
		where = "from anywhere"
	}
	question := fmt.Sprintf("Record the key %s as known (%s), allowed to log in %s, in %s?", k.Fingerprint, k.Holder, where, file)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("intrusion.confirm", question, err) }()
	file, committed, push, err := storeKnownKey(k)
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"key": k, "file": file, "committed": committed, "pushed": push == "pushed", "changed": true})
	}
	fmt.Fprintf(out, "%s recorded as known (%s) in %s", k.Fingerprint, k.Holder, file)
	switch {
	case push == "pushed":
		fmt.Fprint(out, ", committed and pushed")
	case push == "failed":
		fmt.Fprint(out, " and committed; the push failed, so it is on this machine only (git push in the fleet folder)")
	case committed:
		fmt.Fprint(out, " and committed")
	}
	fmt.Fprintln(out)
	return nil
}

// storeKnownKey writes k into keys.toml (its fingerprint's entry replaced),
// under the file's lock, and commits and pushes it in the fleet folder as
// tweaks are: lmice intrusion known and lmice fleet reach both record here.
func storeKnownKey(k KnownKey) (file string, committed bool, push string, err error) {
	if file, err = keysPath(); err != nil {
		return "", false, "", err
	}
	unlock, err := lockFile(file)
	if err != nil {
		return file, false, "", err
	}
	defer unlock()
	raw, err := os.ReadFile(file)
	if err != nil && !os.IsNotExist(err) {
		return file, false, "", err
	}
	text := withKnownKey(string(raw), k)
	if _, err := parseKnownKeys(text); err != nil {
		return file, false, "", fmt.Errorf("keys.toml would not read back (%v); nothing written", err)
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		return file, false, "", err
	}
	dir := filepath.Dir(file)
	committed = commitTweaks(dir, file, fmt.Sprintf("keys: %s recorded as known (%s)", k.Fingerprint, k.Holder))
	if committed {
		push = pushTweaks(dir)
	}
	return file, committed, push, nil
}

// judgeEnvLoad raises one value of an account's own environment
// (KEY|NAME|VALUE, KEY under HKU) that Windows hands every program that
// account starts, a PowerShell run as administrator from it too: Windows'
// folder named again or .NET's profiler is critical, another .NET setting
// a warning. One finding a value, so removing one closes its own item.
func judgeEnvLoad(d *IntrusionDevice, line string) {
	f := strings.SplitN(line, "|", 3)
	if len(f) != 3 || f[0] == "" || f[1] == "" {
		return
	}
	key, name, value := f[0], f[1], f[2]
	upper := strings.ToUpper(name)
	rule, why := "env-dotnet", ".NET reads it before a program's first line"
	switch {
	case upper == "DOTNET_CLI_TELEMETRY_OPTOUT" && (value == "1" || strings.EqualFold(value, "true")):
		// The SDK's telemetry opt-out does not load code.
		return
	case upper == "SYSTEMROOT" || upper == "WINDIR":
		rule, why = "env-loader", "Windows' own folder named again: a PowerShell started from this account looks for its DLLs and modules there, or does not start"
	case strings.HasPrefix(upper, "COR_") || strings.HasPrefix(upper, "CORECLR_"):
		rule, why = "env-loader", ".NET's profiler: .NET loads the DLL it names into every .NET program the account starts, Windows PowerShell run as administrator among them, before its first line"
	}
	d.add(rule, fmt.Sprintf("%s sets %s", key, name),
		fmt.Sprintf("%s=%s. Windows gives every program this account starts its own environment, one run as administrator too; %s. Windows sets none of these there; a program of the account's, or a person, did.", name, cmp.Or(value, "(empty)"), why),
		fmt.Sprintf(`if nobody set it on purpose: reg delete "%s" /v %s /f (as that account or an administrator), sign out and in again, and look for what set it (lmice changes, the start-up places above)`, key, name),
		key+`\`+name)
}
