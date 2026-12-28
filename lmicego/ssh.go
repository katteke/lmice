package main

// `lmice ssh`: each Linux device's and server's SSH server, and who may log
// in to it, read live and read-only (a Windows PC's own OpenSSH server too,
// with intrusion's Windows reader and ssh-windows.ps1);
// and the three changes that keep it to keys on Linux and macOS, each asked
// first and recorded as a tweak:
//
//	lmice ssh [-d D]... [--fleet] [--days N] [-o json]
//	lmice ssh allow SHA256:... -d D [--why TEXT] [-y|-n]
//	lmice ssh revoke SHA256:... -d D [--user NAME] [--why TEXT] [-y|-n]
//	lmice ssh keys-only -d D [--why TEXT] [-y|-n]
//
// What it reads, in one SSH call per machine: the logins that worked and
// the keys that may log in (intrusion-probe.sh, stopped after those), who
// can reach what (ports-probe.sh, lmice ports' own probe), and every SSH
// server's settings: the machine's own and those of each running container
// with an sshd process (ssh-probe.sh and ssh-server.sh). The settings come
// from `sshd -T` (it needs the host keys): the probe service's snapshot of
// it, else through sudo where that lets this account in without a password,
// else from the config files with sshd's own
// rules (the first value wins, Include read in its place, Match blocks
// apart); the config lines are read either way, so the answer says which
// file sets a value, and the tweak that records that file.
//
// Its findings are `lmice intrusion`'s too, so Attention raises them
// through intrusion's items without a source of its own: passwords on
// while SSH can be reached from beyond the machine, root or an empty
// password allowed with them, and OpenSSH before 10.6p2 on musl without PAM
// with passwords on (CVE-2026-123158).
//
// The changes (ADR 0111: asked, -y approves, -n shows the plan, recorded in
// lmice changes, and as a tweak in the fleet folder, ADR 0112):
//
//   - allow adds a key keys.toml knows to the login account's
//     authorized_keys on a device, its line copied from a device that has it;
//   - revoke moves a key's line out of that file (the old file kept), never
//     the key lmice itself reaches the device with; --user NAME takes it
//     out of that account's own authorized_keys instead, as root (root's:
//     a provider's key left there after a rebuild, while lmice logs in as
//     an admin; another account's: an old agent's key);
//   - keys-only turns password and keyboard-interactive logins off, in the
//     safe order: it refuses while an address logged in by password in the
//     last 90 days and never with a key, then moves the drop-ins that turn
//     passwords on aside, adds a keys-only drop-in, checks with sshd -t and
//     sshd -T, puts everything back if they disagree, and reloads.
//
// Root: the read takes sshd -T from lmice-probe.service's snapshot where it
// is fresh (ADR 0123 part a), else through `sudo -n`;
// keys-only reads live through `sudo -n`, and under ADR 0123 becomes the
// owner's own sudo in a terminal on that machine (part d): sudo -n then
// refuses and keys-only says so, with the command to run there.

import (
	"cmp"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"fmt"
	"io"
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
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/probe"
	"linuxmice/lmicego/lmiceroot"
)

//go:embed ssh-server.sh
var sshServerScript string

//go:embed ssh-probe.sh
var sshProbeText string

// sshWindowsProbe is the same read on a Windows PC: Windows' own OpenSSH
// server, in ssh-server.sh's lines, read with intrusion's Windows reader
// (windowsIntrusionReader).
//
//go:embed ssh-windows.ps1
var sshWindowsProbe string

const sshSchema = "linuxmice.ssh.v1"

// sshKeysOnlyDays is how far back keys-only (and lmice ssh unless --days
// says otherwise) looks for logins by password: 90, not 30, because a phone
// that logs in by password now and then would fall out of
// 30 days and be locked out by a keys-only that saw nobody.
const sshKeysOnlyDays = 90

// sshKeysOnlyFile is the drop-in keys-only adds, named to come before the
// other drop-ins (sshd takes a setting's first value).
const sshKeysOnlyFile = "10-lmice-keys-only.conf"

// sshLaunchd is macOS's sshd as ssh-server.sh names it: launchd starts a new
// sshd for every connection, so the next login reads a changed config and
// nothing is reloaded.
const sshLaunchd = "launchd:com.openssh.sshd"

// sshWrapper runs the SSH servers' read (SSHD, set above it, after
// caller.sh, whose $lmr says how this account reaches root):
//
//	root      this shell is root: sshd -T itself
//	snapshot  a read-only script with the probe service's snapshot fresh
//	          (ADR 0123 part a): as this account, with sshd -T's answer from
//	          lmroot (the snapshot, else sudo -n for that one read)
//	sudo      caller.sh found sudo open: the whole read through sudo -n
//	helper    as before lmice-root: sudo -n true decides
//	""        caller.sh found sudo closed: as this account
//
// It used to ask sudo -n true itself, a second time after
// caller.sh, and read through sudo even with the snapshot fresh: two root
// commands for each of lmice intrusion and steps in every Attention run.
const sshWrapper = `if [ "$(id -u)" = 0 ]; then sh -c "$SSHD" sh root
elif [ "$lmr" = snapshot ]; then
	ssh_tf=$(mktemp 2>/dev/null || echo "/tmp/lmice-sshd.$$")
	if lmroot sshd-config >"$ssh_tf" 2>/dev/null; then sh -c "$SSHD" sh snapshot "$ssh_tf"; else sh -c "$SSHD" sh snapshot; fi
	rm -f "$ssh_tf"
elif [ "$lmr" = sudo ] || { [ -n "$lmr" ] && sudo -n true 2>/dev/null </dev/null; }; then sudo -n sh -c "$SSHD" sh root </dev/null
else sh -c "$SSHD" sh account; fi
echo "ssh_done=ok"
`

// sshRead is the SSH servers' read: caller.sh, then SSHD and its wrapper.
// A read (lmice ssh, intrusion, steps) is read-only, so it takes sshd -T's
// answer from the probe service's snapshot where that is fresh; keys-only
// reads live and as root, since it changes what it read.
func sshRead(readOnly bool) string {
	prefix := ""
	if readOnly {
		prefix = lmiceroot.SnapshotReadOnly
	}
	root := "SERVER=" + shellQuote(sshServerScript) + "\n" + sshProbeText
	return prefix + lmiceroot.CallerScript + "\nSSHD=" + shellQuote(root) + "\n" + sshWrapper
}

// sshScript is one machine's read: the given part of intrusion-probe.sh
// (with the variables it needs above it), the ports probe, then the SSH
// servers; each of the first two in a subshell, so an exit in one ends only
// that part.
func sshScript(intrusionPart string, readOnly bool) string {
	return "(\n" + intrusionPart + "\n)\n(\n" + portsShellProbe + "\n)\n" + sshRead(readOnly)
}

var sshRules = []intrusionRule{
	{"ssh-password-on", "SSH takes passwords or keyboard-interactive logins while it can be reached from beyond the machine", "warn"},
	{"ssh-root-password", "SSH lets root log in with a password (PermitRootLogin yes with password logins on)", "critical"},
	{"ssh-empty-password", "SSH lets an account with an empty password in (PermitEmptyPasswords yes with password logins on)", "critical"},
	{"ssh-musl-no-pam", "OpenSSH before 10.6p2 on musl without PAM, with password logins on: CVE-2026-123158", "critical"},
}

// SSHSetting is one setting of an SSH server and where its value comes from.
type SSHSetting struct {
	Value string `json:"value"`
	// SetIn: FILE:LINE, "OpenSSH's default", or why it is not known.
	SetIn string `json:"set_in,omitempty"`
	// Tweak: the recorded tweak (lmice tweaks) that covers that file.
	Tweak string `json:"tweak,omitempty"`
}

// SSHMatch is a setting inside a Match block: it applies only to the
// connections that match.
type SSHMatch struct {
	Match   string `json:"match"`
	Setting string `json:"setting"`
	Value   string `json:"value"`
	SetIn   string `json:"set_in"`
}

// SSHReach is one place an SSH server listens, and who can reach it there
// (lmice ports' words).
type SSHReach struct {
	Address string   `json:"address"`
	Port    int      `json:"port"`
	Reach   string   `json:"reach"`
	Rules   []string `json:"rules,omitempty"`
}

// SSHServer is one sshd: the machine's own or a container's.
type SSHServer struct {
	// Where: "host" or "container NAME".
	Where   string `json:"where"`
	Binary  string `json:"binary"`
	Version string `json:"version"`
	// Libc: glibc or musl (from the binary's ELF interpreter), else unknown.
	Libc        string `json:"libc"`
	Interpreter string `json:"interpreter,omitempty"`
	Unit        string `json:"unit,omitempty"`
	// Source: "sshd -T" (what sshd itself would use) or "config files".
	Source     string     `json:"source"`
	SourceNote string     `json:"source_note,omitempty"`
	Ports      []int      `json:"ports"`
	Password   SSHSetting `json:"password_authentication"`
	Keyboard   SSHSetting `json:"kbd_interactive_authentication"`
	RootLogin  SSHSetting `json:"permit_root_login"`
	Empty      SSHSetting `json:"permit_empty_passwords"`
	PAM        SSHSetting `json:"use_pam"`
	Matches    []SSHMatch `json:"match_blocks,omitempty"`
	Reach      []SSHReach `json:"reach"`
	// ReachUnknown: what listens could not be read (no ss or lsof).
	ReachUnknown bool     `json:"reach_unknown,omitempty"`
	Unread       []string `json:"unread,omitempty"`
	conf         sshConfig
}

// SSHSource is the logins by password from one address in the window.
type SSHSource struct {
	Source  string   `json:"source"`
	Users   []string `json:"users"`
	Methods []string `json:"methods"`
	Count   int      `json:"count"`
	Last    string   `json:"last"`
	// KeyLogins: logins with a key from the same address in the window.
	KeyLogins int `json:"key_logins"`
}

// SSHDevice is one machine's answer.
type SSHDevice struct {
	Device string `json:"device"`
	// Status: ok, unsupported, unreachable, refused, error.
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
	// User: the account lmice logs in as (whose authorized_keys allow and
	// revoke change); ReadAs: root (sshd -T), snapshot (sshd -T from the
	// probe service's snapshot, ADR 0123 part a, the rest as the account) or
	// account (config files only).
	User           string             `json:"user,omitempty"`
	ReadAs         string             `json:"read_as,omitempty"`
	Journal        string             `json:"journal,omitempty"`
	Servers        []SSHServer        `json:"servers"`
	Keys           []SeenKey          `json:"keys"`
	PasswordLogins []SSHSource        `json:"password_logins"`
	Findings       []IntrusionFinding `json:"findings"`
	Unread         []string           `json:"unread,omitempty"`
}

// SSHReport is the answer of `lmice ssh`.
type SSHReport struct {
	SchemaVersion string          `json:"schema_version"`
	Days          int             `json:"days"`
	KnownFile     string          `json:"known_file"`
	Known         []KnownKey      `json:"known"`
	Rules         []intrusionRule `json:"rules"`
	Devices       []SSHDevice     `json:"devices"`
}

// sshFacts is what the SSH part of a machine's read printed.
type sshFacts struct {
	servers []SSHServer
	readAs  string
	unread  []string
	done    bool
}

// cmdSsh is `lmice ssh` in the command table (main.go): its help and how it runs.
var cmdSsh = Command{
	Name:       "ssh",
	About:      "Each Linux device's and server's SSH server, and a Windows PC's own OpenSSH server, read-only: the machine's own sshd and each running container's, with their version, C library (glibc or musl), PAM, password, keyboard-interactive, root and empty-password logins and the file and tweak that set each (sshd -T where sudo lets in, else the config files with sshd's rules), who can reach it (lmice ports), the keys that may log in and whose they are (keys.toml), and the logins by password per address; findings (also lmice intrusion's, so Attention raises them): passwords on while reachable, root or empty passwords with them, OpenSSH before 10.6p2 on musl without PAM (CVE-2026-123158); exit 4 when there is one; `allow` adds a key keys.toml knows, `revoke` moves one out (never lmice's own), `keys-only` turns passwords off once every address that used them logged in with a key",
	Example:    "lmice ssh --fleet; lmice ssh -d D -o json; lmice ssh allow SHA256:... -d D -y; lmice ssh revoke SHA256:... -d D -y; lmice ssh revoke SHA256:... -d D --user root -n; lmice ssh revoke SHA256:... -d D --user codex --why 'old agent key' -n; lmice ssh keys-only -d D -n",
	Changes:    true,
	Data:       dataMachine,
	words:      true,
	options:    "Options: -d/--device D (repeatable), --fleet (every device and server), --days N (logins over the last N days, 1 to 365; 90), -o json; allow and revoke: the key's fingerprint, -d D (one), --why TEXT (the tweak's reason; empty when not known), -y, -n; revoke --user NAME: out of that account's own authorized_keys, as root (root's: a provider's key left there after a rebuild; any account on the device, such as codex: an old agent's key); allow adds to the login account's file only; keys-only: -d D (one), --why TEXT, -y, -n (it refuses while an address logged in by password in the last 90 days and never with a key)\n",
	run:        runSSH,
	Systems:    []string{"mac"},
	Controller: true,
}

func runSSH(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 0 {
		switch opts.Rest[0] {
		case "allow":
			return sshAllow(opts, opts.Rest[1:], out)
		case "revoke":
			return sshRevoke(opts, opts.Rest[1:], out)
		case "keys-only":
			return sshKeysOnly(opts, opts.Rest[1:], out)
		}
	}
	days, err := sshDays(opts.Rest)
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
	devices := eachMachine(targets, func(m Machine) IntrusionDevice { return readSSHMachine(m, this, days) })
	own := ownKeys(devices, ownKeysElsewhere(opts, this, targets))
	report := SSHReport{SchemaVersion: sshSchema, Days: days, KnownFile: file, Known: []KnownKey{}, Rules: sshRules}
	for _, k := range known {
		report.Known = append(report.Known, k)
	}
	sort.Slice(report.Known, func(i, j int) bool { return report.Known[i].Holder < report.Known[j].Holder })
	tweaks := tweaksReader()
	for _, d := range devices {
		report.Devices = append(report.Devices, sshDevice(d, known, own, tweaks(d.Device), days))
	}
	if opts.JSON {
		err = cli.WriteJSON(out, report)
	} else {
		_, err = io.WriteString(out, textSSH(report))
	}
	if err != nil {
		return err
	}
	for _, d := range report.Devices {
		if len(d.Findings) > 0 {
			return cli.ErrFound
		}
	}
	return nil
}

func sshDays(rest []string) (int, error) {
	days := sshKeysOnlyDays
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		switch {
		case arg == "--days" && i+1 < len(rest):
			i++
			arg = "--days=" + rest[i]
			fallthrough
		case strings.HasPrefix(arg, "--days="):
			n, err := strconv.Atoi(strings.TrimPrefix(arg, "--days="))
			if err != nil || n < 1 || n > 365 {
				return 0, cli.UsageError("--days is a whole number from 1 to 365")
			}
			days = n
		default:
			return 0, cli.UsageError(fmt.Sprintf("lmice ssh: unexpected %q (usage: lmice ssh [-d D]... [--fleet] [--days N] [-o json]; lmice ssh allow|revoke SHA256:... -d D [--why TEXT] -y (revoke --user NAME: that account's own file); lmice ssh keys-only -d D [--why TEXT] -y)", arg))
		}
	}
	return days, nil
}

// readSSHMachine reads one machine for lmice ssh: its logins over the last
// days, its keys, who can reach what and its SSH servers.
func readSSHMachine(m Machine, this string, days int) IntrusionDevice {
	d := IntrusionDevice{Device: m.ID, Keys: []SeenKey{}, Logins: []Login{}, Findings: []IntrusionFinding{}}
	switch {
	case m.Refused != "":
		d.Status, d.Detail = "refused", m.Refused
		return d
	case m.Windows:
		// Windows' own OpenSSH server, with intrusion's Windows reader.
		return readWindowsIntrusion(m, this, days)
	}
	return probeWithSSH(m, this, fmt.Sprintf("SSH_ONLY=1\nDAYS=%d\n", days), true)
}

// probeWithSSH runs intrusion-probe.sh (with vars above it) and the SSH
// read in one call, and parses both; readOnly as sshRead's.
func probeWithSSH(m Machine, this, vars string, readOnly bool) IntrusionDevice {
	raw, err := runProbe(m, this, sshScript(vars+intrusionProbe, readOnly), 90*time.Second)
	if err != nil && raw == "" {
		return IntrusionDevice{Device: m.ID, Status: "unreachable", Detail: err.Error(), Keys: []SeenKey{}, Logins: []Login{}, Findings: []IntrusionFinding{}}
	}
	d := parseIntrusion(m.ID, raw)
	d.ssh = parseSSHFacts(m.ID, raw)
	return d
}

// tweaksReader gives each machine's recorded tweaks, read once per
// machine; no fleet folder means none.
func tweaksReader() func(string) []Tweak {
	fleetFile, err := fleetFilePath()
	return func(machine string) []Tweak {
		if err != nil {
			return nil
		}
		t, _ := loadTweaks(fleetFile, machine)
		return t
	}
}

// sshDevice is lmice ssh's answer for one machine read.
func sshDevice(d IntrusionDevice, known map[string]KnownKey, own map[string]string, tweaks []Tweak, days int) SSHDevice {
	s := SSHDevice{Device: d.Device, Status: d.Status, Detail: d.Detail, User: d.User, Journal: d.Journal, Servers: []SSHServer{}, Keys: []SeenKey{}, PasswordLogins: []SSHSource{}, Findings: []IntrusionFinding{}, Unread: d.Unread}
	if d.Status != "ok" {
		return s
	}
	keyHolders(d.Keys, known, own)
	for _, k := range d.Keys {
		if len(k.Files) > 0 {
			s.Keys = append(s.Keys, k)
		}
	}
	s.ReadAs = d.ssh.readAs
	s.Servers = withTweaks(d.ssh.servers, tweaks)
	s.Unread = append(s.Unread, d.ssh.unread...)
	if !d.ssh.done {
		s.Status, s.Detail = "error", "the SSH part of the read did not answer to the end, so what it did not reach is not known"
	}
	s.PasswordLogins = passwordSources(d.Logins)
	s.Findings = judgeSSH(d.Device, s.Servers, s.PasswordLogins, d.Journal, days)
	return s
}

// keyHolders says whose each key is: confirmed in keys.toml, or the own key
// of a device seen in this run.
func keyHolders(keys []SeenKey, known map[string]KnownKey, own map[string]string) {
	for i := range keys {
		k := &keys[i]
		if c, ok := known[k.Fingerprint]; ok {
			k.Holder, k.Anywhere = cmp.Or(c.Holder, "confirmed"), c.From == "anywhere"
		} else if o, ok := own[k.Fingerprint]; ok {
			k.Holder = o
		}
	}
}

// ownKeys is every device's own keys seen in this run, as "DEVICE's own key".
func ownKeys(devices, elsewhere []IntrusionDevice) map[string]string {
	own := map[string]string{}
	for _, d := range append(append([]IntrusionDevice{}, devices...), elsewhere...) {
		for fp := range d.own {
			own[fp] = d.Device + "'s own key"
		}
	}
	return own
}

// passwordMethod: a login by password, whichever way sshd took it.
func passwordMethod(method string) bool {
	return method == "password" || strings.HasPrefix(method, "keyboard-interactive")
}

// passwordSources is the logins by password per address, with how often
// the same address logged in with a key, most logins first.
func passwordSources(logins []Login) []SSHSource {
	keyFrom := map[string]int{}
	by := map[string]*SSHSource{}
	var order []string
	for _, l := range logins {
		if !passwordMethod(l.Method) {
			keyFrom[l.Source] += l.Count
			continue
		}
		s := by[l.Source]
		if s == nil {
			s = &SSHSource{Source: l.Source}
			by[l.Source] = s
			order = append(order, l.Source)
		}
		s.Count += l.Count
		s.Last = max(s.Last, l.Last)
		if !slices.Contains(s.Users, l.User) {
			s.Users = append(s.Users, l.User)
		}
		if !slices.Contains(s.Methods, l.Method) {
			s.Methods = append(s.Methods, l.Method)
		}
	}
	list := []SSHSource{}
	for _, source := range order {
		s := *by[source]
		s.KeyLogins = keyFrom[source]
		list = append(list, s)
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].Count > list[j].Count })
	return list
}

// --- the config files, read with sshd's own rules

type confLine struct {
	n    int
	text string
}

// sshConfig is the config files' setting lines as the read printed them:
// each file's lines in order, and the files each Include line read.
type sshConfig struct {
	main     string
	files    map[string][]confLine
	includes map[string]map[int][]string
}

type confValue struct {
	value, file string
	line        int
}

// sshEval is what the files say: each setting's first value outside a
// Match block, the Port and ListenAddress lines (each adds one), and the
// settings inside Match blocks.
type sshEval struct {
	global  map[string]confValue
	multi   map[string][]confValue
	matches []SSHMatch
}

func (c *sshConfig) add(file string, n int, text string) {
	if c.files == nil {
		c.files, c.includes = map[string][]confLine{}, map[string]map[int][]string{}
	}
	if c.main == "" {
		c.main = file
	}
	c.files[file] = append(c.files[file], confLine{n, text})
}

func (c *sshConfig) include(file string, n int, read string) {
	if c.files == nil {
		c.files, c.includes = map[string][]confLine{}, map[string]map[int][]string{}
	}
	if c.includes[file] == nil {
		c.includes[file] = map[int][]string{}
	}
	c.includes[file][n] = append(c.includes[file][n], read)
}

func (c sshConfig) eval() sshEval {
	e := sshEval{global: map[string]confValue{}, multi: map[string][]confValue{}}
	c.walk(c.main, 0, "", &e)
	return e
}

// walk reads one file in order: a Match line starts a block (Match all ends
// it), an Include reads its files in its place and in the same block (a
// Match inside an included file ends with that file, as sshd restores its
// state after an Include), and a setting outside a block counts once: the
// first value wins.
func (c sshConfig) walk(file string, depth int, match string, e *sshEval) {
	if depth > 16 {
		return
	}
	for _, l := range c.files[file] {
		key, value := sshDirective(l.text)
		switch key {
		case "match":
			match = value
			if strings.EqualFold(value, "all") {
				match = ""
			}
		case "include":
			for _, f := range c.includes[file][l.n] {
				c.walk(f, depth+1, match, e)
			}
		default:
			v := confValue{value, file, l.n}
			switch {
			case match != "":
				e.matches = append(e.matches, SSHMatch{Match: match, Setting: key, Value: value, SetIn: fmt.Sprintf("%s:%d", file, l.n)})
			case key == "port" || key == "listenaddress":
				e.multi[key] = append(e.multi[key], v)
			default:
				if _, ok := e.global[key]; !ok {
					e.global[key] = v
				}
			}
		}
	}
}

// sshDirective splits a config line into its keyword (lower case) and
// value: separated by spaces or one =, a trailing # comment and quotes
// left out, yes/no values in lower case. ChallengeResponseAuthentication is
// the old name of KbdInteractiveAuthentication, without-password the old
// word for prohibit-password.
func sshDirective(text string) (string, string) {
	text = strings.TrimSpace(text)
	i := strings.IndexAny(text, " \t=")
	if i < 0 {
		return strings.ToLower(text), ""
	}
	key := strings.ToLower(text[:i])
	rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimLeft(text[i:], " \t"), "="))
	for _, comment := range []string{" #", "\t#"} {
		if j := strings.Index(rest, comment); j >= 0 {
			rest = strings.TrimSpace(rest[:j])
		}
	}
	rest = strings.Trim(rest, `"`)
	if key == "challengeresponseauthentication" {
		key = "kbdinteractiveauthentication"
	}
	switch key {
	case "passwordauthentication", "kbdinteractiveauthentication", "permitrootlogin", "permitemptypasswords", "usepam", "pubkeyauthentication":
		rest = strings.ToLower(rest)
		if rest == "without-password" {
			rest = "prohibit-password"
		}
	}
	return key, rest
}

// sshDefaults are OpenSSH's own defaults (sshd_config(5)), for a setting
// no file sets.
var sshDefaults = map[string]string{
	"passwordauthentication":       "yes",
	"kbdinteractiveauthentication": "yes",
	"permitrootlogin":              "prohibit-password",
	"permitemptypasswords":         "no",
	"usepam":                       "no",
}

// --- parsing the read

type rawServer struct {
	s       SSHServer
	t       map[string][]string
	tErr    string
	seen    bool
	publish [][2]string
}

// parseSSHFacts reads the SSH part of a machine's read: its servers with
// their settings, judged against the config files, and who can reach them
// (lmice ports' reading of the same answer).
func parseSSHFacts(device, raw string) sshFacts {
	var f sshFacts
	var order []string
	by := map[string]*rawServer{}
	get := func(where string) *rawServer {
		if by[where] == nil {
			by[where] = &rawServer{s: SSHServer{Where: where}, t: map[string][]string{}}
			order = append(order, where)
		}
		return by[where]
	}
	for _, kv := range probe.TrimmedLines(raw) {
		name, value := kv.Key, kv.Value
		if !strings.HasPrefix(name, "ssh_") {
			continue
		}
		p := kv.Fields
		switch name {
		case "ssh_as":
			f.readAs = value
		case "ssh_done":
			f.done = value == "ok"
		case "ssh_containers":
			if value == "no-access" {
				f.unread = append(f.unread, "the containers' SSH servers: docker would not answer this account, and sudo did not let it in without a password")
			}
		case "ssh_container_unread":
			if len(p) == 2 {
				f.unread = append(f.unread, fmt.Sprintf("container %s's sshd: %s", p[0], p[1]))
			}
		case "ssh_server":
			if len(p) == 4 {
				r := get(p[0])
				r.seen = true
				r.s.Binary, r.s.Version, r.s.Interpreter = p[1], p[2], p[3]
			}
		case "ssh_unit":
			if len(p) == 2 {
				get(p[0]).s.Unit = p[1]
			}
		case "ssh_t":
			if len(p) == 3 {
				r := get(p[0])
				r.t[p[1]] = append(r.t[p[1]], p[2])
			}
		case "ssh_t_error":
			if len(p) == 2 {
				get(p[0]).tErr = p[1]
			}
		case "ssh_conf":
			if len(p) >= 4 {
				if n, err := strconv.Atoi(p[2]); err == nil {
					get(p[0]).s.conf.add(p[1], n, strings.Join(p[3:], "|"))
				}
			}
		case "ssh_include":
			if len(p) == 4 {
				if n, err := strconv.Atoi(p[2]); err == nil {
					get(p[0]).s.conf.include(p[1], n, p[3])
				}
			}
		case "ssh_unread":
			if len(p) == 2 {
				r := get(p[0])
				r.s.Unread = append(r.s.Unread, p[1])
			}
		case "ssh_publish":
			if len(p) == 3 {
				r := get(p[0])
				r.publish = append(r.publish, [2]string{p[1], p[2]})
			}
		}
	}
	ports := parsePorts(device, raw)
	for _, where := range order {
		r := by[where]
		if !r.seen {
			continue
		}
		f.servers = append(f.servers, settle(r, ports))
	}
	return f
}

// settle turns one server's read into its settings, ports and reach.
func settle(r *rawServer, ports PortsReport) SSHServer {
	s := r.s
	if s.conf.main == "" {
		s.conf.main = "/etc/ssh/sshd_config"
	}
	switch {
	case strings.Contains(s.Interpreter, "ld-musl"):
		s.Libc = "musl"
	case strings.Contains(s.Interpreter, "ld-linux"):
		s.Libc = "glibc"
	case len(s.Binary) > 2 && s.Binary[1] == ':' && s.Binary[2] == '\\':
		// Windows' own OpenSSH (ssh-windows.ps1): no C library to ask about.
		s.Libc = "windows"
	default:
		s.Libc = "unknown"
	}
	e := s.conf.eval()
	fromT := len(r.t) > 0
	s.Source = "config files"
	if fromT {
		s.Source = "sshd -T"
	} else {
		s.SourceNote = "sshd -T did not answer"
		if r.tErr != "" {
			s.SourceNote += " (" + r.tErr + ")"
		}
		s.SourceNote += ": the config files were read with sshd's rules"
		if len(s.Unread) > 0 {
			s.SourceNote += ", except " + strings.Join(s.Unread, ", ")
		}
	}
	setting := func(key string) SSHSetting {
		c, inFiles := e.global[key]
		where := ""
		if inFiles {
			where = fmt.Sprintf("%s:%d", c.file, c.line)
		}
		if !fromT {
			if inFiles {
				return SSHSetting{Value: c.value, SetIn: where}
			}
			return SSHSetting{Value: sshDefaults[key], SetIn: "OpenSSH's default"}
		}
		values := r.t[key]
		if len(values) == 0 {
			if key == "usepam" {
				return SSHSetting{Value: "no", SetIn: "this sshd has no PAM (sshd -T does not list UsePAM)"}
			}
			return SSHSetting{Value: "unknown", SetIn: "sshd -T does not list it"}
		}
		_, v := sshDirective(key + " " + values[0])
		got := SSHSetting{Value: v}
		switch {
		case inFiles && c.value == v:
			got.SetIn = where
		case !inFiles && v == sshDefaults[key]:
			got.SetIn = "OpenSSH's default"
		case len(s.Unread) > 0:
			got.SetIn = "not in the files read here (" + strings.Join(s.Unread, ", ") + " could not be read)"
		default:
			got.SetIn = "not found in the config files"
		}
		return got
	}
	s.Password = setting("passwordauthentication")
	s.Keyboard = setting("kbdinteractiveauthentication")
	s.RootLogin = setting("permitrootlogin")
	s.Empty = setting("permitemptypasswords")
	s.PAM = setting("usepam")
	for _, m := range e.matches {
		switch m.Setting {
		case "passwordauthentication", "kbdinteractiveauthentication", "permitrootlogin", "permitemptypasswords":
			s.Matches = append(s.Matches, m)
		}
	}
	for _, v := range r.t["port"] {
		if n, err := strconv.Atoi(v); err == nil {
			s.Ports = append(s.Ports, n)
		}
	}
	if len(s.Ports) == 0 {
		for _, v := range e.multi["port"] {
			if n, err := strconv.Atoi(v.value); err == nil {
				s.Ports = append(s.Ports, n)
			}
		}
	}
	if len(s.Ports) == 0 {
		s.Ports = []int{22}
	}
	s.Reach = []SSHReach{}
	s.ReachUnknown = strings.HasPrefix(ports.Detail, "what listens cannot be read")
	if s.Where == "host" {
		for _, p := range ports.Ports {
			if strings.HasPrefix(p.Proto, "tcp") && slices.Contains(s.Ports, int(p.Port)) && !strings.HasPrefix(p.Process, "docker-proxy") {
				s.Reach = append(s.Reach, SSHReach{Address: p.Address, Port: int(p.Port), Reach: p.Reach, Rules: p.Rules})
			}
		}
		return s
	}
	// A container's sshd is reached where Docker publishes its port.
	for _, pub := range r.publish {
		inside, proto, _ := strings.Cut(pub[0], "/")
		n, err := strconv.Atoi(inside)
		if err != nil || proto != "tcp" || !slices.Contains(s.Ports, n) {
			continue
		}
		colon := strings.LastIndexByte(pub[1], ':')
		if colon < 0 {
			continue
		}
		address, hostPort := pub[1][:colon], pub[1][colon+1:]
		port, err := strconv.Atoi(hostPort)
		if err != nil {
			continue
		}
		got := SSHReach{Address: address, Port: port, Reach: reach(address, "docker-proxy")}
		for _, p := range ports.Ports {
			if int(p.Port) == port && strings.HasPrefix(p.Proto, "tcp") && (p.Address == address || strings.Trim(p.Address, "[]") == strings.Trim(address, "[]")) {
				got.Reach, got.Rules = p.Reach, p.Rules
			}
		}
		s.Reach = append(s.Reach, got)
	}
	if len(s.Reach) == 0 {
		s.Reach = append(s.Reach, SSHReach{Address: "its container network", Port: s.Ports[0], Reach: "docker"})
	}
	s.ReachUnknown = false
	return s
}

// withTweaks names, for each setting of the machine's own sshd, the tweak
// that records the file it is set in.
func withTweaks(servers []SSHServer, tweaks []Tweak) []SSHServer {
	if servers == nil {
		return []SSHServer{}
	}
	for i := range servers {
		if servers[i].Where != "host" {
			continue
		}
		for _, set := range []*SSHSetting{&servers[i].Password, &servers[i].Keyboard, &servers[i].RootLogin, &servers[i].Empty, &servers[i].PAM} {
			file, _, ok := strings.Cut(set.SetIn, ":")
			if !ok || !strings.HasPrefix(file, "/") {
				continue
			}
			for _, t := range tweaks {
				if slices.ContainsFunc(t.Paths, func(p string) bool { return pathCovers(p, file) }) {
					set.Tweak = t.Name
					break
				}
			}
		}
	}
	return servers
}

// --- judging

// passwordsOn: the server takes passwords or keyboard-interactive logins,
// for every connection or for those a Match block names.
func (s SSHServer) passwordsOn() bool {
	if s.Password.Value == "yes" || s.Keyboard.Value == "yes" {
		return true
	}
	for _, m := range s.Matches {
		if (m.Setting == "passwordauthentication" || m.Setting == "kbdinteractiveauthentication") && m.Value == "yes" {
			return true
		}
	}
	return false
}

// reachable: it can be reached from beyond the machine (a listener not on
// loopback, or a published container port); unknown counts as reachable.
func (s SSHServer) reachable() bool {
	if s.ReachUnknown {
		return true
	}
	for _, r := range s.Reach {
		if r.Reach != "this device" && r.Reach != "docker" {
			return true
		}
	}
	return false
}

func (s SSHServer) reachText() string {
	if s.ReachUnknown {
		return "who can reach it is not known (what listens could not be read)"
	}
	if len(s.Reach) == 0 {
		return "not listening"
	}
	var parts []string
	for _, r := range s.Reach {
		part := fmt.Sprintf("%s:%d %s", r.Address, r.Port, r.Reach)
		if len(r.Rules) > 0 {
			part += " [ufw: " + strings.Join(r.Rules, "; ") + "]"
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, ", ")
}

func (s SSHServer) name() string {
	if s.Where == "host" {
		return "the machine's own sshd"
	}
	return s.Where + "'s sshd"
}

func settingText(name string, set SSHSetting) string {
	text := name + " " + set.Value
	where := set.SetIn
	if set.Tweak != "" {
		where += ", tweak " + set.Tweak
	}
	if where != "" {
		text += " (" + where + ")"
	}
	return text
}

// passwordText says how a server takes passwords, and where that is set.
func (s SSHServer) passwordText() string {
	var parts []string
	if s.Password.Value == "yes" {
		parts = append(parts, settingText("PasswordAuthentication", s.Password))
	}
	if s.Keyboard.Value == "yes" {
		parts = append(parts, settingText("KbdInteractiveAuthentication", s.Keyboard))
	}
	for _, m := range s.Matches {
		if (m.Setting == "passwordauthentication" || m.Setting == "kbdinteractiveauthentication") && m.Value == "yes" {
			parts = append(parts, fmt.Sprintf("%s yes for Match %s (%s)", m.Setting, m.Match, m.SetIn))
		}
	}
	return strings.Join(parts, ", ")
}

var opensshVersion = regexp.MustCompile(`OpenSSH_(\d+)\.(\d+)(?:p(\d+))?`)

// opensshBefore: version is older than major.minor p patch; an unreadable
// version counts as older (it cannot be shown to be fixed).
func opensshBefore(version string, major, minor, patch int) bool {
	m := opensshVersion.FindStringSubmatch(version)
	if m == nil {
		return true
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	c, _ := strconv.Atoi(m[3])
	if a != major {
		return a < major
	}
	if b != minor {
		return b < minor
	}
	return c < patch
}

// loginsText says who logged in by password in the window, by address.
func loginsText(sources []SSHSource, journal string, days int) string {
	if journal != "ok" {
		return "Logins by password: the journal could not be read, so whether anyone uses them is not known."
	}
	if len(sources) == 0 {
		return fmt.Sprintf("No login by password in the last %d days.", days)
	}
	var parts []string
	for _, s := range sources {
		key := "never with a key from there"
		if s.KeyLogins > 0 {
			key = fmt.Sprintf("also %d with a key from there", s.KeyLogins)
		}
		parts = append(parts, fmt.Sprintf("%s %dx (%s as %s, last %s; %s)", s.Source, s.Count, strings.Join(s.Methods, ", "), strings.Join(s.Users, ", "), s.Last, key))
	}
	return fmt.Sprintf("Logins by password in the last %d days: %s.", days, strings.Join(parts, "; "))
}

// judgeSSH is one machine's findings about its SSH servers.
func judgeSSH(device string, servers []SSHServer, sources []SSHSource, journal string, days int) []IntrusionFinding {
	findings := []IntrusionFinding{}
	add := func(rule, title, detail, fix string) {
		severity := ""
		for _, r := range sshRules {
			if r.Name == rule {
				severity = r.Severity
			}
		}
		findings = append(findings, IntrusionFinding{Rule: rule, Severity: severity, Title: device + ": " + title, Detail: detail, Fix: fix})
	}
	var open []SSHServer
	for _, s := range servers {
		if s.passwordsOn() && s.reachable() {
			open = append(open, s)
		}
	}
	if len(open) == 0 {
		return findings
	}
	// Passwords off in the machine's own sshd: lmice ssh keys-only on Linux
	// and macOS; lmice windows ssh on a Windows PC, whose sshd keys-only
	// does not change.
	offFix := func(s SSHServer) string {
		if s.Libc == "windows" {
			return fmt.Sprintf("give every address that logs in by password its key first, then lmice windows ssh -d %s sets keys only (PasswordAuthentication no and KbdInteractiveAuthentication no first in %s) and restarts sshd", device, s.conf.main)
		}
		return keysOnlyFix(device, sources, journal, days)
	}
	var names, details, fixes []string
	for _, s := range open {
		names = append(names, fmt.Sprintf("%s (%s)", s.name(), s.reachText()))
		details = append(details, fmt.Sprintf("%s, %s, %s, PAM %s: %s.", s.name(), cmp.Or(s.Version, "version unknown"), s.Libc, s.PAM.Value, s.passwordText()))
		if s.Where == "host" {
			fixes = append(fixes, offFix(s))
		} else {
			fixes = append(fixes, fmt.Sprintf("in %s: PasswordAuthentication no and KbdInteractiveAuthentication no in its own sshd config (its image, or a file mounted into it); lmice ssh keys-only changes the machine's own sshd only", strings.TrimPrefix(s.Where, "container ")))
		}
	}
	logins := loginsText(sources, journal, days)
	add("ssh-password-on", "SSH takes passwords: "+strings.Join(names, ", "), strings.Join(details, " ")+" "+logins, strings.Join(fixes, "; "))
	for _, s := range open {
		if s.RootLogin.Value == "yes" {
			add("ssh-root-password", fmt.Sprintf("root may log in with a password over %s", s.name()),
				fmt.Sprintf("%s with %s; reachable: %s.", settingText("PermitRootLogin", s.RootLogin), s.passwordText(), s.reachText()),
				"PermitRootLogin prohibit-password (root with a key only) in a drop-in before it, or passwords off for everyone: "+offFix(s))
		}
		if s.Empty.Value == "yes" {
			add("ssh-empty-password", fmt.Sprintf("an account without a password may log in over %s", s.name()),
				fmt.Sprintf("%s with %s; reachable: %s.", settingText("PermitEmptyPasswords", s.Empty), s.passwordText(), s.reachText()),
				"PermitEmptyPasswords no, or passwords off for everyone: "+offFix(s))
		}
		if s.Libc == "musl" && s.PAM.Value != "yes" && opensshBefore(s.Version, 10, 6, 2) {
			add("ssh-musl-no-pam", fmt.Sprintf("%s: %s on musl without PAM takes passwords (CVE-2026-123158)", s.name(), cmp.Or(s.Version, "an OpenSSH of unknown version")),
				fmt.Sprintf("OpenSSH fixed it in 10.6p2: on musl without PAM, a password over 256 characters can log in to an account that has no password. %s; reachable: %s.", s.passwordText(), s.reachText()),
				"turn password logins off in it now (PasswordAuthentication no, KbdInteractiveAuthentication no), then update OpenSSH to 10.6p2 or later (a container: an image built on the fixed package)")
		}
	}
	return findings
}

// keysOnlyFix is the safe order for a machine's own sshd: every address
// that logs in by password gets its key first, then keys only.
func keysOnlyFix(device string, sources []SSHSource, journal string, days int) string {
	if days < sshKeysOnlyDays {
		// A shorter window (lmice intrusion's 7 days) cannot say nobody uses
		// passwords: keys-only looks back sshKeysOnlyDays itself.
		return fmt.Sprintf("lmice ssh -d %s lists who logged in by password over the last %d days; each gets its key first (lmice ssh allow FINGERPRINT -d %s -y, then one login with it), then lmice ssh keys-only -d %s -y, which checks that order itself", device, sshKeysOnlyDays, device, device)
	}
	if journal != "ok" {
		return fmt.Sprintf("let lmice read the journal on %s first (who logs in by password is not known: lmice intrusion -d %s says how), then lmice ssh keys-only -d %s -y", device, device, device)
	}
	var need []string
	for _, s := range sources {
		if s.KeyLogins == 0 {
			need = append(need, s.Source)
		}
	}
	if len(need) == 0 {
		return fmt.Sprintf("lmice ssh keys-only -d %s -y (no address logged in only by password; it needs root there)", device)
	}
	return fmt.Sprintf("first let %s log in with a key: lmice ssh allow FINGERPRINT -d %s -y (a key keys.toml knows) and log in once with it from there; then lmice ssh keys-only -d %s -y, which refuses until then", strings.Join(need, ", "), device, device)
}

// --- text

func textSSH(r SSHReport) string {
	var b strings.Builder
	where := "in " + r.KnownFile
	if r.KnownFile == "" {
		where = "(no fleet folder to keep keys.toml in)"
	}
	fmt.Fprintf(&b, "SSH: the servers, who can reach them and who may log in (logins over the last %d days; keys known: each device's own and the %d confirmed %s)\n", r.Days, len(r.Known), where)
	for _, d := range r.Devices {
		if d.Status != "ok" {
			fmt.Fprintf(&b, "\n%s: %s - %s\n", d.Device, d.Status, d.Detail)
			continue
		}
		if len(d.Findings) == 0 {
			fmt.Fprintf(&b, "\n%s: nothing to act on\n", d.Device)
		} else {
			fmt.Fprintf(&b, "\n%s: %d finding(s)\n", d.Device, len(d.Findings))
		}
		for _, f := range d.Findings {
			fmt.Fprintf(&b, " ! %-8s %s\n     %s\n     fix: %s\n", f.Severity, strings.TrimPrefix(f.Title, d.Device+": "), f.Detail, f.Fix)
		}
		if len(d.Servers) == 0 {
			b.WriteString("   no SSH server found\n")
		}
		for _, s := range d.Servers {
			read := "read with sshd -T"
			if s.Source != "sshd -T" {
				read = s.SourceNote
			}
			fmt.Fprintf(&b, "   %s: %s, %s, PAM %s (%s)\n", s.name(), cmp.Or(s.Version, "version unknown"), s.Libc, s.PAM.Value, read)
			fmt.Fprintf(&b, "     %s; %s; %s; %s\n", settingText("passwords", s.Password), settingText("keyboard-interactive", s.Keyboard), settingText("root login", s.RootLogin), settingText("empty passwords", s.Empty))
			for _, m := range s.Matches {
				fmt.Fprintf(&b, "     Match %s: %s %s (%s)\n", m.Match, m.Setting, m.Value, m.SetIn)
			}
			fmt.Fprintf(&b, "     reach: %s\n", s.reachText())
			if s.Libc == "musl" && s.PAM.Value != "yes" && !s.passwordsOn() {
				b.WriteString("     musl without PAM: CVE-2026-123158 needs password logins, which are off here\n")
			}
		}
		known := 0
		for _, k := range d.Keys {
			if k.Holder != "" {
				known++
			}
		}
		fmt.Fprintf(&b, "   keys that may log in: %d (%d known)\n", len(d.Keys), known)
		for _, k := range d.Keys {
			holder := cmp.Or(k.Holder, "NOBODY CONFIRMED")
			fmt.Fprintf(&b, "     %s  %-28s %s; %d login(s) (%s)\n", k.Fingerprint, cmp.Or(k.Comment, "no comment"), holder, k.Logins, strings.Join(k.Files, ", "))
		}
		if d.Journal == "ok" {
			b.WriteString("   " + loginsText(d.PasswordLogins, d.Journal, r.Days) + "\n")
		}
		for _, u := range d.Unread {
			fmt.Fprintf(&b, "   not read: %s\n", u)
		}
	}
	return b.String()
}

// --- the changes

// keyLinePattern finds a key's type and blob in an authorized_keys or .pub
// line (options before them are kept as they are).
var keyLinePattern = regexp.MustCompile(`(?:^|\s)((?:ssh-ed25519|ssh-rsa|ssh-dss|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)(?:-cert-v01@openssh\.com)?)\s+([A-Za-z0-9+/]+={0,3})(?:\s|$)`)

// keyFingerprint is a public key line's SHA256 fingerprint, as ssh-keygen
// -l prints it.
func keyFingerprint(line string) (string, bool) {
	m := keyLinePattern.FindStringSubmatch(line)
	if m == nil {
		return "", false
	}
	blob, err := base64.StdEncoding.DecodeString(m[2])
	if err != nil || len(blob) < 8 {
		return "", false
	}
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), true
}

// sshFindScript prints where the key FP (set above it) is in this
// account's authorized_keys and its own public keys, with the line.
const sshFindScript = `LC_ALL=C; export LC_ALL
echo "user=$(id -un)"
echo "home=$HOME"
command -v ssh-keygen >/dev/null 2>&1 || { echo "error=ssh-keygen is not installed here"; exit 0; }
# The files sshd reads this account's keys from (akf=, %h %u %% expanded),
# without root: the probe service's snapshot of sshd -T, else the head
# step's own drop-in (readable by all), and the drop-in when it is newer
# than the snapshot (the probe runs every 15 minutes: a snapshot from before
# the head step named the home files, and fleet reach wrote where sshd no
# longer reads); neither: its home
# files, as sshd's default. AKF_SNAPSHOT and AKF_DROPIN (tests only) stand
# in for them.
akf=
snap=${AKF_SNAPSHOT:-/var/lib/lmice-probe/sshd-config}
dropin=${AKF_DROPIN:-/etc/ssh/sshd_config.d/10-lmice-authorized-keys.conf}
if [ -r "$snap" ] && ! { [ -r "$dropin" ] && [ "$dropin" -nt "$snap" ]; }; then akf=$(awk '$1 == "authorizedkeysfile" { $1 = ""; print; exit }' "$snap")
elif [ -r "$dropin" ]; then akf=$(awk 'tolower($1) == "authorizedkeysfile" { $1 = ""; print; exit }' "$dropin")
fi
me=$(id -un)
roots=
for t in $akf; do
  t=$(printf '%s' "$t" | sed "s|%h|$HOME|g; s|%u|$me|g; s|%%|%|g")
  case "$t" in /*) ;; *) t="$HOME/$t" ;; esac
  echo "akf=$t"
  case "$t" in "$HOME"/*) ;; *) roots="$roots $t" ;; esac
done
T=$(mktemp 2>/dev/null || echo "/tmp/lmice-sshfind.$$")
# shellcheck disable=SC2086 # roots: paths sshd splits on spaces too
for f in "$HOME/.ssh/authorized_keys" "$HOME/.ssh/authorized_keys2" $roots "$HOME"/.ssh/*.pub "${XDG_STATE_HOME:-$HOME/.local/state}/linuxmice/fleet/id_ed25519.pub"; do
  [ -f "$f" ] && [ -r "$f" ] || continue
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in '' | '#'*) continue ;; esac
    printf '%s\n' "$line" >"$T"
    if [ "$(ssh-keygen -lf "$T" 2>/dev/null | awk '{ print $2 }')" = "$FP" ]; then
      echo "found=$f"
      printf 'line=%s\n' "$line"
    fi
  done <"$f"
done
rm -f "$T"
echo "done=ok"
`

// keyFind is what sshFindScript said on one machine.
type keyFind struct {
	machine, user, home string
	// files holding the key, and the first line found.
	files []string
	line  string
	err   string
	// akf: the files sshd reads the account's keys from, when known.
	akf []string
}

func parseKeyFind(machine, raw string) keyFind {
	k := keyFind{machine: machine}
	done := false
	for _, kv := range probe.Lines(raw) {
		name, value := kv.Key, strings.TrimRight(kv.Value, "\r")
		switch name {
		case "user":
			k.user = value
		case "home":
			k.home = value
		case "found":
			if !slices.Contains(k.files, value) {
				k.files = append(k.files, value)
			}
		case "akf":
			k.akf = append(k.akf, value)
		case "line":
			if k.line == "" {
				k.line = value
			}
		case "error":
			k.err = value
		case "done":
			done = value == "ok"
		}
	}
	if !done && k.err == "" {
		k.err = "the search did not answer to the end"
	}
	return k
}

func findKey(m Machine, this, fp string) keyFind {
	raw, err := runProbe(m, this, "FP="+shellQuote(fp)+"\n"+sshFindScript, 30*time.Second)
	if err != nil && raw == "" {
		return keyFind{machine: m.ID, err: err.Error()}
	}
	return parseKeyFind(m.ID, raw)
}

// authorized: the files holding the key that sshd reads (its
// AuthorizedKeysFile where known, else the account's own authorized_keys).
func (k keyFind) authorized() []string {
	var files []string
	for _, f := range k.files {
		if len(k.akf) > 0 && slices.Contains(k.akf, f) || len(k.akf) == 0 && (f == k.home+"/.ssh/authorized_keys" || f == k.home+"/.ssh/authorized_keys2") {
			files = append(files, f)
		}
	}
	return files
}

// rootFile is root's file sshd reads the account's keys from (lmice server
// setup's head step: /etc/ssh/authorized_keys/USER), when no file in its
// home is read any more: allow and revoke change that one, as root.
func (k keyFind) rootFile() string {
	var root string
	for _, f := range k.akf {
		if strings.HasPrefix(f, k.home+"/") {
			return ""
		}
		if root == "" {
			root = f
		}
	}
	return root
}

// sshRootAddScript adds LINE (with FP and F, root's key file, set above
// it) to F as root, once, the old file kept as .bak-DATE, root:root 0644,
// then records the login surface; without root it says noroot= and changes
// nothing.
var sshRootAddScript = `LC_ALL=C; PATH="$PATH:/usr/sbin:/sbin"; export LC_ALL PATH
s=; [ "$(id -u)" = 0 ] || s="sudo -n"
$s true 2>/dev/null </dev/null || { echo "noroot=$(id -un)"; exit 0; }
command -v ssh-keygen >/dev/null 2>&1 || { echo "error=ssh-keygen is not installed here"; exit 1; }
if $s ssh-keygen -lf "$F" 2>/dev/null </dev/null | awk -v fp="$FP" '$2 == fp { found = 1 } END { exit !found }'; then
  echo "already=$F"; exit 0
fi
$s install -d -m 755 -o root -g root "$(dirname "$F")" </dev/null || { echo "error=could not make $(dirname "$F")"; exit 1; }
b=
if $s test -f "$F"; then
  b="$F.bak-$D"; $s test -e "$b" && b="$F.bak-$D-$(date +%H%M%S)"
  $s cp -p "$F" "$b" </dev/null || { echo "error=could not keep the old file as $b, so nothing was added"; exit 1; }
fi
{ $s awk 1 "$F" 2>/dev/null </dev/null; printf '%s\n' "$LINE"; } | $s tee "$F.new" >/dev/null && $s chown root:root "$F.new" </dev/null && $s chmod 644 "$F.new" </dev/null && $s mv -f "$F.new" "$F" </dev/null || { $s rm -f "$F.new" </dev/null; echo "error=could not write $F"; exit 1; }
$s ssh-keygen -lf "$F" 2>/dev/null </dev/null | awk -v fp="$FP" '$2 == fp { found = 1 } END { exit !found }' || { echo "error=the key is not readable in $F after adding it"; exit 1; }
` + surfaceRecordFunc + `surface_record
echo "added=$F|$b"
`

// sshRootRevokeScript moves the lines of the key FP out of F (root's key
// file, or an account's own authorized_keys) as root, the whole file kept
// as .bak-DATE first and its mode and owner kept, then records the login
// surface; without root it says noroot= and changes nothing.
var sshRootRevokeScript = `LC_ALL=C; PATH="$PATH:/usr/sbin:/sbin"; export LC_ALL PATH
s=; [ "$(id -u)" = 0 ] || s="sudo -n"
$s true 2>/dev/null </dev/null || { echo "noroot=$(id -un)"; exit 0; }
command -v ssh-keygen >/dev/null 2>&1 || { echo "error=ssh-keygen is not installed here"; exit 1; }
T=$(mktemp) && K=$(mktemp) && R=$(mktemp) || { echo "error=no temporary file"; exit 1; }
# Read as root: root's own folder is closed to everyone else.
$s cat "$F" >"$R" </dev/null || { rm -f "$T" "$K" "$R"; echo "error=could not read $F"; exit 1; }
m=$($s stat -c %a "$F" 2>/dev/null </dev/null || $s stat -f %Lp "$F" 2>/dev/null </dev/null) || m=
o=$($s stat -c %u:%g "$F" 2>/dev/null </dev/null || $s stat -f %u:%g "$F" 2>/dev/null </dev/null) || o=
n=0
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in
  '' | '#'*) printf '%s\n' "$line" >>"$T"; continue ;;
  esac
  printf '%s\n' "$line" >"$K"
  if [ "$(ssh-keygen -lf "$K" 2>/dev/null | awk '{ print $2 }')" = "$FP" ]; then n=$((n + 1)); else printf '%s\n' "$line" >>"$T"; fi
done <"$R"
rm -f "$K" "$R"
[ "$n" -gt 0 ] || { rm -f "$T"; echo "done=ok"; exit 0; }
b="$F.bak-$D"; $s test -e "$b" && b="$F.bak-$D-$(date +%H%M%S)"
$s cp -p "$F" "$b" </dev/null || { rm -f "$T"; echo "error=could not keep $F as $b, so nothing was taken out"; exit 1; }
$s tee "$F.new" <"$T" >/dev/null && $s chown "${o:-0:0}" "$F.new" </dev/null && $s chmod "${m:-644}" "$F.new" </dev/null && $s mv -f "$F.new" "$F" </dev/null || { rm -f "$T"; $s rm -f "$F.new" </dev/null; echo "error=could not write $F (the old one is $b)"; exit 1; }
rm -f "$T"
` + surfaceRecordFunc + `surface_record
echo "removed=$F|$n|$b"
echo "done=ok"
`

// sshAccountFindScript finds the key FP in the account U's own
// authorized_keys files (its home from the user database), and in the files
// sshd's AuthorizedKeysFile names for it (the probe service's snapshot of
// sshd -T, else lmice's head-step drop-in), as root: home= its home, akf=
// each file sshd reads its keys from (when known), found=FILE for each that
// holds it and comment= its comment; no such account: error=; without root
// it says noroot= and reads nothing. U is set above it, already checked
// against accountNamePattern. ACCOUNT_HOME, AKF_SNAPSHOT and AKF_DROPIN
// (tests only) stand in for the home and sshd's files.
var sshAccountFindScript = `LC_ALL=C; PATH="$PATH:/usr/sbin:/sbin"; export LC_ALL PATH
s=; [ "$(id -u)" = 0 ] || s="sudo -n"
$s true 2>/dev/null </dev/null || { echo "noroot=$(id -un)"; exit 0; }
command -v ssh-keygen >/dev/null 2>&1 || { echo "error=ssh-keygen is not installed here"; exit 1; }
h=${ACCOUNT_HOME:-}
[ -n "$h" ] || h=$(getent passwd "$U" 2>/dev/null </dev/null | awk -F: -v u="$U" '$1 == u { print $6; exit }')
[ -n "$h" ] || h=$(awk -F: -v u="$U" '$1 == u { print $6; exit }' /etc/passwd 2>/dev/null)
[ -n "$h" ] || { [ "$U" = root ] && h=/root; }
[ -n "$h" ] || { echo "error=there is no account $U here"; exit 1; }
echo "home=$h"
akf=
snap=${AKF_SNAPSHOT:-/var/lib/lmice-probe/sshd-config}
dropin=${AKF_DROPIN:-/etc/ssh/sshd_config.d/10-lmice-authorized-keys.conf}
if $s test -r "$snap" </dev/null && ! { $s test -r "$dropin" </dev/null && $s test "$dropin" -nt "$snap" </dev/null; }; then akf=$($s awk '$1 == "authorizedkeysfile" { $1 = ""; print; exit }' "$snap" </dev/null)
elif $s test -r "$dropin" </dev/null; then akf=$($s awk 'tolower($1) == "authorizedkeysfile" { $1 = ""; print; exit }' "$dropin" </dev/null)
fi
files="$h/.ssh/authorized_keys
$h/.ssh/authorized_keys2"
for t in $akf; do
  t=$(printf '%s' "$t" | sed "s|%h|$h|g; s|%u|$U|g; s|%%|%|g")
  case "$t" in /*) ;; *) t="$h/$t" ;; esac
  echo "akf=$t"
  case "
$files
" in *"
$t
"*) ;; *) files="$files
$t" ;; esac
done
printf '%s\n' "$files" | while IFS= read -r f; do
  $s test -f "$f" </dev/null || continue
  $s ssh-keygen -lf "$f" 2>/dev/null </dev/null | awk -v fp="$FP" -v f="$f" '$2 == fp { $1 = ""; $2 = ""; sub(/^ +/, ""); sub(/ \([A-Z0-9-]+\)$/, ""); print "found=" f; print "comment=" $0; exit }'
done
echo "done=ok"
`

// rootStepRefused is allow's or revoke's answer when the key file is
// root's and this account has no root there (the fleet's head; the owner's
// sudo asks for their password): the owner's step, each line to paste in their
// own terminal on the machine. Nothing changed.
func rootStepRefused(device, user, file, as string, lines []string) error {
	return fmt.Errorf("%s: sshd reads %s's keys from %s, root's file, and %s has no root there (a fleet's head has none, and the owner's sudo asks for their password), so this is the owner's root step. In your own terminal on %s, as your admin account (sudo asks your password):\n  %s\nNothing changed", device, user, file, cmp.Or(as, "this account"), device, strings.Join(lines, "\n  "))
}

// ownerSudo is how the owner takes a root step of lmice's on a server whose
// sudo asks for their password (a fleet's head after head-sudo): sudo -v once
// in their own terminal there, then the plain lmice command in that terminal,
// whose own sudo -n then finds the terminal's credentials (timestamp_type=
// tty, 15 minutes); never sudo lmice, which sudo's PATH does not find and
// which would run with root's home.
func ownerSudo(device string) string {
	return "in your own terminal on " + device + ", as your admin account: sudo -v (your password, once per terminal)"
}

// rootKeyLines are the owner's lines that add line to root's key file
// (the old file kept as .bak-DATE), then record the login surface.
func rootKeyLines(root, line, date string) []string {
	return []string{
		fmt.Sprintf("sudo test -f %s && sudo cp -p %s %s.bak-%s", root, root, root, date),
		fmt.Sprintf("echo %s | sudo tee -a %s >/dev/null && sudo chmod 644 %s", shellQuote(line), root, root),
		probeRecord,
	}
}

// probeRecord is the owner's last line after a root step of their own: the
// login surface recorded, so lmice intrusion takes it as theirs.
const probeRecord = "sudo /usr/libexec/linuxmice/lmice-probe login-surface record"

// sshChangeArgs reads a change's words: the fingerprint (allow, revoke)
// and --why.
func sshChangeArgs(args []string, wantKey bool, usage string) (fp, why string, err error) {
	i := 0
	if wantKey {
		if len(args) == 0 || !fingerprintPattern.MatchString(args[0]) {
			return "", "", cli.UsageError("which key? its fingerprint as lmice ssh prints it: " + usage)
		}
		fp, i = args[0], 1
	}
	for ; i < len(args); i++ {
		switch {
		case args[i] == "--why" && i+1 < len(args):
			i++
			why = strings.TrimSpace(args[i])
			if strings.ContainsAny(why, "\x00\r\n") || len(why) > 1000 {
				return "", "", cli.UsageError("--why is one line of at most 1000 characters")
			}
		default:
			return "", "", cli.UsageError(fmt.Sprintf("unexpected %q: %s", args[i], usage))
		}
	}
	return fp, why, nil
}

// changeTarget is the one Linux machine a change is for.
func changeTarget(opts cli.Options, usage string) (string, Machine, []Machine, error) {
	if len(opts.Devices) != 1 || opts.Fleet {
		return "", Machine{}, nil, cli.UsageError("which machine? one -d D: " + usage)
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return "", Machine{}, nil, err
	}
	m, err := findMachine(machines, opts.Devices[0])
	if err != nil {
		return "", Machine{}, nil, err
	}
	switch {
	case m.Refused != "":
		return "", Machine{}, nil, fmt.Errorf("%s: %s", m.ID, m.Refused)
	case m.Windows:
		return "", Machine{}, nil, fmt.Errorf("%s is a Windows PC: lmice ssh changes a Linux machine's SSH only", m.ID)
	}
	return this, m, machines, nil
}

// keyComment is the comment after a public key line's blob, if any.
func keyComment(line string) string {
	m := keyLinePattern.FindStringIndex(line)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(line[m[1]:])
}

// keyTweakName is the tweak a key's allow and revoke are recorded in: named
// after the key's own comment (old-phone-key), else its fingerprint.
func keyTweakName(comment, fp string) string {
	slug := func(s string) string {
		var b strings.Builder
		dash := false
		for _, r := range strings.ToLower(s) {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
				b.WriteRune(r)
				dash = false
			} else if !dash && b.Len() > 0 {
				b.WriteByte('-')
				dash = true
			}
		}
		return strings.Trim(b.String(), "-")
	}
	name := slug(comment)
	if name == "" {
		name = slug(strings.TrimPrefix(fp, "SHA256:"))
		name = name[:min(12, len(name))]
	}
	if len(name) > 40 {
		name = strings.Trim(name[:40], "-")
	}
	return "ssh-key-" + name
}

// backupDate is the day a kept copy is named after.
func backupDate() string { return time.Now().Format("2006-01-02") }

// sshAddScript adds LINE (set above it, with FP) to the account's
// authorized_keys once, keeping the old file as .bak-DATE.
const sshAddScript = `LC_ALL=C; export LC_ALL
f="$HOME/.ssh/authorized_keys"
command -v ssh-keygen >/dev/null 2>&1 || { echo "error=ssh-keygen is not installed here"; exit 1; }
if [ -f "$f" ] && ssh-keygen -lf "$f" 2>/dev/null | awk -v fp="$FP" '$2 == fp { found = 1 } END { exit !found }'; then
  echo "already=$f"; exit 0
fi
mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh" || { echo "error=could not make $HOME/.ssh"; exit 1; }
b=
if [ -f "$f" ]; then
  b="$f.bak-$D"; [ -e "$b" ] && b="$f.bak-$D-$(date +%H%M%S)"
  cp -p "$f" "$b" || { echo "error=could not keep the old file as $b, so nothing was added"; exit 1; }
  [ -n "$(tail -c 1 "$f")" ] && echo >>"$f"
else
  (umask 077 && : >"$f")
fi
printf '%s\n' "$LINE" >>"$f" || { echo "error=could not write $f"; exit 1; }
ssh-keygen -lf "$f" 2>/dev/null | awk -v fp="$FP" '$2 == fp { found = 1 } END { exit !found }' || { echo "error=the key is not readable in $f after adding it"; exit 1; }
echo "added=$f|$b"
`

// sshRevokeScript moves the lines of the key FP (set above it) out of the
// account's authorized_keys files, each file kept whole as .bak-DATE first.
const sshRevokeScript = `LC_ALL=C; export LC_ALL
command -v ssh-keygen >/dev/null 2>&1 || { echo "error=ssh-keygen is not installed here"; exit 1; }
T=$(mktemp) && K=$(mktemp) || { echo "error=no temporary file"; exit 1; }
for f in "$HOME/.ssh/authorized_keys" "$HOME/.ssh/authorized_keys2"; do
  [ -f "$f" ] || continue
  : >"$T"; n=0
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
    '' | '#'*) printf '%s\n' "$line" >>"$T"; continue ;;
    esac
    printf '%s\n' "$line" >"$K"
    if [ "$(ssh-keygen -lf "$K" 2>/dev/null | awk '{ print $2 }')" = "$FP" ]; then n=$((n + 1)); else printf '%s\n' "$line" >>"$T"; fi
  done <"$f"
  [ "$n" -gt 0 ] || continue
  b="$f.bak-$D"; [ -e "$b" ] && b="$f.bak-$D-$(date +%H%M%S)"
  cp -p "$f" "$b" || { echo "error=could not keep $f as $b, so nothing was taken out"; rm -f "$T" "$K"; exit 1; }
  cat "$T" >"$f" || { echo "error=could not write $f (the old one is $b)"; rm -f "$T" "$K"; exit 1; }
  echo "removed=$f|$n|$b"
done
rm -f "$T" "$K"
echo "done=ok"
`

// sshAllow: `lmice ssh allow SHA256:... -d D [--why TEXT] [-y|-n]`.
func sshAllow(opts cli.Options, args []string, out io.Writer) (err error) {
	usage := "lmice ssh allow SHA256:... -d D [--why TEXT] -y"
	fp, why, err := sshChangeArgs(args, true, usage)
	if err != nil {
		return err
	}
	this, target, machines, err := changeTarget(opts, usage)
	if err != nil {
		return err
	}
	_, known, err := loadKnownKeys()
	if err != nil {
		return err
	}
	k, ok := known[fp]
	if !ok {
		return fmt.Errorf("%s is not in keys.toml, and lmice ssh allow grants only keys someone confirmed: if it is yours, lmice intrusion known %s --holder 'WHOSE' -y, then allow it", fp, fp)
	}
	at := findKey(target, this, fp)
	if at.err != "" {
		return fmt.Errorf("%s: %s", target.ID, at.err)
	}
	if files := at.authorized(); len(files) > 0 {
		if opts.JSON {
			return cli.WriteJSON(out, map[string]any{"device": target.ID, "fingerprint": fp, "holder": k.Holder, "changed": false, "file": files[0]})
		}
		_, err = fmt.Fprintf(out, "%s: %s (%s) may already log in as %s (%s); nothing to change\n", target.ID, fp, k.Holder, at.user, files[0])
		return err
	}
	// Its public line, from this machine first, then from the others.
	var from keyFind
	var tried []string
	look := []Machine{}
	for _, m := range machines {
		if m.ID != target.ID && !m.Windows && m.Refused == "" {
			if m.ID == this {
				look = append([]Machine{m}, look...)
			} else {
				look = append(look, m)
			}
		}
	}
	for _, f := range eachMachine(look, func(m Machine) keyFind { return findKey(m, this, fp) }) {
		if f.line != "" {
			if got, ok := keyFingerprint(f.line); ok && got == fp {
				from = f
				break
			}
		}
		state := "not there"
		if f.err != "" {
			state = f.err
		}
		tried = append(tried, f.machine+" ("+state+")")
	}
	if from.line == "" {
		return fmt.Errorf("the public key of %s (%s) is in no authorized_keys or own public key of the login account on the machines that answered: %s; nothing changed", fp, k.Holder, strings.Join(tried, ", "))
	}
	if strings.ContainsAny(from.line, "\x00\r\n") {
		return fmt.Errorf("%s: the key's line holds a line break; nothing changed", from.machine)
	}
	date := backupDate()
	name := keyTweakName(keyComment(from.line), fp)
	file, tweakPath := at.home+"/.ssh/authorized_keys", "~/.ssh/authorized_keys"
	root := at.rootFile()
	if root != "" {
		file, tweakPath = root, root
	}
	question := fmt.Sprintf("Let the key %s (%s) log in as %s on %s: add its line from %s's %s to %s, keeping the old file as %s.bak-%s, and record the tweak %s?", fp, k.Holder, at.user, target.ID, from.machine, from.files[0], file, filepath.Base(file), date, name)
	if root != "" {
		question = fmt.Sprintf("Let the key %s (%s) log in as %s on %s: add its line from %s's %s to %s, root's file that sshd reads (root:root 0644, as root; the old file kept as .bak-%s), record the login surface and the tweak %s?", fp, k.Holder, at.user, target.ID, from.machine, from.files[0], root, date, name)
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("ssh.allow", question, err) }()
	script := fmt.Sprintf("FP=%s\nLINE=%s\nD=%s\n%s", shellQuote(fp), shellQuote(from.line), date, sshAddScript)
	if root != "" {
		script = fmt.Sprintf("FP=%s\nLINE=%s\nD=%s\nF=%s\n%s", shellQuote(fp), shellQuote(from.line), date, shellQuote(root), sshRootAddScript)
	}
	output, _, err := scriptOn(target, this, script, "", 30*time.Second)
	if err != nil && output == "" {
		return err
	}
	answer := lineValues(output)
	if as := answer["noroot"]; as != "" {
		return rootStepRefused(target.ID, at.user, root, as, rootKeyLines(root, from.line, date))
	}
	if e := answer["error"]; e != "" {
		return fmt.Errorf("%s: %s", target.ID, e)
	}
	if err != nil {
		return err
	}
	if answer["already"] != "" {
		_, err = fmt.Fprintf(out, "%s: %s may already log in (%s); nothing changed\n", target.ID, fp, answer["already"])
		return err
	}
	file, backup, ok := strings.Cut(answer["added"], "|")
	if !ok {
		return fmt.Errorf("%s: the key was not confirmed added: %s", target.ID, cmp.Or(lastLine(output), "no answer"))
	}
	what := fmt.Sprintf("the key %s (%s) may log in as %s (lmice ssh allow, its line from %s)", fp, k.Holder, at.user, from.machine)
	recorded := recordTweak(target.ID, Tweak{Name: name, What: what, Why: why, Since: date, Paths: []string{tweakPath}})
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"device": target.ID, "fingerprint": fp, "holder": k.Holder, "changed": true, "file": file, "backup": backup, "from": from.machine, "tweak": name, "recorded": recorded})
	}
	kept := ""
	if backup != "" {
		kept = ", the old file kept as " + backup
	}
	_, err = fmt.Fprintf(out, "%s: %s (%s) may log in as %s now (%s%s); tweak %s %s\n", target.ID, fp, k.Holder, at.user, file, kept, name, recorded)
	return err
}

// thisMachineKeys is this machine's own public keys (the fleet key and
// ~/.ssh/*.pub with their private half beside them): the keys lmice reaches
// the others with. LINUXMICE_FLEET_KEY names another fleet key, as for lmice.
func thisMachineKeys() map[string]string {
	own := map[string]string{}
	home, _ := os.UserHomeDir()
	state := os.Getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(state) {
		state = filepath.Join(home, ".local", "state")
	}
	files := []string{filepath.Join(state, "linuxmice", "fleet", "id_ed25519.pub")}
	if key := os.Getenv("LINUXMICE_FLEET_KEY"); key != "" {
		files = append(files, key+".pub")
	}
	more, _ := filepath.Glob(filepath.Join(home, ".ssh", "*.pub"))
	files = append(files, more...)
	for _, f := range files {
		if _, err := os.Stat(strings.TrimSuffix(f, ".pub")); err != nil {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if fp, ok := keyFingerprint(strings.TrimSpace(string(raw))); ok {
			own[fp] = f
		}
	}
	return own
}

// accountNamePattern is a name --user takes: a portable Linux account
// name, checked before it reaches any shell.
var accountNamePattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// revokeUserArg takes --user NAME out of revoke's words: the account whose
// own authorized_keys the key is taken out of ("" for the login account's).
func revokeUserArg(args []string, usage string) (account string, rest []string, err error) {
	for i := 0; i < len(args); i++ {
		if args[i] != "--user" {
			rest = append(rest, args[i])
			continue
		}
		if i+1 >= len(args) || !accountNamePattern.MatchString(args[i+1]) {
			return "", nil, cli.UsageError("--user takes an account name on the device (a lowercase letter or _, then lowercase letters, digits, _ or -, at most 32), such as root; the login account's file is the default: " + usage)
		}
		account, i = args[i+1], i+1
	}
	return account, rest, nil
}

// sshRevoke: `lmice ssh revoke SHA256:... -d D [--user NAME] [--why TEXT] [-y|-n]`.
func sshRevoke(opts cli.Options, args []string, out io.Writer) (err error) {
	usage := "lmice ssh revoke SHA256:... -d D [--user NAME] [--why TEXT] -y"
	// --user NAME: that account's own authorized_keys, not the login
	// account's (a provider's key left in root's file after a rebuild, an
	// old agent's key in another account's), as root.
	account, rest, err := revokeUserArg(args, usage)
	if err != nil {
		return err
	}
	fp, why, err := sshChangeArgs(rest, true, usage)
	if err != nil {
		return err
	}
	this, target, _, err := changeTarget(opts, usage)
	if err != nil {
		return err
	}
	if file, ok := thisMachineKeys()[fp]; ok {
		return fmt.Errorf("%s is %s's own key (%s): lmice reaches %s with it, so lmice ssh revoke leaves it; nothing changed", fp, platform.DeviceName(this), file, target.ID)
	}
	at := findKey(target, this, fp)
	if at.err != "" {
		return fmt.Errorf("%s: %s", target.ID, at.err)
	}
	if account != "" && at.user != account {
		return revokeFromAccount(opts, target, this, fp, account, why, out)
	}
	files := at.authorized()
	if len(files) == 0 {
		if opts.JSON {
			return cli.WriteJSON(out, map[string]any{"device": target.ID, "fingerprint": fp, "changed": false})
		}
		_, err = fmt.Fprintf(out, "%s: %s is not in %s's authorized_keys; nothing to change (lmice ssh -d %s lists every file it is in)\n", target.ID, fp, at.user, target.ID)
		return err
	}
	_, known, _ := loadKnownKeys()
	holder := cmp.Or(known[fp].Holder, "nobody confirmed whose")
	date := backupDate()
	name := keyTweakName(keyComment(at.line), fp)
	root := at.rootFile()
	question := fmt.Sprintf("Take the key %s (%s) out of %s on %s, keeping each file whole as .bak-%s, and record the tweak %s?", fp, holder, strings.Join(files, " and "), target.ID, date, name)
	if root != "" {
		question = fmt.Sprintf("Take the key %s (%s) out of %s on %s, root's file that sshd reads (as root; the whole file kept as .bak-%s), and record the login surface and the tweak %s?", fp, holder, root, target.ID, date, name)
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("ssh.revoke", question, err) }()
	var removed []string
	var recorded string
	if root != "" {
		removed, recorded, err = takeKeyOutOfRoot(target, this, fp, holder, at, name, why, date)
	} else {
		removed, recorded, err = takeKeyOut(target, this, fp, holder, at.user, name, why, "lmice ssh revoke")
	}
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"device": target.ID, "fingerprint": fp, "changed": true, "removed": removed, "tweak": name, "recorded": recorded})
	}
	_, err = fmt.Fprintf(out, "%s: %s may no longer log in as %s: %s; tweak %s %s\n", target.ID, fp, at.user, strings.Join(removed, "; "), name, recorded)
	return err
}

// takeKeyOut moves the key fp out of the login account's authorized_keys
// on target (sshRevokeScript: each file kept whole as .bak-DATE first) and
// records the tweak name there; lmice ssh revoke and lmice lost both take a
// key out this way. by is the command that did it, for the tweak's line.
func takeKeyOut(target Machine, this, fp, holder, user, name, why, by string) (removed []string, recorded string, err error) {
	date := backupDate()
	output, _, err := scriptOn(target, this, fmt.Sprintf("FP=%s\nD=%s\n%s", shellQuote(fp), date, sshRevokeScript), "", 30*time.Second)
	if err != nil {
		return nil, "", err
	}
	for _, line := range rustLines(output) {
		if v, ok := strings.CutPrefix(line, "removed="); ok {
			p := strings.Split(v, "|")
			if len(p) == 3 {
				removed = append(removed, fmt.Sprintf("%s (%s line(s), the old file kept as %s)", p[0], p[1], p[2]))
			}
		}
	}
	answer := lineValues(output)
	if e := answer["error"]; e != "" {
		return nil, "", fmt.Errorf("%s: %s", target.ID, e)
	}
	if len(removed) == 0 || answer["done"] != "ok" {
		return nil, "", fmt.Errorf("%s: the key was not confirmed taken out: %s", target.ID, cmp.Or(lastLine(output), "no answer"))
	}
	what := fmt.Sprintf("the key %s (%s) was taken out of %s's authorized_keys on %s (%s): %s", fp, holder, user, date, by, strings.Join(removed, "; "))
	recorded = recordTweak(target.ID, Tweak{Name: name, What: what, Why: why, Since: date, Paths: []string{"~/.ssh/authorized_keys"}})
	return removed, recorded, nil
}

// revokeFromAccount is lmice ssh revoke --user NAME: the key taken out of
// that account's own authorized_keys (each file holding it, as root, kept
// whole as .bak-DATE, its owner and mode kept), when lmice logs in as
// another account with sudo. Without root there it says so and changes
// nothing.
func revokeFromAccount(opts cli.Options, target Machine, this, fp, account, why string, out io.Writer) (err error) {
	if !accountNamePattern.MatchString(account) {
		return cli.UsageError(fmt.Sprintf("--user %q is not an account name", account))
	}
	raw, err := runProbe(target, this, "FP="+shellQuote(fp)+"\nU="+shellQuote(account)+"\n"+sshAccountFindScript, 30*time.Second)
	if err != nil && raw == "" {
		return err
	}
	plan, err := accountRevokePlan(target.ID, fp, account, raw)
	if err != nil {
		return err
	}
	if len(plan.files) == 0 {
		if opts.JSON {
			return cli.WriteJSON(out, map[string]any{"device": target.ID, "fingerprint": fp, "user": account, "changed": false})
		}
		_, err = fmt.Fprintf(out, "%s: %s is not in %s's authorized_keys; nothing to change\n", target.ID, fp, account)
		return err
	}
	_, known, _ := loadKnownKeys()
	holder := cmp.Or(known[fp].Holder, "nobody confirmed whose")
	date := backupDate()
	question := plan.question(target.ID, fp, holder, date)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("ssh.revoke", question, err) }()
	var removed []string
	for _, f := range plan.files {
		output, _, err := scriptOn(target, this, fmt.Sprintf("FP=%s\nD=%s\nF=%s\n%s", shellQuote(fp), date, shellQuote(f), sshRootRevokeScript), "", 30*time.Second)
		if err != nil && output == "" {
			return err
		}
		a := lineValues(output)
		if e := a["error"]; e != "" {
			return fmt.Errorf("%s: %s", target.ID, e)
		}
		p := strings.Split(a["removed"], "|")
		if len(p) != 3 || a["done"] != "ok" {
			return fmt.Errorf("%s: the key was not confirmed taken out of %s: %s", target.ID, f, cmp.Or(lastLine(output), "no answer"))
		}
		removed = append(removed, fmt.Sprintf("%s (%s line(s), the old file kept as %s)", p[0], p[1], p[2]))
	}
	what := fmt.Sprintf("the key %s (%s) was taken out of %s's authorized_keys on %s (lmice ssh revoke --user %s): %s", fp, holder, account, date, account, strings.Join(removed, "; "))
	recorded := recordTweak(target.ID, Tweak{Name: plan.name, What: what, Why: why, Since: date, Paths: plan.files})
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"device": target.ID, "fingerprint": fp, "user": account, "changed": true, "removed": removed, "tweak": plan.name, "recorded": recorded})
	}
	_, err = fmt.Fprintf(out, "%s: %s may no longer log in as %s: %s; tweak %s %s\n", target.ID, fp, account, strings.Join(removed, "; "), plan.name, recorded)
	return err
}

// accountPlan is what sshAccountFindScript found for revoke --user NAME:
// the files holding the key, the files sshd reads the account's keys from
// (when known) and the tweak's name.
type accountPlan struct {
	account, home string
	files, akf    []string
	name          string
}

// accountRevokePlan reads sshAccountFindScript's answer on device.
func accountRevokePlan(device, fp, account, raw string) (accountPlan, error) {
	answer := lineValues(raw)
	if as := answer["noroot"]; as != "" {
		return accountPlan{}, fmt.Errorf("%s: %s's authorized_keys can be read and changed only as root, and sudo -n did not let %s in without a password; nothing changed", device, account, as)
	}
	if e := answer["error"]; e != "" {
		return accountPlan{}, fmt.Errorf("%s: %s", device, e)
	}
	if answer["done"] != "ok" {
		return accountPlan{}, fmt.Errorf("%s: the search of %s's authorized_keys did not answer to the end: %s", device, account, cmp.Or(lastLine(raw), "no answer"))
	}
	p := accountPlan{account: account, home: answer["home"]}
	for _, line := range rustLines(raw) {
		if f, ok := strings.CutPrefix(line, "found="); ok && !slices.Contains(p.files, f) {
			p.files = append(p.files, f)
		}
		if f, ok := strings.CutPrefix(line, "akf="); ok && !slices.Contains(p.akf, f) {
			p.akf = append(p.akf, f)
		}
	}
	comment := answer["comment"]
	if comment == "no comment" {
		comment = ""
	}
	p.name = keyTweakName(comment, fp)
	return p, nil
}

// question is revoke --user NAME's question: the files, whether sshd reads
// each (when its AuthorizedKeysFile is known), and the tweak.
func (p accountPlan) question(device, fp, holder, date string) string {
	files := make([]string, len(p.files))
	for i, f := range p.files {
		files[i] = f
		if len(p.akf) > 0 && !slices.Contains(p.akf, f) {
			files[i] = f + " (sshd does not read it now: AuthorizedKeysFile is " + strings.Join(p.akf, " ") + ")"
		}
	}
	return fmt.Sprintf("Take the key %s (%s) out of %s's %s on %s (as root; each file kept whole as .bak-%s, its owner and mode kept), and record the tweak %s?", fp, holder, p.account, strings.Join(files, " and "), device, date, p.name)
}

// takeKeyOutOfRoot is revoke's change on root's key file (the head step's
// AuthorizedKeysFile): as root when this account has it, else the owner's
// step, said with each line to paste.
func takeKeyOutOfRoot(target Machine, this, fp, holder string, at keyFind, name, why, date string) (removed []string, recorded string, err error) {
	root := at.rootFile()
	output, _, err := scriptOn(target, this, fmt.Sprintf("FP=%s\nD=%s\nF=%s\n%s", shellQuote(fp), date, shellQuote(root), sshRootRevokeScript), "", 30*time.Second)
	if err != nil && output == "" {
		return nil, "", err
	}
	answer := lineValues(output)
	if as := answer["noroot"]; as != "" {
		blob := ""
		if m := keyLinePattern.FindStringSubmatch(at.line); m != nil {
			blob = m[2]
		}
		return nil, "", rootStepRefused(target.ID, at.user, root, as, []string{
			fmt.Sprintf("sudo cp -p %s %s.bak-%s", root, root, date),
			fmt.Sprintf("sudo sh -c 'grep -vF -- %s %s > %s.new; chmod 644 %s.new && mv -f %s.new %s'", blob, root, root, root, root, root),
			probeRecord,
		})
	}
	if e := answer["error"]; e != "" {
		return nil, "", fmt.Errorf("%s: %s", target.ID, e)
	}
	if err != nil {
		return nil, "", err
	}
	if v, ok := answer["removed"]; ok {
		if p := strings.Split(v, "|"); len(p) == 3 {
			removed = append(removed, fmt.Sprintf("%s (%s line(s), the old file kept as %s)", p[0], p[1], p[2]))
		}
	}
	if len(removed) == 0 || answer["done"] != "ok" {
		return nil, "", fmt.Errorf("%s: the key was not confirmed taken out: %s", target.ID, cmp.Or(lastLine(output), "no answer"))
	}
	what := fmt.Sprintf("the key %s (%s) was taken out of %s, root's file that sshd reads for %s, on %s (lmice ssh revoke): %s", fp, holder, root, at.user, date, strings.Join(removed, "; "))
	recorded = recordTweak(target.ID, Tweak{Name: name, What: what, Why: why, Since: date, Paths: []string{root}})
	return removed, recorded, nil
}

// sshDropIn is a file lmice adds to sshd's drop-in folder: its name (one
// that sorts before the others, as sshd takes a setting's first value), the
// settings it holds in the file's order (each value as sshd -T prints it),
// what a file setting one of them otherwise does (for the messages), its
// comment (%s the date) and the word its script ends with.
type sshDropIn struct {
	file    string
	set     [][2]string
	does    string
	comment string
	mark    string
}

// keysOnlyDropIn: lmice ssh keys-only's, also lmice server setup's.
var keysOnlyDropIn = sshDropIn{
	file:    sshKeysOnlyFile,
	set:     [][2]string{{"PasswordAuthentication", "no"}, {"KbdInteractiveAuthentication", "no"}},
	does:    "turns passwords on",
	comment: "lmice ssh keys-only (%s): keys only, no password or keyboard-interactive logins.",
	mark:    "keysonly",
}

// noRootLoginDropIn: lmice server setup's, once an account with sudo logs
// in with a key.
var noRootLoginDropIn = sshDropIn{
	file:    "10-lmice-no-root-login.conf",
	set:     [][2]string{{"PermitRootLogin", "no"}},
	does:    "lets root log in",
	comment: "lmice server setup (%s): no root login; an account with sudo logs in with its key instead.",
	mark:    "norootlogin",
}

// rootForcedCommandsDropIn: lmice server setup --root-login
// forced-commands-only's, for a server whose root logs in only to run a
// key's command= (a backup pulled as root). It moves the no-root-login
// drop-in aside like any other file that sets root's login otherwise.
var rootForcedCommandsDropIn = sshDropIn{
	file:    "10-lmice-root-forced-commands.conf",
	set:     [][2]string{{"PermitRootLogin", "forced-commands-only"}},
	does:    "lets root log in otherwise",
	comment: "lmice server setup --root-login forced-commands-only (%s): root runs only its keys' forced commands; an account with sudo logs in with its key instead.",
	mark:    "rootforcedcommands",
}

// settings is the drop-in's settings as a person types them.
func (d sshDropIn) settings() string {
	var each []string
	for _, kv := range d.set {
		each = append(each, kv[0]+" "+kv[1])
	}
	return strings.Join(each, " and ")
}

// differs: a config line sets one of the drop-in's settings otherwise.
func (d sshDropIn) differs(key, value string) bool {
	for _, kv := range d.set {
		if key == strings.ToLower(kv[0]) && value != kv[1] {
			return true
		}
	}
	return false
}

// keysOnlyPlan is what a drop-in (keys-only's, or another sshDropIn) would
// do on a machine's own sshd.
type keysOnlyPlan struct {
	// move: the drop-ins that set its settings otherwise, moved aside.
	move []string
	// dropIn: the file added.
	dropIn string
	unit   string
	of     sshDropIn
}

// safeConfPath: a config file keys-only may move, by name only.
var safeConfPath = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)

// planKeysOnly says which files keys-only moves aside and where its own
// drop-in goes, after checking on the config read that sshd would then take
// keys only; a refusal says why it cannot be done by moving drop-ins.
func planKeysOnly(s SSHServer) (keysOnlyPlan, error) {
	return planDropIn(s, keysOnlyDropIn)
}

// planDropIn is planKeysOnly for any of lmice's drop-ins.
func planDropIn(s SSHServer, d sshDropIn) (keysOnlyPlan, error) {
	if s.Unit == "" {
		return keysOnlyPlan{}, fmt.Errorf("no systemd unit (ssh.service or sshd.service) and no macOS launchd job runs sshd here, so it could not be reloaded; nothing changed")
	}
	c := s.conf
	// The main file's Include of a drop-in folder: where the drop-in goes
	// (DIR/*.conf on Debian and Ubuntu, DIR/* on macOS).
	dir, includeAt := "", 0
	for _, l := range c.files[c.main] {
		key, value := sshDirective(l.text)
		if key != "include" {
			continue
		}
		for _, pattern := range strings.Fields(value) {
			if !strings.HasPrefix(pattern, "/") {
				pattern = "/etc/ssh/" + pattern
			}
			for _, glob := range []string{"/*.conf", "/*"} {
				if strings.HasSuffix(pattern, glob) && dir == "" {
					dir, includeAt = strings.TrimSuffix(pattern, glob), l.n
				}
			}
		}
	}
	if dir == "" {
		return keysOnlyPlan{}, fmt.Errorf("%s has no Include of a drop-in folder (DIR/*.conf or DIR/*), so lmice's drop-in would not be read: set %s in it by hand; nothing changed", c.main, d.settings())
	}
	plan := keysOnlyPlan{dropIn: dir + "/" + d.file, unit: s.Unit, of: d}
	var names []string
	for file := range c.files {
		names = append(names, file)
	}
	sort.Strings(names)
	for _, file := range names {
		if file == c.main || file == plan.dropIn || !slices.ContainsFunc(c.files[file], func(l confLine) bool { return d.differs(sshDirective(l.text)) }) {
			continue
		}
		if filepath.Dir(file) != dir || !safeConfPath.MatchString(file) {
			return keysOnlyPlan{}, fmt.Errorf("%s %s and is not a drop-in in %s: change it by hand; nothing changed", file, d.does, dir)
		}
		plan.move = append(plan.move, file)
	}
	// The config as it would be: the moved files gone, the new one first
	// among the drop-ins.
	after := sshConfig{main: c.main, files: map[string][]confLine{}, includes: map[string]map[int][]string{}}
	for file, lines := range c.files {
		if !slices.Contains(plan.move, file) && file != plan.dropIn {
			after.files[file] = lines
		}
	}
	for file, at := range c.includes {
		after.includes[file] = map[int][]string{}
		for n, read := range at {
			for _, r := range read {
				if !slices.Contains(plan.move, r) && r != plan.dropIn {
					after.includes[file][n] = append(after.includes[file][n], r)
				}
			}
		}
	}
	if after.includes[c.main] == nil {
		after.includes[c.main] = map[int][]string{}
	}
	for i, kv := range d.set {
		after.files[plan.dropIn] = append(after.files[plan.dropIn], confLine{i + 1, kv[0] + " " + kv[1]})
	}
	read := append(after.includes[c.main][includeAt], plan.dropIn)
	sort.Strings(read)
	after.includes[c.main][includeAt] = read
	e := after.eval()
	for _, kv := range d.set {
		key := strings.ToLower(kv[0])
		if v := e.global[key]; v.value != kv[1] {
			return keysOnlyPlan{}, fmt.Errorf("with the drop-ins moved, %s would still be %s (%s:%d, read before %s): change that line by hand; nothing changed", key, cmp.Or(v.value, sshDefaults[key]+", OpenSSH's default"), v.file, v.line, plan.dropIn)
		}
	}
	for _, m := range e.matches {
		if d.differs(m.Setting, m.Value) {
			return keysOnlyPlan{}, fmt.Errorf("a Match block %s (Match %s, %s): change it by hand; nothing changed", d.does, m.Match, m.SetIn)
		}
	}
	return plan, nil
}

// keysOnlyScript does a plan through sudo -n: the drop-ins moved aside
// (.bak-DATE), the drop-in written, sshd -t and sshd -T asked, and
// everything put back unless both say what the drop-in sets; then sshd
// reloaded (on macOS the next login reads it).
func keysOnlyScript(p keysOnlyPlan, date string) string {
	d := p.of
	if d.file == "" {
		d = keysOnlyDropIn
	}
	var moves []string
	for _, f := range p.move {
		moves = append(moves, shellQuote(f))
	}
	reload := fmt.Sprintf(`$s systemctl try-reload-or-restart %s </dev/null || { echo "error=the files are changed and checked, but systemctl did not reload %s: sudo systemctl reload %s"; exit 1; }`, shellQuote(p.unit), p.unit, p.unit)
	if p.unit == sshLaunchd {
		reload = ": launchd starts a new sshd for every login, which reads the new file"
	}
	text := "# " + fmt.Sprintf(d.comment, date) + "\n"
	var keys, wants []string
	for _, kv := range d.set {
		text += kv[0] + " " + kv[1] + "\n"
		keys = append(keys, fmt.Sprintf(`$1 == "%s"`, strings.ToLower(kv[0])))
		wants = append(wants, shellQuote(strings.ToLower(kv[0])+" "+kv[1]))
	}
	return fmt.Sprintf(`LC_ALL=C; PATH="$PATH:/usr/sbin:/sbin"; export LC_ALL PATH
s=; [ "$(id -u)" = 0 ] || s="sudo -n"
$s true 2>/dev/null </dev/null || { echo "error=needs root on $(hostname): sudo -n did not let $(id -un) in without a password"; exit 3; }
d=%s
new=%s
moved=
back() {
  for m in $moved; do $s mv -f "${m#*=}" "${m%%%%=*}"; done
  if $s test -e "$new"; then $s mv -f "$new" "$new.bak-$d"; fi
}
for f in %s; do
  b="$f.bak-$d"; $s test -e "$b" && b="$f.bak-$d-$(date +%%H%%M%%S)"
  $s mv "$f" "$b" || { back; echo "error=could not move $f aside; everything put back"; exit 1; }
  moved="$moved $f=$b"
  echo "moved=$f|$b"
done
printf '%%s' %s | $s tee "$new" >/dev/null && $s chmod 644 "$new" || { back; echo "error=could not write $new; everything put back"; exit 1; }
if ! err=$($s sshd -t 2>&1 </dev/null); then back; echo "error=sshd -t refused the result, so everything was put back: $(printf '%%s' "$err" | head -n 1)"; exit 1; fi
eff=$($s sshd -T 2>/dev/null </dev/null | awk '%s { printf ", %%s %%s", $1, $2 }')
for want in %s; do
  case "$eff" in *", $want"*) ;; *) back; echo "error=sshd -T still says ${eff#, } so everything was put back"; exit 1 ;; esac
done
%s
%ssurface_record
echo "%s=$new"
`, date, shellQuote(p.dropIn), strings.Join(moves, " "), shellQuote(text), strings.Join(keys, " || "), strings.Join(wants, " "), reload, surfaceRecordFunc, d.mark)
}

// sshKeysOnly: `lmice ssh keys-only -d D [--why TEXT] [-y|-n]`.
func sshKeysOnly(opts cli.Options, args []string, out io.Writer) (err error) {
	usage := "lmice ssh keys-only -d D [--why TEXT] -y"
	_, why, err := sshChangeArgs(args, false, usage)
	if err != nil {
		return err
	}
	this, target, _, err := changeTarget(opts, usage)
	if err != nil {
		return err
	}
	d := probeWithSSH(target, this, fmt.Sprintf("SSH_ONLY=1\nDAYS=%d\n", sshKeysOnlyDays), false)
	if d.Status != "ok" {
		return fmt.Errorf("%s: %s: %s", target.ID, d.Status, d.Detail)
	}
	tweaks := tweaksReader()(target.ID)
	host, plan, done, err := keysOnlyReady(target, d, tweaks)
	switch {
	case err != nil:
		return err
	case done:
		if opts.JSON {
			return cli.WriteJSON(out, map[string]any{"device": target.ID, "changed": false, "detail": "keys only already"})
		}
		_, err = fmt.Fprintf(out, "%s: sshd takes keys only already (%s, %s); nothing to change\n", target.ID, settingText("PasswordAuthentication", host.Password), settingText("KbdInteractiveAuthentication", host.Keyboard))
		return err
	}
	date := backupDate()
	sources := passwordSources(d.Logins)
	logins := fmt.Sprintf("no login by password in the last %d days", sshKeysOnlyDays)
	if len(sources) > 0 {
		var from []string
		for _, s := range sources {
			from = append(from, s.Source)
		}
		logins = fmt.Sprintf("every address that logged in by password in the last %d days also logged in with a key (%s)", sshKeysOnlyDays, strings.Join(from, ", "))
	}
	question := fmt.Sprintf("Keys only on %s (%s): %s, check with sshd -t and sshd -T (everything put back unless both say keys only), %s, and record the tweak ssh-keys-only?", target.ID, logins, dropInSteps(plan, tweaks, date), dropInReload(plan))
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("ssh.keys-only", question, err) }()
	what, recorded, err := applyDropIn(target, this, plan, date, "ssh-keys-only", "sshd takes keys only: PasswordAuthentication no and KbdInteractiveAuthentication no in "+plan.dropIn+" (lmice ssh keys-only)", why)
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"device": target.ID, "changed": true, "drop_in": plan.dropIn, "moved": what.moved, "unit": plan.unit, "tweak": "ssh-keys-only", "recorded": recorded})
	}
	reads := plan.unit + " reloaded"
	if plan.unit == sshLaunchd {
		reads = "the next login reads it"
	}
	_, err = fmt.Fprintf(out, "%s: keys only now (%s; %s); tweak ssh-keys-only %s\n", target.ID, what.text, reads, recorded)
	return err
}

// keysOnlyReady says, from a machine's SSH read, whether keys-only may go
// ahead on its own sshd: done when it takes keys only already, else its
// plan; an error says why not (no sshd, no root, no journal, or an address
// that still logs in by password and never with a key).
func keysOnlyReady(target Machine, d IntrusionDevice, tweaks []Tweak) (SSHServer, keysOnlyPlan, bool, error) {
	var host *SSHServer
	for i := range d.ssh.servers {
		if d.ssh.servers[i].Where == "host" {
			host = &d.ssh.servers[i]
		}
	}
	switch {
	case host == nil:
		return SSHServer{}, keysOnlyPlan{}, false, fmt.Errorf("%s: no sshd found; nothing to change", target.ID)
	case d.ssh.readAs != "root":
		return SSHServer{}, keysOnlyPlan{}, false, fmt.Errorf("%s: keys-only needs root there and sudo -n did not let %s in without a password; in a terminal on %s: sudo lmice ssh keys-only -d %s -y, or by hand: PasswordAuthentication no and KbdInteractiveAuthentication no in %s, then sudo sshd -t and sudo systemctl reload ssh", target.ID, cmp.Or(d.User, "the account"), target.ID, target.ID, "/etc/ssh/sshd_config.d/"+sshKeysOnlyFile)
	case !host.passwordsOn():
		return *host, keysOnlyPlan{}, true, nil
	case d.Journal != "ok":
		// The exact command, not a pointer to another one (a provider's
		// server, whose admin account was never in the journal's group).
		how := fmt.Sprintf("lmice intrusion -d %s says how to let lmice read it", target.ID)
		if d.Journal == "no-access" && d.User != "" {
			how = fmt.Sprintf("let %s read it (sudo usermod -aG systemd-journal %s, then log in again) and run this again", d.User, d.User)
		}
		return SSHServer{}, keysOnlyPlan{}, false, fmt.Errorf("%s: the journal cannot be read here, so who logs in by password is not known, and keys-only does not go ahead blind: %s; nothing changed", target.ID, how)
	}
	servers := withTweaks([]SSHServer{*host}, tweaks)
	host = &servers[0]
	var need []string
	for _, s := range passwordSources(d.Logins) {
		if s.KeyLogins == 0 {
			need = append(need, fmt.Sprintf("%s logged in by password %d time(s) (%s as %s, last %s) and never with a key", s.Source, s.Count, strings.Join(s.Methods, ", "), strings.Join(s.Users, ", "), s.Last))
		}
	}
	if len(need) > 0 {
		// The keys that may log in there and did not in the window: the
		// likely ones a password user was given and has not used yet.
		_, known, _ := loadKnownKeys()
		keyHolders(d.Keys, known, ownKeys([]IntrusionDevice{d}, nil))
		var unused []string
		for _, k := range d.Keys {
			if len(k.Files) > 0 && k.Logins == 0 {
				unused = append(unused, fmt.Sprintf("%s (%s)", k.Fingerprint, shorten(cmp.Or(k.Holder, "nobody confirmed whose"), 60)))
			}
		}
		hint := ""
		if len(unused) > 0 {
			hint = fmt.Sprintf(" Accepted on %s and not used in that time: %s; once the device that logs in by password logs in with its key, keys-only goes ahead.", target.ID, listOf(unused, 6, nil))
		}
		return SSHServer{}, keysOnlyPlan{}, false, fmt.Errorf("%s: not yet, passwords are still in use: in the last %d days %s. Give it a key first (lmice ssh allow FINGERPRINT -d %s -y, a key keys.toml knows), then log in once with that key from there.%s Nothing changed", target.ID, sshKeysOnlyDays, strings.Join(need, "; "), target.ID, hint)
	}
	plan, err := planKeysOnly(*host)
	if err != nil {
		return SSHServer{}, keysOnlyPlan{}, false, fmt.Errorf("%s: %w", target.ID, err)
	}
	return *host, plan, false, nil
}

// dropInSteps is a drop-in plan in words: the files moved aside (with the
// tweak that records each) and the file added.
func dropInSteps(plan keysOnlyPlan, tweaks []Tweak, date string) string {
	var moving []string
	for _, f := range plan.move {
		tweak := ""
		for _, t := range tweaks {
			if slices.ContainsFunc(t.Paths, func(p string) bool { return pathCovers(p, f) }) {
				tweak = " (tweak " + t.Name + ")"
			}
		}
		moving = append(moving, f+tweak)
	}
	d := plan.of
	if d.file == "" {
		d = keysOnlyDropIn
	}
	steps := fmt.Sprintf("add %s (%s)", plan.dropIn, strings.ReplaceAll(d.settings(), " and ", ", "))
	if len(moving) > 0 {
		steps = fmt.Sprintf("move %s aside to .bak-%s, ", strings.Join(moving, " and "), date) + steps
	}
	return steps
}

// dropInReload says how sshd reads a changed drop-in.
func dropInReload(plan keysOnlyPlan) string {
	if plan.unit == sshLaunchd {
		return "no reload (macOS starts sshd for each login, so the next one reads it)"
	}
	return "reload " + plan.unit
}

// droppedIn is what applyDropIn did: in words, and the files moved aside.
type droppedIn struct {
	text  string
	moved []string
	// tweak is the record made of it (lmice server setup --head notes it
	// in the head's own fleet folder too).
	tweak Tweak
}

// applyDropIn runs a drop-in plan on the machine and records it as the
// tweak named (what says what it does; why its reason, empty when not
// known); it says what it did and how the record went.
func applyDropIn(target Machine, this string, plan keysOnlyPlan, date, tweak, what, why string) (droppedIn, string, error) {
	mark := plan.of.mark
	if mark == "" {
		mark = keysOnlyDropIn.mark
	}
	output, _, err := scriptOn(target, this, keysOnlyScript(plan, date), "", 60*time.Second)
	if err != nil {
		return droppedIn{}, "", err
	}
	answer := lineValues(output)
	if e := answer["error"]; e != "" {
		return droppedIn{}, "", fmt.Errorf("%s: %s", target.ID, e)
	}
	if answer[mark] == "" {
		return droppedIn{}, "", fmt.Errorf("%s: %s was not confirmed: %s", target.ID, plan.dropIn, cmp.Or(lastLine(output), "no answer"))
	}
	var moved []string
	paths := []string{plan.dropIn}
	for _, line := range rustLines(output) {
		if v, ok := strings.CutPrefix(line, "moved="); ok {
			from, to, _ := strings.Cut(v, "|")
			moved = append(moved, from+" as "+to)
			paths = append(paths, "!"+from)
		}
	}
	if len(moved) > 0 {
		what += "; moved aside: " + strings.Join(moved, ", ")
	}
	t := Tweak{Name: tweak, What: what, Why: why, Since: date, Paths: paths}
	recorded := recordTweak(target.ID, t)
	return droppedIn{text: what, moved: moved, tweak: t}, recorded, nil
}

// shorten cuts text at n characters, with ... when it was longer.
func shorten(text string, n int) string {
	if r := []rune(text); len(r) > n {
		return strings.TrimSpace(string(r[:n])) + "..."
	}
	return text
}

// lineValues is a script's KEY=VALUE lines (probe.Lines), the first of each.
func lineValues(output string) map[string]string {
	values := map[string]string{}
	for _, kv := range probe.Lines(output) {
		if _, seen := values[kv.Key]; !seen {
			values[kv.Key] = kv.Value
		}
	}
	return values
}

// recordTweak writes a change lmice ssh made into the machine's tweaks file
// in the fleet folder, committed and pushed as lmice tweaks note does: a
// tweak of that name is updated (its paths kept, a reason kept unless a new
// one is given). It says how it went; a change stands even when the record
// could not be written.
func recordTweak(machine string, t Tweak) string {
	return saveTweak(machine, t, "lmice ssh", true)
}

// saveTweak is recordTweak for the command named by: with merge, a tweak of
// that name keeps its paths and its reason unless a new one is given (lmice
// ssh's changes add to one tweak); without, it is replaced whole (a drill's
// tweak says what is there now).
func saveTweak(machine string, t Tweak, by string, merge bool) string {
	fleetFile, err := fleetFilePath()
	if err != nil {
		return "not recorded (" + err.Error() + ")"
	}
	file := tweaksPath(fleetFile, machine)
	unlock, err := lockFile(file)
	if err != nil {
		return "not recorded (" + err.Error() + ")"
	}
	defer unlock()
	raw, err := os.ReadFile(file)
	if err != nil && !os.IsNotExist(err) {
		return "not recorded (" + err.Error() + ")"
	}
	tweaks, err := parseTweaks(string(raw))
	if err != nil {
		return "not recorded (" + file + ": " + err.Error() + ")"
	}
	for _, old := range tweaks {
		if old.Name != t.Name || !merge {
			continue
		}
		if t.Why == "" {
			t.Why = old.Why
		}
		for _, p := range old.Paths {
			if !slices.Contains(t.Paths, p) {
				t.Paths = append(t.Paths, p)
			}
		}
	}
	text, err := withTweak(string(raw), machine, t)
	if err == nil {
		err = os.WriteFile(file, []byte(text), 0o644)
	}
	if err != nil {
		return "not recorded (" + err.Error() + ")"
	}
	return committedTweaks(filepath.Dir(fleetFile), file, fmt.Sprintf("%s: tweak %s (%s)", machine, t.Name, by))
}

// committedTweaks commits the tweaks file written and pushes it, and says
// how that went.
func committedTweaks(dir, file, message string) string {
	if !commitTweaks(dir, file, message) {
		return "recorded in " + file
	}
	switch pushTweaks(dir) {
	case "pushed":
		return "recorded in " + file + ", committed and pushed"
	case "failed":
		return "recorded in " + file + " and committed; the push failed (git push in the fleet folder)"
	case "backup":
		return "recorded in " + file + " and committed; its GitHub copy is a backup, pushed when a piece of work is finished"
	}
	return "recorded in " + file + " and committed"
}
