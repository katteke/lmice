package main

// lmice server setup --head NAME: the server as a fleet's head with fewer
// rights than its owner. lmice runs there 24/7 in its own account NAME, without sudo and
// outside the docker group; its root reads come from lmice-probe.service
// (ADR 0123 part a) and the units it may restart are polkit's list (none by
// default). The owner's login stops depending on anything that account, or
// any other, can change: every account's keys move into root's files
// (AuthorizedKeysFile /etc/ssh/authorized_keys/%u, root:root 0644, the old
// keys carried over first), and the owner's admin account takes sudo by its
// password, per terminal, in place of the NOPASSWD rule lmice's admin step
// wrote. So a head taken over through lmice cannot lock the owner out.
//
// Five steps, judged with the others and done on the same yes, last:
// head-account, head-keys (guarded: a fresh login with lmice's key must get
// in within three minutes, else the drop-in is put aside on its own),
// head-probe, head-polkit (only with --restart UNIT) and head-sudo (the very
// last: after it lmice, logged in as the owner's account, has no root there,
// so it waits until every other step is done).

import (
	"cmp"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/probe"
)

//go:embed server-head.sh
var serverHeadScript string

// surfaceRecordFunc is server-setup.sh's surface_record, for lmice's other
// root scripts that change who may log in (keys-only's drop-ins, ssh allow
// and revoke on root's key files): one copy of it, taken from there.
var surfaceRecordFunc = func() string {
	start := strings.Index(serverSetupScript, "surface_record() {")
	end := strings.Index(serverSetupScript[start:], "\n}\n")
	return serverSetupScript[start : start+end+3]
}()

// headKeyFile is the AuthorizedKeysFile the head step gives sshd: root's.
const headKeyFile = "/etc/ssh/authorized_keys/%u"

// headSteps is the head step's parts in the order setup does them.
var headSteps = []string{"head-account", "head-keys", "head-probe", "head-polkit", "head-members", "head-backup", "head-lmice", "head-watch", "head-sudo"}

// ageRecipient is the owner's public half for the head's backup: an age
// X25519 recipient (age1 and 58 more characters of Bech32) or a
// post-quantum one (age1pq1 and 1952 more, age-keygen -pq; age 1.3 and later).
func ageRecipient(r string) bool {
	body, n := strings.TrimPrefix(r, "age1"), 58
	if strings.HasPrefix(r, "age1pq1") {
		body, n = strings.TrimPrefix(r, "age1pq1"), 1952
	}
	return len(body) == n && body != r && bech32Plain.MatchString(body)
}

// bech32Plain: Bech32's 32 characters alone (no b, i, o or 1).
var bech32Plain = regexp.MustCompile(`^[02-9ac-hj-np-z]+$`)

// headGroups are groups that are root or near it: the head is in none.
var headGroups = []string{"sudo", "admin", "wheel", "docker", "root", "adm", "disk", "lxd", "incus-admin", "libvirt"}

// serverUnit is a unit --restart may name.
var serverUnit = regexp.MustCompile(`^[A-Za-z0-9@_.:-]{1,120}\.(service|timer|socket)$`)

// authorizedKeysDropIn: sshd reads every account's keys from root's file.
var authorizedKeysDropIn = sshDropIn{
	file:    "10-lmice-authorized-keys.conf",
	set:     [][2]string{{"AuthorizedKeysFile", headKeyFile}},
	does:    "names other authorized keys files",
	comment: "lmice server setup (%s): every account's keys in root's file for it (/etc/ssh/authorized_keys/USER), so no account changes who logs in as it.",
	mark:    "authorizedkeys",
}

// headFacts is what server-head.sh's head_facts says.
type headFacts struct {
	err string
	// account: "missing", or uid, shell and groups.
	missing bool
	uid     int
	shell   string
	groups  []string
	sudoers []string
	key     string
	// record: the head's name in /etc/linuxmice/head (head-account writes
	// it; a hub with sites lets that account alone reach their SSH, lmice-out).
	record        string
	akf           string
	keys          []headKeys
	probeTimer    bool
	probeGroup    string
	systemd       bool
	probeSrc      string
	polkit        bool
	polkitSum     string
	sudoer        string
	sudoerPW      string
	sudoerGroups  []string
	sudoRules     [][2]string
	sudoerReadOut bool
	// membersList: the hub's members list (/etc/linuxmice/IFACE.members)
	// against its file, "ok" or "stale"; "" without a hub of its own.
	membersList string
	// surfaceRecord: the login surface's record is there (head-watch);
	// backupTo: the recipient in /etc/linuxmice/backup-recipient, and age
	// installed (head-backup).
	// backupOwner: the account in /etc/linuxmice/backup-owner, whose fleet
	// authority the root parts hold.
	surfaceRecord bool
	backupTo      string
	backupOwner   string
	age           bool
	// The head's own lmice (head-lmice): its program (a path, "" without
	// one), fleet folder, linger, Attention's timer, micedale and the GUI
	// as its service; the owner's lmice from its install line ("" when it
	// is none such), whether the owner has micedale, and git.
	headLmice                                          string
	headFleet, headLinger, headAttention, headMicedale bool
	// headFleetKey: the head's fleet key (its public half), which a
	// site's lmice-reader trusts (wg_head_key).
	headFleetKey                bool
	headGUI, ownerMicedale, git bool
	// headTools: the head has the daily update on (lmice-tools.timer),
	// which a head must not (headupdates.go).
	headTools  bool
	ownerLmice string
}

// headKeys: an account's key lines (n) and how many root's file holds (m).
type headKeys struct {
	user string
	n, m int
}

func parseHeadFacts(raw string) headFacts {
	var h headFacts
	for _, kv := range probe.Lines(raw) {
		key, value := kv.Key, kv.Value
		switch key {
		case "head_error":
			h.err = value
		case "head_account":
			if value == "missing" {
				h.missing = true
				continue
			}
			parts := strings.SplitN(value, "|", 3)
			for len(parts) < 3 {
				parts = append(parts, "")
			}
			h.uid, _ = strconv.Atoi(parts[0])
			h.shell = parts[1]
			h.groups = splitList(parts[2])
		case "head_sudoers":
			h.sudoers = append(h.sudoers, value)
		case "head_key":
			h.key = value
		case "head_record":
			h.record = value
		case "akf":
			h.akf = value
		case "keys_user":
			parts := strings.Split(value, "|")
			if len(parts) == 3 {
				k := headKeys{user: parts[0]}
				k.n, _ = strconv.Atoi(parts[1])
				k.m, _ = strconv.Atoi(parts[2])
				h.keys = append(h.keys, k)
			}
		case "probe_timer":
			h.probeTimer = value == "yes"
		case "probe_group":
			h.probeGroup = value
		case "systemd":
			h.systemd = value == "yes"
		case "probe_src":
			if h.probeSrc == "" && strings.HasPrefix(value, "/") {
				h.probeSrc = value
			}
		case "polkit":
			h.polkit = value == "yes"
		case "polkit_sum":
			h.polkitSum = value
		case "sudoer":
			parts := strings.SplitN(value, "|", 3)
			for len(parts) < 3 {
				parts = append(parts, "")
			}
			h.sudoer, h.sudoerPW, h.sudoerGroups, h.sudoerReadOut = parts[0], parts[1], splitList(parts[2]), true
		case "sudo_rule":
			file, kind, _ := strings.Cut(value, "|")
			h.sudoRules = append(h.sudoRules, [2]string{file, kind})
		case "members_list":
			h.membersList = value
		case "surface_record":
			h.surfaceRecord = value == "yes"
		case "backup_to":
			h.backupTo = value
		case "backup_owner":
			h.backupOwner = value
		case "age":
			h.age = value == "yes"
		case "head_lmice":
			h.headLmice = value
		case "owner_lmice":
			h.ownerLmice = value
		case "head_tools":
			h.headTools = value == "yes"
		case "head_fleet", "head_fleetkey", "head_linger", "head_attention", "head_micedale", "head_gui", "owner_micedale", "git":
			yes := value == "yes"
			switch key {
			case "head_fleet":
				h.headFleet = yes
			case "head_fleetkey":
				h.headFleetKey = yes
			case "head_linger":
				h.headLinger = yes
			case "head_attention":
				h.headAttention = yes
			case "head_micedale":
				h.headMicedale = yes
			case "head_gui":
				h.headGUI = yes
			case "owner_micedale":
				h.ownerMicedale = yes
			case "git":
				h.git = yes
			}
		}
	}
	return h
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// headPolkit is the polkit rules file for the head's restarts.
func headPolkit(head string, units []string) string {
	quoted := make([]string, len(units))
	for i, u := range units {
		quoted[i] = strconv.Quote(u)
	}
	return fmt.Sprintf(`// lmice server setup (the head step): the account %s, the fleet's head, may
// restart these units, and nothing else through this file.
polkit.addRule(function (action, subject) {
  if (action.id == "org.freedesktop.systemd1.manage-units" &&
      subject.user == %q &&
      action.lookup("verb") == "restart" &&
      [%s].indexOf(action.lookup("unit")) >= 0) {
    return polkit.Result.YES;
  }
});
`, head, head, strings.Join(quoted, ", "))
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// headSudoer is the owner's admin account the head-sudo step changes:
// --admin, else the account lmice logs in as (not root).
func headSudoer(f serverFacts, o serverOpts) string {
	switch {
	case o.admin != "":
		return o.admin
	case f.head.sudoer != "":
		return f.head.sudoer
	case !f.uid0:
		return f.as
	}
	return ""
}

// judgeHead is the head step's parts; ssh carries its drop-in plan.
func judgeHead(device string, f serverFacts, ssh serverSSH, o serverOpts) []ServerStep {
	h := f.head
	var steps []ServerStep
	add := func(name, state, detail, fix string) {
		steps = append(steps, ServerStep{Name: name, State: state, Detail: detail, Fix: fix})
	}
	setup := "lmice server setup -d " + device + " --head " + o.head
	if h.err != "" {
		add("head-account", "blocked", h.err, "")
		return steps
	}
	sudoer := headSudoer(f, o)

	// head-account
	group := o.head
	accountOK := false
	switch {
	case o.head == f.as || o.head == sudoer:
		add("head-account", "blocked", o.head+" is the account lmice or the owner logs in as with sudo; the head needs one of its own", setup+" with another name, such as lmice")
	case h.missing:
		detail := "no account " + o.head + " yet"
		fix := fmt.Sprintf("add the account %s: a login shell, no password, no sudo, in no group that is root (docker, sudo, adm, ...), recorded as the fleet's head in /etc/linuxmice/head", o.head)
		if o.headKey != "" {
			fix += "; its reach key in /etc/ssh/authorized_keys/" + o.head + " (root:root 0644)"
		}
		add("head-account", "todo", detail, fix)
		accountOK = true
	default:
		if len(h.groups) > 0 {
			group = h.groups[0]
		}
		var near []string
		for _, g := range h.groups {
			if slices.Contains(headGroups, g) {
				near = append(near, g)
			}
		}
		switch {
		case h.uid < 1000 || strings.HasSuffix(h.shell, "/nologin") || strings.HasSuffix(h.shell, "/false"):
			add("head-account", "blocked", fmt.Sprintf("%s is a system account (uid %d, shell %s), and the head logs in with its reach key", o.head, h.uid, h.shell), setup+" with another name")
		case len(near) > 0:
			add("head-account", "blocked", fmt.Sprintf("%s is in the group(s) %s, which are root or near it", o.head, strings.Join(near, ", ")), fmt.Sprintf("by hand, after checking what needs it: sudo gpasswd -d %s %s; setup never takes a right away by itself", o.head, near[0]))
		case len(h.sudoers) > 0:
			add("head-account", "blocked", fmt.Sprintf("%s names %s, so the head would have sudo", strings.Join(h.sudoers, ", "), o.head), "by hand: sudo visudo -f "+h.sudoers[0]+" and take out its line")
		case o.headKey != "" && h.key != "in":
			add("head-account", "todo", fmt.Sprintf("%s has no sudo and is in no group that is root; its reach key is not in /etc/ssh/authorized_keys/%s", o.head, o.head), "add its reach key to /etc/ssh/authorized_keys/"+o.head+" (root:root 0644)")
			accountOK = true
		case h.record != o.head:
			add("head-account", "todo", fmt.Sprintf("%s has no sudo and is in no group that is root; /etc/linuxmice/head does not name it", o.head), "record "+o.head+" as the fleet's head in /etc/linuxmice/head (root:root 0644): on a WireGuard hub with sites, the one account that opens connections to them (to each site's own SSH)")
			accountOK = true
		default:
			add("head-account", "ok", fmt.Sprintf("%s (uid %d) has no sudo and is in no group that is root (%s)", o.head, h.uid, strings.Join(h.groups, ", ")), "")
			accountOK = true
		}
	}

	// head-keys
	switch {
	case ssh.readErr != nil:
		add("head-keys", "blocked", ssh.readErr.Error(), "lmice ssh -d "+device)
	case h.akf == headKeyFile:
		add("head-keys", "ok", fmt.Sprintf("sshd reads every account's keys from root's files (AuthorizedKeysFile %s; %d account(s) with keys)", headKeyFile, len(h.keys)), "")
	case h.akf == "":
		add("head-keys", "blocked", "sshd -T named no AuthorizedKeysFile", "")
	case ssh.akfErr != nil:
		add("head-keys", "blocked", strings.TrimPrefix(ssh.akfErr.Error(), device+": "), "")
	case len(ssh.akfPlan.move) > 0:
		add("head-keys", "blocked", strings.Join(ssh.akfPlan.move, ", ")+" set AuthorizedKeysFile otherwise", "by hand: take that line out, sudo sshd -t, then "+setup+" -y")
	case ssh.akfPlan.unit == sshLaunchd:
		add("head-keys", "blocked", "a Mac's sshd: the head step is for a Linux server", "")
	default:
		var each []string
		for _, k := range h.keys {
			each = append(each, fmt.Sprintf("%s (%d)", k.user, k.n))
		}
		guard := "; a fresh login with lmice's key must get in within 3 minutes, else the drop-in is put aside on its own (lmice-keys-guard.timer)"
		add("head-keys", "todo", fmt.Sprintf("sshd reads keys from %s, which each account can change for itself", h.akf),
			fmt.Sprintf("copy each account's keys into /etc/ssh/authorized_keys/USER (root:root 0644; the home files stay): %s; then %s, checked with sshd -t and sshd -T, %s%s",
				cmp.Or(strings.Join(each, ", "), "no account has keys"), dropInSteps(ssh.akfPlan, nil, "DATE"), dropInReload(ssh.akfPlan), guard))
	}

	// head-probe
	switch {
	case !h.systemd:
		add("head-probe", "blocked", "systemd is not running here, and the probe service is its unit", "")
	case h.probeTimer && h.probeGroup == group:
		add("head-probe", "ok", fmt.Sprintf("lmice-probe.service takes lmice's root reads every 15 minutes for the group %s (no sudoers line)", group), "")
	case !accountOK:
		add("head-probe", "blocked", "the head's account first (head-account)", "")
	case h.probeSrc == "":
		add("head-probe", "blocked", "no lmice-root build here to install the probe service from", "install lmice as "+cmp.Or(sudoer, "the owner's admin account")+" with the install line (its lmice-root comes beside lmice-go; never the head's own, which root would then run), then "+setup+" -y")
	default:
		now := ""
		if h.probeTimer {
			now = fmt.Sprintf(" (now for the group %s)", cmp.Or(h.probeGroup, "not known"))
		}
		add("head-probe", "todo", "lmice's root reads are not taken for "+o.head+now, fmt.Sprintf("install lmice-probe.service from %s: lmice's root reads every 15 minutes in systemd's sandbox, readable by the group %s; no sudoers line", h.probeSrc, group))
	}

	// head-polkit: only when units are named, or the file is there.
	switch {
	case len(o.restart) == 0 && h.polkitSum != "":
		add("head-polkit", "ok", "/etc/polkit-1/rules.d/50-lmice-head.rules is there and kept as it is (--restart UNIT rewrites it)", "")
	case len(o.restart) == 0:
	case sha256Hex(headPolkit(o.head, o.restart)) == h.polkitSum:
		add("head-polkit", "ok", o.head+" may restart "+strings.Join(o.restart, ", ")+" and nothing else (polkit)", "")
	case !h.polkit:
		add("head-polkit", "blocked", "polkit is not installed here", "sudo apt install polkitd, then "+setup+" -y")
	default:
		add("head-polkit", "todo", "the head may restart no unit", fmt.Sprintf("write /etc/polkit-1/rules.d/50-lmice-head.rules: %s may restart %s and nothing else", o.head, strings.Join(o.restart, ", ")))
	}

	// head-members: a hub of its own keeps its members where an account
	// without root reads them (lmice server members, micedale's reach).
	list := "/etc/linuxmice/" + f.private + ".members"
	switch h.membersList {
	case "ok":
		add("head-members", "ok", "lmice server members reads "+list+" without root: names, roles and addresses, no key", "")
	case "stale":
		add("head-members", "todo", "the head has no root to read the hub's file (/etc/wireguard/"+f.private+".conf, root's 0600), and "+list+" is missing, says otherwise or is not root:"+o.head+"'s group 0640", "write "+list+" (root:"+o.head+"'s group 0640) from the hub's file: its comments, sections, Address, ListenPort and AllowedIPs, and per peer whether it has a preshared key, never a line naming a key; lmice server members keeps it current")
	}

	// head-backup: only with --backup-to, or once the file is there. The
	// owner's account is named beside the recipient, so the probe takes the
	// fleet's authority from its home into the root parts.
	recipientOK := func(detail string) {
		if sudoer != "" && h.backupOwner != sudoer {
			add("head-backup", "todo", "the head's backup does not hold "+sudoer+"'s fleet authority and https site list", "write /etc/linuxmice/backup-owner (root:root 0644): "+sudoer+", and the probe's drop-in, so the probe service takes its fleet authority (~/.config/linuxmice/ca, the key included) and https site list (~/.config/linuxmice/https.toml) into the root parts")
			return
		}
		add("head-backup", "ok", detail, "")
	}
	switch {
	case o.backupTo == "" && h.backupTo != "":
		recipientOK("the head's backup is encrypted to " + h.backupTo + " (/etc/linuxmice/backup-recipient, root's; --backup-to replaces it)")
	case o.backupTo == "":
	case o.backupTo == h.backupTo && h.age:
		recipientOK("the head's backup is encrypted to " + h.backupTo + " (/etc/linuxmice/backup-recipient, root's)")
	case !h.probeTimer:
		add("head-backup", "todo", "no recipient for the head's backup yet", fmt.Sprintf("install age, write /etc/linuxmice/backup-recipient (root:root 0644): %s and /etc/linuxmice/backup-owner: %s; the probe service then keeps /etc/wireguard, /etc/linuxmice, /etc/lmice/tls and the owner's fleet authority and https site list encrypted to it", o.backupTo, cmp.Or(sudoer, "the owner's account")))
	default:
		add("head-backup", "todo", "the head's backup is not encrypted to "+o.backupTo, fmt.Sprintf("install age when missing, write /etc/linuxmice/backup-recipient (root:root 0644, the old one kept): %s and /etc/linuxmice/backup-owner: %s; the probe service then keeps /etc/wireguard, /etc/linuxmice, /etc/lmice/tls and the owner's fleet authority and https site list encrypted to it, which the head cannot read", o.backupTo, cmp.Or(sudoer, "the owner's account")))
	}

	// head-lmice: lmice running as the head, in its own home.
	steps = append(steps, judgeHeadLmice(o.head, h, accountOK, sudoer))

	// head-watch: the login surface's first record.
	switch {
	case h.surfaceRecord:
		add("head-watch", "ok", "lmice intrusion compares the login surface (sudoers, root's key files, sshd -T, ufw's SSH rules) with /etc/linuxmice/login-surface, which only root writes; lmice's root steps record their own changes", "")
	case !h.probeTimer && !slices.ContainsFunc(steps, func(s ServerStep) bool { return s.Name == "head-probe" && s.State == "todo" }):
		add("head-watch", "blocked", "the probe service first (head-probe): it reads the surface as root", "")
	default:
		add("head-watch", "todo", "nothing watches who may log in or become root here", "record the login surface as root (/etc/linuxmice/login-surface: hashes of sudoers, root's key files, sshd -T and ufw's SSH rules), so lmice intrusion raises a change nobody made through lmice as critical")
	}

	// head-sudo
	var theirs []string
	own := ""
	for _, r := range h.sudoRules {
		switch r[1] {
		case "nopasswd":
			theirs = append(theirs, r[0])
		case "lmice-nopasswd", "lmice-password":
			own = r[1]
		}
	}
	file := "/etc/sudoers.d/90-lmice-" + sudoer
	switch {
	case sudoer == "":
		add("head-sudo", "blocked", "lmice logs in as root, so it is not known whose sudo is the owner's", setup+" --admin NAME names the owner's admin account")
	case len(theirs) > 0:
		add("head-sudo", "blocked", fmt.Sprintf("%s lets %s use sudo without a password, and lmice did not write it", strings.Join(theirs, ", "), sudoer), "by hand: sudo visudo -f "+theirs[0]+" (NOPASSWD out for "+sudoer+"); setup never changes a sudoers file it did not write")
	case own == "lmice-password":
		add("head-sudo", "ok", fmt.Sprintf("%s's sudo asks for its password, once per terminal (%s)", sudoer, file), "")
	case own == "lmice-nopasswd" && h.sudoerPW != "P":
		add("head-sudo", "blocked", fmt.Sprintf("%s uses sudo without a password (%s) and has no password, so sudo by password would leave it no root", sudoer, file), fmt.Sprintf("in your own terminal on the server: sudo passwd %s (lmice never sees it); then %s -y", sudoer, setup))
	case own == "lmice-nopasswd":
		add("head-sudo", "todo", fmt.Sprintf("%s uses sudo without a password (%s, lmice's admin step), so whatever runs as it is root", sudoer, file), fmt.Sprintf("replace it with sudo by %s's password, once per terminal (timestamp_type=tty), checked with visudo, the old file kept as .bak-DATE; after this, lmice logged in as %s has no root here: a root step is the owner's, sudo -v in their own terminal on the server, then the lmice command in that terminal", sudoer, sudoer))
	case slices.ContainsFunc(h.sudoerGroups, func(g string) bool { return g == "sudo" || g == "wheel" || g == "admin" }):
		add("head-sudo", "ok", sudoer+"'s sudo comes from its group's rule, which asks for its password", "")
	case h.sudoerReadOut:
		add("head-sudo", "warn", sudoer+" has no sudo here", "the owner's root steps need an account with sudo by its password")
	}
	return steps
}

// judgeHeadLmice is the head-lmice step: lmice installed for the head, its
// fleet folder, its timers with linger on and the GUI as its service.
func judgeHeadLmice(head string, h headFacts, accountOK bool, sudoer string) ServerStep {
	step := ServerStep{Name: "head-lmice"}
	var have, missing []string
	for _, c := range []struct {
		ok         bool
		have, miss string
	}{
		{h.headLmice != "", "lmice (" + headBuild(h.headLmice) + ")", "lmice"},
		{h.headFleet, "its fleet folder", "its fleet folder"},
		{h.headLinger, "linger", "linger (its timers and services run with nobody logged in)"},
		{h.headAttention, "Attention's timer", "Attention's and the fleet's timers"},
		{h.headGUI, "the GUI as its service", "the GUI (micedale) as its service"},
		{h.headFleetKey, "its fleet key", "its fleet key (which a site's lmice-reader trusts)"},
	} {
		if c.ok {
			have = append(have, c.have)
		} else {
			missing = append(missing, c.miss)
		}
	}
	// A head never updates itself: it takes a new release on its owner's
	// yes, which its Attention asks for (headupdates.go).
	toolsOff := "as " + head + ": lmice schedules off tools -y (a fleet's head takes a new release on your yes only: its Attention names a newer signed release with the line that installs it)"
	switch {
	case len(missing) == 0 && h.headTools:
		step.State, step.Detail, step.Fix = "todo", head+" updates itself daily (lmice-tools.timer), while a fleet's head must not: a release signed on another machine would reach it within a day", toolsOff
	case len(missing) == 0:
		step.State, step.Detail = "ok", head+" runs lmice in its own account: "+strings.Join(have, ", ")+"; no daily update (it updates on your yes)"
	case !accountOK:
		step.State, step.Detail = "blocked", "the head's account first (head-account)"
	case h.headLmice == "" && h.ownerLmice == "":
		who := cmp.Or(sudoer, "the owner's account")
		step.State, step.Detail, step.Fix = "blocked", "no lmice of "+who+"'s from its install line (~/.local/opt/lmice) to give "+head, "install lmice as "+who+" with the install line (as root on a new server: | sh -s -- --admin "+cmp.Or(sudoer, "NAME")+"), then this again"
	default:
		step.State = "todo"
		step.Detail = head + " lacks " + strings.Join(missing, ", ")
		var fix []string
		if !h.git {
			fix = append(fix, "install git")
		}
		if h.headLmice == "" {
			what := "lmice " + headBuild(h.ownerLmice)
			if h.ownerMicedale {
				what += " and micedale"
			}
			fix = append(fix, "copy "+cmp.Or(sudoer, "the owner")+"'s "+what+" (the builds its install line checked) into "+head+"'s home, with its GitHub releases token when it has one (0600, never shown)")
		}
		if !h.headFleet {
			fix = append(fix, "carry "+cmp.Or(sudoer, "the owner")+"'s fleet folder into "+head+"'s home (its record so far, without its remote), or start one")
		}
		if !h.headLinger {
			fix = append(fix, "turn linger on for "+head)
		}
		if !h.headMicedale && !h.ownerMicedale {
			fix = append(fix, "as "+head+": lmice tools install micedale -y when its fleet file names a release source (github_releases), as nobody here has micedale to copy")
		}
		if !h.headFleetKey {
			fix = append(fix, "make "+head+"'s fleet key as "+head+", as lmice fleet join makes it (ed25519, ~/.local/state/linuxmice/fleet/id_ed25519): a site's lmice-reader trusts it")
		}
		fix = append(fix, "then as "+head+": lmice fleet standalone --gui -y (the fleet file; micedale as its service when installed), lmice schedules on attention -y and on fleet -y; never the daily update (it updates on your yes: its Attention names a newer signed release)")
		if h.headTools {
			fix = append(fix, toolsOff)
		}
		step.Fix = strings.Join(fix, "; ")
	}
	return step
}

// headBuild is a build's version from its program's path
// (HOME/.local/opt/NAME/VERSION/bin/PROGRAM).
func headBuild(path string) string {
	parts := strings.Split(path, "/")
	for i := len(parts) - 1; i >= 2; i-- {
		if parts[i] == "bin" {
			return parts[i-1]
		}
	}
	return path
}

// holdHeadSudo blocks head-sudo while another step is blocked: after it
// lmice has no root on the server to do that step.
func holdHeadSudo(steps []ServerStep) {
	var first []string
	for _, s := range steps {
		if s.State == "blocked" && s.Name != "head-sudo" {
			first = append(first, s.Name)
		}
	}
	for i := range steps {
		if steps[i].Name == "head-sudo" && steps[i].State == "todo" && len(first) > 0 {
			steps[i].State = "blocked"
			steps[i].Detail += "; held: after it lmice has no root here to finish " + strings.Join(first, ", ")
			steps[i].Fix = "the steps named first, then this one"
		}
	}
}

// headVars are the head step's settings for server-head.sh.
func headVars(o serverOpts, sudoer string) []string {
	if o.head == "" {
		return nil
	}
	return []string{"HEAD=" + shellQuote(o.head), "HEAD_KEY=" + shellQuote(o.headKey), "SUDOER=" + shellQuote(sudoer), "BACKUP_TO=" + shellQuote(o.backupTo)}
}

// freshLogin is the machine reached through a new SSH connection, never a
// shared one (a ControlMaster of the person's own SSH config).
func freshLogin(m Machine) Machine {
	if len(m.SSH) > 0 && filepath.Base(m.SSH[0]) == "ssh" {
		m.SSH = append([]string{m.SSH[0], "-o", "ControlMaster=no", "-o", "ControlPath=none"}, m.SSH[1:]...)
	}
	return m
}

// headGuardStop stops the guard over a fresh login: that the login got in
// is the proof lmice's key still works.
const headGuardStop = `s=; [ "$(id -u)" = 0 ] || s="sudo -n"
$s systemctl stop lmice-keys-guard.timer </dev/null && echo "confirmed=yes"
echo "akf=$($s sshd -T 2>/dev/null </dev/null | awk '$1 == "authorizedkeysfile" { print $2 }')"
`

// headApply does the head step's parts that are to do, after the others
// (failed says whether one of those failed: then head-sudo waits).
func headApply(target Machine, this string, f serverFacts, ssh serverSSH, o serverOpts, todo map[string]ServerStep, date string, failedBefore bool, reason func(string) string, recorded *[]Tweak) (done, failed []string) {
	sudoer := headSudoer(f, o)
	run := func(steps []string, extra ...string) (string, error) {
		vars := serverVars("apply", f.private, o.admin, date, steps, append(headVars(o, sudoer), extra...)...)
		out, _, err := scriptOn(target, this, vars+serverHeadScript+serverSetupScript, "", 10*time.Minute)
		if err != nil && out == "" {
			return "", err
		}
		return out, nil
	}
	first := []string{}
	var extra []string
	for _, name := range []string{"head-account", "head-probe", "head-polkit", "head-members", "head-backup", "head-lmice"} {
		if _, ok := todo[name]; ok {
			first = append(first, name)
		}
	}
	if slices.Contains(first, "head-probe") {
		extra = append(extra, "PROBE_SRC="+shellQuote(f.head.probeSrc), "PROBE_INSTALL="+base64.StdEncoding.EncodeToString([]byte(probeInstallScript())))
	}
	// A hub with sites lets the head alone open connections to them (their SSH)
	// (lmice-out): head-account records the head and loads the hub's rules
	// with it, as its account may be new in this run.
	if slices.Contains(first, "head-account") && f.wgMode() && f.hub.file && len(f.hub.sites()) > 0 {
		h := f.hub
		h.head = o.head
		extra = append(extra, "WG_RULES="+base64.StdEncoding.EncodeToString([]byte(serverWGRules(f.private, h, f.publicIf))))
	}
	if slices.Contains(first, "head-polkit") {
		extra = append(extra, "POLKIT="+base64.StdEncoding.EncodeToString([]byte(headPolkit(o.head, o.restart))))
	}
	accountFailed := false
	if len(first) > 0 {
		out, err := run(first, extra...)
		if err != nil {
			failed = append(failed, err.Error())
			return done, failed
		}
		d, fl := serverApplied(target.ID, out, f.private, reason)
		done, failed = append(done, d...), append(failed, fl...)
		done = append(done, headSaid(out)...)
		accountFailed = slices.ContainsFunc(fl, func(s string) bool { return strings.HasPrefix(s, "head-account") })
	}
	if _, ok := todo["head-keys"]; ok && !accountFailed {
		d, err := headKeysApply(target, this, ssh.akfPlan, date, reason("head-keys"), run)
		if err != nil {
			failed = append(failed, "head-keys: "+err.Error())
		} else {
			done = append(done, d)
		}
	}
	// The keys head-keys carried, recorded in the head's keys.toml as each
	// account's login, so its own Attention never calls one nobody's (a
	// head's first read can come before head-keys, from the GUI's start).
	_, keysTodo := todo["head-keys"]
	_, lmiceTodo := todo["head-lmice"]
	if (keysTodo || lmiceTodo) && !slices.ContainsFunc(failed, func(s string) bool { return strings.HasPrefix(s, "head-keys") || strings.HasPrefix(s, "head-lmice") }) {
		if d := headKnowKeys(target, this, o.head, date); d != "" {
			done = append(done, d)
		}
	}
	if _, ok := todo["head-watch"]; ok && len(failed) == 0 {
		out, err := run([]string{"head-watch"})
		if err != nil {
			failed = append(failed, "head-watch: "+err.Error())
		} else {
			d, fl := serverApplied(target.ID, out, f.private, reason)
			done, failed = append(done, d...), append(failed, fl...)
		}
	}
	// The head's own record: this run's tweaks noted in its fleet folder,
	// while lmice still has root here to run its lmice (before head-sudo).
	if len(*recorded) > 0 {
		if d := headNote(target, this, o.head, *recorded); d != "" {
			done = append(done, d)
		}
		*recorded = nil
	}
	if _, ok := todo["head-sudo"]; ok {
		if failedBefore || len(failed) > 0 {
			failed = append(failed, "head-sudo: not done, since another step failed: lmice keeps its root here until they are done")
			return done, failed
		}
		// Its own tweak is noted in the head's folder by the same root
		// shell that makes the change, as lmice has no root after it.
		file := "/etc/sudoers.d/90-lmice-" + sudoer
		t, _ := headTweak("head-sudo", []string{file, "the NOPASSWD rule before it kept beside as .bak-" + date}, []string{file})
		t.Why, t.Since = reason("head-sudo"), date
		out, err := run([]string{"head-sudo"}, "HEAD_SUDO_NOTE="+shellQuote(headNoteScript(o.head, []Tweak{t})))
		if err != nil {
			failed = append(failed, "head-sudo: "+err.Error())
			return done, failed
		}
		d, fl := serverApplied(target.ID, out, f.private, reason)
		done, failed = append(done, d...), append(failed, fl...)
		if d := headNoted(strings.NewReplacer("head_noted=", "noted=", "head_note_failed=", "failed=").Replace(out), o.head); d != "" {
			done = append(done, d)
		}
	}
	return done, failed
}

// headNote notes the tweaks in the head's own fleet folder through its own
// lmice (lmice tweaks note, run as the head by root), so Attention on the
// head knows what setup changed; nothing when the head has no lmice or
// fleet folder yet. One line for the done list.
func headNote(target Machine, this, head string, tweaks []Tweak) string {
	out, _, err := scriptOn(target, this, headNoteScript(head, tweaks), "", 2*time.Minute)
	if err != nil && out == "" {
		return "the head's own record: not noted (" + err.Error() + ")"
	}
	return headNoted(out, head)
}

// headNoted is headNoteScript's answer (noted=, failed=) as one line for
// the done list; "" when it noted nothing.
func headNoted(out, head string) string {
	var noted, failed []string
	for _, line := range rustLines(out) {
		if v, ok := strings.CutPrefix(line, "noted="); ok {
			noted = append(noted, v)
		} else if v, ok := strings.CutPrefix(line, "failed="); ok {
			failed = append(failed, v)
		}
	}
	if len(noted) == 0 && len(failed) == 0 {
		return ""
	}
	text := "the head's own record: " + cmp.Or(strings.Join(noted, ", "), "nothing") + " noted in " + head + "'s fleet folder"
	if len(failed) > 0 {
		text += "; not noted: " + strings.Join(failed, "; ") + " (lmice tweaks note NAME -d DEVICE -y, run as " + head + ")"
	}
	return text
}

// headNoteScript is headNote's script: one lmice tweaks note per tweak, run
// as the head, every value quoted.
func headNoteScript(head string, tweaks []Tweak) string {
	var b strings.Builder
	fmt.Fprintf(&b, "HEAD=%s\n", shellQuote(head))
	b.WriteString(`s=; [ "$(id -u)" = 0 ] || s="sudo -n"
hh=$(getent passwd "$HEAD" | cut -d: -f6)
$s test -x "$hh/.local/bin/lmice" </dev/null && $s test -d "$hh/.config/linuxmice/fleet/.git" </dev/null || { echo "skipped=yes"; exit 0; }
me=$(hostname | cut -d. -f1)
t=$(mktemp) || exit 1
trap 'rm -f "$t"' 0
note() {
  n=$1; shift
  if $s runuser -u "$HEAD" -- env -i HOME="$hh" USER="$HEAD" LOGNAME="$HEAD" LANG=C.UTF-8 PATH="$hh/.local/bin:/usr/local/bin:/usr/bin:/bin" sh -c 'cd && lmice tweaks note "$@" -y' sh "$n" -d "$me" "$@" </dev/null >"$t" 2>&1; then echo "noted=$n"; else echo "failed=$n: $(grep -v '^[[:space:]]*$' "$t" | tail -n 1 | cut -c1-200)"; fi
}
`)
	for _, t := range tweaks {
		if !cli.PlainName(t.Name) {
			continue
		}
		args := []string{shellQuote(t.Name)}
		for _, kv := range [][2]string{{"--what", t.What}, {"--why", t.Why}, {"--since", t.Since}} {
			if kv[1] != "" {
				args = append(args, kv[0], shellQuote(kv[1]))
			}
		}
		for _, p := range t.Paths {
			// lmice tweaks note takes a path in its own home as ~/...
			if rest, ok := strings.CutPrefix(p, "/home/"+head+"/"); ok {
				p = "~/" + rest
			}
			args = append(args, "--path", shellQuote(p))
		}
		b.WriteString("note " + strings.Join(args, " ") + "\n")
	}
	return b.String()
}

// headKnowKeys records, in the head's own keys.toml (through its lmice,
// run as the head by root), each key in root's files for the accounts as
// that account's login on this server; a key keys.toml already names keeps
// its holder. One line for the done list, "" when nothing was new.
func headKnowKeys(target Machine, this, head, date string) string {
	out, _, err := scriptOn(target, this, headKnowKeysScript(head, date), "", 2*time.Minute)
	if err != nil && out == "" {
		return "the head's keys.toml: not recorded (" + err.Error() + ")"
	}
	return headKnew(out, head)
}

// headKnew is headKnowKeysScript's answer (known=FP|ACCOUNT, failed=) as
// one line for the done list.
func headKnew(out, head string) string {
	var known, failed []string
	for _, line := range rustLines(out) {
		if v, ok := strings.CutPrefix(line, "known="); ok {
			fp, user, _ := strings.Cut(v, "|")
			known = append(known, fp+" ("+user+")")
		} else if v, ok := strings.CutPrefix(line, "failed="); ok {
			failed = append(failed, v)
		}
	}
	if len(known) == 0 && len(failed) == 0 {
		return ""
	}
	text := "the head's keys.toml: " + cmp.Or(strings.Join(known, ", "), "nothing") + " recorded as each account's login"
	if len(failed) > 0 {
		text += "; not recorded: " + strings.Join(failed, "; ") + " (lmice intrusion known FINGERPRINT --holder 'WHOSE' -y, run as " + head + ")"
	}
	return text
}

// headKnowKeysScript is headKnowKeys' script. KEYDIR stands in for root's
// key folder in tests.
func headKnowKeysScript(head, date string) string {
	return fmt.Sprintf("HEAD=%s\nDATE=%s\n", shellQuote(head), shellQuote(date)) + `s=; [ "$(id -u)" = 0 ] || s="sudo -n"
kd=${KEYDIR:-/etc/ssh/authorized_keys}
hh=$(getent passwd "$HEAD" | cut -d: -f6)
[ -n "$hh" ] && $s test -x "$hh/.local/bin/lmice" </dev/null && $s test -d "$hh/.config/linuxmice/fleet/.git" </dev/null || { echo "skipped=yes"; exit 0; }
kt=$hh/.config/linuxmice/fleet/keys.toml
me=$(hostname | cut -d. -f1)
t=$(mktemp) || exit 1
trap 'rm -f "$t"' 0
for f in "$kd"/*; do
  u=${f##*/}
  case "$u" in ''|*[!A-Za-z0-9._-]*|*.bak-*|*.new) continue ;; esac
  [ -f "$f" ] || continue
  for fp in $(ssh-keygen -lf "$f" 2>/dev/null </dev/null | awk '{ print $2 }'); do
    case "$fp" in SHA256:*) ;; *) continue ;; esac
    $s grep -qF "\"$fp\"" "$kt" 2>/dev/null </dev/null && continue
    if $s runuser -u "$HEAD" -- env -i HOME="$hh" USER="$HEAD" LOGNAME="$HEAD" LANG=C.UTF-8 PATH="$hh/.local/bin:/usr/local/bin:/usr/bin:/bin" sh -c 'cd && lmice intrusion known "$@" -y' sh "$fp" --holder "$u's login on $me (in $f when lmice server setup's head step carried it, $DATE)" </dev/null >"$t" 2>&1; then
      echo "known=$fp|$u"
    else
      echo "failed=$fp: $(grep -v '^[[:space:]]*$' "$t" | tail -n 1 | cut -c1-200)"
    fi
  done
done
`
}

// headSaid is what the head's own lmice said in head-lmice (head_said=).
func headSaid(out string) []string {
	var said []string
	for _, line := range rustLines(out) {
		if v, ok := strings.CutPrefix(line, "head_said="); ok {
			said = append(said, "head-lmice, as the head: "+v)
		}
	}
	return said
}

// headKeysApply carries every account's keys into root's files (with the
// guard armed when lmice comes in over SSH), puts the drop-in in place
// (checked with sshd -t and -T, put back when either disagrees), then
// stops the guard over a fresh login; it records the tweak.
func headKeysApply(target Machine, this string, plan keysOnlyPlan, date, why string, run func([]string, ...string) (string, error)) (string, error) {
	remote := target.ID != this
	guard := "GUARD=0"
	if remote {
		guard = "GUARD=1"
	}
	out, err := run([]string{"head-keys"}, guard, "AKF_DROPIN="+shellQuote(plan.dropIn), "AKF_UNIT="+shellQuote(plan.unit))
	if err != nil {
		return "", err
	}
	var wrote []string
	for _, kv := range probe.LinesWithBareKeys(out) {
		key, value := kv.Key, kv.Value
		switch key {
		case "failed":
			_, w, _ := strings.Cut(value, "|")
			return "", fmt.Errorf("%s (nothing of sshd's changed)", w)
		case "wrote":
			wrote = append(wrote, value)
		}
	}
	if !strings.Contains(out, "carried=head-keys") {
		return "", fmt.Errorf("the keys were not confirmed carried: %s", cmp.Or(lastLine(out), "no answer"))
	}
	answer, _, err := scriptOn(target, this, keysOnlyScript(plan, date), "", 60*time.Second)
	if err != nil {
		return "", fmt.Errorf("%v (the keys are carried; the guard puts any drop-in aside in 3 minutes)", err)
	}
	if e := lineValues(answer)["error"]; e != "" {
		return "", fmt.Errorf("%s (the keys are carried, sshd unchanged)", e)
	}
	if lineValues(answer)[authorizedKeysDropIn.mark] == "" {
		return "", fmt.Errorf("%s was not confirmed: %s", plan.dropIn, cmp.Or(lastLine(answer), "no answer"))
	}
	how := "lmice runs on the server itself, so no fresh login was tried: open a second SSH session before closing this one"
	if remote {
		check, err := runProbe(freshLogin(target), this, headGuardStop, 30*time.Second)
		v := lineValues(check)
		if err != nil || v["confirmed"] != "yes" {
			return "", fmt.Errorf("a fresh login with lmice's key did not get in or could not stop the guard (%v): the guard puts %s aside within 3 minutes and reloads sshd, so every login is as before", cmp.Or(fmt.Sprint(err), lastLine(check)), plan.dropIn)
		}
		if v["akf"] != headKeyFile {
			return "", fmt.Errorf("after the reload sshd -T says AuthorizedKeysFile %s", cmp.Or(v["akf"], "nothing"))
		}
		how = "a fresh login with lmice's key got in and stopped the guard"
	}
	t := Tweak{
		Name:  "ssh-authorized-keys",
		What:  fmt.Sprintf("sshd reads every account's keys from root's file for it (AuthorizedKeysFile %s in %s, lmice server setup's head step), so no account changes who logs in as it; the keys of each account's own files carried over first: %s", headKeyFile, plan.dropIn, cmp.Or(strings.Join(wrote, ", "), "already there")),
		Why:   why,
		Since: date,
		Paths: []string{plan.dropIn, "/etc/ssh/authorized_keys"},
	}
	return fmt.Sprintf("head-keys (%s; tweak %s %s)", how, t.Name, serverSave(target.ID, t, "lmice server setup", true)), nil
}

// headTweak is the record of the head step's other parts.
func headTweak(step string, files []string, paths []string) (Tweak, bool) {
	list := strings.Join(files, ", ")
	switch step {
	case "head-account":
		return Tweak{Name: "head-account", What: "the fleet's head runs in its own account, with no password, no sudo and in no group that is root (lmice server setup's head step): " + cmp.Or(list, "the account was there"), Paths: append([]string{"/etc/passwd"}, paths...)}, true
	case "head-probe":
		return Tweak{Name: "lmice-probe", What: "lmice-probe.service: lmice's root reads every 15 minutes in systemd's sandbox for the head's group, no sudoers line (lmice server setup's head step): " + list, Paths: paths}, true
	case "head-members":
		return Tweak{Name: "wireguard-members", What: "the WireGuard hub's members (names, roles, addresses; no key) in a list every account may read, so the fleet's head without root and micedale's reach know who holds an address (lmice server setup's head step; lmice server members keeps it current): " + list, Paths: paths}, true
	case "head-lmice":
		return Tweak{Name: "head-lmice", What: "the fleet's head runs lmice in its own account (lmice server setup's head step): the owner's builds from its install line copied into its home, its fleet folder, linger on, Attention's and the fleet's timers, the GUI as its service when installed: " + cmp.Or(list, "already there"), Paths: paths}, true
	case "head-polkit":
		return Tweak{Name: "head-polkit", What: "polkit lets the fleet's head restart the units it names and nothing else (lmice server setup's head step): " + list, Paths: paths}, true
	case "head-watch":
		return Tweak{Name: "login-surface", What: "the login surface's record: hashes of sudoers, root's key files, sshd -T and ufw's SSH rules, written as root by lmice-probe login-surface record after each of lmice's own changes; lmice intrusion raises any other change as critical (lmice server setup's head step): " + list, Paths: []string{"/etc/linuxmice/login-surface"}}, true
	case "head-backup":
		return Tweak{Name: "head-backup-recipient", What: "the owner's age recipient and account for the head's backup, root's, and age installed; the probe service keeps /etc/wireguard, /etc/linuxmice, /etc/lmice/tls and the owner's fleet authority and https site list encrypted to it (lmice server setup's head step): " + list, Paths: []string{"/etc/linuxmice/backup-recipient", "/etc/linuxmice/backup-owner", "/etc/systemd/system/lmice-probe.service.d/backup-owner.conf"}}, true
	case "head-sudo":
		return Tweak{Name: "server-admin", What: "the owner's admin account takes sudo by its own password, once per terminal (timestamp_type=tty), in place of the NOPASSWD rule of the admin step (lmice server setup's head step): " + list, Paths: paths}, true
	}
	return Tweak{}, false
}
