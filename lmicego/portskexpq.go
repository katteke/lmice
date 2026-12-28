// The links of lmice ports kex beyond TLS, SSH and Tailscale (portskex.go):
// WireGuard members, git remotes, age at rest and the signature keys, the
// daily answer Attention reads, and Attention's pq source.
//
//   - WireGuard: each member of a lmice server hub (lmice server members'
//     answer, read on this machine when it is a hub, on each server lmice
//     reaches, and on each fleet's head over its reach line): pq when its
//     peer has a preshared key (WireGuard's post-quantum layer), classical
//     when not, unknown when the members list read without root does not
//     say. No key is ever read: the hub says only whether one is there.
//   - git: each checkout of this device (the fleet file's or lmice.toml's
//     checkouts) and its remotes. An https remote's host is dialled as a
//     TLS link, once per host; an ssh remote is read like every SSH link;
//     http:// and git:// are plain.
//   - age at rest: per vault, whether its key and entries are on a classical
//     recipient and whether lmice setup save's copy holds it off this
//     machine (its vault/ folder). A classical vault copied off the machine
//     is critical: a future quantum computer derives the X25519 key from
//     the copied V.pub and opens every entry without the passphrase. The
//     backup recipient (vault.toml) is classical, warn when its stanza is in
//     entries copied off the machine; the newest pulled copy of a head's
//     backup (lmice server backup pull) says what its recipient is.
//   - signature: the SSH host keys the servers offer (their KEXINIT), the
//     user keys lmice uses (the fleet key, each reach key), lmice's release
//     key and each hub's WireGuard identities; classical-signature, info
//     only and never in the exit.
package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"linuxmice/lmicego/internal/agefile"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fileops"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/vault"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// kexSignatureNote is what every signature link says.
const kexSignatureNote = "neither OpenSSH nor WireGuard has a post-quantum signature yet, and harvest-now-decrypt-later does not apply to signatures: a recorded session cannot be forged afterwards, so a signature key needs replacing before a quantum computer exists, not now"

// kexRekeyFix is the fix of a sealed vault on a classical key;
// kexRekeyFixSeveral the fix of each when several are (one run, one new
// passphrase for all); kexRekeyFixPlain a plain vault's, which has no
// passphrase to make.
const (
	kexRekeyFix        = "lmice vault rekey %s --pq --generate -y, at your own terminal: its key becomes an age1pq1 key and every entry is encrypted to it again"
	kexRekeyFixSeveral = "lmice vault rekey %s --pq --generate -y, at your own terminal: one run for these vaults, age asks each one's current passphrase once and lmice makes one new passphrase for all; each key becomes an age1pq1 key and every entry is encrypted to it again"
	kexRekeyFixPlain   = "lmice vault rekey %s --pq -y: its key becomes an age1pq1 key, plain as before (no passphrase), and every entry is encrypted to it again"
)

// kexHeadBackupFix is the fix of a head's backup on an X25519 recipient. A
// vault's key is not offered for it: the head step runs on the head, where
// the owner's vaults are not, and a rekey of the vault would leave the
// head encrypting to a key the rekey tells the owner to remove.
// kexCopyFix is the fix when only lmice setup save's copy is classical:
// the vault here is post-quantum already, and a save puts it over the copy.
const kexCopyFix = "lmice setup save -y: the vault on this machine is post-quantum already (its key and every entry); the copy off it is from before, and a save replaces it"

const kexHeadBackupFix = "a post-quantum recipient for the head's backup, named on the head: lmice server setup --head NAME --backup-to AGE1PQ1... -y (age 1.3.0 or later on both machines); a key made already with age-keygen -pq needs no new one and no passphrase: age-keygen -y KEYFILE prints its age1pq1... public half"

// kexVaultPlain: vault v's key is plain on disk here (no passphrase), so
// its rekey makes no passphrase.
func kexVaultPlain(v string) bool {
	return vault.Exists(vault.KeyPath(v)) && !vault.Exists(vault.WrappedPath(v))
}

// --- WireGuard ------------------------------------------------------------

// kexWireGuard are the hubs' members lists lmice reaches, with notes for
// what was not read; a variable the tests replace (they reach no device).
var kexWireGuard = func(this string, asked []Machine) ([]ServerMembersReport, []string) {
	var hubs []ServerMembersReport
	var notes []string
	seen := map[string]bool{}
	add := func(r ServerMembersReport) {
		if r.Device != "" && !seen[r.Device] {
			seen[r.Device] = true
			hubs = append(hubs, r)
		}
	}
	fromFacts := func(m Machine) {
		f, err := serverMembersRead(m, this, serverWGIface, true)
		if err != nil {
			// A server with no WireGuard network of its own has no members:
			// nothing to say. Anything else is a note.
			if !strings.Contains(err.Error(), "has no WireGuard network of its own") && !strings.Contains(err.Error(), "is a member of") {
				notes = append(notes, "WireGuard members of "+m.ID+" were not read: "+firstLine(err.Error()))
			}
			return
		}
		add(ServerMembersReport{Schema: serverMembersSchema, Device: m.ID, Private: serverWGIface, Hub: f.hub.address, Port: f.hub.port, Members: f.hub.members})
	}
	for _, m := range asked {
		switch {
		case m.Refused != "" || m.Offline != "" || m.Windows:
		case m.ID == this && !platform.NativeWindows && fileThere("/etc/linuxmice/"+serverWGIface+".members"):
			// This machine is a hub (a fleet's head reads its list).
			fromFacts(m)
		case m.ID != this && m.Kind == "server":
			fromFacts(m)
		}
	}
	fleets, err := reachFleets()
	if err != nil {
		notes = append(notes, "the fleets this machine reaches were not read: "+firstLine(err.Error()))
	}
	for _, f := range fleets {
		var buf bytes.Buffer
		err := reachCapture(f, []string{"server", "members", "-o", "json"}, &buf)
		var r ServerMembersReport
		if jerr := json.Unmarshal(buf.Bytes(), &r); jerr != nil || r.Schema != serverMembersSchema {
			why := "its answer was no members list"
			if err != nil {
				why = firstLine(err.Error())
			}
			notes = append(notes, "WireGuard members of "+f.label()+"'s head were not read: "+why)
			continue
		}
		add(r)
	}
	return hubs, notes
}

// wireguardLinks are one link per member of each hub, and one signature
// link per hub for its WireGuard identities.
func wireguardLinks(this string, all []Machine, hubs []ServerMembersReport) []KexLink {
	windows := map[string]bool{}
	for _, m := range all {
		windows[m.ID] = m.Windows
	}
	if platform.NativeWindows {
		windows[this] = true
	}
	var out []KexLink
	for _, h := range hubs {
		private := cmp.Or(h.Private, serverWGIface)
		for _, m := range h.Members {
			l := KexLink{Kind: "wireguard", Device: m.Name, Target: fmt.Sprintf("%s %s %s", h.Device, private, m.Address), Source: "lmice server members on " + h.Device}
			switch {
			case m.PresharedKey == nil:
				l.Verdict = kexUnknown
				l.Detail = fmt.Sprintf("%s's members list (read without root) does not say whether %s's peer has a preshared key: the head's setup on %s reports the list stale and writes it anew, with that, on its yes", h.Device, m.Name, h.Device)
			case *m.PresharedKey:
				l.Verdict, l.Group = kexPQ, "X25519 + preshared key"
				l.Detail = fmt.Sprintf("%s's peer on %s has a preshared key (WireGuard's post-quantum layer) mixed into its X25519 handshake", m.Name, h.Device)
			default:
				l.Verdict, l.Group = kexClassical, "X25519"
				l.Detail = fmt.Sprintf("%s's peer on %s has no preshared key: its handshake is X25519 alone", m.Name, h.Device)
				l.Fix = fmt.Sprintf("lmice server members psk %s -y, in your own terminal on %s as its owner (it shows the new key once)", m.Name, h.Device)
				switch {
				case windows[m.Name]:
					// lmice server join --psk makes the key on the PC, sends
					// it to the hub and puts it in the tunnel.
					l.Fix = fmt.Sprintf("lmice server join --psk USER@%s -y on %s (Windows asks first; the key is made there, sent to the hub on SSH's standard input and put in the tunnel, shown nowhere); by hand: lmice server members psk %s -y in your own terminal on %s as its owner, then the PresharedKey line under PublicKey in the tunnel's [Peer] in WireGuard's window on %s", h.Device, m.Name, m.Name, h.Device, m.Name)
				case m.Role == "site":
					l.Fix += fmt.Sprintf(", then the line in %s's /etc/wireguard/%s.conf, as the command says", m.Name, private)
				default:
					l.Fix += ", then the line in " + m.Name + "'s WireGuard app (Edit, under PublicKey in its [Peer])"
				}
			}
			out = append(out, l)
		}
		out = append(out, KexLink{Kind: "signature", Device: h.Device, Target: h.Device + " " + private, Source: "lmice server members on " + h.Device, Verdict: kexSignature, Group: "Curve25519 static keys",
			Detail: fmt.Sprintf("the WireGuard identities of %s and its %d member(s) are Curve25519 static keys, which authenticate each handshake; %s", h.Device, len(h.Members), kexSignatureNote)})
	}
	return out
}

// --- git remotes ----------------------------------------------------------

// kexRemote is one remote of one checkout.
type kexRemote struct {
	Checkout, URL string
}

// kexGitRemotes are this device's checkouts' remotes (the fleet file's or
// lmice.toml's checkouts), read with git config; a variable the tests
// replace.
var kexGitRemotes = func(this string) ([]kexRemote, []string) {
	paths, err := checkoutsOf(this)
	if err != nil {
		return nil, []string{"no git remote was read: " + firstLine(err.Error())}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, []string{"no git remote was read: " + err.Error()}
	}
	var out []kexRemote
	var notes []string
	for _, p := range paths {
		dir := originDir(home, p)
		if !fileops.IsDir(dir) {
			continue
		}
		text, err := originGit(dir, "config", "--get-regexp", `^remote\..*\.url$`)
		if err != nil && text == "" {
			continue // no remote at all: git config exits 1
		}
		for _, line := range strings.Split(text, "\n") {
			if _, u, ok := strings.Cut(strings.TrimSpace(line), " "); ok {
				out = append(out, kexRemote{Checkout: p, URL: strings.TrimSpace(u)})
			}
		}
	}
	return out, notes
}

// gitRemoteTarget is what a remote's address reaches: kind git and HOST:PORT
// for https, plain and HOST for http:// and git://, ssh and the arguments
// ssh -G resolves for ssh:// and USER@HOST:PATH; false for a local path or
// file://. A host that starts with "-" is no host: a remote is written by
// whoever made the checkout, and ssh://-Fevil/x would reach ssh -G as its
// option -Fevil; ssh's arguments end in "--" and the host besides.
func gitRemoteTarget(remote string) (kind, target string, sshArgs []string, ok bool) {
	remote = strings.TrimSpace(remote)
	if i := strings.Index(remote, "://"); i > 0 {
		u, err := url.Parse(remote)
		if err != nil || u.Hostname() == "" || strings.HasPrefix(u.Hostname(), "-") {
			return "", "", nil, false
		}
		switch strings.ToLower(u.Scheme) {
		case "https":
			port := u.Port()
			if port == "" {
				port = "443"
			}
			return "git", net.JoinHostPort(u.Hostname(), port), nil, true
		case "http", "git":
			return kexPlain, u.Host, nil, true
		case "ssh", "git+ssh", "ssh+git":
			args := []string{}
			if u.Port() != "" {
				args = append(args, "-p", u.Port())
			}
			return "ssh", "", append(args, "--", u.Hostname()), true
		}
		return "", "", nil, false
	}
	// scp's form, [USER@]HOST:PATH: a colon before any slash, and a host
	// longer than a Windows drive letter.
	before, _, found := strings.Cut(remote, ":")
	if !found || strings.Contains(before, "/") || strings.Contains(before, `\`) {
		return "", "", nil, false
	}
	host := before
	if _, h, at := strings.Cut(before, "@"); at {
		host = h
	}
	if len(host) < 2 || strings.HasPrefix(host, "-") {
		return "", "", nil, false
	}
	return "ssh", "", []string{"--", host}, true
}

// gitLinks are the remotes' hosts, each once, with the checkouts that use
// it in its source.
func gitLinks(remotes []kexRemote) []KexLink {
	type group struct {
		link      KexLink
		checkouts []string
	}
	var order []string
	groups := map[string]*group{}
	addTo := func(key string, l KexLink, checkout string) {
		g, ok := groups[key]
		if !ok {
			g = &group{link: l}
			groups[key] = g
			order = append(order, key)
		}
		name := filepath.Base(strings.TrimRight(filepath.ToSlash(checkout), "/"))
		if !slices.Contains(g.checkouts, name) {
			g.checkouts = append(g.checkouts, name)
		}
	}
	for _, r := range remotes {
		kind, target, args, ok := gitRemoteTarget(r.URL)
		if !ok {
			continue
		}
		switch kind {
		case "git":
			addTo("git "+target, KexLink{Kind: "git", Target: target,
				Fix: "the host's TLS takes no X25519MLKEM768, which only its owner can change: a remote over SSH instead (lmice checkouts origin switches the checkouts; lmice github keys sets GitHub's key) uses SSH's post-quantum key exchange where both ends offer one"}, r.Checkout)
		case kexPlain:
			addTo("plain "+target, KexLink{Kind: "git", Target: target, Verdict: kexPlain, Detail: target + ": the remote is http:// or git://, without TLS",
				Fix: "an https or SSH remote (git remote set-url)"}, r.Checkout)
		case "ssh":
			config, err := kexSSHConfig(args)
			address, why := sshAddress(config)
			switch {
			case err != nil:
				host := args[len(args)-1]
				addTo("ssh? "+host, KexLink{Kind: "ssh", Target: host, Verdict: kexUnreachable, Detail: "ssh -G did not read its settings: " + firstLine(err.Error())}, r.Checkout)
			case address == "":
				host := args[len(args)-1]
				addTo("ssh? "+host, KexLink{Kind: "ssh", Target: host, Verdict: kexUnreachable, Detail: host + ": " + why}, r.Checkout)
			default:
				addTo("ssh "+address, KexLink{Kind: "ssh", Target: address}, r.Checkout)
			}
		}
	}
	var out []KexLink
	for _, key := range order {
		g := groups[key]
		names := g.checkouts
		more := ""
		if len(names) > 3 {
			more = fmt.Sprintf(" and %d more", len(names)-3)
			names = names[:3]
		}
		g.link.Source = fmt.Sprintf("the git remote of %d checkout(s): %s%s", len(g.checkouts), strings.Join(names, ", "), more)
		out = append(out, g.link)
	}
	return out
}

// --- age at rest ----------------------------------------------------------

// kexVaultState is one vault at rest: its public key, how many of its
// entries carry a classical stanza, and where a copy off this machine is.
type kexVaultState struct {
	// Recipient is V.pub's age recipient, "" when there is none.
	Recipient string
	// Entries and Classical: the entries read (the copy's where it is
	// copied, else this machine's) and how many have an X25519 stanza.
	Entries, Classical int
	// Copied is the vault's folder in lmice setup save's copy, "" when it
	// is not copied off this machine.
	Copied string
	// LocalPQ: where it is copied, this machine's own vault is
	// post-quantum throughout (its V.pub age1pq1, no entry with an X25519
	// stanza), so only the copy is behind and a save replaces it.
	LocalPQ bool
}

// kexVaultCopyDir is lmice setup save's copy folder ("" for none); a
// variable the tests replace.
var kexVaultCopyDir = func() string { return setupCopyDir(platform.DeviceName("")) }

// readPub is an age recipient file's recipient, "" when it holds none.
func readPub(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if r := strings.TrimSpace(string(raw)); strings.HasPrefix(r, "age1") && !strings.ContainsAny(r, " \n\t") {
		return r
	}
	return ""
}

// kexVaultAtRest are this machine's vaults and those in lmice setup save's
// copy, at rest; a variable the tests replace.
var kexVaultAtRest = func() map[string]kexVaultState {
	out := map[string]kexVaultState{}
	names := map[string]bool{}
	if c, err := vault.ReadConfig(); err == nil {
		for _, v := range c.Vaults {
			names[v] = true
		}
	}
	if entries, err := os.ReadDir(vault.KeyDir()); err == nil {
		for _, e := range entries {
			if v, ok := strings.CutSuffix(e.Name(), ".pub"); ok && vault.Plain(v) {
				names[v] = true
			}
		}
	}
	copyVaults := ""
	if dir := kexVaultCopyDir(); dir != "" {
		copyVaults = filepath.Join(dir, setupVaultFolder)
		for _, v := range vaultsInCopy(copyVaults) {
			names[v] = true
		}
	}
	for v := range names {
		st := kexVaultState{Recipient: readPub(filepath.Join(vault.KeyDir(), v+".pub"))}
		if copyVaults != "" {
			st.Copied = vaultCopyOf(copyVaults, v)
		}
		if st.Copied != "" {
			st.LocalPQ = strings.HasPrefix(st.Recipient, "age1pq1") && vault.LocalClassical(v) == 0
			// What is off the machine is what counts.
			st.Entries, st.Classical = agefile.CountEntries(filepath.Join(st.Copied, "data"))
			if r := readPub(filepath.Join(st.Copied, v+".pub")); r != "" {
				st.Recipient = r
			}
		} else {
			st.Entries, st.Classical = agefile.CountEntries(vault.DataDir(v))
		}
		out[v] = st
	}
	return out
}

// kexHeadCopy is the newest pulled copy of a fleet's head backup and its
// age stanzas' types.
type kexHeadCopy struct {
	Fleet, Path string
	Types       []string
	Err         error
}

// kexHeadBackups are the newest copy in each ~/Backups/lmice-head-FLEET
// (lmice server backup pull); a variable the tests replace.
var kexHeadBackups = func() []kexHeadCopy {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	dirs, _ := filepath.Glob(filepath.Join(home, "Backups", "lmice-head-*"))
	sort.Strings(dirs)
	var out []kexHeadCopy
	for _, dir := range dirs {
		held := pulledCopies(dir)
		if len(held) == 0 {
			continue
		}
		c := kexHeadCopy{Fleet: strings.TrimPrefix(filepath.Base(dir), "lmice-head-"), Path: filepath.Join(dir, held[0].Name)}
		c.Types, c.Err = agefile.Stanzas(c.Path)
		out = append(out, c)
	}
	return out
}

// vaultLink judges one vault at rest.
func vaultLink(v string, st kexVaultState) KexLink {
	l := KexLink{Kind: "age", Target: "vault " + v, Source: "lmice vault"}
	classicalKey := strings.HasPrefix(st.Recipient, "age1") && !strings.HasPrefix(st.Recipient, "age1pq1")
	var parts []string
	switch {
	case classicalKey:
		parts = append(parts, "its key is X25519 (age1...)")
		l.Group = "X25519"
	case strings.HasPrefix(st.Recipient, "age1pq1"):
		parts = append(parts, "its key is post-quantum (age1pq1...)")
		l.Group = "ML-KEM-768 + X25519"
	default:
		parts = append(parts, "no public key of it was read")
	}
	if st.Entries > 0 {
		parts = append(parts, fmt.Sprintf("%d of its %d entries carry an X25519 stanza", st.Classical, st.Entries))
	}
	where := "it stays on this machine (lmice setup save's copy does not hold it)"
	if st.Copied != "" {
		where = "it is copied off this machine (" + st.Copied + ")"
	}
	classical := classicalKey || st.Classical > 0
	switch {
	case classical && st.Copied != "":
		l.Verdict, l.Severity = kexClassical, "critical"
		l.Detail = fmt.Sprintf("vault %s: %s; %s: a future quantum computer can derive the X25519 key from the copied %s.pub and open every entry without the passphrase", v, strings.Join(parts, ", "), where, v)
		if !classicalKey {
			l.Detail = fmt.Sprintf("vault %s: %s; %s: a future quantum computer can open those entries from their X25519 stanza (the backup recipient's, or one from before a new key) without the passphrase", v, strings.Join(parts, ", "), where)
		}
		l.Fix = fmt.Sprintf(kexRekeyFix, v)
	case classical:
		l.Verdict = kexClassical
		l.Detail = fmt.Sprintf("vault %s: %s; %s", v, strings.Join(parts, ", "), where)
		l.Fix = fmt.Sprintf(kexRekeyFix, v)
	case st.Recipient == "":
		l.Verdict = kexUnknown
		l.Detail = fmt.Sprintf("vault %s: %s; %s", v, strings.Join(parts, ", "), where)
	default:
		l.Verdict = kexPQ
		l.Detail = fmt.Sprintf("vault %s: %s, no entry on a classical recipient; %s", v, strings.Join(parts, ", "), where)
	}
	if classical && kexVaultPlain(v) {
		l.Fix = fmt.Sprintf(kexRekeyFixPlain, v)
	}
	if kexOnlyCopyBehind(v, st) {
		l.Fix = kexCopyFix
	}
	return l
}

// kexOnlyCopyBehind: the copy off this machine is classical while the
// sealed vault here is post-quantum throughout, so a save, not a rekey,
// replaces it (a plain vault is not saved, and a rekey here would change
// nothing).
func kexOnlyCopyBehind(v string, st kexVaultState) bool {
	return st.Copied != "" && st.LocalPQ && vault.Protected(v) && (st.Classical > 0 || !strings.HasPrefix(st.Recipient, "age1pq1"))
}

// ageLinks are the backup recipient, each vault at rest and each head's
// newest pulled backup.
func ageLinks() ([]KexLink, []string) {
	var out []KexLink
	var notes []string
	recipients, err := kexVaultRecipients()
	if err != nil {
		notes = append(notes, "no age recipient was read: "+firstLine(err.Error()))
	}
	states := kexVaultAtRest()
	if states == nil {
		states = map[string]kexVaultState{}
	}
	copied := false
	for where, r := range recipients {
		if name, ok := strings.CutPrefix(where, "vault "); ok {
			if _, known := states[name]; !known {
				states[name] = kexVaultState{Recipient: r}
			}
		}
	}
	names := make([]string, 0, len(states))
	for v, st := range states {
		names = append(names, v)
		copied = copied || st.Copied != ""
	}
	sort.Strings(names)
	if backup := recipients["vault.toml backup_recipient"]; backup != "" {
		l := ageLink("vault.toml backup_recipient", backup)
		if l.Verdict == kexClassical {
			l.Severity = "info"
			if copied {
				l.Severity = "warn"
				l.Detail += "; every entry's copy off this machine carries its stanza"
			}
			l.Fix = "a post-quantum backup key: age-keygen -pq (age 1.3.0 or later) where its identity is kept, its age1pq1... as vault.toml's backup_recipient, then the vaults rekeyed (lmice vault rekey --all --pq --generate -y, at your own terminal)"
		}
		out = append(out, l)
	}
	var sealedClassical []int
	for _, v := range names {
		st := states[v]
		if st.Recipient == "" && st.Entries == 0 {
			continue
		}
		l := vaultLink(v, st)
		if l.Verdict == kexClassical && vault.Protected(v) && !kexOnlyCopyBehind(v, st) {
			sealedClassical = append(sealedClassical, len(out))
		}
		out = append(out, l)
	}
	// Several vaults sealed here on a classical key: one rekey for all of
	// them (a vault only in the copy is not rekeyed here).
	if len(sealedClassical) > 1 {
		var vs []string
		for _, i := range sealedClassical {
			vs = append(vs, strings.TrimPrefix(out[i].Target, "vault "))
		}
		for _, i := range sealedClassical {
			out[i].Fix = fmt.Sprintf(kexRekeyFixSeveral, strings.Join(vs, " "))
		}
	}
	for _, c := range kexHeadBackups() {
		l := KexLink{Kind: "age", Target: "head backup " + c.Fleet, Source: "lmice server backup pull"}
		switch {
		case c.Err != nil:
			l.Verdict, l.Detail = kexUnknown, fmt.Sprintf("the newest pulled copy of %s's head backup (%s) was not read: %s", c.Fleet, filepath.Base(c.Path), firstLine(c.Err.Error()))
		case agefile.Classical(c.Types):
			l.Verdict, l.Group, l.Severity = kexClassical, "X25519", "warn"
			l.Detail = fmt.Sprintf("the newest pulled copy of %s's head backup (%s) is encrypted to an X25519 recipient, and it is copied off the head by design", c.Fleet, filepath.Base(c.Path))
			l.Fix = kexHeadBackupFix
		case agefile.PQ(c.Types):
			l.Verdict, l.Group = kexPQ, "ML-KEM-768 + X25519"
			l.Detail = fmt.Sprintf("the newest pulled copy of %s's head backup (%s) is encrypted to a post-quantum recipient", c.Fleet, filepath.Base(c.Path))
		default:
			l.Verdict, l.Detail = kexUnknown, fmt.Sprintf("the newest pulled copy of %s's head backup (%s) has recipients lmice knows no kind of: %s", c.Fleet, filepath.Base(c.Path), strings.Join(c.Types, ", "))
		}
		out = append(out, l)
	}
	return out, notes
}

// --- signatures -----------------------------------------------------------

// keyKind is a key algorithm's kind: ed25519, rsa, ecdsa, dsa.
func keyKind(alg string) string {
	a := strings.ToLower(alg)
	switch {
	case strings.Contains(a, "ed25519"):
		return "ed25519"
	case strings.Contains(a, "ed448"):
		return "ed448"
	case strings.Contains(a, "ecdsa"):
		return "ecdsa"
	case strings.Contains(a, "rsa"):
		return "rsa"
	case strings.Contains(a, "dss"):
		return "dsa"
	}
	return alg
}

// hostKeyLinks are the host keys of the SSH servers that answered.
func hostKeyLinks(links []KexLink) []KexLink {
	var out []KexLink
	for _, l := range links {
		if l.Kind != "ssh" || len(l.HostKeys) == 0 {
			continue
		}
		var kinds []string
		for _, a := range l.HostKeys {
			if k := keyKind(a); !slices.Contains(kinds, k) {
				kinds = append(kinds, k)
			}
		}
		out = append(out, KexLink{Kind: "signature", Device: l.Device, Target: l.Target, Source: "the SSH server's host key algorithms", Verdict: kexSignature, Group: strings.Join(kinds, ", "),
			Detail: fmt.Sprintf("%s's SSH host key: %s; %s", l.Target, strings.Join(kinds, ", "), kexSignatureNote)})
	}
	return out
}

// kexUserKeys are the SSH user keys lmice uses, by what each is, as their
// public halves' paths: the fleet key and each reach key. A variable the
// tests replace.
var kexUserKeys = func() map[string]string {
	out := map[string]string{"the fleet key": fleetKeyPath() + ".pub"}
	if fleets, err := reachFleets(); err == nil {
		for _, f := range fleets {
			if f.Key != "" {
				out["the reach key of "+f.label()] = f.Key + ".pub"
			}
		}
	}
	return out
}

// kexReleaseKey is the key lmice's releases are signed with (minisign,
// Ed25519); a variable the tests replace.
var kexReleaseKey = releaseKey

// userKeyLinks are the user keys' and the release key's signature links.
func userKeyLinks(this string) []KexLink {
	keys := kexUserKeys()
	names := make([]string, 0, len(keys))
	for k := range keys {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []KexLink
	for _, k := range names {
		raw, err := os.ReadFile(keys[k])
		if err != nil {
			continue
		}
		fields := strings.Fields(string(raw))
		if len(fields) == 0 {
			continue
		}
		kind := keyKind(fields[0])
		out = append(out, KexLink{Kind: "signature", Device: this, Target: k, Source: "lmice's SSH keys", Verdict: kexSignature, Group: kind,
			Detail: fmt.Sprintf("%s is an SSH %s key; %s", k, kind, kexSignatureNote)})
	}
	if key := kexReleaseKey(); key != "" {
		out = append(out, KexLink{Kind: "signature", Target: "lmice's release key", Source: "install.sh's LMICE_KEY", Verdict: kexSignature, Group: "Ed25519 (minisign)",
			Detail: "lmice's releases are signed with an Ed25519 minisign key; minisign has no post-quantum signature yet, and harvest-now-decrypt-later does not apply to signatures"})
	}
	return out
}

// --- the daily answer and Attention ----------------------------------------

// kexDailyAge: lmice ports kex daily reads again when its kept answer is
// this old.
const kexDailyAge = 24 * time.Hour

// kexDailyPath is the kept answer (STATE/linuxmice/ports-kex.json).
func kexDailyPath() string {
	if state := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(state) {
		return filepath.Join(state, "linuxmice", "ports-kex.json")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "linuxmice", "ports-kex.json")
}

// A vault rekey drops the kept answer.
func init() { vault.KexForget = kexForget }

// kexForget drops the kept answer, so Attention's next read is new: after a
// change it reads (a vault rekeyed, a setup save that changed the copy),
// the answer of up to a day before would still name what was fixed.
func kexForget() {
	if err := os.Remove(kexDailyPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		// An answer that cannot be removed is made stale, so it is read
		// again.
		old := time.Now().Add(-2 * kexDailyAge)
		_ = os.Chtimes(kexDailyPath(), old, old)
	}
}

// kexDaily is the kept answer while it is under kexDailyAge old, else a new
// one, kept.
func kexDaily(opts cli.Options, now time.Time) (KexReport, error) {
	path := kexDailyPath()
	if info, err := os.Stat(path); err == nil && now.Sub(info.ModTime()) < kexDailyAge && !info.ModTime().After(now.Add(time.Minute)) {
		if raw, err := os.ReadFile(path); err == nil {
			var r KexReport
			if json.Unmarshal(raw, &r) == nil && r.Schema == kexSchema && r.Links != nil && r.Counts != nil {
				r.Notes = append(r.Notes, fmt.Sprintf("kept from %s (lmice ports kex daily reads again after 24 h; lmice ports kex reads now)", info.ModTime().Format("2006-01-02 15:04")))
				return r, nil
			}
		}
	}
	r, err := kexReport(opts)
	if err != nil {
		return r, err
	}
	raw, err := json.Marshal(r)
	if err == nil {
		err = writeAtomic(path, raw)
	}
	if err != nil {
		r.Notes = append(r.Notes, "this answer was not kept: "+firstLine(err.Error()))
	}
	return r, nil
}

// kexTitle is a link's line in Attention.
func kexTitle(l KexLink) string {
	switch {
	case l.Kind == "age" && strings.HasPrefix(l.Target, "vault ") && l.Severity == "critical":
		return l.Target + " is copied off this machine on a classical age key"
	case l.Kind == "age":
		return l.Target + " is on a classical age key"
	case l.Verdict == kexPlain:
		return fmt.Sprintf("the %s link %s has no encryption", l.Kind, l.Target)
	}
	return fmt.Sprintf("the %s link %s is not post-quantum", l.Kind, l.Target)
}

// pqAttention is Attention's reading of lmice ports kex daily: one item per
// link that is critical or warn; classical signatures and the rest are not
// raised.
func pqAttention(raw []byte) ([]AttentionItem, string, error) {
	var r KexReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, "", err
	}
	if r.Schema != kexSchema {
		return nil, "", fmt.Errorf("lmice ports kex answered %q, not %s", r.Schema, kexSchema)
	}
	var items []AttentionItem
	for _, l := range r.Links {
		if l.Severity != "critical" && l.Severity != "warn" {
			continue
		}
		subject := cmp.Or(l.Device, r.From)
		items = append(items, attentionItem("pq", subject, l.Kind+":"+l.Target, l.Severity, subject+": "+kexTitle(l), l.Detail, cmp.Or(l.Fix, "lmice ports kex shows the link")))
	}
	return items, r.Detail, nil
}
