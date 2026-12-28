package main

// `lmice lost NAME`: a device out of our hands, lost, stolen or with
// someone else for a while (a repair shop), cut off from the fleet in one
// command (a desktop can go to a repair shop signed in and without a
// Windows password). NAME is a fleet device or any node on the
// tailnet by its name.
//
// What exists and is extended, not built twice:
//   - the keys: lmice ssh revoke's take-out (takeKeyOut, sshRevokeScript),
//     each file kept whole as .bak-DATE and a tweak recorded per device;
//     whose a key is: its comment and keys.toml's holder;
//   - the tailnet node: `tailscale status --json` on this device (lmice
//     tailnet's roster), removed through Tailscale's API only with a token
//     the vault keeps as VAULT/tailscale-api, used unseen through `lmice
//     vault http` (ADR 0080); without one, the plan names the console step
//     and says it is the person's;
//   - "stop expecting it": a fleet device is held (lmice hold --always), so
//     rolls, checks and fleet exec leave it alone and say why;
//   - Attention: a lost node on the tailnet is one of lmice intrusion's
//     findings for this device (critical while online), so Attention raises
//     it through intrusion's items with no source of its own.
//
// The record is intrusion/lost.toml in the fleet folder, committed
// and pushed as keys.toml is. `lmice lost found NAME -y` takes it out once
// the device is back; its keys stay out, and it comes back in the normal
// way (lmice fleet join, lmice fleet reach).

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/probe"
	"linuxmice/lmicego/internal/toml"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	lostSchema     = "linuxmice.lost.v1"
	lostPlanSchema = "linuxmice.lost.plan.v1"
	// lostSecretName is the vault secret lmice lost removes a tailnet node
	// with: a Tailscale API access token whose site is lostAPIHost.
	lostSecretName = "tailscale-api"
	lostAPIHost    = "api.tailscale.com"
	lostConsole    = "https://login.tailscale.com/admin/machines"
)

var (
	// A device's or tailnet node's name: letters, digits, . _ -, never a flag.
	lostNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
	// A tailnet node's ID as tailscale status --json gives it.
	lostNodeIDPattern = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)
	// The answer's status line `lmice vault http` prints after the body.
	lostHTTPStatus = regexp.MustCompile(`\[http ([0-9]{3})\]`)
)

// lostSessions are what nobody but the person can end: the accounts a
// device was signed in to. Said at the end of every plan.
var lostSessions = []string{
	"the password manager: sign the device out on its sessions or devices page, and change a password saved on it if anyone could open it",
	"email: sign the device out of each mailbox",
	"code hosting (GitHub, Forgejo, GitLab): its sessions, and any token or SSH key made on it",
	"chat and calls (Discord, Teams, WhatsApp): its sessions or linked devices",
	"game and app stores (Steam, Epic, Microsoft, Apple): its devices",
	"the browser's sync and the operating system's own account",
}

// LostRecord is one device out of our hands, as lost.toml keeps it.
type LostRecord struct {
	Name  string `json:"name"`
	Since string `json:"since"`
	Why   string `json:"why,omitempty"`
	By    string `json:"by,omitempty"`
	// Node is its tailnet node's ID when it had one, so a renamed node is
	// still found.
	Node string `json:"node,omitempty"`
}

// LostNode is a tailnet node as this device's Tailscale sees it.
type LostNode struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	DNSName   string   `json:"dns_name,omitempty"`
	OS        string   `json:"os,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	Online    bool     `json:"online"`
	LastSeen  string   `json:"last_seen,omitempty"`
	// Endpoint is where Tailscale reaches it directly, while it does.
	Endpoint string `json:"endpoint,omitempty"`
}

// LostKey is one key taken for the lost device's on one machine.
type LostKey struct {
	Device      string `json:"device"`
	User        string `json:"user"`
	Fingerprint string `json:"fingerprint"`
	Comment     string `json:"comment,omitempty"`
	Holder      string `json:"holder,omitempty"`
	// Why says why it is taken for the lost device's.
	Why string `json:"why"`
	// After -y: where it was taken out, or why not.
	Removed []string `json:"removed,omitempty"`
	Error   string   `json:"error,omitempty"`
}

// LostSkip is a machine whose keys were not read, with why.
type LostSkip struct {
	Device string `json:"device"`
	Why    string `json:"why"`
}

// LostTailnet is what happens to its tailnet node.
type LostTailnet struct {
	// How: "api" (lmice removes it with the vault's token), "console" (the
	// person removes it), "gone" (no node of that name), "unread" (this
	// device's Tailscale did not answer).
	How    string `json:"how"`
	Secret string `json:"secret,omitempty"`
	Step   string `json:"step"`
	// After -y.
	Done   bool   `json:"done,omitempty"`
	Answer string `json:"answer,omitempty"`
}

// LostPlan is `lmice lost NAME`'s answer: the plan, and after -y what was done.
type LostPlan struct {
	SchemaVersion string      `json:"schema_version"`
	Name          string      `json:"name"`
	FleetDevice   bool        `json:"fleet_device"`
	Recorded      *LostRecord `json:"recorded,omitempty"`
	Node          *LostNode   `json:"node"`
	Tailnet       LostTailnet `json:"tailnet"`
	Keys          []LostKey   `json:"keys"`
	Skipped       []LostSkip  `json:"skipped"`
	Hold          bool        `json:"hold"`
	File          string      `json:"file"`
	Sessions      []string    `json:"sessions"`
	Changed       bool        `json:"changed"`
	// After -y: whether the record was committed and pushed in the fleet folder.
	Committed bool   `json:"committed,omitempty"`
	Pushed    string `json:"pushed,omitempty"`
}

// LostEntry is one record in `lmice lost`'s list, with its node now.
type LostEntry struct {
	LostRecord
	// Tailnet: "online", "offline", "gone" (not on the tailnet any more) or
	// "unread".
	Tailnet string    `json:"tailnet"`
	NodeNow *LostNode `json:"node_now,omitempty"`
}

// lostTailnet reads this device's `tailscale status --json` (a variable: a
// test reads no Tailscale).
var lostTailnet = func() ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "tailscale", "status", "--json").Output()
}

// lostVaultList is the vault's listing, names and metadata only (a
// variable: a test reads no vault).
var lostVaultList = func() ([]byte, error) { return lmiceJSON("vault") }

// lostRemoveNode asks Tailscale's API to remove the node, with the secret
// used unseen by lmice vault http; it returns what the API answered (a
// variable: a test makes no request).
var lostRemoveNode = func(secret, id string) (string, error) {
	url := "https://" + lostAPIHost + "/api/v2/device/" + id
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, lmiceBinary(), "vault", "http", secret, url, "--method", "DELETE", "--yes").CombinedOutput()
	return string(out), err
}

// tailnetPeer is a node in tailscale status --json.
type tailnetPeer struct {
	ID           string
	HostName     string
	DNSName      string
	OS           string
	TailscaleIPs []string
	Online       bool
	LastSeen     string
	CurAddr      string
}

type tailnetStatus struct {
	Self tailnetPeer
	Peer map[string]tailnetPeer
}

func readTailnetStatus() (tailnetStatus, error) {
	raw, err := lostTailnet()
	if err != nil {
		return tailnetStatus{}, fmt.Errorf("tailscale status --json: %v", err)
	}
	var st tailnetStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return tailnetStatus{}, fmt.Errorf("tailscale status --json could not be read: %v", err)
	}
	return st, nil
}

// label is a node's name as lmice compares it: its host name, lower case.
func (p tailnetPeer) label() string { return strings.ToLower(p.HostName) }

// dnsLabel is the first part of its MagicDNS name.
func (p tailnetPeer) dnsLabel() string {
	first, _, _ := strings.Cut(strings.ToLower(p.DNSName), ".")
	return first
}

func (p tailnetPeer) node() *LostNode {
	n := &LostNode{ID: p.ID, Name: p.HostName, DNSName: strings.TrimSuffix(p.DNSName, "."), OS: p.OS, Addresses: p.TailscaleIPs, Online: p.Online, Endpoint: p.CurAddr}
	if t, err := time.Parse(time.RFC3339, p.LastSeen); err == nil && t.Year() > 1 {
		n.LastSeen = t.Local().Format("2006-01-02 15:04")
	}
	return n
}

// peers is every node but this device, in a fixed order.
func (st tailnetStatus) peers() []tailnetPeer {
	var out []tailnetPeer
	for _, p := range st.Peer {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// find is the node with this ID, else this name (host name or MagicDNS
// label), else one of these tailnet addresses.
func (st tailnetStatus) find(id, name string, addresses ...string) (tailnetPeer, bool) {
	name = strings.ToLower(name)
	peers := st.peers()
	for _, p := range peers {
		if id != "" && p.ID == id {
			return p, true
		}
	}
	for _, p := range peers {
		if name != "" && (p.label() == name || p.dnsLabel() == name) {
			return p, true
		}
	}
	for _, p := range peers {
		for _, a := range addresses {
			if a != "" && slices.Contains(p.TailscaleIPs, a) {
				return p, true
			}
		}
	}
	return tailnetPeer{}, false
}

// isSelf: the name or address is this device's own node.
func (st tailnetStatus) isSelf(name string, addresses ...string) bool {
	name = strings.ToLower(name)
	if name != "" && (st.Self.label() == name || st.Self.dnsLabel() == name) {
		return true
	}
	for _, a := range addresses {
		if a != "" && slices.Contains(st.Self.TailscaleIPs, a) {
			return true
		}
	}
	return false
}

// lostPath is intrusion/lost.toml in the fleet folder: in a folder of its
// own, as intrusion/admins.toml, because lmice reads the one fleet file
// from the folder's top and allows only its known companions there (a
// lost.toml at the top stopped `lmice fleet file`).
func lostPath() (string, error) {
	file, err := keysPath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(file), "intrusion", "lost.toml"), nil
}

const lostHeader = `# Devices out of our hands (lmice lost): lost, stolen, or with someone else
# for a while (a repair shop). lmice lost NAME -y took each one's SSH keys out
# of every device it reaches and holds a fleet device; its tailnet node is
# removed (by lmice with the vault's tailscale-api token, else by a person in
# Tailscale's admin console), and Attention says at once when it is on the
# tailnet again. lmice lost found NAME -y takes a record out once it is back.
# lmice writes this file; an edit by hand stays in its git history only.
`

func parseLost(text string) ([]LostRecord, error) {
	records, err := readStringTables(text, "lost", "a", func(r *LostRecord, n int, name, s string) error {
		switch name {
		case "name":
			r.Name = s
		case "since":
			r.Since = s
		case "why":
			r.Why = s
		case "by":
			r.By = s
		case "node":
			r.Node = s
		default:
			return fmt.Errorf("line %d: unknown key %q (name, since, why, by, node)", n, name)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	for _, r := range records {
		if !lostNamePattern.MatchString(r.Name) {
			return nil, fmt.Errorf("%q is not a device's name", r.Name)
		}
		if r.Node != "" && !lostNodeIDPattern.MatchString(r.Node) {
			return nil, fmt.Errorf("%s: %q is not a tailnet node's ID", r.Name, r.Node)
		}
	}
	return records, nil
}

func renderLost(records []LostRecord) string {
	var b strings.Builder
	b.WriteString(lostHeader)
	for _, r := range records {
		fmt.Fprintf(&b, "\n[[lost]]\nname = %s\nsince = %s\n", toml.Quote(r.Name), toml.Quote(r.Since))
		if r.Why != "" {
			fmt.Fprintf(&b, "why = %s\n", toml.Quote(r.Why))
		}
		if r.By != "" {
			fmt.Fprintf(&b, "by = %s\n", toml.Quote(r.By))
		}
		if r.Node != "" {
			fmt.Fprintf(&b, "node = %s\n", toml.Quote(r.Node))
		}
	}
	return b.String()
}

// loadLost reads lost.toml; no file, or no fleet folder, is no record.
func loadLost() (string, []LostRecord, error) {
	file, err := lostPath()
	if err != nil {
		return "", nil, nil
	}
	raw, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		return file, nil, nil
	}
	if err != nil {
		return file, nil, err
	}
	records, err := parseLost(string(raw))
	if err != nil {
		return file, nil, fmt.Errorf("%s: %w", file, err)
	}
	return file, records, nil
}

// storeLost writes the records under the file's lock, then commits and
// pushes intrusion/lost.toml in the fleet folder, as keys.toml is.
func storeLost(change func([]LostRecord) []LostRecord, message string) (file string, committed bool, push string, err error) {
	if file, err = lostPath(); err != nil {
		return "", false, "", fmt.Errorf("no fleet folder to keep the record in: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return file, false, "", err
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
	records, err := parseLost(string(raw))
	if err != nil {
		return file, false, "", fmt.Errorf("%s: %w; nothing written", file, err)
	}
	text := renderLost(change(records))
	if _, err := parseLost(text); err != nil {
		return file, false, "", fmt.Errorf("lost.toml would not read back (%v); nothing written", err)
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		return file, false, "", err
	}
	dir := filepath.Dir(file)
	if committed = commitTweaks(dir, file, message); committed {
		push = pushTweaks(dir)
	}
	return file, committed, push, nil
}

// lostWho is who recorded it: this account on this device.
func lostWho(this string) string {
	user := os.Getenv("USER")
	if user == "" {
		user = os.Getenv("USERNAME")
	}
	return cmp.Or(user, "someone") + "@" + platform.DeviceName(this)
}

// lostKeyReason says why a key is taken for the lost device's, or "": its
// comment names the device as its host (user@NAME, user@NAME-fleet,
// user@NAME.home, or NAME-... without a user), or keys.toml's holder starts
// with its name ("pc1, reaches the fleet ..."). names are the device's
// names in lower case: its fleet name and its tailnet node's.
func lostKeyReason(names []string, comment, holder string) string {
	host := strings.ToLower(strings.TrimSpace(comment))
	if at := strings.LastIndex(host, "@"); at >= 0 {
		host = host[at+1:]
	}
	lead := strings.ToLower(strings.TrimSpace(holder))
	if i := strings.IndexAny(lead, ", (:;"); i >= 0 {
		lead = lead[:i]
	}
	for _, n := range names {
		if n == "" {
			continue
		}
		if host == n || strings.HasPrefix(host, n+"-") || strings.HasPrefix(host, n+".") || strings.HasPrefix(host, n+"_") {
			return "its comment names " + n
		}
		if lead == n {
			return fmt.Sprintf("keys.toml credits it to %s", n)
		}
	}
	return ""
}

// lostKeysScript lists every key in the login account's authorized_keys:
// fingerprint and the rest of ssh-keygen -l's line (comment and type).
const lostKeysScript = `LC_ALL=C; export LC_ALL
echo "user=$(id -un)"
command -v ssh-keygen >/dev/null 2>&1 || { echo "error=ssh-keygen is not installed here"; exit 0; }
for f in "$HOME/.ssh/authorized_keys" "$HOME/.ssh/authorized_keys2"; do
  [ -f "$f" ] && [ -r "$f" ] || continue
  ssh-keygen -lf "$f" 2>/dev/null | while read -r bits fp rest; do printf 'key=%s|%s\n' "$fp" "$rest"; done
done
echo "done=ok"
`

// lostKeysRead is one machine's keys.
type lostKeysRead struct {
	user string
	keys [][2]string // fingerprint, comment
	err  string
}

// lostTypeSuffix is ssh-keygen -l's " (ED25519)" after the comment.
var lostTypeSuffix = regexp.MustCompile(`\s*\([A-Z0-9-]+\)$`)

func parseLostKeys(raw string) lostKeysRead {
	var r lostKeysRead
	done := false
	for _, kv := range probe.Lines(raw) {
		name, value := kv.Key, strings.TrimRight(kv.Value, "\r")
		switch name {
		case "user":
			r.user = value
		case "key":
			fp, rest, _ := strings.Cut(value, "|")
			if fingerprintPattern.MatchString(fp) {
				comment := strings.TrimSpace(lostTypeSuffix.ReplaceAllString(rest, ""))
				if comment == "no comment" {
					comment = ""
				}
				r.keys = append(r.keys, [2]string{fp, comment})
			}
		case "error":
			r.err = value
		case "done":
			done = value == "ok"
		}
	}
	if !done && r.err == "" {
		r.err = "the read did not answer to the end"
	}
	return r
}

// lostArgs reads NAME (or -d NAME) and --why.
func lostArgs(opts cli.Options, rest []string, usage string) (name, why string, err error) {
	for i := 0; i < len(rest); i++ {
		switch {
		case rest[i] == "--why" && i+1 < len(rest):
			i++
			why = strings.TrimSpace(rest[i])
			if strings.ContainsAny(why, "\x00\r\n") || len(why) > 300 {
				return "", "", cli.UsageError("--why is one line of at most 300 characters")
			}
		case name == "" && !strings.HasPrefix(rest[i], "-"):
			name = rest[i]
		default:
			return "", "", cli.UsageError(fmt.Sprintf("unexpected %q: %s", rest[i], usage))
		}
	}
	if len(opts.Devices) > 1 || (len(opts.Devices) == 1 && name != "") || opts.Fleet {
		return "", "", cli.UsageError("one device at a time: " + usage)
	}
	if len(opts.Devices) == 1 {
		name = opts.Devices[0]
	}
	if name == "" {
		return "", "", cli.UsageError("which device? " + usage)
	}
	if !lostNamePattern.MatchString(name) {
		return "", "", cli.UsageError(fmt.Sprintf("%q is not a device's name (letters, digits, . _ -): %s", name, usage))
	}
	return strings.ToLower(name), why, nil
}

// cmdLost is `lmice lost` in the command table (main.go): its help and how it runs.
var cmdLost = Command{
	Name:    "lost",
	About:   "A device out of our hands (lost, stolen, at a repair shop), cut off in one command: its SSH keys (named by their comment or keys.toml's holder) taken out of every machine lmice reaches, each file kept as .bak-DATE and a tweak recorded; its tailnet node removed through Tailscale's API when the vault holds a token as VAULT/tailscale-api (used unseen), else the admin console step named as the person's; a fleet device held; the record kept in lost.toml in the fleet folder, so Attention says at once when it is on the tailnet again (critical while online); the plan ends with the accounts to sign it out of by hand; `found` takes the record out once it is back (its keys stay out); without a name, the lost devices and where their nodes stand",
	Example: "lmice lost; lmice lost NAME -n; lmice lost NAME --why 'at a repair shop' -y; lmice lost found NAME -y",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Options: NAME or -d NAME (a fleet device or a tailnet node by its name), --why TEXT (one line, kept in the record and each key's tweak), -o json, -y, -n\n",
	run:     runLost,
}

func runLost(opts cli.Options, out io.Writer) error {
	rest := opts.Rest
	if len(rest) > 0 && rest[0] == "found" {
		return lostFound(opts, rest[1:], out)
	}
	if len(rest) == 0 && len(opts.Devices) == 0 && !opts.Fleet {
		return lostList(opts, out)
	}
	return lostMark(opts, rest, out)
}

// lostList is `lmice lost`: every record, with its tailnet node now.
func lostList(opts cli.Options, out io.Writer) error {
	file, records, err := loadLost()
	if err != nil {
		return err
	}
	entries := []LostEntry{}
	var st tailnetStatus
	stErr := error(nil)
	if len(records) > 0 {
		st, stErr = readTailnetStatus()
	}
	for _, r := range records {
		e := LostEntry{LostRecord: r, Tailnet: "unread"}
		if stErr == nil {
			e.Tailnet = "gone"
			if p, ok := st.find(r.Node, r.Name); ok {
				e.NodeNow = p.node()
				e.Tailnet = map[bool]string{true: "online", false: "offline"}[p.Online]
			}
		}
		entries = append(entries, e)
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"schema_version": lostSchema, "file": file, "lost": entries})
	}
	if len(entries) == 0 {
		_, err := fmt.Fprintln(out, "No device is recorded as lost (lmice lost NAME -n shows what marking one would do).")
		return err
	}
	fmt.Fprintf(out, "Devices out of our hands (%s):\n", file)
	for _, e := range entries {
		fmt.Fprintf(out, "  %s since %s", e.Name, e.Since)
		if e.Why != "" {
			fmt.Fprintf(out, " (%s)", e.Why)
		}
		switch e.Tailnet {
		case "online":
			fmt.Fprintf(out, ": ONLINE on the tailnet now; remove it: %s, %s, Remove\n", lostConsole, e.NodeNow.Name)
		case "offline":
			fmt.Fprintf(out, ": still on the tailnet, offline (last seen %s); remove it: %s, %s, Remove\n", cmp.Or(e.NodeNow.LastSeen, "unknown"), lostConsole, e.NodeNow.Name)
		case "gone":
			fmt.Fprintln(out, ": off the tailnet")
		default:
			fmt.Fprintf(out, ": the tailnet was not read (%v)\n", stErr)
		}
	}
	return nil
}

// lostMark is `lmice lost NAME`: the plan, and with -y the change.
func lostMark(opts cli.Options, rest []string, out io.Writer) (err error) {
	usage := "lmice lost NAME [--why TEXT] [-y|-n]; lmice lost found NAME -y; lmice lost"
	name, why, err := lostArgs(opts, rest, usage)
	if err != nil {
		return err
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	plan := LostPlan{SchemaVersion: lostPlanSchema, Name: name, Keys: []LostKey{}, Skipped: []LostSkip{}, Sessions: lostSessions}
	var device Machine
	for _, m := range machines {
		if strings.EqualFold(m.ID, name) {
			device, plan.FleetDevice = m, true
		}
	}
	if plan.FleetDevice {
		switch {
		case device.ID == this:
			return cli.UsageError(fmt.Sprintf("%s is the device lmice runs on: mark it lost from another device of the fleet", device.ID))
		case device.Kind == "server":
			return cli.UsageError(fmt.Sprintf("%s is a server: lmice lost is for a device someone can carry off (a server that may be broken into: lmice intrusion -d %s)", device.ID, device.ID))
		}
		name, plan.Name = device.ID, device.ID
	}
	file, records, err := loadLost()
	if err != nil {
		return err
	}
	plan.File = cmp.Or(file, "intrusion/lost.toml in the fleet folder")
	for i := range records {
		if strings.EqualFold(records[i].Name, name) {
			plan.Recorded = &records[i]
		}
	}
	// Its tailnet node: by the record's ID, its name, or a fleet device's
	// tailnet address.
	var address string
	if plan.FleetDevice && len(device.SSH) > 0 {
		_, address, _ = strings.Cut(device.SSH[len(device.SSH)-1], "@")
	}
	st, stErr := readTailnetStatus()
	switch {
	case stErr != nil:
		plan.Tailnet = LostTailnet{How: "unread", Step: fmt.Sprintf("this device's Tailscale did not answer (%v): check %s for %s yourself", stErr, lostConsole, name)}
	case st.isSelf(name, address):
		return cli.UsageError(fmt.Sprintf("%s is this device's own tailnet node: mark it lost from another device of the fleet", name))
	default:
		id := ""
		if plan.Recorded != nil {
			id = plan.Recorded.Node
		}
		if p, ok := st.find(id, name, address); ok {
			plan.Node = p.node()
			plan.Tailnet = lostTailnetStep(p)
		} else {
			plan.Tailnet = LostTailnet{How: "gone", Step: "no node of that name is on the tailnet: nothing to remove there"}
		}
	}
	names := []string{strings.ToLower(name)}
	if plan.Node != nil {
		names = append(names, strings.ToLower(plan.Node.Name), strings.SplitN(strings.ToLower(plan.Node.DNSName), ".", 2)[0])
	}
	// Its keys on every machine lmice reaches.
	skip := ""
	if plan.FleetDevice {
		skip = device.ID
	}
	keys, skipped, err := keysNamed(machines, this, skip, names)
	if err != nil {
		return err
	}
	plan.Keys, plan.Skipped = append(plan.Keys, keys...), append(plan.Skipped, skipped...)
	plan.Hold = plan.FleetDevice && !lostHeld(name)
	if !plan.FleetDevice && plan.Node == nil && len(plan.Keys) == 0 && plan.Recorded == nil {
		return fmt.Errorf("nothing is called %q: no fleet device, no tailnet node and no key on the machines read names it (lmice tailnet lists the nodes)", name)
	}
	work := len(plan.Keys) > 0 || plan.Hold || plan.Recorded == nil || plan.Tailnet.How == "api"
	if !work {
		if opts.JSON {
			return cli.WriteJSON(out, plan)
		}
		_, err := io.WriteString(out, lostPlanText(plan)+"\nNothing left for lmice to change: it is recorded as lost since "+plan.Recorded.Since+".\n")
		return err
	}
	question := lostQuestion(plan)
	if opts.JSON && !opts.Yes {
		if err := cli.WriteJSON(out, plan); err != nil {
			return err
		}
	} else if !opts.JSON {
		io.WriteString(out, lostPlanText(plan))
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("lost", question, err) }()
	return lostApply(opts, plan, why, this, machines, out)
}

// keysNamed are the keys on every machine lmice reaches (but skip, the
// device itself) that belong to one of names: by their comment or the
// holder keys.toml gives them (lostKeyReason). This machine's own key is
// never one of them. Windows PCs, refused, held and offline machines are
// listed as skipped, with why. lmice lost and lmice fleet move take them out.
func keysNamed(machines []Machine, this, skip string, names []string) (keys []LostKey, skipped []LostSkip, err error) {
	_, known, err := loadKnownKeys()
	if err != nil {
		return nil, nil, err
	}
	own := thisMachineKeys()
	var targets []Machine
	for _, m := range machines {
		switch {
		case skip != "" && m.ID == skip:
		case m.Windows:
			skipped = append(skipped, LostSkip{m.ID, "a Windows PC: lmice ssh changes the keys of Linux machines and Macs only; look in its administrators_authorized_keys by hand"})
		case m.Refused != "":
			skipped = append(skipped, LostSkip{m.ID, m.Refused})
		case m.ID != this && m.Kind != "server" && m.leftAlone() != "":
			skipped = append(skipped, LostSkip{m.ID, m.leftAlone()})
		default:
			targets = append(targets, m)
		}
	}
	reads := eachMachine(targets, func(m Machine) lostKeysRead {
		raw, err := runProbe(m, this, lostKeysScript, 30*time.Second)
		if err != nil && raw == "" {
			return lostKeysRead{err: err.Error()}
		}
		return parseLostKeys(raw)
	})
	for i, m := range targets {
		r := reads[i]
		if r.err != "" {
			skipped = append(skipped, LostSkip{m.ID, r.err})
			continue
		}
		for _, k := range r.keys {
			holder := known[k[0]].Holder
			reason := lostKeyReason(names, k[1], holder)
			if reason == "" {
				continue
			}
			if file, ok := own[k[0]]; ok {
				skipped = append(skipped, LostSkip{m.ID, fmt.Sprintf("%s (%s) is %s's own key (%s), which lmice reaches the others with: left in", k[0], k[1], platform.DeviceName(this), file)})
				continue
			}
			keys = append(keys, LostKey{Device: m.ID, User: r.user, Fingerprint: k[0], Comment: k[1], Holder: holder, Why: reason})
		}
	}
	return keys, skipped, nil
}

// lostTailnetStep: the API with the vault's token, else the console.
func lostTailnetStep(p tailnetPeer) LostTailnet {
	console := fmt.Sprintf("yours: in Tailscale's admin console, %s, the machine %s, its ... menu, Remove (with a Tailscale API access token saved in the vault as VAULT/%s for %s, lmice lost removes it itself)", lostConsole, p.HostName, lostSecretName, lostAPIHost)
	if !lostNodeIDPattern.MatchString(p.ID) {
		return LostTailnet{How: "console", Step: console}
	}
	if secret := lostSecret(); secret != "" {
		return LostTailnet{How: "api", Secret: secret, Step: fmt.Sprintf("removed through Tailscale's API with %s (lmice vault http, the token unseen)", secret)}
	}
	return LostTailnet{How: "console", Step: console}
}

// lostSecret is the vault's Tailscale API token that agents may use for a
// web request, as VAULT/NAME, or "" without one: the agents' vault first.
func lostSecret() string {
	raw, err := lostVaultList()
	if err != nil {
		return ""
	}
	return vaultSecretNamed(raw, lostSecretName)
}

// vaultSecretNamed is the secret of this name in the vault's listing (lmice
// vault -o json) that agents may use for a web request, as VAULT/NAME, or
// "" without one: the agents' vault first, else the first vault that has it.
func vaultSecretNamed(raw []byte, name string) string {
	var list struct {
		AgentsVault string `json:"agents_vault"`
		Entries     []struct {
			Vault     string   `json:"vault"`
			Name      string   `json:"name"`
			AgentsMay []string `json:"agents_may"`
		} `json:"entries"`
	}
	if json.Unmarshal(raw, &list) != nil {
		return ""
	}
	var found []string
	for _, e := range list.Entries {
		if e.Name == name && slices.Contains(e.AgentsMay, "http") && lostNamePattern.MatchString(e.Vault) {
			if e.Vault == list.AgentsVault {
				return e.Vault + "/" + e.Name
			}
			found = append(found, e.Vault+"/"+e.Name)
		}
	}
	if len(found) == 0 {
		return ""
	}
	return found[0]
}

// lostHeld: the device is already held as lost.
func lostHeld(device string) bool {
	for _, h := range loadHolds(time.Now()) {
		if h.Device == device && h.Until == holdAlways && strings.HasPrefix(h.Why, "lost") {
			return true
		}
	}
	return false
}

func lostQuestion(p LostPlan) string {
	var parts []string
	if len(p.Keys) > 0 {
		var on []string
		for _, k := range p.Keys {
			if !slices.Contains(on, k.Device) {
				on = append(on, k.Device)
			}
		}
		parts = append(parts, fmt.Sprintf("take %d key(s) out of authorized_keys on %s (each file kept as .bak-%s)", len(p.Keys), strings.Join(on, ", "), backupDate()))
	}
	if p.Tailnet.How == "api" {
		parts = append(parts, "remove its tailnet node through Tailscale's API")
	}
	if p.Hold {
		parts = append(parts, "hold it until lmice lost found")
	}
	if p.Recorded == nil {
		parts = append(parts, "record it in "+p.File)
	}
	return fmt.Sprintf("Mark %s lost: %s?", p.Name, strings.Join(parts, ", "))
}

func lostPlanText(p LostPlan) string {
	var b strings.Builder
	kind := "not a fleet device"
	if p.FleetDevice {
		kind = "a fleet device"
	}
	fmt.Fprintf(&b, "lmice lost %s: a device out of our hands (%s)\n", p.Name, kind)
	if p.Recorded != nil {
		fmt.Fprintf(&b, "Recorded as lost since %s by %s%s.\n", p.Recorded.Since, cmp.Or(p.Recorded.By, "someone"), map[bool]string{true: " (" + p.Recorded.Why + ")", false: ""}[p.Recorded.Why != ""])
	}
	b.WriteString("\nIts tailnet node: ")
	if n := p.Node; n != nil {
		state := "offline, last seen " + cmp.Or(n.LastSeen, "unknown")
		if n.Online {
			state = "ONLINE now"
			if n.Endpoint != "" {
				state += ", reached directly at " + n.Endpoint
			}
		}
		fmt.Fprintf(&b, "%s (%s, %s), %s\n", n.Name, cmp.Or(n.OS, "?"), strings.Join(n.Addresses, ", "), state)
	} else {
		b.WriteString("none\n")
	}
	fmt.Fprintf(&b, "  %s\n", p.Tailnet.Step)
	b.WriteString("\nIts SSH keys (a key's comment or keys.toml's holder names it; another key: lmice ssh revoke SHA256:... -d D -y):\n")
	if len(p.Keys) == 0 {
		b.WriteString("  none found on the machines read\n")
	}
	for _, k := range p.Keys {
		fmt.Fprintf(&b, "  %s (%s): %s %s, %s\n", k.Device, k.User, k.Fingerprint, cmp.Or(k.Comment, "no comment"), k.Why)
	}
	for _, s := range p.Skipped {
		fmt.Fprintf(&b, "  not read: %s: %s\n", s.Device, s.Why)
	}
	if p.Hold {
		fmt.Fprintf(&b, "\nHeld from now on (lmice hold): rolls, checks and fleet exec leave %s alone and say why.\n", p.Name)
	}
	if p.Recorded == nil {
		fmt.Fprintf(&b, "\nRecorded in %s, so Attention says at once when it is on the tailnet again.\n", p.File)
	}
	b.WriteString("\nYours, by hand: sign it out of every account it was signed in to, on each service's sessions or devices page:\n")
	for _, s := range p.Sessions {
		fmt.Fprintf(&b, "  - %s\n", s)
	}
	return b.String()
}

// lostApply does the plan: the record first (so it is kept whatever fails
// after), the hold, each key, then the tailnet node.
func lostApply(opts cli.Options, plan LostPlan, why, this string, machines []Machine, out io.Writer) error {
	var failed []string
	if plan.Recorded == nil {
		record := LostRecord{Name: plan.Name, Since: time.Now().Format("2006-01-02"), Why: why, By: lostWho(this)}
		if plan.Node != nil {
			record.Node = plan.Node.ID
		}
		file, committed, push, err := storeLost(func(rs []LostRecord) []LostRecord {
			return append(slices.DeleteFunc(rs, func(r LostRecord) bool { return strings.EqualFold(r.Name, record.Name) }), record)
		}, "lost: "+record.Name+" is out of our hands since "+record.Since)
		if err != nil {
			return err
		}
		plan.File, plan.Committed, plan.Pushed, plan.Recorded = file, committed, push, &record
	}
	if plan.Hold {
		holds := slices.DeleteFunc(loadHolds(time.Now()), func(h Hold) bool { return h.Device == plan.Name })
		holds = append(holds, Hold{Device: plan.Name, Until: holdAlways, UntilLocal: holdAlwaysLocal, Why: "lost since " + plan.Recorded.Since + " (lmice lost)", Since: time.Now().Format("2006-01-02 15:04")})
		sort.Slice(holds, func(i, j int) bool { return holds[i].Device < holds[j].Device })
		if err := saveHolds(holds); err != nil {
			failed = append(failed, "the hold: "+err.Error())
		}
	}
	reason := cmp.Or(why, "out of our hands")
	for i := range plan.Keys {
		k := &plan.Keys[i]
		target, err := findMachine(machines, k.Device)
		if err == nil {
			k.Removed, _, err = takeKeyOut(target, this, k.Fingerprint, cmp.Or(k.Holder, plan.Name+"'s"), k.User, keyTweakName(k.Comment, k.Fingerprint), plan.Name+" is lost: "+reason, "lmice lost")
		}
		if err != nil {
			k.Error = err.Error()
			failed = append(failed, k.Device+": "+k.Fingerprint+": "+err.Error())
		}
	}
	if plan.Tailnet.How == "api" && plan.Node != nil {
		answer, err := lostRemoveNode(plan.Tailnet.Secret, plan.Node.ID)
		code := 0
		if m := lostHTTPStatus.FindStringSubmatch(answer); m != nil {
			code, _ = strconv.Atoi(m[1])
		}
		plan.Tailnet.Answer = shorten(strings.TrimSpace(answer), 300)
		if err == nil && code >= 200 && code < 300 {
			plan.Tailnet.Done = true
		} else {
			failed = append(failed, fmt.Sprintf("the tailnet node: Tailscale's API did not confirm it (%s); remove it in %s, %s, Remove", cmp.Or(plan.Tailnet.Answer, fmt.Sprint(err)), lostConsole, plan.Node.Name))
		}
	}
	plan.Changed = true
	if opts.JSON {
		if err := cli.WriteJSON(out, plan); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(out, "\n%s is recorded as lost in %s", plan.Name, plan.File)
		switch {
		case plan.Pushed == "pushed":
			fmt.Fprint(out, ", committed and pushed")
		case plan.Committed:
			fmt.Fprint(out, " and committed")
		}
		fmt.Fprintln(out, ".")
		for _, k := range plan.Keys {
			if k.Error == "" {
				fmt.Fprintf(out, "  %s: %s may no longer log in as %s: %s\n", k.Device, k.Fingerprint, k.User, strings.Join(k.Removed, "; "))
			}
		}
		if plan.Tailnet.Done {
			fmt.Fprintf(out, "  its tailnet node %s was removed through Tailscale's API\n", plan.Node.Name)
		} else if plan.Node != nil && plan.Tailnet.How == "console" {
			fmt.Fprintf(out, "  its tailnet node, %s\n", plan.Tailnet.Step)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("not all done: %s", strings.Join(failed, "; "))
	}
	return nil
}

// lostFound is `lmice lost found NAME -y`: the record out, and its hold.
func lostFound(opts cli.Options, rest []string, out io.Writer) (err error) {
	usage := "lmice lost found NAME -y"
	name, why, err := lostArgs(opts, rest, usage)
	if err != nil {
		return err
	}
	if why != "" {
		return cli.UsageError("found takes no --why: " + usage)
	}
	file, records, err := loadLost()
	if err != nil {
		return err
	}
	var record *LostRecord
	for i := range records {
		if strings.EqualFold(records[i].Name, name) {
			record = &records[i]
		}
	}
	if record == nil {
		if opts.JSON {
			return cli.WriteJSON(out, map[string]any{"name": name, "changed": false})
		}
		_, err := fmt.Fprintf(out, "%s is not recorded as lost; nothing to change\n", name)
		return err
	}
	question := fmt.Sprintf("Take %s out of %s and end its hold? Its keys stay out of every device: it comes back in with lmice fleet join or lmice fleet reach", record.Name, file)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("lost.found", question, err) }()
	_, committed, push, err := storeLost(func(rs []LostRecord) []LostRecord {
		return slices.DeleteFunc(rs, func(r LostRecord) bool { return strings.EqualFold(r.Name, record.Name) })
	}, "lost: "+record.Name+" is back")
	if err != nil {
		return err
	}
	holds := loadHolds(time.Now())
	kept := slices.DeleteFunc(slices.Clone(holds), func(h Hold) bool {
		return strings.EqualFold(h.Device, record.Name) && strings.HasPrefix(h.Why, "lost")
	})
	if len(kept) != len(holds) {
		if err := saveHolds(kept); err != nil {
			return err
		}
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"name": record.Name, "changed": true, "committed": committed, "pushed": push == "pushed"})
	}
	_, err = fmt.Fprintf(out, "%s is no longer recorded as lost; its keys stay out (lmice fleet join or lmice fleet reach lets it in again)\n", record.Name)
	return err
}

var lostRules = []intrusionRule{
	{"lost-online", "A device recorded as lost (lmice lost) is online on the tailnet", "critical"},
	{"lost-on-tailnet", "A device recorded as lost (lmice lost) is still on the tailnet, offline", "warn"},
}

// lostFindings are this device's findings about the lost devices' tailnet
// nodes: online is critical, still on the tailnet a warning, gone nothing.
// Read from this device's own Tailscale, no outside call; nothing without
// a record.
func lostFindings() []IntrusionFinding {
	_, records, err := loadLost()
	if err != nil || len(records) == 0 {
		return nil
	}
	st, err := readTailnetStatus()
	if err != nil {
		return nil
	}
	var findings []IntrusionFinding
	for _, r := range records {
		p, ok := st.find(r.Node, r.Name)
		if !ok {
			continue
		}
		n := p.node()
		fix := fmt.Sprintf("remove it in Tailscale's admin console (%s, %s, Remove), or lmice lost %s -y with a Tailscale API token in the vault (lmice lost %s -n shows what is left)", lostConsole, n.Name, r.Name, r.Name)
		since := r.Since
		if r.Why != "" {
			since += ", " + r.Why
		}
		if p.Online {
			where := ""
			if n.Endpoint != "" {
				where = ", reached directly at " + n.Endpoint
			}
			findings = append(findings, IntrusionFinding{Rule: "lost-online", Severity: "critical", Key: r.Name,
				Title:  fmt.Sprintf("%s, out of our hands since %s, is online on the tailnet", r.Name, r.Since),
				Detail: fmt.Sprintf("Its node %s (%s, %s) is connected now%s (lost since %s); while it is on the tailnet it can reach every device the access policy lets it.", n.Name, cmp.Or(n.OS, "?"), strings.Join(n.Addresses, ", "), where, since),
				Fix:    fix})
			continue
		}
		findings = append(findings, IntrusionFinding{Rule: "lost-on-tailnet", Severity: "warn", Key: r.Name,
			Title:  fmt.Sprintf("%s, out of our hands since %s, is still on the tailnet", r.Name, r.Since),
			Detail: fmt.Sprintf("Its node %s is offline (last seen %s), but it joins again the moment it is on a network (lost since %s).", n.Name, cmp.Or(n.LastSeen, "unknown"), since),
			Fix:    fix})
	}
	return findings
}
