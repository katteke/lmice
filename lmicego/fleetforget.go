package main

// `lmice fleet forget NAME`: a device that is no longer one of the fleet's
// (a test machine, a drill's member, a PC wiped and given away) leaves the
// fleet's records, never deleted: its entry in the fleet file and in this
// device's own list (fleet.toml) commented out with the date, and each key
// keys.toml credits to it (by its holder, as lmice lost reads it) commented
// out the same way, and the host key this device pinned for it (the
// fleet's known_hosts) too, so a machine given its name again is met as a
// new one. The fleet folder commits both files, so its history keeps them
// whole; this device's list and known_hosts keep a .bak-DATE. Nothing on any
// machine changes: what stays is named with its own command (its keys in
// authorized_keys: lmice ssh revoke; its WireGuard membership: lmice
// server members remove; its tailnet node), and the fleet file's
// reach_auto stays a hand edit. A device out of our hands is lmice lost's
// (its keys out everywhere, Attention watching for it); fleet move is a WSL
// device that became a native one.
//
// `--host-key` forgets only the pinned host key, the device staying in the
// fleet: a machine installed again under the same name (a rebuild drill's
// fresh VM each time) has a new key, which ssh refuses while the old one
// is pinned; the next rebuild or join pins the new one on first contact.
// Searched before building:
// lmice guide and the command reference name lost,
// fleet move, ssh revoke, server members remove and net remove; none takes a
// device out of the fleet's records alone.

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const forgetSchema = "linuxmice.fleet.forget.v1"

const forgetUsage = "lmice fleet forget NAME [--host-key] [-n|-y] [-o json]"

// ForgetPlan is what lmice fleet forget would do, and with -y what it did.
type ForgetPlan struct {
	SchemaVersion string `json:"schema_version"`
	Device        string `json:"device"`
	// The fleet file and this device's list, and whether each names it.
	FleetFile   string `json:"fleet_file"`
	InFleetFile bool   `json:"in_fleet_file"`
	Inventory   string `json:"inventory"`
	InInventory bool   `json:"in_inventory"`
	// The keys keys.toml credits to it.
	KeysFile string     `json:"keys_file"`
	Keys     []KnownKey `json:"keys"`
	// KnownHosts is this device's file of the host keys the fleet pinned,
	// and HostKeys how many of its lines pin this device's.
	KnownHosts string `json:"known_hosts"`
	HostKeys   int    `json:"host_keys"`
	// OnlyHostKey: --host-key, the device stays in the fleet.
	OnlyHostKey bool `json:"only_host_key,omitempty"`
	// What stays as it is, each with its own command.
	Left    []string `json:"left"`
	Changed bool     `json:"changed"`
	Done    []string `json:"done,omitempty"`
	Failed  []string `json:"failed,omitempty"`
}

func fleetForget(opts cli.Options, words []string, out io.Writer) (err error) {
	onlyHostKey := false
	var names []string
	for _, w := range words {
		if w == "--host-key" {
			onlyHostKey = true
		} else {
			names = append(names, w)
		}
	}
	if len(names) != 1 || !cli.PlainName(names[0]) || opts.Fleet || len(opts.Devices) > 0 {
		return cli.UsageError("which device? its name in the fleet: " + forgetUsage)
	}
	name := names[0]
	this := platform.DeviceName("")
	if !platform.GoOnly() {
		if t, _, err := loadMachinesFrom(opts.Config); err == nil {
			this = t
		}
	}
	if strings.EqualFold(name, this) {
		return cli.UsageError(fmt.Sprintf("%s is the device lmice runs on: forget it from another device of the fleet", name))
	}
	date := time.Now().Format("2006-01-02")
	plan := forgetRead(opts, name, date)
	if onlyHostKey {
		plan = ForgetPlan{SchemaVersion: forgetSchema, Device: name, Keys: []KnownKey{}, Left: []string{}, KnownHosts: plan.KnownHosts, HostKeys: plan.HostKeys, OnlyHostKey: true}
		if plan.HostKeys == 0 {
			return fmt.Errorf("no host key is pinned for %s in %s", name, plan.KnownHosts)
		}
	}
	if !plan.InFleetFile && !plan.InInventory && len(plan.Keys) == 0 && plan.HostKeys == 0 {
		return fmt.Errorf("nothing here names %s: not the fleet file (%s), this device's list (%s), keys.toml (%s) nor the pinned host keys (%s)", name, cmp.Or(plan.FleetFile, "none"), plan.Inventory, cmp.Or(plan.KeysFile, "none"), plan.KnownHosts)
	}
	question := forgetQuestion(plan)
	if opts.JSON && !opts.Yes {
		if err := cli.WriteJSON(out, plan); err != nil {
			return err
		}
	} else if !opts.JSON {
		io.WriteString(out, forgetPlanText(plan))
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("fleet.forget", question, err) }()
	return forgetApply(opts, &plan, date, out)
}

// forgetRead finds where NAME is named: the fleet file, this device's list
// and keys.toml; and what stays.
func forgetRead(opts cli.Options, name, date string) ForgetPlan {
	p := ForgetPlan{SchemaVersion: forgetSchema, Device: name, Keys: []KnownKey{}}
	var fleetText string
	if file, err := fleetFilePath(); err == nil {
		p.FleetFile = file
		if raw, err := readFleetFile(file); err == nil {
			fleetText = string(raw)
			_, p.InFleetFile = forgetInFleetFile(fleetText, name, date)
		}
	}
	p.Inventory = inventoryPath(opts.Config)
	if raw, err := os.ReadFile(p.Inventory); err == nil {
		_, p.InInventory = forgetInInventory(string(raw), name, date)
	}
	if file, known, err := loadKnownKeys(); err == nil {
		p.KeysFile = file
		if raw, err := os.ReadFile(file); err == nil {
			p.Keys = append(p.Keys, forgetKeys(string(raw), known, name)...)
		}
	}
	p.KnownHosts = fleetKnownHosts(fleetKeyPath())
	if raw, err := os.ReadFile(p.KnownHosts); err == nil {
		_, p.HostKeys = forgetInKnownHosts(string(raw), name, date)
	}
	p.Left = forgetLeft(p, fleetText)
	return p
}

// forgetInKnownHosts comments out each known_hosts line that pins name's
// key (by its host names, comma separated, "[name]:port" too, as
// renameKnownHosts reads them), with the date; how many.
func forgetInKnownHosts(text, name, date string) (string, int) {
	n := 0
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		hosts, _, ok := strings.Cut(line, " ")
		if !ok || strings.HasPrefix(hosts, "#") || strings.HasPrefix(hosts, "|") {
			continue
		}
		for _, h := range strings.Split(hosts, ",") {
			if h == name || strings.HasPrefix(h, "["+name+"]:") {
				lines[i] = "# " + name + "'s host key, forgotten on " + date + " (lmice fleet forget): " + line
				n++
				break
			}
		}
	}
	return strings.Join(lines, "\n"), n
}

// forgetKeys are the keys keys.toml credits to NAME, in the file's order:
// by its holder's first word, or by a key comment its holder quotes
// (user@NAME, user@NAME-...), each read as lmice lost reads them.
func forgetKeys(text string, known map[string]KnownKey, name string) []KnownKey {
	var keys []KnownKey
	names := []string{strings.ToLower(name)}
	lines := strings.Split(text, "\n")
	for _, b := range tomlBlocks(lines, "[[key]]") {
		fp, _ := tomlValue(lines, b[0], b[1], "fingerprint")
		k, ok := known[fp]
		if !ok {
			continue
		}
		credited := lostKeyReason(names, "", k.Holder) != ""
		for _, comment := range holderComments(k.Holder) {
			credited = credited || lostKeyReason(names, comment, "") != ""
		}
		if credited {
			keys = append(keys, k)
		}
	}
	return keys
}

// holderComments are the key comments (user@host) a holder quotes, such
// as "an old laptop (its comment: alex@laptop-fleet)".
func holderComments(holder string) []string {
	var out []string
	for _, word := range strings.FieldsFunc(holder, func(r rune) bool { return strings.ContainsRune(" ,;:()\"'", r) }) {
		if at := strings.LastIndex(word, "@"); at > 0 && at < len(word)-1 {
			out = append(out, word)
		}
	}
	return out
}

// forgetBlocks comments out each [[header]] block match says yes to, with
// a first line saying when and why; how many it did.
func forgetBlocks(text, header string, match func(lines []string, a, b int) bool, note string) (string, int) {
	lines := strings.Split(text, "\n")
	blocks := tomlBlocks(lines, header)
	n := 0
	for i := len(blocks) - 1; i >= 0; i-- {
		b := blocks[i]
		if !match(lines, b[0], b[1]) {
			continue
		}
		block := []string{note}
		for _, line := range lines[b[0]:b[1]] {
			block = append(block, "# "+line)
		}
		lines = append(append(append([]string{}, lines[:b[0]]...), block...), lines[b[1]:]...)
		n++
	}
	return strings.Join(lines, "\n"), n
}

func forgetInFleetFile(text, name, date string) (string, bool) {
	out, n := forgetBlocks(text, "[[device]]", func(lines []string, a, b int) bool {
		v, _ := tomlValue(lines, a, b, "name")
		return v == name
	}, "# "+name+" forgotten on "+date+" (lmice fleet forget); its entry, as it was:")
	return out, n > 0
}

func forgetInInventory(text, name, date string) (string, bool) {
	out, n := forgetBlocks(text, "[[devices]]", func(lines []string, a, b int) bool {
		v, _ := tomlValue(lines, a, b, "id")
		return v == name
	}, "# "+name+" forgotten on "+date+" (lmice fleet forget); its entry, as it was:")
	return out, n > 0
}

func forgetInKeys(text string, keys []KnownKey, name, date string) (string, int) {
	return forgetBlocks(text, "[[key]]", func(lines []string, a, b int) bool {
		fp, _ := tomlValue(lines, a, b, "fingerprint")
		for _, k := range keys {
			if k.Fingerprint == fp {
				return true
			}
		}
		return false
	}, "# a key of "+name+", forgotten on "+date+" (lmice fleet forget), as it was:")
}

// forgetLeft is what stays as it is, each with the command that changes it.
func forgetLeft(p ForgetPlan, fleetText string) []string {
	left := []string{}
	for _, k := range p.Keys {
		left = append(left, fmt.Sprintf("its key %s where it may still log in: lmice ssh lists the machines; lmice ssh revoke %s -d DEVICE -y takes it out of one (lmice lost %s, for a device out of our hands, out of all)", k.Fingerprint, k.Fingerprint, p.Device))
	}
	left = append(left,
		fmt.Sprintf("its WireGuard membership of a server's own network, when it has one: lmice server members remove %s --private NET -y there", p.Device),
		fmt.Sprintf("its tailnet node, when it has one: Tailscale's admin console (lmice lost %s removes it for a device out of our hands)", p.Device),
	)
	if forgetReachAuto(fleetText, p.Device) {
		left = append(left, fmt.Sprintf("the fleet file's reach_auto still names %s: a hand edit, as it was written by hand", p.Device))
	}
	left = append(left,
		fmt.Sprintf("its history: lmice changes --search %s; its tweaks file, as history", p.Device),
		fmt.Sprintf("another controller's own device list may still name %s: lmice fleet forget %s there too", p.Device, p.Device),
	)
	return left
}

// forgetReachAuto: the fleet file's reach_auto names the device.
func forgetReachAuto(text, name string) bool {
	re := regexp.MustCompile(`(?m)^\s*reach_auto\s*=.*"` + regexp.QuoteMeta(name) + `"`)
	return re.MatchString(text)
}

func forgetQuestion(p ForgetPlan) string {
	var does []string
	if p.InFleetFile {
		does = append(does, "its entry in the fleet file")
	}
	if p.InInventory {
		does = append(does, "its entry in this device's list")
	}
	if n := len(p.Keys); n > 0 {
		does = append(does, fmt.Sprintf("%d key(s) keys.toml credits to it", n))
	}
	if p.HostKeys > 0 {
		does = append(does, "the host key pinned for it")
	}
	if p.OnlyHostKey {
		return fmt.Sprintf("Forget the host key pinned for %s, which stays in the fleet: comment it out of %s (kept as history and as a .bak-DATE; the next contact pins its key anew, so only when the machine was installed again)?", p.Device, p.KnownHosts)
	}
	return fmt.Sprintf("Forget %s: comment out %s (kept as history, nothing deleted; no machine changes)?", p.Device, strings.Join(does, ", "))
}

func forgetPlanText(p ForgetPlan) string {
	var b strings.Builder
	fmt.Fprintf(&b, "lmice fleet forget %s: it leaves the fleet's records; nothing is deleted and no machine changes\n", p.Device)
	if p.InFleetFile {
		fmt.Fprintf(&b, "Fleet file %s: %s's entry commented out, with the date (the fleet folder commits it)\n", p.FleetFile, p.Device)
	}
	if p.InInventory {
		fmt.Fprintf(&b, "This device's list %s: %s's entry commented out (.bak-DATE kept)\n", p.Inventory, p.Device)
	}
	for _, k := range p.Keys {
		fmt.Fprintf(&b, "keys.toml %s: %s (%s) commented out\n", p.KeysFile, k.Fingerprint, k.Holder)
	}
	if p.HostKeys > 0 {
		fmt.Fprintf(&b, "Pinned host keys %s: %s's key commented out (.bak-DATE kept); the next contact pins its key anew\n", p.KnownHosts, p.Device)
	}
	if len(p.Left) == 0 {
		return b.String()
	}
	b.WriteString("Stays as it is:\n")
	for _, l := range p.Left {
		fmt.Fprintf(&b, "  - %s\n", l)
	}
	return b.String()
}

func forgetApply(opts cli.Options, p *ForgetPlan, date string, out io.Writer) error {
	fail := func(what string, err error) { p.Failed = append(p.Failed, what+": "+err.Error()) }
	if p.InFleetFile {
		if raw, err := readFleetFile(p.FleetFile); err != nil {
			fail("the fleet file", err)
		} else if text, ok := forgetInFleetFile(string(raw), p.Device, date); ok {
			if err := writeCommitted(p.FleetFile, text, 0o644, "fleet forget: "+p.Device+" left the fleet"); err != nil {
				fail("the fleet file", err)
			} else {
				p.Done = append(p.Done, fmt.Sprintf("the fleet file: %s's entry commented out", p.Device))
			}
		}
	}
	if len(p.Keys) > 0 {
		unlock, err := lockFile(p.KeysFile)
		if err != nil {
			fail("keys.toml", err)
		} else {
			if raw, err := os.ReadFile(p.KeysFile); err != nil {
				fail("keys.toml", err)
			} else if text, n := forgetInKeys(string(raw), p.Keys, p.Device, date); n > 0 {
				if _, err := parseKnownKeys(text); err != nil {
					fail("keys.toml", fmt.Errorf("would not read back (%v); nothing written", err))
				} else if err := writeCommitted(p.KeysFile, text, 0o644, "fleet forget: "+p.Device+"'s keys"); err != nil {
					fail("keys.toml", err)
				} else {
					p.Done = append(p.Done, fmt.Sprintf("keys.toml: %d key(s) of %s commented out", n, p.Device))
				}
			}
			unlock()
		}
	}
	if p.InInventory {
		if raw, err := os.ReadFile(p.Inventory); err != nil {
			fail("this device's list", err)
		} else if text, ok := forgetInInventory(string(raw), p.Device, date); ok {
			bak, err := copyAside(p.Inventory, raw, date)
			if err != nil {
				fail("this device's list", err)
			} else if err := os.WriteFile(p.Inventory, []byte(text), 0o600); err != nil {
				fail("this device's list", err)
			} else {
				p.Done = append(p.Done, fmt.Sprintf("this device's list: %s's entry commented out (%s kept)", p.Device, filepath.Base(bak)))
			}
		}
	}
	if p.HostKeys > 0 {
		if raw, err := os.ReadFile(p.KnownHosts); err != nil {
			fail("the pinned host keys", err)
		} else if text, n := forgetInKnownHosts(string(raw), p.Device, date); n > 0 {
			if bak, err := copyAside(p.KnownHosts, raw, date); err != nil {
				fail("the pinned host keys", err)
			} else if err := os.WriteFile(p.KnownHosts, []byte(text), 0o600); err != nil {
				fail("the pinned host keys", err)
			} else {
				p.Done = append(p.Done, fmt.Sprintf("the pinned host keys: %d line(s) of %s commented out (%s kept); the next contact pins its key anew", n, p.Device, filepath.Base(bak)))
			}
		}
	}
	if p.FleetFile != "" && (p.InFleetFile || len(p.Keys) > 0) {
		if pushed := pushTweaks(filepath.Dir(p.FleetFile)); pushed == "failed" {
			p.Failed = append(p.Failed, "the fleet folder's push failed: committed here, push it later (git -C "+filepath.Dir(p.FleetFile)+" push)")
		}
	}
	p.Changed = len(p.Done) > 0
	if opts.JSON {
		if err := cli.WriteJSON(out, p); err != nil {
			return err
		}
	} else {
		if p.OnlyHostKey {
			fmt.Fprintf(out, "\n%s's pinned host key is forgotten; it stays in the fleet.\n", p.Device)
		} else {
			fmt.Fprintf(out, "\n%s is out of the fleet's records.\n", p.Device)
		}
		for _, d := range p.Done {
			fmt.Fprintf(out, "  %s\n", d)
		}
	}
	if len(p.Failed) > 0 {
		return fmt.Errorf("not all done: %s", strings.Join(p.Failed, "; "))
	}
	return nil
}

// copyAside writes raw beside path as path.bak-DATE, or -2, -3 ... when
// that name is taken: never over another copy.
func copyAside(path string, raw []byte, date string) (string, error) {
	base := path + ".bak-" + date
	for n := 1; ; n++ {
		name := base
		if n > 1 {
			name = fmt.Sprintf("%s-%d", base, n)
		}
		if _, err := os.Lstat(name); errors.Is(err, fs.ErrNotExist) {
			return name, os.WriteFile(name, raw, 0o600)
		}
	}
}
