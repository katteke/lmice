// lmice describe: everything about one machine in one read (ADR 0105).
//
// What it is for, its OS, who can log in and how, its firewall and what
// listens, what runs (its own units, containers, services), what differs
// from a stock install (packages asked for, changed config files, files no
// package installed, programs in /usr/local) and what changed lately, read
// live from the machine by describe-probe.sh, plus LinuxMice's own change log
// for it. Parts a project owns ([[server.owner]] in attention.toml) carry that
// project's name and point to its docs: LinuxMice manages the Linux, the
// project documents its application.
//
//	lmice describe [--device D] [--part what,system,access,network,runs,custom,changes] [--format json]
//
// Without --device it reads this machine.
package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/lmiceroot"
)

//go:embed describe-probe.sh
var describeProbeText string

//go:embed describe-mac.sh
var describeMacText string

// describeProbe is describe-probe.sh with the root-only facts in it, the
// scripts lmice-root itself runs (ADR 0108): where lmice-root is installed it
// answers them, and elsewhere they run through sudo -n as before; and with
// a Mac's own reads (describe-mac.sh, as the account).
var describeProbe = strings.NewReplacer("@FACTS@", shellQuote(lmiceroot.FactsScript), "@USER_FACTS@", shellQuote(lmiceroot.UserFactsScript), "@MAC@", describeMacText, "@PACMAN@", lmiceroot.PacmanLib).Replace(describeProbeText)

// describeParts in the order they are shown.
var describeParts = []string{"what", "system", "access", "network", "runs", "custom", "changes"}

// linuxmiceOwner marks LinuxMice's own units, programs and settings (micedale
// is its GUI).
var linuxmiceOwner = Owner{Project: "linuxmice", Prefix: []string{"lmice", "linuxmice", "micedale", "/etc/lmice", "/etc/linuxmice", "com.linuxmice."}, Docs: "lmice guide"}

// mdmOwner owns what a Mac's configuration profiles set: the organisation's
// MDM, which lmice shows and never changes (as Intune's on Windows).
const mdmOwner = "MDM"

// Fact is one line the probe printed: a key and its fields.
type Fact struct {
	Key    string
	Fields []string
	Owner  string
}

// factNames names each field of a fact in JSON; a key not listed has one
// field, "value". Own units carry systemd's own property names as well.
var factNames = map[string][]string{
	"user":          {"name", "uid", "shell", "keys", "groups", "key_names"},
	"sudoers":       {"file", "for", "rules", "without_password"},
	"sudo_defaults": {"file", "defaults"},
	"addr":          {"interface", "addresses"},
	"listen":        {"protocol", "address", "process"},
	"docker_user":   {"family", "rule", "chain_rules"},
	"unit":          {"name"},
	"user_unit":     {"name", "state"},
	"container":     {"name", "image", "status", "compose_project"},
	"etc_unowned":   {"folder", "files", "names"},
	"file":          {"time", "path"},
	"apt":           {"time", "command", "packages"},
	"pacman":        {"time", "command", "packages"},
	"lmice":         {"time", "action", "command", "outcome", "recorded_on"},
	"acts":          {"unit", "scope", "verb", "target", "via"},
	"triggers":      {"unit", "scope", "starts"},
	"logs_as":       {"unit", "scope", "names"},
	// macOS (describe-mac.sh).
	"launchd": {"scope", "label", "state", "program", "file"},
	"pmset":   {"setting", "value", "detail"},
}

// MarshalJSON writes a fact as {"key": ..., "owner": ..., NAME: VALUE, ...}.
func (f Fact) MarshalJSON() ([]byte, error) {
	out := map[string]string{"key": f.Key}
	if f.Owner != "" {
		out["owner"] = f.Owner
	}
	names := factNames[f.Key]
	if names == nil {
		names = []string{"value"}
	}
	for i, value := range f.Fields {
		if i < len(names) {
			out[names[i]] = value
		} else if k, v, ok := strings.Cut(value, "="); ok && f.Key == "unit" {
			out[k] = v
		} else {
			out[fmt.Sprintf("field%d", i+1)] = value
		}
	}
	return json.Marshal(out)
}

// Description is one machine, read live.
type Description struct {
	Schema  string `json:"schema_version"`
	Machine string `json:"machine"`
	Kind    string `json:"kind"`
	Does    string `json:"does"`
	// Data is "local" where the device's data stays on it (ADR 0120).
	Data    string            `json:"data,omitempty"`
	ReadAt  string            `json:"read_at"`
	Seconds float64           `json:"seconds"`
	Owners  []OwnerSummary    `json:"owners"`
	Parts   map[string][]Fact `json:"parts"`
	Notes   []string          `json:"notes,omitempty"`
	// Text is the same view as the text output, only with --with-text: for
	// a page that shows it as is (the GUI) instead of laying out the facts.
	Text  string `json:"text,omitempty"`
	Reach string `json:"reached_as"`
	// Health is lmice health's verdict on it, with what to fix (part what).
	Health    *DescribedHealth `json:"health,omitempty"`
	ownerList []Owner
	Selected  []string `json:"-"`
	// tweaks are the machine's own (ADR 0112), for the text view's tags.
	tweaks []Tweak
}

// DescribedHealth is the machine's health as describe shows it: its status
// and findings, each with its fix where the reading knows one.
type DescribedHealth struct {
	Status   string    `json:"status"`
	Findings []Finding `json:"findings"`
}

// OwnerSummary says which project owns how much of the machine.
type OwnerSummary struct {
	Project string `json:"project"`
	Docs    string `json:"docs"`
	Items   int    `json:"items"`
}

type changeRecord struct {
	At      int64  `json:"at"`
	Action  string `json:"action"`
	Outcome string `json:"outcome"`
	Command string `json:"command"`
	Device  string `json:"device"`
	User    string `json:"user"`
}

// cmdDescribe is `lmice describe` in the command table (main.go): its help and how it runs.
var cmdDescribe = Command{
	Name:       "describe",
	About:      "Everything about one machine, device or server, read live from it: what it is for, OS, who can log in and how, firewall and what listens, what runs, what differs from a stock install and which project owns it, recent changes (--part NAME for one part: what, system, access, network, runs, custom, changes)",
	Example:    "lmice describe --device D",
	Data:       dataMachine,
	words:      true,
	run:        runDescribe,
	Systems:    []string{"windows", "mac"},
	Controller: true,
}

func runDescribe(opts cli.Options, out io.Writer) error {
	parts, withText, err := describeSelection(opts.Rest)
	if err != nil {
		return err
	}
	if len(opts.Devices) > 1 || opts.Fleet {
		return errors.New("lmice describe reads one machine: lmice describe --device NAME (lmice guide lists them), or without --device this one")
	}
	this, machines, err := loadMachines()
	if err != nil {
		return err
	}
	// Without --device: this machine, as health and services do, so a
	// fresh install's first `lmice describe` answers (ADR 0106).
	name := this
	if len(opts.Devices) == 1 {
		name = opts.Devices[0]
	}
	if name == "" {
		return errors.New("the fleet file does not say which machine this is: lmice describe --device NAME (lmice guide lists them)")
	}
	m, err := findMachine(machines, name)
	if err != nil {
		return err
	}
	if m.Windows {
		return fmt.Errorf("%s runs Windows; describe reads Linux and macOS machines (lmice windows --device %s covers Windows)", m.ID, m.ID)
	}
	started := time.Now()
	// Its health beside it, read at the same time: describe is what an
	// agent reads first, so what needs doing there (an old lmice, a job
	// that hangs, an update left waiting) is said here too, with its fix
	// (a device back from weeks off with an old lmice once got a first look
	// that said nothing).
	var health HealthReport
	done := make(chan struct{})
	go func() {
		defer close(done)
		if wants(parts, "what") {
			health = readHealth(m, this)
		}
	}()
	raw, probeErr := runProbe(m, this, describeScript(), 90*time.Second)
	<-done
	if probeErr != nil && raw == "" {
		return probeErr
	}
	d := parseDescription(raw, m)
	if health.Status != "" {
		d.Health = &DescribedHealth{Status: health.Status, Findings: health.Findings}
	}
	// The machine's tweaks (ADR 0112) name what they explain.
	if fleetFile, err := fleetFilePath(); err == nil {
		if tweaks, err := loadTweaks(fleetFile, m.ID); err != nil {
			d.Notes = append(d.Notes, "its tweaks file could not be read: "+err.Error())
		} else {
			d.tweaks = tweaks
			tagTweaks(&d, tweaks)
		}
	}
	d.Selected = parts
	d.Reach = reachedAs(m, this)
	d.ReadAt = started.UTC().Format("2006-01-02 15:04 UTC")
	d.Seconds = float64(time.Since(started).Milliseconds()) / 1000
	if probeErr != nil {
		d.Notes = append(d.Notes, "the probe stopped early: "+probeErr.Error())
	}
	if wants(parts, "changes") {
		d.Parts["changes"] = append(d.Parts["changes"], changeLog(this, m.ID)...)
	}
	d.Owners = ownerSummaries(d, m)
	if opts.JSON {
		if withText {
			d.Text = textDescription(d)
		}
		for _, part := range describeParts {
			if !wants(parts, part) {
				delete(d.Parts, part)
			}
		}
		return cli.WriteJSON(out, d)
	}
	_, err = io.WriteString(out, textDescription(d))
	return err
}

// describeSelection reads --part a,b (or --part a --part b; none means
// all) and --with-text (the text view inside the JSON).
func describeSelection(rest []string) (parts []string, withText bool, err error) {
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		value := ""
		switch {
		case arg == "--with-text":
			withText = true
			continue
		case arg == "--part":
			if i+1 >= len(rest) {
				return nil, false, errors.New("--part needs a name: " + strings.Join(describeParts, ", "))
			}
			i++
			value = rest[i]
		case strings.HasPrefix(arg, "--part="):
			value = strings.TrimPrefix(arg, "--part=")
		default:
			return nil, false, fmt.Errorf("lmice describe: unexpected %q (lmice describe --device D [--part NAME] [--format json [--with-text]])", arg)
		}
		for _, name := range strings.Split(value, ",") {
			name = strings.TrimSpace(name)
			if !slices.Contains(describeParts, name) {
				return nil, false, fmt.Errorf("no part %q; parts: %s", name, strings.Join(describeParts, ", "))
			}
			parts = append(parts, name)
		}
	}
	return parts, withText, nil
}

// reachedAs says how LinuxMice reaches the machine: an SSH alias for a
// server, user@host (and a jump) for a fleet device.
func reachedAs(m Machine, this string) string {
	if m.ID == this {
		return "this device (no SSH)"
	}
	if len(m.SSH) == 0 {
		return "-"
	}
	reach := "ssh " + m.SSH[len(m.SSH)-1]
	for _, arg := range m.SSH {
		if strings.HasPrefix(arg, "ProxyCommand=") {
			reach += " through a jump device"
		}
	}
	if m.Kind == "server" {
		reach += " (an alias in ~/.ssh/config)"
	} else {
		reach += " with the fleet key"
	}
	return reach
}

func wants(parts []string, part string) bool { return len(parts) == 0 || slices.Contains(parts, part) }

// parseDescription turns the probe's PART<TAB>KEY<TAB>FIELDS lines into
// facts, each marked with the project that owns it.
func parseDescription(raw string, m Machine) Description {
	d := Description{
		Schema:  "linuxmice.describe.v1",
		Machine: m.ID,
		Kind:    m.Kind,
		Does:    m.Does,
		Data:    m.Data,
		Parts:   map[string][]Fact{},
	}
	owners := append([]Owner{linuxmiceOwner}, m.Owners...)
	d.ownerList = owners
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) < 3 {
			continue
		}
		part, key := fields[0], fields[1]
		if part == "meta" {
			switch key {
			case "sudo":
				d.Notes = append(d.Notes, "no passwordless sudo here: users' keys, sudo rules, sshd settings and some firewall facts are missing")
			case "missing":
				d.Notes = append(d.Notes, "not installed or not running here: "+strings.Join(fields[2:], " "))
			case "note":
				d.Notes = append(d.Notes, strings.Join(fields[2:], " "))
			}
			continue
		}
		if !slices.Contains(describeParts, part) {
			continue
		}
		f := Fact{Key: key, Fields: fields[2:]}
		f.Owner = ownerOf(owners, f)
		if key == "managed" {
			// A Mac's managed preferences come from configuration
			// profiles: the organisation's MDM sets them, not a person.
			f.Owner = mdmOwner
		}
		d.Parts[part] = append(d.Parts[part], f)
	}
	return d
}

// ownerOf names the project whose prefix the fact's item starts with, by
// path or by base name; containers also by their compose project.
func ownerOf(owners []Owner, f Fact) string {
	var items []string
	switch f.Key {
	case "unit", "user_unit", "program", "etc_unowned", "etc_file", "user_program", "opt", "srv", "apt_source", "sudoers", "sudo_defaults", "nft", "crontab", "changed_conffile":
		items = append(items, f.Fields[0])
	case "container":
		items = append(items, f.Fields[0])
		if len(f.Fields) > 3 {
			items = append(items, f.Fields[3])
		}
	case "file":
		if len(f.Fields) > 1 {
			items = append(items, f.Fields[1])
		}
	case "launchd":
		// Its label (com.linuxmice.NAME) and its plist.
		if len(f.Fields) > 4 {
			items = append(items, f.Fields[1], f.Fields[4])
		}
	default:
		return ""
	}
	return ownerOfItems(owners, f.Key == "nft", items...)
}

// ownerOfItems is the project owning any of the items (paths or names).
func ownerOfItems(owners []Owner, nft bool, items ...string) string {
	for _, o := range owners {
		for _, item := range items {
			for _, p := range o.Prefix {
				if p == "" {
					continue
				}
				// nft facts read "FAMILY NAME".
				name := item
				if nft {
					name = item[strings.LastIndex(item, " ")+1:]
				}
				// Ordering numbers do not hide a name: 90-lmice-harden.conf.
				base := strings.TrimLeft(path.Base(name), "0123456789")
				base = strings.TrimPrefix(base, "-")
				// A path prefix covers whole components (/etc/webapps,
				// not /etc/webappsfoo); a name prefix covers names.
				if strings.HasPrefix(p, "/") {
					if name == p || strings.HasPrefix(name, p+"/") {
						return o.Project
					}
				} else if strings.HasPrefix(name, p) || strings.HasPrefix(path.Base(name), p) || strings.HasPrefix(base, p) {
					return o.Project
				}
			}
		}
	}
	return ""
}

func ownerSummaries(d Description, m Machine) []OwnerSummary {
	count := map[string]int{}
	for _, facts := range d.Parts {
		for _, f := range facts {
			// etc_file repeats the files etc_unowned already counts by folder.
			if f.Owner != "" && f.Key != "file" && f.Key != "etc_file" {
				count[f.Owner]++
			}
		}
	}
	var out []OwnerSummary
	for _, o := range append(append([]Owner{}, m.Owners...), linuxmiceOwner) {
		if count[o.Project] > 0 {
			out = append(out, OwnerSummary{Project: o.Project, Docs: o.Docs, Items: count[o.Project]})
		}
	}
	return out
}

// changeLog is LinuxMice's own record of changes made to this machine, as
// kept on this device (`lmice changes`): newest first, at most 8.
func changeLog(this, machine string) []Fact {
	raw, err := lmiceJSON("changes", "--device", this, "--limit", "1000")
	if err != nil {
		return nil
	}
	var report struct {
		Changes []changeRecord `json:"changes"`
	}
	if json.Unmarshal(raw, &report) != nil {
		return nil
	}
	var facts []Fact
	for _, r := range report.Changes {
		if !mentions(r.Action, machine) && !(machine == this && r.Device == this && !strings.Contains(r.Action, " ")) {
			continue
		}
		when := time.Unix(r.At, 0).UTC().Format("2006-01-02 15:04")
		facts = append(facts, Fact{Key: "lmice", Fields: []string{when, r.Action, r.Command, r.Outcome, r.Device}})
	}
	sort.SliceStable(facts, func(i, j int) bool { return facts[i].Fields[0] > facts[j].Fields[0] })
	if len(facts) > 8 {
		facts = facts[:8]
	}
	return facts
}

// mentions says whether an action names the machine as a whole word.
func mentions(action, machine string) bool {
	for _, word := range strings.Fields(action) {
		if word == machine {
			return true
		}
	}
	return false
}

// --- text

func textDescription(d Description) string {
	t := &describeText{d: d, actors: actorsFrom(d.Parts["runs"])}
	// Each part writes its own section, in the order they are shown; a part
	// not selected writes nothing.
	for _, part := range []func(){
		t.what,
		t.system,
		t.access,
		t.network,
		t.runs,
		t.custom,
		t.changes,
	} {
		part()
	}
	return t.b.String()
}

// describeText is one textDescription run: the description and the text so
// far.
type describeText struct {
	d Description
	b strings.Builder
	// actors: what the units a person added act on (actors.sh), shown on
	// their lines.
	actors actorSet
}

// w writes one line.
func (t *describeText) w(format string, args ...any) { fmt.Fprintf(&t.b, format+"\n", args...) }

// facts are a part's facts with the key.
func (t *describeText) facts(part, key string) []Fact {
	var out []Fact
	for _, f := range t.d.Parts[part] {
		if f.Key == key {
			out = append(out, f)
		}
	}
	return out
}

// one is the first field of a part's first fact with the key.
func (t *describeText) one(part, key string) string {
	for _, f := range t.d.Parts[part] {
		if f.Key == key && len(f.Fields) > 0 {
			return f.Fields[0]
		}
	}
	return ""
}

// tag is a fact's owner as " [PROJECT]", or nothing.
func (t *describeText) tag(f Fact) string {
	if f.Owner == "" {
		return ""
	}
	return " [" + f.Owner + "]"
}

// field is a fact's field i, or "".
func (t *describeText) field(f Fact, i int) string {
	if i < len(f.Fields) {
		return f.Fields[i]
	}
	return ""
}

// what: the first line, the data note, what the machine is and its
// health (part what), and the notes.
func (t *describeText) what() {
	d, w, one := t.d, t.w, t.one
	does := d.Does
	if does == "" {
		does = "(no description yet: a fleet device takes `does` from the fleet file, a server from attention.toml)"
	}
	w("%s: %s (%s; host %s)", d.Machine, does, d.Kind, orDash(one("system", "host")))
	if d.Data == dataLocal {
		w("  data: stays on it (data = \"local\"): lmice reads and sets the machine (settings, versions, health, tweaks) and copies or shows none of its files, repositories, history or screen elsewhere; never read them with fleet exec either")
	}
	if wants(d.Selected, "what") {
		w("  reached as: %s", orDash(d.Reach))
		for _, o := range d.Owners {
			w("  %d part(s) belong to %s; its docs: %s", o.Items, o.Project, orDash(o.Docs))
		}
		layer := "Linux"
		if strings.HasPrefix(one("system", "os"), "macOS") {
			layer = "macOS"
		}
		w("  parts without a [project] tag are the %s layer lmice manages", layer)
		w("  read %s in %.1f s; `--part NAME` shows one part (%s), `--format json` all fields", d.ReadAt, d.Seconds, strings.Join(describeParts[1:], ", "))
		if h := d.Health; h != nil {
			w("  health: %s (lmice health -d %s)", h.Status, d.Machine)
			for _, f := range h.Findings {
				w("    %s %s: %s", f.Severity, f.Code, f.Detail)
				if f.Fix != "" {
					w("      fix: %s", f.Fix)
				}
			}
		}
	}
	for _, note := range d.Notes {
		w("  note: %s", note)
	}
}

// system: one line, the OS to the time zone.
func (t *describeText) system() {
	if !wants(t.d.Selected, "system") {
		return
	}
	w, one := t.w, t.one
	w("")
	var sys []string
	add := func(s string) {
		if s != "" {
			sys = append(sys, s)
		}
	}
	add(one("system", "os"))
	if one("system", "omarchy") == "yes" && !strings.Contains(one("system", "os"), "Omarchy") {
		add("Omarchy")
	}
	add(one("system", "arch"))
	if k := one("system", "kernel"); k != "" {
		add("kernel " + k)
	}
	if v := one("system", "virt"); v != "" && v != "none" {
		add(v)
	}
	if c := one("system", "cpus"); c != "" {
		add(c + " CPUs")
	}
	if mb, err := strconv.Atoi(one("system", "memory_mb")); err == nil && mb > 0 {
		add(fmt.Sprintf("%.1f GB RAM", float64(mb)/1024))
	}
	if disk := one("system", "disk"); disk != "" {
		add("disk " + disk)
	}
	if up := one("system", "up_since"); up != "" {
		add("up since " + up)
	}
	add(one("system", "timezone"))
	if one("system", "reboot_required") == "yes" {
		add("REBOOT REQUIRED")
	}
	w("system: %s", strings.Join(sys, ", "))
}

// access: who can log in, and how.
func (t *describeText) access() {
	if !wants(t.d.Selected, "access") {
		return
	}
	w, facts, one, tag, field := t.w, t.facts, t.one, t.tag, t.field
	w("")
	w("access (who can log in, and how):")
	for _, f := range facts("access", "user") {
		// user uid shell keys groups names
		detail := field(f, 2) + ", " + field(f, 3) + " key(s)"
		if g := field(f, 4); g != "" {
			detail += ", groups " + g
		}
		if n := field(f, 5); n != "" {
			detail += ": " + n
		}
		w("  user %s: %s", field(f, 0), detail)
	}
	for _, f := range facts("access", "sudoers") {
		w("  sudo rules %s: for %s, %s rule(s), %s without password%s", field(f, 0), orDash(field(f, 1)), field(f, 2), field(f, 3), tag(f))
	}
	// Files with settings only (Linux Mint's 0pwfeedback) grant nothing.
	if d := facts("access", "sudo_defaults"); len(d) > 0 {
		var files []string
		for _, f := range d {
			files = append(files, fmt.Sprintf("%s (%s)%s", field(f, 0), field(f, 1), tag(f)))
		}
		w("  sudo settings, no rules: %s", strings.Join(files, ", "))
	}
	if s := one("access", "sshd"); s != "" {
		w("  sshd: %s", strings.TrimSpace(s))
	}
	if s := one("access", "tailscale_ssh"); s != "" {
		w("  tailscale ssh: %s", s)
	}
	if s := one("access", "mdm"); s != "" {
		w("  MDM: %s", s)
	}
}

// network: addresses, firewalls, WireGuard and what listens.
func (t *describeText) network() {
	if !wants(t.d.Selected, "network") {
		return
	}
	w, facts, one, tag, field := t.w, t.facts, t.one, t.tag, t.field
	w("")
	w("network:")
	var addrs []string
	for _, f := range facts("network", "addr") {
		addrs = append(addrs, field(f, 0)+" "+field(f, 1))
	}
	if len(addrs) > 0 {
		w("  addresses: %s", strings.Join(addrs, "; "))
	}
	if s := one("network", "macos_firewall"); s != "" {
		w("  firewall: %s", macFirewall(s))
	}
	if s := one("network", "ufw_status"); s != "" {
		w("  firewall (ufw): %s; %s", s, one("network", "ufw_default"))
		v6 := 0
		for _, f := range facts("network", "ufw") {
			if strings.Contains(field(f, 0), "(v6)") {
				v6++
				continue
			}
			w("    %s", field(f, 0))
		}
		if v6 > 0 {
			w("    (and %d of these for IPv6)", v6)
		}
	}
	if du := facts("network", "docker_user"); len(du) > 0 {
		w("  ports Docker publishes skip ufw; Docker's DOCKER-USER chain filters them:")
		for _, f := range du {
			line := "    " + field(f, 0) + ": " + field(f, 1)
			if c := field(f, 2); c != "" {
				line += " (that chain: " + c + ")"
			}
			w("%s", line)
		}
	}
	for _, f := range facts("network", "nft") {
		w("  nft table outside ufw and docker: %s%s", field(f, 0), tag(f))
	}
	var wg []string
	for _, f := range facts("network", "wireguard") {
		wg = append(wg, field(f, 0))
	}
	if len(wg) > 0 {
		w("  wireguard: %s", strings.Join(wg, ", "))
	}
	everywhere, specific := listening(facts("network", "listen"))
	if len(everywhere) > 0 {
		w("  listening on every address: %s", strings.Join(everywhere, ", "))
	}
	if len(specific) > 0 {
		w("  listening on one address only: %s", strings.Join(specific, "; "))
	}
}

// actsOf is " [acts on: ...]" for a unit a person added, or nothing.
func (t *describeText) actsOf(scope, unit string) string {
	if on := actsOn(t.actors.of(scope, unit)); len(on) > 0 {
		return " [acts on: " + strings.Join(on, ", ") + "]"
	}
	return ""
}

// runs: units, containers, services and launchd jobs.
func (t *describeText) runs() {
	if !wants(t.d.Selected, "runs") {
		return
	}
	w, facts, one, tag, field, actsOf := t.w, t.facts, t.one, t.tag, t.field, t.actsOf
	w("")
	w("runs:")
	units := facts("runs", "unit")
	if len(units) > 0 {
		w("  its own units (/etc/systemd/system):")
		for _, f := range units {
			w("    %s%s%s", unitLine(f), tag(f), actsOf("system", field(f, 0)))
		}
	}
	if us := facts("runs", "user_unit"); len(us) > 0 {
		var names []string
		for _, f := range us {
			names = append(names, field(f, 0)+" ("+field(f, 1)+")"+tag(f)+actsOf("user", field(f, 0)))
		}
		w("  user units enabled (%d): %s", len(us), strings.Join(names, ", "))
	}
	if cs := facts("runs", "container"); len(cs) > 0 {
		w("  containers (%d):", len(cs))
		for _, f := range cs {
			w("    %s: %s, %s%s", field(f, 0), field(f, 2), field(f, 1), tag(f))
		}
	}
	if s := one("runs", "services"); s != "" {
		w("  services running beyond the OS's own: %s", s)
	}
	if jobs := facts("runs", "launchd"); len(jobs) > 0 {
		w("  launchd jobs outside Apple's own (%d):", len(jobs))
		for _, f := range jobs {
			w("    %s (%s, %s): %s%s", field(f, 1), field(f, 0), field(f, 2), orDash(field(f, 3)), tag(f))
		}
	}
}

// custom: what differs from a stock install, in four groups.
func (t *describeText) custom() {
	if !wants(t.d.Selected, "custom") {
		return
	}
	t.w("")
	t.w("custom (what differs from a stock install):")
	t.customPackages()
	t.customEtc()
	t.customPrograms()
	t.customTweaks()
}

// list writes one line of the custom part's facts with the key, by their
// first field.
func (t *describeText) list(key, label string) {
	var items []string
	for _, f := range t.facts("custom", key) {
		items = append(items, t.field(f, 0)+t.tag(f))
	}
	if len(items) > 0 {
		t.w("  %s: %s", label, strings.Join(items, ", "))
	}
}

// customPackages: packages asked for by name, power settings, profiles and
// a Mac's files in /etc.
func (t *describeText) customPackages() {
	w, facts, one, tag, field := t.w, t.facts, t.one, t.tag, t.field
	if s := one("custom", "installed"); s != "" {
		w("  packages asked for by name (the package manager's history, still installed): %s", s)
	}
	if s := one("custom", "foreign"); s != "" {
		w("  packages from outside the repositories (the AUR, built here): %s", s)
	}
	if s := one("custom", "brew"); s != "" {
		w("  Homebrew, asked for by name: %s", s)
	}
	if s := one("custom", "cask"); s != "" {
		w("  Homebrew casks (apps): %s", s)
	}
	for _, f := range facts("custom", "pmset") {
		w("  power: pmset %s %s, %s%s", field(f, 0), field(f, 1), field(f, 2), tag(f))
	}
	if m := facts("custom", "managed"); len(m) > 0 {
		var domains []string
		for _, f := range m {
			domains = append(domains, strings.TrimSuffix(field(f, 0), ".plist"))
		}
		w("  set by configuration profiles (the organisation's MDM; lmice shows them and changes none of them): %s", strings.Join(domains, ", "))
	}
	if len(facts("custom", "etc_unowned")) == 0 {
		// A Mac's /etc: its drop-in folders and /etc/hosts.
		var etcFiles []string
		for _, f := range facts("custom", "etc_file") {
			etcFiles = append(etcFiles, field(f, 0)+" ("+field(f, 1)+")"+tag(f))
		}
		if len(etcFiles) > 0 {
			w("  files in /etc beyond the system's own: %s", strings.Join(etcFiles, ", "))
		}
	}
}

// customEtc: package sources and holds, changed config files and the files
// in /etc no package installed, each name tagged with its project or tweak.
func (t *describeText) customEtc() {
	d, w, facts, one, tag, field, list := t.d, t.w, t.facts, t.one, t.tag, t.field, t.list
	list("apt_source", "extra apt sources")
	list("apt_hold", "held packages")
	list("pacman_repo", "extra pacman repositories")
	list("pacman_hold", "packages pacman never upgrades (IgnorePkg)")
	list("changed_conffile", "package config files changed by hand")
	var etc []string
	owners := d.ownerList
	for _, f := range facts("custom", "etc_unowned") {
		item := field(f, 0) + " (" + field(f, 1)
		// "(secrets, not read)" is a note, not names.
		if names := field(f, 2); names != "" && f.Owner == "" && !strings.HasPrefix(names, "(") {
			var tagged []string
			for _, name := range strings.Split(names, ",") {
				full := field(f, 0) + "/" + name
				if o := ownerOfItems(owners, false, full); o != "" {
					name += " [" + o + "]"
				} else if tw := tweakCovering(d.tweaks, Change{Kind: "file", Item: full}); tw != "" {
					name += " [tweak " + tw + "]"
				}
				tagged = append(tagged, name)
			}
			item += ": " + strings.Join(tagged, ", ")
		} else if names != "" {
			item += ": " + names
		}
		etc = append(etc, item+")"+tag(f))
	}
	if len(etc) > 0 {
		w("  files in /etc no package installed, added after the install, by folder: %s", strings.Join(etc, ", "))
	}
	if n := one("custom", "etc_from_install"); n != "" {
		w("  (%s more such files came with the install image or first boot; not shown)", n)
	}
}

// customPrograms: programs and folders added by hand, crontabs, snaps,
// kernel arguments, shell start files and own scripts.
func (t *describeText) customPrograms() {
	w, facts, tag, field, list := t.w, t.facts, t.tag, t.field, t.list
	var progs []string
	for _, f := range facts("custom", "program") {
		p := path.Base(field(f, 0)) + tag(f)
		if on := actsOn(t.actors.via(field(f, 0))); len(on) > 0 {
			p += " [acts on: " + strings.Join(on, ", ") + "]"
		}
		progs = append(progs, p)
	}
	if len(progs) > 0 {
		w("  programs in /usr/local: %s", strings.Join(progs, ", "))
	}
	list("opt", "/opt")
	list("srv", "/srv")
	list("crontab", "user crontabs")
	list("snap", "snaps")
	list("kernel_arg", "kernel command line, beyond the boot loader's own")
	// Shell start files: per user and file, the names added (never values).
	added := map[string][]string{}
	var order []string
	for _, f := range facts("custom", "shell") {
		key := field(f, 0) + " " + field(f, 1)
		if _, seen := added[key]; !seen {
			order = append(order, key)
		}
		added[key] = append(added[key], field(f, 2)+" "+field(f, 3)+tag(f))
	}
	for _, key := range order {
		w("  added to %s: %s", key, strings.Join(added[key], ", "))
	}
	var scripts []string
	for _, f := range facts("custom", "user_program") {
		scripts = append(scripts, path.Base(field(f, 0))+tag(f))
	}
	if len(scripts) > 0 {
		w("  own scripts in ~/.local/bin: %s", strings.Join(scripts, ", "))
	}
}

// customTweaks: the tweaks line, with the same two counts lmice tweaks
// gives: tweaks without a reason, and changes in no tweak at all ("0
// nobody explained" here read as a contradiction of tweaks' "8 without a
// recorded reason").
func (t *describeText) customTweaks() {
	d := t.d
	if len(d.tweaks) == 0 && len(t.facts("custom", "etc_file")) == 0 {
		return
	}
	changes, _ := changesOf(d)
	open := 0
	for _, c := range changes {
		if c.Owner == "" {
			open++
		}
	}
	unreasoned := 0
	for _, tw := range d.tweaks {
		if tw.Why == "" {
			unreasoned++
		}
	}
	t.w("  tweaks: %d recorded, %d without a recorded reason; %d change(s) in no tweak: lmice tweaks --device %s", len(d.tweaks), unreasoned, open, d.Machine)
}

// changes: files changed lately, package changes and lmice's change log.
func (t *describeText) changes() {
	if !wants(t.d.Selected, "changes") {
		return
	}
	w, facts, tag, field := t.w, t.facts, t.tag, t.field
	w("")
	w("changes:")
	if fs := facts("changes", "file"); len(fs) > 0 {
		w("  files changed in the last 14 days (newest first):")
		for _, f := range fs {
			w("    %s %s%s", field(f, 0), field(f, 1), tag(f))
		}
	}
	if as := facts("changes", "apt"); len(as) > 0 {
		w("  package changes (apt, newest first):")
		for _, f := range as {
			w("    %s %s: %s", field(f, 0), field(f, 1), field(f, 2))
		}
	}
	if ps := facts("changes", "pacman"); len(ps) > 0 {
		w("  package changes (pacman, newest first):")
		for _, f := range ps {
			w("    %s %s: %s", field(f, 0), field(f, 1), field(f, 2))
		}
	}
	if ls := facts("changes", "lmice"); len(ls) > 0 {
		w("  lmice change log (as kept on this device; lmice changes):")
		for _, f := range ls {
			line := field(f, 0) + " " + field(f, 1)
			if c := field(f, 2); c != "" {
				if len(c) > 110 {
					c = c[:107] + "..."
				}
				line += ": " + c
			}
			w("    %s (%s)", line, field(f, 3))
		}
	}
}

// listening groups sockets: every-address ones by port and program, the
// others by program with their addresses.
func listening(facts []Fact) (everywhere, specific []string) {
	seen := map[string]bool{}
	byProc := map[string][]string{}
	for _, f := range facts {
		if len(f.Fields) < 3 {
			continue
		}
		proto, addr, proc := f.Fields[0], f.Fields[1], f.Fields[2]
		if proc == "" {
			proc = "kernel" // no process: a kernel socket (WireGuard, say)
		}
		host, port := addr, ""
		if i := strings.LastIndex(addr, ":"); i >= 0 {
			host, port = addr[:i], addr[i+1:]
		}
		switch host {
		case "0.0.0.0", "[::]", "*", "::":
			key := port + "/" + proto + " " + proc
			if !seen[key] {
				seen[key] = true
				everywhere = append(everywhere, key)
			}
		default:
			if strings.HasPrefix(host, "127.") || host == "[::1]" || strings.Contains(host, "%lo") {
				host = "local"
			}
			entry := host + ":" + port + "/" + proto
			if !slices.Contains(byProc[proc], entry) {
				byProc[proc] = append(byProc[proc], entry)
			}
		}
	}
	sort.Slice(everywhere, func(i, j int) bool { return portOf(everywhere[i]) < portOf(everywhere[j]) })
	procs := make([]string, 0, len(byProc))
	for p := range byProc {
		procs = append(procs, p)
	}
	sort.Strings(procs)
	for _, p := range procs {
		entries := byProc[p]
		if len(entries) > 4 {
			entries = append(entries[:4], fmt.Sprintf("+%d more", len(byProc[p])-4))
		}
		specific = append(specific, p+" "+strings.Join(entries, " "))
	}
	return everywhere, specific
}

func portOf(entry string) int {
	n, _ := strconv.Atoi(strings.SplitN(entry, "/", 2)[0])
	return n
}

// unitLine is one own unit: state, timer times, last result, description.
func unitLine(f Fact) string {
	props := map[string]string{}
	for _, kv := range f.Fields[1:] {
		if k, v, ok := strings.Cut(kv, "="); ok {
			props[k] = v
		}
	}
	line := f.Fields[0] + ": " + props["ActiveState"]
	if s := props["SubState"]; s != "" && s != props["ActiveState"] && s != "dead" {
		line += " (" + s + ")"
	}
	if s := props["UnitFileState"]; s != "" && s != "enabled" && s != "static" {
		line += ", " + s
	}
	if strings.HasSuffix(f.Fields[0], ".timer") {
		if n := shortTime(props["NextElapseUSecRealtime"]); n != "" {
			line += ", next " + n
		}
		if l := shortTime(props["LastTriggerUSec"]); l != "" {
			line += ", last " + l
		}
	} else {
		if l := shortTime(props["ExecMainExitTimestamp"]); l != "" && props["ActiveState"] != "active" {
			line += ", last ran " + l
		}
		if r := props["Result"]; r != "" && r != "success" {
			line += ", last result " + r
		}
	}
	if desc := props["Description"]; desc != "" {
		line += " - " + desc
	}
	return line
}

// shortTime turns systemd's "Mon 2026-11-02 14:12:00 UTC" into "2026-11-02 14:12".
func shortTime(s string) string {
	fields := strings.Fields(s)
	if len(fields) >= 3 && len(fields[2]) >= 5 {
		return fields[1] + " " + fields[2][:5]
	}
	return ""
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
