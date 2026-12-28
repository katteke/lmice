package main

// lmice harden's public-inbound check and its fix on lmice.exe. A local
// inbound allow rule whose profiles include Public lets its program (or any
// program, or a packaged app) in on a cafe's or a hotel's Wi-Fi when the PC
// is on one. The check (hardenwindows.go) names each such rule; the fix
// takes the Public profile off it, keeping the rule, its ports and program,
// and the undo puts each rule's profiles back as they were.
//
// Only rules of this PC's own store are touched (fwRule.Store "local"):
// a rule a policy sets (Group Policy, Intune's MDM) stays as it is, and so do
// Windows' own rules (a resource-string name or group, the System program,
// a svchost service host, a program under %SystemRoot%).
//
// The change needs an administrator: it is approved here first (Approve,
// so -n shows the plan and without a terminal lmice stops with exit 3),
// then run by the copy of lmice.exe that Windows' prompt starts as
// administrator (serverJoinElevate, serverjoinelevate.go), which sets each
// rule's profiles through Set-NetFirewallRule. That copy's exit code says
// little, so the rules are read back afterwards without administrator and
// each rule is judged by what Windows now holds.
//
// The record of the profiles before the fix is written before the copy
// runs (so a change that ends halfway is still undoable) and kept in
// ~/.local/state/linuxmice/harden-public-inbound.json until undo puts it back.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

const (
	publicInboundUsage  = "lmice harden fix public-inbound [-n|-y] (each rule's Public profile becomes Private; Any becomes Domain,Private) | lmice harden undo public-inbound [-n|-y] (puts back the profiles lmice recorded before the fix)"
	publicInboundSchema = "linuxmice.harden.public_inbound.v1"
	publicInboundRecord = ".local/state/linuxmice/harden-public-inbound.json"
	// publicInboundElevated is the word the administrator's copy takes:
	// harden elevated-set public-inbound JSON (no question, no terminal).
	publicInboundElevated = "elevated-set"
)

// publicInboundStateFile is the record's path; a test sets its own.
var publicInboundStateFile = func() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, filepath.FromSlash(publicInboundRecord)), nil
}

// publicChange is one rule's change: its profiles before and after, with
// what the plan names it by.
type publicChange struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Program string   `json:"program,omitempty"`
	Ports   string   `json:"ports,omitempty"`
	Before  []string `json:"before"`
	After   []string `json:"after"`
}

// publicRecord is the undo file: each rule changed and not yet put back.
type publicRecord struct {
	Schema  string         `json:"schema_version"`
	Device  string         `json:"device"`
	Made    string         `json:"made"`
	Changes []publicChange `json:"changes"`
}

// publicAnswer is lmice harden fix/undo's answer with -o json.
type publicAnswer struct {
	Schema   string         `json:"schema_version"`
	Device   string         `json:"device"`
	Action   string         `json:"action"`
	Changes  []publicChange `json:"changes"`
	Skipped  []string       `json:"skipped,omitempty"`
	Verified []string       `json:"verified,omitempty"`
	Failed   []string       `json:"failed,omitempty"`
	Detail   string         `json:"detail"`
}

// orderProfiles is profiles in Windows Firewall's order, each once.
func orderProfiles(profiles []string) []string {
	var out []string
	for _, w := range windowsProfiles {
		if slices.Contains(profiles, w) {
			out = append(out, w)
		}
	}
	return out
}

// publicFixProfiles is a rule's profiles after the fix: Public becomes
// Private (Public,Private is Private), and Any (all three) becomes Domain
// and Private.
func publicFixProfiles(profiles []string) []string {
	set := orderProfiles(profiles)
	if len(set) == len(windowsProfiles) {
		return []string{"Domain", "Private"}
	}
	var out []string
	for _, p := range set {
		if p == "Public" {
			p = "Private"
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return orderProfiles(out)
}

// sameProfiles: the two lists name the same profiles, in any order.
func sameProfiles(a, b []string) bool {
	x, y := orderProfiles(a), orderProfiles(b)
	return slices.Equal(x, y)
}

// windowsProgram says whether a rule's program is Windows' own: System
// (the kernel), a svchost.exe service host, or a file under %SystemRoot%
// (or windir), named as the rule names it (a variable, or the expanded
// path from the environment fwenv lines hold).
func windowsProgram(app string, env map[string]string) bool {
	low := strings.ToLower(strings.TrimSpace(app))
	if low == "" {
		return false
	}
	base := low
	if i := strings.LastIndexAny(low, `\/`); i >= 0 {
		base = low[i+1:]
	}
	if low == "system" || base == "svchost.exe" {
		return true
	}
	roots := []string{`%systemroot%\`, `%windir%\`}
	for _, k := range []string{"SystemRoot", "windir"} {
		if v := strings.TrimSpace(env[k]); v != "" {
			roots = append(roots, strings.ToLower(strings.TrimSuffix(v, `\`))+`\`)
		}
	}
	return slices.ContainsFunc(roots, func(root string) bool { return strings.HasPrefix(low, root) })
}

// publicInboundRule: the rule lets something in on Public networks and is
// one lmice may change: an inbound allow rule of this PC's own store, not
// one of Windows' own (a resource-string name or group, a Windows program or
// service host). A packaged app's rule counts, as the program is then none.
func publicInboundRule(r fwRule, env map[string]string) bool {
	if !r.Allow || r.Store != "local" || !slices.Contains(r.Profiles, "Public") || r.windowsOwn() {
		return false
	}
	return !windowsProgram(r.App, env)
}

// publicInboundRules are the rules publicInboundRule takes, in the order read.
func publicInboundRules(rules []fwRule, env map[string]string) []fwRule {
	var out []fwRule
	for _, r := range rules {
		if publicInboundRule(r, env) {
			out = append(out, r)
		}
	}
	return out
}

// publicProgramName is a rule's program as a person names it: the file's name,
// "any program" for none, and "packaged app" where the rule is for one.
func publicProgramName(r fwRule) string {
	name := "any program"
	if r.App != "" {
		name = r.App
		if i := strings.LastIndexAny(name, `\/`); i >= 0 {
			name = name[i+1:]
		}
	}
	if r.Package {
		name += " (packaged app)"
	}
	return name
}

// portsText is a rule's protocol and ports, "any" for neither.
func portsText(r fwRule) string {
	proto := map[string]string{"6": "TCP", "17": "UDP", "": "any protocol"}[r.Protocol]
	if proto == "" {
		proto = "protocol " + r.Protocol
	}
	ports := "any port"
	if len(r.Ports) > 0 {
		ports = "port " + strings.Join(r.Ports, ",")
	}
	return proto + " " + ports
}

// remoteText is the addresses a rule admits, "any address" for none.
func remoteText(r fwRule) string {
	if len(r.Remote) == 0 {
		return "any address"
	}
	return strings.Join(r.Remote, ",")
}

// publicRuleText is one rule for a person: name and ID, its program, its
// protocol and ports, and the addresses it admits.
func publicRuleText(r fwRule) string {
	return fmt.Sprintf("%s (rule %s, program %s, %s, from %s, profiles %s)", r.label(), r.ID, publicProgramName(r), portsText(r), remoteText(r), strings.Join(orderProfiles(r.Profiles), ","))
}

// publicFixChanges: one change per rule the check names. A rule whose ID or
// name holds a character lmice does not send to PowerShell is skipped, with
// the reason (Windows' PowerShell reads stdin in the console's code page).
func publicFixChanges(rules []fwRule, env map[string]string) (changes []publicChange, skipped []string) {
	for _, r := range publicInboundRules(rules, env) {
		if !isASCII(r.ID) || !isASCII(r.label()) {
			skipped = append(skipped, publicRuleText(r)+": its name holds a character beyond ASCII; change it by hand")
			continue
		}
		before := orderProfiles(r.Profiles)
		changes = append(changes, publicChange{ID: r.ID, Name: r.label(), Program: publicProgramName(r), Ports: portsText(r), Before: before, After: publicFixProfiles(before)})
	}
	return changes, skipped
}

// publicUndoChanges: each recorded rule goes back to its profiles before,
// when it is still there and still holds what the fix gave it. A rule that
// changed since is left as it is and dropped from the record, with the reason.
func publicUndoChanges(rec publicRecord, rules []fwRule) (changes []publicChange, skipped []string) {
	for _, c := range rec.Changes {
		var now *fwRule
		for i := range rules {
			if rules[i].Store == "local" && rules[i].ID == c.ID {
				now = &rules[i]
				break
			}
		}
		switch {
		case now == nil:
			skipped = append(skipped, fmt.Sprintf("%s (rule %s): not on this PC any more; dropped from the record", c.Name, c.ID))
		case !sameProfiles(now.Profiles, c.After):
			skipped = append(skipped, fmt.Sprintf("%s (rule %s): its profiles are %s, not what the fix gave (%s); left as it is and dropped from the record", c.Name, c.ID, strings.Join(orderProfiles(now.Profiles), ","), strings.Join(c.After, ",")))
		default:
			changes = append(changes, publicChange{ID: c.ID, Name: c.Name, Program: c.Program, Ports: c.Ports, Before: c.After, After: c.Before})
		}
	}
	return changes, skipped
}

// publicPlanText is the plan: each rule, its profiles before and after.
func publicPlanText(changes []publicChange, device string) string {
	var b strings.Builder
	for _, c := range changes {
		fmt.Fprintf(&b, "  %s (rule %s, program %s, %s)\n      profiles: %s -> %s\n", c.Name, c.ID, c.Program, c.Ports, strings.Join(c.Before, ","), strings.Join(c.After, ","))
	}
	return fmt.Sprintf("%s: the plan, %d inbound rule(s):\n%s", device, len(changes), b.String())
}

// publicInboundScript sets each change's profiles as administrator. Each
// rule is checked first: a local, enabled, inbound allow rule, as the
// check read it. The rule's name is one of lmice's own quoted values, and
// the cmdlets are called by name, as serverJoinBlockScript does.
func publicInboundScript(changes []publicChange) string {
	var b strings.Builder
	b.WriteString("$env:PSModulePath = [Environment]::SystemDirectory + '\\WindowsPowerShell\\v1.0\\Modules'\n")
	b.WriteString("$ErrorActionPreference = 'Stop'\n$global:lmiceFailed = 0\n")
	b.WriteString("function Set-One($id, $after) {\n")
	b.WriteString("  try {\n")
	b.WriteString("    $r = Get-NetFirewallRule -Name ([WildcardPattern]::Escape($id)) -ErrorAction Stop\n")
	b.WriteString("    if (\"$($r.PolicyStoreSourceType)\" -ne 'Local' -or \"$($r.Direction)\" -ne 'Inbound' -or \"$($r.Action)\" -ne 'Allow' -or \"$($r.Enabled)\" -ne 'True') { throw 'not an enabled inbound allow rule of this PC' }\n")
	b.WriteString("    Set-NetFirewallRule -Name ([WildcardPattern]::Escape($id)) -Profile ($after -split ',') -ErrorAction Stop\n")
	b.WriteString("    \"done=$id|$((Get-NetFirewallRule -Name ([WildcardPattern]::Escape($id)) -ErrorAction Stop).Profile)\"\n")
	b.WriteString("  } catch { $global:lmiceFailed++; \"fail=$id|$($_.Exception.Message)\" }\n")
	b.WriteString("}\n")
	for _, c := range changes {
		fmt.Fprintf(&b, "Set-One %s %s\n", psQuoted(c.ID), psQuoted(strings.Join(c.After, ",")))
	}
	b.WriteString("if ($global:lmiceFailed) { exit 1 }\n")
	return b.String()
}

// isASCII: every byte is 7-bit.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 127 {
			return false
		}
	}
	return true
}

// readFirewallRules reads this PC's inbound rules and environment as an
// account reads them (firewall-rules.ps1), with no administrator.
func readFirewallRules(this string) ([]fwRule, map[string]string, error) {
	here := Machine{ID: this, Windows: true}
	argv, stdin := windowsCommandOn(here, this, firewallRulesScript)
	r := runOn(here, this, argv, stdin, 2*time.Minute)
	if !r.Started {
		return nil, nil, fmt.Errorf("PowerShell could not read this PC: %v", r.Err)
	}
	rules, env := parseFirewallRules(r.Stdout)
	return rules, env, nil
}

// parseFirewallRules reads firewall-rules.ps1's fwrule= and fwenv= lines.
func parseFirewallRules(raw string) ([]fwRule, map[string]string) {
	var rules []fwRule
	env := map[string]string{}
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "fwrule="):
			if r, ok := parseFwRule(strings.TrimPrefix(line, "fwrule=")); ok {
				rules = append(rules, r)
			}
		case strings.HasPrefix(line, "fwenv="):
			name, value, _ := strings.Cut(strings.TrimPrefix(line, "fwenv="), "|")
			env[name] = value
		}
	}
	return rules, env
}

// loadPublicRecord reads the undo file; a missing one is an empty record.
func loadPublicRecord() (publicRecord, string, error) {
	path, err := publicInboundStateFile()
	if err != nil {
		return publicRecord{}, "", err
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return publicRecord{}, path, nil
	}
	if err != nil {
		return publicRecord{}, path, err
	}
	var rec publicRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return publicRecord{}, path, fmt.Errorf("%s is not lmice's record of the fix (%v): nothing was changed", path, err)
	}
	return rec, path, nil
}

// savePublicRecord writes the record, or removes the file when it holds no
// rule any more.
func savePublicRecord(path string, rec publicRecord) error {
	if len(rec.Changes) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o600)
}

// runPublicInboundElevated is the administrator's copy's part: it sets the
// profiles the request names (validated first), with no question asked.
func runPublicInboundElevated(raw string) error {
	var req publicRecord
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		return cli.UsageError("the request is not lmice's JSON: " + err.Error())
	}
	if len(req.Changes) == 0 {
		return cli.UsageError("the request names no rule")
	}
	for _, c := range req.Changes {
		if c.ID == "" || !isASCII(c.ID) || strings.ContainsAny(c.ID, "\r\n") || len(c.After) == 0 || len(orderProfiles(c.After)) != len(c.After) {
			return cli.UsageError(fmt.Sprintf("the request names a rule or profiles lmice does not set: %q", c.ID))
		}
	}
	this := platform.DeviceName("")
	here := Machine{ID: this, Windows: true}
	argv, stdin := windowsCommandOn(here, this, publicInboundScript(req.Changes))
	r := runOn(here, this, argv, stdin, 2*time.Minute)
	if !r.Started || r.Code != 0 {
		return fmt.Errorf("the firewall profiles were not all set (%v, exit %d): %s", r.Err, r.Code, strings.TrimSpace(r.Stdout+" "+r.Stderr))
	}
	return nil
}

// runHardenPublicInbound is lmice harden fix|undo public-inbound (and the
// elevated copy's elevated-set).
func runHardenPublicInbound(opts cli.Options, out io.Writer) (err error) {
	args := opts.Rest
	if len(args) == 3 && args[0] == publicInboundElevated && args[1] == "public-inbound" {
		return runPublicInboundElevated(args[2])
	}
	if len(args) != 2 || args[1] != "public-inbound" || args[0] != "fix" && args[0] != "undo" {
		return cli.UsageError(publicInboundUsage)
	}
	this := platform.DeviceName("")
	rules, env, err := readFirewallRules(this)
	if err != nil {
		return err
	}
	rec, statePath, err := loadPublicRecord()
	if err != nil {
		return err
	}
	answer := publicAnswer{Schema: publicInboundSchema, Device: this, Action: args[0]}
	var todo []publicChange
	var question string
	if args[0] == "fix" {
		todo, answer.Skipped = publicFixChanges(rules, env)
		if len(todo) == 0 {
			answer.Detail = "no inbound rule lets a program in on Public networks: nothing to change"
			return publicDone(opts, out, answer, nil)
		}
		question = fmt.Sprintf("Take the Public profile off %d inbound firewall rule(s) on %s, Private instead (Domain and Private for Any), keeping each rule, its ports and program, and record the profiles before in %s (the plan above)?", len(todo), this, statePath)
	} else {
		todo, answer.Skipped = publicUndoChanges(rec, rules)
		if len(todo) == 0 {
			// Nothing to put back: the record is closed; the rules that
			// changed since or are gone are named in the answer.
			answer.Detail = "nothing lmice recorded before its fix: nothing to put back"
			if len(rec.Changes) > 0 {
				answer.Detail = "nothing to put back; the record is closed"
			}
			if err := savePublicRecord(statePath, publicRecord{}); err != nil {
				return err
			}
			return publicDone(opts, out, answer, nil)
		}
		question = fmt.Sprintf("Put the profiles of %d inbound firewall rule(s) on %s back as lmice recorded them before its fix (the plan above)?", len(todo), this)
	}
	answer.Changes = todo
	if !opts.JSON {
		fmt.Fprint(out, publicPlanText(todo, this))
		for _, s := range answer.Skipped {
			fmt.Fprintf(out, "  not changed: %s\n", s)
		}
	}
	if err := cli.Approve(opts, question); err != nil {
		if opts.JSON && errors.Is(err, cli.ErrPlanned) {
			return publicDone(opts, out, answer, err)
		}
		return err
	}
	defer func() { changes.RecordApproved("harden."+args[0]+".public-inbound", question, err) }()

	// The record is written before the change, so a change that ends halfway
	// stays undoable. A fix adds its rules to what is recorded; an undo
	// takes back the rules it puts back.
	var added []string
	if args[0] == "fix" {
		rec.Schema, rec.Device, rec.Made = publicInboundSchema, this, time.Now().UTC().Format(time.RFC3339)
		for _, c := range todo {
			if !slices.ContainsFunc(rec.Changes, func(o publicChange) bool { return o.ID == c.ID }) {
				rec.Changes = append(rec.Changes, c)
				added = append(added, c.ID)
			}
		}
		if err := savePublicRecord(statePath, rec); err != nil {
			return fmt.Errorf("the record of the profiles before was not written (%v): nothing was changed", err)
		}
	}
	request, err := json.Marshal(publicRecord{Schema: publicInboundSchema, Device: this, Changes: todo})
	if err != nil {
		return err
	}
	// Windows' prompt, as administrator: a copy of lmice.exe runs the
	// elevated-set. Its exit code says little, so the rules are read back
	// next, and each is judged by what Windows holds.
	elevErr := serverJoinElevate([]string{"harden", publicInboundElevated, "public-inbound", string(request)})
	now, _, rerr := readFirewallRules(this)
	if rerr != nil {
		return rerr
	}
	for _, c := range todo {
		var found *fwRule
		for i := range now {
			if now[i].Store == "local" && now[i].ID == c.ID {
				found = &now[i]
				break
			}
		}
		if found != nil && sameProfiles(found.Profiles, c.After) {
			answer.Verified = append(answer.Verified, c.ID)
			continue
		}
		have := "gone"
		if found != nil {
			have = strings.Join(orderProfiles(found.Profiles), ",")
		}
		answer.Failed = append(answer.Failed, fmt.Sprintf("%s (rule %s): profiles are %s, not %s", c.Name, c.ID, have, strings.Join(c.After, ",")))
	}
	// What stays recorded: a fix's rules that did not change are dropped
	// (they are as they were); an undo's rules that did not go back stay.
	var keep []publicChange
	for _, c := range rec.Changes {
		if args[0] == "fix" {
			if !slices.Contains(added, c.ID) || slices.Contains(answer.Verified, c.ID) {
				keep = append(keep, c)
			}
			continue
		}
		if slices.ContainsFunc(todo, func(n publicChange) bool { return n.ID == c.ID }) && !slices.Contains(answer.Verified, c.ID) {
			keep = append(keep, c)
		}
	}
	rec.Changes = keep
	if err := savePublicRecord(statePath, rec); err != nil {
		return err
	}
	switch {
	case len(answer.Failed) > 0:
		answer.Detail = fmt.Sprintf("%d of %d rule(s) changed; not changed: %s", len(answer.Verified), len(todo), strings.Join(answer.Failed, "; "))
		err = errors.New(answer.Detail)
	case elevErr != nil:
		answer.Detail = fmt.Sprintf("%d rule(s) changed, read back from Windows (the administrator's step said: %v)", len(answer.Verified), elevErr)
	default:
		answer.Detail = fmt.Sprintf("%d rule(s) changed, read back from Windows", len(answer.Verified))
	}
	return publicDone(opts, out, answer, err)
}

// publicDone writes the answer, text or JSON, and returns err.
func publicDone(opts cli.Options, out io.Writer, answer publicAnswer, err error) error {
	if opts.JSON {
		if werr := cli.WriteJSON(out, answer); werr != nil {
			return werr
		}
		return err
	}
	if answer.Detail != "" {
		fmt.Fprintf(out, "%s: %s\n", answer.Device, answer.Detail)
	}
	for _, v := range answer.Verified {
		fmt.Fprintf(out, "  done: rule %s\n", v)
	}
	return err
}

// publicInboundCheckText is the check's detail line for the rules it names.
func publicInboundCheckText(rules []fwRule, env map[string]string) (names []string, detail string) {
	for _, r := range publicInboundRules(rules, env) {
		names = append(names, r.label())
		detail += "; " + publicRuleText(r)
	}
	return names, strings.TrimPrefix(detail, "; ")
}
