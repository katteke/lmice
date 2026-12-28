package main

// lmice debloat (ADR 0131): bloat taken out of a Windows PC, each change
// recorded and reversible. It extends lmice tweaks (ADR 0112, ADR 0122):
// every item it applies is a tweak debloat-ID in the fleet folder whose
// `before` and `after` lists hold the exact value found and the value set,
// one line per action; it copies lmice power's ask-change-record pattern
// (powerwindows.go) and deps fix's administrator check (depsfix_dotnet.go).
//
//	lmice debloat [-d D | --fleet]                    the catalogue on D, each item's state (read-only; exit 4 when one lmice applied went back)
//	lmice debloat apply ITEM...|--level essential|extra -d D -n|-y
//	lmice debloat undo ITEM...|--all -d D -n|-y
//
// The catalogue is data (debloat.toml, embedded): six kinds of action
// (registry value, service start type, scheduled task, appx app, optional
// feature, a program's own registered uninstaller) and no scripts. One listed script (debloat-windows.ps1) reads
// and sets them with Windows' own tools; lmice hands it the steps as data
// lines (psQuoted), never as code. A PC enrolled in an MDM (Intune) is read
// only, and an item a policy holds is left alone (ADR 0122, point 4).

import (
	"cmp"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/probe"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

//go:embed debloat.toml
var debloatCatalogueText string

//go:embed debloat-windows.ps1
var debloatWindowsScript string

// debloatKinds are the action kinds, as the catalogue and a tweak's
// before and after lists name them.
var debloatKinds = []string{"reg", "service", "task", "appx", "feature", "uninstall"}

// debloatLevels are the catalogue's levels: essential is what a fleet's
// join applies ([fleet] debloat = "essential"); extra holds what removes an
// app the owner chose to have removable, applied only when named (an item,
// --level extra, or a fleet that sets debloat = "extra" itself).
var debloatLevels = []string{"essential", "extra"}

// debloatUninstallable are the programs whose own registered uninstaller
// (HKCU ...\Uninstall\NAME's UninstallString) lmice may run, each with
// the winget id that puts it back (lmice debloat undo). Any other uninstall
// target is refused in code, whatever the catalogue says: lmice never runs
// a command line the catalogue gives, only the one Windows registered for
// a program listed here. OneDrive is the one (2026-11-28: turning it off
// or removing it was left open, then a separate, reversible item, uninstall
// with winget as the undo, was offered and approved). Edge stays refused.
var debloatUninstallable = map[string]string{"onedrivesetup.exe": "Microsoft.OneDrive"}

// debloatAction is one value an item sets: KIND:TARGET=VALUE.
type debloatAction struct {
	Kind   string `json:"kind"`
	Target string `json:"target"`
	Value  string `json:"value"`
}

func (a debloatAction) key() string    { return a.Kind + ":" + a.Target }
func (a debloatAction) String() string { return a.key() + "=" + a.Value }

// debloatItem is one catalogue item.
type debloatItem struct {
	ID      string          `json:"id"`
	Title   string          `json:"title"`
	Level   string          `json:"level"`
	Why     string          `json:"why"`
	Source  string          `json:"source"`
	Actions []debloatAction `json:"actions"`
	// Policy: registry values that, when present, mean a policy decides it.
	Policy []string `json:"policy,omitempty"`
	// Store: an app's Store id, for the undo's reinstall.
	Store map[string]string `json:"store,omitempty"`
}

var (
	debloatName  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	debloatStore = regexp.MustCompile(`^[A-Z0-9]{8,16}$`)
)

// checkDebloatTarget refuses a target the kind does not take.
func checkDebloatTarget(kind, target string) error {
	for _, r := range target {
		if unicode.IsControl(r) || r == '=' || r == '|' {
			return fmt.Errorf("%s:%s: no control characters, = or | in a target", kind, target)
		}
	}
	switch kind {
	case "reg":
		parts := strings.Split(target, `\`)
		if len(parts) < 3 || (parts[0] != "HKLM" && parts[0] != "HKCU") || slices.Contains(parts, "") {
			return fmt.Errorf("reg:%s: a registry value is HKLM\\KEY\\NAME or HKCU\\KEY\\NAME", target)
		}
	case "task":
		if !strings.HasPrefix(target, `\`) || strings.HasSuffix(target, `\`) || strings.Contains(target, `\\`) {
			return fmt.Errorf(`task:%s: a task is \FOLDER\NAME`, target)
		}
	case "service", "appx", "feature":
		if !debloatName.MatchString(target) {
			return fmt.Errorf("%s:%s: a name of letters, digits, . _ -", kind, target)
		}
	case "uninstall":
		if _, ok := debloatUninstallable[strings.ToLower(target)]; !ok || !debloatName.MatchString(target) {
			return fmt.Errorf("uninstall:%s: lmice runs a program's own uninstaller only for %s (debloatUninstallable, ADR 0131)", target, strings.Join(sortedKeys(debloatUninstallable), ", "))
		}
	default:
		return fmt.Errorf("%q: an action's kind is one of %s", kind, strings.Join(debloatKinds, ", "))
	}
	if what := debloatProtected(kind, target); what != "" {
		return fmt.Errorf("%s:%s: %s is never changed by lmice debloat (ADR 0131), whatever the catalogue says", kind, target, what)
	}
	return nil
}

// What protects the PC is refused in code, not only left out of the
// catalogue: Defender, Windows Update, BitLocker, the firewall, UAC and
// Windows Security, Edge's and OneDrive's updates, and Edge removed (it is
// turned off, never taken out: OneDrive and Edge are turned off, not
// deleted, decided 2026-11-28). OneDrive as a Store package stays
// refused too; OneDrive is removed only by its own uninstaller, the one
// uninstall item debloatUninstallable allows (approved later on 2026-11-28,
// noted there). A
// catalogue line that touches one fails to load, so no edit of the data can
// turn them off.
var debloatProtectedServices = map[string]string{
	"windefend": "Defender", "wdnissvc": "Defender", "wdnisdrv": "Defender", "wdfilter": "Defender", "wdboot": "Defender", "sense": "Defender",
	"mdcoresvc": "Defender", "securityhealthservice": "Windows Security", "wscsvc": "Windows Security",
	"mpssvc": "the firewall", "bfe": "the firewall",
	"wuauserv": "Windows Update", "usosvc": "Windows Update", "waasmedicsvc": "Windows Update", "bits": "Windows Update", "trustedinstaller": "Windows Update",
	"bdesvc":     "BitLocker",
	"edgeupdate": "Edge's updates", "edgeupdatem": "Edge's updates",
}

var debloatProtectedPaths = []struct{ part, what string }{
	{`\windows defender`, "Defender"}, {`\microsoft antimalware`, "Defender"}, {`\windows advanced threat protection`, "Defender"},
	{`\windows defender security center`, "Windows Security"}, {`\securityhealth`, "Windows Security"},
	{`\windowsupdate`, "Windows Update"}, {`\updateorchestrator`, "Windows Update"}, {`\waasmedic`, "Windows Update"},
	{`\fve`, "BitLocker"}, {`\bitlocker`, "BitLocker"}, {`\deviceguard`, "Device Guard"},
	{`\firewallpolicy`, "the firewall"}, {`\windowsfirewall`, "the firewall"},
	{`\policies\system\enablelua`, "UAC"}, {`\policies\system\consentpromptbehavioradmin`, "UAC"},
	{`\microsoftedgeupdatetask`, "Edge's updates"}, {`\policies\microsoft\edgeupdate\update`, "Edge's updates"},
	{`\policies\microsoft\edgeupdate\autoupdatecheckperiodminutes`, "Edge's updates"},
	{`\onedrive standalone update task`, "OneDrive's updates"},
}

// debloatProtected names what a target would touch that lmice never
// changes, or "".
func debloatProtected(kind, target string) string {
	low := strings.ToLower(target)
	switch kind {
	case "service":
		return debloatProtectedServices[low]
	case "appx":
		if strings.HasPrefix(low, "microsoft.sechealthui") {
			return "Windows Security"
		}
		if strings.Contains(low, "microsoftedge") || strings.Contains(low, "onedrive") {
			return "Edge's or OneDrive's app package (lmice turns Edge off, never removes it; OneDrive goes only by its own uninstaller)"
		}
	case "uninstall":
		if strings.Contains(low, "edge") {
			return "Edge's app (lmice turns it off, never removes it)"
		}
	case "feature":
		if strings.Contains(low, "defender") {
			return "Defender"
		}
	case "reg", "task":
		for _, p := range debloatProtectedPaths {
			if strings.Contains(low, p.part) {
				return p.what
			}
		}
	}
	return ""
}

// checkDebloatValue refuses a value the kind does not take. Recorded says
// it is a value read from a PC (a tweak's before), which may be any the
// reader prints; a catalogue value is one lmice sets.
func checkDebloatValue(kind, value string, recorded bool) error {
	bad := fmt.Errorf("%s: %q is not a value lmice sets for a %s", kind, value, kind)
	for _, r := range value {
		if unicode.IsControl(r) {
			return bad
		}
	}
	switch kind {
	case "reg":
		if value == "absent" {
			return nil
		}
		typ, data, _ := strings.Cut(value, ":")
		switch typ {
		case "dword":
			_, err := strconv.ParseUint(data, 10, 32)
			if err != nil {
				return bad
			}
		case "qword":
			_, err := strconv.ParseUint(data, 10, 64)
			if err != nil {
				return bad
			}
		case "sz", "expandsz":
		default:
			return bad
		}
	case "service":
		ok := []string{"disabled", "manual", "auto", "delayed-auto"}
		if recorded {
			ok = append(ok, "boot", "system")
		}
		if !slices.Contains(ok, value) {
			return bad
		}
	case "task":
		if value != "disabled" && value != "enabled" {
			return bad
		}
	case "appx":
		if value != "absent" && !(recorded && slices.Contains([]string{"installed", "provisioned", "installed,provisioned"}, value)) {
			return bad
		}
	case "feature":
		if value != "off" && value != "on" {
			return bad
		}
	case "uninstall":
		if value != "absent" && !(recorded && value == "installed") {
			return bad
		}
	}
	return nil
}

// parseDebloatAction reads KIND:TARGET=VALUE (an appx or uninstall in the
// catalogue is TARGET alone: it is removed).
func parseDebloatAction(kind, entry string, recorded bool) (debloatAction, error) {
	target, value, ok := strings.Cut(entry, "=")
	if (kind == "appx" || kind == "uninstall") && !ok && !recorded {
		target, value, ok = entry, "absent", true
	}
	if !ok {
		return debloatAction{}, fmt.Errorf("%s: %q is TARGET=VALUE", kind, entry)
	}
	a := debloatAction{Kind: kind, Target: target, Value: value}
	if err := checkDebloatTarget(kind, target); err != nil {
		return a, err
	}
	return a, checkDebloatValue(kind, value, recorded)
}

// checkStateItem is a tweak's before or after line: KIND:TARGET=VALUE.
func checkStateItem(item string) error {
	kind, rest, ok := strings.Cut(item, ":")
	if !ok || !slices.Contains(debloatKinds, kind) {
		return fmt.Errorf("%q: a before or after line is KIND:TARGET=VALUE, KIND one of %s", item, strings.Join(debloatKinds, ", "))
	}
	_, err := parseDebloatAction(kind, rest, true)
	return err
}

// parseDebloatState reads a tweak's before or after lines by action key.
func parseDebloatState(lines []string) (map[string]string, []debloatAction) {
	values := map[string]string{}
	var actions []debloatAction
	for _, line := range lines {
		kind, rest, _ := strings.Cut(line, ":")
		a, err := parseDebloatAction(kind, rest, true)
		if err != nil {
			continue
		}
		values[a.key()] = a.Value
		actions = append(actions, a)
	}
	return values, actions
}

// parseDebloatCatalogue reads the catalogue: [[item]] tables in the same
// strict TOML subset as the tweaks file (tweaksfile.go).
func parseDebloatCatalogue(text string) ([]debloatItem, error) {
	var items []debloatItem
	var given map[string]bool
	strs := []string{"id", "title", "level", "why", "source"}
	lists := []string{"reg", "service", "task", "appx", "feature", "uninstall", "policy", "store"}
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		n := i + 1
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
			continue
		case line == "[[item]]":
			items = append(items, debloatItem{Store: map[string]string{}})
			given = map[string]bool{}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || len(items) == 0 {
			return nil, fmt.Errorf("line %d: want [[item]] and KEY = VALUE, got %q", n, line)
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if given[key] {
			return nil, fmt.Errorf("line %d: %s is given twice in one item", n, key)
		}
		given[key] = true
		it := &items[len(items)-1]
		switch {
		case slices.Contains(strs, key):
			s, rest, err := readString(value)
			if err != nil || strings.TrimSpace(rest) != "" {
				return nil, fmt.Errorf("line %d: %s wants one \"string\"", n, key)
			}
			*map[string]*string{"id": &it.ID, "title": &it.Title, "level": &it.Level, "why": &it.Why, "source": &it.Source}[key] = s
		case slices.Contains(lists, key):
			for strings.Count(value, "[")-strings.Count(value, "]") > 0 && i+1 < len(lines) {
				i++
				value += " " + strings.TrimSpace(stripComment(lines[i]))
			}
			entries, err := readList(value)
			if err != nil {
				return nil, fmt.Errorf("line %d: %s: %v", n, key, err)
			}
			for _, e := range entries {
				switch key {
				case "policy":
					if err := checkDebloatTarget("reg", e); err != nil {
						return nil, fmt.Errorf("line %d: policy: %v", n, err)
					}
					it.Policy = append(it.Policy, e)
				case "store":
					app, id, ok := strings.Cut(e, "=")
					if !ok || !debloatName.MatchString(app) || !debloatStore.MatchString(id) {
						return nil, fmt.Errorf("line %d: store: %q is PACKAGE=STOREID", n, e)
					}
					it.Store[app] = id
				default:
					a, err := parseDebloatAction(key, e, false)
					if err != nil {
						return nil, fmt.Errorf("line %d: %v", n, err)
					}
					it.Actions = append(it.Actions, a)
				}
			}
		default:
			return nil, fmt.Errorf("line %d: unknown key %q (keys: %s, %s)", n, key, strings.Join(strs, ", "), strings.Join(lists, ", "))
		}
	}
	seen, owner := map[string]bool{}, map[string]string{}
	for _, it := range items {
		switch {
		case !cli.PlainName(it.ID) || strings.ToLower(it.ID) != it.ID:
			return nil, fmt.Errorf("an item needs a plain lower-case id, got %q", it.ID)
		case seen[it.ID]:
			return nil, fmt.Errorf("item %q is there twice", it.ID)
		case it.Title == "" || it.Why == "" || it.Source == "":
			return nil, fmt.Errorf("item %s needs a title, a why and a source", it.ID)
		case !slices.Contains(debloatLevels, it.Level):
			return nil, fmt.Errorf("item %s: level %q is not one of %s", it.ID, it.Level, strings.Join(debloatLevels, ", "))
		case len(it.Actions) == 0:
			return nil, fmt.Errorf("item %s changes nothing", it.ID)
		}
		seen[it.ID] = true
		for _, a := range it.Actions {
			// One action, one item: two items setting one value would undo
			// each other's record.
			if other, ok := owner[strings.ToLower(a.key())]; ok {
				return nil, fmt.Errorf("%s is in both %s and %s", a.key(), other, it.ID)
			}
			owner[strings.ToLower(a.key())] = it.ID
		}
		for app := range it.Store {
			if !slices.Contains(it.Actions, debloatAction{Kind: "appx", Target: app, Value: "absent"}) {
				return nil, fmt.Errorf("item %s: store names %s, which it does not remove", it.ID, app)
			}
		}
	}
	return items, nil
}

// debloatCatalogue is the embedded catalogue; it is read by a test, so a
// broken one never ships.
func debloatCatalogue() []debloatItem {
	items, err := parseDebloatCatalogue(debloatCatalogueText)
	if err != nil {
		panic("debloat.toml: " + err.Error())
	}
	return items
}

// --- The PC's answer -------------------------------------------------------

// debloatStep is one line the script gets: what to read, and with a value
// what to set first.
type debloatStep struct {
	Kind, Target, Set, Store string
}

// debloatScriptFor is the script with its steps filled in as data.
func debloatScriptFor(apply bool, steps []debloatStep) string {
	var b strings.Builder
	for i, s := range steps {
		fmt.Fprintf(&b, "$steps += ,@(%s, %s, %s, %s, %s)\n", psQuoted(strconv.Itoa(i)), psQuoted(s.Kind), psQuoted(s.Target), psQuoted(s.Set), psQuoted(s.Store))
	}
	flag := "$false"
	if apply {
		flag = "$true"
	}
	script := strings.Replace(debloatWindowsScript, "@APPLY@", flag, 1)
	return strings.Replace(script, "@STEPS@\n", b.String(), 1)
}

// debloatRead is what the PC said.
type debloatRead struct {
	Admin bool
	User  string
	MDM   []string
	// Now is each step's value by its key (KIND:TARGET; policy:PATH for a
	// policy's value), as lmice writes values.
	Now map[string]string
	// Errors are the steps that could not be set, by key.
	Errors map[string]string
}

// debloatValue is the reader's value as lmice writes it: a registry value
// as dword:N, qword:N, sz:TEXT or expandsz:TEXT (other:REG_TYPE for one
// lmice does not write).
func debloatValue(kind, raw string) string {
	if (kind != "reg" && kind != "policy") || raw == "absent" || raw == "unread" {
		return raw
	}
	typ, data, _ := strings.Cut(raw, " ")
	number := func(bits int) (uint64, bool) {
		n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(data)), "0x"), 16, bits)
		return n, err == nil
	}
	switch typ {
	case "REG_DWORD":
		if n, ok := number(32); ok {
			return "dword:" + strconv.FormatUint(n, 10)
		}
	case "REG_QWORD":
		if n, ok := number(64); ok {
			return "qword:" + strconv.FormatUint(n, 10)
		}
	case "REG_SZ":
		return "sz:" + data
	case "REG_EXPAND_SZ":
		return "expandsz:" + data
	}
	return "other:" + typ
}

// parseDebloatRead reads the script's lines for these steps.
func parseDebloatRead(raw string, steps []debloatStep) (debloatRead, error) {
	r := debloatRead{Now: map[string]string{}, Errors: map[string]string{}}
	done := false
	step := func(value string) (debloatStep, string, bool) {
		index, rest, ok := strings.Cut(value, "|")
		i, err := strconv.Atoi(index)
		if !ok || err != nil || i < 0 || i >= len(steps) {
			return debloatStep{}, "", false
		}
		return steps[i], rest, true
	}
	for _, kv := range probe.Lines(raw) {
		key, value := kv.Key, kv.Value
		switch key {
		case "admin":
			r.Admin = value == "yes"
		case "user":
			r.User = value
		case "mdm":
			r.MDM = append(r.MDM, value)
		case "now":
			if s, rest, ok := step(value); ok {
				r.Now[s.Kind+":"+s.Target] = debloatValue(s.Kind, rest)
			}
		case "error":
			if s, rest, ok := step(value); ok {
				r.Errors[s.Kind+":"+s.Target] = rest
			}
		case "debloat":
			done = value == "ok"
		}
	}
	if !done {
		return r, fmt.Errorf("the PC did not answer to its end (%s)", firstLine(raw))
	}
	return r, nil
}

// debloatRunner runs the script on the PC: over its own SSH, or here on
// lmice.exe's own PC. Tests replace it with a fake PC.
var debloatRunner = func(m Machine, this, script string, timeout time.Duration) (string, error) {
	out, _, err := scriptOn(m, this, "", script, timeout)
	return out, err
}

func readDebloat(m Machine, this string, apply bool, steps []debloatStep) (debloatRead, error) {
	timeout := 2 * time.Minute
	if apply {
		// Removing an app for every account, or a winget install, takes time.
		timeout = 15 * time.Minute
	}
	raw, err := debloatRunner(m, this, debloatScriptFor(apply, steps), timeout)
	if err != nil {
		return debloatRead{}, err
	}
	r, err := parseDebloatRead(raw, steps)
	if err != nil {
		return r, fmt.Errorf("%s: %v", m.ID, err)
	}
	return r, nil
}

// --- Judging -------------------------------------------------------------

// debloatChange is one value as it is and as it would be.
type debloatChange struct {
	Action string `json:"action"`
	Now    string `json:"now"`
	New    string `json:"new"`
}

// debloatState is one item on a PC.
type debloatState struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Level string `json:"level,omitempty"`
	Why   string `json:"why,omitempty"`
	// State: applied (by lmice, as recorded), drifted (applied by lmice, and
	// a value went back), not-applied, already (so without lmice), held (a
	// policy decides), unread (needs an administrator to read), refused.
	State   string          `json:"state"`
	Detail  string          `json:"detail,omitempty"`
	Changes []debloatChange `json:"changes,omitempty"`
	// OneWay are the apps lmice cannot reinstall (no Store id known).
	OneWay []string `json:"one_way,omitempty"`
	// Reinstall is the command an uninstall's undo runs (winget, as the
	// account lmice logs in with), also the one to type at the PC when
	// winget does not run over SSH.
	Reinstall []string `json:"reinstall,omitempty"`
	Tweak     string   `json:"tweak,omitempty"`
}

// sameDebloat: two values the same for this kind (an app is there or not;
// a registry value's type and data, letters' case aside for a name).
func sameDebloat(kind, a, b string) bool {
	if kind == "appx" {
		return (a == "absent") == (b == "absent")
	}
	return a == b
}

func isPoliciesKey(target string) bool {
	return strings.Contains(strings.ToLower(target), `\software\policies\`)
}

// debloatHeld says which policy decides the item, or "".
func debloatHeld(it debloatItem, r debloatRead, recorded map[string]string) string {
	for _, p := range it.Policy {
		if v := r.Now["policy:"+p]; v != "" && v != "absent" && v != "unread" {
			return fmt.Sprintf("held by a policy: %s is %s (changed where the policy is made, never by lmice)", p, v)
		}
	}
	for _, a := range it.Actions {
		v := r.Now[a.key()]
		if a.Kind == "reg" && isPoliciesKey(a.Target) && v != "" && v != "absent" && v != a.Value && v != recorded[a.key()] {
			return fmt.Sprintf("held by a policy or set by hand: %s is %s (lmice leaves a value under Policies it did not set)", a.Target, v)
		}
	}
	return ""
}

// debloatPlan judges an item for apply: its state and, when it is to be
// applied, its changes. before is a recorded tweak's before values (an
// item applied earlier keeps the value found the first time).
func debloatPlan(it debloatItem, r debloatRead, recorded *Tweak) debloatState {
	st := debloatState{ID: it.ID, Title: it.Title, Level: it.Level, Why: it.Why}
	var before map[string]string
	if recorded != nil {
		before, _ = parseDebloatState(recorded.Before)
		st.Tweak = recorded.Name
	}
	if held := debloatHeld(it, r, before); held != "" {
		st.State, st.Detail = "held", held
		return st
	}
	for _, a := range it.Actions {
		now := r.Now[a.key()]
		switch {
		case now == "" || now == "unread":
			st.State, st.Detail = "unread", a.key()+" is read by an administrator only"
			st.Changes = nil
			return st
		case strings.HasPrefix(now, "other:"):
			st.State, st.Detail = "refused", fmt.Sprintf("%s holds a %s value, which lmice could not put back", a.Target, strings.TrimPrefix(now, "other:"))
			st.Changes = nil
			return st
		case now == "absent" && a.Kind != "reg" && a.Kind != "appx":
			// Not on this PC (a service or a feature of another edition).
			continue
		case sameDebloat(a.Kind, now, a.Value):
			continue
		}
		st.Changes = append(st.Changes, debloatChange{Action: a.key(), Now: now, New: a.Value})
		if a.Kind == "appx" && it.Store[a.Target] == "" {
			st.OneWay = append(st.OneWay, a.Target)
		}
		if a.Kind == "uninstall" {
			st.Reinstall = append(st.Reinstall, wingetReinstall(a.Target))
		}
	}
	switch {
	case len(st.Changes) > 0 && recorded != nil:
		st.State, st.Detail = "drifted", debloatDriftText(st.Changes)
	case len(st.Changes) > 0:
		st.State = "not-applied"
	case recorded != nil:
		st.State = "applied"
	default:
		st.State, st.Detail = "already", "already so, not by lmice"
	}
	return st
}

func debloatDriftText(changes []debloatChange) string {
	parts := make([]string, len(changes))
	for i, c := range changes {
		parts[i] = fmt.Sprintf("%s is %s again, lmice set %s", c.Action, c.Now, c.New)
	}
	return strings.Join(parts, "; ")
}

// debloatUndoState judges a recorded tweak for undo: the values to put back
// (now still what lmice set), or why it is skipped (one was changed since).
func debloatUndoState(t Tweak, r debloatRead, store map[string]string) (debloatState, []debloatAction) {
	id := strings.TrimPrefix(t.Name, "debloat-")
	st := debloatState{ID: id, Title: t.What, Tweak: t.Name}
	before, _ := parseDebloatState(t.Before)
	_, after := parseDebloatState(t.After)
	var restore []debloatAction
	var changed []string
	for _, a := range after {
		was, known := before[a.key()]
		now := r.Now[a.key()]
		switch {
		case !known:
			changed = append(changed, a.key()+" has no recorded value before")
		case now == "" || now == "unread":
			st.State, st.Detail = "unread", a.key()+" is read by an administrator only"
			return st, nil
		case sameDebloat(a.Kind, now, was):
			// Already back as it was (Windows put it back).
		case sameDebloat(a.Kind, now, a.Value):
			st.Changes = append(st.Changes, debloatChange{Action: a.key(), Now: now, New: was})
			restore = append(restore, debloatAction{Kind: a.Kind, Target: a.Target, Value: was})
			if a.Kind == "appx" && store[a.Target] == "" {
				st.OneWay = append(st.OneWay, a.Target)
			}
			if a.Kind == "uninstall" {
				st.Reinstall = append(st.Reinstall, wingetReinstall(a.Target))
			}
		default:
			changed = append(changed, fmt.Sprintf("%s is now %s, lmice set %s", a.key(), now, a.Value))
		}
	}
	if len(changed) > 0 {
		st.State, st.Detail, st.Changes = "refused", "changed since lmice set it, so lmice leaves the whole item as it is: "+strings.Join(changed, "; "), nil
		return st, nil
	}
	st.State = "applied"
	if len(st.Changes) == 0 {
		st.Detail = "every value is already back as it was"
	}
	return st, restore
}

// wingetReinstall is the command that puts an uninstalled program back.
func wingetReinstall(target string) string {
	return "winget install --id " + debloatUninstallable[strings.ToLower(target)] + " --exact --source winget"
}

// --- Records -------------------------------------------------------------

// debloatTweaks are the device's recorded debloat tweaks, by item id.
func debloatTweaks(device string) map[string]Tweak {
	out := map[string]Tweak{}
	fleetFile, err := fleetFilePath()
	if err != nil {
		return out
	}
	tweaks, err := loadTweaks(fleetFile, device)
	if err != nil {
		return out
	}
	for _, t := range tweaks {
		if strings.HasPrefix(t.Name, "debloat-") && len(t.After) > 0 {
			out[strings.TrimPrefix(t.Name, "debloat-")] = t
		}
	}
	return out
}

// debloatTweak is the record of an applied item: the value found before
// each action (an earlier record's when there is one) and the value set.
// Only the values lmice changed (took) are in it, with those an earlier
// record of the item holds.
func debloatTweak(device string, it debloatItem, r debloatRead, old *Tweak, took map[string]bool) Tweak {
	var oldBefore map[string]string
	if old != nil {
		oldBefore, _ = parseDebloatState(old.Before)
	}
	t := Tweak{Name: "debloat-" + it.ID, What: it.Title + " (lmice debloat " + it.ID + ")", Why: it.Why, Since: backupDate(), Source: "lmice debloat",
		Undo: fmt.Sprintf("lmice debloat undo %s -d %s -y", it.ID, device)}
	if old != nil && old.Since != "" {
		t.Since = old.Since
	}
	for _, a := range it.Actions {
		was, ok := oldBefore[a.key()]
		if !ok && !took[a.key()] {
			continue
		}
		if !ok {
			was = r.Now[a.key()]
		}
		t.Before = append(t.Before, a.key()+"="+was)
		t.After = append(t.After, a.String())
		// lmice tweaks reads a value under a Policies key: this tweak
		// explains it.
		if a.Kind == "reg" && isPoliciesKey(a.Target) {
			t.Windows = append(t.Windows, "policy:"+a.Target)
		}
	}
	return t
}

// retiredTweakText is the tweaks file with one tweak commented out, the
// note before it: the record of what was there stays in the file (and in
// git), and lmice no longer reads it.
func retiredTweakText(text, name, note string) (string, bool, error) {
	tweaks, spans, err := parseTweakSpans(text)
	if err != nil {
		return text, false, err
	}
	lines := strings.Split(text, "\n")
	for i, t := range tweaks {
		if t.Name != name {
			continue
		}
		last := spans[i].end
		for last > spans[i].start+1 && (strings.TrimSpace(lines[last-1]) == "" || strings.HasPrefix(strings.TrimSpace(lines[last-1]), "#")) {
			last--
		}
		block := []string{"# " + note}
		for _, l := range lines[spans[i].start:last] {
			block = append(block, "# "+l)
		}
		out := append(append(append([]string{}, lines[:spans[i].start]...), block...), lines[last:]...)
		return strings.Join(out, "\n"), true, nil
	}
	return text, false, nil
}

// retireTweak comments a tweak out in the device's tweaks file, committed
// and pushed as saveTweak does.
func retireTweak(machine, name, note, by string) string {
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
	if err != nil {
		return "not recorded (" + err.Error() + ")"
	}
	text, found, err := retiredTweakText(string(raw), name, note)
	if err != nil || !found {
		return fmt.Sprintf("not recorded (%s has no tweak %s: %v)", file, name, err)
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		return "not recorded (" + err.Error() + ")"
	}
	return committedTweaks(filepath.Dir(fleetFile), file, fmt.Sprintf("%s: tweak %s undone (%s)", machine, name, by))
}

// --- Commands ------------------------------------------------------------

const debloatUsage = "usage: lmice debloat [-d D | --fleet] | lmice debloat apply ITEM...|--level essential|extra -d D -n|-y | lmice debloat undo ITEM...|--all -d D -n|-y"

// cmdDebloat is `lmice debloat` in the command table (main.go): its help and how it runs.
var cmdDebloat = Command{
	Name:       "debloat",
	About:      "Bloat taken out of a Windows PC, every change recorded and reversible (ADR 0131): lists lmice's own catalogue (seeded from WinUtil's Essential tweaks, with Edge and OneDrive kept from starting at sign-in; level extra, which a fleet's join does not apply, uninstalls OneDrive by its own uninstaller, the undo reinstalling it with winget; data only: registry values, service start types, scheduled tasks, apps, optional features, a listed program's registered uninstaller) with each item's state on the PC (applied by lmice, went back, not applied, already so, held by a policy); apply shows each value as it is and as it would be, then sets it, reads it back from Windows and records the item as a tweak debloat-ITEM with the exact value before; undo puts that value back only where Windows still holds what lmice set; a PC in an MDM (Intune) is read only, a value a policy holds is left alone, and an app is removed for every account with its provisioned copy (undo reinstalls it from the Store with winget where its Store id is known; the plan says when it is not); exit 4 when an applied item went back (Attention warns; lmice never sets it again by itself)",
	Details:    "The catalogue is data (lmicego/debloat.toml): each item has an id, a title, a one-line why, its source and its actions. Never in it, and refused in code if a line names one: BitLocker, Defender, Windows Security, SmartScreen, Windows Update, UAC or the firewall turned off, Edge removed, Edge's or OneDrive's updates off, any uninstaller but the listed one (OneDrive's), downloaded code, deleted files.\n\nHKCU values are the account lmice logs in with on the PC. Registry values under HKLM, services, tasks, apps and features need an administrator: an administrator's SSH session is elevated; for another account lmice says the exact step.",
	Example:    "lmice debloat -d D; lmice debloat apply --level essential -d D -n; lmice debloat apply telemetry widgets -d D -y; lmice debloat undo telemetry -d D -y; lmice debloat undo --all -d D -n; lmice debloat --fleet -o json",
	Changes:    true,
	Data:       dataMachine,
	words:      true,
	options:    "Options: -d D (one Windows PC; this PC on lmice.exe), --fleet (every PC with a recorded item: the drift check), -o json; apply ITEM... | --level essential|extra, -n (the plan), -y; undo ITEM... | --all, -n, -y\n",
	run:        runDebloat,
	Systems:    []string{"windows"},
	Controller: true,
}

func runDebloat(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) == 0 {
		return showDebloat(opts, out)
	}
	words := opts.Rest[1:]
	switch opts.Rest[0] {
	case "apply":
		return applyDebloat(opts, words, out)
	case "undo":
		return undoDebloat(opts, words, out)
	}
	return cli.UsageError(debloatUsage)
}

// debloatDevice is one PC's answer to `lmice debloat`.
type debloatDevice struct {
	Device  string         `json:"device"`
	Status  string         `json:"status"`
	Detail  string         `json:"detail,omitempty"`
	User    string         `json:"user,omitempty"`
	Admin   bool           `json:"admin"`
	MDM     []string       `json:"mdm,omitempty"`
	Items   []debloatState `json:"items"`
	Drifted int            `json:"drifted"`
}

// debloatAttention is an Attention item (the Rust Attention reads them).
type debloatAttention struct {
	Subject  string `json:"subject"`
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix"`
}

// debloatSteps are the read steps for these items and records.
func debloatSteps(items []debloatItem, recorded map[string]Tweak) []debloatStep {
	var steps []debloatStep
	seen := map[string]bool{}
	add := func(kind, target string) {
		if k := kind + ":" + target; !seen[k] {
			seen[k] = true
			steps = append(steps, debloatStep{Kind: kind, Target: target})
		}
	}
	for _, it := range items {
		for _, a := range it.Actions {
			add(a.Kind, a.Target)
		}
		for _, p := range it.Policy {
			add("policy", p)
		}
	}
	ids := make([]string, 0, len(recorded))
	for id := range recorded {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		_, after := parseDebloatState(recorded[id].After)
		for _, a := range after {
			add(a.Kind, a.Target)
		}
	}
	return steps
}

// debloatOnDevice reads one PC: every catalogue item's state, and each
// recorded item no longer in the catalogue.
func debloatOnDevice(m Machine, this string) debloatDevice {
	d := debloatDevice{Device: m.ID, Status: "ok", Items: []debloatState{}}
	if !m.Windows {
		d.Status, d.Detail = "not-windows", "lmice debloat is for a Windows PC"
		return d
	}
	if m.ID != this && m.leftAlone() != "" {
		d.Status, d.Detail = "offline", m.leftAlone()
		return d
	}
	catalogue := debloatCatalogue()
	recorded := debloatTweaks(m.ID)
	r, err := readDebloat(m, this, false, debloatSteps(catalogue, recorded))
	if err != nil {
		d.Status, d.Detail = "error", err.Error()
		return d
	}
	d.User, d.Admin, d.MDM = r.User, r.Admin, r.MDM
	for _, it := range catalogue {
		var old *Tweak
		if t, ok := recorded[it.ID]; ok {
			old = &t
		}
		st := debloatPlan(it, r, old)
		if old != nil {
			// A recorded item is judged against what lmice set then.
			st = debloatDrift(st, *old, r)
		}
		d.Items = append(d.Items, st)
		delete(recorded, it.ID)
	}
	for id, t := range recorded {
		st := debloatDrift(debloatState{ID: id, Title: t.What, Tweak: t.Name}, t, r)
		d.Items = append(d.Items, st)
	}
	for _, st := range d.Items {
		if st.State == "drifted" {
			d.Drifted++
		}
	}
	return d
}

// debloatDrift judges a recorded item: applied while every value is still
// the one lmice set, drifted when one went back.
func debloatDrift(st debloatState, t Tweak, r debloatRead) debloatState {
	_, after := parseDebloatState(t.After)
	st.Tweak, st.State, st.Detail, st.Changes = t.Name, "applied", "", nil
	for _, a := range after {
		now := r.Now[a.key()]
		if now == "" || now == "unread" {
			st.State, st.Detail = "unread", a.key()+" is read by an administrator only"
			st.Changes = nil
			return st
		}
		if !sameDebloat(a.Kind, now, a.Value) {
			st.Changes = append(st.Changes, debloatChange{Action: a.key(), Now: now, New: a.Value})
		}
	}
	if len(st.Changes) > 0 {
		st.State, st.Detail = "drifted", debloatDriftText(st.Changes)
	}
	return st
}

func showDebloat(opts cli.Options, out io.Writer) error {
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	var targets []Machine
	if opts.Fleet {
		// Every Windows PC with a recorded debloat item: the drift check
		// Attention runs. A PC without one has nothing to compare.
		for _, m := range machines {
			if m.Windows && len(debloatTweaks(m.ID)) > 0 {
				targets = append(targets, m)
			}
		}
	} else if targets, err = machinesFor(this, machines, opts); err != nil {
		return err
	}
	report := struct {
		Devices   []debloatDevice    `json:"devices"`
		Attention []debloatAttention `json:"attention"`
	}{Devices: []debloatDevice{}, Attention: []debloatAttention{}}
	drifted := false
	for _, m := range targets {
		d := debloatOnDevice(m, this)
		report.Devices = append(report.Devices, d)
		if d.Drifted == 0 {
			continue
		}
		drifted = true
		var ids, details []string
		for _, st := range d.Items {
			if st.State == "drifted" {
				ids = append(ids, st.ID)
				details = append(details, st.ID+": "+st.Detail)
			}
		}
		report.Attention = append(report.Attention, debloatAttention{Subject: d.Device, Code: "drifted", Severity: "warn",
			Title:  fmt.Sprintf("%s: %d debloat item(s) went back (a Windows update, an app or a person)", d.Device, d.Drifted),
			Detail: strings.Join(details, "; "),
			Fix:    fmt.Sprintf("lmice debloat apply %s -d %s -y sets them again (lmice never does so by itself); or lmice debloat undo %s -d %s -y to let them be", strings.Join(ids, " "), d.Device, strings.Join(ids, " "), d.Device)})
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, report); err != nil {
			return err
		}
	} else {
		for _, d := range report.Devices {
			fmt.Fprint(out, textDebloatDevice(d))
		}
		if len(report.Devices) == 0 {
			fmt.Fprintln(out, "no Windows PC has a recorded debloat item (lmice debloat -d D shows one PC's catalogue)")
		}
	}
	if drifted {
		return cli.ErrFound
	}
	return nil
}

func textDebloatDevice(d debloatDevice) string {
	var b strings.Builder
	if d.Status != "ok" {
		fmt.Fprintf(&b, "%-14s %s: %s\n", d.Device, d.Status, d.Detail)
		return b.String()
	}
	who := "not an administrator: apps and features are read by an administrator only, and most changes need one"
	if d.Admin {
		who = "an administrator"
	}
	fmt.Fprintf(&b, "%s: lmice logs in as %s (%s; HKCU values are this account's)\n", d.Device, cmp.Or(d.User, "an account it did not name"), who)
	if len(d.MDM) > 0 {
		fmt.Fprintf(&b, "  enrolled in an MDM (%s): read only, changed where the MDM is managed\n", strings.Join(d.MDM, ", "))
	}
	for _, st := range d.Items {
		line := st.Title
		switch {
		case st.Detail != "":
			line += ": " + st.Detail
		case st.State == "not-applied":
			line += fmt.Sprintf(" (%d change(s))", len(st.Changes))
		}
		fmt.Fprintf(&b, "  %-12s %-22s %s\n", st.State, st.ID, line)
	}
	fmt.Fprintf(&b, "  (lmice debloat apply ITEM... -d %s -n shows a plan; --level essential for all; undo ITEM... puts back what lmice recorded)\n", d.Device)
	return b.String()
}

// debloatArgs reads apply's and undo's words: item ids, --level L (apply)
// or --all (undo).
func debloatArgs(words []string, undo bool) (ids []string, level string, all bool, err error) {
	for i := 0; i < len(words); i++ {
		switch w := words[i]; {
		case w == "--level" && !undo && i+1 < len(words):
			i++
			level = words[i]
			if !slices.Contains(debloatLevels, level) {
				return nil, "", false, cli.UsageError(fmt.Sprintf("--level %s: the levels are %s", level, strings.Join(debloatLevels, ", ")))
			}
		case w == "--all" && undo:
			all = true
		case strings.HasPrefix(w, "-"):
			return nil, "", false, cli.UsageError(debloatUsage)
		default:
			ids = append(ids, w)
		}
	}
	if len(ids) == 0 && level == "" && !all || len(ids) > 0 && (level != "" || all) {
		return nil, "", false, cli.UsageError(debloatUsage)
	}
	return ids, level, all, nil
}

// debloatTarget is the one PC apply and undo change.
func debloatTarget(opts cli.Options) (string, Machine, error) {
	if len(opts.Devices) > 1 || opts.Fleet {
		return "", Machine{}, cli.UsageError("lmice debloat apply and undo change one PC: -d D")
	}
	this, m, err := oneMachine(opts)
	if err != nil {
		return "", m, err
	}
	switch {
	case !m.Windows:
		return "", m, fmt.Errorf("%s is not a Windows PC: lmice debloat is for Windows", m.ID)
	case m.Held != "":
		return "", m, fmt.Errorf("%s is held (lmice hold): %s; nothing was changed", m.ID, m.Held)
	case m.ID != this && m.Offline != "":
		return "", m, fmt.Errorf("%s: %s", m.ID, m.Offline)
	}
	return this, m, nil
}

// debloatRefusal is why nothing may change on the PC, or nil: an MDM
// enrollment, or an account that is not an administrator when a change
// needs one (with the exact next step).
func debloatRefusal(m Machine, r debloatRead, changes []debloatChange, again string) error {
	if len(r.MDM) > 0 {
		return fmt.Errorf("%s is enrolled in an MDM (%s): its settings are changed where the MDM is managed, never by lmice (ADR 0122). Nothing was changed", m.ID, strings.Join(r.MDM, ", "))
	}
	if r.Admin {
		return nil
	}
	for _, c := range changes {
		// HKCU and a program installed for this account alone (its
		// uninstaller and winget run as the account) need no administrator.
		if !strings.HasPrefix(c.Action, `reg:HKCU\`) && !strings.HasPrefix(c.Action, "uninstall:") {
			account := cmp.Or(r.User, "ACCOUNT")
			if i := strings.LastIndex(account, `\`); i >= 0 {
				account = account[i+1:]
			}
			return fmt.Errorf("the account lmice logs in with on %s (%s) is not an administrator (its SSH session is not elevated), and %s needs one: nothing was changed. On %s, in PowerShell opened as administrator: net localgroup Administrators %s /add; then: %s", m.ID, cmp.Or(r.User, "its name not read"), c.Action, m.ID, account, again)
		}
	}
	return nil
}

func textDebloatPlan(states []debloatState, verb string) string {
	var b strings.Builder
	for _, st := range states {
		if len(st.Changes) == 0 {
			fmt.Fprintf(&b, "  %-22s %s: %s\n", st.ID, st.State, cmp.Or(st.Detail, "nothing to change"))
			continue
		}
		fmt.Fprintf(&b, "  %-22s %s %s\n", st.ID, verb, st.Title)
		for _, c := range st.Changes {
			fmt.Fprintf(&b, "      %s: %s -> %s\n", c.Action, c.Now, c.New)
		}
		for _, app := range st.OneWay {
			if verb == "apply" {
				fmt.Fprintf(&b, "      one-way: no Store id is known for %s, so lmice debloat undo cannot reinstall it (the Microsoft Store by hand can, if it lists it)\n", app)
			} else {
				fmt.Fprintf(&b, "      %s cannot be reinstalled by lmice (no Store id known): install it from the Microsoft Store by hand; its record stays\n", app)
			}
		}
		for _, cmd := range st.Reinstall {
			if verb == "apply" {
				fmt.Fprintf(&b, "      undo: lmice debloat undo runs %s as this account; over SSH winget often does not run (Microsoft's winget-cli issues 5598, 6334), and then the undo says to type it at the PC, signed in as this account\n", cmd)
			} else {
				fmt.Fprintf(&b, "      runs %s as this account; if winget does not run over SSH, type it at the PC signed in as this account, then run this undo again to close the record\n", cmd)
			}
		}
	}
	return b.String()
}

func applyDebloat(opts cli.Options, words []string, out io.Writer) (err error) {
	ids, level, _, err := debloatArgs(words, false)
	if err != nil {
		return err
	}
	catalogue := debloatCatalogue()
	var chosen []debloatItem
	for _, it := range catalogue {
		if it.Level == level || slices.Contains(ids, it.ID) {
			chosen = append(chosen, it)
		}
	}
	for _, id := range ids {
		if !slices.Contains(debloatIDs(catalogue), id) {
			return cli.UsageError(fmt.Sprintf("%q is not in the catalogue (lmice debloat lists it): %s", id, strings.Join(debloatIDs(catalogue), ", ")))
		}
	}
	this, m, err := debloatTarget(opts)
	if err != nil {
		return err
	}
	recorded := debloatTweaks(m.ID)
	r, err := readDebloat(m, this, false, debloatSteps(chosen, nil))
	if err != nil {
		return err
	}
	var plan []debloatState
	var planned []debloatChange
	for _, it := range chosen {
		var old *Tweak
		if t, ok := recorded[it.ID]; ok {
			old = &t
		}
		st := debloatPlan(it, r, old)
		plan = append(plan, st)
		planned = append(planned, st.Changes...)
	}
	words = append([]string{"apply"}, words...)
	again := fmt.Sprintf("lmice debloat %s -d %s -y", strings.Join(words, " "), m.ID)
	answer := map[string]any{"device": m.ID, "user": r.User, "admin": r.Admin, "plan": plan}
	// An item only an administrator can read (an app, a feature) needs one
	// as much as a change does.
	needs := planned
	for _, st := range plan {
		if st.State == "unread" {
			needs = append(needs, debloatChange{Action: strings.Fields(st.Detail)[0]})
		}
	}
	if refusal := debloatRefusal(m, r, needs, again); refusal != nil && len(needs) > 0 {
		return refusal
	}
	if len(planned) == 0 {
		if opts.JSON {
			answer["detail"] = "nothing to change"
			return cli.WriteJSON(out, answer)
		}
		fmt.Fprintf(out, "%s: nothing to change\n%s", m.ID, textDebloatPlan(plan, "apply"))
		return nil
	}
	if !opts.JSON {
		fmt.Fprintf(out, "%s: the plan (HKCU is %s's):\n%s", m.ID, cmp.Or(r.User, "the account lmice logs in with"), textDebloatPlan(plan, "apply"))
	}
	// Each change is recorded as a tweak in the fleet folder, the only
	// place debloat undo reads its value before from: without that folder
	// an apply changed Windows and recorded nothing, and undo refused it.
	// So it is refused before anything changes, -n too.
	if _, ferr := fleetFilePath(); ferr != nil {
		if opts.JSON {
			answer["detail"] = "refused: no fleet folder to record the changes in"
			_ = cli.WriteJSON(out, answer)
		}
		refusal := fmt.Errorf("%s: nothing was changed: debloat records each change, with its value before, as a tweak in the fleet folder, which debloat undo reads; %w", m.ID, ferr)
		if opts.JSON {
			return cli.Answered{Err: refusal}
		}
		return refusal
	}
	question := fmt.Sprintf("Apply %d change(s) on %s, each item recorded as a tweak debloat-ITEM with its value before (the plan above)?", len(planned), m.ID)
	if err := cli.Approve(opts, question); err != nil {
		if opts.JSON {
			_ = cli.WriteJSON(out, answer)
			if errors.Is(err, cli.ErrPlanned) {
				return err
			}
			return cli.Answered{Err: err}
		}
		return err
	}
	defer func() { changes.RecordApproved("debloat.apply", question, err) }()
	steps := debloatSteps(chosen, nil)
	set := map[string]debloatChange{}
	for _, c := range planned {
		set[c.Action] = c
	}
	for i, s := range steps {
		if c, ok := set[s.Kind+":"+s.Target]; ok {
			steps[i].Set = c.New
		}
	}
	after, err := readDebloat(m, this, true, steps)
	if err != nil {
		return err
	}
	var failed []string
	var done []map[string]string
	for i, it := range chosen {
		st := plan[i]
		if len(st.Changes) == 0 {
			continue
		}
		took := map[string]bool{}
		for _, c := range st.Changes {
			kind, _, _ := strings.Cut(c.Action, ":")
			if now := after.Now[c.Action]; sameDebloat(kind, now, c.New) {
				took[c.Action] = true
			} else {
				failed = append(failed, fmt.Sprintf("%s: %s is %s, not %s (%s)", it.ID, c.Action, cmp.Or(now, "unread"), c.New, cmp.Or(after.Errors[c.Action], "Windows did not take it")))
			}
		}
		if len(took) == 0 {
			continue
		}
		// What lmice found before is r (the read before the change).
		var old *Tweak
		if t, ok := recorded[it.ID]; ok {
			old = &t
		}
		t := debloatTweak(m.ID, it, r, old, took)
		done = append(done, map[string]string{"id": it.ID, "tweak": t.Name, "recorded": saveTweak(m.ID, t, "lmice debloat", false)})
	}
	answer["done"], answer["failed"] = done, failed
	if opts.JSON {
		if err := cli.WriteJSON(out, answer); err != nil {
			return err
		}
	} else {
		for _, d := range done {
			fmt.Fprintf(out, "%s: %s applied, read back from Windows; tweak %s %s\n", m.ID, d["id"], d["tweak"], d["recorded"])
		}
		fmt.Fprintf(out, "  (some take effect after signing out or a restart; lmice debloat undo ITEM -d %s -y puts one back)\n", m.ID)
	}
	if len(failed) > 0 {
		err = fmt.Errorf("%s: %d change(s) did not take: %s", m.ID, len(failed), strings.Join(failed, "; "))
		if opts.JSON {
			return cli.Answered{Err: err}
		}
		return err
	}
	return nil
}

func debloatIDs(items []debloatItem) []string {
	ids := make([]string, len(items))
	for i, it := range items {
		ids[i] = it.ID
	}
	return ids
}

func undoDebloat(opts cli.Options, words []string, out io.Writer) (err error) {
	ids, _, all, err := debloatArgs(words, true)
	if err != nil {
		return err
	}
	this, m, err := debloatTarget(opts)
	if err != nil {
		return err
	}
	recorded := debloatTweaks(m.ID)
	var chosen []Tweak
	have := make([]string, 0, len(recorded))
	for id := range recorded {
		have = append(have, id)
	}
	sort.Strings(have)
	for _, id := range have {
		if all || slices.Contains(ids, id) {
			chosen = append(chosen, recorded[id])
		}
	}
	for _, id := range ids {
		if _, ok := recorded[id]; !ok {
			return cli.UsageError(fmt.Sprintf("%s has no recorded debloat item %q (recorded: %s)", m.ID, id, cmp.Or(strings.Join(have, ", "), "none")))
		}
	}
	if len(chosen) == 0 {
		fmt.Fprintf(out, "%s: no debloat item is recorded, nothing to undo\n", m.ID)
		return nil
	}
	only := map[string]Tweak{}
	for _, t := range chosen {
		only[strings.TrimPrefix(t.Name, "debloat-")] = t
	}
	steps := debloatSteps(nil, only)
	r, err := readDebloat(m, this, false, steps)
	if err != nil {
		return err
	}
	store := map[string]string{}
	for _, it := range debloatCatalogue() {
		for app, id := range it.Store {
			store[app] = id
		}
	}
	var plan []debloatState
	var planned []debloatChange
	restore := map[string]debloatAction{}
	for _, t := range chosen {
		st, back := debloatUndoState(t, r, store)
		plan = append(plan, st)
		for _, a := range back {
			if a.Kind == "appx" && store[a.Target] == "" {
				continue
			}
			restore[a.key()] = a
		}
		for _, c := range st.Changes {
			if kind, target, _ := strings.Cut(c.Action, ":"); kind != "appx" || store[target] != "" {
				planned = append(planned, c)
			}
		}
	}
	words = append([]string{"undo"}, words...)
	again := fmt.Sprintf("lmice debloat %s -d %s -y", strings.Join(words, " "), m.ID)
	if refusal := debloatRefusal(m, r, planned, again); refusal != nil && len(planned) > 0 {
		return refusal
	}
	answer := map[string]any{"device": m.ID, "user": r.User, "admin": r.Admin, "plan": plan}
	// A record whose values are all back already is closed too.
	closing := 0
	for _, st := range plan {
		if st.State == "applied" && len(st.Changes) == 0 {
			closing++
		}
	}
	if len(planned) == 0 && closing == 0 {
		if opts.JSON {
			answer["detail"] = "nothing lmice can put back"
			return cli.WriteJSON(out, answer)
		}
		fmt.Fprintf(out, "%s: nothing lmice can put back\n%s", m.ID, textDebloatPlan(plan, "undo"))
		return nil
	}
	if !opts.JSON {
		fmt.Fprintf(out, "%s: the plan, each value put back as lmice recorded it:\n%s", m.ID, textDebloatPlan(plan, "undo"))
	}
	question := fmt.Sprintf("Put back %d value(s) on %s as recorded before lmice debloat changed them, and close the record of each item put back (the plan above)?", len(planned), m.ID)
	if err := cli.Approve(opts, question); err != nil {
		if opts.JSON {
			_ = cli.WriteJSON(out, answer)
			if errors.Is(err, cli.ErrPlanned) {
				return err
			}
			return cli.Answered{Err: err}
		}
		return err
	}
	defer func() { changes.RecordApproved("debloat.undo", question, err) }()
	for i, s := range steps {
		if a, ok := restore[s.Kind+":"+s.Target]; ok {
			steps[i].Set = a.Value
			if a.Kind == "appx" {
				// winget installs it for the account; the provisioned copy
				// stays gone (the Store gives a new account its own).
				steps[i].Set, steps[i].Store = "installed", store[a.Target]
			}
			if a.Kind == "uninstall" {
				// The winget id from lmice's own list, never the record's.
				steps[i].Store = debloatUninstallable[strings.ToLower(a.Target)]
			}
		}
	}
	after := r
	if len(restore) > 0 {
		if after, err = readDebloat(m, this, true, steps); err != nil {
			return err
		}
	}
	var failed []string
	var done []map[string]string
	for i, t := range chosen {
		st := plan[i]
		if st.State != "applied" {
			continue
		}
		var left []string
		ok := true
		for _, c := range st.Changes {
			kind, target, _ := strings.Cut(c.Action, ":")
			if kind == "appx" && store[target] == "" {
				left = append(left, c.Action)
				continue
			}
			if now := after.Now[c.Action]; !sameDebloat(kind, now, c.New) {
				ok = false
				failed = append(failed, fmt.Sprintf("%s: %s is %s, not %s (%s)", st.ID, c.Action, cmp.Or(now, "unread"), c.New, cmp.Or(after.Errors[c.Action], "Windows did not take it")))
			}
		}
		if !ok {
			continue
		}
		var saved string
		if len(left) > 0 {
			// The apps lmice could not reinstall stay recorded.
			nt := t
			nt.Before, nt.After = keepDebloatLines(t.Before, left), keepDebloatLines(t.After, left)
			nt.Windows = nil
			saved = saveTweak(m.ID, nt, "lmice debloat", false)
		} else {
			saved = retireTweak(m.ID, t.Name, fmt.Sprintf("undone on %s by lmice debloat undo: every value put back as recorded", backupDate()), "lmice debloat")
		}
		done = append(done, map[string]string{"id": st.ID, "tweak": t.Name, "recorded": saved})
	}
	answer["done"], answer["failed"] = done, failed
	if opts.JSON {
		if err := cli.WriteJSON(out, answer); err != nil {
			return err
		}
	} else {
		for _, d := range done {
			fmt.Fprintf(out, "%s: %s put back, read back from Windows; tweak %s %s\n", m.ID, d["id"], d["tweak"], d["recorded"])
		}
	}
	if len(failed) > 0 {
		err = fmt.Errorf("%s: %d value(s) did not go back: %s", m.ID, len(failed), strings.Join(failed, "; "))
		if opts.JSON {
			return cli.Answered{Err: err}
		}
		return err
	}
	return nil
}

// keepDebloatLines are the before or after lines of these action keys.
func keepDebloatLines(lines, keys []string) []string {
	var out []string
	for _, line := range lines {
		for _, k := range keys {
			if strings.HasPrefix(line, k+"=") {
				out = append(out, line)
			}
		}
	}
	return out
}
