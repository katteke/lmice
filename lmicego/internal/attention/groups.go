// Package attention groups the list as entries a person reads at a glance: many findings of
// one kind on one device (every git checkout, every program that talked to
// an unlisted host, every runtime past its end of life) are one entry, and
// the same finding on several devices (an older Tailscale, changes nobody
// explained) is one entry for the fleet. Each entry keeps its members' ids,
// and the report keeps every item as it was found, so a script or an agent
// still sees each finding, and the logbook, the pushes and the state stay
// per item.
//
// The order: critical first, then the steps only the person can take, then
// by what is at stake (security, then the machines' health, then the rest),
// within that by severity and by how long it is open, oldest first.
//
// One owner: the GUI's Attention page draws these entries; it groups
// nothing itself.
package attention

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// attentionGroupKind is a kind of finding that is grouped, and how its entry
// reads.
type attentionGroupKind struct {
	source string
	// code is only this code (the id's part after `source:subject:`); empty
	// for every code of the source not matched by an entry before it.
	code string
	// fleet: the same finding on several devices is one entry for the
	// fleet. Otherwise one entry per device.
	fleet     bool
	one, many string
	// device is the command on one device; `{d}` is the device.
	device string
	across string
	page   string
}

// attentionGroupKinds: the first entry whose source and code match an item
// decides its group.
var attentionGroupKinds = []attentionGroupKind{
	{"intrusion", "", false, "sign of a break-in", "signs of a break-in", "lmice intrusion -d {d}", "lmice intrusion --fleet", "devices"},
	{"deps", "packages", true, "device has packages with known vulnerabilities", "devices have packages with known vulnerabilities", "lmice deps -d {d}", "lmice deps --fleet", "devices"},
	{"deps", "", false, "package finding", "package findings", "lmice deps -d {d}", "lmice deps --fleet", "devices"},
	{"cve", "waiting", true, "fix waits for its distribution", "fixes wait for their distribution", "lmice cve", "lmice cve", "cve"},
	{"cve", "lookup", true, "CVE lookup did not answer", "CVE lookups did not answer", "lmice cve", "lmice cve", "cve"},
	{"actions", "", true, "device has GitHub Actions not locked to a commit", "devices have GitHub Actions not locked to a commit", "lmice guard actions -d {d}", "lmice guard actions --fleet", "guard"},
	{"privacy", "egress-denied", false, "program reached a host on the deny list", "programs reached hosts on the deny list", "lmice egress -d {d}", "lmice egress --fleet", "devices"},
	{"privacy", "", false, "privacy finding", "privacy findings", "lmice privacy -d {d}", "lmice privacy --fleet", "devices"},
	{"health", "", false, "health finding", "health findings", "lmice health -d {d}", "lmice health --fleet", "devices"},
	{"events", "", false, "thing happened more often than usual", "things happened more often than usual", "lmice events -d {d}", "lmice events --fleet", "devices"},
	{"tweaks", "unexplained", true, "device has changes from a stock install nobody explained", "devices have changes from a stock install nobody explained", "lmice tweaks -d {d}", "lmice tweaks --fleet", "devices"},
	{"tweaks", "", false, "change to a machine needs a reason", "changes to a machine need a reason", "lmice tweaks -d {d}", "lmice tweaks --fleet", "devices"},
	{"eol", "", false, "runtime is past its end of life", "runtimes are past their end of life", "lmice eol -d {d}", "lmice eol --fleet", "cve"},
	{"hygiene", "", false, "git checkout needs a commit, push or pull", "git checkouts need a commit, push or pull", "lmice guard scan -d {d}", "", "repos"},
	{"pq", "", false, "link is not post-quantum", "links are not post-quantum", "lmice ports kex -d {d}", "lmice ports kex", "devices"},
	{"tailnet", "version", true, "device runs an older Tailscale", "devices run an older Tailscale", "lmice tailnet", "lmice tailnet", "tailnet"},
	{"tailnet", "", false, "Tailscale finding", "Tailscale findings", "lmice tailnet", "lmice tailnet", "tailnet"},
}

// Source is an item's source: its id's first part.
func Source(item Item) string {
	source, _, _ := strings.Cut(item.ID, ":")
	return source
}

// Code is the id's part after `source:subject:` (`dishes`,
// `egress-unlisted`, `critical:npm:x`), or empty when the id is not shaped
// so.
func Code(item Item) string {
	prefix := Source(item) + ":" + item.Subject + ":"
	if !strings.HasPrefix(item.ID, prefix) {
		return ""
	}
	return item.ID[len(prefix):]
}

// Device is the device an item is about: its subject's first
// part (`dev`, `dev:/path`, `dev/rule/what`).
func Device(item Item) string {
	if at := strings.IndexAny(item.Subject, ":/"); at >= 0 {
		return item.Subject[:at]
	}
	return item.Subject
}

// attentionGroupKindOf is the index in attentionGroupKinds of the kind an
// item is grouped under, or -1 when it is not grouped.
func attentionGroupKindOf(item Item) int {
	source, code := Source(item), Code(item)
	for n, kind := range attentionGroupKinds {
		if kind.source == source && (kind.code == "" || kind.code == code) {
			return n
		}
	}
	return -1
}

// Rank is what is at stake: 0 security, 1 the machines'
// health, 2 the rest.
func Rank(item Item) int {
	security := []string{"cve", "deps", "intrusion", "malware", "guard", "sign-in", "vault", "actions", "wall"}
	securityCodes := []string{"security-updates", "egress-denied", "open-to-anyone", "answers-outside"}
	health := []string{"health", "server", "events", "backups", "usb backup", "services", "standby"}
	source := Source(item)
	switch {
	case groupContains(security, source) || groupContains(securityCodes, Code(item)):
		return 0
	case groupContains(health, source):
		return 1
	}
	return 2
}

func groupContains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func attentionGroupRankWord(rank int) string {
	return []string{"security", "health", "other"}[min(rank, 2)]
}

func attentionGroupSeverityOrder(severity string) int {
	switch severity {
	case "critical":
		return 0
	case "warn":
		return 1
	}
	return 2
}

// attentionProjectOf is the project a checkout belongs to, from its path and
// the other checkouts' folder names on the same device: an agent's worktree
// (`REPO/.claude/worktrees/NAME`) is REPO's, a folder in `NAME-worktrees` is
// NAME's, and a second clone named after a checkout (`NAME-review-DATE`) is
// NAME's; otherwise its own folder's name.
func attentionProjectOf(path string, names map[string]bool) string {
	parts := strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '\\' })
	for at := 0; at+1 < len(parts); at++ {
		if parts[at] == ".claude" && parts[at+1] == "worktrees" {
			if at > 0 {
				parts = parts[:at]
			}
			break
		}
	}
	for _, part := range parts {
		if stem, ok := strings.CutSuffix(part, "-worktrees"); ok {
			return stem
		}
	}
	base := path
	if len(parts) > 0 {
		base = parts[len(parts)-1]
	}
	best, found := "", false
	// In sorted order, the last of the longest wins, as Rust's max_by_key
	// over its sorted set.
	for _, name := range groupSortedKeys(names) {
		if name != base && strings.HasPrefix(base, name+"-") && (!found || len(name) >= len(best)) {
			best, found = name, true
		}
	}
	if found {
		return best
	}
	return base
}

// groupSortedKeys is a set's members in byte order.
func groupSortedKeys(set map[string]bool) []string {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// attentionGroupMemberKey is what a member is within its device's entry: a
// checkout's project; the program, runtime or unit its subject names; else
// its code.
func attentionGroupMemberKey(item Item, names map[string]bool) string {
	device := Device(item)
	rest := strings.TrimLeft(item.Subject[len(device):], ":/")
	if Source(item) == "hygiene" && rest != "" {
		return attentionProjectOf(rest, names)
	}
	code := Code(item)
	if r, ok := strings.CutPrefix(rest, code); ok {
		rest = strings.TrimLeft(r, "/")
	}
	rest, _, _ = strings.Cut(rest, " (")
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return code
	}
	return rest
}

// attentionGroupShort is a title without the `device: ` it starts with (as
// often as it does).
func attentionGroupShort(title, device string) string {
	prefix := device + ": "
	for device != "" && strings.HasPrefix(title, prefix) {
		title = title[len(prefix):]
	}
	return title
}

// attentionGroupSingle is one item's own entry.
func attentionGroupSingle(item Item) Group {
	kind := attentionGroupKindOf(item)
	reminder := item.Kind == Reminder
	device := Device(item)
	g := Group{
		ID:       item.ID,
		Kind:     Source(item),
		Severity: item.Severity,
		Rank:     attentionGroupRankWord(Rank(item)),
		Reminder: reminder,
		Title:    item.Title,
		Detail:   item.Detail,
		Fix:      item.Fix,
		Devices:  []string{},
		Action:   item.Action,
		Since:    item.Since,
		Off:      item.Off,
		Members:  []string{item.ID},
	}
	if kind >= 0 {
		g.Command = strings.ReplaceAll(attentionGroupKinds[kind].device, "{d}", device)
		g.Page = attentionGroupKinds[kind].page
	}
	if !reminder && device != "" {
		g.Devices = []string{device}
	}
	return g
}

// attentionGroupKeysLine is "shop (3), codec (2), site and 4 more": the most
// frequent first.
func attentionGroupKeysLine(keys []string) string {
	counts := map[string]int{}
	for _, key := range keys {
		counts[key]++
	}
	counted := make([]string, 0, len(counts))
	for key := range counts {
		counted = append(counted, key)
	}
	sort.Strings(counted)
	sort.SliceStable(counted, func(a, b int) bool {
		if counts[counted[a]] != counts[counted[b]] {
			return counts[counted[a]] > counts[counted[b]]
		}
		return strings.ToLower(counted[a]) < strings.ToLower(counted[b])
	})
	var shown []string
	for _, key := range counted[:min(4, len(counted))] {
		if n := counts[key]; n > 1 {
			shown = append(shown, fmt.Sprintf("%s (%d)", key, n))
		} else {
			shown = append(shown, key)
		}
	}
	line := strings.Join(shown, ", ")
	if len(counted) > 4 {
		return fmt.Sprintf("%s and %d more", line, len(counted)-4)
	}
	return line
}

// groupOldest is the smallest of a field set on some members, or nil.
func groupOldest(members []Item, field func(Item) *int64) *int64 {
	var oldest *int64
	for _, it := range members {
		if v := field(it); v != nil && (oldest == nil || *v < *oldest) {
			n := *v
			oldest = &n
		}
	}
	return oldest
}

func groupSince(it Item) *int64 { return it.Since }
func groupOff(it Item) *int64   { return it.Off }

// groupBestRank is the members' most important rank.
func groupBestRank(members []Item) int {
	rank := 2
	for _, it := range members {
		rank = min(rank, Rank(it))
	}
	return rank
}

// groupIDs is the members' ids, in their order.
func groupIDs(members []Item) []string {
	ids := make([]string, 0, len(members))
	for _, it := range members {
		ids = append(ids, it.ID)
	}
	return ids
}

// attentionGroupMany is the entry of several members of one kind, on place
// (a device) or, for a fleet kind, anywhere.
func attentionGroupMany(kind attentionGroupKind, place string, members []Item, names map[string]bool) Group {
	devices := []string{}
	seen := map[string]bool{}
	for _, it := range members {
		if d := Device(it); !seen[d] {
			seen[d] = true
			devices = append(devices, d)
		}
	}
	sort.Strings(devices)
	severity := "info"
	for n, it := range members {
		if n == 0 || attentionGroupSeverityOrder(it.Severity) < attentionGroupSeverityOrder(severity) {
			severity = it.Severity
		}
	}
	n := len(members)
	words := kind.many
	if n == 1 {
		words = kind.one
	}
	var title, command string
	var lines []string
	if kind.fleet {
		for _, it := range members {
			place, _, _ := strings.Cut(it.Subject, "/")
			lines = append(lines, place+": "+attentionGroupShort(it.Title, Device(it)))
		}
		command = kind.across
		if len(devices) == 1 {
			command = strings.ReplaceAll(kind.device, "{d}", devices[0])
		}
		title = fmt.Sprintf("%d %s: %s", n, words, strings.Join(devices, ", "))
	} else {
		keys := make([]string, 0, n)
		for _, it := range members {
			keys = append(keys, attentionGroupMemberKey(it, names))
			lines = append(lines, attentionGroupShort(it.Title, place))
		}
		title = fmt.Sprintf("%s: %d %s: %s", place, n, words, attentionGroupKeysLine(keys))
		command = strings.ReplaceAll(kind.device, "{d}", place)
	}
	code := ""
	if kind.code != "" {
		code = "/" + kind.code
	}
	where := place
	if kind.fleet {
		where = "fleet"
	}
	fix := "each line's own fix: lmice attention -o json (its members in items)"
	if command != "" {
		fix = command + " lists each with its fix"
	}
	return Group{
		ID:       "group:" + kind.source + code + ":" + where,
		Kind:     kind.source,
		Severity: severity,
		Rank:     attentionGroupRankWord(groupBestRank(members)),
		Title:    title,
		Detail:   strings.Join(lines, "\n"),
		Fix:      fix,
		Command:  command,
		Page:     kind.page,
		Devices:  devices,
		Since:    groupOldest(members, groupSince),
		Off:      groupOldest(members, groupOff),
		Members:  groupIDs(members),
	}
}

// attentionGroupSteps is a source's steps for the person, in the order to
// take them: one entry with the first step's place and button; each step is
// a line.
func attentionGroupSteps(source string, members []Item) Group {
	first := members[0]
	g := attentionGroupSingle(first)
	g.ID = "group:" + source + ":steps"
	g.Title = fmt.Sprintf("%d steps for you (%s); first: %s", len(members), source, first.Title)
	titles := make([]string, 0, len(members))
	for _, it := range members {
		titles = append(titles, it.Title)
	}
	g.Detail = strings.Join(titles, "\n")
	g.Rank = attentionGroupRankWord(groupBestRank(members))
	g.Since = groupOldest(members, groupSince)
	g.Off = groupOldest(members, groupOff)
	g.Members = groupIDs(members)
	return g
}

// Groups is the entries for items, in the order to read them. A
// critical item is always an entry of its own; two or more reminders of one
// source are one entry; a kind in attentionGroupKinds with two or more items
// on one device (or, for a fleet kind, anywhere) is one entry.
func Groups(items []Item) []Group {
	// Each device's checkout folder names, for a checkout's project.
	names := map[string]map[string]bool{}
	for _, item := range items {
		if Source(item) != "hygiene" {
			continue
		}
		device := Device(item)
		rest := strings.TrimLeft(item.Subject[len(device):], ":")
		parts := strings.FieldsFunc(rest, func(r rune) bool { return r == '/' || r == '\\' })
		if len(parts) == 0 {
			continue
		}
		if names[device] == nil {
			names[device] = map[string]bool{}
		}
		names[device][parts[len(parts)-1]] = true
	}
	type bucketKey struct {
		at    int
		place string
	}
	buckets := map[bucketKey][]Item{}
	reminders := map[string][]Item{}
	entries := []Group{}
	for _, item := range items {
		if item.Kind == Reminder && item.Severity != "critical" {
			source := Source(item)
			reminders[source] = append(reminders[source], item)
			continue
		}
		groupable := item.Kind != Reminder && item.Severity != "critical"
		at := attentionGroupKindOf(item)
		if !groupable || at < 0 {
			entries = append(entries, attentionGroupSingle(item))
			continue
		}
		place := ""
		if !attentionGroupKinds[at].fleet {
			place = Device(item)
		}
		k := bucketKey{at, place}
		buckets[k] = append(buckets[k], item)
	}
	keys := make([]bucketKey, 0, len(buckets))
	for k := range buckets {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(a, b int) bool {
		if keys[a].at != keys[b].at {
			return keys[a].at < keys[b].at
		}
		return keys[a].place < keys[b].place
	})
	for _, k := range keys {
		members := buckets[k]
		if len(members) == 1 {
			entries = append(entries, attentionGroupSingle(members[0]))
			continue
		}
		kind := attentionGroupKinds[k.at]
		deviceNames := names[k.place]
		if deviceNames == nil {
			deviceNames = map[string]bool{}
		}
		// Sorted by a key worked out once per member, stable, as Rust's
		// sort_by_cached_key.
		type sortKey struct{ first, id string }
		keyOf := func(it Item) sortKey {
			if kind.fleet {
				return sortKey{Device(it), it.ID}
			}
			return sortKey{strings.ToLower(attentionGroupMemberKey(it, deviceNames)), it.ID}
		}
		cached := make([]sortKey, len(members))
		for n, it := range members {
			cached[n] = keyOf(it)
		}
		order := make([]int, len(members))
		for n := range order {
			order[n] = n
		}
		sort.SliceStable(order, func(a, b int) bool {
			x, y := cached[order[a]], cached[order[b]]
			if x.first != y.first {
				return x.first < y.first
			}
			return x.id < y.id
		})
		sorted := make([]Item, len(members))
		for n, at := range order {
			sorted[n] = members[at]
		}
		entries = append(entries, attentionGroupMany(kind, k.place, sorted, deviceNames))
	}
	sources := make([]string, 0, len(reminders))
	for source := range reminders {
		sources = append(sources, source)
	}
	sort.Strings(sources)
	for _, source := range sources {
		members := reminders[source]
		if len(members) == 1 {
			entries = append(entries, attentionGroupSingle(members[0]))
		} else {
			entries = append(entries, attentionGroupSteps(source, members))
		}
	}
	// Critical, then the person's steps (in the order their sources gave
	// them), then the rest by what is at stake, severity and age.
	position := map[string]uint64{}
	for n, it := range items {
		position[it.ID] = uint64(n)
	}
	type entryKey struct {
		tier, rank, severity int
		order                uint64
		id                   string
	}
	keyOfEntry := func(g Group) entryKey {
		tier := 2
		if g.Severity == "critical" {
			tier = 0
		} else if g.Reminder {
			tier = 1
		}
		rank := 2
		for n, r := range []string{"security", "health", "other"} {
			if r == g.Rank {
				rank = n
				break
			}
		}
		var order uint64 = math.MaxUint64
		if g.Reminder {
			order = position[g.Members[0]]
		} else if g.Since != nil {
			order = uint64(*g.Since)
		}
		return entryKey{tier, rank, attentionGroupSeverityOrder(g.Severity), order, g.ID}
	}
	sort.SliceStable(entries, func(a, b int) bool {
		x, y := keyOfEntry(entries[a]), keyOfEntry(entries[b])
		switch {
		case x.tier != y.tier:
			return x.tier < y.tier
		case x.rank != y.rank:
			return x.rank < y.rank
		case x.severity != y.severity:
			return x.severity < y.severity
		case x.order != y.order:
			return x.order < y.order
		}
		return x.id < y.id
	})
	return entries
}

// Detail is the one-line count of the entries, and how many
// findings they hold when some were grouped.
func Detail(groups []Group) string {
	if len(groups) == 0 {
		return "nothing needs you"
	}
	count := func(severity string) int {
		n := 0
		for _, g := range groups {
			if g.Severity == severity && !g.Reminder {
				n++
			}
		}
		return n
	}
	reminders, findings := 0, 0
	for _, g := range groups {
		if g.Reminder {
			reminders++
		}
		findings += len(g.Members)
	}
	line := fmt.Sprintf("%d critical, %d warnings, %d for later", count("critical"), count("warn"), count("info"))
	if reminders > 0 {
		line += fmt.Sprintf(", %d for you to do", reminders)
	}
	if findings != len(groups) {
		line += fmt.Sprintf(" (%d findings in all)", findings)
	}
	return line
}

// DeviceCommand returns the command template for one device, if any.
func DeviceCommand(item Item) string {
	if n := attentionGroupKindOf(item); n >= 0 {
		return attentionGroupKinds[n].device
	}
	return ""
}
